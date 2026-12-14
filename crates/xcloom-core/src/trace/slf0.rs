//! Apple `.xcactivitylog` (gzipped SLF0) tokenizer, cursor parser, and bounded file reader.

use super::analyze::parse_slow_typecheck_warnings;
use super::model::{round_ms, SlowTypecheckEntry, MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES};
use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use serde_json::Value;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Maximum SLF0 tokens accepted from a single log stream to bound memory on corrupt inputs.
const MAX_SLF_TOKENS: usize = 4_000_000;

/// Maximum section nesting depth to prevent stack overflow on hostile/corrupt SLF0 inputs.
const MAX_SECTION_DEPTH: usize = 128;

/// Maximum credible line/column index from Xcode `DVTTextDocumentLocation` (guards `NSNotFound`).
const MAX_REASONABLE_SOURCE_LOC: u64 = 10_000_000;

#[derive(Debug, Clone)]
enum SlfToken {
    Int(u64),
    Double(f64),
    Str(String),
    /// Binary `NSData` payload (`<len>*<raw bytes>`), used by Xcode 16+/26+/27+ SLF0 v13
    /// `IDEFoundation.IDEActivityLogSectionAttachment` records such as `TaskMetrics`.
    Data(Vec<u8>),
    /// Registers a class name in the 1-based class table; stores its 1-based class ID.
    ClassName(usize),
    /// Instantiates a class by 1-based class ID.
    ObjectRef(usize),
    /// Starts a fixed-length array of `count` elements.
    Array(usize),
    Nil,
}

fn tokenize_slf0(data: &[u8]) -> Result<(u64, Vec<SlfToken>, Vec<String>)> {
    if !data.starts_with(b"SLF0") {
        bail!("invalid SLF0 header: stream does not begin with 'SLF0'");
    }
    let mut pos = 4usize;
    let mut class_table: Vec<String> = Vec::new();
    let mut tokens: Vec<SlfToken> = Vec::new();

    while pos < data.len() {
        // Ignore trailing CR/LF only at end-of-stream.
        if (data[pos] == b'\n' || data[pos] == b'\r')
            && data[pos..].iter().all(|&b| b == b'\n' || b == b'\r')
        {
            break;
        }
        if tokens.len() >= MAX_SLF_TOKENS {
            bail!("SLF0 token limit ({MAX_SLF_TOKENS}) exceeded");
        }

        let start = pos;
        let mut all_decimal = true;
        while pos < data.len() && data[pos].is_ascii_hexdigit() {
            if !data[pos].is_ascii_digit() {
                all_decimal = false;
            }
            pos += 1;
            if pos - start > 32 {
                bail!("corrupt SLF0 numeric prefix exceeding 32 characters at byte {start}");
            }
        }
        if pos >= data.len() {
            bail!("truncated SLF0 token at byte {start}");
        }

        let prefix = std::str::from_utf8(&data[start..pos])
            .with_context(|| format!("non-ASCII SLF0 prefix at byte {start}"))?;
        let delim = data[pos];
        pos += 1;

        match delim {
            b'-' => {
                if !prefix.is_empty() {
                    bail!(
                        "corrupt SLF0 nil token with unexpected prefix '{prefix}' at byte {start}"
                    );
                }
                tokens.push(SlfToken::Nil);
            }
            b'#' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 integer token '{prefix}#' at byte {start}");
                }
                let val = prefix
                    .parse::<u64>()
                    .with_context(|| format!("invalid SLF0 integer '{prefix}' at byte {start}"))?;
                tokens.push(SlfToken::Int(val));
            }
            b'^' => {
                if prefix.is_empty() || prefix.len() > 16 {
                    bail!("corrupt SLF0 double token '{prefix}^' at byte {start}");
                }
                let raw = u64::from_str_radix(prefix, 16).with_context(|| {
                    format!("invalid SLF0 hex double '{prefix}' at byte {start}")
                })?;
                let val = f64::from_bits(raw.swap_bytes());
                tokens.push(SlfToken::Double(if val.is_finite() { val } else { 0.0 }));
            }
            b'"' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 string length '{prefix}\"' at byte {start}");
                }
                let len = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 string length '{prefix}' at byte {start}")
                })?;
                let end = pos.checked_add(len).ok_or_else(|| {
                    anyhow::anyhow!("SLF0 string length overflow at byte {start}")
                })?;
                if end > data.len() {
                    bail!(
                        "truncated SLF0 string: declared {len} bytes at byte {pos}, only {} bytes remaining",
                        data.len() - pos
                    );
                }
                let s = String::from_utf8_lossy(&data[pos..end]).into_owned();
                pos = end;
                tokens.push(SlfToken::Str(s));
            }
            b'*' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 data length '{prefix}*' at byte {start}");
                }
                let len = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 data length '{prefix}' at byte {start}")
                })?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| anyhow::anyhow!("SLF0 data length overflow at byte {start}"))?;
                if end > data.len() {
                    bail!(
                        "truncated SLF0 data: declared {len} bytes at byte {pos}, only {} bytes remaining",
                        data.len() - pos
                    );
                }
                tokens.push(SlfToken::Data(data[pos..end].to_vec()));
                pos = end;
            }
            b'%' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 class length '{prefix}%' at byte {start}");
                }
                let len = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 class length '{prefix}' at byte {start}")
                })?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| anyhow::anyhow!("SLF0 class length overflow at byte {start}"))?;
                if end > data.len() {
                    bail!(
                        "truncated SLF0 class name: declared {len} bytes at byte {pos}, only {} bytes remaining",
                        data.len() - pos
                    );
                }
                let name = String::from_utf8_lossy(&data[pos..end]).into_owned();
                pos = end;
                class_table.push(name);
                tokens.push(SlfToken::ClassName(class_table.len()));
            }
            b'@' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 object reference '{prefix}@' at byte {start}");
                }
                let cid = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 class ref '{prefix}' at byte {start}")
                })?;
                tokens.push(SlfToken::ObjectRef(cid));
            }
            b'(' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 array length '{prefix}(' at byte {start}");
                }
                let count = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 array count '{prefix}' at byte {start}")
                })?;
                tokens.push(SlfToken::Array(count));
            }
            other => {
                bail!(
                    "unknown SLF0 token delimiter 0x{other:02x} ('{}') at byte {}",
                    other as char,
                    pos - 1
                );
            }
        }
    }

    let version = match tokens.first() {
        Some(SlfToken::Int(v)) => *v,
        _ => bail!("SLF0 stream missing leading format version integer"),
    };
    Ok((version, tokens, class_table))
}

#[derive(Debug, Default)]
pub(super) struct RawDocumentLocation {
    pub(super) document_url: Option<String>,
    pub(super) starting_line: Option<u32>,
    pub(super) starting_column: Option<u32>,
}

#[derive(Debug, Default)]
pub(super) struct RawActivityMessage {
    pub(super) title: String,
    pub(super) location: Option<RawDocumentLocation>,
    pub(super) submessages: Vec<RawActivityMessage>,
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RawTaskMetrics {
    pub(super) max_rss_bytes: u64,
    pub(super) cpu_time_ms: f64,
}

#[derive(Debug, Default)]
pub(super) struct RawActivitySection {
    pub(super) domain_type: String,
    pub(super) title: String,
    pub(super) signature: String,
    pub(super) time_started: f64,
    pub(super) time_stopped: f64,
    pub(super) sub_sections: Vec<RawActivitySection>,
    pub(super) text: Option<String>,
    pub(super) messages: Vec<RawActivityMessage>,
    pub(super) was_fetched_from_cache: bool,
    pub(super) command_detail: Option<String>,
    /// `localizedResultString` ("Build succeeded" / "Build failed" on the root section).
    pub(super) result: Option<String>,
    pub(super) task_metrics: Option<RawTaskMetrics>,
}

struct SlfCursor<'a> {
    tokens: &'a [SlfToken],
    class_table: &'a [String],
    pos: usize,
    warnings: Vec<String>,
    extra_typechecks: Vec<SlowTypecheckEntry>,
}

impl<'a> SlfCursor<'a> {
    fn new(tokens: &'a [SlfToken], class_table: &'a [String]) -> Self {
        Self {
            tokens,
            class_table,
            pos: 1, // Skip leading version integer.
            warnings: Vec::new(),
            extra_typechecks: Vec::new(),
        }
    }

    fn class_name(&self, cid: usize) -> Option<&str> {
        cid.checked_sub(1)
            .and_then(|idx| self.class_table.get(idx))
            .map(String::as_str)
    }

    fn is_section_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_section_class)
    }

    fn is_message_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_message_class)
    }

    fn is_location_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_location_class)
    }

    fn is_attachment_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_attachment_class)
    }

    fn peek(&self) -> Option<&SlfToken> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&SlfToken> {
        self.tokens.get(self.pos + offset)
    }

    fn is_at_section_start(&self) -> bool {
        match self.peek() {
            Some(SlfToken::ObjectRef(cid)) => self.is_section_class_id(*cid),
            Some(SlfToken::ClassName(cid)) => self.is_section_class_id(*cid),
            _ => false,
        }
    }

    /// `localizedResultString` of the record that closes an `xcodebuild` log after the root
    /// section (`..., <log UUID>, "Build succeeded" | "Build failed", ...`): the string right
    /// after the first UUID-shaped string in the next few tokens.
    fn trailing_result_string(&self) -> Option<String> {
        let end = (self.pos + 48).min(self.tokens.len());
        let window = self.tokens.get(self.pos..end)?;
        for pair in window.windows(2) {
            if matches!(pair[0], SlfToken::ClassName(_) | SlfToken::ObjectRef(_)) {
                return None;
            }
            if let (SlfToken::Str(uid), SlfToken::Str(result)) = (&pair[0], &pair[1])
                && is_uuid_text(uid)
            {
                return Some(result.clone());
            }
        }
        None
    }

    fn take_int(&mut self) -> Option<u64> {
        if let Some(SlfToken::Int(v)) = self.peek() {
            let out = *v;
            self.pos += 1;
            Some(out)
        } else {
            None
        }
    }

    fn take_double(&mut self) -> Option<f64> {
        if let Some(SlfToken::Double(v)) = self.peek() {
            let out = *v;
            self.pos += 1;
            Some(out)
        } else {
            None
        }
    }

    fn take_opt_str(&mut self) -> Option<Option<String>> {
        match self.peek() {
            Some(SlfToken::Str(s)) => {
                let out = s.clone();
                self.pos += 1;
                Some(Some(out))
            }
            Some(SlfToken::Nil) => {
                self.pos += 1;
                Some(None)
            }
            _ => None,
        }
    }

    /// Consume a section header (`ClassName` + `ObjectRef`, bare `ObjectRef`, or compact `ClassName`
    /// followed directly by `Int`), returning the matched class name if present.
    fn consume_section_header(&mut self) -> Option<String> {
        match self.peek() {
            Some(SlfToken::ClassName(cid)) if self.is_section_class_id(*cid) => {
                let cid = *cid;
                self.pos += 1;
                if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                    && self.is_section_class_id(*cid2)
                {
                    let name = self.class_name(*cid2).unwrap_or_default().to_string();
                    self.pos += 1;
                    return Some(name);
                }
                self.class_name(cid).map(String::from)
            }
            Some(SlfToken::ObjectRef(cid)) if self.is_section_class_id(*cid) => {
                let name = self.class_name(*cid).unwrap_or_default().to_string();
                self.pos += 1;
                Some(name)
            }
            _ => None,
        }
    }

    fn is_at_message_start(&self) -> bool {
        match self.peek() {
            Some(SlfToken::ObjectRef(cid)) => self.is_message_class_id(*cid),
            Some(SlfToken::ClassName(cid)) => self.is_message_class_id(*cid),
            _ => false,
        }
    }

    fn advance_to_next_message_bounded(&mut self) -> bool {
        let saved = self.pos;
        let limit = (self.pos + 24).min(self.tokens.len());
        while self.pos < limit {
            if self.is_at_section_start() {
                self.pos = saved;
                return false;
            }
            if self.is_at_message_start() {
                return true;
            }
            self.pos += 1;
        }
        self.pos = saved;
        false
    }

    fn advance_to_next_section(&mut self) -> bool {
        while self.pos < self.tokens.len() {
            if self.is_at_section_start() {
                return true;
            }
            if let Some(SlfToken::Str(text)) = self.tokens.get(self.pos)
                && text.contains("to type-check")
            {
                self.extra_typechecks
                    .extend(parse_slow_typecheck_warnings(text));
            }
            self.pos += 1;
        }
        false
    }

    fn parse_section(&mut self, depth: usize) -> Option<RawActivitySection> {
        if depth > MAX_SECTION_DEPTH {
            self.warnings.push(format!(
                "stopped descending SLF0 section tree past depth {MAX_SECTION_DEPTH}"
            ));
            return None;
        }
        let _class_name = self.consume_section_header()?;
        let _section_type = self.take_int()?;
        let domain_type = self.take_opt_str()?.unwrap_or_default();
        let title = self.take_opt_str()?.unwrap_or_default();
        let signature = self.take_opt_str()?.unwrap_or_default();
        let time_started = self.take_double().unwrap_or(0.0);
        let time_stopped = self.take_double().unwrap_or(time_started);

        let mut sub_sections = Vec::new();
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
            }
            Some(SlfToken::Array(count)) => {
                let count = *count;
                self.pos += 1;
                for _ in 0..count {
                    if !self.advance_to_next_section() {
                        self.warnings.push(format!(
                            "SLF0 section '{title}' ended before all {count} subSections were read"
                        ));
                        break;
                    }
                    if let Some(child) = self.parse_section(depth + 1) {
                        sub_sections.push(child);
                    } else {
                        break;
                    }
                }
            }
            _ => {}
        }

        // Trailing section fields after `subSections` — guarded so older/compact SLF0 streams
        // never swallow the next sibling section.
        let text = if !self.is_at_section_start() {
            self.take_opt_str().flatten()
        } else {
            None
        };

        let mut messages = Vec::new();
        if !self.is_at_section_start() {
            match self.peek() {
                Some(SlfToken::Nil) => {
                    self.pos += 1;
                }
                Some(SlfToken::Array(count)) => {
                    let count = *count;
                    self.pos += 1;
                    for _ in 0..count {
                        if self.is_at_section_start() {
                            break;
                        }
                        if !self.is_at_message_start() && !self.advance_to_next_message_bounded() {
                            break;
                        }
                        if let Some(msg) = self.parse_message(depth + 1) {
                            messages.push(msg);
                        } else {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }

        let _was_cancelled = if !self.is_at_section_start() {
            self.take_int().unwrap_or(0) != 0
        } else {
            false
        };
        let _is_quiet = if !self.is_at_section_start() {
            self.take_int().unwrap_or(0) != 0
        } else {
            false
        };
        let was_fetched_from_cache = if !self.is_at_section_start() {
            self.take_int().unwrap_or(0) != 0
        } else {
            false
        };
        // SLF0 v11+ (Xcode 15/16/26/27) includes a 4th section flags integer before `subtitle`.
        if !self.is_at_section_start() && matches!(self.peek(), Some(SlfToken::Int(_))) {
            let _ = self.take_int();
        }

        // subtitle
        if !self.is_at_section_start() {
            let _ = self.take_opt_str();
        }
        // location
        if !self.is_at_section_start() {
            let _ = self.parse_optional_location();
        }
        // commandDetailDescription
        let command_detail = if !self.is_at_section_start() {
            self.take_opt_str().flatten()
        } else {
            None
        };
        // uniqueIdentifier, localizedResultString, xcbuildSignature (optional across versions)
        let mut result = None;
        for idx in 0..3 {
            if self.is_at_section_start() {
                break;
            }
            let Some(value) = self.take_opt_str() else {
                break;
            };
            if idx == 1 {
                result = value;
            }
        }
        // Optional SLF0 v13 attachments array (e.g. `TaskMetrics` with `maxRSS`, `utime`, `stime`).
        let task_metrics = if !self.is_at_section_start() {
            self.parse_optional_attachments()
        } else {
            None
        };

        Some(RawActivitySection {
            domain_type,
            title,
            signature,
            time_started,
            time_stopped,
            sub_sections,
            text,
            messages,
            was_fetched_from_cache,
            command_detail,
            result,
            task_metrics,
        })
    }

    fn parse_optional_attachments(&mut self) -> Option<RawTaskMetrics> {
        let count = match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
                return None;
            }
            Some(SlfToken::Array(c)) => {
                let c = *c;
                self.pos += 1;
                c
            }
            _ => return None,
        };
        let mut best: Option<RawTaskMetrics> = None;
        for _ in 0..count {
            if self.is_at_section_start() {
                break;
            }
            match self.peek() {
                Some(SlfToken::ClassName(cid)) if self.is_attachment_class_id(*cid) => {
                    self.pos += 1;
                    if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                        && self.is_attachment_class_id(*cid2)
                    {
                        self.pos += 1;
                    }
                }
                Some(SlfToken::ObjectRef(cid)) if self.is_attachment_class_id(*cid) => {
                    self.pos += 1;
                }
                _ => break,
            }
            let ident = self.take_opt_str().flatten().unwrap_or_default();
            let _major = self.take_int();
            let _minor = self.take_int();
            let payload_bytes: Option<Vec<u8>> = match self.peek() {
                Some(SlfToken::Data(b)) => {
                    let out = b.clone();
                    self.pos += 1;
                    Some(out)
                }
                Some(SlfToken::Str(s)) => {
                    let out = s.as_bytes().to_vec();
                    self.pos += 1;
                    Some(out)
                }
                Some(SlfToken::Nil) => {
                    self.pos += 1;
                    None
                }
                _ => None,
            };
            // Optional trailing attachment flags integer in Xcode 26/27 SLF0 v13.
            if matches!(self.peek(), Some(SlfToken::Int(_))) {
                let _ = self.take_int();
            }
            if ident.ends_with(".TaskMetrics")
                && let Some(raw) = payload_bytes.as_deref()
                && let Some(tm) = parse_task_metrics_json(raw)
            {
                let replace = best.is_none_or(|b| tm.max_rss_bytes > b.max_rss_bytes);
                if replace {
                    best = Some(tm);
                }
            }
        }
        best
    }

    fn parse_message(&mut self, depth: usize) -> Option<RawActivityMessage> {
        if depth > MAX_SECTION_DEPTH {
            return None;
        }
        // Consume optional ClassName + ObjectRef for message classes.
        match self.peek() {
            Some(SlfToken::ClassName(cid)) if self.is_message_class_id(*cid) => {
                self.pos += 1;
                if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                    && self.is_message_class_id(*cid2)
                {
                    self.pos += 1;
                }
            }
            Some(SlfToken::ObjectRef(cid)) if self.is_message_class_id(*cid) => {
                self.pos += 1;
            }
            _ => return None,
        }

        let title = self.take_opt_str()?.unwrap_or_default();
        let _short_title = self.take_opt_str();
        let _time_emitted = self.take_int();
        let _range_end = self.take_int();
        let _range_loc = self.take_int();

        let mut submessages = Vec::new();
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
            }
            Some(SlfToken::Array(count)) => {
                let count = *count;
                self.pos += 1;
                for _ in 0..count {
                    if let Some(sub) = self.parse_message(depth + 1) {
                        submessages.push(sub);
                    } else {
                        break;
                    }
                }
            }
            _ => {}
        }

        let _severity = self.take_int();
        let _msg_type = self.take_opt_str();
        let location = self.parse_optional_location();
        let _category_ident = self.take_opt_str();

        // secondaryLocations
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
            }
            Some(SlfToken::Array(count)) => {
                let count = *count;
                self.pos += 1;
                for _ in 0..count {
                    if self.parse_optional_location().is_none() {
                        break;
                    }
                }
            }
            _ => {}
        }
        // additionalDescription
        let _additional_desc = self.take_opt_str();

        Some(RawActivityMessage {
            title,
            location,
            submessages,
        })
    }

    fn parse_optional_location(&mut self) -> Option<RawDocumentLocation> {
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
                return None;
            }
            Some(SlfToken::ClassName(cid)) if self.is_location_class_id(*cid) => {
                let class_name = self.class_name(*cid).unwrap_or_default().to_string();
                self.pos += 1;
                if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                    && self.is_location_class_id(*cid2)
                {
                    self.pos += 1;
                }
                return Some(self.parse_location_fields(&class_name));
            }
            Some(SlfToken::ObjectRef(cid)) if self.is_location_class_id(*cid) => {
                let class_name = self.class_name(*cid).unwrap_or_default().to_string();
                self.pos += 1;
                return Some(self.parse_location_fields(&class_name));
            }
            _ => {}
        }
        // Handle unknown nested non-section class registered inline (skip its class token if needed).
        if let Some(SlfToken::ClassName(cid)) = self.peek()
            && !self.is_section_class_id(*cid)
            && matches!(self.peek_at(1), Some(SlfToken::ObjectRef(_)))
        {
            return None;
        }
        None
    }

    fn parse_location_fields(&mut self, class_name: &str) -> RawDocumentLocation {
        let document_url = self.take_opt_str().flatten();
        let _timestamp = self.take_double();
        if !class_name.contains("TextDocumentLocation") {
            return RawDocumentLocation {
                document_url,
                starting_line: None,
                starting_column: None,
            };
        }
        let start_line_raw = self.take_int();
        let start_col_raw = self.take_int();
        let _end_line = self.take_int();
        let _end_col = self.take_int();
        let _char_range_end = self.take_int();
        let _char_range_loc = self.take_int();
        // Optional `locationEncoding` integer present in newer Xcode logs.
        if matches!(self.peek(), Some(SlfToken::Int(_))) {
            let _ = self.take_int();
        }
        let starting_line = start_line_raw
            .filter(|&v| v < MAX_REASONABLE_SOURCE_LOC)
            .map(|v| (v as u32).saturating_add(1));
        let starting_column = start_col_raw
            .filter(|&v| v < MAX_REASONABLE_SOURCE_LOC)
            .map(|v| (v as u32).saturating_add(1));

        RawDocumentLocation {
            document_url,
            starting_line,
            starting_column,
        }
    }
}

fn is_uuid_text(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn is_section_class(class_name: &str) -> bool {
    class_name == "IDECommandLineBuildLog"
        || (class_name.contains("ActivityLog")
            && (class_name.ends_with("Section") || class_name.ends_with("Log")))
}

fn is_message_class(class_name: &str) -> bool {
    class_name.contains("ActivityLog") && class_name.ends_with("Message")
}

fn is_location_class(class_name: &str) -> bool {
    class_name.ends_with("DocumentLocation")
}

fn is_attachment_class(class_name: &str) -> bool {
    class_name.ends_with("ActivityLogSectionAttachment")
}

fn parse_task_metrics_json(raw: &[u8]) -> Option<RawTaskMetrics> {
    let val: Value = serde_json::from_slice(raw).ok()?;
    let obj = val.as_object()?;
    let max_rss_bytes = obj.get("maxRSS").and_then(Value::as_u64).unwrap_or(0);
    let utime_us = obj.get("utime").and_then(Value::as_u64).unwrap_or(0);
    let stime_us = obj.get("stime").and_then(Value::as_u64).unwrap_or(0);
    let cpu_time_ms = round_ms(utime_us.saturating_add(stime_us) as f64 / 1000.0);
    if max_rss_bytes == 0 && cpu_time_ms <= 0.0 {
        return None;
    }
    Some(RawTaskMetrics {
        max_rss_bytes,
        cpu_time_ms,
    })
}

pub(super) struct DecodedSlf0Root {
    pub(super) root: RawActivitySection,
    pub(super) result: Option<String>,
    pub(super) warnings: Vec<String>,
    pub(super) extra_typechecks: Vec<SlowTypecheckEntry>,
}

pub(super) fn decode_slf0_root_section(
    bytes: &[u8],
    max_decompressed_bytes: usize,
) -> Result<DecodedSlf0Root> {
    if bytes.is_empty() {
        bail!("xcactivitylog input is empty");
    }
    let decoded_owned: Vec<u8>;
    let slf_bytes: &[u8] = if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut decoder =
            GzDecoder::new(bytes).take(max_decompressed_bytes.saturating_add(1) as u64);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .context("decompressing gzip .xcactivitylog stream")?;
        if out.len() > max_decompressed_bytes {
            bail!(
                "xcactivitylog decompressed payload exceeds safety limit of {max_decompressed_bytes} bytes"
            );
        }
        decoded_owned = out;
        &decoded_owned
    } else if bytes.starts_with(b"SLF0") {
        if bytes.len() > max_decompressed_bytes {
            bail!(
                "xcactivitylog SLF0 payload ({} bytes) exceeds safety limit of {max_decompressed_bytes} bytes",
                bytes.len()
            );
        }
        bytes
    } else {
        bail!("invalid xcactivitylog: expected gzip stream (0x1f 0x8b) or SLF0 magic header");
    };

    let (_version, tokens, class_table) = tokenize_slf0(slf_bytes)?;
    let mut cursor = SlfCursor::new(&tokens, &class_table);
    if !cursor.advance_to_next_section() {
        bail!("SLF0 stream contains no IDEActivityLogSection records");
    }
    let root = cursor
        .parse_section(0)
        .ok_or_else(|| anyhow::anyhow!("failed to parse root IDEActivityLogSection from SLF0"))?;
    let result = root
        .result
        .clone()
        .or_else(|| cursor.trailing_result_string());
    Ok(DecodedSlf0Root {
        root,
        result,
        warnings: cursor.warnings,
        extra_typechecks: cursor.extra_typechecks,
    })
}

pub(super) fn read_xcactivitylog_file_bytes(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting xcactivitylog {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlinked xcactivitylog {}",
            path.display()
        );
    }
    if !meta.file_type().is_file() {
        bail!(
            "xcactivitylog path is not a regular file: {}",
            path.display()
        );
    }
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    if buf.len() > MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES {
        bail!(
            "xcactivitylog file {} exceeds maximum allowed size ({MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES} bytes)",
            path.display()
        );
    }
    Ok(buf)
}
