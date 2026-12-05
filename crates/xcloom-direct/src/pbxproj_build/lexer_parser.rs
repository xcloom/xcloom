use anyhow::{bail, Result};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

// --- Pure-Rust OpenStep `project.pbxproj` Tokenizer & Graph Parser ---

/// Apple NeXTSTEP character encoding (`0x80..=0xFF`) to Unicode scalar table, matching
/// CoreFoundation `CFPropertyList` (`__CFPListGetOctal` / `NextStepToUnicode`) and `/usr/bin/plutil`.
#[rustfmt::skip]
const NEXTSTEP_TO_UNICODE: [u16; 128] = [
    // 0x80..0x87
    0x00A0, 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C7,
    // 0x88..0x8F
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    // 0x90..0x97
    0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D9,
    // 0x98..0x9F
    0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00B5, 0x00D7, 0x00F7,
    // 0xA0..0xA7
    0x00A9, 0x00A1, 0x00A2, 0x00A3, 0x2044, 0x00A5, 0x0192, 0x00A7,
    // 0xA8..0xAF
    0x00A4, 0x2019, 0x201C, 0x00AB, 0x2039, 0x203A, 0xFB01, 0xFB02,
    // 0xB0..0xB7
    0x00AE, 0x2013, 0x2020, 0x2021, 0x00B7, 0x00A6, 0x00B6, 0x2022,
    // 0xB8..0xBF
    0x201A, 0x201E, 0x201D, 0x00BB, 0x2026, 0x2030, 0x00AC, 0x00BF,
    // 0xC0..0xC7
    0x00B9, 0x02CB, 0x00B4, 0x02C6, 0x02DC, 0x00AF, 0x02D8, 0x02D9,
    // 0xC8..0xCF
    0x00A8, 0x00B2, 0x02DA, 0x00B8, 0x00B3, 0x02DD, 0x02DB, 0x02C7,
    // 0xD0..0xD7
    0x2014, 0x00B1, 0x00BC, 0x00BD, 0x00BE, 0x00E0, 0x00E1, 0x00E2,
    // 0xD8..0xDF
    0x00E3, 0x00E4, 0x00E5, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    // 0xE0..0xE7
    0x00EC, 0x00C6, 0x00ED, 0x00AA, 0x00EE, 0x00EF, 0x00F0, 0x00F1,
    // 0xE8..0xEF
    0x0141, 0x00D8, 0x0152, 0x00BA, 0x00F2, 0x00F3, 0x00F4, 0x00F5,
    // 0xF0..0xF7
    0x00F6, 0x00E6, 0x00F9, 0x00FA, 0x00FB, 0x0131, 0x00FC, 0x00FD,
    // 0xF8..0xFF
    0x0142, 0x00F8, 0x0153, 0x00DF, 0x00FE, 0x00FF, 0x0000, 0x0000,
];

fn is_openstep_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_nextstep_octal(byte: u8) -> char {
    if byte < 0x80 {
        byte as char
    } else {
        let cp = NEXTSTEP_TO_UNICODE[(byte - 0x80) as usize];
        char::from_u32(cp as u32).unwrap_or('\0')
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbxValue {
    String(String),
    Array(Vec<PbxValue>),
    Dict(BTreeMap<String, PbxValue>),
    Data(Vec<u8>),
}

impl PbxValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PbxValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<String, PbxValue>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.as_dict()?.get(key)?.as_str()
    }

    pub fn get_array(&self, key: &str) -> Option<&[PbxValue]> {
        self.as_dict()?.get(key)?.as_array()
    }
}

const MAX_PBX_NESTING_DEPTH: usize = 64;
const MAX_PBX_NODES: usize = 2_000_000;
/// Small object dictionaries (`PBXBuildFile`, `PBXFileReference`, etc.) typically hold 2-8 keys.
/// Keeping entries in a compact `Vec` avoids per-object `BTreeMap`/`HashMap` heap overhead and
/// only allocates a `HashMap` lookup index once a dictionary exceeds 16 keys (e.g. `objects`).
const SMALL_DICT_LINEAR_THRESHOLD: usize = 16;

/// Zero-copy borrowed dictionary for OpenStep `.pbxproj` documents.
///
/// Stores entries compactly in a `Vec` (borrowing unescaped keys/strings directly from the source
/// buffer via [`Cow::Borrowed`]) and promotes to an `O(1)` `HashMap` index lazily when a
/// dictionary exceeds 16 keys (such as top-level `objects` or large `buildSettings`).
#[derive(Debug, Clone, Default)]
pub struct PbxDictRef<'a> {
    entries: Vec<(Cow<'a, str>, PbxValueRef<'a>)>,
    index: Option<HashMap<Cow<'a, str>, usize>>,
}

impl<'a> PbxDictRef<'a> {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: None,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&PbxValueRef<'a>> {
        if let Some(ref idx) = self.index {
            idx.get(key).map(|&pos| &self.entries[pos].1)
        } else {
            self.entries
                .iter()
                .find(|(k, _)| k.as_ref() == key)
                .map(|(_, v)| v)
        }
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &PbxValueRef<'a>)> {
        self.entries.iter().map(|(k, v)| (k.as_ref(), v))
    }

    /// Return entries sorted lexicographically by key (matching `BTreeMap` iteration order for
    /// deterministic resolution passes over `objects`).
    pub fn iter_sorted(&self) -> Vec<(&str, &PbxValueRef<'a>)> {
        let mut out: Vec<(&str, &PbxValueRef<'a>)> =
            self.entries.iter().map(|(k, v)| (k.as_ref(), v)).collect();
        out.sort_unstable_by(|a, b| a.0.cmp(b.0));
        out
    }

    pub fn values(&self) -> impl Iterator<Item = &PbxValueRef<'a>> {
        self.entries.iter().map(|(_, v)| v)
    }

    fn insert_checked(
        &mut self,
        key: Cow<'a, str>,
        val: PbxValueRef<'a>,
        strict: bool,
    ) -> Result<()> {
        if let Some(ref mut idx) = self.index {
            if let Some(&pos) = idx.get(key.as_ref()) {
                if strict {
                    bail!("duplicate dictionary key '{key}' in project.pbxproj");
                }
                self.entries[pos].1 = val;
                return Ok(());
            }
            let pos = self.entries.len();
            idx.insert(key.clone(), pos);
            self.entries.push((key, val));
            return Ok(());
        }
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(k, _)| k.as_ref() == key.as_ref())
        {
            if strict {
                bail!("duplicate dictionary key '{key}' in project.pbxproj");
            }
            self.entries[pos].1 = val;
            return Ok(());
        }
        self.entries.push((key, val));
        if self.entries.len() > SMALL_DICT_LINEAR_THRESHOLD {
            let mut idx = HashMap::with_capacity(self.entries.len() * 2);
            for (i, (k, _)) in self.entries.iter().enumerate() {
                idx.insert(k.clone(), i);
            }
            self.index = Some(idx);
        }
        Ok(())
    }

    pub fn into_owned_btree(self) -> BTreeMap<String, PbxValue> {
        let mut out = BTreeMap::new();
        for (k, v) in self.entries {
            out.insert(k.into_owned(), v.into_owned());
        }
        out
    }

    pub fn from_owned_btree(map: BTreeMap<String, PbxValue>) -> PbxDictRef<'static> {
        let len = map.len();
        let mut entries = Vec::with_capacity(len);
        let mut index = (len > SMALL_DICT_LINEAR_THRESHOLD).then(|| HashMap::with_capacity(len));
        for (k, v) in map {
            let pos = entries.len();
            let kc: Cow<'static, str> = Cow::Owned(k);
            if let Some(ref mut idx) = index {
                idx.insert(kc.clone(), pos);
            }
            entries.push((kc, PbxValueRef::from_owned(v)));
        }
        PbxDictRef { entries, index }
    }
}

impl PartialEq for PbxDictRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len()
            && self
                .entries
                .iter()
                .all(|(k, v)| other.get(k.as_ref()) == Some(v))
    }
}

impl Eq for PbxDictRef<'_> {}

impl<'a, 'b> IntoIterator for &'b PbxDictRef<'a> {
    type Item = (&'b str, &'b PbxValueRef<'a>);
    type IntoIter = std::iter::Map<
        std::slice::Iter<'b, (Cow<'a, str>, PbxValueRef<'a>)>,
        fn(&'b (Cow<'a, str>, PbxValueRef<'a>)) -> (&'b str, &'b PbxValueRef<'a>),
    >;

    fn into_iter(self) -> Self::IntoIter {
        fn map_entry<'a, 'b>(
            pair: &'b (Cow<'a, str>, PbxValueRef<'a>),
        ) -> (&'b str, &'b PbxValueRef<'a>) {
            (pair.0.as_ref(), &pair.1)
        }
        self.entries.iter().map(map_entry)
    }
}

/// Zero-copy borrowed OpenStep `.pbxproj` AST node referencing slices of the source text via
/// [`Cow::Borrowed`] for all unquoted tokens and escape-free quoted strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbxValueRef<'a> {
    String(Cow<'a, str>),
    Array(Vec<PbxValueRef<'a>>),
    Dict(PbxDictRef<'a>),
    Data(Vec<u8>),
}

impl<'a> PbxValueRef<'a> {
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_ref()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_cow(&self) -> Option<&Cow<'a, str>> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    #[inline]
    pub fn as_array(&self) -> Option<&[PbxValueRef<'a>]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_dict(&self) -> Option<&PbxDictRef<'a>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    #[inline]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.as_dict()?.get(key)?.as_str()
    }

    #[inline]
    pub fn get_array(&self, key: &str) -> Option<&[PbxValueRef<'a>]> {
        self.as_dict()?.get(key)?.as_array()
    }

    pub fn into_owned(self) -> PbxValue {
        match self {
            Self::String(s) => PbxValue::String(s.into_owned()),
            Self::Array(items) => {
                PbxValue::Array(items.into_iter().map(Self::into_owned).collect())
            }
            Self::Dict(d) => PbxValue::Dict(d.into_owned_btree()),
            Self::Data(b) => PbxValue::Data(b),
        }
    }

    pub fn from_owned(val: PbxValue) -> PbxValueRef<'static> {
        match val {
            PbxValue::String(s) => PbxValueRef::String(Cow::Owned(s)),
            PbxValue::Array(items) => {
                PbxValueRef::Array(items.into_iter().map(Self::from_owned).collect())
            }
            PbxValue::Dict(d) => PbxValueRef::Dict(PbxDictRef::from_owned_btree(d)),
            PbxValue::Data(b) => PbxValueRef::Data(b),
        }
    }
}

/// Strictly parse an OpenStep-format `project.pbxproj` document into a zero-copy [`PbxValueRef`] AST.
///
/// Borrows unquoted identifiers and escape-free quoted strings directly from `raw`. Fails closed
/// on syntax errors, unterminated containers/strings/comments, trailing tokens, duplicate
/// dictionary keys, non-dictionary roots, container nesting deeper than 64 levels, or AST node
/// counts exceeding 2,000,000.
pub fn parse_openstep_pbxproj_ref(raw: &str) -> Result<PbxValueRef<'_>> {
    OpenStepParser::new_strict(raw).parse_root_ref()
}

/// Strictly parse an OpenStep-format `project.pbxproj` document into an owned [`PbxValue`] AST.
///
/// Fails closed on syntax errors, unterminated containers/strings/comments, trailing tokens,
/// duplicate dictionary keys, non-dictionary roots, container nesting deeper than 64 levels,
/// or AST node counts exceeding 2,000,000.
pub fn parse_openstep_pbxproj(raw: &str) -> Result<PbxValue> {
    parse_openstep_pbxproj_ref(raw).map(PbxValueRef::into_owned)
}

pub struct OpenStepParser<'a> {
    text: &'a str,
    src: &'a [u8],
    pos: usize,
    depth: usize,
    nodes: usize,
    strict: bool,
}

impl<'a> OpenStepParser<'a> {
    pub fn new(text: &'a str) -> Self {
        Self::with_strict(text, false)
    }

    fn new_strict(text: &'a str) -> Self {
        Self::with_strict(text, true)
    }

    fn with_strict(text: &'a str, strict: bool) -> Self {
        let bytes = text.as_bytes();
        // Strip UTF-8 BOM if present
        let pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            3
        } else {
            0
        };
        Self {
            text,
            src: bytes,
            pos,
            depth: 0,
            nodes: 0,
            strict,
        }
    }

    fn charge_node(&mut self) -> Result<()> {
        self.nodes += 1;
        if self.nodes > MAX_PBX_NODES {
            bail!("project.pbxproj AST node count exceeded safety limit ({MAX_PBX_NODES})");
        }
        Ok(())
    }

    pub fn parse_root(&mut self) -> Result<PbxValue> {
        self.parse_root_ref().map(PbxValueRef::into_owned)
    }

    pub fn parse_root_ref(&mut self) -> Result<PbxValueRef<'a>> {
        self.skip_ws_and_comments()?;
        let val = self.parse_value_ref()?;
        self.skip_ws_and_comments()?;
        if self.pos < self.src.len() {
            bail!(
                "unexpected trailing content at offset {} in project.pbxproj",
                self.pos
            );
        }
        if self.strict && !matches!(val, PbxValueRef::Dict(_)) {
            bail!("project.pbxproj root value must be a dictionary");
        }
        Ok(val)
    }

    fn skip_ws_and_comments(&mut self) -> Result<()> {
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if is_openstep_whitespace(b) {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.src.len() {
                let next = self.src[self.pos + 1];
                if next == b'/' {
                    self.pos += 2;
                    while self.pos < self.src.len()
                        && self.src[self.pos] != b'\n'
                        && self.src[self.pos] != b'\r'
                    {
                        self.pos += 1;
                    }
                    continue;
                }
                if next == b'*' {
                    self.pos += 2;
                    let mut closed = false;
                    while self.pos + 1 < self.src.len() {
                        if self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/' {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        bail!("unterminated /* block comment in project.pbxproj");
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn parse_value_ref(&mut self) -> Result<PbxValueRef<'a>> {
        self.charge_node()?;
        self.skip_ws_and_comments()?;
        if self.pos >= self.src.len() {
            bail!("unexpected EOF in project.pbxproj");
        }
        match self.src[self.pos] {
            b'{' => self.parse_dict_ref(),
            b'(' => self.parse_array_ref(),
            b'"' | b'\'' => Ok(PbxValueRef::String(self.parse_quoted_string_cow()?)),
            b'<' => self.parse_data_ref(),
            _ => Ok(PbxValueRef::String(self.parse_unquoted_string_cow()?)),
        }
    }

    fn parse_dict_ref(&mut self) -> Result<PbxValueRef<'a>> {
        if self.depth >= MAX_PBX_NESTING_DEPTH {
            bail!("excessive dictionary nesting (> {MAX_PBX_NESTING_DEPTH}) in project.pbxproj");
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let mut map = PbxDictRef::new();
        let res = loop {
            if let Err(e) = self.skip_ws_and_comments() {
                break Err(e);
            }
            if self.pos >= self.src.len() {
                break Err(anyhow::anyhow!(
                    "unterminated dictionary '{{' in project.pbxproj"
                ));
            }
            if self.src[self.pos] == b'}' {
                self.pos += 1;
                break Ok(PbxValueRef::Dict(map));
            }
            let key = match self.src[self.pos] {
                b'"' | b'\'' => match self.parse_quoted_string_cow() {
                    Ok(k) => k,
                    Err(e) => break Err(e),
                },
                _ => match self.parse_unquoted_string_cow() {
                    Ok(k) => k,
                    Err(e) => break Err(e),
                },
            };
            if let Err(e) = self.skip_ws_and_comments() {
                break Err(e);
            }
            if self.pos >= self.src.len() || self.src[self.pos] != b'=' {
                break Err(anyhow::anyhow!(
                    "expected '=' after dictionary key '{key}' at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = match self.parse_value_ref() {
                Ok(v) => v,
                Err(e) => break Err(e),
            };
            if let Err(e) = self.skip_ws_and_comments() {
                break Err(e);
            }
            if self.pos < self.src.len() && self.src[self.pos] == b';' {
                self.pos += 1;
            } else {
                break Err(anyhow::anyhow!(
                    "expected ';' after value for key '{key}' at offset {} in project.pbxproj",
                    self.pos
                ));
            }
            if let Err(e) = map.insert_checked(key, val, self.strict) {
                break Err(e);
            }
        };
        self.depth -= 1;
        res
    }

    fn parse_array_ref(&mut self) -> Result<PbxValueRef<'a>> {
        if self.depth >= MAX_PBX_NESTING_DEPTH {
            bail!("excessive array nesting (> {MAX_PBX_NESTING_DEPTH}) in project.pbxproj");
        }
        self.depth += 1;
        self.pos += 1; // '('
        let mut items = Vec::new();
        let res = loop {
            if let Err(e) = self.skip_ws_and_comments() {
                break Err(e);
            }
            if self.pos >= self.src.len() {
                break Err(anyhow::anyhow!("unterminated array '(' in project.pbxproj"));
            }
            if self.src[self.pos] == b')' {
                self.pos += 1;
                break Ok(PbxValueRef::Array(items));
            }
            let val = match self.parse_value_ref() {
                Ok(v) => v,
                Err(e) => break Err(e),
            };
            items.push(val);
            if let Err(e) = self.skip_ws_and_comments() {
                break Err(e);
            }
            if self.pos < self.src.len() && self.src[self.pos] == b',' {
                self.pos += 1;
            } else if self.pos >= self.src.len() || self.src[self.pos] != b')' {
                break Err(anyhow::anyhow!(
                    "expected ',' or ')' in array at offset {} in project.pbxproj",
                    self.pos
                ));
            }
        };
        self.depth -= 1;
        res
    }

    fn parse_data_ref(&mut self) -> Result<PbxValueRef<'a>> {
        self.pos += 1; // '<'
        let mut bytes = Vec::new();
        let mut pending_high: Option<u8> = None;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'>' {
                if pending_high.is_some() {
                    bail!("odd number of hex digits in '<...>' data literal in project.pbxproj");
                }
                return Ok(PbxValueRef::Data(bytes));
            }
            if is_openstep_whitespace(b) {
                if pending_high.is_some() {
                    bail!(
                        "whitespace inside hex byte pair in '<...>' data literal at offset {} in project.pbxproj",
                        self.pos - 1
                    );
                }
                continue;
            }
            if let Some(nib) = hex_nibble(b) {
                match pending_high.take() {
                    Some(hi) => bytes.push((hi << 4) | nib),
                    None => pending_high = Some(nib),
                }
            } else {
                bail!(
                    "invalid character '{}' (0x{:02x}) in '<...>' data literal at offset {} in project.pbxproj",
                    b as char,
                    b,
                    self.pos - 1
                );
            }
        }
        bail!("unterminated '<...>' data literal in project.pbxproj")
    }

    fn parse_quoted_string_cow(&mut self) -> Result<Cow<'a, str>> {
        let quote = self.src[self.pos];
        self.pos += 1;
        let first_start = self.pos;
        while self.pos < self.src.len()
            && self.src[self.pos] != quote
            && self.src[self.pos] != b'\\'
        {
            self.pos += 1;
        }
        if self.pos < self.src.len() && self.src[self.pos] == quote {
            // Fast zero-copy path: escape-free quoted string borrows directly from `self.text`.
            let slice = &self.text[first_start..self.pos];
            self.pos += 1;
            return Ok(Cow::Borrowed(slice));
        }
        if self.pos >= self.src.len() {
            bail!("unterminated quoted string in project.pbxproj");
        }
        // Slow path: at least one backslash escape is present; allocate owned buffer seeded with
        // the unescaped prefix scanned above.
        let mut out = String::with_capacity((self.pos - first_start) + 16);
        if self.pos > first_start {
            out.push_str(&self.text[first_start..self.pos]);
        }
        loop {
            if self.pos >= self.src.len() {
                break;
            }
            if self.src[self.pos] == quote {
                self.pos += 1;
                return Ok(Cow::Owned(out));
            }
            if self.src[self.pos] != b'\\' {
                let run_start = self.pos;
                while self.pos < self.src.len()
                    && self.src[self.pos] != quote
                    && self.src[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                if self.pos > run_start {
                    out.push_str(&self.text[run_start..self.pos]);
                }
                continue;
            }

            self.pos += 1; // consume '\'
            if self.pos >= self.src.len() {
                bail!("dangling backslash escape at EOF in project.pbxproj");
            }
            match self.src[self.pos] {
                b'a' => {
                    self.pos += 1;
                    out.push('\x07');
                }
                b'b' => {
                    self.pos += 1;
                    out.push('\x08');
                }
                b'f' => {
                    self.pos += 1;
                    out.push('\x0C');
                }
                b'n' => {
                    self.pos += 1;
                    out.push('\n');
                }
                b'r' => {
                    self.pos += 1;
                    out.push('\r');
                }
                b't' => {
                    self.pos += 1;
                    out.push('\t');
                }
                b'v' => {
                    self.pos += 1;
                    out.push('\x0B');
                }
                b'\\' => {
                    self.pos += 1;
                    out.push('\\');
                }
                b'"' => {
                    self.pos += 1;
                    out.push('"');
                }
                b'\'' => {
                    self.pos += 1;
                    out.push('\'');
                }
                // OpenStep / CoreFoundation recognizes uppercase `\U` only (0..=4 hex digits);
                // lowercase `\u` is treated as a literal `u`.
                b'U' => {
                    self.pos += 1;
                    let code = self.read_hex_u16_up_to_4();
                    if (0xD800..=0xDBFF).contains(&code) {
                        let saved = self.pos;
                        if self.pos + 2 <= self.src.len()
                            && self.src[self.pos] == b'\\'
                            && self.src[self.pos + 1] == b'U'
                        {
                            self.pos += 2;
                            let low = self.read_hex_u16_up_to_4();
                            if (0xDC00..=0xDFFF).contains(&low)
                                && let Some(Ok(c)) = char::decode_utf16([code, low]).next()
                            {
                                out.push(c);
                                continue;
                            }
                            self.pos = saved;
                        }
                        bail!(
                            "unpaired UTF-16 high surrogate \\U{code:04X} at offset {} in project.pbxproj",
                            self.pos
                        );
                    }
                    if (0xDC00..=0xDFFF).contains(&code) {
                        bail!(
                            "unpaired UTF-16 low surrogate \\U{code:04X} at offset {} in project.pbxproj",
                            self.pos
                        );
                    }
                    if let Some(c) = char::from_u32(code as u32) {
                        out.push(c);
                    }
                }
                d if (b'0'..=b'7').contains(&d) => {
                    let mut oct = (d - b'0') as u32;
                    self.pos += 1;
                    for _ in 0..2 {
                        if self.pos < self.src.len() && (b'0'..=b'7').contains(&self.src[self.pos])
                        {
                            oct = oct * 8 + (self.src[self.pos] - b'0') as u32;
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    out.push(decode_nextstep_octal((oct & 0xFF) as u8));
                }
                _ => {
                    let ch = self.text[self.pos..].chars().next().unwrap();
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        bail!("unterminated quoted string in project.pbxproj")
    }

    fn read_hex_u16_up_to_4(&mut self) -> u16 {
        let mut val: u16 = 0;
        for _ in 0..4 {
            if self.pos >= self.src.len() {
                break;
            }
            let Some(nib) = hex_nibble(self.src[self.pos]) else {
                break;
            };
            val = (val << 4) | (nib as u16);
            self.pos += 1;
        }
        val
    }

    fn parse_unquoted_string_cow(&mut self) -> Result<Cow<'a, str>> {
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            // Exact Apple CoreFoundation / SWBUtil unquoted character set:
            // ASCII alphanumeric plus `_`, `$`, `.`, `/`, `:`, `-`.
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.' | b'/' | b':' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            bail!(
                "unexpected character '{}' (0x{:02x}) at offset {} in project.pbxproj",
                self.src[self.pos] as char,
                self.src[self.pos],
                self.pos
            );
        }
        // Every scanned byte is ASCII, so `start..self.pos` is guaranteed valid UTF-8 on `self.text`.
        Ok(Cow::Borrowed(&self.text[start..self.pos]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openstep_decodes_all_standard_c_escapes_and_utf8_backslash() {
        let src = "{ esc = \"\\\"\\'\\\\\\a\\b\\f\\n\\r\\t\\v\"; uni = \"\\é\\中\"; unk = \"\\x\\u0041\"; }";
        let root = parse_openstep_pbxproj(src).unwrap();
        assert_eq!(root.get_str("esc"), Some("\"'\\\x07\x08\x0C\n\r\t\x0B"));
        assert_eq!(root.get_str("uni"), Some("é中"));
        assert_eq!(root.get_str("unk"), Some("xu0041"));
    }

    #[test]
    fn openstep_decodes_octal_nextstep_table_and_wraparound() {
        let src = r#"{ a = "\0\7\77\101\12\18\200\240\303\251\377\400\501"; }"#;
        let root = parse_openstep_pbxproj(src).unwrap();
        assert_eq!(
            root.get_str("a"),
            Some("\0\x07?A\n\x018\u{00A0}\u{00A9}\u{02C6}\u{2019}\0\0A")
        );
    }

    #[test]
    fn openstep_decodes_unicode_escapes_short_long_and_surrogates() {
        let src = r#"{
            empty = "\U";
            one = "\U4";
            two = "\U41";
            four = "\U00E9";
            five = "\U00414";
            emoji = "\UD83D\UDE00";
        }"#;
        let root = parse_openstep_pbxproj(src).unwrap();
        assert_eq!(root.get_str("empty"), Some("\0"));
        assert_eq!(root.get_str("one"), Some("\x04"));
        assert_eq!(root.get_str("two"), Some("A"));
        assert_eq!(root.get_str("four"), Some("é"));
        assert_eq!(root.get_str("five"), Some("A4"));
        assert_eq!(root.get_str("emoji"), Some("😀"));

        assert!(parse_openstep_pbxproj(r#"{ bad = "\UD83D"; }"#).is_err());
        assert!(parse_openstep_pbxproj(r#"{ bad = "\UDE00"; }"#).is_err());
        assert!(parse_openstep_pbxproj(r#"{ bad = "\UD83D\U0041"; }"#).is_err());
    }

    #[test]
    fn openstep_data_literals_handle_whitespace_empty_and_reject_malformed() {
        let ok =
            parse_openstep_pbxproj("{ empty = <>; ws = <  \n\t >; hex = <  de ad\n\tBE EF >; }")
                .unwrap();
        assert_eq!(
            ok.as_dict().unwrap().get("empty"),
            Some(&PbxValue::Data(vec![]))
        );
        assert_eq!(
            ok.as_dict().unwrap().get("ws"),
            Some(&PbxValue::Data(vec![]))
        );
        assert_eq!(
            ok.as_dict().unwrap().get("hex"),
            Some(&PbxValue::Data(vec![0xDE, 0xAD, 0xBE, 0xEF]))
        );

        assert!(parse_openstep_pbxproj("{ bad = <a>; }").is_err());
        assert!(parse_openstep_pbxproj("{ bad = <abc>; }").is_err());
        assert!(parse_openstep_pbxproj("{ bad = <d e>; }").is_err());
        assert!(parse_openstep_pbxproj("{ bad = <zz>; }").is_err());
        assert!(parse_openstep_pbxproj("{ bad = <de /* c */ ad>; }").is_err());
        assert!(parse_openstep_pbxproj("{ bad = <dead; }").is_err());
    }

    #[test]
    fn openstep_comments_quotes_unquoted_tokens_bom_crlf_and_duplicates() {
        let src = "\u{FEFF}// !$*UTF8*$!\r\n{\r\n\t/* before key */ _a$b.c/d:e-f /* after key */ = // line comment\r\n\t\"http://example.com /* not a comment */\";\r\n\t\"\" = 'single // not /* comment */';\r\n\tarr = (1, 2,);\r\n\t// cr-only comment\r\tnext = ok;\r\n}\r\n";
        let root = parse_openstep_pbxproj(src).unwrap();
        assert_eq!(
            root.get_str("_a$b.c/d:e-f"),
            Some("http://example.com /* not a comment */")
        );
        assert_eq!(root.get_str(""), Some("single // not /* comment */"));
        assert_eq!(root.get_str("next"), Some("ok"));
        assert_eq!(root.get_array("arr").unwrap().len(), 2);

        // Unquoted `+` is rejected (matching Apple plutil / SWBUtil).
        assert!(parse_openstep_pbxproj("{ a = foo+bar; }").is_err());
        assert!(OpenStepParser::new("{ a = foo+bar; }")
            .parse_root()
            .is_err());

        // Duplicate keys: strict mode rejects (anti-smuggling), lenient mode is last-write-wins (matching plutil).
        assert!(parse_openstep_pbxproj("{ a = 1; a = 2; }").is_err());
        let dup = OpenStepParser::new("{ a = 1; a = 2; }")
            .parse_root()
            .unwrap();
        assert_eq!(dup.get_str("a"), Some("2"));

        // Missing semicolon, double comma, trailing garbage, nesting depth > 64 all fail closed.
        assert!(parse_openstep_pbxproj("{ a = 1 }").is_err());
        assert!(OpenStepParser::new("{ a = 1 }").parse_root().is_err());
        assert!(parse_openstep_pbxproj("{ a = (1,,2); }").is_err());
        assert!(OpenStepParser::new("{ a = 1; } trailing")
            .parse_root()
            .is_err());
        assert!(parse_openstep_pbxproj("/* unterminated").is_err());

        let deep = format!("{}a{}", "{ k = ".repeat(66), "; }".repeat(66));
        assert!(parse_openstep_pbxproj(&deep).is_err());
    }

    #[test]
    fn openstep_ref_borrows_unescaped_tokens_and_handles_large_dict_promotion() {
        let mut entries = String::from("{\n");
        entries.push_str("\tunquoted = Hello_World-1.2/3:4;\n");
        entries.push_str("\t\"quoted_plain\" = \"No escapes here $(SRCROOT)\";\n");
        entries.push_str("\t\"quoted_esc\" = \"line1\\nline2\\U00E9\";\n");
        for i in 0..32usize {
            entries.push_str(&format!("\tk{i:02} = \"val_{i:02}\";\n"));
        }
        entries.push_str("}\n");

        let root_ref = parse_openstep_pbxproj_ref(&entries).unwrap();
        let dict = root_ref.as_dict().unwrap();
        assert_eq!(dict.len(), 35);
        assert!(
            matches!(
                dict.get("unquoted").and_then(PbxValueRef::as_cow),
                Some(Cow::Borrowed("Hello_World-1.2/3:4"))
            ),
            "unquoted identifier must borrow directly from source buffer"
        );
        assert!(
            matches!(
                dict.get("quoted_plain").and_then(PbxValueRef::as_cow),
                Some(Cow::Borrowed("No escapes here $(SRCROOT)"))
            ),
            "escape-free quoted string must borrow directly from source buffer"
        );
        assert!(
            matches!(
                dict.get("quoted_esc").and_then(PbxValueRef::as_cow),
                Some(Cow::Owned(s)) if s == "line1\nline2é"
            ),
            "escaped quoted string must decode into owned String"
        );
        for i in 0..32usize {
            let k = format!("k{i:02}");
            let expected = format!("val_{i:02}");
            assert!(matches!(
                dict.get(&k).and_then(PbxValueRef::as_cow),
                Some(Cow::Borrowed(s)) if *s == expected
            ));
        }

        // Exact bit-for-bit parity with legacy owned PbxValue API and sorted iteration.
        let owned_from_ref = root_ref.clone().into_owned();
        let owned_direct = parse_openstep_pbxproj(&entries).unwrap();
        assert_eq!(owned_from_ref, owned_direct);
        let sorted_keys: Vec<&str> = dict.iter_sorted().into_iter().map(|(k, _)| k).collect();
        let mut expected_keys = sorted_keys.clone();
        expected_keys.sort();
        assert_eq!(sorted_keys, expected_keys);

        // Duplicate keys after HashMap index promotion (> 16 entries): strict fails, lenient overwrites.
        let mut dup_large = String::from("{ ");
        for i in 0..20usize {
            dup_large.push_str(&format!("k{i:02} = v{i:02}; "));
        }
        dup_large.push_str("k05 = updated; }");
        assert!(parse_openstep_pbxproj_ref(&dup_large).is_err());
        let lenient = OpenStepParser::new(&dup_large).parse_root_ref().unwrap();
        assert_eq!(lenient.get_str("k05"), Some("updated"));
        assert_eq!(lenient.as_dict().unwrap().len(), 20);
    }

    #[test]
    fn openstep_ref_large_pbxproj_roundtrip_and_pbx_project_resolution() {
        let mut doc = String::with_capacity(256 * 1024);
        doc.push_str("// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {};\n\tobjectVersion = 56;\n\tobjects = {\n");
        let mut bf_ids = Vec::with_capacity(400);
        let mut fref_ids = Vec::with_capacity(400);
        for i in 0..400usize {
            let bfid = format!("BF{i:022X}");
            let frid = format!("FR{i:022X}");
            doc.push_str(&format!(
                "\t\t{bfid} = {{isa = PBXBuildFile; fileRef = {frid}; }};\n"
            ));
            doc.push_str(&format!(
                "\t\t{frid} = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"File{i:04}.swift\"; sourceTree = \"<group>\"; }};\n"
            ));
            bf_ids.push(bfid);
            fref_ids.push(frid);
        }
        doc.push_str("\t\tSRC000000000000000000001 = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (\n");
        for bfid in &bf_ids {
            doc.push_str(&format!("\t\t\t{bfid},\n"));
        }
        doc.push_str("\t\t); runOnlyForDeploymentPostprocessing = 0; };\n");
        doc.push_str("\t\tGRP000000000000000000001 = {isa = PBXGroup; children = (\n");
        for frid in &fref_ids {
            doc.push_str(&format!("\t\t\t{frid},\n"));
        }
        doc.push_str("\t\t); path = Sources; sourceTree = \"<group>\"; };\n");
        doc.push_str("\t\tMAIN00000000000000000001 = {isa = PBXGroup; children = (GRP000000000000000000001,); sourceTree = \"<group>\"; };\n");
        doc.push_str("\t\tCFG000000000000000000001 = {isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = com.example.big; PRODUCT_NAME = BigApp; SWIFT_VERSION = 6.0; }; name = Debug; };\n");
        doc.push_str("\t\tCL0000000000000000000001 = {isa = XCConfigurationList; buildConfigurations = (CFG000000000000000000001,); defaultConfigurationName = Debug; };\n");
        doc.push_str("\t\tTGT000000000000000000001 = {isa = PBXNativeTarget; buildConfigurationList = CL0000000000000000000001; buildPhases = (SRC000000000000000000001,); buildRules = (); dependencies = (); name = BigApp; productName = BigApp; productType = \"com.apple.product-type.application\"; };\n");
        doc.push_str("\t\tROOT00000000000000000001 = {isa = PBXProject; buildConfigurationList = CL0000000000000000000001; mainGroup = MAIN00000000000000000001; targets = (TGT000000000000000000001,); };\n");
        doc.push_str("\t};\n\trootObject = ROOT00000000000000000001;\n}\n");

        let root_ref = parse_openstep_pbxproj_ref(&doc).unwrap();
        let root_owned = parse_openstep_pbxproj(&doc).unwrap();
        assert_eq!(root_ref.into_owned(), root_owned);

        let td = tempfile::tempdir().unwrap();
        let pbx_path = td.path().join("BigApp.xcodeproj/project.pbxproj");
        let proj = crate::pbxproj_build::PbxProject::parse_str(&doc, td.path(), &pbx_path, "Debug")
            .unwrap();
        assert_eq!(proj.targets.len(), 1);
        assert_eq!(proj.targets[0].sources.len(), 400);
        assert_eq!(proj.targets[0].bundle_id, "com.example.big");
    }
}
