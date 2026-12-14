//! `.xcactivitylog` section-to-span conversion, target/scheme/file extraction, and span
//! classification.

use super::analyze::{
    batch_compile_files, extract_typecheck_duration_ms, finalize_build_trace_report,
    merged_interval_union_ms, normalize_source_path, parse_slow_typecheck_warnings,
};
use super::model::{
    normalize_build_result, now_unix_secs, round_ms, BuildTraceReport, BuildTraceSpan,
    SlowTypecheckEntry, MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES,
};
use super::slf0::{
    decode_slf0_root_section, read_xcactivitylog_file_bytes, DecodedSlf0Root, RawActivityMessage,
    RawActivitySection,
};
use anyhow::{Context, Result};
use std::path::Path;

/// Seconds between Unix epoch (1970-01-01) and Apple CFAbsoluteTime epoch (2001-01-01).
const CF_ABSOLUTE_TIME_EPOCH_OFFSET_SECS: f64 = 978_307_200.0;

/// A task section whose child sections cover less than this share of its own time is reported as
/// one span instead of its children.
const TASK_CHILD_COVERAGE: f64 = 0.9;

/// Decompress (if gzipped) and parse an Apple `.xcactivitylog` byte slice using the default
/// 64 MiB decompressed safety cap.
pub fn parse_xcactivitylog_bytes(bytes: &[u8]) -> Result<BuildTraceReport> {
    parse_xcactivitylog_bytes_with_limit(bytes, MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES)
}

/// Decompress (if gzipped) and parse an Apple `.xcactivitylog` byte slice with a caller-specified
/// decompressed byte cap (useful for hermetic gzip-bomb tests).
pub fn parse_xcactivitylog_bytes_with_limit(
    bytes: &[u8],
    max_decompressed_bytes: usize,
) -> Result<BuildTraceReport> {
    let DecodedSlf0Root {
        root,
        result,
        warnings,
        extra_typechecks,
    } = decode_slf0_root_section(bytes, max_decompressed_bytes)?;

    let mut min_start = f64::INFINITY;
    collect_min_start(&root, &mut min_start);
    if !min_start.is_finite() {
        min_start = if root.time_started.is_finite() && root.time_started > 0.0 {
            root.time_started
        } else {
            0.0
        };
    }

    let recorded_at_unix = if min_start > 1_000_000.0 {
        (min_start + CF_ABSOLUTE_TIME_EPOCH_OFFSET_SECS) as u64
    } else {
        now_unix_secs()
    };

    let scheme = infer_scheme_from_root_title(&root.title);
    let root_wall_ms = if root.time_stopped >= root.time_started && root.time_started > 0.0 {
        Some((root.time_stopped - root.time_started) * 1000.0)
    } else {
        None
    };

    let mut spans = Vec::new();
    let mut slow_typechecks = extra_typechecks;
    let mut next_span_seq = 1usize;

    collect_spans_and_typechecks(
        &root,
        true,
        None,
        min_start,
        &mut next_span_seq,
        &mut spans,
        &mut slow_typechecks,
    );

    let mut report = finalize_build_trace_report(
        "xcactivitylog",
        recorded_at_unix,
        None,
        scheme,
        root_wall_ms,
        spans,
        slow_typechecks,
        warnings,
    );
    report.build_result = normalize_build_result(result.as_deref());
    Ok(report)
}

/// Read and parse an `.xcactivitylog` file from disk safely (refusing symlinks and enforcing
/// size limits).
pub fn parse_xcactivitylog_file(path: &Path) -> Result<BuildTraceReport> {
    let buf = read_xcactivitylog_file_bytes(path)?;
    parse_xcactivitylog_bytes(&buf)
        .with_context(|| format!("parsing xcactivitylog {}", path.display()))
}

fn collect_min_start(sec: &RawActivitySection, min_start: &mut f64) {
    if sec.time_started.is_finite() && sec.time_started > 0.0 && sec.time_started < *min_start {
        *min_start = sec.time_started;
    }
    for child in &sec.sub_sections {
        collect_min_start(child, min_start);
    }
}

pub(super) fn infer_scheme_from_root_title(title: &str) -> Option<String> {
    let t = title.trim();
    if let Some(idx) = t.find(" with scheme ") {
        let rest = &t[idx + " with scheme ".len()..];
        let name = rest
            .split(" and configuration ")
            .next()
            .unwrap_or(rest)
            .trim()
            .trim_matches('\'')
            .trim_matches('"');
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    for prefix in [
        "Build ",
        "Archive ",
        "Test ",
        "Analyze ",
        "Clean ",
        "Building ",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            let clean = rest.trim().trim_matches('\'').trim_matches('"');
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

pub(super) fn extract_target_name(section: &RawActivitySection) -> Option<String> {
    for source in [&section.signature, &section.title] {
        if let Some(idx) = source.find("(in target '") {
            let after = &source[idx + "(in target '".len()..];
            if let Some(end) = after.find('\'') {
                let t = after[..end].trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    let trimmed_title = section.title.trim();
    for prefix in ["Build target ", "Prepare target "] {
        if let Some(rest) = trimmed_title.strip_prefix(prefix) {
            let name = rest
                .split(" of project ")
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches('\'')
                .trim_matches('"');
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn is_target_wrapper_section(section: &RawActivitySection) -> bool {
    let dom = section.domain_type.to_ascii_lowercase();
    dom.contains(".target.")
        || dom.ends_with(".target")
        || section.title.trim().starts_with("Build target ")
}

fn classify_span_category(
    domain_type: &str,
    title: &str,
    signature: &str,
    command_detail: Option<&str>,
    file: Option<&str>,
) -> &'static str {
    let combined = format!(
        "{domain_type} {title} {signature} {}",
        command_detail.unwrap_or("")
    );
    let low = combined.to_ascii_lowercase();

    if low.contains("scandependencies")
        || low.contains("compileswiftmodule")
        || low.contains("compileclangmodule")
        || low.contains("explicit-module")
        || low.contains("explicitmodule")
        || low.contains("swiftemitmodule")
        || low.contains("emitswiftmodule")
    {
        return "explicit-modules";
    }
    if low.contains("compileswift")
        || low.contains("swiftcompile")
        || low.contains("compile swift")
        || low.contains("mergeswiftmodule")
        || low.contains("swift-frontend")
        || file.is_some_and(|f| f.ends_with(".swift"))
    {
        return "compile-swift";
    }
    if low.contains("compilec ")
        || low.contains("compileobjc")
        || low.contains("processpch")
        || file.is_some_and(|f| {
            f.ends_with(".c")
                || f.ends_with(".m")
                || f.ends_with(".mm")
                || f.ends_with(".cpp")
                || f.ends_with(".cc")
                || f.ends_with(".cxx")
        })
    {
        return "compile-c";
    }
    if low.contains("phasescriptexecution")
        || low.contains("run custom shell script")
        || low.contains("shellscript")
    {
        return "script";
    }
    if low.contains("codesign") || low.contains("processproductpackaging") {
        return "codesign";
    }
    if low.contains("compileassetcatalog")
        || low.contains("actool")
        || low.contains("compilestoryboard")
        || low.contains("compilexib")
        || low.contains("ibtool")
        || low.contains("cpresource")
        || low.contains("copypngfile")
        || low.contains("copystringsfile")
        || low.contains("compilemetalfile")
        || low.contains("processinfoplistfile")
        || low.contains("momc")
    {
        return "resource";
    }
    if signature.starts_with("Ld ")
        || title.starts_with("Link ")
        || low.contains("libtool ")
        || low.contains("createuniversalbinary")
        || low.contains("generatedsymfile")
    {
        return "link";
    }
    if dom_is_target(&low) || title.trim().starts_with("Build target ") {
        return "target";
    }
    "other"
}

fn dom_is_target(lower_combined: &str) -> bool {
    lower_combined.contains("domaintype.target.")
        || lower_combined.contains("buildlogsection.target")
}

pub(super) fn extract_span_file(
    title: &str,
    signature: &str,
    command_detail: Option<&str>,
) -> Option<String> {
    const EXTS: [&str; 12] = [
        ".swift",
        ".mm",
        ".cpp",
        ".cc",
        ".cxx",
        ".m",
        ".c",
        ".xcassets",
        ".storyboard",
        ".xib",
        ".metal",
        ".xcdatamodeld",
    ];
    struct SpanTok {
        start: usize,
        end: usize,
        text: String,
        explicit_group: bool,
    }
    let tokenize_shell_aware = |line: &str| -> Vec<SpanTok> {
        let bytes = line.as_bytes();
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            let mut buf = String::new();
            let mut explicit_group = false;
            let mut quote: Option<u8> = None;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = quote {
                    if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                        i += 1;
                        let ch = line[i..].chars().next().unwrap();
                        buf.push(ch);
                        i += ch.len_utf8();
                        continue;
                    }
                    if b == q {
                        quote = None;
                        i += 1;
                        continue;
                    }
                    let ch = line[i..].chars().next().unwrap();
                    buf.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                if b.is_ascii_whitespace() {
                    break;
                }
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                    explicit_group = true;
                    i += 1;
                    continue;
                }
                if b == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if next == b' '
                        || next == b'\t'
                        || next == b'\\'
                        || next == b'"'
                        || next == b'\''
                    {
                        explicit_group = true;
                        i += 1;
                        let ch = line[i..].chars().next().unwrap();
                        buf.push(ch);
                        i += ch.len_utf8();
                        continue;
                    }
                }
                let ch = line[i..].chars().next().unwrap();
                buf.push(ch);
                i += ch.len_utf8();
            }
            out.push(SpanTok {
                start,
                end: i,
                text: buf,
                explicit_group,
            });
        }
        out
    };

    let find_in = |text: &str| -> Option<String> {
        fn trim_delims(s: &str) -> &str {
            s.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '[' | ']'))
        }
        // `SwiftCompile normal arm64 Compiling\ File.swift /path/File.swift` starts with the
        // task's escaped description; it names the file only when no path follows.
        let mut description: Option<String> = None;
        for line in text.split(['\n', '\r']) {
            let toks = tokenize_shell_aware(line);
            for (idx, st) in toks.iter().enumerate() {
                let tok = trim_delims(&st.text);
                if tok.is_empty() || tok.starts_with('-') {
                    continue;
                }
                if !EXTS.iter().any(|ext| tok.ends_with(ext)) {
                    continue;
                }
                let is_path = tok.contains('/') || tok.starts_with("file://");
                if st.explicit_group && !is_path {
                    description.get_or_insert_with(|| normalize_source_path(tok));
                    continue;
                }
                if st.explicit_group || tok.starts_with('/') || tok.starts_with("file://") {
                    return Some(normalize_source_path(tok));
                }
                // Reconstruct unquoted paths containing spaces (e.g. Xcode activitylog signatures
                // `CompileSwift normal arm64 /Users/me/My App/My File.swift (in target 'App')`)
                // by looking back to the nearest unflagged `/` or `file://` path prefix on this line.
                let mut root_idx = None;
                for j in (0..idx).rev() {
                    let prev_tok = trim_delims(&toks[j].text);
                    if prev_tok.starts_with('-') {
                        break;
                    }
                    if prev_tok.starts_with('/') || prev_tok.starts_with("file://") {
                        let preceded_by_non_src_flag = j > 0
                            && trim_delims(&toks[j - 1].text).starts_with('-')
                            && !matches!(trim_delims(&toks[j - 1].text), "-c" | "-primary-file");
                        if !preceded_by_non_src_flag {
                            root_idx = Some(j);
                        }
                        break;
                    }
                }
                if let Some(ridx) = root_idx {
                    let raw_span = trim_delims(&line[toks[ridx].start..st.end]);
                    if !raw_span.is_empty() {
                        return Some(normalize_source_path(raw_span));
                    }
                }
                return Some(normalize_source_path(tok));
            }
        }
        description
    };

    find_in(signature)
        .or_else(|| command_detail.and_then(find_in))
        .or_else(|| find_in(title))
}

fn collect_messages_typechecks(messages: &[RawActivityMessage], out: &mut Vec<SlowTypecheckEntry>) {
    for msg in messages {
        if let Some(dur_ms) = extract_typecheck_duration_ms(&msg.title)
            && let Some(ref loc) = msg.location
            && let Some(ref url) = loc.document_url
        {
            let file = normalize_source_path(url);
            if !file.is_empty() {
                out.push(SlowTypecheckEntry {
                    file,
                    line: loc.starting_line.unwrap_or(1),
                    column: loc.starting_column,
                    duration_ms: dur_ms,
                    symbol_or_message: msg.title.trim().to_string(),
                });
            }
        }
        if !msg.submessages.is_empty() {
            collect_messages_typechecks(&msg.submessages, out);
        }
    }
}

fn collect_spans_and_typechecks(
    section: &RawActivitySection,
    is_root: bool,
    inherited_target: Option<&str>,
    min_start: f64,
    next_span_seq: &mut usize,
    spans: &mut Vec<BuildTraceSpan>,
    slow_typechecks: &mut Vec<SlowTypecheckEntry>,
) {
    if let Some(ref txt) = section.text {
        slow_typechecks.extend(parse_slow_typecheck_warnings(txt));
    }
    if !section.messages.is_empty() {
        collect_messages_typechecks(&section.messages, slow_typechecks);
    }

    let own_target = extract_target_name(section);
    let current_target = own_target.as_deref().or(inherited_target);

    if !section.sub_sections.is_empty() {
        let is_target_container = is_target_wrapper_section(section);
        // Recurse into child sections first.
        let before_len = spans.len();
        let before_seq = *next_span_seq;
        for child in &section.sub_sections {
            collect_spans_and_typechecks(
                child,
                false,
                current_target,
                min_start,
                next_span_seq,
                spans,
                slow_typechecks,
            );
        }
        if is_root {
            return;
        }
        if is_target_container {
            // Only emit a container span if it produced no child spans (or is an empty cached target).
            if spans.len() == before_len {
                emit_section_span(section, current_target, min_start, next_span_seq, spans);
            }
            return;
        }
        // A task section with sub-steps. Xcode 26/27 log each `SwiftCompile` and
        // `SwiftEmitModule` task as a section that runs for seconds and holds one sub-millisecond
        // `Compile <file>` child. When the children cover little of the task, the task itself is
        // the span; its children's type-check warnings were already collected above.
        let task_ms = (section.time_stopped - section.time_started) * 1000.0;
        let child_refs: Vec<&BuildTraceSpan> = spans[before_len..].iter().collect();
        let covered_ms = merged_interval_union_ms(&child_refs);
        if task_ms.is_finite() && task_ms > 0.0 && covered_ms < task_ms * TASK_CHILD_COVERAGE {
            spans.truncate(before_len);
            *next_span_seq = before_seq;
            emit_section_span(section, current_target, min_start, next_span_seq, spans);
        }
        return;
    }

    // Leaf section (or root with no children): emit a span if it has a meaningful title or timing.
    if !section.title.trim().is_empty() || !section.signature.trim().is_empty() {
        emit_section_span(section, current_target, min_start, next_span_seq, spans);
    }
}

fn emit_section_span(
    section: &RawActivitySection,
    current_target: Option<&str>,
    min_start: f64,
    next_span_seq: &mut usize,
    spans: &mut Vec<BuildTraceSpan>,
) {
    let start_ms = if section.time_started.is_finite() && section.time_started >= min_start {
        round_ms((section.time_started - min_start) * 1000.0)
    } else {
        0.0
    };
    let duration_ms =
        if section.time_started.is_finite() && section.time_stopped >= section.time_started {
            round_ms((section.time_stopped - section.time_started) * 1000.0)
        } else {
            0.0
        };

    let file = extract_span_file(
        &section.title,
        &section.signature,
        section.command_detail.as_deref(),
    );
    let category = classify_span_category(
        &section.domain_type,
        &section.title,
        &section.signature,
        section.command_detail.as_deref(),
        file.as_deref(),
    );
    // A task over several files names only the first one in its signature; crediting the whole
    // task to that file is wrong, so batch tasks carry no file (see `span_source_key`).
    let file = file.filter(|_| batch_compile_files(&section.title).is_none());
    let name = if !section.title.trim().is_empty() {
        section.title.trim().to_string()
    } else {
        section.signature.trim().to_string()
    };
    let target = current_target
        .filter(|t| !t.trim().is_empty())
        .unwrap_or("build")
        .to_string();

    let id = format!("span-{:04}", *next_span_seq);
    *next_span_seq += 1;

    spans.push(BuildTraceSpan {
        id,
        name,
        category: category.to_string(),
        target,
        file,
        start_ms,
        duration_ms,
        cached: section.was_fetched_from_cache,
        lane: 0,
        max_rss_bytes: section
            .task_metrics
            .and_then(|m| (m.max_rss_bytes > 0).then_some(m.max_rss_bytes)),
        cpu_time_ms: section
            .task_metrics
            .and_then(|m| (m.cpu_time_ms > 0.0).then_some(m.cpu_time_ms)),
    });
}
