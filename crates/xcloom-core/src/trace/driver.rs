//! Extraction of compiler, linker, and resource-compiler driver invocations from `.xcactivitylog`
//! SLF0 sections.

use super::model::{
    normalize_build_result, ActivityLogDriverLine, ActivityLogDriverSummary,
    MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES,
};
use super::slf0::{
    decode_slf0_root_section, read_xcactivitylog_file_bytes, DecodedSlf0Root, RawActivitySection,
};
use super::spans::{extract_target_name, infer_scheme_from_root_title};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

/// Maximum length of a single captured driver command line in [`ActivityLogDriverLine`].
const MAX_DRIVER_LINE_BYTES: usize = 8192;
/// Maximum representative driver lines retained per `(target, tool)` pair in a summary.
const MAX_DRIVER_LINES_PER_TARGET_TOOL: usize = 4;
/// Maximum total representative driver lines retained in [`ActivityLogDriverSummary`].
const MAX_DRIVER_LINES_TOTAL: usize = 128;

fn recognized_driver_tool_basename(exe: &str) -> Option<&'static str> {
    let unquoted = exe.trim_matches(|c| c == '"' || c == '\'');
    let base = unquoted.rsplit('/').next().unwrap_or(unquoted);
    match base {
        "swiftc" | "swift-driver" => Some("swiftc"),
        "swift-frontend" => Some("swift-frontend"),
        "clang" => Some("clang"),
        "clang++" => Some("clang++"),
        "ld" | "ld-prime" => Some("ld"),
        "libtool" => Some("libtool"),
        "actool" => Some("actool"),
        "ibtool" => Some("ibtool"),
        "metal" => Some("metal"),
        "metallib" => Some("metallib"),
        "momc" => Some("momc"),
        "dsymutil" => Some("dsymutil"),
        "xcstringstool" => Some("xcstringstool"),
        _ => None,
    }
}

/// Split off the leading executable token and trailing argument string from a build driver line.
/// Handles quoted paths (`"/Applications/Xcode 27.2.app/.../swift-frontend"`), backslash-escaped
/// spaces (`/Applications/Xcode\ 27.2.app/.../swift-frontend`), and unquoted `.app/Contents/...`
/// Xcode bundle paths containing spaces before the first argument.
fn split_leading_executable_token(line: &str) -> Option<(String, &str)> {
    let trimmed = line.trim();
    let mut chars = trimmed.char_indices().peekable();
    let (_, first_ch) = chars.peek().copied()?;

    if first_ch == '"' || first_ch == '\'' {
        let quote = first_ch;
        chars.next();
        let mut out = String::new();
        while let Some((idx, ch)) = chars.next() {
            if quote == '"'
                && ch == '\\'
                && let Some((_, escaped)) = chars.next()
            {
                out.push(escaped);
                continue;
            }
            if ch == quote {
                return Some((out, trimmed[idx + ch.len_utf8()..].trim_start()));
            }
            out.push(ch);
        }
        return Some((out, ""));
    }

    // Scan unquoted token honoring `\ ` shell escapes using UTF-8 char_indices.
    let mut out = String::new();
    let mut end_idx = trimmed.len();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\'
            && let Some((_, escaped)) = chars.next()
        {
            out.push(escaped);
            continue;
        }
        if ch.is_ascii_whitespace() {
            end_idx = idx;
            break;
        }
        out.push(ch);
    }
    let rest = trimmed[end_idx..].trim_start();

    // Unquoted Xcode bundle path with raw spaces (e.g.
    // `/Applications/Xcode 27.2.app/Contents/Developer/.../swift-frontend -c ...`):
    // extend across spaces into `.app/Contents/` ONLY when the initial whitespace-delimited token
    // is NOT already a recognized driver tool and there are no flags (` -`) or separate paths (` /`)
    // before `.app/`.
    if out.starts_with('/')
        && !out.contains(".app/")
        && recognized_driver_tool_basename(&out).is_none()
        && let Some(app_pos) = trimmed.find(".app/")
    {
        let before_app = &trimmed[..app_pos];
        let after_app = &trimmed[app_pos + 5..];
        if !before_app.contains(" -")
            && !before_app.contains(" /")
            && after_app.starts_with("Contents/")
        {
            let tail_len = after_app
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(after_app.len());
            let full_end = app_pos + 5 + tail_len;
            let candidate = trimmed[..full_end].replace("\\ ", " ");
            let tail = trimmed[full_end..].trim_start();
            return Some((candidate, tail));
        }
    }

    Some((out, rest))
}

fn recognize_driver_tool(line: &str) -> Option<&'static str> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("cd ")
        || trimmed.starts_with("export ")
        || trimmed.starts_with("builtin-")
    {
        return None;
    }
    let (exe, _) = split_leading_executable_token(trimmed)?;
    recognized_driver_tool_basename(&exe)
}

fn extract_driver_flags(line: &str) -> Vec<String> {
    let mut flags = Vec::new();
    let mut seen = HashSet::new();
    let rest = split_leading_executable_token(line)
        .map(|(_, tail)| tail)
        .unwrap_or(line);
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut i = 0usize;
    while i < tokens.len() && flags.len() < 48 {
        let tok = tokens[i].trim_matches(|c| c == '"' || c == '\'');
        if tok.starts_with('-') && tok.len() <= 80 {
            let take_arg = matches!(
                tok,
                "-target"
                    | "-swift-version"
                    | "-module-name"
                    | "-sdk"
                    | "-isysroot"
                    | "-arch"
                    | "-std"
                    | "-platform_version"
                    | "-Xcc"
                    | "-Xlinker"
                    | "-Xfrontend"
            );
            let item = if take_arg && i + 1 < tokens.len() {
                let next = tokens[i + 1].trim_matches(|c| c == '"' || c == '\'');
                i += 1;
                if next.starts_with('/') {
                    format!("{tok} <path>")
                } else {
                    format!("{tok} {next}")
                }
            } else if tok.starts_with("-I/")
                || tok.starts_with("-F/")
                || tok.starts_with("-L/")
                || tok.starts_with("-fmodule-map-file=/")
            {
                let prefix = &tok[..tok.find('/').unwrap_or(tok.len())];
                format!("{prefix}<path>")
            } else {
                tok.to_string()
            };
            if seen.insert(item.clone()) {
                flags.push(item);
            }
        }
        i += 1;
    }
    flags
}

fn truncate_driver_line(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= MAX_DRIVER_LINE_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_DRIVER_LINE_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

fn collect_driver_lines_recursive(
    section: &RawActivitySection,
    inherited_target: Option<&str>,
    targets_seen: &mut BTreeSet<String>,
    targets_with_lines: &mut BTreeSet<String>,
    counts_by_target: &mut BTreeMap<String, usize>,
    per_target_tool_counts: &mut BTreeMap<(String, String), usize>,
    lines: &mut Vec<ActivityLogDriverLine>,
) {
    let own_target = extract_target_name(section);
    let current_target = own_target.as_deref().or(inherited_target);
    if let Some(t) = current_target
        && !t.trim().is_empty()
    {
        targets_seen.insert(t.to_string());
    }

    let mut found_in_command_detail = false;
    for source_opt in [section.command_detail.as_deref(), section.text.as_deref()] {
        if found_in_command_detail {
            break;
        }
        let Some(blob) = source_opt else {
            continue;
        };
        for raw_line in blob.split(['\n', '\r']) {
            let Some(tool) = recognize_driver_tool(raw_line) else {
                continue;
            };
            found_in_command_detail = true;
            let target = current_target.unwrap_or("build").to_string();
            targets_seen.insert(target.clone());
            targets_with_lines.insert(target.clone());
            *counts_by_target.entry(target.clone()).or_insert(0) += 1;
            let bucket = per_target_tool_counts
                .entry((target.clone(), tool.to_string()))
                .or_insert(0);
            if *bucket < MAX_DRIVER_LINES_PER_TARGET_TOOL && lines.len() < MAX_DRIVER_LINES_TOTAL {
                *bucket += 1;
                lines.push(ActivityLogDriverLine {
                    target,
                    tool: tool.to_string(),
                    title: section.title.trim().to_string(),
                    command_line: truncate_driver_line(raw_line),
                    flags: extract_driver_flags(raw_line),
                });
            }
        }
    }

    for child in &section.sub_sections {
        collect_driver_lines_recursive(
            child,
            current_target,
            targets_seen,
            targets_with_lines,
            counts_by_target,
            per_target_tool_counts,
            lines,
        );
    }
}

/// Decompress (if gzipped) and extract per-target compiler/linker driver invocations from an
/// `.xcactivitylog` byte slice using the default 64 MiB decompressed cap.
pub fn extract_xcactivitylog_driver_lines_bytes(bytes: &[u8]) -> Result<ActivityLogDriverSummary> {
    extract_xcactivitylog_driver_lines_bytes_with_limit(bytes, MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES)
}

/// Decompress (if gzipped) and extract per-target compiler/linker driver invocations from an
/// `.xcactivitylog` byte slice with a caller-specified decompressed size limit.
pub fn extract_xcactivitylog_driver_lines_bytes_with_limit(
    bytes: &[u8],
    max_decompressed_bytes: usize,
) -> Result<ActivityLogDriverSummary> {
    let DecodedSlf0Root { root, result, .. } =
        decode_slf0_root_section(bytes, max_decompressed_bytes)?;
    let mut targets_seen = BTreeSet::new();
    let mut targets_with_lines = BTreeSet::new();
    let mut counts_by_target = BTreeMap::new();
    let mut per_target_tool_counts = BTreeMap::new();
    let mut driver_lines = Vec::new();
    collect_driver_lines_recursive(
        &root,
        None,
        &mut targets_seen,
        &mut targets_with_lines,
        &mut counts_by_target,
        &mut per_target_tool_counts,
        &mut driver_lines,
    );
    Ok(ActivityLogDriverSummary {
        scheme: infer_scheme_from_root_title(&root.title),
        build_result: normalize_build_result(result.as_deref()),
        targets_seen: targets_seen.into_iter().collect(),
        targets_with_driver_lines: targets_with_lines.into_iter().collect(),
        driver_line_counts_by_target: counts_by_target,
        driver_lines,
    })
}

/// Safely read and extract per-target compiler/linker driver lines from an `.xcactivitylog` file
/// on disk (refusing symlinks and enforcing size caps).
pub fn extract_xcactivitylog_driver_lines_file(path: &Path) -> Result<ActivityLogDriverSummary> {
    let buf = read_xcactivitylog_file_bytes(path)?;
    extract_xcactivitylog_driver_lines_bytes(&buf)
        .with_context(|| format!("extracting driver lines from {}", path.display()))
}
