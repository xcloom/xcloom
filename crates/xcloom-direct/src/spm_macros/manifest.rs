//! Confined SwiftPM manifest file readers and lexical surface / call-body extractors.

use super::MAX_PACKAGE_SWIFT_BYTES;
use crate::pbxproj_build::ensure_path_confined_to_source_root;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::swift_syntax::{find_swift_interpolation_close, skip_swift_string_at};

/// Return `true` if `fname` is a SwiftPM manifest (`Package.swift` or `Package@swift-*.swift`,
/// matched case-insensitively to prevent APFS/HFS+ case-folding bypasses).
pub fn is_spm_manifest_filename(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    lower == "package.swift" || (lower.starts_with("package@swift-") && lower.ends_with(".swift"))
}

/// Return `true` if `dir` contains `Package.swift` or any `Package@swift-*.swift` regular/present file.
pub fn dir_has_any_spm_manifest(dir: &Path) -> bool {
    if dir.join("Package.swift").is_file() {
        return true;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Some(fname) = entry.file_name().to_str()
            && is_spm_manifest_filename(fname)
            && entry.path().is_file()
        {
            return true;
        }
    }
    false
}

/// Read a single SwiftPM manifest file (`Package.swift` or `Package@swift-*.swift`) under strict
/// path, non-symlink, and `MAX_PACKAGE_SWIFT_BYTES` (2 MiB) confinement — failing closed.
pub fn read_confined_manifest_file(manifest_path: &Path, confine_root: &Path) -> Result<String> {
    ensure_path_confined_to_source_root(manifest_path, confine_root, "SwiftPM manifest file")?;
    let smeta = fs::symlink_metadata(manifest_path)
        .with_context(|| format!("stat {}", manifest_path.display()))?;
    if smeta.file_type().is_symlink() {
        bail!(
            "refusing symlinked SwiftPM manifest at {}",
            manifest_path.display()
        );
    }
    if !smeta.is_file() {
        bail!(
            "SwiftPM manifest at {} is not a regular file",
            manifest_path.display()
        );
    }
    if smeta.len() > MAX_PACKAGE_SWIFT_BYTES as u64 {
        bail!(
            "SwiftPM manifest at '{}' is {} bytes, exceeding 2 MiB security limit ({MAX_PACKAGE_SWIFT_BYTES} bytes)",
            manifest_path.display(),
            smeta.len()
        );
    }
    let bytes =
        fs::read(manifest_path).with_context(|| format!("reading {}", manifest_path.display()))?;
    if bytes.len() > MAX_PACKAGE_SWIFT_BYTES {
        bail!(
            "SwiftPM manifest at '{}' ({} bytes) exceeds 2 MiB security limit",
            manifest_path.display(),
            bytes.len()
        );
    }
    String::from_utf8(bytes).with_context(|| {
        format!(
            "SwiftPM manifest at {} is not valid UTF-8",
            manifest_path.display()
        )
    })
}

/// Enumerate and read ALL SwiftPM manifests (`Package.swift` AND every `Package@swift-*.swift`)
/// inside `pkg_dir`, enforcing path/symlink/`2 MiB` confinement on each and failing closed on
/// `read_dir` errors.
pub fn list_confined_spm_manifests_in_dir(
    pkg_dir: &Path,
    confine_root: &Path,
) -> Result<Vec<(PathBuf, String)>> {
    ensure_path_confined_to_source_root(pkg_dir, confine_root, "SwiftPM package directory")?;
    let entries = fs::read_dir(pkg_dir)
        .with_context(|| format!("reading SwiftPM package directory {}", pkg_dir.display()))?;
    let mut manifest_paths: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        let entry = entry_res
            .with_context(|| format!("reading directory entry in {}", pkg_dir.display()))?;
        let p = entry.path();
        if let Some(fname) = p.file_name().and_then(|s| s.to_str())
            && is_spm_manifest_filename(fname)
        {
            manifest_paths.push(p);
        }
    }
    manifest_paths.sort();

    let mut out = Vec::with_capacity(manifest_paths.len());
    for mpath in manifest_paths {
        let content = read_confined_manifest_file(&mpath, confine_root)?;
        out.push((mpath, content));
    }
    Ok(out)
}

/// Read the active SwiftPM manifest selected by
/// [`crate::spm_graph::select_active_package_swift_file_for_version`] while enforcing strict path,
/// non-symlink, and `2 MiB` confinement across ALL manifests in `pkg_dir`.
pub fn read_confined_package_swift(
    pkg_dir: &Path,
    confine_root: &Path,
    swift_version: Option<&str>,
) -> Result<String> {
    let manifests = list_confined_spm_manifests_in_dir(pkg_dir, confine_root)?;
    if manifests.is_empty() {
        bail!("Package.swift not found in {}", pkg_dir.display());
    }
    let selected =
        crate::spm_graph::select_active_package_swift_file_for_version(pkg_dir, swift_version);
    if let Some(sel_name) = selected.file_name().and_then(|s| s.to_str())
        && let Some((_, raw)) = manifests.iter().find(|(p, _)| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(sel_name))
        })
    {
        return Ok(raw.clone());
    }
    bail!(
        "selected SwiftPM manifest '{}' not found in {}",
        selected.display(),
        pkg_dir.display()
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SwiftSurfaceTok<'a> {
    Dot,
    LParen,
    Ident(&'a str),
    Other,
}

fn unescape_swift_string_segment(seg: &str, hashes: usize) -> String {
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 1 + hashes <= bytes.len()
            && bytes[i + 1..i + 1 + hashes].iter().all(|&c| c == b'#')
        {
            let esc = i + 1 + hashes;
            if esc >= bytes.len() {
                break;
            }
            match bytes[esc] {
                b'n' => {
                    out.push('\n');
                    i = esc + 1;
                }
                b'r' => {
                    out.push('\r');
                    i = esc + 1;
                }
                b't' => {
                    out.push('\t');
                    i = esc + 1;
                }
                b'0' => {
                    out.push('\0');
                    i = esc + 1;
                }
                b'"' => {
                    out.push('"');
                    i = esc + 1;
                }
                b'\'' => {
                    out.push('\'');
                    i = esc + 1;
                }
                b'\\' => {
                    out.push('\\');
                    i = esc + 1;
                }
                b'u' if bytes.get(esc + 1) == Some(&b'{') => {
                    if let Some(rel_close) = seg[esc + 2..].find('}') {
                        let hex_s = &seg[esc + 2..esc + 2 + rel_close];
                        if let Ok(code) = u32::from_str_radix(hex_s, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                        }
                        i = esc + 2 + rel_close + 1;
                    } else {
                        i = esc + 1;
                    }
                }
                other => {
                    out.push(other as char);
                    i = esc + 1;
                }
            }
            continue;
        }
        let ch = seg[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(super) fn lex_swift_manifest_surface_and_strings(
    src: &str,
) -> (Vec<SwiftSurfaceTok<'_>>, Vec<String>, bool) {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut string_literals = Vec::new();
    let mut unterminated = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[k_idx(i)] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                unterminated = true;
                break;
            }
            continue;
        }
        if (b == b'"' || b == b'#')
            && let Some((end, closed)) = skip_swift_string_at(bytes, i)
        {
            if !closed {
                unterminated = true;
                break;
            }
            tokens.push(SwiftSurfaceTok::Other);
            if extract_and_lex_swift_string_literal(&src[i..end], &mut tokens, &mut string_literals)
            {
                unterminated = true;
                break;
            }
            i = end;
            continue;
        }
        if b == b'.' {
            tokens.push(SwiftSurfaceTok::Dot);
            i += 1;
            continue;
        }
        if b == b'(' {
            tokens.push(SwiftSurfaceTok::LParen);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(SwiftSurfaceTok::Ident(&src[start..i]));
            continue;
        }
        if b == b'`' && i + 2 < bytes.len() {
            let start = i + 1;
            if let Some(rel_end) = src[start..].find('`') {
                tokens.push(SwiftSurfaceTok::Ident(&src[start..start + rel_end]));
                i = start + rel_end + 1;
                continue;
            }
        }
        tokens.push(SwiftSurfaceTok::Other);
        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    (tokens, string_literals, unterminated)
}

#[inline]
fn k_idx(i: usize) -> usize {
    i
}

fn extract_and_lex_swift_string_literal<'a>(
    lit: &'a str,
    out_tokens: &mut Vec<SwiftSurfaceTok<'a>>,
    out_strings: &mut Vec<String>,
) -> bool {
    let bytes = lit.as_bytes();
    let hashes = bytes.iter().take_while(|&&b| b == b'#').count();
    let is_multiline = bytes.get(hashes..hashes + 3) == Some(b"\"\"\"");
    let open_len = hashes + if is_multiline { 3 } else { 1 };
    let close_len = if is_multiline && lit.len() >= open_len + 3 + hashes {
        3 + hashes
    } else if lit.len() >= open_len + 1 + hashes {
        1 + hashes
    } else {
        return true;
    };
    let content_end = lit.len().saturating_sub(close_len);
    if open_len > content_end {
        return true;
    }

    let matches_hashes = |pos: usize| -> bool {
        pos + hashes <= content_end && bytes[pos..pos + hashes].iter().all(|&c| c == b'#')
    };

    let mut full_decoded = String::new();
    let mut seg_start = open_len;
    let mut idx = open_len;

    while idx < content_end {
        if bytes[idx] == b'\\' && matches_hashes(idx + 1) {
            let esc_pos = idx + 1 + hashes;
            if esc_pos < content_end && bytes[esc_pos] == b'(' {
                let seg = unescape_swift_string_segment(&lit[seg_start..idx], hashes);
                if !seg.is_empty() {
                    full_decoded.push_str(&seg);
                    out_strings.push(seg);
                }
                full_decoded.push(' ');

                let expr_start = esc_pos + 1;
                let (raw_k, closed) = find_swift_interpolation_close(bytes, expr_start);
                if !closed {
                    return true;
                }
                let k = raw_k.min(content_end);
                let expr_end = k.saturating_sub(usize::from(
                    k > expr_start && bytes.get(k - 1) == Some(&b')'),
                ));
                if expr_end > expr_start {
                    let (sub_toks, sub_strs, sub_unterm) =
                        lex_swift_manifest_surface_and_strings(&lit[expr_start..expr_end]);
                    if sub_unterm {
                        return true;
                    }
                    out_tokens.extend(sub_toks);
                    out_strings.extend(sub_strs);
                }
                idx = k;
                seg_start = idx;
                continue;
            }
            idx = (esc_pos + 1).min(content_end);
            continue;
        }
        let ch = lit[idx..content_end].chars().next().unwrap();
        idx += ch.len_utf8();
    }

    if seg_start <= content_end {
        let tail = unescape_swift_string_segment(&lit[seg_start..content_end], hashes);
        if !tail.is_empty() {
            full_decoded.push_str(&tail);
        }
    }
    if !full_decoded.trim().is_empty() {
        out_strings.push(full_decoded);
    }
    false
}

/// Extract balanced `(...)` call bodies for `marker` (e.g. `".macro("`, `".package("`), matching
/// across arbitrary whitespace/newlines between `.`, the member identifier, and `(` while ignoring
/// matches inside Swift string literals.
pub fn extract_balanced_calls<'a>(src: &'a str, marker: &str) -> Vec<&'a str> {
    let dot_member = marker.strip_prefix('.').and_then(|s| s.strip_suffix('('));

    let bytes = src.as_bytes();
    let mut results = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if (bytes[i] == b'"' || bytes[i] == b'#')
            && let Some((end, _)) = skip_swift_string_at(bytes, i)
        {
            i = end;
            continue;
        }

        let matched_open_paren = if let Some(member) = dot_member {
            if bytes[i] == b'.' {
                let mut k = i + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                let (ident_ok, after_ident) = if src[k..].starts_with(member) {
                    let end_id = k + member.len();
                    let boundary_ok = end_id == bytes.len()
                        || (!bytes[end_id].is_ascii_alphanumeric() && bytes[end_id] != b'_');
                    (boundary_ok, end_id)
                } else if bytes.get(k) == Some(&b'`')
                    && src[k + 1..].starts_with(member)
                    && bytes.get(k + 1 + member.len()) == Some(&b'`')
                {
                    (true, k + 2 + member.len())
                } else {
                    (false, k)
                };
                if ident_ok {
                    let mut p = after_ident;
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if bytes.get(p) == Some(&b'(') {
                        Some(p)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else if src[i..].starts_with(marker) && marker.ends_with('(') {
            Some(i + marker.len() - 1)
        } else {
            None
        };

        if let Some(open_paren_idx) = matched_open_paren {
            let body_start = open_paren_idx + 1;
            let mut depth = 1usize;
            let mut j = body_start;
            while j < bytes.len() {
                if (bytes[j] == b'"' || bytes[j] == b'#')
                    && let Some((end, _)) = skip_swift_string_at(bytes, j)
                {
                    j = end;
                    continue;
                }
                match bytes[j] {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            results.push(&src[body_start..j]);
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i = open_paren_idx + 1;
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    results
}

pub(super) fn extract_named_string_arg(s: &str, arg_name: &str) -> Option<String> {
    let mut rest = s;
    while let Some(pos) = rest.find(arg_name) {
        // Ensure `arg_name` is not a suffix of a longer identifier (e.g. `package` vs `subpackage`)
        let valid_prefix = if pos == 0 {
            true
        } else {
            let prev = rest.as_bytes()[pos - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        let after = rest[pos + arg_name.len()..].trim_start();
        if valid_prefix && let Some(after_colon) = after.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(stripped) = val_part.strip_prefix('"') {
                let end = stripped.find('"')?;
                return Some(stripped[..end].to_string());
            }
        }
        rest = &rest[pos + arg_name.len()..];
    }
    None
}

pub(super) fn extract_dep_names_from_call(call_body: &str) -> Vec<String> {
    let mut names = Vec::new();
    let Some(pos) = call_body.find("dependencies") else {
        return names;
    };
    let after = call_body[pos + "dependencies".len()..].trim_start();
    let Some(after_colon) = after.strip_prefix(':') else {
        return names;
    };
    let val = after_colon.trim_start();
    if !val.starts_with('[') {
        return names;
    }
    let bytes = &val.as_bytes()[1..];
    let mut depth = 1usize;
    let mut in_str = false;
    let mut end_idx = 0usize;
    while end_idx < bytes.len() {
        let b = bytes[end_idx];
        if in_str {
            if b == b'\\' {
                end_idx += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            end_idx += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        end_idx += 1;
    }
    let bracket_body = &val[1..1 + end_idx.min(val.len().saturating_sub(1))];
    for sub_marker in [".target(", ".byName(", ".product("] {
        for sub in extract_balanced_calls(bracket_body, sub_marker) {
            if let Some(n) = extract_named_string_arg(sub, "name")
                && !names.contains(&n)
            {
                names.push(n);
            }
        }
    }
    // Also top-level quoted literals in `[ "DepA", .product(...) ]`
    let bbytes = bracket_body.as_bytes();
    let mut pdepth = 0usize;
    let mut i = 0usize;
    while i < bbytes.len() {
        match bbytes[i] {
            b'(' => {
                pdepth += 1;
                i += 1;
            }
            b')' => {
                pdepth = pdepth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < bbytes.len() {
                    if bbytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bbytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                if pdepth == 0 && i <= bbytes.len() {
                    let s = bracket_body[start..i].to_string();
                    if !names.contains(&s) {
                        names.push(s);
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    names
}
