use super::settings::*;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const MAX_PACKAGE_SWIFT_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const MAX_PACKAGE_SCAN_DIRS: usize = 4_096;
pub(crate) const MAX_PACKAGE_SCAN_DEPTH: usize = 24;

pub(crate) fn matches_n_hashes(bytes: &[u8], pos: usize, hashes: usize) -> bool {
    pos + hashes <= bytes.len() && bytes[pos..pos + hashes].iter().all(|&b| b == b'#')
}

pub(crate) fn skip_swift_comment_at(bytes: &[u8], start: usize) -> Result<Option<usize>> {
    if start + 1 >= bytes.len() || bytes[start] != b'/' {
        return Ok(None);
    }
    if bytes[start + 1] == b'/' {
        let mut i = start + 2;
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
        return Ok(Some(i));
    }
    if bytes[start + 1] == b'*' {
        let mut i = start + 2;
        let mut depth = 1usize;
        while i < bytes.len() && depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
        }
        if depth != 0 {
            bail!("unterminated block comment in Package.swift");
        }
        return Ok(Some(i));
    }
    Ok(None)
}

pub(crate) fn scan_swift_interpolation_close_paren(
    bytes: &[u8],
    expr_start: usize,
) -> Result<usize> {
    let mut pdepth = 1usize;
    let mut k = expr_start;
    while k < bytes.len() && pdepth > 0 {
        if let Some(after_comment) = skip_swift_comment_at(bytes, k)? {
            k = after_comment;
            continue;
        }
        let maybe_inner = if bytes[k] == b'"' || bytes[k] == b'#' {
            skip_swift_string_at(bytes, k)?
        } else {
            None
        };
        if let Some(after_inner) = maybe_inner {
            k = after_inner;
            continue;
        }
        if bytes[k] == b'(' {
            pdepth += 1;
            k += 1;
        } else if bytes[k] == b')' {
            pdepth -= 1;
            if pdepth == 0 {
                return Ok(k);
            }
            k += 1;
        } else {
            k += 1;
        }
    }
    bail!("unterminated string interpolation in Package.swift")
}

pub(crate) fn skip_swift_string_at(bytes: &[u8], start: usize) -> Result<Option<usize>> {
    let mut hashes = 0usize;
    let mut idx = start;
    while idx < bytes.len() && bytes[idx] == b'#' {
        hashes += 1;
        idx += 1;
    }
    if idx >= bytes.len() || bytes[idx] != b'"' {
        return Ok(None);
    }
    let is_multiline = idx + 2 < bytes.len() && bytes[idx + 1] == b'"' && bytes[idx + 2] == b'"';
    idx += if is_multiline { 3 } else { 1 };

    while idx < bytes.len() {
        if bytes[idx] == b'\\' && matches_n_hashes(bytes, idx + 1, hashes) {
            let esc_pos = idx + 1 + hashes;
            if esc_pos >= bytes.len() {
                bail!("unterminated escape sequence in Package.swift string literal");
            }
            if bytes[esc_pos] == b'(' {
                let close_paren = scan_swift_interpolation_close_paren(bytes, esc_pos + 1)?;
                idx = close_paren + 1;
                continue;
            }
            if !is_multiline && (bytes[esc_pos] == b'\n' || bytes[esc_pos] == b'\r') {
                bail!("invalid escaped newline in single-line Package.swift string literal");
            }
            idx = (esc_pos + 1).min(bytes.len());
            continue;
        }
        if !is_multiline && (bytes[idx] == b'\n' || bytes[idx] == b'\r') {
            bail!("unterminated single-line string literal in Package.swift");
        }
        if is_multiline {
            if idx + 3 <= bytes.len()
                && bytes[idx] == b'"'
                && bytes[idx + 1] == b'"'
                && bytes[idx + 2] == b'"'
                && matches_n_hashes(bytes, idx + 3, hashes)
            {
                return Ok(Some(idx + 3 + hashes));
            }
        } else if bytes[idx] == b'"' && matches_n_hashes(bytes, idx + 1, hashes) {
            return Ok(Some(idx + 1 + hashes));
        }
        idx += 1;
    }
    bail!("unterminated string literal in Package.swift")
}

pub(crate) fn decode_swift_escaped_char(
    src: &str,
    body_end: usize,
    esc_pos: usize,
) -> Result<(Option<char>, usize)> {
    let bytes = src.as_bytes();
    if esc_pos >= body_end {
        bail!("unterminated string escape in Package.swift");
    }
    match bytes[esc_pos] {
        b'n' => Ok((Some('\n'), esc_pos + 1)),
        b'r' => Ok((Some('\r'), esc_pos + 1)),
        b't' => Ok((Some('\t'), esc_pos + 1)),
        b'0' => Ok((Some('\0'), esc_pos + 1)),
        b'"' => Ok((Some('"'), esc_pos + 1)),
        b'\'' => Ok((Some('\''), esc_pos + 1)),
        b'\\' => Ok((Some('\\'), esc_pos + 1)),
        b'\n' => Ok((None, esc_pos + 1)),
        b'\r' => {
            let next = if esc_pos + 1 < body_end && bytes[esc_pos + 1] == b'\n' {
                esc_pos + 2
            } else {
                esc_pos + 1
            };
            Ok((None, next))
        }
        b'u' if bytes.get(esc_pos + 1) == Some(&b'{') => {
            let hex_start = esc_pos + 2;
            let Some(rel_close) = src[hex_start..body_end].find('}') else {
                bail!("unterminated \\u{{...}} unicode scalar escape in Package.swift");
            };
            let hex_s = &src[hex_start..hex_start + rel_close];
            if hex_s.is_empty() || hex_s.len() > 8 {
                bail!("invalid \\u{{{hex_s}}} unicode scalar escape in Package.swift");
            }
            let code = u32::from_str_radix(hex_s, 16).with_context(|| {
                format!("invalid hex in \\u{{{hex_s}}} escape in Package.swift")
            })?;
            let ch = char::from_u32(code).ok_or_else(|| {
                anyhow::anyhow!("invalid unicode scalar U+{code:04X} in Package.swift")
            })?;
            Ok((Some(ch), hex_start + rel_close + 1))
        }
        _ => {
            let ch = src[esc_pos..body_end].chars().next().unwrap_or('\0');
            Ok((Some(ch), esc_pos + ch.len_utf8().max(1)))
        }
    }
}

pub(crate) fn tokenize_swift_manifest_for_plugin_check(
    src: &str,
) -> Result<(Vec<String>, Vec<String>)> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut string_literals = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(after_comment) = skip_swift_comment_at(bytes, i)? {
            i = after_comment;
            continue;
        }
        // Standard `"..."`, multiline `"""..."""`, and raw `#"..."#` / `#"""..."""#` strings
        // (handling nested quotes & comments inside `\(` / `\#(` interpolations!)
        let maybe_str_end = if b == b'"' || b == b'#' {
            skip_swift_string_at(bytes, i)?
        } else {
            None
        };
        if let Some(str_end) = maybe_str_end {
            let hashes = bytes[i..str_end].iter().take_while(|&&c| c == b'#').count();
            let q_start = i + hashes;
            let is_multiline =
                q_start + 2 < str_end && bytes[q_start + 1] == b'"' && bytes[q_start + 2] == b'"';
            let quote_len = if is_multiline { 3 } else { 1 };
            let body_start = q_start + quote_len;
            let body_end = str_end - hashes - quote_len;

            let mut cur_lit = String::new();
            let mut k = body_start;
            while k < body_end {
                if bytes[k] == b'\\' && matches_n_hashes(bytes, k + 1, hashes) {
                    let esc_pos = k + 1 + hashes;
                    if esc_pos < body_end && bytes[esc_pos] == b'(' {
                        let close_paren = scan_swift_interpolation_close_paren(bytes, esc_pos + 1)?;
                        let inner_src = &src[esc_pos + 1..close_paren];
                        let (inner_toks, inner_lits) =
                            tokenize_swift_manifest_for_plugin_check(inner_src)?;
                        tokens.extend(inner_toks);
                        string_literals.extend(inner_lits);
                        k = close_paren + 1;
                        continue;
                    }
                    let (decoded_ch, next_k) = decode_swift_escaped_char(src, body_end, esc_pos)?;
                    if let Some(ch) = decoded_ch {
                        cur_lit.push(ch);
                    }
                    k = next_k;
                    continue;
                }
                let ch = src[k..body_end].chars().next().unwrap_or('\0');
                cur_lit.push(ch);
                k += ch.len_utf8().max(1);
            }
            tokens.push("\"STR\"".to_string());
            string_literals.push(cur_lit);
            i = str_end;
            continue;
        }
        // Backtick-escaped identifier `` `macro` `` -> normalize to `macro`!
        if b == b'`' {
            let start = i + 1;
            i += 1;
            while i < len && bytes[i] != b'`' && bytes[i] != b'\n' {
                i += 1;
            }
            let ident = src[start..i].trim().to_string();
            if i < len && bytes[i] == b'`' {
                i += 1;
            }
            if !ident.is_empty() {
                tokens.push(ident);
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(src[start..i].to_string());
            continue;
        }
        if b.is_ascii_digit() {
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            tokens.push("NUM".to_string());
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or('\0');
        tokens.push(ch.to_string());
        i += ch.len_utf8().max(1);
    }
    Ok((tokens, string_literals))
}

pub(crate) fn inspect_single_package_swift(
    manifest_p: &Path,
    candidate_dirs: &[PathBuf],
    policy_context: &str,
) -> Result<()> {
    let meta = fs::symlink_metadata(manifest_p).with_context(|| {
        format!(
            "inspecting Package.swift metadata at '{}'",
            manifest_p.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing symlink or non-regular Package.swift '{}' {policy_context}",
            manifest_p.display()
        );
    }
    if meta.len() > MAX_PACKAGE_SWIFT_MANIFEST_BYTES {
        bail!(
            "refusing oversized Package.swift ({} bytes > 2 MiB) at '{}' {policy_context}",
            meta.len(),
            manifest_p.display()
        );
    }
    let bytes = fs::read(manifest_p)
        .with_context(|| format!("reading Package.swift at '{}'", manifest_p.display()))?;
    if bytes.len() as u64 > MAX_PACKAGE_SWIFT_MANIFEST_BYTES {
        bail!(
            "refusing oversized Package.swift ({} bytes > 2 MiB) at '{}' {policy_context}",
            bytes.len(),
            manifest_p.display()
        );
    }
    let raw = std::str::from_utf8(&bytes).with_context(|| {
        format!(
            "refusing non-UTF8 Package.swift at '{}' {policy_context}",
            manifest_p.display()
        )
    })?;
    let (tokens, string_lits) = tokenize_swift_manifest_for_plugin_check(raw)?;
    for win in tokens.windows(3) {
        if win[0] == "."
            && matches!(win[1].as_str(), "macro" | "plugin" | "unsafeFlags")
            && win[2] == "("
        {
            bail!(
                "refusing untrusted SwiftPM .{}() declaration in '{}' {policy_context}",
                win[1],
                manifest_p.display()
            );
        }
    }
    for lit in &string_lits {
        if contains_compiler_plugin_or_macro_flag_in_dirs(
            "PACKAGE_SWIFT_LITERAL",
            lit,
            candidate_dirs,
        ) {
            bail!(
                "refusing untrusted compiler plugin or @response-file flag inside '{}' {policy_context}",
                manifest_p.display()
            );
        }
    }
    Ok(())
}

pub(crate) const MAX_PBXPROJ_SCAN_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_XCCONFIG_SCAN_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_XCSCHEME_SCAN_BYTES: u64 = 4 * 1024 * 1024;

/// `.pbxproj` object types that make Xcode run arbitrary repository commands:
/// Run Script phases, external-build-system ("legacy") targets and custom build rules.
pub(crate) const FORBIDDEN_PBX_ISAS: [&str; 3] = [
    "PBXShellScriptBuildPhase",
    "PBXLegacyTarget",
    "PBXBuildRule",
];

pub(crate) fn forbidden_pbx_isa(token: &str) -> Option<&'static str> {
    let t = token.trim();
    FORBIDDEN_PBX_ISAS
        .iter()
        .copied()
        .find(|isa| t.eq_ignore_ascii_case(isa))
}

pub(crate) fn bail_forbidden_pbx_isa(isa: &str, pbx_p: &Path) -> Result<()> {
    let what = match isa {
        "PBXLegacyTarget" => "external build system (`PBXLegacyTarget`) target",
        "PBXBuildRule" => "custom build rule (`PBXBuildRule`)",
        _ => "`PBXShellScriptBuildPhase` Run Script phase",
    };
    bail!(
        "refusing untrusted {what} in '{}' under zero-trust / `--untrusted-pr` policy",
        pbx_p.display()
    )
}

/// Reject `.xcscheme` files whose Pre/Post actions run shell scripts (`ExecutionAction`),
/// and any DTD/entity tricks that could hide such an element from a textual scan.
pub(crate) fn inspect_single_xcscheme_for_untrusted_actions(scheme_p: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(scheme_p)
        .with_context(|| format!("inspecting .xcscheme '{}'", scheme_p.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked .xcscheme '{}'", scheme_p.display());
    }
    if meta.is_dir() {
        return Ok(());
    }
    if meta.len() > MAX_XCSCHEME_SCAN_BYTES {
        bail!(
            "refusing oversized .xcscheme '{}' ({} bytes > {MAX_XCSCHEME_SCAN_BYTES})",
            scheme_p.display(),
            meta.len()
        );
    }
    let raw_bytes = fs::read(scheme_p)
        .with_context(|| format!("reading .xcscheme '{}'", scheme_p.display()))?;
    if raw_bytes.contains(&0) {
        bail!("refusing non-text .xcscheme '{}'", scheme_p.display());
    }
    let raw = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("non-UTF8 .xcscheme '{}'", scheme_p.display()))?;
    let lower = raw.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        bail!(
            "refusing .xcscheme with DTD/entity declarations '{}' under zero-trust / `--untrusted-pr` policy",
            scheme_p.display()
        );
    }
    for marker in ["executionaction", "shellscriptaction"] {
        if lower.contains(marker) && marker_is_element_or_action(&lower, marker) {
            bail!(
                "refusing untrusted scheme pre/post action (shell script) in '{}' under zero-trust / `--untrusted-pr` policy",
                scheme_p.display()
            );
        }
    }
    Ok(())
}

/// True when `marker` occurs inside markup (not only inside an XML comment).
pub(crate) fn marker_is_element_or_action(lower: &str, marker: &str) -> bool {
    let mut rest = lower;
    let mut out = String::with_capacity(lower.len());
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start + 4..].find("-->") {
            Some(end) => rest = &rest[start + 4 + end + 3..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out.contains(marker)
}

pub(crate) fn plist_scalar_to_string(v: &plist::Value) -> Option<String> {
    match v {
        plist::Value::String(s) => Some(s.clone()),
        plist::Value::Boolean(b) => Some(if *b { "YES".into() } else { "NO".into() }),
        plist::Value::Integer(n) => Some(n.to_string()),
        plist::Value::Real(r) => Some(r.to_string()),
        _ => None,
    }
}

pub(crate) fn inspect_pbx_file_settings_entry(
    k: &str,
    elems: &[&str],
    pbx_p: &Path,
    candidate_dirs: &[PathBuf],
) -> Result<()> {
    if k.eq_ignore_ascii_case("ATTRIBUTES") {
        for &e in elems {
            let t = e.trim();
            if t.starts_with('-') || t.starts_with('@') || t.contains("$(") || t.contains("${") {
                bail!(
                    "refusing suspicious PBXBuildFile ATTRIBUTES entry '{t}' in '{}'",
                    pbx_p.display()
                );
            }
        }
        return Ok(());
    }
    if is_dangerous_xcode_setting_key(k) {
        bail!(
            "refusing dangerous Xcode build setting '{}' in '{}'",
            k,
            pbx_p.display()
        );
    }
    if elems.iter().any(|v| has_nested_xcode_var_indirection(v)) {
        bail!(
            "refusing nested Xcode variable indirection in build setting '{}' in '{}'",
            k,
            pbx_p.display()
        );
    }
    if contains_compiler_plugin_or_macro_flags_in_dirs(k, elems, candidate_dirs) {
        bail!(
            "refusing untrusted compiler plugin/sandbox setting '{}' in '{}'",
            k,
            pbx_p.display()
        );
    }
    Ok(())
}

fn inspect_pbx_build_setting_entry(
    k: &str,
    values: &[&str],
    pbx_p: &Path,
    candidate_dirs: &[PathBuf],
) -> Result<()> {
    if is_dangerous_xcode_setting_key(k) {
        bail!(
            "refusing dangerous Xcode build setting '{}' in '{}'",
            k,
            pbx_p.display()
        );
    }
    if values.iter().any(|v| has_nested_xcode_var_indirection(v)) {
        bail!(
            "refusing nested Xcode variable indirection in setting '{}' in '{}'",
            k,
            pbx_p.display()
        );
    }
    if contains_compiler_plugin_or_macro_flags_in_dirs(k, values, candidate_dirs) {
        bail!(
            "refusing untrusted compiler plugin/sandbox setting '{}' in '{}'",
            k,
            pbx_p.display()
        );
    }
    Ok(())
}

pub(crate) fn inspect_plist_pbxproj_value(
    val: &plist::Value,
    pbx_p: &Path,
    candidate_dirs: &[PathBuf],
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        bail!("excessive plist nesting in '{}'", pbx_p.display());
    }
    match val {
        plist::Value::Dictionary(d) => {
            if let Some(isa_v) = d.get("isa") {
                let Some(isa) = isa_v.as_string() else {
                    bail!(
                        "refusing non-string `isa` entry in plist .pbxproj '{}'",
                        pbx_p.display()
                    );
                };
                if let Some(bad) = forbidden_pbx_isa(isa) {
                    bail_forbidden_pbx_isa(bad, pbx_p)?;
                }
            }
            for dict_key in ["buildSettings", "settings"] {
                if let Some(bs_v) = d.get(dict_key) {
                    let Some(bs) = bs_v.as_dictionary() else {
                        bail!(
                            "refusing non-dictionary `{dict_key}` in plist .pbxproj '{}'",
                            pbx_p.display()
                        );
                    };
                    for (k, v) in bs {
                        if let Some(vs) = plist_scalar_to_string(v) {
                            if dict_key == "settings" {
                                inspect_pbx_file_settings_entry(
                                    k,
                                    &[vs.as_str()],
                                    pbx_p,
                                    candidate_dirs,
                                )?;
                            } else {
                                inspect_pbx_build_setting_entry(
                                    k,
                                    &[vs.as_str()],
                                    pbx_p,
                                    candidate_dirs,
                                )?;
                            }
                        } else if let Some(arr) = v.as_array() {
                            let mut elems: Vec<String> = Vec::with_capacity(arr.len());
                            for item in arr {
                                let Some(s) = plist_scalar_to_string(item) else {
                                    bail!(
                                        "refusing non-scalar array element in `{dict_key}.{k}` in '{}'",
                                        pbx_p.display()
                                    );
                                };
                                elems.push(s);
                            }
                            let refs: Vec<&str> = elems.iter().map(|s| s.as_str()).collect();
                            if dict_key == "settings" {
                                inspect_pbx_file_settings_entry(k, &refs, pbx_p, candidate_dirs)?;
                            } else {
                                inspect_pbx_build_setting_entry(k, &refs, pbx_p, candidate_dirs)?;
                            }
                        } else {
                            bail!(
                                "refusing unsupported non-scalar build setting value for '{}' in '{}'",
                                k,
                                pbx_p.display()
                            );
                        }
                    }
                }
            }
            for sub in d.values() {
                inspect_plist_pbxproj_value(sub, pbx_p, candidate_dirs, depth + 1)?;
            }
        }
        plist::Value::Array(arr) => {
            for sub in arr {
                inspect_plist_pbxproj_value(sub, pbx_p, candidate_dirs, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn inspect_openstep_pbxproj_value(
    val: &xcloom_direct::PbxValue,
    pbx_p: &Path,
    candidate_dirs: &[PathBuf],
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        bail!("excessive OpenStep plist nesting in '{}'", pbx_p.display());
    }
    match val {
        xcloom_direct::PbxValue::Dict(d) => {
            if let Some(isa_v) = d.get("isa") {
                let Some(isa) = isa_v.as_str() else {
                    bail!("refusing non-string `isa` entry in '{}'", pbx_p.display());
                };
                if let Some(bad) = forbidden_pbx_isa(isa) {
                    bail_forbidden_pbx_isa(bad, pbx_p)?;
                }
            }
            for dict_key in ["buildSettings", "settings"] {
                if let Some(bs_v) = d.get(dict_key) {
                    let Some(bs) = bs_v.as_dict() else {
                        bail!(
                            "refusing non-dictionary `{dict_key}` in '{}'",
                            pbx_p.display()
                        );
                    };
                    for (k, v) in bs {
                        match v {
                            xcloom_direct::PbxValue::String(vs) => {
                                if dict_key == "settings" {
                                    inspect_pbx_file_settings_entry(
                                        k,
                                        &[vs.as_str()],
                                        pbx_p,
                                        candidate_dirs,
                                    )?;
                                } else {
                                    inspect_pbx_build_setting_entry(
                                        k,
                                        &[vs.as_str()],
                                        pbx_p,
                                        candidate_dirs,
                                    )?;
                                }
                            }
                            xcloom_direct::PbxValue::Array(arr) => {
                                let mut elems: Vec<&str> = Vec::with_capacity(arr.len());
                                for item in arr {
                                    let Some(s) = item.as_str() else {
                                        bail!(
                                            "refusing non-string array element in `{dict_key}.{k}` in '{}'",
                                            pbx_p.display()
                                        );
                                    };
                                    elems.push(s);
                                }
                                if dict_key == "settings" {
                                    inspect_pbx_file_settings_entry(
                                        k,
                                        &elems,
                                        pbx_p,
                                        candidate_dirs,
                                    )?;
                                } else {
                                    inspect_pbx_build_setting_entry(
                                        k,
                                        &elems,
                                        pbx_p,
                                        candidate_dirs,
                                    )?;
                                }
                            }
                            xcloom_direct::PbxValue::Dict(_) | xcloom_direct::PbxValue::Data(_) => {
                                bail!(
                                    "refusing unsupported non-scalar build setting value for '{}' in '{}'",
                                    k,
                                    pbx_p.display()
                                );
                            }
                        }
                    }
                }
            }
            for sub in d.values() {
                inspect_openstep_pbxproj_value(sub, pbx_p, candidate_dirs, depth + 1)?;
            }
        }
        xcloom_direct::PbxValue::Array(arr) => {
            for sub in arr {
                inspect_openstep_pbxproj_value(sub, pbx_p, candidate_dirs, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Extract extra project SRCROOTs (`projectDirPath`, `projectRoot`) and all files referenced via
/// `baseConfigurationReference` (regardless of file extension, walking parent `PBXGroup` paths)
/// from a parsed OpenStep `.pbxproj` AST.
pub(crate) fn extract_openstep_pbxproj_srcroots_and_base_configs(
    root: &xcloom_direct::PbxValue,
    proj_dir: &Path,
    src_dir: &Path,
    extra_srcroots: &mut Vec<PathBuf>,
    base_config_files: &mut Vec<PathBuf>,
) -> Result<()> {
    let Some(objects) = root
        .as_dict()
        .and_then(|d| d.get("objects"))
        .and_then(|v| v.as_dict())
    else {
        return Ok(());
    };

    // Build child_id -> parent_group_id map so group-relative PBXFileReferences resolve accurately.
    let mut parent_of: HashMap<&str, &str> = HashMap::new();
    for (id, obj) in objects {
        if let Some(children) = obj.get_array("children") {
            for ch in children {
                if let Some(cid) = ch.as_str() {
                    parent_of.insert(cid, id.as_str());
                }
            }
        }
    }

    let mut effective_proj_roots: Vec<PathBuf> = vec![proj_dir.to_path_buf()];
    for obj in objects.values() {
        if obj.get_str("isa") == Some("PBXProject") {
            for key in ["projectDirPath", "projectRoot"] {
                if let Some(rel) = obj.get_str(key).map(str::trim).filter(|s| !s.is_empty()) {
                    let p = if Path::new(rel).is_absolute() {
                        PathBuf::from(rel)
                    } else {
                        proj_dir.join(rel)
                    };
                    xcloom_direct::ensure_path_confined_to_source_root(
                        &p,
                        src_dir,
                        &format!(".pbxproj {key}"),
                    )?;
                    push_unique_dir(extra_srcroots, p.clone());
                    push_unique_dir(&mut effective_proj_roots, p);
                }
            }
        }
    }

    for obj in objects.values() {
        let Some(cfg_ref) = obj.get_str("baseConfigurationReference") else {
            continue;
        };
        let Some(file_obj) = objects.get(cfg_ref) else {
            continue;
        };
        let Some(file_path) = file_obj
            .get_str("path")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let source_tree = file_obj.get_str("sourceTree").unwrap_or("<group>");
        let mut rel_parts: Vec<&str> = vec![file_path];
        if source_tree == "<group>" {
            let mut cur = cfg_ref;
            let mut hops = 0usize;
            while let Some(&pid) = parent_of.get(cur) {
                hops += 1;
                if hops > 64 {
                    break;
                }
                if let Some(pobj) = objects.get(pid) {
                    if let Some(gp) = pobj
                        .get_str("path")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        rel_parts.push(gp);
                    }
                    if pobj.get_str("sourceTree").is_some_and(|st| st != "<group>") {
                        break;
                    }
                }
                cur = pid;
            }
        }
        rel_parts.reverse();
        let mut rel_pb = PathBuf::new();
        for part in rel_parts {
            rel_pb.push(part);
        }
        let mut resolved = None;
        if rel_pb.is_absolute() {
            xcloom_direct::ensure_path_confined_to_source_root(
                &rel_pb,
                src_dir,
                ".pbxproj baseConfigurationReference",
            )?;
            resolved = Some(rel_pb);
        } else {
            for base in &effective_proj_roots {
                let cand = base.join(&rel_pb);
                xcloom_direct::ensure_path_confined_to_source_root(
                    &cand,
                    src_dir,
                    ".pbxproj baseConfigurationReference",
                )?;
                if cand.is_file() {
                    resolved = Some(cand);
                    break;
                }
            }
            if resolved.is_none() {
                let cand = src_dir.join(&rel_pb);
                xcloom_direct::ensure_path_confined_to_source_root(
                    &cand,
                    src_dir,
                    ".pbxproj baseConfigurationReference",
                )?;
                if cand.is_file() {
                    resolved = Some(cand);
                }
            }
        }
        if let Some(p) = resolved {
            push_unique_dir(base_config_files, p);
        }
    }
    Ok(())
}

/// Extract extra project SRCROOTs (`projectDirPath`, `projectRoot`) and all files referenced via
/// `baseConfigurationReference` (regardless of file extension, walking parent `PBXGroup` paths)
/// from a parsed binary/XML plist `.pbxproj` value — matching OpenStep `.pbxproj` enforcement.
pub(crate) fn extract_plist_pbxproj_srcroots_and_base_configs(
    root: &plist::Value,
    proj_dir: &Path,
    src_dir: &Path,
    extra_srcroots: &mut Vec<PathBuf>,
    base_config_files: &mut Vec<PathBuf>,
) -> Result<()> {
    let Some(objects) = root
        .as_dictionary()
        .and_then(|d| d.get("objects"))
        .and_then(|v| v.as_dictionary())
    else {
        return Ok(());
    };

    let mut parent_of: HashMap<&str, &str> = HashMap::new();
    for (id, obj) in objects {
        if let Some(children) = obj
            .as_dictionary()
            .and_then(|d| d.get("children"))
            .and_then(|v| v.as_array())
        {
            for ch in children {
                if let Some(cid) = ch.as_string() {
                    parent_of.insert(cid, id.as_str());
                }
            }
        }
    }

    let mut effective_proj_roots: Vec<PathBuf> = vec![proj_dir.to_path_buf()];
    for obj in objects.values() {
        let Some(od) = obj.as_dictionary() else {
            continue;
        };
        if od.get("isa").and_then(|v| v.as_string()) == Some("PBXProject") {
            for key in ["projectDirPath", "projectRoot"] {
                if let Some(rel) = od
                    .get(key)
                    .and_then(|v| v.as_string())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let p = if Path::new(rel).is_absolute() {
                        PathBuf::from(rel)
                    } else {
                        proj_dir.join(rel)
                    };
                    xcloom_direct::ensure_path_confined_to_source_root(
                        &p,
                        src_dir,
                        &format!(".pbxproj {key}"),
                    )?;
                    push_unique_dir(extra_srcroots, p.clone());
                    push_unique_dir(&mut effective_proj_roots, p);
                }
            }
        }
    }

    for obj in objects.values() {
        let Some(od) = obj.as_dictionary() else {
            continue;
        };
        let Some(cfg_ref) = od
            .get("baseConfigurationReference")
            .and_then(|v| v.as_string())
        else {
            continue;
        };
        let Some(file_obj) = objects.get(cfg_ref).and_then(|v| v.as_dictionary()) else {
            continue;
        };
        let Some(file_path) = file_obj
            .get("path")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let source_tree = file_obj
            .get("sourceTree")
            .and_then(|v| v.as_string())
            .unwrap_or("<group>");
        let mut rel_parts: Vec<&str> = vec![file_path];
        if source_tree == "<group>" {
            let mut cur = cfg_ref;
            let mut hops = 0usize;
            while let Some(&pid) = parent_of.get(cur) {
                hops += 1;
                if hops > 64 {
                    break;
                }
                if let Some(pobj) = objects.get(pid).and_then(|v| v.as_dictionary()) {
                    if let Some(gp) = pobj
                        .get("path")
                        .and_then(|v| v.as_string())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        rel_parts.push(gp);
                    }
                    if pobj
                        .get("sourceTree")
                        .and_then(|v| v.as_string())
                        .is_some_and(|st| st != "<group>")
                    {
                        break;
                    }
                }
                cur = pid;
            }
        }
        rel_parts.reverse();
        let mut rel_pb = PathBuf::new();
        for part in rel_parts {
            rel_pb.push(part);
        }
        let mut resolved = None;
        if rel_pb.is_absolute() {
            xcloom_direct::ensure_path_confined_to_source_root(
                &rel_pb,
                src_dir,
                ".pbxproj baseConfigurationReference",
            )?;
            resolved = Some(rel_pb);
        } else {
            for base in &effective_proj_roots {
                let cand = base.join(&rel_pb);
                xcloom_direct::ensure_path_confined_to_source_root(
                    &cand,
                    src_dir,
                    ".pbxproj baseConfigurationReference",
                )?;
                if cand.is_file() {
                    resolved = Some(cand);
                    break;
                }
            }
            if resolved.is_none() {
                let cand = src_dir.join(&rel_pb);
                xcloom_direct::ensure_path_confined_to_source_root(
                    &cand,
                    src_dir,
                    ".pbxproj baseConfigurationReference",
                )?;
                if cand.is_file() {
                    resolved = Some(cand);
                }
            }
        }
        if let Some(p) = resolved {
            push_unique_dir(base_config_files, p);
        }
    }
    Ok(())
}

pub(crate) fn inspect_single_xcworkspacedata(
    ws_data_p: &Path,
    src_dir: &Path,
    policy_context: &str,
) -> Result<()> {
    let meta = fs::symlink_metadata(ws_data_p)
        .with_context(|| format!("inspecting xcworkspacedata '{}'", ws_data_p.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked contents.xcworkspacedata '{}' {policy_context}",
            ws_data_p.display()
        );
    }
    if meta.len() > MAX_XCCONFIG_SCAN_BYTES {
        bail!(
            "refusing oversized contents.xcworkspacedata '{}' ({} bytes > {MAX_XCCONFIG_SCAN_BYTES}) {policy_context}",
            ws_data_p.display(),
            meta.len()
        );
    }
    xcloom_direct::parse_xcworkspace_confined(ws_data_p, src_dir).with_context(|| {
        format!(
            "refusing unconfined or unsafe .xcworkspace FileRef in '{}' {policy_context}",
            ws_data_p.display()
        )
    })?;
    Ok(())
}

pub(crate) fn inspect_single_pbxproj_for_untrusted_phases(
    pbx_p: &Path,
    src_dir: &Path,
    candidate_dirs: &mut Vec<PathBuf>,
    extra_base_configs: &mut Vec<PathBuf>,
) -> Result<()> {
    let meta = fs::symlink_metadata(pbx_p)
        .with_context(|| format!("inspecting .pbxproj '{}'", pbx_p.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked .pbxproj '{}'", pbx_p.display());
    }
    if meta.len() > MAX_PBXPROJ_SCAN_BYTES {
        bail!(
            "refusing oversized .pbxproj '{}' ({} bytes > {MAX_PBXPROJ_SCAN_BYTES})",
            pbx_p.display(),
            meta.len()
        );
    }
    let raw_bytes =
        fs::read(pbx_p).with_context(|| format!("reading .pbxproj '{}'", pbx_p.display()))?;
    let trimmed = raw_bytes.trim_ascii_start();
    let proj_dir = pbx_p.parent().and_then(|p| p.parent()).unwrap_or(src_dir);
    if raw_bytes.starts_with(b"bplist")
        || trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<plist")
    {
        let pl = plist::Value::from_reader(std::io::Cursor::new(&raw_bytes))
            .with_context(|| format!("parsing plist .pbxproj '{}'", pbx_p.display()))?;
        extract_plist_pbxproj_srcroots_and_base_configs(
            &pl,
            proj_dir,
            src_dir,
            candidate_dirs,
            extra_base_configs,
        )?;
        inspect_plist_pbxproj_path_confinement(
            &pl,
            proj_dir,
            src_dir,
            pbx_p,
            "under zero-trust / `--untrusted-pr` policy",
        )?;
        return inspect_plist_pbxproj_value(&pl, pbx_p, candidate_dirs, 0);
    }

    let raw = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("non-UTF8 .pbxproj '{}'", pbx_p.display()))?;
    let parsed = xcloom_direct::parse_openstep_pbxproj(raw).with_context(|| {
        format!(
            "refusing unparseable OpenStep .pbxproj '{}' under zero-trust / `--untrusted-pr` policy",
            pbx_p.display()
        )
    })?;
    extract_openstep_pbxproj_srcroots_and_base_configs(
        &parsed,
        proj_dir,
        src_dir,
        candidate_dirs,
        extra_base_configs,
    )?;
    inspect_openstep_pbxproj_path_confinement(
        &parsed,
        proj_dir,
        src_dir,
        pbx_p,
        "under zero-trust / `--untrusted-pr` policy",
    )?;
    inspect_openstep_pbxproj_value(&parsed, pbx_p, candidate_dirs, 0)
}

pub(crate) fn inspect_single_xcconfig_for_untrusted_settings(
    xcc_p: &Path,
    src_dir: &Path,
    candidate_dirs: &[PathBuf],
) -> Result<()> {
    let meta = fs::symlink_metadata(xcc_p)
        .with_context(|| format!("inspecting .xcconfig '{}'", xcc_p.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked .xcconfig '{}'", xcc_p.display());
    }
    if meta.len() > MAX_XCCONFIG_SCAN_BYTES {
        bail!(
            "refusing oversized .xcconfig '{}' ({} bytes > {MAX_XCCONFIG_SCAN_BYTES})",
            xcc_p.display(),
            meta.len()
        );
    }
    let mut stack = xcloom_direct::SettingsStack::new();
    stack.push_xcconfig_file(xcc_p, src_dir).with_context(|| {
        format!(
            "refusing unparseable or unconfined .xcconfig '{}'",
            xcc_p.display()
        )
    })?;
    for assignment in stack.assignments() {
        let k_trim = assignment.key.base_key.trim();
        let v_trim = assignment.value.trim();
        let mut full_key = k_trim.to_string();
        for cond in &assignment.key.conditions {
            full_key.push_str(&format!("[{}={}]", cond.axis, cond.pattern));
        }
        if is_dangerous_xcode_setting_key(&full_key) {
            bail!(
                "refusing dangerous Xcode build setting '{}' in '{}'",
                full_key,
                xcc_p.display()
            );
        }
        if has_nested_xcode_var_indirection(v_trim) {
            bail!(
                "refusing nested Xcode variable indirection in build setting '{}' in '{}'",
                full_key,
                xcc_p.display()
            );
        }
        if contains_compiler_plugin_or_macro_flags_in_dirs(&full_key, &[v_trim], candidate_dirs) {
            bail!(
                "refusing untrusted compiler plugin/sandbox setting '{}' in '{}'",
                full_key,
                xcc_p.display()
            );
        }
    }
    Ok(())
}

pub(crate) fn inspect_single_xcodegen_yml(
    yml_p: &Path,
    src_dir: &Path,
    candidate_dirs: &[PathBuf],
    policy_context: &str,
) -> Result<()> {
    let audit =
        xcloom_direct::audit_xcodegen_for_untrusted_pr(yml_p, src_dir).with_context(|| {
            format!(
                "refusing unparseable or unsafe project.yml '{}' {policy_context}",
                yml_p.display()
            )
        })?;
    if let Some(first_bad) = audit.forbidden_features.first() {
        bail!(
            "refusing untrusted XcodeGen feature `{first_bad}` in '{}' {policy_context}",
            yml_p.display()
        );
    }
    for (k, vals) in &audit.build_settings {
        if is_dangerous_xcode_setting_key(k) {
            bail!(
                "refusing dangerous Xcode build setting '{}' in '{}' {policy_context}",
                k,
                yml_p.display()
            );
        }
        if vals.iter().any(|v| has_nested_xcode_var_indirection(v)) {
            bail!(
                "refusing nested Xcode variable indirection in build setting '{}' in '{}' {policy_context}",
                k,
                yml_p.display()
            );
        }
        let refs: Vec<&str> = vals.iter().map(|s| s.as_str()).collect();
        if contains_compiler_plugin_or_macro_flags_in_dirs(k, &refs, candidate_dirs) {
            bail!(
                "refusing untrusted compiler plugin/sandbox setting '{}' in '{}' {policy_context}",
                k,
                yml_p.display()
            );
        }
    }
    for cfg_p in &audit.config_files {
        inspect_single_xcconfig_for_untrusted_settings(cfg_p, src_dir, candidate_dirs)?;
    }
    Ok(())
}

pub(crate) fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.iter().any(|existing| existing == &dir) {
        dirs.push(dir);
    }
}

/// Check Xcode's implicit default rpath paths (`@executable_path/Frameworks`,
/// `@loader_path/Frameworks`, `@executable_path/../Frameworks`, `@loader_path/../Frameworks`,
/// `@executable_path/../../Frameworks`, `@rpath`, `@executable_path`, `@loader_path`) against
/// every project `SRCROOT` / `repo_root`. Rejects ONLY when a resolved path exists as a regular
/// file (or symlink to a regular file / escaping symlink) that `clang`/`swiftc` would expand as a
/// response file — never rejects plain directories.
pub(crate) fn check_dirs_for_default_rpath_files(
    candidate_dirs: &[PathBuf],
    policy_context: &str,
) -> Result<()> {
    const IMPLICIT_DEFAULT_RPATHS: [&str; 8] = [
        "executable_path/Frameworks",
        "loader_path/Frameworks",
        "executable_path/../Frameworks",
        "loader_path/../Frameworks",
        "executable_path/../../Frameworks",
        "rpath",
        "executable_path",
        "loader_path",
    ];
    for rel in IMPLICIT_DEFAULT_RPATHS {
        for dir in candidate_dirs {
            let joined = dir.join(rel);
            if path_is_response_file_candidate(&joined, candidate_dirs) {
                bail!(
                    "refusing repository file '{}' matching implicit dyld @{rel} response-file path relative to '{}' {policy_context}",
                    joined.display(),
                    dir.display()
                );
            }
        }
    }
    Ok(())
}

/// Repository static-policy enforcement tier for remote and local builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoScanMode {
    /// Fork PRs, self-hosted untrusted slots, or untrusted builds on signing workers:
    /// full static ban on `PBXShellScriptBuildPhase`, Swift Macros/Plugins, dangerous build
    /// settings, AND strict workspace path confinement.
    StrictZeroTrust,
    /// Authenticated tenant own-repo builds inside a Hosted Beta disposable `--once` VM
    /// (`mode = "build"`, no signing credentials): permits normal `PBXShellScriptBuildPhase`
    /// and Swift Macros/Plugins inside the disposable VM while strictly enforcing workspace
    /// path confinement (no `..` escapes, broken/escaping symlinks, or absolute `/etc` refs).
    HostedEphemeralVm,
    /// Trusted self-hosted build: no static scan restriction.
    Trusted,
}

fn is_allowed_system_absolute_pbx_path(raw: &str) -> bool {
    let p = Path::new(raw);
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    raw.starts_with("/Applications/Xcode")
        || raw.starts_with("/System/Library/")
        || raw.starts_with("/Library/Developer/")
        || raw.starts_with("/usr/lib/")
        || raw.starts_with("/usr/include/")
}

fn check_pbx_resolved_ref_confinement(
    file_path: &str,
    source_tree: &str,
    rel_pb: &Path,
    effective_proj_roots: &[PathBuf],
    src_dir: &Path,
    pbx_p: &Path,
    policy_context: &str,
) -> Result<()> {
    if file_path.starts_with('/') || rel_pb.is_absolute() || source_tree == "<absolute>" {
        let abs = if rel_pb.is_absolute() {
            rel_pb.to_path_buf()
        } else {
            PathBuf::from(file_path)
        };
        let abs_s = abs.to_string_lossy();
        if is_allowed_system_absolute_pbx_path(&abs_s) {
            return Ok(());
        }
        return xcloom_direct::ensure_path_confined_to_source_root(
            &abs,
            src_dir,
            &format!(
                ".pbxproj absolute path '{}' in '{}' {policy_context}",
                file_path,
                pbx_p.display()
            ),
        );
    }
    if matches!(
        source_tree,
        "SDKROOT" | "DEVELOPER_DIR" | "BUILT_PRODUCTS_DIR"
    ) {
        if Path::new(file_path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!(
                "refusing parent traversal '..' in {source_tree}-relative .pbxproj path '{}' in '{}' {policy_context}",
                file_path,
                pbx_p.display()
            );
        }
        return Ok(());
    }
    if rel_pb
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        for base in effective_proj_roots {
            xcloom_direct::ensure_path_confined_to_source_root(
                &base.join(rel_pb),
                src_dir,
                &format!(
                    ".pbxproj path '{}' in '{}' {policy_context}",
                    file_path,
                    pbx_p.display()
                ),
            )?;
        }
    }
    Ok(())
}

fn inspect_openstep_pbxproj_path_confinement(
    root: &xcloom_direct::PbxValue,
    proj_dir: &Path,
    src_dir: &Path,
    pbx_p: &Path,
    policy_context: &str,
) -> Result<()> {
    let Some(objects) = root
        .as_dict()
        .and_then(|d| d.get("objects"))
        .and_then(|v| v.as_dict())
    else {
        return Ok(());
    };
    let mut parent_of: HashMap<&str, &str> = HashMap::new();
    for (id, obj) in objects {
        if let Some(children) = obj.get_array("children") {
            for ch in children {
                if let Some(cid) = ch.as_str() {
                    parent_of.insert(cid, id.as_str());
                }
            }
        }
    }
    let mut effective_proj_roots: Vec<PathBuf> = vec![proj_dir.to_path_buf()];
    for obj in objects.values() {
        if obj.get_str("isa") == Some("PBXProject") {
            for key in ["projectDirPath", "projectRoot"] {
                if let Some(rel) = obj.get_str(key).map(str::trim).filter(|s| !s.is_empty()) {
                    let p = if Path::new(rel).is_absolute() {
                        PathBuf::from(rel)
                    } else {
                        proj_dir.join(rel)
                    };
                    push_unique_dir(&mut effective_proj_roots, p);
                }
            }
        }
    }
    for (id, obj) in objects {
        if !matches!(
            obj.get_str("isa"),
            Some("PBXFileReference" | "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup")
        ) {
            continue;
        }
        let Some(file_path) = obj.get_str("path").map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let source_tree = obj.get_str("sourceTree").unwrap_or("<group>");
        let mut rel_parts: Vec<&str> = vec![file_path];
        if source_tree == "<group>" {
            let mut cur = id.as_str();
            let mut hops = 0usize;
            while let Some(&pid) = parent_of.get(cur) {
                hops += 1;
                if hops > 64 {
                    break;
                }
                if let Some(pobj) = objects.get(pid) {
                    if let Some(gp) = pobj
                        .get_str("path")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        rel_parts.push(gp);
                    }
                    if pobj.get_str("sourceTree").is_some_and(|st| st != "<group>") {
                        break;
                    }
                }
                cur = pid;
            }
        }
        rel_parts.reverse();
        let mut rel_pb = PathBuf::new();
        for part in rel_parts {
            rel_pb.push(part);
        }
        check_pbx_resolved_ref_confinement(
            file_path,
            source_tree,
            &rel_pb,
            &effective_proj_roots,
            src_dir,
            pbx_p,
            policy_context,
        )?;
    }
    Ok(())
}

fn inspect_plist_pbxproj_path_confinement(
    root: &plist::Value,
    proj_dir: &Path,
    src_dir: &Path,
    pbx_p: &Path,
    policy_context: &str,
) -> Result<()> {
    let Some(objects) = root
        .as_dictionary()
        .and_then(|d| d.get("objects"))
        .and_then(|v| v.as_dictionary())
    else {
        return Ok(());
    };
    let mut parent_of: HashMap<&str, &str> = HashMap::new();
    for (id, obj) in objects {
        if let Some(children) = obj
            .as_dictionary()
            .and_then(|d| d.get("children"))
            .and_then(|v| v.as_array())
        {
            for ch in children {
                if let Some(cid) = ch.as_string() {
                    parent_of.insert(cid, id.as_str());
                }
            }
        }
    }
    let mut effective_proj_roots: Vec<PathBuf> = vec![proj_dir.to_path_buf()];
    for obj in objects.values() {
        let Some(od) = obj.as_dictionary() else {
            continue;
        };
        if od.get("isa").and_then(|v| v.as_string()) == Some("PBXProject") {
            for key in ["projectDirPath", "projectRoot"] {
                if let Some(rel) = od
                    .get(key)
                    .and_then(|v| v.as_string())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let p = if Path::new(rel).is_absolute() {
                        PathBuf::from(rel)
                    } else {
                        proj_dir.join(rel)
                    };
                    push_unique_dir(&mut effective_proj_roots, p);
                }
            }
        }
    }
    for (id, obj) in objects {
        let Some(od) = obj.as_dictionary() else {
            continue;
        };
        if !matches!(
            od.get("isa").and_then(|v| v.as_string()),
            Some("PBXFileReference" | "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup")
        ) {
            continue;
        }
        let Some(file_path) = od
            .get("path")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let source_tree = od
            .get("sourceTree")
            .and_then(|v| v.as_string())
            .unwrap_or("<group>");
        let mut rel_parts: Vec<&str> = vec![file_path];
        if source_tree == "<group>" {
            let mut cur = id.as_str();
            let mut hops = 0usize;
            while let Some(&pid) = parent_of.get(cur) {
                hops += 1;
                if hops > 64 {
                    break;
                }
                if let Some(pobj) = objects.get(pid).and_then(|v| v.as_dictionary()) {
                    if let Some(gp) = pobj
                        .get("path")
                        .and_then(|v| v.as_string())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        rel_parts.push(gp);
                    }
                    if pobj
                        .get("sourceTree")
                        .and_then(|v| v.as_string())
                        .is_some_and(|st| st != "<group>")
                    {
                        break;
                    }
                }
                cur = pid;
            }
        }
        rel_parts.reverse();
        let mut rel_pb = PathBuf::new();
        for part in rel_parts {
            rel_pb.push(part);
        }
        check_pbx_resolved_ref_confinement(
            file_path,
            source_tree,
            &rel_pb,
            &effective_proj_roots,
            src_dir,
            pbx_p,
            policy_context,
        )?;
    }
    Ok(())
}

pub(crate) fn inspect_single_pbxproj_confinement_only(
    pbx_p: &Path,
    src_dir: &Path,
    candidate_dirs: &mut Vec<PathBuf>,
    extra_base_configs: &mut Vec<PathBuf>,
    policy_context: &str,
) -> Result<()> {
    let meta = fs::symlink_metadata(pbx_p)
        .with_context(|| format!("inspecting .pbxproj '{}'", pbx_p.display()))?;
    if meta.len() > MAX_PBXPROJ_SCAN_BYTES {
        bail!(
            "refusing oversized .pbxproj '{}' ({} bytes > {MAX_PBXPROJ_SCAN_BYTES})",
            pbx_p.display(),
            meta.len()
        );
    }
    let raw_bytes =
        fs::read(pbx_p).with_context(|| format!("reading .pbxproj '{}'", pbx_p.display()))?;
    let trimmed = raw_bytes.trim_ascii_start();
    let proj_dir = pbx_p.parent().and_then(|p| p.parent()).unwrap_or(src_dir);
    if raw_bytes.starts_with(b"bplist")
        || trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<plist")
    {
        let pl = plist::Value::from_reader(std::io::Cursor::new(&raw_bytes))
            .with_context(|| format!("parsing plist .pbxproj '{}'", pbx_p.display()))?;
        extract_plist_pbxproj_srcroots_and_base_configs(
            &pl,
            proj_dir,
            src_dir,
            candidate_dirs,
            extra_base_configs,
        )?;
        return inspect_plist_pbxproj_path_confinement(
            &pl,
            proj_dir,
            src_dir,
            pbx_p,
            policy_context,
        );
    }

    let raw = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("non-UTF8 .pbxproj '{}'", pbx_p.display()))?;
    let parsed = xcloom_direct::parse_openstep_pbxproj(raw).with_context(|| {
        format!(
            "refusing unparseable OpenStep .pbxproj '{}' {policy_context}",
            pbx_p.display()
        )
    })?;
    extract_openstep_pbxproj_srcroots_and_base_configs(
        &parsed,
        proj_dir,
        src_dir,
        candidate_dirs,
        extra_base_configs,
    )?;
    inspect_openstep_pbxproj_path_confinement(&parsed, proj_dir, src_dir, pbx_p, policy_context)
}

pub(crate) fn inspect_single_xcconfig_confinement_only(xcc_p: &Path, src_dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(xcc_p)
        .with_context(|| format!("inspecting .xcconfig '{}'", xcc_p.display()))?;
    if meta.len() > MAX_XCCONFIG_SCAN_BYTES {
        bail!(
            "refusing oversized .xcconfig '{}' ({} bytes > {MAX_XCCONFIG_SCAN_BYTES})",
            xcc_p.display(),
            meta.len()
        );
    }
    let mut stack = xcloom_direct::SettingsStack::new();
    stack.push_xcconfig_file(xcc_p, src_dir).with_context(|| {
        format!(
            "refusing unparseable or unconfined .xcconfig '{}'",
            xcc_p.display()
        )
    })?;
    Ok(())
}

pub(crate) fn inspect_single_xcodegen_yml_confinement_only(
    yml_p: &Path,
    src_dir: &Path,
    policy_context: &str,
) -> Result<()> {
    let audit =
        xcloom_direct::audit_xcodegen_for_untrusted_pr(yml_p, src_dir).with_context(|| {
            format!(
                "refusing unparseable or unconfined project.yml '{}' {policy_context}",
                yml_p.display()
            )
        })?;
    for cfg_p in &audit.config_files {
        inspect_single_xcconfig_confinement_only(cfg_p, src_dir)?;
    }
    Ok(())
}

pub fn enforce_repo_plugin_policy(src_dir: &Path, allow_untrusted_plugins: bool) -> Result<()> {
    let mode = if allow_untrusted_plugins {
        RepoScanMode::Trusted
    } else {
        RepoScanMode::StrictZeroTrust
    };
    let _ = enforce_repo_policy_with_mode(src_dir, mode, "on signing-capable worker")?;
    Ok(())
}

pub(crate) fn enforce_repo_plugin_policy_with_context(
    src_dir: &Path,
    allow_untrusted_plugins: bool,
    policy_context: &str,
) -> Result<Vec<PathBuf>> {
    let mode = if allow_untrusted_plugins {
        RepoScanMode::Trusted
    } else {
        RepoScanMode::StrictZeroTrust
    };
    enforce_repo_policy_with_mode(src_dir, mode, policy_context)
}

pub fn enforce_repo_policy_with_mode(
    src_dir: &Path,
    mode: RepoScanMode,
    policy_context: &str,
) -> Result<Vec<PathBuf>> {
    if mode == RepoScanMode::Trusted {
        return Ok(Vec::new());
    }
    let strict = mode == RepoScanMode::StrictZeroTrust;
    if !src_dir.exists() {
        return Ok(Vec::new());
    }
    let src_meta = fs::symlink_metadata(src_dir)
        .with_context(|| format!("inspecting source root '{}'", src_dir.display()))?;
    if src_meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked source root '{}' {policy_context}",
            src_dir.display()
        );
    }
    let canon_src_dir = fs::canonicalize(src_dir)
        .with_context(|| format!("canonicalizing source root '{}'", src_dir.display()))?;

    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    push_unique_dir(&mut candidate_dirs, src_dir.to_path_buf());
    push_unique_dir(&mut candidate_dirs, canon_src_dir.clone());

    let mut spm_manifests: Vec<PathBuf> = Vec::new();
    let mut pbxproj_files: Vec<PathBuf> = Vec::new();
    let mut xcconfig_files: Vec<PathBuf> = Vec::new();
    let mut xcscheme_files: Vec<PathBuf> = Vec::new();
    let mut xcodegen_files: Vec<PathBuf> = Vec::new();
    let mut xcworkspacedata_files: Vec<PathBuf> = Vec::new();

    let mut stack: Vec<(PathBuf, usize)> = vec![(src_dir.to_path_buf(), 0)];
    let mut visited_dirs = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_PACKAGE_SCAN_DEPTH {
            bail!(
                "refusing excessively nested directory tree (> {MAX_PACKAGE_SCAN_DEPTH} levels) under '{}' {policy_context}",
                src_dir.display()
            );
        }
        visited_dirs += 1;
        if visited_dirs > MAX_PACKAGE_SCAN_DIRS {
            bail!(
                "refusing repository exceeding {MAX_PACKAGE_SCAN_DIRS} directories during Package.swift scan {policy_context}"
            );
        }
        let entries = fs::read_dir(&dir)
            .with_context(|| format!("scanning directory '{}' for Package.swift", dir.display()))?;
        for ent in entries {
            let ent = ent?;
            let path = ent.path();
            let fname = ent.file_name();
            let name_s = fname.to_string_lossy();
            let name_low = name_s.to_ascii_lowercase();
            if name_low == ".git" {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                let canon_target = fs::canonicalize(&path).with_context(|| {
                    format!(
                        "refusing broken symlink '{}' inside '{}' {policy_context}",
                        path.display(),
                        src_dir.display()
                    )
                })?;
                let Ok(rel_to_root) = canon_target.strip_prefix(&canon_src_dir) else {
                    bail!(
                        "refusing symlink '{}' escaping source root '{}' (-> '{}') {policy_context}",
                        path.display(),
                        canon_src_dir.display(),
                        canon_target.display()
                    );
                };
                if rel_to_root
                    .components()
                    .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".git"))
                {
                    bail!(
                        "refusing symlink '{}' targeting '.git' interior {policy_context}",
                        path.display()
                    );
                }
            }
            let is_spm_manifest = name_low == "package.swift"
                || (name_low.starts_with("package@swift-") && name_low.ends_with(".swift"));
            let is_xcodegen_yml = name_low == "project.yml" || name_low == "project.yaml";
            if is_spm_manifest {
                spm_manifests.push(path);
            } else if name_low.ends_with(".pbxproj") {
                if let Some(proj_dir) = path.parent().and_then(|p| p.parent()) {
                    push_unique_dir(&mut candidate_dirs, proj_dir.to_path_buf());
                }
                pbxproj_files.push(path);
            } else if name_low.ends_with(".xcconfig") {
                xcconfig_files.push(path);
            } else if name_low.ends_with(".xcscheme") && !meta.is_dir() {
                xcscheme_files.push(path);
            } else if name_low == "contents.xcworkspacedata" && !meta.is_dir() {
                xcworkspacedata_files.push(path);
            } else if is_xcodegen_yml && !meta.is_dir() {
                xcodegen_files.push(path);
            } else if meta.is_dir() && !meta.file_type().is_symlink() {
                if name_low.ends_with(".xcodeproj") || name_low.ends_with(".xcworkspace") {
                    push_unique_dir(&mut candidate_dirs, dir.clone());
                }
                stack.push((path, depth + 1));
            }
        }
    }

    // Inspect `.pbxproj` first so `projectDirPath` / `projectRoot` SRCROOTs and
    // non-`.xcconfig` `baseConfigurationReference` files are added before scanning configs.
    let mut base_config_files: Vec<PathBuf> = Vec::new();
    if strict {
        for p in &pbxproj_files {
            inspect_single_pbxproj_for_untrusted_phases(
                p,
                src_dir,
                &mut candidate_dirs,
                &mut base_config_files,
            )?;
        }
        for p in &base_config_files {
            push_unique_dir(&mut xcconfig_files, p.clone());
        }
        for p in &spm_manifests {
            let mut dirs = candidate_dirs.clone();
            if let Some(parent) = p.parent() {
                push_unique_dir(&mut dirs, parent.to_path_buf());
            }
            inspect_single_package_swift(p, &dirs, policy_context)?;
        }
        for p in &xcconfig_files {
            let mut dirs = candidate_dirs.clone();
            if let Some(parent) = p.parent() {
                push_unique_dir(&mut dirs, parent.to_path_buf());
            }
            inspect_single_xcconfig_for_untrusted_settings(p, src_dir, &dirs)?;
        }
        for p in &xcworkspacedata_files {
            inspect_single_xcworkspacedata(p, src_dir, policy_context)?;
        }
        for p in &xcscheme_files {
            inspect_single_xcscheme_for_untrusted_actions(p)?;
        }
        for p in &xcodegen_files {
            let mut dirs = candidate_dirs.clone();
            if let Some(parent) = p.parent() {
                push_unique_dir(&mut dirs, parent.to_path_buf());
            }
            inspect_single_xcodegen_yml(p, src_dir, &dirs, policy_context)?;
        }
        // Check Xcode's implicit default rpath paths against every `SRCROOT` / `repo_root` so a
        // regular file like `<projectDirPath>/executable_path/Frameworks` cannot be expanded even
        // when `.pbxproj` omits `LD_RUNPATH_SEARCH_PATHS`.
        check_dirs_for_default_rpath_files(&candidate_dirs, policy_context)?;
    } else {
        // Tier B (`HostedEphemeralVm`): authenticated tenant own-repo inside a disposable `--once`
        // VM. Permit normal `PBXShellScriptBuildPhase` and Swift Macros/Plugins while strictly
        // enforcing workspace path confinement across `.pbxproj`, `.xcconfig`, `.xcworkspace`,
        // `project.yml`, and all symlinks checked above.
        for p in &pbxproj_files {
            inspect_single_pbxproj_confinement_only(
                p,
                src_dir,
                &mut candidate_dirs,
                &mut base_config_files,
                policy_context,
            )?;
        }
        for p in &base_config_files {
            push_unique_dir(&mut xcconfig_files, p.clone());
        }
        for p in &xcconfig_files {
            inspect_single_xcconfig_confinement_only(p, src_dir)?;
        }
        for p in &xcworkspacedata_files {
            inspect_single_xcworkspacedata(p, src_dir, policy_context)?;
        }
        for p in &xcodegen_files {
            inspect_single_xcodegen_yml_confinement_only(p, src_dir, policy_context)?;
        }
    }

    Ok(candidate_dirs)
}
