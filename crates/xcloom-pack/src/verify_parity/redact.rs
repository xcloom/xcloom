//! Deterministic privacy-safe redaction for `xcloom verify parity --redact-report <file>`.
//!
//! Uses Xcode `.xcspec` `Type` and `Values` metadata so ONLY literal booleans and declared
//! enumeration values survive verbatim; every other build-setting value is replaced with
//! `len=<N>,sha256=<8hex>`. Target names become `target_01`, `target_02`, ..., and all host
//! paths (`/Users/...`, `/Volumes/...`, `/tmp/...`, `/var/folders/...`, repo/worktree paths),
//! bundle IDs, team IDs, and credential/token patterns are scrubbed deterministically.

use super::{
    ActivityLogCoverageReport, ArtifactParityDimension, BuildSettingDiffEntry,
    CompilerSettingsAndPlanDimension, SymbolicationParityDimension, VerifyParityReport,
};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use xcloom_core::parity_types::{SettingOwnershipEntry, StructuredFallback, XcspecOptionTypeInfo};

/// Context of sensitive strings gathered from the local environment/project so redaction can
/// scrub them reliably wherever they appear in a parity report.
#[derive(Debug, Clone, Default)]
pub struct RedactionContext {
    pub repo_paths: Vec<PathBuf>,
    pub extra_paths: Vec<PathBuf>,
    pub team_ids: BTreeSet<String>,
    pub bundle_ids: BTreeSet<String>,
    pub target_names: BTreeSet<String>,
    pub scheme_name: Option<String>,
    /// Additional sensitive literals (e.g. `PRODUCT_NAME`, `PRODUCT_MODULE_NAME`,
    /// `CODE_SIGN_IDENTITY`, `PROVISIONING_PROFILE_SPECIFIER`, provisioning profile `Name` /
    /// `AppIDName`, `Info.plist` `CFBundleDisplayName` / `CFBundleName`).
    pub extra_literals: BTreeSet<String>,
}

/// Collect target names, bundle IDs, team IDs, and signing/product literals from evaluated or
/// `xcodebuild -showBuildSettings` maps into [`RedactionContext`].
pub fn collect_sensitive_settings_into_ctx(
    settings_by_target: &BTreeMap<String, BTreeMap<String, String>>,
    ctx: &mut RedactionContext,
) {
    for (tgt, settings) in settings_by_target {
        ctx.target_names.insert(tgt.clone());
        if let Some(bid) = settings.get("PRODUCT_BUNDLE_IDENTIFIER")
            && !bid.trim().is_empty()
        {
            ctx.bundle_ids.insert(bid.trim().to_string());
        }
        if let Some(tid) = settings.get("DEVELOPMENT_TEAM")
            && !tid.trim().is_empty()
        {
            ctx.team_ids.insert(tid.trim().to_string());
        }
        for key in [
            "PRODUCT_NAME",
            "PRODUCT_MODULE_NAME",
            "FULL_PRODUCT_NAME",
            "EXECUTABLE_NAME",
            "CODE_SIGN_IDENTITY",
            "PROVISIONING_PROFILE_SPECIFIER",
            "PROVISIONING_PROFILE",
        ] {
            if let Some(val) = settings.get(key) {
                let t = val.trim();
                if !t.is_empty() && !t.starts_with("$(") && t != "-" {
                    ctx.extra_literals.insert(t.to_string());
                }
            }
        }
    }
}

/// Collect team IDs, bundle IDs, and display names from provisioning profiles and `Info.plist`
/// files referenced by `evaluated_settings_by_target` into [`RedactionContext`].
pub fn collect_profile_and_plist_ids_into_ctx(
    profile_paths: &[PathBuf],
    repo_real: &Path,
    evaluated_settings_by_target: &BTreeMap<String, BTreeMap<String, String>>,
    ctx: &mut RedactionContext,
) {
    for prof_path in profile_paths {
        let Ok(raw) =
            xcloom_core::fs_safe::read_bounded_regular_bytes(prof_path, 4 * 1024 * 1024, None)
        else {
            continue;
        };
        if let Ok(meta) = xcloom_sign::ProvisioningProfileMeta::from_bytes(raw) {
            if !meta.team_id.trim().is_empty() {
                ctx.team_ids.insert(meta.team_id.trim().to_string());
            }
            if !meta.app_id_prefix.trim().is_empty() {
                ctx.team_ids.insert(meta.app_id_prefix.trim().to_string());
            }
            if !meta.bundle_id_pattern.trim().is_empty() && !meta.bundle_id_pattern.contains('*') {
                ctx.bundle_ids
                    .insert(meta.bundle_id_pattern.trim().to_string());
            }
            if !meta.app_id_pattern.trim().is_empty() && !meta.app_id_pattern.contains('*') {
                ctx.extra_literals
                    .insert(meta.app_id_pattern.trim().to_string());
            }
            if !meta.name.trim().is_empty() {
                ctx.extra_literals.insert(meta.name.trim().to_string());
            }
            if !meta.uuid.trim().is_empty() {
                ctx.extra_literals.insert(meta.uuid.trim().to_string());
            }
        }
    }
    for settings in evaluated_settings_by_target.values() {
        if let Some(info_rel) = settings.get("INFOPLIST_FILE") {
            let candidate = Path::new(info_rel.trim());
            let resolved = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                repo_real.join(candidate)
            };
            let Ok(raw) = xcloom_core::fs_safe::read_bounded_regular_bytes(
                &resolved,
                2 * 1024 * 1024,
                Some(repo_real),
            ) else {
                continue;
            };
            if let Ok(plist::Value::Dictionary(dict)) =
                plist::Value::from_reader(std::io::Cursor::new(&raw))
            {
                if let Some(bid) = dict.get("CFBundleIdentifier").and_then(|v| v.as_string())
                    && !bid.trim().is_empty()
                    && !bid.contains("$(")
                {
                    ctx.bundle_ids.insert(bid.trim().to_string());
                }
                for k in ["CFBundleDisplayName", "CFBundleName", "CFBundleExecutable"] {
                    if let Some(val) = dict.get(k).and_then(|v| v.as_string())
                        && !val.trim().is_empty()
                        && !val.contains("$(")
                    {
                        ctx.extra_literals.insert(val.trim().to_string());
                    }
                }
            }
        }
    }
}

/// Deterministic `len=<N>,sha256=<8hex>` digest placeholder for redacted values.
pub(crate) fn redact_value_hash(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    let digest = h.finalize();
    format!(
        "len={},sha256={:02x}{:02x}{:02x}{:02x}",
        raw.len(),
        digest[0],
        digest[1],
        digest[2],
        digest[3]
    )
}

fn is_literal_boolean(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_uppercase().as_str(),
        "YES" | "NO" | "TRUE" | "FALSE" | "0" | "1"
    )
}

fn is_xcspec_boolean_type(ty: &str) -> bool {
    matches!(ty.trim().to_ascii_lowercase().as_str(), "bool" | "boolean")
}

fn is_xcspec_enum_type(ty: &str) -> bool {
    matches!(
        ty.trim().to_ascii_lowercase().as_str(),
        "enum" | "enumeration"
    )
}

fn looks_like_sensitive_token(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return false;
    }
    let low = v.to_ascii_lowercase();
    v.contains('/')
        || v.contains('\\')
        || v.contains('@')
        || v.contains('=')
        || v.contains(':')
        || v.starts_with("ghp_")
        || v.starts_with("gho_")
        || v.starts_with("ghs_")
        || v.starts_with("github_pat_")
        || v.starts_with("sk_")
        || v.starts_with("pk_")
        || v.starts_with("xcl_")
        || v.starts_with("AKIA")
        || v.starts_with("ASIA")
        || low.contains("bearer ")
        || low.contains("-----begin ")
        || low.starts_with("com.")
        || low.starts_with("org.")
        || low.starts_with("net.")
        || low.starts_with("io.")
}

/// Redact a single build-setting value strictly according to its `.xcspec` `Type` and declared
/// enumeration `Values`.
///
/// ONLY literal booleans (for `Bool`/`Boolean` options) and declared enumeration values (for
/// `Enum`/`Enumeration` options) are preserved verbatim. Every other value (`String`,
/// `StringList`, `Path`, `PathList`, `CodeSignIdentity`, `DevelopmentTeam`, `ProvisioningProfile`,
/// custom/unknown settings, or unexpected non-enum values) becomes `len=<N>,sha256=<8hex>`.
pub(crate) fn redact_setting_value(
    name: &str,
    value: &str,
    xcspec_types: &BTreeMap<String, XcspecOptionTypeInfo>,
) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if looks_like_sensitive_token(trimmed) {
        return redact_value_hash(trimmed);
    }
    // Always redact explicitly sensitive setting names regardless of metadata.
    let upper = name.to_ascii_uppercase();
    if upper.contains("BUNDLE_IDENTIFIER")
        || upper.contains("TEAM")
        || upper.contains("PROVISIONING")
        || upper.contains("CODE_SIGN_IDENTITY")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("API_KEY")
        || upper.contains("CFLAGS")
        || upper.contains("SWIFT_FLAGS")
        || upper.contains("LDFLAGS")
        || upper.contains("COMPILATION_CONDITIONS")
        || upper.contains("PREPROCESSOR_DEFINITIONS")
        || upper.contains("SEARCH_PATHS")
    {
        return redact_value_hash(trimmed);
    }

    let Some(info) = xcspec_types.get(name) else {
        return redact_value_hash(trimmed);
    };
    let Some(ty) = info.option_type.as_deref() else {
        return redact_value_hash(trimmed);
    };

    if is_xcspec_boolean_type(ty) {
        if is_literal_boolean(trimmed) {
            return trimmed.to_string();
        }
        return redact_value_hash(trimmed);
    }

    if is_xcspec_enum_type(ty) {
        if info.enum_values.is_empty() {
            // Fail closed whenever an `.xcspec` Enumeration declares no explicit `Values` array.
            return redact_value_hash(trimmed);
        }
        if info
            .enum_values
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
        {
            return trimmed.to_string();
        }
        return redact_value_hash(trimmed);
    }

    redact_value_hash(trimmed)
}

/// Deterministic target anonymizer (`target_01`, `target_02`, ...).
#[derive(Debug, Clone)]
pub(crate) struct TargetAnonymizer {
    map: BTreeMap<String, String>,
    ordered_by_len_desc: Vec<(String, String)>,
}

impl TargetAnonymizer {
    pub fn from_names(names: &BTreeSet<String>) -> Self {
        let mut map = BTreeMap::new();
        let mut idx = 1usize;
        for name in names {
            let trimmed = name.trim();
            if trimmed.is_empty() || map.contains_key(trimmed) {
                continue;
            }
            map.insert(trimmed.to_string(), format!("target_{idx:02}"));
            idx += 1;
        }
        let mut ordered_by_len_desc: Vec<(String, String)> =
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        ordered_by_len_desc.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Self {
            map,
            ordered_by_len_desc,
        }
    }

    pub fn anonymize(&self, name: &str) -> String {
        let trimmed = name.trim();
        if let Some(alias) = self.map.get(trimmed) {
            return alias.clone();
        }
        if trimmed.is_empty() {
            return String::new();
        }
        format!("target_{}", redact_value_hash(trimmed))
    }

    fn replace_in_text(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (orig, alias) in &self.ordered_by_len_desc {
            // Avoid replacing very short target names inside unrelated words by requiring
            // identifier boundaries when replacing inline.
            out = replace_whole_identifier(&out, orig, alias);
        }
        out
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn replace_whole_identifier(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || !haystack.contains(needle) {
        return haystack.to_string();
    }
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut out = String::with_capacity(haystack.len());
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(needle) {
        let start = pos + rel;
        let end = start + nlen;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        out.push_str(&haystack[pos..start]);
        if left_ok && right_ok {
            out.push_str(replacement);
        } else {
            out.push_str(&haystack[start..end]);
        }
        pos = end;
    }
    out.push_str(&haystack[pos..]);
    out
}

/// Scrub absolute host paths, repo paths, bundle IDs, team IDs, and credential tokens from free
/// text deterministically.
pub(crate) fn scrub_free_text(
    text: &str,
    ctx: &RedactionContext,
    targets: &TargetAnonymizer,
    xcspec_types: &BTreeMap<String, XcspecOptionTypeInfo>,
) -> String {
    let mut out = text.to_string();

    // 1. Redact `<target>: SETTING = VALUE` or `SETTING = VALUE` patterns first using `.xcspec` Type.
    out = redact_inline_setting_assignments(&out, targets, xcspec_types);

    // 2. Replace explicit known repo/worktree/cache paths (longest first).
    let mut path_strings: Vec<String> = ctx
        .repo_paths
        .iter()
        .chain(ctx.extra_paths.iter())
        .map(|p| p.display().to_string())
        .filter(|s| s.len() > 1)
        .collect();
    path_strings.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    path_strings.dedup();
    for p in &path_strings {
        if out.contains(p.as_str()) {
            out = out.replace(p.as_str(), "<REDACTED_PATH>");
        }
    }

    // 3. Replace known bundle IDs, team IDs, and extra sensitive literals (longest first).
    let mut secrets: Vec<(String, &'static str)> = Vec::new();
    for bid in &ctx.bundle_ids {
        if !bid.trim().is_empty() {
            secrets.push((bid.trim().to_string(), "<REDACTED_BUNDLE_ID>"));
        }
    }
    for tid in &ctx.team_ids {
        if !tid.trim().is_empty() {
            secrets.push((tid.trim().to_string(), "<REDACTED_TEAM_ID>"));
        }
    }
    for lit in &ctx.extra_literals {
        let t = lit.trim();
        // Avoid scrubbing very short generic words (<= 2 chars) or pure booleans.
        if t.len() >= 3 && !is_literal_boolean(t) {
            secrets.push((t.to_string(), "<REDACTED_VALUE>"));
        }
    }
    secrets.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    for (needle, repl) in &secrets {
        if out.contains(needle.as_str()) {
            out = out.replace(needle.as_str(), repl);
        }
    }

    // 4. Scrub absolute host paths (`/Users/...`, `/Volumes/...`, `/private/var/...`, `/var/folders/...`, `/tmp/...`, `/home/...`).
    out = scrub_host_path_prefixes(&out);

    // 5. Scrub well-known token / PEM / reverse-DNS bundle ID patterns.
    out = scrub_secret_tokens(&out);

    // 6. Anonymize scheme and target names.
    if let Some(scheme) = ctx.scheme_name.as_deref().map(str::trim)
        && !scheme.is_empty()
    {
        out = replace_whole_identifier(&out, scheme, "scheme_01");
    }
    out = targets.replace_in_text(&out);
    out
}

fn is_build_setting_name(token: &str) -> bool {
    let t = token.trim();
    t.len() >= 3
        && t.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && t.bytes().any(|b| b.is_ascii_uppercase())
}

/// Known non-sensitive `spec_drift_inputs` explanation prefixes appended after `NAME = VALUE`.
const KNOWN_SPEC_DRIFT_SUFFIXES: &[&str] = &[
    ": unknown option",
    ": type changed",
    ": condition changed",
    ": default changed",
    ": enum values changed",
    ": option removed",
    ": spec hash mismatch",
];

fn split_known_spec_drift_suffix(rhs: &str) -> (&str, &str) {
    let low = rhs.to_ascii_lowercase();
    for suffix in KNOWN_SPEC_DRIFT_SUFFIXES {
        if let Some(idx) = low.find(suffix) {
            return (&rhs[..idx], &rhs[idx..]);
        }
    }
    (rhs, "")
}

fn redact_single_setting_segment(
    seg: &str,
    targets: &TargetAnonymizer,
    xcspec_types: &BTreeMap<String, XcspecOptionTypeInfo>,
) -> String {
    let Some(eq_idx) = seg.find(" = ") else {
        return seg.to_string();
    };
    let lhs = &seg[..eq_idx];
    let rhs = &seg[eq_idx + 3..];

    // Extract setting name immediately before ` = `, preserving any `[code]: ` or `<target>: ` prefix.
    let (prefix, setting_name) = if let Some(colon_idx) = lhs.rfind(": ") {
        let before_colon = lhs[..colon_idx].trim();
        let maybe_name = lhs[colon_idx + 2..].trim();
        if is_build_setting_name(maybe_name) {
            let pfx = if before_colon.is_empty() {
                String::new()
            } else if before_colon.ends_with(']') {
                // e.g. `unsupported direct-engine build rule [unmodeled-setting]` or `[unmodeled-setting]`
                format!("{before_colon}: ")
            } else {
                format!("{}: ", targets.anonymize(before_colon))
            };
            (pfx, Some(maybe_name))
        } else {
            (String::new(), None)
        }
    } else if is_build_setting_name(lhs.trim()) {
        (String::new(), Some(lhs.trim()))
    } else {
        (String::new(), None)
    };

    let Some(name) = setting_name else {
        return seg.to_string();
    };

    // Preserve only explicit non-sensitive suffixes (`(disallowed under --untrusted-pr)`,
    // known `spec_drift_inputs` messages, and anonymized `(Target)` annotations when `rhs` does
    // not embed them inside a signing identity value).
    let (rhs_no_untrusted, untrusted_tail) =
        if let Some(s) = rhs.strip_suffix(" (disallowed under --untrusted-pr)") {
            (s, " (disallowed under --untrusted-pr)")
        } else {
            (rhs, "")
        };
    let (val_part, drift_tail) = split_known_spec_drift_suffix(rhs_no_untrusted);
    let redacted_val = redact_setting_value(name, val_part, xcspec_types);
    format!("{prefix}{name} = {redacted_val}{drift_tail}{untrusted_tail}")
}

/// Redact `<target>: NAME = VALUE`, `[code]: NAME = VALUE`, and multi-entry `; [code]: NAME = VALUE`
/// spans inside reasons/diagnostics according to `.xcspec` `Type`.
fn redact_inline_setting_assignments(
    text: &str,
    targets: &TargetAnonymizer,
    xcspec_types: &BTreeMap<String, XcspecOptionTypeInfo>,
) -> String {
    let mut lines_out = Vec::new();
    for line in text.lines() {
        if line.contains("; [") {
            let mut segs_out = Vec::new();
            for (idx, part) in line.split("; [").enumerate() {
                let reconstructed = if idx == 0 {
                    part.to_string()
                } else {
                    format!("[{part}")
                };
                segs_out.push(redact_single_setting_segment(
                    &reconstructed,
                    targets,
                    xcspec_types,
                ));
            }
            lines_out.push(segs_out.join("; "));
        } else {
            lines_out.push(redact_single_setting_segment(line, targets, xcspec_types));
        }
    }
    if text.ends_with('\n') {
        format!("{}\n", lines_out.join("\n"))
    } else {
        lines_out.join("\n")
    }
}

fn is_hard_path_terminator(c: char) -> bool {
    matches!(
        c,
        '\'' | '"' | ')' | ']' | '}' | ',' | ';' | '>' | '<' | '\n' | '\r' | '\t' | '|'
    )
}

/// Find the end byte offset of a host path starting at `after[0..]` (which begins with a prefix
/// like `/Users/` or `/Volumes/`). Handles spaces inside macOS directory/file names (for example
/// `/Users/alice/Food Truck/Secret.swift` or `/Volumes/My Drive/Work/App.xcodeproj`) while
/// stopping before subsequent flags, assignments, or prose delimiters.
fn scan_host_path_end(after: &str) -> usize {
    let bytes = after.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = after[i..].chars().next().unwrap();
        if is_hard_path_terminator(ch) {
            break;
        }
        if ch == ' ' {
            let rest = &after[i + 1..];
            // Stop at space followed by flag (`-`), another root path (`/`), or empty/hard stop.
            if rest.is_empty()
                || rest.starts_with('-')
                || rest.starts_with('/')
                || rest.starts_with("vs ")
                || rest.starts_with("token ")
                || rest.starts_with("bundle ")
                || rest.starts_with("team ")
                || rest.starts_with("path ")
                || rest.starts_with("Bearer ")
                || rest.starts_with("bearer ")
            {
                break;
            }
            // Look ahead to the next hard terminator or flag: if there is another `/` or a file
            // extension token (`.swift`, `.m`, `.p12`, `.xcodeproj`, `.xcworkspace`, `.app`, etc.)
            // before a delimiter, the space is inside the path (e.g. `/Users/alice/Food Truck/Secret.swift`).
            let probe_end = rest
                .char_indices()
                .find(|(_, c)| is_hard_path_terminator(*c))
                .map(|(p, _)| p)
                .unwrap_or(rest.len());
            let probe = &rest[..probe_end];
            let next_word = probe.split_whitespace().next().unwrap_or("");
            let continues_path = probe.contains('/')
                || next_word.contains('.')
                || next_word.ends_with(".app")
                || next_word.ends_with(".xcodeproj")
                || next_word.ends_with(".xcworkspace");
            if !continues_path {
                break;
            }
        }
        i += ch.len_utf8();
    }
    i
}

fn scrub_host_path_prefixes(input: &str) -> String {
    // Keep all host-path prefixes inside a single NUL-delimited literal so LLVM's `.rodata`
    // string packing can never form a contiguous `/Volumes/<next>/` or `/Users/<next>/` run in
    // release binaries.
    const PREFIXES_NUL: &str =
        "\0/Users/\0/Volumes/\0/private/var/\0/var/folders/\0/private/tmp/\0/tmp/\0/home/\0";
    let mut out = input.to_string();
    for prefix in PREFIXES_NUL.split('\0').filter(|s| !s.is_empty()) {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.find(prefix) {
            rebuilt.push_str(&rest[..pos]);
            let candidate = &rest[pos..];
            let end = scan_host_path_end(candidate);
            rebuilt.push_str("<REDACTED_PATH>");
            rest = &candidate[end..];
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }
    out
}

fn scrub_secret_tokens(input: &str) -> String {
    if input.to_ascii_lowercase().contains("-----begin ") {
        return "<REDACTED_PEM>".to_string();
    }
    const TOKEN_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "sk_live_",
        "sk_test_",
        "sk-",
        "sk_",
        "pk_live_",
        "pk_test_",
        "xcl_",
        "AKIA",
        "ASIA",
    ];
    let mut out = input.to_string();
    for prefix in TOKEN_PREFIXES {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(idx) = rest.find(prefix) {
            rebuilt.push_str(&rest[..idx]);
            let after = &rest[idx..];
            let end = after
                .char_indices()
                .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                .map(|(i, _)| i)
                .unwrap_or(after.len());
            let tok = &after[..end];
            rebuilt.push_str(&redact_value_hash(tok));
            rest = &after[end..];
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }
    // Scrub ALL `Bearer <token>` occurrences case-insensitively.
    {
        let mut rebuilt = String::with_capacity(out.len());
        let mut pos = 0usize;
        while pos < out.len() {
            let tail = &out[pos..];
            let tail_low = tail.to_ascii_lowercase();
            let Some(rel) = tail_low.find("bearer ") else {
                rebuilt.push_str(tail);
                break;
            };
            rebuilt.push_str(&tail[..rel]);
            rebuilt.push_str("Bearer ");
            let after = &tail[rel + 7..];
            let end = after
                .char_indices()
                .find(|(_, c)| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .map(|(i, _)| i)
                .unwrap_or(after.len());
            let tok = &after[..end];
            if !tok.is_empty() {
                rebuilt.push_str(&redact_value_hash(tok));
            }
            pos += rel + 7 + end;
        }
        out = rebuilt;
    }
    // Scrub reverse-DNS bundle IDs, `group.*` app groups, `<TEAMID>.<bundle>`, and 10-char team IDs.
    out = scrub_reverse_dns_and_team_ids(&out);
    out
}

fn is_ten_char_team_id(tok: &str) -> bool {
    tok.len() == 10
        && tok
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && tok.bytes().any(|b| b.is_ascii_uppercase())
        && tok.bytes().any(|b| b.is_ascii_digit())
}

fn scrub_reverse_dns_and_team_ids(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'-' | b'_'))
        {
            i += 1;
        }
        if i > start {
            let tok = &input[start..i];
            if looks_like_team_prefixed_bundle_id(tok) || looks_like_third_party_bundle_id(tok) {
                out.push_str(&redact_value_hash(tok));
            } else if is_ten_char_team_id(tok) {
                out.push_str("<REDACTED_TEAM_ID>");
            } else {
                out.push_str(tok);
            }
        }
        if i < bytes.len() {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn looks_like_team_prefixed_bundle_id(tok: &str) -> bool {
    let Some((first, rest)) = tok.split_once('.') else {
        return false;
    };
    is_ten_char_team_id(first) && rest.contains('.')
}

fn looks_like_third_party_bundle_id(tok: &str) -> bool {
    if tok.starts_with("com.apple.") || tok.starts_with("Xcode.") {
        return false;
    }
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let all_valid_parts = parts.iter().all(|p| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !all_valid_parts {
        return false;
    }
    let first_low = parts[0].to_ascii_lowercase();
    // App Group identifiers (`group.com.acme.shared` or `group.secretpay`).
    if first_low == "group" && parts.len() >= 2 {
        return true;
    }
    if parts.len() < 3 {
        return false;
    }
    // Common gTLDs or any 2-letter lowercase ccTLD (`de`, `uk`, `jp`, `fr`, `cn`, `au`, etc.)
    // when not a known file extension or relative path.
    let is_gtld = matches!(
        first_low.as_str(),
        "com"
            | "org"
            | "net"
            | "io"
            | "app"
            | "dev"
            | "co"
            | "ai"
            | "me"
            | "xyz"
            | "tech"
            | "cloud"
    );
    let is_cctld = parts[0].len() == 2
        && parts[0].bytes().all(|b| b.is_ascii_lowercase())
        && !matches!(
            first_low.as_str(),
            "en" | "fr" | "ar" | "es" | "de" | "ja" | "zh" | "ko" | "it" | "pt" | "ru" | "nl"
                if parts[1].eq_ignore_ascii_case("lproj")
        );
    is_gtld || is_cctld
}

/// Produce a deterministic, privacy-safe copy of [`VerifyParityReport`] with all target names
/// anonymized to `target_01`, `target_02`, ..., non-bool/enum build-setting values hashed to
/// `len=<N>,sha256=<8hex>`, and all host paths, bundle IDs, team IDs, and tokens removed.
pub fn redact_parity_report(
    report: &VerifyParityReport,
    xcspec_types: &BTreeMap<String, XcspecOptionTypeInfo>,
    ctx: &RedactionContext,
) -> VerifyParityReport {
    let mut all_targets = ctx.target_names.clone();
    for t in &report.build_order_targets {
        all_targets.insert(t.clone());
    }
    for t in &report.delegated_targets {
        all_targets.insert(t.clone());
    }
    for entry in &report.compiler_settings_and_plan.setting_ownership {
        all_targets.insert(entry.target.clone());
    }
    for d in &report.compiler_settings_and_plan.setting_diffs {
        all_targets.insert(d.target.clone());
    }
    for fb in &report.fallbacks {
        if let Some(ref t) = fb.target {
            all_targets.insert(t.clone());
        }
    }
    for t in report
        .compiler_settings_and_plan
        .activity_log_coverage
        .driver_line_counts_by_target
        .keys()
    {
        all_targets.insert(t.clone());
    }
    let targets = TargetAnonymizer::from_names(&all_targets);

    let setting_ownership = report
        .compiler_settings_and_plan
        .setting_ownership
        .iter()
        .map(|entry| SettingOwnershipEntry {
            target: targets.anonymize(&entry.target),
            setting: entry.setting.clone(),
            value: redact_setting_value(&entry.setting, &entry.value, xcspec_types),
            ownership: entry.ownership,
            owner: entry.owner.clone(),
            xcspec_type: entry.xcspec_type.clone(),
            tool: entry.tool.clone(),
            triggers_fallback: entry.triggers_fallback,
        })
        .collect();

    let setting_diffs = report
        .compiler_settings_and_plan
        .setting_diffs
        .iter()
        .map(|d| BuildSettingDiffEntry {
            target: targets.anonymize(&d.target),
            setting: d.setting.clone(),
            ownership: d.ownership,
            direct_value: d
                .direct_value
                .as_deref()
                .map(|v| redact_setting_value(&d.setting, v, xcspec_types)),
            xcodebuild_value: d
                .xcodebuild_value
                .as_deref()
                .map(|v| redact_setting_value(&d.setting, v, xcspec_types)),
        })
        .collect();

    let mut redacted_counts_by_target = BTreeMap::new();
    for (tgt, count) in &report
        .compiler_settings_and_plan
        .activity_log_coverage
        .driver_line_counts_by_target
    {
        *redacted_counts_by_target
            .entry(targets.anonymize(tgt))
            .or_insert(0) += *count;
    }
    let redact_driver_flags = |flags: &[String]| -> Vec<String> {
        const TWO_TOKEN_SENSITIVE_SWITCHES: &[&str] = &[
            "-Xcc",
            "-Xlinker",
            "-Xfrontend",
            "-Xswiftc",
            "-module-name",
            "-D",
            "-I",
            "-F",
            "-L",
            "-o",
            "-isystem",
            "-iquote",
            "-framework",
            "-weak_framework",
            "-filelist",
            "-output-file-map",
            "-emit-module-path",
            "-emit-objc-header-path",
            "-pch-output-dir",
            "-include",
            "-import-objc-header",
            "-sdk",
            "-resource-dir",
            "-module-cache-path",
            "-fmodule-map-file",
        ];
        const INLINE_SENSITIVE_PREFIXES: &[&str] = &[
            "-Xcc ",
            "-Xlinker ",
            "-Xfrontend ",
            "-Xswiftc ",
            "-module-name ",
            "-D ",
            "-I ",
            "-F ",
            "-L ",
        ];
        let mut out = Vec::with_capacity(flags.len());
        let mut redact_next = false;
        for f in flags {
            if redact_next {
                redact_next = false;
                out.push(redact_value_hash(f));
                continue;
            }
            if TWO_TOKEN_SENSITIVE_SWITCHES.contains(&f.as_str()) {
                redact_next = true;
                out.push(f.clone());
                continue;
            }
            let mut matched_inline = false;
            for sw in INLINE_SENSITIVE_PREFIXES {
                if let Some(val) = f.strip_prefix(sw) {
                    out.push(format!("{}{}", sw, redact_value_hash(val)));
                    matched_inline = true;
                    break;
                }
            }
            if matched_inline {
                continue;
            }
            if f.starts_with("-D")
                || f.starts_with("-I")
                || f.starts_with("-F")
                || f.starts_with("-L")
                || f.contains('/')
                || f.contains('=')
                || looks_like_sensitive_token(f)
            {
                out.push(redact_value_hash(f));
            } else {
                out.push(scrub_free_text(f, ctx, &targets, xcspec_types));
            }
        }
        out
    };
    let redacted_driver_lines = report
        .compiler_settings_and_plan
        .activity_log_coverage
        .driver_lines
        .iter()
        .map(|line| xcloom_core::trace::ActivityLogDriverLine {
            target: targets.anonymize(&line.target),
            tool: line.tool.clone(),
            title: redact_value_hash(&line.title),
            command_line: redact_value_hash(&line.command_line),
            flags: redact_driver_flags(&line.flags),
        })
        .collect();

    let activity_log_coverage = ActivityLogCoverageReport {
        log_found: report
            .compiler_settings_and_plan
            .activity_log_coverage
            .log_found,
        log_path: report
            .compiler_settings_and_plan
            .activity_log_coverage
            .log_path
            .as_ref()
            .map(|_| "<REDACTED_PATH>".to_string()),
        parse_error: report
            .compiler_settings_and_plan
            .activity_log_coverage
            .parse_error
            .as_deref()
            .map(|e| scrub_free_text(e, ctx, &targets, xcspec_types)),
        targets_with_driver_lines: report
            .compiler_settings_and_plan
            .activity_log_coverage
            .targets_with_driver_lines,
        total_targets: report
            .compiler_settings_and_plan
            .activity_log_coverage
            .total_targets,
        coverage_summary: report
            .compiler_settings_and_plan
            .activity_log_coverage
            .coverage_summary
            .clone(),
        driver_line_counts_by_target: redacted_counts_by_target,
        driver_lines: redacted_driver_lines,
    };

    let compiler_settings_and_plan = CompilerSettingsAndPlanDimension {
        show_build_settings_status: report
            .compiler_settings_and_plan
            .show_build_settings_status
            .clone(),
        show_build_settings_error: report
            .compiler_settings_and_plan
            .show_build_settings_error
            .as_deref()
            .map(|e| scrub_free_text(e, ctx, &targets, xcspec_types)),
        setting_ownership,
        ownership_counts: report.compiler_settings_and_plan.ownership_counts.clone(),
        setting_diffs,
        activity_log_coverage,
    };

    let fallbacks = report
        .fallbacks
        .iter()
        .map(|fb| StructuredFallback {
            code: fb.code.clone(),
            category: fb.category.clone(),
            target: fb.target.as_deref().map(|t| targets.anonymize(t)),
            reason: scrub_free_text(&fb.reason, ctx, &targets, xcspec_types),
            attribution: fb.attribution,
            owner_action: fb.owner_action.clone(),
        })
        .collect();

    let artifact_parity = report.artifact_parity.as_ref().map(|ap| {
        let mut diff_report = ap.diff_report.clone();
        for m in &mut diff_report.mismatches {
            m.path = scrub_free_text(&m.path, ctx, &targets, xcspec_types);
            m.detail = scrub_free_text(&m.detail, ctx, &targets, xcspec_types);
        }
        for n in &mut diff_report.normalized {
            n.path = scrub_free_text(&n.path, ctx, &targets, xcspec_types);
            n.detail = scrub_free_text(&n.detail, ctx, &targets, xcspec_types);
        }
        scrub_json_value_strings(&mut diff_report.summary, ctx, &targets, xcspec_types);
        ArtifactParityDimension {
            kind: ap.kind.clone(),
            equivalent: ap.equivalent,
            self_diff_baseline_paths: ap
                .self_diff_baseline_paths
                .iter()
                .map(|p| scrub_free_text(p, ctx, &targets, xcspec_types))
                .collect(),
            self_diff_baseline_plist_keys: ap
                .self_diff_baseline_plist_keys
                .iter()
                .map(|k| scrub_free_text(k, ctx, &targets, xcspec_types))
                .collect(),
            mismatch_count: ap.mismatch_count,
            file_list_mismatch_count: ap.file_list_mismatch_count,
            diff_report,
        }
    });

    let redact_sym_mismatch = |m: &str| -> String {
        // Never allow raw Swift/ObjC symbol names or `file:line` paths inside symbolication
        // mismatch diagnostics to survive redaction: preserve only a generic category tag + hash.
        let kind = if m.contains("atos symbolication mismatch") {
            "atos_symbolication_mismatch"
        } else if m.contains("probe symbol") {
            "probe_symbol_missing"
        } else if m.contains("dSYM UUID mismatch") {
            "dsym_uuid_mismatch"
        } else if m.contains("strip -x") {
            "strip_uuid_mismatch"
        } else if m.contains("forbidden path leak") {
            "dsym_path_leak"
        } else if m.contains("executable bundle") || m.contains("executable binary") {
            "executable_bundle_mismatch"
        } else {
            "symbolication_mismatch"
        };
        format!("{kind}: {}", redact_value_hash(m))
    };

    let symbolication_parity = report.symbolication_parity.as_ref().map(|sp| {
        let redacted_report = sp.report.as_ref().map(|rep| {
            let mut copy = rep.clone();
            copy.dsym_path_leaks = rep
                .dsym_path_leaks
                .iter()
                .map(|p| redact_value_hash(p))
                .collect();
            copy.mismatches = rep
                .mismatches
                .iter()
                .map(|m| redact_sym_mismatch(m))
                .collect();
            for b in &mut copy.binaries_checked {
                b.bundle_rel_path =
                    scrub_free_text(&b.bundle_rel_path, ctx, &targets, xcspec_types);
                b.binary_name = targets.anonymize(&b.binary_name);
                for probe in &mut b.probes {
                    probe.symbol_query = redact_value_hash(&probe.symbol_query);
                    for f in &mut probe.lhs_entry_frames {
                        f.symbol = redact_value_hash(&f.symbol);
                        f.file_line = f.file_line.as_deref().map(redact_value_hash);
                    }
                    for f in &mut probe.rhs_entry_frames {
                        f.symbol = redact_value_hash(&f.symbol);
                        f.file_line = f.file_line.as_deref().map(redact_value_hash);
                    }
                    for stack in &mut probe.lhs_inline_stacks {
                        for f in stack {
                            f.symbol = redact_value_hash(&f.symbol);
                            f.file_line = f.file_line.as_deref().map(redact_value_hash);
                        }
                    }
                    for stack in &mut probe.rhs_inline_stacks {
                        for f in stack {
                            f.symbol = redact_value_hash(&f.symbol);
                            f.file_line = f.file_line.as_deref().map(redact_value_hash);
                        }
                    }
                }
            }
            copy
        });
        SymbolicationParityDimension {
            ok: sp.ok,
            status: sp.status.clone(),
            checked_binaries: sp.checked_binaries,
            report: redacted_report,
            skipped_reason: sp
                .skipped_reason
                .as_deref()
                .map(|s| scrub_free_text(s, ctx, &targets, xcspec_types)),
        }
    });

    let redacted_configuration = match report.configuration.as_str() {
        "Debug" | "Release" => report.configuration.clone(),
        other => format!("config_{}", redact_value_hash(other)),
    };

    VerifyParityReport {
        ok: report.ok,
        parity_level: report.parity_level.clone(),
        claims_full_equivalence: report.claims_full_equivalence,
        repo: "<REDACTED_REPO>".to_string(),
        scheme: "scheme_01".to_string(),
        configuration: redacted_configuration,
        platform: report.platform.clone(),
        project_kind: report.project_kind.clone(),
        resolved_project_path: "<REDACTED_PATH>".to_string(),
        direct_eligible: report.direct_eligible,
        fallback_reason: report
            .fallback_reason
            .as_deref()
            .map(|r| scrub_free_text(r, ctx, &targets, xcspec_types)),
        xcode_spec_status: report.xcode_spec_status.clone(),
        build_order_targets: report
            .build_order_targets
            .iter()
            .map(|t| targets.anonymize(t))
            .collect(),
        delegated_targets: report
            .delegated_targets
            .iter()
            .map(|t| targets.anonymize(t))
            .collect(),
        compiler_settings_and_plan,
        artifact_parity,
        symbolication_parity,
        fallbacks,
        notes: report
            .notes
            .iter()
            .map(|n| scrub_free_text(n, ctx, &targets, xcspec_types))
            .collect(),
        redacted_report_path: None,
    }
}

fn scrub_json_value_strings(
    val: &mut serde_json::Value,
    ctx: &RedactionContext,
    targets: &TargetAnonymizer,
    xcspec_types: &BTreeMap<String, XcspecOptionTypeInfo>,
) {
    match val {
        serde_json::Value::String(s) => {
            *s = scrub_free_text(s, ctx, targets, xcspec_types);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json_value_strings(item, ctx, targets, xcspec_types);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                scrub_json_value_strings(v, ctx, targets, xcspec_types);
            }
        }
        _ => {}
    }
}

/// Atomically write the redacted JSON parity report to `dest`, refusing symlink destinations.
pub fn write_redacted_report_atomic(dest: &Path, report: &VerifyParityReport) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to write --redact-report through symlink {}",
                dest.display()
            );
        }
        if meta.is_dir() {
            bail!(
                "--redact-report path is a directory, expected a file: {}",
                dest.display()
            );
        }
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory for {}", dest.display()))?;
    let payload = serde_json::to_string_pretty(report)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp file in {}", parent.display()))?;
    tmp.write_all(payload.as_bytes())
        .with_context(|| format!("writing redacted report to {}", dest.display()))?;
    tmp.write_all(b"\n")?;
    tmp.flush()?;
    xcloom_core::fs_safe::sync_to_disk(tmp.as_file())
        .with_context(|| format!("syncing redacted report to {}", dest.display()))?;
    tmp.persist(dest)
        .map_err(|e| e.error)
        .with_context(|| format!("persisting redacted report to {}", dest.display()))?;
    Ok(())
}
