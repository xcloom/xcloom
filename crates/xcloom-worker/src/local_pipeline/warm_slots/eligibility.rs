//! Warm-slot eligibility scanning, symlink/path-escape checks, and `xcodebuild` argument
//! path absolutization.

use super::{should_skip_name, warm_slots_root, WarmSlotConfig, WarmSlotEligibility};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::fs_safe::{lexical_normalize, resolve_canonical_prefix};

/// Compute a relative path from `from_dir` to `to_target` (both canonicalized inside the same root).
pub(super) fn relative_path_between(from_dir: &Path, to_target: &Path) -> PathBuf {
    let from_comps: Vec<Component<'_>> = from_dir.components().collect();
    let to_comps: Vec<Component<'_>> = to_target.components().collect();
    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }
    let mut out = PathBuf::new();
    for _ in common..from_comps.len() {
        out.push("..");
    }
    for comp in &to_comps[common..] {
        out.push(comp.as_os_str());
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Known DerivedData / SDK / toolchain Xcode build variables whose `../` relative paths resolve
/// inside DerivedData or the Xcode SDK rather than escaping the repository source tree.
const SAFE_EXTERNAL_XCODE_VARS: &[&str] = &[
    "BUILT_PRODUCTS_DIR",
    "TARGET_BUILD_DIR",
    "DERIVED_FILE_DIR",
    "CONFIGURATION_BUILD_DIR",
    "CONFIGURATION_TEMP_DIR",
    "SDKROOT",
    "DEVELOPER_DIR",
    "PLATFORM_DIR",
    "TOOLCHAIN_DIR",
    "TEMP_DIR",
    "SYMROOT",
    "OBJROOT",
    "PODS_CONFIGURATION_BUILD_DIR",
    "PODS_BUILD_DIR",
];

fn strip_leading_xcode_var(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix("$(") {
        let (var, after) = rest.split_once(')')?;
        return Some((var, after));
    }
    if let Some(rest) = s.strip_prefix("${") {
        let (var, after) = rest.split_once('}')?;
        return Some((var, after));
    }
    if let Some(rest) = s.strip_prefix('$') {
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        if end > 0 {
            return Some((&rest[..end], &rest[end..]));
        }
    }
    None
}

fn strip_compiler_path_flag_prefix(token: &str) -> &str {
    for prefix in [
        "-fmodule-map-file=",
        "-iquote",
        "-isystem",
        "-I",
        "-F",
        "-L",
        "group:",
        "container:",
    ] {
        if let Some(rest) = token.strip_prefix(prefix)
            && !rest.is_empty()
        {
            return rest;
        }
    }
    token
}

/// Return `true` iff `raw_ref` (resolved relative to `base_dir`) may escape `canon_repo`.
/// Fails closed on unknown `$(VAR)/../...` expressions (such as `${PODS_ROOT}/../..`) while
/// accurately resolving `SRCROOT` / `SOURCE_ROOT` / `PROJECT_DIR` against `canon_repo` and
/// exempting DerivedData/SDK-only variables.
fn relative_ref_escapes_repo(base_dir: &Path, canon_repo: &Path, raw_ref: &str) -> bool {
    let trimmed = raw_ref.trim().trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | ';' | ',' | '(' | ')' | '[' | ']' | '{' | '}'
        )
    });
    let stripped =
        strip_compiler_path_flag_prefix(trimmed).trim_matches(|c| matches!(c, '"' | '\'' | ';'));
    if stripped.is_empty() || !stripped.contains("..") {
        return false;
    }
    // Ignore non-path double-dot tokens such as Swift range operators (`0..10`, `a...b`).
    let has_parent_segment = stripped == ".."
        || stripped.starts_with("../")
        || stripped.ends_with("/..")
        || stripped.contains("/../");
    if !has_parent_segment {
        return false;
    }
    // Mach-O dyld runtime rpath specifiers (`@executable_path/../../Frameworks`,
    // `@loader_path/../Frameworks`, `@rpath/...`) and URLs are never build-time repo escapes.
    if stripped.starts_with("@executable_path/")
        || stripped.starts_with("@loader_path/")
        || stripped.starts_with("@rpath/")
        || stripped.contains("://")
    {
        return false;
    }
    if let Some((var, after)) = strip_leading_xcode_var(stripped) {
        if matches!(var, "SRCROOT" | "SOURCE_ROOT" | "PROJECT_DIR") {
            let rel_part = after.trim_start_matches('/');
            if rel_part.is_empty() {
                return false;
            }
            let resolved = lexical_normalize(&canon_repo.join(rel_part));
            return !resolved.starts_with(canon_repo);
        }
        if SAFE_EXTERNAL_XCODE_VARS.contains(&var) {
            return false;
        }
        // Fail closed for other variable-prefixed parent traversals (e.g. `${PODS_ROOT}/../..`).
        return true;
    }
    if Path::new(stripped).is_absolute() {
        return false;
    }
    let resolved = lexical_normalize(&base_dir.join(stripped));
    !resolved.starts_with(canon_repo)
}

/// Tokenize text across quotes, whitespace, commas, semicolons, and brackets/parentheses,
/// returning candidate tokens that contain `..`.
fn extract_parent_ref_tokens(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = content.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    let lit = &content[start..i];
                    if lit.contains("..") {
                        let is_list_or_flags = lit.split_whitespace().any(|t| {
                            t == "$(inherited)"
                                || t == "${inherited}"
                                || t.starts_with("@executable_path/")
                                || t.starts_with("@loader_path/")
                                || t.starts_with("@rpath/")
                                || t.starts_with('-')
                        });
                        if !is_list_or_flags {
                            out.push(lit.to_string());
                        }
                        for sub in lit.split_whitespace() {
                            if sub.contains("..") {
                                out.push(sub.to_string());
                            }
                        }
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if b.is_ascii_whitespace()
            || matches!(
                b,
                b',' | b';' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'='
            )
        {
            i += 1;
        } else {
            let start = i;
            let mut paren_depth = 0u32;
            let mut brace_depth = 0u32;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                    paren_depth += 1;
                    i += 2;
                    continue;
                }
                if c == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    brace_depth += 1;
                    i += 2;
                    continue;
                }
                if c == b')' && paren_depth > 0 {
                    paren_depth -= 1;
                    i += 1;
                    continue;
                }
                if c == b'}' && brace_depth > 0 {
                    brace_depth -= 1;
                    i += 1;
                    continue;
                }
                if paren_depth == 0
                    && brace_depth == 0
                    && (c.is_ascii_whitespace()
                        || matches!(
                            c,
                            b',' | b';'
                                | b'('
                                | b')'
                                | b'['
                                | b']'
                                | b'{'
                                | b'}'
                                | b'='
                                | b'"'
                                | b'\''
                        ))
                {
                    break;
                }
                i += 1;
            }
            if i == start {
                i += 1;
                continue;
            }
            let tok = &content[start..i];
            if tok.contains("..") {
                out.push(tok.to_string());
            }
        }
    }
    out
}

fn scan_text_tokens_for_escape(raw: &str, base_dir: &Path, canon_repo: &Path) -> Option<String> {
    extract_parent_ref_tokens(raw)
        .into_iter()
        .find(|tok| relative_ref_escapes_repo(base_dir, canon_repo, tok))
}

fn is_swift_package_manifest(name: &str) -> bool {
    name == "Package.swift" || (name.starts_with("Package@swift-") && name.ends_with(".swift"))
}

fn scan_xcloom_json_for_escape(path: &Path, parent: &Path, canon_repo: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    for key in ["project", "workspace", "workspace_root"] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str())
            && relative_ref_escapes_repo(parent, canon_repo, s)
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Scan `Package.swift` / `Package@swift-*.swift`, `*.xcodeproj/project.pbxproj`,
/// `*.xcworkspace/contents.xcworkspacedata`, `*.xcconfig`, `.xcloom.json`, and `project.yml`
/// for parent-relative (`../`) references escaping `canon_repo`, and check every symlink inside
/// `canon_repo` for targets escaping `canon_repo`.
fn scan_repo_for_escapes(canon_repo: &Path) -> Result<Option<String>> {
    let mut stack = vec![canon_repo.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                return Ok(Some(format!(
                    "unreadable directory '{}': {err}",
                    dir.display()
                )));
            }
        };
        let mut entries: Vec<PathBuf> = Vec::new();
        for ent in rd {
            entries.push(ent?.path());
        }
        entries.sort();

        for path in entries {
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.is_empty() || should_skip_name(&name) {
                continue;
            }
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("inspecting {}", path.display()))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                if let Some(reason) = check_symlink_escape(&path, canon_repo)? {
                    return Ok(Some(reason));
                }
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let parent = path.parent().unwrap_or(canon_repo);
            if is_swift_package_manifest(&name) {
                if let Ok(raw) = fs::read_to_string(&path)
                    && let Some(escaped) = scan_text_tokens_for_escape(&raw, parent, canon_repo)
                {
                    return Ok(Some(format!(
                        "{name} references parent-relative path '{escaped}' escaping repo_dir"
                    )));
                }
            } else if name.eq_ignore_ascii_case("project.xcproj") {
                return Ok(Some(
                    "cannot check project.xcproj paths for relocation".into(),
                ));
            } else if name == "project.pbxproj"
                && parent.extension().and_then(|e| e.to_str()) == Some("xcodeproj")
            {
                let proj_root = parent.parent().unwrap_or(canon_repo);
                if let Ok(raw) = fs::read_to_string(&path)
                    && let Some(escaped) = scan_text_tokens_for_escape(&raw, proj_root, canon_repo)
                {
                    return Ok(Some(format!(
                        "project.pbxproj references parent-relative path '{escaped}' escaping repo_dir"
                    )));
                }
            } else if name == "contents.xcworkspacedata"
                && parent.extension().and_then(|e| e.to_str()) == Some("xcworkspace")
            {
                let ws_root = parent.parent().unwrap_or(canon_repo);
                if let Ok(raw) = fs::read_to_string(&path)
                    && let Some(escaped) = scan_text_tokens_for_escape(&raw, ws_root, canon_repo)
                {
                    return Ok(Some(format!(
                        "contents.xcworkspacedata references parent-relative path '{escaped}' escaping repo_dir"
                    )));
                }
            } else if name.ends_with(".xcconfig") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    // Strip `//` comments per line before scanning xcconfig directives/flags.
                    let stripped: String = raw
                        .lines()
                        .map(|l| l.split("//").next().unwrap_or(l))
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let Some(escaped) =
                        scan_text_tokens_for_escape(&stripped, parent, canon_repo)
                    {
                        return Ok(Some(format!(
                            "{name} references parent-relative path '{escaped}' escaping repo_dir"
                        )));
                    }
                }
            } else if name == "project.yml" {
                if let Ok(raw) = fs::read_to_string(&path) {
                    let stripped: String = raw
                        .lines()
                        .filter(|l| !l.trim_start().starts_with('#'))
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let Some(escaped) =
                        scan_text_tokens_for_escape(&stripped, parent, canon_repo)
                    {
                        return Ok(Some(format!(
                            "project.yml references parent-relative path '{escaped}' escaping repo_dir"
                        )));
                    }
                }
            } else if name == ".xcloom.json"
                && let Some(escaped) = scan_xcloom_json_for_escape(&path, parent, canon_repo)
            {
                return Ok(Some(format!(
                    ".xcloom.json references parent-relative path '{escaped}' escaping repo_dir"
                )));
            }
        }
    }
    Ok(None)
}

pub(super) fn check_symlink_escape(link_path: &Path, canon_repo: &Path) -> Result<Option<String>> {
    let target = fs::read_link(link_path)
        .with_context(|| format!("reading symlink {}", link_path.display()))?;
    let rel_display = link_path
        .strip_prefix(canon_repo)
        .unwrap_or(link_path)
        .display()
        .to_string();
    let candidate = if target.is_absolute() {
        lexical_normalize(&target)
    } else {
        let parent = link_path.parent().unwrap_or(canon_repo);
        lexical_normalize(&parent.join(&target))
    };
    if !candidate.starts_with(canon_repo) {
        return Ok(Some(format!(
            "symlink '{rel_display}' targets '{}' outside repo_dir",
            target.display()
        )));
    }
    // Also verify canonical target when it exists (catches chained symlinks escaping repo_dir).
    if let Ok(canon_target) = fs::canonicalize(link_path)
        && !canon_target.starts_with(canon_repo)
    {
        return Ok(Some(format!(
            "symlink '{rel_display}' resolves to '{}' outside repo_dir",
            canon_target.display()
        )));
    }
    Ok(None)
}

/// Find the deepest existing ancestor of `path` and return its Unix device ID (`st_dev`).
#[cfg(unix)]
fn volume_device_id(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(meta) = fs::metadata(&cur) {
            return Some(meta.dev());
        }
        if !cur.pop() {
            return None;
        }
    }
}

#[cfg(not(unix))]
fn volume_device_id(_path: &Path) -> Option<u64> {
    None
}

/// Absolutize `archive_out` and path-valued `extra_xcode_args` against `caller_cwd` / `repo_real`
/// before changing `current_dir` into a warm slot `src/`. Returns `Err(reason)` if an opaque or
/// unresolvable relative path flag is present so the caller can safely bypass warm slots.
pub fn absolutize_xcodebuild_paths(
    caller_cwd: &Path,
    repo_real: &Path,
    archive_out: Option<&Path>,
    extra_xcode_args: &[String],
) -> std::result::Result<(Option<PathBuf>, Vec<String>), String> {
    let abs_archive = archive_out.map(|p| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            lexical_normalize(&caller_cwd.join(p))
        }
    });

    const PATH_VALUE_FLAGS: &[&str] = &[
        "-resultBundlePath",
        "-xcconfig",
        "-derivedDataPath",
        "-exportOptionsPlist",
        "-exportPath",
        "-archivePath",
        "-clonedSourcePackagesDirPath",
        "-packageCachePath",
        "-authenticationKeyPath",
    ];
    const PATH_SETTING_SUFFIXES: &[&str] = &["_DIR", "_PATH", "_FILE", "_PLIST", "_ROOT"];
    const PATH_SETTING_EXACT: &[&str] = &[
        "SYMROOT",
        "OBJROOT",
        "DSTROOT",
        "CODE_SIGN_ENTITLEMENTS",
        "GCC_PREFIX_HEADER",
        "SWIFT_OBJC_BRIDGING_HEADER",
    ];

    let mut out = Vec::with_capacity(extra_xcode_args.len());
    let mut i = 0;
    while i < extra_xcode_args.len() {
        let arg = &extra_xcode_args[i];
        if PATH_VALUE_FLAGS.contains(&arg.as_str()) {
            out.push(arg.clone());
            if let Some(val) = extra_xcode_args.get(i + 1) {
                let p = Path::new(val);
                if p.is_absolute() {
                    out.push(val.clone());
                } else {
                    let cwd_cand = lexical_normalize(&caller_cwd.join(p));
                    let repo_cand = lexical_normalize(&repo_real.join(p));
                    let chosen = if cwd_cand.exists() || !repo_cand.exists() {
                        cwd_cand
                    } else {
                        repo_cand
                    };
                    out.push(chosen.to_string_lossy().into_owned());
                }
                i += 2;
                continue;
            }
            return Err(format!("extra_xcode_args flag '{arg}' missing path value"));
        }
        if let Some((k, v)) = arg.split_once('=') {
            let key_base = k.split('[').next().unwrap_or(k).trim().to_ascii_uppercase();
            let is_path_setting = PATH_SETTING_EXACT.contains(&key_base.as_str())
                || PATH_SETTING_SUFFIXES
                    .iter()
                    .any(|suf| key_base.ends_with(suf));
            if is_path_setting && !v.is_empty() && !v.starts_with('/') && !v.starts_with('$') {
                if v.contains("..") {
                    return Err(format!(
                        "extra_xcode_args setting '{k}' contains relative parent path '{v}'"
                    ));
                }
                let p = Path::new(v);
                let cwd_cand = lexical_normalize(&caller_cwd.join(p));
                let repo_cand = lexical_normalize(&repo_real.join(p));
                let chosen = if cwd_cand.exists() {
                    cwd_cand
                } else if repo_cand.exists() {
                    repo_cand
                } else {
                    // Relative build setting that doesn't exist yet (e.g. project-relative INFOPLIST_FILE):
                    // keep untouched when it stays inside repo without `..`.
                    out.push(arg.clone());
                    i += 1;
                    continue;
                };
                out.push(format!("{k}={}", chosen.to_string_lossy()));
                i += 1;
                continue;
            }
            out.push(arg.clone());
            i += 1;
            continue;
        }
        // Unknown `-flag <relative-path>` containing `./` or `../`: fail closed to in-place.
        if arg.starts_with('-')
            && let Some(next) = extra_xcode_args.get(i + 1)
            && !next.starts_with('-')
            && (next.starts_with("./") || next.starts_with("../") || next.contains("/../"))
        {
            return Err(format!(
                "extra_xcode_args flag '{arg}' carries relative path '{next}'"
            ));
        }
        out.push(arg.clone());
        i += 1;
    }

    Ok((abs_archive, out))
}

/// Determine whether a local `xcodebuild` run is eligible for fixed-path warm build slots.
/// Fails closed to [`WarmSlotEligibility::Bypass`] with a clear reason on any unsafe layout.
pub fn check_warm_slot_eligibility(
    repo_dir: &Path,
    cache_dir: &Path,
    workspace_root: Option<&Path>,
    cfg: &WarmSlotConfig,
    untrusted_pr: bool,
    derived_data_override: bool,
) -> WarmSlotEligibility {
    check_warm_slot_eligibility_with_platform(
        repo_dir,
        cache_dir,
        workspace_root,
        cfg,
        untrusted_pr,
        derived_data_override,
        cfg!(target_os = "macos"),
    )
}

pub(crate) fn check_warm_slot_eligibility_with_platform(
    repo_dir: &Path,
    cache_dir: &Path,
    workspace_root: Option<&Path>,
    cfg: &WarmSlotConfig,
    untrusted_pr: bool,
    derived_data_override: bool,
    is_macos: bool,
) -> WarmSlotEligibility {
    if !is_macos {
        return WarmSlotEligibility::Bypass(
            "unsupported platform: warm build slots require macOS".to_string(),
        );
    }
    if !cfg.enabled {
        return WarmSlotEligibility::Bypass(
            "disabled via --no-warm-slots or XCLOOM_WARM_SLOTS=0".to_string(),
        );
    }
    if untrusted_pr {
        return WarmSlotEligibility::Bypass("disabled under --untrusted-pr".to_string());
    }
    if derived_data_override {
        return WarmSlotEligibility::Bypass("custom DerivedData override specified".to_string());
    }
    let Ok(canon_repo) = fs::canonicalize(repo_dir) else {
        return WarmSlotEligibility::Bypass(format!(
            "cannot canonicalize repo_dir '{}'",
            repo_dir.display()
        ));
    };
    let slots_root = warm_slots_root(cache_dir);
    let norm_slots_root =
        resolve_canonical_prefix(&slots_root).unwrap_or_else(|_| lexical_normalize(&slots_root));
    if norm_slots_root.starts_with(&canon_repo) || canon_repo.starts_with(&norm_slots_root) {
        return WarmSlotEligibility::Bypass(format!(
            "cache_dir '{}' overlaps repo_dir (preventing recursive warm-slot sync)",
            cache_dir.display()
        ));
    }
    if let Some(ws_root) = workspace_root.filter(|p| !p.as_os_str().is_empty()) {
        let ws_abs = if ws_root.is_absolute() {
            ws_root.to_path_buf()
        } else {
            canon_repo.join(ws_root)
        };
        let canon_ws = fs::canonicalize(&ws_abs).unwrap_or_else(|_| lexical_normalize(&ws_abs));
        if !canon_ws.starts_with(&canon_repo) {
            return WarmSlotEligibility::Bypass(format!(
                "workspace_root '{}' points outside repo_dir",
                ws_root.display()
            ));
        }
    }
    if let (Some(repo_dev), Some(cache_dev)) =
        (volume_device_id(&canon_repo), volume_device_id(&slots_root))
        && repo_dev != cache_dev
    {
        return WarmSlotEligibility::Bypass(
            "repo_dir and cache_dir are on different volumes".to_string(),
        );
    }
    match scan_repo_for_escapes(&canon_repo) {
        Ok(Some(reason)) => WarmSlotEligibility::Bypass(reason),
        Ok(None) => WarmSlotEligibility::Eligible,
        Err(err) => WarmSlotEligibility::Bypass(format!("eligibility scan error: {err}")),
    }
}
