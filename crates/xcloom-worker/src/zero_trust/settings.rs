use super::*;
#[cfg(target_os = "macos")]
use crate::apply_clean_build_env;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use xcloom_core::config::ApplePlatform;
use xcloom_core::config::WorkerRole;

/// Explicit safe environment allowlist for untrusted PR / zero-trust `xcodebuild` & `swiftc` subprocesses:
/// permits only standard toolchain/locale variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`,
/// `LANG`, `LC_ALL`, `TERM`, `SDKROOT`, `DEVELOPER_DIR`, `CPATH`, `LIBRARY_PATH`, `SWIFTPM_*`,
/// `SOURCE_DATE_EPOCH`, `ZERO_AR_DATE`) while unconditionally stripping `ASC_*`, `GH_*`, `GITHUB_*`,
/// `XCLOOM_*`, `VELOX_*`, `AWS_*`, `CLOUDFLARE_*`, `SWIFTPM_ENABLE_PLUGINS`, and `*TOKEN*` /
/// `*SECRET*` / `*PASSWORD*` / `*KEY*`.
pub fn is_safe_untrusted_subprocess_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper == "SWIFTPM_ENABLE_PLUGINS"
        || upper.starts_with("ASC_")
        || upper.starts_with("GH_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("XCLOOM_")
        || upper.starts_with("VELOX_")
        || upper.starts_with("AWS_")
        || upper.starts_with("CLOUDFLARE_")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("KEY")
    {
        return false;
    }
    matches!(
        upper.as_str(),
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "TMPDIR"
            | "LANG"
            | "LC_ALL"
            | "TERM"
            | "SDKROOT"
            | "DEVELOPER_DIR"
            | "CPATH"
            | "LIBRARY_PATH"
            | "SOURCE_DATE_EPOCH"
            | "ZERO_AR_DATE"
    ) || upper.starts_with("SWIFTPM_")
}

pub fn build_scrubbed_untrusted_build_env(
    raw_env: impl IntoIterator<Item = (String, String)>,
) -> HashMap<String, String> {
    raw_env
        .into_iter()
        .filter(|(k, _)| is_safe_untrusted_subprocess_env_key(k))
        .collect()
}

pub fn is_dangerous_xcode_setting_key(key: &str) -> bool {
    let base = key.split('[').next().unwrap_or(key).trim();
    let upper = base.to_ascii_uppercase();
    upper.ends_with("_EXEC")
        || matches!(
            upper.as_str(),
            "CC" | "CXX"
                | "LD"
                | "LDPLUSPLUS"
                | "CLANG"
                | "SWIFT_EXEC"
                | "LIBTOOL"
                | "CODESIGN"
                | "DSYMUTIL"
                | "STRIP"
                | "LIPO"
                | "COMPILATION_CACHE_REMOTE_SERVICE_PATH"
                | "COMPILATION_CACHE_PLUGIN_PATH"
                | "SWIFT_PLUGIN_SERVER_PATH"
                | "SWIFT_LOAD_PLUGIN_EXECUTABLE"
                | "IDEPACKAGESUPPORTDISABLEPLUGINEXECUTION"
        )
}

pub(crate) fn is_allowed_apple_rpath_at_token(tok: &str) -> bool {
    tok == "@rpath"
        || tok.starts_with("@rpath/")
        || tok == "@executable_path"
        || tok.starts_with("@executable_path/")
        || tok == "@loader_path"
        || tok.starts_with("@loader_path/")
}

pub(crate) fn is_apple_rpath_setting_key(k_up: &str) -> bool {
    k_up == "LD_RUNPATH_SEARCH_PATHS"
        || k_up.starts_with("LD_RUNPATH_SEARCH_PATHS_")
        || k_up == "LD_DYLIB_INSTALL_NAME"
        || k_up == "DYLIB_INSTALL_NAME_BASE"
}

pub(crate) fn is_linker_flag_setting_key(k_up: &str) -> bool {
    k_up == "OTHER_LDFLAGS" || k_up.starts_with("OTHER_LDFLAGS_")
}

pub(crate) fn is_compiler_or_linker_flag_setting_key(k_up: &str) -> bool {
    k_up.contains("FLAGS") || k_up == "EXTRA_XCODE_ARG"
}

/// Strict Apple Xcode/Developer toolchain path check with `/` component boundary enforcement
/// and rejection of whitespace, quotes, control bytes, traversal, and `@`-response characters.
pub(crate) fn is_strict_apple_xcode_path(p: &str) -> bool {
    if p.is_empty()
        || p.contains("..")
        || p.contains('@')
        || p.contains('\\')
        || p.contains('"')
        || p.contains('\'')
        || p.chars().any(|c| c.is_whitespace())
        || p.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    if p.starts_with("/Library/Developer/") {
        return true;
    }
    if let Some(after_apps) = p.strip_prefix("/Applications/")
        && let Some((app_bundle, rest)) = after_apps.split_once('/')
    {
        return app_bundle.starts_with("Xcode")
            && app_bundle.ends_with(".app")
            && rest.starts_with("Contents/Developer/");
    }
    false
}

/// Canonicalize `p` and verify `predicate` on both lexical and canonical paths, failing closed on
/// any canonicalization error other than `ErrorKind::NotFound`.
pub(crate) fn canonicalize_strict_apple_path(p: &str, predicate: impl Fn(&str) -> bool) -> bool {
    if !predicate(p) {
        return false;
    }
    match fs::canonicalize(p) {
        Ok(canon) => canon.to_str().is_some_and(&predicate),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Return `true` when `value` contains nested Xcode build-setting variable indirection such as
/// `$(XX_$(CURRENT_ARCH))` or `${A_${B}}`, which can split payloads across evaluated arches.
pub(crate) fn has_nested_xcode_var_indirection(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'(' | b'{') {
            let close = if bytes[i + 1] == b'(' { b')' } else { b'}' };
            stack.push(close);
            if stack.len() >= 2 {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(&expected_close) = stack.last()
            && bytes[i] == expected_close
        {
            stack.pop();
        }
        i += 1;
    }
    false
}

pub(crate) fn is_xcode_builtin_expanded_flags_default(
    k_up: &str,
    value: &str,
    bs: &serde_json::Map<String, Value>,
) -> bool {
    if matches!(
        (k_up, value),
        (
            "JAVAC_DEFAULT_FLAGS",
            "-J-Xms64m -J-XX:NewSize=4M -J-Dfile.encoding=UTF8"
        ) | ("JAVA_JAR_FLAGS", "cv")
            | ("JAVA_ZIP_FLAGS", "-urg")
            | ("JIKES_DEFAULT_FLAGS", "+E +OLDCSO")
            | (
                "KASAN_CFLAGS_CLASSIC" | "KASAN_DEFAULT_CFLAGS",
                "-DKASAN=1 -DKASAN_CLASSIC=1 -fsanitize=address -mllvm -asan-globals-live-support -mllvm -asan-force-dynamic-shadow"
            )
            | (
                "KASAN_CFLAGS_TBI",
                "-DKASAN=1 -DKASAN_TBI=1 -fsanitize=kernel-hwaddress -mllvm -hwasan-recover=0 -mllvm -hwasan-instrument-atomics=0 -mllvm -hwasan-instrument-stack=1 -mllvm -hwasan-generate-tags-with-calls=1 -mllvm -hwasan-instrument-with-calls=1 -mllvm -hwasan-use-short-granules=0 -mllvm -hwasan-memory-access-callback-prefix=__asan_"
            )
            | (
                "PRODUCT_SPECIFIC_LDFLAGS" | "PRODUCT_SPECIFIC_LDFLAGS_NO_XCTEST_NO",
                "-Xlinker -needed_framework -Xlinker XCTest -framework XCTest -Xlinker -needed-lXCTestSwiftSupport -lXCTestSwiftSupport"
            )
            | (
                "TESTING_FRAMEWORK_MODULE_ALIAS_FLAGS",
                "-module-alias Testing=_Testing_Unavailable"
            )
    ) {
        return true;
    }
    if matches!(
        k_up,
        "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS"
            | "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS_NO_XCTEST_NO"
    ) {
        if value.contains('"')
            || value.contains('\'')
            || value.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return false;
        }
        let tokens = split_setting_tokens(value);
        if tokens.len() != 2 || tokens[0] != "--scan-executable" {
            return false;
        }
        let path = tokens[1].as_str();
        let predicate = |p: &str| {
            is_strict_apple_xcode_path(p)
                && p.ends_with("/Developer/usr/lib/libXCTestSwiftSupport.dylib")
        };
        if !canonicalize_strict_apple_path(path, predicate) {
            return false;
        }
        if let Some(dev_dir) = bs
            .get("DEVELOPER_DIR")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !path.starts_with(&format!("{}/", dev_dir.trim_end_matches('/')))
        {
            return false;
        }
        if let Some(platform_dir) = bs
            .get("PLATFORM_DIR")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expected = format!(
                "{}/Developer/usr/lib/libXCTestSwiftSupport.dylib",
                platform_dir.trim_end_matches('/')
            );
            return path == expected;
        }
        if let Some(pdu) = bs
            .get("PLATFORM_DEVELOPER_USR_DIR")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expected = format!(
                "{}/lib/libXCTestSwiftSupport.dylib",
                pdu.trim_end_matches('/')
            );
            return path == expected;
        }
        return true;
    }
    false
}

pub(crate) fn has_disallowed_arch_condition(raw_key: &str) -> bool {
    let low = raw_key.to_ascii_lowercase();
    if !low.contains("[arch=") {
        return false;
    }
    let base = raw_key
        .split('[')
        .next()
        .unwrap_or(raw_key)
        .trim()
        .to_ascii_uppercase();
    !matches!(
        base.as_str(),
        "EXCLUDED_SOURCE_FILE_NAMES" | "INCLUDED_SOURCE_FILE_NAMES"
    )
}

pub(crate) fn is_rpath_flag_token(tok: &str) -> bool {
    matches!(tok, "-rpath" | "-install_name" | "-dylib_install_name")
}

/// Lexically normalize `base.join(rel)` (resolving `.` and `..` segments without hitting disk).
pub(crate) fn lexical_normalize_joined(base: &Path, rel: &str) -> PathBuf {
    let mut stack: Vec<std::path::Component<'_>> = base.components().collect();
    for comp in Path::new(rel).components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(stack.last(), Some(std::path::Component::Normal(_))) {
                    stack.pop();
                } else {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    let mut out = PathBuf::new();
    for c in stack {
        out.push(c.as_os_str());
    }
    out
}

/// Return `true` iff `p` resolves to a regular file (or special non-directory file, unreadable
/// entry, or escaping symlink) that `clang`/`swiftc` could read as a `@<path>` response file.
/// Non-existent paths, plain directories, and dangling symlinks return `false` because
/// `clang`/`swiftc` never expand them as response files.
pub(crate) fn path_is_response_file_candidate(p: &Path, candidate_dirs: &[PathBuf]) -> bool {
    match fs::symlink_metadata(p) {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            false
        }
        Err(_) => true, // PermissionDenied / ELOOP / unknown error -> fail closed
        Ok(smeta) => {
            if smeta.file_type().is_symlink() {
                match fs::metadata(p) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        false // Dangling symlink: clang/swiftc leave `@token` literal
                    }
                    Err(_) => true, // Unreadable / symlink loop -> fail closed
                    Ok(meta) => {
                        if !candidate_dirs.is_empty() {
                            let canon_ok = fs::canonicalize(p).ok().is_some_and(|target| {
                                candidate_dirs.iter().any(|root| {
                                    let cr =
                                        fs::canonicalize(root).unwrap_or_else(|_| root.clone());
                                    target.starts_with(&cr)
                                })
                            });
                            if !canon_ok {
                                return true; // Escaping symlink -> fail closed
                            }
                        }
                        !meta.is_dir()
                    }
                }
            } else {
                !smeta.is_dir()
            }
        }
    }
}

pub(crate) fn at_token_path_exists_as_file_in_dirs(rel: &str, candidate_dirs: &[PathBuf]) -> bool {
    for base in candidate_dirs {
        let joined = base.join(rel);
        if path_is_response_file_candidate(&joined, candidate_dirs) {
            return true;
        }
        let lex = lexical_normalize_joined(base, rel);
        if lex != joined && path_is_response_file_candidate(&lex, candidate_dirs) {
            return true;
        }
    }
    false
}

pub(crate) fn is_safe_apple_rpath_at_token_in_dirs(tok: &str, candidate_dirs: &[PathBuf]) -> bool {
    if !is_allowed_apple_rpath_at_token(tok) {
        return false;
    }
    let rel = &tok[1..];
    if rel.is_empty()
        || rel.contains('\\')
        || rel.contains('@')
        || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
        || rel
            .split('/')
            .any(|seg| seg.to_ascii_lowercase().ends_with(".rsp"))
    {
        return false;
    }
    if at_token_path_exists_as_file_in_dirs(rel, candidate_dirs) {
        return false;
    }
    true
}

pub(crate) fn split_setting_tokens(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == '\\' && q == '"' {
                    if let Some(next_ch) = chars.next() {
                        cur.push(next_ch);
                    }
                } else if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch.is_whitespace() {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(crate) fn unwrap_driver_eq_prefixes(tok: &str) -> (&str, bool) {
    let mut cur = tok.trim_matches(|c| c == '"' || c == '\'');
    let mut wrapped = false;
    loop {
        let low = cur.to_ascii_lowercase();
        let strip_len = if low.starts_with("-xfrontend=") {
            Some("-xfrontend=".len())
        } else if low.starts_with("-xcc=") {
            Some("-xcc=".len())
        } else if low.starts_with("-xclang=") {
            Some("-xclang=".len())
        } else if low.starts_with("-xswiftc=") {
            Some("-xswiftc=".len())
        } else if low.starts_with("-xlinker=") {
            Some("-xlinker=".len())
        } else {
            None
        };
        if let Some(n) = strip_len {
            wrapped = true;
            cur = cur[n..].trim_matches(|c| c == '"' || c == '\'');
        } else {
            break;
        }
    }
    (cur, wrapped)
}

pub(crate) fn is_pure_xcode_var_ref(tok: &str) -> bool {
    let inner = if let Some(s) = tok.strip_prefix("$(").and_then(|s| s.strip_suffix(')')) {
        s
    } else if let Some(s) = tok.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        s
    } else {
        return false;
    };
    // Disallow modifiers like `:default=` and disallow nested `@` or whitespace.
    !inner.is_empty()
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn is_safe_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
        && !s.starts_with('-')
}

pub(crate) fn is_safe_macro_arg(s: &str, allow_var_refs: bool) -> bool {
    if s.is_empty() || s.starts_with('-') || s.contains('@') || s.contains('\\') {
        return false;
    }
    let (name, val) = match s.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (s, None),
    };
    if name.is_empty() {
        return false;
    }
    let name_ok = if allow_var_refs {
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'(' | b')'))
            && !name.contains(':')
    } else {
        name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    if !name_ok {
        return false;
    }
    if let Some(v) = val {
        if v.contains('@') || v.contains(':') || v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return false;
        }
        if !allow_var_refs && (v.contains("$(") || v.contains("${")) {
            return false;
        }
    }
    true
}

pub(crate) fn is_safe_warning_flag(tok: &str) -> bool {
    if !tok.starts_with("-W") || tok.len() < 3 {
        return false;
    }
    let low = tok.to_ascii_lowercase();
    if low.starts_with("-wl,") || low.starts_with("-wa,") || low.starts_with("-wp,") {
        return false;
    }
    tok[2..]
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'+'))
}

pub(crate) fn is_trusted_system_tool_or_sdk_path(p: &str) -> bool {
    if p.contains("..") || p.contains('@') || p.contains('\\') {
        return false;
    }
    p.starts_with("/Applications/Xcode")
        || p.starts_with("/Library/Developer/")
        || p.starts_with("/usr/lib/")
        || p.starts_with("/usr/include")
        || p.starts_with("/usr/bin/")
        || p.starts_with("/System/Library/")
}

pub(crate) fn is_path_confined_in_candidate_dirs(p: &Path, candidate_dirs: &[PathBuf]) -> bool {
    let lex = lexical_normalize_joined(Path::new(""), &p.to_string_lossy());
    if lex
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let matches_lex = candidate_dirs.iter().any(|root| {
        let cr = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        lex.starts_with(root) || lex.starts_with(&cr)
    });
    if !matches_lex {
        return false;
    }
    if fs::symlink_metadata(&lex).is_ok() {
        return fs::canonicalize(&lex).ok().is_some_and(|canon| {
            candidate_dirs.iter().any(|root| {
                let cr = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
                canon.starts_with(&cr)
            })
        });
    }
    true
}

pub(crate) fn is_safe_search_path_arg(
    p: &str,
    candidate_dirs: &[PathBuf],
    allow_var_refs: bool,
) -> bool {
    if p.is_empty()
        || p.starts_with('@')
        || p.starts_with('-')
        || p.contains('\\')
        || p.bytes().any(|b| b < 0x20 || b == 0x7f)
        || p.split('/').any(|seg| seg == "..")
        || Path::new(p)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if allow_var_refs {
        const SAFE_ROOT_PREFIXES: [&str; 16] = [
            "$(SRCROOT)",
            "${SRCROOT}",
            "$(PROJECT_DIR)",
            "${PROJECT_DIR}",
            "$(BUILT_PRODUCTS_DIR)",
            "${BUILT_PRODUCTS_DIR}",
            "$(DERIVED_FILE_DIR)",
            "${DERIVED_FILE_DIR}",
            "$(TOOLCHAIN_DIR)",
            "${TOOLCHAIN_DIR}",
            "$(SDKROOT)",
            "${SDKROOT}",
            "$(PODS_ROOT)",
            "${PODS_ROOT}",
            "$(CONFIGURATION_BUILD_DIR)",
            "${CONFIGURATION_BUILD_DIR}",
        ];
        if SAFE_ROOT_PREFIXES.iter().any(|pfx| p.starts_with(pfx))
            || p.starts_with("$(PODS_CONFIGURATION_BUILD_DIR)")
            || p.starts_with("${PODS_CONFIGURATION_BUILD_DIR}")
        {
            return !p.contains(':');
        }
    }
    if p.contains("$(") || p.contains("${") {
        return false;
    }
    if is_trusted_system_tool_or_sdk_path(p) {
        return true;
    }
    let path = Path::new(p);
    if path.is_absolute() {
        return is_path_confined_in_candidate_dirs(path, candidate_dirs);
    }
    true
}

/// Validate a `-fmodule-map-file=<path>` argument (common in CocoaPods xcconfigs):
/// allows only confined repository / Pods / build-dir paths with no `..` traversal and no
/// escaping symlinks; rejects `/etc/...`, `../outside`, and non-regular files when present.
pub(crate) fn is_safe_module_map_file_arg(
    p: &str,
    candidate_dirs: &[PathBuf],
    allow_var_refs: bool,
) -> bool {
    let trimmed = p.trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty()
        || trimmed.starts_with('@')
        || trimmed.starts_with('-')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        || trimmed.split('/').any(|seg| seg == "..")
        || Path::new(trimmed)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if allow_var_refs {
        const SAFE_MMAP_PREFIXES: [&str; 14] = [
            "$(PODS_ROOT)/",
            "${PODS_ROOT}/",
            "$(PODS_CONFIGURATION_BUILD_DIR)/",
            "${PODS_CONFIGURATION_BUILD_DIR}/",
            "$(SRCROOT)/",
            "${SRCROOT}/",
            "$(PROJECT_DIR)/",
            "${PROJECT_DIR}/",
            "$(BUILT_PRODUCTS_DIR)/",
            "${BUILT_PRODUCTS_DIR}/",
            "$(DERIVED_FILE_DIR)/",
            "${DERIVED_FILE_DIR}/",
            "$(CONFIGURATION_BUILD_DIR)/",
            "${CONFIGURATION_BUILD_DIR}/",
        ];
        if let Some(rest) = SAFE_MMAP_PREFIXES
            .iter()
            .find_map(|pfx| trimmed.strip_prefix(pfx))
        {
            return !rest.is_empty()
                && !rest.contains("$(")
                && !rest.contains("${")
                && !rest.contains('@');
        }
    }
    if trimmed.contains("$(") || trimmed.contains("${") {
        return false;
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        if !is_path_confined_in_candidate_dirs(path, candidate_dirs) {
            return false;
        }
        if let Ok(meta) = fs::metadata(path) {
            return meta.is_file();
        }
        return true;
    }
    // Relative path: if it exists under any candidate dir, verify it is a confined regular file.
    for base in candidate_dirs {
        let joined = base.join(path);
        if fs::symlink_metadata(&joined).is_ok() {
            if !is_path_confined_in_candidate_dirs(&joined, candidate_dirs) {
                return false;
            }
            if !fs::metadata(&joined).map(|m| m.is_file()).unwrap_or(false) {
                return false;
            }
        }
    }
    true
}

pub(crate) fn is_safe_rpath_or_install_name_arg(
    arg: &str,
    candidate_dirs: &[PathBuf],
    allow_var_refs: bool,
) -> bool {
    if arg.is_empty() || arg.starts_with('-') || arg.contains('\\') {
        return false;
    }
    if arg.starts_with('@') {
        return is_safe_apple_rpath_at_token_in_dirs(arg, candidate_dirs);
    }
    if allow_var_refs && is_pure_xcode_var_ref(arg) {
        return true;
    }
    is_safe_search_path_arg(arg, candidate_dirs, allow_var_refs)
}

pub(crate) fn is_safe_f_flag(tok: &str) -> bool {
    if matches!(
        tok,
        "-fobjc-arc"
            | "-fno-objc-arc"
            | "-fobjc-arc-exceptions"
            | "-fno-objc-arc-exceptions"
            | "-fobjc-weak"
            | "-fno-objc-weak"
            | "-fmodules"
            | "-fno-modules"
            | "-fobjc-modules"
            | "-fcxx-modules"
            | "-fmodules-autolink"
            | "-fno-modules-autolink"
            | "-fvisibility=default"
            | "-fvisibility=hidden"
            | "-fvisibility-inlines-hidden"
            | "-fPIC"
            | "-fpic"
            | "-fPIE"
            | "-fpie"
            | "-fno-common"
            | "-fblocks"
            | "-fno-blocks"
            | "-fexceptions"
            | "-fno-exceptions"
            | "-frtti"
            | "-fno-rtti"
            | "-fstrict-aliasing"
            | "-fno-strict-aliasing"
            | "-fobjc-exceptions"
            | "-fasm-blocks"
            | "-ffast-math"
            | "-fomit-frame-pointer"
            | "-fno-omit-frame-pointer"
            | "-fembed-bitcode"
            | "-fembed-bitcode-marker"
            | "-fapplication-extension"
            | "-fcolor-diagnostics"
            | "-fdiagnostics-show-option"
            | "-fno-caret-diagnostics"
            | "-fprofile-instr-generate"
            | "-fcoverage-mapping"
            | "-fshort-enums"
            | "-funsigned-char"
            | "-fsigned-char"
            | "-fwrapv"
            | "-fno-math-errno"
            | "-ffunction-sections"
            | "-fdata-sections"
            | "-fobjc-legacy-dispatch"
            | "-fsanitize=address"
            | "-fsanitize=thread"
            | "-fsanitize=undefined"
            | "-fmodule-map-file-home-is-cwd"
            | "-fstack-protector"
            | "-fstack-protector-strong"
            | "-fstack-protector-all"
            | "-fno-stack-protector"
    ) {
        return true;
    }
    for pfx in [
        "-fmodules-prune-interval=",
        "-fmodules-prune-after=",
        "-fmacro-backtrace-limit=",
        "-ftemplate-depth=",
        "-ftemplate-depth-",
        "-fobjc-abi-version=",
    ] {
        if let Some(rest) = tok.strip_prefix(pfx) {
            return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
        }
    }
    if let Some(rest) = tok.strip_prefix("-fdiagnostics-format=") {
        return matches!(rest, "clang" | "msvc" | "vi");
    }
    false
}

pub(crate) fn is_safe_wl_comma_flag(
    wl_rest: &str,
    candidate_dirs: &[PathBuf],
    allow_var_refs: bool,
) -> bool {
    let parts: Vec<&str> = wl_rest.split(',').collect();
    if parts.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i < parts.len() {
        let p = parts[i].trim();
        if p.is_empty() {
            return false;
        }
        if is_rpath_flag_token(p) {
            let Some(next) = parts.get(i + 1).map(|s| s.trim()) else {
                return false;
            };
            if !is_safe_rpath_or_install_name_arg(next, candidate_dirs, allow_var_refs) {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(
            p,
            "-dead_strip"
                | "-ObjC"
                | "-all_load"
                | "-no_application_extension"
                | "-application_extension"
                | "-ld_classic"
                | "-ld_new"
                | "-headerpad_max_install_names"
                | "-twolevel_namespace"
                | "-flat_namespace"
                | "-no_warn_duplicate_libraries"
                | "-no_deduplicate"
                | "-no_compact_unwind"
                | "-mark_dead_strippable_dylib"
                | "-S"
                | "-x"
                | "-pie"
                | "-no_pie"
        ) {
            i += 1;
            continue;
        }
        if matches!(p, "-u" | "-U" | "-exported_symbol" | "-unexported_symbol") {
            let Some(sym) = parts.get(i + 1).map(|s| s.trim()) else {
                return false;
            };
            if !is_safe_ident(sym) {
                return false;
            }
            i += 2;
            continue;
        }
        if p == "-undefined" {
            let Some(mode) = parts.get(i + 1).map(|s| s.trim()) else {
                return false;
            };
            if !matches!(mode, "dynamic_lookup" | "suppress" | "error" | "warning") {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(
            p,
            "-ios_version_min" | "-macos_version_min" | "-simulator_version_min"
        ) {
            let Some(ver) = parts.get(i + 1).map(|s| s.trim()) else {
                return false;
            };
            if ver.is_empty() || !ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return false;
            }
            i += 2;
            continue;
        }
        return false;
    }
    true
}

pub(crate) fn is_safe_xfrontend_single_arg(arg: &str) -> bool {
    if matches!(
        arg,
        "-debug-time-function-bodies"
            | "-debug-time-expression-type-checking"
            | "-enable-actor-data-race-checks"
            | "-enable-experimental-concurrency"
            | "-disable-availability-checking"
            | "-no-serialize-debugging-options"
            | "-strict-concurrency=minimal"
            | "-strict-concurrency=targeted"
            | "-strict-concurrency=complete"
            | "-validate-tbd-against-ir=all"
            | "-validate-tbd-against-ir=missing"
            | "-validate-tbd-against-ir=none"
            | "-warn-concurrency"
            | "-enable-bare-slash-regex"
            | "-disable-reflection-metadata"
    ) {
        return true;
    }
    for pfx in [
        "-warn-long-expression-type-checking=",
        "-warn-long-function-bodies=",
    ] {
        if let Some(num) = arg.strip_prefix(pfx) {
            return !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

pub(crate) fn is_safe_xlinker_single_arg(arg: &str) -> bool {
    matches!(
        arg,
        "-no_application_extension"
            | "-application_extension"
            | "-dead_strip"
            | "-ObjC"
            | "-all_load"
            | "-ld_classic"
            | "-ld_new"
            | "-no_warn_duplicate_libraries"
            | "-headerpad_max_install_names"
            | "-no_deduplicate"
            | "-twolevel_namespace"
            | "-mark_dead_strippable_dylib"
            | "-interposable"
            | "-S"
            | "-x"
    )
}

/// Strict allowlist consumer for a single flag (or flag + value pair) in a compiler/linker
/// flag-bearing build setting (`OTHER_*`, `WARNING_CFLAGS`, `COMPILER_FLAGS`, `EXTRA_XCODE_ARG`).
/// Returns `Some(consumed_tokens)` ONLY when the token(s) match an explicitly safe option shape;
/// returns `None` (REJECT) for everything else (including `--ld-path=`, `-B`, `-fuse-ld=`,
/// `--config=`, `-fplugin`, `-fpass-plugin`, `-Xclang`, `-load`, `-Wl,-sectcreate`, and `@...`).
pub(crate) fn consume_allowed_flag_token(
    k_up: &str,
    tokens: &[String],
    idx: usize,
    candidate_dirs: &[PathBuf],
    allow_var_refs: bool,
    expanded_xcode_dirs: Option<(Option<&str>, Option<&str>)>,
) -> Option<usize> {
    let raw = tokens[idx].as_str();
    if raw.is_empty() {
        return Some(1);
    }
    if allow_var_refs && is_pure_xcode_var_ref(raw) {
        return Some(1);
    }

    // `OTHER_CODE_SIGN_FLAGS`: narrow codesign flag allowlist only.
    if k_up == "OTHER_CODE_SIGN_FLAGS" {
        return matches!(
            raw,
            "--deep" | "--timestamp" | "--timestamp=none" | "--options=runtime" | "--strict"
        )
        .then_some(1);
    }

    // `ASSETCATALOG_OTHER_FLAGS`: narrow actool flag allowlist only.
    if k_up == "ASSETCATALOG_OTHER_FLAGS" {
        return matches!(
            raw,
            "--enable-icon-stack-fallback-generation=disabled"
                | "--enable-icon-stack-fallback-generation=enabled"
        )
        .then_some(1);
    }

    // `EXTRA_XCODE_ARG`: non-`KEY=VAL` CLI arguments passed directly to `xcodebuild`.
    if k_up == "EXTRA_XCODE_ARG" {
        if matches!(
            raw,
            "build"
                | "build-for-testing"
                | "clean"
                | "analyze"
                | "-quiet"
                | "-verbose"
                | "-disableAutomaticPackageResolution"
                | "-onlyUsePackageVersionsFromResolvedFile"
                | "-skipUnavailableActions"
                | "-hideShellScriptEnvironment"
                | "-allowProvisioningDeviceRegistration"
                | "-showBuildSettings"
                | "-json"
        ) {
            return Some(1);
        }
        if matches!(
            raw,
            "-configuration" | "-destination" | "-sdk" | "-arch" | "-jobs"
        ) {
            let next = tokens.get(idx + 1)?.as_str();
            if next.is_empty() || next.starts_with('@') || next.starts_with('-') {
                return None;
            }
            return Some(2);
        }
        return None;
    }

    // Xcode 16+ automatically appends Apple's built-in Swift Testing macro plugin directory
    // (`-plugin-path /Applications/Xcode.app/Contents/Developer/.../usr/lib/swift/host/plugins/testing`)
    // to `OTHER_SWIFT_FLAGS` on test targets during `xcodebuild test -showBuildSettings -json`.
    // Permit ONLY that exact trusted Apple toolchain directory during expanded settings audits
    // (`!allow_var_refs`); static repo `.pbxproj`/`.xcconfig` entries still forbid `-plugin-path`.
    if !allow_var_refs
        && raw == "-plugin-path"
        && (k_up == "OTHER_SWIFT_FLAGS" || k_up.starts_with("OTHER_SWIFT_FLAGS_"))
    {
        let next = tokens.get(idx + 1)?.as_str();
        let is_apple_testing_plugins = |p: &str| {
            is_strict_apple_xcode_path(p) && p.ends_with("/usr/lib/swift/host/plugins/testing")
        };
        if canonicalize_strict_apple_path(next, is_apple_testing_plugins) {
            if let Some((tc_dir, dev_dir)) = expanded_xcode_dirs {
                if let Some(tc) = tc_dir {
                    let expected = format!(
                        "{}/usr/lib/swift/host/plugins/testing",
                        tc.trim_end_matches('/')
                    );
                    if next != expected {
                        return None;
                    }
                } else if let Some(dd) = dev_dir
                    && !next.starts_with(&format!("{}/", dd.trim_end_matches('/')))
                {
                    return None;
                }
            }
            return Some(2);
        }
        return None;
    }
    if !allow_var_refs
        && raw == "-module-alias"
        && (k_up == "OTHER_SWIFT_FLAGS" || k_up.starts_with("OTHER_SWIFT_FLAGS_"))
    {
        let next = tokens.get(idx + 1)?.as_str();
        return (next == "Testing=_Testing_Unavailable").then_some(2);
    }

    // Never allow bare `@...` or any known plugin/hijack token in flag-bearing settings.
    if raw.starts_with('@') || is_forbidden_non_flag_setting_token_lower(&raw.to_ascii_lowercase())
    {
        return None;
    }

    // Preprocessor / Swift compilation condition defines: `-DNAME`, `-D NAME`, `-UNAME`, `-U NAME`.
    if let Some(rest) = raw.strip_prefix("-D") {
        if rest.is_empty() {
            let next = tokens.get(idx + 1)?.as_str();
            return is_safe_macro_arg(next, allow_var_refs).then_some(2);
        }
        return is_safe_macro_arg(rest, allow_var_refs).then_some(1);
    }
    if let Some(rest) = raw.strip_prefix("-U") {
        if rest.is_empty() {
            let next = tokens.get(idx + 1)?.as_str();
            return is_safe_macro_arg(next, allow_var_refs).then_some(2);
        }
        return is_safe_macro_arg(rest, allow_var_refs).then_some(1);
    }

    // Warnings (excludes `-Wl,`, `-Wa,`, `-Wp,`).
    if raw == "-w" || is_safe_warning_flag(raw) {
        return Some(1);
    }

    // Optimization & debug flags.
    if matches!(
        raw,
        "-O" | "-O0"
            | "-O1"
            | "-O2"
            | "-O3"
            | "-Os"
            | "-Oz"
            | "-Osize"
            | "-Og"
            | "-Onone"
            | "-Ounchecked"
            | "-g"
            | "-g0"
            | "-g1"
            | "-g2"
            | "-g3"
            | "-gdwarf-2"
            | "-gdwarf-3"
            | "-gdwarf-4"
            | "-gdwarf-5"
            | "-gmodules"
            | "-glldb"
            | "-gline-tables-only"
            | "-warnings-as-errors"
            | "-suppress-warnings"
            | "-warn-concurrency"
            | "-warn-implicit-overrides"
            | "-continue-building-after-errors"
            | "-enable-testing"
            | "-enable-library-evolution"
            | "-enable-bare-slash-regex"
            | "-enable-actor-data-race-checks"
            | "-enable-experimental-concurrency"
            | "-parse-as-library"
            | "-whole-module-optimization"
            | "-wmo"
            | "-incremental"
            | "-no-whole-module-optimization"
            | "-application-extension"
            | "-no-verify-emitted-module-interface"
            | "-cross-module-optimization"
            | "-strict-concurrency=minimal"
            | "-strict-concurrency=targeted"
            | "-strict-concurrency=complete"
            | "-default-isolation=MainActor"
            | "-default-isolation=nonisolated"
            | "-enforce-exclusivity=checked"
            | "-enforce-exclusivity=unchecked"
            | "-enforce-exclusivity=none"
            | "-stdlib=libc++"
            | "-stdlib=libstdc++"
            | "-pedantic"
            | "-pedantic-errors"
            | "-pipe"
            | "-pthread"
            | "-ObjC"
            | "-ObjC++"
            | "-all_load"
            | "-dead_strip"
            | "-no_dead_strip_inits_and_terms"
            | "-ld_classic"
            | "-ld_new"
            | "-no_application_extension"
            | "-twolevel_namespace"
            | "-flat_namespace"
            | "-headerpad_max_install_names"
            | "-no_deduplicate"
            | "-mark_dead_strippable_dylib"
            | "-single_module"
            | "-dynamiclib"
            | "-bundle"
            | "-pie"
            | "-no_pie"
            | "-nostdlib"
            | "-nodefaultlibs"
    ) {
        return Some(1);
    }

    if let Some(std_v) = raw.strip_prefix("-std=") {
        return (!std_v.is_empty()
            && std_v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_' | b'.')))
        .then_some(1);
    }
    if let Some(dbg_v) = raw.strip_prefix("-debug-info-format=") {
        return matches!(dbg_v, "dwarf" | "codeview" | "none").then_some(1);
    }
    for min_pfx in [
        "-mios-version-min=",
        "-miphoneos-version-min=",
        "-mmacosx-version-min=",
        "-mtvos-version-min=",
        "-mwatchos-version-min=",
        "-mtargetos=",
    ] {
        if let Some(v) = raw.strip_prefix(min_pfx) {
            return (!v.is_empty()
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
            .then_some(1);
        }
    }

    // Explicit safe `-f...` allowlist (blocks `-fplugin`, `-fpass-plugin`, `-fuse-ld`, etc.),
    // plus confined CocoaPods `-fmodule-map-file=<path>` / `-fmodule-map-file <path>`.
    if is_safe_f_flag(raw) {
        return Some(1);
    }
    if let Some(mm_path) = raw.strip_prefix("-fmodule-map-file=") {
        return is_safe_module_map_file_arg(mm_path, candidate_dirs, allow_var_refs).then_some(1);
    }
    if raw == "-fmodule-map-file" {
        let next = tokens.get(idx + 1)?.as_str();
        return is_safe_module_map_file_arg(next, candidate_dirs, allow_var_refs).then_some(2);
    }

    // Two-token Swift & target options.
    if raw == "-swift-version" {
        let ver = tokens.get(idx + 1)?.as_str();
        return (!ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
            .then_some(2);
    }
    if matches!(
        raw,
        "-enable-upcoming-feature"
            | "-enable-experimental-feature"
            | "-package-name"
            | "-module-name"
    ) {
        let name = tokens.get(idx + 1)?.as_str();
        return is_safe_ident(name).then_some(2);
    }
    if raw == "-target" {
        let triple = tokens.get(idx + 1)?.as_str();
        return is_safe_ident(triple).then_some(2);
    }
    if raw == "-arch" {
        let arch = tokens.get(idx + 1)?.as_str();
        return matches!(arch, "arm64" | "arm64e" | "x86_64" | "armv7" | "i386").then_some(2);
    }
    if raw == "-sdk" {
        let sdk = tokens.get(idx + 1)?.as_str();
        return (is_trusted_system_tool_or_sdk_path(sdk)
            || matches!(
                sdk,
                "iphoneos"
                    | "iphonesimulator"
                    | "macosx"
                    | "appletvos"
                    | "appletvsimulator"
                    | "watchos"
                    | "watchsimulator"
                    | "xros"
                    | "xrsimulator"
            ))
        .then_some(2);
    }

    // Search paths (`-I`, `-F`, `-L`, `-isystem`, `-iquote`, `-iframework`).
    for pfx in ["-I", "-F", "-L"] {
        if let Some(rest) = raw.strip_prefix(pfx) {
            if rest.is_empty() {
                let next = tokens.get(idx + 1)?.as_str();
                return is_safe_search_path_arg(next, candidate_dirs, allow_var_refs).then_some(2);
            }
            return is_safe_search_path_arg(rest, candidate_dirs, allow_var_refs).then_some(1);
        }
    }
    if matches!(raw, "-isystem" | "-iquote" | "-iframework") {
        let next = tokens.get(idx + 1)?.as_str();
        return is_safe_search_path_arg(next, candidate_dirs, allow_var_refs).then_some(2);
    }

    // Libraries & frameworks (`-l<lib>`, `-l <lib>`, `-weak-l<lib>`, `-framework <name>`, `-weak_framework <name>`, `-reexport_framework <name>`)
    // ONLY in linker flag settings (`OTHER_LDFLAGS*` / `OTHER_LIBTOOLFLAGS*`), never in `OTHER_SWIFT_FLAGS` / `OTHER_CFLAGS`,
    // and never matching `-load*` plugin flags.
    let is_linker_like = is_linker_flag_setting_key(k_up)
        || k_up == "OTHER_LIBTOOLFLAGS"
        || k_up.starts_with("OTHER_LIBTOOLFLAGS_");
    if is_linker_like {
        if let Some(rest) = raw.strip_prefix("-weak-l") {
            return is_safe_ident(rest).then_some(1);
        }
        if let Some(rest) = raw.strip_prefix("-l") {
            if rest.is_empty() {
                let next = tokens.get(idx + 1)?.as_str();
                return is_safe_ident(next).then_some(2);
            }
            if rest.to_ascii_lowercase().starts_with("oad") {
                return None;
            }
            return is_safe_ident(rest).then_some(1);
        }
        if matches!(
            raw,
            "-framework" | "-weak_framework" | "-reexport_framework" | "-u"
        ) {
            let next = tokens.get(idx + 1)?.as_str();
            return is_safe_ident(next).then_some(2);
        }
        if raw == "-undefined" {
            let mode = tokens.get(idx + 1)?.as_str();
            return matches!(mode, "dynamic_lookup" | "suppress" | "error" | "warning")
                .then_some(2);
        }
        if matches!(raw, "-compatibility_version" | "-current_version") {
            let ver = tokens.get(idx + 1)?.as_str();
            return (!ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
                .then_some(2);
        }
    }

    // Linker rpath/install_name & `-Wl,...` ONLY in `OTHER_LDFLAGS`!
    if is_linker_flag_setting_key(k_up) {
        if is_rpath_flag_token(raw) {
            let next = tokens.get(idx + 1)?.as_str();
            return is_safe_rpath_or_install_name_arg(next, candidate_dirs, allow_var_refs)
                .then_some(2);
        }
        if let Some(wl_rest) = raw.strip_prefix("-Wl,") {
            return is_safe_wl_comma_flag(wl_rest, candidate_dirs, allow_var_refs).then_some(1);
        }
    }

    // `-Xlinker <safe_flag>` (only safe single flags, never `@...`, never `--ld-path`, never `-sectcreate`).
    if raw == "-Xlinker"
        && (is_linker_flag_setting_key(k_up)
            || k_up == "OTHER_SWIFT_FLAGS"
            || k_up.starts_with("OTHER_SWIFT_FLAGS_"))
    {
        let next = tokens.get(idx + 1)?.as_str();
        return is_safe_xlinker_single_arg(next).then_some(2);
    }

    // `-Xfrontend <safe_diagnostic_flag>` ONLY in `OTHER_SWIFT_FLAGS`.
    if raw == "-Xfrontend"
        && (k_up == "OTHER_SWIFT_FLAGS" || k_up.starts_with("OTHER_SWIFT_FLAGS_"))
    {
        let next = tokens.get(idx + 1)?.as_str();
        if is_safe_xfrontend_single_arg(next) {
            return Some(2);
        }
        if next == "-enable-upcoming-feature" {
            let feat = tokens.get(idx + 2)?.as_str();
            return is_safe_ident(feat).then_some(3);
        }
        return None;
    }

    // `-Xcc <safe_warning_or_define_or_modulemap>` ONLY in `OTHER_SWIFT_FLAGS`.
    if raw == "-Xcc" && (k_up == "OTHER_SWIFT_FLAGS" || k_up.starts_with("OTHER_SWIFT_FLAGS_")) {
        let next = tokens.get(idx + 1)?.as_str();
        if is_safe_warning_flag(next)
            || matches!(next, "-fmodules" | "-fobjc-arc" | "-fno-objc-arc")
        {
            return Some(2);
        }
        if let Some(mm_path) = next.strip_prefix("-fmodule-map-file=")
            && is_safe_module_map_file_arg(mm_path, candidate_dirs, allow_var_refs)
        {
            return Some(2);
        }
        if let Some(rest) = next.strip_prefix("-D")
            && !rest.is_empty()
            && is_safe_macro_arg(rest, allow_var_refs)
        {
            return Some(2);
        }
        return None;
    }

    None
}

pub(crate) fn is_forbidden_non_flag_setting_token(raw_tok: &str) -> bool {
    if raw_tok == "-B" || raw_tok.starts_with("-B") {
        return true;
    }
    let low = raw_tok.to_ascii_lowercase();
    is_forbidden_non_flag_setting_token_lower(&low)
}

pub(crate) fn is_forbidden_non_flag_setting_token_lower(low: &str) -> bool {
    if low == "-load"
        || low.starts_with("-load=")
        || low.starts_with("-load-pass-plugin")
        || low.starts_with("--ld-path")
        || low.starts_with("-fuse-ld")
        || low.starts_with("--config")
        || low.starts_with("-fpass-plugin")
        || low == "-b"
    {
        return true;
    }
    for needle in [
        "-load-plugin-executable",
        "-load-plugin-library",
        "-external-plugin-path",
        "-plugin-path",
        "-in-process-plugin-server-path",
        "-external-plugin-server-path",
        "-plugin-server-path",
        "-fplugin",
        "-fpass-plugin",
        "-xclang",
        "-skipmacrovalidation",
        "-skippackagepluginvalidation",
        "-disable-sandbox",
        "--ld-path",
        "-fuse-ld=",
        "--config=",
    ] {
        if low.contains(needle) {
            return true;
        }
    }
    false
}

pub(crate) fn contains_compiler_plugin_or_macro_flags_internal(
    key: &str,
    values: &[&str],
    candidate_dirs: &[PathBuf],
    allow_var_refs: bool,
    expanded_xcode_dirs: Option<(Option<&str>, Option<&str>)>,
) -> bool {
    if has_disallowed_arch_condition(key) {
        return true;
    }
    if allow_var_refs && values.iter().any(|v| has_nested_xcode_var_indirection(v)) {
        return true;
    }
    let k_up = key
        .split('[')
        .next()
        .unwrap_or(key)
        .trim()
        .to_ascii_uppercase();
    if matches!(
        k_up.as_str(),
        "SWIFT_PLUGIN_SERVER_PATH"
            | "SWIFT_LOAD_PLUGIN_EXECUTABLE"
            | "IDEPACKAGESUPPORTDISABLEPLUGINEXECUTION"
    ) {
        return true;
    }
    if k_up == "ENABLE_USER_SCRIPT_SANDBOXING" {
        return !(values.len() == 1 && values[0].trim().eq_ignore_ascii_case("yes"));
    }

    let mut all_tokens: Vec<String> = Vec::new();
    for &val in values {
        // Check a whole element directly before whitespace splitting when it is a single
        // `@<path>` (possibly containing spaces, e.g. `@rpath/my dir/evil.rsp`) rather than
        // multiple whitespace-separated rpath entries like `@executable_path/Frameworks @loader_path/Frameworks`.
        let trimmed = val.trim();
        let (unwrapped_whole, whole_wrapped) = unwrap_driver_eq_prefixes(trimmed);
        if unwrapped_whole.starts_with('@') && !unwrapped_whole[1..].contains(" @") {
            let prev_tok = all_tokens
                .last()
                .map(|s| unwrap_driver_eq_prefixes(s.as_str()));
            let allowed_pos = (!whole_wrapped && is_apple_rpath_setting_key(&k_up))
                || (!whole_wrapped
                    && is_linker_flag_setting_key(&k_up)
                    && matches!(prev_tok, Some((p_tok, false)) if is_rpath_flag_token(p_tok)));
            if !allowed_pos
                || !is_safe_apple_rpath_at_token_in_dirs(unwrapped_whole, candidate_dirs)
            {
                return true;
            }
        }
        all_tokens.extend(split_setting_tokens(val));
    }

    // 1. Flag-bearing settings: STRICT ALLOWLIST! Anything not explicitly allowed is rejected.
    if is_compiler_or_linker_flag_setting_key(&k_up) {
        let mut idx = 0usize;
        while idx < all_tokens.len() {
            match consume_allowed_flag_token(
                &k_up,
                &all_tokens,
                idx,
                candidate_dirs,
                allow_var_refs,
                expanded_xcode_dirs,
            ) {
                Some(consumed) if consumed > 0 => idx += consumed,
                _ => return true,
            }
        }
        return false;
    }

    // 2. Apple rpath / install-name settings: allow only safe `@rpath`/`@executable_path`/`@loader_path`
    //    (regular-file checked) or safe search paths / Xcode vars, NEVER flags or arbitrary `@`.
    if is_apple_rpath_setting_key(&k_up) {
        for raw_tok in &all_tokens {
            let (tok, was_wrapped) = unwrap_driver_eq_prefixes(raw_tok);
            if tok.is_empty() {
                continue;
            }
            if was_wrapped {
                return true;
            }
            if !is_safe_rpath_or_install_name_arg(tok, candidate_dirs, allow_var_refs) {
                return true;
            }
        }
        return false;
    }

    // 3. All other settings (e.g., `PACKAGE_SWIFT_LITERAL`, custom helper vars): reject any
    //    `@`-token, driver-wrapped `@`, `-B...`, or known compiler plugin/linker hijack flag.
    for raw_tok in &all_tokens {
        let (tok, _) = unwrap_driver_eq_prefixes(raw_tok);
        if tok.is_empty() {
            continue;
        }
        if is_forbidden_non_flag_setting_token(tok) {
            return true;
        }
        if tok.starts_with('@') {
            return true;
        }
        let lower = tok.to_ascii_lowercase();
        let driver_comma = if lower.starts_with("-wl,")
            || lower.starts_with("-wa,")
            || lower.starts_with("-wp,")
        {
            Some(&tok[4..])
        } else {
            None
        };
        if let Some(orig_rest) = driver_comma {
            for pt in orig_rest.split(',') {
                let (clean_pt, _) = unwrap_driver_eq_prefixes(pt);
                if clean_pt.starts_with('@') || is_forbidden_non_flag_setting_token(clean_pt) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn contains_compiler_plugin_or_macro_flags_in_dirs(
    key: &str,
    values: &[&str],
    candidate_dirs: &[PathBuf],
) -> bool {
    contains_compiler_plugin_or_macro_flags_internal(key, values, candidate_dirs, true, None)
}

pub fn contains_compiler_plugin_or_macro_flag_in_dirs(
    key: &str,
    value: &str,
    candidate_dirs: &[PathBuf],
) -> bool {
    contains_compiler_plugin_or_macro_flags_internal(key, &[value], candidate_dirs, true, None)
}

pub fn contains_compiler_plugin_or_macro_flag(key: &str, value: &str) -> bool {
    contains_compiler_plugin_or_macro_flags_internal(key, &[value], &[], true, None)
}

/// Audit the JSON array emitted by `xcodebuild -showBuildSettings -json` for an untrusted PR /
/// zero-trust build. Validates every target's fully expanded build settings against the strict
/// flag allowlist, trusted system tool paths, and regular-file `@`-path checks against each
/// target's real expanded `SRCROOT` / `PROJECT_DIR`.
pub fn audit_expanded_xcode_build_settings_json(
    raw_json: &str,
    repo_real: &Path,
    policy_context: &str,
) -> Result<()> {
    let parsed: Value = serde_json::from_str(raw_json).with_context(|| {
        format!(
            "refusing unparseable `xcodebuild -showBuildSettings -json` output {policy_context}"
        )
    })?;
    let Some(targets) = parsed.as_array() else {
        bail!(
        "refusing unexpected non-array `xcodebuild -showBuildSettings -json` output {policy_context}"
    );
    };
    if targets.is_empty() {
        bail!("refusing empty `xcodebuild -showBuildSettings -json` target list {policy_context}");
    }

    for entry in targets {
        let target_name = entry
            .get("target")
            .and_then(|v| v.as_str())
            .unwrap_or("<unknown>");
        let Some(bs) = entry.get("buildSettings").and_then(|v| v.as_object()) else {
            bail!(
            "refusing missing `buildSettings` object for target '{target_name}' in `xcodebuild -showBuildSettings -json` {policy_context}"
        );
        };

        let mut target_dirs: Vec<PathBuf> = Vec::new();
        push_unique_dir(&mut target_dirs, repo_real.to_path_buf());
        for dir_key in ["SRCROOT", "PROJECT_DIR", "SOURCE_ROOT"] {
            if let Some(ds) = bs.get(dir_key).and_then(|v| v.as_str()) {
                let trimmed = ds.trim();
                if !trimmed.is_empty() {
                    push_unique_dir(&mut target_dirs, PathBuf::from(trimmed));
                }
            }
        }
        check_dirs_for_default_rpath_files(&target_dirs, policy_context)?;

        let toolchain_dir = bs
            .get("TOOLCHAIN_DIR")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let developer_dir = bs
            .get("DEVELOPER_DIR")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        for (k, v) in bs {
            let Some(vs) = v.as_str() else {
                continue;
            };
            let v_trim = vs.trim();
            if v_trim.is_empty() {
                continue;
            }
            let k_up = k.split('[').next().unwrap_or(k).trim().to_ascii_uppercase();

            if k_up == "ENABLE_USER_SCRIPT_SANDBOXING" && !v_trim.eq_ignore_ascii_case("yes") {
                bail!(
                "refusing expanded build setting `{k}={v_trim}` for target '{target_name}' {policy_context}"
            );
            }
            if is_dangerous_xcode_setting_key(&k_up) {
                let always_forbidden = matches!(
                    k_up.as_str(),
                    "COMPILATION_CACHE_REMOTE_SERVICE_PATH"
                        | "COMPILATION_CACHE_PLUGIN_PATH"
                        | "SWIFT_PLUGIN_SERVER_PATH"
                        | "SWIFT_LOAD_PLUGIN_EXECUTABLE"
                        | "IDEPACKAGESUPPORTDISABLEPLUGINEXECUTION"
                );
                if always_forbidden || !is_trusted_system_tool_or_sdk_path(v_trim) {
                    bail!(
                    "refusing dangerous expanded Xcode build setting `{k}={v_trim}` for target '{target_name}' {policy_context}"
                );
                }
            }
            if (is_compiler_or_linker_flag_setting_key(&k_up) || is_apple_rpath_setting_key(&k_up))
                && !is_xcode_builtin_expanded_flags_default(&k_up, v_trim, bs)
                && contains_compiler_plugin_or_macro_flags_internal(
                    &k_up,
                    &[v_trim],
                    &target_dirs,
                    false,
                    Some((toolchain_dir, developer_dir)),
                )
            {
                bail!(
                "refusing disallowed expanded build setting `{k}={v_trim}` for target '{target_name}' {policy_context}"
            );
            }
        }
    }
    Ok(())
}

/// Target `(arch, sdk)` pairs audited via `xcodebuild -showBuildSettings -json` for an
/// untrusted-PR build of `platform`, ensuring `CURRENT_ARCH`-dependent expressions and
/// SDK-conditional settings are evaluated across every target architecture slice.
pub fn untrusted_preflight_arch_sdk_matrix(
    platform: ApplePlatform,
) -> &'static [(&'static str, &'static str)] {
    match platform {
        ApplePlatform::Ios => &[("arm64", "iphoneos")],
        ApplePlatform::IosSimulator => {
            &[("arm64", "iphonesimulator"), ("x86_64", "iphonesimulator")]
        }
        ApplePlatform::MacOs => &[("arm64", "macosx"), ("x86_64", "macosx")],
        ApplePlatform::TvOs => &[("arm64", "appletvos")],
        ApplePlatform::WatchOs => &[("arm64_32", "watchos"), ("arm64", "watchos")],
        ApplePlatform::VisionOs => &[("arm64", "xros")],
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn strip_sdk_and_arch_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-sdk" || a == "-arch" {
            i += 2;
            continue;
        }
        if a.starts_with("ARCHS=")
            || a.starts_with("CURRENT_ARCH=")
            || a.starts_with("ONLY_ACTIVE_ARCH=")
        {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

#[cfg(target_os = "macos")]
pub fn run_and_audit_expanded_xcode_build_settings(
    repo_real: &Path,
    show_args: &[String],
    platform: ApplePlatform,
    build_env: &HashMap<String, String>,
    policy_context: &str,
) -> Result<()> {
    let base_args = strip_sdk_and_arch_args(show_args);
    let has_flag = |flag: &str| base_args.iter().any(|a| a == flag);
    for &(arch, sdk) in untrusted_preflight_arch_sdk_matrix(platform) {
        let mut cmd = Command::new("/usr/bin/xcodebuild");
        cmd.args(&base_args).args(["-sdk", sdk]);
        if !has_flag("-disableAutomaticPackageResolution") {
            cmd.arg("-disableAutomaticPackageResolution");
        }
        if !has_flag("-onlyUsePackageVersionsFromResolvedFile") {
            cmd.arg("-onlyUsePackageVersionsFromResolvedFile");
        }
        if !has_flag("-skipPackageUpdates") {
            cmd.arg("-skipPackageUpdates");
        }
        cmd.arg(format!("CURRENT_ARCH={arch}"))
            .arg(format!("ARCHS={arch}"))
            .arg("ONLY_ACTIVE_ARCH=YES")
            .args(["-showBuildSettings", "-json"])
            .current_dir(repo_real)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        apply_clean_build_env(&mut cmd, build_env);
        let out = cmd.output().with_context(|| {
        format!(
            "running `xcodebuild -showBuildSettings -json` (sdk={sdk}, arch={arch}) for untrusted-PR preflight {policy_context}"
        )
    })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
            "refusing build because `xcodebuild -showBuildSettings -json` (sdk={sdk}, arch={arch}) failed (rc={}) {policy_context}: {}",
            out.status.code().unwrap_or(1),
            stderr.trim()
        );
        }
        let stdout = String::from_utf8(out.stdout).with_context(|| {
        format!(
            "non-UTF8 `xcodebuild -showBuildSettings -json` output (sdk={sdk}, arch={arch}) {policy_context}"
        )
    })?;
        audit_expanded_xcode_build_settings_json(&stdout, repo_real, policy_context)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn validate_repo_xcode_setting(
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    job_slot_id: &str,
    scope_prefix: &str,
    key: &str,
    value: &str,
) -> Result<()> {
    validate_repo_xcode_setting_in_dirs(
        has_asc_signing,
        role,
        trusted_slots,
        allow_generator_on_signer,
        job_slot_id,
        scope_prefix,
        key,
        value,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn validate_repo_xcode_setting_in_dirs(
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    job_slot_id: &str,
    scope_prefix: &str,
    key: &str,
    value: &str,
    candidate_dirs: &[PathBuf],
) -> Result<()> {
    if !trusted_slots.is_empty() && !trusted_slots.iter().any(|s| s == job_slot_id) {
        bail!(
        "refusing {scope_prefix}.{key} for untrusted slot '{job_slot_id}' (worker trusted_slots={trusted_slots:?})"
    );
    }
    let zt = resolve_zero_trust_job_policy(
        has_asc_signing,
        role,
        trusted_slots,
        allow_generator_on_signer,
        job_slot_id,
    );
    if !zt.allow_untrusted_plugins {
        let context = if job_slot_id == LOCAL_UNTRUSTED_PR_SLOT {
            "in local `--untrusted-pr` build".to_string()
        } else {
            format!("on signing-capable worker for untrusted slot '{job_slot_id}'")
        };
        if key.contains("$(") || key.contains("${") || value.contains("$(") || value.contains("${")
        {
            bail!(
            "refusing Xcode variable indirection `$(...)` / `${{...}}` in `{scope_prefix}.{key}` {context}"
        );
        }
        if is_dangerous_xcode_setting_key(key) {
            bail!("refusing dangerous Xcode build setting `{scope_prefix}.{key}` {context}");
        }
        if contains_compiler_plugin_or_macro_flag_in_dirs(key, value, candidate_dirs) {
            bail!("refusing compiler plugin/macro flag in `{scope_prefix}.{key}` {context}");
        }
    }
    Ok(())
}

pub fn xcodebuild_plugin_validation_args(allow_untrusted_plugins: bool) -> Vec<String> {
    if allow_untrusted_plugins {
        vec![
            "-skipPackagePluginValidation".into(),
            "-skipMacroValidation".into(),
        ]
    } else {
        vec!["ENABLE_USER_SCRIPT_SANDBOXING=YES".into()]
    }
}
