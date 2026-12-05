mod agent_swift;

use crate::modifiers::{skip_nested_block_comment, skip_swift_string_literal, try_skip_raw_string};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_core::config::home_dir;
use xcloom_core::diagnostics::{
    format_diagnostics_human, parse_xcode_diagnostics, CompilerDiagnostic,
};

pub use agent_swift::{
    lookup_hot_agent_token, register_hot_agent_token, resolve_hot_agent_token,
    unregister_hot_agent_token, XCLOOM_HOT_AGENT_SWIFT,
};
use agent_swift::{loopback_reload_reply_ok, send_loopback_reload_request};

/// Host Swift compiler flags enabling universal `<symbol>TX` `DynamicReplacementChainEntry` slots
/// across `internal`, `private`, and `public` functions, structs, classes, and SwiftUI `body` getters.
pub fn hot_reload_host_flags() -> Vec<String> {
    vec![
        "-Xfrontend".to_string(),
        "-enable-implicit-dynamic".to_string(),
        "-Xfrontend".to_string(),
        "-enable-private-imports".to_string(),
        "-Onone".to_string(),
    ]
}

/// Embedded C Mach-O `LC_SYMTAB` + Objective-C runtime hot-rebind constructor (`xcloom_hot_rebind.c`),
/// re-exported from [`xcloom_core::macho::XCLOOM_HOT_REBIND_C`] as the single workspace source of truth.
pub use xcloom_core::macho::XCLOOM_HOT_REBIND_C;

/// Result of lexer-aware Swift stored-property layout comparison (`detect_stored_property_layout_change`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StoredLayoutCheck {
    pub requires_full_rebuild: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub changed_types: Vec<String>,
    #[serde(default)]
    pub added_fields: Vec<String>,
    #[serde(default)]
    pub removed_fields: Vec<String>,
    #[serde(default)]
    pub modified_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedStoredProp {
    mutability: String,             // "let" or "var"
    storage_modifiers: Vec<String>, // e.g. ["lazy"], ["weak"], ["unowned"]
    name: String,
    type_sig: String,
    wrappers: Vec<String>,
}

impl ParsedStoredProp {
    fn decl_prefix(&self) -> String {
        if self.storage_modifiers.is_empty() {
            self.mutability.clone()
        } else {
            format!("{} {}", self.storage_modifiers.join(" "), self.mutability)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotPatchCompileRequest {
    pub swift_file: PathBuf,
    pub module_name: String,
    pub output_dir: PathBuf,
    #[serde(default = "default_patch_gen")]
    pub patch_gen: u64,
    #[serde(default)]
    pub sdk_path: Option<PathBuf>,
    #[serde(default)]
    pub target_triple: Option<String>,
    #[serde(default)]
    pub extra_swift_flags: Vec<String>,
    #[serde(default)]
    pub control_port: Option<u16>,
}

fn default_patch_gen() -> u64 {
    1
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotPatchCompileResult {
    pub dylib_path: PathBuf,
    pub compile_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_ms: Option<f64>,
    pub reloaded: bool,
    pub remote_status: Option<serde_json::Value>,
    #[serde(default = "default_true_bool")]
    pub succeeded: bool,
    #[serde(default)]
    pub diagnostics: Vec<CompilerDiagnostic>,
    #[serde(default)]
    pub rebound_symbols: usize,
    #[serde(default)]
    pub rebound_swift: usize,
    #[serde(default)]
    pub rebound_objc: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout_check: Option<StoredLayoutCheck>,
    /// Compilation engine that produced this patch (`"direct_hot"`, `"direct_build"`, or `"standalone_swiftc"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_engine: Option<String>,
}

/// Canonical v0.9 outcome alias carrying `rebound_symbols: usize` and `layout_check`.
pub type HotPatchOutcome = HotPatchCompileResult;

fn ensure_cached_rebind_object(
    output_dir: &Path,
    sdk_path: Option<&Path>,
    target_triple: Option<&str>,
) -> Result<PathBuf> {
    fs::create_dir_all(output_dir)?;
    let effective_sdk = sdk_path
        .map(Path::to_path_buf)
        .or_else(|| default_sdk_path_for_triple(target_triple));

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-hot-rebind-v2\0");
    hasher.update(XCLOOM_HOT_REBIND_C.as_bytes());
    hasher.update(b"\0");
    if let Some(ref sdk) = effective_sdk {
        hasher.update(sdk.to_string_lossy().as_bytes());
    }
    hasher.update(b"\0");
    if let Some(triple) = target_triple {
        hasher.update(triple.as_bytes());
    }
    let key = &hex::encode(hasher.finalize())[..12];

    let obj_path = output_dir.join(format!("xcloom_hot_rebind_{key}.o"));
    if obj_path.is_file() {
        return Ok(obj_path);
    }

    let shared_cache_dir = home_dir().join(".cache").join("xcloom").join("agent");
    let shared_obj = shared_cache_dir.join(format!("xcloom_hot_rebind_{key}.o"));
    if shared_obj.is_file() && fs::copy(&shared_obj, &obj_path).is_ok() {
        return Ok(obj_path);
    }

    let c_path = output_dir.join("xcloom_hot_rebind.c");
    fs::write(&c_path, XCLOOM_HOT_REBIND_C)?;

    let xcode_clang = Path::new(
        "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang",
    );
    let mut cmd = if xcode_clang.is_file() {
        Command::new(xcode_clang)
    } else {
        Command::new("clang")
    };
    cmd.arg("-O2")
        .arg("-c")
        .arg(&c_path)
        .arg("-o")
        .arg(&obj_path);
    if let Some(ref sdk) = effective_sdk {
        cmd.arg("-isysroot").arg(sdk);
    }
    if let Some(triple) = target_triple {
        cmd.arg("-target").arg(triple);
    }

    let out = cmd
        .output()
        .context("invoking clang for xcloom_hot_rebind.c")?;
    if !out.status.success() {
        bail!(
            "clang failed compiling xcloom_hot_rebind.c: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    if fs::create_dir_all(&shared_cache_dir).is_ok() {
        let tmp_shared = shared_cache_dir.join(format!(
            ".xcloom_hot_rebind_{key}.{}.tmp",
            std::process::id()
        ));
        if fs::copy(&obj_path, &tmp_shared).is_ok() {
            let _ = fs::rename(&tmp_shared, &shared_obj);
        }
    }

    Ok(obj_path)
}

fn default_macos_sdk_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let p = Path::new(
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
        );
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// `xcrun --sdk` name for an Apple target triple; `None` for macOS and non-Apple triples.
fn apple_sdk_name_for_triple(triple: &str) -> Option<&'static str> {
    let t = triple.to_ascii_lowercase();
    if !t.contains("apple") {
        return None;
    }
    let sim = t.contains("simulator");
    if t.contains("-ios") {
        Some(if sim { "iphonesimulator" } else { "iphoneos" })
    } else if t.contains("-tvos") {
        Some(if sim { "appletvsimulator" } else { "appletvos" })
    } else if t.contains("-watchos") {
        Some(if sim { "watchsimulator" } else { "watchos" })
    } else if t.contains("-xros") || t.contains("-visionos") {
        Some(if sim { "xrsimulator" } else { "xros" })
    } else {
        None
    }
}

/// SDK to compile against when the caller gave none. A triple mirrored from the project's editor
/// config (`-target arm64-apple-ios…-simulator`) needs the matching platform SDK: the mirrored
/// `-sdk` flag is dropped on purpose (repo files must not choose a sysroot), so the SDK is looked
/// up in the active Xcode instead of defaulting to macOS, which cannot build an iOS triple.
fn default_sdk_path_for_triple(triple: Option<&str>) -> Option<PathBuf> {
    let Some(sdk_name) = triple.and_then(apple_sdk_name_for_triple) else {
        return default_macos_sdk_path();
    };
    #[cfg(target_os = "macos")]
    {
        static CACHE: std::sync::OnceLock<
            std::sync::Mutex<BTreeMap<&'static str, Option<PathBuf>>>,
        > = std::sync::OnceLock::new();
        let cache = CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
        if let Ok(mut map) = cache.lock() {
            return map
                .entry(sdk_name)
                .or_insert_with(|| {
                    let direct_rel = match sdk_name {
                        "iphonesimulator" => {
                            Some("iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk")
                        }
                        "iphoneos" => Some("iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"),
                        "watchsimulator" => {
                            Some("WatchSimulator.platform/Developer/SDKs/WatchSimulator.sdk")
                        }
                        "watchos" => Some("WatchOS.platform/Developer/SDKs/WatchOS.sdk"),
                        "appletvsimulator" => {
                            Some("AppleTVSimulator.platform/Developer/SDKs/AppleTVSimulator.sdk")
                        }
                        "appletvos" => Some("AppleTVOS.platform/Developer/SDKs/AppleTVOS.sdk"),
                        "xrsimulator" => {
                            Some("XRSimulator.platform/Developer/SDKs/XRSimulator.sdk")
                        }
                        "xros" => Some("XROS.platform/Developer/SDKs/XROS.sdk"),
                        _ => None,
                    };
                    if let Some(rel) = direct_rel {
                        let direct =
                            Path::new("/Applications/Xcode.app/Contents/Developer/Platforms")
                                .join(rel);
                        if direct.is_dir() {
                            return Some(direct);
                        }
                    }
                    let out = Command::new("/usr/bin/xcrun")
                        .args(["--sdk", sdk_name, "--show-sdk-path"])
                        .output()
                        .ok()?;
                    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
                    (out.status.success() && p.is_dir()).then_some(p)
                })
                .clone();
        }
    }
    let _ = sdk_name;
    None
}

fn validate_system_xcode_plugin_path(raw_dir: &str) -> Result<()> {
    let trimmed = raw_dir.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        bail!("unsafe extra_swift_flags: empty or NUL -plugin-path");
    }
    let p = Path::new(trimmed);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("unsafe extra_swift_flags: non-system -plugin-path '{trimmed}' rejected");
    }
    // Only trusted Apple `/Applications/Xcode*.app/Contents/Developer/.../plugins` directories are allowed.
    let s = trimmed.replace('\\', "/");
    if !s.starts_with("/Applications/Xcode")
        || !s.contains(".app/Contents/Developer/")
        || !(s.ends_with("/usr/lib/swift/host/plugins")
            || s.ends_with("/usr/local/lib/swift/host/plugins"))
    {
        bail!("unsafe extra_swift_flags: untrusted -plugin-path '{trimmed}' rejected");
    }
    if let Ok(meta) = fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            bail!("unsafe extra_swift_flags: symlink -plugin-path '{trimmed}' rejected");
        }
        let canon = fs::canonicalize(p)?;
        let canon_str = canon.to_string_lossy();
        if !canon_str.starts_with("/Applications/Xcode") {
            bail!("unsafe extra_swift_flags: -plugin-path '{trimmed}' escaped /Applications/Xcode");
        }
    }
    Ok(())
}

/// Validate a trusted Apple Xcode macro plugin specification (`<path>#<plugin_or_module_names>`)
/// used by SwiftUI `#Preview`, `@Observable`, SwiftData `@Model`, and `#Predicate`.
/// Rejects arbitrary user/temp paths (e.g. `/tmp/evil#EvilMacro`) and symlinks escaping Xcode.
fn validate_system_xcode_plugin_spec(raw_spec: &str, opt_name: &str) -> Result<()> {
    let trimmed = raw_spec.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        bail!("unsafe extra_swift_flags: empty or NUL {opt_name}");
    }
    let (path_part, suffix_opt) = match trimmed.split_once('#') {
        Some((p, s)) => (p.trim(), Some(s.trim())),
        None => (trimmed, None),
    };
    if let Some(suffix) = suffix_opt
        && (suffix.is_empty()
            || suffix.len() > 256
            || !suffix.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b',' | b'/' | b'#')
            })
            || suffix.contains(".."))
    {
        bail!("unsafe extra_swift_flags: invalid plugin target suffix in '{opt_name} {trimmed}'");
    }
    let p = Path::new(path_part);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("unsafe extra_swift_flags: non-system {opt_name} '{trimmed}' rejected");
    }
    let s = path_part.replace('\\', "/");
    let under_xcode =
        s.starts_with("/Applications/Xcode") && s.contains(".app/Contents/Developer/");
    let in_trusted_plugin_tree = s.contains("/usr/lib/swift/host/plugins")
        || s.contains("/usr/local/lib/swift/host/plugins")
        || s.contains("/usr/bin/");
    if !under_xcode || !in_trusted_plugin_tree {
        bail!("unsafe extra_swift_flags: untrusted {opt_name} '{trimmed}' rejected");
    }
    if let Ok(meta) = fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            bail!("unsafe extra_swift_flags: symlink {opt_name} '{trimmed}' rejected");
        }
        let canon = fs::canonicalize(p)?;
        let canon_str = canon.to_string_lossy();
        if !canon_str.starts_with("/Applications/Xcode") {
            bail!("unsafe extra_swift_flags: {opt_name} '{trimmed}' escaped /Applications/Xcode");
        }
    }
    Ok(())
}

/// Strictly validate `extra_swift_flags` before invoking `swiftc` so untrusted Canvas/HTTP/config
/// callers cannot execute arbitrary Swift macro plugins (`-load-plugin-executable`, `-Xfrontend`, etc.),
/// load response files (`@...`), redirect compiler outputs (`-o`, `-emit*`, `-save-temps`,
/// `-serialize*`, `-index-store-path`), or escape `repo_root` via `-I` / `-F` / `-L` search paths.
pub fn validate_extra_swift_flags(flags: &[String], repo_root: Option<&Path>) -> Result<()> {
    let canon_root = match repo_root {
        Some(r) => Some(
            fs::canonicalize(r)
                .with_context(|| format!("canonicalizing repo root {}", r.display()))?,
        ),
        None => None,
    };

    let validate_search_dir = |dir_arg: &str, opt_name: &str| -> Result<()> {
        let trimmed = dir_arg.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            bail!("unsafe extra_swift_flags: empty or NUL path for '{opt_name}'");
        }
        let p = Path::new(trimmed);
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("unsafe extra_swift_flags: '..' traversal in '{opt_name} {trimmed}'");
        }
        if let Some(ref root) = canon_root {
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                root.join(p)
            };
            let mut probe = resolved.as_path();
            let mut checked_canon = false;
            loop {
                if let Ok(meta) = fs::symlink_metadata(probe) {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "unsafe extra_swift_flags: symlink search path rejected in '{opt_name} {trimmed}'"
                        );
                    }
                    if !checked_canon {
                        let canon = fs::canonicalize(probe)?;
                        if !canon.starts_with(root) {
                            bail!(
                                "unsafe extra_swift_flags: search path '{trimmed}' escapes repository root"
                            );
                        }
                        checked_canon = true;
                    }
                }
                if probe == root.as_path() {
                    break;
                }
                let Some(parent) = probe.parent() else {
                    break;
                };
                if parent == probe {
                    break;
                }
                probe = parent;
            }
            if !checked_canon && !resolved.starts_with(root) {
                bail!("unsafe extra_swift_flags: search path '{trimmed}' escapes repository root");
            }
        } else if let Ok(meta) = fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            bail!(
                "unsafe extra_swift_flags: symlink search path rejected in '{opt_name} {trimmed}'"
            );
        }
        Ok(())
    };

    let validate_ident = |val: &str, opt_name: &str| -> Result<()> {
        if val.is_empty()
            || val.len() > 128
            || !val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        {
            bail!("unsafe extra_swift_flags: invalid identifier '{val}' for '{opt_name}'");
        }
        Ok(())
    };

    const FORBIDDEN_PREFIXES: &[&str] = &[
        "-load-plugin-library",
        "-in-process-plugin-server-path",
        "-external-plugin-server-path",
        "-plugin-server-path",
        "-fplugin",
        "-load",
        "-load-pass-plugin",
        "-Xcc",
        "-Xlinker",
        "-Xllvm",
        "-Xswiftc",
        "-tools-directory",
        "-resource-dir",
        "-sdk",
        "-sysroot",
        "-isysroot",
        "-visualc-tools-root",
        "-o",
        "-emit",
        "-save-temps",
        "-serialize",
        "-index-store-path",
        "-index-unit-output-path",
        "-module-cache-path",
        "-clang-scanner-module-cache-path",
        "-pch-output-dir",
        "-supplementary-output-file-map",
        "-output-file-map",
        "-parseable-output",
        "-trace-stats-dir",
        "-working-directory",
        "-record-path",
    ];

    let is_safe_single_frontend_flag = |arg: &str| -> Result<bool> {
        if matches!(
            arg,
            "-enable-implicit-dynamic"
                | "-enable-private-imports"
                | "-enable-bare-slash-regex"
                | "-enable-actor-data-race-checks"
                | "-disable-availability-checking"
                | "-enable-objc-interop"
                | "-internalize-at-link"
                | "-enable-library-evolution"
                | "-enable-testing"
                | "-parse-as-library"
                | "-suppress-warnings"
                | "-warnings-as-errors"
        ) {
            return Ok(true);
        }
        for prefix in [
            "-default-isolation=",
            "-strict-concurrency=",
            "-cxx-interoperability-mode=",
            "-enforce-exclusivity=",
        ] {
            if let Some(val) = arg.strip_prefix(prefix) {
                validate_ident(val, prefix.trim_end_matches('='))?;
                return Ok(true);
            }
        }
        Ok(false)
    };

    let mut i = 0usize;
    while i < flags.len() {
        let f = flags[i].as_str();
        if f.is_empty() || f.contains('\0') {
            bail!("unsafe extra_swift_flags: empty or NUL flag");
        }
        if f.starts_with('@') {
            bail!("unsafe extra_swift_flags: response files ('{f}') are forbidden");
        }

        // Allow strictly allowlisted safe `-Xfrontend` flags needed by SwiftUI / Swift 6 targets
        // (e.g. `-enable-implicit-dynamic`, `-enable-experimental-feature`, `-disable-availability-checking`,
        // or system Xcode macro plugins) while continuing to block arbitrary/RCE frontend flags.
        if f == "-Xfrontend" {
            let Some(next_arg) = flags.get(i + 1).map(String::as_str) else {
                bail!("unsafe extra_swift_flags: missing argument after '-Xfrontend'");
            };
            if is_safe_single_frontend_flag(next_arg)? {
                i += 2;
                continue;
            }
            if matches!(
                next_arg,
                "-enable-upcoming-feature"
                    | "-enable-experimental-feature"
                    | "-package-name"
                    | "-module-alias"
            ) {
                let (val_idx, step) = if flags.get(i + 2).map(String::as_str) == Some("-Xfrontend")
                {
                    (i + 3, 4)
                } else {
                    (i + 2, 3)
                };
                let Some(val) = flags.get(val_idx).map(String::as_str) else {
                    bail!("unsafe extra_swift_flags: missing value after '-Xfrontend {next_arg}'");
                };
                validate_ident(val, next_arg)?;
                i += step;
                continue;
            }
            if matches!(
                next_arg,
                "-plugin-path" | "-external-plugin-path" | "-load-plugin-executable"
            ) {
                let (val_idx, step) = if flags.get(i + 2).map(String::as_str) == Some("-Xfrontend")
                {
                    (i + 3, 4)
                } else {
                    (i + 2, 3)
                };
                let Some(val) = flags.get(val_idx).map(String::as_str) else {
                    bail!("unsafe extra_swift_flags: missing path after '-Xfrontend {next_arg}'");
                };
                if next_arg == "-plugin-path" {
                    validate_system_xcode_plugin_path(val)?;
                } else {
                    validate_system_xcode_plugin_spec(val, next_arg)?;
                }
                i += step;
                continue;
            }
            bail!("unsafe extra_swift_flags: forbidden compiler flag '-Xfrontend {next_arg}'");
        }

        if matches!(f, "-external-plugin-path" | "-load-plugin-executable") {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swift_flags: missing path after '{f}'");
            };
            validate_system_xcode_plugin_spec(next_val, f)?;
            i += 2;
            continue;
        }
        if f.starts_with("-external-plugin-path=") || f.starts_with("-load-plugin-executable=") {
            bail!("unsafe extra_swift_flags: forbidden compiler flag '{f}'");
        }

        for bad in FORBIDDEN_PREFIXES {
            if f == *bad
                || (*bad == "-emit" && f.starts_with("-emit"))
                || (*bad == "-serialize" && f.starts_with("-serialize"))
                || (*bad != "-o"
                    && f.strip_prefix(*bad)
                        .is_some_and(|rest| rest.starts_with('=')))
            {
                bail!("unsafe extra_swift_flags: forbidden compiler flag '{f}'");
            }
        }

        if f == "-plugin-path" {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swift_flags: missing path after '-plugin-path'");
            };
            validate_system_xcode_plugin_path(next_val)?;
            i += 2;
            continue;
        }
        if f.starts_with("-plugin-path=") {
            bail!("unsafe extra_swift_flags: forbidden compiler flag '{f}'");
        }

        if matches!(f, "-I" | "-F" | "-L") {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swift_flags: missing directory argument after '{f}'");
            };
            validate_search_dir(next_val, f)?;
            i += 2;
            continue;
        }
        if let Some(rest) = f
            .strip_prefix("-I")
            .or_else(|| f.strip_prefix("-F"))
            .or_else(|| f.strip_prefix("-L"))
            && !rest.is_empty()
        {
            validate_search_dir(rest, &f[..2])?;
            i += 1;
            continue;
        }

        if matches!(
            f,
            "-D" | "-framework"
                | "-l"
                | "-swift-version"
                | "-package-name"
                | "-module-alias"
                | "-target"
                | "-default-isolation"
                | "-enable-upcoming-feature"
                | "-enable-experimental-feature"
        ) {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swift_flags: missing value after '{f}'");
            };
            validate_ident(next_val, f)?;
            i += 2;
            continue;
        }
        if let Some(sym) = f.strip_prefix("-D") {
            validate_ident(sym, "-D")?;
            i += 1;
            continue;
        }
        if let Some(lib) = f.strip_prefix("-l") {
            validate_ident(lib, "-l")?;
            i += 1;
            continue;
        }
        if let Some(iso) = f.strip_prefix("-default-isolation=") {
            validate_ident(iso, "-default-isolation")?;
            i += 1;
            continue;
        }
        if let Some(lvl) = f.strip_prefix("-strict-concurrency=") {
            validate_ident(lvl, "-strict-concurrency")?;
            i += 1;
            continue;
        }
        if let Some(mode) = f.strip_prefix("-cxx-interoperability-mode=") {
            validate_ident(mode, "-cxx-interoperability-mode")?;
            i += 1;
            continue;
        }
        if let Some(mode) = f.strip_prefix("-enforce-exclusivity=") {
            validate_ident(mode, "-enforce-exclusivity")?;
            i += 1;
            continue;
        }
        if matches!(
            f,
            "-enable-testing"
                | "-enable-bare-slash-regex"
                | "-enable-actor-data-race-checks"
                | "-disable-availability-checking"
                | "-enable-objc-interop"
                | "-enable-library-evolution"
                | "-parse-as-library"
                | "-suppress-warnings"
                | "-warnings-as-errors"
                | "-Onone"
        ) {
            i += 1;
            continue;
        }

        bail!("unsafe extra_swift_flags: disallowed flag '{f}'");
    }

    Ok(())
}

/// Mirror exact Swift language/isolation/macro/search-path flags (`-swift-version`, `-target`,
/// `-default-isolation`, `-enable-upcoming-feature`, `-enable-experimental-feature`,
/// `-plugin-path`, system Xcode `-external-plugin-path`/`-load-plugin-executable`,
/// safe `-Xfrontend` pairs, `-D`, `-F`, `-I`) for `source_file` from `.xcloom/compile_flags.json`,
/// `buildServer.json`, or `.sourcekit-lsp/config.json`, sanitizing every candidate flag unit
/// through [`validate_extra_swift_flags`] so untrusted RCE flags or escaping paths are stripped!
pub fn extract_mirrored_swift_flags(repo_root: &Path, source_file: &Path) -> Vec<String> {
    let Ok(canon_root) = fs::canonicalize(repo_root) else {
        return Vec::new();
    };
    let rel_source = fs::canonicalize(source_file)
        .ok()
        .and_then(|c| c.strip_prefix(&canon_root).ok().map(Path::to_path_buf))
        .or_else(|| {
            source_file
                .strip_prefix(repo_root)
                .ok()
                .map(Path::to_path_buf)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| source_file.to_string_lossy().replace('\\', "/"));

    let mut raw_tokens = Vec::new();
    let candidates = [
        canon_root.join(".xcloom").join("compile_flags.json"),
        canon_root.join("buildServer.json"),
        canon_root.join(".sourcekit-lsp").join("config.json"),
    ];

    for cfg_path in &candidates {
        let Ok(meta) = fs::symlink_metadata(cfg_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 8 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(cfg_path) else {
            continue;
        };
        let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        collect_raw_flags_from_config_json(&json_val, source_file, &rel_source, &mut raw_tokens);
    }

    // Group candidate flags into atomic units, keep only the mirrored subset,
    // and pass each unit through `validate_extra_swift_flags` so RCE/escaping flags are dropped.
    let mut sanitized: Vec<String> = Vec::new();
    let mut seen_units: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut i = 0usize;

    while i < raw_tokens.len() {
        let tok = raw_tokens[i].trim();
        if tok == "-Xfrontend" {
            if let Some(next_tok) = raw_tokens.get(i + 1).map(|s| s.trim()) {
                let takes_val = matches!(
                    next_tok,
                    "-enable-upcoming-feature"
                        | "-enable-experimental-feature"
                        | "-package-name"
                        | "-module-alias"
                        | "-plugin-path"
                        | "-external-plugin-path"
                        | "-load-plugin-executable"
                );
                if takes_val {
                    let (unit, step) =
                        if raw_tokens.get(i + 2).map(|s| s.trim()) == Some("-Xfrontend") {
                            if let Some(v) = raw_tokens.get(i + 3).map(|s| s.trim()) {
                                (
                                    vec![
                                        "-Xfrontend".to_string(),
                                        next_tok.to_string(),
                                        "-Xfrontend".to_string(),
                                        v.to_string(),
                                    ],
                                    4,
                                )
                            } else {
                                (Vec::new(), 2)
                            }
                        } else if let Some(v) = raw_tokens.get(i + 2).map(|s| s.trim()) {
                            (
                                vec![
                                    "-Xfrontend".to_string(),
                                    next_tok.to_string(),
                                    v.to_string(),
                                ],
                                3,
                            )
                        } else {
                            (Vec::new(), 2)
                        };
                    if !unit.is_empty()
                        && validate_extra_swift_flags(&unit, Some(&canon_root)).is_ok()
                        && seen_units.insert(unit.clone())
                    {
                        sanitized.extend(unit);
                    }
                    i += step;
                    continue;
                }
                let unit = vec!["-Xfrontend".to_string(), next_tok.to_string()];
                if validate_extra_swift_flags(&unit, Some(&canon_root)).is_ok()
                    && seen_units.insert(unit.clone())
                {
                    sanitized.extend(unit);
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if matches!(
            tok,
            "-swift-version"
                | "-target"
                | "-default-isolation"
                | "-enable-upcoming-feature"
                | "-enable-experimental-feature"
                | "-package-name"
                | "-module-alias"
                | "-plugin-path"
                | "-external-plugin-path"
                | "-load-plugin-executable"
                | "-D"
                | "-F"
                | "-I"
        ) {
            if let Some(val) = raw_tokens.get(i + 1) {
                let unit = vec![tok.to_string(), val.trim().to_string()];
                if validate_extra_swift_flags(&unit, Some(&canon_root)).is_ok()
                    && seen_units.insert(unit.clone())
                {
                    sanitized.extend(unit);
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        let is_single_mirrored = tok.starts_with("-D")
            || tok.starts_with("-F")
            || tok.starts_with("-I")
            || tok.starts_with("-default-isolation=")
            || tok.starts_with("-strict-concurrency=")
            || tok.starts_with("-cxx-interoperability-mode=")
            || matches!(
                tok,
                "-enable-bare-slash-regex"
                    | "-enable-actor-data-race-checks"
                    | "-disable-availability-checking"
                    | "-enable-objc-interop"
            );
        if is_single_mirrored {
            let unit = vec![tok.to_string()];
            if validate_extra_swift_flags(&unit, Some(&canon_root)).is_ok()
                && seen_units.insert(unit.clone())
            {
                sanitized.extend(unit);
            }
        }
        i += 1;
    }

    sanitized
}

fn collect_raw_flags_from_config_json(
    val: &serde_json::Value,
    source_file: &Path,
    rel_source: &str,
    out: &mut Vec<String>,
) {
    let source_abs = source_file.to_string_lossy();
    let source_fname = source_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    let matches_source = |candidate_key: &str| -> bool {
        let norm = candidate_key.trim().replace('\\', "/");
        norm == rel_source
            || norm == source_abs
            || (!rel_source.is_empty() && norm.ends_with(&format!("/{rel_source}")))
            || (!source_fname.is_empty() && norm == source_fname)
    };

    match val {
        serde_json::Value::Array(arr) => {
            if arr.iter().all(|v| v.is_string()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        out.push(s.to_string());
                    }
                }
            } else {
                // e.g. `compile_commands` style array of `{ "file": "...", "arguments" / "command": ... }`
                for entry in arr {
                    if let Some(obj) = entry.as_object() {
                        let file_ok = obj
                            .get("file")
                            .and_then(|v| v.as_str())
                            .is_none_or(&matches_source);
                        if file_ok {
                            extract_flag_fields_from_obj(obj, out);
                        }
                    }
                }
            }
        }
        serde_json::Value::Object(obj) => {
            extract_flag_fields_from_obj(obj, out);

            // `.sourcekit-lsp/config.json` nested `swiftPM` object
            if let Some(spm) = obj.get("swiftPM").and_then(|v| v.as_object()) {
                extract_flag_fields_from_obj(spm, out);
                if let Some(triple) = spm.get("triple").and_then(|v| v.as_str()) {
                    out.push("-target".to_string());
                    out.push(triple.to_string());
                }
            }

            // Per-file map: `"files": { "Sources/Foo.swift": ["-D...", ...] }`
            if let Some(files_map) = obj.get("files").and_then(|v| v.as_object()) {
                for (k, fval) in files_map {
                    if matches_source(k) {
                        collect_raw_flags_from_config_json(fval, source_file, rel_source, out);
                    }
                }
            }

            // Target array: `"targets": [ { "sources": [...], "flags": [...] } ]`
            for list_key in ["targets", "commands", "compile_commands"] {
                if let Some(t_arr) = obj.get(list_key).and_then(|v| v.as_array()) {
                    for t_item in t_arr {
                        let Some(t_obj) = t_item.as_object() else {
                            continue;
                        };
                        let source_matched =
                            if let Some(srcs) = t_obj.get("sources").and_then(|v| v.as_array()) {
                                srcs.iter().filter_map(|v| v.as_str()).any(&matches_source)
                            } else if let Some(f) = t_obj.get("file").and_then(|v| v.as_str()) {
                                matches_source(f)
                            } else {
                                true
                            };
                        if source_matched {
                            extract_flag_fields_from_obj(t_obj, out);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_flag_fields_from_obj(
    obj: &serde_json::Map<String, serde_json::Value>,
    out: &mut Vec<String>,
) {
    for key in [
        "flags",
        "swift_flags",
        "swiftCompilerFlags",
        "compiler_args",
        "arguments",
        "argv",
    ] {
        if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    out.push(s.to_string());
                }
            }
        }
    }
    if let Some(cmd_line) = obj.get("command").and_then(|v| v.as_str()) {
        out.extend(split_shell_words(cmd_line));
    }
    if let Some(ver) = obj.get("swift_version").and_then(|v| v.as_str()) {
        out.push("-swift-version".to_string());
        out.push(ver.to_string());
    }
    if let Some(iso) = obj.get("default_isolation").and_then(|v| v.as_str()) {
        out.push("-default-isolation".to_string());
        out.push(iso.to_string());
    }
}

fn split_shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(nxt) = chars.next() {
                    cur.push(nxt);
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' => in_single = true,
                '"' => in_double = true,
                '\\' => {
                    if let Some(nxt) = chars.next() {
                        cur.push(nxt);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        words.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Emit a clear diagnostic warning when a live `.dylib` reload succeeded (`rebound_symbols == 0`)
/// on a non-empty Swift file containing declarations (typically caused by a `-module-name` mismatch
/// or a host binary built without `-enable-implicit-dynamic`).
pub fn check_zero_rebound_warning(
    swift_file: Option<&Path>,
    swift_source: &str,
    module_name: &str,
    rebound_symbols: usize,
) -> Option<CompilerDiagnostic> {
    if rebound_symbols > 0 || !swift_source_has_rebindable_declarations(swift_source) {
        return None;
    }
    Some(CompilerDiagnostic {
        severity: "warning".to_string(),
        file: swift_file.map(|p| p.to_string_lossy().into_owned()),
        line: Some(1),
        column: Some(1),
        message: format!(
            "hot-patch dylib loaded, but 0 symbols were rebound in host process (verify -module-name '{}' matches host module and host was built with -Xfrontend -enable-implicit-dynamic)",
            module_name.trim()
        ),
        snippet: None,
    })
}

fn swift_source_has_rebindable_declarations(source: &str) -> bool {
    let tokens = lex_swift_tokens(source);
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "func" | "struct" | "class" | "enum" | "actor" | "extension" | "var"
        )
    })
}

/// Lexer-aware Swift stored-property layout diff (`detect_stored_property_layout_change`).
///
/// Strips `//` line comments, nested `/* ... */` block comments, and `"..."` / `"""..."""` /
/// `#"..."#` string literals, then extracts instance stored `let`/`var` properties at nominal
/// `struct` / `class` / `actor` member scope while ignoring computed properties (`{ get ... }`,
/// SwiftUI `var body: some View { ... }`), `static`/`class` type properties, `extension`s,
/// `protocol`s, and local variables inside function/closure bodies.
pub fn detect_stored_property_layout_change(old_swift: &str, new_swift: &str) -> StoredLayoutCheck {
    let old_map = extract_nominal_stored_properties(old_swift);
    let new_map = extract_nominal_stored_properties(new_swift);

    let mut changed_types = Vec::new();
    let mut added_fields = Vec::new();
    let mut removed_fields = Vec::new();
    let mut modified_fields = Vec::new();
    let mut reasons = Vec::new();

    for (type_name, new_props) in &new_map {
        let Some(old_props) = old_map.get(type_name) else {
            // Brand-new nominal type added in patch: existing live host instances are unaffected!
            continue;
        };
        if old_props == new_props {
            continue;
        }

        changed_types.push(type_name.clone());
        let old_by_name: BTreeMap<&str, &ParsedStoredProp> =
            old_props.iter().map(|p| (p.name.as_str(), p)).collect();
        let new_by_name: BTreeMap<&str, &ParsedStoredProp> =
            new_props.iter().map(|p| (p.name.as_str(), p)).collect();

        for np in new_props {
            match old_by_name.get(np.name.as_str()) {
                None => {
                    let desc = format!("{type_name}.{}", np.name);
                    added_fields.push(desc);
                    reasons.push(format!(
                        "added stored '{} {}' on {type_name}",
                        np.decl_prefix(),
                        if np.type_sig.is_empty() {
                            np.name.clone()
                        } else {
                            format!("{}: {}", np.name, np.type_sig)
                        }
                    ));
                }
                Some(op) if *op != np => {
                    let desc = format!("{type_name}.{}", np.name);
                    modified_fields.push(desc);
                    let mod_tag = if op.storage_modifiers != np.storage_modifiers {
                        " [modifier_changed]"
                    } else {
                        ""
                    };
                    reasons.push(format!(
                        "modified stored property '{type_name}.{}' ({} {} -> {} {}){mod_tag}",
                        np.name,
                        op.decl_prefix(),
                        op.type_sig,
                        np.decl_prefix(),
                        np.type_sig
                    ));
                }
                _ => {}
            }
        }

        for op in old_props {
            if !new_by_name.contains_key(op.name.as_str()) {
                let desc = format!("{type_name}.{}", op.name);
                removed_fields.push(desc);
                reasons.push(format!(
                    "removed stored '{} {}' from {type_name}",
                    op.decl_prefix(),
                    op.name
                ));
            }
        }

        // Same set of fields & types, but reordered in memory layout!
        if reasons.is_empty() {
            let old_order: Vec<&str> = old_props.iter().map(|p| p.name.as_str()).collect();
            let new_order: Vec<&str> = new_props.iter().map(|p| p.name.as_str()).collect();
            modified_fields.push(format!("{type_name}.<field-order>"));
            reasons.push(format!(
                "reordered stored properties on {type_name} ({old_order:?} -> {new_order:?})"
            ));
        }
    }

    if changed_types.is_empty() {
        StoredLayoutCheck::default()
    } else {
        StoredLayoutCheck {
            requires_full_rebuild: true,
            reason: Some(format!(
                "stored property memory layout changed (full rebuild required): {}",
                reasons.join("; ")
            )),
            changed_types,
            added_fields,
            removed_fields,
            modified_fields,
        }
    }
}

fn lex_swift_tokens(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                tokens.push("\n".to_string());
            }
            i += 1;
            continue;
        }
        if i + 1 < len && b == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            i = skip_nested_block_comment(bytes, i);
            continue;
        }
        if b == b'#'
            && let Some(next_i) = try_skip_raw_string(bytes, i)
        {
            tokens.push("\"STR\"".to_string());
            i = next_i;
            continue;
        }
        if b == b'"' {
            i = skip_swift_string_literal(bytes, i);
            tokens.push("\"STR\"".to_string());
            continue;
        }
        if b == b'`' {
            let start = i;
            i += 1;
            while i < len && bytes[i] != b'`' && bytes[i] != b'\n' {
                i += 1;
            }
            if i < len && bytes[i] == b'`' {
                i += 1;
            }
            tokens.push(source[start..i].to_string());
            continue;
        }
        if b == b'@' && i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
        {
            let start = i;
            i += 2;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(source[start..i].to_string());
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(source[start..i].to_string());
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            tokens.push(source[start..i].to_string());
            continue;
        }
        if i + 1 < len && b == b'-' && bytes[i + 1] == b'>' {
            tokens.push("->".to_string());
            i += 2;
            continue;
        }
        if b < 128 {
            tokens.push((b as char).to_string());
            i += 1;
        } else {
            let mut next = i + 1;
            while next < len && !source.is_char_boundary(next) {
                next += 1;
            }
            tokens.push(source[i..next].to_string());
            i = next;
        }
    }

    tokens
}

#[derive(Debug, Clone)]
struct TypeScope {
    qual_name: String,
    is_nominal_layout: bool, // true for struct/class/actor; false for extension/protocol/enum
    brace_depth: usize,
}

fn extract_nominal_stored_properties(source: &str) -> BTreeMap<String, Vec<ParsedStoredProp>> {
    let tokens = lex_swift_tokens(source);
    let mut result: BTreeMap<String, Vec<ParsedStoredProp>> = BTreeMap::new();
    let mut scope_stack: Vec<TypeScope> = Vec::new();
    let mut brace_depth = 0usize;
    let mut pending_wrappers: Vec<String> = Vec::new();
    let mut pending_storage_modifiers: Vec<String> = Vec::new();
    let mut pending_is_static = false;
    let mut i = 0usize;

    let clear_pending =
        |wrappers: &mut Vec<String>, storage_mods: &mut Vec<String>, is_static: &mut bool| {
            wrappers.clear();
            storage_mods.clear();
            *is_static = false;
        };

    while i < tokens.len() {
        let tok = tokens[i].as_str();

        if tok == "\n" {
            i += 1;
            continue;
        }
        if tok == ";" {
            clear_pending(
                &mut pending_wrappers,
                &mut pending_storage_modifiers,
                &mut pending_is_static,
            );
            i += 1;
            continue;
        }

        if tok == "{" {
            brace_depth += 1;
            clear_pending(
                &mut pending_wrappers,
                &mut pending_storage_modifiers,
                &mut pending_is_static,
            );
            i += 1;
            continue;
        }

        if tok == "}" {
            if scope_stack
                .last()
                .is_some_and(|s| s.brace_depth == brace_depth)
            {
                scope_stack.pop();
            }
            brace_depth = brace_depth.saturating_sub(1);
            clear_pending(
                &mut pending_wrappers,
                &mut pending_storage_modifiers,
                &mut pending_is_static,
            );
            i += 1;
            continue;
        }

        // Collect `@State`, `@Binding`, `@Published`, etc. (+ skip attribute argument list `(...)`)
        if tok.starts_with('@') {
            pending_wrappers.push(tok.to_string());
            i += 1;
            if tokens.get(i).map(String::as_str) == Some("(") {
                i = skip_balanced_delim(&tokens, i, "(", ")");
            }
            continue;
        }

        if matches!(tok, "static") {
            pending_is_static = true;
            i += 1;
            continue;
        }

        if matches!(tok, "lazy" | "weak" | "unowned") {
            let mut mod_label = tok.to_string();
            i += 1;
            if tokens.get(i).map(String::as_str) == Some("(") {
                let close_after = skip_balanced_delim(&tokens, i, "(", ")");
                let inner = tokens[i + 1..close_after.saturating_sub(1)].join("");
                if inner == "unsafe" {
                    mod_label = format!("{tok}(unsafe)");
                }
                i = close_after;
            }
            if !pending_storage_modifiers.contains(&mod_label) {
                pending_storage_modifiers.push(mod_label);
            }
            continue;
        }

        if matches!(
            tok,
            "public"
                | "private"
                | "internal"
                | "fileprivate"
                | "open"
                | "final"
                | "nonisolated"
                | "mutating"
                | "override"
                | "dynamic"
        ) {
            i += 1;
            if tokens.get(i).map(String::as_str) == Some("(") {
                i = skip_balanced_delim(&tokens, i, "(", ")");
            }
            continue;
        }

        // Check `class var` / `class let` / `class func` vs `class Foo {`
        let mut next_non_nl = i + 1;
        while next_non_nl < tokens.len() && tokens[next_non_nl] == "\n" {
            next_non_nl += 1;
        }
        if tok == "class"
            && matches!(
                tokens.get(next_non_nl).map(String::as_str),
                Some("var" | "let" | "func" | "subscript" | "override")
            )
        {
            pending_is_static = true;
            i += 1;
            continue;
        }

        // True ONLY at file scope (`brace_depth == 0`) or directly at an enclosing type/extension
        // brace level — NEVER inside `func` / `init` / `subscript` / closure / accessor bodies!
        let at_type_or_module_level = if let Some(top) = scope_stack.last() {
            top.brace_depth == brace_depth
        } else {
            brace_depth == 0
        };

        // Nominal or non-nominal type scope (`struct`, `class`, `actor`, `extension`, `protocol`, `enum`)
        if at_type_or_module_level
            && matches!(
                tok,
                "struct" | "class" | "actor" | "extension" | "protocol" | "enum"
            )
        {
            let is_nominal = matches!(tok, "struct" | "class" | "actor");
            let mut j = i + 1;
            while j < tokens.len() && tokens[j] == "\n" {
                j += 1;
            }
            if let Some(first_ident) = tokens.get(j).cloned() {
                let mut type_ident = first_ident;
                let mut k = j + 1;
                while tokens.get(k).map(String::as_str) == Some(".") {
                    if let Some(seg) = tokens.get(k + 1) {
                        type_ident.push('.');
                        type_ident.push_str(seg);
                        k += 2;
                    } else {
                        break;
                    }
                }
                // Scan forward to opening `{` of this type declaration
                let mut paren_d = 0i32;
                let mut found_open = None;
                while k < tokens.len() {
                    match tokens[k].as_str() {
                        "(" | "[" => paren_d += 1,
                        ")" | "]" => paren_d = (paren_d - 1).max(0),
                        "{" if paren_d == 0 => {
                            found_open = Some(k);
                            break;
                        }
                        ";" if paren_d == 0 => break,
                        _ => {}
                    }
                    k += 1;
                }
                if let Some(open_idx) = found_open {
                    brace_depth += 1;
                    let qual = if let Some(parent) = scope_stack.last() {
                        format!("{}.{}", parent.qual_name, type_ident)
                    } else {
                        type_ident
                    };
                    if is_nominal {
                        result.entry(qual.clone()).or_default();
                    }
                    scope_stack.push(TypeScope {
                        qual_name: qual,
                        is_nominal_layout: is_nominal,
                        brace_depth,
                    });
                    clear_pending(
                        &mut pending_wrappers,
                        &mut pending_storage_modifiers,
                        &mut pending_is_static,
                    );
                    i = open_idx + 1;
                    continue;
                }
            }
        }

        // Clear pending modifiers on executable/typealias declarations
        if matches!(
            tok,
            "func"
                | "init"
                | "deinit"
                | "subscript"
                | "typealias"
                | "associatedtype"
                | "case"
                | "import"
        ) {
            clear_pending(
                &mut pending_wrappers,
                &mut pending_storage_modifiers,
                &mut pending_is_static,
            );
            i += 1;
            continue;
        }

        // Member `let` / `var` directly at the current nominal type's brace depth!
        let at_nominal_member_level = scope_stack
            .last()
            .is_some_and(|s| s.is_nominal_layout && s.brace_depth == brace_depth);

        if at_nominal_member_level && (tok == "let" || tok == "var") {
            let current_type = scope_stack.last().unwrap().qual_name.clone();
            let mutability = tok.to_string();
            let is_static_prop = pending_is_static;
            let wrappers = std::mem::take(&mut pending_wrappers);
            let storage_mods = std::mem::take(&mut pending_storage_modifiers);
            pending_is_static = false;

            let (parsed_props, next_idx) =
                parse_member_property_decl(&tokens, i + 1, &mutability, &storage_mods, &wrappers);
            if !is_static_prop {
                result.entry(current_type).or_default().extend(parsed_props);
            }
            i = next_idx;
            continue;
        }

        if !tok.starts_with('@') {
            clear_pending(
                &mut pending_wrappers,
                &mut pending_storage_modifiers,
                &mut pending_is_static,
            );
        }
        i += 1;
    }

    result
}

struct RawMemberBinding {
    name: String,
    explicit_type: String,
    inferred_type: String,
    has_initializer: bool,
    is_computed_only: bool,
}

fn find_generic_angle_close(tokens: &[String], open_lt_idx: usize) -> Option<usize> {
    if tokens.get(open_lt_idx).map(String::as_str) != Some("<") {
        return None;
    }
    let mut depth = 0i32;
    let mut j = open_lt_idx;
    while j < tokens.len() && j < open_lt_idx + 48 {
        let tok = tokens[j].as_str();
        match tok {
            "<" => depth += 1,
            ">" => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            "\n" | ";" | "{" | "}" | "=" => return None,
            _ => {
                let valid_in_generic = tok == ","
                    || tok == "."
                    || tok == "?"
                    || tok == "!"
                    || tok == ":"
                    || tok == "["
                    || tok == "]"
                    || tok == "("
                    || tok == ")"
                    || tok == "->"
                    || tok
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
                if !valid_in_generic {
                    return None;
                }
            }
        }
        j += 1;
    }
    None
}

fn parse_member_property_decl(
    tokens: &[String],
    start: usize,
    mutability: &str,
    storage_modifiers: &[String],
    wrappers: &[String],
) -> (Vec<ParsedStoredProp>, usize) {
    let mut i = start;
    let mut bindings: Vec<RawMemberBinding> = Vec::new();

    loop {
        while i < tokens.len() && tokens[i] == "\n" {
            i += 1;
        }
        let Some(raw_name) = tokens.get(i) else {
            break;
        };
        let prop_name = raw_name.trim_matches('`').to_string();
        if prop_name.is_empty()
            || !prop_name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            if bindings.is_empty() {
                i += 1;
            }
            break;
        }
        i += 1;

        // Optional `: TypeAnnotation`
        let mut type_tokens = Vec::new();
        if tokens.get(i).map(String::as_str) == Some(":") {
            i += 1;
            let mut angle_d = 0i32;
            let mut paren_d = 0i32;
            let mut bracket_d = 0i32;
            while i < tokens.len() {
                let t = tokens[i].as_str();
                if angle_d == 0
                    && paren_d == 0
                    && bracket_d == 0
                    && matches!(t, "=" | "{" | "," | "\n" | ";" | "}")
                {
                    break;
                }
                match t {
                    "<" => angle_d += 1,
                    ">" => angle_d = (angle_d - 1).max(0),
                    "(" => paren_d += 1,
                    ")" => paren_d = (paren_d - 1).max(0),
                    "[" => bracket_d += 1,
                    "]" => bracket_d = (bracket_d - 1).max(0),
                    "\n" => {
                        i += 1;
                        continue;
                    }
                    _ => {}
                }
                type_tokens.push(t);
                i += 1;
            }
        }

        // Skip optional newlines before `=` or `{`
        let mut peek = i;
        while peek < tokens.len() && tokens[peek] == "\n" {
            peek += 1;
        }

        let mut has_initializer = false;
        let mut inferred_init_kind = String::new();
        let mut is_computed_only = false;

        if tokens.get(peek).map(String::as_str) == Some("=") {
            has_initializer = true;
            i = peek + 1;
            let init_start = i;
            let mut paren_d = 0i32;
            let mut bracket_d = 0i32;
            let mut brace_d = 0i32;
            while i < tokens.len() {
                let t = tokens[i].as_str();
                if paren_d == 0
                    && bracket_d == 0
                    && brace_d == 0
                    && matches!(t, "," | "\n" | ";" | "}")
                {
                    break;
                }
                // Note: a `{` right after `= 0` (`var x = 0 { didSet { ... } }`) is an observer block!
                if paren_d == 0
                    && bracket_d == 0
                    && brace_d == 0
                    && t == "{"
                    && i > init_start
                    && is_observer_block(tokens, i)
                {
                    i = skip_balanced_delim(tokens, i, "{", "}");
                    break;
                }
                if paren_d == 0
                    && bracket_d == 0
                    && brace_d == 0
                    && t == "<"
                    && let Some(close_gt) = find_generic_angle_close(tokens, i)
                {
                    if inferred_init_kind.is_empty() {
                        inferred_init_kind = classify_literal_type(t);
                    }
                    i = close_gt + 1;
                    continue;
                }
                match t {
                    "(" => paren_d += 1,
                    ")" => paren_d = (paren_d - 1).max(0),
                    "[" => bracket_d += 1,
                    "]" => bracket_d = (bracket_d - 1).max(0),
                    "{" => brace_d += 1,
                    "}" => brace_d = (brace_d - 1).max(0),
                    _ => {}
                }
                if inferred_init_kind.is_empty() && t != "\n" {
                    inferred_init_kind = classify_literal_type(t);
                }
                i += 1;
            }
        } else if tokens.get(peek).map(String::as_str) == Some("{") {
            let only_observers = is_observer_block(tokens, peek);
            let after_block = skip_balanced_delim(tokens, peek, "{", "}");
            if mutability == "var" && !only_observers {
                is_computed_only = true;
            }
            i = after_block;
        }

        bindings.push(RawMemberBinding {
            name: prop_name,
            explicit_type: type_tokens.join(""),
            inferred_type: inferred_init_kind,
            has_initializer,
            is_computed_only,
        });

        let mut comma_peek = i;
        while comma_peek < tokens.len() && tokens[comma_peek] == "\n" {
            comma_peek += 1;
        }
        if tokens.get(comma_peek).map(String::as_str) == Some(",") {
            i = comma_peek + 1;
            continue;
        }
        break;
    }

    // Back-propagate shared Swift type annotations across comma groups (`let width, height: Double`).
    let mut shared_type = String::new();
    for b in bindings.iter_mut().rev() {
        if !b.explicit_type.is_empty() {
            shared_type = b.explicit_type.clone();
        } else if !b.has_initializer && !shared_type.is_empty() {
            b.explicit_type = shared_type.clone();
        } else if b.has_initializer {
            shared_type.clear();
        }
    }

    let mut out = Vec::with_capacity(bindings.len());
    for b in bindings {
        if b.is_computed_only {
            continue;
        }
        let mut type_sig = if !b.explicit_type.is_empty() {
            b.explicit_type
        } else if b.has_initializer {
            b.inferred_type
        } else {
            String::new()
        };
        if !wrappers.is_empty() {
            type_sig = format!("{} {type_sig}", wrappers.join(" "))
                .trim()
                .to_string();
        }
        out.push(ParsedStoredProp {
            mutability: mutability.to_string(),
            storage_modifiers: storage_modifiers.to_vec(),
            name: b.name,
            type_sig,
            wrappers: wrappers.to_vec(),
        });
    }

    (out, i)
}

fn is_observer_block(tokens: &[String], open_brace_idx: usize) -> bool {
    let mut j = open_brace_idx + 1;
    while j < tokens.len() && tokens[j] == "\n" {
        j += 1;
    }
    matches!(
        tokens.get(j).map(String::as_str),
        Some("willSet" | "didSet")
    )
}

fn classify_literal_type(first_tok: &str) -> String {
    if first_tok == "\"STR\"" {
        "String".to_string()
    } else if matches!(first_tok, "true" | "false") {
        "Bool".to_string()
    } else if first_tok.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        if first_tok.contains('.') {
            "Double".to_string()
        } else {
            "Int".to_string()
        }
    } else {
        first_tok.to_string()
    }
}

fn skip_balanced_delim(tokens: &[String], open_idx: usize, open: &str, close: &str) -> usize {
    let mut depth = 0i32;
    let mut i = open_idx;
    while i < tokens.len() {
        if tokens[i] == open {
            depth += 1;
        } else if tokens[i] == close {
            depth -= 1;
            if depth <= 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    tokens.len()
}

/// Non-destructive hot-patch compiler: returns `Ok(HotPatchCompileResult { succeeded: false, diagnostics, .. })`
/// with structured `{ file, line, column, message, snippet }` diagnostics when `swiftc` encounters syntax/type
/// errors, allowing the Canvas UI to preserve the last-good frame instead of blanking out the screen.
/// True when a parsed diagnostic points at `file` (paths may be repo-relative or absolute).
fn diagnostic_is_for_file(d: &CompilerDiagnostic, file: &Path, repo_root: Option<&Path>) -> bool {
    let Some(ref f) = d.file else {
        return false;
    };
    let p = Path::new(f);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(root) = repo_root {
        root.join(p)
    } else {
        p.to_path_buf()
    };
    match (fs::canonicalize(&abs), fs::canonicalize(file)) {
        (Ok(a), Ok(b)) => a == b,
        _ => file.file_name().is_some_and(|n| p.file_name() == Some(n)),
    }
}

/// Directory names never treated as part of an app module when collecting its Swift sources.
/// Note: local SwiftPM workspaces commonly store app-owned packages under `Packages/`, so
/// `Packages` is intentionally NOT skipped.
const MODULE_SCAN_SKIP_DIRS: &[&str] = &[
    "build",
    "Build",
    "DerivedData",
    "Pods",
    "Carthage",
    "node_modules",
    "Tests",
    "UITests",
];
/// Upper bound on secondary files handed to the compiler as module context.
const MAX_MODULE_CONTEXT_FILES: usize = 4000;

fn is_skipped_module_dir(name: &str) -> bool {
    name.starts_with('.')
        || MODULE_SCAN_SKIP_DIRS.contains(&name)
        || name.ends_with("Tests")
        || name.ends_with(".xcodeproj")
        || name.ends_with(".xcworkspace")
        || name.ends_with(".xcassets")
        || name.ends_with(".playground")
        || name.ends_with(".bundle")
        || name.ends_with(".app")
}

fn collect_module_swift_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 24 || out.len() >= MAX_MODULE_CONTEXT_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = ent.path();
        let name = ent.file_name().to_string_lossy().into_owned();
        if ft.is_dir() {
            if !is_skipped_module_dir(&name) {
                collect_module_swift_files(&path, out, depth + 1);
            }
        } else if ft.is_file() && name.ends_with(".swift") && out.len() < MAX_MODULE_CONTEXT_FILES {
            out.push(path);
        }
    }
}

/// Best-effort list of the `.swift` sources that form `swift_file`'s module, used as type-checking
/// context when compiling a hot patch for that one file:
/// - SwiftPM layout (`.../Sources/<Target>/...`): every source under `Sources/<Target>`;
/// - Xcode layout (`<repo>/<AppFolder>/...`): every source under the top-level folder that
///   contains the file, skipping build output, test targets, and bundles;
/// - a file directly in the repository root: the sibling `.swift` files in the root.
///
/// Returns an empty list when the file is outside `repo_root` (the caller then compiles it alone).
pub fn discover_module_swift_sources(repo_root: &Path, swift_file: &Path) -> Vec<PathBuf> {
    let (Ok(root), Ok(file)) = (fs::canonicalize(repo_root), fs::canonicalize(swift_file)) else {
        return Vec::new();
    };
    let Ok(rel) = file.strip_prefix(&root) else {
        return Vec::new();
    };
    let comps: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    if comps.len() < 2 {
        if let Ok(entries) = fs::read_dir(&root) {
            for ent in entries.flatten() {
                let p = ent.path();
                if ent.file_type().is_ok_and(|t| t.is_file())
                    && p.extension().and_then(|e| e.to_str()) == Some("swift")
                {
                    out.push(p);
                }
            }
        }
        out.sort();
        return out;
    }
    let module_dir = match comps.iter().rposition(|c| c == "Sources") {
        Some(idx) if idx + 2 < comps.len() => {
            root.join(comps[..=idx + 1].iter().collect::<PathBuf>())
        }
        _ => root.join(&comps[0]),
    };
    collect_module_swift_files(&module_dir, &mut out, 0);
    out
}

/// Compile a hot patch for `req.swift_file`. With `repo_root`, the file's module sources are
/// discovered ([`discover_module_swift_sources`]) and used as type-checking context.
pub fn try_compile_hot_patch(
    req: &HotPatchCompileRequest,
    repo_root: Option<&Path>,
) -> Result<HotPatchCompileResult> {
    try_compile_hot_patch_with_module_sources(req, repo_root, None)
}

/// [`try_compile_hot_patch`] with an explicit module source list (`Some`), used when the flag
/// confinement root is unavailable but the module's files are still known.
pub fn try_compile_hot_patch_with_module_sources(
    req: &HotPatchCompileRequest,
    repo_root: Option<&Path>,
    module_sources: Option<&[PathBuf]>,
) -> Result<HotPatchCompileResult> {
    validate_extra_swift_flags(&req.extra_swift_flags, repo_root)?;
    let meta = fs::symlink_metadata(&req.swift_file)
        .with_context(|| format!("missing Swift source file {}", req.swift_file.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing to compile symlink or non-regular Swift file {}",
            req.swift_file.display()
        );
    }
    if req.module_name.trim().is_empty()
        || !req
            .module_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("invalid Swift module name '{}'", req.module_name);
    }

    let mirrored_flags = match repo_root {
        Some(root) => extract_mirrored_swift_flags(root, &req.swift_file),
        None => Vec::new(),
    };
    let mut effective_triple = req.target_triple.clone();
    let mut merged_flags = Vec::new();
    let mut m_idx = 0usize;
    while m_idx < mirrored_flags.len() {
        if mirrored_flags[m_idx] == "-target"
            && let Some(tval) = mirrored_flags.get(m_idx + 1)
        {
            if effective_triple.is_none() {
                effective_triple = Some(tval.clone());
            }
            m_idx += 2;
            continue;
        }
        merged_flags.push(mirrored_flags[m_idx].clone());
        m_idx += 1;
    }
    merged_flags.extend(req.extra_swift_flags.iter().cloned());

    fs::create_dir_all(&req.output_dir)?;
    let rebind_obj = ensure_cached_rebind_object(
        &req.output_dir,
        req.sdk_path.as_deref(),
        effective_triple.as_deref(),
    )?;

    let ext = if cfg!(target_os = "macos")
        || effective_triple
            .as_deref()
            .is_some_and(|t| t.contains("apple"))
    {
        "dylib"
    } else {
        "so"
    };
    let dylib_path = req
        .output_dir
        .join(format!("xcloom_patch_v{}.{}", req.patch_gen.max(1), ext));

    // Sibling sources of the edited file's module: the patch is compiled with them as context so it
    // can reference types declared in other files (only the edited file is code-generated).
    let module_secondaries = match (module_sources, repo_root) {
        (Some(list), _) => xcloom_sim::module_context_secondaries(&req.swift_file, list),
        (None, Some(root)) => xcloom_sim::module_context_secondaries(
            &req.swift_file,
            &discover_module_swift_sources(root, &req.swift_file),
        ),
        (None, None) => Vec::new(),
    };

    // Content-addressed hot-patch `.dylib` cache for self-contained patches (no external `-I`/`-F`,
    // no module context): skips redundant `swiftc` invocations and preserves CDHash warmth.
    let cached_patch_path =
        if ext == "dylib" && merged_flags.is_empty() && module_secondaries.is_empty() {
            fs::read(&req.swift_file).ok().map(|src_bytes| {
                let mut ph = Sha256::new();
                ph.update(b"xcloom-patch-dylib-v3\0");
                ph.update(&src_bytes);
                ph.update(b"\0");
                ph.update(req.module_name.trim().as_bytes());
                ph.update(b"\0");
                if let Some(ref t) = effective_triple {
                    ph.update(t.as_bytes());
                }
                ph.update(b"\0");
                if let Some(ref s) = req.sdk_path {
                    ph.update(s.to_string_lossy().as_bytes());
                }
                ph.update(b"\0");
                ph.update(XCLOOM_HOT_REBIND_C.as_bytes());
                let hex_key = &hex::encode(ph.finalize())[..16];
                home_dir()
                    .join(".cache")
                    .join("xcloom")
                    .join("agent")
                    .join("patches")
                    .join(format!(
                        "patch_{}_{}.dylib",
                        std::env::consts::ARCH,
                        hex_key
                    ))
            })
        } else {
            None
        };

    let xcode_swiftc = Path::new(
        "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc",
    );
    let t0 = Instant::now();
    let mut diagnostics: Vec<CompilerDiagnostic> = Vec::new();
    let mut vnode_already_warm = false;
    let compile_ms =
        if let Some(ref cp) = cached_patch_path.as_ref().filter(|p| p.is_file()).cloned() {
            let _ = fs::remove_file(&dylib_path);
            if fs::hard_link(cp, &dylib_path).is_ok() {
                vnode_already_warm = true;
                t0.elapsed().as_secs_f64() * 1000.0
            } else if fs::copy(cp, &dylib_path).is_ok() {
                t0.elapsed().as_secs_f64() * 1000.0
            } else {
                -1.0
            }
        } else {
            -1.0
        };

    let compile_ms = if compile_ms >= 0.0 {
        compile_ms
    } else {
        let effective_sdk: Option<PathBuf> = if xcode_swiftc.is_file() {
            req.sdk_path
                .clone()
                .or_else(|| default_sdk_path_for_triple(effective_triple.as_deref()))
        } else {
            req.sdk_path.clone()
        };
        let swiftc_cmd = || {
            let mut c = if xcode_swiftc.is_file() {
                Command::new(xcode_swiftc)
            } else if cfg!(target_os = "macos") {
                let mut x = Command::new("/usr/bin/xcrun");
                x.arg("swiftc");
                x
            } else {
                Command::new("swiftc")
            };
            if let Some(ref sdk) = effective_sdk {
                c.arg("-sdk").arg(sdk);
            }
            if let Some(ref triple) = effective_triple {
                c.arg("-target").arg(triple);
            }
            c
        };
        let link_tail = |cmd: &mut Command| {
            if ext == "dylib" {
                cmd.args(["-Xlinker", "-undefined", "-Xlinker", "dynamic_lookup"]);
            }
            cmd.arg("-o").arg(&dylib_path);
        };
        let compile_single_file = || -> Result<std::process::Output> {
            let mut cmd = swiftc_cmd();
            cmd.args([
                "-emit-library",
                "-module-name",
                req.module_name.trim(),
                "-Onone",
            ]);
            if req.swift_file.file_name().and_then(|s| s.to_str()) == Some("main.swift") {
                cmd.arg("-parse-as-library");
            }
            for flag in &merged_flags {
                cmd.arg(flag);
            }
            cmd.arg(&req.swift_file).arg(&rebind_obj);
            link_tail(&mut cmd);
            cmd.output().context("invoking swiftc for hot patch")
        };

        let mut primary_diag_filter = false;
        let out = if module_secondaries.is_empty() {
            compile_single_file()?
        } else {
            let (compile_flags, link_flags) =
                xcloom_sim::split_swift_compile_and_link_flags(&merged_flags);
            let obj_path = dylib_path.with_extension("o");
            let primary_abs = fs::canonicalize(&req.swift_file)?;
            let swiftc_bin: PathBuf = if xcode_swiftc.is_file() {
                xcode_swiftc.to_path_buf()
            } else if cfg!(target_os = "macos") {
                PathBuf::from("/usr/bin/swiftc")
            } else {
                PathBuf::from("swiftc")
            };
            let fe = xcloom_sim::compile_swift_primary_object_in_module(
                &xcloom_sim::SwiftPrimaryObjectCompile {
                    swiftc: &swiftc_bin,
                    primary: &primary_abs,
                    secondaries: &module_secondaries,
                    module_name: req.module_name.trim(),
                    target: effective_triple.as_deref(),
                    sdk: effective_sdk.as_deref(),
                    driver_flags: &compile_flags,
                    out_object: &obj_path,
                },
            )?;
            if fe.status.success() {
                let mut link = swiftc_cmd();
                link.arg("-emit-library")
                    .args(&link_flags)
                    .arg(&obj_path)
                    .arg(&rebind_obj);
                link_tail(&mut link);
                let linked = link.output().context("linking hot patch dylib")?;
                let _ = fs::remove_file(&obj_path);
                linked
            } else {
                // A sibling may not type-check outside the full build (e.g. an import only the build
                // can resolve): try the edited file alone before reporting the context errors.
                let single = compile_single_file()?;
                if single.status.success() {
                    single
                } else {
                    // Both failed: report the edited file's errors from the context compile (free of
                    // bogus "cannot find <sibling type>" errors); if the context compile only
                    // complained about sibling files, the single-file errors are the relevant ones.
                    let fe_log = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&fe.stderr),
                        String::from_utf8_lossy(&fe.stdout)
                    );
                    let fe_diags = parse_xcode_diagnostics(&fe_log, repo_root, 30);
                    if fe_diags
                        .iter()
                        .any(|d| diagnostic_is_for_file(d, &req.swift_file, repo_root))
                    {
                        primary_diag_filter = true;
                        fe
                    } else {
                        single
                    }
                }
            }
        };
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let combined_log = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        diagnostics = parse_xcode_diagnostics(&combined_log, repo_root, 30);
        if primary_diag_filter {
            diagnostics.retain(|d| diagnostic_is_for_file(d, &req.swift_file, repo_root));
        }

        if !out.status.success() {
            if diagnostics.is_empty() {
                diagnostics.push(CompilerDiagnostic {
                    severity: "error".to_string(),
                    file: Some(req.swift_file.to_string_lossy().into_owned()),
                    line: None,
                    column: None,
                    message: combined_log
                        .trim()
                        .lines()
                        .next()
                        .unwrap_or("swiftc compilation failed")
                        .to_string(),
                    snippet: None,
                });
            }
            return Ok(HotPatchCompileResult {
                dylib_path,
                compile_ms: elapsed_ms,
                reload_ms: None,
                reloaded: false,
                remote_status: None,
                succeeded: false,
                diagnostics,
                rebound_symbols: 0,
                rebound_swift: 0,
                rebound_objc: 0,
                layout_check: None,
                compile_engine: Some("standalone_swiftc".to_string()),
            });
        }

        if let Some(ref cp) = cached_patch_path {
            if let Some(parent) = cp.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp_cp = cp.with_extension(format!("tmp.{}", std::process::id()));
            if fs::copy(&dylib_path, &tmp_cp).is_ok() && fs::rename(&tmp_cp, cp).is_ok() {
                let linked_tmp = dylib_path.with_extension(format!("hl.{}", std::process::id()));
                if fs::hard_link(cp, &linked_tmp).is_ok() {
                    let _ = fs::rename(&linked_tmp, &dylib_path);
                }
            }
        }
        elapsed_ms
    };

    let _ = vnode_already_warm;
    #[cfg(target_os = "macos")]
    if !vnode_already_warm {
        let is_host_arch_macos = effective_triple
            .as_deref()
            .is_none_or(|t| t.contains("macosx") || t.contains("apple-darwin"));
        if ext == "dylib" && is_host_arch_macos {
            prewarm_macos_dylib_execpolicy(&dylib_path);
        }
    }

    let delivery = deliver_hot_patch_to_control_port(
        req.control_port,
        &dylib_path,
        &req.swift_file,
        &req.module_name,
        &mut diagnostics,
    );

    Ok(HotPatchCompileResult {
        dylib_path,
        compile_ms,
        reload_ms: delivery.reload_ms,
        reloaded: delivery.reloaded,
        remote_status: delivery.remote_status,
        succeeded: true,
        diagnostics,
        rebound_symbols: delivery.rebound_symbols,
        rebound_swift: delivery.rebound_swift,
        rebound_objc: delivery.rebound_objc,
        layout_check: None,
        compile_engine: Some("standalone_swiftc".to_string()),
    })
}

#[derive(Debug, Default)]
pub(crate) struct HotPatchDeliveryOutcome {
    pub reload_ms: Option<f64>,
    pub reloaded: bool,
    pub remote_status: Option<serde_json::Value>,
    pub rebound_symbols: usize,
    pub rebound_swift: usize,
    pub rebound_objc: usize,
}

/// Canonical loopback `POST /reload` delivery helper shared by both standalone `swiftc` and
/// direct-engine `.dylib` hot-patch pipelines.
pub(crate) fn deliver_hot_patch_to_control_port(
    control_port: Option<u16>,
    dylib_path: &Path,
    swift_file: &Path,
    module_name: &str,
    diagnostics: &mut Vec<CompilerDiagnostic>,
) -> HotPatchDeliveryOutcome {
    let mut out = HotPatchDeliveryOutcome::default();
    if let Some(port) = control_port.filter(|&p| p > 0) {
        let t_reload = Instant::now();
        let reply = send_loopback_reload_request(port, dylib_path).and_then(|val| {
            let ok = loopback_reload_reply_ok(&val)?;
            Ok((val, ok))
        });
        if let Err(e) = &reply {
            diagnostics.push(CompilerDiagnostic {
                severity: "warning".to_string(),
                file: Some(swift_file.to_string_lossy().into_owned()),
                line: None,
                column: None,
                message: format!(
                    "hot-patch dylib compiled, but the host on control port {port} did not confirm the reload: {e:#}"
                ),
                snippet: None,
            });
        }
        if let Ok((val, ok)) = reply {
            out.reload_ms = Some(t_reload.elapsed().as_secs_f64() * 1000.0);
            out.reloaded = ok;
            out.rebound_swift = val
                .get("rebound_swift")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            out.rebound_objc = val
                .get("rebound_objc")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            out.rebound_symbols = val
                .get("rebound_symbols")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(out.rebound_swift + out.rebound_objc);
            out.remote_status = Some(val);

            if out.reloaded
                && out.rebound_symbols == 0
                && let Ok(src_txt) = fs::read_to_string(swift_file)
                && let Some(warn) = check_zero_rebound_warning(
                    Some(swift_file),
                    &src_txt,
                    module_name,
                    out.rebound_symbols,
                )
            {
                diagnostics.push(warn);
            }
        }
    }
    out
}

pub use xcloom_sim::tunnel_client::{
    tunnel_hot_reload_dylib, EdgeTunnelHostClient, EdgeTunnelPairPayload, TunnelDeviceAck,
    TunnelHotReloadReceipt, TunnelPayloadKind, TunnelPushMetrics,
};

/// Stream an already-compiled `HotPatchCompileResult` `.dylib` over an E2EE `EdgeTunnelHostClient`
/// session (`512 KiB` content-addressed chunk deduplication + 16-stream HTTP/2 upload).
pub async fn push_compiled_hot_patch_via_tunnel(
    tunnel: &mut EdgeTunnelHostClient,
    compiled: &HotPatchCompileResult,
) -> Result<TunnelPushMetrics> {
    if !compiled.succeeded {
        bail!("cannot push failed HotPatchCompileResult over edge tunnel");
    }
    let dylib_bytes = fs::read(&compiled.dylib_path).with_context(|| {
        format!(
            "reading compiled hot-patch {}",
            compiled.dylib_path.display()
        )
    })?;
    tunnel
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &dylib_bytes)
        .await
}

/// Compile a single `.swift` source file into a hot-reloadable `.dylib` linked with `xcloom_hot_rebind.o`
/// (`-Xlinker -undefined -Xlinker dynamic_lookup`), optionally triggering live in-process `POST /reload`.
pub fn compile_hot_patch(req: &HotPatchCompileRequest) -> Result<HotPatchCompileResult> {
    let res = try_compile_hot_patch(req, None)?;
    if !res.succeeded {
        let formatted = format_diagnostics_human(&res.diagnostics, 10);
        bail!(
            "swiftc hot-patch compilation failed ({:.1}ms):\n{}",
            res.compile_ms,
            if formatted.is_empty() {
                res.diagnostics
                    .first()
                    .map(|d| d.message.as_str())
                    .unwrap_or("unknown compiler error")
                    .to_string()
            } else {
                formatted
            }
        );
    }
    Ok(res)
}

/// Pre-warm macOS kernel `AppleSystemPolicy` (`syspolicyd` CDHash cache) off the AppKit/UIKit main
/// thread (`XCLOOM_HOT_REBIND_SKIP=1`) so `POST /reload` inside the live host completes in `< 5ms`
/// without dropping frames on the UI main queue.
#[cfg(target_os = "macos")]
fn prewarm_macos_dylib_execpolicy(dylib_path: &Path) {
    const PREWARM_C: &str = r#"#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 2) return 0;
    setenv("XCLOOM_HOT_REBIND_SKIP", "1", 1);
    (void)dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    _exit(0);
}
"#;
    let cache_dir = home_dir().join(".cache").join("xcloom").join("agent");
    let helper_bin = cache_dir.join(format!("xcloom_execpolicy_warm_{}", std::env::consts::ARCH));
    if !helper_bin.is_file() {
        let _ = fs::create_dir_all(&cache_dir);
        let c_src = cache_dir.join(format!(".prewarm_{}.c", std::process::id()));
        let tmp_bin = cache_dir.join(format!(".prewarm_{}.bin", std::process::id()));
        if fs::write(&c_src, PREWARM_C).is_ok() {
            let status = Command::new("/usr/bin/clang")
                .args(["-O2"])
                .arg(&c_src)
                .arg("-o")
                .arg(&tmp_bin)
                .status();
            let _ = fs::remove_file(&c_src);
            if status.is_ok_and(|s| s.success()) {
                let _ = fs::rename(&tmp_bin, &helper_bin);
            } else {
                let _ = fs::remove_file(&tmp_bin);
            }
        }
    }
    if helper_bin.is_file() {
        let _ = Command::new(&helper_bin)
            .arg(dylib_path)
            .env("XCLOOM_HOT_REBIND_SKIP", "1")
            .status();
    }
}

#[cfg(test)]
mod tests;
