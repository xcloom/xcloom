//! Physical iPhone and iPad support: `devicectl` app management, the XCLoomDeviceRunner client,
//! the managed runner (`xcloom device runner`), usbmux port forwarding, and signed `.dylib`
//! hot patches for the in-app agent.

use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

mod agent_link;
mod devicectl;
pub mod managed_runner;
mod runner_client;
pub mod usbmux;
mod wireframe;

pub use agent_link::{agent_launch_env, PhysicalAgentLink, DEFAULT_HOT_AGENT_PORT};
pub use devicectl::{
    build_devicectl_launch_command, device_install_app, device_launch_app,
    device_launch_app_with_env, device_pull_crashes, device_terminate_app,
    find_matching_device_pids, list_physical_devices, list_physical_devices_within,
    parse_devicectl_devices_json, resolve_physical_device_id, select_physical_device_id_from_list,
};
pub use runner_client::{swipe_coords_in_viewport, DeviceRunnerClient};
pub use wireframe::render_wireframe_png;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PhysicalDevice {
    pub udid: String,
    pub coredevice_id: String,
    pub name: String,
    pub model: String,
    pub os_version: String,
    pub transport: String,
    pub pairing_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInstallReceipt {
    pub device: String,
    pub bundle_id: String,
    pub installation_url: String,
    pub launch_services_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceLaunchReceipt {
    pub device: String,
    pub bundle_id: String,
    pub pid: Option<u32>,
    pub executable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_attached: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_attach_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerStatus {
    pub ready: bool,
    pub os_name: String,
    pub os_version: String,
    pub runner_kind: String, // "xcloom-device-runner" | "wda"
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_bundle_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceScreenshot {
    pub png_bytes: Vec<u8>,
    pub is_wireframe_fallback: bool,
    pub fallback_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<UiTreeSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceActRequest {
    /// "tap" | "swipe" | "type" | "press_button" | "tree"
    pub op: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
    #[serde(default)]
    pub to_x: Option<f64>,
    #[serde(default)]
    pub to_y: Option<f64>,
    #[serde(default)]
    pub duration_secs: Option<f64>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub button: Option<String>,
    #[serde(default = "default_true")]
    pub return_tree: bool,
    #[serde(default)]
    pub include_screenshot: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceActResponse {
    pub ok: bool,
    pub op: String,
    pub detail: String,
    /// Host-side wall time of the whole request.
    pub roundtrip_ms: f64,
    /// Time the in-app agent measured from the action to the end of its layout pass (no settle
    /// detection); `None` when the endpoint did not measure it (the XCTest runner and
    /// WebDriverAgent do not).
    pub layout_ms: Option<f64>,
    /// Memory footprint of the app process, reported only by the in-app hot agent.
    pub phys_footprint_bytes: Option<u64>,
    /// Frame rate observed by the in-app hot agent's display link; `None` otherwise.
    pub fps: Option<f64>,
    pub used_pipelined_endpoint: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<UiTreeSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compact_tree: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screenshot_png_base64: Option<String>,
    pub is_wireframe_fallback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceReloadResourcesResponse {
    pub ok: bool,
    pub generation: u64,
    pub active_layers: usize,
    pub updated_assets: usize,
    pub updated_localized: usize,
    pub tombstones: usize,
    pub apply_ms: f64,
    pub push_reload_ms: f64,
    pub persisted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_gen_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_object_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedRunnerProject {
    pub root_dir: PathBuf,
    pub xcodeproj_path: PathBuf,
    pub runner_swift_path: PathBuf,
    pub scheme: String,
    pub bundle_id: String,
}

/// Host Swift compiler flags enabling universal `<symbol>TX` `DynamicReplacementChainEntry` slots
/// for physical-device `<250ms` `.dylib` hot-reload (`Development` `get-task-allow = true` builds).
pub fn device_hot_reload_host_flags() -> Vec<String> {
    vec![
        "-Xfrontend".to_string(),
        "-enable-implicit-dynamic".to_string(),
        "-Xfrontend".to_string(),
        "-enable-private-imports".to_string(),
        "-Onone".to_string(),
    ]
}

pub use crate::device_agent_sources::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHotPatchOptions {
    pub swift_file: PathBuf,
    pub module_name: String,
    pub min_ios_version: String,
    #[serde(default)]
    pub sdk_path: Option<PathBuf>,
    #[serde(default)]
    pub include_search_paths: Vec<PathBuf>,
    #[serde(default)]
    pub framework_search_paths: Vec<PathBuf>,
    #[serde(default)]
    pub extra_swiftc_flags: Vec<String>,
    pub generation: u64,
    pub team_id: String,
    #[serde(default)]
    pub out_dir: Option<PathBuf>,
    /// Every `.swift` source of the edited file's module (may include `swift_file`). When non-empty
    /// the edited file is compiled as the single primary file in its full module context, so it can
    /// use types declared in sibling files; the patch still only contains the edited file's code.
    #[serde(default)]
    pub module_sources: Vec<PathBuf>,
}

impl DeviceHotPatchOptions {
    pub fn new(
        swift_file: impl Into<PathBuf>,
        module_name: impl Into<String>,
        team_id: impl Into<String>,
        generation: u64,
    ) -> Self {
        Self {
            swift_file: swift_file.into(),
            module_name: module_name.into(),
            min_ios_version: "17.0".to_string(),
            sdk_path: None,
            include_search_paths: Vec::new(),
            framework_search_paths: Vec::new(),
            extra_swiftc_flags: Vec::new(),
            generation,
            team_id: team_id.into(),
            out_dir: None,
            module_sources: Vec::new(),
        }
    }
}

/// Module sources other than `primary` (deduplicated, regular `.swift` files only, symlinks skipped).
pub fn module_context_secondaries(primary: &Path, module_sources: &[PathBuf]) -> Vec<PathBuf> {
    let primary_canon = fs::canonicalize(primary).unwrap_or_else(|_| primary.to_path_buf());
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for src in module_sources {
        if src.extension().and_then(|e| e.to_str()) != Some("swift") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(src) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let canon = fs::canonicalize(src).unwrap_or_else(|_| src.clone());
        if canon == primary_canon || !seen.insert(canon.clone()) {
            continue;
        }
        out.push(canon);
    }
    out
}

/// Split validated driver-level Swift flags into flags for the per-file frontend compile and flags
/// that only apply to the link step (`-l`, `-L`, `-framework`).
pub fn split_swift_compile_and_link_flags(flags: &[String]) -> (Vec<String>, Vec<String>) {
    let mut compile = Vec::new();
    let mut link = Vec::new();
    let mut i = 0usize;
    while i < flags.len() {
        let f = flags[i].as_str();
        let takes_value = matches!(
            f,
            "-I" | "-F"
                | "-L"
                | "-D"
                | "-l"
                | "-framework"
                | "-swift-version"
                | "-package-name"
                | "-target"
                | "-default-isolation"
                | "-enable-upcoming-feature"
                | "-enable-experimental-feature"
                | "-plugin-path"
        );
        let width = if takes_value && i + 1 < flags.len() {
            2
        } else {
            1
        };
        let is_link = matches!(f, "-L" | "-l" | "-framework")
            || (f.starts_with("-L") && f.len() > 2)
            || (f.starts_with("-l") && f.len() > 2);
        let dest = if is_link { &mut link } else { &mut compile };
        dest.extend(flags[i..i + width].iter().cloned());
        i += width;
    }
    (compile, link)
}

/// Inputs for [`compile_swift_primary_object_in_module`].
pub struct SwiftPrimaryObjectCompile<'a> {
    /// `swiftc` driver binary.
    pub swiftc: &'a Path,
    pub primary: &'a Path,
    /// Other sources of the same module, type-checked as context but not code-generated.
    pub secondaries: &'a [PathBuf],
    pub module_name: &'a str,
    pub target: Option<&'a str>,
    pub sdk: Option<&'a Path>,
    /// Validated driver-level compile flags (`-I`, `-F`, `-D`, `-swift-version`, ...).
    pub driver_flags: &'a [String],
    pub out_object: &'a Path,
}

/// Split one shell-quoted command line printed by `swiftc -###` into words.
pub fn split_driver_job_line(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    cur.push(q);
                }
            }
            '"' => {
                in_word = true;
                while let Some(q) = chars.next() {
                    match q {
                        '"' => break,
                        '\\' => {
                            if let Some(n) = chars.next() {
                                cur.push(n);
                            }
                        }
                        _ => cur.push(q),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    words
}

/// Compile `primary` as the only primary file of its module, with the module's other sources as
/// secondary inputs: the object contains only `primary`'s code, while references to types declared
/// in sibling files type-check (and bind to the running app's definitions via
/// `-undefined dynamic_lookup` at load time).
///
/// The exact frontend job is taken from the driver (`swiftc -### -disable-batch-mode -c ...`) so
/// macro plugin paths (`#Preview`), the module cache and SDK settings match a regular build.
pub fn compile_swift_primary_object_in_module(
    req: &SwiftPrimaryObjectCompile<'_>,
) -> Result<std::process::Output> {
    let mut plan = Command::new(req.swiftc);
    scrub_compiler_env(&mut plan);
    plan.args(["-###", "-disable-batch-mode", "-c", "-Onone"])
        .args(["-module-name", req.module_name])
        .args([
            "-Xfrontend",
            "-enable-implicit-dynamic",
            "-Xfrontend",
            "-enable-private-imports",
        ]);
    if let Some(t) = req.target {
        plan.args(["-target", t]);
    }
    if let Some(sdk) = req.sdk {
        plan.arg("-sdk").arg(sdk);
    }
    if req.primary.file_name().and_then(|s| s.to_str()) == Some("main.swift") {
        plan.arg("-parse-as-library");
    }
    plan.args(req.driver_flags)
        .arg(req.primary)
        .args(req.secondaries);
    let planned = plan
        .output()
        .context("asking the swift driver for the module-context compile job")?;
    if !planned.status.success() {
        return Ok(planned);
    }
    let primary_str = req.primary.to_string_lossy();
    let listing = format!(
        "{}\n{}",
        String::from_utf8_lossy(&planned.stdout),
        String::from_utf8_lossy(&planned.stderr)
    );
    let job = listing
        .lines()
        .map(split_driver_job_line)
        .find(|w| {
            let primaries: Vec<&String> = w
                .iter()
                .zip(w.iter().skip(1))
                .filter(|(flag, _)| flag.as_str() == "-primary-file")
                .map(|(_, v)| v)
                .collect();
            primaries.len() == 1 && primaries[0].as_str() == primary_str
        })
        .ok_or_else(|| anyhow::anyhow!("swift driver planned no frontend job for {primary_str}"))?;
    let mut words = job.into_iter();
    let program = words.next().unwrap_or_default();
    let mut job_args: Vec<String> = words.collect();
    let mut replaced = false;
    for i in 0..job_args.len().saturating_sub(1) {
        if job_args[i] == "-o" {
            job_args[i + 1] = req.out_object.to_string_lossy().into_owned();
            replaced = true;
        }
    }
    if !replaced {
        bail!("swift driver job for {primary_str} has no -o output");
    }
    let mut cmd = Command::new(program);
    scrub_compiler_env(&mut cmd);
    cmd.args(&job_args)
        .output()
        .context("running the module-context swift-frontend job")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedDeviceHotPatch {
    pub generation: u64,
    pub dylib_path: PathBuf,
    pub dylib_bytes: Vec<u8>,
    pub compile_ms: f64,
    pub sign_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceReloadDylibResponse {
    pub ok: bool,
    pub generation: u64,
    pub loaded_path: String,
    pub dlopen_ms: f64,
    pub push_reload_ms: f64,
    pub rebound_swift: usize,
    pub rebound_objc: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHotReloadReceipt {
    pub generation: u64,
    pub dylib_path: PathBuf,
    pub dylib_size_bytes: usize,
    pub loaded_device_path: String,
    pub compile_ms: f64,
    pub sign_ms: f64,
    pub push_reload_ms: f64,
    pub total_ms: f64,
    pub rebound_swift: usize,
    pub rebound_objc: usize,
}

fn resolve_iphoneos_sdk_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        bail!("explicit iPhoneOS SDK path does not exist: {}", p.display());
    }
    static CACHED_SDK: OnceLock<Option<PathBuf>> = OnceLock::new();
    let cached = CACHED_SDK.get_or_init(|| {
        let out = Command::new("/usr/bin/xcrun")
            .args(["--sdk", "iphoneos", "--show-sdk-path"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let p = PathBuf::from(s);
        p.is_dir().then_some(p)
    });
    cached.clone().ok_or_else(|| {
        anyhow::anyhow!("failed to locate iPhoneOS SDK via `xcrun --sdk iphoneos --show-sdk-path`")
    })
}

fn scrub_compiler_env(cmd: &mut Command) {
    for k in [
        "SWIFT_EXEC",
        "SWIFTC",
        "CC",
        "CXX",
        "LD",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "LD_PRELOAD",
    ] {
        cmd.env_remove(k);
    }
}

fn ensure_private_0700_dir(dir: &Path) -> Result<()> {
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("refusing cache path containing '..': {}", dir.display());
    }
    if let Ok(existing) = fs::symlink_metadata(dir) {
        if existing.file_type().is_symlink() {
            bail!(
                "refusing symlinked private cache directory: {}",
                dir.display()
            );
        }
        if !existing.is_dir() {
            bail!(
                "private cache path exists and is not a directory: {}",
                dir.display()
            );
        }
    } else {
        fs::create_dir_all(dir)
            .with_context(|| format!("creating private cache directory {}", dir.display()))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta_before = fs::symlink_metadata(dir)
            .with_context(|| format!("stat private cache directory {}", dir.display()))?;
        if meta_before.file_type().is_symlink() || !meta_before.is_dir() {
            bail!(
                "refusing non-directory or symlinked cache path: {}",
                dir.display()
            );
        }
        let euid = unsafe { libc::geteuid() };
        if meta_before.uid() != euid {
            bail!(
                "private cache directory {} is owned by uid {} (expected {})",
                dir.display(),
                meta_before.uid(),
                euid
            );
        }
        if (meta_before.mode() & 0o777) != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("enforcing 0700 permissions on {}", dir.display()))?;
        }
        let meta_after = fs::symlink_metadata(dir)?;
        if meta_after.file_type().is_symlink() || (meta_after.mode() & 0o777) != 0o700 {
            bail!(
                "failed to verify 0700 non-symlink directory invariants on {}",
                dir.display()
            );
        }
    }
    Ok(())
}

fn per_user_xcloom_cache_root() -> Result<PathBuf> {
    let home = xcloom_core::config::home_dir();
    let root = if home == Path::new("/tmp") {
        #[cfg(unix)]
        let uid = unsafe { libc::geteuid() };
        #[cfg(not(unix))]
        let uid = 0u32;
        home.join(format!("xcloom-cache-uid-{uid}"))
    } else {
        let dot_cache = home.join(".cache");
        if let Ok(m) = fs::symlink_metadata(&dot_cache)
            && m.file_type().is_symlink()
        {
            bail!(
                "refusing symlinked ~/.cache directory: {}",
                dot_cache.display()
            );
        }
        dot_cache.join("xcloom")
    };
    ensure_private_0700_dir(&root)?;
    Ok(root)
}

fn validate_no_traversal_or_nul(p: &Path, label: &str) -> Result<()> {
    let s = p.to_string_lossy();
    if s.is_empty() || s.contains('\0') {
        bail!("invalid {label}: empty or NUL byte");
    }
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!(
            "invalid {label} '{}': '..' path traversal is forbidden",
            p.display()
        );
    }
    Ok(())
}

fn validate_system_xcode_plugin_dir(raw_dir: &str) -> Result<()> {
    let trimmed = raw_dir.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        bail!("unsafe extra_swiftc_flags: empty or NUL '-plugin-path'");
    }
    let p = Path::new(trimmed);
    validate_no_traversal_or_nul(p, "-plugin-path")?;
    let meta = fs::symlink_metadata(p).map_err(|_| {
        anyhow::anyhow!(
            "unsafe extra_swiftc_flags: untrusted or non-existent '-plugin-path' '{trimmed}'"
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("unsafe extra_swiftc_flags: '-plugin-path' '{trimmed}' must be a real system Xcode directory");
    }
    let canon = fs::canonicalize(p)?;
    let cs = canon.to_string_lossy();
    let is_system_xcode = ((cs.starts_with("/Applications/Xcode")
        && cs.contains(".app/Contents/Developer/"))
        || cs.starts_with("/Library/Developer/CommandLineTools/"))
        && cs.ends_with("/lib/swift/host/plugins");
    if !is_system_xcode {
        bail!(
            "unsafe extra_swiftc_flags: untrusted '-plugin-path' '{trimmed}' (only Apple Xcode host plugin directories allowed)"
        );
    }
    Ok(())
}

/// Validate `extra_swiftc_flags` against compiler-plugin / macro host RCE, `@response` file
/// expansion, output redirection (`-o`, `-emit-*`), and `..` search-path traversal.
pub fn validate_device_hot_patch_swiftc_flags(flags: &[String]) -> Result<()> {
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "-load-plugin-executable",
        "-load-plugin-library",
        "-external-plugin-path",
        "-in-process-plugin-server-path",
        "-external-plugin-server-path",
        "-plugin-server-path",
        "-fplugin",
        "-load",
        "-load-pass-plugin",
        "-Xclang",
        "-Xfrontend",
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

    let validate_search_dir = |dir_arg: &str, opt_name: &str| -> Result<()> {
        let trimmed = dir_arg.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            bail!("unsafe extra_swiftc_flags: empty or NUL path for '{opt_name}'");
        }
        let p = Path::new(trimmed);
        validate_no_traversal_or_nul(p, opt_name)?;
        if let Ok(meta) = fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            bail!(
                "unsafe extra_swiftc_flags: symlink search path rejected in '{opt_name} {trimmed}'"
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
            bail!("unsafe extra_swiftc_flags: invalid identifier '{val}' for '{opt_name}'");
        }
        Ok(())
    };

    let mut i = 0usize;
    while i < flags.len() {
        let f = flags[i].as_str();
        if f.is_empty() || f.contains('\0') {
            bail!("unsafe extra_swiftc_flags: empty or NUL flag");
        }
        if f.starts_with('@') {
            bail!("unsafe extra_swiftc_flags: response files ('{f}') are forbidden");
        }
        for bad in FORBIDDEN_PREFIXES {
            if f == *bad
                || (*bad == "-emit" && f.starts_with("-emit"))
                || (*bad == "-serialize" && f.starts_with("-serialize"))
                || (*bad == "-fplugin" && f.starts_with("-fplugin"))
                || (*bad != "-o"
                    && f.strip_prefix(*bad)
                        .is_some_and(|rest| rest.starts_with('=')))
            {
                bail!("unsafe extra_swiftc_flags: forbidden compiler flag '{f}'");
            }
        }

        if f == "-plugin-path" {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swiftc_flags: missing path after '-plugin-path'");
            };
            validate_system_xcode_plugin_dir(next_val)?;
            i += 2;
            continue;
        }
        if f.starts_with("-plugin-path=") {
            bail!("unsafe extra_swiftc_flags: forbidden compiler flag '{f}'");
        }

        if matches!(f, "-I" | "-F" | "-L") {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swiftc_flags: missing directory argument after '{f}'");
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

        if f == "-target" {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swiftc_flags: missing triple after '-target'");
            };
            validate_ident(next_val, "-target")?;
            if !next_val.starts_with("arm64-apple-ios") {
                bail!(
                    "unsafe extra_swiftc_flags: '-target {next_val}' must target arm64-apple-ios*"
                );
            }
            i += 2;
            continue;
        }

        if matches!(
            f,
            "-D" | "-framework"
                | "-l"
                | "-swift-version"
                | "-package-name"
                | "-default-isolation"
                | "-enable-upcoming-feature"
                | "-enable-experimental-feature"
        ) {
            let Some(next_val) = flags.get(i + 1) else {
                bail!("unsafe extra_swiftc_flags: missing value after '{f}'");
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
        if matches!(
            f,
            "-enable-testing"
                | "-enable-bare-slash-regex"
                | "-suppress-warnings"
                | "-warnings-as-errors"
                | "-Onone"
        ) {
            i += 1;
            continue;
        }

        bail!("unsafe extra_swiftc_flags: disallowed flag '{f}'");
    }
    Ok(())
}

fn ensure_cached_device_rebind_object(sdk_path: &Path, min_ios: &str) -> Result<PathBuf> {
    static REBIND_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let mut hasher = Sha256::new();
    hasher.update(sdk_path.to_string_lossy().as_bytes());
    hasher.update(b"|");
    hasher.update(min_ios.as_bytes());
    hasher.update(b"|");
    hasher.update(XCLOOM_DEVICE_HOT_REBIND_C.as_bytes());
    let key = &hex::encode(hasher.finalize())[..16];

    let cache_dir = per_user_xcloom_cache_root()?.join("rebind");
    ensure_private_0700_dir(&cache_dir)?;
    let obj_path = cache_dir.join(format!("rebind_{key}.o"));
    if let Ok(meta) = fs::symlink_metadata(&obj_path) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlinked cached rebind object: {}",
                obj_path.display()
            );
        }
        if meta.is_file() && meta.len() > 0 {
            return Ok(obj_path);
        }
    }

    let seq = REBIND_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let c_path = cache_dir.join(format!("rebind_{key}_{pid}_{seq}.c"));
    let tmp_obj = cache_dir.join(format!("rebind_{key}_{pid}_{seq}.o.tmp"));
    fs::write(&c_path, XCLOOM_DEVICE_HOT_REBIND_C)?;
    let target = format!("arm64-apple-ios{min_ios}");
    let mut clang = Command::new("/usr/bin/clang");
    scrub_compiler_env(&mut clang);
    let out = clang
        .args(["-c", "-O2", "-target", &target, "-isysroot"])
        .arg(sdk_path)
        .arg(&c_path)
        .arg("-o")
        .arg(&tmp_obj)
        .output()
        .context("compiling physical-device C Mach-O TX/ObjC rebind constructor")?;
    let _ = fs::remove_file(&c_path);
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_obj);
        bail!(
            "clang rebind constructor build failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    fs::rename(&tmp_obj, &obj_path)
        .with_context(|| format!("promoting {} to {}", tmp_obj.display(), obj_path.display()))?;
    Ok(obj_path)
}

/// Compile an edited `.swift` file + Mach-O `TX`/ObjC rebind constructor into `patch_<gen>.dylib`
/// (`arm64-apple-ios<min_os>`, `-undefined dynamic_lookup`), then sign it in-memory using
/// `xcloom_sign::sign_single_item_pure` so iOS AMFI allows `dlopen(..., RTLD_NOW)` inside any
/// Development (`get-task-allow = true`) app sharing `opts.team_id`!
pub fn compile_and_sign_device_hot_patch(
    opts: &DeviceHotPatchOptions,
    signing_material: &xcloom_sign::SigningMaterial,
) -> Result<SignedDeviceHotPatch> {
    validate_no_traversal_or_nul(&opts.swift_file, "swift_file")?;
    if !opts.swift_file.is_file() {
        bail!(
            "edited Swift source file does not exist: {}",
            opts.swift_file.display()
        );
    }
    let module_name = opts.module_name.trim();
    if module_name.is_empty()
        || !module_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!("module_name must be a non-empty valid Swift module identifier");
    }
    let team_id = opts.team_id.trim();
    if team_id.is_empty() || !team_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("team_id must be a non-empty alphanumeric Apple Team ID (e.g. 'ABCDE12345')");
    }
    let raw_min = opts.min_ios_version.trim();
    let min_ios = if raw_min.is_empty() { "17.0" } else { raw_min };
    if !min_ios.chars().all(|c| c.is_ascii_digit() || c == '.') {
        bail!("invalid min_ios_version '{min_ios}' (expected e.g. '17.0')");
    }
    if let Some(ref sdk) = opts.sdk_path {
        validate_no_traversal_or_nul(sdk, "sdk_path")?;
    }
    if let Some(ref out_d) = opts.out_dir {
        validate_no_traversal_or_nul(out_d, "out_dir")?;
        if let Ok(m) = fs::symlink_metadata(out_d)
            && m.file_type().is_symlink()
        {
            bail!("refusing symlinked out_dir: {}", out_d.display());
        }
    }
    for inc in &opts.include_search_paths {
        validate_no_traversal_or_nul(inc, "include_search_paths")?;
    }
    for fw in &opts.framework_search_paths {
        validate_no_traversal_or_nul(fw, "framework_search_paths")?;
    }
    validate_device_hot_patch_swiftc_flags(&opts.extra_swiftc_flags)?;

    if !cfg!(target_os = "macos") {
        bail!(
            "compiling arm64-apple-ios hot-patch dylibs requires macOS with Xcode Swift toolchain"
        );
    }

    let t_compile = Instant::now();
    let sdk_path = resolve_iphoneos_sdk_path(opts.sdk_path.as_deref())?;
    let rebind_obj = ensure_cached_device_rebind_object(&sdk_path, min_ios)?;

    let work_dir = match opts.out_dir {
        Some(ref d) => {
            fs::create_dir_all(d)?;
            if fs::symlink_metadata(d)?.file_type().is_symlink() {
                bail!("refusing symlinked out_dir: {}", d.display());
            }
            d.clone()
        }
        None => {
            let patches_root = per_user_xcloom_cache_root()?.join("device-patches");
            ensure_private_0700_dir(&patches_root)?;
            let d = patches_root.join(format!("pid-{}", std::process::id()));
            ensure_private_0700_dir(&d)?;
            d
        }
    };
    let generation = opts.generation.max(1);
    let dylib_name = format!("patch_{generation}.dylib");
    let dylib_path = work_dir.join(&dylib_name);
    let target_triple = format!("arm64-apple-ios{min_ios}");
    let install_name = format!("@rpath/{dylib_name}");

    for src in &opts.module_sources {
        validate_no_traversal_or_nul(src, "module_sources")?;
    }
    let swiftc = Path::new("/usr/bin/swiftc");
    let link_args = [
        "-Xlinker",
        "-undefined",
        "-Xlinker",
        "dynamic_lookup",
        "-Xlinker",
        "-headerpad_max_install_names",
        "-Xlinker",
        "-install_name",
        "-Xlinker",
        &install_name,
    ];
    let mut search_flags: Vec<String> = Vec::new();
    for inc in &opts.include_search_paths {
        search_flags.push("-I".into());
        search_flags.push(inc.to_string_lossy().into_owned());
    }
    for fw in &opts.framework_search_paths {
        search_flags.push("-F".into());
        search_flags.push(fw.to_string_lossy().into_owned());
    }

    // Legacy single-file compile (+ link) of the edited file alone.
    let compile_single_file = || -> Result<std::process::Output> {
        let mut cmd = Command::new(swiftc);
        scrub_compiler_env(&mut cmd);
        cmd.args(["-emit-library", "-Onone", "-target", &target_triple, "-sdk"])
            .arg(&sdk_path)
            .args(["-module-name", module_name])
            .args([
                "-Xfrontend",
                "-enable-implicit-dynamic",
                "-Xfrontend",
                "-enable-private-imports",
            ])
            .args(link_args)
            .args(&search_flags)
            .args(&opts.extra_swiftc_flags)
            .arg(&opts.swift_file)
            .arg(&rebind_obj)
            .arg("-o")
            .arg(&dylib_path);
        cmd.output()
            .context("invoking swiftc for device hot-patch dylib")
    };

    let secondaries = module_context_secondaries(&opts.swift_file, &opts.module_sources);
    let out = if secondaries.is_empty() {
        compile_single_file()?
    } else {
        let (compile_flags, link_flags) =
            split_swift_compile_and_link_flags(&opts.extra_swiftc_flags);
        let mut driver_flags = search_flags.clone();
        driver_flags.extend(compile_flags);
        let obj_path = work_dir.join(format!("patch_{generation}.o"));
        let primary_abs = fs::canonicalize(&opts.swift_file)?;
        let fe = compile_swift_primary_object_in_module(&SwiftPrimaryObjectCompile {
            swiftc,
            primary: &primary_abs,
            secondaries: &secondaries,
            module_name,
            target: Some(&target_triple),
            sdk: Some(&sdk_path),
            driver_flags: &driver_flags,
            out_object: &obj_path,
        })?;
        if fe.status.success() {
            let mut link = Command::new(swiftc);
            scrub_compiler_env(&mut link);
            link.args(["-emit-library", "-target", &target_triple, "-sdk"])
                .arg(&sdk_path)
                .args(link_args)
                .args(&link_flags)
                .arg(&obj_path)
                .arg(&rebind_obj)
                .arg("-o")
                .arg(&dylib_path);
            let linked = link.output().context("linking device hot-patch dylib")?;
            let _ = fs::remove_file(&obj_path);
            linked
        } else {
            // A sibling file may not type-check in isolation from the build (e.g. an import only the
            // full build can resolve): fall back to the edited file alone before reporting errors.
            let single = compile_single_file()?;
            if !single.status.success() {
                // Prefer the context compile's errors when they concern the edited file (no bogus
                // "cannot find <sibling type>"); otherwise the siblings failed in isolation and the
                // single-file errors are the relevant ones.
                let fe_err = String::from_utf8_lossy(&fe.stderr).into_owned();
                let primary_name = opts
                    .swift_file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let report = if !primary_name.is_empty() && fe_err.contains(&primary_name) {
                    fe_err
                } else {
                    String::from_utf8_lossy(&single.stderr).into_owned()
                };
                bail!(
                    "swiftc device hot-patch failed for {} (module context of {} file(s)):\n{}",
                    opts.swift_file.display(),
                    secondaries.len() + 1,
                    report.trim()
                );
            }
            single
        }
    };
    if !out.status.success() {
        bail!(
            "swiftc device hot-patch failed for {}:\n{}",
            opts.swift_file.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1000.0;

    let t_sign = Instant::now();
    xcloom_sign::sign_single_item_pure(&dylib_path, team_id, None, signing_material)
        .with_context(|| format!("in-memory CMS signing {}", dylib_path.display()))?;
    let sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;

    let dylib_bytes = fs::read(&dylib_path)
        .with_context(|| format!("reading signed {}", dylib_path.display()))?;

    Ok(SignedDeviceHotPatch {
        generation,
        dylib_path,
        dylib_bytes,
        compile_ms,
        sign_ms,
    })
}

/// End-to-end `<250ms` physical iPhone hot-reload: compile `.swift` + C `TX`/ObjC rebind constructor,
/// sign in-process via `xcloom_sign::sign_single_item_pure`, and stream over Keep-Alive TCP `POST /reload_dylib`!
pub fn hot_reload_device_patch(
    client: &DeviceRunnerClient,
    opts: &DeviceHotPatchOptions,
    signing_material: &xcloom_sign::SigningMaterial,
) -> Result<DeviceHotReloadReceipt> {
    let t_total = Instant::now();
    let signed = compile_and_sign_device_hot_patch(opts, signing_material)?;
    let reload = client.push_and_reload_dylib(signed.generation, &signed.dylib_bytes)?;
    let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    Ok(DeviceHotReloadReceipt {
        generation: signed.generation,
        dylib_path: signed.dylib_path,
        dylib_size_bytes: signed.dylib_bytes.len(),
        loaded_device_path: reload.loaded_path,
        compile_ms: signed.compile_ms,
        sign_ms: signed.sign_ms,
        push_reload_ms: reload.push_reload_ms,
        total_ms,
        rebound_swift: reload.rebound_swift,
        rebound_objc: reload.rebound_objc,
    })
}

#[cfg(test)]
mod tests;
