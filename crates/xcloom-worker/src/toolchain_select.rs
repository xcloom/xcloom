use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::WorkerRole;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format};
use xcloom_core::toolchain::{
    discover_installed_xcodes, parse_swift_compiler_version, resolve_xcode_install,
    resolve_xcode_install_with_overrides, SdkManifest, ToolchainSelectionPolicy, XcodeInstall,
};

pub const DEFAULT_TOOLCHAIN_PROBE_FILE: &str = "/usr/local/share/xcloom/toolchain-probe.json";
pub const ENV_EPHEMERAL_VM: &str = "XCLOOM_EPHEMERAL_VM";
pub const ENV_WORKER_EPHEMERAL_VM: &str = "XCLOOM_WORKER_EPHEMERAL_VM";
pub const ENV_TOOLCHAIN_PROBE_FILE: &str = "XCLOOM_TOOLCHAIN_PROBE_FILE";
const BAKED_TOOLCHAIN_PROBE_SCHEMA_VERSION: u32 = 1;
const MAX_TOOLCHAIN_PROBE_BYTES: u64 = 2 * 1024 * 1024;

pub fn toolchain_policy_for_mode(mode: &str) -> ToolchainSelectionPolicy {
    match mode.trim().to_ascii_lowercase().as_str() {
        "archive" | "testflight" | "release" => ToolchainSelectionPolicy::ReleaseAppStore,
        _ => ToolchainSelectionPolicy::Development,
    }
}

pub fn deployment_target_xcode_setting_key(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "IPHONEOS_DEPLOYMENT_TARGET",
        ApplePlatform::MacOs => "MACOSX_DEPLOYMENT_TARGET",
        ApplePlatform::TvOs => "TVOS_DEPLOYMENT_TARGET",
        ApplePlatform::WatchOs => "WATCHOS_DEPLOYMENT_TARGET",
        ApplePlatform::VisionOs => "XROS_DEPLOYMENT_TARGET",
    }
}

/// Resolve the active `XcodeInstall` for a worker/local job using `ToolchainSelectionPolicy::ReleaseAppStore`
/// for `archive`/`testflight` (so stable GM Xcode always beats a newer Beta Xcode) and `Development` for `build`/`test`.
pub fn resolve_job_xcode_install(
    src_dir: Option<&Path>,
    job_required_xcode: Option<&str>,
    repo_cfg: Option<&XCLoomRepoConfig>,
    mode: &str,
) -> Result<XcodeInstall> {
    let policy = toolchain_policy_for_mode(mode);
    let explicit_req = job_required_xcode
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let has_dot_file = src_dir
                .map(|d| d.join(".xcode-version").is_file())
                .unwrap_or(false);
            if has_dot_file {
                None
            } else {
                repo_cfg
                    .and_then(|c| c.xcode_version.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            }
        });
    let inst = resolve_xcode_install(src_dir, explicit_req, policy)?;
    if !is_trusted_system_developer_dir(&inst.developer_dir) {
        bail!(
            "refusing untrusted developer directory '{}' from repository toolchain configuration",
            inst.developer_dir.display()
        );
    }
    Ok(inst)
}

/// Hermetic, filesystem-injectable counterpart of [`resolve_job_xcode_install`].
pub fn resolve_job_xcode_install_with_overrides(
    apps_dir: &Path,
    developer_dir_env: Option<&Path>,
    xcode_select_fallback: Option<&Path>,
    src_dir: Option<&Path>,
    job_required_xcode: Option<&str>,
    repo_cfg: Option<&XCLoomRepoConfig>,
    mode: &str,
) -> Result<XcodeInstall> {
    let policy = toolchain_policy_for_mode(mode);
    let explicit_req = job_required_xcode
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let has_dot_file = src_dir
                .map(|d| d.join(".xcode-version").is_file())
                .unwrap_or(false);
            if has_dot_file {
                None
            } else {
                repo_cfg
                    .and_then(|c| c.xcode_version.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            }
        });
    resolve_xcode_install_with_overrides(
        apps_dir,
        developer_dir_env,
        xcode_select_fallback,
        src_dir,
        explicit_req,
        policy,
    )
}

/// Persist `<work_dir>/.xcloom-sdk-manifest.json` and backfill any missing or unexpanded Apple `DT*` /
/// minimum-OS keys into `app_info_plist_path` without overwriting concrete values already stamped by Xcode.
pub fn inject_sdk_manifest_metadata(
    manifest: &SdkManifest,
    min_os_override: Option<&str>,
    app_info_plist_path: Option<&Path>,
    work_dir: Option<&Path>,
) -> Result<BTreeMap<String, String>> {
    let effective_min_os = manifest.resolve_deployment_target(min_os_override)?;
    let dt_entries = manifest.dt_info_plist_entries(&effective_min_os);

    if let Some(wd) = work_dir {
        let _ = fs::create_dir_all(wd);
        let _ = manifest.save(wd);
    }

    if let Some(plist_p) = app_info_plist_path.filter(|p| p.is_file()) {
        let (mut dict, fmt) = read_plist_preserving_format(plist_p)?;
        let mut modified = false;
        for (k, v) in &dt_entries {
            if v.trim().is_empty() {
                continue;
            }
            let needs_fill = match dict.get(k).and_then(|pv| pv.as_string()) {
                None => true,
                Some(existing) => existing.trim().is_empty() || existing.contains("$("),
            };
            if needs_fill {
                dict.insert(k.clone(), plist::Value::String(v.clone()));
                modified = true;
            }
        }
        if modified {
            write_plist_with_format(plist_p, &dict, fmt)?;
        }
    }

    Ok(dt_entries)
}

#[derive(Debug, Clone, Default)]
pub struct WorkerToolchainMetadata {
    pub developer_dir: String,
    pub xcode_version: String,
    pub xcode_build: String,
    pub xcode_is_beta: bool,
    pub swift_version: String,
    pub sdk_build_version: String,
    pub installed_xcodes: Vec<Value>,
}

/// Installed Xcode entry baked into `/usr/local/share/xcloom/toolchain-probe.json` by the
/// golden VM image build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BakedInstalledXcode {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub build: String,
    #[serde(default)]
    pub is_beta: bool,
    #[serde(default)]
    pub developer_dir: String,
    #[serde(default)]
    pub sdk_build_version: String,
}

/// SDK metadata entry baked into `/usr/local/share/xcloom/toolchain-probe.json` by the
/// golden VM image build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BakedSdkEntry {
    #[serde(default)]
    pub canonical_name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub sdk_version: String,
    #[serde(default)]
    pub sdk_build_version: String,
    #[serde(default)]
    pub sdk_path: String,
}

/// Pre-baked static golden-image toolchain probe written by the golden VM image build at
/// `/usr/local/share/xcloom/toolchain-probe.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BakedToolchainProbe {
    pub schema_version: u32,
    #[serde(default)]
    pub developer_dir: String,
    #[serde(default)]
    pub xcode_version: String,
    #[serde(default)]
    pub xcode_build: String,
    #[serde(default)]
    pub xcode_is_beta: bool,
    #[serde(default)]
    pub swift_version: String,
    #[serde(default)]
    pub sdk_build_version: String,
    #[serde(default)]
    pub swiftc_version_raw: String,
    #[serde(default)]
    pub installed_xcodes: Vec<BakedInstalledXcode>,
    #[serde(default)]
    pub sdks: Vec<BakedSdkEntry>,
    #[serde(default)]
    pub probed_at: u64,
}

fn is_safe_baked_path_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && !trimmed.contains('\0')
        && !Path::new(trimmed)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}

impl BakedToolchainProbe {
    /// Return the effective Swift version from `swift_version` or parsed from `swiftc_version_raw`.
    pub fn effective_swift_version(&self) -> String {
        let direct = self.swift_version.trim();
        if !direct.is_empty() {
            return direct.to_string();
        }
        if !self.swiftc_version_raw.trim().is_empty()
            && let Ok(ver) = parse_swift_compiler_version(&self.swiftc_version_raw)
        {
            return ver.to_string();
        }
        String::new()
    }

    /// Return the primary Apple SDK build version (preferring `iphonesimulator`, then `iphoneos`).
    pub fn effective_sdk_build_version(&self) -> String {
        let direct = self.sdk_build_version.trim();
        if !direct.is_empty() {
            return direct.to_string();
        }
        for wanted in ["iphonesimulator", "iphoneos"] {
            if let Some(s) = self.sdks.iter().find(|e| {
                !e.sdk_build_version.trim().is_empty()
                    && (e.platform.eq_ignore_ascii_case(wanted)
                        || e.canonical_name.to_ascii_lowercase().starts_with(wanted))
            }) {
                return s.sdk_build_version.trim().to_string();
            }
        }
        if let Some(s) = self
            .sdks
            .iter()
            .find(|e| !e.sdk_build_version.trim().is_empty())
        {
            return s.sdk_build_version.trim().to_string();
        }
        self.installed_xcodes
            .iter()
            .find(|x| {
                !x.sdk_build_version.trim().is_empty()
                    && x.developer_dir.trim() == self.developer_dir.trim()
            })
            .map(|x| x.sdk_build_version.trim().to_string())
            .unwrap_or_default()
    }
}

fn probe_sdk_build_version_for_dev_dir(dev_dir: &Path) -> String {
    for rel in [
        "Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk",
        "Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk",
        "Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
    ] {
        let sdk_dir = dev_dir.join(rel);
        if sdk_dir.is_dir()
            && let Ok(m) = SdkManifest::load_or_probe(&sdk_dir)
            && !m.sdk_build_version.trim().is_empty()
        {
            return m.sdk_build_version.trim().to_string();
        }
    }
    String::new()
}

/// Parse and validate a pre-baked `toolchain-probe.json` file. Returns `None` on missing,
/// oversized, malformed, unsupported `schema_version`, or incomplete metadata so callers fall
/// back cleanly to live probing.
pub fn load_baked_toolchain_probe(path: &Path) -> Option<BakedToolchainProbe> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_TOOLCHAIN_PROBE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes.len() as u64 > MAX_TOOLCHAIN_PROBE_BYTES {
        return None;
    }
    let probe: BakedToolchainProbe = serde_json::from_slice(&bytes).ok()?;
    if probe.schema_version != BAKED_TOOLCHAIN_PROBE_SCHEMA_VERSION {
        return None;
    }
    if !probe.developer_dir.trim().is_empty() && !is_safe_baked_path_str(&probe.developer_dir) {
        return None;
    }
    for entry in &probe.installed_xcodes {
        if !entry.developer_dir.trim().is_empty() && !is_safe_baked_path_str(&entry.developer_dir) {
            return None;
        }
    }
    let swift_ver = probe.effective_swift_version();
    if probe.developer_dir.trim().is_empty() && swift_ver.is_empty() {
        return None;
    }
    if !probe.developer_dir.trim().is_empty()
        && probe.xcode_version.trim().is_empty()
        && swift_ver.is_empty()
    {
        return None;
    }
    Some(probe)
}

fn is_ephemeral_vm_env_enabled(raw: Option<&str>) -> bool {
    raw.is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

fn is_ephemeral_vm_enabled(
    ephemeral_vm_flag: bool,
    ephemeral_vm_env: Option<&str>,
    worker_ephemeral_vm_env: Option<&str>,
) -> bool {
    ephemeral_vm_flag
        || is_ephemeral_vm_env_enabled(ephemeral_vm_env)
        || is_ephemeral_vm_env_enabled(worker_ephemeral_vm_env)
}

fn load_baked_toolchain_probe_if_enabled(
    ephemeral_vm_flag: bool,
    ephemeral_vm_env: Option<&str>,
    worker_ephemeral_vm_env: Option<&str>,
    probe_file_env: Option<&Path>,
) -> Option<BakedToolchainProbe> {
    if !is_ephemeral_vm_enabled(ephemeral_vm_flag, ephemeral_vm_env, worker_ephemeral_vm_env) {
        return None;
    }
    let path = probe_file_env
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new(DEFAULT_TOOLCHAIN_PROBE_FILE));
    load_baked_toolchain_probe(path)
}

fn hydrate_worker_toolchain_from_baked(
    probe: &BakedToolchainProbe,
    dev_dir_override: Option<&Path>,
    linux_cross: bool,
    role: WorkerRole,
) -> Option<WorkerToolchainMetadata> {
    let swift_version = probe.effective_swift_version();
    if linux_cross && dev_dir_override.is_none() && !Path::new("/Applications").is_dir() {
        if swift_version.is_empty() {
            return None;
        }
        return Some(WorkerToolchainMetadata {
            swift_version,
            ..Default::default()
        });
    }

    let baked_dev_dir = probe.developer_dir.trim();
    if baked_dev_dir.is_empty() {
        return None;
    }
    if let Some(ov) = dev_dir_override
        && ov.to_string_lossy().trim() != baked_dev_dir
    {
        return None;
    }
    // Under ReleaseAppStore policy, fall back to live probing if the baked default is Beta while
    // a non-beta Xcode also exists in `installed_xcodes`.
    if role != WorkerRole::CompileOnly
        && probe.xcode_is_beta
        && probe
            .installed_xcodes
            .iter()
            .any(|x| !x.is_beta && x.developer_dir.trim() != baked_dev_dir)
    {
        return None;
    }

    let sdk_build_version = probe.effective_sdk_build_version();
    let installed_json: Vec<Value> = probe
        .installed_xcodes
        .iter()
        .map(|x| {
            let entry_sdk = if !x.sdk_build_version.trim().is_empty() {
                x.sdk_build_version.trim()
            } else if x.developer_dir.trim() == baked_dev_dir {
                sdk_build_version.as_str()
            } else {
                ""
            };
            if entry_sdk.is_empty() {
                json!({
                    "version": x.version,
                    "build": x.build,
                    "is_beta": x.is_beta,
                })
            } else {
                json!({
                    "version": x.version,
                    "build": x.build,
                    "is_beta": x.is_beta,
                    "sdk_build_version": entry_sdk,
                })
            }
        })
        .collect();

    Some(WorkerToolchainMetadata {
        developer_dir: baked_dev_dir.to_string(),
        xcode_version: probe.xcode_version.trim().to_string(),
        xcode_build: probe.xcode_build.trim().to_string(),
        xcode_is_beta: probe.xcode_is_beta,
        swift_version,
        sdk_build_version,
        installed_xcodes: installed_json,
    })
}

/// Strictly verify that `dev_dir` resolves (after symlink canonicalization) to an official
/// Apple system installation (`/Applications/Xcode*.app/Contents/Developer` with regular
/// `Contents/version.plist`, or `/Library/Developer/CommandLineTools`), never a repo-local directory.
pub fn is_trusted_system_developer_dir(dev_dir: &Path) -> bool {
    let Ok(canon) = fs::canonicalize(dev_dir) else {
        return false;
    };
    if canon == Path::new("/Library/Developer/CommandLineTools") {
        let swiftc = canon.join("usr").join("bin").join("swiftc");
        return fs::symlink_metadata(&swiftc)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
    }
    if canon.file_name().and_then(|s| s.to_str()) != Some("Developer") {
        return false;
    }
    let Some(contents_dir) = canon.parent() else {
        return false;
    };
    if contents_dir.file_name().and_then(|s| s.to_str()) != Some("Contents") {
        return false;
    }
    let Some(app_dir) = contents_dir.parent() else {
        return false;
    };
    if app_dir.parent() != Some(Path::new("/Applications")) {
        return false;
    }
    let Some(app_name) = app_dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if !app_name.starts_with("Xcode") || !app_name.ends_with(".app") {
        return false;
    }
    let version_plist = contents_dir.join("version.plist");
    fs::symlink_metadata(&version_plist)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

#[cfg(all(test, unix, feature = "oracle-tests"))]
pub(crate) fn probe_swift_version_for_dev_dir(dev_dir: Option<&Path>) -> String {
    probe_swift_version_for_dev_dir_with_ephemeral(dev_dir, false)
}

pub(crate) fn probe_swift_version_for_dev_dir_with_ephemeral(
    dev_dir: Option<&Path>,
    ephemeral_vm: bool,
) -> String {
    let eph = std::env::var(ENV_EPHEMERAL_VM).ok();
    let worker_eph = std::env::var(ENV_WORKER_EPHEMERAL_VM).ok();
    let probe_file = std::env::var_os(ENV_TOOLCHAIN_PROBE_FILE)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    probe_swift_version_for_dev_dir_with_baked_env(
        dev_dir,
        ephemeral_vm,
        eph.as_deref(),
        worker_eph.as_deref(),
        probe_file.as_deref(),
    )
}

fn run_swiftc_version_cached(bin: &Path) -> Option<String> {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant, SystemTime};

    const CACHE_TTL: Duration = Duration::from_secs(10);
    const CACHE_MAX_ENTRIES: usize = 64;
    type Key = (PathBuf, Option<SystemTime>, u64, Option<OsString>);
    type Val = (Instant, Option<String>);
    static CACHE: OnceLock<Mutex<HashMap<Key, Val>>> = OnceLock::new();

    let dev_dir = std::env::var_os("DEVELOPER_DIR");
    let key = fs::metadata(bin)
        .ok()
        .map(|m| (bin.to_path_buf(), m.modified().ok(), m.len(), dev_dir));
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(k) = &key
        && let Ok(guard) = cache.lock()
        && let Some((at, hit)) = guard.get(k)
        && at.elapsed() < CACHE_TTL
    {
        return hit.clone();
    }
    let parsed = Command::new(bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout);
            parse_swift_compiler_version(&s).ok().map(|v| v.to_string())
        });
    if let Some(k) = key
        && let Ok(mut guard) = cache.lock()
    {
        if guard.len() >= CACHE_MAX_ENTRIES {
            guard.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if guard.len() >= CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(k, (Instant::now(), parsed.clone()));
    }
    parsed
}

pub(crate) fn probe_swift_version_for_dev_dir_with_baked_env(
    dev_dir: Option<&Path>,
    ephemeral_vm_flag: bool,
    ephemeral_vm_env: Option<&str>,
    worker_ephemeral_vm_env: Option<&str>,
    probe_file_env: Option<&Path>,
) -> String {
    if let Some(baked) = load_baked_toolchain_probe_if_enabled(
        ephemeral_vm_flag,
        ephemeral_vm_env,
        worker_ephemeral_vm_env,
        probe_file_env,
    ) {
        let matches_dev_dir = match dev_dir {
            None => true,
            Some(dd) => dd.to_string_lossy().trim() == baked.developer_dir.trim(),
        };
        if matches_dev_dir {
            let ver = baked.effective_swift_version();
            if !ver.is_empty() {
                return ver;
            }
        }
    }
    if let Some(dd) = dev_dir.filter(|p| is_trusted_system_developer_dir(p)) {
        let bundled = dd
            .join("Toolchains")
            .join("XcodeDefault.xctoolchain")
            .join("usr")
            .join("bin")
            .join("swiftc");
        if fs::symlink_metadata(&bundled)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false)
            && let Some(ver) = run_swiftc_version_cached(&bundled)
        {
            return ver;
        }
        let clt_swiftc = dd.join("usr").join("bin").join("swiftc");
        if fs::symlink_metadata(&clt_swiftc)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false)
            && let Some(ver) = run_swiftc_version_cached(&clt_swiftc)
        {
            return ver;
        }
    }
    if Path::new("/usr/bin/swiftc").is_file() {
        if let Some(ver) = run_swiftc_version_cached(Path::new("/usr/bin/swiftc")) {
            return ver;
        }
    } else if let Some(ver) = run_swiftc_version_cached(Path::new("swiftc")) {
        return ver;
    }
    String::new()
}

pub fn probe_worker_toolchain_metadata(
    dev_dir_override: Option<&Path>,
    linux_cross: bool,
    role: WorkerRole,
) -> WorkerToolchainMetadata {
    probe_worker_toolchain_metadata_for_worker(dev_dir_override, linux_cross, role, false)
}

/// Probe worker toolchain metadata, treating `ephemeral_vm == true` (e.g. `xcloom worker
/// --once --ephemeral-vm`), `XCLOOM_EPHEMERAL_VM=1`, or `XCLOOM_WORKER_EPHEMERAL_VM=1` as
/// ephemeral-VM mode so the pre-baked golden-image `toolchain-probe.json` is hydrated directly.
pub fn probe_worker_toolchain_metadata_for_worker(
    dev_dir_override: Option<&Path>,
    linux_cross: bool,
    role: WorkerRole,
    ephemeral_vm: bool,
) -> WorkerToolchainMetadata {
    let ephemeral_vm_env = std::env::var(ENV_EPHEMERAL_VM).ok();
    let worker_ephemeral_vm_env = std::env::var(ENV_WORKER_EPHEMERAL_VM).ok();
    let probe_file_env = std::env::var_os(ENV_TOOLCHAIN_PROBE_FILE)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    probe_worker_toolchain_metadata_with_baked_options(
        dev_dir_override,
        linux_cross,
        role,
        ephemeral_vm,
        ephemeral_vm_env.as_deref(),
        worker_ephemeral_vm_env.as_deref(),
        probe_file_env.as_deref(),
    )
}

/// Hermetic counterpart of [`probe_worker_toolchain_metadata`] accepting explicit values for
/// `XCLOOM_EPHEMERAL_VM` and `XCLOOM_TOOLCHAIN_PROBE_FILE`.
///
/// When `ephemeral_vm_env == Some("1")` and the baked probe file exists and validates cleanly,
/// returns the hydrated [`WorkerToolchainMetadata`] immediately without scanning `/Applications`
/// or spawning `swiftc --version`. Falls back cleanly to live probing on any miss or error.
pub fn probe_worker_toolchain_metadata_with_baked_env(
    dev_dir_override: Option<&Path>,
    linux_cross: bool,
    role: WorkerRole,
    ephemeral_vm_env: Option<&str>,
    probe_file_env: Option<&Path>,
) -> WorkerToolchainMetadata {
    probe_worker_toolchain_metadata_with_baked_options(
        dev_dir_override,
        linux_cross,
        role,
        false,
        ephemeral_vm_env,
        None,
        probe_file_env,
    )
}

/// Hermetic counterpart of [`probe_worker_toolchain_metadata_for_worker`] accepting explicit
/// `--ephemeral-vm` flag, `XCLOOM_EPHEMERAL_VM`, `XCLOOM_WORKER_EPHEMERAL_VM`, and
/// `XCLOOM_TOOLCHAIN_PROBE_FILE` values.
pub fn probe_worker_toolchain_metadata_with_baked_options(
    dev_dir_override: Option<&Path>,
    linux_cross: bool,
    role: WorkerRole,
    ephemeral_vm_flag: bool,
    ephemeral_vm_env: Option<&str>,
    worker_ephemeral_vm_env: Option<&str>,
    probe_file_env: Option<&Path>,
) -> WorkerToolchainMetadata {
    if let Some(baked) = load_baked_toolchain_probe_if_enabled(
        ephemeral_vm_flag,
        ephemeral_vm_env,
        worker_ephemeral_vm_env,
        probe_file_env,
    ) && let Some(hydrated) =
        hydrate_worker_toolchain_from_baked(&baked, dev_dir_override, linux_cross, role)
    {
        return hydrated;
    }

    if linux_cross && dev_dir_override.is_none() && !Path::new("/Applications").is_dir() {
        return WorkerToolchainMetadata {
            swift_version: probe_swift_version_for_dev_dir_with_baked_env(
                None,
                ephemeral_vm_flag,
                ephemeral_vm_env,
                worker_ephemeral_vm_env,
                probe_file_env,
            ),
            ..Default::default()
        };
    }

    let policy = if role == WorkerRole::CompileOnly {
        ToolchainSelectionPolicy::Development
    } else {
        ToolchainSelectionPolicy::ReleaseAppStore
    };
    let installed = discover_installed_xcodes(Path::new("/Applications"));
    let installed_json: Vec<Value> = installed
        .iter()
        .filter(|x| !x.is_clt_only)
        .map(|x| {
            let sdk_bv = probe_sdk_build_version_for_dev_dir(&x.developer_dir);
            if sdk_bv.is_empty() {
                json!({
                    "version": x.short_version,
                    "build": x.product_build_version,
                    "is_beta": x.is_beta,
                })
            } else {
                json!({
                    "version": x.short_version,
                    "build": x.product_build_version,
                    "is_beta": x.is_beta,
                    "sdk_build_version": sdk_bv,
                })
            }
        })
        .collect();

    let resolved = if let Some(ov) = dev_dir_override.filter(|p| p.is_dir()) {
        XcodeInstall::from_developer_dir(ov).ok()
    } else {
        resolve_xcode_install(None, None, policy).ok()
    };

    if let Some(inst) = resolved {
        let swift_version = probe_swift_version_for_dev_dir_with_baked_env(
            Some(&inst.developer_dir),
            ephemeral_vm_flag,
            ephemeral_vm_env,
            worker_ephemeral_vm_env,
            probe_file_env,
        );
        let sdk_build_version = probe_sdk_build_version_for_dev_dir(&inst.developer_dir);
        let xcode_version = if inst.is_clt_only {
            String::new()
        } else {
            inst.short_version
        };
        WorkerToolchainMetadata {
            developer_dir: inst.developer_dir.to_string_lossy().into_owned(),
            xcode_version,
            xcode_build: inst.product_build_version,
            xcode_is_beta: inst.is_beta,
            swift_version,
            sdk_build_version,
            installed_xcodes: installed_json,
        }
    } else {
        WorkerToolchainMetadata {
            swift_version: probe_swift_version_for_dev_dir_with_baked_env(
                None,
                ephemeral_vm_flag,
                ephemeral_vm_env,
                worker_ephemeral_vm_env,
                probe_file_env,
            ),
            installed_xcodes: installed_json,
            ..Default::default()
        }
    }
}

pub fn select_developer_dir() -> String {
    resolve_xcode_install(None, None, ToolchainSelectionPolicy::Development)
        .map(|x| x.developer_dir.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub fn xcode_build_version(dev_dir: &str) -> String {
    let trimmed = dev_dir.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(inst) = XcodeInstall::from_developer_dir(Path::new(trimmed)) {
        return inst.product_build_version;
    }
    String::new()
}

pub fn xcode_major_version(dev_dir: &str) -> u32 {
    let trimmed = dev_dir.trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Ok(inst) = XcodeInstall::from_developer_dir(Path::new(trimmed)) {
        return inst.major;
    }
    0
}

#[cfg(test)]
#[path = "toolchain_select_tests.rs"]
mod tests;
