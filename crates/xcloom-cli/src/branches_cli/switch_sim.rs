//! iOS Simulator multi-branch APFS container switching, rollback, and instrumented launch.

use super::*;
#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
#[cfg(target_os = "macos")]
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xcloom_branches::{compile_branch_runtime_dylib, sha256_hex, XCLOOM_BRANCH_RUNTIME_C};
#[cfg(target_os = "macos")]
use xcloom_core::process_guard::{signal_process_group_and_pid, TerminationSignalGuard};
#[cfg(any(target_os = "macos", test))]
use xcloom_sim::runtime_launch::parse_simctl_launched_pid;
#[cfg(target_os = "macos")]
use xcloom_sim::runtime_launch::{
    export_all_sim_user_defaults, read_sim_app_group_entitlements, resolve_sim_app_data_container,
    sync_all_sim_user_defaults_from_snapshot, sync_all_sim_user_defaults_from_snapshot_lenient,
};
use xcloom_sim::runtime_launch::{list_preferences_dir_domains, AppGroupsInspection};
#[cfg(target_os = "macos")]
use xcloom_sim::{build_simctl_launch_env, detect_dyld_load_error, SimInstrumentedLaunchSpec};
use xcloom_sim::{
    compile_ios_simulator_dylib, validate_explicit_sim_udid, verify_ios_simulator_dylib_file,
    MachOBuildVersion,
};

/// Options for `xcloom branch switch-sim` and MCP `xcloom_branch` `action: switch_sim`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct SwitchSimRequest {
    pub udid: String,
    pub bundle_id: String,
    /// Target branch; may be empty only with `recover`.
    #[serde(default, alias = "branch_id")]
    pub branch: String,
    #[serde(default)]
    pub store: Option<PathBuf>,
    #[serde(default)]
    pub runtime_dylib: Option<PathBuf>,
    #[serde(default)]
    pub patch_dylib: Option<PathBuf>,
    #[serde(default)]
    pub backend_url: Option<String>,
    #[serde(default)]
    pub api_rewrite_hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub preserve_state: bool,
    #[serde(default = "default_switch_sim_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub recover: bool,
}

fn default_true() -> bool {
    true
}

fn default_switch_sim_timeout_secs() -> u64 {
    15
}

fn non_empty_path(p: &Option<PathBuf>) -> Option<PathBuf> {
    p.clone().filter(|v| !v.as_os_str().is_empty())
}

impl SwitchSimRequest {
    /// Treat empty optional strings and paths (common in MCP calls) as absent.
    pub fn normalized(&self) -> Self {
        Self {
            udid: self.udid.trim().to_string(),
            bundle_id: self.bundle_id.trim().to_string(),
            branch: self.branch.trim().to_string(),
            store: non_empty_path(&self.store),
            runtime_dylib: non_empty_path(&self.runtime_dylib),
            patch_dylib: non_empty_path(&self.patch_dylib),
            backend_url: self.backend_url.clone().filter(|s| !s.trim().is_empty()),
            api_rewrite_hosts: self
                .api_rewrite_hosts
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            ..self.clone()
        }
    }
}

pub(super) fn validate_sim_bundle_id(bundle_id: &str) -> Result<&str> {
    let trimmed = bundle_id.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid bundle identifier '{trimmed}'");
    }
    Ok(trimmed)
}

pub(super) fn validate_backend_url(url: &str) -> Result<&str> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        bail!("--backend-url must not be empty");
    }
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        bail!("--backend-url must not contain newline, carriage return, or NUL bytes");
    }
    Ok(trimmed)
}

pub(super) fn validate_dylib_path_syntax(label: &str, path: &Path) -> Result<PathBuf> {
    if !path.is_file() {
        bail!(
            "{label} does not exist or is not a file: {}",
            path.display()
        );
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("canonicalizing {label} {}", path.display()))?;
    let raw = canonical
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} path must be valid UTF-8"))?;
    if !raw.ends_with(".dylib") {
        bail!("{label} '{}' must end with .dylib", canonical.display());
    }
    if raw.contains(':') || raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        bail!(
            "{label} '{}' contains disallowed characters",
            canonical.display()
        );
    }
    if canonical
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("{label} '{}' must not contain '..'", canonical.display());
    }
    Ok(canonical)
}

pub(super) fn validate_ios_sim_dylib_file(
    label: &str,
    path: &Path,
) -> Result<(PathBuf, MachOBuildVersion)> {
    let canonical = validate_dylib_path_syntax(label, path)?;
    let build_ver = verify_ios_simulator_dylib_file(&canonical)
        .with_context(|| format!("verifying {label} {}", canonical.display()))?;
    Ok((canonical, build_ver))
}

/// `--platform ios`: the zero-UI `libXCLoomHotKernel.dylib` (E2EE hot agent + branch runtime)
/// that `xcloom preview` injects and `--runtime-dylib` accepts. Its install name is always
/// `@executable_path/Frameworks/libXCLoomHotKernel.dylib`, whatever `out` is called.
fn compile_ios_device_runtime_dylib(out: &Path) -> Result<Value> {
    let compiled = xcloom_sim::compile_ios_hot_kernel_dylib(
        out,
        None,
        &[("xcloom_branch_runtime.c", XCLOOM_BRANCH_RUNTIME_C)],
    )?;
    Ok(json!({
        "ok": true,
        "platform": "ios",
        "macho_platform": "ios",
        "macho_platform_id": xcloom_core::macho::PLATFORM_IOS,
        "dylib": xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME,
        "arch": compiled.arch,
        "target_triple": compiled.target_triple,
        "minos": compiled.minos,
        "sdk_version": compiled.sdk_version,
        "adhoc_signed": compiled.adhoc_signed,
        "has_e2ee_hot_agent": true,
        "out": compiled.path,
        "bytes": compiled.bytes,
        "sha256": compiled.sha256,
    }))
}

/// `--platform ios-bundle`: compile the paired `arm64-apple-ios17.0` split preview runtime dylibs
/// (`libXCLoomHotKernel.dylib` + `libXCLoomDevOverlay.dylib`) with `-file-prefix-map`, ad-hoc sign
/// both via `xcloom-sign`, emit the content-addressed `manifest.json`, round-trip verify the
/// staged bundle, and atomically publish it into directory `out_dir`.
fn compile_ios_device_runtime_bundle(out_dir: &Path) -> Result<Value> {
    use xcloom_core::fs_safe::atomic_write_bytes;
    use xcloom_core::toolchain::parse_swift_compiler_version;
    use xcloom_pack::ota::prebuilt_runtime::{
        build_prebuilt_ios_runtime_manifest_from_dir, load_verified_prebuilt_ios_runtime,
        write_prebuilt_ios_runtime_manifest, PrebuiltManifestMetadata,
        CODE_PREBUILT_RUNTIME_INVALID, DEV_OVERLAY_DYLIB_NAME, HOT_KERNEL_DYLIB_NAME,
        PREBUILT_RUNTIME_MANIFEST_FILENAME, RUNTIME_MIN_IOS_VERSION,
    };
    use xcloom_sim::device_agent_sources::{
        ios_runtime_sources_sha256, probe_ios_runtime_toolchain_versions,
    };

    if std::env::var("XCLOOM_REPRO_IOS_STATICLIB")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
    {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: refusing `build-runtime --platform ios-bundle` while \
             XCLOOM_REPRO_IOS_STATICLIB is set (a distributable prebuilt runtime bundle cannot \
             embed repro staticlib code under the standard source_sha256); unset \
             XCLOOM_REPRO_IOS_STATICLIB and retry"
        );
    }

    if let Ok(meta) = fs::symlink_metadata(out_dir) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlinked ios-bundle output directory {}",
                out_dir.display()
            );
        }
        if !meta.is_dir() {
            bail!(
                "ios-bundle output path exists and is not a directory: {}",
                out_dir.display()
            );
        }
    }

    let stage = tempfile::tempdir().context("creating staging dir for ios-bundle runtime")?;
    let stage_kernel = stage.path().join(HOT_KERNEL_DYLIB_NAME);
    let stage_overlay = stage.path().join(DEV_OVERLAY_DYLIB_NAME);
    let extra_c = [("xcloom_branch_runtime.c", XCLOOM_BRANCH_RUNTIME_C)];
    let (kernel_meta, overlay_meta) =
        xcloom_sim::compile_ios_hot_runtime_dylibs(&stage_kernel, Some(&stage_overlay), &extra_c)?;
    let overlay_meta = overlay_meta
        .ok_or_else(|| anyhow::anyhow!("compile_ios_hot_runtime_dylibs did not emit overlay"))?;

    let tc = probe_ios_runtime_toolchain_versions()?;
    let swift_ver = parse_swift_compiler_version(&tc.swift_version)?.to_string();
    let source_sha256 = ios_runtime_sources_sha256(XCLOOM_BRANCH_RUNTIME_C);
    let manifest = build_prebuilt_ios_runtime_manifest_from_dir(
        stage.path(),
        &PrebuiltManifestMetadata {
            swift_version: &swift_ver,
            sdk_version: &tc.sdk_version,
            sdk_build_version: (!tc.sdk_build_version.trim().is_empty())
                .then_some(tc.sdk_build_version.as_str()),
            source_sha256: &source_sha256,
            min_ios: RUNTIME_MIN_IOS_VERSION,
        },
    )?;
    write_prebuilt_ios_runtime_manifest(stage.path(), &manifest)?;
    let verified = load_verified_prebuilt_ios_runtime(stage.path(), true, Some(&source_sha256))?;

    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating ios-bundle directory {}", out_dir.display()))?;
    let out_meta = fs::symlink_metadata(out_dir)
        .with_context(|| format!("inspecting {}", out_dir.display()))?;
    if out_meta.file_type().is_symlink() || !out_meta.is_dir() {
        bail!(
            "ios-bundle output path is not a non-symlink directory: {}",
            out_dir.display()
        );
    }

    let out_kernel = out_dir.join(HOT_KERNEL_DYLIB_NAME);
    let out_overlay = out_dir.join(DEV_OVERLAY_DYLIB_NAME);
    for dylib in &verified.verified_dylibs {
        let dest = out_dir.join(&dylib.bundle_filename);
        atomic_write_bytes(&dest, &dylib.bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("chmod 0755 {}", dest.display()))?;
        }
    }
    let out_manifest = write_prebuilt_ios_runtime_manifest(out_dir, &verified.manifest)?;
    let total_bytes = kernel_meta.bytes.saturating_add(overlay_meta.bytes);

    Ok(json!({
        "ok": true,
        "platform": "ios-bundle",
        "macho_platform": "ios",
        "macho_platform_id": xcloom_core::macho::PLATFORM_IOS,
        "arch": verified.manifest.arch,
        "min_ios": verified.manifest.min_ios,
        "swift_version": verified.manifest.swift_version,
        "sdk_version": verified.manifest.sdk_version,
        "sdk_build_version": verified.manifest.sdk_build_version,
        "source_sha256": verified.manifest.source_sha256,
        "out": out_dir,
        "manifest": out_manifest,
        "manifest_filename": PREBUILT_RUNTIME_MANIFEST_FILENAME,
        "kernel": {
            "filename": verified.manifest.kernel.filename,
            "path": out_kernel,
            "bytes": verified.manifest.kernel.bytes,
            "sha256": verified.manifest.kernel.sha256,
            "adhoc_signed": kernel_meta.adhoc_signed,
        },
        "overlay": {
            "filename": verified.manifest.overlay.filename,
            "path": out_overlay,
            "bytes": verified.manifest.overlay.bytes,
            "sha256": verified.manifest.overlay.sha256,
            "adhoc_signed": overlay_meta.adhoc_signed,
        },
        "bytes": total_bytes,
    }))
}

pub fn execute_build_runtime(out: &Path, platform: &str) -> Result<Value> {
    let normalized = platform.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "ios-simulator" => {
            let compiled = compile_ios_simulator_dylib(
                XCLOOM_BRANCH_RUNTIME_C,
                out,
                &["CoreFoundation", "Foundation"],
            )?;
            let bytes = fs::read(&compiled.path)
                .with_context(|| format!("reading compiled dylib {}", compiled.path.display()))?;
            Ok(json!({
                "ok": true,
                "platform": "ios-simulator",
                "macho_platform": compiled.platform,
                "macho_platform_id": compiled.platform.platform_id(),
                "arch": compiled.arch,
                "target_triple": compiled.target_triple,
                "minos": compiled.minos,
                "sdk_version": compiled.sdk_version,
                "adhoc_signed": compiled.adhoc_signed,
                "out": compiled.path,
                "bytes": bytes.len(),
                "sha256": sha256_hex(&bytes),
            }))
        }
        "ios" | "iphoneos" => compile_ios_device_runtime_dylib(out),
        "ios-bundle" => compile_ios_device_runtime_bundle(out),
        "macos" => {
            let built_path = compile_branch_runtime_dylib(out)?;
            let bytes = fs::read(&built_path)
                .with_context(|| format!("reading compiled dylib {}", built_path.display()))?;
            Ok(json!({
                "ok": true,
                "platform": "macos",
                "macho_platform": "mac_os",
                "macho_platform_id": 1,
                "out": built_path,
                "bytes": bytes.len(),
                "sha256": sha256_hex(&bytes),
            }))
        }
        other => bail!(
            "XCLOOM-BRANCH-PLATFORM-UNSUPPORTED: unsupported platform '{other}'; expected 'ios-simulator', 'ios', 'ios-bundle', or 'macos'"
        ),
    }
}

pub(super) fn patch_sidecar_manifest_path(patch_dylib: &Path) -> PathBuf {
    let mut os = patch_dylib.as_os_str().to_os_string();
    os.push(".branch.json");
    PathBuf::from(os)
}

pub(super) fn extract_embedded_patch_branch_ids(bytes: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let needle = PATCH_BRANCH_ID_TAG_PREFIX;
    let mut idx = 0;
    while idx + needle.len() < bytes.len() {
        if let Some(rel) = bytes[idx..].windows(needle.len()).position(|w| w == needle) {
            let start = idx + rel + needle.len();
            let mut end = start;
            while end < bytes.len() && end - start < 128 && bytes[end] != 0 {
                let b = bytes[end];
                if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
                    break;
                }
                end += 1;
            }
            if end > start
                && (end == bytes.len() || bytes[end] == 0)
                && let Ok(tag) = std::str::from_utf8(&bytes[start..end])
                && BranchSandboxManager::validate_branch_id(tag).is_ok()
                && !found.iter().any(|existing| existing == tag)
            {
                found.push(tag.to_string());
            }
            idx = start;
        } else {
            break;
        }
    }
    found
}

#[cfg(target_os = "macos")]
pub(super) fn patch_dylib_exports_branch_id_symbol(patch_dylib: &Path) -> bool {
    let Ok(out) = std::process::Command::new(NM_BIN)
        .args(["-gU"])
        .arg(patch_dylib)
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    String::from_utf8_lossy(&out.stdout).lines().any(|line| {
        line.split_whitespace()
            .last()
            .is_some_and(|sym| sym == "_xcloom_branch_id" || sym == "xcloom_branch_id")
    })
}

#[cfg(not(target_os = "macos"))]
pub(super) fn patch_dylib_exports_branch_id_symbol(_patch_dylib: &Path) -> bool {
    false
}

/// Verify that `patch_dylib` is explicitly bound to `expected_branch` before launch via at least
/// one host-verifiable identity:
/// 1. `<patch_dylib>.branch.json` sidecar with BOTH `branch_id` AND mandatory 64-hex `sha256`, or
/// 2. embedded Mach-O cstring tag `XCLOOM_PATCH_BRANCH_ID=<branch>\0`.
///
/// Exported `_xcloom_branch_id` is additionally noted and enforced live via `dlsym` inside the
/// simulator as defense-in-depth, but is never sufficient on its own to skip host verification
/// (preventing a mismatched patch dylib's `__attribute__((constructor))` from executing).
///
/// Fails closed if any present identity disagrees with `expected_branch`, if sidecar `sha256`
/// is missing/malformed/mismatched, or if no host-verifiable branch identity is present.
pub(super) fn verify_patch_dylib_branch_identity(
    patch_dylib: &Path,
    expected_branch: &str,
) -> Result<String> {
    let bytes = fs::read(patch_dylib)
        .with_context(|| format!("reading patch-dylib {}", patch_dylib.display()))?;
    let actual_sha = sha256_hex(&bytes);
    let mut host_verified_sources = Vec::new();
    let mut verified_sources = Vec::new();

    // 1. Optional sidecar `<patch>.branch.json` (when present, BOTH branch_id AND sha256 are required)
    let sidecar = patch_sidecar_manifest_path(patch_dylib);
    if sidecar.exists() {
        let meta = fs::symlink_metadata(&sidecar)
            .with_context(|| format!("stat patch sidecar {}", sidecar.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing non-regular or symlink patch branch sidecar {}",
                sidecar.display()
            );
        }
        let raw = fs::read_to_string(&sidecar)
            .with_context(|| format!("reading patch sidecar {}", sidecar.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .with_context(|| format!("parsing patch sidecar {}", sidecar.display()))?;
        let sidecar_branch = val["branch_id"].as_str().ok_or_else(|| {
            anyhow::anyhow!(
                "patch sidecar {} is missing required `branch_id` field",
                sidecar.display()
            )
        })?;
        BranchSandboxManager::validate_branch_id(sidecar_branch)?;
        if sidecar_branch != expected_branch {
            bail!(
                "patch-dylib {} belongs to branch '{}' (sidecar {}), refusing to load for '--branch {}'",
                patch_dylib.display(),
                sidecar_branch,
                sidecar.display(),
                expected_branch
            );
        }
        let expected_sha = val["sha256"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "patch sidecar {} is missing required `sha256` field (refusing unpinned sidecar)",
                    sidecar.display()
                )
            })?;
        if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "patch sidecar {} has invalid `sha256` '{}' (expected 64 hex characters)",
                sidecar.display(),
                expected_sha
            );
        }
        if !expected_sha.eq_ignore_ascii_case(&actual_sha) {
            bail!(
                "patch-dylib {} sha256 mismatch against sidecar {} (expected {}, actual {})",
                patch_dylib.display(),
                sidecar.display(),
                expected_sha,
                actual_sha
            );
        }
        host_verified_sources.push("sidecar");
        verified_sources.push("sidecar");
    }

    // 2. Embedded Mach-O cstring tag `XCLOOM_PATCH_BRANCH_ID=<branch>\0`
    let embedded = extract_embedded_patch_branch_ids(&bytes);
    if !embedded.is_empty() {
        if embedded.len() > 1 || embedded[0] != expected_branch {
            bail!(
                "patch-dylib {} embedded branch tag(s) {:?} do not match '--branch {}'",
                patch_dylib.display(),
                embedded,
                expected_branch
            );
        }
        host_verified_sources.push("embedded_tag");
        verified_sources.push("embedded_tag");
    }

    // 3. Exported `_xcloom_branch_id` symbol (defense-in-depth live check via dlsym after dlopen)
    if patch_dylib_exports_branch_id_symbol(patch_dylib) {
        verified_sources.push("symbol_xcloom_branch_id");
    }

    if host_verified_sources.is_empty() {
        bail!(
            "patch-dylib {} has no host-verifiable pre-launch branch identity for '--branch {}'; embed `XCLOOM_PATCH_BRANCH_ID={}` in the dylib or provide {} with matching `branch_id` and 64-hex `sha256`",
            patch_dylib.display(),
            expected_branch,
            expected_branch,
            sidecar.display()
        );
    }

    Ok(verified_sources.join("+"))
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_simctl_launch_pid(stdout: &str, bundle_id: &str) -> Result<u32> {
    if let Some(pid) = parse_simctl_launched_pid(stdout, bundle_id) {
        return Ok(pid);
    }
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some((_, rhs)) = line.rsplit_once(':')
            && let Ok(pid) = rhs.trim().parse::<u32>()
            && pid > 0
        {
            return Ok(pid);
        }
    }
    bail!(
        "failed to parse launched PID from xcrun simctl launch output for '{bundle_id}': {}",
        stdout.trim()
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ContainerReplaceCounts {
    pub(super) files_hydrated: usize,
    clonefile_count: usize,
    copy_fallback_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BranchStoreState {
    Active {
        branch_id: String,
        pid: u32,
        updated_at_ms: u128,
        udid: Option<String>,
        bundle_id: Option<String>,
    },
    Switching {
        from_branch: Option<String>,
        to_branch: String,
        started_at_ms: u128,
        udid: Option<String>,
        bundle_id: Option<String>,
    },
}

pub(super) fn try_apfs_clonefile_entry(src: &Path, dst: &Path) -> bool {
    xcloom_core::fs_clone::try_apfs_clonefile(src, dst)
}

pub(super) fn stage_file_cow(src: &Path, dst: &Path) -> Result<()> {
    xcloom_core::fs_clone::clone_or_copy_entry(src, dst)
}

pub(super) fn copy_snapshot_subdir(
    src_dir: &Path,
    dst_dir: &Path,
    skip_top_level_name: Option<&str>,
    rel_prefix: &str,
    skipped_symlinks: &mut BTreeSet<String>,
) -> Result<()> {
    let src_meta = fs::symlink_metadata(src_dir)
        .with_context(|| format!("stat snapshot source {}", src_dir.display()))?;
    if src_meta.file_type().is_symlink() {
        skipped_symlinks.insert(rel_prefix.to_string());
        return Ok(());
    }
    if !src_meta.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst_dir)
        .with_context(|| format!("creating snapshot dir {}", dst_dir.display()))?;
    for entry in fs::read_dir(src_dir)
        .with_context(|| format!("reading container subdir {}", src_dir.display()))?
    {
        let entry = entry?;
        let name_os = entry.file_name();
        if let Some(skip_name) = skip_top_level_name
            && name_os.to_str() == Some(skip_name)
        {
            continue;
        }
        let sp = entry.path();
        let dp = dst_dir.join(&name_os);
        let rel = format!("{rel_prefix}/{}", name_os.to_string_lossy());
        let meta = match fs::symlink_metadata(&sp) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = meta.file_type();
        // Never follow or materialize symlinks into branch snapshots, and report every skipped path.
        if ft.is_symlink() {
            skipped_symlinks.insert(rel);
            continue;
        }
        if ft.is_dir() {
            copy_snapshot_subdir(&sp, &dp, None, &rel, skipped_symlinks)?;
        } else if ft.is_file() && !try_apfs_clonefile_entry(&sp, &dp) {
            fs::copy(&sp, &dp).with_context(|| {
                format!("copying snapshot file {} -> {}", sp.display(), dp.display())
            })?;
            fs::set_permissions(&dp, meta.permissions())?;
        }
    }
    Ok(())
}

pub(super) fn next_local_nonce() -> u64 {
    #[cfg(target_os = "macos")]
    {
        SWITCH_NONCE.fetch_add(1, Ordering::Relaxed)
    }
    #[cfg(not(target_os = "macos"))]
    {
        static NON_MAC_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        NON_MAC_NONCE.fetch_add(1, Ordering::Relaxed)
    }
}

/// Atomically snapshot all app-owned Data container roots (`Documents/`, `Library/`, `tmp/`
/// excluding `tmp/xcloom-branch/`) into `dest_dir` via APFS `clonefile(2)`.
///
/// Returns the relative paths of any symlinks skipped during the snapshot so callers surface
/// them explicitly in warnings.
pub(super) fn snapshot_container_atomic(
    container_root: &Path,
    dest_dir: &Path,
) -> Result<Vec<String>> {
    let parent = dest_dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid snapshot destination {}", dest_dir.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("creating snapshot parent {}", parent.display()))?;
    let nonce = next_local_nonce();
    let leaf = dest_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("branch");
    let staging = parent.join(format!(
        ".xcloom-snap-{leaf}-{}-{nonce}",
        std::process::id()
    ));
    let trash = parent.join(format!(
        ".xcloom-trash-{leaf}-{}-{nonce}",
        std::process::id()
    ));
    let mut skipped_symlinks = BTreeSet::new();

    for sub in CONTAINER_MANAGED_SUBDIRS {
        fs::create_dir_all(staging.join(sub))
            .with_context(|| format!("creating staging {sub} under {}", staging.display()))?;
        let src_sub = container_root.join(sub);
        if let Ok(meta) = fs::symlink_metadata(&src_sub) {
            if meta.file_type().is_symlink() {
                skipped_symlinks.insert(sub.to_string());
            } else if meta.is_dir() {
                let skip = if sub == "tmp" {
                    Some(BRANCH_STAGE_TMP_SUBDIR)
                } else {
                    None
                };
                copy_snapshot_subdir(
                    &src_sub,
                    &staging.join(sub),
                    skip,
                    sub,
                    &mut skipped_symlinks,
                )?;
            }
        }
    }

    let had_existing = fs::symlink_metadata(dest_dir).is_ok();
    if had_existing {
        fs::rename(dest_dir, &trash).with_context(|| {
            format!(
                "moving prior branch snapshot aside {} -> {}",
                dest_dir.display(),
                trash.display()
            )
        })?;
    }

    if let Err(err) = fs::rename(&staging, dest_dir) {
        if had_existing {
            let _rb = fs::rename(&trash, dest_dir);
        }
        let _rm = fs::remove_dir_all(&staging);
        return Err(err).with_context(|| {
            format!(
                "committing branch snapshot {} -> {}",
                staging.display(),
                dest_dir.display()
            )
        });
    }

    if had_existing {
        let _rm = fs::remove_dir_all(&trash);
    }
    Ok(skipped_symlinks.into_iter().collect())
}

pub(super) fn verify_tree_no_symlinks(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat snapshot entry {}", path.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        bail!(
            "refusing to restore symlink '{}' from branch snapshot",
            path.display()
        );
    }
    if ft.is_dir() {
        for entry in fs::read_dir(path)
            .with_context(|| format!("reading snapshot dir {}", path.display()))?
        {
            let entry = entry?;
            verify_tree_no_symlinks(&entry.path())?;
        }
    }
    Ok(())
}

pub(super) fn clear_directory_children(dir: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("stat container directory {}", dir.display()));
        }
    };
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to clear symlinked container directory {}",
            dir.display()
        );
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        let em = fs::symlink_metadata(&p)?;
        if em.is_dir() && !em.file_type().is_symlink() {
            fs::remove_dir_all(&p)
                .with_context(|| format!("removing stale dir {}", p.display()))?;
        } else {
            fs::remove_file(&p).with_context(|| format!("removing stale entry {}", p.display()))?;
        }
    }
    Ok(())
}

pub(super) fn clone_tree_into_empty_dir(
    src_dir: &Path,
    dst_dir: &Path,
    container_root: &Path,
    counts: &mut ContainerReplaceCounts,
) -> Result<()> {
    if let Ok(dst_meta) = fs::symlink_metadata(dst_dir)
        && dst_meta.file_type().is_symlink()
    {
        bail!(
            "refusing to hydrate through destination symlink '{}'",
            dst_dir.display()
        );
    }
    fs::create_dir_all(dst_dir)
        .with_context(|| format!("creating destination dir {}", dst_dir.display()))?;
    let canon_dst = fs::canonicalize(dst_dir)?;
    if !canon_dst.starts_with(container_root) {
        bail!(
            "destination directory '{}' escapes container root '{}'",
            dst_dir.display(),
            container_root.display()
        );
    }

    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst_dir.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            bail!("refusing to restore symlink '{}'", sp.display());
        }
        if ft.is_dir() {
            clone_tree_into_empty_dir(&sp, &dp, container_root, counts)?;
        } else if ft.is_file() {
            if try_apfs_clonefile_entry(&sp, &dp) {
                counts.clonefile_count += 1;
            } else {
                fs::copy(&sp, &dp)
                    .with_context(|| format!("copying {} -> {}", sp.display(), dp.display()))?;
                fs::set_permissions(&dp, meta.permissions())?;
                counts.copy_fallback_count += 1;
            }
            counts.files_hydrated += 1;
        }
    }
    Ok(())
}

/// Replace all app-owned Data container roots (`Documents/`, `Library/`, `tmp/`) from
/// `snapshot_dir` using APFS `clonefile(2)` (full replacement, zero cross-branch overlay),
/// preserving Apple's top-level container metadata untouched.
pub(super) fn replace_container_from_snapshot(
    snapshot_dir: &Path,
    container_root: &Path,
) -> Result<ContainerReplaceCounts> {
    if !snapshot_dir.is_dir() {
        bail!(
            "branch snapshot directory does not exist: {}",
            snapshot_dir.display()
        );
    }
    if !container_root.is_dir() {
        bail!(
            "simulator container directory does not exist: {}",
            container_root.display()
        );
    }
    let canon_container = fs::canonicalize(container_root)
        .with_context(|| format!("canonicalizing container {}", container_root.display()))?;

    // Reject any symlink or unreadable subtree in the snapshot BEFORE mutating the live container.
    for sub in CONTAINER_MANAGED_SUBDIRS {
        let src_sub = snapshot_dir.join(sub);
        match fs::symlink_metadata(&src_sub) {
            Ok(_) => verify_tree_no_symlinks(&src_sub)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("accessing branch snapshot subdir {}", src_sub.display())
                });
            }
        }
    }

    let mut counts = ContainerReplaceCounts::default();
    for sub in CONTAINER_MANAGED_SUBDIRS {
        let dst_sub = container_root.join(sub);
        match fs::symlink_metadata(&dst_sub) {
            Ok(_) => clear_directory_children(&dst_sub)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&dst_sub)
                    .with_context(|| format!("creating container subdir {}", dst_sub.display()))?;
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("accessing container subdir {}", dst_sub.display()));
            }
        }
        let src_sub = snapshot_dir.join(sub);
        match fs::symlink_metadata(&src_sub) {
            Ok(m) if m.is_dir() => {
                clone_tree_into_empty_dir(&src_sub, &dst_sub, &canon_container, &mut counts)?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("accessing branch snapshot subdir {}", src_sub.display())
                });
            }
        }
    }
    Ok(counts)
}

pub(super) fn read_branch_store_state(state_file: &Path) -> Option<BranchStoreState> {
    let raw = fs::read_to_string(state_file).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let udid = val["udid"].as_str().map(ToString::to_string);
    let bundle_id = val["bundle_id"].as_str().map(ToString::to_string);
    match val["state"].as_str() {
        Some("switching") => {
            let to_branch = val["to_branch"].as_str()?.to_string();
            BranchSandboxManager::validate_branch_id(&to_branch).ok()?;
            let from_branch = val["from_branch"]
                .as_str()
                .filter(|s| BranchSandboxManager::validate_branch_id(s).is_ok())
                .map(ToString::to_string);
            let started_at_ms = val["started_at_ms"].as_u64().map(u128::from).unwrap_or(0);
            Some(BranchStoreState::Switching {
                from_branch,
                to_branch,
                started_at_ms,
                udid,
                bundle_id,
            })
        }
        Some("active") | None => {
            let branch_id = val["branch_id"].as_str()?.to_string();
            BranchSandboxManager::validate_branch_id(&branch_id).ok()?;
            let pid = val["pid"].as_u64().unwrap_or(0) as u32;
            let updated_at_ms = val["updated_at_ms"].as_u64().map(u128::from).unwrap_or(0);
            Some(BranchStoreState::Active {
                branch_id,
                pid,
                updated_at_ms,
                udid,
                bundle_id,
            })
        }
        _ => None,
    }
}

pub(super) fn write_branch_store_state(state_file: &Path, state: &BranchStoreState) -> Result<()> {
    let payload = match state {
        BranchStoreState::Active {
            branch_id,
            pid,
            updated_at_ms,
            udid,
            bundle_id,
        } => serde_json::to_vec_pretty(&json!({
            "state": "active",
            "branch_id": branch_id,
            "pid": pid,
            "updated_at_ms": updated_at_ms,
            "udid": udid,
            "bundle_id": bundle_id,
        }))?,
        BranchStoreState::Switching {
            from_branch,
            to_branch,
            started_at_ms,
            udid,
            bundle_id,
        } => serde_json::to_vec_pretty(&json!({
            "state": "switching",
            "from_branch": from_branch,
            "to_branch": to_branch,
            "started_at_ms": started_at_ms,
            "udid": udid,
            "bundle_id": bundle_id,
        }))?,
    };
    let nonce = next_local_nonce();
    let tmp_path = state_file.with_extension(format!("json.tmp.{}.{nonce}", std::process::id()));
    fs::write(&tmp_path, payload).with_context(|| format!("writing {}", tmp_path.display()))?;
    fs::rename(&tmp_path, state_file).with_context(|| {
        format!(
            "committing branch store state {} -> {}",
            tmp_path.display(),
            state_file.display()
        )
    })?;
    Ok(())
}

pub(super) fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StoreRootMarker {
    pub(super) udid: String,
    pub(super) bundle_id: String,
}

pub(super) fn write_atomic_json_file(path: &Path, payload: &Value) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(payload)?;
    let nonce = next_local_nonce();
    let tmp_path = path.with_extension(format!("json.tmp.{}.{nonce}", std::process::id()));
    fs::write(&tmp_path, bytes).with_context(|| format!("writing {}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .with_context(|| format!("committing {} -> {}", tmp_path.display(), path.display()))?;
    Ok(())
}

pub(super) fn read_regular_json_marker(path: &Path) -> Result<Value> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat marker file {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "marker {} must be a regular non-symlink file",
            path.display()
        );
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading marker file {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing marker JSON {}", path.display()))
}

pub(super) fn write_store_root_marker(
    store_root: &Path,
    udid: &str,
    bundle_id: &str,
) -> Result<()> {
    let marker_path = store_root.join(STORE_MARKER_FILENAME);
    if marker_path.exists() {
        let existing = validate_store_root_marker(store_root)?;
        if !existing.udid.eq_ignore_ascii_case(udid) || existing.bundle_id != bundle_id {
            bail!(
                "store {} belongs to simulator '{}' / bundle '{}' (refusing to reuse for '{}' / '{}')",
                store_root.display(),
                existing.udid,
                existing.bundle_id,
                udid,
                bundle_id
            );
        }
        return Ok(());
    }
    write_atomic_json_file(
        &marker_path,
        &json!({
            "schema_version": BRANCH_MARKER_SCHEMA_VERSION,
            "kind": "xcloom_branch_sim_store",
            "udid": udid,
            "bundle_id": bundle_id,
        }),
    )
}

pub(super) fn validate_store_root_marker(store_root: &Path) -> Result<StoreRootMarker> {
    let marker_path = store_root.join(STORE_MARKER_FILENAME);
    let val = read_regular_json_marker(&marker_path).with_context(|| {
        format!(
            "refusing to treat {} as an XCLoom simulator branch store: missing or unreadable {}",
            store_root.display(),
            STORE_MARKER_FILENAME
        )
    })?;
    if val["schema_version"].as_u64() != Some(BRANCH_MARKER_SCHEMA_VERSION)
        || val["kind"].as_str() != Some("xcloom_branch_sim_store")
    {
        bail!("invalid store marker schema in {}", marker_path.display());
    }
    let udid = val["udid"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("store marker {} missing `udid`", marker_path.display()))?;
    let udid = validate_explicit_sim_udid(udid)?.to_string();
    let bundle_id = val["bundle_id"].as_str().ok_or_else(|| {
        anyhow::anyhow!("store marker {} missing `bundle_id`", marker_path.display())
    })?;
    let bundle_id = validate_sim_bundle_id(bundle_id)?.to_string();
    Ok(StoreRootMarker { udid, bundle_id })
}

pub(super) fn write_snapshot_marker(
    snapshot_dir: &Path,
    role: &str,
    branch_id: Option<&str>,
    udid: &str,
    bundle_id: &str,
) -> Result<()> {
    write_atomic_json_file(
        &snapshot_dir.join(SNAPSHOT_MARKER_FILENAME),
        &json!({
            "schema_version": BRANCH_MARKER_SCHEMA_VERSION,
            "kind": "xcloom_branch_sim_snapshot",
            "role": role,
            "branch_id": branch_id,
            "udid": udid,
            "bundle_id": bundle_id,
        }),
    )
}

pub(super) fn validate_snapshot_marker(
    snapshot_dir: &Path,
    expected_role: &str,
    expected_branch_id: Option<&str>,
    expected_udid: &str,
    expected_bundle_id: &str,
) -> Result<()> {
    let marker_path = snapshot_dir.join(SNAPSHOT_MARKER_FILENAME);
    let val = read_regular_json_marker(&marker_path)?;
    if val["schema_version"].as_u64() != Some(BRANCH_MARKER_SCHEMA_VERSION)
        || val["kind"].as_str() != Some("xcloom_branch_sim_snapshot")
        || val["role"].as_str() != Some(expected_role)
    {
        bail!(
            "invalid snapshot marker schema in {}",
            marker_path.display()
        );
    }
    let marker_branch = val["branch_id"].as_str();
    if marker_branch != expected_branch_id {
        bail!(
            "snapshot marker {} branch_id {:?} does not match expected {:?}",
            marker_path.display(),
            marker_branch,
            expected_branch_id
        );
    }
    let marker_udid = val["udid"].as_str().unwrap_or("");
    let marker_bundle = val["bundle_id"].as_str().unwrap_or("");
    if !marker_udid.eq_ignore_ascii_case(expected_udid) || marker_bundle != expected_bundle_id {
        bail!(
            "snapshot marker {} belongs to ({}, {}), not ({}, {})",
            marker_path.display(),
            marker_udid,
            marker_bundle,
            expected_udid,
            expected_bundle_id
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn write_runtime_cache_marker(
    runtime_dir: &Path,
    udid: &str,
    bundle_id: &str,
) -> Result<()> {
    write_atomic_json_file(
        &runtime_dir.join(RUNTIME_MARKER_FILENAME),
        &json!({
            "schema_version": BRANCH_MARKER_SCHEMA_VERSION,
            "kind": "xcloom_branch_sim_runtime_cache",
            "udid": udid,
            "bundle_id": bundle_id,
        }),
    )
}

pub(super) fn validate_runtime_cache_marker(
    runtime_dir: &Path,
    expected_udid: &str,
    expected_bundle_id: &str,
) -> Result<()> {
    let marker_path = runtime_dir.join(RUNTIME_MARKER_FILENAME);
    let val = read_regular_json_marker(&marker_path)?;
    if val["schema_version"].as_u64() != Some(BRANCH_MARKER_SCHEMA_VERSION)
        || val["kind"].as_str() != Some("xcloom_branch_sim_runtime_cache")
    {
        bail!(
            "invalid runtime cache marker schema in {}",
            marker_path.display()
        );
    }
    let marker_udid = val["udid"].as_str().unwrap_or("");
    let marker_bundle = val["bundle_id"].as_str().unwrap_or("");
    if !marker_udid.eq_ignore_ascii_case(expected_udid) || marker_bundle != expected_bundle_id {
        bail!(
            "runtime cache marker {} belongs to ({}, {}), not ({}, {})",
            marker_path.display(),
            marker_udid,
            marker_bundle,
            expected_udid,
            expected_bundle_id
        );
    }
    Ok(())
}

pub(super) fn default_branch_sim_lock_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("XCLOOM_BRANCH_LOCK_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    xcloom_core::cache_root::home_state_dir().join("branch-sim-locks")
}

/// Advisory per-`(udid, bundle_id)` exclusive non-blocking lock (`std::fs::File::try_lock`)
/// preventing concurrent `switch-sim` or `clean-store` operations from interleaving on the same
/// simulator app container.
pub(super) struct BranchSimProcessLock {
    _lock: xcloom_core::fs_safe::LockedFile,
}

impl BranchSimProcessLock {
    pub(super) fn try_acquire(lock_dir: &Path, udid: &str, bundle_id: &str) -> Result<Self> {
        fs::create_dir_all(lock_dir)
            .with_context(|| format!("creating branch lock dir {}", lock_dir.display()))?;
        let key_hash =
            sha256_hex(format!("{}\0{}", udid.to_ascii_uppercase(), bundle_id).as_bytes());
        let lock_path = lock_dir.join(format!("{key_hash}.lock"));
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("opening branch lock file {}", lock_path.display()))?;
        let Some(lock) =
            xcloom_core::fs_safe::LockedFile::try_lock_exclusive(file).with_context(|| {
                format!(
                    "acquiring exclusive lock on {} for '{udid}' / '{bundle_id}'",
                    lock_path.display()
                )
            })?
        else {
            bail!(
                "another branch switch or clean-store is already in progress for '{udid}' / '{bundle_id}'"
            );
        };
        Ok(Self { _lock: lock })
    }
}

pub(super) struct SimLaunchOutcome {
    pub(super) pid: u32,
    pub(super) runtime_evidence: Value,
    pub(super) ready_evidence: Value,
}

pub(super) trait SimSwitchOps {
    fn lock_dir(&self) -> PathBuf {
        default_branch_sim_lock_dir()
    }

    fn validate_input_dylibs(
        &self,
        runtime_dylib: Option<&Path>,
        patch_dylib: Option<&Path>,
        expected_branch: &str,
    ) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<String>)>;

    fn validate_booted_and_container(&self, udid: &str, bundle_id: &str) -> Result<PathBuf>;

    fn read_app_groups(&self, udid: &str, bundle_id: &str) -> AppGroupsInspection;

    fn terminate_app(&self, udid: &str, bundle_id: &str);

    fn export_all_user_defaults(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        extra_domains: &[String],
    ) -> Result<Vec<String>>;

    fn sync_all_user_defaults_from_snapshot(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<Vec<String>>;

    fn sync_all_user_defaults_from_snapshot_lenient(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<(Vec<String>, Vec<String>)>;

    fn ensure_runtime_dylib(
        &self,
        store_root: &Path,
        udid: &str,
        bundle_id: &str,
        explicit: Option<PathBuf>,
    ) -> Result<PathBuf>;

    #[allow(clippy::too_many_arguments)]
    fn launch_and_wait_ready(
        &self,
        udid: &str,
        bundle_id: &str,
        branch: &str,
        _container_path: &Path,
        staged_runtime: &Path,
        staged_patch: Option<&Path>,
        backend_url: Option<&str>,
        api_rewrite_hosts: &[String],
        evidence_log: &Path,
        timeout: Duration,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<SimLaunchOutcome>;
}

/// Collect the union of all UserDefaults domains known across the live container (captured BEFORE
/// container replacement), `seed/`, and all snapshots under `branches/`, always including `bundle_id`.
pub(super) fn collect_known_store_pref_domains(
    bundle_id: &str,
    container_path: &Path,
    seed_dir: &Path,
    branches_root: &Path,
) -> Vec<String> {
    let mut domains = BTreeSet::new();
    domains.insert(bundle_id.to_string());
    if let Ok(found) =
        list_preferences_dir_domains(&container_path.join("Library/Preferences"), None)
    {
        domains.extend(found);
    }
    if let Ok(found) = list_preferences_dir_domains(&seed_dir.join("Library/Preferences"), None) {
        domains.extend(found);
    }
    if let Ok(entries) = fs::read_dir(branches_root) {
        for entry in entries.flatten() {
            let prefs = entry.path().join("Library/Preferences");
            if let Ok(found) = list_preferences_dir_domains(&prefs, None) {
                domains.extend(found);
            }
        }
    }
    domains.into_iter().collect()
}

/// Restore the simulator app Data container, all live `cfprefsd` UserDefaults domains, and
/// `active_branch.json` back to `from_branch` (or `seed_dir` if there was no prior active branch).
///
/// Fails explicitly if `from_branch`'s preserved snapshot is missing or unreadable, or if container
/// replacement / UserDefaults sync / state write fails.
#[allow(clippy::too_many_arguments)]
pub(super) fn restore_container_rollback_inner(
    ops: &dyn SimSwitchOps,
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    seed_dir: &Path,
    branches_root: &Path,
    state_file: &Path,
    from_branch: Option<&str>,
    lenient_readback: bool,
) -> Result<Vec<String>> {
    let existing_domains =
        collect_known_store_pref_domains(bundle_id, container_path, seed_dir, branches_root);
    let mut warnings = Vec::new();
    let mut sync_prefs = |prefs_dir: &Path| -> Result<()> {
        if lenient_readback {
            let (_s, warns) = ops.sync_all_user_defaults_from_snapshot_lenient(
                udid,
                bundle_id,
                container_path,
                prefs_dir,
                &existing_domains,
            )?;
            warnings.extend(warns);
        } else {
            let _s = ops.sync_all_user_defaults_from_snapshot(
                udid,
                bundle_id,
                container_path,
                prefs_dir,
                &existing_domains,
            )?;
        }
        Ok(())
    };
    if let Some(prev) = from_branch {
        let prev_slug = BranchSandboxManager::encode_branch_dir_slug(prev)?;
        let prev_dir = branches_root.join(prev_slug);
        if !prev_dir.is_dir() {
            bail!(
                "preserved snapshot for previous branch '{}' is missing at {}",
                prev,
                prev_dir.display()
            );
        }
        let _counts = replace_container_from_snapshot(&prev_dir, container_path)?;
        sync_prefs(&prev_dir.join("Library/Preferences"))?;
        write_branch_store_state(
            state_file,
            &BranchStoreState::Active {
                branch_id: prev.to_string(),
                pid: 0,
                updated_at_ms: now_unix_ms(),
                udid: Some(udid.to_string()),
                bundle_id: Some(bundle_id.to_string()),
            },
        )?;
        return Ok(warnings);
    }
    if seed_dir.is_dir() {
        let _counts = replace_container_from_snapshot(seed_dir, container_path)?;
    }
    sync_prefs(&seed_dir.join("Library/Preferences"))?;
    if state_file.exists() {
        fs::remove_file(state_file)
            .with_context(|| format!("clearing {}", state_file.display()))?;
    }
    Ok(warnings)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn restore_container_rollback(
    ops: &dyn SimSwitchOps,
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    seed_dir: &Path,
    branches_root: &Path,
    state_file: &Path,
    from_branch: Option<&str>,
) -> Result<()> {
    let _warns = restore_container_rollback_inner(
        ops,
        udid,
        bundle_id,
        container_path,
        seed_dir,
        branches_root,
        state_file,
        from_branch,
        false,
    )?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn ensure_sim_runtime_dylib(
    store_root: &Path,
    udid: &str,
    bundle_id: &str,
    explicit: Option<PathBuf>,
) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    let runtime_dir = store_root.join("runtime");
    fs::create_dir_all(&runtime_dir)
        .with_context(|| format!("creating runtime cache dir {}", runtime_dir.display()))?;
    write_runtime_cache_marker(&runtime_dir, udid, bundle_id)?;
    let cached_dylib = runtime_dir.join("libXCLoomBranchRuntime.dylib");
    let hash_file = runtime_dir.join("runtime_source.sha256");
    let expected_hash = sha256_hex(XCLOOM_BRANCH_RUNTIME_C.as_bytes());
    if cached_dylib.is_file()
        && let Ok(recorded) = fs::read_to_string(&hash_file)
        && recorded.trim() == expected_hash
        && validate_ios_sim_dylib_file("cached-runtime-dylib", &cached_dylib).is_ok()
    {
        return Ok(cached_dylib);
    }
    let compiled = compile_ios_simulator_dylib(
        XCLOOM_BRANCH_RUNTIME_C,
        &cached_dylib,
        &["CoreFoundation", "Foundation"],
    )?;
    fs::write(&hash_file, format!("{expected_hash}\n"))
        .with_context(|| format!("writing {}", hash_file.display()))?;
    Ok(compiled.path)
}

#[cfg(target_os = "macos")]
fn is_switch_cancelled(
    sig_guard: Option<&TerminationSignalGuard>,
    cancel: Option<&Arc<AtomicBool>>,
) -> bool {
    sig_guard.is_some_and(|g| g.caught_signal().is_some())
        || cancel.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

#[cfg(target_os = "macos")]
pub(super) fn terminate_sim_app(udid: &str, bundle_id: &str) {
    let _term = xcloom_core::simctl_runner::SimctlCommand::terminate(udid, bundle_id).output();
}

#[cfg(target_os = "macos")]
pub(super) fn run_simctl_launch_cancellable(
    udid: &str,
    bundle_id: &str,
    simctl_env: &BTreeMap<String, String>,
    timeout: Duration,
    sig_guard: Option<&TerminationSignalGuard>,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<std::process::Output> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let mut runner = xcloom_core::simctl_runner::SimctlCommand::launch(udid, bundle_id);
    runner.envs(simctl_env);
    let mut cmd = runner.to_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning xcrun simctl launch {udid} {bundle_id}"))?;
    let child_pid = child.id() as libc::pid_t;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _n = p.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _n = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let wait_lock = Mutex::new(());
    let wait_cv = Condvar::new();

    let status = loop {
        if let Some(status) = child
            .try_wait()
            .context("polling xcrun simctl launch child")?
        {
            break status;
        }
        if is_switch_cancelled(sig_guard, cancel) {
            terminate_sim_app(udid, bundle_id);
            signal_process_group_and_pid(child_pid, libc::SIGTERM);
            let grace = Instant::now() + Duration::from_secs(2);
            while child.try_wait().ok().flatten().is_none() && Instant::now() < grace {
                let guard = wait_lock
                    .lock()
                    .map_err(|_| anyhow::anyhow!("launch wait mutex poisoned"))?;
                let (_guard, _) = wait_cv
                    .wait_timeout(guard, Duration::from_millis(25))
                    .map_err(|_| anyhow::anyhow!("launch wait condvar poisoned"))?;
            }
            if child.try_wait().ok().flatten().is_none() {
                signal_process_group_and_pid(child_pid, libc::SIGKILL);
            }
            let _ = (child.wait(), stdout_thread.join(), stderr_thread.join());
            bail!("xcloom branch switch-sim canceled while launching {bundle_id} on {udid}");
        }
        let now = Instant::now();
        if now >= deadline {
            terminate_sim_app(udid, bundle_id);
            signal_process_group_and_pid(child_pid, libc::SIGKILL);
            let _ = (child.wait(), stdout_thread.join(), stderr_thread.join());
            bail!(
                "timed out after {:.2}s waiting for xcrun simctl launch {udid} {bundle_id}",
                timeout.as_secs_f64()
            );
        }
        let step = Duration::from_millis(15).min(deadline.saturating_duration_since(now));
        let guard = wait_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("launch wait mutex poisoned"))?;
        let (_guard, _) = wait_cv
            .wait_timeout(guard, step)
            .map_err(|_| anyhow::anyhow!("launch wait condvar poisoned"))?;
    };

    Ok(std::process::Output {
        status,
        stdout: stdout_thread.join().unwrap_or_default(),
        stderr: stderr_thread.join().unwrap_or_default(),
    })
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(super) fn wait_for_branch_init_and_ready(
    udid: &str,
    bundle_id: &str,
    log_path: &Path,
    expected_branch: &str,
    expected_pid: u32,
    timeout: Duration,
    sig_guard: Option<&TerminationSignalGuard>,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(Value, Value)> {
    let deadline = Instant::now() + timeout;
    let wait_lock = Mutex::new(());
    let wait_cv = Condvar::new();

    loop {
        if let Ok(raw) = fs::read_to_string(log_path) {
            let mut init_ev: Option<Value> = None;
            let mut ready_ev: Option<Value> = None;
            for line in raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(val) = serde_json::from_str::<Value>(line)
                    && val["branch_id"].as_str() == Some(expected_branch)
                    && val["pid"].as_u64() == Some(u64::from(expected_pid))
                {
                    match val["event"].as_str() {
                        Some("branch_runtime_init") => init_ev = Some(val),
                        Some("branch_ready") => ready_ev = Some(val),
                        _ => {}
                    }
                }
            }

            if let Some(ref init) = init_ev {
                let status = init["dlopen_status"].as_str().unwrap_or("");
                if status == "error" || status == "branch_mismatch" {
                    terminate_sim_app(udid, bundle_id);
                    bail!(
                        "branch runtime failed ({status}) inside simulator process pid={expected_pid}: {}",
                        init["dlopen_error"].as_str().unwrap_or("unknown branch runtime error")
                    );
                }
                if let Some(ready) = ready_ev {
                    return Ok((init.clone(), ready));
                }
            }
        }

        if is_switch_cancelled(sig_guard, cancel) {
            terminate_sim_app(udid, bundle_id);
            bail!(
                "xcloom branch switch-sim canceled while awaiting branch_ready (branch='{expected_branch}', pid={expected_pid})"
            );
        }

        let now = Instant::now();
        if now >= deadline {
            terminate_sim_app(udid, bundle_id);
            let tail = fs::read_to_string(log_path).unwrap_or_default();
            bail!(
                "timed out after {:.2}s waiting for live branch_runtime_init + post-main branch_ready JSONL evidence at {} (branch='{}', pid={}); log_contents={:?}",
                timeout.as_secs_f64(),
                log_path.display(),
                expected_branch,
                expected_pid,
                tail.trim()
            );
        }
        let step = Duration::from_millis(15).min(deadline.saturating_duration_since(now));
        let guard = wait_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("evidence wait mutex poisoned"))?;
        let (_guard, _) = wait_cv
            .wait_timeout(guard, step)
            .map_err(|_| anyhow::anyhow!("evidence wait condvar poisoned"))?;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_compound_rollback_error(
    switch_err: anyhow::Error,
    rollback_err: anyhow::Error,
    udid: &str,
    bundle_id: &str,
    target_branch: &str,
    from_branch: Option<&str>,
    store_root: &Path,
    seed_dir: &Path,
    branches_root: &Path,
) -> anyhow::Error {
    let (preserved_label, preserved_path, recovery_branch) = match from_branch {
        Some(prev) => (
            format!("branch '{prev}' snapshot"),
            branches_root.join(prev.replace('/', "~")),
            prev.to_string(),
        ),
        None => (
            "initial seed snapshot".to_string(),
            seed_dir.to_path_buf(),
            target_branch.to_string(),
        ),
    };
    let recovery_cmd = format!(
        "xcloom branches switch-sim --udid {udid} --bundle-id {bundle_id} --branch {recovery_branch} --store {} (or force-recover without strict preference readback via: xcloom branches switch-sim --udid {udid} --bundle-id {bundle_id} --store {} --recover)",
        store_root.display(),
        store_root.display()
    );
    anyhow::anyhow!(
        "switch to branch '{target_branch}' failed AND automatic rollback failed!\n\
         - original switch error: {switch_err:#}\n\
         - rollback error: {rollback_err:#}\n\
         - container state: may currently contain partial/uncommitted state for branch '{target_branch}' (active_branch.json remains in 'switching' state)\n\
         - preserved source snapshot ({preserved_label}): {}\n\
         - recovery command: {recovery_cmd}",
        preserved_path.display()
    )
}

#[cfg(target_os = "macos")]
pub(super) struct RealSimSwitchOps {
    pub(super) sig_guard: Option<TerminationSignalGuard>,
}

#[cfg(target_os = "macos")]
impl SimSwitchOps for RealSimSwitchOps {
    fn validate_input_dylibs(
        &self,
        runtime_dylib: Option<&Path>,
        patch_dylib: Option<&Path>,
        expected_branch: &str,
    ) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<String>)> {
        let validated_runtime = match runtime_dylib {
            Some(p) => Some(validate_ios_sim_dylib_file("runtime-dylib", p)?.0),
            None => None,
        };
        let (validated_patch, patch_identity_source) = match patch_dylib {
            Some(p) => {
                let (canon, _) = validate_ios_sim_dylib_file("patch-dylib", p)?;
                let id_src = verify_patch_dylib_branch_identity(&canon, expected_branch)?;
                (Some(canon), Some(id_src))
            }
            None => (None, None),
        };
        Ok((validated_runtime, validated_patch, patch_identity_source))
    }

    fn validate_booted_and_container(&self, udid: &str, bundle_id: &str) -> Result<PathBuf> {
        let devices = xcloom_sim::list_sim_devices(false)?;
        let Some(dev) = devices.iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) else {
            bail!("simulator '{udid}' not found among available CoreSimulator devices");
        };
        if !dev.state.eq_ignore_ascii_case("Booted") {
            bail!(
                "simulator '{}' ({}) is '{}' (expected Booted); boot it via xcloom sim boot {} (or xcrun simctl boot {}) first",
                dev.name, dev.udid, dev.state, dev.udid, dev.udid
            );
        }
        resolve_sim_app_data_container(udid, bundle_id).map_err(|err| {
            anyhow::anyhow!(
                "bundle '{bundle_id}' is not installed on booted simulator '{udid}': {err:#}"
            )
        })
    }

    fn read_app_groups(&self, udid: &str, bundle_id: &str) -> AppGroupsInspection {
        read_sim_app_group_entitlements(udid, bundle_id)
    }

    fn terminate_app(&self, udid: &str, bundle_id: &str) {
        terminate_sim_app(udid, bundle_id);
    }

    fn export_all_user_defaults(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        extra_domains: &[String],
    ) -> Result<Vec<String>> {
        export_all_sim_user_defaults(
            udid,
            bundle_id,
            container_path,
            snapshot_prefs_dir,
            extra_domains,
        )
    }

    fn sync_all_user_defaults_from_snapshot(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<Vec<String>> {
        sync_all_sim_user_defaults_from_snapshot(
            udid,
            bundle_id,
            container_path,
            snapshot_prefs_dir,
            existing_domains,
        )
    }

    fn sync_all_user_defaults_from_snapshot_lenient(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<(Vec<String>, Vec<String>)> {
        sync_all_sim_user_defaults_from_snapshot_lenient(
            udid,
            bundle_id,
            container_path,
            snapshot_prefs_dir,
            existing_domains,
        )
    }

    fn ensure_runtime_dylib(
        &self,
        store_root: &Path,
        udid: &str,
        bundle_id: &str,
        explicit: Option<PathBuf>,
    ) -> Result<PathBuf> {
        ensure_sim_runtime_dylib(store_root, udid, bundle_id, explicit)
    }

    fn launch_and_wait_ready(
        &self,
        udid: &str,
        bundle_id: &str,
        branch: &str,
        _container_path: &Path,
        staged_runtime: &Path,
        staged_patch: Option<&Path>,
        backend_url: Option<&str>,
        api_rewrite_hosts: &[String],
        evidence_log: &Path,
        timeout: Duration,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<SimLaunchOutcome> {
        let mut extra_env = BTreeMap::new();
        extra_env.insert("XCLOOM_BRANCH_ID".to_string(), branch.to_string());
        extra_env.insert(
            "XCLOOM_BRANCH_LOG".to_string(),
            evidence_log.to_string_lossy().into_owned(),
        );
        if let Some(patch_path) = staged_patch {
            extra_env.insert(
                "XCLOOM_BRANCH_BUNDLE_DYLIB".to_string(),
                patch_path.to_string_lossy().into_owned(),
            );
        }
        if let Some(url) = backend_url {
            extra_env.insert("XCLOOM_BRANCH_BACKEND_URL".to_string(), url.to_string());
        }
        if !api_rewrite_hosts.is_empty() {
            extra_env.insert(
                "XCLOOM_API_REWRITE_HOSTS".to_string(),
                api_rewrite_hosts.join(","),
            );
        }

        let launch_spec = SimInstrumentedLaunchSpec {
            dylib_paths: vec![staged_runtime.to_path_buf()],
            extra_env,
            ..Default::default()
        };
        let simctl_env = build_simctl_launch_env(&launch_spec)?;

        let launch_out = run_simctl_launch_cancellable(
            udid,
            bundle_id,
            &simctl_env,
            timeout,
            self.sig_guard.as_ref(),
            cancel,
        )?;
        let launch_stdout = String::from_utf8_lossy(&launch_out.stdout);
        let launch_stderr = String::from_utf8_lossy(&launch_out.stderr);
        if !launch_out.status.success() {
            bail!(
                "xcrun simctl launch {udid} {bundle_id} failed ({}): stdout={} stderr={}",
                launch_out.status,
                launch_stdout.trim(),
                launch_stderr.trim()
            );
        }
        if let Some(dyld_err) = detect_dyld_load_error(&launch_stdout, &launch_stderr) {
            bail!("dyld failed loading branch runtime into {bundle_id} on {udid}: {dyld_err}");
        }

        let launched_pid = parse_simctl_launch_pid(&launch_stdout, bundle_id)?;
        let (runtime_evidence, ready_evidence) = wait_for_branch_init_and_ready(
            udid,
            bundle_id,
            evidence_log,
            branch,
            launched_pid,
            timeout,
            self.sig_guard.as_ref(),
            cancel,
        )?;
        Ok(SimLaunchOutcome {
            pid: launched_pid,
            runtime_evidence,
            ready_evidence,
        })
    }
}

pub(super) fn execute_switch_sim_with_ops(
    req: &SwitchSimRequest,
    cancel: Option<&Arc<AtomicBool>>,
    ops: &dyn SimSwitchOps,
) -> Result<Value> {
    let t0 = Instant::now();

    // 1. Fail-closed pure input validation before touching CoreSimulator or disk.
    let udid = validate_explicit_sim_udid(&req.udid)?;
    let bundle_id = validate_sim_bundle_id(&req.bundle_id)?;
    if req.timeout_secs == 0 {
        bail!("--timeout-secs must be greater than zero");
    }

    if req.recover {
        if !req.branch.trim().is_empty() {
            BranchSandboxManager::validate_branch_id(&req.branch)?;
        }
        let _process_lock = BranchSimProcessLock::try_acquire(&ops.lock_dir(), udid, bundle_id)?;
        let container_path = ops.validate_booted_and_container(udid, bundle_id)?;
        let store_root = match req.store.as_deref() {
            Some(p) => p.to_path_buf(),
            None => xcloom_core::cache_root::home_state_dir()
                .join("branch-sim-stores")
                .join(udid)
                .join(bundle_id),
        };
        let existing = validate_store_root_marker(&store_root).with_context(|| {
            format!(
                "refusing --recover on {}: missing or invalid {}",
                store_root.display(),
                STORE_MARKER_FILENAME
            )
        })?;
        if !existing.udid.eq_ignore_ascii_case(udid) || existing.bundle_id != bundle_id {
            bail!(
                "store {} belongs to simulator '{}' / bundle '{}' (refusing --recover for '{}' / '{}')",
                store_root.display(), existing.udid, existing.bundle_id, udid, bundle_id
            );
        }
        let seed_dir = store_root.join("seed");
        let branches_root = store_root.join("branches");
        let active_state_file = store_root.join("active_branch.json");

        return match read_branch_store_state(&active_state_file) {
            Some(BranchStoreState::Switching {
                from_branch, to_branch, udid: state_udid, bundle_id: state_bundle, ..
            }) => {
                if let Some(ref su) = state_udid
                    && !su.eq_ignore_ascii_case(udid) {
                        bail!("active_branch.json in {} belongs to simulator '{}' (refusing --recover for '{}')", store_root.display(), su, udid);
                    }
                if let Some(ref sb) = state_bundle
                    && sb != bundle_id {
                        bail!("active_branch.json in {} belongs to bundle '{}' (refusing --recover for '{}')", store_root.display(), sb, bundle_id);
                    }
                if let Some(ref prev) = from_branch {
                    let prev_dir = branches_root.join(BranchSandboxManager::encode_branch_dir_slug(prev)?);
                    validate_snapshot_marker(&prev_dir, "branch", Some(prev), udid, bundle_id).with_context(|| {
                        format!("refusing --recover from branch snapshot {} with missing/mismatched {}", prev_dir.display(), SNAPSHOT_MARKER_FILENAME)
                    })?;
                } else if seed_dir.is_dir() {
                    validate_snapshot_marker(&seed_dir, "seed", None, udid, bundle_id).with_context(|| {
                        format!("refusing --recover from seed snapshot {} with missing/mismatched {}", seed_dir.display(), SNAPSHOT_MARKER_FILENAME)
                    })?;
                }
                ops.terminate_app(udid, bundle_id);
                let warnings = restore_container_rollback_inner(
                    ops, udid, bundle_id, &container_path, &seed_dir, &branches_root, &active_state_file, from_branch.as_deref(), true,
                )?;
                Ok(json!({
                    "ok": true, "switch_mode": "recover", "recovered": true,
                    "udid": udid, "bundle_id": bundle_id, "branch_id": from_branch,
                    "aborted_target_branch_id": to_branch, "store": store_root,
                    "container_path": container_path, "pid": 0, "warnings": warnings,
                }))
            }
            Some(BranchStoreState::Active { branch_id, .. }) => bail!(
                "store {} is not in switching state; no recovery needed (current state: active, branch '{}')",
                store_root.display(), branch_id
            ),
            None => bail!(
                "store {} is not in switching state; no recovery needed (no active_branch.json switching state found)",
                store_root.display()
            ),
        };
    }

    if req.branch.trim().is_empty() {
        bail!("invalid branch_id '': --branch is required unless --recover is passed");
    }
    BranchSandboxManager::validate_branch_id(&req.branch)?;
    let backend_url = req
        .backend_url
        .as_deref()
        .map(validate_backend_url)
        .transpose()?;
    let api_rewrite_hosts = xcloom_branches::normalize_api_rewrite_hosts(&req.api_rewrite_hosts)?;
    if !api_rewrite_hosts.is_empty() && backend_url.is_none() {
        bail!("--api-rewrite-hosts requires --backend-url");
    }
    let (validated_runtime, validated_patch, patch_identity_source) = ops.validate_input_dylibs(
        req.runtime_dylib.as_deref(),
        req.patch_dylib.as_deref(),
        &req.branch,
    )?;
    let _process_lock = BranchSimProcessLock::try_acquire(&ops.lock_dir(), udid, bundle_id)?;
    let container_path = ops.validate_booted_and_container(udid, bundle_id)?;
    let app_groups_inspection = ops.read_app_groups(udid, bundle_id);

    let store_root = match req.store.as_deref() {
        Some(p) => p.to_path_buf(),
        None => xcloom_core::cache_root::home_state_dir()
            .join("branch-sim-stores")
            .join(udid)
            .join(bundle_id),
    };
    fs::create_dir_all(&store_root)
        .with_context(|| format!("creating sandbox store {}", store_root.display()))?;
    write_store_root_marker(&store_root, udid, bundle_id)?;
    let seed_dir = store_root.join("seed");
    let branches_root = store_root.join("branches");
    let active_state_file = store_root.join("active_branch.json");

    ops.terminate_app(udid, bundle_id);
    let mut recovered_from_interrupted_switch = false;
    let previous_branch_id = match read_branch_store_state(&active_state_file) {
        Some(BranchStoreState::Switching { from_branch, .. }) => {
            restore_container_rollback(
                ops, udid, bundle_id, &container_path, &seed_dir, &branches_root, &active_state_file, from_branch.as_deref(),
            ).with_context(|| {
                format!(
                    "failed recovering store {} from interrupted 'switching' state; run `xcloom branches switch-sim --udid {udid} --bundle-id {bundle_id} --store {} --recover` to force-recover and report readback mismatches as warnings",
                    store_root.display(), store_root.display()
                )
            })?;
            recovered_from_interrupted_switch = true;
            from_branch
        }
        Some(BranchStoreState::Active { branch_id, .. }) => Some(branch_id),
        None => None,
    };
    let t1 = Instant::now();

    let known_domains_before_save =
        collect_known_store_pref_domains(bundle_id, &container_path, &seed_dir, &branches_root);
    let mut skipped_symlink_set = BTreeSet::new();
    if !seed_dir.is_dir() {
        skipped_symlink_set.extend(snapshot_container_atomic(&container_path, &seed_dir)?);
        let _ = ops.export_all_user_defaults(
            udid,
            bundle_id,
            &container_path,
            &seed_dir.join("Library/Preferences"),
            &known_domains_before_save,
        )?;
        write_snapshot_marker(&seed_dir, "seed", None, udid, bundle_id)?;
    } else if !seed_dir.join(SNAPSHOT_MARKER_FILENAME).exists() {
        let legacy_seed_ok = fs::read_dir(&seed_dir).ok().is_some_and(|entries| {
            entries.filter_map(Result::ok).all(|e| {
                matches!(
                    e.file_name().to_str(),
                    Some("Documents" | "Library" | "tmp")
                )
            })
        });
        if legacy_seed_ok {
            write_snapshot_marker(&seed_dir, "seed", None, udid, bundle_id)?;
        }
    }
    if req.preserve_state
        && !recovered_from_interrupted_switch
        && let Some(ref prev_id) = previous_branch_id
    {
        let prev_dir = branches_root.join(BranchSandboxManager::encode_branch_dir_slug(prev_id)?);
        skipped_symlink_set.extend(snapshot_container_atomic(&container_path, &prev_dir)?);
        let _ = ops.export_all_user_defaults(
            udid,
            bundle_id,
            &container_path,
            &prev_dir.join("Library/Preferences"),
            &known_domains_before_save,
        )?;
        write_snapshot_marker(&prev_dir, "branch", Some(prev_id), udid, bundle_id)?;
    }
    let mut warnings: Vec<String> = skipped_symlink_set
        .into_iter()
        .map(|rel| format!("skipped symlink '{rel}' while snapshotting simulator container (symlinks are not materialized into branch snapshots)"))
        .collect();
    let shared_not_isolated = match &app_groups_inspection {
        AppGroupsInspection::Known(groups) => {
            if !groups.is_empty() {
                warnings.push(format!(
                    "app declares shared App Group(s) {} which live outside the per-app Data container and are NOT isolated between branches (reported in shared_not_isolated.app_groups)",
                    groups.join(", ")
                ));
            }
            json!({ "app_groups_status": "known", "app_groups": groups })
        }
        AppGroupsInspection::Unknown { reason } => {
            warnings.push(format!("could not determine app App Group entitlements (shared_not_isolated.app_groups_status='unknown'): {reason}"));
            json!({ "app_groups_status": "unknown", "app_groups": Value::Null, "app_groups_reason": reason })
        }
    };

    write_branch_store_state(
        &active_state_file,
        &BranchStoreState::Switching {
            from_branch: previous_branch_id.clone(),
            to_branch: req.branch.clone(),
            started_at_ms: now_unix_ms(),
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )?;
    let t2 = Instant::now();

    let rollback_or_compound = |switch_err: anyhow::Error| -> anyhow::Error {
        ops.terminate_app(udid, bundle_id);
        match restore_container_rollback(
            ops,
            udid,
            bundle_id,
            &container_path,
            &seed_dir,
            &branches_root,
            &active_state_file,
            previous_branch_id.as_deref(),
        ) {
            Ok(()) => anyhow::anyhow!(
                "{switch_err:#} (rolled back to {}; app stopped (pid: 0))",
                previous_branch_id.as_deref().unwrap_or("seed baseline")
            ),
            Err(rb_err) => format_compound_rollback_error(
                switch_err,
                rb_err,
                udid,
                bundle_id,
                &req.branch,
                previous_branch_id.as_deref(),
                &store_root,
                &seed_dir,
                &branches_root,
            ),
        }
    };

    let hydrate_step = (|| -> Result<(ContainerReplaceCounts, PathBuf, PathBuf, Option<PathBuf>, PathBuf)> {
        let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)?;
        let prov = mgr.ensure_branch(&req.branch)?;
        write_snapshot_marker(&prov.path, "branch", Some(&req.branch), udid, bundle_id)?;
        let existing_domains =
            collect_known_store_pref_domains(bundle_id, &container_path, &seed_dir, &branches_root);
        let counts = replace_container_from_snapshot(&prov.path, &container_path)?;
        let _ = ops.sync_all_user_defaults_from_snapshot(
            udid, bundle_id, &container_path, &prov.path.join("Library/Preferences"), &existing_domains,
        )?;
        let runtime_dylib_src =
            ops.ensure_runtime_dylib(&store_root, udid, bundle_id, validated_runtime)?;
        let stage_dir = container_path.join("tmp").join(BRANCH_STAGE_TMP_SUBDIR);
        if stage_dir.exists() {
            clear_directory_children(&stage_dir)?;
        } else {
            fs::create_dir_all(&stage_dir).with_context(|| format!("creating simulator stage dir {}", stage_dir.display()))?;
        }
        let staged_runtime = stage_dir.join("libXCLoomBranchRuntime.dylib");
        stage_file_cow(&runtime_dylib_src, &staged_runtime)?;
        let branch_slug = BranchSandboxManager::encode_branch_dir_slug(&req.branch)?;
        let staged_patch = if let Some(ref patch_src) = validated_patch {
            let patch_name = patch_src.file_name().and_then(|s| s.to_str()).unwrap_or("branch_patch.dylib");
            let dst = stage_dir.join(format!("{branch_slug}-{patch_name}"));
            stage_file_cow(patch_src, &dst)?;
            Some(dst)
        } else {
            None
        };
        let evidence_log = stage_dir.join(format!("switch-{branch_slug}-{}-{}.jsonl", std::process::id(), next_local_nonce()));
        if evidence_log.exists() {
            fs::remove_file(&evidence_log).with_context(|| format!("removing stale log {}", evidence_log.display()))?;
        }
        Ok((counts, runtime_dylib_src, staged_runtime, staged_patch, evidence_log))
    })();

    let (hydration, runtime_dylib_src, staged_runtime, staged_patch, evidence_log) =
        match hydrate_step {
            Ok(v) => v,
            Err(err) => return Err(rollback_or_compound(err)),
        };
    let t3 = Instant::now();

    let timeout = Duration::from_secs(req.timeout_secs);
    let outcome = match ops.launch_and_wait_ready(
        udid,
        bundle_id,
        &req.branch,
        &container_path,
        &staged_runtime,
        staged_patch.as_deref(),
        backend_url,
        &api_rewrite_hosts,
        &evidence_log,
        timeout,
        cancel,
    ) {
        Ok(v) => v,
        Err(err) => return Err(rollback_or_compound(err)),
    };
    let (launched_pid, runtime_evidence, ready_evidence) = (
        outcome.pid,
        outcome.runtime_evidence,
        outcome.ready_evidence,
    );
    let t4 = Instant::now();

    let verify_step = (|| -> Result<()> {
        if validated_patch.is_some() {
            if runtime_evidence["dlopen_status"].as_str() != Some("ok") {
                bail!(
                    "expected dlopen_status='ok' for patch dylib inside pid={launched_pid}, got: {} ({})",
                    runtime_evidence["dlopen_status"],
                    runtime_evidence["dlopen_error"]
                );
            }
            let applied = runtime_evidence["applied_swift"].as_u64().unwrap_or(0)
                + runtime_evidence["applied_objc"].as_u64().unwrap_or(0);
            if applied == 0 {
                bail!(
                    "patch dylib loaded in pid={launched_pid} but rebound 0 Swift and 0 Objective-C symbols, so none of the branch code runs"
                );
            }
        }
        if let Some(patch_bid) = runtime_evidence["patch_branch_id"].as_str()
            && patch_bid != req.branch
        {
            bail!(
                "live patch_branch_id '{patch_bid}' does not match requested branch '{}'",
                req.branch
            );
        }
        write_branch_store_state(
            &active_state_file,
            &BranchStoreState::Active {
                branch_id: req.branch.clone(),
                pid: launched_pid,
                updated_at_ms: now_unix_ms(),
                udid: Some(udid.to_string()),
                bundle_id: Some(bundle_id.to_string()),
            },
        )
    })();
    if let Err(err) = verify_step {
        return Err(rollback_or_compound(err));
    }
    let t5 = Instant::now();
    let (m1, m2, m3, m4, m5) = (
        t1.duration_since(t0).as_millis(),
        t2.duration_since(t0).as_millis(),
        t3.duration_since(t0).as_millis(),
        t4.duration_since(t0).as_millis(),
        t5.duration_since(t0).as_millis(),
    );

    Ok(json!({
        "ok": true, "switch_mode": "simulator_cold_relaunch",
        // Without --patch-dylib only the data container (and backend URL) changes: the code
        // running is the installed baseline binary.
        "code_source": if validated_patch.is_some() { "patch_dylib" } else { "baseline" },
        "timing_model": "cold_relaunch_to_first_active_runloop",
        "readiness_event": ready_evidence["ready_source"],
        "udid": udid, "bundle_id": bundle_id, "branch_id": req.branch,
        "previous_branch_id": previous_branch_id,
        "recovered_from_interrupted_switch": recovered_from_interrupted_switch,
        "store": store_root, "container_path": container_path, "pid": launched_pid,
        "prepare_sim_ms": m1, "save_outgoing_ms": m2.saturating_sub(m1),
        "hydrate_incoming_ms": m3.saturating_sub(m2),
        "launch_to_first_runloop_ms": m4.saturating_sub(m3),
        "verify_ms": m5.saturating_sub(m4), "total_switch_ms": m5,
        "clonefile_files": hydration.clonefile_count,
        "files_hydrated": hydration.files_hydrated,
        "copy_fallback_files": hydration.copy_fallback_count,
        "preserve_state": req.preserve_state,
        "runtime_dylib": runtime_dylib_src, "patch_dylib": validated_patch,
        "patch_identity_verified_via": patch_identity_source,
        "backend_url": backend_url,
        "api_rewrite_hosts": api_rewrite_hosts,
        "evidence_log": evidence_log,
        "runtime_evidence": runtime_evidence, "ready_evidence": ready_evidence,
        "shared_not_isolated": shared_not_isolated, "warnings": warnings,
    }))
}

pub fn execute_switch_sim(req: &SwitchSimRequest) -> Result<Value> {
    execute_switch_sim_cancellable(req, None)
}

pub fn execute_switch_sim_cancellable(
    req: &SwitchSimRequest,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<Value> {
    #[cfg(target_os = "macos")]
    {
        let ops = RealSimSwitchOps {
            sig_guard: cancel.is_none().then(TerminationSignalGuard::install),
        };
        execute_switch_sim_with_ops(req, cancel, &ops)
    }

    #[cfg(not(target_os = "macos"))]
    {
        // Still run pure input validation on non-macOS before returning the platform error.
        if !req.recover || !req.branch.trim().is_empty() {
            BranchSandboxManager::validate_branch_id(&req.branch)?;
        }
        if req.timeout_secs == 0 {
            bail!("--timeout-secs must be greater than zero");
        }
        let _udid = validate_explicit_sim_udid(&req.udid)?;
        let _bundle_id = validate_sim_bundle_id(&req.bundle_id)?;
        if !req.recover {
            if let Some(raw) = req.backend_url.as_deref() {
                let _url = validate_backend_url(raw)?;
            }
            if let Some(p) = req.runtime_dylib.as_deref() {
                let _rt = validate_ios_sim_dylib_file("runtime-dylib", p)?;
            }
            if let Some(p) = req.patch_dylib.as_deref() {
                let (canon, _) = validate_ios_sim_dylib_file("patch-dylib", p)?;
                let _id = verify_patch_dylib_branch_identity(&canon, &req.branch)?;
            }
        }
        let _unused = (cancel, execute_switch_sim_with_ops);
        bail!("xcloom branch switch-sim requires macOS with CoreSimulator and xcrun simctl");
    }
}
