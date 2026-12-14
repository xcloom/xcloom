//! Branch runtime dylib compilation (`ios-simulator`, `ios`, `ios-bundle`, `macos`),
//! dylib path/Mach-O validation, and host-side patch branch-identity verification.

#[cfg(target_os = "macos")]
use super::sim_store::write_runtime_cache_marker;
#[cfg(target_os = "macos")]
use super::NM_BIN;
use super::PATCH_BRANCH_ID_TAG_PREFIX;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_branches::{
    compile_branch_runtime_dylib, sha256_hex, BranchSandboxManager, XCLOOM_BRANCH_RUNTIME_C,
};
use xcloom_sim::{compile_ios_simulator_dylib, verify_ios_simulator_dylib_file, MachOBuildVersion};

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
