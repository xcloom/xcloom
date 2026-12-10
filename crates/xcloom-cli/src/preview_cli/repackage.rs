//! Branch-upgrade repackaging for `xcloom preview`: branch ID checks, the cached iOS runtime
//! dylib, re-signing a `.dev` IPA for a registered device, and the `409 needs_full_ota` handler.

use super::{
    build_single_claim_urls, create_private_dir_0700, generate_capability_token_hex, hub,
    preview_url_schemes, restrict_private_file_0600, NeedsFullOtaRequest, PreviewClaimSlot,
    PreviewHubState, PreviewResignContext, DEFAULT_CAMERA_USAGE_DESC, DEFAULT_MIC_USAGE_DESC,
    PREVIEW_CLAIM_TTL,
};

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use xcloom_branches::XCLOOM_BRANCH_RUNTIME_C;
use xcloom_core::edge_tunnel::constant_time_eq_bytes;
use xcloom_pack::ota::prebuilt_runtime::{
    discover_prebuilt_ios_runtime_dir, load_verified_prebuilt_ios_runtime,
    prebuilt_runtime_only_enabled, VerifiedPrebuiltIosRuntime, VerifiedRuntimeDylib,
    CODE_PREBUILT_RUNTIME_INVALID, DEV_OVERLAY_DYLIB_NAME, HOT_KERNEL_DYLIB_NAME,
    PREBUILT_RUNTIME_DIR_ENV, PREBUILT_RUNTIME_MANIFEST_FILENAME, RUNTIME_MIN_IOS_VERSION,
};
use xcloom_pack::ota::{
    check_device_installability, prepare_side_by_side_app, signing_leaf_certificate, OtaArtifact,
    RuntimeDylibInjection, SideBySideOptions,
};
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_sim::device_agent_sources::{
    cached_ios_runtime_toolchain_versions, ios_runtime_sources_sha256,
    validate_repro_staticlib_path, IosRuntimeToolchainVersions, MAX_REPRO_STATICLIB_BYTES,
    XCLOOM_CRASH_RECORDER_C,
};

#[derive(Debug)]
pub(super) enum RepackageError {
    UnregisteredTarget(String),
    InvalidBranchId(String),
    /// The entitlement gate refused the rebuilt app (the block message).
    EntitlementGate(String),
    NotInstallable(String),
    Internal(anyhow::Error),
}

impl std::fmt::Display for RepackageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredTarget(id) => {
                write!(f, "target '{id}' is not in the preview re-sign allowlist")
            }
            Self::InvalidBranchId(b) => write!(f, "invalid branch_id '{b}'"),
            Self::EntitlementGate(msg) => write!(f, "{msg}"),
            Self::NotInstallable(msg) => {
                write!(
                    f,
                    "repackaged .dev bundle failed device-installability check: {msg}"
                )
            }
            Self::Internal(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for RepackageError {}

impl RepackageError {
    /// The status and JSON body `POST /v1/preview/needs-full-ota` answers with. Only the
    /// entitlement gate's message goes out (`code: reason` and the impact table, which name
    /// bundles, keys and profiles, never host paths); the other errors send their code alone.
    pub(super) fn http_response(&self) -> (StatusCode, Value) {
        let code = |error: &str| json!({"ok": false, "error": error});
        match self {
            Self::UnregisteredTarget(_) => {
                (StatusCode::FORBIDDEN, code("unregistered_preview_target"))
            }
            Self::InvalidBranchId(_) => (StatusCode::BAD_REQUEST, code("invalid_branch_id")),
            Self::EntitlementGate(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({
                    "ok": false,
                    "error": "repackaged_bundle_entitlement_gate",
                    "detail": msg,
                }),
            ),
            Self::NotInstallable(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                code("repackaged_bundle_not_installable"),
            ),
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                code("preview_repackage_failed"),
            ),
        }
    }
}

fn validate_branch_id(
    branch_id: Option<&str>,
) -> std::result::Result<Option<String>, RepackageError> {
    let Some(raw) = branch_id else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if xcloom_branches::BranchSandboxManager::validate_branch_id(trimmed).is_err() {
        return Err(RepackageError::InvalidBranchId(trimmed.to_string()));
    }
    Ok(Some(trimmed.to_string()))
}

/// Pure inputs determining the content-addressed cache key for `libXCLoomHotKernel.dylib`.
#[derive(Debug, Clone, Copy)]
pub(super) struct HotKernelCacheKeyInputs<'a> {
    pub(super) hot_kernel_swift: &'a str,
    pub(super) bootstrap_c: &'a str,
    pub(super) crash_recorder_c: &'a str,
    pub(super) branch_runtime_c: &'a str,
    pub(super) toolchain: &'a IosRuntimeToolchainVersions,
    pub(super) repro_staticlib_sha256: Option<&'a str>,
}

fn update_len_prefixed(hasher: &mut Sha256, tag: &[u8], data: &[u8]) {
    hasher.update(tag);
    hasher.update((data.len() as u64).to_le_bytes());
    hasher.update(data);
    hasher.update(b"\0");
}

/// Stream-hash a regular, non-symlink file into lowercase hex SHA-256 without loading the whole
/// archive into memory or following a leaf symlink.
pub(super) fn sha256_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting staticlib {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked staticlib {}", path.display());
    }
    if !meta.is_file() {
        bail!("staticlib is not a regular file: {}", path.display());
    }
    if meta.len() > max_bytes {
        bail!(
            "staticlib {} exceeds maximum size ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts
        .open(path)
        .with_context(|| format!("opening staticlib {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("inspecting opened staticlib {}", path.display()))?;
    if !opened_meta.is_file() {
        bail!("opened staticlib is not a regular file: {}", path.display());
    }
    #[cfg(unix)]
    if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
        bail!("staticlib {} changed while opening", path.display());
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading staticlib {}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            bail!(
                "staticlib {} exceeded maximum size ({max_bytes} bytes) while reading",
                path.display()
            );
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Compute the deterministic SHA-256 cache key for `libXCLoomHotKernel.dylib` across all embedded
/// Swift/C sources (including `xcloom_crash_recorder.c`), compiler + Apple SDK versions, and the
/// content-addressed SHA-256 of any optional `XCLOOM_REPRO_IOS_STATICLIB` archive.
pub(super) fn compute_ios_hot_kernel_cache_key(inputs: &HotKernelCacheKeyInputs<'_>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-ios-hot-kernel-v2\0");
    update_len_prefixed(
        &mut hasher,
        b"hot_kernel_swift:",
        inputs.hot_kernel_swift.as_bytes(),
    );
    update_len_prefixed(&mut hasher, b"bootstrap_c:", inputs.bootstrap_c.as_bytes());
    update_len_prefixed(
        &mut hasher,
        b"crash_recorder_c:",
        inputs.crash_recorder_c.as_bytes(),
    );
    update_len_prefixed(
        &mut hasher,
        b"branch_runtime_c:",
        inputs.branch_runtime_c.as_bytes(),
    );
    update_len_prefixed(
        &mut hasher,
        b"swift_version:",
        inputs.toolchain.swift_version.as_bytes(),
    );
    update_len_prefixed(
        &mut hasher,
        b"clang_version:",
        inputs.toolchain.clang_version.as_bytes(),
    );
    update_len_prefixed(
        &mut hasher,
        b"sdk_version:",
        inputs.toolchain.sdk_version.as_bytes(),
    );
    update_len_prefixed(
        &mut hasher,
        b"sdk_build_version:",
        inputs.toolchain.sdk_build_version.as_bytes(),
    );
    if let Some(repro_sha) = inputs.repro_staticlib_sha256 {
        update_len_prefixed(
            &mut hasher,
            b"repro_staticlib_sha256:",
            repro_sha.as_bytes(),
        );
    }
    hex::encode(hasher.finalize())
}

fn cached_ios_hot_kernel_source_hash_checked() -> Result<String> {
    let repro_sha = match std::env::var("XCLOOM_REPRO_IOS_STATICLIB") {
        Ok(raw) => match validate_repro_staticlib_path(&raw)? {
            Some(p) => Some(sha256_regular_file_bounded(&p, MAX_REPRO_STATICLIB_BYTES)?),
            None => None,
        },
        Err(_) => None,
    };
    let toolchain = cached_ios_runtime_toolchain_versions()?;
    Ok(compute_ios_hot_kernel_cache_key(&HotKernelCacheKeyInputs {
        hot_kernel_swift: xcloom_sim::XCLOOM_HOT_KERNEL_SWIFT,
        bootstrap_c: xcloom_sim::XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C,
        crash_recorder_c: XCLOOM_CRASH_RECORDER_C,
        branch_runtime_c: XCLOOM_BRANCH_RUNTIME_C,
        toolchain: &toolchain,
        repro_staticlib_sha256: repro_sha.as_deref(),
    }))
}

pub(super) fn cached_ios_dev_overlay_source_hash(kernel_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-ios-dev-overlay-v2\0");
    update_len_prefixed(&mut hasher, b"kernel_hash:", kernel_hash.as_bytes());
    update_len_prefixed(
        &mut hasher,
        b"dev_overlay_swift:",
        xcloom_sim::XCLOOM_DEV_OVERLAY_SWIFT.as_bytes(),
    );
    update_len_prefixed(
        &mut hasher,
        b"dev_overlay_bootstrap_c:",
        xcloom_sim::XCLOOM_DEV_OVERLAY_BOOTSTRAP_C.as_bytes(),
    );
    hex::encode(hasher.finalize())
}

/// Resolved runtime dylibs for `xcloom preview`: path references plus (when loaded from a
/// prebuilt bundle) already-verified in-memory bytes and the runtime's minimum iOS version.
#[derive(Debug, Clone, Default)]
pub(super) struct ResolvedPreviewRuntime {
    pub(super) injections: Vec<RuntimeDylibInjection>,
    pub(super) verified_dylibs: Vec<VerifiedRuntimeDylib>,
    pub(super) min_ios: Option<String>,
}

/// Resolve and SHA-256-verify prebuilt split iOS runtime dylibs WITHOUT invoking `xcrun` or
/// `swiftc`, enforcing that `manifest.source_sha256` matches the runtime sources embedded in this
/// `xcloom` binary (preventing silent stale-ABI dylib injection).
pub(super) fn resolve_ios_hot_runtime_dylibs_prebuilt_only_verified(
    explicit_dir: Option<&Path>,
    want_overlay: bool,
) -> Result<VerifiedPrebuiltIosRuntime> {
    let dir = discover_prebuilt_ios_runtime_dir(explicit_dir)?.ok_or_else(|| {
        anyhow!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: no prebuilt iOS split runtime found (set \
             {PREBUILT_RUNTIME_DIR_ENV}=<dir> containing {PREBUILT_RUNTIME_MANIFEST_FILENAME} + \
             {HOT_KERNEL_DYLIB_NAME} + {DEV_OVERLAY_DYLIB_NAME}, bundle runtime/ios next to \
             xcloom, or pass `--no-runtime` for static OTA preview)"
        )
    })?;
    let expected_src_sha = ios_runtime_sources_sha256(XCLOOM_BRANCH_RUNTIME_C);
    load_verified_prebuilt_ios_runtime(&dir, want_overlay, Some(&expected_src_sha))
}

/// Convenience wrapper returning path-based [`RuntimeDylibInjection`] descriptors for the verified
/// prebuilt runtime pair.
#[cfg(test)]
pub(super) fn resolve_ios_hot_runtime_dylibs_prebuilt_only(
    explicit_dir: Option<&Path>,
    want_overlay: bool,
) -> Result<Vec<RuntimeDylibInjection>> {
    resolve_ios_hot_runtime_dylibs_prebuilt_only_verified(explicit_dir, want_overlay)
        .map(|v| v.injections)
}

/// Evaluate an auto-discovered bundled `runtime/ios/` directory on macOS:
/// - Always verifies manifest schema, byte sizes, SHA-256 digests, and `MH_DYLIB` headers first
///   so a corrupted or tampered bundled runtime directory ALWAYS fails closed.
/// - Returns `Ok(Some(verified))` when `manifest.source_sha256` matches `expected_src_sha`.
/// - Returns `Ok(None)` when the bundled runtime is intact but built from an older source tree,
///   allowing macOS source-tree development runs to fall through cleanly to compiling from source.
pub(super) fn resolve_bundled_runtime_on_macos(
    bundled_dir: &Path,
    want_overlay: bool,
    expected_src_sha: &str,
) -> Result<Option<VerifiedPrebuiltIosRuntime>> {
    let verified = load_verified_prebuilt_ios_runtime(bundled_dir, want_overlay, None)?;
    if verified.manifest.source_sha256 == expected_src_sha {
        Ok(Some(verified))
    } else {
        Ok(None)
    }
}

/// Guard against combining `XCLOOM_REPRO_IOS_STATICLIB` with prebuilt-only runtime resolution.
pub(super) fn check_repro_prebuilt_conflict(
    has_repro_staticlib: bool,
    force_prebuilt_only: bool,
) -> Result<()> {
    if has_repro_staticlib && force_prebuilt_only {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: XCLOOM_REPRO_IOS_STATICLIB cannot be combined with \
             prebuilt-only runtime mode ({PREBUILT_RUNTIME_DIR_ENV}, XCLOOM_PREBUILT_RUNTIME_ONLY, \
             or a non-macOS host); unset XCLOOM_REPRO_IOS_STATICLIB or compile from source on macOS"
        );
    }
    Ok(())
}

/// Removes temporary files on drop unless disarmed after atomic rename succeeds.
struct RemoveFilesOnDrop(Vec<PathBuf>);

impl RemoveFilesOnDrop {
    fn disarm(&mut self) {
        self.0.clear();
    }
}

impl Drop for RemoveFilesOnDrop {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

static RUNTIME_CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_valid_cached_ios_arm64_dylib(path: &Path) -> bool {
    path.is_file()
        && xcloom_core::macho::macho_file_build_versions(path).is_ok_and(|bvs| {
            bvs.iter()
                .any(|bv| bv.platform_id == xcloom_core::macho::PLATFORM_IOS && bv.arch == "arm64")
        })
}

/// Whether `dylibs` embeds the dev overlay. Everything the overlay serves (the microphone and
/// camera usage descriptions, the approval sheet, Pair with Mac) follows this list, not the
/// `--no-overlay` flag: an explicit `--runtime-dylib` embeds the kernel alone.
pub(super) fn runtime_includes_overlay(dylibs: &[RuntimeDylibInjection]) -> bool {
    dylibs
        .iter()
        .any(|d| d.bundle_filename == xcloom_sim::XCLOOM_DEV_OVERLAY_DYLIB_NAME)
}

#[cfg(test)]
thread_local! {
    /// Stand-ins for the compiled kernel and overlay, which need the iOS SDK: a test that sets
    /// them gets them from [`resolve_preview_ios_runtime_dylibs`] on its own thread when no
    /// `--runtime-dylib` is given (the overlay only when it is wanted).
    pub(crate) static FIXTURE_RUNTIME_DYLIBS: std::cell::RefCell<Option<Vec<RuntimeDylibInjection>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn has_test_fixture_runtime_dylibs() -> bool {
    #[cfg(test)]
    {
        FIXTURE_RUNTIME_DYLIBS.with(|f| f.borrow().is_some())
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Resolve and content-hash cache the split iOS `.dev` runtime dylibs, returning both path
/// descriptors and (for prebuilt bundles) already-verified in-memory dylib bytes so bundle
/// assembly never reopens the prebuilt dylibs from disk.
pub(super) fn resolve_preview_ios_runtime_dylibs(
    explicit: Option<&Path>,
    want_overlay: bool,
) -> Result<ResolvedPreviewRuntime> {
    if let Some(p) = explicit {
        if !p.is_file() {
            bail!("--runtime-dylib does not exist: {}", p.display());
        }
        let canon =
            fs::canonicalize(p).with_context(|| format!("canonicalizing {}", p.display()))?;
        let min_ios = xcloom_core::macho::macho_file_build_versions(&canon)
            .ok()
            .and_then(|bvs| {
                bvs.into_iter()
                    .find(|bv| bv.platform_id == xcloom_core::macho::PLATFORM_IOS)
                    .map(|bv| bv.minos)
            });
        // A prebuilt kernel (`xcloom branch build-runtime --platform ios`) is embedded under the
        // name its install name and the overlay's load command expect, whatever the file is called.
        return Ok(ResolvedPreviewRuntime {
            injections: vec![RuntimeDylibInjection {
                source: canon,
                bundle_filename: xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME.to_string(),
            }],
            verified_dylibs: Vec::new(),
            min_ios,
        });
    }
    #[cfg(test)]
    if let Some(fixture) = FIXTURE_RUNTIME_DYLIBS.with(|f| f.borrow().clone()) {
        let injections: Vec<RuntimeDylibInjection> = fixture
            .into_iter()
            .filter(|d| {
                want_overlay || d.bundle_filename != xcloom_sim::XCLOOM_DEV_OVERLAY_DYLIB_NAME
            })
            .collect();
        return Ok(ResolvedPreviewRuntime {
            injections,
            verified_dylibs: Vec::new(),
            min_ios: None,
        });
    }
    let has_explicit_prebuilt_env = std::env::var(PREBUILT_RUNTIME_DIR_ENV)
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let has_repro_staticlib = std::env::var("XCLOOM_REPRO_IOS_STATICLIB")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let force_prebuilt_only =
        has_explicit_prebuilt_env || prebuilt_runtime_only_enabled() || !cfg!(target_os = "macos");
    check_repro_prebuilt_conflict(has_repro_staticlib, force_prebuilt_only)?;
    if force_prebuilt_only {
        let verified = resolve_ios_hot_runtime_dylibs_prebuilt_only_verified(None, want_overlay)?;
        return Ok(ResolvedPreviewRuntime {
            min_ios: Some(verified.manifest.min_ios),
            injections: verified.injections,
            verified_dylibs: verified.verified_dylibs,
        });
    }

    if !has_repro_staticlib && let Some(bundled_dir) = discover_prebuilt_ios_runtime_dir(None)? {
        let expected_src_sha = ios_runtime_sources_sha256(XCLOOM_BRANCH_RUNTIME_C);
        if let Some(verified) =
            resolve_bundled_runtime_on_macos(&bundled_dir, want_overlay, &expected_src_sha)?
        {
            return Ok(ResolvedPreviewRuntime {
                min_ios: Some(verified.manifest.min_ios),
                injections: verified.injections,
                verified_dylibs: verified.verified_dylibs,
            });
        }
    }

    let cache_dir = xcloom_core::cache_root::local_state_dir().join("preview-runtime-ios");
    fs::create_dir_all(&cache_dir).with_context(|| format!("creating {}", cache_dir.display()))?;
    let kernel_hash = cached_ios_hot_kernel_source_hash_checked()?;
    let kernel_path = cache_dir.join(format!("libXCLoomHotKernel-{}.dylib", &kernel_hash[..16]));
    let overlay_hash = cached_ios_dev_overlay_source_hash(&kernel_hash);
    let overlay_path = cache_dir.join(format!("libXCLoomDevOverlay-{}.dylib", &overlay_hash[..16]));

    let kernel_cached = is_valid_cached_ios_arm64_dylib(&kernel_path);
    let overlay_cached = !want_overlay || is_valid_cached_ios_arm64_dylib(&overlay_path);

    if !(kernel_cached && overlay_cached) {
        let seq = RUNTIME_CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_kernel = cache_dir.join(format!(
            ".libXCLoomHotKernel-{}.{pid}.{seq}.tmp.dylib",
            &kernel_hash[..16]
        ));
        let tmp_overlay = want_overlay.then(|| {
            cache_dir.join(format!(
                ".libXCLoomDevOverlay-{}.{pid}.{seq}.tmp.dylib",
                &overlay_hash[..16]
            ))
        });
        let mut cleanup = RemoveFilesOnDrop(
            std::iter::once(tmp_kernel.clone())
                .chain(tmp_overlay.clone())
                .collect(),
        );
        let extra_c = [("xcloom_branch_runtime.c", XCLOOM_BRANCH_RUNTIME_C)];
        let _ = xcloom_sim::compile_ios_hot_runtime_dylibs(
            &tmp_kernel,
            tmp_overlay.as_deref(),
            &extra_c,
        )?;
        fs::rename(&tmp_kernel, &kernel_path).with_context(|| {
            format!(
                "atomically installing cached kernel dylib {}",
                kernel_path.display()
            )
        })?;
        if let Some(ref tmp_ov) = tmp_overlay {
            fs::rename(tmp_ov, &overlay_path).with_context(|| {
                format!(
                    "atomically installing cached overlay dylib {}",
                    overlay_path.display()
                )
            })?;
        }
        cleanup.disarm();
    }

    let mut out = vec![RuntimeDylibInjection {
        source: kernel_path,
        bundle_filename: xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME.to_string(),
    }];
    if want_overlay {
        out.push(RuntimeDylibInjection {
            source: overlay_path,
            bundle_filename: xcloom_sim::XCLOOM_DEV_OVERLAY_DYLIB_NAME.to_string(),
        });
    }
    Ok(ResolvedPreviewRuntime {
        injections: out,
        verified_dylibs: Vec::new(),
        min_ios: Some(RUNTIME_MIN_IOS_VERSION.to_string()),
    })
}

/// Resolve and content-hash cache the split iOS `.dev` runtime dylibs (path view):
/// - `explicit` (`--runtime-dylib`): ONLY that file, as `[libXCLoomHotKernel.dylib]`
/// - `want_overlay == false` (`--no-overlay`): ONLY `[libXCLoomHotKernel.dylib]`
/// - `want_overlay == true` (default): `[libXCLoomHotKernel.dylib, libXCLoomDevOverlay.dylib]`
///
/// Callers decide what the overlay brings with [`runtime_includes_overlay`] on the result.
#[cfg(test)]
pub(super) fn ensure_cached_ios_hot_runtime_dylibs(
    explicit: Option<&Path>,
    want_overlay: bool,
) -> Result<Vec<RuntimeDylibInjection>> {
    resolve_preview_ios_runtime_dylibs(explicit, want_overlay).map(|r| r.injections)
}

/// A `.dev` IPA re-signed from a registered target.
struct RepackagedIpa {
    /// `<stage_dir>/repack-<12 hex>/`, which holds the rebuilt app and `ipa_path`.
    repack_dir: PathBuf,
    /// `CFBundleShortVersionString` of the rebuilt app.
    version: Option<String>,
    ipa_path: PathBuf,
    ipa_size: u64,
    bundle_id: String,
    display_name: String,
    injected_runtime_dylib: bool,
    target_host_uuid: Option<String>,
    target_bundle_build_id: String,
}

/// Re-clone and re-sign `new_src_app` (which must be a registered target) into a new `.dev` IPA
/// under `ctx.stage_dir`, the way the first preview was made.
fn repackage_dev_ipa(
    ctx: &PreviewResignContext,
    new_src_app: &Path,
    clean_branch: Option<&str>,
) -> std::result::Result<RepackagedIpa, RepackageError> {
    let canonical_src = fs::canonicalize(new_src_app).map_err(|_| {
        RepackageError::UnregisteredTarget(
            new_src_app
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string(),
        )
    })?;
    if !ctx.allowed_targets.values().any(|p| p == &canonical_src) {
        return Err(RepackageError::UnregisteredTarget(
            canonical_src
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string(),
        ));
    }

    let seq_tag = generate_capability_token_hex();
    let repack_dir = ctx.stage_dir.join(format!("repack-{}", &seq_tag[..12]));
    let app_name = canonical_src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.app");
    let dst_app = repack_dir.join("Payload").join(app_name);
    create_private_dir_0700(&repack_dir).map_err(RepackageError::Internal)?;
    create_private_dir_0700(dst_app.parent().unwrap()).map_err(RepackageError::Internal)?;

    let mut pairing = ctx.tunnel_pairing_plist.clone();
    let target_bundle_build_id = crate::ota_cli::random_hex(16);
    pairing.insert(
        "XCLoomBundleBuildId".to_string(),
        target_bundle_build_id.clone(),
    );
    if let Some(bid) = clean_branch {
        pairing.insert("XCLoomBranchId".to_string(), bid.to_string());
    }
    let has_runtime = !ctx.runtime_dylibs.is_empty();
    let include_overlay = runtime_includes_overlay(&ctx.runtime_dylibs);
    let mut sbs_opts = SideBySideOptions {
        bundle_id_suffix: ctx.bundle_id_suffix.clone(),
        team_id: ctx.team_id.clone(),
        profile_path: Some(ctx.profile_path.clone()),
        extra_profile_paths: ctx.extra_profile_paths.clone(),
        entitlements_policy: ctx.entitlements_policy,
        inject_runtime_dylibs: ctx.runtime_dylibs.clone(),
        verified_runtime_dylibs: ctx.verified_runtime_dylibs.clone(),
        tunnel_pairing_plist: pairing,
        register_url_schemes: preview_url_schemes(!has_runtime),
        inject_mic_usage_description: include_overlay.then(|| DEFAULT_MIC_USAGE_DESC.to_string()),
        inject_camera_usage_description: include_overlay
            .then(|| DEFAULT_CAMERA_USAGE_DESC.to_string()),
        ..SideBySideOptions::default()
    };
    // A rebuilt branch can ask for entitlements the first package did not: decide again.
    let packaging = super::install_gate::recheck_for_repackage(ctx, &canonical_src)
        .map_err(RepackageError::Internal)?
        .map_err(RepackageError::EntitlementGate)?;
    packaging.apply(&mut sbs_opts);
    let (rep, leaf_der) = if let Some(ref plan) = ctx.keychain_plan {
        let mut sbs_rep = prepare_side_by_side_app(&canonical_src, &dst_app, &sbs_opts, None)
            .map_err(RepackageError::Internal)?;
        super::signing::keychain_sign_dev_tree(
            &dst_app,
            &mut sbs_rep,
            plan,
            &ctx.extra_profile_paths,
            ctx.entitlements_policy,
            &ctx.bundle_id_suffix,
            &ctx.team_id,
            ctx.device_udid.as_deref(),
        )
        .map_err(RepackageError::Internal)?;
        (sbs_rep, plan.identity.cert_der.as_deref())
    } else {
        let sbs_rep = prepare_side_by_side_app(
            &canonical_src,
            &dst_app,
            &sbs_opts,
            Some(&ctx.signing_material),
        )
        .map_err(RepackageError::Internal)?;
        (sbs_rep, signing_leaf_certificate(&ctx.signing_material))
    };

    let installability =
        check_device_installability(&dst_app, leaf_der).map_err(RepackageError::Internal)?;
    if !installability.installable {
        return Err(RepackageError::NotInstallable(
            installability.problem_lines().join("; "),
        ));
    }

    let ipa_path = repack_dir.join("app-upgrade.ipa");
    pack_directory_to_ipa_zip(&repack_dir, &["Payload"], &ipa_path)
        .map_err(RepackageError::Internal)?;
    restrict_private_file_0600(&ipa_path).map_err(RepackageError::Internal)?;
    let ipa_size = fs::metadata(&ipa_path)
        .map_err(|e| RepackageError::Internal(e.into()))?
        .len();
    Ok(RepackagedIpa {
        version: bundle_short_version(&dst_app),
        repack_dir,
        ipa_path,
        ipa_size,
        bundle_id: rep.bundle_id,
        display_name: rep.display_name,
        injected_runtime_dylib: rep.injected_runtime_dylib,
        target_host_uuid: crate::preview_live::upgrade::extract_app_bundle_lc_uuid(&dst_app),
        target_bundle_build_id,
    })
}

/// Removes a directory tree when dropped.
struct RemoveDirOnDrop(PathBuf);

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `CFBundleShortVersionString` of the app at `app`, if it has one.
fn bundle_short_version(app: &Path) -> Option<String> {
    let (info, _) =
        xcloom_core::plist_ext::read_plist_preserving_format(&app.join("Info.plist")).ok()?;
    info.get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn repackage_preview_inner(
    state: &PreviewHubState,
    new_src_app: &Path,
    branch_id: Option<&str>,
) -> std::result::Result<Value, RepackageError> {
    let clean_branch = validate_branch_id(branch_id)?;
    let ctx = state.resign_ctx.get().ok_or_else(|| {
        RepackageError::Internal(anyhow!("preview hub has no re-sign context configured"))
    })?;
    let rep = repackage_dev_ipa(ctx, new_src_app, clean_branch.as_deref())?;
    let (ipa_path, ipa_size) = (rep.ipa_path.clone(), rep.ipa_size);

    let new_claim_token = generate_capability_token_hex();
    let new_ipa_token = generate_capability_token_hex();
    let public_base = {
        let mut guard = state
            .slot
            .lock()
            .map_err(|_| RepackageError::Internal(anyhow!("preview slot mutex poisoned")))?;
        let base = guard.public_base_url.clone();
        let ver = guard.artifact.version.clone();
        *guard = PreviewClaimSlot {
            claim_token: new_claim_token.clone(),
            claimed: false,
            claimed_at: None,
            ipa_retired: false,
            ipa_size,
            downloaded_ranges: Vec::new(),
            expires_at: Instant::now() + PREVIEW_CLAIM_TTL,
            artifact: OtaArtifact {
                token: new_ipa_token.clone(),
                ipa_path: ipa_path.clone(),
                bundle_id: rep.bundle_id.clone(),
                version: ver,
                title: rep.display_name.clone(),
                ..Default::default()
            },
            public_base_url: base.clone(),
        };
        base
    };

    let (install_url, manifest_url, itms_url) =
        build_single_claim_urls(&public_base, &new_claim_token)
            .map_err(RepackageError::Internal)?;
    let target_host_uuid = rep.target_host_uuid;
    let qr_artifacts = hub::write_preview_qr_artifacts(&ctx.stage_dir, &install_url)
        .map_err(RepackageError::Internal)?;
    Ok(json!({
        "ok": true,
        "reason": "needs_full_ota_repackaged",
        "branch_id": clean_branch,
        "bundle_id": rep.bundle_id,
        "target_host_uuid": target_host_uuid,
        "target_bundle_build_id": rep.target_bundle_build_id,
        "injected_runtime_dylib": rep.injected_runtime_dylib,
        "install_url": install_url,
        "manifest_url": manifest_url,
        "itms_services_url": itms_url,
        "qr_version": qr_artifacts.version,
        "qr_utf8": qr_artifacts.utf8,
        "qr_svg": qr_artifacts.svg,
        "qr_svg_path": qr_artifacts.svg_path,
        "qr_png_path": qr_artifacts.png_path,
    }))
}

/// The registered `.app` for `target_id`, else for the branch, else `"default"`.
fn registered_target<'a>(
    ctx: &'a PreviewResignContext,
    target_id: Option<&str>,
    clean_branch: Option<&String>,
) -> std::result::Result<&'a PathBuf, RepackageError> {
    if let Some(tid) = target_id.map(str::trim).filter(|s| !s.is_empty()) {
        ctx.allowed_targets
            .get(tid)
            .ok_or_else(|| RepackageError::UnregisteredTarget(tid.to_string()))
    } else if let Some(bid) = clean_branch {
        ctx.allowed_targets
            .get(bid)
            .or_else(|| ctx.allowed_targets.get("default"))
            .ok_or_else(|| RepackageError::UnregisteredTarget(bid.clone()))
    } else {
        ctx.allowed_targets
            .get("default")
            .ok_or_else(|| RepackageError::UnregisteredTarget("default".to_string()))
    }
}

fn repackage_preview_for_registered_target(
    state: &PreviewHubState,
    target_id: Option<&str>,
    branch_id: Option<&str>,
) -> std::result::Result<Value, RepackageError> {
    let clean_branch = validate_branch_id(branch_id)?;
    let ctx = state.resign_ctx.get().ok_or_else(|| {
        RepackageError::Internal(anyhow!("preview hub has no re-sign context configured"))
    })?;
    let target_path = registered_target(ctx, target_id, clean_branch.as_ref())?;
    repackage_preview_inner(state, target_path, clean_branch.as_deref())
}

/// What a relay-mode live preview needs to publish a full `.dev` OTA upgrade itself: there is no
/// local hub, so the rebuilt app is re-signed here and uploaded under a new OTA link.
pub(crate) struct RelayFullOta {
    pub(crate) resign: PreviewResignContext,
    pub(crate) relay_api_base: String,
    pub(crate) public_base_url: String,
    pub(crate) relay_token: String,
    pub(crate) version: String,
    pub(crate) ttl_secs: u64,
    pub(crate) pair_claim_id: Option<String>,
}

impl std::fmt::Debug for RelayFullOta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayFullOta")
            .field("public_base_url", &self.public_base_url)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Re-sign the registered target and publish it to the relay under a new capability token.
pub(crate) async fn republish_full_ota_to_relay(
    cfg: std::sync::Arc<RelayFullOta>,
    target_id: Option<String>,
    branch_id: Option<String>,
    trigger_reason: &str,
) -> Result<crate::preview_live::upgrade::FullOtaUpgradeReceipt> {
    let job = cfg.clone();
    let rep = tokio::task::spawn_blocking(move || {
        let clean_branch = validate_branch_id(branch_id.as_deref())?;
        let target = registered_target(&job.resign, target_id.as_deref(), clean_branch.as_ref())?;
        repackage_dev_ipa(&job.resign, target, clean_branch.as_deref())
    })
    .await
    .context("joining the relay full OTA repackage task")?
    .map_err(|e| anyhow!("re-signing the full .dev OTA upgrade: {e}"))?;
    // The relay serves the upload; the local copy is removed whether or not it got there, also
    // when this future is dropped mid-upload.
    let _remove_copy = RemoveDirOnDrop(rep.repack_dir.clone());
    let uploaded = async {
        let cap_token = format!("prv_{}", crate::ota_cli::random_hex(24));
        let urls = super::build_relay_ota_urls(&cfg.public_base_url, &cap_token)?;
        let manifest = xcloom_pack::ota::generate_ota_manifest_plist(
            &urls.2,
            &rep.bundle_id,
            // The rebuilt app's version, which an edit may have changed since the first preview.
            rep.version.as_deref().unwrap_or(&cfg.version),
            &rep.display_name,
        )?;
        super::publish_preview_bundle_to_relay(
            &cfg.relay_api_base,
            &cap_token,
            &cfg.relay_token,
            &rep.ipa_path,
            &manifest,
            cfg.ttl_secs,
            cfg.pair_claim_id.as_deref(),
        )
        .await
        .context("uploading the full .dev OTA upgrade to the relay")?;
        anyhow::Ok((cap_token, urls))
    }
    .await;
    let (cap_token, (install_url, manifest_url, _, itms_services_url)) = uploaded?;
    let qr_dir = xcloom_core::cache_root::cache_root()
        .join("preview-qr")
        .join(&cap_token);
    create_private_dir_0700(&qr_dir)?;
    let qr = hub::write_preview_qr_artifacts(&qr_dir, &install_url)?;
    Ok(crate::preview_live::upgrade::FullOtaUpgradeReceipt {
        trigger_reason: trigger_reason.to_string(),
        bundle_id: rep.bundle_id,
        install_url,
        manifest_url,
        itms_services_url,
        qr_utf8: qr.utf8,
        qr_svg_path: Some(qr.svg_path),
        qr_png_path: Some(qr.png_path),
        target_host_uuid: rep.target_host_uuid,
        target_bundle_build_id: Some(rep.target_bundle_build_id),
        device_notified: false,
        device_notify_error: None,
    })
}

/// Re-clone and re-sign a fresh `.dev` `.ipa` + single-claim `itms-services://` manifest URL + QR
/// when a branch switch returns `409 needs_full_ota` (`FullOtaRequired`).
/// `new_src_app` MUST match a pre-registered target in `PreviewResignContext::allowed_targets`.
#[cfg(test)]
pub fn repackage_preview_for_needs_full_ota(
    state: &PreviewHubState,
    new_src_app: &Path,
    branch_id: Option<&str>,
) -> Result<Value> {
    repackage_preview_inner(state, new_src_app, branch_id).map_err(|e| anyhow!("{e}"))
}

pub(super) async fn handle_needs_full_ota_repackage(
    State(state): State<PreviewHubState>,
    headers: HeaderMap,
    Json(req): Json<NeedsFullOtaRequest>,
) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    if state.upgrade_token.is_empty()
        || !constant_time_eq_bytes(state.upgrade_token.as_bytes(), auth.as_bytes())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let state_bg = state.clone();
    let target_id = req.target_id.clone();
    let branch_id = req.branch_id.clone();
    let join_res = tokio::task::spawn_blocking(move || {
        repackage_preview_for_registered_target(
            &state_bg,
            target_id.as_deref(),
            branch_id.as_deref(),
        )
    })
    .await;
    let (status, body) = match join_res {
        Ok(Ok(val)) => (StatusCode::OK, val),
        Ok(Err(err)) => err.http_response(),
        Err(join) => RepackageError::Internal(join.into()).http_response(),
    };
    (status, Json(body)).into_response()
}

#[cfg(test)]
#[path = "repackage_tests.rs"]
mod tests;
