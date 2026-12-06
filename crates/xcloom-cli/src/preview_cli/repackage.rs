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
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_branches::XCLOOM_BRANCH_RUNTIME_C;
use xcloom_core::edge_tunnel::constant_time_eq_bytes;
use xcloom_pack::ota::{
    check_device_installability, prepare_side_by_side_app, signing_leaf_certificate, OtaArtifact,
    RuntimeDylibInjection, SideBySideOptions,
};
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;

#[derive(Debug)]
enum RepackageError {
    UnregisteredTarget(String),
    InvalidBranchId(String),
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

pub(super) fn cached_ios_hot_kernel_source_hash() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-ios-hot-kernel-v1\0");
    hasher.update(xcloom_sim::XCLOOM_HOT_KERNEL_SWIFT.as_bytes());
    hasher.update(b"\0");
    hasher.update(xcloom_sim::XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_BRANCH_RUNTIME_C.as_bytes());
    hasher.update(b"\0");
    if let Ok(staticlib) = std::env::var("XCLOOM_REPRO_IOS_STATICLIB") {
        let trimmed = staticlib.trim();
        if !trimmed.is_empty() {
            hasher.update(b"repro-staticlib:");
            hasher.update(trimmed.as_bytes());
            if let Ok(meta) = fs::metadata(trimmed) {
                hasher.update(meta.len().to_le_bytes());
                if let Ok(mt) = meta.modified()
                    && let Ok(dur) = mt.duration_since(std::time::UNIX_EPOCH)
                {
                    hasher.update(dur.as_nanos().to_le_bytes());
                }
            }
        }
    }
    hex::encode(hasher.finalize())
}

pub(super) fn cached_ios_dev_overlay_source_hash(kernel_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-ios-dev-overlay-v1\0");
    hasher.update(kernel_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(xcloom_sim::XCLOOM_DEV_OVERLAY_SWIFT.as_bytes());
    hasher.update(b"\0");
    hasher.update(xcloom_sim::XCLOOM_DEV_OVERLAY_BOOTSTRAP_C.as_bytes());
    hex::encode(hasher.finalize())
}

fn is_valid_cached_ios_arm64_dylib(path: &Path) -> bool {
    path.is_file()
        && xcloom_core::macho::macho_file_build_versions(path).is_ok_and(|bvs| {
            bvs.iter()
                .any(|bv| bv.platform_id == xcloom_core::macho::PLATFORM_IOS && bv.arch == "arm64")
        })
}

/// Resolve and content-hash cache the split iOS `.dev` runtime dylibs:
/// - `include_overlay == false` (`--no-overlay`): ONLY `[libXCLoomHotKernel.dylib]`
/// - `include_overlay == true` (default): `[libXCLoomHotKernel.dylib, libXCLoomDevOverlay.dylib]`
pub(super) fn ensure_cached_ios_hot_runtime_dylibs(
    explicit: Option<&Path>,
    include_overlay: bool,
) -> Result<Vec<RuntimeDylibInjection>> {
    if let Some(p) = explicit {
        if !p.is_file() {
            bail!("--runtime-dylib does not exist: {}", p.display());
        }
        let canon =
            fs::canonicalize(p).with_context(|| format!("canonicalizing {}", p.display()))?;
        let fname = canon
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| s.ends_with(".dylib"))
            .unwrap_or(xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME)
            .to_string();
        return Ok(vec![RuntimeDylibInjection {
            source: canon,
            bundle_filename: fname,
        }]);
    }
    let cache_dir = xcloom_core::cache_root::local_state_dir().join("preview-runtime-ios");
    fs::create_dir_all(&cache_dir).with_context(|| format!("creating {}", cache_dir.display()))?;
    let kernel_hash = cached_ios_hot_kernel_source_hash();
    let kernel_path = cache_dir.join(format!("libXCLoomHotKernel-{}.dylib", &kernel_hash[..16]));
    let overlay_hash = cached_ios_dev_overlay_source_hash(&kernel_hash);
    let overlay_path = cache_dir.join(format!("libXCLoomDevOverlay-{}.dylib", &overlay_hash[..16]));

    let kernel_cached = is_valid_cached_ios_arm64_dylib(&kernel_path);
    let overlay_cached = !include_overlay || is_valid_cached_ios_arm64_dylib(&overlay_path);

    if !(kernel_cached && overlay_cached) {
        let extra_c = [("xcloom_branch_runtime.c", XCLOOM_BRANCH_RUNTIME_C)];
        let _ = xcloom_sim::compile_ios_hot_runtime_dylibs(
            &kernel_path,
            include_overlay.then_some(overlay_path.as_path()),
            &extra_c,
        )?;
    }

    let mut out = vec![RuntimeDylibInjection {
        source: kernel_path,
        bundle_filename: xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME.to_string(),
    }];
    if include_overlay {
        out.push(RuntimeDylibInjection {
            source: overlay_path,
            bundle_filename: xcloom_sim::XCLOOM_DEV_OVERLAY_DYLIB_NAME.to_string(),
        });
    }
    Ok(out)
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
    let include_overlay = has_runtime && ctx.include_overlay;
    let sbs_opts = SideBySideOptions {
        bundle_id_suffix: ctx.bundle_id_suffix.clone(),
        team_id: ctx.team_id.clone(),
        profile_path: Some(ctx.profile_path.clone()),
        extra_profile_paths: ctx.extra_profile_paths.clone(),
        entitlements_policy: ctx.entitlements_policy,
        inject_runtime_dylibs: ctx.runtime_dylibs.clone(),
        tunnel_pairing_plist: pairing,
        register_url_schemes: preview_url_schemes(!has_runtime),
        inject_mic_usage_description: include_overlay.then(|| DEFAULT_MIC_USAGE_DESC.to_string()),
        inject_camera_usage_description: include_overlay
            .then(|| DEFAULT_CAMERA_USAGE_DESC.to_string()),
        ..SideBySideOptions::default()
    };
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
    match join_res {
        Ok(Ok(val)) => (StatusCode::OK, Json(val)).into_response(),
        Ok(Err(RepackageError::UnregisteredTarget(_))) => (
            StatusCode::FORBIDDEN,
            Json(json!({"ok": false, "error": "unregistered_preview_target"})),
        )
            .into_response(),
        Ok(Err(RepackageError::InvalidBranchId(_))) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "invalid_branch_id"})),
        )
            .into_response(),
        Ok(Err(RepackageError::NotInstallable(_))) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"ok": false, "error": "repackaged_bundle_not_installable"})),
        )
            .into_response(),
        Ok(Err(RepackageError::Internal(_))) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": "preview_repackage_failed"})),
        )
            .into_response(),
    }
}
