//! One `xcloom preview` run: prepare and sign the app, serve the hub and install link, keep the
//! tunnel room and host key, and fold the live loop's summary into the report.

use super::live_handoff::{
    build_live_session_params, build_preview_rebuild_spec, live_watch_dir, spawn_mcp_live_session,
    LiveHandoffInputs,
};
use super::repackage::{resolve_preview_ios_runtime_dylibs, runtime_includes_overlay};
use super::signing::{
    format_udid_unprovisioned_error, prepare_and_sign_preview_app, resolve_explicit_signing,
};
use super::source_app::{resolve_preview_prov_cache_dir, resolve_source_app};
use super::tunnel_plan::relay_credentials_missing_error;
use super::{
    build_preview_router_with_token, build_relay_ota_urls, build_single_claim_urls,
    create_private_dir_0700, generate_capability_token_hex, generate_pair_secret_hex, hub,
    publish_preview_bundle_to_relay, relay_pair, resolve_relay_upload_token,
    restrict_private_file_0600, validate_public_https_relay_url, write_private_file_0600,
    PreviewClaimSlot, PreviewHubState, PreviewOptions, PreviewResignContext, PreviewSigningBackend,
    DEFAULT_CAMERA_USAGE_DESC, DEFAULT_MIC_USAGE_DESC, PREVIEW_CLAIM_TTL,
};

use crate::ota_cli::{
    random_hex, register_mcp_active_service, McpActiveService, MCP_SERVICE_IDLE_TTL,
};
use crate::output::CliError;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use xcloom_core::edge_tunnel::CloudflaredTunnelHandle;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_pack::ota::{
    check_device_installability, generate_ota_manifest_plist, OtaArtifact, SideBySideOptions,
};
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_sign::ProvisioningProfileMeta;
use xcloom_sim::EdgeTunnelHostClient;

/// Room state the live loop reads device approvals from: the user's tunnel state (where
/// `xcloom tunnel approve` writes) when the room was saved there, else the staging copy.
fn preview_room_state_paths(stage_root: &Path) -> crate::tunnel_cli::TunnelStatePaths {
    if !cfg!(test) && !xcloom_core::config::is_cargo_test_process() {
        crate::tunnel_cli::TunnelStatePaths::home()
    } else {
        let rooms_dir = stage_root.join("tunnel-rooms");
        crate::tunnel_cli::TunnelStatePaths {
            active_file: rooms_dir.join("active.json"),
            rooms_dir,
        }
    }
}

fn preview_local_room_cleanup_paths(stage_root: &Path) -> Vec<crate::tunnel_cli::TunnelStatePaths> {
    let rooms_dir = stage_root.join("tunnel-rooms");
    let mut out = vec![crate::tunnel_cli::TunnelStatePaths {
        active_file: rooms_dir.join("active.json"),
        rooms_dir,
    }];
    if !cfg!(test) && !xcloom_core::config::is_cargo_test_process() {
        out.push(crate::tunnel_cli::TunnelStatePaths::home());
    }
    out
}

/// RAII cleanup guard for an ephemeral local-hub preview room (`local_hub: true`), canonically
/// owned by [`xcloom_sim::tunnel_room::LocalRoomCleanupGuard`].
pub(crate) type LocalPreviewRoomCleanupGuard = xcloom_sim::tunnel_room::LocalRoomCleanupGuard;

fn persist_preview_host_room_key(
    stage_root: &Path,
    room: &crate::tunnel_cli::NewTunnelRoom<'_>,
    mark_active: bool,
) -> Result<PathBuf> {
    let rooms_dir = stage_root.join("tunnel-rooms");
    create_private_dir_0700(&rooms_dir)?;
    let stage_paths = crate::tunnel_cli::TunnelStatePaths {
        active_file: rooms_dir.join("active.json"),
        rooms_dir: rooms_dir.clone(),
    };
    let saved_path = if mark_active {
        crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(&stage_paths, room)?
    } else {
        crate::tunnel_cli::save_host_created_tunnel_room_at(&rooms_dir, room)?;
        let safe_id: String = room
            .room_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        rooms_dir.join(format!("{safe_id}.json"))
    };
    restrict_private_file_0600(&saved_path)?;
    if !cfg!(test) && !xcloom_core::config::is_cargo_test_process() {
        let home_paths = crate::tunnel_cli::TunnelStatePaths::home();
        if mark_active {
            crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(&home_paths, room)
                .context("persisting preview tunnel room host key")?;
        } else {
            crate::tunnel_cli::save_host_created_tunnel_room(room)
                .context("persisting preview tunnel room host key")?;
        }
    }
    Ok(saved_path)
}

pub async fn execute_preview(opts: &PreviewOptions, background_for_mcp: bool) -> Result<Value> {
    Box::pin(execute_preview_internal(opts, background_for_mcp, None)).await
}

pub(super) fn apply_live_summary_to_report(
    report: &mut Value,
    summary: &crate::preview_live::LivePreviewLoopSummary,
    once: bool,
) -> Result<()> {
    let verdict = xcloom_pack::live_preview::report::evaluate_live_preview_summary(
        &summary.stats,
        &summary.outcomes,
        once,
    );
    if let Some(obj) = report.as_object_mut() {
        obj.insert("ok".to_string(), json!(verdict.live_ok));
        obj.insert("live".to_string(), json!(true));
        obj.insert("live_interrupted".to_string(), json!(summary.interrupted));
        if let Some(status) = verdict.status_override {
            obj.insert("status".to_string(), json!(status));
        }
        obj.insert(
            "live_stats".to_string(),
            serde_json::to_value(&summary.stats)?,
        );
        obj.insert(
            "live_outcomes".to_string(),
            serde_json::to_value(&summary.outcomes)?,
        );
        if !summary.full_ota_upgrades.is_empty() {
            obj.insert(
                "full_ota_upgrades".to_string(),
                serde_json::to_value(&summary.full_ota_upgrades)?,
            );
        }
        if !summary.received_artifacts.is_empty() {
            obj.insert(
                "received_artifacts".to_string(),
                serde_json::to_value(&summary.received_artifacts)?,
            );
        }
    }
    Ok(())
}

pub(super) fn check_live_preview_exit_status(rep: &Value, once: bool) -> Result<()> {
    use xcloom_pack::live_preview::report::LivePreviewExitVerdict;
    match xcloom_pack::live_preview::report::evaluate_live_preview_report_exit(rep, once) {
        LivePreviewExitVerdict::Ok => Ok(()),
        LivePreviewExitVerdict::Degraded {
            consecutive_failures,
            detail,
        } => Err(CliError::err(
            "live_preview_degraded",
            format!(
                "xcloom preview --live degraded after {consecutive_failures} consecutive failure(s): {detail}"
            ),
        )),
        LivePreviewExitVerdict::OnceFailed { detail } => Err(CliError::err(
            "live_preview_failed",
            format!("xcloom preview --live --once failed: {detail}"),
        )),
    }
}

pub(super) fn resolve_effective_no_runtime(opts: &PreviewOptions) -> bool {
    opts.no_runtime || (opts.persist && !opts.live)
}

pub(crate) use xcloom_pack::live_preview::report::{preview_pairing_plist, preview_url_schemes};

/// What a transport branch yields: public base URL, room id, room token, host public key, pair
/// secret, saved host room key path and the live tunnel client.
pub(super) type PublicEndpoint = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<PathBuf>,
    Option<EdgeTunnelHostClient>,
);

/// The options and notice for the local-tunnel retry when `err` is an [`AutoRelayFallback`].
/// Pure.
///
/// [`AutoRelayFallback`]: super::tunnel_plan::AutoRelayFallback
pub(super) fn local_tunnel_retry(
    err: &anyhow::Error,
    opts: &PreviewOptions,
) -> Option<(PreviewOptions, String)> {
    let fallback = err.downcast_ref::<super::tunnel_plan::AutoRelayFallback>()?;
    Some((
        PreviewOptions {
            tunnel: "cloudflare".to_string(),
            ..opts.clone()
        },
        fallback.to_string(),
    ))
}

/// One preview. An `auto` run the XCLoom relay refuses ([`AutoRelayFallback`]) starts again,
/// once, on the local cloudflared tunnel, and its report carries the notice.
///
/// [`AutoRelayFallback`]: super::tunnel_plan::AutoRelayFallback
pub(super) async fn execute_preview_internal(
    opts: &PreviewOptions,
    background_for_mcp: bool,
    relay_api_base_override: Option<&str>,
) -> Result<Value> {
    Box::pin(execute_preview_internal_with_watcher(
        opts,
        background_for_mcp,
        relay_api_base_override,
        crate::preview_live::LiveWatcherSpec::NATIVE,
    ))
    .await
}

pub(super) async fn execute_preview_internal_with_watcher(
    opts: &PreviewOptions,
    background_for_mcp: bool,
    relay_api_base_override: Option<&str>,
    watcher_spec: crate::preview_live::LiveWatcherSpec,
) -> Result<Value> {
    let first = Box::pin(execute_preview_internal_impl(
        opts,
        background_for_mcp,
        relay_api_base_override,
        None,
        watcher_spec,
    ))
    .await;
    let Some((local, notice)) = first
        .as_ref()
        .err()
        .and_then(|e| local_tunnel_retry(e, opts))
    else {
        return first;
    };
    if !opts.json {
        eprintln!("xcloom preview: {notice}");
    }
    Box::pin(execute_preview_internal_impl(
        &local,
        background_for_mcp,
        relay_api_base_override,
        Some(notice),
        watcher_spec,
    ))
    .await
}

async fn execute_preview_internal_impl(
    opts: &PreviewOptions,
    background_for_mcp: bool,
    relay_api_base_override: Option<&str>,
    fallback_notice: Option<String>,
    watcher_spec: crate::preview_live::LiveWatcherSpec,
) -> Result<Value> {
    if opts.live && opts.prepare_only.is_some() {
        return Err(CliError::err(
            "invalid_arguments",
            "`--live` cannot be combined with `--prepare-only` (`--prepare-only` stages files without serving a live E2EE preview tunnel)",
        ));
    }
    if opts.live && opts.no_live {
        return Err(CliError::err(
            "invalid_arguments",
            "`--live` cannot be combined with `--no-live`",
        ));
    }
    if opts.live && opts.no_runtime {
        return Err(CliError::err(
            "invalid_arguments",
            "`--live` cannot be combined with `--no-runtime` (live hot-reload requires the injected `.dev` runtime dylib)",
        ));
    }
    // Contradicting install flags and an MCP in-place call the host did not allow stop here,
    // before the live session lock is taken and before the app is built.
    let choice = super::install_gate::resolve_install_mode(
        opts,
        super::install_gate::PreviewCaller::current(background_for_mcp),
    )?;
    if opts.persist {
        // Fast path: uploading an already-packaged `.ipa` directly to XCLoom Cloud `/v1/previews`
        // without requiring local signing credentials or an ephemeral cloudflared tunnel.
        let has_resign_inputs = opts.p12.is_some()
            || opts.cert.is_some()
            || opts.key.is_some()
            || opts.profile.is_some()
            || opts.device_udid.is_some()
            || opts.prepare_only.is_some()
            || opts.live;
        if let Some(ref target) = opts.target {
            let is_ipa = target.is_file()
                && target
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ipa"));
            if is_ipa && !has_resign_inputs {
                let meta = crate::cloud_cli::extract_ipa_preview_metadata(target)?;
                let (_, branch, commit_sha) = crate::cloud_cli::detect_git_context(&opts.repo);
                let resolved_build_id =
                    crate::cloud_cli::resolve_upload_build_id(opts.build_id.as_deref());
                let uploaded = crate::cloud_cli::upload_cloud_preview(
                    crate::cloud_cli::CloudPreviewUploadRequest {
                        ipa_path: target,
                        app_name: &meta.app_name,
                        bundle_id: &meta.bundle_id,
                        version: &meta.version,
                        build_number: &meta.build_number,
                        branch: &branch,
                        commit_sha: &commit_sha,
                        icon_png: meta.icon_png.as_deref(),
                        passcode: opts.passcode.as_deref(),
                        build_id: resolved_build_id.as_deref(),
                    },
                )
                .await?;
                return Ok(json!({
                    "ok": true,
                    "status": "persisted",
                    "persisted": true,
                    "id": uploaded["id"],
                    "display_name": uploaded["app_name"],
                    "bundle_id": uploaded["bundle_id"],
                    "version": uploaded["version"],
                    "build_number": uploaded["build_number"],
                    "ipa_path": target,
                    "install_url": uploaded["url"],
                    "manifest_url": uploaded["manifest_url"],
                    "ipa_url": uploaded["ipa_url"],
                    "itms_services_url": uploaded["itms_url"],
                    "qr_svg": uploaded["qr_svg"],
                    "qr_utf8": uploaded["qr_utf8"],
                    "expires_at": uploaded["expires_at"],
                    "passcode_protected": uploaded["passcode_protected"],
                    "cloud_preview": uploaded,
                }));
            }
        }
    }
    let explicit_relay_url = opts
        .relay_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty());
    // `--prepare-only` writes the relay into the app and the QR codes, so it names one itself.
    if opts.prepare_only.is_some() && explicit_relay_url.is_none() {
        bail!(
            "XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED: `--prepare-only` requires `--relay-url https://<host>` so pairing plist keys and QR URLs never use 127.0.0.1"
        );
    }
    let signed_in = opts.relay_url.is_none() && super::relay_auth::hosted_relay_signed_in();
    let tunnel_plan = super::tunnel_plan::plan_preview_tunnel(
        &opts.tunnel,
        opts.relay_url.as_deref(),
        signed_in,
    )
    .map_err(|e| {
        anyhow!(
            "XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED: {e}; 127.0.0.1 and localhost URLs are never emitted for physical devices"
        )
    })?;
    let explicit_relay_base = match tunnel_plan.relay_base() {
        Some(raw) => Some(validate_public_https_relay_url(raw)?),
        None => None,
    };

    let is_prepare_only = opts.prepare_only.is_some();
    let is_persist_only = opts.persist && !opts.live && !is_prepare_only;
    let relay_planned = !is_prepare_only && !is_persist_only && explicit_relay_base.is_some();
    let relay_auth_token = if relay_planned {
        let relay_base = explicit_relay_base.as_deref().unwrap_or("");
        // `auto` chose the XCLoom relay because of `xcloom login`, so only that login goes there,
        // never an OTA token meant for the user's own relay.
        let token = if tunnel_plan.may_fall_back() {
            super::relay_auth::xcloom_login_token()
        } else {
            resolve_relay_upload_token(opts.relay_token.as_deref(), relay_base)
        };
        Some(token.ok_or_else(|| relay_credentials_missing_error(relay_base))?)
    } else {
        None
    };

    let temp_holder = tempfile::tempdir().context("creating preview staging directory")?;
    let stage_root = match opts.prepare_only {
        Some(ref out_dir) => {
            create_private_dir_0700(out_dir)
                .with_context(|| format!("creating --prepare-only dir {}", out_dir.display()))?;
            out_dir.clone()
        }
        None => {
            create_private_dir_0700(temp_holder.path())?;
            temp_holder.path().to_path_buf()
        }
    };

    let mut eager_session_lock = if opts.live && opts.prepare_only.is_none() {
        let watch_dir = live_watch_dir(opts);
        if let Ok(canon) = fs::canonicalize(&watch_dir) {
            let paths = crate::preview_live::live_session_paths_for_repo(
                &crate::project_detect::rebase_to_native_ios_subdir(canon),
            );
            paths.create()?;
            Some(xcloom_pack::live_preview::session_ipc::SessionLock::acquire(&paths)?)
        } else {
            None
        }
    } else {
        None
    };

    let resolved_src = Box::pin(resolve_source_app(opts, &stage_root)).await?;
    let src_app = resolved_src.app_path;
    let build_variant = resolved_src.build_variant;
    let source_tags_report = resolved_src.source_tags_report;
    let resolved_adhoc_inspect = resolved_src.adhoc_inspect_used;
    let source_tag_warnings = resolved_src.warnings;
    let canonical_src_app = fs::canonicalize(&src_app)
        .with_context(|| format!("canonicalizing {}", src_app.display()))?;
    let platform_problems = xcloom_pack::ota::check_app_tree_device_platform(&canonical_src_app)?;
    if !platform_problems.is_empty() {
        bail!(
            "source .app bundle targets a simulator platform and cannot be previewed on a physical device:\n  {}",
            platform_problems.join("\n  ")
        );
    }
    let info_path = if src_app.join("Info.plist").is_file() {
        src_app.join("Info.plist")
    } else {
        bail!("missing Info.plist inside {}", src_app.display());
    };
    let (orig_dict, _) = read_plist_preserving_format(&info_path)?;
    let orig_bid = orig_dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{} missing CFBundleIdentifier", info_path.display()))?
        .to_string();
    let orig_ver = orig_dict
        .get("CFBundleShortVersionString")
        .or_else(|| orig_dict.get("CFBundleVersion"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("1.0")
        .trim()
        .to_string();

    let (bundle_id_suffix, dev_bid) = (choice.suffix.clone(), choice.dev_bundle_id(&orig_bid));

    let mut effective_team_id = opts.team_id.trim().to_string();
    if effective_team_id.is_empty() {
        if let Some(ref prof_p) = opts.profile
            && let Ok(pm) = ProvisioningProfileMeta::from_file(prof_p)
        {
            effective_team_id = pm.team_id;
        }
        if effective_team_id.is_empty() {
            effective_team_id = crate::doctor_cli::detect_team_id_in_repo(&opts.repo);
        }
    }

    let mut effective_profile = opts.profile.clone();
    let mut warnings = source_tag_warnings;
    warnings.extend(fallback_notice);
    if opts.source_tags && opts.target.is_some() {
        warnings.push(
            "--source-tags only applies when building from --repo; prebuilt --target was used without SwiftUI source tagging"
                .to_string(),
        );
    }
    let mut host_tx_check: Option<crate::preview_live::symbols::HostBinaryTxCheck> = None;
    let mut host_tx_warning: Option<String> = None;
    if opts.live
        && let Ok(check) =
            crate::preview_live::symbols::inspect_app_bundle_swift_tx_slots(&canonical_src_app)
    {
        if !check.has_swift_tx_slots {
            let w = crate::preview_live::symbols::format_missing_tx_slots_warning(
                &check,
                opts.target.is_some(),
            );
            warnings.push(w.clone());
            host_tx_warning = Some(w);
        }
        host_tx_check = Some(check);
    }
    // Without `--device-udid`, a profile that covers a connected iPhone is preferred, for the
    // app and its nested bundles; the probe runs only when one of them would use it.
    let connected_udids = if super::signing_defaults::should_probe_connected_devices(
        opts.device_udid.is_some(),
        effective_profile.is_some(),
        !opts.extension_profile.is_empty(),
        super::signing_defaults::has_nested_bundles(&src_app),
    ) {
        super::signing_defaults::connected_device_udids()
    } else {
        Vec::new()
    };
    let prov_cache = resolve_preview_prov_cache_dir();
    let signing_backend = match resolve_explicit_signing(opts)? {
        Some(mat) => PreviewSigningBackend::Pure(mat),
        None => super::signing::resolve_preview_signing_preferring_devices(
            choice.mode,
            prov_cache.as_deref(),
            &dev_bid,
            &orig_bid,
            opts.device_udid.as_deref(),
            &connected_udids,
            &mut effective_team_id,
            &mut effective_profile,
            &mut warnings,
            opts.json,
        )?,
    };

    let prof_path = effective_profile.ok_or_else(|| {
        anyhow!(
            "XCLOOM-PREVIEW-PROFILE-REQUIRED: physical-device preview requires a Development or Ad Hoc .mobileprovision covering '{dev_bid}' (`--profile` or cached in ~/.cache/xcloom/provisioning)"
        )
    })?;
    let prof_meta = ProvisioningProfileMeta::from_file(&prof_path)?;
    // Nested `.appex` / Watch bundles: `--extension-profile`, or else every local profile of the
    // same team, channel and certificate that can cover a bundle under the `.dev` ID (the signer
    // picks one per bundle).
    let extension_profiles: Vec<PathBuf> = if !opts.extension_profile.is_empty() {
        super::signing::check_extension_profiles_cover_udid(
            &opts.extension_profile,
            opts.device_udid.as_deref(),
            &effective_team_id,
        )?;
        opts.extension_profile.clone()
    } else if super::signing_defaults::has_nested_bundles(&src_app) {
        let cert_sha256 = match &signing_backend {
            PreviewSigningBackend::Pure(mat) => xcloom_pack::ota::signing_leaf_certificate(mat)
                .map(|der| hex::encode(Sha256::digest(der))),
            PreviewSigningBackend::MacOsKeychain(plan) => plan.identity.cert_sha256_hex.clone(),
        };
        let found = super::signing_defaults::discover_extension_profiles(
            prov_cache.as_deref(),
            &super::signing_defaults::ExtensionPoolCriteria {
                root_profile: &prof_path,
                team_id: &effective_team_id,
                channel: prof_meta.profile_channel,
                cert_sha256: cert_sha256.as_deref(),
                dev_bundle_id: &dev_bid,
                required_udid: opts.device_udid.as_deref(),
                preferred_udids: &connected_udids,
                now_unix: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            },
        );
        if !found.is_empty() {
            warnings.push(format!(
                "offered {} local provisioning profile(s) to the nested extensions (pass --extension-profile to choose)",
                found.len()
            ));
        }
        found
    } else {
        Vec::new()
    };
    if let Some(ref udid) = opts.device_udid
        && !prof_meta.contains_device_udid(udid)
    {
        return Err(format_udid_unprovisioned_error(
            udid,
            &prof_meta,
            &dev_bid,
            if effective_team_id.is_empty() {
                &prof_meta.team_id
            } else {
                &effective_team_id
            },
        ));
    }
    if effective_team_id.is_empty() {
        effective_team_id = prof_meta.team_id.clone();
    }
    if let Some(leaf_der) = signing_backend.leaf_cert_der()
        && !prof_meta.contains_cert_der(leaf_der)
    {
        let fp = hex::encode(Sha256::digest(leaf_der));
        bail!(
                "signing leaf certificate (sha256={fp}) is not listed in .mobileprovision '{}' DeveloperCertificates ({:?})",
                prof_meta.name,
                prof_meta.cert_sha256s
            );
    }

    let entitlements_policy = choice.policy;
    let mut gate = super::install_gate::check_preview_install(&super::install_gate::GateRequest {
        opts,
        choice: &choice,
        src_app: &src_app,
        team_id: &effective_team_id,
        main_profile: &prof_meta,
        extension_profiles: &extension_profiles,
        interactive: super::install_gate::can_prompt(opts, background_for_mcp),
    })?;
    warnings.extend(gate.warnings());
    let effective_no_runtime = resolve_effective_no_runtime(opts);
    let resolved_runtime = if effective_no_runtime {
        super::repackage::ResolvedPreviewRuntime::default()
    } else {
        // Early preflight before compiling runtime dylibs or allocating tunnels/rooms so malformed
        // or missing Info.plist MinimumOSVersion fails before invoking swiftc.
        let require_known_before_build =
            opts.runtime_dylib.is_none() && !super::repackage::has_test_fixture_runtime_dylibs();
        xcloom_pack::ota::prebuilt_runtime::preflight_ios_runtime_min_os(
            &src_app,
            xcloom_pack::ota::prebuilt_runtime::RUNTIME_MIN_IOS_VERSION,
            None,
            require_known_before_build,
        )?;
        let resolved =
            resolve_preview_ios_runtime_dylibs(opts.runtime_dylib.as_deref(), !opts.no_overlay)?;
        if let Some(rt_min) = resolved.min_ios.as_deref() {
            xcloom_pack::ota::prebuilt_runtime::preflight_ios_runtime_min_os(
                &src_app, rt_min, None, true,
            )?;
        }
        resolved
    };
    let runtime_dylibs = resolved_runtime.injections;
    let verified_runtime_dylibs = resolved_runtime.verified_dylibs;
    // What the app embeds decides: an explicit `--runtime-dylib` is the kernel alone, so it gets
    // no usage descriptions, no approval-sheet note and no Pair with Mac code.
    let include_overlay = runtime_includes_overlay(&runtime_dylibs);

    let upgrade_token = generate_capability_token_hex();
    let once_notify = Arc::new(Notify::new());
    let shared_slot = Arc::new(Mutex::new(PreviewClaimSlot {
        claim_token: String::new(),
        claimed: true,
        claimed_at: None,
        ipa_retired: true,
        ipa_size: 0,
        downloaded_ranges: Vec::new(),
        expires_at: Instant::now(),
        artifact: OtaArtifact {
            token: String::new(),
            ipa_path: PathBuf::new(),
            bundle_id: String::new(),
            version: String::new(),
            title: String::new(),
            ..Default::default()
        },
        public_base_url: String::new(),
    }));
    let shared_resign_ctx: Arc<std::sync::OnceLock<PreviewResignContext>> =
        Arc::new(std::sync::OnceLock::new());
    let room_state_paths = preview_room_state_paths(&stage_root);

    let mut live_srv_stop_tx: Option<tokio::sync::oneshot::Sender<()>> = None;
    let mut live_srv_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut live_local_port: u16 = 0;
    let mut cf_guard: Option<CloudflaredTunnelHandle> = None;
    let mut local_room_guard: Option<LocalPreviewRoomCleanupGuard> = None;
    let mut local_room_active_id: Option<Arc<Mutex<String>>> = None;

    // The relay is tried before the tuple below: an `auto` run that the XCLoom relay refuses
    // moves to the local tunnel instead of stopping.
    // A room this run creates on the relay is forgotten from local state unless its upload
    // succeeds; the relay drops an unpaired room when it expires.
    let mut fresh_relay_room: Option<String> = None;
    // A live restart for the same build may reattach to its saved relay room (`room_reuse`).
    let live_room_build = opts
        .live
        .then(|| super::room_reuse::app_baseline_uuid(&canonical_src_app))
        .flatten()
        .map(|baseline| {
            super::room_reuse::RoomBuild::new(baseline, &dev_bid, opts.device_udid.as_deref())
        });
    let mut reused_room = false;
    let relay_endpoint: Option<PublicEndpoint> = if relay_planned {
        let attempt: Result<PublicEndpoint> = async {
            let base = explicit_relay_base.clone().unwrap();
            Ok(if opts.no_runtime {
                // Static CI OTA mode: no runtime dylib, no E2EE pairing keys, and no `/v1/edge/rooms`
                // allocation; upload ONLY `app.ipa` + `manifest.plist` and exit cleanly.
                (base, None, None, None, None, None, None)
            } else {
                let api_base = relay_api_base_override.unwrap_or(base.as_str()).to_string();
                let auth_tok = relay_auth_token.clone().unwrap();
                let acquired = xcloom_sim::tunnel_room::reuse::acquire_relay_room_for_session(
                    &xcloom_sim::tunnel_room::reuse::AcquireRelayRoomRequest {
                        paths: &room_state_paths,
                        device_relay_url: &base,
                        host_api_base: &api_base,
                        auth_token: &auth_tok,
                        ephemeral_host_key: opts.ephemeral_host_key,
                        live: opts.live,
                        live_room_build: live_room_build.as_ref(),
                    },
                    Some(&crate::preview_live::artifacts::ingest_buffered_artifacts_for_room),
                )
                .await?;
                if let Some(notice) = acquired.reuse_notice
                    && !opts.json
                {
                    eprintln!("xcloom preview --live: not reusing the saved relay room: {notice}");
                }
                match acquired.room {
                    xcloom_sim::tunnel_room::reuse::AcquiredRelayRoom::Reused(r) => {
                        if !opts.json {
                            eprintln!(
                                "xcloom preview --live: reusing relay room {} (same build and host key; the paired device keeps its pairing)",
                                r.room_id
                            );
                        }
                        reused_room = true;
                        (
                            base,
                            Some(r.room_id),
                            Some(r.room_token),
                            Some(r.host_pubkey_x963_b64),
                            Some(r.pair_secret),
                            Some(r.saved_key_path),
                            Some(r.client),
                        )
                    }
                    xcloom_sim::tunnel_room::reuse::AcquiredRelayRoom::Continued(cont) => {
                        if !opts.json {
                            eprintln!(
                                "xcloom preview --live: continued paired device {} from room {} -> {} via R-5 rotate_room",
                                cont.device_fingerprint, cont.old_room_id, cont.room_id
                            );
                        }
                        let saved_key_path = room_state_paths
                            .rooms_dir
                            .join(format!("{}.json", cont.room_id));
                        (
                            base,
                            Some(cont.room_id),
                            Some(cont.room_token),
                            Some(cont.host_pubkey_x963_b64),
                            Some(cont.pair_secret),
                            Some(saved_key_path),
                            Some(cont.client),
                        )
                    }
                    xcloom_sim::tunnel_room::reuse::AcquiredRelayRoom::Created(created) => {
                        fresh_relay_room = Some(created.room_id.clone());
                        let saved_key_path = persist_preview_host_room_key(
                            &stage_root,
                            &crate::tunnel_cli::NewTunnelRoom {
                                relay_url: &base,
                                host_relay_url: Some(&api_base),
                                room_id: &created.room_id,
                                room_token: &created.room_token,
                                host_scalar: created.host_key.scalar_bytes(),
                                pair_secret: &created.pair_secret,
                                local_hub: false,
                                create_room_token: None,
                            },
                            opts.live,
                        )?;
                        (
                            base,
                            Some(created.room_id.clone()),
                            Some(created.room_token.clone()),
                            Some(created.host_pubkey_x963_b64.clone()),
                            Some(created.pair_secret.clone()),
                            Some(saved_key_path),
                            Some(created.client),
                        )
                    }
                }
            })
        }
        .await;
        Some(attempt.map_err(|e| super::tunnel_plan::mark_auto_fallback(&tunnel_plan, e))?)
    } else {
        None
    };
    let mut fresh_relay_room_guard = fresh_relay_room.map(|id| {
        LocalPreviewRoomCleanupGuard::new(preview_local_room_cleanup_paths(&stage_root), id).0
    });
    let is_external_relay_publish = relay_endpoint.is_some();
    if relay_endpoint.is_none()
        && !is_prepare_only
        && !is_persist_only
        && let super::tunnel_plan::TunnelPlan::Cloudflare {
            notice: Some(notice),
        } = &tunnel_plan
    {
        if !opts.json {
            eprintln!("xcloom preview: {notice}");
        }
        warnings.push((*notice).to_string());
    }

    let (
        public_base_url,
        room_id,
        room_token,
        host_pubkey_b64,
        pair_secret,
        host_room_key_path,
        live_tunnel_client,
    ) = if is_prepare_only || is_persist_only {
        let base = if is_persist_only {
            let (cloud_url, _) = crate::cloud_cli::require_cloud_credentials(None, None)?;
            cloud_url
        } else {
            explicit_relay_base
                .clone()
                .ok_or_else(|| anyhow!("--prepare-only requires --relay-url https://..."))?
        };
        if effective_no_runtime {
            (base, None, None, None, None, None, None)
        } else {
            let resolved_host = crate::tunnel_cli::resolve_host_keypair(
                &room_state_paths,
                opts.ephemeral_host_key,
            )?;
            let pub_b64 = resolved_host.keypair.public_key_x963_b64();
            let secret = generate_pair_secret_hex();
            let rid = format!("prv-{}", &generate_capability_token_hex()[..16]);
            let rtok = generate_capability_token_hex();
            let saved_key_path = persist_preview_host_room_key(
                &stage_root,
                &crate::tunnel_cli::NewTunnelRoom {
                    relay_url: &base,
                    host_relay_url: None,
                    room_id: &rid,
                    room_token: &rtok,
                    host_scalar: resolved_host.scalar_bytes(),
                    pair_secret: &secret,
                    local_hub: false,
                    create_room_token: None,
                },
                false,
            )?;
            (
                base,
                Some(rid),
                Some(rtok),
                Some(pub_b64),
                Some(secret),
                Some(saved_key_path),
                None,
            )
        }
    } else if let Some(endpoint) = relay_endpoint {
        endpoint
    } else {
        let hub_state = PreviewHubState {
            slot: shared_slot.clone(),
            upgrade_token: upgrade_token.clone(),
            resign_ctx: shared_resign_ctx.clone(),
            once_notify: once_notify.clone(),
        };
        let (router, local_create_token) = build_preview_router_with_token(hub_state);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
            .await
            .with_context(|| format!("binding local preview hub on 127.0.0.1:{}", opts.port))?;
        live_local_port = listener.local_addr()?.port();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        live_srv_stop_tx = Some(stop_tx);
        let bg_once_notify = once_notify.clone();
        let once_flag = opts.once;
        // A live session started by MCP runs until `xcloom_ota stop`, not for the idle TTL.
        let idle_ttl_applies = !opts.live;
        live_srv_task = Some(tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    if background_for_mcp {
                        tokio::select! {
                            _ = stop_rx => {}
                            _ = bg_once_notify.notified(), if once_flag => {}
                            _ = tokio::time::sleep(MCP_SERVICE_IDLE_TTL), if idle_ttl_applies => {}
                        }
                    } else {
                        let _ = stop_rx.await;
                    }
                })
                .await;
        }));

        let lport = live_local_port;
        let handle = tokio::task::spawn_blocking(move || {
            CloudflaredTunnelHandle::spawn(lport, Duration::from_secs(20))
        })
        .await
        .context("joining cloudflared startup task")??;
        let base_url = validate_public_https_relay_url(&handle.public_url)?;
        cf_guard = Some(handle);
        if opts.no_runtime {
            (base_url, None, None, None, None, None, None)
        } else {
            let room_api_base = format!("http://127.0.0.1:{live_local_port}");
            let resolved_host = crate::tunnel_cli::resolve_host_keypair(
                &room_state_paths,
                opts.ephemeral_host_key,
            )?;
            let pub_b64 = resolved_host.keypair.public_key_x963_b64();
            let mut creator = EdgeTunnelHostClient::new()?
                .with_create_room_token(Some(local_create_token.clone()))
                .with_auto_rotate(false)
                .with_persistent_host_scalar(resolved_host.persistent_scalar())
                .with_device_relay_url(Some(base_url.clone()));
            let (rid, rtok, _, pair_payload) = creator
                .create_room_with_keypair(&room_api_base, None, resolved_host.keypair.clone())
                .await
                .context("creating E2EE preview room on local preview hub")?;
            let secret = pair_payload.pair_secret.ok_or_else(|| {
                anyhow!("local preview hub room creation returned no pair_secret")
            })?;
            let saved_key_path = persist_preview_host_room_key(
                &stage_root,
                &crate::tunnel_cli::NewTunnelRoom {
                    relay_url: &base_url,
                    host_relay_url: Some(&room_api_base),
                    room_id: &rid,
                    room_token: &rtok,
                    host_scalar: resolved_host.scalar_bytes(),
                    pair_secret: &secret,
                    local_hub: true,
                    create_room_token: Some(&local_create_token),
                },
                opts.live,
            )?;
            let (guard, active_tracker) = LocalPreviewRoomCleanupGuard::new(
                preview_local_room_cleanup_paths(&stage_root),
                rid.clone(),
            );
            local_room_guard = Some(guard);
            local_room_active_id = Some(active_tracker);
            (
                base_url,
                Some(rid),
                Some(rtok),
                Some(pub_b64),
                Some(secret),
                Some(saved_key_path),
                Some(creator),
            )
        }
    };

    if is_external_relay_publish && !reused_room {
        super::room_reuse::record_for_live_preview(
            &room_state_paths,
            room_id.as_deref(),
            live_room_build.as_ref(),
            opts.json,
        )
        .await;
    }

    // The `.dev` IPA is uploaded to the relay and downloadable by anyone with the install link,
    // so it carries no pairing secrets. The room token and pair secret reach the device out of
    // band through the pairing link printed on this host's terminal (and saved to 0600 files).
    let pairing = match (&room_id, &room_token, &host_pubkey_b64, &pair_secret) {
        (Some(rid), Some(rtok), Some(pub_b64), Some(secret)) if !effective_no_runtime => {
            let pair = xcloom_sim::EdgeTunnelPairPayload::new(
                &public_base_url,
                rid,
                rtok,
                pub_b64,
                secret,
            );
            let safe_id: String = rid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            let handout = crate::tunnel_cli::pairing::write_pairing_handout(
                &stage_root.join("tunnel-rooms"),
                &safe_id,
                &pair,
            )?;
            Some((pair, handout))
        }
        _ => None,
    };
    // Relay mode with `--live` and the overlay embedded: the app pairs by exchanging a 6-digit
    // code in the overlay's Pair with Mac sheet. Without the overlay (`--no-overlay`, or a
    // `--runtime-dylib` kernel), omit `XCLoomPairClaimId` and pair directly via the pinned
    // `xcloom://edge-pair` URL.
    let pair_claim_id =
        (is_external_relay_publish && opts.live && include_overlay && pairing.is_some())
            .then(relay_pair::generate_pair_claim_id);
    let mut tunnel_pairing_plist = preview_pairing_plist(
        host_pubkey_b64.as_deref(),
        effective_no_runtime,
        is_external_relay_publish.then_some(public_base_url.as_str()),
        pair_claim_id.as_deref(),
    );
    if !effective_no_runtime {
        tunnel_pairing_plist.insert(
            "XCLoomBundleBuildId".to_string(),
            crate::ota_cli::random_hex(16),
        );
    }
    let pairing_note = if include_overlay {
        "Open the pairing link on the device after installing. The app shows an approval sheet with the host key fingerprint; it must equal host_fingerprint. Nothing secret is stored in the IPA."
    } else {
        "Zero-overlay mode (--no-overlay, or a --runtime-dylib kernel without the overlay): open the pairing link (xcloom://edge-pair) on the device after installing; the kernel auto-connects only when host_pub matches the signed Info.plist XCLoomHostPubkey. Nothing secret is stored in the IPA."
    };
    let pairing_report = pairing.as_ref().map(|(_, h)| {
        json!({
            "pair_link_file": h.pair_link_file,
            "pair_qr_svg_file": h.pair_qr_svg_file,
            "pair_qr_png_file": h.pair_qr_png_file,
            "device_env_file": h.device_env_file,
            "host_fingerprint": host_pubkey_b64
                .as_deref()
                .and_then(|k| xcloom_core::edge_tunnel::tunnel_key_fingerprint(k).ok()),
            "note": pairing_note,
        })
    });

    let app_folder_name = src_app
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.app");
    let payload_dir = stage_root.join("Payload");
    let dst_app = payload_dir.join(app_folder_name);
    if dst_app.exists() {
        fs::remove_dir_all(&dst_app)?;
    }
    create_private_dir_0700(&payload_dir)?;

    let mut sbs_opts = SideBySideOptions {
        bundle_id_suffix: bundle_id_suffix.clone(),
        team_id: effective_team_id.clone(),
        profile_path: Some(prof_path.clone()),
        extra_profile_paths: extension_profiles.clone(),
        entitlements_policy,
        inject_runtime_dylibs: runtime_dylibs.clone(),
        verified_runtime_dylibs: verified_runtime_dylibs.clone(),
        tunnel_pairing_plist: tunnel_pairing_plist.clone(),
        register_url_schemes: preview_url_schemes(effective_no_runtime),
        inject_mic_usage_description: include_overlay.then(|| DEFAULT_MIC_USAGE_DESC.to_string()),
        inject_camera_usage_description: include_overlay
            .then(|| DEFAULT_CAMERA_USAGE_DESC.to_string()),
        ..SideBySideOptions::default()
    };
    gate.packaging.apply(&mut sbs_opts);
    let sbs_rep = prepare_and_sign_preview_app(
        &src_app,
        &dst_app,
        &sbs_opts,
        &signing_backend,
        &effective_team_id,
        opts.device_udid.as_deref(),
    )?;
    warnings.extend(sbs_rep.warnings.clone());
    gate.report["overlay"] = json!(sbs_rep.overlay);
    if !opts.json && !sbs_rep.entitlement_changes.is_empty() {
        eprintln!(
            "xcloom preview: changed entitlements to match the provisioning profiles:\n  {}",
            sbs_rep.entitlement_changes.join("\n  ")
        );
    }

    let installability = check_device_installability(&dst_app, signing_backend.leaf_cert_der())?;
    if !installability.installable {
        bail!(
            "prepared .dev bundle failed device-installability check:\n  {}",
            installability.problem_lines().join("\n  ")
        );
    }

    let ipa_path = stage_root.join("app-dev.ipa");
    pack_directory_to_ipa_zip(&stage_root, &["Payload"], &ipa_path)?;
    restrict_private_file_0600(&ipa_path)?;
    let ipa_size = fs::metadata(&ipa_path)?.len();

    if is_persist_only {
        let build_num = orig_dict
            .get("CFBundleVersion")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("1");
        let (_, branch, commit_sha) = crate::cloud_cli::detect_git_context(&opts.repo);
        let resolved_build_id = crate::cloud_cli::resolve_upload_build_id(opts.build_id.as_deref());
        let uploaded =
            crate::cloud_cli::upload_cloud_preview(crate::cloud_cli::CloudPreviewUploadRequest {
                ipa_path: &ipa_path,
                app_name: &sbs_rep.display_name,
                bundle_id: &sbs_rep.bundle_id,
                version: &orig_ver,
                build_number: build_num,
                branch: &branch,
                commit_sha: &commit_sha,
                icon_png: None,
                passcode: opts.passcode.as_deref(),
                build_id: resolved_build_id.as_deref(),
            })
            .await?;
        return Ok(json!({
            "ok": true,
            "status": "persisted",
            "persisted": true,
            "id": uploaded["id"],
            "original_bundle_id": sbs_rep.original_bundle_id,
            "bundle_id": uploaded["bundle_id"],
            "display_name": uploaded["app_name"],
            "version": uploaded["version"],
            "build_number": uploaded["build_number"],
            "team_id": effective_team_id,
            "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
            "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
            "no_overlay": opts.no_overlay,
            "install_url": uploaded["url"],
            "manifest_url": uploaded["manifest_url"],
            "ipa_url": uploaded["ipa_url"],
            "itms_services_url": uploaded["itms_url"],
            "qr_svg": uploaded["qr_svg"],
            "qr_utf8": uploaded["qr_utf8"],
            "expires_at": uploaded["expires_at"],
            "passcode_protected": uploaded["passcode_protected"],
            "installability": installability,
            "entitlement_changes": sbs_rep.entitlement_changes,
            "preview_install": gate.report,
            "warnings": warnings,
            "cloud_preview": uploaded,
        }));
    }

    if is_external_relay_publish {
        let cap_token = format!("prv_{}", random_hex(24));
        let (install_url, manifest_url, ipa_url, itms_services_url) =
            build_relay_ota_urls(&public_base_url, &cap_token)?;
        let manifest_bytes = generate_ota_manifest_plist(
            &ipa_url,
            &sbs_rep.bundle_id,
            &orig_ver,
            &sbs_rep.display_name,
        )?;
        let api_base = relay_api_base_override.unwrap_or(public_base_url.as_str());
        let relay_token = relay_auth_token.as_deref().unwrap_or("");
        // The code is registered before the install link exists, so an app installed from it can
        // pair at once. It is needed only while this terminal runs the live loop. A failed
        // registration stops the run before anything is uploaded. With this Mac's persistent key
        // (the one baked into the app) the code also goes into the key's host slot, so apps
        // installed by earlier runs can use it.
        let pair_code = match (&pair_claim_id, &pairing) {
            (Some(claim_id), Some((pair, _))) => {
                let host_key = host_pubkey_b64
                    .as_deref()
                    .and_then(|pub_b64| {
                        crate::tunnel_cli::persistent_scalar_for_host_pubkey(
                            &room_state_paths,
                            pub_b64,
                        )
                    })
                    .and_then(|mut scalar| {
                        let key =
                            xcloom_core::edge_tunnel::TunnelKeyPair::from_secret_scalar_bytes(
                                &scalar,
                            )
                            .ok();
                        xcloom_core::edge_tunnel::zeroize_bytes(&mut scalar);
                        key
                    });
                Some(
                    relay_pair::register_relay_pair_code(
                        api_base,
                        relay_token,
                        claim_id,
                        &pair.pair_url,
                        host_key.as_ref(),
                    )
                    .await?,
                )
            }
            _ => None,
        };
        let host_pair_slot = match pair_code.as_ref().map(|c| &c.host_pair_slot) {
            Some(relay_pair::HostPairSlotRegistration::Registered(slot)) => Some(slot.clone()),
            Some(relay_pair::HostPairSlotRegistration::Failed(msg)) => {
                warnings.push(format!(
                    "pair code host slot not registered, so apps installed by earlier runs cannot use this code: {msg}"
                ));
                None
            }
            _ => None,
        };
        publish_preview_bundle_to_relay(
            api_base,
            &cap_token,
            relay_token,
            &ipa_path,
            &manifest_bytes,
            PREVIEW_CLAIM_TTL.as_secs(),
            pair_code.as_ref().and(pair_claim_id.as_deref()),
        )
        .await
        .map_err(|e| super::tunnel_plan::mark_auto_fallback(&tunnel_plan, e))?;
        if let Some(guard) = fresh_relay_room_guard.as_mut() {
            guard.keep();
        }

        write_private_file_0600(&stage_root.join("manifest.plist"), &manifest_bytes)?;
        // Persist external-relay QR artifacts outside the ephemeral `temp_holder` so `qr_png_path`
        // and `qr_svg_path` remain readable after one-shot `xcloom preview --relay-url` exits.
        let qr_dir = xcloom_core::cache_root::cache_root()
            .join("preview-qr")
            .join(&cap_token);
        create_private_dir_0700(&qr_dir)?;
        let qr = hub::write_preview_qr_artifacts(&qr_dir, &install_url)?;

        let mut report = json!({
            "ok": true,
            "status": "uploaded",
            "relay_uploaded": true,
            "no_runtime": effective_no_runtime,
            "no_live": opts.no_live,
            "original_bundle_id": sbs_rep.original_bundle_id,
            "bundle_id": sbs_rep.bundle_id,
            "display_name": sbs_rep.display_name,
            "version": orig_ver,
            "team_id": effective_team_id,
            "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
            "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
            "no_overlay": opts.no_overlay,
            "dev_app_path": dst_app,
            "ipa_path": ipa_path,
            "host_room_key_path": host_room_key_path,
            "public_https_url": public_base_url,
            "install_url": install_url,
            "manifest_url": manifest_url,
            "ipa_url": ipa_url,
            "itms_services_url": itms_services_url,
            "single_claim": false,
            "ttl_secs": PREVIEW_CLAIM_TTL.as_secs(),
            "room_id": room_id,
            "room_reused": reused_room,
            "pairing": pairing_report,
            "pair_claim_id": pair_claim_id,
            "host_pair_slot": host_pair_slot,
            "qr_version": qr.version,
            "qr_utf8": qr.utf8,
            "qr_svg": qr.svg,
            "qr_svg_path": qr.svg_path,
            "qr_png_path": qr.png_path,
            "installability": installability,
            "entitlement_changes": sbs_rep.entitlement_changes,
            "preview_install": gate.report,
            "host_tx_slots": host_tx_check,
            "source_tags": source_tags_report,
            "warnings": warnings,
        });
        write_private_file_0600(
            &stage_root.join("preview-report.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        if opts.live
            && !opts.no_live
            && let Some(tunnel_client) = live_tunnel_client
        {
            let mut code_display = pair_code
                .as_ref()
                .map(relay_pair::RegisteredPairCode::display);
            if background_for_mcp {
                // The agent that started the session shows the user the code.
                if let (Some(code), Some(display)) = (&pair_code, &code_display) {
                    report["pair_code"] = json!(display);
                    report["pair_code_expires_at_ms"] = json!(code.expires_at_ms);
                }
            } else if opts.json {
                let mut ready = hub::build_live_ready_json_event(&report, code_display.as_deref());
                if let (Some(code), Some(obj)) = (&pair_code, ready.as_object_mut()) {
                    obj.insert(
                        "pair_code_expires_at_ms".to_string(),
                        json!(code.expires_at_ms),
                    );
                }
                crate::emit_json_line(serde_json::to_string(&ready)?);
                let _ = std::io::stdout().flush();
            } else {
                println!(
                    "XCLoom Preview uploaded: {} ({})",
                    report["display_name"].as_str().unwrap_or(""),
                    report["bundle_id"].as_str().unwrap_or("")
                );
                println!("  Install Page   : {install_url}");
                println!("  Install QR PNG : {}", qr.png_path.display());
                println!("  OTA Link       : {itms_services_url}");
                println!("\n{}", qr.utf8);
                if let Some((pair, handout)) = &pairing {
                    crate::tunnel_cli::pairing::print_pairing_for_terminal(pair);
                    println!("  Pairing QR PNG : {}", handout.pair_qr_png_file.display());
                }
                if let (Some(code), Some(display)) = (&pair_code, &code_display) {
                    println!();
                    println!(
                        "  {}",
                        relay_pair::pair_code_banner(
                            display,
                            code.valid_secs(relay_pair::unix_millis_now())
                        )
                    );
                    println!("  {}", relay_pair::pair_code_hint(&code.host_pair_slot));
                    println!();
                }
                let _ = std::io::stdout().flush();
                let _ = std::io::stderr().flush();
            }
            if let Some(ref mut d) = code_display {
                xcloom_core::edge_tunnel::zeroize_string(d);
            }
            // No local hub in relay mode: a structural edit is re-signed here and uploaded to the
            // relay under a new OTA link.
            let (relay_resign_mat, relay_resign_kc) = signing_backend.resign_parts();
            let relay_full_ota = crate::preview_live::upgrade::LiveFullOtaUpgradeConfig {
                target: crate::preview_live::upgrade::FullOtaTarget::Relay(Arc::new(
                    super::RelayFullOta {
                        resign: PreviewResignContext {
                            stage_dir: stage_root.clone(),
                            team_id: effective_team_id.clone(),
                            bundle_id_suffix: bundle_id_suffix.clone(),
                            packaging: gate.packaging.clone(),
                            entitlements_policy,
                            profile_path: prof_path.clone(),
                            extra_profile_paths: extension_profiles.clone(),
                            runtime_dylibs: runtime_dylibs.clone(),
                            verified_runtime_dylibs: verified_runtime_dylibs.clone(),
                            tunnel_pairing_plist: tunnel_pairing_plist.clone(),
                            signing_material: relay_resign_mat,
                            keychain_plan: relay_resign_kc,
                            device_udid: opts.device_udid.clone(),
                            allowed_targets: BTreeMap::from([(
                                "default".to_string(),
                                canonical_src_app.clone(),
                            )]),
                        },
                        relay_api_base: api_base.to_string(),
                        public_base_url: public_base_url.clone(),
                        relay_token: relay_token.to_string(),
                        version: orig_ver.clone(),
                        ttl_secs: PREVIEW_CLAIM_TTL.as_secs(),
                        pair_claim_id: pair_code.as_ref().and(pair_claim_id.clone()),
                    },
                )),
                registered_app_path: canonical_src_app.clone(),
                target_id: "default".to_string(),
                branch_id: None,
                rebuild_spec: build_preview_rebuild_spec(
                    opts,
                    build_variant,
                    &effective_team_id,
                    resolved_adhoc_inspect,
                ),
                allow_repackage_without_rebuild: false,
            };
            drop(pair_code);
            let (live_mat, live_keychain_sha1) = signing_backend.live_signing_parts();
            let params = build_live_session_params(
                opts,
                build_variant,
                eager_session_lock.take(),
                watcher_spec,
                LiveHandoffInputs {
                    bundle_id: sbs_rep.bundle_id,
                    tunnel_url: public_base_url,
                    team_id: effective_team_id,
                    signing_material: live_mat,
                    keychain_identity_sha1: live_keychain_sha1,
                    tunnel_client,
                    device_gate: crate::preview_live::LiveDeviceGate {
                        room_id: room_id.clone().unwrap_or_default(),
                        accept_device: opts.accept_device.clone(),
                        state_paths: preview_room_state_paths(&stage_root),
                        active_room_id: None,
                    },
                    cloudflared: None,
                    startup_warning: host_tx_warning.clone(),
                    full_ota_upgrade: Some(relay_full_ota),
                },
            );
            if background_for_mcp {
                spawn_mcp_live_session(
                    params,
                    cap_token.clone(),
                    0,
                    Box::new(temp_holder),
                    None,
                    &mut report,
                )?;
            } else {
                let summary = Box::pin(crate::preview_live::run_live_preview_loop(params)).await?;
                apply_live_summary_to_report(&mut report, &summary, opts.once)?;
            }
        }
        return Ok(report);
    }

    let claim_token = generate_capability_token_hex();
    let ipa_token = generate_capability_token_hex();
    let (install_url, manifest_url, itms_services_url) =
        build_single_claim_urls(&public_base_url, &claim_token)?;

    let manifest_bytes = generate_ota_manifest_plist(
        &format!("{public_base_url}/ipa/{ipa_token}/app.ipa"),
        &sbs_rep.bundle_id,
        &orig_ver,
        &sbs_rep.display_name,
    )?;
    write_private_file_0600(&stage_root.join("manifest.plist"), &manifest_bytes)?;

    let qr = hub::write_preview_qr_artifacts(&stage_root, &install_url)?;

    if is_prepare_only {
        let report = json!({
            "ok": true,
            "status": "prepared",
            "original_bundle_id": sbs_rep.original_bundle_id,
            "bundle_id": sbs_rep.bundle_id,
            "display_name": sbs_rep.display_name,
            "version": orig_ver,
            "team_id": effective_team_id,
            "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
            "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
            "no_overlay": opts.no_overlay,
            "dev_app_path": dst_app,
            "ipa_path": ipa_path,
            "host_room_key_path": host_room_key_path,
            "public_https_url": public_base_url,
            "install_url": install_url,
            "manifest_url": manifest_url,
            "itms_services_url": itms_services_url,
            "single_claim": true,
            "room_id": room_id,
            "pairing": pairing_report,
            "qr_version": qr.version,
            "qr_utf8": qr.utf8,
            "qr_svg": qr.svg,
            "qr_svg_path": qr.svg_path,
            "qr_png_path": qr.png_path,
            "installability": installability,
            "entitlement_changes": sbs_rep.entitlement_changes,
            "preview_install": gate.report,
            "host_tx_slots": host_tx_check,
            "source_tags": source_tags_report,
            "warnings": warnings,
        });
        write_private_file_0600(
            &stage_root.join("preview-report.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        return Ok(report);
    }

    let upgrade_control_path = stage_root.join("upgrade-control.json");
    let local_upgrade_url = format!("http://127.0.0.1:{live_local_port}/v1/preview/needs-full-ota");
    write_private_file_0600(
        &upgrade_control_path,
        &serde_json::to_vec_pretty(&json!({
            "endpoint": "/v1/preview/needs-full-ota",
            "local_url": local_upgrade_url,
            "upgrade_token": upgrade_token,
            "registered_targets": ["default"],
        }))?,
    )?;

    let mut report = json!({
        "ok": true,
        "status": "serving",
        "original_bundle_id": sbs_rep.original_bundle_id,
        "bundle_id": sbs_rep.bundle_id,
        "display_name": sbs_rep.display_name,
        "version": orig_ver,
        "team_id": effective_team_id,
        "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
        "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
        "no_overlay": opts.no_overlay,
        "dev_app_path": dst_app,
        "ipa_path": ipa_path,
        "host_room_key_path": host_room_key_path,
        "upgrade_control_path": upgrade_control_path,
        "needs_full_ota_url": local_upgrade_url,
        "upgrade_token": upgrade_token,
        "public_https_url": public_base_url,
        "install_url": install_url,
        "manifest_url": manifest_url,
        "itms_services_url": itms_services_url,
        "single_claim": true,
        "room_id": room_id,
        "pairing": pairing_report,
        "qr_version": qr.version,
        "qr_utf8": qr.utf8,
        "qr_svg": qr.svg,
        "qr_svg_path": qr.svg_path,
        "qr_png_path": qr.png_path,
        "installability": installability,
        "entitlement_changes": sbs_rep.entitlement_changes,
        "preview_install": gate.report,
        "host_tx_slots": host_tx_check,
        "source_tags": source_tags_report,
        "warnings": warnings,
    });
    write_private_file_0600(
        &stage_root.join("preview-report.json"),
        &serde_json::to_vec_pretty(&report)?,
    )?;

    let live_team_id = effective_team_id.clone();
    let (live_sign_mat, live_keychain_sha1) = signing_backend.live_signing_parts();
    let live_bundle_id = sbs_rep.bundle_id.clone();
    let live_tunnel_url = public_base_url.clone();
    let live_room_id = room_id.clone();
    let live_state_paths = preview_room_state_paths(&stage_root);
    let registered_src_app_for_upgrade = canonical_src_app.clone();

    if let Ok(mut guard) = shared_slot.lock() {
        *guard = PreviewClaimSlot {
            claim_token: claim_token.clone(),
            claimed: false,
            claimed_at: None,
            ipa_retired: false,
            ipa_size,
            downloaded_ranges: Vec::new(),
            expires_at: Instant::now() + PREVIEW_CLAIM_TTL,
            artifact: OtaArtifact {
                token: ipa_token,
                ipa_path,
                bundle_id: sbs_rep.bundle_id,
                version: orig_ver,
                title: sbs_rep.display_name,
                ..Default::default()
            },
            public_base_url,
        };
    }
    let mut allowed_targets = BTreeMap::new();
    allowed_targets.insert("default".to_string(), canonical_src_app);
    let (resign_mat, resign_kc) = signing_backend.resign_parts();
    let _ = shared_resign_ctx.set(PreviewResignContext {
        stage_dir: stage_root,
        team_id: effective_team_id,
        bundle_id_suffix: bundle_id_suffix.clone(),
        packaging: gate.packaging.clone(),
        entitlements_policy,
        profile_path: prof_path,
        extra_profile_paths: extension_profiles.clone(),
        runtime_dylibs,
        verified_runtime_dylibs,
        tunnel_pairing_plist,
        signing_material: resign_mat,
        keychain_plan: resign_kc,
        device_udid: opts.device_udid.clone(),
        allowed_targets,
    });

    // The live loop's parameters, built once for the foreground CLI and for an MCP session
    // that runs in the background.
    let mut cf_guard = cf_guard;
    let live_params = match (opts.live, live_tunnel_client) {
        (true, Some(tunnel_client)) => Some(build_live_session_params(
            opts,
            build_variant,
            eager_session_lock.take(),
            watcher_spec,
            LiveHandoffInputs {
                bundle_id: live_bundle_id,
                tunnel_url: live_tunnel_url,
                team_id: live_team_id.clone(),
                signing_material: live_sign_mat,
                keychain_identity_sha1: live_keychain_sha1,
                tunnel_client,
                device_gate: crate::preview_live::LiveDeviceGate {
                    room_id: live_room_id.unwrap_or_default(),
                    accept_device: opts.accept_device.clone(),
                    state_paths: live_state_paths,
                    active_room_id: local_room_active_id,
                },
                cloudflared: cf_guard.take(),
                startup_warning: host_tx_warning,
                full_ota_upgrade: Some(crate::preview_live::upgrade::LiveFullOtaUpgradeConfig {
                    target: crate::preview_live::upgrade::FullOtaTarget::LocalHub {
                        upgrade_url: local_upgrade_url,
                        upgrade_token: upgrade_token.clone(),
                    },
                    registered_app_path: registered_src_app_for_upgrade,
                    target_id: "default".to_string(),
                    branch_id: None,
                    rebuild_spec: build_preview_rebuild_spec(
                        opts,
                        build_variant,
                        &live_team_id,
                        resolved_adhoc_inspect,
                    ),
                    allow_repackage_without_rebuild: false,
                }),
            },
        )),
        _ => None,
    };
    if background_for_mcp {
        if let Some(params) = live_params {
            let hub = live_srv_stop_tx.take().zip(live_srv_task.take());
            spawn_mcp_live_session(
                params,
                claim_token.clone(),
                live_local_port,
                Box::new((temp_holder, cf_guard, local_room_guard)),
                hub,
                &mut report,
            )?;
            return Ok(report);
        }
        if let Some(srv_task) = live_srv_task.take() {
            let stop_tx = live_srv_stop_tx.take();
            let bg_room_guard = local_room_guard.take();
            let sup = tokio::spawn(async move {
                let _keep_tmp = temp_holder;
                let _keep_cf = cf_guard;
                let _keep_local_room = bg_room_guard;
                let _ = srv_task.await;
            });
            register_mcp_active_service(McpActiveService {
                kind: "ota",
                id: claim_token,
                local_port: live_local_port,
                stop_tx,
                task: sup,
            });
        }
        return Ok(report);
    }

    if opts.json {
        if opts.live {
            let ready = hub::build_live_ready_json_event(&report, None);
            crate::emit_json_line(serde_json::to_string(&ready)?);
            let _ = std::io::stdout().flush();
        } else {
            crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            let _ = std::io::stdout().flush();
        }
    } else {
        println!(
            "XCLoom Preview ready: {} ({})",
            report["display_name"].as_str().unwrap_or(""),
            report["bundle_id"].as_str().unwrap_or("")
        );
        println!(
            "  Install Page   : {}",
            report["install_url"].as_str().unwrap_or("")
        );
        if let Some(p) = report["qr_png_path"].as_str() {
            println!("  Install QR PNG : {p}");
        }
        println!(
            "  OTA Link       : {}",
            report["itms_services_url"].as_str().unwrap_or("")
        );
        println!("\n{}", report["qr_utf8"].as_str().unwrap_or(""));
        if let Some((pair, handout)) = &pairing {
            crate::tunnel_cli::pairing::print_pairing_for_terminal(pair);
            println!("  Pairing QR PNG : {}", handout.pair_qr_png_file.display());
        }
    }

    let mut live_cf = cf_guard;
    let _keep_tmp = temp_holder;
    let _keep_local_room = local_room_guard;
    if opts.live {
        if let Some(params) = live_params {
            let summary = Box::pin(crate::preview_live::run_live_preview_loop(params)).await?;
            apply_live_summary_to_report(&mut report, &summary, opts.once)?;
        }
    } else {
        // The install link only works while cloudflared runs: stop with an error if it exits.
        let cf_death = tokio::select! {
            _ = once_notify.notified(), if opts.once => None,
            _ = crate::tunnel_cli::wait_for_shutdown_signal() => None,
            r = crate::tunnel_cli::wait_for_cloudflared_exit(&mut live_cf) => Some(r),
        };
        if let Some(reason) = cf_death {
            if let Some(tx) = live_srv_stop_tx.take() {
                let _ = tx.send(());
            }
            bail!("XCLOOM-TUNNEL-CLOUDFLARED-EXITED: {reason}; the install link no longer works");
        }
    }
    drop(live_cf);
    if let Some(tx) = live_srv_stop_tx.take() {
        let _ = tx.send(());
    }
    if let Some(t) = live_srv_task.take() {
        let _ = t.await;
    }

    Ok(report)
}
