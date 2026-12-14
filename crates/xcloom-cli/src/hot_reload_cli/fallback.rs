//! Fallback incremental Direct Engine rebuilds, signing material resolution, and encrypted
//! tunnel delivery of hot-patch `.dylib` artifacts to physical iOS devices.

use super::direct_index::hot_ready_extra_xcode_args;
use super::hot_session::{
    build_fallback_hot_session_state, load_hot_session_state, save_hot_session_state,
    FallbackHotSessionMeta,
};
use super::loopback::{
    booted_simulator_udids, capture_screenshot_and_visible_text, extract_visible_text_from_value,
    fallback_simulator_udid, install_and_relaunch_on_device, pick_reload_simulator,
    relaunch_macos_hot_app, resolve_single_booted_sim_udid, simulator_hot_agent_env,
};
use super::{
    is_device_platform, round_ms, HotReloadRequest, HotReloadResponse, HOT_SCREENSHOT_REL_PATH,
};
use crate::devux;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_direct::DirectHotPatchResult;
use xcloom_sign::SigningMaterial;
use xcloom_worker::{resolve_local_build_engine, LocalBuildOptions};

/// `(ok, reason)` for a fallback rebuild: it only counts once the new build was installed and
/// relaunched, which `xcloom hot` does on a booted simulator or local macOS `.app`.
pub(crate) fn fallback_rebuild_outcome(
    build_plat: &str,
    relaunched: bool,
) -> (bool, Option<String>) {
    if relaunched {
        return (true, None);
    }
    let reason = if build_plat.eq_ignore_ascii_case("ios-simulator") {
        "rebuilt, but no booted simulator to install and relaunch it on; the running app still has the old code".to_string()
    } else if build_plat.eq_ignore_ascii_case("macos") {
        "rebuilt for macos, but no `.app` bundle was relaunched; the running app still has the old code".to_string()
    } else {
        format!(
            "XCLOOM-HOT-NOT-INSTALLED: rebuilt for {build_plat}, but the app could not be installed and relaunched on the device; connect it over USB (devicectl) or run `xcloom dev --device tunnel --cloudflare`"
        )
    };
    (false, Some(reason))
}

pub(super) fn resolve_hot_signing_material(
    req: &HotReloadRequest,
    is_ios_device: bool,
) -> Result<(SigningMaterial, String)> {
    let (mat, store_team) = if let Some(ref p12_p) = req.signing.p12 {
        let pw = std::env::var(&req.signing.p12_password_env).unwrap_or_default();
        (
            SigningMaterial::from_p12_file(p12_p, &pw, req.signing.chain.as_deref())?,
            None,
        )
    } else if let (Some(cert_p), Some(key_p)) = (&req.signing.cert, &req.signing.key) {
        (
            SigningMaterial::from_files(cert_p, key_p, req.signing.chain.as_deref())?,
            None,
        )
    } else if req.signing.cert.is_some() || req.signing.key.is_some() {
        bail!("XCLOOM-DIRECT-SIGNING: `--cert` and `--key` must both be provided together");
    } else if is_ios_device && !req.adhoc_inspect {
        let prov_root = xcloom_asc::default_provisioning_cache_dir();
        let team_opt = (!req.team_id.trim().is_empty()).then(|| req.team_id.trim().to_string());
        match xcloom_asc::resolve_local_signing_bundle(&xcloom_asc::LocalSigningResolveRequest {
            cache_root: prov_root,
            team_id: team_opt,
            channel: xcloom_sign::ProfileChannel::Development,
            bundle_ids: Vec::new(),
            required_device_udid: None,
            entitlements_by_bundle_id: std::collections::BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        }) {
            Ok(bundle) => (bundle.load_signing_material(None)?, Some(bundle.team_id)),
            Err(_) => {
                bail!(
                    "XCLOOM-DIRECT-SIGNING: `xcloom hot --platform ios` requires cached development credentials (`xcloom sign import-keychain --team-id <TEAM_ID>`) or `--p12`/`--cert`+`--key`"
                );
            }
        }
    } else {
        (SigningMaterial::AdHoc, None)
    };
    let eff_team = if !req.team_id.trim().is_empty() {
        req.team_id.trim().to_string()
    } else if let Some(t) = store_team {
        t
    } else {
        mat.certificate_team_id().unwrap_or_default()
    };
    Ok((mat, eff_team))
}

pub(crate) fn build_fallback_local_build_options(
    req: &HotReloadRequest,
    repo_real: &Path,
    scheme: &str,
    build_plat: &str,
    team_id: &str,
) -> Result<LocalBuildOptions> {
    let engine = resolve_local_build_engine(req.engine.as_deref())?;
    let mut extra_xcode_args = hot_ready_extra_xcode_args();
    if let Some(ref dev_dir) = req.developer_dir
        && !dev_dir.as_os_str().is_empty()
    {
        extra_xcode_args.push(format!("DEVELOPER_DIR={}", dev_dir.display()));
    }
    let p12_password = if req.signing.p12.is_some() {
        std::env::var(&req.signing.p12_password_env).unwrap_or_default()
    } else {
        String::new()
    };
    Ok(LocalBuildOptions {
        repo_dir: repo_real.to_path_buf(),
        mode: "build".to_string(),
        scheme: scheme.to_string(),
        platform: build_plat.to_string(),
        team_id: team_id.to_string(),
        p12_path: req.signing.p12.clone(),
        p12_password,
        cert_path: req.signing.cert.clone(),
        key_path: req.signing.key.clone(),
        cert_chain_path: req.signing.chain.clone(),
        adhoc_inspect: req.adhoc_inspect,
        cloned_source_packages_dir: req.cloned_source_packages_dir.clone(),
        extra_xcode_args,
        quiet: true,
        engine,
        hot_ready: true,
        ..Default::default()
    })
}

pub(super) struct FallbackRebuildCtx<'a> {
    pub(super) req: &'a HotReloadRequest,
    pub(super) repo_real: &'a Path,
    pub(super) scheme: &'a str,
    pub(super) platform: &'a str,
    pub(super) udid: Option<&'a str>,
    pub(super) hot_port: u16,
    pub(super) team_id: &'a str,
    pub(super) started: Instant,
}

pub(super) async fn run_fallback_incremental_rebuild(
    ctx: &FallbackRebuildCtx<'_>,
    mut diagnostics: Vec<CompilerDiagnostic>,
) -> Result<HotReloadResponse> {
    let build_plat = if ctx.platform.trim().is_empty() {
        "ios-simulator"
    } else {
        ctx.platform.trim()
    };
    // Find the simulator to relaunch on before rebuilding: with no running app there is nothing
    // to reload, so say so at once rather than after a rebuild nobody can see.
    let picked_udid;
    let udid = if build_plat.eq_ignore_ascii_case("ios-simulator") {
        match pick_reload_simulator(ctx.udid, &booted_simulator_udids()) {
            Ok(u) => {
                picked_udid = u;
                Some(picked_udid.as_str())
            }
            Err(reason) => {
                return Ok(HotReloadResponse {
                    ms: round_ms(ctx.started.elapsed()),
                    diagnostics,
                    reason: Some(reason),
                    reloaded: Some(false),
                    ..Default::default()
                });
            }
        }
    } else {
        ctx.udid
    };
    let build_opts = build_fallback_local_build_options(
        ctx.req,
        ctx.repo_real,
        ctx.scheme,
        build_plat,
        ctx.team_id,
    )?;
    let fallback_variant = build_opts.effective_build_variant();
    let res = xcloom_worker::run_local_pipeline(build_opts).await?;

    let succeeded = res["status"].as_str() == Some("succeeded");
    if let Ok(build_diags) =
        serde_json::from_value::<Vec<CompilerDiagnostic>>(res["diagnostics"].clone())
    {
        diagnostics.extend(build_diags);
    }
    if !succeeded {
        if diagnostics.is_empty() {
            diagnostics.push(CompilerDiagnostic {
                severity: "error".into(),
                file: None,
                line: None,
                column: None,
                message: res["error"]
                    .as_str()
                    .or_else(|| res["error"]["message"].as_str())
                    .unwrap_or("fallback incremental build failed")
                    .to_string(),
                snippet: None,
            });
        }
        return Ok(HotReloadResponse {
            ms: round_ms(ctx.started.elapsed()),
            diagnostics,
            fallback_rebuilt: true,
            reason: Some("fallback incremental rebuild failed".to_string()),
            reloaded: Some(false),
            ..Default::default()
        });
    }

    let app_path = res["app_path"].as_str().map(PathBuf::from);
    let mut bundle_id = String::new();
    let mut relaunched = false;
    let mut install_mode: Option<String> = None;
    let mut install_error: Option<String> = None;
    // A booted simulator is the target only of a simulator build: never a phone's or the Mac's.
    let effective_udid = fallback_simulator_udid(build_plat, udid, resolve_single_booted_sim_udid);
    let mut device_id: Option<String> = None;

    let existing_session = load_hot_session_state(ctx.repo_real);
    let had_resource_overlays = existing_session
        .as_ref()
        .is_some_and(|s| !s.session_modified_resources.is_empty() || s.needs_cumulative_repush);
    let mut overlay_reset_ok = false;
    let mut post_reset_warning: Option<String> = None;

    if let Some(ref app_p) = app_path {
        let reset_target = crate::hot_resource_reload::HotFallbackResetTarget {
            req: ctx.req,
            repo_real: ctx.repo_real,
            platform: build_plat,
            udid: effective_udid.as_deref(),
            hot_port: ctx.hot_port,
            session: existing_session.as_ref(),
        };
        // Clear persisted A2 resource overlays before reinstall while the old process is live so
        // resource-only fallback rebuilds with unchanged Mach-O LC_UUID never replay stale layers.
        let pre_reset_ok = crate::hot_resource_reload::reset_hot_resources_for_fallback(
            &reset_target,
            Duration::from_secs(2),
            1,
        )
        .await
        .is_ok();
        overlay_reset_ok = pre_reset_ok;
        let info_p = if app_p.join("Info.plist").is_file() {
            app_p.join("Info.plist")
        } else {
            app_p.join("Contents").join("Info.plist")
        };
        bundle_id = read_plist_preserving_format(&info_p)
            .ok()
            .and_then(|(pl, _)| {
                pl.get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .map(String::from)
            })
            .unwrap_or_default();

        if build_plat.eq_ignore_ascii_case("ios-simulator") {
            if let (Some(sim_udid), false) = (&effective_udid, bundle_id.is_empty()) {
                let report =
                    devux::sim_delta_install::install_on_simulator(sim_udid, &bundle_id, app_p)?;
                install_mode = Some(report.install_mode.as_str().to_string());
                let agent_env = simulator_hot_agent_env(ctx.hot_port)?;
                let st = xcloom_core::simctl_runner::SimctlCommand::launch_terminating(
                    sim_udid, &bundle_id,
                )
                .envs(agent_env)
                .status()
                .context("relaunching simulator app after fallback rebuild")?;
                if !st.success() {
                    bail!("simctl launch failed for {bundle_id} on {sim_udid} after rebuild");
                }
                relaunched = true;
            }
        } else if build_plat.eq_ignore_ascii_case("macos") {
            relaunch_macos_hot_app(app_p, ctx.hot_port)?;
            relaunched = true;
        } else if is_device_platform(build_plat) && !bundle_id.is_empty() {
            // A structural edit for a phone: install the rebuilt app over USB (devicectl) and
            // relaunch it; a tunnel app re-pairs with its saved device key.
            match install_and_relaunch_on_device(udid, app_p, &bundle_id) {
                Ok(device) => {
                    device_id = Some(device);
                    relaunched = true;
                }
                Err(err) => install_error = Some(format!("{err:#}")),
            }
        }
        if relaunched && !pre_reset_ok && had_resource_overlays {
            match crate::hot_resource_reload::reset_hot_resources_for_fallback(
                &reset_target,
                Duration::from_secs(3),
                3,
            )
            .await
            {
                Ok(()) => overlay_reset_ok = true,
                Err(err) => {
                    post_reset_warning = Some(format!(
                        "rebuilt and relaunched, but clearing persisted resource overlay failed ({err:#})"
                    ));
                }
            }
        }
    }

    let reset_confirmed = !had_resource_overlays || (relaunched && overlay_reset_ok);
    let mut next_state = build_fallback_hot_session_state(
        existing_session.as_ref(),
        reset_confirmed,
        FallbackHotSessionMeta {
            scheme: ctx.scheme,
            build_plat,
            bundle_id,
            app_path,
            udid: effective_udid.clone().or(device_id),
            hot_port: ctx.hot_port,
        },
    );
    next_state.build_variant = Some(fallback_variant);
    save_hot_session_state(ctx.repo_real, &next_state);

    // A phone's screen is not reachable from here, and nothing relaunched has nothing to show.
    let simulator = build_plat.eq_ignore_ascii_case("ios-simulator");
    let (screenshot_path, visible_text) = if relaunched && !is_device_platform(build_plat) {
        capture_screenshot_and_visible_text(
            ctx.repo_real,
            effective_udid.as_deref(),
            simulator,
            ctx.hot_port,
            ctx.req.screenshot,
        )
    } else {
        (None, Vec::new())
    };

    let (mut ok, mut reason) = fallback_rebuild_outcome(build_plat, relaunched);
    if let (Some(r), Some(err)) = (reason.as_mut(), install_error) {
        r.push_str(&format!(" ({err})"));
    }
    if let Some(warn) = post_reset_warning {
        ok = false;
        match reason.as_mut() {
            Some(r) => r.push_str(&format!("; {warn}")),
            None => reason = Some(warn),
        }
    }
    Ok(HotReloadResponse {
        ok,
        ms: round_ms(ctx.started.elapsed()),
        screenshot_path,
        visible_text,
        diagnostics,
        fallback_rebuilt: true,
        reason,
        reloaded: Some(relaunched),
        install_mode,
        ..Default::default()
    })
}

pub(super) fn zero_rebound_diagnostic(
    res: &DirectHotPatchResult,
    is_hook: bool,
    location: &str,
) -> CompilerDiagnostic {
    let src_txt = fs::read_to_string(&res.source_file).unwrap_or_default();
    let mut diag =
        xcloom_canvas::check_zero_rebound_warning(Some(&res.source_file), &src_txt, &res.module_name, 0)
            .unwrap_or_else(|| CompilerDiagnostic {
                severity: "error".into(),
                file: Some(res.source_file.display().to_string()),
                line: None,
                column: None,
                message: format!(
                    "hot-patch loaded into running app{location}, but 0 symbols were rebound for module '{}'; rebuild with `xcloom dev` (`-enable-implicit-dynamic` / `-Wl,-interposable`)",
                    res.module_name
                ),
                snippet: None,
            });
    if !is_hook {
        diag.severity = "error".into();
    }
    diag
}

/// Deliver a compiled patch to a physical iOS device through a tunnel room created on this host.
/// `ok` is true only with the device's encrypted load receipt; without a room the result is an
/// explicit "unsupported", never a loopback delivery to the Mac.
pub(super) async fn deliver_ios_device_patch(
    req: &HotReloadRequest,
    room: Option<&str>,
    res: DirectHotPatchResult,
    diagnostics: Vec<CompilerDiagnostic>,
    started: Instant,
) -> HotReloadResponse {
    deliver_ios_device_patch_at(
        req,
        room,
        res,
        diagnostics,
        started,
        &crate::tunnel_cli::TunnelStatePaths::home(),
        xcloom_sim::tunnel_client::DEFAULT_DEVICE_ACK_TIMEOUT,
    )
    .await
}

pub(crate) async fn deliver_ios_device_patch_at(
    req: &HotReloadRequest,
    room: Option<&str>,
    res: DirectHotPatchResult,
    mut diagnostics: Vec<CompilerDiagnostic>,
    started: Instant,
    paths: &crate::tunnel_cli::TunnelStatePaths,
    ack_timeout: Duration,
) -> HotReloadResponse {
    let mut out = HotReloadResponse {
        reloaded: Some(false),
        dylib_path: Some(res.dylib_path.clone()),
        module_name: Some(res.module_name.clone()),
        compiled_files: res.compiled_files.clone(),
        ..Default::default()
    };
    let no_prompt = |_: &str, _: &str| None;
    let confirm: &dyn Fn(&str, &str) -> Option<bool> = if req.device_tunnel.interactive {
        &crate::tunnel_cli::pairing::tty_confirm_device
    } else {
        &no_prompt
    };
    let outcome: Result<Value> = async {
        let Some(room) = room.map(str::trim).filter(|r| !r.is_empty()) else {
            bail!(
                "XCLOOM-HOT-DEVICE-UNSUPPORTED: platform=ios reaches a physical device only through an E2EE tunnel room, and this repo has none: the Mac's loopback hot agent port cannot reach a phone. Run `xcloom dev --device tunnel --cloudflare` (it pairs the app and saves the room for `xcloom hot`), or pass `--room-id` (MCP `room_id`) of a room from `xcloom tunnel start`"
            );
        };
        if let Some(url) = crate::tunnel_cli::saved_room_device_relay_url(paths, room) {
            crate::tunnel_cli::ensure_device_reachable_relay(&url, "`xcloom hot --platform ios`")?;
        }
        let opts = crate::tunnel_cli::TunnelPushOptions {
            dylib_path: res.dylib_path.clone(),
            room_id: Some(room.to_string()),
            accept_device: req.device_tunnel.accept_device.clone(),
            ..Default::default()
        };
        crate::tunnel_cli::push_dylib_with(&opts, paths, Some(ack_timeout), confirm).await
    }
    .await;
    match outcome {
        Ok(v) if v["confirmed"].as_bool() == Some(true) => {
            let swift = v["rebound_swift"].as_u64().unwrap_or(0) as usize;
            let objc = v["rebound_objc"].as_u64().unwrap_or(0) as usize;
            let total_rebound = swift + objc;
            if total_rebound == 0 && !res.compiled_files.is_empty() {
                let diag = zero_rebound_diagnostic(&res, req.hook, " on device");
                let msg = diag.message.clone();
                diagnostics.push(diag);
                out.ok = req.hook;
                out.reloaded = Some(false);
                out.rebound_swift = Some(0);
                out.rebound_objc = Some(0);
                out.rebound_symbols = Some(0);
                out.reason = Some(msg);
            } else {
                out.ok = true;
                out.reloaded = Some(true);
                out.rebound_swift = Some(swift);
                out.rebound_objc = Some(objc);
                out.rebound_symbols = Some(total_rebound);
                if req.screenshot {
                    let active_room = v["room_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| room.map(str::trim).filter(|s| !s.is_empty()));
                    if let Some(rid) = active_room {
                        let tun_opts = crate::device_cli::tunnel_ctl::TunnelDeviceOptions {
                            room_id: rid.to_string(),
                            accept_device: req.device_tunnel.accept_device.clone(),
                            ack_timeout,
                        };
                        capture_device_tunnel_post_reload(
                            &req.repo,
                            &tun_opts,
                            paths,
                            confirm,
                            &mut out,
                            &mut diagnostics,
                        )
                        .await;
                    }
                }
            }
        }
        Ok(_) => {
            out.ok = req.hook;
            out.reason = Some("the device did not confirm loading the patch".to_string());
        }
        Err(e) => {
            let msg = format!("{e:#}");
            diagnostics.push(CompilerDiagnostic {
                severity: "error".into(),
                file: Some(res.source_file.display().to_string()),
                line: None,
                column: None,
                message: msg.clone(),
                snippet: None,
            });
            out.ok = req.hook;
            out.reason = Some(msg);
        }
    }
    out.diagnostics = diagnostics;
    out.ms = round_ms(started.elapsed());
    out
}

async fn capture_device_tunnel_post_reload(
    repo: &Path,
    tun_opts: &crate::device_cli::tunnel_ctl::TunnelDeviceOptions,
    paths: &crate::tunnel_cli::TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
    out: &mut HotReloadResponse,
    diagnostics: &mut Vec<CompilerDiagnostic>,
) {
    let repo_base = crate::project_detect::rebase_to_native_ios_subdir(
        fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf()),
    );
    let out_path = repo_base.join(HOT_SCREENSHOT_REL_PATH);
    match crate::device_cli::tunnel_ctl::execute_tunnel_screenshot_at(
        tun_opts, &out_path, paths, confirm,
    )
    .await
    {
        Ok(_) if out_path.is_file() => out.screenshot_path = Some(out_path),
        Ok(_) => diagnostics.push(CompilerDiagnostic {
            severity: "warning".into(),
            file: None,
            line: None,
            column: None,
            message: "device tunnel screenshot command succeeded without writing a PNG file"
                .to_string(),
            snippet: None,
        }),
        Err(err) => diagnostics.push(CompilerDiagnostic {
            severity: "warning".into(),
            file: None,
            line: None,
            column: None,
            message: format!("capturing post-reload screenshot over tunnel failed: {err:#}"),
            snippet: None,
        }),
    }
    if let Ok(tree_val) =
        crate::device_cli::tunnel_ctl::execute_tunnel_tree_at(tun_opts, paths, confirm).await
    {
        extract_visible_text_from_value(&tree_val, &mut out.visible_text);
    }
}
