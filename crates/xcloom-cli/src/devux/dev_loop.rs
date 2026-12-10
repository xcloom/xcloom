//! `xcloom dev`: initial build and launch, then the watch loop that hot-patches Swift edits into
//! the running app and rebuilds when an edit cannot be patched.

use super::{
    derived_products_subdir, dev_replay, dev_tunnel, discover_swift_search_flags,
    finalize_layout_rebuild_report, has_explicit_xcode_container, infer_swift_module_name,
    is_watchable_resource_path, keychain_sign, lease_sim_for_run_with_plan,
    physical_device_selector, prepare_dev_hot_agent_env, prepare_dev_tunnel,
    push_dev_patch_over_tunnel, resolve_sdk_and_triple_for_target, run_helpers,
    snapshot_source_digests, snapshot_xcstrings_bytes, ChildKillGuard, DevTunnel,
};

use super::sim_delta_install::{self, InstallReport};
use crate::hot_reload_cli::HotSessionState;
use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use xcloom_canvas::{
    check_zero_rebound_warning, default_canvas_bind_addr, detect_stored_property_layout_change,
    discover_module_swift_sources, extract_mirrored_swift_flags, serve_canvas_with_state,
    try_compile_hot_patch_with_module_sources, CanvasServerState, HotPatchCompileRequest,
    StoredLayoutCheck, DEFAULT_CANVAS_PORT,
};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_direct::DirectHotPatchResult;
use xcloom_sign::SigningMaterial;
use xcloom_sim::{
    compile_and_sign_device_hot_patch, device_install_app, device_launch_app_with_env,
    sim_install_app, DeviceHotPatchOptions,
};
use xcloom_worker::{run_local_pipeline, LocalBuildOptions};

#[derive(Args, Clone)]
pub struct DevArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Project directory containing the Xcode project, workspace or Package.swift"
    )]
    pub repo: PathBuf,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Xcode scheme to build (detected automatically when omitted)"
    )]
    pub scheme: String,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Xcode build configuration override (e.g. Staging, Release; defaults to .xcloom.json / .xcscheme)"
    )]
    pub configuration: String,
    #[arg(
        long,
        default_value = "sim",
        help = "Target device: sim | macos | physical | tunnel | <physical_or_simulator_udid>"
    )]
    pub device: String,
    #[arg(
        long,
        help = "Watch `.swift` and `.xcassets` files (`200ms` poll) and hot-reload edits. On by default; needed only with --canvas, which otherwise turns watching off"
    )]
    pub watch: bool,
    #[cfg_attr(
        feature = "studio-ui",
        arg(long, help = "Launch XCLoom Canvas Studio side-by-side")
    )]
    #[cfg_attr(
        not(feature = "studio-ui"),
        arg(
            long,
            help = "Launch the headless XCLoom Canvas HTTP/SSE server side-by-side"
        )
    )]
    pub canvas: bool,
    #[cfg_attr(
        feature = "studio-ui",
        arg(long, default_value_t = DEFAULT_CANVAS_PORT, help = "Canvas Studio HTTP port when `--canvas` is set")
    )]
    #[cfg_attr(
        not(feature = "studio-ui"),
        arg(long, default_value_t = DEFAULT_CANVAS_PORT, help = "Headless Canvas HTTP/SSE server port when `--canvas` is set")
    )]
    pub port: u16,
    #[arg(
        long = "hot-port",
        default_value_t = 8790,
        help = "Running app `XCLoomHotAgent` loopback port"
    )]
    pub hot_port: u16,
    #[arg(
        long = "runner-host",
        default_value = "127.0.0.1",
        help = "Physical device `DeviceRunnerClient` host for `--device physical`"
    )]
    pub runner_host: String,
    #[arg(
        long = "runner-port",
        default_value_t = xcloom_sim::physical_device::DEFAULT_HOT_AGENT_PORT,
        help = "Port of the app's `XCLoomHotAgent` on the phone for `--device physical` (reached over USB)"
    )]
    pub runner_port: u16,
    #[arg(
        long = "relay-url",
        help = "Edge relay HTTPS/HTTP base URL for `--device tunnel`"
    )]
    pub relay_url: Option<String>,
    #[arg(
        long = "room-id",
        help = "Pre-existing E2EE relay room ID for `--device tunnel`"
    )]
    pub room_id: Option<String>,
    #[arg(
        long = "room-token",
        help = "Pre-existing E2EE relay room capability token for `--device tunnel`"
    )]
    pub room_token: Option<String>,
    #[arg(
        long = "pair-secret",
        help = "Pairing secret for `--device tunnel` (>= 128 bits); default: a generated 256-bit secret"
    )]
    pub pair_secret: Option<String>,
    #[arg(
        long = "no-wait-ack",
        help = "`--device tunnel`: do not wait for the device's load receipt (reloads are then reported as unconfirmed)"
    )]
    pub no_wait_ack: bool,
    #[arg(
        long = "ack-timeout-secs",
        default_value_t = 20,
        help = "`--device tunnel`: seconds to wait for the device's load receipt"
    )]
    pub ack_timeout_secs: u64,
    #[arg(
        long,
        help = "Expose local `/v1/edge` relay via user-space `cloudflared` HTTP/2 quick tunnel"
    )]
    pub cloudflare: bool,
    #[arg(
        long = "team-id",
        default_value = "",
        hide_default_value = true,
        help = "Apple Team ID for physical-device in-memory `.dylib` CMS signing"
    )]
    pub team_id: String,
    #[arg(
        long,
        help = "Optional PKCS#12 (.p12) keystore for physical-device hot-patch signing"
    )]
    pub p12: Option<PathBuf>,
    #[arg(
        long = "p12-password-env",
        default_value = "XCLOOM_P12_PASSWORD",
        help = "Name of the environment variable that holds the --p12 password"
    )]
    pub p12_password_env: String,
    #[arg(
        long,
        help = "Optional X.509 signing certificate PEM/DER for physical-device hot-patch signing"
    )]
    pub cert: Option<PathBuf>,
    #[arg(
        long,
        help = "Optional private key PEM/DER for physical-device hot-patch signing"
    )]
    pub key: Option<PathBuf>,
    #[arg(
        long = "chain",
        alias = "cert-chain",
        help = "Optional intermediate CA certificate chain PEM/DER for physical-device signing"
    )]
    pub chain: Option<PathBuf>,
    #[arg(
        long = "max-events",
        help = "Optional bound on hot-reload events before exiting (useful for CI/tests)"
    )]
    pub max_events: Option<usize>,
    #[arg(
        long = "skip-initial-build",
        help = "Watch & compile hot-patches directly without initial xcodebuild"
    )]
    pub skip_initial_build: bool,
    #[arg(
        long,
        help = "Print one JSON object per event instead of human-readable progress"
    )]
    pub json: bool,
}

/// Programmatic, clap-free options for `xcloom dev` live hot-reload sessions.
///
/// Constructed via `DevOptions::from(&DevArgs)` for CLI runs or constructed directly by callers
/// such as `xcloom preview` composing OTA + Tunnel + Dev workflows.
#[derive(Debug, Clone)]
pub struct DevOptions {
    pub repo: PathBuf,
    pub scheme: String,
    pub configuration: String,
    pub device: String,
    pub watch: bool,
    pub canvas: bool,
    pub port: u16,
    pub hot_port: u16,
    pub runner_host: String,
    pub runner_port: u16,
    pub relay_url: Option<String>,
    pub room_id: Option<String>,
    pub room_token: Option<String>,
    pub pair_secret: Option<String>,
    pub no_wait_ack: bool,
    pub ack_timeout_secs: u64,
    pub cloudflare: bool,
    pub team_id: String,
    pub p12: Option<PathBuf>,
    pub p12_password_env: String,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub chain: Option<PathBuf>,
    pub max_events: Option<usize>,
    pub skip_initial_build: bool,
    pub json: bool,
}

impl From<&DevArgs> for DevOptions {
    fn from(args: &DevArgs) -> Self {
        Self {
            repo: args.repo.clone(),
            scheme: args.scheme.clone(),
            configuration: args.configuration.clone(),
            device: args.device.clone(),
            watch: args.watch,
            canvas: args.canvas,
            port: args.port,
            hot_port: args.hot_port,
            runner_host: args.runner_host.clone(),
            runner_port: args.runner_port,
            relay_url: args.relay_url.clone(),
            room_id: args.room_id.clone(),
            room_token: args.room_token.clone(),
            pair_secret: args.pair_secret.clone(),
            no_wait_ack: args.no_wait_ack,
            ack_timeout_secs: args.ack_timeout_secs,
            cloudflare: args.cloudflare,
            team_id: args.team_id.clone(),
            p12: args.p12.clone(),
            p12_password_env: args.p12_password_env.clone(),
            cert: args.cert.clone(),
            key: args.key.clone(),
            chain: args.chain.clone(),
            max_events: args.max_events,
            skip_initial_build: args.skip_initial_build,
            json: args.json,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DevSwiftChangeRoute {
    HotPatchDylib,
    FullRebuildAndReplay(StoredLayoutCheck),
}

/// Decide whether an edited `.swift` file can be hot-patched in `<200ms` via `dlopen` (`_$s...TX`)
/// or requires an incremental host rebuild + state replay due to a nominal stored-property layout change.
pub fn classify_dev_swift_change(old_swift: Option<&str>, new_swift: &str) -> DevSwiftChangeRoute {
    if let Some(prev) = old_swift {
        let check = detect_stored_property_layout_change(prev, new_swift);
        if check.requires_full_rebuild {
            return DevSwiftChangeRoute::FullRebuildAndReplay(check);
        }
    }
    DevSwiftChangeRoute::HotPatchDylib
}

/// Tracks the confirmed `LC_UUID` of the running `xcloom dev` host binary and whether a
/// rebuilt binary on disk failed to install/relaunch onto that host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DevHostBaselineState {
    pub running_host_uuid: Option<xcloom_core::edge_tunnel::patch_chain::BaselineUuid>,
    pub relaunch_pending: bool,
}

impl DevHostBaselineState {
    pub fn record_host_launched(
        &mut self,
        uuid: Option<xcloom_core::edge_tunnel::patch_chain::BaselineUuid>,
    ) {
        self.running_host_uuid = uuid;
        self.relaunch_pending = false;
    }

    pub fn record_rebuild_outcome(
        &mut self,
        report: &dev_tunnel::LayoutRebuildReport,
        rebuilt_uuid: Option<xcloom_core::edge_tunnel::patch_chain::BaselineUuid>,
    ) {
        if report.applied {
            self.running_host_uuid = rebuilt_uuid;
            self.relaunch_pending = false;
        } else if report.rebuilt {
            // Rebuild updated on-disk artifacts / hot-index.json while the running host remained
            // on the previous binary (`running_host_uuid` unchanged): block hot patches until a
            // rebuild + install + relaunch succeeds.
            self.relaunch_pending = true;
        }
    }
}

/// Decide the edit route with the Direct Engine's compiler + Mach-O binary ABI verifier taking
/// precedence whenever a Direct hot index covers the file and matches the running host's `LC_UUID`.
/// When a prior rebuild failed to install/relaunch (`host_state.relaunch_pending`), all edits
/// route to `FullRebuildAndReplay` so a hot patch compiled against the rebuilt binary is never
/// pushed into a stale running host. Pre-compile CST layout comparison (`classify_dev_swift_change`)
/// runs only when no matching Direct hot index covered the file (`direct == None`).
pub fn resolve_dev_swift_route(
    old_swift: Option<&str>,
    new_swift: &str,
    direct: Option<&Result<DirectHotPatchResult>>,
    host_state: &DevHostBaselineState,
) -> DevSwiftChangeRoute {
    if host_state.relaunch_pending {
        return DevSwiftChangeRoute::FullRebuildAndReplay(StoredLayoutCheck {
            requires_full_rebuild: true,
            reason: Some(
                "previous rebuild did not install/relaunch onto the running host; full rebuild and relaunch required"
                    .to_string(),
            ),
            ..StoredLayoutCheck::default()
        });
    }
    match direct {
        Some(Ok(dr)) if dr.requires_full_rebuild => {
            DevSwiftChangeRoute::FullRebuildAndReplay(StoredLayoutCheck {
                requires_full_rebuild: true,
                reason: Some(dr.rebuild_reason.clone().unwrap_or_else(|| {
                    "structural Swift change requires full rebuild".to_string()
                })),
                ..StoredLayoutCheck::default()
            })
        }
        Some(Ok(_)) | Some(Err(_)) => DevSwiftChangeRoute::HotPatchDylib,
        None => classify_dev_swift_change(old_swift, new_swift),
    }
}

/// Merge repository search flags (`-I`/`-F`) with mirrored compiler flags (`extract_mirrored_swift_flags`) without duplicates.
pub fn merge_dev_swift_flags(base_flags: &[String], mirrored_flags: &[String]) -> Vec<String> {
    let mut out = base_flags.to_vec();
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut seen_singles: BTreeSet<String> = BTreeSet::new();

    let record_slice = |slice: &[String],
                        pairs: &mut BTreeSet<(String, String)>,
                        singles: &mut BTreeSet<String>,
                        dst: &mut Vec<String>,
                        append: bool| {
        let mut i = 0usize;
        while i < slice.len() {
            let cur = &slice[i];
            if matches!(
                cur.as_str(),
                "-I" | "-F"
                    | "-L"
                    | "-D"
                    | "-framework"
                    | "-l"
                    | "-swift-version"
                    | "-package-name"
                    | "-target"
                    | "-default-isolation"
                    | "-enable-upcoming-feature"
                    | "-enable-experimental-feature"
                    | "-plugin-path"
            ) && i + 1 < slice.len()
            {
                let nxt = &slice[i + 1];
                let inserted = pairs.insert((cur.clone(), nxt.clone()));
                if append && inserted {
                    dst.push(cur.clone());
                    dst.push(nxt.clone());
                }
                i += 2;
            } else {
                let inserted = singles.insert(cur.clone());
                if append && inserted {
                    dst.push(cur.clone());
                }
                i += 1;
            }
        }
    };

    record_slice(
        base_flags,
        &mut seen_pairs,
        &mut seen_singles,
        &mut out,
        false,
    );
    record_slice(
        mirrored_flags,
        &mut seen_pairs,
        &mut seen_singles,
        &mut out,
        true,
    );
    out
}

fn snapshot_swift_sources(
    root: &Path,
    digests: &BTreeMap<PathBuf, [u8; 32]>,
) -> HashMap<PathBuf, String> {
    let _ = root;
    let mut out = HashMap::new();
    for p in digests.keys() {
        if p.extension().and_then(|e| e.to_str()) == Some("swift")
            && let Ok(txt) = fs::read_to_string(p)
        {
            out.insert(p.clone(), txt);
        }
    }
    out
}

/// Construct [`LocalBuildOptions`] for `xcloom dev` initial build and layout-change rebuilds,
/// forwarding `--configuration` and explicit signing flags (`--p12`, `--p12-password-env`,
/// `--cert`, `--key`, `--chain`) cleanly instead of dropping them on `--device physical`.
pub(crate) fn build_dev_local_build_options(
    args: &DevOptions,
    repo_real: &Path,
    build_plat: &str,
    effective_configuration: Option<String>,
    adhoc_inspect: bool,
) -> LocalBuildOptions {
    let p12_password = if args.p12.is_some() {
        std::env::var(&args.p12_password_env).unwrap_or_default()
    } else {
        String::new()
    };
    LocalBuildOptions {
        repo_dir: repo_real.to_path_buf(),
        mode: "build".into(),
        scheme: args.scheme.clone(),
        configuration: effective_configuration,
        platform: build_plat.into(),
        team_id: args.team_id.clone(),
        p12_path: args.p12.clone(),
        p12_password,
        cert_path: args.cert.clone(),
        key_path: args.key.clone(),
        cert_chain_path: args.chain.clone(),
        adhoc_inspect,
        extra_xcode_args: crate::hot_reload_cli::hot_ready_extra_xcode_args(),
        hot_ready: true,
        quiet: args.json,
        ..Default::default()
    }
}

/// 2. `< 200ms` Active Hot-Reload Watcher + Zero-Code HotAgent + Physical Device `<250ms` Reload (`xcloom dev`)
pub async fn run_dev_cmd(args: &DevArgs) -> Result<()> {
    run_dev_options(&DevOptions::from(args)).await
}

/// Programmatic entry point for `xcloom dev`, decoupled from clap [`DevArgs`].
pub async fn run_dev_options(args: &DevOptions) -> Result<()> {
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        crate::project_detect::resolve_repo_dir(&args.repo)?,
    );
    let vcfg = XCLoomRepoConfig::load_optional(&repo_real)?.unwrap_or_default();
    // Without a project there is nothing to build or watch: fail before writing anything
    // (`.xcloom/dev-patches`) or entering the watch loop, which would otherwise never end.
    crate::project_detect::require_local_project(&repo_real, Some(&vcfg), "dev")?;
    let has_xcode_proj = !vcfg.workspace.is_empty()
        || !vcfg.project.is_empty()
        || has_explicit_xcode_container(&repo_real);
    let is_pure_spm = repo_real.join("Package.swift").is_file() && !has_xcode_proj;
    let dev_lower = args.device.trim().to_ascii_lowercase();
    let is_tunnel_device = matches!(dev_lower.as_str(), "tunnel" | "edge");
    let resolved_device_target = if is_tunnel_device {
        run_helpers::RunDeviceTarget::Physical {
            selector: "auto".to_string(),
        }
    } else {
        run_helpers::resolve_run_device_target(&args.device)
    };
    let is_physical_device = is_tunnel_device
        || matches!(
            resolved_device_target,
            run_helpers::RunDeviceTarget::Physical { .. }
        );
    let is_macos_target = !is_physical_device
        && (matches!(resolved_device_target, run_helpers::RunDeviceTarget::MacOs)
            || vcfg.platform.eq_ignore_ascii_case("macos")
            || is_pure_spm);
    let container_path = run_helpers::discover_repo_container_path(&repo_real, Some(&vcfg));
    let scheme_hint = (!args.scheme.trim().is_empty())
        .then_some(args.scheme.trim())
        .or_else(|| (!vcfg.scheme.trim().is_empty()).then_some(vcfg.scheme.trim()));
    let confine_root = run_helpers::resolve_cli_confine_root(
        &repo_real,
        container_path.as_deref(),
        Some(&vcfg),
        false,
    );
    let effective_configuration = run_helpers::resolve_cli_configuration(
        &args.configuration,
        Some(&vcfg),
        container_path.as_deref(),
        scheme_hint,
        "build",
        Some(&confine_root),
    );

    let (sdk_path, target_triple) = resolve_sdk_and_triple_for_target(is_macos_target);
    let sdk_opt_ref = (!sdk_path.is_empty()).then(|| Path::new(sdk_path.as_str()));

    let mut built_app_dir: Option<PathBuf> = None;
    let mut active_sim_udid: Option<String> = None;
    let mut active_bundle_id = String::new();
    let mut _sim_lease_guard: Option<xcloom_sim::lease::HeldLease> = None;
    let mut _bg_child_guard: Option<ChildKillGuard> = None;

    // SIGINT / SIGTERM / SIGHUP all end the session through the normal return path, so Drop
    // reaps the local relay, the cloudflared child, and simulator leases.
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    {
        let s = shutdown.clone();
        tokio::spawn(async move {
            crate::edge_cli::wait_for_shutdown_signal().await;
            s.notify_one();
        });
    }

    // The tunnel room must exist before the app is launched: its configuration is handed to the
    // app through the launch environment.
    let mut dev_tunnel: Option<DevTunnel> = if is_tunnel_device {
        Some(prepare_dev_tunnel(args).await?)
    } else {
        None
    };
    let tunnel_launch_env: Vec<(String, String)> = dev_tunnel
        .as_ref()
        .map(|t| t.pair.device_env_vars(true))
        .unwrap_or_default();
    // `--device physical`: the app's agent accepts only the token it is launched with
    // (`XCLOOM_RUNNER_TOKEN` when the app was launched outside xcloom).
    let agent_token = std::env::var("XCLOOM_RUNNER_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(xcloom_sim::runtime_launch::generate_runner_token);
    let tunnel_launch_env = if is_physical_device && !is_tunnel_device {
        xcloom_sim::physical_device::agent_launch_env(&agent_token, args.runner_port)
    } else {
        tunnel_launch_env
    };
    if let Some(ref t) = dev_tunnel {
        crate::hot_reload_cli::save_dev_tunnel_hot_session_room(
            &repo_real,
            &args.scheme,
            args.hot_port,
            &t.room_id,
        );
        if args.json {
            let event = dev_tunnel::tunnel_room_ready_event(
                t,
                &crate::edge_cli::TunnelStatePaths::home().rooms_dir,
                !args.no_wait_ack,
            )?;
            crate::emit_json_line(serde_json::to_string_pretty(&event)?);
        } else {
            println!(
                "xcloom dev (tunnel): E2EE room {} ready at {}",
                t.room_id, t.pair.relay_url
            );
            println!("  The app receives the pairing config at launch; to pair a running app instead, open:");
            println!("  {}", t.pair.pair_url);
        }
    }

    let mut host_baseline = DevHostBaselineState::default();
    if !args.skip_initial_build && std::env::consts::OS == "macos" {
        if is_pure_spm {
            let built = build_pure_spm(args, &repo_real, effective_configuration.clone()).await;
            if let Err(stderr) = &built {
                let message = format!("initial `swift build` failed:\n{}", stderr.trim());
                let report = json!({
                    "status": "failed",
                    "mode": "build",
                    "engine": "swift build",
                    "scheme": args.scheme.trim(),
                    "platform": "macos",
                    "diagnostics": xcloom_core::diagnostics::parse_xcode_diagnostics(
                        &message,
                        Some(&repo_real),
                        50,
                    ),
                    "error": message,
                });
                return Err(crate::build_flow::local_build_failure(
                    report, args.json, None,
                ));
            }
            if let Ok(built) = built {
                if let PureSpmBuild::Direct(ref exe) = built {
                    // Patches find the package's modules next to the linked executable.
                    built_app_dir = Some(exe.clone());
                }
                if let Some(child) =
                    spawn_pure_spm(&built, &repo_real, &args.scheme, sdk_opt_ref, args.hot_port)?
                {
                    _bg_child_guard = Some(ChildKillGuard { child });
                    host_baseline.record_host_launched(
                        built_app_dir
                            .as_deref()
                            .and_then(crate::hot_reload_cli::resolve_app_or_exec_uuid),
                    );
                    refresh_hot_session(&repo_real, built_app_dir.as_deref(), || {
                        pure_spm_session(args)
                    });
                }
            }
        } else if has_xcode_proj {
            let build_plat = if is_physical_device {
                "ios"
            } else if is_macos_target {
                "macos"
            } else {
                "ios-simulator"
            };
            let dev_team_hint = if !args.team_id.trim().is_empty() {
                args.team_id.as_str()
            } else {
                vcfg.team_id.as_str()
            };
            let kc_fallback = is_physical_device
                && args.p12.is_none()
                && args.cert.is_none()
                && keychain_sign::is_local_keychain_ios_fallback_candidate(dev_team_hint);
            let res = xcloom_worker::run_local_pipeline(build_dev_local_build_options(
                args,
                &repo_real,
                build_plat,
                effective_configuration.clone(),
                kc_fallback,
            ))
            .await
            .map_err(crate::build_flow::build_failure_error)?;
            if res["status"].as_str() != Some("succeeded") {
                return Err(crate::build_flow::local_build_failure(res, args.json, None));
            }
            if let Some(ap) = res["app_path"].as_str() {
                let app_p = PathBuf::from(ap);
                let info_p = if app_p.join("Info.plist").is_file() {
                    app_p.join("Info.plist")
                } else {
                    app_p.join("Contents").join("Info.plist")
                };
                let bundle_id = read_plist_preserving_format(&info_p)
                    .ok()
                    .and_then(|(pl, _)| {
                        pl.get("CFBundleIdentifier")
                            .and_then(|v| v.as_string())
                            .map(String::from)
                    })
                    .unwrap_or_default();
                active_bundle_id = bundle_id.clone();

                if is_physical_device {
                    let phys_sel =
                        physical_device_selector(is_tunnel_device, &dev_lower, &args.device);
                    let resolved_udid = xcloom_sim::resolve_physical_device_id(phys_sel)?;
                    let _ = keychain_sign::sign_physical_app_if_needed(
                        &app_p,
                        &bundle_id,
                        dev_team_hint,
                        Some(&resolved_udid),
                        args.json,
                    )?;
                    device_install_app(&resolved_udid, &app_p)?;
                    if !bundle_id.is_empty() {
                        device_launch_app_with_env(
                            &resolved_udid,
                            &bundle_id,
                            &[],
                            &tunnel_launch_env,
                        )?;
                    }
                } else if is_macos_target {
                    let agent_env = prepare_dev_hot_agent_env(
                        ApplePlatform::MacOs,
                        sdk_opt_ref,
                        args.hot_port,
                    )?;
                    let mut open_cmd = Command::new("/usr/bin/open");
                    open_cmd.arg("-g");
                    for (k, v) in &agent_env {
                        open_cmd.args(["--env", &format!("{k}={v}")]);
                    }
                    open_cmd
                        .arg(&app_p)
                        .status()
                        .context("launching macOS host .app with libXCLoomHotAgent.dylib")?;
                } else if !bundle_id.is_empty() {
                    let dev_trimmed = args.device.trim();
                    let dev_is_generic = dev_trimmed.is_empty()
                        || dev_trimmed.eq_ignore_ascii_case("sim")
                        || dev_trimmed.eq_ignore_ascii_case("simulator");
                    let explicit_udid = (!dev_is_generic).then_some(dev_trimmed);
                    let sim_defaults = run_helpers::merge_sim_repo_defaults(
                        explicit_udid,
                        None,
                        None,
                        None,
                        false,
                        Some(&vcfg),
                    );
                    let resolved_slim = xcloom_sim::resolve_slim_plan(
                        xcloom_sim::SlimPlanInputs::for_app(&app_p, sim_defaults.stock),
                    );
                    if !args.json {
                        for w in &resolved_slim.warnings {
                            eprintln!("xcloom: {w}");
                        }
                    }
                    let (device_query, runtime_filter, min_os, slim) =
                        resolve_dev_sim_lease_params(&args.device, &sim_defaults);
                    let lease = lease_sim_for_run_with_plan(
                        device_query,
                        runtime_filter,
                        min_os,
                        slim,
                        resolved_slim.plan,
                        1800,
                        None,
                    )?;
                    let udid = lease.udid.clone();
                    _sim_lease_guard = Some(xcloom_sim::lease::HeldLease::new(&lease));
                    active_sim_udid = Some(udid.clone());
                    sim_install_app(&udid, &app_p)?;
                    let agent_env = prepare_dev_hot_agent_env(
                        ApplePlatform::IosSimulator,
                        sdk_opt_ref,
                        args.hot_port,
                    )?;
                    let st = xcloom_core::simctl_runner::SimctlCommand::launch(&udid, &bundle_id)
                        .envs(agent_env)
                        .status()
                        .context("launching simulator host .app with libXCLoomHotAgent.dylib")?;
                    if !st.success() {
                        bail!("simctl launch failed for {bundle_id} on {udid}");
                    }
                }
                let dev_build_variant = build_dev_local_build_options(
                    args,
                    &repo_real,
                    build_plat,
                    effective_configuration.clone(),
                    false,
                )
                .effective_build_variant();
                crate::hot_reload_cli::save_hot_session_state(
                    &repo_real,
                    &crate::hot_reload_cli::HotSessionState {
                        scheme: args.scheme.clone(),
                        platform: build_plat.to_string(),
                        bundle_id: active_bundle_id.clone(),
                        app_path: Some(app_p.clone()),
                        udid: active_sim_udid.clone(),
                        hot_port: args.hot_port,
                        room_id: dev_tunnel.as_ref().map(|t| t.room_id.clone()),
                        updated_unix: 0,
                        sim_lease_token: None,
                        build_variant: Some(dev_build_variant),
                        ..Default::default()
                    },
                );
                host_baseline
                    .record_host_launched(crate::hot_reload_cli::resolve_app_or_exec_uuid(&app_p));
                built_app_dir = Some(app_p);
            }
        }
    } else if args.skip_initial_build {
        host_baseline.running_host_uuid = crate::hot_reload_cli::load_hot_session_state(&repo_real)
            .and_then(|s| s.app_path)
            .as_deref()
            .and_then(crate::hot_reload_cli::resolve_app_or_exec_uuid);
    }

    if args.canvas {
        let state = CanvasServerState::from_repo(&repo_real, None)?;
        let addr = default_canvas_bind_addr(args.port);
        if !args.json {
            #[cfg(feature = "studio-ui")]
            println!("xcloom dev: Canvas Studio live at http://{addr}");
            #[cfg(not(feature = "studio-ui"))]
            println!("xcloom dev: headless Canvas HTTP/SSE server live at http://{addr}");
        }
        tokio::spawn(async move {
            let _ = serve_canvas_with_state(state, addr).await;
        });
    }

    // Watch by default unless `--canvas` was requested standalone without `--watch`
    let should_watch = args.watch || !args.canvas;
    if !should_watch {
        shutdown.notified().await;
        return Ok(());
    }
    if is_tunnel_device && built_app_dir.is_none() && !args.json {
        println!(
            "  App not launched by xcloom (--skip-initial-build or no Xcode project): launch the Debug app with the XCLOOM_* variables above, or open the pair URL on the device."
        );
    }

    let default_module =
        infer_swift_module_name(&repo_real, &args.scheme, built_app_dir.as_deref(), None);
    let patch_out_dir = repo_real.join(".xcloom").join("dev-patches");
    fs::create_dir_all(&patch_out_dir)?;
    let products_subdir = derived_products_subdir(
        effective_configuration
            .as_deref()
            .unwrap_or(&vcfg.configuration.resolve("build")),
        is_macos_target,
        is_physical_device,
    );
    let (extra_search_flags, all_search_inside_repo) = discover_swift_search_flags(
        &repo_real,
        &products_subdir,
        built_app_dir.as_deref().and_then(Path::parent),
    );

    let mut baseline = snapshot_source_digests(&repo_real);
    let mut swift_contents = snapshot_swift_sources(&repo_real, &baseline);
    let mut resource_watch =
        dev_replay::DevResourceWatchState::new(snapshot_xcstrings_bytes(&repo_real, &baseline));
    let physical_signing: Option<keychain_sign::DevPhysicalSigning> = if is_physical_device {
        Some(keychain_sign::resolve_dev_physical_signing(args, &vcfg)?)
    } else {
        None
    };
    let persistent_device_client = if is_physical_device && !is_tunnel_device {
        Some(xcloom_sim::physical_device::PhysicalAgentLink::open(
            physical_device_selector(false, &dev_lower, &args.device),
            &args.runner_host,
            args.runner_port,
            &agent_token,
        )?)
    } else {
        None
    };

    let mut patch_gen = 0u64;
    let mut events_handled = 0usize;

    if !args.json {
        println!(
            "xcloom dev: watching {} (`200ms` incremental poll, module={default_module}, target={})...",
            repo_real.display(),
            if is_tunnel_device {
                "arm64-apple-ios (tunnel-e2ee)"
            } else if is_physical_device {
                "arm64-apple-ios (physical)"
            } else {
                &target_triple
            }
        );
    }

    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
        }

        let current = snapshot_source_digests(&repo_real);
        let mut changed_swift = Vec::new();
        let mut changed_resources: Vec<xcloom_direct::DirectResourceChangeFile> = Vec::new();
        let mut changed_xcassets = false;

        for (path, digest) in &current {
            if baseline.get(path) != Some(digest) {
                if path.extension().and_then(|e| e.to_str()) == Some("swift") {
                    changed_swift.push(path.clone());
                } else if is_watchable_resource_path(path) {
                    if path.to_string_lossy().contains(".xcassets/") {
                        changed_xcassets = true;
                    }
                    changed_resources.push(xcloom_direct::DirectResourceChangeFile {
                        path: path.clone(),
                        is_deletion: false,
                        previous_xcstrings_json: None,
                    });
                }
            }
        }
        for old_path in baseline.keys() {
            if !current.contains_key(old_path) && is_watchable_resource_path(old_path) {
                if old_path.to_string_lossy().contains(".xcassets/") {
                    changed_xcassets = true;
                }
                changed_resources.push(xcloom_direct::DirectResourceChangeFile {
                    path: old_path.clone(),
                    is_deletion: true,
                    previous_xcstrings_json: None,
                });
            }
        }
        // Advance `baseline` immediately for non-resource changes (Swift, etc.), but hold
        // `changed_resources` entries at their prior baseline until resource delivery or rebuild
        // confirms they took effect.
        let mut next_baseline = current.clone();
        for ch in &changed_resources {
            if let Some(old_digest) = baseline.get(&ch.path) {
                next_baseline.insert(ch.path.clone(), *old_digest);
            } else {
                next_baseline.remove(&ch.path);
            }
        }
        baseline = next_baseline;

        for swift_file in changed_swift {
            patch_gen += 1;
            let new_src = fs::read_to_string(&swift_file).unwrap_or_default();
            let mut patch_succeeded = false;

            let file_module = infer_swift_module_name(
                &repo_real,
                &args.scheme,
                built_app_dir.as_deref(),
                Some(&swift_file),
            );
            let mirrored = extract_mirrored_swift_flags(&repo_real, &swift_file);
            let merged_flags = merge_dev_swift_flags(&extra_search_flags, &mirrored);

            // Compile through the direct engine's hot index first whenever one covers this file
            // so the real compiler + Mach-O binary ABI verifier decides `requires_full_rebuild`
            // without pre-compile CST heuristics short-circuiting everyday SwiftUI edits.
            let t_direct = Instant::now();
            let (direct_plat, team, signing) = match physical_signing {
                Some(ref ps) => (
                    "ios",
                    ps.team_id().to_string(),
                    ps.compile_signing_material(),
                ),
                None if is_macos_target => ("macos", args.team_id.clone(), SigningMaterial::AdHoc),
                None => (
                    "ios-simulator",
                    args.team_id.clone(),
                    SigningMaterial::AdHoc,
                ),
            };
            let preferred_variant = if !args.skip_initial_build {
                Some(
                    build_dev_local_build_options(
                        args,
                        &repo_real,
                        direct_plat,
                        effective_configuration.clone(),
                        false,
                    )
                    .effective_build_variant(),
                )
            } else {
                crate::hot_reload_cli::load_hot_session_state(&repo_real)
                    .and_then(|s| s.build_variant)
            };
            let mut direct_res = if host_baseline.relaunch_pending
                || (!args.skip_initial_build && host_baseline.running_host_uuid.is_none())
            {
                None
            } else {
                crate::hot_reload_cli::try_compile_via_direct_hot_index(
                    crate::hot_reload_cli::DirectHotIndexCompileRequest {
                        repo_real: &repo_real,
                        swift_file: &swift_file,
                        scheme: &args.scheme,
                        platform: direct_plat,
                        team_id: &team,
                        signing_material: signing,
                        preferred_variant: preferred_variant.as_ref(),
                        expected_host_uuid: host_baseline.running_host_uuid.as_ref(),
                    },
                )
            };
            let route = resolve_dev_swift_route(
                swift_contents.get(&swift_file).map(String::as_str),
                &new_src,
                direct_res.as_ref(),
                &host_baseline,
            );

            if let DevSwiftChangeRoute::FullRebuildAndReplay(layout_check) = route {
                let t_reb = Instant::now();
                let mut rebuild_ok = false;
                let mut replayed_actions = 0usize;
                let rebuild_attempted = !args.skip_initial_build && std::env::consts::OS == "macos";
                let mut install_res: Option<std::result::Result<(), String>> = None;
                let mut relaunch_res: Option<std::result::Result<(), String>> = None;
                let mut install_report: Option<InstallReport> = None;

                if rebuild_attempted {
                    let replay_timeout = Duration::from_secs(args.ack_timeout_secs.clamp(1, 20));
                    if is_pure_spm {
                        let built =
                            build_pure_spm(args, &repo_real, effective_configuration.clone()).await;
                        rebuild_ok = built.is_ok();
                        if let Ok(built) = built {
                            if let PureSpmBuild::Direct(ref exe) = built {
                                built_app_dir = Some(exe.clone());
                            }
                            install_res = Some(Ok(()));
                            // Terminate previous SwiftPM host process before spawning rebuilt binary.
                            _bg_child_guard = None;
                            relaunch_res = Some(
                                match spawn_pure_spm(
                                    &built,
                                    &repo_real,
                                    &args.scheme,
                                    sdk_opt_ref,
                                    args.hot_port,
                                ) {
                                    Ok(Some(child)) => {
                                        _bg_child_guard = Some(ChildKillGuard { child });
                                        Ok(())
                                    }
                                    Ok(None) => Err(
                                        "rebuilt SwiftPM package, but no runnable executable was found to relaunch"
                                            .to_string(),
                                    ),
                                    Err(e) => Err(format!("{e:#}")),
                                },
                            );
                            if matches!(relaunch_res, Some(Ok(()))) {
                                refresh_hot_session(&repo_real, built_app_dir.as_deref(), || {
                                    pure_spm_session(args)
                                });
                                replayed_actions =
                                    dev_replay::replay_canvas_actions_for_dev_target(
                                        &repo_real,
                                        args.hot_port,
                                        false,
                                        None,
                                        None,
                                        None,
                                        replay_timeout,
                                    )
                                    .await;
                            }
                        }
                    } else if has_xcode_proj {
                        let build_plat = if is_physical_device {
                            "ios"
                        } else if is_macos_target {
                            "macos"
                        } else {
                            "ios-simulator"
                        };
                        let rebuild_kc = matches!(
                            physical_signing,
                            Some(keychain_sign::DevPhysicalSigning::MacOsKeychain { .. })
                        );
                        if let Ok(res) =
                            xcloom_worker::run_local_pipeline(build_dev_local_build_options(
                                args,
                                &repo_real,
                                build_plat,
                                effective_configuration.clone(),
                                rebuild_kc,
                            ))
                            .await
                        {
                            rebuild_ok = res["status"].as_str() == Some("succeeded");
                            if rebuild_ok && let Some(ap) = res["app_path"].as_str() {
                                let app_p = PathBuf::from(ap);
                                built_app_dir = Some(app_p.clone());
                                let ctx = dev_replay::DevAppRelaunchContext {
                                    args,
                                    repo_real: &repo_real,
                                    is_physical_device,
                                    is_tunnel_device,
                                    is_macos_target,
                                    dev_lower: &dev_lower,
                                    active_sim_udid: active_sim_udid.as_deref(),
                                    active_bundle_id: &active_bundle_id,
                                    sdk_opt_ref,
                                    physical_signing: physical_signing.as_ref(),
                                    tunnel_launch_env: &tunnel_launch_env,
                                    persistent_device_client: persistent_device_client.as_ref(),
                                    dev_tunnel: dev_tunnel.as_ref(),
                                };
                                let outcome =
                                    match (active_sim_udid.as_deref(), active_bundle_id.is_empty())
                                    {
                                        (Some(udid), false) => {
                                            let (outcome, report) =
                                                delta_install_and_relaunch(&ctx, udid, &app_p)
                                                    .await;
                                            install_report = report;
                                            outcome
                                        }
                                        _ => {
                                            dev_replay::reinstall_and_relaunch_dev_app(&ctx, &app_p)
                                                .await
                                        }
                                    };
                                install_res = outcome.install_res;
                                relaunch_res = outcome.relaunch_res;
                                replayed_actions = outcome.replayed_actions;
                            }
                        } else {
                            rebuild_ok = false;
                        }
                    }
                }
                let rebuild_ms = t_reb.elapsed().as_secs_f64() * 1000.0;
                let report = finalize_layout_rebuild_report(
                    rebuild_attempted,
                    rebuild_ok,
                    install_res,
                    relaunch_res,
                );
                // A relaunched tunnel app re-pairs with its persisted device key, so the host session
                // (and its nonce state) continues unchanged.
                patch_succeeded = report.applied;
                host_baseline.record_rebuild_outcome(
                    &report,
                    built_app_dir
                        .as_deref()
                        .and_then(crate::hot_reload_cli::resolve_app_or_exec_uuid),
                );
                if report.applied {
                    refresh_hot_session(&repo_real, built_app_dir.as_deref(), || {
                        pure_spm_session(args)
                    });
                }
                events_handled += 1;
                if args.json {
                    crate::emit_json_line(serde_json::to_string_pretty(&json!({
                        "event": "stored_property_rebuild",
                        "file": swift_file,
                        "patch_gen": patch_gen,
                        "succeeded": report.applied,
                        "rebuilt": report.rebuilt,
                        "installed": report.installed,
                        "relaunched": report.relaunched,
                        "applied": report.applied,
                        "reason": report.reason,
                        "rebuild_ms": rebuild_ms,
                        "replayed_actions": replayed_actions,
                        "layout_check": layout_check,
                        "install_mode": install_report.as_ref().map(|r| r.install_mode),
                        "install_ms": install_report.as_ref().map(|r| r.install_ms),
                        "install_full_reason": install_report.as_ref().and_then(|r| r.full_reason.clone()),
                    }))?);
                } else if report.applied {
                    let install_note = install_report
                        .as_ref()
                        .map(|r| {
                            format!(
                                ", install {} {:.0} ms",
                                r.install_mode.as_str(),
                                r.install_ms
                            )
                        })
                        .unwrap_or_default();
                    println!(
                        "  [LAYOUT-REBUILD v{patch_gen}] {} ({}) -> rebuilt, reinstalled and relaunched in {:.1} ms (replayed {} action(s){install_note})",
                        swift_file.display(),
                        layout_check.reason.as_deref().unwrap_or("stored property layout changed"),
                        rebuild_ms,
                        replayed_actions
                    );
                } else {
                    println!(
                        "  [LAYOUT-REBUILD v{patch_gen}] {} ({}) -> NOT applied: {}",
                        swift_file.display(),
                        layout_check
                            .reason
                            .as_deref()
                            .unwrap_or("stored property layout changed"),
                        report.reason.as_deref().unwrap_or("unknown")
                    );
                }
            } else if let Some(ref phys_signing) = physical_signing {
                let team_id = phys_signing.team_id();
                let signing_mat = phys_signing.compile_signing_material();
                let t_tot = t_direct;
                let direct_device_res = direct_res.take();
                let compiled_patch: Result<(PathBuf, Vec<u8>, f64, f64)> = match direct_device_res {
                    Some(Ok(dr)) if !dr.requires_full_rebuild => fs::read(&dr.dylib_path)
                        .with_context(|| {
                            format!("reading direct hot-patch {}", dr.dylib_path.display())
                        })
                        .and_then(|bytes| {
                            let (bytes, sign_ms) = phys_signing.finalize_hot_patch_dylib(
                                &dr.dylib_path,
                                bytes,
                                dr.sign_ms as f64,
                            )?;
                            Ok((dr.dylib_path, bytes, dr.compile_ms as f64, sign_ms))
                        }),
                    Some(Ok(dr)) => Err(anyhow::anyhow!(
                        "{}",
                        dr.rebuild_reason.unwrap_or_else(|| {
                            "structural Swift change requires full rebuild".to_string()
                        })
                    )),
                    Some(Err(err)) => Err(err),
                    None => {
                        let mut dev_opts = DeviceHotPatchOptions::new(
                            &swift_file,
                            &file_module,
                            team_id,
                            patch_gen,
                        );
                        if let Some(ref min_t) = vcfg.minimum_deployment_target
                            && !min_t.trim().is_empty()
                        {
                            dev_opts.min_ios_version = min_t.trim().to_string();
                        }
                        dev_opts.extra_swiftc_flags = merged_flags;
                        dev_opts.out_dir = Some(patch_out_dir.clone());
                        dev_opts.module_sources =
                            discover_module_swift_sources(&repo_real, &swift_file);
                        compile_and_sign_device_hot_patch(&dev_opts, &signing_mat).and_then(
                            |signed| {
                                let (bytes, sign_ms) = phys_signing.finalize_hot_patch_dylib(
                                    &signed.dylib_path,
                                    signed.dylib_bytes,
                                    signed.sign_ms,
                                )?;
                                Ok((signed.dylib_path, bytes, signed.compile_ms, sign_ms))
                            },
                        )
                    }
                };
                match compiled_patch {
                    Ok((dylib_path, dylib_bytes, compile_ms, sign_ms)) => {
                        // `reloaded`: Some(true) = device confirmed dlopen, None = receipt not awaited
                        // (`--no-wait-ack`); errors carry the reason and the device's state.
                        let reload_res: Result<(Option<bool>, usize, usize, f64)> =
                            if let Some(ref mut tun) = dev_tunnel {
                                let pair_wait =
                                    Duration::from_secs(args.ack_timeout_secs.clamp(1, 20));
                                push_dev_patch_over_tunnel(tun, &dylib_bytes, pair_wait)
                                    .await
                                    .map(|o| {
                                        (o.reloaded, o.rebound_swift, o.rebound_objc, o.push_ms)
                                    })
                            } else {
                                let cli = persistent_device_client.as_ref().expect(
                                    "persistent_device_client initialized for physical device",
                                );
                                cli.push_and_reload_dylib(patch_gen, &dylib_bytes)
                                    .and_then(|r| {
                                        if r.ok {
                                            Ok((
                                                Some(true),
                                                r.rebound_swift,
                                                r.rebound_objc,
                                                r.push_reload_ms,
                                            ))
                                        } else {
                                            Err(anyhow::anyhow!(
                                                "device runner reported a failed reload: {}",
                                                r.detail
                                            ))
                                        }
                                    })
                            };
                        let total_ms = t_tot.elapsed().as_secs_f64() * 1000.0;

                        let (
                            reloaded,
                            rebound_swift,
                            rebound_objc,
                            push_reload_ms,
                            reload_error,
                            mut diags,
                        ) = match reload_res {
                            Ok((reloaded, rs, ro, pr_ms)) => {
                                let mut d = Vec::new();
                                if reloaded == Some(true)
                                    && let Some(w) = check_zero_rebound_warning(
                                        Some(&swift_file),
                                        &new_src,
                                        &file_module,
                                        rs + ro,
                                    )
                                {
                                    d.push(w);
                                }
                                (reloaded, rs, ro, pr_ms, None, d)
                            }
                            Err(e) => {
                                let msg = format!("{e:#}");
                                (
                                    Some(false),
                                    0,
                                    0,
                                    0.0,
                                    Some(msg.clone()),
                                    vec![CompilerDiagnostic {
                                        severity: "error".into(),
                                        file: Some(swift_file.display().to_string()),
                                        line: None,
                                        column: None,
                                        message: format!(
                                            "hot patch not applied on the device: {msg}"
                                        ),
                                        snippet: None,
                                    }],
                                )
                            }
                        };
                        patch_succeeded = reload_error.is_none();
                        let rebound_symbols = rebound_swift + rebound_objc;
                        events_handled += 1;
                        if args.json {
                            crate::emit_json_line(serde_json::to_string_pretty(&json!({
                                "event": "device_hot_patch",
                                "file": swift_file,
                                "patch_gen": patch_gen,
                                "succeeded": patch_succeeded,
                                "compiled": true,
                                "compile_ms": compile_ms,
                                "sign_ms": sign_ms,
                                "push_reload_ms": push_reload_ms,
                                "total_ms": total_ms,
                                "reloaded": reloaded,
                                "receipt": match reloaded {
                                    Some(true) => "confirmed",
                                    Some(false) => "failed",
                                    None => "not_awaited",
                                },
                                "error": reload_error,
                                "rebound_symbols": rebound_symbols,
                                "rebound_swift": rebound_swift,
                                "rebound_objc": rebound_objc,
                                "dylib_path": dylib_path,
                                "diagnostics": diags,
                            }))?);
                        } else if let Some(ref err) = reload_error {
                            println!(
                                "  [DEVICE HOT-RELOAD FAILED v{patch_gen}] {} compiled ({compile_ms:.1}ms) + signed ({sign_ms:.1}ms) but NOT applied: {err}",
                                swift_file.display(),
                            );
                        } else {
                            let status = match reloaded {
                                Some(true) => {
                                    format!("device loaded it, rebound={rebound_symbols}")
                                }
                                _ => "receipt not awaited (--no-wait-ack)".to_string(),
                            };
                            println!(
                                "  [DEVICE HOT-RELOAD v{patch_gen}] {} compiled ({compile_ms:.1}ms) + signed ({sign_ms:.1}ms) + pushed ({push_reload_ms:.1}ms) = {total_ms:.1}ms ({status})",
                                swift_file.display(),
                            );
                            for w in diags.drain(..) {
                                println!("    [WARN] {}", w.message);
                            }
                        }
                    }
                    Err(compile_err) => {
                        let err_str = format!("{compile_err:#}");
                        let mut diags = parse_xcode_diagnostics(&err_str, Some(&repo_real), 25);
                        if diags.is_empty() {
                            diags.push(CompilerDiagnostic {
                                severity: "error".into(),
                                file: Some(swift_file.display().to_string()),
                                line: None,
                                column: None,
                                message: err_str.clone(),
                                snippet: None,
                            });
                        }
                        events_handled += 1;
                        if args.json {
                            crate::emit_json_line(serde_json::to_string_pretty(&json!({
                                "event": "device_hot_patch",
                                "file": swift_file,
                                "patch_gen": patch_gen,
                                "succeeded": false,
                                "reloaded": false,
                                "diagnostics": diags,
                            }))?);
                        } else {
                            println!(
                                "  [DIAGNOSTIC] {} failed ({} error(s)) — device state preserved, continuing watch",
                                swift_file.display(),
                                diags.len()
                            );
                        }
                    }
                }
            } else {
                if let Some(compiled) = direct_res.take() {
                    let mut res = crate::hot_reload_cli::deliver_dev_direct_hot_patch(
                        &repo_real,
                        &swift_file,
                        &new_src,
                        args.hot_port,
                        compiled,
                        t_direct,
                    );
                    patch_succeeded = res.succeeded;
                    let rebound_symbols = res.rebound_swift + res.rebound_objc;
                    events_handled += 1;
                    if args.json {
                        crate::emit_json_line(serde_json::to_string_pretty(&json!({
                            "event": "swift_hot_patch",
                            "engine": "direct",
                            "file": swift_file,
                            "patch_gen": patch_gen,
                            "succeeded": res.succeeded,
                            "compile_ms": res.compile_ms,
                            "reloaded": res.reloaded,
                            "rebound_symbols": rebound_symbols,
                            "rebound_swift": res.rebound_swift,
                            "rebound_objc": res.rebound_objc,
                            "dylib_path": res.dylib_path,
                            "diagnostics": res.diagnostics,
                        }))?);
                    } else if res.succeeded {
                        println!(
                            "  [HOT-RELOAD v{patch_gen}] {} compiled via direct hot-index in {:.1} ms (reloaded={}, rebound={rebound_symbols})",
                            swift_file.display(),
                            res.compile_ms,
                            res.reloaded,
                        );
                        for d in res
                            .diagnostics
                            .drain(..)
                            .filter(|d| d.severity == "warning")
                        {
                            println!("    [WARN] {}", d.message);
                        }
                    } else {
                        println!(
                            "  [DIAGNOSTIC] {} failed ({} error(s)) - app state preserved",
                            swift_file.display(),
                            res.diagnostics.len()
                        );
                    }
                } else {
                    let req = HotPatchCompileRequest {
                        swift_file: swift_file.clone(),
                        module_name: file_module.clone(),
                        output_dir: patch_out_dir.clone(),
                        patch_gen,
                        sdk_path: if sdk_path.is_empty() {
                            None
                        } else {
                            Some(PathBuf::from(&sdk_path))
                        },
                        target_triple: if target_triple.is_empty() {
                            None
                        } else {
                            Some(target_triple.clone())
                        },
                        extra_swift_flags: merged_flags,
                        control_port: Some(args.hot_port),
                    };
                    let confine_root = if all_search_inside_repo {
                        Some(repo_real.as_path())
                    } else {
                        None
                    };
                    let module_sources = discover_module_swift_sources(&repo_real, &swift_file);
                    let mut res = try_compile_hot_patch_with_module_sources(
                        &req,
                        confine_root,
                        Some(&module_sources),
                    )?;
                    patch_succeeded = res.succeeded;
                    if res.succeeded
                        && res.reloaded
                        && let Some(warn) = check_zero_rebound_warning(
                            Some(&swift_file),
                            &new_src,
                            &file_module,
                            res.rebound_symbols,
                        )
                        && !res
                            .diagnostics
                            .iter()
                            .any(|d| d.message.contains("0 symbols"))
                    {
                        res.diagnostics.push(warn);
                    }
                    events_handled += 1;
                    if args.json {
                        crate::emit_json_line(serde_json::to_string_pretty(&json!({
                            "event": "swift_hot_patch",
                            "file": swift_file,
                            "patch_gen": patch_gen,
                            "succeeded": res.succeeded,
                            "compile_ms": res.compile_ms,
                            "reloaded": res.reloaded,
                            "rebound_symbols": res.rebound_symbols,
                            "rebound_swift": res.rebound_swift,
                            "rebound_objc": res.rebound_objc,
                            "dylib_path": res.dylib_path,
                            "diagnostics": res.diagnostics,
                        }))?);
                    } else if res.succeeded {
                        println!(
                            "  [HOT-RELOAD v{patch_gen}] {} compiled in {:.1} ms (reloaded={}, rebound={})",
                            swift_file.display(),
                            res.compile_ms,
                            res.reloaded,
                            res.rebound_symbols
                        );
                        for d in res.diagnostics.iter().filter(|d| d.severity == "warning") {
                            println!("    [WARN] {}", d.message);
                        }
                    } else {
                        println!(
                            "  [DIAGNOSTIC] {} failed ({} error(s)) - app state preserved",
                            swift_file.display(),
                            res.diagnostics.len()
                        );
                    }
                }
            }
            if patch_succeeded {
                swift_contents.insert(swift_file.clone(), new_src);
            }
        }

        if resource_watch.should_attempt(&changed_resources, &current) {
            patch_gen += 1;
            if dev_replay::handle_dev_resource_watch_batch(
                dev_replay::DevResourceLoopInputs {
                    args,
                    repo_real: &repo_real,
                    effective_configuration: effective_configuration.clone(),
                    has_xcode_proj,
                    is_physical_device,
                    is_tunnel_device,
                    is_macos_target,
                    dev_lower: &dev_lower,
                    active_sim_udid: active_sim_udid.as_deref(),
                    active_bundle_id: &active_bundle_id,
                    sdk_opt_ref,
                    physical_signing: physical_signing.as_ref(),
                    tunnel_launch_env: &tunnel_launch_env,
                    persistent_device_client: persistent_device_client.as_ref(),
                    patch_out_dir: &patch_out_dir,
                    changed_resources: &changed_resources,
                    changed_xcassets,
                    current: &current,
                    patch_gen,
                },
                &mut resource_watch,
                &mut baseline,
                &mut host_baseline,
                &mut built_app_dir,
                dev_tunnel.as_mut(),
            )
            .await?
            {
                events_handled += 1;
            }
        }

        if let Some(limit) = args.max_events
            && events_handled >= limit
        {
            break;
        }
    }
    Ok(())
}

/// Rewrite `.xcloom/hot-session.json` after this process (re)started the app: the agent runs with
/// a new token, which later patches, Canvas replays and `xcloom hot` read from there, together
/// with the app's path. `fresh` is the session to start from when there is none yet.
pub(super) fn refresh_hot_session(
    repo_real: &Path,
    app_path: Option<&Path>,
    fresh: impl FnOnce() -> HotSessionState,
) {
    let mut session =
        crate::hot_reload_cli::load_hot_session_state(repo_real).unwrap_or_else(fresh);
    if let Some(app) = app_path {
        session.app_path = Some(app.to_path_buf());
    }
    crate::hot_reload_cli::save_hot_session_state(repo_real, &session);
}

/// The session of a pure SwiftPM executable `xcloom dev` started on this Mac.
fn pure_spm_session(args: &DevOptions) -> HotSessionState {
    HotSessionState {
        scheme: args.scheme.clone(),
        platform: "macos".to_string(),
        hot_port: args.hot_port,
        build_variant: Some(xcloom_direct::BuildVariant::hot_ready_only()),
        ..HotSessionState::default()
    }
}

/// A pure SwiftPM package built for `xcloom dev`.
enum PureSpmBuild {
    /// Direct Engine (standalone `Package.swift`, hot-ready Debug) linked this executable.
    Direct(PathBuf),
    /// `swift build` with the hot-reload host flags.
    SwiftBuild,
}

/// Build a pure SwiftPM package: the Direct Engine first; when it fails or links no single
/// executable, `swift build` (one warning line says why). `Err` carries `swift build`'s stderr.
async fn build_pure_spm(
    args: &DevOptions,
    repo_real: &Path,
    configuration: Option<String>,
) -> std::result::Result<PureSpmBuild, String> {
    let direct = run_local_pipeline(build_dev_local_build_options(
        args,
        repo_real,
        "macos",
        configuration,
        false,
    ))
    .await;
    let why = match direct {
        Ok(res) if res["status"].as_str() == Some("succeeded") => {
            match res["app_path"].as_str().map(PathBuf::from) {
                Some(exe) if exe.is_file() => return Ok(PureSpmBuild::Direct(exe)),
                _ => "it linked no single executable".to_string(),
            }
        }
        Ok(res) => res["error"]
            .as_str()
            .or_else(|| res["error"]["message"].as_str())
            .unwrap_or("build failed")
            .lines()
            .next()
            .unwrap_or("build failed")
            .to_string(),
        Err(err) => format!("{err:#}")
            .lines()
            .next()
            .unwrap_or("error")
            .to_string(),
    };
    eprintln!(
        "warning: xcloom dev: Direct Engine SwiftPM build not used ({why}); running `swift build`"
    );
    let out = dev_replay::build_pure_spm_hot_command(repo_real)
        .output()
        .map_err(|e| format!("running `swift build`: {e}"))?;
    if out.status.success() {
        Ok(PureSpmBuild::SwiftBuild)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// Start the built SwiftPM executable with the hot agent injected (`Ok(None)`: nothing to run).
fn spawn_pure_spm(
    built: &PureSpmBuild,
    repo_real: &Path,
    scheme: &str,
    sdk_opt_ref: Option<&Path>,
    hot_port: u16,
) -> Result<Option<std::process::Child>> {
    match built {
        PureSpmBuild::SwiftBuild => {
            dev_replay::spawn_pure_spm_dev_process(repo_real, scheme, sdk_opt_ref, hot_port)
        }
        PureSpmBuild::Direct(exe) => {
            let agent_env =
                super::prepare_dev_hot_agent_env(ApplePlatform::MacOs, sdk_opt_ref, hot_port)?;
            let child = Command::new(exe)
                .current_dir(repo_real)
                .envs(agent_env)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .with_context(|| format!("spawning SwiftPM executable {}", exe.display()))?;
            Ok(Some(child))
        }
    }
}

/// Put a rebuilt app on the dev simulator (a delta over the installed bundle when only file
/// contents changed, else `simctl install`), relaunch it and replay Canvas actions.
pub(super) async fn delta_install_and_relaunch(
    ctx: &dev_replay::DevAppRelaunchContext<'_>,
    udid: &str,
    app_p: &Path,
) -> (dev_replay::DevAppRelaunchOutcome, Option<InstallReport>) {
    let report = sim_delta_install::install_on_simulator(udid, ctx.active_bundle_id, app_p);
    let (install_res, report) = match report {
        Ok(r) => (Ok(()), Some(r)),
        Err(e) => (Err(format!("{e:#}")), None),
    };
    let relaunch_res = install_res.is_ok().then(|| {
        dev_replay::relaunch_simulator_hot_app(
            udid,
            ctx.active_bundle_id,
            ctx.sdk_opt_ref,
            ctx.args.hot_port,
        )
    });
    let replayed_actions = if matches!(relaunch_res, Some(Ok(()))) {
        // Before the replay, which authenticates with the relaunched agent's new token.
        refresh_hot_session(ctx.repo_real, Some(app_p), HotSessionState::default);
        dev_replay::replay_canvas_actions_for_dev_target(
            ctx.repo_real,
            ctx.args.hot_port,
            false,
            Some(udid),
            None,
            None,
            Duration::from_secs(ctx.args.ack_timeout_secs.clamp(1, 20)),
        )
        .await
    } else {
        0
    };
    (
        dev_replay::DevAppRelaunchOutcome {
            install_res: Some(install_res),
            relaunch_res,
            replayed_actions,
        },
        report,
    )
}

#[cfg(test)]
pub(super) fn resolve_dev_device_signing(
    args: &DevOptions,
    vcfg: &XCLoomRepoConfig,
) -> Result<(String, SigningMaterial)> {
    keychain_sign::resolve_dev_device_signing_with_prov_dir(args, vcfg, None)
}

#[cfg(test)]
pub(super) fn resolve_dev_device_signing_with_prov_dir(
    args: &DevOptions,
    vcfg: &XCLoomRepoConfig,
    prov_dir_override: Option<&Path>,
) -> Result<(String, SigningMaterial)> {
    keychain_sign::resolve_dev_device_signing_with_prov_dir(args, vcfg, prov_dir_override)
}

fn is_generic_sim_device(device: &str) -> bool {
    let trimmed = device.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("sim")
        || trimmed.eq_ignore_ascii_case("simulator")
}

/// Resolve `(device_query, runtime_filter, min_os, slim)` for `xcloom dev` simulator leasing.
/// Explicit `--device <UDID>` bypasses `.xcloom.json` `sim.runtime` and `sim.min_os` filters so a
/// repo default never blocks a caller targeting a specific simulator on another runtime.
fn resolve_dev_sim_lease_params<'a>(
    device: &'a str,
    sim_defaults: &'a run_helpers::ResolvedSimDefaults,
) -> (&'a str, Option<&'a str>, Option<&'a str>, bool) {
    let generic = is_generic_sim_device(device);
    let device_query = if generic {
        sim_defaults.device_type.as_deref().unwrap_or(device)
    } else {
        device
    };
    let runtime_filter = generic.then_some(sim_defaults.runtime.as_deref()).flatten();
    let min_os = generic.then_some(sim_defaults.min_os.as_deref()).flatten();
    (device_query, runtime_filter, min_os, !sim_defaults.stock)
}

#[cfg(test)]
#[path = "dev_loop_route_tests.rs"]
mod route_tests;
