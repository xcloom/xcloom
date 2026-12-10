//! `xcloom run`: build the app once, install and launch it on a simulator, this Mac, or a
//! physical device, then collect its logs and crash reports.

use super::test_sim::lease_sim_for_run_with_plan;
use super::{
    attach_run_log_capture_errors, check_run_logs_exit_status, collect_macos_recent_logs,
    collect_run_logs_and_crashes, dev_replay, keychain_sign, physical_logs, run_bin, run_helpers,
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde_json::json;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sim::{
    device_install_app, device_launch_app, sim_install_app, sim_launch_app_with_env,
    sim_recent_crashes, sim_recent_logs,
};
use xcloom_worker::{
    resolve_direct_remote_cas, resolve_local_build_engine, run_local_pipeline, LocalBuildOptions,
};

#[derive(Args, Clone)]
pub struct RunArgs {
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
        help = "Target device: sim | macos | physical | <physical_or_simulator_udid_or_name>"
    )]
    pub device: String,
    #[arg(
        long = "device-type",
        value_name = "MODEL",
        help = "Simulator device family or model when targeting simulator (e.g. iphone-se, iphone-pro, iphone-duo, ipad, or exact name)"
    )]
    pub device_type: Option<String>,
    #[arg(
        long,
        value_name = "VER",
        help = "Optional simulator OS runtime filter (e.g. 27.3 or latest)"
    )]
    pub runtime: Option<String>,
    #[arg(
        long = "min-os",
        value_name = "VER",
        help = "Optional minimum simulator OS version floor (e.g. 27.0)"
    )]
    pub min_os: Option<String>,
    #[arg(
        long,
        help = "Boot the simulator in full stock mode (all Apple daemons enabled) instead of slimming"
    )]
    pub stock: bool,
    #[arg(
        long,
        help = "Capture initial OSLog + auto-symbolicated `.ips` crash telemetry after launch"
    )]
    pub logs: bool,
    #[arg(
        long = "duration-secs",
        default_value_t = 2,
        help = "With --logs, seconds to wait after launch before collecting logs and crashes (capped at 10)"
    )]
    pub duration_secs: u64,
    #[arg(
        long = "keep-sim",
        help = "Keep the simulator running after the command exits, for `xcloom hot --reload` (default in an interactive terminal; it shuts down after 30 min without a reload)"
    )]
    pub keep_sim: bool,
    #[arg(
        long = "no-keep-sim",
        conflicts_with_all = ["keep_sim", "owner_pid"],
        help = "Shut the simulator down when the command exits (default with --json, in CI, or when output is not a terminal)"
    )]
    pub no_keep_sim: bool,
    #[arg(
        long = "owner-pid",
        requires = "keep_sim",
        help = "With --keep-sim, also end the kept simulator lease when this live process (> 1) exits"
    )]
    pub owner_pid: Option<u32>,
    #[arg(
        long = "engine",
        value_name = "auto|direct|xcodebuild",
        value_parser = clap::builder::PossibleValuesParser::new(xcloom_worker::LocalBuildEngine::NAMES), ignore_case = true,
        help = "Local macOS build engine: auto (default: direct when eligible, else explicit fallback to xcodebuild), direct, or xcodebuild"
    )]
    pub engine: Option<String>,
    #[arg(
        long = "remote-cas",
        value_name = "auto|URL",
        help = "Direct-engine L2 remote CAS: auto (use the XCLoom Cloud login from `xcloom login`; without a login it runs with no remote CAS and prints a note), s3://bucket[/prefix], r2://bucket[/prefix], file:///path, or http(s):// URL (also XCLOOM_REMOTE_CAS_URL or .xcloom.json `remote_cas`)"
    )]
    pub remote_cas: Option<String>,
    #[arg(
        long = "remote-cas-read-only",
        help = "Pull-only mode for `--remote-cas` (never push blobs or manifests)"
    )]
    pub remote_cas_read_only: bool,
    #[arg(
        long = "remote-cas-token",
        value_name = "TOKEN",
        help = "Bearer token for authenticating against `--remote-cas` (defaults to XCLOOM_REMOTE_CAS_TOKEN or XCLOOM_TOKEN)"
    )]
    pub remote_cas_token: Option<String>,
    #[arg(
        long,
        help = "Run automated simulator smoke test (boot slim sim, launch, liveness, screenshot, logs, crash symbolication, shutdown)"
    )]
    pub smoke: bool,
    #[arg(
        long = "smoke-timeout-secs",
        default_value_t = 8,
        requires = "smoke",
        help = "With --smoke, maximum seconds to observe app liveness before passing"
    )]
    pub smoke_timeout_secs: u64,
    #[arg(
        long = "screenshot",
        requires = "smoke",
        help = "With --smoke, output path for the captured first-frame PNG"
    )]
    pub screenshot: Option<PathBuf>,
    #[arg(
        long = "app",
        alias = "target",
        requires = "smoke",
        help = "With --smoke, prebuilt iOS Simulator .app bundle path to test directly without compiling"
    )]
    pub app: Option<PathBuf>,
    #[arg(
        long = "seed",
        value_name = "SNAPSHOT",
        help = "Apply a saved simulator app snapshot (`xcloom sim snapshot save`) before launching"
    )]
    pub seed: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["smoke", "engine", "remote_cas"],
        help = "Compile on a remote Mac (`xcloom login`), download the .app, then install and launch it here"
    )]
    pub remote: bool,
    #[arg(long, help = "Print the launch result (and any logs/crashes) as JSON")]
    pub json: bool,
}

/// Seconds a simulator kept by `xcloom run` stays up without a `hot --reload` renewing its lease.
pub(crate) const KEEP_SIM_IDLE_TTL_SECS: u64 = 30 * 60;

/// What `xcloom run` does with the simulator it leased once the command exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunSimLifecycle {
    /// Release the lease; the simulator shuts down if XCLoom booted it.
    Release,
    /// Keep the simulator for `xcloom hot --reload` under a lease that ends after `ttl_secs`
    /// without a renewal (and when `owner_pid` exits, if set).
    Keep {
        owner_pid: Option<u32>,
        ttl_secs: u64,
    },
}

/// Inputs to [`decide_run_sim_lifecycle`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RunSimInputs {
    pub(crate) keep_sim: bool,
    pub(crate) no_keep_sim: bool,
    pub(crate) owner_pid: Option<u32>,
    pub(crate) json: bool,
    pub(crate) stdout_tty: bool,
    pub(crate) ci: bool,
}

/// `--keep-sim` / `--no-keep-sim` decide; without either, a person at a terminal keeps the
/// simulator for `hot --reload`, while `--json`, CI and piped runs (agents, scripts) release it
/// when the command exits.
pub(crate) fn decide_run_sim_lifecycle(i: RunSimInputs) -> RunSimLifecycle {
    let keep = if i.no_keep_sim {
        false
    } else {
        i.keep_sim || (i.stdout_tty && !i.json && !i.ci)
    };
    if keep {
        RunSimLifecycle::Keep {
            owner_pid: i.owner_pid,
            ttl_secs: KEEP_SIM_IDLE_TTL_SECS,
        }
    } else {
        RunSimLifecycle::Release
    }
}

/// Whether `xcloom run` prepares the app for `xcloom hot --reload`: a local non-Release build
/// (`configuration` is the resolved build configuration, `None` for the project default) for a
/// simulator it keeps (only a kept simulator is still there for a reload). A Release build keeps
/// its optimized code: implicit dynamic replacement and interposable symbols would change it. The build then carries
/// [`crate::hot_reload_cli::hot_ready_extra_xcode_args`] and the app starts with
/// `libXCLoomHotAgent.dylib`, so the first reload patches the running app in place; without them
/// that reload has to rebuild, reinstall and relaunch, and the app's state is lost.
pub(crate) fn run_prepares_hot_reload(
    platform: ApplePlatform,
    remote: bool,
    configuration: Option<&str>,
    lifecycle: RunSimLifecycle,
) -> bool {
    platform == ApplePlatform::IosSimulator
        && !remote
        && !configuration.is_some_and(|c| c.trim().eq_ignore_ascii_case("release"))
        && matches!(lifecycle, RunSimLifecycle::Keep { .. })
}

/// The line `xcloom run` prints about a simulator it kept.
pub(crate) fn kept_sim_note(kept: &xcloom_sim::lease::KeptLease) -> String {
    let mins = kept.ttl_secs.div_ceil(60);
    let owner = kept
        .owner_pid
        .map(|pid| format!(" or when pid {pid} exits"))
        .unwrap_or_default();
    format!(
        "simulator {udid} kept for hot reload (shuts down after {mins} min idle{owner}; stop now: xcloom sim shutdown {udid} --lease-token {token})",
        udid = kept.udid,
        token = kept.token,
    )
}

/// 1. `cargo run`-style Single-Command Inner Loop (`xcloom run`)
pub async fn run_app_cmd(args: &RunArgs) -> Result<()> {
    if args.smoke && args.keep_sim {
        return Err(crate::output::CliError::err(
            "usage_error",
            "--smoke cannot be combined with --keep-sim (smoke runs always shut down their leased simulator)"
                .to_string(),
        ));
    }
    if let Some(pid) = args.owner_pid {
        xcloom_sim::lease::validate_live_lease_owner_pid(pid)
            .map_err(|e| crate::output::CliError::err("usage_error", e.to_string()))?;
    }
    if args.smoke {
        return crate::smoke_cli::run_smoke_cmd(args).await;
    }
    if args.app.is_some() || args.screenshot.is_some() || args.smoke_timeout_secs != 8 {
        return Err(crate::output::CliError::err(
            "usage_error",
            "--app, --screenshot, and --smoke-timeout-secs require --smoke".to_string(),
        ));
    }
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        crate::project_detect::resolve_repo_dir(&args.repo)?,
    );
    let device_target = run_helpers::resolve_run_device_target(&args.device);
    let platform = device_target.platform();

    let engine = resolve_local_build_engine(args.engine.as_deref())?;
    let vcfg = XCLoomRepoConfig::load_optional(&repo_real).ok().flatten();
    let team_hint = vcfg.as_ref().map(|c| c.team_id.clone()).unwrap_or_default();
    let container_path = run_helpers::discover_repo_container_path(&repo_real, vcfg.as_ref());
    let scheme_hint = (!args.scheme.trim().is_empty())
        .then_some(args.scheme.trim())
        .or_else(|| {
            vcfg.as_ref()
                .map(|c| c.scheme.trim())
                .filter(|s| !s.is_empty())
        });
    let confine_root = run_helpers::resolve_cli_confine_root(
        &repo_real,
        container_path.as_deref(),
        vcfg.as_ref(),
        false,
    );
    let effective_configuration = run_helpers::resolve_cli_configuration(
        &args.configuration,
        vcfg.as_ref(),
        container_path.as_deref(),
        scheme_hint,
        "build",
        Some(&confine_root),
    );
    let keychain_fallback = platform == ApplePlatform::Ios
        && keychain_sign::is_local_keychain_ios_fallback_candidate(&team_hint);
    let lifecycle = decide_run_sim_lifecycle(RunSimInputs {
        keep_sim: args.keep_sim,
        no_keep_sim: args.no_keep_sim,
        owner_pid: args.owner_pid,
        json: args.json,
        stdout_tty: std::io::stdout().is_terminal(),
        ci: crate::telemetry::detect_is_ci(),
    });
    let hot_ready = run_prepares_hot_reload(
        platform,
        args.remote,
        effective_configuration.as_deref(),
        lifecycle,
    );
    let build_opts = LocalBuildOptions {
        mode: "build".into(),
        scheme: args.scheme.clone(),
        configuration: effective_configuration,
        platform: platform.as_str().to_string(),
        engine,
        adhoc_inspect: keychain_fallback,
        remote_cas_disabled: crate::build_flow::note_auto_remote_cas_without_login(
            resolve_direct_remote_cas(
                args.remote_cas.as_deref(),
                args.remote_cas_token.as_deref(),
                args.remote_cas_read_only,
                false,
                &repo_real,
                None,
            ),
            args.json,
        ),
        repo_dir: repo_real,
        remote_cas_url: args.remote_cas.clone(),
        remote_cas_token: args.remote_cas_token.clone(),
        remote_cas_read_only: args.remote_cas_read_only,
        hot_ready,
        extra_xcode_args: if hot_ready {
            crate::hot_reload_cli::hot_ready_extra_xcode_args()
        } else {
            Vec::new()
        },
        quiet: args.json,
        ..Default::default()
    };
    let build_opts_repo = build_opts.repo_dir.clone();
    let remote_req = crate::remote_loop::RemoteAppRequest {
        repo: &build_opts.repo_dir,
        scheme: &args.scheme,
        configuration: &args.configuration,
        platform: platform.as_str(),
        json: args.json,
        url: "",
        token: "",
    };
    let build_res = match if args.remote {
        crate::remote_loop::build_app_remotely(remote_req).await
    } else {
        run_local_pipeline(build_opts.clone()).await
    } {
        Ok(res) => res,
        Err(err)
            if platform == ApplePlatform::Ios
                && !args.remote
                && !keychain_fallback
                && keychain_sign::is_keychain_unimported_build_error(&err)
                && keychain_sign::is_local_keychain_ios_fallback_candidate(&team_hint) =>
        {
            run_local_pipeline(LocalBuildOptions {
                adhoc_inspect: true,
                ..build_opts
            })
            .await
            .map_err(crate::build_flow::build_failure_error)?
        }
        Err(err) => return Err(crate::build_flow::build_failure_error(err)),
    };

    if build_res["status"].as_str() != Some("succeeded") {
        return Err(crate::build_flow::local_build_failure(
            build_res,
            args.json,
            Some(rerun_command(args)),
        ));
    }
    let app_path = PathBuf::from(
        build_res["app_path"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("build succeeded without producing `.app` bundle"))?,
    );
    if run_bin::classify_run_product(&app_path) == run_bin::RunProduct::BareExecutable {
        let repo_flag = run_bin::repo_flag(&args.repo);
        run_bin::check_bare_executable_platform(platform, &app_path, &repo_flag)?;
        return run_bin::run_bare_executable(&app_path, &build_res, args.json).await;
    }
    let info_p = if app_path.join("Info.plist").is_file() {
        app_path.join("Info.plist")
    } else {
        app_path.join("Contents").join("Info.plist")
    };
    let (pl, _) = read_plist_preserving_format(&info_p)?;
    let bundle_id = pl
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    let app_name = pl
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .unwrap_or("App")
        .to_string();

    let seed_name = args
        .seed
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if seed_name.is_some() && platform != ApplePlatform::IosSimulator {
        bail!(
            "xcloom run: `--seed` is only supported on iOS Simulator targets (got `--device {}`)",
            args.device
        );
    }
    let mut log_lines = Vec::new();
    let mut crashes = Vec::new();
    let mut oslog_error: Option<String> = None;
    let mut crash_query_error: Option<String> = None;
    let mut seed_report = None;
    let mut lease_guard: Option<xcloom_sim::lease::HeldLease> = None;
    // Where the simulator's slim plan came from (simulator runs only).
    let mut slim_source: Option<xcloom_sim::SlimPlanSource> = None;
    // Why the app was launched without the hot-reload agent although `hot_ready` asked for it.
    let mut hot_agent_error: Option<String> = None;
    let target_desc = match platform {
        ApplePlatform::MacOs => {
            let min_system = pl
                .get("LSMinimumSystemVersion")
                .and_then(|v| v.as_string())
                .map(str::to_string);
            launch_macos_app_with(
                &app_path,
                min_system.as_deref(),
                || xcloom_direct::probe_host_macos_product_version().map(str::to_string),
                open_in_background,
            )?;
            "macos".to_string()
        }
        ApplePlatform::Ios => {
            let phys_selector = match &device_target {
                run_helpers::RunDeviceTarget::Physical { selector } => selector.as_str(),
                _ => "auto",
            };
            let resolved_udid = xcloom_sim::resolve_physical_device_id(phys_selector)?;
            let _ = keychain_sign::sign_physical_app_if_needed(
                &app_path,
                &bundle_id,
                &team_hint,
                Some(&resolved_udid),
                args.json,
            )?;
            device_install_app(&resolved_udid, &app_path)?;
            if args.logs {
                let launch_started_unix = SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let (dev_id, phys_logs) = physical_logs::launch_physical_device_with_console_logs(
                    &resolved_udid,
                    &bundle_id,
                    args.duration_secs,
                )?;
                log_lines = phys_logs;
                match dev_replay::collect_physical_device_crashes(
                    &dev_id,
                    &bundle_id,
                    &app_name,
                    &app_path,
                    launch_started_unix,
                ) {
                    Ok(found) => crashes = found,
                    Err(err) => crash_query_error = Some(format!("{err:#}")),
                }
                format!("physical:{dev_id}")
            } else {
                device_launch_app(&resolved_udid, &bundle_id, &[])?;
                format!("physical:{resolved_udid}")
            }
        }
        _ => {
            let dev_trimmed = args.device.trim();
            let dev_is_generic = dev_trimmed.is_empty()
                || dev_trimmed.eq_ignore_ascii_case("sim")
                || dev_trimmed.eq_ignore_ascii_case("simulator");
            let explicit_udid = (!dev_is_generic).then_some(dev_trimmed);
            let sim_defaults = run_helpers::merge_sim_repo_defaults(
                explicit_udid,
                args.device_type.as_deref(),
                args.runtime.as_deref(),
                args.min_os.as_deref(),
                args.stock,
                vcfg.as_ref(),
            );
            let device_query = if let Some(dt) = args
                .device_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                dt
            } else if dev_is_generic {
                sim_defaults.device_type.as_deref().unwrap_or(&args.device)
            } else {
                &args.device
            };
            // Reuse the simulator an earlier interactive `run` kept, while its lease lasts.
            let kept_token = crate::hot_reload_cli::load_hot_session_state(&build_opts_repo)
                .and_then(|s| s.sim_lease_token)
                .and_then(|t| xcloom_sim::lease::LeaseToken::parse(&t).ok());
            // Boot a new simulator with the daemons this app uses, not the default profile.
            let resolved = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(
                &app_path,
                sim_defaults.stock,
            ));
            for w in &resolved.warnings {
                eprintln!("xcloom: {w}");
            }
            slim_source = Some(resolved.source);
            let lease = lease_sim_for_run_with_plan(
                device_query,
                sim_defaults.runtime.as_deref(),
                sim_defaults.min_os.as_deref(),
                !sim_defaults.stock,
                resolved.plan,
                900,
                kept_token,
            )?;
            let udid = lease.udid.clone();
            lease_guard = Some(xcloom_sim::lease::HeldLease::new(&lease));
            sim_install_app(&udid, &app_path)?;
            if let Some(sn) = seed_name {
                let resolved_udid = xcloom_sim::boot::resolve_target_udid(&udid, true)?;
                let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
                let rep = xcloom_sim::snapshot::apply_seed_snapshot(
                    &store,
                    &resolved_udid,
                    &bundle_id,
                    sn,
                )
                .with_context(|| {
                    format!("applying seed snapshot '{sn}' onto simulator {resolved_udid}")
                })?;
                seed_report = Some(rep);
            }
            let agent_env = if hot_ready {
                crate::hot_reload_cli::simulator_hot_agent_env(
                    crate::hot_reload_cli::DEFAULT_HOT_AGENT_PORT,
                )
                .unwrap_or_else(|e| {
                    hot_agent_error = Some(format!("{e:#}"));
                    Vec::new()
                })
            } else {
                Vec::new()
            };
            sim_launch_app_with_env(&udid, &bundle_id, &[], &agent_env)?;
            udid
        }
    };

    if args.logs {
        if platform == ApplePlatform::IosSimulator {
            tokio::time::sleep(Duration::from_secs(args.duration_secs.min(10))).await;
            let captured = collect_run_logs_and_crashes(
                || sim_recent_logs(&target_desc, Some(&app_name), args.duration_secs.max(5)),
                || sim_recent_crashes(Some(&app_name), None, args.duration_secs.max(10)),
            );
            log_lines = captured.logs;
            oslog_error = captured.oslog_error;
            crashes = captured.crashes;
            crash_query_error = captured.crash_query_error;
        } else if platform == ApplePlatform::MacOs && std::env::consts::OS == "macos" {
            tokio::time::sleep(Duration::from_secs(args.duration_secs.min(10))).await;
            let captured = collect_run_logs_and_crashes(
                || collect_macos_recent_logs(&app_name, args.duration_secs.max(5)),
                || sim_recent_crashes(Some(&app_name), None, args.duration_secs.max(10)),
            );
            log_lines = captured.logs;
            oslog_error = captured.oslog_error;
            crashes = captured.crashes;
            crash_query_error = captured.crash_query_error;
        }
    }

    let kept = match (lease_guard.take(), lifecycle) {
        (
            Some(held),
            RunSimLifecycle::Keep {
                owner_pid,
                ttl_secs,
            },
        ) => Some(held.keep_running(owner_pid, ttl_secs)?),
        // Otherwise the lease is released (and the simulator shut down) on drop.
        (held, _) => {
            drop(held);
            None
        }
    };
    if let Some(ref k) = kept {
        // `xcloom hot --reload` installs into this simulator and renews its lease.
        crate::hot_reload_cli::save_run_hot_session(
            &build_opts_repo,
            &args.scheme,
            &bundle_id,
            &app_path,
            k,
            xcloom_direct::BuildVariant {
                hot_ready,
                ..xcloom_direct::BuildVariant::plain()
            },
        );
    }
    let keep_sim_note = kept.as_ref().map(kept_sim_note);

    let run_ok = crashes.is_empty() && crash_query_error.is_none();
    let mut out = json!({
        "ok": run_ok,
        "engine": build_res["engine"],
        "bundle_id": bundle_id,
        "app_path": app_path,
        "device": target_desc,
        "kept_sim": keep_sim_note.is_some(),
        "logs": log_lines,
        "crashes": crashes,
    });
    if let Some(ref note) = keep_sim_note {
        out["keep_sim_note"] = json!(note);
    }
    if let Some(ref source) = slim_source {
        out["slim_source"] = serde_json::to_value(source)?;
    }
    // Only a kept simulator can be reloaded; say whether the first reload can patch in place.
    let hot_reload_note = hot_agent_error.as_ref().map(|e| {
        format!("the hot-reload agent could not be loaded, so the first `xcloom hot --reload` rebuilds and relaunches the app: {e}")
    });
    if kept.is_some() {
        out["hot_reload_ready"] = json!(hot_ready && hot_agent_error.is_none());
        if let Some(ref note) = hot_reload_note {
            out["hot_reload_note"] = json!(note);
        }
    }
    attach_run_log_capture_errors(
        &mut out,
        oslog_error.as_deref(),
        crash_query_error.as_deref(),
    );
    if let Some(ref sr) = seed_report {
        out["seed_snapshot"] = serde_json::to_value(sr)?;
    }
    if let Some(reason) = build_res
        .get("engine_fallback_reason")
        .filter(|v| !v.is_null())
    {
        out["engine_fallback_reason"] = reason.clone();
    }
    for k in [
        "remote_cas_pulled",
        "remote_cas_pull_ms",
        "remote_cas_pushed",
        "remote_cas_push_ms",
    ] {
        if let Some(v) = build_res.get(k).filter(|v| !v.is_null()) {
            out[k] = v.clone();
        }
    }
    if args.json {
        crate::emit_json_line(serde_json::to_string_pretty(&out)?);
        if !run_ok {
            crate::output::Output::mark_json_emitted();
        }
    } else {
        println!(
            "xcloom run: launched {} ({}) on {}",
            bundle_id,
            app_path.display(),
            target_desc
        );
        if let Some(ref note) = keep_sim_note {
            println!("xcloom run: {note}");
        }
        if let (Some(_), Some(note)) = (&kept, &hot_reload_note) {
            eprintln!("xcloom run: warning: {note}");
        }
        if let Some(ref err) = oslog_error {
            eprintln!("xcloom run: warning: failed to query OSLog entries: {err}");
        }
        if let Some(ref err) = crash_query_error {
            eprintln!("xcloom run: warning: failed to query recent crash logs: {err}");
        }
        for line in &log_lines {
            println!("  {line}");
        }
    }
    check_run_logs_exit_status(&bundle_id, crashes.len(), crash_query_error.as_deref())
}

/// The `xcloom run` command line that repeats this run once a compile error is fixed: the same
/// `--repo`, `--scheme`, `--configuration` and `--device` (each only when given).
pub(crate) fn rerun_command(args: &RunArgs) -> String {
    let quote = crate::merge_cli::shell_quote_posix_arg;
    let mut cmd = String::from("xcloom run");
    if args.repo != Path::new(".") {
        cmd.push_str(&format!(" --repo {}", quote(&args.repo.to_string_lossy())));
    }
    for (flag, value) in [
        ("--scheme", args.scheme.trim()),
        ("--configuration", args.configuration.trim()),
    ] {
        if !value.is_empty() {
            cmd.push_str(&format!(" {flag} {}", quote(value)));
        }
    }
    let device = args.device.trim();
    if !device.is_empty() && device != "sim" {
        cmd.push_str(&format!(" --device {}", quote(device)));
    }
    cmd
}

/// What `/usr/bin/open` reported for a launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenOutcome {
    pub(crate) success: bool,
    /// The exit code; `None` when a signal ended `open`.
    pub(crate) code: Option<i32>,
    pub(crate) stderr: String,
}

/// Opens `app` with `/usr/bin/open -g`: in the background, so the terminal keeps the focus.
fn open_in_background(app: &Path) -> std::io::Result<OpenOutcome> {
    let out = Command::new("/usr/bin/open")
        .arg("-g")
        .arg(app)
        .stdin(Stdio::null())
        .output()?;
    Ok(OpenOutcome {
        success: out.status.success(),
        code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Launches the macOS app at `app_path` with `open` and fails with `launch_failed` when `open`
/// does. LaunchServices refuses an app it cannot start (error -10825 for one whose
/// `LSMinimumSystemVersion` is newer than this Mac), `open` then exits 1, and no app runs; the
/// error gives that reason. `min_system` is the app's `LSMinimumSystemVersion`; `host_version`
/// reads this Mac's version, only when the launch failed.
pub(crate) fn launch_macos_app_with(
    app_path: &Path,
    min_system: Option<&str>,
    host_version: impl FnOnce() -> Option<String>,
    open: impl FnOnce(&Path) -> std::io::Result<OpenOutcome>,
) -> Result<()> {
    let outcome = open(app_path)
        .with_context(|| format!("running /usr/bin/open for {}", app_path.display()))?;
    if outcome.success {
        return Ok(());
    }
    Err(crate::output::CliError::err(
        "launch_failed",
        macos_launch_failure_message(app_path, &outcome, min_system, host_version().as_deref()),
    ))
}

/// LaunchServices `kLSIncompatibleSystemVersionErr`: the app needs a newer macOS.
const LS_INCOMPATIBLE_SYSTEM_VERSION: i64 = -10825;

/// Why `open` could not launch `app_path`, in words: the minimum macOS against this Mac's
/// version for -10825, and `open`'s own first line otherwise. Pure.
pub(crate) fn macos_launch_failure_message(
    app_path: &Path,
    outcome: &OpenOutcome,
    min_system: Option<&str>,
    host_version: Option<&str>,
) -> String {
    let app = app_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| app_path.display().to_string());
    let said = outcome
        .stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let status = match outcome.code {
        Some(code) => format!("exit {code}"),
        None => "killed by a signal".to_string(),
    };
    if launch_services_error(&outcome.stderr) == Some(LS_INCOMPATIBLE_SYSTEM_VERSION) {
        let needs = match min_system {
            Some(min) => format!("it requires macOS {min} or newer"),
            None => "it requires a newer macOS".to_string(),
        };
        let runs = host_version
            .map(|v| format!(" and this Mac runs {v}"))
            .unwrap_or_default();
        return format!(
            "macOS did not open {app}: {needs}{runs} (LaunchServices error {LS_INCOMPATIBLE_SYSTEM_VERSION}). Lower MACOSX_DEPLOYMENT_TARGET (XcodeGen: options.deploymentTarget.macOS) to this Mac's version or below and run again"
        );
    }
    if said.is_empty() {
        format!("macOS did not open {app}: /usr/bin/open failed ({status}) without a message")
    } else {
        format!("macOS did not open {app}: /usr/bin/open failed ({status}): {said}")
    }
}

/// The LaunchServices error number in `open`'s stderr
/// (`_LSOpenURLsWithCompletionHandler() failed with error -10825.`).
fn launch_services_error(stderr: &str) -> Option<i64> {
    let (_, rest) = stderr.split_once("failed with error ")?;
    let digits: String = rest
        .chars()
        .enumerate()
        .take_while(|(i, c)| c.is_ascii_digit() || (*i == 0 && *c == '-'))
        .map(|(_, c)| c)
        .collect();
    digits.parse().ok()
}

#[cfg(test)]
#[path = "run_app_tests.rs"]
mod tests;
