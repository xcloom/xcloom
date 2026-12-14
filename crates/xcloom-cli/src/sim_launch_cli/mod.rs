//! iOS Simulator CLI dispatch (`xcloom sim`), lifecycle and slim planning, UI actions,
//! and instrumented launch orchestration.

mod actions;
mod instrumented;
mod lifecycle;

#[cfg(test)]
pub(crate) use actions::{drag_request, swipe_request, tap_request, type_request};
pub(crate) use actions::{format_sim_screenshot_human, sim_assert_json_document};
pub(crate) use instrumented::execute_sim_launch_instrumented_cancellable;
#[cfg(test)]
pub(crate) use instrumented::{
    build_instrumented_launch_report, execute_sim_launch_instrumented, feel_probe_disabled_value,
    format_launch_crash_summary, parse_sim_env_kv, resolve_app_exit,
    validate_instrumented_launch_outcome, verify_probe_init_record, wait_for_launch_crash_summary,
    AutoTempProbeLogGuard, MatchedLaunchCrash,
};
#[cfg(test)]
pub(crate) use lifecycle::run_sim_snapshot_sub;
pub(crate) use lifecycle::{
    resolve_boot_slim_plan, resolve_sim_boot_with_repo_defaults,
    resolve_sim_lease_with_repo_defaults, validate_snapshot_explicit_udid, with_slim_source,
};

use crate::args::SimSub;
use crate::device_cli::run_macos_ui_sub;
use crate::output::Output;
use anyhow::Result;
use xcloom_sim::{
    run_reap_daemon, sim_install_app_report, sim_recent_logs, sim_wait_for_selector_report,
    SimActionKind,
};

pub(crate) async fn run_sim_sub(sub: SimSub, cli_out: Output) -> Result<()> {
    match sub {
        SimSub::Status { json } => lifecycle::run_sim_status(cli_out.json_with(json))?,
        SimSub::Profiles { category, json } => {
            lifecycle::run_sim_profiles(category.as_deref(), cli_out.json_with(json))?
        }
        SimSub::Explain(a) => lifecycle::run_sim_explain(*a, cli_out)?,
        SimSub::List(a) => lifecycle::run_sim_list(*a, cli_out)?,
        SimSub::Boot(a) => lifecycle::run_sim_boot(*a, cli_out)?,
        SimSub::Shutdown { udid, lease_token } => {
            lifecycle::run_sim_shutdown(&udid, lease_token.as_deref())?
        }
        SimSub::Lease(l) => lifecycle::run_sim_lease(*l, cli_out)?,
        SimSub::ReapDaemon { poll_ms } => {
            let _ = run_reap_daemon(poll_ms)?;
        }
        SimSub::Install { app_path, udid } => {
            let report = sim_install_app_report(&udid, &app_path)?;
            cli_out.emit_or(false, &report, || println!("{report}"))?;
        }
        SimSub::Launch(a) => lifecycle::run_sim_launch(*a, cli_out)?,
        SimSub::LaunchInstrumented(a) => instrumented::run_sim_launch_instrumented(*a, cli_out)?,
        SimSub::Location(cmd) => lifecycle::run_sim_location(cmd.sub, cli_out)?,
        SimSub::Privacy(a) => lifecycle::run_sim_privacy(*a, cli_out)?,
        SimSub::Locale(a) => lifecycle::run_sim_locale(*a, cli_out)?,
        SimSub::OpenUrl { url, udid, json } => {
            lifecycle::run_sim_open_url(&udid, &url, cli_out.json_with(json))?
        }
        SimSub::Push {
            payload,
            bundle_id,
            udid,
            json,
        } => lifecycle::run_sim_push(&udid, &bundle_id, &payload, cli_out.json_with(json))?,
        SimSub::Tree {
            udid,
            display,
            include_private_views,
            json,
        } => actions::run_sim_tree(
            &udid,
            display,
            include_private_views,
            cli_out.json_with(json),
        )?,
        SimSub::Assert(a) => actions::run_sim_assert_cmd(*a, cli_out)?,
        SimSub::Displays { udid, json } => {
            actions::run_sim_displays(&udid, cli_out.json_with(json))?
        }
        SimSub::Unfold {
            udid,
            settle_ms,
            json,
        } => actions::run_sim_unfold(&udid, settle_ms, cli_out.json_with(json))?,
        SimSub::Fold {
            udid,
            settle_ms,
            json,
        } => actions::run_sim_fold(&udid, settle_ms, cli_out.json_with(json))?,
        SimSub::Hinge {
            angle,
            udid,
            settle_ms,
            json,
        } => actions::run_sim_hinge(&udid, angle, settle_ms, cli_out.json_with(json))?,
        SimSub::Ui(a) => actions::run_sim_ui(*a, cli_out)?,
        SimSub::Calibrate(a) => actions::run_sim_calibrate(*a, cli_out)?,
        SimSub::Rotate {
            orientation,
            udid,
            json,
        } => actions::run_sim_rotate(&udid, &orientation, cli_out.json_with(json))?,
        SimSub::Tap(a) => {
            let as_json = cli_out.json_with(a.json);
            actions::run_sim_act(&actions::tap_request(*a), as_json)?;
        }
        SimSub::Type(a) => {
            let as_json = cli_out.json_with(a.json);
            actions::run_sim_act(&actions::type_request(*a), as_json)?;
        }
        SimSub::Swipe(a) => {
            let as_json = cli_out.json_with(a.json);
            actions::run_sim_act(&actions::swipe_request(*a)?, as_json)?;
        }
        SimSub::Drag(a) => {
            let as_json = cli_out.json_with(a.json);
            actions::run_sim_act(&actions::drag_request(*a)?, as_json)?;
        }
        SimSub::Key(a) => actions::run_sim_key_or_button(
            &a.sim.udid,
            a.sim.bundle_id,
            SimActionKind::PressKey { key: a.key },
            a.telemetry,
            a.return_tree,
            a.dsym,
            cli_out.json_with(a.json),
        )?,
        SimSub::Button(a) => actions::run_sim_key_or_button(
            &a.sim.udid,
            a.sim.bundle_id,
            SimActionKind::PressButton { button: a.button },
            a.telemetry,
            a.return_tree,
            a.dsym,
            cli_out.json_with(a.json),
        )?,
        SimSub::WaitFor {
            target,
            timeout_ms,
            udid,
            display,
        } => {
            let report = sim_wait_for_selector_report(&udid, display, &target, timeout_ms)?;
            cli_out.emit_or(false, &report, || println!("{report}"))?;
        }
        SimSub::Capture(a) => actions::run_sim_capture_cmd(*a, cli_out)?,
        SimSub::Screenshot(a) => actions::run_sim_screenshot_sub(*a, cli_out)?,
        SimSub::Diff {
            baseline,
            candidate,
            out,
            tolerance,
            max_mismatch_pct,
            json,
        } => actions::run_sim_diff(
            &baseline,
            &candidate,
            out.as_deref(),
            tolerance,
            max_mismatch_pct,
            cli_out.json_with(json),
        )?,
        SimSub::Logs {
            udid,
            process,
            last_secs,
            json,
        } => {
            let lines = sim_recent_logs(&udid, process.as_deref(), last_secs)?;
            if cli_out.json_with(json) {
                crate::emit_json_line(serde_json::to_string_pretty(&lines)?);
            } else {
                for l in lines {
                    println!("{l}");
                }
            }
        }
        SimSub::Crashes {
            udid,
            app,
            dsym,
            since_secs,
            json,
        } => actions::run_sim_crashes(
            udid.as_deref(),
            app.as_deref(),
            dsym.as_deref(),
            since_secs,
            cli_out.json_with(json),
        )?,
        SimSub::Macos { sub } => run_macos_ui_sub(sub, cli_out)?,
        SimSub::Flow(a) => actions::run_sim_flow_cmd(*a, cli_out)?,
        SimSub::Daemon(d) => actions::run_sim_daemon(d.sub, cli_out).await?,
        SimSub::Snapshot(a) => actions::run_sim_snapshot_cmd(*a, cli_out)?,
    }
    Ok(())
}

#[cfg(test)]
#[path = "../sim_launch_cli_tests.rs"]
mod sim_repo_defaults_tests;
