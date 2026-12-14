//! Simulator UI interactions, assertions, posture/orientation controls, screenshot/diff/flow
//! execution, crash inspection, and simulator daemon CLI handlers.

use super::lifecycle::run_sim_snapshot_sub;
use crate::args::{
    SimAssertArgs, SimCalibrateArgs, SimCaptureArgs, SimDaemonSub, SimDragArgs, SimFlowArgs,
    SimScreenshotArgs, SimSnapshotArgs, SimSwipeArgs, SimTapArgs, SimTypeArgs, SimUiArgs,
};
use crate::output::Output;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sim::display::SimDisplayTarget;
use xcloom_sim::{
    default_daemon_idle_secs, default_daemon_socket_path, diff_png_files, enumerate_sim_displays,
    parse_capture_manifest_file, render_sim_assert_human, run_sim_assert, run_sim_capture,
    run_sim_flow, run_sim_flow_with_options, serve_sim_daemon, sim_act_with_telemetry, sim_fold,
    sim_press_button, sim_press_key, sim_rotate_orientation, sim_set_hinge_angle, sim_set_locale,
    sim_unfold, ActionOutcome, DaemonRequest, SimActOptions, SimActionKind, SimAssertRequest,
    SimAssertSpec, SimCaptureOptions, SimDaemonClient, SimFlowOptions, SimFlowStep, SimOrientation,
    SimScreenshotReport, SimVideoRecordOptions, UiTreeFilterOptions,
};

/// The `sim assert --json` / MCP document: the report with the shared `error` object when an
/// assertion failed.
pub(crate) fn sim_assert_json_document(report: &xcloom_sim::SimAssertReport) -> Result<Value> {
    let failure = (!report.ok).then_some(("sim_assert_failed", report.summary.as_str()));
    Ok(crate::output::json_status_document(
        serde_json::to_value(report)?,
        failure,
    ))
}

/// `sim tap` flags as the shared action request (MCP `xcloom_sim` `tap` builds the same).
pub(crate) fn tap_request(a: SimTapArgs) -> xcloom_sim::act::SimActRequest {
    xcloom_sim::act::SimActRequest {
        udid: a.sim.udid,
        display: a.display,
        action: xcloom_sim::act::SimActVerb::Tap,
        target: Some(a.target),
        first: a.first,
        settle: a.settle,
        after_snapshot: a.after_snapshot,
        wait_change_ms: a.wait_change,
        telemetry: a.telemetry,
        return_tree: a.return_tree,
        bundle_id: a.sim.bundle_id,
        dsym: a.dsym,
        ..Default::default()
    }
}

pub(crate) fn type_request(a: SimTypeArgs) -> xcloom_sim::act::SimActRequest {
    xcloom_sim::act::SimActRequest {
        udid: a.sim.udid,
        display: a.display,
        action: xcloom_sim::act::SimActVerb::Type,
        target: a.target,
        first: a.first,
        text: Some(a.text),
        after_snapshot: a.after_snapshot,
        telemetry: a.telemetry,
        return_tree: a.return_tree,
        bundle_id: a.sim.bundle_id,
        dsym: a.dsym,
        ..Default::default()
    }
}

pub(crate) fn swipe_request(a: SimSwipeArgs) -> Result<xcloom_sim::act::SimActRequest> {
    Ok(xcloom_sim::act::SimActRequest {
        udid: a.sim.udid,
        display: a.display,
        action: xcloom_sim::act::SimActVerb::Swipe,
        direction: Some(a.direction),
        distance: Some(a.distance),
        duration_ms: a.duration.map(gesture_duration_ms).transpose()?,
        settle: a.settle,
        after_snapshot: a.after_snapshot,
        telemetry: a.telemetry,
        return_tree: a.return_tree,
        bundle_id: a.sim.bundle_id,
        dsym: a.dsym,
        ..Default::default()
    })
}

pub(crate) fn drag_request(a: SimDragArgs) -> Result<xcloom_sim::act::SimActRequest> {
    Ok(xcloom_sim::act::SimActRequest {
        udid: a.sim.udid,
        display: a.display,
        action: xcloom_sim::act::SimActVerb::Drag,
        from: Some(a.from),
        to: Some(a.to),
        via: a.via,
        steps: a.steps,
        duration_ms: Some(gesture_duration_ms(a.duration)?),
        settle: a.settle,
        after_snapshot: a.after_snapshot,
        ..Default::default()
    })
}

fn gesture_duration_ms(secs: f64) -> Result<u64> {
    if !secs.is_finite() || !(0.02..=10.0).contains(&secs) {
        bail!("invalid --duration {secs}: expected 0.02..=10.0 seconds");
    }
    Ok((secs * 1000.0).round() as u64)
}

pub(super) fn run_sim_act(req: &xcloom_sim::act::SimActRequest, as_json: bool) -> Result<()> {
    let rep = xcloom_sim::act::execute(req)?;
    print_sim_act_report(&rep, as_json)
}

fn print_sim_act_report(rep: &xcloom_sim::act::SimActReport, as_json: bool) -> Result<()> {
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(rep)?);
        return Ok(());
    }
    let driver = rep.driver.as_deref().unwrap_or("native");
    match rep.screen_changed_ms {
        Some(ms) => println!(
            "{} ({driver}, {}ms; screen changed after {ms} ms)",
            rep.detail, rep.elapsed_ms
        ),
        None => println!("{} ({driver}, {}ms)", rep.detail, rep.elapsed_ms),
    }
    match &rep.verification {
        xcloom_sim::act::Verification::Verified { evidence } => println!("  verified: {evidence}"),
        xcloom_sim::act::Verification::Unverified { reason } => println!("  unverified: {reason}"),
        xcloom_sim::act::Verification::Contradicted { expected, observed } => {
            println!("  contradicted: expected {expected}, observed {observed}")
        }
    }
    if let Some(t) = &rep.transform
        && t.calibration != "identity"
    {
        println!(
            "  transform: display={} orientation={} rotation={} calibration={}",
            t.display,
            t.orientation.map(|o| o.as_str()).unwrap_or("unknown"),
            t.rotation_deg
                .map(|d| format!("{d}deg"))
                .unwrap_or_else(|| "none".into()),
            t.calibration
        );
    }
    if let Some(ref after) = rep.after_snapshot {
        let opt = |v: Option<bool>| v.map(|b| b.to_string()).unwrap_or_else(|| "n/a".into());
        println!(
            "  after_snapshot: settled={} waited={} changed={} +{} -{} ({})",
            opt(after.settled),
            after
                .settle_waited_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "n/a".into()),
            opt(after.changed_from_baseline),
            after.delta.added_elements.len(),
            after.delta.removed_elements.len(),
            after.delta.summary
        );
        print!("{}", after.compact_text);
    }
    if let Some(ref tel) = rep.telemetry {
        print_action_telemetry(tel);
    }
    if let Some(ref compact) = rep.compact_tree {
        print!("{compact}");
    }
    Ok(())
}

pub(crate) fn print_sim_outcome(out: &ActionOutcome, as_json: bool) -> Result<()> {
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(out)?);
        return Ok(());
    }
    match out.screen_changed_ms {
        Some(ms) => println!("{} (screen changed after {ms} ms)", out.detail),
        None => println!("{}", out.detail),
    }
    if let Some(ref tel) = out.telemetry {
        print_action_telemetry(tel);
    }
    if let Some(ref ctree) = out.compact_tree {
        print!("{ctree}");
    }
    Ok(())
}

fn print_action_telemetry(tel: &xcloom_sim::telemetry::ActionTelemetry) {
    let hitch_tag = match tel.ui_hitch_warning {
        Some(true) => " [UI HITCH WARNING]",
        Some(false) => "",
        None => " [hitch unknown]",
    };
    let settled = tel
        .settled_ms
        .map_or_else(|| "unavailable".to_string(), |ms| format!("{ms}ms"));
    println!(
        "  telemetry: settled={settled}{hitch_tag} rss={:?}B delta={:?}B oslog_errors={}",
        tel.process_rss_bytes,
        tel.rss_delta_bytes,
        tel.oslog_errors.len()
    );
    if let Some(ref crash) = tel.symbolicated_crash {
        println!(
            "  [CRASH DETECTED] {} — {}",
            crash.app_name, crash.exception_summary
        );
        for frame in crash.top_frames.iter().take(5) {
            println!("    {frame}");
        }
    }
}

pub(super) fn run_sim_tree(
    udid: &str,
    display: Option<SimDisplayTarget>,
    include_private_views: bool,
    as_json: bool,
) -> Result<()> {
    let (snap, scan) = xcloom_sim::capture_ui_tree_with_occlusion(
        udid,
        display,
        UiTreeFilterOptions {
            include_private_views,
        },
    )?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(
            &xcloom_sim::occlusion::ui_tree_json(&snap, &scan)?,
        )?);
    } else {
        print!(
            "{}",
            xcloom_sim::occlusion::format_compact_tree_with_occlusion(&snap, &scan)
        );
    }
    Ok(())
}

pub(super) fn run_sim_assert_cmd(a: SimAssertArgs, cli_out: Output) -> Result<()> {
    let req = SimAssertRequest {
        udid: a.udid,
        display: a.display,
        app: a.app,
        process: a.process,
        dsym: a.dsym,
        last_secs: a.last_secs,
        spec: SimAssertSpec {
            exists: a.exists,
            not_exists: a.not_exists,
            text_contains: a.text_contains,
            no_truncation: a.no_truncation,
            no_crashes: a.no_crashes,
            no_error_logs: a.no_error_logs,
            include_private_views: a.include_private_views,
            first: a.first,
            strict_coverage: a.strict_coverage,
        },
    };
    let report = run_sim_assert(&req)?;
    if cli_out.json_with(a.json) {
        let doc = sim_assert_json_document(&report)?;
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
    } else {
        print!("{}", render_sim_assert_human(&report));
    }
    if !report.ok {
        return Err(crate::output::CliError::err(
            "sim_assert_failed",
            report.summary,
        ));
    }
    Ok(())
}

pub(super) fn run_sim_displays(udid: &str, as_json: bool) -> Result<()> {
    let raw = enumerate_sim_displays(udid)?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(
            &json!({ "udid": udid, "displays_raw": raw }),
        )?);
    } else {
        print!("{raw}");
    }
    Ok(())
}

fn emit_posture_report(
    rep: &impl serde::Serialize,
    status: &str,
    reason: Option<&str>,
    human_line: String,
    as_json: bool,
) -> Result<()> {
    let failure = xcloom_sim::posture::posture_failure(status, reason);
    if as_json {
        crate::output::emit_json_report(rep, failure.as_ref().map(|(c, m)| (*c, m.as_str())))?;
    } else {
        println!("{human_line}");
    }
    if let Some((code, msg)) = failure {
        return Err(crate::output::CliError::err(code, msg));
    }
    Ok(())
}

fn reason_suffix(reason: Option<&str>) -> String {
    reason.map(|r| format!(": {r}")).unwrap_or_default()
}

pub(super) fn run_sim_unfold(udid: &str, settle_ms: u64, as_json: bool) -> Result<()> {
    let rep = sim_unfold(udid, settle_ms)?;
    let line = format!(
        "xcloom sim unfold: {} ({}) -> {:.0} deg ({}) in {} ms ({}{})",
        rep.device_name,
        rep.udid,
        rep.angle_deg,
        rep.posture,
        rep.elapsed_ms,
        rep.status,
        reason_suffix(rep.reason.as_deref())
    );
    emit_posture_report(&rep, &rep.status, rep.reason.as_deref(), line, as_json)
}

pub(super) fn run_sim_fold(udid: &str, settle_ms: u64, as_json: bool) -> Result<()> {
    let rep = sim_fold(udid, settle_ms)?;
    let line = format!(
        "xcloom sim fold: {} ({}) -> {:.0} deg ({}) in {} ms ({}{})",
        rep.device_name,
        rep.udid,
        rep.angle_deg,
        rep.posture,
        rep.elapsed_ms,
        rep.status,
        reason_suffix(rep.reason.as_deref())
    );
    emit_posture_report(&rep, &rep.status, rep.reason.as_deref(), line, as_json)
}

pub(super) fn run_sim_hinge(udid: &str, angle: f64, settle_ms: u64, as_json: bool) -> Result<()> {
    let rep = sim_set_hinge_angle(udid, angle, settle_ms)?;
    let line = format!(
        "xcloom sim hinge: {} ({}) -> {:.1} deg ({}) in {} ms ({}{})",
        rep.device_name,
        rep.udid,
        rep.angle_deg,
        rep.posture,
        rep.elapsed_ms,
        rep.status,
        reason_suffix(rep.reason.as_deref())
    );
    emit_posture_report(&rep, &rep.status, rep.reason.as_deref(), line, as_json)
}

pub(super) fn run_sim_rotate(udid: &str, orientation: &str, as_json: bool) -> Result<()> {
    let orient = SimOrientation::parse(orientation)?;
    let rep = sim_rotate_orientation(udid, orient)?;
    let line = format!(
        "xcloom sim rotate: {} ({}) -> {} in {} ms ({}{})",
        rep.device_name,
        rep.udid,
        rep.orientation,
        rep.elapsed_ms,
        rep.status,
        reason_suffix(rep.reason.as_deref())
    );
    emit_posture_report(&rep, &rep.status, rep.reason.as_deref(), line, as_json)
}

pub(super) fn run_sim_ui(a: SimUiArgs, cli_out: Output) -> Result<()> {
    let locale_rep = match a.locale.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(loc) => Some(sim_set_locale(&a.udid, loc, None)?),
        None => None,
    };
    let ui_settings = xcloom_sim::SimUiSettings {
        appearance: a.appearance,
        content_size: a.content_size,
        increase_contrast: a.increase_contrast,
    };
    let rep = xcloom_sim::sim_set_ui(&a.udid, &ui_settings)?;
    if cli_out.json_with(a.json) {
        let mut doc = serde_json::to_value(&rep)?;
        if let (Some(obj), Some(loc)) = (doc.as_object_mut(), &locale_rep) {
            obj.insert("locale".to_string(), serde_json::to_value(loc)?);
        }
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
    } else {
        println!(
            "xcloom sim ui: {} ({}): appearance {}, content size {}, increase contrast {}",
            rep.device_name, rep.udid, rep.appearance, rep.content_size, rep.increase_contrast
        );
        if let Some(ref loc) = locale_rep {
            println!("  locale: {} (language: {})", loc.locale, loc.language);
        }
    }
    Ok(())
}

pub(super) fn run_sim_calibrate(a: SimCalibrateArgs, cli_out: Output) -> Result<()> {
    let req = xcloom_sim::display::probe::CalibrateRequest {
        udid: a.udid,
        display: a.display,
        orientations: xcloom_sim::display::probe::parse_orientations(&a.orientations)
            .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))?,
        bundle_id: a.bundle_id,
        dry_run: a.dry_run,
    };
    let rep = xcloom_sim::display::probe::run_calibration(&req)?;
    let failure = (!rep.ok).then_some((
        "calibration_failed",
        "calibration did not verify every requested orientation",
    ));
    if cli_out.json_with(a.json) {
        crate::output::emit_json_report(&rep, failure)?;
    } else {
        for r in &rep.results {
            println!(
                "xcloom sim calibrate: {} {} {}: {}{}",
                rep.device_type_id,
                rep.display,
                r.observed
                    .or(r.requested)
                    .map(|o| o.as_str())
                    .unwrap_or("unknown orientation"),
                r.status,
                r.reason
                    .as_deref()
                    .map(|x| format!(" ({x})"))
                    .unwrap_or_default()
            );
        }
    }
    if !rep.ok {
        return Err(crate::output::CliError::err(
            "calibration_failed",
            "calibration did not verify every requested orientation",
        ));
    }
    Ok(())
}

pub(super) fn run_sim_key_or_button(
    udid: &str,
    bundle_id: Option<String>,
    kind: SimActionKind,
    telemetry: bool,
    return_tree: bool,
    dsym: Option<PathBuf>,
    want_json: bool,
) -> Result<()> {
    if telemetry || return_tree || want_json {
        let out = sim_act_with_telemetry(
            udid,
            kind,
            &SimActOptions {
                bundle_id,
                return_tree,
                collect_telemetry: telemetry,
                settle_timeout_ms: 1500,
                dsym_path: dsym,
                wait_change_ms: None,
                first: false,
            },
        )?;
        print_sim_outcome(&out, want_json)
    } else {
        let msg = match kind {
            SimActionKind::PressKey { key } => sim_press_key(udid, &key)?,
            SimActionKind::PressButton { button } => sim_press_button(udid, &button)?,
            _ => unreachable!("run_sim_key_or_button only accepts PressKey or PressButton"),
        };
        println!("{msg}");
        Ok(())
    }
}

pub(super) fn run_sim_capture_cmd(a: SimCaptureArgs, cli_out: Output) -> Result<()> {
    let parsed = parse_capture_manifest_file(&a.manifest)?;
    let rep = run_sim_capture(
        &parsed,
        &SimCaptureOptions {
            udid: a.udid,
            app: a.app,
            bundle_id: a.bundle_id,
            device_type: a.device_type,
            runtime: a.runtime,
            min_os: a.min_os,
            stock: a.stock,
            out_dir: a.out_dir,
            wait_secs: a.wait_secs,
            ttl_secs: a.ttl_secs,
        },
    )?;
    cli_out.emit_or(cli_out.json_with(a.json), &rep, || {
        println!(
            "xcloom sim capture: {}/{} shots passed on {} ({} ms){}",
            rep.succeeded,
            rep.total_shots,
            rep.udid,
            rep.elapsed_ms,
            if rep.released_and_shut_down {
                " | lease released & shut down"
            } else {
                ""
            }
        );
        for s in &rep.shots {
            if s.ok {
                println!(
                    "  [PASS] {} -> {} ({:.1} KB)",
                    s.name,
                    s.path.display(),
                    s.bytes.unwrap_or(0) as f64 / 1024.0
                );
            } else {
                println!(
                    "  [FAIL] {} -> {}: {}",
                    s.name,
                    s.path.display(),
                    s.error.as_deref().unwrap_or("capture failed")
                );
            }
        }
    })?;
    if !rep.ok {
        return Err(crate::output::CliError::err(
            "sim_capture_failed",
            format!(
                "{} of {} capture shot(s) failed",
                rep.failed, rep.total_shots
            ),
        ));
    }
    Ok(())
}

pub(super) fn run_sim_screenshot_sub(a: SimScreenshotArgs, cli_out: Output) -> Result<()> {
    crate::sim_screenshot_cli::run_sim_screenshot_cmd(
        a.out,
        a.output_flag,
        xcloom_sim::screenshot_flow::ScreenshotFlowRequest {
            udid: a.udid,
            display: a.display,
            duo_display: a.duo_display,
            duo_both: a.duo_both,
            inner_out: a.inner_out,
            auto_unfold: a.auto_unfold,
            install: a.install,
            clean_install: a.clean_install,
            launch: a.launch,
            terminate_first: a.terminate_first,
            launch_args: a.launch_args,
            locale: a.locale,
            wait_for: a.wait_for,
            min_wait_ms: a.min_wait_ms,
            status_bar: a.status_bar,
            appearance: a.appearance,
            content_size: a.content_size,
            persist_ui: a.persist_ui,
            settle_ms: a.settle_ms,
            ..Default::default()
        },
        cli_out.json_with(a.json),
    )
}

pub(super) fn run_sim_diff(
    baseline: &Path,
    candidate: &Path,
    out: Option<&Path>,
    tolerance: u8,
    max_mismatch_pct: f64,
    as_json: bool,
) -> Result<()> {
    let sum = diff_png_files(baseline, candidate, out, tolerance, max_mismatch_pct)?;
    let failure = (!sum.passed).then(|| {
        format!(
            "xcloom sim diff: {:.4}% of pixels differ ({} px), above the {max_mismatch_pct}% limit",
            sum.mismatch_pct, sum.mismatched_pixels
        )
    });
    if as_json {
        crate::output::emit_json_report(&sum, failure.as_deref().map(|m| ("sim_diff_failed", m)))?;
    } else {
        println!(
            "xcloom sim diff: {} ({:.4}% mismatch, {} px changed, bbox={})",
            if sum.passed { "PASS" } else { "FAIL" },
            sum.mismatch_pct,
            sum.mismatched_pixels,
            sum.changed_bbox_text()
        );
    }
    if let Some(msg) = failure {
        return Err(crate::output::CliError::err("sim_diff_failed", msg));
    }
    Ok(())
}

pub(super) fn run_sim_crashes(
    udid: Option<&str>,
    app: Option<&str>,
    dsym: Option<&Path>,
    since_secs: u64,
    as_json: bool,
) -> Result<()> {
    let resolved_udid = match udid.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(xcloom_sim::boot::resolve_target_udid(raw, false)?),
        None => None,
    };
    let crashes =
        xcloom_sim::sim_recent_crashes_for_udid(app, dsym, since_secs, resolved_udid.as_deref())?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&crashes)?);
    } else if crashes.is_empty() {
        println!("xcloom sim crashes: 0 crashes in last {since_secs}s");
    } else {
        for c in crashes {
            println!(
                "[CRASH] {} — {} ({})",
                c.app_name,
                c.exception_summary,
                c.ips_path.display()
            );
            for f in c.top_frames.iter().take(8) {
                println!("  {f}");
            }
        }
    }
    Ok(())
}

fn print_flow_steps(steps: &[xcloom_sim::SimStepReceipt]) {
    for r in steps {
        println!(
            "[{}] {:<12} {:>5} ms  {}",
            r.step_index, r.op, r.elapsed_ms, r.detail
        );
    }
}

pub(super) fn run_sim_flow_cmd(a: SimFlowArgs, cli_out: Output) -> Result<()> {
    let want_json = cli_out.json_with(a.json);
    let steps: Vec<SimFlowStep> = serde_json::from_str(&fs::read_to_string(&a.flow_json_path)?)?;
    if let Some(record_out) = a.record {
        let opts = SimFlowOptions {
            record: Some(SimVideoRecordOptions {
                out_path: record_out,
                fps: a.fps,
                codec: a.codec,
                display: a.display,
                status_bar: !a.no_status_bar,
                lead_in_ms: a.lead_in_ms,
                lead_out_ms: a.lead_out_ms,
            }),
            display: a.display,
            use_daemon: true,
        };
        let report = run_sim_flow_with_options(&a.udid, &steps, &opts)?;
        cli_out.emit_or(want_json, &report, || {
            print_flow_steps(&report.steps);
            if let Some(ref rec) = report.recording {
                let fps_label = match rec.fps {
                    Some(f) if rec.cfr => format!("{f}fps CFR"),
                    _ => "raw VFR".to_string(),
                };
                println!(
                    "recorded {} ({} KB, {}, {} ms)",
                    rec.path.display(),
                    rec.bytes / 1024,
                    fps_label,
                    rec.duration_ms
                );
            }
        })
    } else {
        let receipts = if a.display.is_some() {
            let opts = SimFlowOptions {
                record: None,
                display: a.display,
                use_daemon: steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. })),
            };
            run_sim_flow_with_options(&a.udid, &steps, &opts)?.steps
        } else {
            run_sim_flow(&a.udid, &steps)?
        };
        cli_out.emit_or(want_json, &receipts, || print_flow_steps(&receipts))
    }
}

pub(super) async fn run_sim_daemon(sub: SimDaemonSub, cli_out: Output) -> Result<()> {
    match sub {
        SimDaemonSub::Start {
            idle_timeout,
            socket,
            json: sub_json,
        } => {
            let sock = socket.unwrap_or_else(default_daemon_socket_path);
            let client = SimDaemonClient::new(sock, idle_timeout);
            client.ensure_running()?;
            let st = client.status();
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "xcloom sim daemon: running pid={} socket={} idle_timeout={}s native_hid={}",
                    st.pid, st.socket_path, st.idle_timeout_secs, st.native_hid_ready
                );
            }
        }
        SimDaemonSub::Serve {
            socket,
            idle_timeout,
        } => {
            let sock = socket.unwrap_or_else(default_daemon_socket_path);
            serve_sim_daemon(&sock, std::time::Duration::from_secs(idle_timeout), None).await?;
            // The daemon has closed its sessions, released its leases and removed its
            // socket. A CoreSimulator call that never returned may still hold a blocking
            // thread, and dropping the runtime would wait for it forever, leaving an
            // invisible process behind; nothing else is left to do, so exit now.
            std::process::exit(0);
        }
        SimDaemonSub::Status {
            socket,
            json: sub_json,
        } => {
            let sock = socket.unwrap_or_else(default_daemon_socket_path);
            let st = SimDaemonClient::new(sock, default_daemon_idle_secs()).status();
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&st)?);
            } else if st.running {
                println!(
                    "xcloom sim daemon: running pid={} socket={} uptime={}ms idle={}ms/{}s sessions={} cached_snapshots={} native_hid={} warm_hid={}",
                    st.pid,
                    st.socket_path,
                    st.uptime_ms,
                    st.idle_ms,
                    st.idle_timeout_secs,
                    st.active_sessions.len(),
                    st.cached_snapshots,
                    st.native_hid_ready,
                    st.warm_hid_connections
                );
            } else {
                println!(
                    "xcloom sim daemon: stopped (socket={}, native_hid_ready={})",
                    st.socket_path, st.native_hid_ready
                );
            }
        }
        SimDaemonSub::Stop {
            socket,
            json: sub_json,
        } => {
            let sock = socket.unwrap_or_else(default_daemon_socket_path);
            let stopped = SimDaemonClient::new(sock.clone(), default_daemon_idle_secs()).stop()?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "stopped": stopped,
                    "socket_path": sock.display().to_string(),
                }))?);
            } else if stopped {
                println!("xcloom sim daemon: stopped ({})", sock.display());
            } else {
                println!("xcloom sim daemon: not running ({})", sock.display());
            }
        }
    }
    Ok(())
}

pub(super) fn run_sim_snapshot_cmd(a: SimSnapshotArgs, cli_out: Output) -> Result<()> {
    let want_json = cli_out.json_with(a.json);
    match a.sub {
        Some(snap_sub) => run_sim_snapshot_sub(snap_sub, want_json),
        None => {
            let resp = SimDaemonClient::default().call(&DaemonRequest::Snapshot {
                udid: a.udid,
                display: a.display,
                include_private_views: a.include_private_views,
                inspect_bundle_id: a.inspect_bundle_id,
                inspect_port: a.inspect_port,
            })?;
            if !resp.ok {
                return Err(resp.into_error("simulator daemon snapshot failed"));
            }
            let snap = resp.snapshot.ok_or_else(|| {
                anyhow::anyhow!("simulator daemon snapshot response missing payload")
            })?;
            cli_out.emit_or(want_json, &snap, || print!("{}", snap.compact_text))
        }
    }
}

/// One-line human summary of `xcloom sim screenshot`.
pub(crate) fn format_sim_screenshot_human(rep: &SimScreenshotReport) -> String {
    let kb = |b: usize| b as f64 / 1024.0;
    let mut line = match (&rep.inner_path, rep.inner_bytes) {
        (Some(inner), Some(inner_bytes)) => format!(
            "xcloom sim screenshot (duo-both): cover={} ({:.1} KB) + inner={} ({:.1} KB)",
            rep.path.display(),
            kb(rep.bytes),
            inner.display(),
            kb(inner_bytes)
        ),
        _ => {
            let disp = rep
                .display
                .map(|d| format!(" [display={d}]"))
                .unwrap_or_default();
            format!(
                "xcloom sim screenshot{disp}: {} ({:.1} KB)",
                rep.path.display(),
                kb(rep.bytes)
            )
        }
    };
    if let Some(bundle) = &rep.launched {
        line.push_str(&format!(" | launched {bundle}"));
    }
    if rep.status_bar_overridden {
        line.push_str(" | status bar 9:41");
    }
    if let Some(ready_ms) = rep.ui_ready_ms {
        line.push_str(&format!(" | ui ready in {ready_ms} ms"));
    }
    if !rep.content_drawn && rep.launched.is_none() {
        line.push_str(" | blank frame (no app content)");
    } else if !rep.content_drawn {
        line.push_str(&format!(
            " | no app content after {} ms (launch screen only)",
            rep.settled_ms
        ));
    } else if rep.settled {
        line.push_str(&format!(" | settled in {} ms", rep.settled_ms));
    } else {
        line.push_str(&format!(
            " | screen still changing after {} ms (captured anyway)",
            rep.settled_ms
        ));
    }
    line
}
