//! iOS Simulator CLI dispatch (`xcloom sim`), instrumented launch orchestration, crash matching,
//! and display screenshot helpers.

use crate::args::{
    SimAssertArgs, SimBootArgs, SimButtonArgs, SimCalibrateArgs, SimCaptureArgs, SimDaemonCmd,
    SimDaemonSub, SimDragArgs, SimExplainArgs, SimFlowArgs, SimKeyArgs, SimLaunchArgs,
    SimLaunchInstrumentedArgs, SimLeaseArgs, SimListArgs, SimLocaleArgs, SimLocationSub,
    SimPrivacyArgs, SimScreenshotArgs, SimSlimFlags, SimSnapshotArgs, SimSnapshotSub, SimSub,
    SimSwipeArgs, SimTapArgs, SimTypeArgs, SimUiArgs,
};
use crate::device_cli::run_macos_ui_sub;
use crate::output::{render_error_message, Output, EXIT_FAILURE};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sim::{
    analyze_app_slim_requirements, boot::shutdown_simulator_as, boot_simulator_report_with_plan,
    build_simctl_launch_env, build_slim_profiles_catalog, cleanup_stale_probe_temp_files,
    default_daemon_idle_secs, default_daemon_socket_path, default_lease_owner_pid,
    detect_dyld_load_error, diff_png_files, enumerate_sim_displays,
    hydrate_simulator_app_container, list_lease_views, list_sim_devices_filtered,
    parse_capture_manifest_file, parse_lat_lon, parse_simctl_launched_pid,
    reap_expired_leases_once, render_sim_assert_human, resolve_requested_slim_plan,
    resolve_slim_plan, run_reap_daemon, run_sim_assert, run_sim_capture, run_sim_flow,
    run_sim_flow_with_options, serve_sim_daemon, sim_act_with_telemetry, sim_fold, sim_install_app,
    sim_launch_app, sim_location_clear, sim_location_route, sim_location_set, sim_open_url_report,
    sim_press_button, sim_press_key, sim_privacy, sim_push_apns, sim_recent_logs,
    sim_rotate_orientation, sim_set_hinge_angle, sim_set_locale, sim_unfold,
    sim_wait_for_selector_on_display, validate_explicit_sim_udid, verify_ios_simulator_dylib_file,
    verify_sim_app_installed, ActionOutcome, AppSlimPlan, BootReport, DaemonRequest, LeaseRequest,
    SimActOptions, SimActionKind, SimAssertRequest, SimAssertSpec, SimCaptureOptions,
    SimDaemonClient, SimFlowOptions, SimFlowStep, SimInstrumentedLaunchSpec, SimListFilter,
    SimOrientation, SimScreenshotReport, SimVideoRecordOptions, SlimPlanInputs, SlimPlanSource,
    SlimPolicy, SlimProfilesCatalog, UiTreeFilterOptions,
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

/// `--duration SECS` for swipe and drag, in milliseconds (`0.02..=10.0` seconds).
fn gesture_duration_ms(secs: f64) -> Result<u64> {
    if !secs.is_finite() || !(0.02..=10.0).contains(&secs) {
        bail!("invalid --duration {secs}: expected 0.02..=10.0 seconds");
    }
    Ok((secs * 1000.0).round() as u64)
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

fn resolve_slim_plan_from_flags(flags: &SimSlimFlags, stock: bool) -> Result<Option<AppSlimPlan>> {
    let policy = SlimPolicy::from_profile_and_overrides(
        flags.profile.as_deref(),
        &flags.keep_category,
        &flags.disable_category,
        &flags.keep,
    )?;
    resolve_requested_slim_plan(&policy, flags.for_path.as_deref(), stock)
}

/// The slim plan of `sim boot` / `sim lease` and where it came from, through the one resolver
/// ([`xcloom_sim::resolve_slim_plan`]): the flags when `--stock` or any slim flag is given, else
/// the app of `.xcloom/hot-session.json` in `cwd`, else the iOS project in `cwd`. Analysis
/// problems are printed to stderr and leave the default profile.
pub(crate) fn resolve_boot_slim_plan(
    flags: &SimSlimFlags,
    stock: bool,
    cwd: &Path,
) -> Result<(Option<AppSlimPlan>, SlimPlanSource)> {
    let flagged = stock
        || flags.for_path.is_some()
        || flags.profile.is_some()
        || !flags.keep_category.is_empty()
        || !flags.disable_category.is_empty()
        || !flags.keep.is_empty();
    let explicit = if flagged {
        Some(resolve_slim_plan_from_flags(flags, stock)?)
    } else {
        None
    };
    let hot_app = if flagged {
        None
    } else {
        crate::hot_reload_cli::load_hot_session_state(cwd)
            .and_then(|state| state.app_path)
            .map(|p| if p.is_relative() { cwd.join(p) } else { p })
    };
    let project = (!flagged && xcloom_frameworks::detect_project(cwd).is_ok()).then_some(cwd);
    let resolved = resolve_slim_plan(SlimPlanInputs {
        explicit,
        app_bundles: Vec::new(),
        hot_session_app: hot_app.as_deref(),
        hot_session_app_exists: hot_app.as_deref().is_some_and(Path::is_dir),
        project_dir: project,
    });
    for w in &resolved.warnings {
        eprintln!("xcloom: {w}");
    }
    Ok((resolved.plan, resolved.source))
}

/// `value` (a JSON object) with `slim_source` added.
pub(crate) fn with_slim_source(mut value: Value, source: &SlimPlanSource) -> Result<Value> {
    if let Value::Object(map) = &mut value {
        map.insert("slim_source".into(), serde_json::to_value(source)?);
    }
    Ok(value)
}

fn print_slim_profiles_catalog(cat: &SlimProfilesCatalog) {
    println!(
        "xcloom sim profiles: {} category(ies), {} default-disabled daemon(s), {} total categorized, {} always-protected",
        cat.total_categories,
        cat.default_disabled_daemon_count,
        cat.total_categorized_daemon_count,
        cat.always_protected_daemons.len(),
    );
    println!();
    println!(
        "{:<14} {:<15} {:>7}  Description / Impact",
        "Category", "Default", "Daemons"
    );
    for c in &cat.categories {
        let def = if c.default_disabled {
            "disabled"
        } else {
            "kept (opt-in)"
        };
        println!(
            "{:<14} {:<15} {:>7}  {}",
            c.id, def, c.daemon_count, c.description
        );
        println!("{:<39}  impact: {}", "", c.impact);
        if cat.categories.len() == 1 {
            println!("  daemons: {}", c.daemons.join(", "));
        }
    }
    println!();
    println!(
        "Always protected ({}): {}",
        cat.always_protected_daemons.len(),
        cat.always_protected_daemons.join(", ")
    );
}

fn print_app_slim_plan(plan: &AppSlimPlan) {
    let target_desc = plan
        .target_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<default>".to_string());
    println!(
        "xcloom sim explain: {} (mode={}, artifacts={}, analysis={} ms)",
        target_desc, plan.mode, plan.inspected_artifacts, plan.analysis_ms
    );
    if plan.kept_categories.is_empty() {
        println!("  kept categories (0): none");
    } else {
        println!("  kept categories ({}):", plan.kept_categories.len());
        for kept in &plan.kept_categories {
            println!("    - {}: {}", kept.id, kept.reasons.join("; "));
        }
    }
    println!(
        "  disabled categories ({}): {}",
        plan.disabled_categories.len(),
        plan.disabled_categories.join(", ")
    );
    println!("  disabled daemons: {}", plan.disabled_daemons.len());
    if !plan.kept_daemons.is_empty() {
        println!(
            "  explicitly kept daemons: {}",
            plan.kept_daemons.join(", ")
        );
    }
    if !plan.protected_overrides_blocked.is_empty() {
        println!(
            "  protected daemons preserved (override ignored): {}",
            plan.protected_overrides_blocked.join(", ")
        );
    }
}

pub(crate) async fn run_sim_sub(sub: SimSub, cli_out: Output) -> Result<()> {
    match sub {
        SimSub::Status { json: sub_json } => {
            let rep = crate::sim_status_cli::collect_sim_status_report()?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                print!(
                    "{}",
                    crate::sim_status_cli::render_sim_status_tui(
                        &rep,
                        crate::sim_status_cli::should_use_ansi_color(),
                        crate::term_style::stdout_columns(),
                    )
                );
            }
        }
        SimSub::Profiles {
            category,
            json: sub_json,
        } => {
            let catalog = build_slim_profiles_catalog(category.as_deref())?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&catalog)?);
            } else {
                print_slim_profiles_catalog(&catalog);
            }
        }
        SimSub::Explain(a) => {
            let SimExplainArgs {
                for_path,
                profile,
                keep_category,
                disable_category,
                keep,
                json: sub_json,
            } = *a;
            let policy = SlimPolicy::from_profile_and_overrides(
                profile.as_deref(),
                &keep_category,
                &disable_category,
                &keep,
            )?;
            let plan = analyze_app_slim_requirements(&for_path, &policy)?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&plan)?);
            } else {
                print_app_slim_plan(&plan);
            }
        }
        SimSub::List(a) => {
            let SimListArgs {
                booted,
                shutdown,
                runtime,
                device_type,
                json: sub_json,
            } = *a;
            let rep = list_sim_devices_filtered(&SimListFilter {
                booted_only: booted,
                shutdown_only: shutdown,
                runtime,
                device_type,
            })?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                for entry in rep.devices {
                    let d = &entry.device;
                    let lease_tag = if entry.leased {
                        match entry.lease_owner_pid {
                            Some(pid) => format!("  [leased pid={pid}]"),
                            None => "  [leased]".to_string(),
                        }
                    } else {
                        String::new()
                    };
                    println!(
                        "{:<8}  {}  {:<28}  ({}){}",
                        d.state, d.udid, d.name, d.runtime, lease_tag
                    );
                }
            }
        }
        SimSub::Boot(a) => {
            let SimBootArgs {
                udid,
                stock,
                slim_flags,
                json: sub_json,
            } = *a;
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let (effective_udid, effective_stock) =
                resolve_sim_boot_with_repo_defaults(&udid, stock, &cwd);
            crate::telemetry::record_sim_slim_mode(effective_stock, slim_flags.for_path.is_some());
            let (plan, slim_source) = resolve_boot_slim_plan(&slim_flags, effective_stock, &cwd)?;
            let rep =
                boot_simulator_report_with_plan(&effective_udid, !effective_stock, true, plan)?;
            if cli_out.json_with(sub_json) {
                let doc = with_slim_source(serde_json::to_value(&rep)?, &slim_source)?;
                crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
            } else {
                print_boot_report(&rep);
                println!("  slim plan from: {}", slim_source.describe());
            }
        }
        SimSub::Shutdown { udid, lease_token } => {
            let caller = xcloom_sim::lease::Caller::resolve(lease_token.as_deref())?;
            let u = shutdown_simulator_as(&udid, &caller)?;
            println!("xcloom sim shutdown: {u}");
        }
        SimSub::Lease(l) => {
            let SimLeaseArgs {
                device_type,
                runtime,
                min_os,
                owner_pid,
                ttl_only,
                ttl_secs,
                adopt,
                stock,
                slim_flags,
                wait_secs,
                list,
                renew,
                release,
                no_shutdown,
                force,
                lease_token,
                reap_once,
                json: sub_json,
            } = *l;
            let as_json = cli_out.json_with(sub_json);
            // `--renew` / `--release` prove ownership with the token, else with `--owner-pid`
            // or this process (an owner-bound lease of an ancestor shell or agent).
            let caller = match xcloom_sim::lease::Caller::resolve(lease_token.as_deref())? {
                xcloom_sim::lease::Caller::Pid(pid) => {
                    xcloom_sim::lease::Caller::Pid(owner_pid.unwrap_or(pid))
                }
                token => token,
            };
            if list {
                let views = list_lease_views()?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&views)?);
                } else {
                    for v in views {
                        let l = &v.lease;
                        println!(
                            "{}  state={:?}  owner_pid={}  exp={}  booted_by_xcloom={}  {}",
                            l.udid,
                            v.state,
                            l.owner_pid,
                            l.expires_at_epoch_secs,
                            l.booted_by_xcloom,
                            l.device_name
                        );
                    }
                }
            } else if reap_once {
                let reaped = reap_expired_leases_once()?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&reaped)?);
                } else {
                    println!(
                        "xcloom sim lease: reaped {} expired/orphaned lease(s)",
                        reaped.len()
                    );
                }
            } else if let Some(u) = release {
                let out =
                    xcloom_sim::release_lease_report_forced(&u, !no_shutdown, &caller, force)?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&out)?);
                } else if let Some(ref from) = out.reclaimed_from {
                    println!(
                        "xcloom sim lease: removed the lease on {u}, held by {from}; the simulator was already shut down"
                    );
                } else if out.shut_down {
                    println!("xcloom sim lease: released {u} and shut it down (XCLoom booted it)");
                } else {
                    println!(
                        "xcloom sim lease: released {u}; left running ({})",
                        out.kept_running_reason.as_deref().unwrap_or("")
                    );
                }
            } else if let Some(u) = renew {
                let renewed = xcloom_sim::lease::renew_lease(&u, ttl_secs, &caller)?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&renewed)?);
                } else {
                    println!(
                        "xcloom sim lease: renewed {} (expires={})",
                        renewed.udid, renewed.expires_at_epoch_secs
                    );
                }
            } else {
                const DEFAULT_LEASE_TTL_SECS: u64 = 900;
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                let (effective_device_type, effective_runtime, effective_min_os, effective_stock) =
                    resolve_sim_lease_with_repo_defaults(&device_type, runtime, min_os, stock, &cwd);
                let owner = if ttl_only {
                    None
                } else {
                    owner_pid.or_else(default_lease_owner_pid)
                };
                let (plan, slim_source) =
                    resolve_boot_slim_plan(&slim_flags, effective_stock, &cwd)?;
                let mut req = LeaseRequest::new(
                    &effective_device_type,
                    owner,
                    ttl_secs.unwrap_or(DEFAULT_LEASE_TTL_SECS),
                );
                req.runtime_filter = effective_runtime;
                req.min_os = effective_min_os;
                req.adopt_booted = adopt;
                req.slim = !effective_stock;
                req.slim_plan = plan;
                req.wait_secs = wait_secs;
                req.token = caller.token().cloned();
                let handover = xcloom_sim::lease::lease_simulator_for_handover(&req)?;
                let lease = &handover.lease;
                if lease.owner_pid == 0 {
                    // No process owns a TTL-only lease: the token is the only proof of holding it.
                    eprintln!(
                        "xcloom: save this lease's token now: without it the lease cannot be renewed or released until it expires ({}s):\n  export XCLOOM_SIM_LEASE_TOKEN={}",
                        lease.ttl_secs, lease.token
                    );
                }
                if as_json {
                    let doc = with_slim_source(serde_json::to_value(&handover)?, &slim_source)?;
                    crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
                } else {
                    let owner_desc = if lease.owner_pid == 0 {
                        "no owner process (TTL only)".to_string()
                    } else {
                        format!("pid {}", lease.owner_pid)
                    };
                    let origin = if lease.adopted {
                        "adopted (already booted; XCLoom will not shut it down)"
                    } else {
                        "booted by XCLoom"
                    };
                    println!(
                        "xcloom sim lease: {} ({}) leased to {} for {}s, {}",
                        lease.udid, lease.device_name, owner_desc, lease.ttl_secs, origin
                    );
                    println!(
                        "  token: {} (pass with --lease-token or XCLOOM_SIM_LEASE_TOKEN to use, renew, or release this lease)",
                        lease.token
                    );
                    if lease.matched_by.as_deref() == Some("substring") {
                        println!(
                            "  matched by substring: no simulator is named exactly '{effective_device_type}'"
                        );
                    }
                    if let Some(ref sp) = lease.slim_plan {
                        println!("  slim_plan: {}", sp.format_inline());
                    }
                    println!("  slim plan from: {}", slim_source.describe());
                    if !handover.disabled_categories.is_empty() {
                        println!(
                            "  disabled categories: {}",
                            handover.disabled_categories.join(", ")
                        );
                    }
                    let ds = &handover.device_state;
                    if !ds.reset.is_empty() {
                        println!("  reset to the clean baseline: {}", ds.reset.join(", "));
                    }
                    for err in &ds.errors {
                        println!("  reset failed: {err}");
                    }
                    if !handover.drift.foreign_disabled.is_empty() {
                        println!(
                            "  {} Apple daemon(s) disabled outside XCLoom (drift.foreign_disabled in --json)",
                            handover.drift.foreign_disabled.len()
                        );
                    }
                }
            }
        }
        SimSub::ReapDaemon { poll_ms } => {
            let _ = run_reap_daemon(poll_ms)?;
        }
        SimSub::Tree {
            udid,
            display,
            include_private_views,
            json: sub_json,
        } => {
            let (snap, scan) = xcloom_sim::capture_ui_tree_with_occlusion(
                &udid,
                display,
                UiTreeFilterOptions {
                    include_private_views,
                },
            )?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(
                    &xcloom_sim::occlusion::ui_tree_json(&snap, &scan)?,
                )?);
            } else {
                print!(
                    "{}",
                    xcloom_sim::occlusion::format_compact_tree_with_occlusion(&snap, &scan)
                );
            }
        }
        SimSub::Assert(a) => {
            let SimAssertArgs {
                udid,
                display,
                exists,
                not_exists,
                text_contains,
                no_truncation,
                strict_coverage,
                no_crashes,
                no_error_logs,
                app,
                process,
                dsym,
                last_secs,
                include_private_views,
                first,
                json: sub_json,
            } = *a;
            let req = SimAssertRequest {
                udid,
                display,
                app,
                process,
                dsym,
                last_secs,
                spec: SimAssertSpec {
                    exists,
                    not_exists,
                    text_contains,
                    no_truncation,
                    no_crashes,
                    no_error_logs,
                    include_private_views,
                    first,
                    strict_coverage,
                },
            };
            let report = run_sim_assert(&req)?;
            if cli_out.json_with(sub_json) {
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
        }
        SimSub::Displays {
            udid,
            json: sub_json,
        } => {
            let raw = enumerate_sim_displays(&udid)?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(
                    &json!({ "udid": udid, "displays_raw": raw }),
                )?);
            } else {
                print!("{raw}");
            }
        }
        SimSub::Unfold {
            udid,
            settle_ms,
            json: sub_json,
        } => {
            let rep = sim_unfold(&udid, settle_ms)?;
            let failure = xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
            if cli_out.json_with(sub_json) {
                crate::output::emit_json_report(
                    &rep,
                    failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                )?;
            } else {
                println!(
                    "xcloom sim unfold: {} ({}) -> {:.0} deg ({}) in {} ms ({}{})",
                    rep.device_name,
                    rep.udid,
                    rep.angle_deg,
                    rep.posture,
                    rep.elapsed_ms,
                    rep.status,
                    rep.reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                );
            }
            if let Some((code, msg)) = failure {
                return Err(crate::output::CliError::err(code, msg));
            }
        }
        SimSub::Fold {
            udid,
            settle_ms,
            json: sub_json,
        } => {
            let rep = sim_fold(&udid, settle_ms)?;
            let failure = xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
            if cli_out.json_with(sub_json) {
                crate::output::emit_json_report(
                    &rep,
                    failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                )?;
            } else {
                println!(
                    "xcloom sim fold: {} ({}) -> {:.0} deg ({}) in {} ms ({}{})",
                    rep.device_name,
                    rep.udid,
                    rep.angle_deg,
                    rep.posture,
                    rep.elapsed_ms,
                    rep.status,
                    rep.reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                );
            }
            if let Some((code, msg)) = failure {
                return Err(crate::output::CliError::err(code, msg));
            }
        }
        SimSub::Hinge {
            angle,
            udid,
            settle_ms,
            json: sub_json,
        } => {
            let rep = sim_set_hinge_angle(&udid, angle, settle_ms)?;
            let failure = xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
            if cli_out.json_with(sub_json) {
                crate::output::emit_json_report(
                    &rep,
                    failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                )?;
            } else {
                println!(
                    "xcloom sim hinge: {} ({}) -> {:.1} deg ({}) in {} ms ({}{})",
                    rep.device_name,
                    rep.udid,
                    rep.angle_deg,
                    rep.posture,
                    rep.elapsed_ms,
                    rep.status,
                    rep.reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                );
            }
            if let Some((code, msg)) = failure {
                return Err(crate::output::CliError::err(code, msg));
            }
        }
        SimSub::Ui(a) => {
            let SimUiArgs {
                udid,
                appearance,
                content_size,
                increase_contrast,
                locale,
                json: sub_json,
            } = *a;
            let want_json = cli_out.json_with(sub_json);
            let locale_rep = match locale.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(loc) => Some(sim_set_locale(&udid, loc, None)?),
                None => None,
            };
            let ui_settings = xcloom_sim::SimUiSettings {
                appearance,
                content_size,
                increase_contrast,
            };
            let rep = xcloom_sim::sim_set_ui(&udid, &ui_settings)?;
            if want_json {
                let mut doc = serde_json::to_value(&rep)?;
                if let (Some(obj), Some(loc)) = (doc.as_object_mut(), &locale_rep) {
                    obj.insert("locale".to_string(), serde_json::to_value(loc)?);
                }
                crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
            } else {
                println!(
                    "xcloom sim ui: {} ({}): appearance {}, content size {}, increase contrast {}",
                    rep.device_name,
                    rep.udid,
                    rep.appearance,
                    rep.content_size,
                    rep.increase_contrast
                );
                if let Some(ref loc) = locale_rep {
                    println!("  locale: {} (language: {})", loc.locale, loc.language);
                }
            }
        }
        SimSub::Calibrate(a) => {
            let SimCalibrateArgs {
                udid,
                display,
                orientations,
                bundle_id,
                dry_run,
                json: sub_json,
            } = *a;
            let req = xcloom_sim::display::probe::CalibrateRequest {
                udid,
                display,
                orientations: xcloom_sim::display::probe::parse_orientations(&orientations)
                    .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))?,
                bundle_id,
                dry_run,
            };
            let rep = xcloom_sim::display::probe::run_calibration(&req)?;
            let failure = (!rep.ok).then_some((
                "calibration_failed",
                "calibration did not verify every requested orientation",
            ));
            if cli_out.json_with(sub_json) {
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
        }
        SimSub::Rotate {
            orientation,
            udid,
            json: sub_json,
        } => {
            let orient = SimOrientation::parse(&orientation)?;
            let rep = sim_rotate_orientation(&udid, orient)?;
            let failure = xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
            if cli_out.json_with(sub_json) {
                crate::output::emit_json_report(
                    &rep,
                    failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                )?;
            } else {
                println!(
                    "xcloom sim rotate: {} ({}) -> {} in {} ms ({}{})",
                    rep.device_name,
                    rep.udid,
                    rep.orientation,
                    rep.elapsed_ms,
                    rep.status,
                    rep.reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                );
            }
            if let Some((code, msg)) = failure {
                return Err(crate::output::CliError::err(code, msg));
            }
        }
        SimSub::Tap(a) => {
            let json = a.json;
            let rep = xcloom_sim::act::execute(&tap_request(*a))?;
            print_sim_act_report(&rep, cli_out.json_with(json))?;
        }
        SimSub::Type(a) => {
            let json = a.json;
            let rep = xcloom_sim::act::execute(&type_request(*a))?;
            print_sim_act_report(&rep, cli_out.json_with(json))?;
        }
        SimSub::Swipe(a) => {
            let json = a.json;
            let rep = xcloom_sim::act::execute(&swipe_request(*a)?)?;
            print_sim_act_report(&rep, cli_out.json_with(json))?;
        }
        SimSub::Drag(a) => {
            let json = a.json;
            let rep = xcloom_sim::act::execute(&drag_request(*a)?)?;
            print_sim_act_report(&rep, cli_out.json_with(json))?;
        }
        SimSub::Key(a) => {
            let SimKeyArgs {
                key,
                sim,
                telemetry,
                return_tree,
                dsym,
                json: sub_json,
            } = *a;
            let want_json = cli_out.json_with(sub_json);
            let (udid, bundle_id) = (sim.udid, sim.bundle_id);
            if telemetry || return_tree || want_json {
                let out = sim_act_with_telemetry(
                    &udid,
                    SimActionKind::PressKey { key },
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
                print_sim_outcome(&out, want_json)?;
            } else {
                println!("{}", sim_press_key(&udid, &key)?);
            }
        }
        SimSub::Button(a) => {
            let SimButtonArgs {
                button,
                sim,
                telemetry,
                return_tree,
                dsym,
                json: sub_json,
            } = *a;
            let want_json = cli_out.json_with(sub_json);
            let (udid, bundle_id) = (sim.udid, sim.bundle_id);
            if telemetry || return_tree || want_json {
                let out = sim_act_with_telemetry(
                    &udid,
                    SimActionKind::PressButton { button },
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
                print_sim_outcome(&out, want_json)?;
            } else {
                println!("{}", sim_press_button(&udid, &button)?);
            }
        }
        SimSub::WaitFor {
            target,
            timeout_ms,
            udid,
            display,
        } => {
            println!(
                "{}",
                sim_wait_for_selector_on_display(&udid, display, &target, timeout_ms)?
            );
        }
        SimSub::Location(cmd) => match cmd.sub {
            SimLocationSub::Set {
                coords,
                udid,
                json: sub_json,
            } => {
                let wp = parse_lat_lon(&coords)?;
                let rep = sim_location_set(&udid, wp)?;
                if cli_out.json_with(sub_json) {
                    crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "xcloom sim location set: {:.6},{:.6} on {} ({} ms)",
                        wp.lat, wp.lon, rep.udid, rep.elapsed_ms
                    );
                }
            }
            SimLocationSub::Route {
                file,
                speed_mps,
                interval_ms,
                keep,
                udid,
                json: sub_json,
            } => {
                let rep = sim_location_route(&udid, &file, speed_mps, interval_ms, keep)?;
                if cli_out.json_with(sub_json) {
                    crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "xcloom sim location route: {} waypoint(s) ({:.1} m) on {} in {} ms{}",
                        rep.waypoints_sent,
                        rep.total_distance_m.unwrap_or(0.0),
                        rep.udid,
                        rep.elapsed_ms,
                        if rep.cleared_on_exit {
                            " (cleared on exit)"
                        } else {
                            " (kept active)"
                        }
                    );
                }
            }
            SimLocationSub::Clear {
                udid,
                json: sub_json,
            } => {
                let rep = sim_location_clear(&udid)?;
                if cli_out.json_with(sub_json) {
                    crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "xcloom sim location clear: cleared {} ({} ms)",
                        rep.udid, rep.elapsed_ms
                    );
                }
            }
        },
        SimSub::Privacy(a) => {
            let SimPrivacyArgs {
                action,
                service,
                bundle_id,
                udid,
                json: sub_json,
            } = *a;
            let rep = sim_privacy(&udid, &action, &service, bundle_id.as_deref())?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                let bid_suffix = rep
                    .bundle_id
                    .as_deref()
                    .map(|b| format!(" for {b}"))
                    .unwrap_or_default();
                println!(
                    "xcloom sim privacy: {} {}{} on {} ({} ms)",
                    rep.action, rep.service, bid_suffix, rep.udid, rep.elapsed_ms
                );
            }
        }
        SimSub::Locale(a) => {
            let SimLocaleArgs {
                locale,
                region,
                udid,
                json: sub_json,
            } = *a;
            let rep = sim_set_locale(&udid, &locale, region.as_deref())?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "xcloom sim locale: {} (language={}) on {} ({} ms) — {}",
                    rep.locale, rep.language, rep.udid, rep.elapsed_ms, rep.note
                );
            }
        }
        SimSub::OpenUrl {
            url,
            udid,
            json: sub_json,
        } => {
            let rep = sim_open_url_report(&udid, &url)?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "xcloom sim open-url: opened {} on {} ({} ms)",
                    rep.url, rep.udid, rep.elapsed_ms
                );
            }
        }
        SimSub::Push {
            payload,
            bundle_id,
            udid,
            json: sub_json,
        } => {
            let rep = sim_push_apns(&udid, &bundle_id, &payload)?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "xcloom sim push: sent {} ({} B) to {} on {} ({} ms)",
                    rep.payload_path.display(),
                    rep.payload_bytes,
                    rep.bundle_id,
                    rep.udid,
                    rep.elapsed_ms
                );
            }
        }
        SimSub::Capture(a) => {
            let SimCaptureArgs {
                manifest,
                app,
                bundle_id,
                device_type,
                runtime,
                min_os,
                stock,
                udid,
                out_dir,
                wait_secs,
                ttl_secs,
                json: sub_json,
            } = *a;
            let parsed = parse_capture_manifest_file(&manifest)?;
            let rep = run_sim_capture(
                &parsed,
                &SimCaptureOptions {
                    udid,
                    app,
                    bundle_id,
                    device_type,
                    runtime,
                    min_os,
                    stock,
                    out_dir,
                    wait_secs,
                    ttl_secs,
                },
            )?;
            if cli_out.json_with(sub_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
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
            }
            if !rep.ok {
                return Err(crate::output::CliError::err(
                    "sim_capture_failed",
                    format!(
                        "{} of {} capture shot(s) failed",
                        rep.failed, rep.total_shots
                    ),
                ));
            }
        }
        SimSub::Screenshot(a) => {
            let SimScreenshotArgs {
                out,
                output_flag,
                udid,
                display,
                duo_display,
                duo_both,
                inner_out,
                auto_unfold,
                install,
                clean_install,
                launch,
                terminate_first,
                launch_args,
                locale,
                wait_for,
                min_wait_ms,
                status_bar,
                appearance,
                content_size,
                persist_ui,
                settle_ms,
                json: sub_json,
            } = *a;
            crate::sim_screenshot_cli::run_sim_screenshot_cmd(
                out,
                output_flag,
                xcloom_sim::screenshot_flow::ScreenshotFlowRequest {
                    udid,
                    display,
                    duo_display,
                    duo_both,
                    inner_out,
                    auto_unfold,
                    install,
                    clean_install,
                    launch,
                    terminate_first,
                    launch_args,
                    locale,
                    wait_for,
                    min_wait_ms,
                    status_bar,
                    appearance,
                    content_size,
                    persist_ui,
                    settle_ms,
                    ..Default::default()
                },
                cli_out.json_with(sub_json),
            )?;
        }
        SimSub::Diff {
            baseline,
            candidate,
            out,
            tolerance,
            max_mismatch_pct,
            json: sub_json,
        } => {
            let sum = diff_png_files(
                &baseline,
                &candidate,
                out.as_deref(),
                tolerance,
                max_mismatch_pct,
            )?;
            let failure = (!sum.passed).then(|| {
                format!(
                    "xcloom sim diff: {:.4}% of pixels differ ({} px), above the {max_mismatch_pct}% limit",
                    sum.mismatch_pct, sum.mismatched_pixels
                )
            });
            if cli_out.json_with(sub_json) {
                crate::output::emit_json_report(
                    &sum,
                    failure.as_deref().map(|m| ("sim_diff_failed", m)),
                )?;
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
        }
        SimSub::Install { app_path, udid } => {
            println!("{}", sim_install_app(&udid, &app_path)?);
        }
        SimSub::Launch(a) => {
            let SimLaunchArgs {
                bundle_id,
                udid,
                inspect,
                inspect_port,
                telemetry,
                return_tree,
                dsym,
                locale,
                json: sub_json,
                args,
            } = *a;
            let eff_args = crate::sim_screenshot_cli::build_quoted_locale_launch_args(
                locale.as_deref(),
                &args,
            )?;
            let want_json = cli_out.json_with(sub_json);
            if inspect {
                let resp = SimDaemonClient::default().call(&DaemonRequest::Launch {
                    udid,
                    bundle_id,
                    args: eff_args,
                    terminate_existing: true,
                    clear_state: false,
                    inspect: true,
                    inspect_port,
                    settle_ms: 1200,
                })?;
                if !resp.ok {
                    return Err(resp.into_error("simulator daemon launch --inspect failed"));
                }
                let launch = resp.launch.ok_or_else(|| {
                    anyhow::anyhow!("simulator daemon launch response missing launch payload")
                })?;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&launch)?);
                } else {
                    println!("{} ({}ms)", launch.detail, launch.elapsed_ms);
                    if let Some(ref insp) = launch.inspector {
                        println!(
                            "  view-inspector: port={:?} socket={} pid={:?} dylib={}",
                            insp.port,
                            insp.socket_path.as_deref().unwrap_or("<tcp-only>"),
                            insp.pid,
                            insp.dylib_path.display()
                        );
                    }
                }
            } else if telemetry || return_tree || want_json {
                let out = sim_act_with_telemetry(
                    &udid,
                    SimActionKind::Launch {
                        bundle_id: bundle_id.clone(),
                        args: eff_args,
                    },
                    &SimActOptions {
                        bundle_id: Some(bundle_id),
                        return_tree,
                        collect_telemetry: telemetry,
                        settle_timeout_ms: 2000,
                        dsym_path: dsym,
                        wait_change_ms: None,
                        first: false,
                    },
                )?;
                print_sim_outcome(&out, want_json)?;
            } else {
                println!("{}", sim_launch_app(&udid, &bundle_id, &eff_args)?);
            }
        }
        SimSub::LaunchInstrumented(a) => {
            let SimLaunchInstrumentedArgs {
                udid,
                bundle_id,
                dylib,
                env,
                hydrate_dir,
                timeout_secs,
                terminate_existing,
                args,
            } = *a;
            let mut env_pairs = Vec::with_capacity(env.len());
            for item in &env {
                env_pairs.push(parse_sim_env_kv(item)?);
            }
            let report = match execute_sim_launch_instrumented_detailed(
                &udid,
                &bundle_id,
                &dylib,
                &env_pairs,
                hydrate_dir.as_deref(),
                timeout_secs,
                terminate_existing,
                &args,
                None,
            ) {
                Ok(report) => report,
                Err(failure) => {
                    if cli_out.is_json()
                        && let Some(failure_report) = failure.report
                    {
                        let message = crate::output::render_error_message(&failure.err);
                        crate::output::emit_json_report(
                            &failure_report,
                            Some((crate::output::error_code(&failure.err), &message)),
                        )?;
                    }
                    return Err(failure.err);
                }
            };
            if cli_out.is_json() {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                "xcloom sim launch-instrumented: {} on {} (pid={}, timed_out={}, exit_code={}, elapsed={}ms)",
                report["bundle_id"].as_str().unwrap_or(""),
                report["udid"].as_str().unwrap_or(""),
                report["launched_pid"]
                    .as_u64()
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "none".to_string()),
                report["timed_out"].as_bool().unwrap_or(false),
                report["exit_code"]
                    .as_i64()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "none".to_string()),
                report["elapsed_ms"].as_u64().unwrap_or(0),
            );
            }
        }
        SimSub::Logs {
            udid,
            process,
            last_secs,
            json: sub_json,
        } => {
            let lines = sim_recent_logs(&udid, process.as_deref(), last_secs)?;
            if cli_out.json_with(sub_json) {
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
            json: sub_json,
        } => {
            let resolved_udid = match udid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(xcloom_sim::boot::resolve_target_udid(raw, false)?),
                None => None,
            };
            let crashes = xcloom_sim::sim_recent_crashes_for_udid(
                app.as_deref(),
                dsym.as_deref(),
                since_secs,
                resolved_udid.as_deref(),
            )?;
            if cli_out.json_with(sub_json) {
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
        }
        SimSub::Macos { sub } => run_macos_ui_sub(sub, cli_out)?,
        SimSub::Flow(a) => {
            let SimFlowArgs {
                flow_json_path,
                udid,
                record,
                fps,
                codec,
                no_status_bar,
                display,
                lead_in_ms,
                lead_out_ms,
                json: sub_json,
            } = *a;
            let want_json = cli_out.json_with(sub_json);
            let steps: Vec<SimFlowStep> =
                serde_json::from_str(&fs::read_to_string(&flow_json_path)?)?;
            if let Some(record_out) = record {
                let opts = SimFlowOptions {
                    record: Some(SimVideoRecordOptions {
                        out_path: record_out,
                        fps,
                        codec,
                        display,
                        status_bar: !no_status_bar,
                        lead_in_ms,
                        lead_out_ms,
                    }),
                    display,
                    use_daemon: true,
                };
                let report = run_sim_flow_with_options(&udid, &steps, &opts)?;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&report)?);
                } else {
                    for r in &report.steps {
                        println!(
                            "[{}] {:<12} {:>5} ms  {}",
                            r.step_index, r.op, r.elapsed_ms, r.detail
                        );
                    }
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
                }
            } else if display.is_some() {
                let opts = SimFlowOptions {
                    record: None,
                    display,
                    use_daemon: steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. })),
                };
                let report = run_sim_flow_with_options(&udid, &steps, &opts)?;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&report.steps)?);
                } else {
                    for r in report.steps {
                        println!(
                            "[{}] {:<12} {:>5} ms  {}",
                            r.step_index, r.op, r.elapsed_ms, r.detail
                        );
                    }
                }
            } else {
                let receipts = run_sim_flow(&udid, &steps)?;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&receipts)?);
                } else {
                    for r in receipts {
                        println!(
                            "[{}] {:<12} {:>5} ms  {}",
                            r.step_index, r.op, r.elapsed_ms, r.detail
                        );
                    }
                }
            }
        }
        SimSub::Daemon(d) => {
            let SimDaemonCmd { sub } = *d;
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
                    serve_sim_daemon(&sock, std::time::Duration::from_secs(idle_timeout), None)
                        .await?;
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
                    let stopped =
                        SimDaemonClient::new(sock.clone(), default_daemon_idle_secs()).stop()?;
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
        }
        SimSub::Snapshot(a) => {
            let SimSnapshotArgs {
                sub,
                udid,
                display,
                include_private_views,
                inspect_bundle_id,
                inspect_port,
                json: sub_json,
            } = *a;
            let want_json = cli_out.json_with(sub_json);
            match sub {
                Some(snap_sub) => run_sim_snapshot_sub(snap_sub, want_json)?,
                None => {
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Snapshot {
                        udid,
                        display,
                        include_private_views,
                        inspect_bundle_id,
                        inspect_port,
                    })?;
                    if !resp.ok {
                        return Err(resp.into_error("simulator daemon snapshot failed"));
                    }
                    let snap = resp.snapshot.ok_or_else(|| {
                        anyhow::anyhow!("simulator daemon snapshot response missing payload")
                    })?;
                    if want_json {
                        crate::emit_json_line(serde_json::to_string_pretty(&snap)?);
                    } else {
                        print!("{}", snap.compact_text);
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_snapshot_explicit_udid(raw: &str, op: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!(
            "xcloom sim snapshot {op} requires an explicit simulator UUID (8-4-4-4-12 hex) via `--udid <UUID>`; on shared hosts targeting an implicit booted simulator risks mutating another project's app container"
        );
    }
    if trimmed.eq_ignore_ascii_case("booted") {
        bail!(
            "xcloom sim snapshot {op} refuses implicit simulator alias \"booted\"; pass an explicit 8-4-4-4-12 simulator UUID via `--udid <UUID>` because on shared hosts mutating an implicit booted simulator risks overwriting another project's app container"
        );
    }
    let parsed = xcloom_sim::udid::validate_strict_sim_udid(trimmed).with_context(|| {
        format!(
            "xcloom sim snapshot {op} requires an explicit canonical 8-4-4-4-12 hex simulator UUID via `--udid <UUID>`"
        )
    })?;
    Ok(parsed.into_inner())
}

pub(crate) fn run_sim_snapshot_sub(sub: SimSnapshotSub, global_json: bool) -> Result<()> {
    use xcloom_sim::snapshot::{
        delete_app_snapshot, list_app_snapshots, render_snapshot_list_table,
        restore_sim_app_snapshot, save_sim_app_snapshot, RestoreSimSnapshotOptions,
        SaveSimSnapshotOptions, SimSnapshotStore,
    };

    let store = SimSnapshotStore::open_default()?;
    match sub {
        SimSnapshotSub::Save {
            name,
            bundle_id,
            udid,
            keychain,
            note,
            overwrite,
            json: sub_json,
        } => {
            let as_json = global_json || sub_json;
            let explicit_udid = validate_snapshot_explicit_udid(&udid, "save")?;
            let meta = save_sim_app_snapshot(
                &store,
                &explicit_udid,
                &bundle_id,
                &SaveSimSnapshotOptions {
                    name,
                    include_keychain: keychain,
                    include_tmp: false,
                    overwrite,
                    note,
                },
            )?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&meta)?);
            } else {
                println!(
                    "xcloom sim snapshot save: '{}' ({}, {} files, {} B, keychain={}, clone={})",
                    meta.name,
                    meta.bundle_id,
                    meta.file_count,
                    meta.container_bytes,
                    meta.includes_keychain,
                    if meta.clonefile_used { "apfs" } else { "copy" }
                );
            }
        }
        SimSnapshotSub::Restore {
            name,
            bundle_id,
            udid,
            keychain,
            json: sub_json,
        } => {
            let as_json = global_json || sub_json;
            let explicit_udid = validate_snapshot_explicit_udid(&udid, "restore")?;
            let effective_bundle_id = match bundle_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(explicit) => explicit.to_string(),
                None => {
                    let snaps = list_app_snapshots(&store, None)?;
                    snaps
                        .into_iter()
                        .find(|s| s.name == name)
                        .map(|s| s.bundle_id)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "snapshot '{}' not found in {} (pass `--bundle-id <id>` or save it first)",
                                name,
                                store.root().display()
                            )
                        })?
                }
            };
            let rep = restore_sim_app_snapshot(
                &store,
                &explicit_udid,
                &effective_bundle_id,
                &RestoreSimSnapshotOptions {
                    name,
                    restore_keychain: keychain,
                },
            )?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "xcloom sim snapshot restore: '{}' -> {} ({} files, {} B, keychain={})",
                    rep.name,
                    rep.bundle_id,
                    rep.restored_files,
                    rep.restored_bytes,
                    rep.restored_keychain
                );
            }
        }
        SimSnapshotSub::List {
            bundle_id,
            json: sub_json,
        } => {
            let as_json = global_json || sub_json;
            let snaps = list_app_snapshots(&store, bundle_id.as_deref())?;
            if as_json {
                let report = xcloom_sim::snapshot::SimSnapshotListReport::new(store.root(), snaps);
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", render_snapshot_list_table(&snaps));
            }
        }
        SimSnapshotSub::Delete {
            name,
            json: sub_json,
        } => {
            let as_json = global_json || sub_json;
            let deleted = delete_app_snapshot(&store, &name)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "name": name,
                    "deleted": deleted,
                }))?);
            } else if deleted {
                println!("xcloom sim snapshot delete: removed '{name}'");
            } else {
                println!("xcloom sim snapshot delete: '{name}' was not found");
            }
        }
    }
    Ok(())
}

pub(crate) fn print_boot_report(rep: &BootReport) {
    println!(
        "xcloom sim boot: {} ready via {} in {} ms",
        rep.udid, rep.method, rep.elapsed_ms
    );
    if let Some(ref sp) = rep.slim_plan {
        println!("  slim_plan: {}", sp.format_inline());
    }
    if let Some(ref slim) = rep.slim {
        println!(
            "  slim: stopped {} daemon(s), {} not running, {} failed",
            slim.stopped.len(),
            slim.not_running.len(),
            slim.failed.len()
        );
        if !slim.stopped.is_empty() {
            println!("  stopped: {}", slim.stopped.join(", "));
        }
        for f in &slim.failed {
            println!("  [!!] could not stop {}: {}", f.label, f.detail);
        }
    }
    if let Some(ref why) = rep.slim_skipped_reason {
        println!("  slim: not applied ({why})");
    }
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

pub(crate) fn parse_sim_env_kv(raw: &str) -> Result<(String, String)> {
    let Some((k, v)) = raw.split_once('=') else {
        bail!("invalid --env entry '{raw}'; expected KEY=VAL");
    };
    let key = k.trim();
    if key.is_empty() {
        bail!("invalid --env entry '{raw}'; environment variable name must not be empty");
    }
    Ok((key.to_string(), v.to_string()))
}

pub(crate) fn configured_feel_log_path(env_pairs: &[(String, String)]) -> Option<PathBuf> {
    let mut fallback_log: Option<&str> = None;
    let mut fallback_log_path: Option<&str> = None;
    for (k, v) in env_pairs {
        let base = k.strip_prefix("SIMCTL_CHILD_").unwrap_or(k);
        if v.trim().is_empty() {
            continue;
        }
        match base {
            "XCLOOM_FEEL_REPORT_PATH" => return Some(PathBuf::from(v)),
            "XCLOOM_FEEL_LOG" => fallback_log = Some(v),
            "XCLOOM_FEEL_LOG_PATH" => fallback_log_path = Some(v),
            _ => {}
        }
    }
    fallback_log.or(fallback_log_path).map(PathBuf::from)
}

/// Detect whether `XCLOOM_FEEL_DISABLE` (with or without `SIMCTL_CHILD_` prefix) disables the
/// FeelProbe constructor, matching `probe_source.rs` (`1`, `t*`, `T*`).
pub(crate) fn feel_probe_disabled_value(env_pairs: &[(String, String)]) -> Option<String> {
    let mut active: Option<String> = None;
    for (k, v) in env_pairs {
        let base = k.strip_prefix("SIMCTL_CHILD_").unwrap_or(k);
        if base == "XCLOOM_FEEL_DISABLE" {
            let trimmed = v.trim();
            if trimmed.starts_with('1') || trimmed.starts_with('t') || trimmed.starts_with('T') {
                active = Some(trimmed.to_string());
            } else {
                active = None;
            }
        }
    }
    active
}

/// Verify that `log_path` contains a valid JSONL `probe_init` record matching `expected_pid`
/// (when known). Returns `Ok(true)` only when confirmed from the parsed record, never hardcoded.
pub(crate) fn verify_probe_init_record(log_path: &Path, expected_pid: Option<u32>) -> Result<bool> {
    if !log_path.is_file() {
        bail!(
            "injected FeelProbe did not write log file at {}; dylib failed to load or initialize inside simulator app",
            log_path.display()
        );
    }
    let raw = fs::read_to_string(log_path)
        .with_context(|| format!("reading FeelProbe log {}", log_path.display()))?;
    if raw.trim().is_empty() {
        bail!(
            "injected FeelProbe wrote an empty log at {}; dylib initialization unconfirmed",
            log_path.display()
        );
    }
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let is_init =
                val["event"].as_str() == Some("probe_init") || val["kind"].as_str() == Some("init");
            if is_init {
                let verified = if let Some(pid) = expected_pid {
                    let logged_pid = val["pid"].as_u64();
                    if logged_pid != Some(u64::from(pid)) {
                        bail!(
                            "FeelProbe init record at {} reported pid {:?}, expected launched app pid {pid}",
                            log_path.display(),
                            logged_pid
                        );
                    }
                    logged_pid == Some(u64::from(pid))
                } else {
                    true
                };
                if verified {
                    return Ok(verified);
                }
            }
        }
    }
    bail!(
        "FeelProbe log at {} did not contain a valid probe_init record; injected dylib initialization unconfirmed",
        log_path.display()
    );
}

static AUTO_PROBE_LOG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(crate) struct AutoTempProbeLogGuard(Option<PathBuf>);

impl AutoTempProbeLogGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn cleanup_now(path: &Path) {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_file()
        {
            let _rm = fs::remove_file(path);
        }
        cleanup_stale_probe_temp_files(path);
    }
}

impl Drop for AutoTempProbeLogGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            Self::cleanup_now(&path);
        }
    }
}

pub(crate) fn snapshot_diagnostic_ips_files(
    dir: &Path,
) -> std::collections::HashMap<PathBuf, std::time::SystemTime> {
    let mut map = std::collections::HashMap::new();
    for scan_dir in [dir.to_path_buf(), dir.join("Retired")] {
        let Ok(rd) = fs::read_dir(&scan_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("ips") {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                map.insert(p, mtime);
            }
        }
    }
    map
}

pub(crate) fn extract_sim_udid_from_text(text: &str) -> Option<String> {
    let needle = "CoreSimulator/Devices/";
    let idx = text.find(needle)?;
    let tail = &text[idx + needle.len()..];
    let seg = tail
        .split(['/', '"', '\\', '\n', '\r', ' ', '\t'])
        .next()
        .unwrap_or("")
        .trim();
    if seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        Some(seg.to_string())
    } else {
        None
    }
}

pub(crate) fn extract_v1_process_pid(text: &str) -> Option<u64> {
    for line in text.lines().take(20) {
        if let Some(rest) = line.strip_prefix("Process:")
            && let (Some(l), Some(r)) = (rest.rfind('['), rest.rfind(']'))
            && r > l + 1
            && let Ok(pid) = rest[l + 1..r].trim().parse::<u64>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

/// Filter `.ips` crash reports strictly to the target simulator `expected_udid` and/or
/// `expected_pid` (plus `expected_bundle_id` when present) so a crash of a same-named app on
/// another simulator or earlier launch never pollutes this launch.
pub(crate) fn ips_report_matches_launch(
    ips_path: &Path,
    expected_udid: &str,
    expected_pid: Option<u32>,
    expected_bundle_id: Option<&str>,
) -> bool {
    let Ok(raw) = fs::read_to_string(ips_path) else {
        return false;
    };

    let mut report_pid: Option<u64> = None;
    let mut report_udid: Option<String> = None;
    let mut report_bundle_id: Option<String> = None;

    if let Some(nl) = raw.find('\n') {
        if let Ok(hdr) = serde_json::from_str::<Value>(&raw[..nl]) {
            report_bundle_id = hdr["bundleID"].as_str().map(String::from);
        }
        if let Ok(body) = serde_json::from_str::<Value>(&raw[nl + 1..]) {
            report_pid = body["pid"].as_u64();
            if let Some(proc_path) = body["procPath"].as_str() {
                report_udid = extract_sim_udid_from_text(proc_path);
            }
            if report_bundle_id.is_none() {
                report_bundle_id = body["bundleInfo"]["CFBundleIdentifier"]
                    .as_str()
                    .map(String::from);
            }
        }
    }

    if report_udid.is_none() {
        report_udid = extract_sim_udid_from_text(&raw);
    }
    if report_pid.is_none() {
        report_pid = extract_v1_process_pid(&raw);
    }

    if let Some(ref found_udid) = report_udid
        && !found_udid.eq_ignore_ascii_case(expected_udid)
    {
        return false;
    }
    if let (Some(exp_pid), Some(found_pid)) = (expected_pid, report_pid)
        && found_pid != u64::from(exp_pid)
    {
        return false;
    }
    if let (Some(exp_bid), Some(found_bid)) = (expected_bundle_id, report_bundle_id.as_deref())
        && !found_bid.eq_ignore_ascii_case(exp_bid)
    {
        return false;
    }

    let udid_matched = report_udid
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case(expected_udid));
    let pid_matched = expected_pid.is_some() && report_pid == expected_pid.map(u64::from);

    udid_matched || pid_matched
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatchedLaunchCrash {
    pub(crate) summary: String,
    pub(crate) exception_signal: Option<String>,
}

/// Parse strictly the `.ips` v2 JSON payload's `body["exception"]["signal"]` field (never
/// scanning `asi` / `Application Specific Information` or formatted summary text).
pub(crate) fn parse_ips_v2_exception_signal(ips_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(ips_path).ok()?;
    let nl = raw.find('\n')?;
    let body: Value = serde_json::from_str(&raw[nl + 1..]).ok()?;
    let sig = body["exception"]["signal"].as_str()?.trim();
    if sig.is_empty() {
        return None;
    }
    xcloom_sim::runtime_launch::unix_signal_from_name(sig)?;
    Some(sig.to_string())
}

pub(crate) fn format_launch_crash_summary(
    diag_dir: &Path,
    app_filter: Option<&str>,
    expected_udid: &str,
    expected_pid: Option<u32>,
    expected_bundle_id: Option<&str>,
    since: std::time::SystemTime,
    pre_existing: &std::collections::HashMap<PathBuf, std::time::SystemTime>,
) -> Option<MatchedLaunchCrash> {
    let crashes = xcloom_sim::telemetry::scan_and_parse_ips_crashes_in_dir(
        diag_dir,
        app_filter,
        None,
        since,
        Some(pre_existing),
    )
    .ok()?;
    let top = crashes.iter().find(|c| {
        ips_report_matches_launch(&c.ips_path, expected_udid, expected_pid, expected_bundle_id)
    })?;
    let mut parts = vec![format!("app={}", top.app_name)];
    if !top.exception_summary.is_empty() {
        parts.push(format!("exception={}", top.exception_summary));
    }
    if let Some(frame) = top.top_frames.first() {
        parts.push(format!("top_frame={frame}"));
    }
    parts.push(format!("report={}", top.ips_path.display()));
    Some(MatchedLaunchCrash {
        summary: parts.join(", "),
        exception_signal: parse_ips_v2_exception_signal(&top.ips_path),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn wait_for_launch_crash_summary(
    diag_dir: &Path,
    app_filter: Option<&str>,
    expected_udid: &str,
    expected_pid: Option<u32>,
    expected_bundle_id: Option<&str>,
    since: std::time::SystemTime,
    pre_existing: &std::collections::HashMap<PathBuf, std::time::SystemTime>,
    max_wait: std::time::Duration,
) -> Option<MatchedLaunchCrash> {
    if let Some(matched) = format_launch_crash_summary(
        diag_dir,
        app_filter,
        expected_udid,
        expected_pid,
        expected_bundle_id,
        since,
        pre_existing,
    ) {
        return Some(matched);
    }
    if max_wait.is_zero() {
        return None;
    }
    let deadline = std::time::Instant::now() + max_wait;
    let mu = std::sync::Mutex::new(());
    let cv = std::sync::Condvar::new();
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(std::time::Duration::from_millis(100));
        if let Ok(g) = mu.lock() {
            let _ = cv.wait_timeout(g, step);
        }
        if let Some(matched) = format_launch_crash_summary(
            diag_dir,
            app_filter,
            expected_udid,
            expected_pid,
            expected_bundle_id,
            since,
            pre_existing,
        ) {
            return Some(matched);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedAppExit {
    /// Always `None`: `xcrun simctl launch --console` does not expose a UIKit app's numeric exit
    /// code, and CoreSimulator reaps exited `UIKitApplication:*` jobs from `launchctl list`
    /// immediately.
    pub(crate) app_exit_code: Option<i32>,
    /// Populated strictly from a UDID+PID-matched `.ips` v2 JSON `exception.signal` field (never
    /// from stdout/stderr, `asi`, summary substring matching, or `simctl`'s own exit signal).
    pub(crate) app_exit_signal: Option<i32>,
    pub(crate) app_exit_signal_name: Option<String>,
    pub(crate) app_exit_reason: Option<String>,
}

pub(crate) fn resolve_app_exit(
    launch: &xcloom_sim::SimLaunchResult,
    matched_crash: Option<&MatchedLaunchCrash>,
    diag_line: Option<&str>,
) -> ResolvedAppExit {
    // When the app remained alive through the wait window with no matched `.ips` report, it did
    // not exit — keep all `app_exit_*` fields `None` regardless of noisy stdout/stderr or `simctl`
    // teardown signals.
    if !launch.app_died_before_timeout
        && launch.app_alive_at_end == Some(true)
        && matched_crash.is_none()
    {
        return ResolvedAppExit {
            app_exit_code: None,
            app_exit_signal: None,
            app_exit_signal_name: None,
            app_exit_reason: None,
        };
    }

    // Crash signals come strictly from a UDID+PID-matched `.ips` v2 JSON `exception.signal` field
    // — NEVER substring-matched from summary/asi/stdout/stderr and NEVER copied from `simctl`.
    let ips_sig_name = matched_crash.and_then(|c| c.exception_signal.as_deref());
    let app_exit_signal = ips_sig_name.and_then(xcloom_sim::runtime_launch::unix_signal_from_name);
    let app_exit_signal_name =
        app_exit_signal.map(|sig| xcloom_sim::runtime_launch::unix_signal_name(sig).to_string());

    let app_exit_reason = if let Some(ref sig_name) = app_exit_signal_name {
        Some(format!("crashed(signal={sig_name})"))
    } else if matched_crash.is_some() {
        Some("crashed(signal=unknown)".to_string())
    } else if launch.app_died_before_timeout || launch.app_alive_at_end == Some(false) {
        if diag_line.is_some() {
            Some("crashed(signal=unknown, ips=pending)".to_string())
        } else {
            Some("exited_early_before_timeout (exit_code_unavailable)".to_string())
        }
    } else if !launch.timed_out && diag_line.is_some() {
        Some("crashed(signal=unknown, ips=pending)".to_string())
    } else {
        None
    };

    ResolvedAppExit {
        app_exit_code: None,
        app_exit_signal,
        app_exit_signal_name,
        app_exit_reason,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_instrumented_launch_report(
    ok: bool,
    error_message: Option<&str>,
    launch: &xcloom_sim::SimLaunchResult,
    launched_pid: Option<u32>,
    probe_init_verified: Option<bool>,
    canonical_dylibs: &[PathBuf],
    hydration: Option<&xcloom_sim::HydrationReport>,
    crash_summary: Option<&str>,
    resolved_exit: &ResolvedAppExit,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("ok".to_string(), json!(ok));
    if let Some(msg) = error_message {
        obj.insert(
            "error".to_string(),
            json!({
                "code": "error",
                "message": msg,
                "exit_code": EXIT_FAILURE,
            }),
        );
    }
    obj.insert("udid".to_string(), json!(launch.udid));
    obj.insert("bundle_id".to_string(), json!(launch.bundle_id));
    obj.insert("launched_pid".to_string(), json!(launched_pid));
    obj.insert(
        "probe_init_verified".to_string(),
        json!(probe_init_verified),
    );
    obj.insert("dylibs".to_string(), json!(canonical_dylibs));
    obj.insert(
        "injected_env_keys".to_string(),
        json!(launch.injected_env_keys),
    );
    obj.insert("hydration".to_string(), json!(hydration));
    obj.insert("exit_code".to_string(), json!(launch.exit_code));
    obj.insert("exit_signal".to_string(), json!(launch.exit_signal));
    obj.insert(
        "app_exit_code".to_string(),
        json!(resolved_exit.app_exit_code),
    );
    obj.insert(
        "app_exit_signal".to_string(),
        json!(resolved_exit.app_exit_signal),
    );
    obj.insert(
        "app_exit_signal_name".to_string(),
        json!(resolved_exit.app_exit_signal_name),
    );
    obj.insert(
        "app_exit_reason".to_string(),
        json!(resolved_exit.app_exit_reason),
    );
    obj.insert(
        "app_alive_at_end".to_string(),
        json!(launch.app_alive_at_end),
    );
    obj.insert(
        "app_died_before_timeout".to_string(),
        json!(launch.app_died_before_timeout),
    );
    obj.insert("crash_report".to_string(), json!(crash_summary));
    obj.insert("timed_out".to_string(), json!(launch.timed_out));
    obj.insert("elapsed_ms".to_string(), json!(launch.elapsed_ms));
    obj.insert("stdout".to_string(), json!(launch.stdout));
    obj.insert("stderr".to_string(), json!(launch.stderr));
    Value::Object(obj)
}

pub(crate) fn validate_instrumented_launch_outcome(
    launch: &xcloom_sim::SimLaunchResult,
    bundle_id: &str,
    resolved_udid: &str,
    timeout_secs: u64,
    launched_pid: Option<u32>,
    matched_crash: Option<&MatchedLaunchCrash>,
) -> Result<()> {
    if let Some(dyld_err) = detect_dyld_load_error(&launch.stdout, &launch.stderr) {
        bail!(
            "injected iphonesimulator dylib failed to load in '{bundle_id}' on {resolved_udid}: {dyld_err}"
        );
    }

    let crash_summary = matched_crash.map(|c| c.summary.as_str());
    let crash_tail = crash_summary
        .map(|s| format!(" | crash_report: {s}"))
        .unwrap_or_default();
    let diag_line =
        xcloom_sim::runtime_launch::detect_app_crash_in_output(&launch.stdout, &launch.stderr);
    let resolved_exit = resolve_app_exit(launch, matched_crash, diag_line.as_deref());
    let err_tail = launch.stderr.trim();
    let out_tail = launch.stdout.trim();
    let output_summary = if !err_tail.is_empty() && !out_tail.is_empty() {
        format!("{err_tail} | stdout: {out_tail}")
    } else if !err_tail.is_empty() {
        err_tail.to_string()
    } else {
        out_tail.to_string()
    };
    let simctl_code = launch
        .exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "none".to_string());

    if launch.app_died_before_timeout || launch.app_alive_at_end == Some(false) {
        let app_exit_label = resolved_exit
            .app_exit_reason
            .as_deref()
            .unwrap_or("exited_early_before_timeout (exit_code_unavailable)");
        let reason_detail = diag_line
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(output_summary.as_str());
        bail!(
            "launched simulator app '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} failed during launch wait window (app_exit: {app_exit_label}, simctl_exit_code: {simctl_code}){crash_tail}{}",
            if reason_detail.is_empty() {
                String::new()
            } else {
                format!(": {reason_detail}")
            }
        );
    }

    if !launch.timed_out {
        if let Some(sig) = launch.exit_signal {
            let sig_name = xcloom_sim::runtime_launch::unix_signal_name(sig);
            bail!(
                "instrumented simulator launch wrapper failed for '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} (simctl_exit_signal: {sig} ({sig_name})){crash_tail}{}",
                if output_summary.is_empty() {
                    String::new()
                } else {
                    format!(": {output_summary}")
                }
            );
        }
        if launch.exit_code != Some(0) {
            bail!(
                "instrumented simulator launch failed for '{bundle_id}' on {resolved_udid} (simctl_exit_code: {simctl_code}, simctl_exit_signal: {:?}){crash_tail}: {output_summary}",
                launch.exit_signal,
            );
        }
        if let Some(crash_diag) = diag_line {
            let app_exit_label = resolved_exit
                .app_exit_reason
                .as_deref()
                .unwrap_or("crashed(signal=unknown, ips=pending)");
            bail!(
                "launched simulator app '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} failed during launch wait window (app_exit: {app_exit_label}, simctl_exit_code: {simctl_code}){crash_tail}: {crash_diag}"
            );
        }
        if let Some(summary) = crash_summary {
            let app_exit_label = resolved_exit
                .app_exit_reason
                .as_deref()
                .unwrap_or("crashed(signal=unknown)");
            bail!(
                "launched simulator app '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} failed during launch wait window (app_exit: {app_exit_label}, simctl_exit_code: {simctl_code}) | crash_report: {summary}"
            );
        }
    } else if launched_pid.is_none() {
        bail!(
            "instrumented simulator launch timed out after {timeout_secs}s before '{bundle_id}' started on {resolved_udid}: {err_tail}"
        );
    }

    Ok(())
}

pub(crate) struct InstrumentedLaunchFailure {
    pub(crate) err: anyhow::Error,
    pub(crate) report: Option<Value>,
}

impl From<anyhow::Error> for InstrumentedLaunchFailure {
    fn from(err: anyhow::Error) -> Self {
        Self { err, report: None }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_sim_launch_instrumented(
    udid_or_name: &str,
    bundle_id: &str,
    dylibs: &[PathBuf],
    env_pairs: &[(String, String)],
    hydrate_dir: Option<&Path>,
    timeout_secs: u64,
    terminate_existing: bool,
    args: &[String],
) -> Result<Value> {
    execute_sim_launch_instrumented_cancellable(
        udid_or_name,
        bundle_id,
        dylibs,
        env_pairs,
        hydrate_dir,
        timeout_secs,
        terminate_existing,
        args,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_sim_launch_instrumented_cancellable(
    udid_or_name: &str,
    bundle_id: &str,
    dylibs: &[PathBuf],
    env_pairs: &[(String, String)],
    hydrate_dir: Option<&Path>,
    timeout_secs: u64,
    terminate_existing: bool,
    args: &[String],
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<Value> {
    execute_sim_launch_instrumented_detailed(
        udid_or_name,
        bundle_id,
        dylibs,
        env_pairs,
        hydrate_dir,
        timeout_secs,
        terminate_existing,
        args,
        cancel,
    )
    .map_err(|failure| failure.err)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_sim_launch_instrumented_detailed(
    udid_or_name: &str,
    bundle_id: &str,
    dylibs: &[PathBuf],
    env_pairs: &[(String, String)],
    hydrate_dir: Option<&Path>,
    timeout_secs: u64,
    terminate_existing: bool,
    args: &[String],
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> std::result::Result<Value, InstrumentedLaunchFailure> {
    let explicit_udid = validate_explicit_sim_udid(udid_or_name)?;
    let bundle_id = bundle_id.trim();
    if bundle_id.is_empty() {
        return Err(anyhow::anyhow!("launch-instrumented requires a non-empty --bundle-id").into());
    }
    if timeout_secs == 0 {
        return Err(anyhow::anyhow!("--timeout-secs must be greater than zero").into());
    }
    if dylibs.is_empty() {
        return Err(
            anyhow::anyhow!("launch-instrumented requires at least one --dylib path").into(),
        );
    }

    let mut canonical_dylibs = Vec::with_capacity(dylibs.len());
    for raw_path in dylibs {
        if !raw_path.is_file() {
            return Err(anyhow::anyhow!(
                "instrumented launch dylib does not exist: {}",
                raw_path.display()
            )
            .into());
        }
        let canonical = fs::canonicalize(raw_path)
            .with_context(|| format!("canonicalizing dylib path {}", raw_path.display()))?;
        let is_dylib_ext = canonical
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".dylib"));
        if !is_dylib_ext {
            return Err(anyhow::anyhow!(
                "instrumented launch dylib '{}' must end with .dylib",
                canonical.display()
            )
            .into());
        }
        let _ver = verify_ios_simulator_dylib_file(&canonical)?;
        canonical_dylibs.push(canonical);
    }

    let mut extra_env = std::collections::BTreeMap::new();
    for (k, v) in env_pairs {
        extra_env.insert(k.clone(), v.clone());
    }
    let mut spec = SimInstrumentedLaunchSpec {
        dylib_paths: canonical_dylibs.clone(),
        extra_env,
        ..Default::default()
    };
    let _validated_env = build_simctl_launch_env(&spec)?;

    if let Some(disabled_val) = feel_probe_disabled_value(env_pairs) {
        return Err(anyhow::anyhow!(
            "probe disabled by XCLOOM_FEEL_DISABLE={disabled_val}; cannot verify runtime probe initialization"
        )
        .into());
    }

    let resolved_udid = xcloom_sim::boot::resolve_target_udid(explicit_udid, true)?;
    let app_container = verify_sim_app_installed(&resolved_udid, bundle_id)?;
    let app_name_hint = app_container
        .file_stem()
        .and_then(|s| s.to_str())
        .map(String::from)
        .or_else(|| bundle_id.rsplit('.').next().map(String::from));

    let (_auto_log_guard, effective_feel_log_path, is_auto_temp_log) = if let Some(user_lp) =
        configured_feel_log_path(env_pairs)
    {
        if let Ok(meta) = fs::symlink_metadata(&user_lp)
            && meta.file_type().is_file()
        {
            let _rm = fs::remove_file(&user_lp);
        }
        cleanup_stale_probe_temp_files(&user_lp);
        (None, user_lp, false)
    } else {
        let data_container =
            xcloom_sim::runtime_launch::resolve_sim_app_data_container(&resolved_udid, bundle_id)?;
        let tmp_dir = data_container.join("tmp");
        fs::create_dir_all(&tmp_dir).with_context(|| {
            format!("creating simulator app tmp directory {}", tmp_dir.display())
        })?;
        let seq = AUTO_PROBE_LOG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let auto_lp = tmp_dir.join(format!(
            ".xcloom-probe-init-{}-{seq}.jsonl",
            std::process::id()
        ));
        AutoTempProbeLogGuard::cleanup_now(&auto_lp);
        let auto_str = auto_lp.to_str().ok_or_else(|| {
            anyhow::anyhow!(
                "auto probe log path '{}' is not valid UTF-8",
                auto_lp.display()
            )
        })?;
        spec.extra_env
            .insert("XCLOOM_FEEL_REPORT_PATH".to_string(), auto_str.to_string());
        spec.extra_env
            .insert("XCLOOM_FEEL_LOG".to_string(), auto_str.to_string());
        let _revalidated = build_simctl_launch_env(&spec)?;
        (
            Some(AutoTempProbeLogGuard::new(auto_lp.clone())),
            auto_lp,
            true,
        )
    };

    let hydration = if let Some(seed_dir) = hydrate_dir {
        Some(hydrate_simulator_app_container(
            &resolved_udid,
            bundle_id,
            seed_dir,
        )?)
    } else {
        None
    };

    let diag_dir = xcloom_sim::telemetry::diagnostic_reports_dir();
    let pre_crash_ips = snapshot_diagnostic_ips_files(&diag_dir);
    let launch_started_at = std::time::SystemTime::now();

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let cancel_cleanup_path = effective_feel_log_path.clone();
    let launch_res = xcloom_sim::runtime_launch::launch_instrumented_sim_app_with_cancel_cleanup(
        &resolved_udid,
        bundle_id,
        &spec,
        &arg_refs,
        std::time::Duration::from_secs(timeout_secs),
        terminate_existing,
        cancel,
        || {
            if is_auto_temp_log {
                AutoTempProbeLogGuard::cleanup_now(&cancel_cleanup_path);
            } else {
                cleanup_stale_probe_temp_files(&cancel_cleanup_path);
            }
        },
    );

    cleanup_stale_probe_temp_files(&effective_feel_log_path);
    let launch = launch_res?;

    let launched_pid = launch
        .launched_pid
        .or_else(|| parse_simctl_launched_pid(&launch.stdout, bundle_id));

    // When the simulator app died early, ReportCrash may take ~0.5-1.5s to flush the matching
    // `.ips` crash report. Poll boundedly up to 3.0s (100ms steps via Condvar, returning
    // immediately on match) so crash signals are captured strictly from matched `.ips` reports
    // without ever scraping stdout/stderr.
    let should_wait_for_ips = launch.app_died_before_timeout
        || launch.app_alive_at_end == Some(false)
        || (!launch.timed_out && launch.exit_code != Some(0));
    let ips_wait = if should_wait_for_ips {
        std::time::Duration::from_secs(3)
    } else {
        std::time::Duration::ZERO
    };
    let matched_crash = wait_for_launch_crash_summary(
        &diag_dir,
        app_name_hint.as_deref(),
        &resolved_udid,
        launched_pid,
        Some(bundle_id),
        launch_started_at,
        &pre_crash_ips,
        ips_wait,
    );
    let crash_summary = matched_crash.as_ref().map(|c| c.summary.as_str());

    let diag_line =
        xcloom_sim::runtime_launch::detect_app_crash_in_output(&launch.stdout, &launch.stderr);
    let resolved_exit = resolve_app_exit(&launch, matched_crash.as_ref(), diag_line.as_deref());

    if let Err(err) = validate_instrumented_launch_outcome(
        &launch,
        bundle_id,
        &resolved_udid,
        timeout_secs,
        launched_pid,
        matched_crash.as_ref(),
    ) {
        let msg = render_error_message(&err);
        let report = build_instrumented_launch_report(
            false,
            Some(&msg),
            &launch,
            launched_pid,
            None,
            &canonical_dylibs,
            hydration.as_ref(),
            crash_summary,
            &resolved_exit,
        );
        return Err(InstrumentedLaunchFailure {
            err,
            report: Some(report),
        });
    }

    let probe_init_verified = match verify_probe_init_record(&effective_feel_log_path, launched_pid)
    {
        Ok(true) => true,
        Ok(false) => {
            let err = anyhow::anyhow!(
                "FeelProbe runtime load confirmation at {} returned unverified",
                effective_feel_log_path.display()
            );
            let msg = render_error_message(&err);
            let report = build_instrumented_launch_report(
                false,
                Some(&msg),
                &launch,
                launched_pid,
                Some(false),
                &canonical_dylibs,
                hydration.as_ref(),
                crash_summary,
                &resolved_exit,
            );
            return Err(InstrumentedLaunchFailure {
                err,
                report: Some(report),
            });
        }
        Err(err) => {
            let msg = render_error_message(&err);
            let report = build_instrumented_launch_report(
                false,
                Some(&msg),
                &launch,
                launched_pid,
                Some(false),
                &canonical_dylibs,
                hydration.as_ref(),
                crash_summary,
                &resolved_exit,
            );
            return Err(InstrumentedLaunchFailure {
                err,
                report: Some(report),
            });
        }
    };

    Ok(build_instrumented_launch_report(
        true,
        None,
        &launch,
        launched_pid,
        Some(probe_init_verified),
        &canonical_dylibs,
        hydration.as_ref(),
        crash_summary,
        &resolved_exit,
    ))
}

/// MCP `xcloom_sim` `screenshot` arguments, deserialized into the request the CLI builds.
/// MCP `xcloom_sim_screenshot` / `xcloom_sim` `screenshot`: the report as JSON, or an error that
/// carries the report when the launched app drew no content.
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

/// Apply `.xcloom.json` `sim` defaults for `xcloom sim boot` (`03-P1-18`).
pub(crate) fn resolve_sim_boot_with_repo_defaults(
    udid: &str,
    stock: bool,
    dir: &Path,
) -> (String, bool) {
    let explicit_udid = (!udid.trim().is_empty()).then_some(udid.trim());
    let defaults = crate::devux::run_helpers::resolve_sim_repo_defaults_for_dir(
        dir,
        explicit_udid,
        None,
        None,
        None,
        stock,
    );
    let effective_udid = if udid.trim().is_empty() {
        defaults.device_type.unwrap_or_default()
    } else {
        udid.to_string()
    };
    (effective_udid, defaults.stock)
}

/// Apply `.xcloom.json` `sim` defaults for `xcloom sim lease` (`03-P1-18`).
///
/// When `device_type` is the CLI default `"iPhone"` (or blank), `.xcloom.json` `sim.device_type`
/// overrides it; any explicit non-default `--device-type` wins.
pub(crate) fn resolve_sim_lease_with_repo_defaults(
    device_type: &str,
    runtime: Option<String>,
    min_os: Option<String>,
    stock: bool,
    dir: &Path,
) -> (String, Option<String>, Option<String>, bool) {
    let explicit_dt = (!device_type.trim().is_empty() && device_type.trim() != "iPhone")
        .then(|| device_type.trim());
    let defaults = crate::devux::run_helpers::resolve_sim_repo_defaults_for_dir(
        dir,
        None,
        explicit_dt,
        runtime.as_deref(),
        min_os.as_deref(),
        stock,
    );
    let effective_dt = defaults.device_type.unwrap_or_else(|| {
        if device_type.trim().is_empty() {
            "iPhone".to_string()
        } else {
            device_type.to_string()
        }
    });
    (
        effective_dt,
        defaults.runtime,
        defaults.min_os,
        defaults.stock,
    )
}

#[cfg(test)]
mod sim_repo_defaults_tests {
    use super::*;

    #[test]
    fn sim_boot_and_lease_honor_repo_config_sim_defaults() {
        let td = tempfile::tempdir().unwrap();
        fs::write(
            td.path().join(".xcloom.json"),
            r#"{"sim":{"device_type":"iphone-duo","runtime":"27.3","min_os":"27.0","stock":true}}"#,
        )
        .unwrap();

        assert_eq!(
            resolve_sim_boot_with_repo_defaults("", false, td.path()),
            ("iphone-duo".to_string(), true)
        );
        assert_eq!(
            resolve_sim_boot_with_repo_defaults("UDID-123", false, td.path()),
            ("UDID-123".to_string(), true)
        );
        assert_eq!(
            resolve_sim_lease_with_repo_defaults("iPhone", None, None, false, td.path()),
            (
                "iphone-duo".to_string(),
                Some("27.3".to_string()),
                Some("27.0".to_string()),
                true,
            )
        );
        assert_eq!(
            resolve_sim_lease_with_repo_defaults(
                "iPad Pro",
                Some("26.2".into()),
                None,
                false,
                td.path()
            ),
            (
                "iPad Pro".to_string(),
                Some("26.2".to_string()),
                Some("27.0".to_string()),
                true,
            )
        );
    }
}
