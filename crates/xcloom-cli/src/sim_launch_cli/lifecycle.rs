//! Simulator lifecycle, slim daemon planning, leases, launch, environment controls,
//! and app container snapshot CLI handlers.

use super::actions::print_sim_outcome;
use crate::args::{
    SimBootArgs, SimExplainArgs, SimLaunchArgs, SimLeaseArgs, SimListArgs, SimLocaleArgs,
    SimLocationSub, SimPrivacyArgs, SimSlimFlags, SimSnapshotSub,
};
use crate::output::Output;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use xcloom_sim::{
    analyze_app_slim_requirements, boot::shutdown_simulator_as, boot_simulator_report_with_plan,
    build_slim_profiles_catalog, default_lease_owner_pid, list_lease_views,
    list_sim_devices_filtered, parse_lat_lon, reap_expired_leases_once,
    resolve_requested_slim_plan, resolve_slim_plan, sim_act_with_telemetry, sim_launch_app,
    sim_location_clear, sim_location_route, sim_location_set, sim_open_url_report, sim_privacy,
    sim_push_apns, sim_set_locale, AppSlimPlan, BootReport, DaemonRequest, LeaseRequest,
    SimActOptions, SimActionKind, SimDaemonClient, SimListFilter, SlimPlanInputs, SlimPlanSource,
    SlimPolicy, SlimProfilesCatalog,
};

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

pub(super) fn run_sim_status(as_json: bool) -> Result<()> {
    let rep = crate::sim_status_cli::collect_sim_status_report()?;
    if as_json {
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
    Ok(())
}

pub(super) fn run_sim_profiles(category: Option<&str>, as_json: bool) -> Result<()> {
    let catalog = build_slim_profiles_catalog(category)?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&catalog)?);
    } else {
        print_slim_profiles_catalog(&catalog);
    }
    Ok(())
}

pub(super) fn run_sim_explain(a: SimExplainArgs, cli_out: Output) -> Result<()> {
    let policy = SlimPolicy::from_profile_and_overrides(
        a.profile.as_deref(),
        &a.keep_category,
        &a.disable_category,
        &a.keep,
    )?;
    let plan = analyze_app_slim_requirements(&a.for_path, &policy)?;
    cli_out.emit_or(cli_out.json_with(a.json), &plan, || {
        print_app_slim_plan(&plan)
    })
}

pub(super) fn run_sim_list(a: SimListArgs, cli_out: Output) -> Result<()> {
    let rep = list_sim_devices_filtered(&SimListFilter {
        booted_only: a.booted,
        shutdown_only: a.shutdown,
        runtime: a.runtime,
        device_type: a.device_type,
    })?;
    cli_out.emit_or(cli_out.json_with(a.json), &rep, || {
        for entry in &rep.devices {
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
    })
}

pub(super) fn run_sim_boot(a: SimBootArgs, cli_out: Output) -> Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (effective_udid, effective_stock) =
        resolve_sim_boot_with_repo_defaults(&a.udid, a.stock, &cwd);
    crate::telemetry::record_sim_slim_mode(effective_stock, a.slim_flags.for_path.is_some());
    let (plan, slim_source) = resolve_boot_slim_plan(&a.slim_flags, effective_stock, &cwd)?;
    let rep = boot_simulator_report_with_plan(&effective_udid, !effective_stock, true, plan)?;
    if cli_out.json_with(a.json) {
        let doc = with_slim_source(serde_json::to_value(&rep)?, &slim_source)?;
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
    } else {
        print_boot_report(&rep);
        println!("  slim plan from: {}", slim_source.describe());
    }
    Ok(())
}

pub(super) fn run_sim_shutdown(udid: &str, lease_token: Option<&str>) -> Result<()> {
    let caller = xcloom_sim::lease::Caller::resolve(lease_token)?;
    let u = shutdown_simulator_as(udid, &caller)?;
    println!("xcloom sim shutdown: {u}");
    Ok(())
}

pub(super) fn run_sim_lease(l: SimLeaseArgs, cli_out: Output) -> Result<()> {
    let as_json = cli_out.json_with(l.json);
    let caller = match xcloom_sim::lease::Caller::resolve(l.lease_token.as_deref())? {
        xcloom_sim::lease::Caller::Pid(pid) => {
            xcloom_sim::lease::Caller::Pid(l.owner_pid.unwrap_or(pid))
        }
        token => token,
    };
    if l.list {
        let views = list_lease_views()?;
        cli_out.emit_or(as_json, &views, || {
            for v in &views {
                let lease = &v.lease;
                println!(
                    "{}  state={:?}  owner_pid={}  exp={}  booted_by_xcloom={}  {}",
                    lease.udid,
                    v.state,
                    lease.owner_pid,
                    lease.expires_at_epoch_secs,
                    lease.booted_by_xcloom,
                    lease.device_name
                );
            }
        })?;
    } else if l.reap_once {
        let reaped = reap_expired_leases_once()?;
        cli_out.emit_or(as_json, &reaped, || {
            println!(
                "xcloom sim lease: reaped {} expired/orphaned lease(s)",
                reaped.len()
            );
        })?;
    } else if let Some(u) = l.release {
        let out = xcloom_sim::release_lease_report_forced(&u, !l.no_shutdown, &caller, l.force)?;
        cli_out.emit_or(as_json, &out, || {
            if let Some(ref from) = out.reclaimed_from {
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
        })?;
    } else if let Some(u) = l.renew {
        let renewed = xcloom_sim::lease::renew_lease(&u, l.ttl_secs, &caller)?;
        cli_out.emit_or(as_json, &renewed, || {
            println!(
                "xcloom sim lease: renewed {} (expires={})",
                renewed.udid, renewed.expires_at_epoch_secs
            );
        })?;
    } else {
        const DEFAULT_LEASE_TTL_SECS: u64 = 900;
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let (effective_device_type, effective_runtime, effective_min_os, effective_stock) =
            resolve_sim_lease_with_repo_defaults(
                &l.device_type,
                l.runtime,
                l.min_os,
                l.stock,
                &cwd,
            );
        let owner = if l.ttl_only {
            None
        } else {
            l.owner_pid.or_else(default_lease_owner_pid)
        };
        let (plan, slim_source) = resolve_boot_slim_plan(&l.slim_flags, effective_stock, &cwd)?;
        let mut req = LeaseRequest::new(
            &effective_device_type,
            owner,
            l.ttl_secs.unwrap_or(DEFAULT_LEASE_TTL_SECS),
        );
        req.runtime_filter = effective_runtime;
        req.min_os = effective_min_os;
        req.adopt_booted = l.adopt;
        req.slim = !effective_stock;
        req.slim_plan = plan;
        req.wait_secs = l.wait_secs;
        req.token = caller.token().cloned();
        let handover = xcloom_sim::lease::lease_simulator_for_handover(&req)?;
        let lease = &handover.lease;
        if lease.owner_pid == 0 {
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
    Ok(())
}

pub(super) fn run_sim_launch(a: SimLaunchArgs, cli_out: Output) -> Result<()> {
    let eff_args =
        crate::sim_screenshot_cli::build_quoted_locale_launch_args(a.locale.as_deref(), &a.args)?;
    let want_json = cli_out.json_with(a.json);
    if a.inspect {
        let resp = SimDaemonClient::default().call(&DaemonRequest::Launch {
            udid: a.udid,
            bundle_id: a.bundle_id,
            args: eff_args,
            terminate_existing: true,
            clear_state: false,
            inspect: true,
            inspect_port: a.inspect_port,
            settle_ms: 1200,
        })?;
        if !resp.ok {
            return Err(resp.into_error("simulator daemon launch --inspect failed"));
        }
        let launch = resp.launch.ok_or_else(|| {
            anyhow::anyhow!("simulator daemon launch response missing launch payload")
        })?;
        cli_out.emit_or(want_json, &launch, || {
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
        })?;
    } else if a.telemetry || a.return_tree || want_json {
        let out = sim_act_with_telemetry(
            &a.udid,
            SimActionKind::Launch {
                bundle_id: a.bundle_id.clone(),
                args: eff_args,
            },
            &SimActOptions {
                bundle_id: Some(a.bundle_id),
                return_tree: a.return_tree,
                collect_telemetry: a.telemetry,
                settle_timeout_ms: 2000,
                dsym_path: a.dsym,
                wait_change_ms: None,
                first: false,
            },
        )?;
        print_sim_outcome(&out, want_json)?;
    } else {
        println!("{}", sim_launch_app(&a.udid, &a.bundle_id, &eff_args)?);
    }
    Ok(())
}

pub(super) fn run_sim_location(sub: SimLocationSub, cli_out: Output) -> Result<()> {
    match sub {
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
    }
    Ok(())
}

pub(super) fn run_sim_privacy(a: SimPrivacyArgs, cli_out: Output) -> Result<()> {
    let rep = sim_privacy(&a.udid, &a.action, &a.service, a.bundle_id.as_deref())?;
    cli_out.emit_or(cli_out.json_with(a.json), &rep, || {
        let bid_suffix = rep
            .bundle_id
            .as_deref()
            .map(|b| format!(" for {b}"))
            .unwrap_or_default();
        println!(
            "xcloom sim privacy: {} {}{} on {} ({} ms)",
            rep.action, rep.service, bid_suffix, rep.udid, rep.elapsed_ms
        );
    })
}

pub(super) fn run_sim_locale(a: SimLocaleArgs, cli_out: Output) -> Result<()> {
    let rep = sim_set_locale(&a.udid, &a.locale, a.region.as_deref())?;
    cli_out.emit_or(cli_out.json_with(a.json), &rep, || {
        println!(
            "xcloom sim locale: {} (language={}) on {} ({} ms) — {}",
            rep.locale, rep.language, rep.udid, rep.elapsed_ms, rep.note
        );
    })
}

pub(super) fn run_sim_open_url(udid: &str, url: &str, as_json: bool) -> Result<()> {
    let rep = sim_open_url_report(udid, url)?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "xcloom sim open-url: opened {} on {} ({} ms)",
            rep.url, rep.udid, rep.elapsed_ms
        );
    }
    Ok(())
}

pub(super) fn run_sim_push(
    udid: &str,
    bundle_id: &str,
    payload: &Path,
    as_json: bool,
) -> Result<()> {
    let rep = sim_push_apns(udid, bundle_id, payload)?;
    if as_json {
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
                None => list_app_snapshots(&store, None)?
                    .into_iter()
                    .find(|s| s.name == name)
                    .map(|s| s.bundle_id)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "snapshot '{}' not found in {} (pass `--bundle-id <id>` or save it first)",
                            name,
                            store.root().display()
                        )
                    })?,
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
