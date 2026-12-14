//! MCP handlers for simulator, E2E, matrix, diff-ui, and UX exploration tools (`xcloom_sim`,
//! `xcloom_e2e`, `xcloom_matrix`, `xcloom_diff_ui`, `xcloom_ux`).

use super::registry::{
    non_empty_str, opt_path, opt_trimmed_path, str_vec, trimmed_str, McpToolFuture,
};
use crate::matrix_cli::ParallelCancelContext;
use crate::sim_screenshot_cli::run_mcp_sim_screenshot;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use xcloom_core::process_guard::CancelOnDrop;
use xcloom_sim::display::SimDisplayTarget;
use xcloom_sim::{
    analyze_app_slim_requirements, boot::shutdown_simulator_as, boot_simulator_report_with_plan,
    build_slim_profiles_catalog, diff_png_files, enumerate_sim_displays, import_maestro_path,
    list_sim_devices_filtered, macos_capture_ui_tree, macos_screenshot_window, macos_tap,
    macos_type_text, parse_capture_manifest_file, parse_lat_lon, render_compact_ui_tree,
    run_e2e_path, run_sim_assert, run_sim_capture, run_sim_flow_with_options,
    sim_act_with_telemetry, sim_install_app_report, sim_launch_app, sim_location_clear,
    sim_location_route, sim_location_set, sim_open_url_report, sim_press_button, sim_press_key,
    sim_privacy, sim_push_apns, sim_recent_logs, sim_set_locale, sim_wait_for_selector_report,
    AppSlimPlan, DaemonRequest, E2eRunOptions, LeaseRequest, LocationWaypoint, MacOsTarget,
    SimActOptions, SimActionKind, SimAssertRequest, SimAssertSpec, SimCaptureOptions,
    SimDaemonClient, SimFlowOptions, SimFlowStep, SimListFilter, SimVideoRecordOptions, SlimPolicy,
    UiTreeFilterOptions,
};

pub(crate) fn sim_flow_options_from_mcp(
    args_obj: &Value,
    steps: &[SimFlowStep],
    display: Option<SimDisplayTarget>,
) -> SimFlowOptions {
    if let Some(rec_path) = trimmed_str(&args_obj["record"]) {
        let fps = args_obj["fps"]
            .as_u64()
            .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            .unwrap_or(60);
        let status_bar = args_obj["status_bar"].as_bool().unwrap_or(true);
        let mut rec_opts = SimVideoRecordOptions::new(PathBuf::from(rec_path));
        rec_opts.fps = fps;
        rec_opts.display = display;
        rec_opts.status_bar = status_bar;
        SimFlowOptions {
            record: Some(rec_opts),
            display,
            use_daemon: true,
        }
    } else {
        let has_drag = steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. }));
        SimFlowOptions {
            record: None,
            display,
            use_daemon: has_drag,
        }
    }
}

fn parse_string_list_val(val: Option<&Value>, field: &str) -> Result<Vec<String>> {
    match val {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("argument `{field}` entries must be strings"))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => bail!("argument `{field}` must be an array of strings"),
    }
}

fn parse_positive_uint<T>(val: Option<&Value>, ctx: &str, field: &str) -> Result<Option<T>>
where
    T: TryFrom<u64>,
{
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|&n| n > 0)
            .and_then(|n| T::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("{ctx}: `{field}` must be a positive integer")),
    }
}

fn resolve_lease_caller(
    lease_token: Option<&str>,
    owner_pid: Option<u32>,
) -> Result<xcloom_sim::lease::Caller> {
    Ok(match xcloom_sim::lease::Caller::resolve(lease_token)? {
        xcloom_sim::lease::Caller::Pid(pid) => {
            xcloom_sim::lease::Caller::Pid(owner_pid.unwrap_or(pid))
        }
        token => token,
    })
}

fn resolve_mcp_slim_plan(
    args_obj: &Value,
    stock: bool,
) -> Result<(Option<AppSlimPlan>, xcloom_sim::SlimPlanSource)> {
    let flags = crate::args::SimSlimFlags {
        for_path: opt_trimmed_path(&args_obj["for_path"]),
        profile: opt_trimmed_path(&args_obj["profile_path"]),
        keep_category: parse_string_list_val(args_obj.get("keep_categories"), "keep_categories")?,
        disable_category: parse_string_list_val(
            args_obj.get("disable_categories"),
            "disable_categories",
        )?,
        keep: parse_string_list_val(args_obj.get("keep_daemons"), "keep_daemons")?,
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    crate::sim_launch_cli::resolve_boot_slim_plan(&flags, stock, &cwd)
}

fn format_posture_doc(
    rep: &impl serde::Serialize,
    status: &str,
    reason: Option<&str>,
) -> Result<String> {
    let failure = xcloom_sim::posture::posture_failure(status, reason);
    Ok(serde_json::to_string_pretty(
        &crate::output::json_status_document(
            serde_json::to_value(rep)?,
            failure.as_ref().map(|(c, m)| (*c, m.as_str())),
        ),
    )?)
}

pub(super) fn handle_sim(args_obj: Value) -> McpToolFuture {
    Box::pin(async move {
        let act = args_obj["action"].as_str().unwrap_or("list");
        let udid = args_obj["udid"].as_str().unwrap_or("booted");
        let display = SimDisplayTarget::from_json(args_obj.get("display"))?;
        let want_tel = args_obj["telemetry"].as_bool().unwrap_or(false);
        let want_tree = args_obj["return_tree"].as_bool().unwrap_or(false);
        let act_opts = SimActOptions {
            bundle_id: non_empty_str(&args_obj["bundle_id"]).map(String::from),
            return_tree: want_tree,
            collect_telemetry: want_tel,
            settle_timeout_ms: 1500,
            dsym_path: opt_path(&args_obj["dsym"]),
            wait_change_ms: if act == "tap" {
                args_obj["wait_change_ms"].as_u64()
            } else {
                None
            },
            first: args_obj["first"].as_bool().unwrap_or(false),
        };

        match act {
            "status" | "profiles" | "explain" | "list" | "boot" | "shutdown" | "lease"
            | "lease_list" | "lease_renew" | "lease_release" | "lease_reap" => {
                handle_sim_lifecycle(act, udid, &args_obj)
            }
            "install"
            | "launch"
            | "launch_instrumented"
            | "open_url"
            | "location_set"
            | "location_route"
            | "location_clear"
            | "privacy"
            | "locale"
            | "push" => handle_sim_launch_and_env(act, udid, &args_obj, &act_opts).await,
            "capture" | "flow" | "snapshot" | "daemon_status" | "daemon_stop" | "tree"
            | "assert" | "displays" | "tap" | "type" | "swipe" | "drag" | "key" | "button"
            | "logs" | "crashes" | "wait_for" | "screenshot" | "diff" => {
                handle_sim_interact(act, udid, display, &args_obj, &act_opts)
            }
            "macos_tree" | "macos_tap" | "macos_type" | "macos_screenshot" | "unfold" | "fold"
            | "hinge" | "ui" | "calibrate" | "rotate" => {
                handle_sim_posture_and_macos(act, udid, display, &args_obj)
            }
            "snapshot_save" | "snapshot_restore" | "snapshot_list" | "snapshot_delete" => {
                handle_sim_snapshots(act, &args_obj)
            }
            other => bail!("unknown xcloom_sim action: {other}"),
        }
    })
}

fn handle_sim_lifecycle(act: &str, udid: &str, args_obj: &Value) -> Result<String> {
    match act {
        "status" => Ok(serde_json::to_string_pretty(
            &crate::sim_status_cli::collect_sim_status_report()?,
        )?),
        "profiles" => Ok(serde_json::to_string_pretty(&build_slim_profiles_catalog(
            trimmed_str(&args_obj["category"]),
        )?)?),
        "explain" => {
            let for_path = trimmed_str(&args_obj["for_path"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "xcloom_sim(explain) requires `for_path` (.app bundle or project directory)"
                )
            })?;
            let profile_path = opt_trimmed_path(&args_obj["profile_path"]);
            let keep_cats =
                parse_string_list_val(args_obj.get("keep_categories"), "keep_categories")?;
            let disable_cats =
                parse_string_list_val(args_obj.get("disable_categories"), "disable_categories")?;
            let keep_daemons = parse_string_list_val(args_obj.get("keep_daemons"), "keep_daemons")?;
            let policy = SlimPolicy::from_profile_and_overrides(
                profile_path.as_deref(),
                &keep_cats,
                &disable_cats,
                &keep_daemons,
            )?;
            let plan = analyze_app_slim_requirements(Path::new(for_path), &policy)?;
            Ok(serde_json::to_string_pretty(&plan)?)
        }
        "list" => {
            let rep = list_sim_devices_filtered(&SimListFilter {
                booted_only: args_obj["booted"].as_bool().unwrap_or(false),
                shutdown_only: args_obj["shutdown"].as_bool().unwrap_or(false),
                runtime: trimmed_str(&args_obj["runtime"]).map(String::from),
                device_type: trimmed_str(&args_obj["device_type"]).map(String::from),
            })?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "boot" => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let (eff_udid, eff_stock) = crate::sim_launch_cli::resolve_sim_boot_with_repo_defaults(
                udid,
                args_obj["stock"].as_bool().unwrap_or(false),
                &cwd,
            );
            let (plan, slim_source) = resolve_mcp_slim_plan(args_obj, eff_stock)?;
            let rep = boot_simulator_report_with_plan(&eff_udid, !eff_stock, true, plan)?;
            let doc =
                crate::sim_launch_cli::with_slim_source(serde_json::to_value(&rep)?, &slim_source)?;
            Ok(serde_json::to_string_pretty(&doc)?)
        }
        "shutdown" => {
            let caller = xcloom_sim::lease::Caller::resolve(args_obj["lease_token"].as_str())?;
            let u = shutdown_simulator_as(udid, &caller)?;
            Ok(serde_json::to_string_pretty(&json!({"shutdown": u}))?)
        }
        "lease" => {
            let dt = args_obj["device_type"].as_str().unwrap_or("iPhone");
            let stock = args_obj["stock"].as_bool().unwrap_or(false);
            let ttl_only = args_obj["ttl_only"].as_bool().unwrap_or(false);
            let owner_pid: Option<u32> =
                parse_positive_uint(args_obj.get("owner_pid"), "xcloom_sim(lease)", "owner_pid")?;
            if ttl_only && owner_pid.is_some() {
                bail!("xcloom_sim(lease): `ttl_only` cannot be combined with `owner_pid`");
            }
            let ttl_secs: u64 =
                parse_positive_uint(args_obj.get("ttl_secs"), "xcloom_sim(lease)", "ttl_secs")?
                    .unwrap_or(900);
            let owner = (!ttl_only).then(|| owner_pid.unwrap_or_else(std::process::id));
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let (eff_dt, eff_rt, eff_min_os, eff_stock) =
                crate::sim_launch_cli::resolve_sim_lease_with_repo_defaults(
                    dt,
                    args_obj["runtime"].as_str().map(String::from),
                    args_obj["min_os"].as_str().map(String::from),
                    stock,
                    &cwd,
                );
            let (plan, slim_source) = resolve_mcp_slim_plan(args_obj, eff_stock)?;
            let mut req = LeaseRequest::new(&eff_dt, owner, ttl_secs);
            req.runtime_filter = eff_rt;
            req.min_os = eff_min_os;
            req.adopt_booted = args_obj["adopt"].as_bool().unwrap_or(false);
            req.slim = !eff_stock;
            req.slim_plan = plan;
            req.wait_secs = args_obj["wait_secs"].as_u64().unwrap_or(60);
            req.token = xcloom_sim::lease::Caller::resolve(args_obj["lease_token"].as_str())?
                .token()
                .cloned();
            let handover = xcloom_sim::lease::lease_simulator_for_handover(&req)?;
            let doc = crate::sim_launch_cli::with_slim_source(
                serde_json::to_value(&handover)?,
                &slim_source,
            )?;
            Ok(serde_json::to_string_pretty(&doc)?)
        }
        "lease_list" => Ok(serde_json::to_string_pretty(
            &xcloom_sim::list_lease_views()?,
        )?),
        "lease_renew" => {
            let target_udid = trimmed_str(&args_obj["udid"])
                .ok_or_else(|| anyhow::anyhow!("xcloom_sim(lease_renew) requires `udid`"))?;
            let owner_pid: Option<u32> = parse_positive_uint(
                args_obj.get("owner_pid"),
                "xcloom_sim(lease_renew)",
                "owner_pid",
            )?;
            let ttl_secs: Option<u64> = parse_positive_uint(
                args_obj.get("ttl_secs"),
                "xcloom_sim(lease_renew)",
                "ttl_secs",
            )?;
            let caller = resolve_lease_caller(args_obj["lease_token"].as_str(), owner_pid)?;
            let renewed = xcloom_sim::lease::renew_lease(target_udid, ttl_secs, &caller)?;
            Ok(serde_json::to_string_pretty(&renewed)?)
        }
        "lease_release" => {
            let target_udid = trimmed_str(&args_obj["udid"])
                .ok_or_else(|| anyhow::anyhow!("xcloom_sim(lease_release) requires `udid`"))?;
            let owner_pid: Option<u32> = parse_positive_uint(
                args_obj.get("owner_pid"),
                "xcloom_sim(lease_release)",
                "owner_pid",
            )?;
            let no_shutdown = args_obj["no_shutdown"].as_bool().unwrap_or(false);
            let force = args_obj["force"].as_bool().unwrap_or(false);
            let caller = resolve_lease_caller(args_obj["lease_token"].as_str(), owner_pid)?;
            let out =
                xcloom_sim::release_lease_report_forced(target_udid, !no_shutdown, &caller, force)?;
            Ok(serde_json::to_string_pretty(&out)?)
        }
        "lease_reap" => Ok(serde_json::to_string_pretty(
            &xcloom_sim::reap_expired_leases_once()?,
        )?),
        other => bail!("unknown xcloom_sim lifecycle action: {other}"),
    }
}

async fn handle_sim_launch_and_env(
    act: &str,
    udid: &str,
    args_obj: &Value,
    act_opts: &SimActOptions,
) -> Result<String> {
    match act {
        "install" => Ok(serde_json::to_string_pretty(&sim_install_app_report(
            udid,
            Path::new(args_obj["app_path"].as_str().unwrap_or("")),
        )?)?),
        "launch" => {
            let want_inspect = args_obj["inspect"].as_bool().unwrap_or(false);
            // `args` reach the app on every launch path (inspect, telemetry/tree, plain).
            let launch_args = str_vec(&args_obj["args"]);
            if want_inspect {
                let inspect_port = args_obj["inspect_port"]
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok());
                let resp = SimDaemonClient::default().call(&DaemonRequest::Launch {
                    udid: udid.to_string(),
                    bundle_id: args_obj["bundle_id"].as_str().unwrap_or("").to_string(),
                    args: launch_args,
                    terminate_existing: true,
                    clear_state: false,
                    inspect: true,
                    inspect_port,
                    settle_ms: 1200,
                })?;
                if !resp.ok {
                    return Err(resp.into_error("simulator daemon launch failed"));
                }
                Ok(serde_json::to_string_pretty(&resp.launch)?)
            } else if act_opts.collect_telemetry || act_opts.return_tree {
                let out = sim_act_with_telemetry(
                    udid,
                    SimActionKind::Launch {
                        bundle_id: args_obj["bundle_id"].as_str().unwrap_or("").into(),
                        args: launch_args,
                    },
                    act_opts,
                )?;
                Ok(serde_json::to_string_pretty(&out)?)
            } else {
                sim_launch_app(
                    udid,
                    args_obj["bundle_id"].as_str().unwrap_or(""),
                    &launch_args,
                )
            }
        }
        "launch_instrumented" => handle_sim_launch_instrumented(args_obj).await,
        "open_url" => {
            let rep = sim_open_url_report(udid, args_obj["url"].as_str().unwrap_or(""))?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "location_set" => {
            let wp = if let Some(coords) = trimmed_str(&args_obj["coords"]) {
                parse_lat_lon(coords)?
            } else {
                let lat = args_obj["lat"].as_f64().ok_or_else(|| {
                    anyhow::anyhow!(
                        "xcloom_sim(location_set) requires `coords` (\"lat,lon\") or numeric `lat` and `lon`"
                    )
                })?;
                let lon = args_obj["lon"].as_f64().ok_or_else(|| {
                    anyhow::anyhow!(
                        "xcloom_sim(location_set) requires `coords` (\"lat,lon\") or numeric `lat` and `lon`"
                    )
                })?;
                LocationWaypoint { lat, lon }.validate()?
            };
            Ok(serde_json::to_string_pretty(&sim_location_set(udid, wp)?)?)
        }
        "location_route" => {
            let route_path = trimmed_str(&args_obj["route_path"]).ok_or_else(|| {
                anyhow::anyhow!("xcloom_sim(location_route) requires `route_path` (.gpx or .json)")
            })?;
            let rep = sim_location_route(
                udid,
                Path::new(route_path),
                args_obj["speed_mps"].as_f64(),
                args_obj["interval_ms"].as_u64().unwrap_or(500),
                args_obj["keep"].as_bool().unwrap_or(false),
            )?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "location_clear" => Ok(serde_json::to_string_pretty(&sim_location_clear(udid)?)?),
        "privacy" => {
            let privacy_action = trimmed_str(&args_obj["privacy_action"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "xcloom_sim(privacy) requires `privacy_action` (grant, revoke, or reset)"
                )
            })?;
            let service = trimmed_str(&args_obj["service"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "xcloom_sim(privacy) requires `service` (e.g. location, photos, contacts, all)"
                )
            })?;
            let bundle_id = trimmed_str(&args_obj["bundle_id"]);
            let rep = sim_privacy(udid, privacy_action, service, bundle_id)?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "locale" => {
            let locale = trimmed_str(&args_obj["locale"]).ok_or_else(|| {
                anyhow::anyhow!("xcloom_sim(locale) requires `locale` (e.g. en_US, zh_CN, ja_JP)")
            })?;
            let region = trimmed_str(&args_obj["region"]);
            Ok(serde_json::to_string_pretty(&sim_set_locale(
                udid, locale, region,
            )?)?)
        }
        "push" => {
            let bundle_id = trimmed_str(&args_obj["bundle_id"])
                .ok_or_else(|| anyhow::anyhow!("xcloom_sim(push) requires `bundle_id`"))?;
            let payload = trimmed_str(&args_obj["payload"]).ok_or_else(|| {
                anyhow::anyhow!("xcloom_sim(push) requires `payload` JSON file path")
            })?;
            Ok(serde_json::to_string_pretty(&sim_push_apns(
                udid,
                bundle_id,
                Path::new(payload),
            )?)?)
        }
        other => bail!("unknown xcloom_sim launch/env action: {other}"),
    }
}

async fn handle_sim_launch_instrumented(args_obj: &Value) -> Result<String> {
    let explicit_udid = args_obj
        .get("udid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "xcloom_sim(launch_instrumented) requires explicit `udid` UUID (implicit \"booted\" is refused on shared machines)"
            )
        })?
        .to_string();
    let bundle_id = args_obj["bundle_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("xcloom_sim(launch_instrumented) requires `bundle_id`"))?
        .to_string();
    let mut dylibs = Vec::new();
    if let Some(single) = args_obj.get("dylib").and_then(|v| v.as_str())
        && !single.trim().is_empty()
    {
        dylibs.push(PathBuf::from(single));
    }
    if let Some(arr) = args_obj.get("dylibs") {
        let list = arr
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("argument `dylibs` must be an array of string paths"))?;
        for item in list {
            let p = item
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("every entry in `dylibs` must be a non-empty string")
                })?;
            dylibs.push(PathBuf::from(p));
        }
    }
    if dylibs.is_empty() {
        bail!("xcloom_sim(launch_instrumented) requires `dylib` or non-empty `dylibs`");
    }
    let mut env_pairs = Vec::new();
    if let Some(env_val) = args_obj.get("env")
        && !env_val.is_null()
    {
        let map = env_val.as_object().ok_or_else(|| {
            anyhow::anyhow!("argument `env` must be an object mapping KEY to string value")
        })?;
        for (k, v) in map {
            let vs = v
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("env value for '{k}' must be a string"))?;
            env_pairs.push((k.clone(), vs.to_string()));
        }
    }
    let hydrate_dir = match args_obj.get("hydrate_dir") {
        None | Some(Value::Null) => None,
        Some(v) => Some(PathBuf::from(
            v.as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                anyhow::anyhow!("argument `hydrate_dir` must be a non-empty string")
            })?,
        )),
    };
    let timeout_secs = match args_obj.get("timeout_secs") {
        None | Some(Value::Null) => 30u64,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("argument `timeout_secs` must be a positive integer"))?,
    };
    let terminate_existing = args_obj["terminate_existing"].as_bool().unwrap_or(false);
    let mut launch_args = Vec::new();
    if let Some(arr_val) = args_obj.get("args")
        && !arr_val.is_null()
    {
        let list = arr_val
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("argument `args` must be an array of strings"))?;
        for item in list {
            let s = item
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("every entry in `args` must be a string"))?;
            launch_args.push(s.to_string());
        }
    }
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
    let report = tokio::task::spawn_blocking(move || {
        crate::execute_sim_launch_instrumented_cancellable(
            &explicit_udid,
            &bundle_id,
            &dylibs,
            &env_pairs,
            hydrate_dir.as_deref(),
            timeout_secs,
            terminate_existing,
            &launch_args,
            Some(cancel),
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("launch_instrumented worker join failed: {e}"))??;
    Ok(serde_json::to_string_pretty(&report)?)
}

fn handle_sim_interact(
    act: &str,
    udid: &str,
    display: Option<SimDisplayTarget>,
    args_obj: &Value,
    act_opts: &SimActOptions,
) -> Result<String> {
    match act {
        "capture" => {
            let manifest_path = trimmed_str(&args_obj["manifest"]).ok_or_else(|| {
                anyhow::anyhow!("xcloom_sim(capture) requires `manifest` JSON path")
            })?;
            let parsed = parse_capture_manifest_file(Path::new(manifest_path))?;
            let opts = SimCaptureOptions {
                udid: trimmed_str(&args_obj["udid"]).map(String::from),
                app: opt_trimmed_path(&args_obj["app"])
                    .or_else(|| opt_trimmed_path(&args_obj["app_path"])),
                bundle_id: trimmed_str(&args_obj["bundle_id"]).map(String::from),
                device_type: trimmed_str(&args_obj["device_type"]).map(String::from),
                runtime: trimmed_str(&args_obj["runtime"]).map(String::from),
                min_os: trimmed_str(&args_obj["min_os"]).map(String::from),
                stock: args_obj["stock"].as_bool().unwrap_or(false),
                out_dir: opt_trimmed_path(&args_obj["out_dir"]),
                wait_secs: args_obj["wait_secs"].as_u64().unwrap_or(60),
                ttl_secs: args_obj["ttl_secs"].as_u64().unwrap_or(900),
            };
            Ok(serde_json::to_string_pretty(&run_sim_capture(
                &parsed, &opts,
            )?)?)
        }
        "flow" => {
            let steps: Vec<SimFlowStep> = serde_json::from_value(
                args_obj.get("steps").cloned().unwrap_or_else(|| json!([])),
            )?;
            let opts = sim_flow_options_from_mcp(args_obj, &steps, display);
            let is_recording = opts.record.is_some();
            let report = run_sim_flow_with_options(udid, &steps, &opts)?;
            if is_recording {
                Ok(serde_json::to_string_pretty(&report)?)
            } else {
                Ok(serde_json::to_string_pretty(&report.steps)?)
            }
        }
        "snapshot" => {
            let include_private_views =
                args_obj["include_private_views"].as_bool().unwrap_or(false);
            let inspect_port = args_obj["inspect_port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok());
            let resp = SimDaemonClient::default().call(&DaemonRequest::Snapshot {
                udid: udid.to_string(),
                display,
                include_private_views,
                inspect_bundle_id: non_empty_str(&args_obj["bundle_id"]).map(String::from),
                inspect_port,
            })?;
            if !resp.ok {
                return Err(resp.into_error("simulator daemon snapshot failed"));
            }
            let snap = resp.snapshot.ok_or_else(|| {
                anyhow::anyhow!("simulator daemon snapshot response missing payload")
            })?;
            Ok(serde_json::to_string_pretty(&snap)?)
        }
        "daemon_status" => Ok(serde_json::to_string_pretty(
            &SimDaemonClient::default().status(),
        )?),
        "daemon_stop" => {
            let client = SimDaemonClient::default();
            let stopped = client.stop()?;
            Ok(serde_json::to_string_pretty(&json!({
                "ok": true,
                "stopped": stopped,
                "socket_path": client.socket_path().display().to_string(),
            }))?)
        }
        "tree" => {
            let include_private_views =
                args_obj["include_private_views"].as_bool().unwrap_or(false);
            let (snap, scan) = xcloom_sim::capture_ui_tree_with_occlusion(
                udid,
                display,
                UiTreeFilterOptions {
                    include_private_views,
                },
            )?;
            Ok(xcloom_sim::occlusion::format_compact_tree_with_occlusion(
                &snap, &scan,
            ))
        }
        "assert" => {
            let req = SimAssertRequest {
                udid: udid.to_string(),
                display,
                app: args_obj["app"]
                    .as_str()
                    .or_else(|| args_obj["bundle_id"].as_str())
                    .map(String::from),
                process: args_obj["process"].as_str().map(String::from),
                dsym: args_obj["dsym"].as_str().map(PathBuf::from),
                last_secs: args_obj["last_secs"].as_u64().unwrap_or(30),
                spec: SimAssertSpec {
                    exists: str_vec(&args_obj["exists"]),
                    not_exists: str_vec(&args_obj["not_exists"]),
                    text_contains: str_vec(&args_obj["text_contains"]),
                    no_truncation: args_obj["no_truncation"].as_bool().unwrap_or(false),
                    no_crashes: args_obj["no_crashes"].as_bool().unwrap_or(false),
                    no_error_logs: args_obj["no_error_logs"].as_bool().unwrap_or(false),
                    include_private_views: args_obj["include_private_views"]
                        .as_bool()
                        .unwrap_or(false),
                    first: act_opts.first,
                    strict_coverage: args_obj["strict_coverage"].as_bool().unwrap_or(false),
                },
            };
            let rep = run_sim_assert(&req)?;
            let doc = crate::sim_launch_cli::sim_assert_json_document(&rep)?;
            Ok(serde_json::to_string_pretty(&doc)?)
        }
        "displays" => {
            let u = xcloom_sim::boot::resolve_target_udid(udid, true)?;
            let info = enumerate_sim_displays(&u)?;
            Ok(serde_json::to_string_pretty(&json!({
                "udid": u,
                "displays": info,
            }))?)
        }
        "tap" | "type" | "swipe" | "drag" => {
            let mut req: xcloom_sim::act::SimActRequest = serde_json::from_value(args_obj.clone())
                .map_err(|e| anyhow::anyhow!("xcloom_sim {act}: invalid arguments: {e}"))?;
            if req.udid.trim().is_empty() {
                req.udid = udid.to_string();
            }
            Ok(serde_json::to_string_pretty(&xcloom_sim::act::execute(
                &req,
            )?)?)
        }
        "key" => {
            let k = args_obj["key"].as_str().unwrap_or("enter");
            if act_opts.collect_telemetry || act_opts.return_tree {
                let out = sim_act_with_telemetry(
                    udid,
                    SimActionKind::PressKey { key: k.into() },
                    act_opts,
                )?;
                Ok(serde_json::to_string_pretty(&out)?)
            } else {
                sim_press_key(udid, k)
            }
        }
        "button" => {
            let b = args_obj["button"].as_str().unwrap_or("home");
            if act_opts.collect_telemetry || act_opts.return_tree {
                let out = sim_act_with_telemetry(
                    udid,
                    SimActionKind::PressButton { button: b.into() },
                    act_opts,
                )?;
                Ok(serde_json::to_string_pretty(&out)?)
            } else {
                sim_press_button(udid, b)
            }
        }
        "logs" => Ok(sim_recent_logs(udid, args_obj["bundle_id"].as_str(), 30)?.join("\n")),
        "crashes" => {
            let dsym_p = non_empty_str(&args_obj["dsym"]).map(Path::new);
            let udid_filter = match trimmed_str(&args_obj["udid"]) {
                Some(raw) => Some(xcloom_sim::boot::resolve_target_udid(raw, false)?),
                None => None,
            };
            let cr = xcloom_sim::sim_recent_crashes_for_udid(
                args_obj["bundle_id"].as_str(),
                dsym_p,
                300,
                udid_filter.as_deref(),
            )?;
            Ok(serde_json::to_string_pretty(&cr)?)
        }
        "wait_for" => Ok(serde_json::to_string_pretty(
            &sim_wait_for_selector_report(
                udid,
                display,
                args_obj["target"].as_str().unwrap_or(""),
                args_obj["timeout_ms"].as_u64().unwrap_or(5000),
            )?,
        )?),
        "screenshot" => run_mcp_sim_screenshot(args_obj),
        "diff" => {
            let base_p = Path::new(args_obj["baseline"].as_str().unwrap_or(""));
            let cand_p = Path::new(args_obj["path"].as_str().unwrap_or(""));
            let dout = non_empty_str(&args_obj["diff_out"]).map(Path::new);
            Ok(serde_json::to_string_pretty(&diff_png_files(
                base_p, cand_p, dout, 4, 0.25,
            )?)?)
        }
        other => bail!("unknown xcloom_sim interaction action: {other}"),
    }
}

fn handle_sim_posture_and_macos(
    act: &str,
    udid: &str,
    display: Option<SimDisplayTarget>,
    args_obj: &Value,
) -> Result<String> {
    match act {
        "macos_tree" => {
            let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
            Ok(render_compact_ui_tree(&macos_capture_ui_tree(&tgt)?))
        }
        "macos_tap" => {
            let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
            macos_tap(&tgt, args_obj["target"].as_str().unwrap_or(""))
        }
        "macos_type" => {
            let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
            macos_type_text(
                &tgt,
                args_obj["target"].as_str(),
                args_obj["text"].as_str().unwrap_or(""),
                false,
            )
        }
        "macos_screenshot" => {
            let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
            let out_p = PathBuf::from(args_obj["path"].as_str().unwrap_or("macos-window.png"));
            let sz = macos_screenshot_window(&tgt, &out_p)?;
            Ok(serde_json::to_string_pretty(
                &json!({"path": out_p, "bytes": sz}),
            )?)
        }
        "unfold" => {
            let settle_ms = args_obj["settle_ms"]
                .as_u64()
                .unwrap_or(xcloom_sim::DEFAULT_HINGE_SETTLE_MS);
            let rep = xcloom_sim::sim_unfold(udid, settle_ms)?;
            format_posture_doc(&rep, &rep.status, rep.reason.as_deref())
        }
        "fold" => {
            let settle_ms = args_obj["settle_ms"]
                .as_u64()
                .unwrap_or(xcloom_sim::DEFAULT_HINGE_SETTLE_MS);
            let rep = xcloom_sim::sim_fold(udid, settle_ms)?;
            format_posture_doc(&rep, &rep.status, rep.reason.as_deref())
        }
        "hinge" => {
            let angle = args_obj["angle"].as_f64().ok_or_else(|| {
                anyhow::anyhow!("xcloom_sim(hinge) requires numeric `angle` (0..180)")
            })?;
            let settle_ms = args_obj["settle_ms"]
                .as_u64()
                .unwrap_or(xcloom_sim::DEFAULT_HINGE_SETTLE_MS);
            let rep = xcloom_sim::sim_set_hinge_angle(udid, angle, settle_ms)?;
            format_posture_doc(&rep, &rep.status, rep.reason.as_deref())
        }
        "ui" => {
            let settings: xcloom_sim::SimUiSettings = serde_json::from_value(args_obj.clone())
                .map_err(|e| anyhow::anyhow!("xcloom_sim(ui): invalid arguments: {e}"))?;
            Ok(serde_json::to_string_pretty(&xcloom_sim::sim_set_ui(
                udid, &settings,
            )?)?)
        }
        "calibrate" => {
            let orientations: Vec<String> = args_obj["orientations"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .or_else(|| {
                    args_obj["orientations"]
                        .as_str()
                        .map(|s| vec![s.to_string()])
                })
                .unwrap_or_default();
            let req = xcloom_sim::display::probe::CalibrateRequest {
                udid: udid.to_string(),
                display,
                orientations: xcloom_sim::display::probe::parse_orientations(&orientations)?,
                bundle_id: args_obj["bundle_id"].as_str().map(String::from),
                dry_run: args_obj["dry_run"].as_bool().unwrap_or(false),
            };
            Ok(serde_json::to_string_pretty(
                &xcloom_sim::display::probe::run_calibration(&req)?,
            )?)
        }
        "rotate" => {
            let raw = args_obj["orientation"].as_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "xcloom_sim(rotate) requires `orientation` (portrait, portrait-upside-down, landscape-left, landscape-right, face-up, face-down)"
                )
            })?;
            let orient = xcloom_sim::SimOrientation::parse(raw)?;
            let rep = xcloom_sim::sim_rotate_orientation(udid, orient)?;
            format_posture_doc(&rep, &rep.status, rep.reason.as_deref())
        }
        other => bail!("unknown xcloom_sim posture/macos action: {other}"),
    }
}

fn handle_sim_snapshots(act: &str, args_obj: &Value) -> Result<String> {
    match act {
        "snapshot_save" => {
            let snap_name = trimmed_str(&args_obj["name"])
                .ok_or_else(|| anyhow::anyhow!("xcloom_sim(snapshot_save) requires `name`"))?
                .to_string();
            let bundle_id = trimmed_str(&args_obj["bundle_id"])
                .ok_or_else(|| anyhow::anyhow!("xcloom_sim(snapshot_save) requires `bundle_id`"))?
                .to_string();
            let raw_udid = match args_obj.get("udid") {
                None | Some(Value::Null) => "",
                Some(Value::String(s)) => s.as_str(),
                Some(_) => bail!("xcloom_sim(snapshot_save): `udid` must be a string"),
            };
            let explicit_udid =
                crate::sim_launch_cli::validate_snapshot_explicit_udid(raw_udid, "save")?;
            let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
            let meta = xcloom_sim::snapshot::save_sim_app_snapshot(
                &store,
                &explicit_udid,
                &bundle_id,
                &xcloom_sim::snapshot::SaveSimSnapshotOptions {
                    name: snap_name,
                    include_keychain: args_obj["keychain"].as_bool().unwrap_or(false),
                    include_tmp: false,
                    overwrite: args_obj["overwrite"].as_bool().unwrap_or(false),
                    note: trimmed_str(&args_obj["note"]).map(String::from),
                },
            )?;
            Ok(serde_json::to_string_pretty(&meta)?)
        }
        "snapshot_restore" => {
            let snap_name = trimmed_str(&args_obj["name"])
                .ok_or_else(|| anyhow::anyhow!("xcloom_sim(snapshot_restore) requires `name`"))?
                .to_string();
            let raw_udid = match args_obj.get("udid") {
                None | Some(Value::Null) => "",
                Some(Value::String(s)) => s.as_str(),
                Some(_) => bail!("xcloom_sim(snapshot_restore): `udid` must be a string"),
            };
            let explicit_udid =
                crate::sim_launch_cli::validate_snapshot_explicit_udid(raw_udid, "restore")?;
            let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
            let bundle_id = match trimmed_str(&args_obj["bundle_id"]) {
                Some(explicit) => explicit.to_string(),
                None => xcloom_sim::snapshot::list_app_snapshots(&store, None)?
                    .into_iter()
                    .find(|s| s.name == snap_name)
                    .map(|s| s.bundle_id)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "snapshot '{}' not found (pass `bundle_id` or save it first)",
                            snap_name
                        )
                    })?,
            };
            let rep = xcloom_sim::snapshot::restore_sim_app_snapshot(
                &store,
                &explicit_udid,
                &bundle_id,
                &xcloom_sim::snapshot::RestoreSimSnapshotOptions {
                    name: snap_name,
                    restore_keychain: args_obj["keychain"].as_bool().unwrap_or(false),
                },
            )?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "snapshot_list" => {
            let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
            let filter = trimmed_str(&args_obj["bundle_id"]);
            let snaps = xcloom_sim::snapshot::list_app_snapshots(&store, filter)?;
            let report = xcloom_sim::snapshot::SimSnapshotListReport::new(store.root(), snaps);
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "snapshot_delete" => {
            let snap_name = trimmed_str(&args_obj["name"])
                .ok_or_else(|| anyhow::anyhow!("xcloom_sim(snapshot_delete) requires `name`"))?;
            let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
            let deleted = xcloom_sim::snapshot::delete_app_snapshot(&store, snap_name)?;
            Ok(serde_json::to_string_pretty(&json!({
                "ok": true,
                "name": snap_name,
                "deleted": deleted,
            }))?)
        }
        other => bail!("unknown xcloom_sim snapshot action: {other}"),
    }
}

pub(super) fn handle_e2e(args_obj: Value) -> McpToolFuture {
    Box::pin(async move {
        let act = args_obj["action"].as_str().unwrap_or("run");
        match act {
            "run" => {
                let (flow_path, opts) = e2e_run_request_from_mcp(&args_obj)?;
                let rep = tokio::task::spawn_blocking(move || run_e2e_path(&flow_path, &opts))
                    .await
                    .map_err(|e| anyhow::anyhow!("xcloom_e2e(run) worker panicked: {e}"))??;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "import_maestro" => {
                let (maestro_path, out_dir) = e2e_import_maestro_paths_from_mcp(&args_obj)?;
                let rep = import_maestro_path(&maestro_path, &out_dir)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            other => bail!("unknown xcloom_e2e action: {other}"),
        }
    })
}

pub(super) fn e2e_run_request_from_mcp(args_obj: &Value) -> Result<(PathBuf, E2eRunOptions)> {
    let flow = trimmed_str(&args_obj["flow"])
        .ok_or_else(|| anyhow::anyhow!("xcloom_e2e(run) requires `flow` path"))?;
    let opts = E2eRunOptions {
        udid: trimmed_str(&args_obj["udid"]).map(String::from),
        inspect: args_obj["inspect"].as_bool().unwrap_or(false),
        fail_fast: args_obj["fail_fast"].as_bool().unwrap_or(false),
        daemon_socket: None,
        default_timeout_ms: args_obj["timeout_ms"].as_u64().unwrap_or(8000),
        artifacts_dir: opt_trimmed_path(&args_obj["artifacts_dir"]),
    };
    Ok((PathBuf::from(flow), opts))
}

pub(super) fn e2e_import_maestro_paths_from_mcp(args_obj: &Value) -> Result<(PathBuf, PathBuf)> {
    let maestro_path = trimmed_str(&args_obj["maestro_path"])
        .ok_or_else(|| anyhow::anyhow!("xcloom_e2e(import_maestro) requires `maestro_path`"))?;
    let out_dir = trimmed_str(&args_obj["out"])
        .ok_or_else(|| anyhow::anyhow!("xcloom_e2e(import_maestro) requires `out`"))?;
    Ok((PathBuf::from(maestro_path), PathBuf::from(out_dir)))
}

pub(super) fn handle_matrix(args_obj: Value, cancel_ctx: ParallelCancelContext) -> McpToolFuture {
    Box::pin(
        async move { crate::matrix_cli::run_mcp_matrix_with_cancel(&args_obj, cancel_ctx).await },
    )
}

pub(super) fn handle_diff_ui(args_obj: Value, cancel_ctx: ParallelCancelContext) -> McpToolFuture {
    Box::pin(
        async move { crate::diff_ui_cli::run_mcp_diff_ui_with_cancel(&args_obj, cancel_ctx).await },
    )
}

pub(super) fn handle_ux(args_obj: Value, cancel_ctx: ParallelCancelContext) -> McpToolFuture {
    Box::pin(async move { crate::ux_cli::run_mcp_ux_with_cancel(&args_obj, cancel_ctx).await })
}

#[cfg(test)]
#[path = "dispatch_sim_tests.rs"]
mod tests;
