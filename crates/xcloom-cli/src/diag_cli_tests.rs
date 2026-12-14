use super::*;
use flate2::write::GzEncoder;
use flate2::Compression;
use xcloom_core::trace::{finalize_build_trace_report, BuildTraceSpan};
use xcloom_sim::{parse_and_filter_unified_logs, render_logs_human};
use xcloom_worker::persist_build_trace_report;

fn sample_ips_v2(app_name: &str, bundle_id: &str) -> String {
    let header = json!({
        "app_name": app_name,
        "timestamp": "2026-11-22 10:15:30.00 +0000",
        "bug_type": "309",
        "bundleID": bundle_id
    });
    let body = json!({
        "procName": app_name,
        "pid": 4242,
        "osVersion": {"train": "iOS 26.0", "build": "23A340"},
        "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP"},
        "asi": {
            "libswiftCore.dylib": ["Fatal error: Unexpectedly found nil while unwrapping an Optional value"]
        },
        "faultingThread": 0,
        "usedImages": [
            {"uuid": "11111111-2222-3333-4444-555555555555", "base": 4294967296u64, "name": app_name, "path": format!("/Applications/{app_name}.app/{app_name}"), "arch": "arm64"},
            {"uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "base": 6442450944u64, "name": "libswiftCore.dylib", "path": "/usr/lib/swift/libswiftCore.dylib", "arch": "arm64"}
        ],
        "threads": [{
            "triggered": true,
            "name": "com.apple.main-thread",
            "frames": [
                {"imageIndex": 1, "imageOffset": 100, "symbol": "_swift_runtime_on_report"},
                {"imageIndex": 0, "imageOffset": 4096, "symbol": "CheckoutViewModel.submitOrder()", "sourceFile": "CheckoutViewModel.swift", "sourceLine": 84}
            ]
        }]
    });
    format!("{header}\n{body}\n")
}

#[test]
fn mcp_crash_list_and_analyze_work_on_ips_fixture() {
    let td = tempfile::tempdir().unwrap();
    let ips_path = td.path().join("ShopApp-2026-11-22.ips");
    fs::write(&ips_path, sample_ips_v2("ShopApp", "org.xcloom.shop")).unwrap();

    let list_raw = run_mcp_crash(&json!({
        "action": "list",
        "reports_dir": td.path().to_string_lossy(),
        "app": "ShopApp",
    }))
    .unwrap();
    let list_doc: Value = serde_json::from_str(&list_raw).unwrap();
    assert_eq!(list_doc["ok"], json!(true));
    assert_eq!(list_doc["count"], json!(1));

    let ana_raw = run_mcp_crash(&json!({
        "action": "analyze",
        "path": ips_path.to_string_lossy(),
        "search_roots": [td.path().to_string_lossy()],
    }))
    .unwrap();
    let ana_doc: Value = serde_json::from_str(&ana_raw).unwrap();
    assert_eq!(ana_doc["ok"], json!(true));
    assert_eq!(ana_doc["app_name"], json!("ShopApp"));
    assert_eq!(
        ana_doc["root_cause"]["kind"],
        json!("swift_force_unwrap_or_fatal_error")
    );
    assert!(ana_doc["one_liner"]
        .as_str()
        .unwrap()
        .contains("CheckoutViewModel.swift:84"));
}

#[test]
fn mcp_crash_latest_prefers_app_crash_over_newer_daemon_crash() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("ShopApp-2026-11-22-101530.ips");
    fs::write(&app, sample_ips_v2("ShopApp", "org.xcloom.shop")).unwrap();
    let daemon = td.path().join("tccd-2026-11-22-101531.ips");
    let daemon_body = sample_ips_v2("tccd", "").replace("\"bundleID\":\"\",", "");
    fs::write(&daemon, daemon_body).unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    fs::OpenOptions::new()
        .write(true)
        .open(&daemon)
        .unwrap()
        .set_modified(later)
        .unwrap();

    // `search_roots` keeps dSYM discovery inside the tempdir (never the host's DerivedData).
    let dir = td.path().to_string_lossy().into_owned();
    let latest: Value = serde_json::from_str(
        &run_mcp_crash(&json!({ "reports_dir": dir, "search_roots": [dir] })).unwrap(),
    )
    .unwrap();
    assert_eq!(latest["app_name"], json!("ShopApp"));
    assert_eq!(latest["file_path"], json!(app.to_string_lossy()));

    let any: Value = serde_json::from_str(
        &run_mcp_crash(&json!({
            "reports_dir": dir,
            "search_roots": [dir],
            "include_system": true
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(any["app_name"], json!("tccd"));

    let opts = latest_crash_discovery(Vec::new(), None, None, false);
    assert!(opts.apps_only);
    assert!(!latest_crash_discovery(Vec::new(), Some("tccd".into()), None, false).apps_only);
    let msg = no_latest_crash_message(&[td.path().to_path_buf()], &opts);
    assert!(msg.contains("--include-system"), "{msg}");
}

#[test]
fn logs_validates_explicit_uuid_and_denoises_ndjson() {
    assert!(resolve_booted_sim_udid_no_boot(Some("booted")).is_err());
    assert!(resolve_booted_sim_udid_no_boot(Some("iPhone 16")).is_err());
    assert!(resolve_booted_sim_udid_no_boot(Some("--bad")).is_err());
    let ok = resolve_booted_sim_udid_no_boot(Some("12345678-1234-1234-1234-1234567890ab")).unwrap();
    assert_eq!(ok, "12345678-1234-1234-1234-1234567890AB");

    let ndjson = concat!(
        "{\"eventType\":\"logEvent\",\"timestamp\":\"2026-11-22 10:15:30.100000+0000\",\"messageType\":\"Default\",\"process\":\"ShopApp\",\"processID\":42,\"subsystem\":\"com.apple.UIKit\",\"category\":\"Layout\",\"eventMessage\":\"noisy framework chatter\"}\n",
        "{\"eventType\":\"logEvent\",\"timestamp\":\"2026-11-22 10:15:30.200000+0000\",\"messageType\":\"Error\",\"process\":\"ShopApp\",\"processID\":42,\"subsystem\":\"org.xcloom.shop\",\"category\":\"Checkout\",\"eventMessage\":\"Payment request timed out\"}\n",
        "{\"eventType\":\"logEvent\",\"timestamp\":\"2026-11-22 10:15:30.300000+0000\",\"messageType\":\"Error\",\"process\":\"ShopApp\",\"processID\":42,\"subsystem\":\"org.xcloom.shop\",\"category\":\"Checkout\",\"eventMessage\":\"Payment request timed out\"}\n"
    );
    let opts = build_log_filter_options(
        Some("org.xcloom.shop".into()),
        Some("ShopApp".into()),
        "5m".into(),
        "default",
        Vec::new(),
        false,
        50,
    )
    .unwrap();
    let filtered = parse_and_filter_unified_logs(ndjson, &opts);
    assert_eq!(filtered.suppressed_noise_count, 1);
    assert_eq!(filtered.collapsed_repeat_count, 1);
    assert_eq!(filtered.entries.len(), 1);
    let rendered = render_logs_human(&filtered, Some("CRASH: ShopApp [EXC_BREAKPOINT/SIGTRAP]"));
    assert!(
        rendered.contains("Payment request timed out (repeated 2x)"),
        "{rendered}"
    );
    assert!(rendered.contains("CRASH: ShopApp"), "{rendered}");
    assert!(
        rendered.contains("filtered 1 Apple framework lines"),
        "{rendered}"
    );
}

#[test]
fn trace_loads_persisted_json_and_xcactivitylog_and_exports_chrome_trace_confined() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let report = finalize_build_trace_report(
        "direct",
        1_763_800_000,
        Some(repo.to_string_lossy().into_owned()),
        Some("ShopApp".into()),
        Some(1200.0),
        vec![
            BuildTraceSpan {
                id: "s1".into(),
                name: "Compile CheckoutView.swift".into(),
                category: "compile-swift".into(),
                target: "ShopApp".into(),
                file: Some("Sources/CheckoutView.swift".into()),
                start_ms: 0.0,
                duration_ms: 820.0,
                cached: false,
                lane: 1,
                max_rss_bytes: None,
                cpu_time_ms: None,
            },
            BuildTraceSpan {
                id: "s2".into(),
                name: "Link ShopApp".into(),
                category: "link".into(),
                target: "ShopApp".into(),
                file: None,
                start_ms: 820.0,
                duration_ms: 380.0,
                cached: false,
                lane: 1,
                max_rss_bytes: None,
                cpu_time_ms: None,
            },
        ],
        Vec::new(),
        Vec::new(),
    );
    let trace_json = td.path().join("trace.json");
    let _saved = persist_build_trace_report(td.path(), Some("shop"), &report).unwrap();
    fs::write(&trace_json, serde_json::to_vec_pretty(&report).unwrap()).unwrap();

    // Write a tiny valid gzipped SLF0 `.xcactivitylog`.
    let slf_payload = "SLF010#22%IDEActivityLogSection@1#0\"28\"com.apple.dt.IDE.BuildLogSection\"13\"Build ShopApp\"13\"Build ShopApp\"0000000000000000^000000000000f03f^-0\"0\"0#0#--";
    let xclog = td.path().join("build.xcactivitylog");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(slf_payload.as_bytes()).unwrap();
    fs::write(&xclog, gz.finish().unwrap()).unwrap();

    // MCP `xcloom_trace` exports chrome_trace confined inside repo_dir.
    let ct_rel = "out/build-trace.json";
    let mcp_raw = run_mcp_trace(&json!({
        "path": trace_json.to_string_lossy(),
        "repo_dir": repo.to_string_lossy(),
        "chrome_trace": ct_rel,
        "top": 5,
    }))
    .unwrap();
    let mcp_doc: Value = serde_json::from_str(&mcp_raw).unwrap();
    assert_eq!(mcp_doc["ok"], json!(true));
    let ct_file = repo.join(ct_rel);
    assert!(ct_file.is_file());
    let ct_parsed: Value = serde_json::from_str(&fs::read_to_string(&ct_file).unwrap()).unwrap();
    assert_eq!(ct_parsed["traceEvents"].as_array().unwrap().len(), 2);

    // Escaping chrome_trace outside repo_dir must be refused.
    let outside_ct = td.path().join("escaped-trace.json");
    let err = run_mcp_trace(&json!({
        "path": trace_json.to_string_lossy(),
        "repo_dir": repo.to_string_lossy(),
        "chrome_trace": outside_ct.to_string_lossy(),
    }))
    .expect_err("must refuse chrome_trace outside repo_dir");
    assert!(format!("{err:#}").contains("confined"), "{err:#}");
    assert!(!outside_ct.exists());
}

#[test]
fn logs_max_lines_and_trace_top_reject_zero_and_out_of_range_without_coercion() {
    // `max_lines` must be in 1..=10_000 for both CLI helper and MCP `xcloom_logs`.
    assert!(
        build_log_filter_options(None, None, "5m".into(), "default", vec![], false, 0).is_err()
    );
    assert!(
        build_log_filter_options(None, None, "5m".into(), "default", vec![], false, 10_001)
            .is_err()
    );
    assert_eq!(
        build_log_filter_options(None, None, "5m".into(), "default", vec![], false, 1)
            .unwrap()
            .max_lines,
        1
    );
    assert_eq!(
        build_log_filter_options(None, None, "5m".into(), "default", vec![], false, 10_000)
            .unwrap()
            .max_lines,
        10_000
    );
    let mcp_logs_zero = run_mcp_logs(&json!({ "max_lines": 0 })).unwrap_err();
    assert!(
        format!("{mcp_logs_zero:#}").contains("1 and 10000"),
        "{mcp_logs_zero:#}"
    );
    let mcp_logs_hi = run_mcp_logs(&json!({ "max_lines": 10_001 })).unwrap_err();
    assert!(
        format!("{mcp_logs_hi:#}").contains("1 and 10000"),
        "{mcp_logs_hi:#}"
    );

    // `top` must be in 1..=100 for both CLI helper and MCP `xcloom_trace`.
    assert!(validate_trace_top(0).is_err());
    assert!(validate_trace_top(101).is_err());
    assert_eq!(validate_trace_top(1).unwrap(), 1);
    assert_eq!(validate_trace_top(100).unwrap(), 100);
    let mcp_trace_zero = run_mcp_trace(&json!({ "top": 0 })).unwrap_err();
    assert!(
        format!("{mcp_trace_zero:#}").contains("1 and 100"),
        "{mcp_trace_zero:#}"
    );
    let mcp_trace_hi = run_mcp_trace(&json!({ "top": 101 })).unwrap_err();
    assert!(
        format!("{mcp_trace_hi:#}").contains("1 and 100"),
        "{mcp_trace_hi:#}"
    );
}

#[test]
fn logs_prefers_caller_leased_simulator_when_multiple_simulators_are_booted() {
    use xcloom_sim::boot::{SimPlatformFamily, SimulatorDevice};
    use xcloom_sim::SimLease;

    let devs = vec![
        SimulatorDevice {
            udid: "11111111-2222-3333-4444-555555555551".into(),
            name: "iPhone 17 Pro".into(),
            state: "Booted".into(),
            runtime: "iOS 27.0".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".into(),
        },
        SimulatorDevice {
            udid: "11111111-2222-3333-4444-555555555552".into(),
            name: "iPhone 17".into(),
            state: "Booted".into(),
            runtime: "iOS 27.0".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
        },
    ];
    let mk_lease = |udid: &str, pid: u32| SimLease {
        udid: udid.into(),
        device_name: "iPhone".into(),
        runtime: "iOS 27.0".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: pid,
        owner_start_time: None,
        acquired_at_epoch_secs: 1000,
        heartbeat_at_epoch_secs: 1000,
        expires_at_epoch_secs: 2000,
        ttl_secs: 1000,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };

    let caller_pid = std::process::id();

    // 1. One booted sim leased by caller -> automatically selected!
    let picked = select_booted_sim_udid_with(
        &devs,
        1100,
        Some(caller_pid),
        |udid| match udid {
            "11111111-2222-3333-4444-555555555551" => Ok(Some(mk_lease(udid, 1))),
            "11111111-2222-3333-4444-555555555552" => Ok(Some(mk_lease(udid, caller_pid))),
            _ => Ok(None),
        },
        |pid| pid == caller_pid,
    )
    .unwrap();
    assert_eq!(picked, "11111111-2222-3333-4444-555555555552");

    // 2. Neither booted sim leased by caller -> still returns ambiguous_booted_error.
    let ambig_none = select_booted_sim_udid_with(
        &devs,
        1100,
        Some(caller_pid),
        |udid| Ok(Some(mk_lease(udid, 1))),
        |pid| pid == caller_pid,
    )
    .unwrap_err();
    assert!(
        format!("{ambig_none:#}").contains("multiple"),
        "{ambig_none:#}"
    );

    // 3. Both booted sims leased by caller -> ambiguous_booted_error.
    let ambig_both = select_booted_sim_udid_with(
        &devs,
        1100,
        Some(caller_pid),
        |udid| Ok(Some(mk_lease(udid, caller_pid))),
        |pid| pid == caller_pid,
    )
    .unwrap_err();
    assert!(
        format!("{ambig_both:#}").contains("multiple"),
        "{ambig_both:#}"
    );
}
