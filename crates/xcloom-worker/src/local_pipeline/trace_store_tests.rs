use super::*;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::Write;
use xcloom_direct::{LinuxProjectKind, MacosDirectPhaseTimingsMs};

fn sample_direct_result() -> MacosDirectBuildResult {
    MacosDirectBuildResult {
        engine: "direct".to_string(),
        project_kind: LinuxProjectKind::XcodeProj,
        target_name: "FoodTruck".to_string(),
        bundle_id: "org.xcloom.foodtruck".to_string(),
        short_version: "1.0".to_string(),
        build_number: "42".to_string(),
        minimum_os_version: "17.0".to_string(),
        platform: "ios-simulator".to_string(),
        app_path: PathBuf::from("/tmp/FoodTruck.app"),
        products_dir: PathBuf::from("/tmp/Products"),
        dsym_paths: Vec::new(),
        app_swiftmodule_dir: None,
        ipa_path: None,
        ipa_bytes: None,
        embedded_profile_bundle_ids: Vec::new(),
        total_seconds: 1.85,
        phase_timings_ms: MacosDirectPhaseTimingsMs {
            plan_ms: 45,
            spm_ms: 0,
            scripts_ms: 0,
            compile_ms: 1120,
            assets_ms: 140,
            link_ms: 360,
            bundle_sign_ms: 185,
            dsym_ms: 0,
            finalize_ms: 0,
            receipt_ms: 0,
        },
        cas_hits: 14,
        cas_misses: 2,
        cas_quarantined: 0,
        cas_entries_reused: 0,
        cas_hits_with_cost: 0,
        cas_saved_recompute_ms: 0,
        diagnostics: Vec::new(),
        warnings: vec![
            "Sources/FoodTruck/MenuView.swift:55:9: warning: instance method 'body' took 260ms to type-check (limit: 100ms)".to_string(),
        ],
        compiled_swift_targets: 1,
        cached_swift_targets: 4,
        compiled_spm_targets: 0,
        cached_spm_targets: 6,
        compiled_actool_catalogs: 1,
        cached_actool_catalogs: 0,
        compiled_clang_units: 0,
        compiled_resources: 0,
        compiled_delegated_targets: 0,
        linked_targets: 0,
        signed_bundles: 0,
        cas_miss_examples: Vec::new(),
        abi_pruned_targets: 0,
        perfile_o_hits: 10,
        perfile_o_misses: 2,
        explicit_module_hits: 8,
        explicit_module_misses: 1,
        explicit_scan_cache_hits: 0,
        explicit_module_fallback: false,
        delegated_targets: Vec::new(),
        used_global_cas_entries: Vec::new(),
        trace_spans: Vec::new(),
        perf_audit: Default::default(),
        always_run_scripts: Vec::new(),
        receipt_hit: false,
        receipt_skip_reason: None,
        receipt_skip_path: None,
        action_key_breakdowns: Vec::new(),
        action_breakdowns_truncated: 0,
        variant_id: None,
        transformed_swift_files: 0,
        source_tagged_sites: 0,
    }
}

fn make_minimal_xcactivitylog(title: &str, cf_start: f64, cf_stop: f64) -> Vec<u8> {
    let slf_str = |s: &str| format!("{}\"{s}", s.len());
    let slf_dbl = |v: f64| format!("{:016x}^", v.to_bits().swap_bytes());
    let root = format!(
        "21%IDEActivityLogSection1@0#{}{}{}{}{}{}--0#0#0#------",
        slf_str("Xcode.IDEActivityLogDomainType.BuildLog"),
        slf_str(title),
        slf_str(title),
        slf_dbl(cf_start),
        slf_dbl(cf_stop),
        "-"
    );
    let full = format!("SLF011#{root}");
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(full.as_bytes()).unwrap();
    enc.finish().unwrap()
}

#[test]
fn direct_trace_persists_atomically_and_loads_latest() {
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path().join("cache");
    let repo_id = "foodtruck-a1b2c3d4";

    let res = sample_direct_result();
    let report = build_trace_report_from_direct_result(
        &res,
        Some(Path::new("/work/FoodTruck")),
        1850.0,
        0.0,
        0.0,
        None,
    );
    assert_eq!(report.engine, "direct");
    assert_eq!(report.scheme.as_deref(), Some("FoodTruck"));
    assert!((report.total_wall_ms - 1850.0).abs() < 1.0);
    assert_eq!(report.slow_typechecks.len(), 1);
    assert!(report
        .spans
        .iter()
        .any(|s| s.category == "explicit-modules"));
    assert!(report
        .spans
        .iter()
        .any(|s| s.target == "SwiftPM" && s.cached));

    let repo_trace = persist_build_trace_report(&cache_base, Some(repo_id), &report).unwrap();
    assert!(repo_trace.is_file());
    assert!(cache_base.join("traces/latest.json").is_file());

    let loaded = load_latest_build_trace(&cache_base, Some(repo_id), None, &[]).unwrap();
    assert_eq!(loaded.source, BuildTraceSource::PersistedJson(repo_trace));
    assert_eq!(loaded.report.engine, "direct");
    assert_eq!(loaded.report.spans.len(), report.spans.len());
}

#[test]
fn load_latest_build_trace_picks_fresher_source_between_json_and_xcactivitylog() {
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path().join("cache");
    let dd_root = td.path().join("DerivedData");
    let logs_dir = dd_root.join("App-xyz/Logs/Build");
    fs::create_dir_all(&logs_dir).unwrap();

    // Persist an older Direct trace (recorded_at_unix = 1_700_000_000)
    let mut old_direct = build_trace_report_from_direct_result(
        &sample_direct_result(),
        None,
        1850.0,
        0.0,
        0.0,
        None,
    );
    old_direct.recorded_at_unix = 1_700_000_000;
    persist_build_trace_report(&cache_base, Some("app-1"), &old_direct).unwrap();

    // Write a newer `.xcactivitylog` (CFAbsoluteTime ~ 2026 => Unix ~ 1_795_000_000)
    let xc_path = logs_dir.join("Build-2026.xcactivitylog");
    let cf_newer = 1_795_000_000.0 - 978_307_200.0;
    fs::write(
        &xc_path,
        make_minimal_xcactivitylog("Build NewApp", cf_newer, cf_newer + 1.5),
    )
    .unwrap();

    let loaded = load_latest_build_trace(
        &cache_base,
        Some("app-1"),
        None,
        std::slice::from_ref(&dd_root),
    )
    .unwrap();
    assert_eq!(loaded.source, BuildTraceSource::Xcactivitylog(xc_path));
    assert_eq!(loaded.report.engine, "xcactivitylog");
    assert_eq!(loaded.report.scheme.as_deref(), Some("NewApp"));

    // Now persist an even newer Direct trace (recorded_at_unix = 1_900_000_000)
    let mut newer_direct = old_direct;
    newer_direct.recorded_at_unix = 1_900_000_000;
    let expected_json =
        persist_build_trace_report(&cache_base, Some("app-1"), &newer_direct).unwrap();

    let loaded2 = load_latest_build_trace(
        &cache_base,
        Some("app-1"),
        None,
        std::slice::from_ref(&dd_root),
    )
    .unwrap();
    assert_eq!(
        loaded2.source,
        BuildTraceSource::PersistedJson(expected_json)
    );
    assert_eq!(loaded2.report.engine, "direct");
}

#[test]
fn load_latest_build_trace_errors_when_no_trace_exists() {
    let td = tempfile::tempdir().unwrap();
    let err = load_latest_build_trace(td.path(), Some("empty-repo"), None, &[]).unwrap_err();
    assert!(err.to_string().contains("no build trace found"));

    // Another project's trace (in `latest.json`) is never reported for this one.
    let other =
        build_trace_report_from_direct_result(&sample_direct_result(), None, 10.0, 0.0, 0.0, None);
    persist_build_trace_report(td.path(), Some("other-repo"), &other).unwrap();
    let repo = td.path().join("this-repo");
    let err = load_latest_build_trace(td.path(), Some("this-repo"), Some(&repo), &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("no build trace for"), "{err}");
    assert!(err.contains("this-repo"), "{err}");
}

#[test]
fn xcodebuild_trace_capture_prefers_xcactivitylog_and_falls_back_to_measured_phases() {
    let td = tempfile::tempdir().unwrap();
    let dd_dir = td.path().join("dd");
    fs::create_dir_all(&dd_dir).unwrap();

    // Without `.xcactivitylog`, uses measured phase timings + extracts slow typechecks from log_txt
    let log_txt = "Sources/App/Home.swift:31:5: warning: instance method 'body' took 210ms to type-check (limit: 100ms)\n";
    let fallback_rep = build_trace_report_from_xcodebuild(&XcodebuildTraceCapture {
        repo_dir: td.path(),
        scheme: "HomeApp",
        dd_dir: &dd_dir,
        log_txt,
        total_wall_ms: 2500.0,
        xcode_resolve_ms: 30.0,
        cas_server_ready_ms: 20.0,
        cache_prepare_ms: 50.0,
        xcodebuild_ms: 2300.0,
        post_build_collect_ms: 100.0,
        export_ms: None,
        upload_ms: None,
        slot_rewriter: None,
    });
    assert_eq!(fallback_rep.engine, "xcodebuild");
    assert_eq!(fallback_rep.scheme.as_deref(), Some("HomeApp"));
    assert_eq!(fallback_rep.slow_typechecks.len(), 1);
    assert!(fallback_rep.spans.len() >= 5);

    // Once DerivedData contains a real `.xcactivitylog`, parses it directly (and rewrites warm-slot paths)
    let logs_dir = dd_dir.join("Logs/Build");
    fs::create_dir_all(&logs_dir).unwrap();
    let slot_src = td.path().join("warm-slots/repo/slot-0/src");
    let caller_repo = td.path().join("caller-wt");
    fs::create_dir_all(&slot_src).unwrap();
    fs::create_dir_all(&caller_repo).unwrap();
    let cf = 750_000_000.0;
    let title_with_slot = format!("Compile {}/Sources/Home.swift", slot_src.display());
    fs::write(
        logs_dir.join("Run.xcactivitylog"),
        make_minimal_xcactivitylog(&title_with_slot, cf, cf + 1.1),
    )
    .unwrap();
    let rw = super::super::warm_slots::SlotPathRewriter::new(&slot_src, &caller_repo);
    let parsed_rep = build_trace_report_from_xcodebuild(&XcodebuildTraceCapture {
        repo_dir: &caller_repo,
        scheme: "HomeApp",
        dd_dir: &dd_dir,
        log_txt,
        total_wall_ms: 1100.0,
        xcode_resolve_ms: 10.0,
        cas_server_ready_ms: 10.0,
        cache_prepare_ms: 10.0,
        xcodebuild_ms: 1050.0,
        post_build_collect_ms: 20.0,
        export_ms: None,
        upload_ms: None,
        slot_rewriter: Some(&rw),
    });
    assert_eq!(parsed_rep.engine, "xcactivitylog");
    assert_eq!(parsed_rep.slow_typechecks.len(), 1);
    assert!(
        parsed_rep
            .spans
            .iter()
            .all(|s| !s.name.contains("warm-slots/repo/slot-0/src")),
        "trace spans must rewrite warm-slot paths back to caller repo: {:?}",
        parsed_rep.spans
    );

    // Untrusted PR traces stay isolated under `<cache_base>/untrusted/traces`
    let cache_base = td.path().join("cache");
    let untrusted_path =
        persist_build_trace_report_scoped(&cache_base, true, Some("pr-1"), &parsed_rep).unwrap();
    assert!(untrusted_path.starts_with(cache_base.join("untrusted/traces")));
    assert!(!cache_base.join("traces/latest.json").exists());
}

#[test]
fn direct_trace_report_preserves_multilane_per_target_spans() {
    let mut res = sample_direct_result();
    res.trace_spans = vec![
        BuildTraceSpan {
            id: "direct-001".into(),
            name: "Plan build graph".into(),
            category: "other".into(),
            target: "FoodTruck".into(),
            file: None,
            start_ms: 0.0,
            duration_ms: 100.0,
            cached: false,
            lane: 1,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
        BuildTraceSpan {
            id: "direct-002".into(),
            name: "Emit module CoreKit".into(),
            category: "compile-swift".into(),
            target: "CoreKit".into(),
            file: None,
            start_ms: 100.0,
            duration_ms: 600.0,
            cached: false,
            lane: 1,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
        BuildTraceSpan {
            id: "direct-003".into(),
            name: "Emit module NetKit".into(),
            category: "compile-swift".into(),
            target: "NetKit".into(),
            file: None,
            start_ms: 120.0,
            duration_ms: 500.0,
            cached: false,
            lane: 1,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
        BuildTraceSpan {
            id: "direct-004".into(),
            name: "Link FoodTruck".into(),
            category: "link".into(),
            target: "FoodTruck".into(),
            file: None,
            start_ms: 700.0,
            duration_ms: 200.0,
            cached: false,
            lane: 1,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
    ];
    let report = build_trace_report_from_direct_result(&res, None, 1000.0, 50.0, 25.0, None);
    assert!(report.spans.iter().any(|s| s.target == "CoreKit"));
    assert!(report.spans.iter().any(|s| s.target == "NetKit"));
    assert!(
        report.spans.iter().any(|s| s.lane >= 2),
        "overlapping concurrent target spans must be packed onto distinct concurrency lanes"
    );
    let core = report
        .spans
        .iter()
        .find(|s| s.target == "CoreKit")
        .expect("CoreKit span");
    assert_eq!(
        core.start_ms, 150.0,
        "remote CAS pull offset must shift spans"
    );
    assert!(report.target_breakdown.len() >= 3);
}

#[test]
fn direct_trace_records_resolved_scheme_distinct_from_target_name() {
    let mut res = sample_direct_result();
    res.target_name = "TwoFold".into();
    let report = build_trace_report_from_direct_result_with_scheme(
        &res,
        Some(Path::new("/work/HalvesRepo")),
        Some("Halves"),
        1250.0,
        0.0,
        0.0,
        None,
    );
    assert_eq!(report.engine, "direct");
    assert_eq!(
        report.scheme.as_deref(),
        Some("Halves"),
        "direct trace must record the resolved Xcode scheme name rather than target_name"
    );
    assert!(
        report.spans.iter().any(|s| s.target == "TwoFold"),
        "per-target spans must still preserve target_name"
    );
}
