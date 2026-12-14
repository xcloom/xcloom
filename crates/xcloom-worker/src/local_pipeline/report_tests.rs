use super::*;
use xcloom_direct::{LinuxProjectKind, MacosDirectPhaseTimingsMs};
use xcloom_test_support::PlistWriteNoSyncExt;

fn base_direct_result() -> MacosDirectBuildResult {
    MacosDirectBuildResult {
        engine: "direct".to_string(),
        project_kind: LinuxProjectKind::XcodeProj,
        target_name: "DemoApp".to_string(),
        bundle_id: "org.xcloom.demo".to_string(),
        short_version: "1.0".to_string(),
        build_number: "1".to_string(),
        minimum_os_version: "17.0".to_string(),
        platform: "ios-simulator".to_string(),
        app_path: PathBuf::from("/tmp/DemoApp.app"),
        products_dir: PathBuf::from("/tmp/Products"),
        dsym_paths: Vec::new(),
        app_swiftmodule_dir: None,
        ipa_path: None,
        ipa_bytes: None,
        embedded_profile_bundle_ids: Vec::new(),
        total_seconds: 1.2,
        phase_timings_ms: MacosDirectPhaseTimingsMs::default(),
        cas_hits: 5,
        cas_misses: 1,
        cas_quarantined: 0,
        cas_entries_reused: 0,
        cas_hits_with_cost: 0,
        cas_saved_recompute_ms: 0,
        diagnostics: Vec::new(),
        warnings: Vec::new(),
        compiled_swift_targets: 1,
        cached_swift_targets: 2,
        compiled_spm_targets: 0,
        cached_spm_targets: 1,
        compiled_actool_catalogs: 0,
        cached_actool_catalogs: 1,
        compiled_clang_units: 0,
        compiled_resources: 0,
        compiled_delegated_targets: 0,
        linked_targets: 0,
        signed_bundles: 0,
        cas_miss_examples: Vec::new(),
        abi_pruned_targets: 0,
        perfile_o_hits: 4,
        perfile_o_misses: 1,
        explicit_module_hits: 6,
        explicit_module_misses: 0,
        explicit_scan_cache_hits: 3,
        explicit_module_fallback: false,
        delegated_targets: vec!["LegacyRuleTarget".to_string()],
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

#[test]
fn direct_build_and_archive_reports_surface_scan_cache_hits_and_delegated_targets() {
    let mut res = base_direct_result();
    let fallback = xcloom_direct::perf_audit::DirectFallback {
        target: "LegacyRuleTarget".into(),
        category: xcloom_direct::perf_audit::DirectFallbackCategory::DelegatedTarget,
        reason: "built with xcodebuild: [build-rule] Gen.y".into(),
    };
    res.perf_audit.direct_fallbacks = vec![fallback];
    let want_fallbacks = json!([{
        "target": "LegacyRuleTarget",
        "category": "delegated_target",
        "reason": "built with xcodebuild: [build-rule] Gen.y",
    }]);
    let pull = DirectCasSyncStats::default();
    let push = DirectCasSyncStats::default();

    let build_doc = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Auto,
        mode: "build",
        scheme: Some("DuetApp"),
        configuration: "Debug",
        res: &res,
        total_seconds: 1.3,
        pull_stats: &pull,
        push_stats: &push,
    });
    assert_eq!(build_doc["scheme"], json!("DuetApp"));
    assert_eq!(build_doc["configuration"], json!("Debug"));
    assert_eq!(build_doc["explicit_scan_cache_hits"], json!(3));
    assert_eq!(build_doc["delegated_targets"], json!(["LegacyRuleTarget"]));
    assert_eq!(build_doc["fallbacks"], want_fallbacks);

    let arch_doc = assemble_direct_archive_report(DirectArchiveReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "archive",
        scheme: Some("DuetApp"),
        configuration: "Release",
        build_num: "42",
        res: &res,
        archived_app_path: PathBuf::from("/tmp/Demo.xcarchive/Products/Applications/DemoApp.app"),
        final_archive_path: PathBuf::from("/tmp/Demo.xcarchive"),
        archived_dsyms: Vec::new(),
        ipa_path_out: None,
        ipa_bytes_out: None,
        export_sec: None,
        total_seconds: 1.5,
        pull_stats: &pull,
        push_stats: &push,
    });
    assert_eq!(arch_doc["scheme"], json!("DuetApp"));
    assert_eq!(arch_doc["configuration"], json!("Release"));
    assert_eq!(arch_doc["explicit_scan_cache_hits"], json!(3));
    assert_eq!(arch_doc["delegated_targets"], json!(["LegacyRuleTarget"]));
    assert_eq!(arch_doc["fallbacks"], want_fallbacks);

    let mut clean = res;
    clean.delegated_targets.clear();
    clean.perf_audit.direct_fallbacks.clear();
    let clean_doc = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Auto,
        mode: "build",
        scheme: None,
        configuration: "Debug",
        res: &clean,
        total_seconds: 1.0,
        pull_stats: &pull,
        push_stats: &push,
    });
    assert_eq!(clean_doc["scheme"], json!("DemoApp"));
    assert_eq!(clean_doc["configuration"], json!("Debug"));
    assert!(clean_doc.get("delegated_targets").is_none());
    assert_eq!(
        clean_doc["fallbacks"],
        json!([]),
        "present and empty: none fell back"
    );
    assert!(
        build_doc.get("archive_seconds").is_none(),
        "plain direct build JSON must omit archive_seconds: {build_doc}"
    );
    assert_eq!(arch_doc["archive_seconds"], json!(clean.total_seconds));
}

#[test]
fn xcodebuild_report_emits_dsym_paths_warnings_and_omits_archive_seconds_on_build() {
    let td = tempfile::tempdir().unwrap();
    let dsym_b = td.path().join("Widget.appex.dSYM");
    let dsym_a = td.path().join("Demo.app.dSYM");
    std::fs::create_dir_all(&dsym_b).unwrap();
    std::fs::create_dir_all(&dsym_a).unwrap();
    std::fs::create_dir_all(td.path().join("Demo.app")).unwrap();
    let collected = collect_dsym_bundles(td.path());
    assert_eq!(collected, vec![dsym_a.clone(), dsym_b.clone()]);

    let build_doc = assemble_xcodebuild_report(XcodebuildReportInput {
        build_num: "1",
        mode: "build",
        scheme: "Demo",
        configuration: "Debug",
        platform_str: "ios-simulator",
        built_app_path: Some("/tmp/Demo.app".into()),
        dsym_paths: collected.clone(),
        archive_path: PathBuf::from("/tmp/Demo.xcarchive"),
        kept_ipa_path: None,
        archive_sec: 4.2,
        export_sec: None,
        upload_sec: None,
        total_sec: 4.5,
        hits: 0,
        misses: 0,
        rate: None,
        ipa_bytes: None,
        asc_write_calls: Vec::new(),
        diagnostics: Vec::new(),
        post_upload: None,
        xcodebuild_log: Value::Null,
        cache_setup: Value::Null,
        cache_report: Value::Null,
        product_reuse: Value::Null,
        phase_timings_ms: json!({}),
        framework_env_warnings: &[],
        auto_bumped_short_version: None,
        warm_slot: None,
    });
    assert!(
        build_doc.get("archive_seconds").is_none(),
        "plain xcodebuild build JSON must omit archive_seconds: {build_doc}"
    );
    assert!(build_doc.get("warm_slot").is_none());
    assert_eq!(build_doc["configuration"], json!("Debug"));
    assert_eq!(build_doc["dsym_paths"], json!(collected));
    assert_eq!(build_doc["warnings"], json!([]));

    let arch_doc = assemble_xcodebuild_report(XcodebuildReportInput {
        build_num: "2",
        mode: "archive",
        scheme: "Demo",
        configuration: "Release",
        platform_str: "ios",
        built_app_path: Some("/tmp/Demo.app".into()),
        dsym_paths: vec![dsym_a],
        archive_path: PathBuf::from("/tmp/Demo.xcarchive"),
        kept_ipa_path: None,
        archive_sec: 9.5,
        export_sec: None,
        upload_sec: None,
        total_sec: 10.1,
        hits: 0,
        misses: 0,
        rate: None,
        ipa_bytes: None,
        asc_write_calls: Vec::new(),
        diagnostics: Vec::new(),
        post_upload: None,
        xcodebuild_log: Value::Null,
        cache_setup: Value::Null,
        cache_report: Value::Null,
        product_reuse: Value::Null,
        phase_timings_ms: json!({}),
        framework_env_warnings: &["warn-one".to_string()],
        auto_bumped_short_version: None,
        warm_slot: None,
    });
    assert_eq!(arch_doc["configuration"], json!("Release"));
    assert_eq!(arch_doc["archive_seconds"], json!(9.5));
    assert_eq!(arch_doc["warnings"], json!(["warn-one"]));
    assert_eq!(arch_doc["cas_hits"], json!(0));
    assert_eq!(arch_doc["cas_misses"], json!(0));
}

#[test]
fn xcodebuild_report_reads_app_build_number_and_emits_cas_hits_and_work_dir_preserves_cache_why() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Demo.app");
    std::fs::create_dir_all(&app_dir).unwrap();
    let mut dict = plist::Dictionary::new();
    dict.insert("CFBundleVersion".into(), plist::Value::String("42".into()));
    let mut bin_plist = Vec::new();
    plist::to_writer_binary(&mut bin_plist, &plist::Value::Dictionary(dict)).unwrap();
    std::fs::write(app_dir.join("Info.plist"), &bin_plist).unwrap();

    let doc = assemble_xcodebuild_report(XcodebuildReportInput {
        build_num: "",
        mode: "build",
        scheme: "Demo",
        configuration: "Debug",
        platform_str: "ios-simulator",
        built_app_path: Some(app_dir.to_string_lossy().into_owned()),
        dsym_paths: Vec::new(),
        archive_path: td.path().join("Demo.xcarchive"),
        kept_ipa_path: None,
        archive_sec: 1.0,
        export_sec: None,
        upload_sec: None,
        total_sec: 1.2,
        hits: 17,
        misses: 3,
        rate: Some(17.0 / 20.0),
        ipa_bytes: None,
        asc_write_calls: Vec::new(),
        diagnostics: Vec::new(),
        post_upload: None,
        xcodebuild_log: Value::Null,
        cache_setup: Value::Null,
        cache_report: Value::Null,
        product_reuse: Value::Null,
        phase_timings_ms: json!({}),
        framework_env_warnings: &[],
        auto_bumped_short_version: None,
        warm_slot: Some(&crate::local_pipeline::warm_slots::WarmSlotReport::active(
            0,
            true,
            &crate::local_pipeline::warm_slots::WarmSlotSyncStats {
                synced_files: 0,
                unchanged_files: 12,
                removed_files: 0,
                sync_ms: 1.5,
            },
        )),
    });
    assert_eq!(doc["warm_slot"]["slot_index"], json!(0));
    assert_eq!(doc["warm_slot"]["synced_files"], json!(0));
    assert_eq!(doc["warm_slot"]["unchanged_files"], json!(12));
    assert_eq!(doc["warm_slot"]["affinity_hit"], json!(true));
    assert!(doc["warm_slot"].get("skipped_reason").is_none());
    assert_eq!(doc["build_number"], json!("42"));
    assert_eq!(doc["cas_hits"], json!(17));
    assert_eq!(doc["cas_misses"], json!(3));
    assert_eq!(doc["cache_hits"], json!(17));

    // Verify `prepare_local_work_dir` preserves `cache-why.json`, prior ledger, and
    // `xcodebuild.log` while removing transient build artifacts.
    let work = td.path().join("local-work");
    std::fs::create_dir_all(work.join("Old.xcarchive")).unwrap();
    std::fs::write(work.join("cache-why.json"), b"{\"status\":\"ok\"}").unwrap();
    std::fs::write(work.join("cache-why-prior-ledger.json"), b"{}").unwrap();
    std::fs::write(work.join("xcodebuild.log"), b"log-body").unwrap();
    std::fs::write(work.join("stale.ipa"), b"zip").unwrap();
    crate::local_pipeline::prepare_local_work_dir(&work).unwrap();
    assert!(work.join("cache-why.json").is_file());
    assert!(work.join("cache-why-prior-ledger.json").is_file());
    assert!(work.join("xcodebuild.log").is_file());
    assert!(!work.join("Old.xcarchive").exists());
    assert!(!work.join("stale.ipa").exists());
}

#[test]
fn direct_reports_surface_compiler_warnings_and_accurate_cache_counts() {
    let mut res = base_direct_result();
    res.cas_hits = 9;
    res.cas_misses = 0;
    res.cas_entries_reused = 6;
    res.cas_hits_with_cost = 4;
    res.cas_saved_recompute_ms = 1_250;
    res.diagnostics = vec![
        CompilerDiagnostic {
            severity: "warning".into(),
            file: Some("Sources/App.swift".into()),
            line: Some(14),
            column: Some(9),
            message: "variable 'x' was never used".into(),
            snippet: None,
        },
        CompilerDiagnostic {
            severity: "warning".into(),
            file: None,
            line: None,
            column: None,
            message: "filter note already printed".into(),
            snippet: None,
        },
        CompilerDiagnostic {
            severity: "warning".into(),
            file: Some("  ".into()),
            line: None,
            column: None,
            message: "blank file note".into(),
            snippet: None,
        },
        CompilerDiagnostic {
            severity: "error".into(),
            file: Some("Sources/Other.swift".into()),
            line: Some(1),
            column: None,
            message: "not a warning".into(),
            snippet: None,
        },
    ];
    let pull = DirectCasSyncStats::default();
    let push = DirectCasSyncStats::default();
    let build_doc = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "build",
        scheme: Some("Demo"),
        configuration: "Debug",
        res: &res,
        total_seconds: 0.4,
        pull_stats: &pull,
        push_stats: &push,
    });
    assert_eq!(build_doc["diagnostics"].as_array().unwrap().len(), 4);
    assert_eq!(build_doc["diagnostics"][0]["severity"], json!("warning"));

    let arch_doc = assemble_direct_archive_report(DirectArchiveReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "archive",
        scheme: Some("Demo"),
        configuration: "Release",
        build_num: "7",
        res: &res,
        archived_app_path: PathBuf::from("/tmp/Demo.xcarchive/Products/Applications/Demo.app"),
        final_archive_path: PathBuf::from("/tmp/Demo.xcarchive"),
        archived_dsyms: Vec::new(),
        ipa_path_out: None,
        ipa_bytes_out: None,
        export_sec: None,
        total_seconds: 1.0,
        pull_stats: &pull,
        push_stats: &push,
    });
    assert_eq!(arch_doc["diagnostics"].as_array().unwrap().len(), 4);
    // Both reports carry the reuse count and the sealed-cost hit count next to the saving
    // they bound (here 4 of 6 reused entries were measured, so the saving is a lower bound).
    for doc in [&build_doc, &arch_doc] {
        assert_eq!(doc["receipt_hit"], json!(false));
        assert_eq!(doc["cas_hits"], json!(9));
        assert_eq!(doc["cas_entries_reused"], json!(6));
        assert_eq!(doc["cas_hits_with_cost"], json!(4));
        assert_eq!(doc["cas_saved_recompute_ms"], json!(1_250));
    }

    let human_warns = format_compiler_warnings_human(&res.diagnostics, 20);
    assert!(
        human_warns.contains("[WARN] Sources/App.swift:14:9: variable 'x' was never used"),
        "{human_warns}"
    );
    assert!(!human_warns.contains("not a warning"), "{human_warns}");
    assert!(
        !human_warns.contains("filter note already printed"),
        "fileless runner/filter notes must not be double-printed: {human_warns}"
    );
    assert!(!human_warns.contains("blank file note"), "{human_warns}");

    // The JSON `warnings` list carries the same compiler warnings as `diagnostics`.
    let mut doc = build_doc.clone();
    assert_eq!(doc["warnings"], json!([]));
    sync_build_warnings(&mut doc);
    let warnings: Vec<String> = doc["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w.as_str().map(str::to_string))
        .collect();
    assert_eq!(warnings, compiler_warning_lines(&res.diagnostics));
    assert!(warnings.contains(&"Sources/App.swift:14:9: variable 'x' was never used".to_string()));
    assert!(!warnings
        .iter()
        .any(|w| w.contains("filter note already printed")));
    sync_build_warnings(&mut doc);
    assert_eq!(
        doc["warnings"].as_array().unwrap().len(),
        warnings.len(),
        "no duplicates"
    );

    let (_, cache_rep) =
        build_direct_cache_setup_and_report(&res, Path::new("/tmp/direct-cas"), &pull, &push);
    assert_eq!(cache_rep["hits"], json!(9));
    assert_eq!(cache_rep["misses"], json!(0));
    assert_eq!(cache_rep["tasks_total"], json!(9));
    assert_eq!(cache_rep["tasks_cached"], json!(9));
    assert_eq!(cache_rep["tasks_executed"], json!(0));
}

#[test]
fn bundle_id_comes_from_the_built_app_when_the_engine_left_it_out() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Demo.app");
    std::fs::create_dir_all(&app).unwrap();
    let mut info = plist::Dictionary::new();
    info.insert("CFBundleIdentifier".into(), "org.example.demo".into());
    info.insert("CFBundleVersion".into(), "7".into());
    plist::Value::Dictionary(info)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    let app_path = app.to_string_lossy().into_owned();

    let mut xcodebuild = json!({"engine": "xcodebuild", "app_path": app_path});
    fill_bundle_id_from_app(&mut xcodebuild);
    assert_eq!(xcodebuild["bundle_id"], json!("org.example.demo"));
    assert_eq!(
        read_app_bundle_version(Some(&app_path)).as_deref(),
        Some("7")
    );

    let mut null_id = json!({"bundle_id": null, "app_path": app_path});
    fill_bundle_id_from_app(&mut null_id);
    assert_eq!(null_id["bundle_id"], json!("org.example.demo"));

    // An engine that already reported one keeps it; no app means nothing is invented.
    let mut direct = json!({"bundle_id": "org.example.other", "app_path": app_path});
    fill_bundle_id_from_app(&mut direct);
    assert_eq!(direct["bundle_id"], json!("org.example.other"));
    let mut dry = json!({"dry_run": true});
    fill_bundle_id_from_app(&mut dry);
    assert!(dry.get("bundle_id").is_none());
}

#[test]
fn direct_explain_cache_distinguishes_non_compile_misses_and_never_leaves_examples_empty() {
    let pull = DirectCasSyncStats::default();
    let push = DirectCasSyncStats::default();

    // Case 1: Reverted-file rebuild where receipt mtime missed and Direct recorded 1 CAS miss
    // while every `compiled_*` counter is 0 and no concrete miss example was captured.
    let mut reverted = base_direct_result();
    reverted.cas_hits = 5;
    reverted.cas_misses = 1;
    reverted.compiled_swift_targets = 0;
    reverted.compiled_spm_targets = 0;
    reverted.compiled_actool_catalogs = 0;
    reverted.compiled_clang_units = 0;
    reverted.compiled_resources = 0;
    reverted.linked_targets = 0;
    reverted.signed_bundles = 0;
    reverted.delegated_targets.clear();
    reverted.cas_miss_examples.clear();

    let (_, rep) =
        build_direct_cache_setup_and_report(&reverted, Path::new("/tmp/direct-cas"), &pull, &push);
    assert_eq!(rep["misses"], json!(1));
    assert_eq!(rep["tasks_executed"], json!(1));
    assert_eq!(rep["tasks_compiled"], json!(0));
    let reasons = rep["reasons"].as_array().expect("reasons array");
    assert_eq!(reasons.len(), 1);
    assert_eq!(reasons[0]["reason"], json!("direct_non_compile_miss"));
    let examples = reasons[0]["examples"].as_array().expect("examples array");
    assert!(
        !examples.is_empty(),
        "examples must never be empty when misses > 0: {rep}"
    );
    let human = crate::cache_explain::format_human(&rep);
    assert!(
        human.contains("0 compiled, 1 non-compile executed, 5 cached"),
        "human output must not claim 1 compiled when compiled_* are all 0: {human}"
    );
    assert!(
        !human.contains("1 compiled"),
        "must not falsely report '1 compiled': {human}"
    );
    assert!(
        human.contains("e.g."),
        "human output must show concrete non-empty miss explanation: {human}"
    );

    // Case 2: Non-compile link + bundle sign misses populate exact concrete examples.
    let mut link_sign = reverted.clone();
    link_sign.cas_misses = 2;
    link_sign.linked_targets = 1;
    link_sign.signed_bundles = 1;
    link_sign.cas_miss_examples = vec!["link 'DemoApp'".into(), "sign 'Widget.appex'".into()];
    let (_, ls_rep) =
        build_direct_cache_setup_and_report(&link_sign, Path::new("/tmp/direct-cas"), &pull, &push);
    assert_eq!(ls_rep["tasks_compiled"], json!(0));
    assert_eq!(ls_rep["linked_targets"], json!(1));
    assert_eq!(ls_rep["signed_bundles"], json!(1));
    let ls_examples: Vec<&str> = ls_rep["reasons"][0]["examples"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(ls_examples.contains(&"link 'DemoApp'"), "{ls_examples:?}");
    assert!(
        ls_examples.contains(&"sign 'Widget.appex'"),
        "{ls_examples:?}"
    );
    assert!(
        !ls_examples.contains(&"1 target(s) linked"),
        "specific link example must not emit redundant generic count: {ls_examples:?}"
    );
    assert!(
        !ls_examples.contains(&"1 bundle(s) signed"),
        "specific sign example must not emit redundant generic count: {ls_examples:?}"
    );
    let ls_human = crate::cache_explain::format_human(&ls_rep);
    assert!(
        ls_human.contains("0 compiled, 2 non-compile executed, 5 cached"),
        "{ls_human}"
    );

    // Case 3: Mixed compile + link miss splits compiled vs non-compile accurately.
    let mut mixed = reverted.clone();
    mixed.cas_misses = 2;
    mixed.compiled_swift_targets = 1;
    mixed.linked_targets = 1;
    mixed.cas_miss_examples = vec!["Swift target 'DemoApp'".into(), "link 'DemoApp'".into()];
    let (_, mix_rep) =
        build_direct_cache_setup_and_report(&mixed, Path::new("/tmp/direct-cas"), &pull, &push);
    assert_eq!(mix_rep["tasks_compiled"], json!(1));
    assert_eq!(mix_rep["tasks_executed"], json!(2));
    assert_eq!(mix_rep["reasons"][0]["reason"], json!("direct_cas_miss"));
    let mix_human = crate::cache_explain::format_human(&mix_rep);
    assert!(
        mix_human.contains("1 compiled, 1 non-compile executed, 5 cached"),
        "{mix_human}"
    );

    // Case 4: Delegated target miss counts in `tasks_compiled` (never `direct_non_compile_miss`),
    // while delegated CAS hit (`compiled_delegated_targets == 0`) is never labeled "built via xcodebuild".
    let mut del_miss = reverted.clone();
    del_miss.cas_misses = 1;
    del_miss.compiled_delegated_targets = 1;
    del_miss.delegated_targets = vec!["LegacyRuleTarget".into()];
    del_miss.cas_miss_examples = vec!["delegated target 'LegacyRuleTarget'".into()];
    let (_, del_rep) =
        build_direct_cache_setup_and_report(&del_miss, Path::new("/tmp/direct-cas"), &pull, &push);
    assert_eq!(del_rep["tasks_compiled"], json!(1));
    assert_eq!(del_rep["compiled_delegated_targets"], json!(1));
    assert_eq!(del_rep["reasons"][0]["reason"], json!("direct_cas_miss"));
    let del_human = crate::cache_explain::format_human(&del_rep);
    assert!(del_human.contains("1 compiled, 5 cached"), "{del_human}");

    let mut del_hit = reverted;
    del_hit.cas_misses = 1;
    del_hit.compiled_delegated_targets = 0;
    del_hit.delegated_targets = vec!["LegacyRuleTarget".into()];
    del_hit.linked_targets = 1;
    del_hit.cas_miss_examples = vec!["link 'DemoApp'".into()];
    let (_, dh_rep) =
        build_direct_cache_setup_and_report(&del_hit, Path::new("/tmp/direct-cas"), &pull, &push);
    let dh_examples = dh_rep["reasons"][0]["examples"].to_string();
    assert!(
        !dh_examples.contains("built via xcodebuild"),
        "cached delegated target must not be mislabeled as rebuilt: {dh_examples}"
    );
    assert!(
        !dh_rep.to_string().contains("mtime receipt re-check"),
        "report must not contain speculative mtime receipt wording: {dh_rep}"
    );

    // Case 5: Legacy direct report without `tasks_compiled` sums `compiled_clang_units`
    // and `compiled_delegated_targets` accurately.
    let legacy = json!({
        "engine": "direct",
        "hits": 4,
        "misses": 3,
        "tasks_total": 7,
        "tasks_cached": 4,
        "tasks_executed": 3,
        "compiled_clang_units": 1,
        "compiled_delegated_targets": 1,
        "reasons": []
    });
    let legacy_human = crate::cache_explain::format_human(&legacy);
    assert!(
        legacy_human.contains("2 compiled, 1 non-compile executed, 4 cached"),
        "{legacy_human}"
    );
}

#[test]
fn local_build_ids_mark_the_utc_build_number() {
    assert_eq!(
        local_build_id("local_", "202611250041"),
        "local_202611250041Z"
    );
    assert_eq!(
        local_build_id("local_direct_", "202611250041"),
        "local_direct_202611250041Z"
    );
    assert_eq!(local_build_id("local_direct_", ""), "local_direct");
}

fn span(target: &str, cached: bool, duration_ms: f64) -> xcloom_core::trace::BuildTraceSpan {
    xcloom_core::trace::BuildTraceSpan {
        id: String::new(),
        name: format!("{} {target}", if cached { "Cached" } else { "Compile" }),
        category: "compile-swift".into(),
        target: target.into(),
        file: None,
        start_ms: 0.0,
        duration_ms,
        cached,
        lane: 0,
        max_rss_bytes: None,
        cpu_time_ms: None,
    }
}

#[test]
fn direct_cache_explain_uses_only_measured_counters_and_spans() {
    let mut res = base_direct_result();
    res.cas_hits = 12;
    res.cas_misses = 3;
    res.cas_miss_examples = vec!["swift target 'CoreKit'".into(), "link 'DemoApp'".into()];
    res.trace_spans = vec![
        span("CoreKit", false, 1800.4),
        span("CoreKit", false, 200.0),
        span("Models", true, 3.0),
        span("DemoApp", false, 450.0),
        span("DemoApp", true, 1.0),
        span("", false, 999.0),
    ];
    let explain = build_direct_cache_explain(&res).unwrap();
    assert_eq!(explain["hits"], json!(12));
    assert_eq!(explain["misses"], json!(3));
    // Most measured miss time first; spans without a target are not attributed.
    assert_eq!(
        explain["by_target"],
        json!([
            { "target": "CoreKit", "hits": 0, "misses": 2, "miss_ms": 2000 },
            { "target": "DemoApp", "hits": 1, "misses": 1, "miss_ms": 450 },
            { "target": "Models", "hits": 1, "misses": 0, "miss_ms": 0 },
        ])
    );
    // The engine records what missed but not why: one `unknown` cause, never an invented reason.
    assert_eq!(
        explain["top_causes"],
        json!([{ "reason": "unknown", "tasks": 3, "detail": "swift target 'CoreKit'; link 'DemoApp'" }])
    );
    assert!(explain.get("always_run_scripts").is_none());

    res.cas_misses = 0;
    res.cas_miss_examples.clear();
    assert_eq!(
        build_direct_cache_explain(&res).unwrap()["top_causes"],
        json!([])
    );
    res.cas_hits = 0;
    assert!(
        build_direct_cache_explain(&res).is_none(),
        "no cache lookups measured, nothing to report"
    );
}

#[test]
fn outbox_copy_next_to_a_network_push_keeps_the_network_mode_and_counts() {
    let res = base_direct_result();
    let pull = DirectCasSyncStats::default();
    let push = DirectCasSyncStats {
        remote_cas_pushed: 7,
        ..Default::default()
    };
    let mut out = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "build",
        scheme: None,
        configuration: "Debug",
        res: &res,
        total_seconds: 1.0,
        pull_stats: &pull,
        push_stats: &push,
    });
    crate::local_pipeline::direct::attach_host_stage_and_outbox_fields(
        &mut out,
        None,
        Some("sync"),
        Some(41),
        Some(9),
    );
    assert_eq!(out["cas_push_mode"], json!("sync"));
    assert_eq!(out["remote_cas_pushed"], json!(7));
    assert_eq!(out["host_outbox_staged"], json!(41));
    assert_eq!(out["host_outbox_ms"], json!(9));
}

#[test]
fn host_outbox_staging_is_reported_as_staged_and_never_as_pushed() {
    let res = base_direct_result();
    let pull = DirectCasSyncStats::default();
    // Outbox mode leaves the push stats untouched: nothing went over the network.
    let push = DirectCasSyncStats::default();
    let mut out = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "build",
        scheme: None,
        configuration: "Debug",
        res: &res,
        total_seconds: 1.0,
        pull_stats: &pull,
        push_stats: &push,
    });
    crate::local_pipeline::direct::attach_host_stage_and_outbox_fields(
        &mut out,
        None,
        Some("host_outbox_async"),
        Some(41),
        Some(9),
    );
    assert_eq!(out["remote_cas_pushed"], json!(0));
    assert_eq!(out["host_outbox_staged"], json!(41));
    assert_eq!(out["cas_push_mode"], json!("host_outbox_async"));
    let (setup, _) =
        build_direct_cache_setup_and_report(&res, Path::new("/tmp/direct-cas"), &pull, &push);
    assert!(
        !setup["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d.as_str().unwrap_or("").contains("pushed")),
        "{setup}"
    );
}

#[test]
fn direct_report_surfaces_always_run_scripts_receipt_skip_and_additive_timings() {
    let mut res = base_direct_result();
    res.phase_timings_ms = MacosDirectPhaseTimingsMs {
        plan_ms: 120,
        spm_ms: 80,
        scripts_ms: 450,
        compile_ms: 300,
        assets_ms: 20,
        link_ms: 150,
        bundle_sign_ms: 40,
        dsym_ms: 0,
        finalize_ms: 15,
        receipt_ms: 10,
    };
    res.always_run_scripts = vec![
        xcloom_direct::DirectAlwaysRunScriptPhase {
            target: "Swiftfin iOS".to_string(),
            name: "Generate Strings".to_string(),
            stage: xcloom_direct::PbxScriptStage::PreCompile,
            duration_ms: 350,
            memo_hit: false,
        },
        xcloom_direct::DirectAlwaysRunScriptPhase {
            target: "Swiftfin iOS".to_string(),
            name: "Write Git Branch".to_string(),
            stage: xcloom_direct::PbxScriptStage::PostLink,
            duration_ms: 100,
            memo_hit: true,
        },
    ];
    res.receipt_skip_reason = Some(xcloom_direct::ReceiptSkipReason::InputMtimeAfterBuildStart);
    res.receipt_skip_path = Some("Sources/Marker.swift".to_string());

    let pull = DirectCasSyncStats::default();
    let push = DirectCasSyncStats::default();
    let mut doc = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "build",
        scheme: Some("Swiftfin"),
        configuration: "Debug",
        res: &res,
        total_seconds: 1.2,
        pull_stats: &pull,
        push_stats: &push,
    });
    attach_direct_pipeline_timings(
        &mut doc,
        &res,
        1.2,
        &DirectPipelineWallInput {
            pre_direct_wall_ms: 10,
            ..Default::default()
        },
    );

    assert_eq!(doc["always_run_scripts"]["count"], json!(2));
    assert_eq!(doc["always_run_scripts"]["total_ms"], json!(450));
    assert_eq!(
        doc["always_run_scripts"]["names"],
        json!(["Generate Strings", "Write Git Branch"])
    );
    assert_eq!(
        doc["always_run_scripts"]["phases"][0]["stage"],
        json!("pre_compile")
    );
    assert_eq!(
        doc["always_run_scripts"]["phases"][1]["stage"],
        json!("post_link")
    );
    assert_eq!(
        doc["receipt_skip_reason"],
        json!("input_mtime_after_build_start")
    );
    assert_eq!(doc["receipt_skip_path"], json!("Sources/Marker.swift"));
    assert_eq!(doc["phase_timings_ms"]["scripts_ms"], json!(450));
    assert_eq!(doc["phase_timings_ms"]["finalize_ms"], json!(15));
    assert_eq!(doc["phase_timings_ms"]["receipt_ms"], json!(10));
    assert_eq!(doc["phase_timings_ms"]["pipeline_ms"], json!(10));
    // Sum of additive phases: 120 + 80 + 450 + 300 + 20 + 150 + 40 + 0 + 15 + 10 + 10 = 1195 <= 1200.
    assert_eq!(doc["phase_timings_ms"]["unattributed_ms"], json!(5));

    // When no always-run scripts ran and no receipt skip occurred, keys are omitted for backward compatibility.
    let mut clean = base_direct_result();
    clean.receipt_hit = true;
    clean.cas_hits = 0;
    clean.cas_misses = 0;
    let clean_doc = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "build",
        scheme: Some("DemoApp"),
        configuration: "Debug",
        res: &clean,
        total_seconds: 1.0,
        pull_stats: &pull,
        push_stats: &push,
    });
    assert_eq!(clean_doc["receipt_hit"], json!(true));
    assert_eq!(clean_doc.get("cache_hit_rate"), Some(&Value::Null));
    let (_, report) = build_direct_cache_setup_and_report(&clean, Path::new("."), &pull, &push);
    assert_eq!(report["receipt_hit"], json!(true));
    assert_eq!(report.get("hit_rate"), Some(&Value::Null));
    assert!(build_direct_cache_explain(&clean).is_none());
    assert!(clean_doc.get("always_run_scripts").is_none());
    assert!(clean_doc.get("receipt_skip_reason").is_none());
    assert!(clean_doc.get("receipt_skip_path").is_none());
}

#[test]
fn compute_direct_pipeline_handles_overlapped_push_export_outbox_and_pre_t_start_prewarm() {
    // 1. Prewarmed hydration/pull ran BEFORE `t_start` (`execute.rs`), so
    //    `stage_hydrate_in_branch_ms == 0` and `pull_in_branch_ms == 0` even though `pull_stats`
    //    and `stage_summary` carry non-zero totals. Meanwhile a background remote CAS push
    //    (`remote_cas_push_ms = 500`) overlapped `host_outbox_ms = 100` and `export_ms = 400`,
    //    blocking the caller for only `push_wait_ms = 50` out of `post_direct_wall_ms = 600`
    //    (leaving `50 ms` of `.xcarchive` staging overhead in `pipeline_ms`).
    let wall = DirectPipelineWallInput {
        pre_direct_wall_ms: 25,
        post_direct_wall_ms: 600,
        stage_hydrate_in_branch_ms: 0,
        pull_in_branch_ms: 0,
        push_wait_ms: 50,
        host_outbox_ms: 100,
        export_ms: 400,
    };
    let (pipeline_ms, extra_ms) = compute_direct_pipeline_and_extra_ms(&wall);
    assert_eq!(
        extra_ms, 550,
        "only non-overlapped wait + outbox + export count as extra"
    );
    assert_eq!(
        pipeline_ms, 75,
        "25 ms pre-direct + 50 ms post-direct staging must be preserved without pre-t_start over-subtraction"
    );

    // Plug into `attach_direct_pipeline_timings`: `direct = 1000 ms`, `total = 1640 ms`
    // -> `1000 + 75 + 550 = 1625 ms`, leaving exact `15 ms` unattributed, and recording
    // `remote_cas_push_wait_ms = 50` (not the full overlapped `500 ms`) for additive phase views.
    let mut res = base_direct_result();
    res.phase_timings_ms = MacosDirectPhaseTimingsMs {
        plan_ms: 100,
        spm_ms: 200,
        scripts_ms: 100,
        compile_ms: 400,
        assets_ms: 50,
        link_ms: 100,
        bundle_sign_ms: 40,
        dsym_ms: 0,
        finalize_ms: 5,
        receipt_ms: 5,
    };
    let pull = DirectCasSyncStats {
        remote_cas_pulled: 12,
        remote_cas_pull_ms: 900, // happened before `t_start`!
        ..Default::default()
    };
    let push = DirectCasSyncStats {
        remote_cas_pushed: 5,
        remote_cas_push_ms: 500, // overlapped with outbox + export!
        ..Default::default()
    };
    let mut doc = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "archive",
        scheme: Some("DemoApp"),
        configuration: "Release",
        res: &res,
        total_seconds: 1.64,
        pull_stats: &pull,
        push_stats: &push,
    });
    // `assemble_direct_build_report` itself does not write preliminary `pipeline_ms`;
    // `attach_direct_pipeline_timings` is the single canonical owner.
    assert!(doc["phase_timings_ms"].get("pipeline_ms").is_none());
    attach_direct_pipeline_timings(&mut doc, &res, 1.64, &wall);
    assert_eq!(doc["phase_timings_ms"]["pipeline_ms"], json!(75));
    assert_eq!(doc["phase_timings_ms"]["unattributed_ms"], json!(15));
    assert_eq!(doc["remote_cas_push_ms"], json!(500));
    assert_eq!(doc["remote_cas_push_wait_ms"], json!(50));

    // When a background push completes entirely during archive/export (`push_wait_ms = 0`),
    // `remote_cas_push_wait_ms` is recorded as `0` so downstream phase views omit duplicate push time.
    let mut doc_zero_wait = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "archive",
        scheme: Some("DemoApp"),
        configuration: "Release",
        res: &res,
        total_seconds: 1.64,
        pull_stats: &pull,
        push_stats: &push,
    });
    attach_direct_pipeline_timings(
        &mut doc_zero_wait,
        &res,
        1.64,
        &DirectPipelineWallInput {
            push_wait_ms: 0,
            ..wall
        },
    );
    assert_eq!(doc_zero_wait["remote_cas_push_wait_ms"], json!(0));

    // Deferred/overlapped remote worker pushes (`remote_cas_push_ms = null`) omit `remote_cas_push_wait_ms`.
    let mut doc_deferred = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "build",
        scheme: Some("DemoApp"),
        configuration: "Debug",
        res: &res,
        total_seconds: 1.1,
        pull_stats: &pull,
        push_stats: &push,
    });
    doc_deferred["remote_cas_push_ms"] = Value::Null;
    attach_direct_pipeline_timings(
        &mut doc_deferred,
        &res,
        1.1,
        &DirectPipelineWallInput::default(),
    );
    assert!(doc_deferred.get("remote_cas_push_wait_ms").is_none());

    // When a remote CAS push fails (`remote_cas_push_ms = 0`) after blocking `wait_for_cas_push`,
    // keep the blocking wait inside `pipeline_ms` rather than dropping it from every bucket.
    let mut doc_failed_push = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: LocalBuildEngine::Direct,
        mode: "build",
        scheme: Some("DemoApp"),
        configuration: "Debug",
        res: &res,
        total_seconds: 1.12,
        pull_stats: &DirectCasSyncStats::default(),
        push_stats: &DirectCasSyncStats::default(),
    });
    attach_direct_pipeline_timings(
        &mut doc_failed_push,
        &res,
        1.12,
        &DirectPipelineWallInput {
            pre_direct_wall_ms: 0,
            post_direct_wall_ms: 120,
            stage_hydrate_in_branch_ms: 0,
            pull_in_branch_ms: 0,
            push_wait_ms: 120,
            host_outbox_ms: 0,
            export_ms: 0,
        },
    );
    assert!(doc_failed_push.get("remote_cas_push_wait_ms").is_none());
    assert_eq!(
        doc_failed_push["phase_timings_ms"]["pipeline_ms"],
        json!(120)
    );
    assert_eq!(
        doc_failed_push["phase_timings_ms"]["unattributed_ms"],
        json!(0)
    );

    // 2. When hydration and pull run INSIDE the branch, both are bounded by `pre_direct_wall_ms`.
    let (pipeline_in, extra_in) = compute_direct_pipeline_and_extra_ms(&DirectPipelineWallInput {
        pre_direct_wall_ms: 350,
        post_direct_wall_ms: 40,
        stage_hydrate_in_branch_ms: 120,
        pull_in_branch_ms: 200,
        push_wait_ms: 0,
        host_outbox_ms: 30,
        export_ms: 0,
    });
    assert_eq!(extra_in, 350);
    assert_eq!(pipeline_in, 40);
}
