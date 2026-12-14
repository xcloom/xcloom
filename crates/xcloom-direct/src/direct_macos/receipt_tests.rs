use super::*;
use crate::direct_macos::action_plan::{ActionCacheOutcome, ActionKeyBreakdown, ActionKind};
use crate::pbxproj_build::{
    LinuxProjectKind, PbxScriptStage, PbxShellScriptPhase, PbxSourceFile, SourceLanguage,
};
use std::collections::BTreeMap;
use xcloom_core::config::ApplePlatform;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::toolchain::SdkManifest;

fn fake_toolchain() -> MacosDirectToolchain {
    MacosDirectToolchain {
        developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
        toolchain_usr_dir: PathBuf::from("/usr"),
        platform: ApplePlatform::IosSimulator,
        sdk_path: PathBuf::from("/SDK"),
        sdk_version: "26.0".into(),
        sdk_build_version: "26A000".into(),
        xcode_product_build: "17A000".into(),
        host_os_build: "25A000".into(),
        sdk_manifest: SdkManifest {
            platform: "iphonesimulator".into(),
            canonical_name: "iphonesimulator26.0".into(),
            sdk_version: "26.0".into(),
            sdk_build_version: "26A000".into(),
            dt_xcode: None,
            dt_xcode_build: None,
            xcode_is_beta: false,
            default_deployment_target: "17.0".into(),
            min_deployment_target: None,
            max_deployment_target: None,
            build_version_platform_id: 7,
            swift_interface_compiler_version: None,
            swift_concurrency_min_target: None,
            swift_os_runtime_min_target: None,
            swift_compat_not_needed_starting_in: std::collections::BTreeMap::new(),
        },
        swiftc_bin: PathBuf::from("/usr/bin/swiftc"),
        swift_frontend_bin: None,
        swift_bin: PathBuf::from("/usr/bin/swift"),
        clang_bin: PathBuf::from("/usr/bin/clang"),
        ld_bin: PathBuf::from("/usr/bin/ld"),
        ar_bin: PathBuf::from("/usr/bin/ar"),
        actool_bin: PathBuf::from("/usr/bin/actool"),
        ibtool_bin: None,
        metal_bin: None,
        metallib_bin: None,
        xcstringstool_bin: None,
        momc_bin: None,
        mapc_bin: None,
        intentbuilderc_bin: None,
        coremlc_bin: None,
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: PathBuf::from("/PlatformDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "Apple Swift version 6.2".into(),
        clang_version: "Apple clang version 17.0".into(),
        frontend_plugin_args: Vec::new(),
    }
}

fn backdate_tree(root: &Path, past: SystemTime) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            backdate_tree(&p, past);
        } else if p.is_file()
            && let Ok(f) = fs::OpenOptions::new().write(true).open(&p)
        {
            let _ = f.set_modified(past);
        }
    }
}

fn receipt_test_env_guard() -> xcloom_test_support::EnvGuard {
    xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_NO_CACHE",
        "XCLOOM_DIRECT_NO_CACHE",
        "XCLOOM_DIRECT_RECEIPT",
        "XCLOOM_CACHE_DIR",
        "XCLOOM_PROVISIONING_CACHE_DIR",
    ])
}

fn make_synthetic_fixture(
    root: &Path,
    script_phases: Vec<PbxShellScriptPhase>,
) -> (
    MacosDirectBuildOptions,
    MacosDirectToolchain,
    PbxProject,
    MacosDirectBuildResult,
    StatHashCache,
) {
    let repo = root.join("repo");
    let work_dir = root.join("work");
    let cache_dir = root.join("cache");
    let src_dir = repo.join("Sources");
    let cfg_dir = repo.join("Configs");
    let xp_dir = repo.join("Demo.xcodeproj");
    let app_dir = work_dir.join("Products/Debug-iphonesimulator/Demo.app");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&xp_dir).unwrap();
    fs::create_dir_all(app_dir.join("_CodeSignature")).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let pbx = xp_dir.join("project.pbxproj");
    let main_swift = src_dir.join("Main.swift");
    let hdr = src_dir.join("Helper.h");
    let xcconfig = cfg_dir.join("Base.xcconfig");
    fs::write(&pbx, "// !$*UTF8*$!\n{}\n").unwrap();
    fs::write(&main_swift, "let alpha = 1\n").unwrap();
    fs::write(&hdr, "#define VALUE 1\n").unwrap();
    fs::write(&xcconfig, "SWIFT_VERSION = 6.0\n").unwrap();
    fs::write(app_dir.join("Demo"), b"FAKE_MACHO_V1").unwrap();
    fs::write(app_dir.join("Info.plist"), b"<plist/>").unwrap();
    fs::write(app_dir.join("_CodeSignature/CodeResources"), b"<plist/>").unwrap();

    // Backdate fixture files BEFORE hashing into `stat_cache` so Linux coarse-clock mtimes never
    // land >= `build_start_time = SystemTime::now()`.
    backdate_tree(root, SystemTime::now() - std::time::Duration::from_secs(10));

    let stat_cache = StatHashCache::load(&cache_dir);
    for f in [&pbx, &main_swift, &hdr, &xcconfig] {
        stat_cache.hash_file(f).unwrap();
    }

    let target = ResolvedPbxTarget {
        id: "T_APP".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.demo".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: Some(hdr.clone()),
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: vec![PbxSourceFile {
            path: main_swift,
            language: SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }],
        header_search_dirs: vec![src_dir],
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: script_phases,
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };
    let proj = PbxProject {
        source_root: repo.clone(),
        pbxproj_path: pbx,
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![target],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    };
    let mut opts = MacosDirectBuildOptions::new(&xp_dir, &work_dir, &cache_dir);
    opts.allow_run_scripts = true;
    let tc = fake_toolchain();
    let result = MacosDirectBuildResult {
        engine: "direct".into(),
        project_kind: LinuxProjectKind::XcodeProj,
        target_name: "Demo".into(),
        bundle_id: "com.example.demo".into(),
        short_version: "1.0".into(),
        build_number: "1".into(),
        minimum_os_version: "17.0".into(),
        platform: "ios-simulator".into(),
        app_path: app_dir,
        products_dir: work_dir.join("Products/Debug-iphonesimulator"),
        dsym_paths: Vec::new(),
        app_swiftmodule_dir: None,
        ipa_path: None,
        ipa_bytes: None,
        embedded_profile_bundle_ids: Vec::new(),
        total_seconds: 1.5,
        phase_timings_ms: MacosDirectPhaseTimingsMs::default(),
        cas_hits: 3,
        cas_misses: 2,
        cas_quarantined: 0,
        cas_entries_reused: 0,
        cas_hits_with_cost: 0,
        cas_saved_recompute_ms: 0,
        warnings: vec!["sample warning".into()],
        diagnostics: vec![CompilerDiagnostic {
            severity: "warning".into(),
            file: Some("Sources/Main.swift".into()),
            line: Some(1),
            column: Some(5),
            message: "unused variable 'alpha'".into(),
            snippet: None,
        }],
        compiled_swift_targets: 1,
        cached_swift_targets: 2,
        compiled_spm_targets: 1,
        cached_spm_targets: 4,
        compiled_actool_catalogs: 1,
        cached_actool_catalogs: 0,
        compiled_clang_units: 0,
        compiled_resources: 0,
        compiled_delegated_targets: 0,
        linked_targets: 0,
        signed_bundles: 0,
        cas_miss_examples: Vec::new(),
        abi_pruned_targets: 0,
        perfile_o_hits: 0,
        perfile_o_misses: 0,
        explicit_module_hits: 0,
        explicit_module_misses: 0,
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
    };
    (opts, tc, proj, result, stat_cache)
}

#[test]
fn direct_build_receipt_preserves_diagnostics_and_invalidates_soundly() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (mut opts, tc, proj, mut result, stat_cache) =
        make_synthetic_fixture(td.path(), Vec::new());
    // What the build that writes the receipt measured: a cold `.pcm` prewarm and `.o` misses.
    result.cas_quarantined = 1;
    result.cas_entries_reused = 3;
    result.cas_hits_with_cost = 2;
    result.cas_saved_recompute_ms = 570;
    result.explicit_module_fallback = true;
    result.explicit_scan_cache_hits = 1;
    result
        .used_global_cas_entries
        .push(("swift".into(), "module".into()));
    result.perf_audit = crate::perf_audit::PerfAudit {
        pcm: Some(crate::perf_audit::PerfAuditPcm {
            outcome: "miss".into(),
            slot_id: None,
            reason: Some("no slot".into()),
            deployment_target: "17.0".into(),
            prewarm_ms: 688,
            buckets_built: 3,
            primary_buckets_built: Some(1),
            aux_dep_buckets_built: Some(2),
        }),
        swift: Some(crate::perf_audit::PerfAuditSwift {
            perfile_o_hits: 1,
            perfile_o_misses: 6,
            skipped_local_only_targets: Vec::new(),
        }),
        ..Default::default()
    };
    result.perf_audit.finalize();
    assert!(!result.perf_audit.fallbacks.is_empty());
    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    let build_start = SystemTime::now();
    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: build_start,
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache,
        result: &result,
    });

    // A validated product retains its diagnostics and sync inputs, never its producer metrics.
    let hit = try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now())
        .expect("clean no-op must hit build receipt");
    assert_eq!(hit.diagnostics, result.diagnostics);
    assert_eq!(hit.warnings, result.warnings);
    assert!(hit.receipt_hit);
    assert_eq!(hit.used_global_cas_entries, result.used_global_cas_entries);
    assert_eq!((hit.cas_hits, hit.cas_misses), (0, 0));
    assert_eq!(hit.cas_quarantined, 0);
    assert_eq!(hit.cas_entries_reused, 0);
    assert_eq!(hit.cas_hits_with_cost, 0);
    assert_eq!(hit.cas_saved_recompute_ms, 0);
    assert!(!hit.explicit_module_fallback);
    assert_eq!(hit.cached_swift_targets, 0);
    assert_eq!(hit.compiled_swift_targets, 0);
    assert_eq!(hit.cached_spm_targets, 0);
    assert_eq!(hit.cached_actool_catalogs, 0);
    assert_eq!(hit.explicit_scan_cache_hits, 0);
    // A no-op build reports only what it did: no seed, no prewarm, no compiles.
    assert!(hit.perf_audit.is_empty(), "{:?}", hit.perf_audit);
    assert!(hit.perf_audit.fallbacks.is_empty());
    let json = serde_json::to_value(&hit).unwrap();
    assert!(json.get("perf_audit").is_none(), "{json}");

    // 2. Same-second, same-byte-length Swift edit must invalidate immediately!
    let main_swift = proj.source_root.join("Sources/Main.swift");
    fs::write(&main_swift, "let brava = 2\n").unwrap();
    assert!(
        try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none(),
        "same-second same-size Swift source edit must invalidate receipt"
    );
    fs::write(&main_swift, "let alpha = 1\n").unwrap();

    // Re-save after restoring so mtimes align for subsequent isolated checks.
    let stat_cache2 = StatHashCache::load(&opts.cache_dir);
    for f in [
        proj.pbxproj_path.clone(),
        main_swift.clone(),
        proj.source_root.join("Sources/Helper.h"),
        proj.source_root.join("Configs/Base.xcconfig"),
    ] {
        stat_cache2.hash_file(&f).unwrap();
    }
    let build_start2 = SystemTime::now();
    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: build_start2,
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache2,
        result: &result,
    });
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_some());

    // 3. Header edit invalidates.
    let hdr = proj.source_root.join("Sources/Helper.h");
    fs::write(&hdr, "#define VALUE 2\n").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::write(&hdr, "#define VALUE 1\n").unwrap();

    // 4. Adding a new file to a watched directory invalidates (same second).
    let extra = proj.source_root.join("Sources/Added.swift");
    fs::write(&extra, "let z = 0\n").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::remove_file(&extra).unwrap();

    // 5. Creating a previously absent .xcloom.json invalidates (including broken symlinks!).
    let cfg_file = proj.source_root.join(".xcloom.json");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/nonexistent-xcloom-target", &cfg_file).unwrap();
        assert!(
            try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none(),
            "broken symlink at guarded absent path must invalidate receipt"
        );
        fs::remove_file(&cfg_file).unwrap();
    }
    fs::write(&cfg_file, "{}\n").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::remove_file(&cfg_file).unwrap();

    // 6. Changing extra_build_settings changes request_digest -> miss.
    opts.extra_build_settings
        .insert("SWIFT_ACTIVE_COMPILATION_CONDITIONS".into(), "EXTRA".into());
    let req2 = compute_direct_build_request_digest(&opts, &tc);
    assert_ne!(req, req2);
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req2, 0, Instant::now()).is_none());
    opts.extra_build_settings.clear();

    // 7. Modifying or deleting an output file inside .app invalidates.
    fs::write(result.app_path.join("Demo"), b"FAKE_MACHO_V2").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::remove_file(result.app_path.join("Info.plist")).unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());

    // 8. Clearing cache_dir (.receipt-epoch removed) invalidates.
    fs::write(result.app_path.join("Demo"), b"FAKE_MACHO_V1").unwrap();
    fs::write(result.app_path.join("Info.plist"), b"<plist/>").unwrap();
    fs::remove_file(opts.cache_dir.join(RECEIPT_EPOCH_FILE)).unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
}

/// A-2 round 2: a receipt hit skips the scheme guard, so the receipt lists the scheme file
/// the guard read (here a workspace member's, outside the project it already watches), every
/// other place the scheme name could resolve that had no file yet (the workspace and each
/// member but `Pods.xcodeproj`), and whether the run was a build or an archive.
#[test]
fn direct_build_receipt_tracks_the_scheme_file_and_scheme_use() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (mut opts, tc, proj, result, _) = make_synthetic_fixture(td.path(), Vec::new());
    opts.scheme_or_target = Some("Demo".into());
    let root = &proj.source_root;
    let schemes = |container: &str| root.join(container).join("xcshareddata/xcschemes");
    for c in [
        "Member.xcodeproj",
        "Second.xcodeproj",
        "Pods/Pods.xcodeproj",
    ] {
        fs::create_dir_all(schemes(c)).unwrap();
    }
    let scheme = schemes("Member.xcodeproj").join("Demo.xcscheme");
    fs::write(&scheme, "<Scheme></Scheme>\n").unwrap();
    // A workspace with `xcshareddata/` but no shared schemes yet.
    let ws_dir = root.join("Demo.xcworkspace");
    fs::create_dir_all(ws_dir.join("xcshareddata/swiftpm")).unwrap();
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:Demo.xcodeproj"></FileRef>
   <FileRef location = "group:Member.xcodeproj"></FileRef>
   <FileRef location = "group:Second.xcodeproj"></FileRef>
   <FileRef location = "group:Pods/Pods.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    let ws = crate::xcworkspace::parse_xcworkspace(&ws_dir).unwrap();
    assert_eq!(ws.projects.len(), 4, "{ws:?}");

    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    // Each save is a new build: a fresh stat cache, so files edited between them are not
    // mid-build edits.
    let save = |scheme_file: Option<&Path>| {
        let stat_cache = StatHashCache::load(&opts.cache_dir);
        maybe_save_direct_build_receipt(SaveDirectReceiptInput {
            opts: &opts,
            request_digest: &req,
            build_start_time: SystemTime::now(),
            resolved_project_path: &ws_dir,
            scheme_file,
            workspace: Some(&ws),
            proj: &proj,
            build_order: &order,
            trusted_scripts: true,
            has_delegated: false,
            has_watch_companions: false,
            has_scheme_build_actions: false,
            stat_cache: &stat_cache,
            result: &result,
        });
    };
    let hit = || try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now());
    let scheme_xml = "<Scheme></Scheme>\n";

    // Editing the member scheme (same size, same second) invalidates.
    save(Some(&scheme));
    assert!(hit().is_some(), "clean receipt must hit");
    fs::write(&scheme, "<Schemx></Schemx>\n").unwrap();
    assert!(
        hit().is_none(),
        "an edited scheme file must invalidate the receipt"
    );

    // A scheme of the same name where the lookup comes first shadows the member's: in the
    // workspace (whose `xcschemes/` does not exist yet) or in a member declared earlier.
    for shadow in [
        ws_dir.join("xcshareddata/xcschemes/Demo.xcscheme"),
        schemes("Demo.xcodeproj").join("Demo.xcscheme"),
    ] {
        fs::write(&scheme, scheme_xml).unwrap();
        save(Some(&scheme));
        assert!(hit().is_some());
        fs::create_dir_all(shadow.parent().unwrap()).unwrap();
        fs::write(&shadow, scheme_xml).unwrap();
        assert!(
            hit().is_none(),
            "{} shadows the member scheme and must invalidate the receipt",
            shadow.display()
        );
        fs::remove_file(&shadow).unwrap();
    }

    // Removing it invalidates.
    save(Some(&scheme));
    assert!(hit().is_some());
    fs::remove_file(&scheme).unwrap();
    assert!(
        hit().is_none(),
        "a removed scheme file must invalidate the receipt"
    );

    // A scheme file that vanished before the save returns `scheme_file_unavailable` and leaves
    // no receipt.
    let save_outcome =
        |run_opts: &super::MacosDirectBuildOptions, run_req: &str, scheme_file: Option<&Path>| {
            let stat_cache = StatHashCache::load(&run_opts.cache_dir);
            maybe_save_direct_build_receipt_inner(
                SaveDirectReceiptInput {
                    opts: run_opts,
                    request_digest: run_req,
                    build_start_time: SystemTime::now(),
                    resolved_project_path: &ws_dir,
                    scheme_file,
                    workspace: Some(&ws),
                    proj: &proj,
                    build_order: &order,
                    trusted_scripts: true,
                    has_delegated: false,
                    has_watch_companions: false,
                    has_scheme_build_actions: false,
                    stat_cache: &stat_cache,
                    result: &result,
                },
                true,
                false,
            )
        };
    assert_eq!(
        save_outcome(&opts, &req, Some(&scheme)),
        ReceiptSaveOutcome::Skipped {
            reason: ReceiptSkipReason::SchemeFileUnavailable,
            offending_path: None
        }
    );
    assert!(
        hit().is_none(),
        "no receipt without the scheme file the guard read"
    );

    // Replacing `scheme` with a symlink pointing to an older regular file must also fail
    // closed with `scheme_file_unavailable` instead of following the symlink.
    #[cfg(unix)]
    {
        let target_file = root.join("older-real.xcscheme");
        fs::write(&target_file, scheme_xml).unwrap();
        std::os::unix::fs::symlink(&target_file, &scheme).unwrap();
        assert_eq!(
            save_outcome(&opts, &req, Some(&scheme)),
            ReceiptSaveOutcome::Skipped {
                reason: ReceiptSkipReason::SchemeFileUnavailable,
                offending_path: None
            }
        );
        assert!(
            hit().is_none(),
            "symlinked scheme file must never save receipt"
        );
        fs::remove_file(&scheme).unwrap();
        fs::remove_file(&target_file).unwrap();

        // Replacing the active `scheme_file` itself with an oversized (> MAX_SCHEME_FILE_BYTES)
        // regular file must also fail closed with `scheme_file_unavailable` and save no receipt.
        let big_active = fs::File::create(&scheme).unwrap();
        big_active
            .set_len(crate::xcscheme::MAX_SCHEME_FILE_BYTES + 1)
            .unwrap();
        assert_eq!(
            save_outcome(&opts, &req, Some(&scheme)),
            ReceiptSaveOutcome::Skipped {
                reason: ReceiptSkipReason::SchemeFileUnavailable,
                offending_path: None
            }
        );
        assert!(
            hit().is_none(),
            "oversized active scheme file must never save receipt"
        );
        fs::remove_file(&scheme).unwrap();
    }

    // A sibling `.xcscheme` in `resolved_project_path/xcshareddata/xcschemes/` that is a
    // symlink or exceeds `MAX_SCHEME_FILE_BYTES` must also skip saving the receipt rather than
    // being silently omitted from the watched inputs.
    #[cfg(unix)]
    {
        fs::write(&scheme, scheme_xml).unwrap();
        let ws_sdir = ws_dir.join("xcshareddata/xcschemes");
        fs::create_dir_all(&ws_sdir).unwrap();
        let target_file = root.join("sibling-target.xcscheme");
        fs::write(&target_file, scheme_xml).unwrap();
        let sym_sibling = ws_sdir.join("SiblingLink.xcscheme");
        std::os::unix::fs::symlink(&target_file, &sym_sibling).unwrap();
        assert_eq!(
            save_outcome(&opts, &req, Some(&scheme)),
            ReceiptSaveOutcome::Skipped {
                reason: ReceiptSkipReason::SchemeFileUnavailable,
                offending_path: None
            }
        );
        assert!(
            hit().is_none(),
            "symlinked sibling .xcscheme in schemes_dir must skip receipt save"
        );
        fs::remove_file(&sym_sibling).unwrap();
        fs::remove_file(&target_file).unwrap();

        let big_sibling = ws_sdir.join("SiblingHuge.xcscheme");
        let f = fs::File::create(&big_sibling).unwrap();
        f.set_len(crate::xcscheme::MAX_SCHEME_FILE_BYTES + 1)
            .unwrap();
        assert_eq!(
            save_outcome(&opts, &req, Some(&scheme)),
            ReceiptSaveOutcome::Skipped {
                reason: ReceiptSkipReason::SchemeFileUnavailable,
                offending_path: None
            }
        );
        assert!(
            hit().is_none(),
            "oversized sibling .xcscheme in schemes_dir must skip receipt save"
        );
        fs::remove_file(&big_sibling).unwrap();
        fs::remove_file(&scheme).unwrap();
    }

    // Auto-discovered workspace scheme (`scheme_or_target = None` or whitespace): earlier
    // shadowing workspace and earlier-member paths are still recorded in `absent_paths` via
    // `scheme_file`'s stem. Remove the empty `ws_dir/xcshareddata/xcschemes` dir left by the
    // earlier loop so invalidation must come from `absent_paths`, not `watch_dirs`.
    let ws_schemes_dir = ws_dir.join("xcshareddata/xcschemes");
    if ws_schemes_dir.is_dir() {
        fs::remove_dir(&ws_schemes_dir).unwrap();
    }
    for unset_name in [None, Some("   ".to_string())] {
        for auto_shadow in [
            ws_schemes_dir.join("Demo.xcscheme"),
            schemes("Demo.xcodeproj").join("Demo.xcscheme"),
        ] {
            fs::write(&scheme, scheme_xml).unwrap();
            let mut auto_opts = opts.clone();
            auto_opts.scheme_or_target = unset_name.clone();
            let auto_req = compute_direct_build_request_digest(&auto_opts, &tc);
            assert_eq!(
                save_outcome(&auto_opts, &auto_req, Some(&scheme)),
                ReceiptSaveOutcome::Saved
            );
            assert!(try_validate_direct_build_receipt(
                &auto_opts.work_dir,
                &auto_req,
                0,
                Instant::now()
            )
            .is_some());
            let created_parent = !auto_shadow.parent().unwrap().is_dir();
            fs::create_dir_all(auto_shadow.parent().unwrap()).unwrap();
            fs::write(&auto_shadow, scheme_xml).unwrap();
            assert!(
                try_validate_direct_build_receipt(
                    &auto_opts.work_dir,
                    &auto_req,
                    0,
                    Instant::now()
                )
                .is_none(),
                "shadow {} must invalidate auto-discovered scheme receipt (scheme_or_target={unset_name:?})",
                auto_shadow.display()
            );
            fs::remove_file(&auto_shadow).unwrap();
            if created_parent {
                fs::remove_dir(auto_shadow.parent().unwrap()).unwrap();
            }
            fs::remove_file(&scheme).unwrap();
        }
    }

    // No shared scheme named `Demo`: creating one later in the workspace or in any member
    // but `Pods.xcodeproj` (which the lookup skips) invalidates.
    save(None);
    assert!(hit().is_some());
    let pods = schemes("Pods/Pods.xcodeproj").join("Demo.xcscheme");
    fs::write(&pods, scheme_xml).unwrap();
    assert!(hit().is_some(), "a Pods.xcodeproj scheme is never resolved");
    for later in [
        ws_dir.join("xcshareddata/xcschemes/Demo.xcscheme"),
        schemes("Second.xcodeproj").join("Demo.xcscheme"),
    ] {
        save(None);
        assert!(hit().is_some());
        fs::create_dir_all(later.parent().unwrap()).unwrap();
        fs::write(&later, scheme_xml).unwrap();
        assert!(
            hit().is_none(),
            "a new shared scheme at {} must invalidate the receipt",
            later.display()
        );
        fs::remove_file(&later).unwrap();
    }

    // A build's receipt does not answer an archive, nor a run that checks no scheme.
    let mut archive = opts.clone();
    archive.scheme_use = Some(crate::xcscheme::SchemeUse::Archive);
    assert_ne!(req, compute_direct_build_request_digest(&archive, &tc));
    archive.scheme_use = None;
    assert_ne!(req, compute_direct_build_request_digest(&archive, &tc));
}

#[test]
fn direct_build_receipt_aborts_save_on_mid_build_toctou_edit() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (opts, tc, proj, result, stat_cache) = make_synthetic_fixture(td.path(), Vec::new());
    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    let build_start = SystemTime::now();

    // Simulate a developer editing `Sources/Main.swift` mid-build AFTER `stat_cache` already
    // hashed it (same byte length so only content/mtime changes).
    let main_swift = proj.source_root.join("Sources/Main.swift");
    fs::write(&main_swift, "let delta = 9\n").unwrap();

    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: build_start,
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache,
        result: &result,
    });
    assert!(
        try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none(),
        "mid-build edit must abort receipt persistence rather than recording NEW hash for OLD .app"
    );
}

#[test]
fn direct_build_receipt_tracks_spm_manifests_resolved_env_dsym_and_swiftmodule() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (mut opts, tc, mut proj, mut result, _initial_stat_cache) =
        make_synthetic_fixture(td.path(), Vec::new());

    // Set up local SPM package + Package.resolved + dSYM Info.plist + app_swiftmodule_dir +
    // provisioning cache manifest.
    let pkg_dir = proj.source_root.join("Packages/CoreKit");
    fs::create_dir_all(pkg_dir.join("Sources/CoreKit")).unwrap();
    let pkg_manifest = pkg_dir.join("Package.swift");
    fs::write(&pkg_manifest, "// swift-tools-version: 6.0\n").unwrap();
    proj.local_spm_packages.push(pkg_dir.clone());

    let spm_resolved = proj
        .source_root
        .join("Demo.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(spm_resolved.parent().unwrap()).unwrap();
    fs::write(&spm_resolved, "{\"version\":2,\"pins\":[]}\n").unwrap();

    let dsym_dir = opts
        .work_dir
        .join("Products/Debug-iphonesimulator/Demo.app.dSYM");
    fs::create_dir_all(dsym_dir.join("Contents/Resources/DWARF")).unwrap();
    fs::write(dsym_dir.join("Contents/Info.plist"), b"<plist>v1</plist>").unwrap();
    fs::write(dsym_dir.join("Contents/Resources/DWARF/Demo"), b"DWARF1").unwrap();
    result.dsym_paths.push(dsym_dir.clone());

    let sm_dir = opts
        .work_dir
        .join("Products/Debug-iphonesimulator/Demo.swiftmodule");
    fs::create_dir_all(&sm_dir).unwrap();
    fs::write(
        sm_dir.join("arm64-apple-ios-simulator.swiftmodule"),
        b"SMOD1",
    )
    .unwrap();
    opts.emit_app_swiftmodule = true;
    result.app_swiftmodule_dir = Some(sm_dir.clone());
    result.explicit_scan_cache_hits = 7;

    let prov_cache = td.path().join("prov-cache");
    fs::create_dir_all(prov_cache.join("TEAM123")).unwrap();
    fs::write(prov_cache.join("TEAM123/manifest.json"), b"{\"v\":1}").unwrap();
    opts.team_id = "TEAM123".into();
    opts.provisioning_cache_dir = Some(prov_cache.clone());

    // Backdate newly added fixture files so Linux coarse-clock mtimes never land >=
    // `build_start_time` while keeping `build_start_time = SystemTime::now()` accurate.
    let past_mtime = SystemTime::now() - std::time::Duration::from_secs(10);
    backdate_tree(td.path(), past_mtime);
    let stat_cache = StatHashCache::load(&opts.cache_dir);

    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    let build_start = SystemTime::now();
    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: build_start,
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache,
        result: &result,
    });

    let hit = try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now())
        .expect("initial clean receipt must hit");
    assert_eq!(hit.explicit_scan_cache_hits, 0);

    // 1. Toggling any XCLOOM_* build flag changes request_digest.
    let d_base = compute_direct_build_request_digest_with_env(&opts, &tc, Vec::new());
    for flag in [
        "XCLOOM_DIRECT_USE_RUST_CAR",
        "XCLOOM_DIRECT_SINGLE_FE_WMO",
        "XCLOOM_DIRECT_HOST_MACROS",
        "XCLOOM_IOS_SDK",
        "XCLOOM_TOOLCHAIN_BUILD",
        "XCLOOM_DIRECT_PERFILE_CAS_GLOBAL",
    ] {
        let d_alt = compute_direct_build_request_digest_with_env(
            &opts,
            &tc,
            vec![(flag.to_string(), "1".to_string())],
        );
        assert_ne!(d_base, d_alt, "toggling {flag} must change request_digest");
    }

    // 2. Editing local SPM Package.swift invalidates immediately.
    fs::write(&pkg_manifest, "// swift-tools-version: 6.1\n").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::write(&pkg_manifest, "// swift-tools-version: 6.0\n").unwrap();
    backdate_tree(td.path(), past_mtime);

    // 3. Re-save with a fresh per-build StatHashCache and verify Package.resolved edit invalidates.
    let stat_cache2 = StatHashCache::load(&opts.cache_dir);
    let build_start2 = SystemTime::now();
    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: build_start2,
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache2,
        result: &result,
    });
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_some());
    fs::write(&spm_resolved, "{\"version\":3,\"pins\":[]}\n").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::write(&spm_resolved, "{\"version\":2,\"pins\":[]}\n").unwrap();
    backdate_tree(td.path(), past_mtime);

    // 4. Re-save and verify dSYM Info.plist, app_swiftmodule_dir, and provisioning manifest edits invalidate.
    let stat_cache3 = StatHashCache::load(&opts.cache_dir);
    let build_start3 = SystemTime::now();
    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: build_start3,
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache3,
        result: &result,
    });
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_some());
    fs::write(dsym_dir.join("Contents/Info.plist"), b"<plist>v2</plist>").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::write(dsym_dir.join("Contents/Info.plist"), b"<plist>v1</plist>").unwrap();

    fs::write(
        sm_dir.join("arm64-apple-ios-simulator.swiftmodule"),
        b"SMOD2",
    )
    .unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
    fs::write(
        sm_dir.join("arm64-apple-ios-simulator.swiftmodule"),
        b"SMOD1",
    )
    .unwrap();

    fs::write(prov_cache.join("TEAM123/manifest.json"), b"{\"v\":2}").unwrap();
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none());
}

#[test]
fn direct_build_receipt_invalidates_when_resolved_provisioning_store_changes_under_external_cache_dir(
) {
    let td = tempfile::tempdir().unwrap();
    let (mut opts, tc, proj, mut result, stat_cache) =
        make_synthetic_fixture(td.path(), Vec::new());

    // Simulate `XCLOOM_CACHE_DIR` pointing at an external build cache whose `provisioning/`
    // subdir is empty while the resolved provisioning store holds the real team profile.
    let external_cache = td.path().join("external-build-cache");
    let empty_cache_prov = external_cache.join("provisioning");
    fs::create_dir_all(&empty_cache_prov).unwrap();

    let home_prov = td.path().join("home-prov-store");
    fs::create_dir_all(home_prov.join("TEAMFB1234")).unwrap();
    let prof_file = home_prov.join("TEAMFB1234/dev.mobileprovision");
    fs::write(&prof_file, b"profile-v1").unwrap();
    backdate_tree(
        &home_prov,
        SystemTime::now() - std::time::Duration::from_secs(10),
    );

    let mut env = xcloom_test_support::EnvGuard::new();
    env.set("XCLOOM_CACHE_DIR", external_cache.to_str().unwrap())
        .set("XCLOOM_PROVISIONING_CACHE_DIR", home_prov.to_str().unwrap());

    opts.platform = ApplePlatform::Ios;
    opts.team_id = "TEAMFB1234".into();
    opts.provisioning_cache_dir = Some(empty_cache_prov.clone());
    result.explicit_scan_cache_hits = 0;

    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: SystemTime::now(),
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache,
        result: &result,
    });

    assert!(
        try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_some(),
        "receipt should initially hit when resolved provisioning store is unchanged"
    );

    // Mutating the profile inside the resolved provisioning store must invalidate the receipt
    // even though `opts.provisioning_cache_dir` pointed at the empty external cache subdir.
    fs::write(&prof_file, b"profile-v2-refreshed").unwrap();
    assert!(
        try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none(),
        "mutating resolved provisioning store profile must invalidate direct receipt"
    );
}

#[test]
fn direct_build_receipt_fails_closed_for_non_memoizable_date_script() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    // Even with `based_on_dependency_analysis = true` AND explicit `output_paths`, a `date`
    // script MUST fail closed and never persist a build receipt!
    let phase = PbxShellScriptPhase {
        name: "Stamp Build Date".into(),
        shell_path: "/bin/sh".into(),
        shell_script: "date +%s > \"$TARGET_BUILD_DIR/ts.txt\"".into(),
        input_paths: Vec::new(),
        output_paths: vec!["$(TARGET_BUILD_DIR)/ts.txt".into()],
        input_file_list_paths: Vec::new(),
        output_file_list_paths: Vec::new(),
        stage: PbxScriptStage::PostLink,
        based_on_dependency_analysis: true,
        run_only_for_deployment_postprocessing: false,
    };
    let (opts, tc, proj, result, stat_cache) = make_synthetic_fixture(td.path(), vec![phase]);
    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: SystemTime::now(),
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache,
        result: &result,
    });
    assert!(
        try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_none(),
        "non-memoizable script using `date` must never persist or hit a build receipt even with output_paths"
    );

    // Quoted `"${PROJECT_DIR}"/Scripts/...` helper calling `date`, python/ruby time/random
    // tokens, and uninspected relative/sourced helper scripts must all fail closed.
    let scripts_dir = proj.source_root.join("Scripts");
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::write(scripts_dir.join("stamp.sh"), "#!/bin/sh\ndate +%s\n").unwrap();
    for bad in [
        "\"${PROJECT_DIR}\"/Scripts/stamp.sh\n",
        "python3 -c 'import datetime; print(datetime.datetime.now())'\n",
        "python3 -c 'import time; print(time.time())'\n",
        "python3 -c 'import uuid; print(uuid.uuid4())'\n",
        "python3 -c 'import random; print(random.randint(1,9))'\n",
        "ruby -e 'puts Time.now'\n",
        "python3 -c 'import time; print(time.strftime(\"%Y\"))'\n",
        "./uninspected.sh\n",
        "source ./missing_env.sh\n",
        ". \"$DYNAMIC_SCRIPT\"\n",
    ] {
        assert!(
            !script_text_is_memoizable(bad, &proj.source_root),
            "script must fail closed: {bad:?}"
        );
    }
}

#[test]
fn direct_build_receipt_reports_four_distinct_precheck_skip_reasons() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (opts, tc, proj, result, stat_cache) = make_synthetic_fixture(td.path(), Vec::new());
    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    let receipt_path = receipt_file_path(&opts.work_dir, &req);

    assert_eq!(
        receipt_precheck_skip_reason(true, false, false, false, false),
        None
    );

    let cases = [
        (
            false,
            false,
            false,
            false,
            false,
            ReceiptSkipReason::ReceiptDisabled,
        ),
        (
            true,
            true,
            false,
            false,
            false,
            ReceiptSkipReason::HasDelegated,
        ),
        (
            true,
            false,
            true,
            false,
            false,
            ReceiptSkipReason::HasWatchCompanions,
        ),
        (
            true,
            false,
            false,
            true,
            false,
            ReceiptSkipReason::HasSchemeBuildActions,
        ),
        (
            true,
            false,
            false,
            false,
            true,
            ReceiptSkipReason::MidBuildToctou,
        ),
    ];
    for (
        enabled,
        has_delegated,
        has_watch_companions,
        has_scheme_build_actions,
        saw_toctou,
        expected_reason,
    ) in cases
    {
        fs::write(&receipt_path, b"stale-receipt").unwrap();
        let outcome = maybe_save_direct_build_receipt_inner(
            SaveDirectReceiptInput {
                opts: &opts,
                request_digest: &req,
                build_start_time: SystemTime::now(),
                resolved_project_path: &opts.project_path,
                proj: &proj,
                scheme_file: None,
                workspace: None,
                build_order: &order,
                trusted_scripts: true,
                has_delegated,
                has_watch_companions,
                has_scheme_build_actions,
                stat_cache: &stat_cache,
                result: &result,
            },
            enabled,
            saw_toctou,
        );
        assert_eq!(
            outcome,
            ReceiptSaveOutcome::Skipped {
                reason: expected_reason,
                offending_path: None,
            }
        );
        assert!(
            !receipt_path.exists(),
            "skip reason {expected_reason} must remove stale receipt"
        );
    }

    // Positive control: when all four guards are clear, receipt is persisted and hits.
    let saved = maybe_save_direct_build_receipt_inner(
        SaveDirectReceiptInput {
            opts: &opts,
            request_digest: &req,
            build_start_time: SystemTime::now(),
            resolved_project_path: &opts.project_path,
            proj: &proj,
            scheme_file: None,
            workspace: None,
            build_order: &order,
            trusted_scripts: true,
            has_delegated: false,
            has_watch_companions: false,
            has_scheme_build_actions: false,
            stat_cache: &stat_cache,
            result: &result,
        },
        true,
        false,
    );
    assert_eq!(saved, ReceiptSaveOutcome::Saved);
    assert!(try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now()).is_some());
}

#[test]
fn direct_build_receipt_reports_distinct_input_and_postcheck_skip_reasons() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (mut opts, tc, proj, mut result, stat_cache) =
        make_synthetic_fixture(td.path(), Vec::new());
    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    let receipt_path = receipt_file_path(&opts.work_dir, &req);

    // 1. scrub_receipt_log_path returns relative path under project/workspace root and never
    //    leaks absolute host paths outside those roots.
    let inner = proj.source_root.join("App/Main.swift");
    assert_eq!(
        scrub_receipt_log_path(&inner, &proj.source_root, None),
        "App/Main.swift"
    );
    let outside = PathBuf::from(format!("/{}/{}/secret/foo.swift", "Users", "example"));
    let scrubbed = scrub_receipt_log_path(&outside, &proj.source_root, None);
    assert_eq!(scrubbed, "<external>/foo.swift");
    assert!(!scrubbed.contains("Users") && !scrubbed.contains("example"));
    let outside_vol = PathBuf::from(format!("/{}/{}/secret/bar.swift", "Volumes", "Disk"));
    let scrubbed_vol = scrub_receipt_log_path(&outside_vol, &proj.source_root, None);
    assert_eq!(scrubbed_vol, "<external>/bar.swift");
    assert!(!scrubbed_vol.contains("Volumes") && !scrubbed_vol.contains("Disk"));

    // 2. All 5 InputStampFailureKind sub-reasons via `stamp_receipt_input_file`:
    let now = SystemTime::now();
    let now_ns = now.duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let past_cutoff = now.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 - 2;

    // 2a. Missing
    let missing_path = proj.source_root.join("does_not_exist.swift");
    assert_eq!(
        stamp_receipt_input_file(
            &missing_path,
            now_ns,
            past_cutoff,
            &std::collections::HashMap::new(),
            &stat_cache,
        )
        .unwrap_err(),
        InputStampFailureKind::Missing
    );

    // 2b. MtimeAfterBuildStart (end-to-end through maybe_save_direct_build_receipt_inner)
    fs::write(&receipt_path, b"stale").unwrap();
    let mtime_outcome = maybe_save_direct_build_receipt_inner(
        SaveDirectReceiptInput {
            opts: &opts,
            request_digest: &req,
            build_start_time: UNIX_EPOCH + std::time::Duration::from_secs(1),
            resolved_project_path: &opts.project_path,
            proj: &proj,
            scheme_file: None,
            workspace: None,
            build_order: &order,
            trusted_scripts: true,
            has_delegated: false,
            has_watch_companions: false,
            has_scheme_build_actions: false,
            stat_cache: &stat_cache,
            result: &result,
        },
        true,
        false,
    );
    assert_eq!(
        mtime_outcome.skip_reason(),
        Some(ReceiptSkipReason::InputMtimeAfterBuildStart)
    );
    assert_eq!(
        mtime_outcome.offending_path(),
        Some("Configs/Base.xcconfig"),
        "input mtime skip must carry exact scrubbed relative offending path: {mtime_outcome:?}"
    );
    assert!(!receipt_path.exists());

    // 2c. ChangedSinceFirstTouch
    let touched_file = proj.targets[0].sources[0].path.clone();
    let mut st_before = LocalStamp::file(&touched_file).unwrap();
    st_before.len += 1;
    let mut first_map = std::collections::HashMap::new();
    first_map.insert(
        touched_file.clone(),
        crate::spm_graph::TouchedFileRecord {
            stamp: st_before,
            sha256: [0u8; 32],
        },
    );
    assert_eq!(
        stamp_receipt_input_file(
            &touched_file,
            now_ns + 1_000_000_000,
            past_cutoff,
            &first_map,
            &stat_cache
        )
        .unwrap_err(),
        InputStampFailureKind::ChangedSinceFirstTouch
    );

    // 2d. HashChanged (metadata identical, mtime >= recent_cutoff_sec, sha256 differs)
    let recent_file = proj.source_root.join("Sources/Recent.swift");
    fs::write(&recent_file, b"let a = 1\n").unwrap();
    let recent_mtime = SystemTime::now() - std::time::Duration::from_secs(1);
    fs::File::options()
        .write(true)
        .open(&recent_file)
        .unwrap()
        .set_modified(recent_mtime)
        .unwrap();
    let st_recent = LocalStamp::file(&recent_file).unwrap();
    let mut hash_map = std::collections::HashMap::new();
    hash_map.insert(
        recent_file.clone(),
        crate::spm_graph::TouchedFileRecord {
            stamp: st_recent,
            sha256: [0xAB; 32],
        },
    );
    assert_eq!(
        stamp_receipt_input_file(
            &recent_file,
            now_ns + 10_000_000_000,
            past_cutoff - 10,
            &hash_map,
            &stat_cache,
        )
        .unwrap_err(),
        InputStampFailureKind::HashChanged
    );
    // 2e. ReadError (deterministic on all OSes including root via injected I/O error reader)
    assert_eq!(
        stamp_receipt_input_file_with_reader(
            &recent_file,
            now_ns + 10_000_000_000,
            past_cutoff - 10,
            &hash_map,
            &stat_cache,
            |_| Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected read error"
            )),
        )
        .unwrap_err(),
        InputStampFailureKind::ReadError
    );
    let _ = fs::remove_file(&recent_file);

    // 3. cache_epoch_unavailable (cache_dir is a regular file)
    let bad_cache = td.path().join("cache-is-a-file");
    fs::write(&bad_cache, b"not-a-dir").unwrap();
    let saved_cache_dir = opts.cache_dir.clone();
    opts.cache_dir = bad_cache;
    fs::write(&receipt_path, b"stale").unwrap();
    assert_eq!(
        maybe_save_direct_build_receipt_inner(
            SaveDirectReceiptInput {
                opts: &opts,
                request_digest: &req,
                build_start_time: SystemTime::now(),
                resolved_project_path: &opts.project_path,
                proj: &proj,
                scheme_file: None,
                workspace: None,
                build_order: &order,
                trusted_scripts: true,
                has_delegated: false,
                has_watch_companions: false,
                has_scheme_build_actions: false,
                stat_cache: &stat_cache,
                result: &result,
            },
            true,
            false,
        ),
        ReceiptSaveOutcome::Skipped {
            reason: ReceiptSkipReason::CacheEpochUnavailable,
            offending_path: None
        }
    );
    assert!(!receipt_path.exists());
    opts.cache_dir = saved_cache_dir;

    // 4. guarded_path_non_file (directory at Package.resolved)
    let bad_resolved = proj.source_root.join("Package.resolved");
    fs::create_dir_all(&bad_resolved).unwrap();
    fs::write(&receipt_path, b"stale").unwrap();
    assert_eq!(
        maybe_save_direct_build_receipt_inner(
            SaveDirectReceiptInput {
                opts: &opts,
                request_digest: &req,
                build_start_time: SystemTime::now(),
                resolved_project_path: &opts.project_path,
                proj: &proj,
                scheme_file: None,
                workspace: None,
                build_order: &order,
                trusted_scripts: true,
                has_delegated: false,
                has_watch_companions: false,
                has_scheme_build_actions: false,
                stat_cache: &stat_cache,
                result: &result,
            },
            true,
            false,
        ),
        ReceiptSaveOutcome::Skipped {
            reason: ReceiptSkipReason::GuardedPathNonFile,
            offending_path: None
        }
    );
    assert!(!receipt_path.exists());
    fs::remove_dir_all(&bad_resolved).unwrap();

    // 5. app_swiftmodule_missing
    opts.emit_app_swiftmodule = true;
    result.app_swiftmodule_dir = None;
    fs::write(&receipt_path, b"stale").unwrap();
    assert_eq!(
        maybe_save_direct_build_receipt_inner(
            SaveDirectReceiptInput {
                opts: &opts,
                request_digest: &req,
                build_start_time: SystemTime::now(),
                resolved_project_path: &opts.project_path,
                proj: &proj,
                scheme_file: None,
                workspace: None,
                build_order: &order,
                trusted_scripts: true,
                has_delegated: false,
                has_watch_companions: false,
                has_scheme_build_actions: false,
                stat_cache: &stat_cache,
                result: &result,
            },
            true,
            false,
        ),
        ReceiptSaveOutcome::Skipped {
            reason: ReceiptSkipReason::AppSwiftmoduleMissing,
            offending_path: None
        }
    );
    assert!(!receipt_path.exists());
    opts.emit_app_swiftmodule = false;

    // 6. output_file_missing (declared ipa_path missing on disk — deterministic even as root)
    result.ipa_path = Some(td.path().join("missing-output.ipa"));
    fs::write(&receipt_path, b"stale").unwrap();
    assert_eq!(
        maybe_save_direct_build_receipt_inner(
            SaveDirectReceiptInput {
                opts: &opts,
                request_digest: &req,
                build_start_time: SystemTime::now(),
                resolved_project_path: &opts.project_path,
                proj: &proj,
                scheme_file: None,
                workspace: None,
                build_order: &order,
                trusted_scripts: true,
                has_delegated: false,
                has_watch_companions: false,
                has_scheme_build_actions: false,
                stat_cache: &stat_cache,
                result: &result,
            },
            true,
            false,
        ),
        ReceiptSaveOutcome::Skipped {
            reason: ReceiptSkipReason::OutputFileMissing,
            offending_path: Some("<external>/missing-output.ipa".to_string()),
        }
    );
    assert!(!receipt_path.exists());
    result.ipa_path = None;

    // 7. write_failed (receipt target path occupied by a non-empty directory)
    fs::create_dir_all(receipt_path.join("blocker")).unwrap();
    assert_eq!(
        maybe_save_direct_build_receipt_inner(
            SaveDirectReceiptInput {
                opts: &opts,
                request_digest: &req,
                build_start_time: SystemTime::now(),
                resolved_project_path: &opts.project_path,
                proj: &proj,
                scheme_file: None,
                workspace: None,
                build_order: &order,
                trusted_scripts: true,
                has_delegated: false,
                has_watch_companions: false,
                has_scheme_build_actions: false,
                stat_cache: &stat_cache,
                result: &result,
            },
            true,
            false,
        ),
        ReceiptSaveOutcome::Skipped {
            reason: ReceiptSkipReason::WriteFailed,
            offending_path: None
        }
    );
    fs::remove_dir_all(&receipt_path).unwrap();
}

#[test]
fn receipt_skip_reason_all_variants_serialize_to_canonical_snake_case() {
    let mut seen = std::collections::BTreeSet::new();
    for reason in ReceiptSkipReason::ALL {
        let as_str = reason.as_str();
        assert!(seen.insert(as_str), "duplicate skip reason string {as_str}");
        assert_eq!(reason.to_string(), as_str);
        let encoded = serde_json::to_string(&reason).unwrap();
        assert_eq!(encoded, format!("\"{as_str}\""));
        let decoded: ReceiptSkipReason = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, reason);
    }
    assert_eq!(seen.len(), ReceiptSkipReason::ALL.len());
}

#[test]
fn direct_build_receipt_omits_and_clears_action_key_breakdowns_on_hit() {
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (opts, tc, proj, mut result, stat_cache) = make_synthetic_fixture(td.path(), Vec::new());
    let miss_breakdown = ActionKeyBreakdown {
        action_id: "swift:App:App".to_string(),
        target_name: "App".to_string(),
        kind: ActionKind::SwiftCompileDriver,
        tool_ver: "platform=ios-simulator;sdk=18.0;swift=6.0;clang=17.0;tc=0011223344556677"
            .to_string(),
        normalized_argv: vec!["-target".into(), "arm64-apple-ios17.0-simulator".into()],
        env: BTreeMap::new(),
        source_inputs: BTreeMap::from([("Sources/Main.swift".into(), "aa".repeat(32))]),
        upstream_abi: BTreeMap::new(),
        pcm_hash: None,
        digest: "bb".repeat(32),
        outcome: ActionCacheOutcome::Miss,
    };
    result.action_key_breakdowns = vec![miss_breakdown.clone()];
    result.action_breakdowns_truncated = 4;

    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    let build_start = SystemTime::now();
    assert_eq!(
        maybe_save_direct_build_receipt(SaveDirectReceiptInput {
            opts: &opts,
            request_digest: &req,
            build_start_time: build_start,
            resolved_project_path: &opts.project_path,
            scheme_file: None,
            workspace: None,
            proj: &proj,
            build_order: &order,
            trusted_scripts: false,
            has_delegated: false,
            has_watch_companions: false,
            has_scheme_build_actions: false,
            stat_cache: &stat_cache,
            result: &result,
        }),
        ReceiptSaveOutcome::Saved
    );

    let rpath = receipt_file_path(&opts.work_dir, &req);
    let raw_saved = fs::read_to_string(&rpath).unwrap();
    assert!(
        !raw_saved.contains("action_key_breakdowns"),
        "receipt JSON must not persist action_key_breakdowns: {raw_saved}"
    );
    assert!(
        !raw_saved.contains("action_breakdowns_truncated"),
        "receipt JSON must not persist action_breakdowns_truncated: {raw_saved}"
    );

    let hit = try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now())
        .expect("second build must hit saved receipt");
    assert_eq!(hit.cas_misses, 0);
    assert!(hit.action_key_breakdowns.is_empty());
    assert_eq!(hit.action_breakdowns_truncated, 0);

    // Even if an older receipt on disk manually contains stale Miss breakdowns + truncation,
    // `try_validate_direct_build_receipt` must clear both on receipt hit.
    let mut legacy: DirectBuildReceipt = serde_json::from_str(&raw_saved).unwrap();
    legacy.result.action_key_breakdowns = vec![miss_breakdown];
    legacy.result.action_breakdowns_truncated = 7;
    fs::write(&rpath, serde_json::to_string(&legacy).unwrap()).unwrap();

    let hit_legacy = try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now())
        .expect("legacy receipt must still hit");
    assert!(hit_legacy.action_key_breakdowns.is_empty());
    assert_eq!(hit_legacy.action_breakdowns_truncated, 0);
}

#[test]
fn scrub_receipt_log_path_normalizes_parent_traversal_symlink_roots_and_workspace_fallback() {
    let td = tempfile::tempdir().unwrap();
    let ws = td.path().join("workspace");
    let proj = ws.join("app");
    let shared = ws.join("shared");
    fs::create_dir_all(proj.join("Sources")).unwrap();
    fs::create_dir_all(&shared).unwrap();

    // Escaping `..` traversal under `proj` must NOT leak `..` or pretend to be project-relative.
    let escape = proj.join("Sources/../../../secret.txt");
    assert_eq!(
        scrub_receipt_log_path(&escape, &proj, Some(&ws)),
        "<external>/secret.txt"
    );

    // Internal `..` collapsing inside `proj` yields a clean relative path.
    let benign = proj.join("Sources/../Sources/App.swift");
    assert_eq!(
        scrub_receipt_log_path(&benign, &proj, Some(&ws)),
        "Sources/App.swift"
    );

    // File outside `proj` but inside `workspace_root` falls back to workspace-relative path.
    let in_ws = shared.join("Lib.swift");
    fs::write(&in_ws, b"let x = 1\n").unwrap();
    assert_eq!(
        scrub_receipt_log_path(&in_ws, &proj, Some(&ws)),
        "shared/Lib.swift"
    );

    // Symlinked root alias (mirroring macOS `/var` <-> `/private/var`) strips cleanly even
    // when the target file does not exist yet (or was deleted).
    #[cfg(unix)]
    {
        let alias_ws = td.path().join("ws-alias");
        std::os::unix::fs::symlink(&ws, &alias_ws).unwrap();
        let aliased_file = alias_ws.join("app/Sources/Deleted.swift");
        assert_eq!(
            scrub_receipt_log_path(&aliased_file, &proj, None),
            "Sources/Deleted.swift"
        );
        let aliased_escape = alias_ws.join("app/Sources/../../../outside.swift");
        assert_eq!(
            scrub_receipt_log_path(&aliased_escape, &proj, Some(&ws)),
            "<external>/outside.swift"
        );
    }
}

#[cfg(unix)]
#[test]
fn receipt_rejects_backdated_overwrite_and_changed_first_touch() {
    use std::os::unix::fs::MetadataExt;
    let td = tempfile::tempdir().unwrap();
    let path = td.path().join("Main.swift");
    fs::write(&path, b"let a = 1").unwrap();
    let old = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    let file = fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(old).unwrap();
    let before = file.metadata().unwrap();
    let cache = StatHashCache::in_memory();
    let entry = record_file_entry(&path, Some(&cache)).unwrap();
    let first = cache.snapshot_touched_entries().into_iter().collect();
    let cutoff = 1_700_000_000;
    assert!(validate_file_entry(&entry, cutoff));
    fs::write(&path, b"let b = 2").unwrap();
    file.set_modified(old).unwrap();
    let after = file.metadata().unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.len(), after.len());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert!(!validate_file_entry(&entry, cutoff));
    assert_eq!(
        stamp_receipt_input_file(&path, u128::MAX, cutoff, &first, &cache).unwrap_err(),
        InputStampFailureKind::ChangedSinceFirstTouch
    );
}

#[test]
fn receipt_hit_preserves_source_transform_and_delegated_product_metadata_while_zeroing_cas_counts()
{
    let _env = receipt_test_env_guard();
    let td = tempfile::tempdir().unwrap();
    let (opts, tc, proj, mut result, stat_cache) = make_synthetic_fixture(td.path(), Vec::new());
    result.transformed_swift_files = 4;
    result.source_tagged_sites = 19;
    result.delegated_targets = vec!["LegacyBridge".into()];
    result.cas_hits = 7;
    result.cas_misses = 3;

    let req = compute_direct_build_request_digest(&opts, &tc);
    let order: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    let outcome = maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: &opts,
        request_digest: &req,
        build_start_time: SystemTime::now(),
        resolved_project_path: &opts.project_path,
        scheme_file: None,
        workspace: None,
        proj: &proj,
        build_order: &order,
        trusted_scripts: true,
        has_delegated: false,
        has_watch_companions: false,
        has_scheme_build_actions: false,
        stat_cache: &stat_cache,
        result: &result,
    });
    assert_eq!(outcome, ReceiptSaveOutcome::Saved);

    let hit = try_validate_direct_build_receipt(&opts.work_dir, &req, 0, Instant::now())
        .expect("clean no-op must hit saved receipt");
    assert!(hit.receipt_hit);
    assert_eq!(hit.transformed_swift_files, 4);
    assert_eq!(hit.source_tagged_sites, 19);
    assert_eq!(hit.delegated_targets, vec!["LegacyBridge".to_string()]);
    assert_eq!((hit.cas_hits, hit.cas_misses), (0, 0));
}
