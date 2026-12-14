use super::*;
use crate::direct_macos::keys::CasCounters;
use crate::spm_graph::StatHashCache;
use std::sync::Mutex;

#[test]
fn swift_import_signature_ignores_body_edits_and_tracks_conditional_swaps() {
    let td = tempfile::tempdir().unwrap();
    let f = td.path().join("A.swift");
    fs::write(&f, "import Foundation\nfunc hi() -> Int { return 1 }\n").unwrap();
    let sig1 =
        extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None).unwrap();
    assert_eq!(sig1.len(), 1);
    assert_eq!(sig1[0].1.len(), 1);

    // Body-only edit MUST yield identical import signature!
    fs::write(&f, "import Foundation\nfunc hi() -> Int { return 999 }\n").unwrap();
    let sig2 =
        extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None).unwrap();
    assert_eq!(sig1, sig2);

    // Adding a new import MUST change the import signature!
    fs::write(
        &f,
        "import Foundation\nimport Dispatch\nfunc hi() -> Int { return 999 }\n",
    )
    .unwrap();
    let sig3 =
        extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None).unwrap();
    assert_ne!(sig1, sig3);

    // Swapping imports between `#if` and `#else` MUST change the signature even though the
    // flat import set and directive lines are identical!
    fs::write(
        &f,
        "#if\tDEBUG // debug\nimport Foo\n#else // release\nimport Bar\n#endif // end\n",
    )
    .unwrap();
    let sig_if_else_1 =
        extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None).unwrap();
    fs::write(&f, "#if DEBUG\nimport Bar\n#else\nimport Foo\n#endif\n").unwrap();
    let sig_if_else_2 =
        extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None).unwrap();
    assert_ne!(
        sig_if_else_1, sig_if_else_2,
        "swapping imports across #if/#else MUST invalidate explicit scan cache"
    );

    // CST syntax error MUST fail closed (`None`) instead of returning partial imports!
    fs::write(
        &f,
        "import Foundation\nstruct Broken { func bad( -> Int {\n",
    )
    .unwrap();
    assert!(
        extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None).is_none()
    );
}

#[test]
fn explicit_scan_cache_key_invalidates_on_framework_swiftmodule_and_bridging_sibling_edits() {
    let td = tempfile::tempdir().unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let src_root = td.path().join("src");
    let cas_dir = td.path().join("cas");
    let mc_dir = td.path().join("mc");
    let exp_dir = td.path().join("explicit");
    let fw_dir = td.path().join("fws");
    let sm_dir = fw_dir.join("LocalKit.framework/Modules/LocalKit.swiftmodule");
    let bh_dir = src_root.join("BridgeDir");
    fs::create_dir_all(&sm_dir).unwrap();
    fs::create_dir_all(&bh_dir).unwrap();
    fs::create_dir_all(&cas_dir).unwrap();
    fs::create_dir_all(&mc_dir).unwrap();
    fs::create_dir_all(&exp_dir).unwrap();

    let swift_file = src_root.join("App.swift");
    fs::write(&swift_file, "import LocalKit\npublic func run() {}\n").unwrap();
    let swiftiface = sm_dir.join("arm64-apple-ios-simulator.swiftinterface");
    fs::write(&swiftiface, "import Foundation\npublic func v1()\n").unwrap();
    let bh_file = bh_dir.join("App-Bridging-Header.h");
    let sibling_hdr = bh_dir.join("Helper.h");
    fs::write(&bh_file, "#import \"Helper.h\"\n").unwrap();
    fs::write(&sibling_hdr, "int helper_v1(void);\n").unwrap();

    let fe_args = vec![
        "-import-objc-header".to_string(),
        bh_file.display().to_string(),
        "-iframework".to_string(),
        fw_dir.display().to_string(),
    ];
    let swift_inputs = vec!["App.swift".to_string()];
    let req = ExplicitModulesRequest {
        module_name: "App",
        fe_common_args: &fe_args,
        swift_inputs: &swift_inputs,
        compile_cwd: &src_root,
        source_root: &src_root,
        repo_root: None,
        work_root: None,
        target_explicit_dir: &exp_dir,
        virtual_source_map: None,
    };
    let norm = ExplicitModulePathNormalizer::from_roots(
        &crate::direct_macos::explicit_modules::ExplicitModulePathRoots {
            sdk_path: &tc.sdk_path,
            toolchain_usr_dir: &tc.toolchain_usr_dir,
            developer_dir: &tc.developer_dir,
            source_root: &src_root,
            repo_root: None,
            work_root: None,
            cache_dir: &cas_dir,
            global_cache_dir: None,
            scan_mc_dir: &mc_dir,
        },
    );

    let compute_key = || {
        let stat_cache = StatHashCache::load(&cas_dir);
        let hdr_cache = Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cas_dir,
            global_cache_dir: None,
            shared_module_cache: &mc_dir,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        compute_explicit_scan_cache_key(&req, &fe_args, &norm, &ctx).unwrap()
    };

    let k1 = compute_key();

    // Editing `.framework/Modules/LocalKit.swiftmodule/*.swiftinterface` MUST change key!
    fs::write(
        &swiftiface,
        "import Foundation\nimport UIKit\npublic func v2()\n",
    )
    .unwrap();
    let k2 = compute_key();
    assert_ne!(
        k1, k2,
        "editing .framework/Modules/*.swiftmodule must invalidate scan cache key"
    );

    // Editing sibling header next to bridging header MUST change key even without `-I BridgeDir`!
    fs::write(&sibling_hdr, "@import NewMod;\nint helper_v2(void);\n").unwrap();
    let k3 = compute_key();
    assert_ne!(
        k2, k3,
        "editing sibling header in bridging header parent dir must invalidate scan cache key"
    );
}

#[test]
fn collect_flag_paths_parses_iframework_attached_and_split_xcc_forms() {
    let cwd = Path::new("/tmp/cwd");
    let args: Vec<String> = [
        "-iframework",
        "FwA",
        "-Xcc",
        "-iframework",
        "-Xcc",
        "FwB",
        "-Xcc",
        "-isystemSysInc",
        "-Xcc",
        "-iquoteQuoteInc",
        "-Xcc",
        "-fmodule-map-file",
        "-Xcc",
        "Mods/module.modulemap",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut bh = Vec::new();
    let mut mms = Vec::new();
    let mut sds = Vec::new();
    collect_flag_paths_from_fe_args(&args, cwd, &mut bh, &mut mms, &mut sds);
    assert!(sds.contains(&cwd.join("FwA")));
    assert!(sds.contains(&cwd.join("FwB")));
    assert!(sds.contains(&cwd.join("SysInc")));
    assert!(sds.contains(&cwd.join("QuoteInc")));
    assert!(mms.contains(&cwd.join("Mods/module.modulemap")));
}
