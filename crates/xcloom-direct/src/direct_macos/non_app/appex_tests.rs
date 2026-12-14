use super::*;

#[test]
fn resolve_stub_thin_lipo_fails_closed_when_fat_stub_needs_thinning_without_lipo() {
    let td = tempfile::tempdir().unwrap();
    let fat_stub = td.path().join("FatStub");
    // Mach-O FAT_CIGAM magic (0xCAFEBABE big-endian).
    fs::write(&fat_stub, [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]).unwrap();
    let thin_stub = td.path().join("ThinStub");
    // Mach-O MH_MAGIC_64 little-endian.
    fs::write(&thin_stub, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).unwrap();

    let mut target = ResolvedPbxTarget {
        name: "StickerExt".into(),
        ..Default::default()
    };
    target
        .build_settings
        .insert("THIN_PRODUCT_STUB_BINARY".into(), "YES".into());

    let err = resolve_stub_thin_lipo(
        &target,
        ApplePlatform::IosSimulator,
        &fat_stub,
        "arm64",
        None,
    )
    .expect_err("fat stub with THIN_PRODUCT_STUB_BINARY=YES and no lipo must return Err");
    assert!(
        err.to_string().contains("`lipo` was not found"),
        "unexpected error: {err:#}"
    );

    let lipo = PathBuf::from("/usr/bin/lipo");
    assert_eq!(
        resolve_stub_thin_lipo(
            &target,
            ApplePlatform::IosSimulator,
            &fat_stub,
            "arm64",
            Some(&lipo),
        )
        .unwrap(),
        Some(lipo.as_path())
    );
    assert_eq!(
        resolve_stub_thin_lipo(
            &target,
            ApplePlatform::IosSimulator,
            &thin_stub,
            "arm64",
            None,
        )
        .unwrap(),
        None
    );
}

#[test]
fn non_app_bundle_and_appex_targets_reconcile_stale_resources_across_incremental_builds() {
    use super::super::{build_non_app_target_direct, NonAppTargetBuildSpec};
    use crate::direct_macos::bundle::load_bundle_state;
    use crate::direct_macos::keys::{CasCounters, MacosDirectBuildOptions};
    use crate::direct_macos::spm_build::CompiledSpmGraphOut;
    use crate::direct_macos::DirectBuildCtx;
    use crate::pbxproj_build::{PbxProject, PbxResourceItem, PRODUCT_TYPE_RESOURCE_BUNDLE};
    use crate::spm_graph::StatHashCache;
    use std::sync::Mutex;
    use xcloom_sign::SigningMaterial;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let state_root = td.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&state_root).unwrap();

    let keep_src = repo.join("Keep.txt");
    let stale_src = repo.join("Obsolete.txt");
    fs::write(&keep_src, b"keep-v1").unwrap();
    fs::write(&stale_src, b"obsolete-v1").unwrap();

    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: td.path(),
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

    let mut opts = MacosDirectBuildOptions::new(repo.join("Demo.xcodeproj"), &work_dir, &cache_dir);
    opts.code_sign = false;
    let spm_compiled = CompiledSpmGraphOut::default();
    let built_deps = BTreeMap::new();
    let proj = PbxProject {
        source_root: repo.clone(),
        pbxproj_path: repo.join("Demo.xcodeproj/project.pbxproj"),
        ..Default::default()
    };

    // 1. Resource bundle target (`com.apple.product-type.bundle`): removing `Obsolete.txt` on the
    //    second build removes it from `MyRes.bundle/` while keeping `Keep.txt` and unrelated files.
    let mut res_target = ResolvedPbxTarget {
        id: "T_RES".into(),
        name: "MyRes".into(),
        product_name: "MyRes".into(),
        module_name: "MyRes".into(),
        product_type: PRODUCT_TYPE_RESOURCE_BUNDLE.into(),
        bundle_id: "com.example.myres".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        resources: vec![
            PbxResourceItem::BundleFile(keep_src.clone()),
            PbxResourceItem::BundleFile(stale_src.clone()),
        ],
        ..Default::default()
    };
    let (art1, _) = build_non_app_target_direct(
        &NonAppTargetBuildSpec {
            target: &res_target,
            proj: &proj,
            resolved_project_path: &opts.project_path,
            built_deps: &built_deps,
            spm_compiled: &spm_compiled,
            opts: &opts,
            signing_material: &SigningMaterial::AdHoc,
            effective_team_hint: "",
            candidate_profiles: &[],
            repo_min_dt: None,
            is_debug: true,
            state_root: &state_root,
            host_plugin_flags: &[],
            jobs_override: None,
        },
        &ctx,
    )
    .unwrap();
    let bundle_dir = art1.resource_bundle.expect("resource bundle output");
    assert!(bundle_dir.join("Keep.txt").is_file());
    assert!(bundle_dir.join("Obsolete.txt").is_file());
    fs::write(bundle_dir.join("ScriptExtra.txt"), b"script").unwrap();

    let state_path = state_root.join("bundle_MyRes.json");
    let saved_state = load_bundle_state(&state_path);
    assert!(
        saved_state
            .copied_app_resources
            .contains(&PathBuf::from("Obsolete.txt")),
        "resource bundle state must persist copied_app_resources: {:?}",
        saved_state.copied_app_resources
    );

    res_target.resources = vec![PbxResourceItem::BundleFile(keep_src.clone())];
    build_non_app_target_direct(
        &NonAppTargetBuildSpec {
            target: &res_target,
            proj: &proj,
            resolved_project_path: &opts.project_path,
            built_deps: &built_deps,
            spm_compiled: &spm_compiled,
            opts: &opts,
            signing_material: &SigningMaterial::AdHoc,
            effective_team_hint: "",
            candidate_profiles: &[],
            repo_min_dt: None,
            is_debug: true,
            state_root: &state_root,
            host_plugin_flags: &[],
            jobs_override: None,
        },
        &ctx,
    )
    .unwrap();
    assert!(
        !bundle_dir.join("Obsolete.txt").exists(),
        "stale resource must be removed from resource bundle on rebuild"
    );
    assert!(bundle_dir.join("Keep.txt").is_file());
    assert!(bundle_dir.join("ScriptExtra.txt").is_file());

    // 2. App extension target (sticker pack using stub binary so zero external tools are needed):
    //    removing `Obsolete.txt` on rebuild removes it from `Stickers.appex/` while keeping
    //    `Keep.txt` and unrelated files.
    let mut appex_target = ResolvedPbxTarget {
        id: "T_STICKER".into(),
        name: "Stickers".into(),
        product_name: "Stickers".into(),
        module_name: "Stickers".into(),
        product_type: "com.apple.product-type.app-extension.messages-sticker-pack".into(),
        bundle_id: "com.example.demo.stickers".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        generate_infoplist: true,
        resources: vec![
            PbxResourceItem::BundleFile(keep_src.clone()),
            PbxResourceItem::BundleFile(stale_src.clone()),
        ],
        ..Default::default()
    };
    let stub_path = resolve_product_stub_binary(&appex_target, &tc).unwrap();
    fs::create_dir_all(stub_path.parent().unwrap()).unwrap();
    // Thin 64-bit Mach-O magic so lipo thinning is not needed.
    fs::write(&stub_path, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).unwrap();

    let (ext1, _) = build_non_app_target_direct(
        &NonAppTargetBuildSpec {
            target: &appex_target,
            proj: &proj,
            resolved_project_path: &opts.project_path,
            built_deps: &built_deps,
            spm_compiled: &spm_compiled,
            opts: &opts,
            signing_material: &SigningMaterial::AdHoc,
            effective_team_hint: "",
            candidate_profiles: &[],
            repo_min_dt: None,
            is_debug: true,
            state_root: &state_root,
            host_plugin_flags: &[],
            jobs_override: None,
        },
        &ctx,
    )
    .unwrap();
    let appex_dir = ext1.appex_bundle.expect("appex bundle output");
    assert!(appex_dir.join("Keep.txt").is_file());
    assert!(appex_dir.join("Obsolete.txt").is_file());
    fs::write(appex_dir.join("ScriptExtra.txt"), b"script").unwrap();

    let appex_state = load_bundle_state(&state_root.join("Stickers.json"));
    assert!(
        appex_state
            .copied_app_resources
            .contains(&PathBuf::from("Obsolete.txt")),
        "appex bundle state must persist copied_app_resources: {:?}",
        appex_state.copied_app_resources
    );

    appex_target.resources = vec![PbxResourceItem::BundleFile(keep_src)];
    build_non_app_target_direct(
        &NonAppTargetBuildSpec {
            target: &appex_target,
            proj: &proj,
            resolved_project_path: &opts.project_path,
            built_deps: &built_deps,
            spm_compiled: &spm_compiled,
            opts: &opts,
            signing_material: &SigningMaterial::AdHoc,
            effective_team_hint: "",
            candidate_profiles: &[],
            repo_min_dt: None,
            is_debug: true,
            state_root: &state_root,
            host_plugin_flags: &[],
            jobs_override: None,
        },
        &ctx,
    )
    .unwrap();
    assert!(
        !appex_dir.join("Obsolete.txt").exists(),
        "stale resource must be removed from appex bundle on rebuild"
    );
    assert!(appex_dir.join("Keep.txt").is_file());
    assert!(appex_dir.join("ScriptExtra.txt").is_file());
}
