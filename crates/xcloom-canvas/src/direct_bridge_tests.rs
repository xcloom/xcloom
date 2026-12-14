use super::*;

fn request() -> HotPatchCompileRequest {
    HotPatchCompileRequest {
        swift_file: PathBuf::from("/wt/App/Card.swift"),
        module_name: "App".into(),
        output_dir: PathBuf::from("/wt/patches"),
        patch_gen: 3,
        sdk_path: None,
        target_triple: None,
        extra_swift_flags: Vec::new(),
        control_port: Some(8790),
    }
}

#[test]
fn a_failed_rebuild_reports_errors_and_names_no_dylib() {
    let res = rebuilt_result(
        Err(anyhow::anyhow!(
            "/wt/App/Card.swift:3:5: error: cannot find 'Txt' in scope"
        )),
        "stored property layout changed",
        &request(),
        Path::new("/wt"),
        Path::new("/wt/patches/xcloom_patch_v3.dylib"),
        Instant::now(),
        &StoredLayoutCheck::default(),
    );
    assert!(!res.succeeded && !res.reloaded && !res.relaunch_required());
    assert!(
        res.dylib_path.as_os_str().is_empty(),
        "no patch file was built"
    );
    assert!(!res.diagnostics.is_empty());
}

#[test]
fn relaunch_required_is_read_from_the_remote_status() {
    let mut res = rebuilt_result(
        Err(anyhow::anyhow!("x")),
        "r",
        &request(),
        Path::new("/wt"),
        Path::new("/wt/p.dylib"),
        Instant::now(),
        &StoredLayoutCheck::default(),
    );
    res.remote_status =
        Some(serde_json::json!({"relaunch_required": true, "app_path": "/b/App.app"}));
    assert!(res.relaunch_required());
    res.remote_status = Some(serde_json::json!({"relaunch_required": false}));
    assert!(!res.relaunch_required());
    res.remote_status = None;
    assert!(!res.relaunch_required());
}

#[cfg(target_os = "macos")]
#[test]
fn canvas_hot_index_discovery_prefers_matching_platform_over_tagged_ios_variant() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("repo");
    let node_dir = td.path().join("node/direct-build");
    let dd = td.path().join("dd");
    fs::create_dir_all(&wt).unwrap();
    let canon_wt = fs::canonicalize(&wt).unwrap();

    let hot_v = xcloom_direct::BuildVariant::hot_ready_only();
    let tagged_v = xcloom_direct::BuildVariant::preview(true, true);
    let hot_dir = xcloom_direct::direct_build_work_dir(&dd, &hot_v);
    let tagged_dir = xcloom_direct::direct_build_work_dir(&dd, &tagged_v);
    fs::create_dir_all(&hot_dir).unwrap();
    fs::create_dir_all(&tagged_dir).unwrap();

    let write_idx = |dir: &Path, platform: &str, variant: xcloom_direct::BuildVariant| {
        let idx = DirectHotIndex {
            version: 1,
            source_root: canon_wt.clone(),
            default_platform: platform.to_string(),
            variant,
            targets: vec![xcloom_direct::DirectHotTargetEntry {
                target_name: "Demo".into(),
                module_name: "Demo".into(),
                platform: platform.to_string(),
                hot_ready: variant.hot_ready,
                ..xcloom_direct::DirectHotTargetEntry::default()
            }],
            ..DirectHotIndex::default()
        };
        fs::write(
            dir.join("hot-index.json"),
            serde_json::to_vec(&idx).unwrap(),
        )
        .unwrap();
    };

    write_idx(&tagged_dir, "ios", tagged_v);
    write_idx(&hot_dir, "ios-simulator", hot_v);

    let (picked_sim, _) = find_existing_hot_index_work_dir_in_dd_roots(
        &wt,
        &node_dir,
        std::slice::from_ref(&dd),
        ApplePlatform::IosSimulator,
    )
    .expect("matching ios-simulator index");
    assert_eq!(picked_sim, hot_dir);

    let (picked_ios, _) = find_existing_hot_index_work_dir_in_dd_roots(
        &wt,
        &node_dir,
        std::slice::from_ref(&dd),
        ApplePlatform::Ios,
    )
    .expect("matching ios index");
    assert_eq!(picked_ios, tagged_dir);
}
