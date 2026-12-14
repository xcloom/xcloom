use super::*;

#[test]
fn lsp_resolve_bsp_argv0_uses_canonical_exe_for_gui_editors() {
    let td = tempfile::tempdir().unwrap();
    let homebrew_bin = td.path().join("opt/homebrew/bin");
    let sys_bin = td.path().join("usr/bin");
    fs::create_dir_all(&homebrew_bin).unwrap();
    fs::create_dir_all(&sys_bin).unwrap();

    let real_bin = homebrew_bin.join("xcloom");
    fs::write(&real_bin, b"bin").unwrap();
    let canon_real = fs::canonicalize(&real_bin).unwrap();

    // 1. Missing current_exe falls back to bare "xcloom".
    assert_eq!(
        resolve_bsp_argv0_with(None, None, GUI_SAFE_SYSTEM_PATH_DIRS),
        "xcloom"
    );

    // 2. Non-GUI-safe PATH dir (e.g. Homebrew / Cargo bin) writes canonical absolute path
    //    so GUI editors without interactive shell PATH never hit ENOENT.
    let hb_path = std::env::join_paths([&homebrew_bin]).unwrap();
    assert_eq!(
        resolve_bsp_argv0_with(
            Some(&real_bin),
            Some(hb_path.as_os_str()),
            GUI_SAFE_SYSTEM_PATH_DIRS
        ),
        canon_real.to_string_lossy()
    );

    // 3. Empty PATH writes canonical absolute path.
    assert_eq!(
        resolve_bsp_argv0_with(
            Some(&real_bin),
            Some(OsStr::new("")),
            GUI_SAFE_SYSTEM_PATH_DIRS
        ),
        canon_real.to_string_lossy()
    );

    // 4. Symlinked exe resolves to canonical path.
    #[cfg(unix)]
    {
        let link_dir = td.path().join("links");
        fs::create_dir_all(&link_dir).unwrap();
        let link_bin = link_dir.join("xcloom");
        std::os::unix::fs::symlink(&real_bin, &link_bin).unwrap();
        assert_eq!(
            resolve_bsp_argv0_with(Some(&link_bin), None, GUI_SAFE_SYSTEM_PATH_DIRS),
            canon_real.to_string_lossy()
        );
    }

    // 5. Bare "xcloom" is returned ONLY when first PATH match is in a GUI-safe system dir
    //    AND resolves to the exact same canonical binary.
    let sys_exe = sys_bin.join("xcloom");
    fs::write(&sys_exe, b"sysbin").unwrap();
    let canon_sys = fs::canonicalize(&sys_exe).unwrap();
    let sys_dir_str = sys_bin.to_string_lossy().into_owned();
    let sys_path = std::env::join_paths([&sys_bin]).unwrap();
    assert_eq!(
        resolve_bsp_argv0_with(
            Some(&sys_exe),
            Some(sys_path.as_os_str()),
            &[sys_dir_str.as_str()]
        ),
        "xcloom"
    );

    // 6. If a different binary shadows `xcloom` earlier on PATH, write canonical absolute path.
    let shadowed_path = std::env::join_paths([&homebrew_bin, &sys_bin]).unwrap();
    assert_eq!(
        resolve_bsp_argv0_with(
            Some(&sys_exe),
            Some(shadowed_path.as_os_str()),
            &[sys_dir_str.as_str()]
        ),
        canon_sys.to_string_lossy()
    );

    // 7. Existing XCLoom buildServer.json with absolute argv[0] is still recognized as XCLoom.
    let abs_json = json!({
        "name": "custom",
        "argv": [canon_real.to_string_lossy(), "bsp", "--root", "/tmp/app"]
    })
    .to_string();
    assert!(is_xcloom_build_server_json(&abs_json));
}

#[test]
fn lsp_build_server_json_aligns_index_store_with_direct_engine_derived_data() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("AlignedApp");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("Package.swift"), "// swift-tools-version:5.9\n").unwrap();
    let canon = fs::canonicalize(&repo).unwrap();
    let expected_repo_id = xcloom_core::config::repo_id_for_dir(&canon);

    let res = generate_lsp_configs(&repo, true).unwrap();
    let idx = res["buildServer"]["indexStorePath"].as_str().unwrap();
    assert!(
        idx.ends_with("Index.noindex/DataStore"),
        "expected Index.noindex/DataStore suffix, got {idx}"
    );
    // Either XCLOOM_LOCAL_DERIVED_DATA_DIR/direct-build or <cache_root>/derived-data/<repo_id>/direct-build.
    assert!(
        idx.contains(&format!("derived-data/{expected_repo_id}/direct-build/"))
            || std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
                .ok()
                .is_some_and(|dd| !dd.trim().is_empty() && idx.contains("direct-build/")),
        "expected Direct Engine derived-data path in indexStorePath, got {idx}"
    );
}

#[test]
fn lsp_without_project_fails_and_writes_nothing() {
    let td = tempfile::tempdir().unwrap();
    for write in [true, false] {
        let err = run_lsp_cmd(td.path(), write, false, false).unwrap_err();
        assert_eq!(crate::output::error_code(&err), "project_not_found");
        assert_eq!(crate::output::error_exit_code(&err), 1);
        let msg = crate::output::render_error_message(&err);
        assert!(
            msg.starts_with("no Xcode project, workspace, Package.swift or project.yml in "),
            "{msg}"
        );
        assert!(msg.contains("xcloom lsp --repo path/to/App"), "{msg}");
    }
    let left: Vec<_> = fs::read_dir(td.path()).unwrap().collect();
    assert!(
        left.is_empty(),
        "lsp wrote into a directory with no project: {left:?}"
    );
}
