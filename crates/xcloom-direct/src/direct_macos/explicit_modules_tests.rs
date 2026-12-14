use super::*;

fn sample_scan_json(work_prefix: &str, sdk_prefix: &str, mc_prefix: &str) -> String {
    serde_json::json!({
        "mainModuleName": "DemoApp",
        "modules": [
            { "swift": "DemoApp" },
            {
                "modulePath": "DemoApp.swiftmodule",
                "sourceFiles": [format!("{work_prefix}/Sources/Main.swift")],
                "directDependencies": [
                    { "swift": "Foundation" },
                    { "swift": "Swift" },
                    { "swiftPrebuiltExternal": "CoreKit" },
                    { "clang": "CHelp" }
                ],
                "details": {
                    "swift": {
                        "commandLine": ["-disable-cross-import-overlay-search"],
                        "contextHash": "MAINHASH1",
                        "isFramework": false
                    }
                }
            },
            { "swift": "Foundation" },
            {
                "modulePath": format!("{mc_prefix}/Foundation-AAA.swiftmodule"),
                "sourceFiles": [],
                "directDependencies": [
                    { "swift": "Swift" },
                    { "clang": "DarwinC" }
                ],
                "details": {
                    "swift": {
                        "moduleInterfacePath": format!("{sdk_prefix}/System/Library/Frameworks/Foundation.framework/Modules/Foundation.swiftmodule/arm64e-apple-macos.swiftinterface"),
                        "commandLine": [
                            "-frontend", "-compile-module-from-interface",
                            "-target", "arm64-apple-macosx14.0",
                            "-sdk", sdk_prefix,
                            "-swift-module-file=Swift=".to_string() + &format!("{mc_prefix}/Swift-BBB.swiftmodule"),
                            "-Xcc", format!("-fmodule-file=DarwinC={mc_prefix}/DarwinC-CCC.pcm"),
                            "-o", format!("{mc_prefix}/Foundation-AAA.swiftmodule")
                        ],
                        "contextHash": "AAA",
                        "isFramework": true
                    }
                }
            },
            { "swift": "Swift" },
            {
                "modulePath": format!("{mc_prefix}/Swift-BBB.swiftmodule"),
                "sourceFiles": [],
                "directDependencies": [{ "clang": "SwiftShims" }],
                "details": {
                    "swift": {
                        "moduleInterfacePath": format!("{sdk_prefix}/usr/lib/swift/Swift.swiftmodule/arm64e-apple-macos.swiftinterface"),
                        "commandLine": [
                            "-frontend", "-compile-module-from-interface",
                            "-sdk", sdk_prefix,
                            "-Xcc", format!("-fmodule-file=SwiftShims={mc_prefix}/SwiftShims-DDD.pcm"),
                            "-o", format!("{mc_prefix}/Swift-BBB.swiftmodule")
                        ],
                        "contextHash": "BBB",
                        "isFramework": false
                    }
                }
            },
            { "swiftPrebuiltExternal": "CoreKit" },
            {
                "modulePath": format!("{work_prefix}/build/CoreKit.swiftmodule"),
                "sourceFiles": [],
                "directDependencies": [{ "swift": "Swift" }],
                "details": {
                    "swiftPrebuiltExternal": {
                        "compiledModulePath": format!("{work_prefix}/build/CoreKit.swiftmodule"),
                        "isFramework": false
                    }
                }
            },
            { "clang": "DarwinC" },
            {
                "modulePath": format!("{mc_prefix}/DarwinC-CCC.pcm"),
                "sourceFiles": [format!("{sdk_prefix}/usr/include/darwin.h")],
                "directDependencies": [],
                "details": {
                    "clang": {
                        "moduleMapPath": format!("{sdk_prefix}/usr/include/module.modulemap"),
                        "contextHash": "CCC",
                        "commandLine": [
                            "-frontend", "-emit-pcm", "-module-name", "DarwinC",
                            "-o", format!("{mc_prefix}/DarwinC-CCC.pcm"),
                            "-sdk", sdk_prefix
                        ]
                    }
                }
            },
            { "clang": "SwiftShims" },
            {
                "modulePath": format!("{mc_prefix}/SwiftShims-DDD.pcm"),
                "sourceFiles": [format!("{sdk_prefix}/usr/lib/swift/shims/module.modulemap")],
                "directDependencies": [],
                "details": {
                    "clang": {
                        "moduleMapPath": format!("{sdk_prefix}/usr/lib/swift/shims/module.modulemap"),
                        "contextHash": "DDD",
                        "commandLine": [
                            "-frontend", "-emit-pcm", "-module-name", "SwiftShims",
                            "-o", format!("{mc_prefix}/SwiftShims-DDD.pcm"),
                            "-sdk", sdk_prefix
                        ]
                    }
                }
            },
            { "clang": "CHelp" },
            {
                "modulePath": format!("{mc_prefix}/CHelp-EEE.pcm"),
                "sourceFiles": [
                    format!("{work_prefix}/cm/module.modulemap"),
                    format!("{work_prefix}/cm/chelp.h")
                ],
                "directDependencies": [{ "clang": "DarwinC" }],
                "details": {
                    "clang": {
                        "moduleMapPath": format!("{work_prefix}/cm/module.modulemap"),
                        "contextHash": "EEE",
                        "commandLine": [
                            "-frontend", "-emit-pcm", "-module-name", "CHelp",
                            "-o", format!("{mc_prefix}/CHelp-EEE.pcm"),
                            "-Xcc", format!("-fmodule-file=DarwinC={mc_prefix}/DarwinC-CCC.pcm"),
                            "-Xcc", format!("-fmodule-map-file={work_prefix}/cm/module.modulemap")
                        ]
                    }
                }
            }
        ]
    })
    .to_string()
}

#[test]
fn parses_scan_dependencies_graph_and_topologically_orders_nodes() {
    let json = sample_scan_json("/tmp/wt1", "/Xcode/MacOSX.sdk", "/tmp/scan-mc1");
    let graph = parse_scan_dependencies_json(&json).expect("valid graph must parse");
    assert_eq!(graph.main_module_name, "DemoApp");
    assert_eq!(
        graph.main_command_line,
        vec!["-disable-cross-import-overlay-search".to_string()]
    );
    assert_eq!(graph.topo_order.len(), 6);
    assert!(
        !graph
            .topo_order
            .contains(&ExplicitModuleId::Swift("DemoApp".into())),
        "main module must be excluded from dependency topo_order"
    );
    let pos = |id: ExplicitModuleId| {
        graph
            .topo_order
            .iter()
            .position(|x| x == &id)
            .unwrap_or_else(|| panic!("missing {id:?}"))
    };
    assert!(
        pos(ExplicitModuleId::Clang("SwiftShims".into()))
            < pos(ExplicitModuleId::Swift("Swift".into()))
    );
    assert!(
        pos(ExplicitModuleId::Clang("DarwinC".into()))
            < pos(ExplicitModuleId::Swift("Foundation".into()))
    );
    assert!(
        pos(ExplicitModuleId::Swift("Swift".into()))
            < pos(ExplicitModuleId::Swift("Foundation".into()))
    );
    assert!(
        pos(ExplicitModuleId::Swift("Swift".into()))
            < pos(ExplicitModuleId::SwiftPrebuiltExternal("CoreKit".into()))
    );
    assert!(
        pos(ExplicitModuleId::Clang("DarwinC".into()))
            < pos(ExplicitModuleId::Clang("CHelp".into()))
    );
}

#[test]
fn detects_cycle_in_dependency_graph() {
    let cyclic = serde_json::json!({
        "mainModuleName": "App",
        "modules": [
            { "swift": "App" },
            {
                "modulePath": "App.swiftmodule",
                "directDependencies": [{ "swift": "ModA" }],
                "details": { "swift": { "commandLine": [], "contextHash": "0", "isFramework": false } }
            },
            { "swift": "ModA" },
            {
                "modulePath": "/mc/ModA.swiftmodule",
                "directDependencies": [{ "swift": "ModB" }],
                "details": { "swift": { "commandLine": [], "contextHash": "A", "isFramework": false } }
            },
            { "swift": "ModB" },
            {
                "modulePath": "/mc/ModB.swiftmodule",
                "directDependencies": [{ "swift": "ModA" }],
                "details": { "swift": { "commandLine": [], "contextHash": "B", "isFramework": false } }
            }
        ]
    })
    .to_string();
    let err = parse_scan_dependencies_json(&cyclic)
        .expect_err("cyclic graph must fail cleanly")
        .to_string();
    assert!(err.contains("cycle detected"), "unexpected error: {err}");
}

#[test]
fn cas_keys_are_stable_across_worktrees_and_invalidate_on_header_or_sdk_change() {
    let td = tempfile::tempdir().unwrap();
    let wt1 = td.path().join("worktree-alpha");
    let wt2 = td.path().join("worktree-beta");
    let mc1 = td.path().join("mc-1");
    let mc2 = td.path().join("mc-2");
    let cas = td.path().join("cas");
    for w in [&wt1, &wt2] {
        fs::create_dir_all(w.join("cm")).unwrap();
        fs::create_dir_all(w.join("build")).unwrap();
        fs::write(
            w.join("cm/module.modulemap"),
            "module CHelp { header \"chelp.h\" }\n",
        )
        .unwrap();
        fs::write(w.join("cm/chelp.h"), "int c_magic(void);\n").unwrap();
        fs::write(w.join("build/CoreKit.swiftmodule"), b"COREKIT_BIN_V1").unwrap();
    }
    let sdk = Path::new("/Xcode/MacOSX.sdk");
    let tc_usr = Path::new("/Xcode/Toolchains/XcodeDefault.xctoolchain/usr");
    let dev = Path::new("/Xcode");
    let tc_key = ExplicitModuleToolchainKey {
        xcode_product_build: "17A100".into(),
        sdk_build_version: "26A100".into(),
        swift_version: "Apple Swift version 6.4".into(),
        clang_version: "Apple clang version 21.0".into(),
    };

    let g1 = parse_scan_dependencies_json(&sample_scan_json(
        &wt1.display().to_string(),
        &sdk.display().to_string(),
        &mc1.display().to_string(),
    ))
    .unwrap();
    let n1 = ExplicitModulePathNormalizer::from_roots(&ExplicitModulePathRoots {
        sdk_path: sdk,
        toolchain_usr_dir: tc_usr,
        developer_dir: dev,
        source_root: &wt1,
        repo_root: None,
        work_root: None,
        cache_dir: &cas,
        global_cache_dir: None,
        scan_mc_dir: &mc1,
    });
    let k1 = compute_explicit_module_cas_keys(&g1, &tc_key, &n1, None).unwrap();

    let g2 = parse_scan_dependencies_json(&sample_scan_json(
        &wt2.display().to_string(),
        &sdk.display().to_string(),
        &mc2.display().to_string(),
    ))
    .unwrap();
    let n2 = ExplicitModulePathNormalizer::from_roots(&ExplicitModulePathRoots {
        sdk_path: sdk,
        toolchain_usr_dir: tc_usr,
        developer_dir: dev,
        source_root: &wt2,
        repo_root: None,
        work_root: None,
        cache_dir: &cas,
        global_cache_dir: None,
        scan_mc_dir: &mc2,
    });
    let k2 = compute_explicit_module_cas_keys(&g2, &tc_key, &n2, None).unwrap();

    assert_eq!(
        k1.keys, k2.keys,
        "all explicit module CAS keys must match identically across different worktrees and scan module cache dirs"
    );
    assert_eq!(
        k1.is_sdk_only
            .get(&ExplicitModuleId::Swift("Foundation".into())),
        Some(&true)
    );
    assert_eq!(
        k1.is_sdk_only.get(&ExplicitModuleId::Clang("CHelp".into())),
        Some(&false)
    );

    // Editing a local C header in wt2 MUST invalidate CHelp's key while preserving SDK keys.
    fs::write(wt2.join("cm/chelp.h"), "int c_magic(int x);\n").unwrap();
    let k2_edited = compute_explicit_module_cas_keys(&g2, &tc_key, &n2, None).unwrap();
    assert_ne!(
        k2_edited.keys[&ExplicitModuleId::Clang("CHelp".into())],
        k1.keys[&ExplicitModuleId::Clang("CHelp".into())],
        "editing local header must invalidate Clang PCM CAS key"
    );
    assert_eq!(
        k2_edited.keys[&ExplicitModuleId::Swift("Foundation".into())],
        k1.keys[&ExplicitModuleId::Swift("Foundation".into())],
        "editing unrelated local header must not invalidate SDK Foundation key"
    );

    // Bumping SDK build version MUST invalidate SDK module keys.
    let mut tc_key_new = tc_key.clone();
    tc_key_new.sdk_build_version = "26B200".into();
    let k1_new_sdk = compute_explicit_module_cas_keys(&g1, &tc_key_new, &n1, None).unwrap();
    assert_ne!(
        k1_new_sdk.keys[&ExplicitModuleId::Swift("Foundation".into())],
        k1.keys[&ExplicitModuleId::Swift("Foundation".into())],
        "SDK build version change must invalidate SDK explicit module keys"
    );
}

#[test]
fn generates_explicit_swift_module_map_and_driver_wrapped_args() {
    let json = sample_scan_json("/tmp/wt1", "/Xcode/MacOSX.sdk", "/tmp/mc1");
    let graph = parse_scan_dependencies_json(&json).unwrap();
    let mut mat = BTreeMap::new();
    mat.insert(
        ExplicitModuleId::Swift("Swift".into()),
        PathBuf::from("/cas/Swift-111.swiftmodule"),
    );
    mat.insert(
        ExplicitModuleId::Swift("Foundation".into()),
        PathBuf::from("/cas/Foundation-222.swiftmodule"),
    );
    mat.insert(
        ExplicitModuleId::SwiftPrebuiltExternal("CoreKit".into()),
        PathBuf::from("/tmp/wt1/build/CoreKit.swiftmodule"),
    );
    mat.insert(
        ExplicitModuleId::Clang("DarwinC".into()),
        PathBuf::from("/cas/DarwinC-333.pcm"),
    );

    let entries = build_explicit_swift_module_map_entries(&graph, &mat);
    assert_eq!(
        entries.len(),
        3,
        "only Swift and swiftPrebuiltExternal belong in Swift map"
    );
    let fdn = entries
        .iter()
        .find(|e| e.module_name == "Foundation")
        .unwrap();
    assert!(fdn.is_framework);
    assert_eq!(fdn.module_path, "/cas/Foundation-222.swiftmodule");

    let fe_args = vec![
        "-disable-implicit-swift-modules".to_string(),
        "-explicit-swift-module-map-file".to_string(),
        "/work/map.json".to_string(),
        "-Xcc".to_string(),
        "-fno-implicit-modules".to_string(),
    ];
    let drv = frontend_explicit_args_to_driver_args(&fe_args);
    assert_eq!(
        drv,
        vec![
            "-Xfrontend",
            "-disable-implicit-swift-modules",
            "-Xfrontend",
            "-explicit-swift-module-map-file",
            "-Xfrontend",
            "/work/map.json",
            "-Xcc",
            "-fno-implicit-modules",
        ]
    );
}

#[test]
fn swift_overlay_dependencies_affect_cas_keys_sdk_only_and_transitive_swift_map() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("wt");
    let mc = td.path().join("mc");
    let cas = td.path().join("cas");
    fs::create_dir_all(wt.join("overlay")).unwrap();
    let ov_iface = wt.join("overlay/_OverlayMod.swiftinterface");
    fs::write(&ov_iface, "public func overlayV1() -> Int\n").unwrap();

    let sdk = Path::new("/Xcode/MacOSX.sdk");
    let tc_usr = Path::new("/Xcode/Toolchains/XcodeDefault.xctoolchain/usr");
    let dev = Path::new("/Xcode");
    let scan = serde_json::json!({
        "mainModuleName": "App",
        "modules": [
            { "swift": "App" },
            {
                "modulePath": "App.swiftmodule",
                "directDependencies": [{ "swift": "HostMod" }],
                "details": { "swift": { "commandLine": [], "contextHash": "0", "isFramework": false } }
            },
            { "swift": "HostMod" },
            {
                "modulePath": format!("{}/HostMod.swiftmodule", mc.display()),
                "sourceFiles": [format!("{}/HostMod.swiftinterface", sdk.display())],
                "directDependencies": [],
                "details": {
                    "swift": {
                        "moduleInterfacePath": format!("{}/HostMod.swiftinterface", sdk.display()),
                        "commandLine": ["-frontend", "-compile-module-from-interface"],
                        "contextHash": "H",
                        "isFramework": true,
                        "swiftOverlayDependencies": [{ "swift": "_OverlayMod" }]
                    }
                }
            },
            { "swift": "_OverlayMod" },
            {
                "modulePath": format!("{}/_OverlayMod.swiftmodule", mc.display()),
                "sourceFiles": [ov_iface.display().to_string()],
                "directDependencies": [],
                "details": {
                    "swift": {
                        "moduleInterfacePath": ov_iface.display().to_string(),
                        "commandLine": ["-frontend", "-compile-module-from-interface"],
                        "contextHash": "O",
                        "isFramework": false
                    }
                }
            }
        ]
    })
    .to_string();

    let graph = parse_scan_dependencies_json(&scan).unwrap();
    let norm = ExplicitModulePathNormalizer::from_roots(&ExplicitModulePathRoots {
        sdk_path: sdk,
        toolchain_usr_dir: tc_usr,
        developer_dir: dev,
        source_root: &wt,
        repo_root: None,
        work_root: None,
        cache_dir: &cas,
        global_cache_dir: None,
        scan_mc_dir: &mc,
    });
    let tc_key = ExplicitModuleToolchainKey {
        xcode_product_build: "17A100".into(),
        sdk_build_version: "26A100".into(),
        swift_version: "6.4".into(),
        clang_version: "21.0".into(),
    };
    let k1 = compute_explicit_module_cas_keys(&graph, &tc_key, &norm, None).unwrap();
    assert_eq!(
        k1.is_sdk_only.get(&ExplicitModuleId::Swift("HostMod".into())),
        Some(&false),
        "HostMod depending on user overlay via swiftOverlayDependencies must NOT be marked is_sdk_only"
    );

    // Editing the overlay interface MUST change HostMod's CAS key!
    fs::write(&ov_iface, "public func overlayV2() -> Int\n").unwrap();
    let k2 = compute_explicit_module_cas_keys(&graph, &tc_key, &norm, None).unwrap();
    assert_ne!(
        k1.keys[&ExplicitModuleId::Swift("HostMod".into())],
        k2.keys[&ExplicitModuleId::Swift("HostMod".into())],
        "overlay change MUST invalidate dependent Swift node CAS key"
    );

    // Transitive Swift module map for HostMod MUST include `_OverlayMod`!
    let mut mat = BTreeMap::new();
    mat.insert(
        ExplicitModuleId::Swift("HostMod".into()),
        PathBuf::from("/cas/HostMod.swiftmodule"),
    );
    mat.insert(
        ExplicitModuleId::Swift("_OverlayMod".into()),
        PathBuf::from("/cas/_OverlayMod.swiftmodule"),
    );
    let map_entries = collect_transitive_swift_map_for_node(
        &ExplicitModuleId::Swift("HostMod".into()),
        &graph,
        &mat,
    );
    assert!(
        map_entries.iter().any(|e| e.module_name == "_OverlayMod"),
        "collect_transitive_swift_map_for_node must include swiftOverlayDependencies: {map_entries:?}"
    );
}

#[test]
fn normalizer_enforces_path_boundaries_longest_first_and_repo_root() {
    let sdk = Path::new("/Xcode/MacOSX.sdk");
    let tc_usr = Path::new("/Xcode/Toolchains/XcodeDefault.xctoolchain/usr");
    let dev = Path::new("/Xcode");
    let repo = Path::new("/work/monorepo");
    let src = Path::new("/work/monorepo/app");
    let work_inside_src = Path::new("/work/monorepo/app/build");
    let cas = Path::new("/cache/cas");
    let mc = Path::new("/tmp/scan-mc");

    let norm = ExplicitModulePathNormalizer::from_roots(&ExplicitModulePathRoots {
        sdk_path: sdk,
        toolchain_usr_dir: tc_usr,
        developer_dir: dev,
        source_root: src,
        repo_root: Some(repo),
        work_root: Some(work_inside_src),
        cache_dir: cas,
        global_cache_dir: None,
        scan_mc_dir: mc,
    });

    // Sibling prefix `/work/monorepo/app-kit` MUST NOT be mangled to `@src-kit`!
    assert_eq!(
        norm.normalize_str("-I/work/monorepo/app-kit/include"),
        "-I@repo/app-kit/include"
    );
    assert_eq!(
        norm.normalize_str("/work/monorepo/app-kit/Foo.swift"),
        "@repo/app-kit/Foo.swift"
    );
    // Unrelated sibling outside repo `/work/monorepo-other/Bar.h` stays untouched!
    assert_eq!(
        norm.normalize_str("-I/work/monorepo-other/Bar.h"),
        "-I/work/monorepo-other/Bar.h"
    );
    // Nested work_root inside source_root MUST match longest prefix `@work` before `@src`!
    assert_eq!(
        norm.normalize_str("-fmodule-map-file=/work/monorepo/app/build/out/module.modulemap"),
        "-fmodule-map-file=@work/out/module.modulemap"
    );
    // Exact source_root path and subpath match `@src`!
    assert_eq!(
        norm.normalize_str("-I/work/monorepo/app/Sources"),
        "-I@src/Sources"
    );
    // Sibling local SPM package under repo_root normalizes to `@repo/...`!
    assert_eq!(
        norm.normalize_str("/work/monorepo/SharedKit/Sources/Api.swift"),
        "@repo/SharedKit/Sources/Api.swift"
    );
}

#[test]
fn bridging_pch_cache_hits_invalidates_on_transitive_header_and_pcm_filename_change() {
    use std::sync::atomic::AtomicUsize;

    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("src");
    let target_dir = td.path().join("explicit-target");
    let cache_dir = td.path().join("explicit-cache").join("bridging-pch");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    let sub_hdr = src_dir.join("SubTypes.h");
    let bridging_hdr = src_dir.join("App-Bridging-Header.h");
    fs::write(&sub_hdr, "typedef int my_val_t;\n").unwrap();
    fs::write(&bridging_hdr, "#import \"SubTypes.h\"\n").unwrap();

    let tc_key = ExplicitModuleToolchainKey {
        xcode_product_build: "17A100".into(),
        sdk_build_version: "26A100".into(),
        swift_version: "Apple Swift version 6.4".into(),
        clang_version: "Apple clang version 21.0".into(),
    };
    let pch_out = target_dir.join("bridging.pch");
    let make_pch_args = |pcm_name: &str| {
        vec![
            "-frontend".to_string(),
            "-emit-pch".to_string(),
            "-target".to_string(),
            "arm64-apple-ios18.0-simulator".to_string(),
            "-Xcc".to_string(),
            format!("-fmodule-file=Darwin={}/{pcm_name}", target_dir.display()),
            bridging_hdr.display().to_string(),
            "-o".to_string(),
            pch_out.display().to_string(),
        ]
    };

    let invocations = AtomicUsize::new(0);
    let run_mock_emit_pch = |args: &[String]| -> Result<()> {
        let n = invocations.fetch_add(1, Ordering::SeqCst) + 1;
        let mut out_path: Option<PathBuf> = None;
        let mut dep_path: Option<PathBuf> = None;
        let mut i = 0usize;
        while i < args.len() {
            if args[i] == "-o" {
                out_path = args.get(i + 1).map(PathBuf::from);
                i += 2;
                continue;
            }
            if args[i] == "-emit-dependencies-path" {
                dep_path = args.get(i + 1).map(PathBuf::from);
                i += 2;
                continue;
            }
            i += 1;
        }
        let out_p = out_path.expect("missing -o in mock emit-pch args");
        let dep_p = dep_path.expect("missing -emit-dependencies-path in mock emit-pch args");
        fs::write(&out_p, format!("PCH-BYTES-BUILD-{n}")).unwrap();
        let dep_text = format!(
            "{}: \\\n  {} \\\n  {}\n",
            out_p.display(),
            bridging_hdr.display(),
            sub_hdr.display()
        );
        fs::write(&dep_p, dep_text).unwrap();
        Ok(())
    };

    let pcm_v1_args = make_pch_args("Darwin-1111111111111111.pcm");
    let req_v1 = BridgingPchRequest {
        bridging_header_path: &bridging_hdr,
        pch_args: &pcm_v1_args,
        pch_out: &pch_out,
        compile_cwd: &src_dir,
        target_explicit_dir: &target_dir,
        bridging_cache_dir: &cache_dir,
        tc_key: &tc_key,
        normalizer: None,
    };

    // 1. Cold build -> MISS, compiles and populates `<key>.pch` + `<key>.deps.json`.
    let r1 = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
    assert_eq!(r1, BridgingPchOutcome::Miss(pch_out.clone()));
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-1");

    // Temp `.d` file must have been cleaned up.
    let leftover_d: Vec<_> = fs::read_dir(&target_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("d"))
        .collect();
    assert!(leftover_d.is_empty(), "temp .d file must be cleaned up");

    // 2. Second build with unchanged bridging header & transitive header -> HIT (skips compiler!).
    let _ = fs::remove_file(&pch_out);
    let r2 = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
    assert_eq!(r2, BridgingPchOutcome::Hit(pch_out.clone()));
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        1,
        "unchanged bridging & transitive headers must hit cache without recompiling"
    );
    assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-1");

    // Mutating output `bridging.pch` MUST NOT mutate the cached `.pch` (copy, not hardlink).
    fs::write(&pch_out, "MUTATED-LOCAL-COPY").unwrap();
    let r2b = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
    assert_eq!(r2b, BridgingPchOutcome::Hit(pch_out.clone()));
    assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-1");

    // 3. Editing a transitively `#import`ed header MUST invalidate cached `.pch` & recompile!
    fs::write(&sub_hdr, "typedef long my_val_t;\n").unwrap();
    let r3 = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
    assert_eq!(r3, BridgingPchOutcome::Miss(pch_out.clone()));
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        2,
        "editing transitive header must invalidate bridging PCH cache"
    );
    assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-2");

    // Next build after transitive header edit hits the newly updated cache entry!
    let r3b = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
    assert_eq!(r3b, BridgingPchOutcome::Hit(pch_out.clone()));
    assert_eq!(invocations.load(Ordering::SeqCst), 2);
    assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-2");

    // 4. Changing a materialized Clang PCM filename in `-fmodule-file=` MUST change the cache
    //    key and trigger re-compilation!
    let pcm_v2_args = make_pch_args("Darwin-2222222222222222.pcm");
    let bh_sha = sha256_file_hex(&bridging_hdr).unwrap();
    let k1 = compute_bridging_pch_cache_key(&tc_key, &pcm_v1_args, &bh_sha, None);
    let k2 = compute_bridging_pch_cache_key(&tc_key, &pcm_v2_args, &bh_sha, None);
    assert_ne!(
        k1, k2,
        "changing materialized PCM filename in -fmodule-file= must change cache key"
    );

    let req_v2 = BridgingPchRequest {
        pch_args: &pcm_v2_args,
        ..req_v1
    };
    let r4 = compile_or_restore_bridging_pch(&req_v2, &run_mock_emit_pch).unwrap();
    assert_eq!(r4, BridgingPchOutcome::Miss(pch_out.clone()));
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        3,
        "PCM filename change must miss cache and trigger recompilation"
    );
    assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-3");
}
