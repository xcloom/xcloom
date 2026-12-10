use super::*;
use std::io::Cursor;

fn frame(v: &Value) -> Vec<u8> {
    let mut buf = Vec::new();
    write_lsp_frame(&mut buf, v).unwrap();
    buf
}

fn write_test_swift_xcodeproj(root: &Path) -> (PathBuf, PathBuf) {
    fs::create_dir_all(root.join("DemoApp.xcodeproj")).unwrap();
    fs::create_dir_all(root.join("Sources/Include")).unwrap();
    let main_swift = root.join("Sources/Main.swift");
    let helper_swift = root.join("Sources/Helper.swift");
    fs::write(&main_swift, "import Foundation\nprint(helper())\n").unwrap();
    fs::write(&helper_swift, "func helper() -> Int { 42 }\n").unwrap();
    fs::write(root.join("Sources/Include/bridge.h"), "#define DEMO_H 1\n").unwrap();

    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		F_MAIN = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = SOURCE_ROOT; };
		F_HELPER = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Helper.swift; sourceTree = SOURCE_ROOT; };
		BF_MAIN = {isa = PBXBuildFile; fileRef = F_MAIN; };
		BF_HELPER = {isa = PBXBuildFile; fileRef = F_HELPER; };
		PH_SRC = {isa = PBXSourcesBuildPhase; files = (BF_MAIN, BF_HELPER); };
		C_DBG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = DemoApp;
				PRODUCT_MODULE_NAME = DemoApp;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
				SDKROOT = iphoneos;
				SUPPORTED_PLATFORMS = "iphonesimulator iphoneos";
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 6.0;
				SWIFT_STRICT_CONCURRENCY = complete;
				SWIFT_APPROACHABLE_CONCURRENCY = YES;
				SWIFT_OBJC_INTEROP_MODE = objcxx;
				SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEBUG DEMO_FLAG";
				HEADER_SEARCH_PATHS = ("$(SRCROOT)/Sources/Include");
				FRAMEWORK_SEARCH_PATHS = ("$(SRCROOT)/Frameworks");
			};
		};
		CL_APP = {isa = XCConfigurationList; buildConfigurations = (C_DBG); defaultConfigurationName = Debug; };
		T_APP = {
			isa = PBXNativeTarget;
			name = DemoApp;
			productName = DemoApp;
			productType = "com.apple.product-type.application";
			buildConfigurationList = CL_APP;
			buildPhases = (PH_SRC);
		};
		CL_PROJ = {isa = XCConfigurationList; buildConfigurations = (C_DBG); defaultConfigurationName = Debug; };
		PROJ = {isa = PBXProject; buildConfigurationList = CL_PROJ; targets = (T_APP); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(root.join("DemoApp.xcodeproj/project.pbxproj"), pbxproj).unwrap();
    (main_swift, helper_swift)
}

#[test]
fn discover_bsp_work_dir_prefers_derived_data_override_and_cache_root() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("SampleRepo");
    fs::create_dir_all(&root).unwrap();
    let canon_root = fs::canonicalize(&root).unwrap();
    let cache_base = td.path().join("cache");
    let dd_override = td.path().join("custom-dd");
    let repo_id = repo_id_for_dir(&canon_root);

    // 1. Fresh repo with no artifacts yet defaults to `<cache_base>/derived-data/<repo_id>/direct-build`.
    let expected_cache_work = cache_base
        .join("derived-data")
        .join(&repo_id)
        .join("direct-build");
    assert_eq!(
        discover_bsp_work_dir_with(&canon_root, None, &cache_base),
        expected_cache_work
    );

    // 2. When `$XCLOOM_LOCAL_DERIVED_DATA_DIR` is set, it takes top priority even before build.
    let expected_dd_work = dd_override.join("direct-build");
    assert_eq!(
        discover_bsp_work_dir_with(&canon_root, Some(&dd_override), &cache_base),
        expected_dd_work
    );

    // 3. Legacy `.xcloom/direct-build` is used ONLY if it has artifacts and primary does not.
    let legacy = canon_root.join(".xcloom/direct-build");
    fs::create_dir_all(legacy.join("Index.noindex/DataStore")).unwrap();
    assert_eq!(
        discover_bsp_work_dir_with(&canon_root, None, &cache_base),
        legacy
    );

    // 4. Once `<cache_root>/derived-data/<repo_id>/direct-build` has artifacts, it beats legacy!
    fs::create_dir_all(expected_cache_work.join("Index.noindex/DataStore")).unwrap();
    assert_eq!(
        discover_bsp_work_dir_with(&canon_root, None, &cache_base),
        expected_cache_work
    );

    // 5. Once `$XCLOOM_LOCAL_DERIVED_DATA_DIR/direct-build` has `hot-index.json`, it beats cache_root!
    fs::create_dir_all(&expected_dd_work).unwrap();
    fs::write(expected_dd_work.join("hot-index.json"), "{}").unwrap();
    assert_eq!(
        discover_bsp_work_dir_with(&canon_root, Some(&dd_override), &cache_base),
        expected_dd_work
    );
}

#[test]
fn bsp_full_content_length_jsonrpc_session_on_xcodeproj() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("MyProject");
    let (main_swift, helper_swift) = write_test_swift_xcodeproj(&root);
    let canon_root = fs::canonicalize(&root).unwrap();
    let canon_main = fs::canonicalize(&main_swift).unwrap();
    let canon_helper = fs::canonicalize(&helper_swift).unwrap();

    let target_uri = target_uri_for("target", "DemoApp");
    let mut input_bytes = Vec::new();
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "build/initialize",
        "params": {
            "displayName": "sourcekit-lsp",
            "version": "1.0.0",
            "bspVersion": "2.0.0",
            "rootUri": path_to_file_uri(&canon_root),
            "capabilities": {}
        }
    })));
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "method": "build/initialized",
        "params": {}
    })));
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "workspace/buildTargets",
        "params": {}
    })));
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "buildTarget/sources",
        "params": {
            "targets": [{ "uri": target_uri }]
        }
    })));
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "textDocument/sourceKitOptions",
        "params": {
            "textDocument": { "uri": path_to_file_uri(&canon_main) },
            "target": { "uri": target_uri },
            "language": "swift"
        }
    })));
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "unknown/bogusMethod",
        "params": {}
    })));
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "build/shutdown",
        "params": {}
    })));
    input_bytes.extend(frame(&json!({
        "jsonrpc": "2.0",
        "method": "build/exit",
        "params": {}
    })));

    let mut out_bytes = Vec::new();
    let exit_code = run_bsp_io(&root, Cursor::new(input_bytes), &mut out_bytes).unwrap();
    assert_eq!(exit_code, 0, "build/shutdown + build/exit must exit 0");

    let mut out_cursor = Cursor::new(out_bytes);
    let mut responses = Vec::new();
    while let Some(msg) = read_lsp_frame(&mut out_cursor).unwrap() {
        responses.push(msg);
    }
    assert_eq!(
        responses.len(),
        6,
        "notifications (initialized, exit) must not emit responses; got {responses:?}"
    );

    // 1. build/initialize
    let init_res = &responses[0]["result"];
    assert_eq!(responses[0]["id"], json!(1));
    assert_eq!(init_res["displayName"], json!("xcloom"));
    assert_eq!(init_res["bspVersion"], json!("2.0.0"));
    assert!(
        init_res["capabilities"].get("compileProvider").is_none(),
        "must NOT advertise unimplemented compileProvider: {init_res}"
    );
    assert_eq!(
        init_res["capabilities"]["sourceKitOptionsProvider"],
        json!(true)
    );
    assert_eq!(init_res["capabilities"]["outputPathsProvider"], json!(true));
    assert!(init_res["data"]["indexStorePath"]
        .as_str()
        .unwrap()
        .ends_with("Index.noindex/DataStore"));
    assert!(init_res["data"]["indexDatabasePath"]
        .as_str()
        .unwrap()
        .ends_with("Index.noindex/IndexDatabase"));

    // 2. workspace/buildTargets
    assert_eq!(responses[1]["id"], json!(2));
    let targets = responses[1]["result"]["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0]["displayName"], json!("DemoApp"));
    assert_eq!(targets[0]["id"]["uri"], json!(target_uri));
    assert_eq!(
        targets[0]["capabilities"]["canCompile"],
        json!(false),
        "unimplemented compile must advertise canCompile=false"
    );
    assert!(targets[0]["languageIds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "swift"));

    // 3. buildTarget/sources
    assert_eq!(responses[2]["id"], json!(3));
    let items = responses[2]["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let src_uris: Vec<&str> = items[0]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["uri"].as_str().unwrap())
        .collect();
    assert!(src_uris.contains(&path_to_file_uri(&canon_main).as_str()));
    assert!(src_uris.contains(&path_to_file_uri(&canon_helper).as_str()));

    // 4. textDocument/sourceKitOptions
    assert_eq!(responses[3]["id"], json!(4));
    let sk = &responses[3]["result"];
    assert_eq!(
        sk["workingDirectory"].as_str().unwrap(),
        canon_root.display().to_string()
    );
    let opts: Vec<&str> = sk["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let joined = opts.join(" ");
    assert!(
        joined.contains("-target arm64-apple-ios17.0-simulator"),
        "{joined}"
    );
    assert!(joined.contains("-module-name DemoApp"), "{joined}");
    assert!(joined.contains("-swift-version 6"), "{joined}");
    assert!(joined.contains("-strict-concurrency=complete"), "{joined}");
    // Under Swift 6 language mode, DisableOutwardActorInference,
    // GlobalActorIsolatedTypesUsability, and InferSendableFromCaptures are already enabled by
    // default; omitting them prevents `-warnings-as-errors` failures while preserving the two
    // remaining approachable-concurrency upcoming features.
    assert!(
        !joined.contains("-enable-upcoming-feature DisableOutwardActorInference"),
        "{joined}"
    );
    assert!(
        !joined.contains("-enable-upcoming-feature GlobalActorIsolatedTypesUsability"),
        "{joined}"
    );
    assert!(
        joined.contains("-enable-upcoming-feature InferIsolatedConformances"),
        "{joined}"
    );
    assert!(
        !joined.contains("-enable-upcoming-feature InferSendableFromCaptures"),
        "{joined}"
    );
    assert!(
        joined.contains("-enable-upcoming-feature NonisolatedNonsendingByDefault"),
        "{joined}"
    );
    assert!(
        joined.contains("-cxx-interoperability-mode=default"),
        "{joined}"
    );
    assert!(joined.contains("-DDEBUG"), "{joined}");
    assert!(joined.contains("-DDEMO_FLAG"), "{joined}");
    assert!(joined.contains("-I "), "{joined}");
    assert!(joined.contains("-F "), "{joined}");
    assert!(joined.contains("-index-store-path "), "{joined}");
    assert!(opts.contains(&canon_main.display().to_string().as_str()));
    assert!(opts.contains(&canon_helper.display().to_string().as_str()));

    // 5. Unknown method returns JSON-RPC -32601
    assert_eq!(responses[4]["id"], json!(5));
    assert_eq!(responses[4]["error"]["code"], json!(-32601));

    // 6. build/shutdown returns null
    assert_eq!(responses[5]["id"], json!(6));
    assert_eq!(responses[5]["result"], Value::Null);
}

#[test]
fn bsp_standard_sourcekit_methods_and_exit_code_without_shutdown() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("MethodsApp");
    let (main_swift, _) = write_test_swift_xcodeproj(&root);
    let canon_root = fs::canonicalize(&root).unwrap();
    let canon_main = fs::canonicalize(&main_swift).unwrap();
    let target_uri = target_uri_for("target", "DemoApp");

    // Place hot-index.json in legacy work dir to exercise outputPaths without touching env.
    let work_dir = canon_root.join(".xcloom/direct-build");
    let app_bundle = work_dir.join("products/Debug-iphonesimulator/DemoApp.app");
    let app_exec = app_bundle.join("DemoApp");
    fs::create_dir_all(&app_bundle).unwrap();
    fs::write(&app_exec, b"macho").unwrap();
    let hot_idx = DirectHotIndex {
        version: 1,
        source_root: canon_root.clone(),
        targets: vec![DirectHotTargetEntry {
            target_name: "DemoApp".into(),
            module_name: "DemoApp".into(),
            triple: "arm64-apple-ios17.0-simulator".into(),
            platform: "ios-simulator".into(),
            min_os: "17.0".into(),
            app_bundle_path: app_bundle.clone(),
            executable_path: app_exec.clone(),
            ..DirectHotTargetEntry::default()
        }],
        ..DirectHotIndex::default()
    };
    fs::write(
        work_dir.join("hot-index.json"),
        serde_json::to_string(&hot_idx).unwrap(),
    )
    .unwrap();

    let mut server = BspServer::new(&canon_root);
    let init = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "build/initialize",
            "params": { "rootUri": path_to_file_uri(&canon_root) }
        }))
        .unwrap();
    assert!(init["result"]["capabilities"]
        .get("compileProvider")
        .is_none());

    // workspace/waitForBuildSystemUpdates -> null
    let wait_resp = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "workspace/waitForBuildSystemUpdates",
            "params": {}
        }))
        .unwrap();
    assert_eq!(wait_resp["result"], Value::Null);

    // buildTarget/prepare -> {}
    let prep_resp = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "buildTarget/prepare",
            "params": { "targets": [{ "uri": target_uri }] }
        }))
        .unwrap();
    assert_eq!(prep_resp["result"], json!({}));

    // buildTarget/outputPaths -> returns app bundle + executable paths from hot-index.json
    let out_resp = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "buildTarget/outputPaths",
            "params": { "targets": [{ "uri": target_uri }] }
        }))
        .unwrap();
    let out_items = out_resp["result"]["items"].as_array().unwrap();
    assert_eq!(out_items.len(), 1);
    let out_uris: Vec<&str> = out_items[0]["outputPaths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["uri"].as_str().unwrap())
        .collect();
    let canon_app = fs::canonicalize(&app_bundle).unwrap();
    let canon_exec = fs::canonicalize(&app_exec).unwrap();
    assert!(
        out_uris.contains(&path_to_file_uri(&canon_app).as_str()),
        "{out_uris:?}"
    );
    assert!(
        out_uris.contains(&path_to_file_uri(&canon_exec).as_str()),
        "{out_uris:?}"
    );

    // textDocument/registerForChanges (request & unregister)
    let main_uri = path_to_file_uri(&canon_main);
    let reg_resp = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "textDocument/registerForChanges",
            "params": { "uri": main_uri, "action": "register" }
        }))
        .unwrap();
    assert_eq!(reg_resp["result"], Value::Null);
    assert!(server.registered_documents().contains(&main_uri));

    // Notification form (no id) unregistering document
    let unreg = server.handle_message(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/registerForChanges",
        "params": { "uri": main_uri, "action": "unregister" }
    }));
    assert!(unreg.is_none());
    assert!(!server.registered_documents().contains(&main_uri));

    // build/exit WITHOUT build/shutdown must yield exit_code() == 1
    assert!(server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "method": "build/exit",
            "params": {}
        }))
        .is_none());
    assert!(server.should_exit());
    assert_eq!(server.exit_code(), 1);

    // Verify run_bsp_io propagates exit_code == 1 when build/exit arrives without build/shutdown.
    let mut raw_in = Vec::new();
    raw_in.extend(frame(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "build/initialize",
        "params": { "rootUri": path_to_file_uri(&canon_root) }
    })));
    raw_in.extend(frame(&json!({
        "jsonrpc": "2.0",
        "method": "build/exit",
        "params": {}
    })));
    let mut raw_out = Vec::new();
    let code = run_bsp_io(&canon_root, Cursor::new(raw_in), &mut raw_out).unwrap();
    assert_eq!(code, 1, "build/exit without build/shutdown must exit 1");
}

#[test]
fn bsp_live_refresh_emits_did_change_on_new_swift_file() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("LiveApp");
    let (main_swift, _) = write_test_swift_xcodeproj(&root);
    let canon_root = fs::canonicalize(&root).unwrap();
    let canon_main = fs::canonicalize(&main_swift).unwrap();
    let target_uri = target_uri_for("target", "DemoApp");

    let mut server = BspServer::new(&canon_root);
    server.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "build/initialize",
        "params": { "rootUri": path_to_file_uri(&canon_root) }
    }));
    assert!(
        server.take_notifications().is_empty(),
        "initial load must not emit spurious didChange"
    );

    // Add a brand-new Swift file into the target's source directory while server is running.
    let new_swift = canon_root.join("Sources/NewFeature.swift");
    fs::write(&new_swift, "public struct NewFeature {}\n").unwrap();
    let canon_new = fs::canonicalize(&new_swift).unwrap();

    // Trigger refresh via workspace/waitForBuildSystemUpdates.
    let wait_resp = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "workspace/waitForBuildSystemUpdates",
            "params": {}
        }))
        .unwrap();
    assert_eq!(wait_resp["result"], Value::Null);

    let notifs = server.take_notifications();
    assert_eq!(
        notifs.len(),
        1,
        "expected one buildTarget/didChange notification: {notifs:?}"
    );
    assert_eq!(notifs[0]["method"], json!("buildTarget/didChange"));
    let changes = notifs[0]["params"]["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["target"]["uri"], json!(target_uri));
    assert_eq!(changes[0]["kind"], json!(2));

    // Subsequent buildTarget/sources AND textDocument/sourceKitOptions for existing Main.swift
    // both immediately include the newly added NewFeature.swift!
    let src_resp = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "buildTarget/sources",
            "params": { "targets": [{ "uri": target_uri }] }
        }))
        .unwrap();
    let src_uris: Vec<&str> = src_resp["result"]["items"][0]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["uri"].as_str().unwrap())
        .collect();
    assert!(
        src_uris.contains(&path_to_file_uri(&canon_new).as_str()),
        "buildTarget/sources must include newly created file: {src_uris:?}"
    );

    let opts_resp = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "textDocument/sourceKitOptions",
            "params": {
                "textDocument": { "uri": path_to_file_uri(&canon_main) },
                "target": { "uri": target_uri },
                "language": "swift"
            }
        }))
        .unwrap();
    let opts: Vec<&str> = opts_resp["result"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        opts.contains(&canon_new.display().to_string().as_str()),
        "existing file options must include newly added sibling Swift file: {opts:?}"
    );

    // No second notification if nothing else changed.
    assert!(server.take_notifications().is_empty());
}

#[test]
fn bsp_surfaces_hot_index_modulemaps_macros_spm_and_generated_swift() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("RichApp");
    let (main_swift, _) = write_test_swift_xcodeproj(&root);
    let canon_root = fs::canonicalize(&root).unwrap();
    let canon_main = fs::canonicalize(&main_swift).unwrap();
    let target_uri = target_uri_for("target", "DemoApp");

    let work_dir = canon_root.join(".xcloom/direct-build");
    let mm_dir = work_dir.join("c-modules/CSqlite");
    let spm_smod_dir = work_dir.join("spm-direct/RemoteKit/swiftmod");
    let gen_dir = work_dir.join("generated/DemoApp");
    let fake_sdk = work_dir.join("Fake.sdk");
    fs::create_dir_all(&mm_dir).unwrap();
    fs::create_dir_all(&spm_smod_dir).unwrap();
    fs::create_dir_all(&gen_dir).unwrap();
    fs::create_dir_all(&fake_sdk).unwrap();
    let mm_file = mm_dir.join("module.modulemap");
    fs::write(&mm_file, "module CSqlite { header \"sqlite.h\" }\n").unwrap();
    let gen_assets = gen_dir.join("GeneratedAssetSymbols.swift");
    fs::write(&gen_assets, "public struct ColorResource {}\n").unwrap();
    let gen_strings = gen_dir.join("Strings.swift");
    fs::write(&gen_strings, "public enum L10n {}\n").unwrap();
    let macro_plugin = work_dir.join("macros/MyMacrosPlugin#MyMacrosPlugin");

    let hot_idx = DirectHotIndex {
        version: 1,
        source_root: canon_root.clone(),
        sdk_path: fake_sdk.clone(),
        default_platform: "ios-simulator".into(),
        targets: vec![DirectHotTargetEntry {
            target_name: "DemoApp".into(),
            module_name: "DemoApp".into(),
            triple: "arm64-apple-ios17.0-simulator".into(),
            platform: "ios-simulator".into(),
            min_os: "17.0".into(),
            sdk_path: Some(fake_sdk.clone()),
            swift_files_rel: vec!["Sources/Main.swift".into(), "Sources/Helper.swift".into()],
            extra_generated_swift: vec![gen_assets.clone(), gen_strings.clone()],
            base_flags: vec![
                "-target".into(),
                "arm64-apple-ios17.0-simulator".into(),
                "-sdk".into(),
                fake_sdk.display().to_string(),
                "-module-name".into(),
                "DemoApp".into(),
                "-swift-version".into(),
                "6".into(),
                "-load-plugin-executable".into(),
                macro_plugin.display().to_string(),
                "-whole-module-optimization".into(),
            ],
            header_and_bridge_args: vec![
                "-I".into(),
                "../.wt/Sources/Include".into(),
                "-Xcc".into(),
                "-I../.wt/Sources/Include".into(),
            ],
            dep_swiftmodule_dirs: vec![spm_smod_dir.clone()],
            dep_modulemaps: vec![mm_file.clone()],
            ..DirectHotTargetEntry::default()
        }],
        ..DirectHotIndex::default()
    };
    fs::write(
        work_dir.join("hot-index.json"),
        serde_json::to_string(&hot_idx).unwrap(),
    )
    .unwrap();

    let mut server = BspServer::new(&canon_root);
    server.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "build/initialize",
        "params": { "rootUri": path_to_file_uri(&canon_root) }
    }));

    // buildTarget/sources marks generated Swift files with generated: true.
    let srcs = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "buildTarget/sources",
            "params": { "targets": [{ "uri": target_uri }] }
        }))
        .unwrap();
    let src_arr = srcs["result"]["items"][0]["sources"].as_array().unwrap();
    let canon_assets = fs::canonicalize(&gen_assets).unwrap();
    let canon_strings = fs::canonicalize(&gen_strings).unwrap();
    assert!(src_arr.iter().any(|s| {
        s["uri"] == json!(path_to_file_uri(&canon_assets)) && s["generated"] == json!(true)
    }));
    assert!(src_arr.iter().any(|s| {
        s["uri"] == json!(path_to_file_uri(&canon_strings)) && s["generated"] == json!(true)
    }));

    let sk = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/sourceKitOptions",
            "params": {
                "textDocument": { "uri": path_to_file_uri(&canon_main) },
                "target": { "uri": target_uri },
                "language": "swift"
            }
        }))
        .unwrap();
    let opts: Vec<&str> = sk["result"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let joined = opts.join(" ");
    assert!(
        joined.contains(&format!("-Xcc -fmodule-map-file={}", mm_file.display())),
        "missing modulemap flag: {joined}"
    );
    assert!(
        joined.contains(&format!(
            "-load-plugin-executable {}",
            macro_plugin.display()
        )),
        "missing macro plugin flag: {joined}"
    );
    assert!(
        joined.contains(&format!("-I {}", spm_smod_dir.display())),
        "missing remote SPM swiftmodule dir: {joined}"
    );
    assert!(
        opts.contains(&canon_assets.display().to_string().as_str()),
        "missing generated asset symbols Swift file: {opts:?}"
    );
    assert!(
        opts.contains(&canon_strings.display().to_string().as_str()),
        "missing generated Strings.swift file: {opts:?}"
    );
    assert!(
        !opts.contains(&"-whole-module-optimization"),
        "must strip -whole-module-optimization for sourcekit-lsp: {opts:?}"
    );
    assert!(
        !joined.contains("../.wt"),
        "must rewrite ../.wt relative paths to absolute source_root paths: {joined}"
    );
    assert!(
        joined.contains(&format!(
            "-I {}",
            canon_root.join("Sources/Include").display()
        )),
        "rewritten include path missing: {joined}"
    );
}

#[test]
fn bsp_detects_macos_and_watchos_platforms_before_pbxproj_parse() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("MacWatchApp");
    fs::create_dir_all(root.join("MacWatch.xcodeproj")).unwrap();
    fs::create_dir_all(root.join("MacSources")).unwrap();
    fs::create_dir_all(root.join("WatchSources")).unwrap();
    let mac_main = root.join("MacSources/MacMain.swift");
    let mac_only = root.join("MacSources/MacOnly.swift");
    let watch_main = root.join("WatchSources/WatchMain.swift");
    fs::write(&mac_main, "import AppKit\n").unwrap();
    fs::write(&mac_only, "import AppKit\nstruct MacOnly {}\n").unwrap();
    fs::write(&watch_main, "import WatchKit\n").unwrap();

    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		F_MAC = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = MacSources/MacMain.swift; sourceTree = SOURCE_ROOT; };
		F_MAC_ONLY = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = MacSources/MacOnly.swift; sourceTree = SOURCE_ROOT; };
		F_WATCH = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WatchSources/WatchMain.swift; sourceTree = SOURCE_ROOT; };
		BF_MAC = {isa = PBXBuildFile; fileRef = F_MAC; };
		BF_MAC_ONLY = {isa = PBXBuildFile; fileRef = F_MAC_ONLY; platformFilter = macos; };
		BF_WATCH = {isa = PBXBuildFile; fileRef = F_WATCH; };
		PH_MAC = {isa = PBXSourcesBuildPhase; files = (BF_MAC, BF_MAC_ONLY); };
		PH_WATCH = {isa = PBXSourcesBuildPhase; files = (BF_WATCH); };
		C_MAC = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = MacApp;
				PRODUCT_MODULE_NAME = MacApp;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
				MACOSX_DEPLOYMENT_TARGET = 15.0;
				"SWIFT_ACTIVE_COMPILATION_CONDITIONS[sdk=macosx*]" = "DEBUG MAC_ONLY_COND";
			};
		};
		C_WATCH = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = WatchApp;
				PRODUCT_MODULE_NAME = WatchApp;
				SDKROOT = watchos;
				SUPPORTED_PLATFORMS = "watchos watchsimulator";
				WATCHOS_DEPLOYMENT_TARGET = 11.0;
			};
		};
		CL_MAC = {isa = XCConfigurationList; buildConfigurations = (C_MAC); defaultConfigurationName = Debug; };
		CL_WATCH = {isa = XCConfigurationList; buildConfigurations = (C_WATCH); defaultConfigurationName = Debug; };
		T_MAC = {
			isa = PBXNativeTarget;
			name = MacApp;
			productName = MacApp;
			productType = "com.apple.product-type.application";
			buildConfigurationList = CL_MAC;
			buildPhases = (PH_MAC);
		};
		T_WATCH = {
			isa = PBXNativeTarget;
			name = WatchApp;
			productName = WatchApp;
			productType = "com.apple.product-type.application";
			buildConfigurationList = CL_WATCH;
			buildPhases = (PH_WATCH);
		};
		CL_PROJ = {isa = XCConfigurationList; buildConfigurations = (C_MAC); defaultConfigurationName = Debug; };
		PROJ = {isa = PBXProject; buildConfigurationList = CL_PROJ; targets = (T_MAC, T_WATCH); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(root.join("MacWatch.xcodeproj/project.pbxproj"), pbxproj).unwrap();

    let canon_root = fs::canonicalize(&root).unwrap();
    let canon_mac = fs::canonicalize(&mac_main).unwrap();
    let canon_mac_only = fs::canonicalize(&mac_only).unwrap();
    let canon_watch = fs::canonicalize(&watch_main).unwrap();

    let mut server = BspServer::new(&canon_root);
    server.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "build/initialize",
        "params": { "rootUri": path_to_file_uri(&canon_root) }
    }));

    let mac_opts = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/sourceKitOptions",
            "params": {
                "textDocument": { "uri": path_to_file_uri(&canon_mac) },
                "target": { "uri": target_uri_for("target", "MacApp") },
                "language": "swift"
            }
        }))
        .unwrap();
    let mac_joined = mac_opts["result"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        mac_joined.contains("-target arm64-apple-macos15.0"),
        "macOS target must get macos triple: {mac_joined}"
    );
    assert!(
        mac_joined.contains("-DMAC_ONLY_COND"),
        "[sdk=macosx*] conditional setting must be resolved before pbxproj parse: {mac_joined}"
    );
    assert!(
        mac_joined.contains(&canon_mac_only.display().to_string()),
        "platformFilter=macos source must be preserved: {mac_joined}"
    );

    let watch_opts = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/sourceKitOptions",
            "params": {
                "textDocument": { "uri": path_to_file_uri(&canon_watch) },
                "target": { "uri": target_uri_for("target", "WatchApp") },
                "language": "swift"
            }
        }))
        .unwrap();
    let watch_joined = watch_opts["result"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        watch_joined.contains("-target arm64-apple-watchos11.0-simulator"),
        "watchOS target must get watchos-simulator triple: {watch_joined}"
    );
}

#[test]
fn bsp_rejects_oversized_content_length_without_oom() {
    let oversized = MAX_BSP_CONTENT_LENGTH + 1;
    let payload = format!("Content-Length: {oversized}\r\n\r\n{{}}");
    let mut cursor = Cursor::new(payload.into_bytes());
    let err = read_lsp_frame(&mut cursor).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("exceeds maximum allowed"),
        "expected DoS cap error, got: {msg}"
    );

    // Extreme 100 GiB header also fails cleanly without attempting allocation.
    let huge = "Content-Length: 107374182400\r\n\r\n";
    let mut huge_cursor = Cursor::new(huge.as_bytes());
    assert!(read_lsp_frame(&mut huge_cursor).is_err());
}

#[test]
fn bsp_file_uri_roundtrip_handles_spaces() {
    let p = PathBuf::from("/tmp/My App/Sources/Hello World.swift");
    let uri = path_to_file_uri(&p);
    assert_eq!(uri, "file:///tmp/My%20App/Sources/Hello%20World.swift");
    assert_eq!(file_uri_to_path(&uri), Some(p));
}

#[test]
fn bsp_uris_percent_encode_every_non_unreserved_byte() {
    let p = PathBuf::from("/tmp/\u{dc}n/a b&c%25:d.swift");
    let uri = path_to_file_uri(&p);
    assert_eq!(uri, "file:///tmp/%C3%9Cn/a%20b%26c%2525:d.swift");
    assert_eq!(file_uri_to_path(&uri), Some(p));
    assert_eq!(
        file_uri_to_path("file://localhost/tmp/%zz%4"),
        Some(PathBuf::from("/tmp/%zz%4"))
    );
    assert_eq!(file_uri_to_path("file:///tmp/%FF"), None);
    assert_eq!(file_uri_to_path("http://x/y"), None);
    assert_eq!(
        target_uri_for("target", "My App/\u{394}~"),
        "xcloom://target/My%20App%2F%CE%94~"
    );
}

#[test]
fn bsp_supports_standalone_swiftpm_package_and_objc_options() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("MyPkg");
    fs::create_dir_all(pkg.join("Sources/CoreLib")).unwrap();
    let lib_swift = pkg.join("Sources/CoreLib/Core.swift");
    fs::write(&lib_swift, "public struct Core {}\n").unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "MyPkg",
    products: [.library(name: "CoreLib", targets: ["CoreLib"])],
    targets: [.target(name: "CoreLib")]
)
"#,
    )
    .unwrap();

    let mut server = BspServer::new(&pkg);
    let init = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "build/initialize",
            "params": {}
        }))
        .unwrap();
    assert_eq!(init["result"]["displayName"], json!("xcloom"));

    let tgts = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "workspace/buildTargets",
            "params": {}
        }))
        .unwrap();
    let arr = tgts["result"]["targets"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["displayName"], json!("CoreLib"));

    let canon_lib = fs::canonicalize(&lib_swift).unwrap();
    let opts = server
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/sourceKitOptions",
            "params": {
                "textDocument": { "uri": path_to_file_uri(&canon_lib) }
            }
        }))
        .unwrap();
    let joined = opts["result"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(joined.contains("-module-name CoreLib"), "{joined}");
    assert!(joined.contains("-DSWIFT_PACKAGE"), "{joined}");
    assert!(joined.contains("-index-store-path "), "{joined}");
}

#[test]
fn bsp_sourcekit_options_never_emit_vfsoverlay_flags() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let src = root.join("Sources");
    let fake_sdk = td.path().join("iPhoneSimulator.sdk");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&fake_sdk).unwrap();
    let card_swift = src.join("Card.swift");
    fs::write(
        &card_swift,
        "import SwiftUI\nstruct Card: View { var body: some View { Text(\"hi\") } }\n",
    )
    .unwrap();
    let canon_root = fs::canonicalize(&root).unwrap();
    let canon_card = fs::canonicalize(&card_swift).unwrap();
    let target = BspTargetRecord {
        uri: "xcloom://target/DemoApp".into(),
        display_name: "DemoApp".into(),
        module_name: "DemoApp".into(),
        base_dir: canon_root.clone(),
        platform: BspTargetPlatform::IosSimulator,
        min_os: "18.0".into(),
        is_app: true,
        is_test: false,
        is_appex: false,
        is_spm: false,
        sources: vec![crate::pbxproj_build::PbxSourceFile {
            path: canon_card.clone(),
            language: crate::pbxproj_build::SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }],
        generated_sources: Vec::new(),
        source_dirs: Vec::new(),
        exclude_paths: Vec::new(),
        header_search_dirs: Vec::new(),
        framework_search_dirs: Vec::new(),
        bridging_header: None,
        build_settings: BTreeMap::new(),
        dep_uris: Vec::new(),
        dep_module_search_dirs: Vec::new(),
        hot_entry: Some(DirectHotTargetEntry {
            target_name: "DemoApp".into(),
            module_name: "DemoApp".into(),
            triple: "arm64-apple-ios18.0-simulator".into(),
            platform: "ios-simulator".into(),
            min_os: "18.0".into(),
            sdk_path: Some(fake_sdk.clone()),
            swift_files_rel: vec!["Sources/Card.swift".into()],
            base_flags: vec![
                "-target".into(),
                "arm64-apple-ios18.0-simulator".into(),
                "-sdk".into(),
                fake_sdk.display().to_string(),
                "-module-name".into(),
                "DemoApp".into(),
                "-vfsoverlay".into(),
                "/tmp/cache/vfs-overlays/0123456789abcdef-fedcba9876543210.yaml".into(),
                "-vfsoverlay".into(),
                "/repo/config/user-overlay.yaml".into(),
                "-vfsoverlay=/tmp/cache/vfs-overlays/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.yaml".into(),
                "-Xfrontend".into(),
                "-vfsoverlay".into(),
                "-Xfrontend".into(),
                "/tmp/cache/vfs-overlays/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.yaml".into(),
                "-ivfsoverlay".into(),
                "/tmp/cache/vfs-overlays/1111111111111111-2222222222222222.yaml".into(),
                "-Xcc".into(),
                "-ivfsoverlay".into(),
                "-Xcc".into(),
                "/tmp/cache/vfs-overlays/cccccccccccccccccccccccccccccccc.yaml".into(),
                "-Xcc".into(),
                "-DCLANG_OK=1".into(),
                "-DDEBUG".into(),
            ],
            dep_search_args: vec![
                "-Xcc".into(),
                "-ivfsoverlay=/tmp/cache/vfs-overlays/dddddddddddddddddddddddddddddddd.yaml".into(),
                "-Xcc".into(),
                "-DDEP_OK=1".into(),
            ],
            ..DirectHotTargetEntry::default()
        }),
    };
    let index_store = td.path().join("Index.noindex/DataStore");
    let opts = options::build_sourcekit_options(
        &target,
        &canon_card,
        Some("swift"),
        Some(&fake_sdk),
        &index_store,
        &canon_root,
    );
    assert!(
        !opts.iter().any(|a| a.contains("vfs-overlays")),
        "BSP Swift sourceKitOptions must strip XCLoom-managed overlay YAML paths: {opts:?}"
    );
    assert!(
        opts.iter().any(|a| a == "/repo/config/user-overlay.yaml"),
        "BSP Swift sourceKitOptions must preserve user-supplied -vfsoverlay flags: {opts:?}"
    );
    assert!(opts.iter().any(|a| a == "-DDEBUG"), "{opts:?}");
    assert!(opts.iter().any(|a| a == "-DCLANG_OK=1"), "{opts:?}");

    // Clang BSP options must strip XCLoom `-Xcc -ivfsoverlay` from both `base_flags` and `dep_search_args`.
    let bridge_m = canon_root.join("Sources/Bridge.m");
    fs::write(&bridge_m, "int bridge(void) { return 1; }\n").unwrap();
    let clang_opts = options::build_sourcekit_options(
        &target,
        &bridge_m,
        Some("objective-c"),
        Some(&fake_sdk),
        &index_store,
        &canon_root,
    );
    assert!(
        !clang_opts.iter().any(|a| a.contains("vfs-overlays")),
        "BSP Clang sourceKitOptions must strip XCLoom overlay paths: {clang_opts:?}"
    );
    assert!(
        clang_opts.iter().any(|a| a == "-DCLANG_OK=1"),
        "{clang_opts:?}"
    );
    assert!(
        clang_opts.iter().any(|a| a == "-DDEP_OK=1"),
        "{clang_opts:?}"
    );
}

#[test]
fn bsp_discover_work_dir_finds_variant_hot_index_when_plain_absent() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let dd = td.path().join("dd");
    let cache = td.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    let hot_dir = crate::direct_macos::direct_build_work_dir(
        &dd,
        &crate::direct_macos::BuildVariant::hot_ready_only(),
    );
    fs::create_dir_all(&hot_dir).unwrap();
    fs::write(hot_dir.join("hot-index.json"), b"{}").unwrap();
    assert_eq!(
        discover_bsp_work_dir_with(&repo, Some(&dd), &cache),
        hot_dir
    );
}
