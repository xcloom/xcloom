use super::*;

fn direct_result(requires_full_rebuild: bool, reason: Option<&str>) -> DirectHotPatchResult {
    serde_json::from_value(serde_json::json!({
        "engine": "direct",
        "module_name": "App",
        "target_name": "App",
        "source_file": "/repo/App/Card.swift",
        "requires_full_rebuild": requires_full_rebuild,
        "rebuild_reason": reason,
        "dylib_path": "",
        "dylib_bytes": 0,
        "platform": "ios-simulator",
        "triple": "arm64-apple-ios18.0-simulator",
        "compile_ms": 0, "link_ms": 0, "sign_ms": 0, "total_ms": 0, "total_seconds": 0.0
    }))
    .unwrap()
}

#[test]
fn a_direct_requires_full_rebuild_turns_a_patch_into_a_rebuild() {
    let src = "struct Card { let title: String }\n";
    let host = DevHostBaselineState::default();
    let reason = "stored property layout changed in 'App/Card.swift' (target 'App'): Card";
    let rebuild = direct_result(true, Some(reason));
    match resolve_dev_swift_route(Some(src), src, Some(&Ok(rebuild)), &host) {
        DevSwiftChangeRoute::FullRebuildAndReplay(check) => {
            assert!(check.requires_full_rebuild);
            assert_eq!(check.reason.as_deref(), Some(reason));
        }
        other => panic!("expected a rebuild, got {other:?}"),
    }
    // No reason given: still a rebuild, with a generic one.
    let bare = direct_result(true, None);
    assert!(matches!(
        resolve_dev_swift_route(Some(src), src, Some(&Ok(bare)), &host),
        DevSwiftChangeRoute::FullRebuildAndReplay(c) if c.reason.is_some()
    ));
}

#[test]
fn patches_compile_errors_and_missing_indexes_keep_their_route() {
    let src = "struct Card { let title: String }\n";
    let host = DevHostBaselineState::default();
    let ok = direct_result(false, None);
    assert_eq!(
        resolve_dev_swift_route(Some(src), src, Some(&Ok(ok)), &host),
        DevSwiftChangeRoute::HotPatchDylib
    );
    // A compile error is reported as a failed patch, not rebuilt over.
    let err: Result<DirectHotPatchResult> = Err(anyhow::anyhow!("error: cannot find 'Txt'"));
    assert_eq!(
        resolve_dev_swift_route(Some(src), src, Some(&err), &host),
        DevSwiftChangeRoute::HotPatchDylib
    );
    assert_eq!(
        resolve_dev_swift_route(Some(src), src, None, &host),
        DevSwiftChangeRoute::HotPatchDylib
    );
    let added = "struct Card { let title: String\n var extra: Int }\n";
    assert!(matches!(
        resolve_dev_swift_route(Some(src), added, None, &host),
        DevSwiftChangeRoute::FullRebuildAndReplay(c) if c.requires_full_rebuild
    ));
}

#[test]
fn a_new_struct_in_an_existing_file_is_a_patch_and_a_new_field_a_rebuild() {
    let before =
        "struct Card: View {\n    let title: String\n    var body: some View { Text(title) }\n}\n";
    let new_type = format!("{before}struct Badge {{ let count: Int }}\n");
    assert_eq!(
        classify_dev_swift_change(Some(before), &new_type),
        DevSwiftChangeRoute::HotPatchDylib
    );
    let new_field = before.replace(
        "let title: String",
        "let title: String\n    var subtitle: String",
    );
    assert!(matches!(
        classify_dev_swift_change(Some(before), &new_field),
        DevSwiftChangeRoute::FullRebuildAndReplay(_)
    ));
}

#[test]
fn dev_explicit_udid_ignores_repo_runtime_and_min_os_defaults() {
    let vcfg: XCLoomRepoConfig = serde_json::from_value(serde_json::json!({
        "sim": {
            "device_type": "iphone-pro",
            "runtime": "27.3",
            "min_os": "27.0",
            "stock": true
        }
    }))
    .unwrap();

    // Generic `sim` uses repo device_type, runtime, min_os, and stock.
    let gen_defaults =
        run_helpers::merge_sim_repo_defaults(None, None, None, None, false, Some(&vcfg));
    assert_eq!(
        resolve_dev_sim_lease_params("sim", &gen_defaults),
        ("iphone-pro", Some("27.3"), Some("27.0"), false)
    );

    // Explicit UDID keeps the UDID and stock preference, but drops repo runtime/min_os filters.
    let udid = "00000000-0000-4000-8000-000000000042";
    let exp_defaults =
        run_helpers::merge_sim_repo_defaults(Some(udid), None, None, None, false, Some(&vcfg));
    assert_eq!(
        resolve_dev_sim_lease_params(udid, &exp_defaults),
        (udid, None, None, false)
    );
}

#[test]
fn resolve_dev_swift_route_lets_direct_binary_abi_override_cst_fallback() {
    let host = DevHostBaselineState::default();
    let old_src = "struct CounterView: View {\n    var helper = makeHelper(1)\n    var body: some View { Text(\"a\") }\n}\n";
    let new_src = "struct CounterView: View {\n    var helper = makeHelper(2)\n    var body: some View { Text(\"b\") }\n}\n";

    // Without a Direct hot index (`None`), conservative CST fallback flags unannotated call edits.
    assert!(matches!(
        resolve_dev_swift_route(Some(old_src), new_src, None, &host),
        DevSwiftChangeRoute::FullRebuildAndReplay(_)
    ));

    // When Direct binary ABI verification succeeds, it is authoritative (`HotPatchDylib`).
    let ok = direct_result(false, None);
    assert_eq!(
        resolve_dev_swift_route(Some(old_src), new_src, Some(&Ok(ok)), &host),
        DevSwiftChangeRoute::HotPatchDylib
    );

    // When Direct binary ABI rejects an edit, it routes to FullRebuildAndReplay with its reason.
    let bin_reject = direct_result(true, Some("XCLOOM-HOT-ABI-CHANGED: CounterView"));
    match resolve_dev_swift_route(Some(old_src), old_src, Some(&Ok(bin_reject)), &host) {
        DevSwiftChangeRoute::FullRebuildAndReplay(chk) => {
            assert!(chk.requires_full_rebuild);
            assert_eq!(
                chk.reason.as_deref(),
                Some("XCLOOM-HOT-ABI-CHANGED: CounterView")
            );
        }
        other => panic!("expected FullRebuildAndReplay, got {other:?}"),
    }
}

#[test]
fn failed_rebuild_relaunch_blocks_subsequent_body_hot_patches_against_stale_host() {
    let v0_uuid = xcloom_core::edge_tunnel::patch_chain::BaselineUuid::parse(
        "00000000-0000-0000-0000-000000000001",
    )
    .unwrap();
    let v1_uuid = xcloom_core::edge_tunnel::patch_chain::BaselineUuid::parse(
        "00000000-0000-0000-0000-000000000002",
    )
    .unwrap();
    let mut host = DevHostBaselineState::default();
    host.record_host_launched(Some(v0_uuid.clone()));
    assert_eq!(host.running_host_uuid.as_ref(), Some(&v0_uuid));
    assert!(!host.relaunch_pending);

    // Rebuild succeeded (hot-index.json moved to v1), but install/relaunch FAILED so the running
    // host stays at v0.
    let failed_relaunch = finalize_layout_rebuild_report(
        true,
        true,
        Some(Ok(())),
        Some(Err("simctl launch failed".to_string())),
    );
    assert!(failed_relaunch.rebuilt && !failed_relaunch.applied);
    host.record_rebuild_outcome(&failed_relaunch, Some(v1_uuid.clone()));
    assert_eq!(
        host.running_host_uuid.as_ref(),
        Some(&v0_uuid),
        "failed relaunch must keep running_host_uuid pinned at v0"
    );
    assert!(host.relaunch_pending);

    // A subsequent body-only edit MUST NOT push a hot patch against the stale v0 host, even if a
    // direct build result claims no ABI diff against v1.
    let body_v1 = "struct Card { func label() -> String { \"a\" } }\n";
    let body_v2 = "struct Card { func label() -> String { \"b\" } }\n";
    let ok = direct_result(false, None);
    assert!(
        matches!(
            resolve_dev_swift_route(Some(body_v1), body_v2, Some(&Ok(ok.clone())), &host),
            DevSwiftChangeRoute::FullRebuildAndReplay(c)
                if c.requires_full_rebuild
                    && c.reason
                        .as_deref()
                        .unwrap_or("")
                        .contains("previous rebuild did not install/relaunch")
        ),
        "body-only edit after failed relaunch must route to FullRebuildAndReplay"
    );

    // Once a subsequent rebuild + install + relaunch succeeds, host advances to v1 and body edits
    // resume hot-patching cleanly.
    let applied = finalize_layout_rebuild_report(true, true, Some(Ok(())), Some(Ok(())));
    assert!(applied.applied);
    host.record_rebuild_outcome(&applied, Some(v1_uuid.clone()));
    assert_eq!(host.running_host_uuid.as_ref(), Some(&v1_uuid));
    assert!(!host.relaunch_pending);
    assert_eq!(
        resolve_dev_swift_route(Some(body_v1), body_v2, Some(&Ok(ok)), &host),
        DevSwiftChangeRoute::HotPatchDylib
    );
}
