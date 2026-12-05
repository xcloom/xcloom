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
    let reason = "stored property layout changed in 'App/Card.swift' (target 'App'): Card";
    let rebuild = direct_result(true, Some(reason));
    match escalate_dev_route(DevSwiftChangeRoute::HotPatchDylib, Some(&Ok(rebuild))) {
        DevSwiftChangeRoute::FullRebuildAndReplay(check) => {
            assert!(check.requires_full_rebuild);
            assert_eq!(check.reason.as_deref(), Some(reason));
        }
        other => panic!("expected a rebuild, got {other:?}"),
    }
    // No reason given: still a rebuild, with a generic one.
    let bare = direct_result(true, None);
    assert!(matches!(
        escalate_dev_route(DevSwiftChangeRoute::HotPatchDylib, Some(&Ok(bare))),
        DevSwiftChangeRoute::FullRebuildAndReplay(c) if c.reason.is_some()
    ));
}

#[test]
fn patches_compile_errors_and_missing_indexes_keep_their_route() {
    let ok = direct_result(false, None);
    assert_eq!(
        escalate_dev_route(DevSwiftChangeRoute::HotPatchDylib, Some(&Ok(ok))),
        DevSwiftChangeRoute::HotPatchDylib
    );
    // A compile error is reported as a failed patch, not rebuilt over.
    let err: Result<DirectHotPatchResult> = Err(anyhow::anyhow!("error: cannot find 'Txt'"));
    assert_eq!(
        escalate_dev_route(DevSwiftChangeRoute::HotPatchDylib, Some(&err)),
        DevSwiftChangeRoute::HotPatchDylib
    );
    assert_eq!(
        escalate_dev_route(DevSwiftChangeRoute::HotPatchDylib, None),
        DevSwiftChangeRoute::HotPatchDylib
    );
    let already = DevSwiftChangeRoute::FullRebuildAndReplay(StoredLayoutCheck {
        requires_full_rebuild: true,
        reason: Some("source diff".into()),
        ..StoredLayoutCheck::default()
    });
    assert_eq!(
        escalate_dev_route(
            already.clone(),
            Some(&Ok(direct_result(true, Some("index"))))
        ),
        already
    );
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
