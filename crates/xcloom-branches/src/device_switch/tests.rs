use super::*;

fn in_process_spec(dylib: Option<Vec<u8>>) -> SwitchBranchSpec {
    SwitchBranchSpec {
        branch_id: "feat-cart".into(),
        gear: SwitchGear::InProcessDylib,
        dylib,
        api_base_url: Some("https://pr-7.preview.example".into()),
        api_rewrite_hosts: vec!["api.example.com".into(), "*.api.example.com".into()],
        ota_manifest_url: None,
        agent_session_id: None,
        generation: Some(3),
        target_host_uuid: None,
    }
}

#[test]
fn command_matches_the_fields_the_device_agent_reads() {
    let cmd =
        build_switch_branch_command(&in_process_spec(Some(b"\xcf\xfa\xed\xfe-dylib".to_vec())))
            .unwrap();
    let v = serde_json::to_value(&cmd).unwrap();
    assert_eq!(v["cmd"], "switch_branch");
    assert_eq!(v["branch_id"], "feat-cart");
    assert_eq!(v["switch_gear"]["gear"], "in_process_dylib");
    assert_eq!(v["needs_full_ota"], false);
    assert_eq!(v["api_base_url"], "https://pr-7.preview.example");
    assert_eq!(
        v["api_rewrite_hosts"],
        serde_json::json!(["api.example.com", "*.api.example.com"])
    );
    assert_eq!(v["generation"], 3);
    assert_eq!(
        v["dylib_base64"],
        BASE64_STD.encode(b"\xcf\xfa\xed\xfe-dylib")
    );
    assert_eq!(v["dylib_sha256"], sha256_hex(b"\xcf\xfa\xed\xfe-dylib"));
    assert!(
        v.get("sandbox_dir").is_none(),
        "the host never sends sandbox_dir"
    );
}

#[test]
fn cold_gear_sets_needs_full_ota_and_carries_reasons() {
    let spec = SwitchBranchSpec {
        branch_id: "feat-cart".into(),
        gear: SwitchGear::IncrementalOta {
            reasons: vec!["entitlements changed: App.entitlements".into()],
            changed_types: vec!["Cart".into()],
        },
        dylib: None,
        api_base_url: None,
        api_rewrite_hosts: Vec::new(),
        ota_manifest_url: Some("https://ota.example/manifest.plist".into()),
        agent_session_id: None,
        generation: None,
        target_host_uuid: Some("1a2b3c4d-0000-1111-2222-333344445555".into()),
    };
    let v = serde_json::to_value(build_switch_branch_command(&spec).unwrap()).unwrap();
    assert_eq!(
        v["target_host_uuid"],
        "1A2B3C4D-0000-1111-2222-333344445555"
    );
    assert_eq!(v["switch_gear"]["gear"], "incremental_ota");
    assert_eq!(v["needs_full_ota"], true);
    assert_eq!(
        v["ota_reasons"][0],
        "entitlements changed: App.entitlements"
    );
    assert_eq!(v["changed_types"][0], "Cart");
    let mut with_dylib = spec.clone();
    with_dylib.dylib = Some(vec![1]);
    assert!(build_switch_branch_command(&with_dylib).is_err());

    // The device confirms an OTA branch by the new binary's LC_UUID, so the host must send it.
    let mut no_uuid = spec.clone();
    no_uuid.target_host_uuid = None;
    let err = build_switch_branch_command(&no_uuid).unwrap_err();
    assert!(format!("{err:#}").contains("target_host_uuid"), "{err:#}");
    let mut bad_uuid = spec;
    bad_uuid.target_host_uuid = Some("not-a-uuid".into());
    assert!(build_switch_branch_command(&bad_uuid).is_err());
    let mut in_proc = in_process_spec(Some(vec![1]));
    in_proc.target_host_uuid = Some("1A2B3C4D-0000-1111-2222-333344445555".into());
    assert!(build_switch_branch_command(&in_proc).is_err());
}

#[test]
fn switch_gear_is_always_on_the_wire() {
    let mut baseline = in_process_spec(None);
    baseline.branch_id = BASELINE_BRANCH_ID.into();
    let v = serde_json::to_value(build_switch_branch_command(&baseline).unwrap()).unwrap();
    assert_eq!(v["switch_gear"]["gear"], "in_process_dylib");
}

#[test]
fn rejects_missing_dylib_loopback_urls_and_bad_branch_ids() {
    assert!(build_switch_branch_command(&in_process_spec(None)).is_err());
    let mut baseline = in_process_spec(None);
    baseline.branch_id = BASELINE_BRANCH_ID.into();
    assert!(build_switch_branch_command(&baseline).is_ok());
    baseline.dylib = Some(vec![1]);
    assert!(build_switch_branch_command(&baseline).is_err());

    for url in [
        "http://pr.example",
        "https://127.0.0.1:8443",
        "https://localhost/api",
        "https://[::1]:9/",
    ] {
        let mut spec = in_process_spec(Some(vec![1]));
        spec.api_base_url = Some(url.into());
        assert!(build_switch_branch_command(&spec).is_err(), "{url}");
    }
    let mut bad_id = in_process_spec(Some(vec![1]));
    bad_id.branch_id = "../x".into();
    assert!(build_switch_branch_command(&bad_id).is_err());
}

#[test]
fn ack_outcome_requires_ok_switched_and_nonzero_rebinds() {
    let spec = in_process_spec(Some(vec![1]));
    let switched = SwitchBranchAck {
        ok: true,
        ack_seq: 4,
        kind: ACK_KIND_BRANCH_SWITCHED.into(),
        rebound_swift: 2,
        ..Default::default()
    };
    assert_eq!(switched.outcome(&spec), SwitchBranchOutcome::Switched);

    // The agent reports kind branch_switched even for a failed load; `ok` decides.
    let failed = SwitchBranchAck {
        ok: false,
        kind: ACK_KIND_BRANCH_SWITCHED.into(),
        error: Some("dlopen failed".into()),
        ..Default::default()
    };
    assert_eq!(failed.outcome(&spec), SwitchBranchOutcome::Failed);
    assert_eq!(failed.failure_detail(&spec), "dlopen failed");

    let zero = SwitchBranchAck {
        ok: true,
        kind: ACK_KIND_BRANCH_SWITCHED.into(),
        ..Default::default()
    };
    assert_eq!(zero.outcome(&spec), SwitchBranchOutcome::Failed);
    assert!(zero.failure_detail(&spec).contains("0 Swift"));

    let ota: SwitchBranchAck = serde_json::from_value(serde_json::json!({
        "ok": false, "ack_seq": 9, "kind": "branch_needs_full_ota",
        "needs_full_ota": true, "needs_cold_relaunch": true,
        "fallback_reasons": ["entitlements changed"], "itms_triggered": true
    }))
    .unwrap();
    assert_eq!(ota.outcome(&spec), SwitchBranchOutcome::NeedsFullOta);
}

#[test]
fn finds_only_the_ack_for_the_sent_sequence() {
    let other = br#"{"ok":true,"ack_seq":3,"kind":"payload_received"}"#;
    let mine = br#"{"ok":true,"ack_seq":4,"kind":"branch_switched","rebound_swift":1}"#;
    assert!(find_switch_branch_ack(other, 4).is_none());
    assert!(find_switch_branch_ack(b"not json", 4).is_none());
    assert_eq!(find_switch_branch_ack(mine, 4).unwrap().rebound_swift, 1);
}

#[test]
fn api_rewrite_hosts_validation_normalizes_and_fails_closed() {
    let normalized = normalize_api_rewrite_hosts(&[
        "API.Example.com, *.staging.example.com".into(),
        "api.example.com".into(),
        "gateway.local:8443".into(),
    ])
    .unwrap();
    assert_eq!(
        normalized,
        vec![
            "api.example.com",
            "*.staging.example.com",
            "gateway.local:8443"
        ]
    );
    for bad in [
        "*",
        "*.",
        ".",
        "https://api.example.com",
        "api.example.com/v1",
        "bad host",
    ] {
        assert!(
            normalize_api_rewrite_hosts(&[bad.into()]).is_err(),
            "expected rejection for '{bad}'"
        );
    }
    let mut no_base = in_process_spec(Some(vec![1]));
    no_base.api_base_url = None;
    assert!(build_switch_branch_command(&no_base).is_err());
}
