use super::*;
use serde_json::json;

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn baseline_uuid_accepts_any_case_and_rejects_other_shapes() {
    let u = BaselineUuid::parse(" 1a2b3c4d-0000-1111-2222-333344445555 ").unwrap();
    assert_eq!(u.as_str(), "1A2B3C4D-0000-1111-2222-333344445555");
    for bad in [
        "",
        "1A2B3C4D000011112222333344445555",
        "1A2B3C4D-0000-1111-2222-33334444555",
        "1A2B3C4D-0000-1111-2222-33334444555G",
        "1A2B3C4D-0000-1111-2222-3333-44445555",
    ] {
        assert!(
            BaselineUuid::parse(bad).is_err(),
            "{bad:?} must be rejected"
        );
    }
    let raw = [
        0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55,
    ];
    assert_eq!(BaselineUuid::from_bytes(raw), u);
    // Deserialization goes through the same check.
    assert!(serde_json::from_value::<BaselineUuid>(json!("nope")).is_err());
}

#[test]
fn chain_meta_validation_rejects_each_broken_field() {
    let ok = PatchChainMeta {
        baseline_uuid: BaselineUuid::parse("1A2B3C4D-0000-1111-2222-333344445555").unwrap(),
        generation: 3,
        parent_gen: 1,
        patch_sha256: SHA.into(),
    };
    ok.validate().unwrap();
    let cases: Vec<(&str, PatchChainMeta)> = vec![
        (
            "gen 0",
            PatchChainMeta {
                generation: 0,
                parent_gen: 0,
                ..ok.clone()
            },
        ),
        (
            "parent == gen",
            PatchChainMeta {
                parent_gen: 3,
                ..ok.clone()
            },
        ),
        (
            "parent > gen",
            PatchChainMeta {
                parent_gen: 9,
                ..ok.clone()
            },
        ),
        (
            "upper-case sha",
            PatchChainMeta {
                patch_sha256: SHA.to_uppercase(),
                ..ok.clone()
            },
        ),
        (
            "short sha",
            PatchChainMeta {
                patch_sha256: SHA[1..].into(),
                ..ok.clone()
            },
        ),
    ];
    for (name, meta) in cases {
        assert!(meta.validate().is_err(), "{name} must be rejected");
    }
}

#[test]
fn device_state_fails_closed_on_unknown_schema_and_bad_ids() {
    let good = json!({
        "schema_version": 1,
        "install_id": "4B1D3D1A-1F57-4C3B-9D6B-111111111111",
        "process_epoch": "4B1D3D1A-1F57-4C3B-9D6B-222222222222",
        "baseline_uuid": "1a2b3c4d-0000-1111-2222-333344445555",
        "applied_gen": 7,
        "foreground": true
    });
    let s = DeviceState::from_json(&good).unwrap();
    assert_eq!(s.applied_gen, 7);
    assert_eq!(
        s.baseline_uuid.as_str(),
        "1A2B3C4D-0000-1111-2222-333344445555"
    );

    let mut v2 = good.clone();
    v2["schema_version"] = json!(2);
    assert!(DeviceState::from_json(&v2).is_err());
    let mut empty = good.clone();
    empty["install_id"] = json!(" ");
    assert!(DeviceState::from_json(&empty).is_err());
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("applied_gen");
    assert!(DeviceState::from_json(&missing).is_err());
    let mut bad_uuid = good;
    bad_uuid["baseline_uuid"] = json!("not-a-uuid");
    assert!(DeviceState::from_json(&bad_uuid).is_err());
}
