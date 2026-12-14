use super::*;

#[test]
fn sim_udid_validates_and_normalizes_explicit_ids() {
    let parsed = validate_sim_udid("  dead0000-0000-4000-8000-000000000001  ").unwrap();
    assert_eq!(parsed.as_str(), "DEAD0000-0000-4000-8000-000000000001");
    assert_eq!(
        validate_lease_udid("dead0000-0000-4000-8000-000000000001").unwrap(),
        "DEAD0000-0000-4000-8000-000000000001"
    );
    assert_eq!(
        validate_explicit_sim_udid("DEAD0000-0000-4000-8000-000000000001").unwrap(),
        "DEAD0000-0000-4000-8000-000000000001"
    );

    for bad in [
        "",
        "   ",
        "booted",
        "BOOTED",
        "iPhone 18 Pro",
        "../bad",
        "abc123",
        "-abcdef0",
        "--------",
        "-DEAD0000-0000-4000-8000-000000000001",
        "DEADBEEF-0001",
        "550e8400e29b41d4a716446655440000",
    ] {
        assert!(validate_sim_udid(bad).is_err(), "expected err for '{bad}'");
        assert!(
            validate_explicit_sim_udid(bad).is_err(),
            "expected explicit err for '{bad}'"
        );
        assert!(
            validate_lease_udid(bad).is_err(),
            "expected lease err for '{bad}'"
        );
    }
}

#[test]
fn strict_sim_udid_enforces_canonical_hyphenated_uuid() {
    let strict = validate_strict_sim_udid("550e8400-e29b-41d4-a716-446655440000").unwrap();
    assert_eq!(strict.as_str(), "550E8400-E29B-41D4-A716-446655440000");

    for bad in [
        "",
        "booted",
        "BOOTED",
        "not-a-uuid",
        "550e8400e29b41d4a716446655440000",
        "DEADBEEF-0001",
    ] {
        assert!(
            validate_strict_sim_udid(bad).is_err(),
            "expected strict UUID err for '{bad}'"
        );
    }
}

#[test]
fn sanitize_lease_filename_rejects_path_traversal() {
    assert_eq!(sanitize_lease_filename("FREE-1").unwrap(), "FREE-1.json");
    assert!(sanitize_lease_filename("../bad").is_err());
    assert!(sanitize_lease_filename("a/b").is_err());
    assert!(sanitize_lease_filename("").is_err());
}
