use super::*;

#[test]
fn checklist_covers_all_non_automatable_capabilities_and_free_apple_id() {
    let mut main_ent = Dictionary::new();
    main_ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.acme.app".into())]),
    );
    main_ent.insert(
        "com.apple.developer.icloud-container-identifiers".into(),
        Value::Array(vec![Value::String("iCloud.com.acme.app".into())]),
    );
    main_ent.insert(
        "com.apple.developer.associated-domains".into(),
        Value::Array(vec![Value::String("applinks:acme.example".into())]),
    );
    main_ent.insert(
        "com.apple.developer.applesignin".into(),
        Value::Array(vec![Value::String("Default".into())]),
    );
    main_ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );

    let mut ext_ent = Dictionary::new();
    ext_ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.acme.app".into())]),
    );

    let mut map = BTreeMap::new();
    map.insert("com.acme.app.dev".to_string(), main_ent);
    map.insert("com.acme.app.dev.widgets".to_string(), ext_ent);
    let ids = vec![
        "com.acme.app.dev".to_string(),
        "com.acme.app.dev.widgets".to_string(),
    ];

    let with_creds = compute_dev_manual_checklist(&ids, &map, true, ".dev");
    let cats: Vec<&str> = with_creds.iter().map(|i| i.category.as_str()).collect();
    assert_eq!(
        cats,
        vec![
            "app_groups",
            "icloud_containers",
            "associated_domains",
            "sign_in_with_apple",
            "push_notifications",
            "free_apple_id_account",
        ]
    );
    assert_eq!(with_creds[0].bundle_ids, ids);
    assert!(with_creds[0].detail.contains("group.com.acme.app.dev"));
    assert!(with_creds[1].detail.contains("iCloud.com.acme.app.dev"));
    assert!(with_creds[2].detail.contains("applinks:acme.example"));
    assert!(with_creds[3].detail.contains("aud"));
    assert!(with_creds[4].detail.contains("com.acme.app.dev"));
    assert!(with_creds[5].detail.contains("Personal Team"));

    let no_creds = compute_dev_manual_checklist(&ids, &BTreeMap::new(), false, ".dev");
    assert_eq!(no_creds.len(), 1);
    assert_eq!(no_creds[0].category, "free_apple_id_account");
    assert!(no_creds[0]
        .detail
        .contains("No App Store Connect API credentials found"));
}

#[test]
fn device_quota_warning_distinguishes_dry_run_and_live() {
    let udids = vec!["00008140-000A1B2C3D4E5F99".to_string()];
    let dry = format_device_quota_warning(&udids, true);
    assert!(dry.contains("Would register 1 new device"));
    assert!(dry.contains("100 devices"));
    assert!(dry.contains("00008140-000A1B2C3D4E5F99"));
    let live = format_device_quota_warning(&udids, false);
    assert!(live.contains("Registered 1 new device"));
}
