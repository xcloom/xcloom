use super::*;
use xcloom_core::zip_read::ZipArchiveReader;
use xcloom_sign::LocalKeychainIdentity;

fn make_profile_with_entitlements(
    team_id: &str,
    app_id_pattern: &str,
    certs_der: &[&[u8]],
    extra_ent: &[(&str, Value)],
) -> ProvisioningProfileMeta {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String(app_id_pattern.into()),
    );
    ent.insert("beta-reports-active".into(), Value::Boolean(true));
    for (k, v) in extra_ent {
        ent.insert((*k).into(), v.clone());
    }
    let mut root = Dictionary::new();
    root.insert("UUID".into(), Value::String("IPA-KEYCHAIN-UUID".into()));
    root.insert("Name".into(), Value::String("IPA Keychain Profile".into()));
    root.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String(team_id.into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        Value::Array(vec![Value::String(team_id.into())]),
    );
    root.insert(
        "DeveloperCertificates".into(),
        Value::Array(certs_der.iter().map(|c| Value::Data(c.to_vec())).collect()),
    );
    root.insert("Entitlements".into(), Value::Dictionary(ent));
    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
    let cms = xcloom_test_support::cms_signed_data(&xml);
    ProvisioningProfileMeta::from_bytes(cms).unwrap()
}

#[test]
fn select_exact_codesign_identity_sha1_disambiguates_duplicate_common_names_by_team_and_profile_cert(
) {
    let id_team_a_old = LocalKeychainIdentity {
        sha1_hex: "1111111111111111111111111111111111111111".into(),
        common_name: "Apple Distribution: Acme Corp (TEAMAAAAAA)".into(),
        team_id: Some("TEAMAAAAAA".into()),
        cert_sha256_hex: Some("aaaa".repeat(16)),
        cert_der: None,
    };
    let id_team_a_new = LocalKeychainIdentity {
        sha1_hex: "2222222222222222222222222222222222222222".into(),
        common_name: "Apple Distribution: Acme Corp (TEAMAAAAAA)".into(),
        team_id: Some("TEAMAAAAAA".into()),
        cert_sha256_hex: Some("bbbb".repeat(16)),
        cert_der: None,
    };
    let id_team_b = LocalKeychainIdentity {
        sha1_hex: "3333333333333333333333333333333333333333".into(),
        common_name: "Apple Distribution: Beta Corp (TEAMBBBBBB)".into(),
        team_id: Some("TEAMBBBBBB".into()),
        cert_sha256_hex: Some("cccc".repeat(16)),
        cert_der: None,
    };
    let ids = vec![id_team_a_old, id_team_a_new, id_team_b];

    // Two certs share identical Common Name and Team ID; profile DeveloperCertificates selects #2 by exact 40-hex SHA-1.
    let picked = select_exact_codesign_identity_sha1(
        &ids,
        "Apple Distribution",
        Some("TEAMAAAAAA"),
        &["bbbb".repeat(16)],
    );
    assert_eq!(
        picked.as_deref(),
        Some("2222222222222222222222222222222222222222")
    );

    // Selecting by team ID picks Team B's exact SHA-1.
    let picked_b =
        select_exact_codesign_identity_sha1(&ids, "Apple Distribution", Some("TEAMBBBBBB"), &[]);
    assert_eq!(
        picked_b.as_deref(),
        Some("3333333333333333333333333333333333333333")
    );

    // Profile cert not matching any Keychain identity returns None instead of signing with a mismatched cert.
    assert!(select_exact_codesign_identity_sha1(
        &ids,
        "Apple Distribution",
        Some("TEAMAAAAAA"),
        &["dddd".repeat(16)],
    )
    .is_none());

    // Ad-hoc "-" passes through verbatim.
    assert_eq!(
        select_exact_codesign_identity_sha1(&ids, "-", None, &[]).as_deref(),
        Some("-")
    );
}

#[test]
fn synthesize_entitlements_intersects_with_profile_and_rejects_raw_wildcards() {
    let prof = make_profile_with_entitlements(
        "TEAM123456",
        "TEAM123456.com.example.*",
        &[],
        &[
            (
                "com.apple.developer.associated-domains",
                Value::String("*".into()),
            ),
            (
                "com.apple.security.application-groups",
                Value::Array(vec![Value::String("*".into())]),
            ),
            (
                "com.apple.developer.icloud-container-identifiers",
                Value::String("*".into()),
            ),
            ("aps-environment", Value::String("production".into())),
        ],
    );

    let mut archived = Dictionary::new();
    archived.insert(
        "com.apple.developer.associated-domains".into(),
        Value::Array(vec![Value::String("applinks:app.example.com".into())]),
    );
    archived.insert(
        "com.apple.developer.ungranted-entitlement".into(),
        Value::Boolean(true),
    );
    archived.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );

    let out = synthesize_entitlements(
        &archived,
        Some(&prof),
        "TEAM123456",
        "com.example.demo",
        ExportMethod::AppStore,
        true,
        false,
    );
    assert_eq!(
        out.get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM123456.com.example.demo")
    );
    assert_eq!(
        out.get("aps-environment").and_then(|v| v.as_string()),
        Some("production")
    );
    assert_eq!(
        out.get("com.apple.developer.associated-domains")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_string()).collect::<Vec<_>>()),
        Some(vec!["applinks:app.example.com"])
    );
    assert!(!out.contains_key("com.apple.developer.ungranted-entitlement"));
    assert!(!out.contains_key("com.apple.security.application-groups"));
    assert!(!out.contains_key("com.apple.developer.icloud-container-identifiers"));
}

#[test]
fn symbols_dir_is_packed_only_when_non_empty() {
    let td = tempfile::tempdir().unwrap();
    let stage = td.path().join("stage");
    let payload_app = stage.join("Payload/Demo.app");
    let symbols_dir = stage.join("Symbols");
    fs::create_dir_all(&payload_app).unwrap();
    fs::create_dir_all(&symbols_dir).unwrap();
    fs::write(payload_app.join("Info.plist"), b"<plist/>").unwrap();

    // Empty Symbols/ directory (or nested empty subdir) must NOT be packed into the IPA.
    fs::create_dir_all(symbols_dir.join("empty-sub")).unwrap();
    let top_empty = collect_ipa_top_dirs_with_symbols(&symbols_dir);
    assert_eq!(top_empty, vec!["Payload"]);
    let ipa_empty = td.path().join("empty-sym.ipa");
    pack_directory_to_ipa_zip(&stage, &top_empty, &ipa_empty).unwrap();
    let zr_empty = ZipArchiveReader::open(&ipa_empty).unwrap();
    assert!(
        !zr_empty
            .entries()
            .iter()
            .any(|e| e.name.starts_with("Symbols/")),
        "empty Symbols/ must not appear in IPA: {:?}",
        zr_empty
            .entries()
            .iter()
            .map(|e| &e.name)
            .collect::<Vec<_>>()
    );

    // Non-empty Symbols/ directory with a `.symbols` file MUST be packed into the IPA.
    fs::write(
        symbols_dir.join("11111111-2222-3333-4444-555555555555.symbols"),
        b"SYM",
    )
    .unwrap();
    let top_non_empty = collect_ipa_top_dirs_with_symbols(&symbols_dir);
    assert_eq!(top_non_empty, vec!["Payload", "Symbols"]);
    let ipa_full = td.path().join("with-sym.ipa");
    pack_directory_to_ipa_zip(&stage, &top_non_empty, &ipa_full).unwrap();
    let zr_full = ZipArchiveReader::open(&ipa_full).unwrap();
    assert!(
        zr_full
            .entries()
            .iter()
            .any(|e| e.name == "Symbols/11111111-2222-3333-4444-555555555555.symbols"),
        "non-empty Symbols/ file must be packed in IPA"
    );
}
