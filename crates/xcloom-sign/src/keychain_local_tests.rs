use super::*;
use crate::der_cms::{build_self_signed_x509_cert_with_ou_der, CodeSignPrivateKey};
use crate::profile::resolve_entitlements_intersected_with_profile;

fn make_test_profile(
    team_id: &str,
    app_id_pattern: &str,
    udids: &[&str],
    certs_der: &[&[u8]],
) -> Vec<u8> {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(app_id_pattern.into()),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    let mut root = Dictionary::new();
    root.insert("UUID".into(), plist::Value::String("TEST-UUID-1234".into()));
    root.insert("Name".into(), plist::Value::String("Dev Profile".into()));
    root.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    root.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(
            udids
                .iter()
                .map(|u| plist::Value::String((*u).into()))
                .collect(),
        ),
    );
    root.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(
            certs_der
                .iter()
                .map(|c| plist::Value::Data(c.to_vec()))
                .collect(),
        ),
    );
    root.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    let mut xml = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

#[test]
fn parse_security_find_identity_filters_dev_and_skips_cssmerr() {
    let sample = "\
  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \"Apple Development: Jane Doe (TEAM123456)\"\n\
  2) BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB \"Apple Distribution: Acme Inc (TEAM123456)\"\n\
  3) CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC \"Apple Development: Expired (TEAM123456)\" (CSSMERR_TP_CERT_EXPIRED)\n\
  4) DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD \"iPhone Developer: Legacy User (TEAM654321)\"\n\
 4 valid identities found\n";
    let ids = parse_security_find_identity_output(sample);
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0].sha1_hex, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert_eq!(ids[0].team_id.as_deref(), Some("TEAM123456"));
    assert_eq!(ids[1].sha1_hex, "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD");
    assert_eq!(ids[1].team_id.as_deref(), Some("TEAM654321"));
}

#[test]
fn match_local_keychain_signing_pairs_identity_profile_and_surfaces_dev_suffix_hint() {
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Development: Jane Doe (TEAM123456)",
        "TEAM123456",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let details = extract_x509_cert_details(&cert).unwrap();
    let mut ids = vec![LocalKeychainIdentity {
        sha1_hex: details.sha1_hex.to_ascii_uppercase(),
        common_name: details.common_name.clone(),
        team_id: Some("PERSONAL99".into()),
        cert_sha256_hex: None,
        cert_der: None,
    }];
    enrich_identities_with_public_certs(&mut ids, std::slice::from_ref(&cert));
    assert_eq!(
        ids[0].team_id.as_deref(),
        Some("TEAM123456"),
        "X.509 OU must override CN personal suffix"
    );
    assert_eq!(
        ids[0].cert_sha256_hex.as_deref(),
        Some(details.sha256_hex.as_str())
    );

    let prof_bytes = make_test_profile(
        "TEAM123456",
        "TEAM123456.com.example.App",
        &["UDID-1"],
        &[&cert],
    );
    let td = tempfile::tempdir().unwrap();
    let prof_path = td.path().join("app.mobileprovision");
    fs::write(&prof_path, &prof_bytes).unwrap();
    let profiles = load_profiles_with_paths(&[td.path().to_path_buf()]);
    assert_eq!(profiles.len(), 1);

    // Exact match on base bundle ID succeeds.
    match match_local_keychain_signing(
        &ids,
        &profiles,
        "com.example.App",
        None,
        None,
        Some("UDID-1"),
        None,
    ) {
        LocalKeychainMatch::Matched(plan) => {
            assert_eq!(plan.team_id, "TEAM123456");
            assert_eq!(plan.profile_path, prof_path);
        }
        other => panic!("expected Matched, got {other:?}"),
    }

    // Requesting `.dev` when only base profile exists returns BaseBundleIdOnly.
    match match_local_keychain_signing(
        &ids,
        &profiles,
        "com.example.App.dev",
        Some("com.example.App"),
        None,
        None,
        None,
    ) {
        LocalKeychainMatch::BaseBundleIdOnly {
            requested_bundle_id,
            base_bundle_id,
            ..
        } => {
            assert_eq!(requested_bundle_id, "com.example.App.dev");
            assert_eq!(base_bundle_id, "com.example.App");
            let msg =
                format_dev_suffix_profile_mismatch_error(&requested_bundle_id, &base_bundle_id);
            assert_eq!(
                msg,
                "No provisioning profile matches 'com.example.App.dev' (found one for 'com.example.App'). Pass --bundle-id-suffix \"\" to reuse your existing profile, or run 'xcloom provision --bundle-id com.example.App.dev --profile-type ios-app-development'."
            );
        }
        other => panic!("expected BaseBundleIdOnly, got {other:?}"),
    }

    // Unprovisioned UDID reports UdidNotProvisioned.
    match match_local_keychain_signing(
        &ids,
        &profiles,
        "com.example.App",
        None,
        None,
        Some("UDID-MISSING"),
        None,
    ) {
        LocalKeychainMatch::UdidNotProvisioned { udid, team_id, .. } => {
            assert_eq!(udid, "UDID-MISSING");
            assert_eq!(team_id, "TEAM123456");
        }
        other => panic!("expected UdidNotProvisioned, got {other:?}"),
    }
}

#[test]
fn corrupt_pem_in_keychain_dump_is_tolerated_and_valid_certs_survive() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine;

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        42,
        "Apple Development: Org User (PERSONAL01)",
        "ORGTEAM999",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let details = extract_x509_cert_details(&cert).unwrap();
    let valid_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        B64_STD.encode(&cert)
    );

    // Interleave invalid base64, an unterminated block, non-UTF-8 noise, and the valid cert.
    let mut raw_dump = Vec::new();
    raw_dump.extend_from_slice(b"\xff\xfecomment\n");
    raw_dump.extend_from_slice(
        b"-----BEGIN CERTIFICATE-----\n!!!NOT-VALID-BASE64!!!\n-----END CERTIFICATE-----\n",
    );
    raw_dump.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nUNTERMINATED_BLOCK\n");
    raw_dump.extend_from_slice(valid_pem.as_bytes());

    let ders_lenient = parse_certificates_pem_lenient(&raw_dump);
    assert_eq!(ders_lenient.len(), 1);
    assert_eq!(ders_lenient[0], cert);

    let ders_std = crate::der_cms::parse_certificates_pem_or_der(&raw_dump).unwrap();
    assert_eq!(ders_std.len(), 1);
    assert_eq!(ders_std[0], cert);

    let mut ids = vec![LocalKeychainIdentity {
        sha1_hex: details.sha1_hex.to_ascii_uppercase(),
        common_name: "Apple Development: Org User (PERSONAL01)".into(),
        team_id: Some("PERSONAL01".into()),
        cert_sha256_hex: None,
        cert_der: None,
    }];
    enrich_identities_with_public_certs(&mut ids, &ders_lenient);
    assert_eq!(ids[0].team_id.as_deref(), Some("ORGTEAM999"));
    assert_eq!(
        ids[0].cert_sha256_hex.as_deref(),
        Some(details.sha256_hex.as_str())
    );

    // Single corrupt PEM file with zero valid certs must still error in strict entry point.
    assert!(crate::der_cms::parse_certificates_pem_or_der(
        b"-----BEGIN CERTIFICATE-----\n!!!BAD!!!\n-----END CERTIFICATE-----\n"
    )
    .is_err());
}

#[test]
fn global_identity_profile_scoring_prefers_exact_match_and_udid_over_first_identity() {
    let key1 = CodeSignPrivateKey::generate_p256();
    let cert1 = build_self_signed_x509_cert_with_ou_der(
        &key1,
        1,
        "Apple Development: First (TEAM111111)",
        "TEAM111111",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let d1 = extract_x509_cert_details(&cert1).unwrap();

    let key2 = CodeSignPrivateKey::generate_p256();
    let cert2 = build_self_signed_x509_cert_with_ou_der(
        &key2,
        2,
        "Apple Development: Second (TEAM222222)",
        "TEAM222222",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let d2 = extract_x509_cert_details(&cert2).unwrap();

    let ids = vec![
        LocalKeychainIdentity {
            sha1_hex: d1.sha1_hex.to_ascii_uppercase(),
            common_name: d1.common_name,
            team_id: Some("TEAM111111".into()),
            cert_sha256_hex: Some(d1.sha256_hex),
            cert_der: Some(cert1.clone()),
        },
        LocalKeychainIdentity {
            sha1_hex: d2.sha1_hex.to_ascii_uppercase(),
            common_name: d2.common_name,
            team_id: Some("TEAM222222".into()),
            cert_sha256_hex: Some(d2.sha256_hex),
            cert_der: Some(cert2.clone()),
        },
    ];

    // First identity only has a wildcard `*` profile; second identity has an exact match.
    let td = tempfile::tempdir().unwrap();
    let p_wild = td.path().join("wild.mobileprovision");
    let p_exact = td.path().join("exact.mobileprovision");
    fs::write(
        &p_wild,
        make_test_profile("TEAM111111", "TEAM111111.*", &["UDID-A"], &[&cert1]),
    )
    .unwrap();
    fs::write(
        &p_exact,
        make_test_profile(
            "TEAM222222",
            "TEAM222222.com.example.App",
            &["UDID-A", "UDID-B"],
            &[&cert2],
        ),
    )
    .unwrap();
    let profiles = load_profiles_with_paths(&[td.path().to_path_buf()]);

    match match_local_keychain_signing(
        &ids,
        &profiles,
        "com.example.App",
        None,
        None,
        Some("UDID-A"),
        None,
    ) {
        LocalKeychainMatch::Matched(plan) => {
            assert_eq!(
                plan.team_id, "TEAM222222",
                "global scoring must pick exact bundle match (second identity) over wildcard (first identity)"
            );
            assert_eq!(plan.profile_path, p_exact);
            assert_eq!(plan.identity.sha1_hex, ids[1].sha1_hex);
        }
        other => panic!("expected Matched, got {other:?}"),
    }

    // UDID-B is only in the second profile -> must match second identity cleanly.
    match match_local_keychain_signing(
        &ids,
        &profiles,
        "com.example.App",
        None,
        None,
        Some("UDID-B"),
        None,
    ) {
        LocalKeychainMatch::Matched(plan) => {
            assert_eq!(plan.team_id, "TEAM222222");
            assert_eq!(plan.profile_path, p_exact);
        }
        other => panic!("expected Matched for UDID-B, got {other:?}"),
    }
}

#[test]
fn entitlement_intersection_preserves_real_entitlements_and_never_emits_raw_wildcards() {
    let mut prof_ent = Dictionary::new();
    prof_ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.*".into()),
    );
    prof_ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    prof_ent.insert(
        "com.apple.developer.associated-domains".into(),
        plist::Value::String("*".into()),
    );
    prof_ent.insert(
        "com.apple.security.application-groups".into(),
        plist::Value::Array(vec![plist::Value::String("*".into())]),
    );
    prof_ent.insert(
        "com.apple.developer.icloud-container-identifiers".into(),
        plist::Value::String("*".into()),
    );
    prof_ent.insert(
        "keychain-access-groups".into(),
        plist::Value::Array(vec![plist::Value::String("TEAM123456.*".into())]),
    );
    prof_ent.insert(
        "aps-environment".into(),
        plist::Value::String("development".into()),
    );

    let mut root = Dictionary::new();
    root.insert("UUID".into(), plist::Value::String("WILD-UUID".into()));
    root.insert("Name".into(), plist::Value::String("Wildcard Dev".into()));
    root.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String("TEAM123456".into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String("TEAM123456".into())]),
    );
    root.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(vec![plist::Value::String("UDID-1".into())]),
    );
    root.insert("Entitlements".into(), plist::Value::Dictionary(prof_ent));
    let mut xml = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();
    let cms = xcloom_test_support::cms_signed_data(&xml);
    let prof = ProvisioningProfileMeta::from_bytes(cms).unwrap();

    // Case 1: Compiled app carries real entitlements + one ungranted capability.
    let mut compiled = Dictionary::new();
    compiled.insert(
        "com.apple.developer.associated-domains".into(),
        plist::Value::Array(vec![plist::Value::String("applinks:example.com".into())]),
    );
    compiled.insert(
        "com.apple.security.application-groups".into(),
        plist::Value::Array(vec![plist::Value::String(
            "group.com.example.shared".into(),
        )]),
    );
    compiled.insert(
        "com.apple.developer.healthkit".into(),
        plist::Value::Boolean(true),
    );
    compiled.insert(
        "keychain-access-groups".into(),
        plist::Value::Array(vec![plist::Value::String(
            "$(AppIdentifierPrefix)com.example.shared".into(),
        )]),
    );

    let resolved = resolve_entitlements_intersected_with_profile(
        &compiled,
        &prof,
        "TEAM123456",
        "com.example.App",
        false,
    );
    assert_eq!(
        resolved
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM123456.com.example.App")
    );
    assert_eq!(
        resolved
            .get("com.apple.developer.associated-domains")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_string()).collect::<Vec<_>>()),
        Some(vec!["applinks:example.com"])
    );
    assert_eq!(
        resolved
            .get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_string()).collect::<Vec<_>>()),
        Some(vec!["group.com.example.shared"])
    );
    assert!(
        !resolved.contains_key("com.apple.developer.healthkit"),
        "ungranted compiled entitlement must be dropped"
    );
    assert!(
        !resolved.contains_key("com.apple.developer.icloud-container-identifiers"),
        "raw '*' profile wildcard must NEVER be emitted"
    );
    assert_eq!(
        resolved
            .get("keychain-access-groups")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_string()).collect::<Vec<_>>()),
        Some(vec!["TEAM123456.com.example.shared"])
    );

    // Case 2: Empty compiled entitlements against wildcard profile must NEVER emit raw '*'.
    let resolved_empty = resolve_entitlements_intersected_with_profile(
        &Dictionary::new(),
        &prof,
        "TEAM123456",
        "com.example.App",
        false,
    );
    assert!(!resolved_empty.contains_key("com.apple.developer.associated-domains"));
    assert!(!resolved_empty.contains_key("com.apple.security.application-groups"));
    assert!(!resolved_empty.contains_key("com.apple.developer.icloud-container-identifiers"));
    assert_eq!(
        resolved_empty
            .get("keychain-access-groups")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_string()).collect::<Vec<_>>()),
        Some(vec!["TEAM123456.com.example.App"]),
        "wildcard keychain-access-groups must expand to concrete bundle group"
    );
}

#[test]
fn prepare_macos_codesign_bundle_plans_embeds_per_appex_profile_and_entitlements() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Host.app");
    let appex_dir = app_dir.join("PlugIns/Widget.appex");
    fs::create_dir_all(&appex_dir).unwrap();

    let write_info = |dir: &Path, bid: &str, exec: &str| {
        let mut pl = Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String(exec.into()),
        );
        plist::Value::Dictionary(pl)
            .to_file_xml(dir.join("Info.plist"))
            .unwrap();
    };
    write_info(&app_dir, "com.example.Host", "Host");
    write_info(&appex_dir, "com.example.Host.Widget", "Widget");

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Development: Dev (TEAM123456)",
        "TEAM123456",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let details = extract_x509_cert_details(&cert).unwrap();

    let host_prof = ProvisioningProfileMeta::from_bytes(make_test_profile(
        "TEAM123456",
        "TEAM123456.com.example.Host",
        &["UDID-1"],
        &[&cert],
    ))
    .unwrap();
    let ext_prof = ProvisioningProfileMeta::from_bytes(make_test_profile(
        "TEAM123456",
        "TEAM123456.com.example.Host.Widget",
        &["UDID-1"],
        &[&cert],
    ))
    .unwrap();

    let ext_profiles = std::slice::from_ref(&ext_prof);
    let plans = prepare_macos_codesign_bundle_plans(
        &app_dir,
        &CodesignPlanRequest {
            required_device_udid: Some("UDID-1"),
            cert_sha256: Some(&details.sha256_hex),
            ..CodesignPlanRequest::auto(&host_prof, ext_profiles, "TEAM123456", "com.example.Host")
        },
    )
    .unwrap();

    assert_eq!(
        plans.len(),
        2,
        "must prepare both nested .appex and host .app"
    );
    let ext_plan = plans.iter().find(|p| p.bundle_path == appex_dir).unwrap();
    assert_eq!(
        ext_plan.profile_dest,
        appex_dir.join("embedded.mobileprovision")
    );
    assert_eq!(ext_plan.profile_bytes, ext_prof.raw_bytes);
    assert_eq!(
        ext_plan
            .entitlements
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM123456.com.example.Host.Widget")
    );

    let host_plan = plans.iter().find(|p| p.bundle_path == app_dir).unwrap();
    assert_eq!(
        host_plan.profile_dest,
        app_dir.join("embedded.mobileprovision")
    );
    assert_eq!(host_plan.profile_bytes, host_prof.raw_bytes);
    assert_eq!(
        host_plan
            .entitlements
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM123456.com.example.Host")
    );

    // Missing extension profile when host profile is exact (non-wildcard) must fail clearly.
    let err = prepare_macos_codesign_bundle_plans(
        &app_dir,
        &CodesignPlanRequest {
            required_device_udid: Some("UDID-1"),
            cert_sha256: Some(&details.sha256_hex),
            ..CodesignPlanRequest::auto(&host_prof, &[], "TEAM123456", "com.example.Host")
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("com.example.Host.Widget"), "got: {err}");
}

#[test]
fn keychain_preflight_only_exempts_explicit_ad_hoc_signing() {
    for (args, expected) in [
        (
            &["--force", "--sign", "-", "--timestamp=none", "Demo.app"][..],
            true,
        ),
        (
            &["--force", "--sign", "Apple Development", "Demo.app"],
            false,
        ),
        (&["--force", "--sign", "-", "-sOther", "Demo.app"], false),
        (
            &["--force", "--sign", "-", "--sign=Other", "Demo.app"],
            false,
        ),
        (&["--force", "--sign"], false),
    ] {
        let refs: Vec<_> = args.iter().map(OsStr::new).collect();
        assert_eq!(is_adhoc_codesign(&refs), expected, "{args:?}");
    }
}

#[test]
fn classify_codesign_keychain_error_and_bounded_timeout_and_unique_tmp() {
    assert!(classify_codesign_keychain_error(
        "errSecInternalComponent: errSecInteractionNotAllowed"
    )
    .is_some());
    assert!(classify_codesign_keychain_error("User interaction is not allowed.").is_some());
    assert!(classify_codesign_keychain_error("code object is not signed at all").is_none());

    #[cfg(unix)]
    {
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("10");
        let err = output_within(cmd, Duration::from_millis(60), true, "sleep-test")
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"), "got: {err}");
    }

    let p = Path::new("/tmp/Demo");
    let t1 = crate::macho_sign::unique_sign_tmp_path(p);
    let t2 = crate::macho_sign::unique_sign_tmp_path(p);
    assert_ne!(t1, t2, "atomic tmp paths must include unique seq/nonce");
    let s1 = t1.file_name().unwrap().to_string_lossy();
    assert!(
        s1.contains(&format!(".{}.", std::process::id())),
        "atomic tmp path must include PID: {s1}"
    );
}

#[test]
fn wildcard_profile_mismatch_never_emits_false_base_bundle_id_only_hint() {
    let key_profile = CodeSignPrivateKey::generate_p256();
    let cert_profile = build_self_signed_x509_cert_with_ou_der(
        &key_profile,
        10,
        "Apple Development: Profile Owner (ABCDE12345)",
        "ABCDE12345",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let prof_cert_details = extract_x509_cert_details(&cert_profile).unwrap();

    let key_other = CodeSignPrivateKey::generate_p256();
    let cert_other = build_self_signed_x509_cert_with_ou_der(
        &key_other,
        11,
        "Apple Development: Different Key (ABCDE12345)",
        "ABCDE12345",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let other_details = extract_x509_cert_details(&cert_other).unwrap();

    let mismatched_ids = vec![LocalKeychainIdentity {
        sha1_hex: other_details.sha1_hex.to_ascii_uppercase(),
        common_name: other_details.common_name,
        team_id: Some("ABCDE12345".into()),
        cert_sha256_hex: Some(other_details.sha256_hex),
        cert_der: Some(cert_other),
    }];
    let matching_ids = vec![LocalKeychainIdentity {
        sha1_hex: prof_cert_details.sha1_hex.to_ascii_uppercase(),
        common_name: prof_cert_details.common_name,
        team_id: Some("ABCDE12345".into()),
        cert_sha256_hex: Some(prof_cert_details.sha256_hex),
        cert_der: Some(cert_profile.clone()),
    }];

    // 1. Full wildcard `ABCDE12345.*` on disk with cert mismatch: MUST NOT report BaseBundleIdOnly.
    let td_wild = tempfile::tempdir().unwrap();
    fs::write(
        td_wild.path().join("wildcard.mobileprovision"),
        make_test_profile(
            "ABCDE12345",
            "ABCDE12345.*",
            &["UDID-GOOD"],
            &[&cert_profile],
        ),
    )
    .unwrap();
    let wild_profiles = load_profiles_with_paths(&[td_wild.path().to_path_buf()]);

    match match_local_keychain_signing(
        &mismatched_ids,
        &wild_profiles,
        "dev.xcloom.t3demo.dev",
        Some("dev.xcloom.t3demo"),
        Some("ABCDE12345"),
        Some("UDID-GOOD"),
        None,
    ) {
        LocalKeychainMatch::Unavailable { reason } => {
            assert!(
                !reason.contains("--bundle-id-suffix"),
                "wildcard cert mismatch must not mention --bundle-id-suffix: {reason}"
            );
            assert!(
                reason.contains("signing certificate"),
                "wildcard cert mismatch should explain cert mismatch: {reason}"
            );
        }
        other => panic!("expected Unavailable for wildcard cert mismatch, got {other:?}"),
    }

    // 2. Wildcard with cert + UDID mismatch: MUST NOT report BaseBundleIdOnly.
    match match_local_keychain_signing(
        &mismatched_ids,
        &wild_profiles,
        "dev.xcloom.t3demo.dev",
        Some("dev.xcloom.t3demo"),
        Some("ABCDE12345"),
        Some("UDID-MISSING"),
        None,
    ) {
        LocalKeychainMatch::Unavailable { .. } => {}
        other => panic!("expected Unavailable for wildcard cert+UDID mismatch, got {other:?}"),
    }

    // 3. Wildcard with matching cert + UDID mismatch: MUST report UdidNotProvisioned (not BaseBundleIdOnly).
    match match_local_keychain_signing(
        &matching_ids,
        &wild_profiles,
        "dev.xcloom.t3demo.dev",
        Some("dev.xcloom.t3demo"),
        Some("ABCDE12345"),
        Some("UDID-MISSING"),
        None,
    ) {
        LocalKeychainMatch::UdidNotProvisioned { udid, team_id, .. } => {
            assert_eq!(udid, "UDID-MISSING");
            assert_eq!(team_id, "ABCDE12345");
        }
        other => panic!("expected UdidNotProvisioned for wildcard UDID mismatch, got {other:?}"),
    }

    // 4. `find_base_bundle_profile_fallback_hint` MUST return None when a wildcard profile exists.
    assert_eq!(
        find_base_bundle_profile_fallback_hint(
            &[td_wild.path().to_path_buf()],
            "dev.xcloom.t3demo.dev",
            "dev.xcloom.t3demo",
            Some("ABCDE12345"),
            None,
        ),
        None,
        "wildcard profile covers .dev bundle ID and must never trigger BaseBundleIdOnly hint"
    );

    // 5. Prefix wildcard `ABCDE12345.dev.xcloom.*` MUST also never trigger BaseBundleIdOnly.
    let td_prefix = tempfile::tempdir().unwrap();
    fs::write(
        td_prefix.path().join("prefix.mobileprovision"),
        make_test_profile(
            "ABCDE12345",
            "ABCDE12345.dev.xcloom.*",
            &["UDID-GOOD"],
            &[&cert_profile],
        ),
    )
    .unwrap();
    let prefix_profiles = load_profiles_with_paths(&[td_prefix.path().to_path_buf()]);
    assert!(matches!(
        match_local_keychain_signing(
            &mismatched_ids,
            &prefix_profiles,
            "dev.xcloom.t3demo.dev",
            Some("dev.xcloom.t3demo"),
            Some("ABCDE12345"),
            None,
            None,
        ),
        LocalKeychainMatch::Unavailable { .. }
    ));
    assert_eq!(
        find_base_bundle_profile_fallback_hint(
            &[td_prefix.path().to_path_buf()],
            "dev.xcloom.t3demo.dev",
            "dev.xcloom.t3demo",
            Some("ABCDE12345"),
            None,
        ),
        None
    );

    // 6. Wildcard + exact base both on disk:
    //    - When neither matches the active cert -> MUST NOT return BaseBundleIdOnly.
    //    - When exact base DOES match the active cert while wildcard is stale -> returns BaseBundleIdOnly.
    let td_both = tempfile::tempdir().unwrap();
    fs::write(
        td_both.path().join("wildcard.mobileprovision"),
        make_test_profile(
            "ABCDE12345",
            "ABCDE12345.*",
            &["UDID-GOOD"],
            &[&cert_profile],
        ),
    )
    .unwrap();
    fs::write(
        td_both.path().join("exact_base.mobileprovision"),
        make_test_profile(
            "ABCDE12345",
            "ABCDE12345.dev.xcloom.t3demo",
            &["UDID-GOOD"],
            &[&cert_profile],
        ),
    )
    .unwrap();
    let both_profiles = load_profiles_with_paths(&[td_both.path().to_path_buf()]);
    assert!(
        matches!(
            match_local_keychain_signing(
                &mismatched_ids,
                &both_profiles,
                "dev.xcloom.t3demo.dev",
                Some("dev.xcloom.t3demo"),
                Some("ABCDE12345"),
                None,
                None,
            ),
            LocalKeychainMatch::Unavailable { .. }
        ),
        "cert mismatch across both wildcard and exact base must not report BaseBundleIdOnly"
    );

    let td_mixed = tempfile::tempdir().unwrap();
    fs::write(
        td_mixed.path().join("wildcard_stale.mobileprovision"),
        make_test_profile(
            "ABCDE12345",
            "ABCDE12345.*",
            &["UDID-GOOD"],
            &[mismatched_ids[0].cert_der.as_deref().unwrap()],
        ),
    )
    .unwrap();
    fs::write(
        td_mixed.path().join("exact_base_valid.mobileprovision"),
        make_test_profile(
            "ABCDE12345",
            "ABCDE12345.dev.xcloom.t3demo",
            &["UDID-GOOD"],
            &[&cert_profile],
        ),
    )
    .unwrap();
    let mixed_profiles = load_profiles_with_paths(&[td_mixed.path().to_path_buf()]);
    assert!(
        matches!(
            match_local_keychain_signing(
                &matching_ids,
                &mixed_profiles,
                "dev.xcloom.t3demo.dev",
                Some("dev.xcloom.t3demo"),
                Some("ABCDE12345"),
                Some("UDID-GOOD"),
                None,
            ),
            LocalKeychainMatch::BaseBundleIdOnly { .. }
        ),
        "exact base profile matching the active cert alongside a stale wildcard must still report BaseBundleIdOnly"
    );

    // 7. Exact non-wildcard profile ONLY (`ABCDE12345.dev.xcloom.t3demo`) MUST still produce the
    //    helpful BaseBundleIdOnly hint in both matching and fallback hint helpers.
    let td_exact = tempfile::tempdir().unwrap();
    fs::write(
        td_exact.path().join("exact_base.mobileprovision"),
        make_test_profile(
            "ABCDE12345",
            "ABCDE12345.dev.xcloom.t3demo",
            &["UDID-GOOD"],
            &[&cert_profile],
        ),
    )
    .unwrap();
    let exact_profiles = load_profiles_with_paths(&[td_exact.path().to_path_buf()]);
    match match_local_keychain_signing(
        &matching_ids,
        &exact_profiles,
        "dev.xcloom.t3demo.dev",
        Some("dev.xcloom.t3demo"),
        Some("ABCDE12345"),
        None,
        None,
    ) {
        LocalKeychainMatch::BaseBundleIdOnly {
            requested_bundle_id,
            base_bundle_id,
            ..
        } => {
            assert_eq!(requested_bundle_id, "dev.xcloom.t3demo.dev");
            assert_eq!(base_bundle_id, "dev.xcloom.t3demo");
        }
        other => {
            panic!("expected BaseBundleIdOnly for exact non-wildcard base profile, got {other:?}")
        }
    }
    let hint = find_base_bundle_profile_fallback_hint(
        &[td_exact.path().to_path_buf()],
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("ABCDE12345"),
        None,
    )
    .expect("exact non-wildcard base profile must still produce fallback hint");
    assert!(hint.contains("--bundle-id-suffix \"\""), "got: {hint}");
}

fn profile_with_entitlements(team_id: &str, ent: Dictionary) -> ProvisioningProfileMeta {
    let mut root = Dictionary::new();
    root.insert("UUID".into(), plist::Value::String("GROUPS-UUID".into()));
    root.insert("Name".into(), plist::Value::String("Groups Dev".into()));
    root.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    root.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(vec![plist::Value::String("UDID-1".into())]),
    );
    root.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    let mut xml = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();
    ProvisioningProfileMeta::from_bytes(xcloom_test_support::cms_signed_data(&xml)).unwrap()
}

fn string_array(items: &[&str]) -> plist::Value {
    plist::Value::Array(
        items
            .iter()
            .map(|s| plist::Value::String((*s).into()))
            .collect(),
    )
}

fn keychain_groups(ent: &Dictionary) -> Vec<&str> {
    ent.get("keychain-access-groups")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_string()).collect())
        .unwrap_or_default()
}

#[test]
fn apple_system_keychain_group_keeps_its_name_and_needs_the_profile_grant() {
    let mut prof_ent = Dictionary::new();
    prof_ent.insert(
        "application-identifier".into(),
        plist::Value::String("ABCDE12345.*".into()),
    );
    prof_ent.insert(
        "keychain-access-groups".into(),
        string_array(&["ABCDE12345.*", "com.apple.token"]),
    );
    let prof = profile_with_entitlements("ABCDE12345", prof_ent.clone());
    let bid = "com.example.FoodTruck.dev";

    // Profile groups only (no compiled entitlements): `com.apple.token` is not renamed to
    // `ABCDE12345.apple.token`.
    let from_profile =
        resolve_entitlements_intersected_with_profile(&Dictionary::new(), &prof, "", bid, false);
    assert_eq!(
        keychain_groups(&from_profile),
        ["ABCDE12345.com.example.FoodTruck.dev", "com.apple.token"]
    );

    // Compiled groups keep their names too.
    let mut compiled = Dictionary::new();
    compiled.insert(
        "keychain-access-groups".into(),
        string_array(&[
            "$(AppIdentifierPrefix)com.example.FoodTruck",
            "com.apple.token",
        ]),
    );
    let resolved = resolve_entitlements_intersected_with_profile(&compiled, &prof, "", bid, false);
    assert_eq!(
        keychain_groups(&resolved),
        ["ABCDE12345.com.example.FoodTruck", "com.apple.token"]
    );

    // A profile that does not grant `com.apple.token` drops it rather than prefixing it.
    prof_ent.insert(
        "keychain-access-groups".into(),
        string_array(&["ABCDE12345.*"]),
    );
    let without = profile_with_entitlements("ABCDE12345", prof_ent);
    let resolved =
        resolve_entitlements_intersected_with_profile(&compiled, &without, "", bid, false);
    assert_eq!(
        keychain_groups(&resolved),
        ["ABCDE12345.com.example.FoodTruck"]
    );
}

/// Each bundle plan notes what intersecting its entitlements with its profile removed: the
/// nested `.appex` from its own compiled entitlements, the app from the compiled snapshot.
#[test]
fn bundle_plans_note_the_entitlements_their_profiles_do_not_grant() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Host.app");
    let appex_dir = app_dir.join("PlugIns/Widget.appex");
    fs::create_dir_all(&appex_dir).unwrap();
    let macho = crate::tests::synth_macho_64(0x0100_000c, 2);
    for (dir, bid, exec) in [
        (&app_dir, "com.example.Host", "Host"),
        (&appex_dir, "com.example.Host.Widget", "Widget"),
    ] {
        let mut pl = Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String(exec.into()),
        );
        plist::Value::Dictionary(pl)
            .to_file_xml(dir.join("Info.plist"))
            .unwrap();
        fs::write(dir.join(exec), &macho).unwrap();
    }
    let weatherkit = || {
        let mut d = Dictionary::new();
        d.insert(
            "com.apple.developer.weatherkit".into(),
            plist::Value::Boolean(true),
        );
        d
    };
    let mut compiled = BTreeMap::new();
    compiled.insert(appex_dir.clone(), weatherkit());
    crate::sign_app_tree_pure(
        &app_dir,
        "TEAM123456",
        &compiled,
        &crate::SigningMaterial::AdHoc,
    )
    .unwrap();
    assert!(read_bundle_embedded_entitlements(&appex_dir)
        .contains_key("com.apple.developer.weatherkit"));

    let prof = |app_id: &str| {
        ProvisioningProfileMeta::from_bytes(make_test_profile(
            "TEAM123456",
            app_id,
            &["UDID-1"],
            &[],
        ))
        .unwrap()
    };
    let (host, widget) = (
        prof("TEAM123456.com.example.Host"),
        [prof("TEAM123456.com.example.Host.Widget")],
    );
    // The app's entitlements come from the snapshot; the extension, which it does not list, is
    // read from its executable.
    let snapshot = crate::CompiledEntitlements::from([(PathBuf::new(), weatherkit())]);
    let plans = prepare_macos_codesign_bundle_plans(
        &app_dir,
        &CodesignPlanRequest {
            compiled: Some(&snapshot),
            ..CodesignPlanRequest::auto(&host, &widget, "TEAM123456", "com.example.Host")
        },
    )
    .unwrap();
    for plan in &plans {
        assert_eq!(
            plan.entitlement_changes,
            ["removed `com.apple.developer.weatherkit` (profile 'Dev Profile' does not grant it)"],
            "{}",
            plan.bundle_path.display()
        );
        assert!(!plan
            .entitlements
            .contains_key("com.apple.developer.weatherkit"));
    }
    assert_eq!(plans.len(), 2);
}

/// A profile that lists no keychain groups grants none: the key is dropped (the app's own group
/// needs no entry), so the result passes the installability check.
#[test]
fn keychain_groups_without_a_profile_grant_are_dropped() {
    let mut prof_ent = Dictionary::new();
    prof_ent.insert(
        "application-identifier".into(),
        plist::Value::String("ABCDE12345.com.example.App.dev".into()),
    );
    prof_ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String("ABCDE12345".into()),
    );
    let prof = profile_with_entitlements("ABCDE12345", prof_ent);
    let mut compiled = Dictionary::new();
    compiled.insert(
        "keychain-access-groups".into(),
        string_array(&[
            "$(AppIdentifierPrefix)com.example.App.dev",
            "$(AppIdentifierPrefix)com.example.shared",
            "com.apple.token",
        ]),
    );
    let out = resolve_entitlements_intersected_with_profile(
        &compiled,
        &prof,
        "ABCDE12345",
        "com.example.App.dev",
        false,
    );
    assert!(!out.contains_key("keychain-access-groups"), "{out:?}");
    assert!(
        crate::entitlement_violations(&out, &prof.entitlements).is_empty(),
        "{:?}",
        crate::entitlement_violations(&out, &prof.entitlements)
    );
    let notes = crate::entitlement_narrowing_notes(&compiled, &out, "Groups Dev");
    assert_eq!(
        notes,
        ["removed `keychain-access-groups` (profile 'Groups Dev' does not grant it)"]
    );
}

/// Notes say what changed against what the bundle was built with, and nothing for a bundle
/// built without entitlements.
#[test]
fn entitlement_notes_report_removals_changes_and_additions_truthfully() {
    let mut before = Dictionary::new();
    before.insert("aps-environment".into(), "production".into());
    before.insert("com.apple.developer.weatherkit".into(), true.into());
    before.insert(
        "com.apple.security.application-groups".into(),
        string_array(&["group.a", "group.b"]),
    );
    before.insert("application-identifier".into(), "T.old".into());
    let mut after = Dictionary::new();
    after.insert("aps-environment".into(), "development".into());
    after.insert(
        "com.apple.security.application-groups".into(),
        string_array(&["group.a"]),
    );
    after.insert("beta-reports-active".into(), true.into());
    after.insert("application-identifier".into(), "T.new".into());
    after.insert("get-task-allow".into(), true.into());
    let notes = crate::entitlement_narrowing_notes(&before, &after, "P");
    assert_eq!(
        notes,
        [
            "changed `aps-environment` from `production` to `development` (profile 'P' grants only that)",
            "removed `com.apple.developer.weatherkit` (profile 'P' does not grant it)",
            "narrowed `com.apple.security.application-groups` to what profile 'P' grants",
            "added `beta-reports-active` (profile 'P' sets it)",
        ]
    );
    assert!(
        crate::entitlement_narrowing_notes(&Dictionary::new(), &after, "P").is_empty(),
        "an unsigned build asked for nothing, so nothing was removed"
    );
}

/// The Keychain plan builder applies `--entitlements` to the app and to every nested bundle the
/// way the pure signer does: `verify` keeps what was built, `auto` keeps what each profile
/// grants, `rewrite` suffixes the App Group first, `strip` removes it.
#[test]
fn bundle_plans_apply_the_entitlements_policy_to_the_app_and_every_extension() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Host.app");
    let appex_dir = app_dir.join("PlugIns/Widget.appex");
    fs::create_dir_all(&appex_dir).unwrap();
    let macho = crate::tests::synth_macho_64(0x0100_000c, 2);
    for (dir, bid, exec) in [
        (&app_dir, "com.example.Host.dev", "Host"),
        (&appex_dir, "com.example.Host.dev.Widget", "Widget"),
    ] {
        let mut pl = Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String(exec.into()),
        );
        plist::Value::Dictionary(pl)
            .to_file_xml(dir.join("Info.plist"))
            .unwrap();
        fs::write(dir.join(exec), &macho).unwrap();
    }
    let group = |g: &str| plist::Value::Array(vec![plist::Value::String(g.into())]);
    let mut built = Dictionary::new();
    built.insert(
        "com.apple.security.application-groups".into(),
        group("group.com.example.Host"),
    );
    built.insert(
        "com.apple.developer.weatherkit".into(),
        plist::Value::Boolean(true),
    );
    let compiled = BTreeMap::from([(app_dir.clone(), built.clone()), (appex_dir.clone(), built)]);
    crate::sign_app_tree_pure(
        &app_dir,
        "TEAM123456",
        &compiled,
        &crate::SigningMaterial::AdHoc,
    )
    .unwrap();

    // Each `.dev` profile grants only the suffixed App Group.
    let prof = |app_id: &str| {
        let mut meta = ProvisioningProfileMeta::from_bytes(make_test_profile(
            "TEAM123456",
            app_id,
            &["UDID-1"],
            &[],
        ))
        .unwrap();
        meta.entitlements.insert(
            "com.apple.security.application-groups".into(),
            group("group.com.example.Host.dev"),
        );
        meta
    };
    let host = prof("TEAM123456.com.example.Host.dev");
    let widget = [prof("TEAM123456.com.example.Host.dev.Widget")];
    for policy in [
        EntitlementsPolicy::Verify,
        EntitlementsPolicy::Auto,
        EntitlementsPolicy::Rewrite,
        EntitlementsPolicy::Strip,
    ] {
        let plans = prepare_macos_codesign_bundle_plans(
            &app_dir,
            &CodesignPlanRequest {
                policy,
                bundle_id_suffix: ".dev",
                root_rename: Some(("com.example.Host", "com.example.Host.dev")),
                ..CodesignPlanRequest::auto(&host, &widget, "TEAM123456", "com.example.Host.dev")
            },
        )
        .unwrap();
        assert_eq!(plans.len(), 2);
        for plan in &plans {
            let ent = &plan.entitlements;
            let groups = ent.get("com.apple.security.application-groups");
            let weatherkit = ent.contains_key("com.apple.developer.weatherkit");
            let what = format!("{policy:?} {}: {ent:?}", plan.bundle_path.display());
            match policy {
                EntitlementsPolicy::Verify => {
                    assert_eq!(groups, Some(&group("group.com.example.Host")), "{what}");
                    assert!(weatherkit, "{what}");
                }
                EntitlementsPolicy::Auto | EntitlementsPolicy::Strip => {
                    assert_eq!(groups, None, "{what}");
                    assert!(!weatherkit, "{what}");
                }
                EntitlementsPolicy::Rewrite => {
                    assert_eq!(groups, Some(&group("group.com.example.Host.dev")), "{what}");
                    assert!(!weatherkit, "{what}");
                }
            }
            assert_eq!(
                ent.get("application-identifier")
                    .and_then(plist::Value::as_string),
                Some(format!("TEAM123456.{}", plan.bundle_id).as_str()),
                "{what}"
            );
        }
    }
}
