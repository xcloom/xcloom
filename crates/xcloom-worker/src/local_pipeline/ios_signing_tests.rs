use super::{
    ensure_ios_app_signed_keychainless, load_compiled_entitlements_for_bundle,
    should_use_keychainless_ios_build_signing, sign_built_ios_app_keychainless,
};
use crate::LocalBuildOptions;
use std::path::PathBuf;
use xcloom_test_support::PlistWriteNoSyncExt;

fn minimal_arm64_macho_for_test() -> Vec<u8> {
    let mut buf = vec![0u8; 0x8000];
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&144u32.to_le_bytes());
    buf[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    buf[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c0 + 4..c0 + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    buf[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    buf[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());

    let c1 = 104usize;
    buf[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    buf[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    buf[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    buf[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    buf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    buf
}

fn write_synthetic_ios_bundle(
    bundle_dir: &std::path::Path,
    exec_name: &str,
    bundle_id: &str,
    pkg_type: &str,
    macho: &[u8],
) {
    std::fs::create_dir_all(bundle_dir).unwrap();
    let bin = bundle_dir.join(exec_name);
    std::fs::write(&bin, macho).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut info = plist::Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String(bundle_id.into()),
    );
    info.insert(
        "CFBundleExecutable".into(),
        plist::Value::String(exec_name.into()),
    );
    info.insert(
        "CFBundlePackageType".into(),
        plist::Value::String(pkg_type.into()),
    );
    info.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
    info.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0".into()),
    );
    plist::Value::Dictionary(info)
        .write_xml_nosync(bundle_dir.join("Info.plist"))
        .unwrap();
}

fn write_synthetic_ios_app(dir: &std::path::Path, bundle_id: &str) -> PathBuf {
    let app = dir.join("Demo.app");
    write_synthetic_ios_bundle(
        &app,
        "Demo",
        bundle_id,
        "APPL",
        &minimal_arm64_macho_for_test(),
    );
    app
}

fn synth_dev_profile_cms_with_opts(
    team_id: &str,
    bundle_id_pattern: &str,
    cert_der: &[u8],
    uuid: &str,
    expired: bool,
    with_wildcards: bool,
) -> Vec<u8> {
    let now = std::time::SystemTime::now();
    let (created, exp) = if expired {
        (
            now - std::time::Duration::from_secs(86_400 * 120),
            now - std::time::Duration::from_secs(3600),
        )
    } else {
        (now, now + std::time::Duration::from_secs(86_400 * 90))
    };
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(format!("{team_id}.{bundle_id_pattern}")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String(team_id.into()),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    if with_wildcards {
        ent.insert(
            "com.apple.developer.associated-domains".into(),
            plist::Value::String("*".into()),
        );
        ent.insert(
            "keychain-access-groups".into(),
            plist::Value::Array(vec![plist::Value::String(format!("{team_id}.*"))]),
        );
    }
    let mut pl = plist::Dictionary::new();
    pl.insert("UUID".into(), plist::Value::String(uuid.into()));
    pl.insert("Name".into(), plist::Value::String("Dogfood Dev".into()));
    pl.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    pl.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    pl.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    pl.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(vec![plist::Value::Data(cert_der.to_vec())]),
    );
    pl.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(vec![plist::Value::String("00008140-0001".into())]),
    );
    pl.insert(
        "CreationDate".into(),
        plist::Value::Date(plist::Date::from(created)),
    );
    pl.insert(
        "ExpirationDate".into(),
        plist::Value::Date(plist::Date::from(exp)),
    );
    let mut xml = Vec::new();
    plist::Value::Dictionary(pl)
        .to_writer_xml(&mut xml)
        .unwrap();
    xcloom_test_support::cms_signed_data(&xml)
}

fn synth_dev_profile_cms(team_id: &str, bundle_id: &str, cert_der: &[u8]) -> Vec<u8> {
    synth_dev_profile_cms_with_opts(
        team_id,
        bundle_id,
        cert_der,
        "11111111-2222-3333-4444-555555555555",
        false,
        false,
    )
}

#[test]
fn build_ios_xcodebuild_auto_resolves_p12_and_pem_provisioning_cache_without_keychain() {
    use sha2::Digest;
    use std::collections::BTreeMap;
    use xcloom_asc::{
        CachedCertEntry, CachedProfileEntry, CertSource, ProvisionLock, TeamProvisionManifest,
    };
    use xcloom_core::config::ApplePlatform;
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, CodeSignPrivateKey,
    };
    use xcloom_sign::profile::ProfileChannel;

    let tmp = tempfile::tempdir().unwrap();
    let external_cache = tmp.path().join("external-build-cache");
    std::fs::create_dir_all(&external_cache).unwrap();

    // Case 1: `.p12` + `.p12.password` + `.mobileprovision` in provisioning cache (zero `.key.pem`, zero Keychain).
    let p12_prov = tmp.path().join("prov-p12");
    let team_p12 = "TEAMP12001";
    let bid = "com.example.dogfood";
    let key_p12 = CodeSignPrivateKey::generate_p256();
    let cert_p12 = build_self_signed_x509_cert_with_ou_der(
        &key_p12,
        701,
        "Apple Development: Dogfood P12 (TEAMP12001)",
        team_p12,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let prof_p12 = synth_dev_profile_cms(team_p12, bid, &cert_p12);
    let p12_bytes = export_pkcs12_bundle(
        &key_p12,
        std::slice::from_ref(&cert_p12),
        "p12-pass-test",
        "dev",
    )
    .unwrap();
    {
        let _lock = ProvisionLock::acquire(&p12_prov).unwrap();
        let tdir = p12_prov.join(team_p12);
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(tdir.join("dev.cer"), &cert_p12).unwrap();
        std::fs::write(tdir.join("dev.p12"), &p12_bytes).unwrap();
        std::fs::write(tdir.join("dev.p12.password"), "p12-pass-test").unwrap();
        std::fs::write(tdir.join("dev.mobileprovision"), &prof_p12).unwrap();
        let cert_sha = hex::encode(sha2::Sha256::digest(&cert_p12));
        let mut mf = TeamProvisionManifest::new(team_p12, None);
        mf.certs.push(CachedCertEntry {
            id: "CERT_P12".into(),
            cert_type: "IOS_DEVELOPMENT".into(),
            team_id: team_p12.into(),
            sha256_fingerprint: cert_sha.clone(),
            cert_file: "dev.cer".into(),
            key_file: String::new(),
            p12_file: "dev.p12".into(),
            p12_password_file: Some("dev.p12.password".into()),
            source: CertSource::AscIssued,
            ..Default::default()
        });
        mf.profiles.insert(
            format!("development:{bid}"),
            CachedProfileEntry {
                id: "PROF_P12".into(),
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                team_id: team_p12.into(),
                app_id_prefix: team_p12.into(),
                bundle_id_pattern: bid.into(),
                profile_channel: ProfileChannel::Development,
                profile_file: "dev.mobileprovision".into(),
                expiration_unix: 0,
                cert_sha256s: vec![cert_sha],
                devices_hash: String::new(),
            },
        );
        xcloom_asc::save_team_manifest_locked(&p12_prov, &mf).unwrap();
    }

    // Use the pure resolver directly so concurrent `xcloom-worker` tests cannot observe a
    // mutated process-global `XCLOOM_PROVISIONING_CACHE_DIR`.
    let resolved_dir = xcloom_asc::resolve_provisioning_cache_dir_with(
        Some(&external_cache.join("provisioning")),
        Some(&p12_prov),
        None,
        None,
        true,
    );
    assert_eq!(resolved_dir.as_deref(), Some(p12_prov.as_path()));

    let opts = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        ..Default::default()
    };
    assert!(should_use_keychainless_ios_build_signing(
        &opts,
        ApplePlatform::Ios,
        "",
        &[bid.to_string()],
        resolved_dir.as_deref(),
    ));
    // Negative gating: cache for `com.example.dogfood` must NOT hijack Keychain signing
    // when building an unrelated target `com.acme.other`!
    assert!(
        !should_use_keychainless_ios_build_signing(
            &opts,
            ApplePlatform::Ios,
            "",
            &["com.acme.other".to_string()],
            resolved_dir.as_deref(),
        ),
        "cache covering only appA must not disable Keychain signing for appB"
    );
    assert!(
        !should_use_keychainless_ios_build_signing(
            &opts,
            ApplePlatform::Ios,
            "",
            &[],
            resolved_dir.as_deref(),
        ),
        "empty inferred bundle IDs must preserve Keychain signing"
    );

    let app_p12 = write_synthetic_ios_app(&tmp.path().join("out-p12"), bid);
    let signed_team = sign_built_ios_app_keychainless(
        &app_p12,
        &opts,
        "",
        resolved_dir.as_deref(),
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    assert_eq!(signed_team, team_p12);
    assert!(app_p12.join("embedded.mobileprovision").is_file());
    let vr = xcloom_sign::verify_signature_pure(&app_p12).unwrap();
    assert!(
        vr.valid && !vr.adhoc,
        "expected valid non-adhoc signature: {vr:?}"
    );

    // Case 2: `.cer` + `.key.pem` + `.mobileprovision` in provisioning cache (zero Keychain).
    let pem_prov = tmp.path().join("prov-pem");
    let team_pem = "TEAMPEM002";
    let key_pem = CodeSignPrivateKey::generate_p256();
    let cert_pem = build_self_signed_x509_cert_with_ou_der(
        &key_pem,
        702,
        "Apple Development: Dogfood PEM (TEAMPEM002)",
        team_pem,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let prof_pem = synth_dev_profile_cms(team_pem, bid, &cert_pem);
    {
        let _lock = ProvisionLock::acquire(&pem_prov).unwrap();
        let tdir = pem_prov.join(team_pem);
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(tdir.join("dev.cer"), &cert_pem).unwrap();
        std::fs::write(
            tdir.join("dev.key.pem"),
            key_pem.to_pkcs8_pem().unwrap().as_str(),
        )
        .unwrap();
        std::fs::write(tdir.join("dev.mobileprovision"), &prof_pem).unwrap();
        let cert_sha = hex::encode(sha2::Sha256::digest(&cert_pem));
        let mut mf = TeamProvisionManifest::new(team_pem, None);
        mf.certs.push(CachedCertEntry {
            id: "CERT_PEM".into(),
            cert_type: "IOS_DEVELOPMENT".into(),
            team_id: team_pem.into(),
            sha256_fingerprint: cert_sha.clone(),
            cert_file: "dev.cer".into(),
            key_file: "dev.key.pem".into(),
            p12_file: String::new(),
            p12_password_file: None,
            source: CertSource::AscIssued,
            ..Default::default()
        });
        mf.profiles.insert(
            format!("development:{bid}"),
            CachedProfileEntry {
                id: "PROF_PEM".into(),
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                team_id: team_pem.into(),
                app_id_prefix: team_pem.into(),
                bundle_id_pattern: bid.into(),
                profile_channel: ProfileChannel::Development,
                profile_file: "dev.mobileprovision".into(),
                expiration_unix: 0,
                cert_sha256s: vec![cert_sha],
                devices_hash: String::new(),
            },
        );
        xcloom_asc::save_team_manifest_locked(&pem_prov, &mf).unwrap();
    }
    let resolved_pem = xcloom_asc::resolve_provisioning_cache_dir_with(
        Some(&external_cache.join("provisioning")),
        Some(&pem_prov),
        None,
        None,
        true,
    );
    assert_eq!(resolved_pem.as_deref(), Some(pem_prov.as_path()));
    assert!(should_use_keychainless_ios_build_signing(
        &opts,
        ApplePlatform::Ios,
        "",
        &[bid.to_string()],
        resolved_pem.as_deref(),
    ));
    let app_pem = write_synthetic_ios_app(&tmp.path().join("out-pem"), bid);
    let signed_team_pem = sign_built_ios_app_keychainless(
        &app_pem,
        &opts,
        "",
        resolved_pem.as_deref(),
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    assert_eq!(signed_team_pem, team_pem);
    assert!(app_pem.join("embedded.mobileprovision").is_file());
    let vr_pem = xcloom_sign::verify_signature_pure(&app_pem).unwrap();
    assert!(
        vr_pem.valid && !vr_pem.adhoc,
        "expected valid non-adhoc PEM signature: {vr_pem:?}"
    );
}

#[test]
fn keychainless_ios_signing_hardening_entitlements_validation_nested_and_resign() {
    use std::collections::BTreeMap;
    use xcloom_asc::{ProvisionLock, TeamProvisionManifest};
    use xcloom_core::config::ApplePlatform;
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let team_a = "TEAMAAAA01";
    let team_b = "TEAMBBBB02";
    let bid = "com.example.hardened";
    let ext_bid = "com.example.hardened.widget";

    // 0. Ambiguous multi-team cache with no resolved team must NOT hijack Keychain signing.
    let multi_prov = tmp.path().join("multi-team-prov");
    {
        let _lock = ProvisionLock::acquire(&multi_prov).unwrap();
        for t in [team_a, team_b] {
            let mf = TeamProvisionManifest::new(t, None);
            xcloom_asc::save_team_manifest_locked(&multi_prov, &mf).unwrap();
        }
    }
    let base_opts = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        ..Default::default()
    };
    assert!(
        !should_use_keychainless_ios_build_signing(
            &base_opts,
            ApplePlatform::Ios,
            "",
            &[bid.to_string()],
            Some(&multi_prov),
        ),
        "ambiguous multi-team cache with no team must preserve Keychain signing"
    );

    // Mint cert A and cert B for explicit-p12 signing, wildcard-entitlement narrowing,
    // negative validation, and product_reuse re-signing tests.
    let key_a = CodeSignPrivateKey::generate_p256();
    let cert_a = build_self_signed_x509_cert_with_ou_der(
        &key_a,
        801,
        "Apple Development: Cert A (TEAMAAAA01)",
        team_a,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_a_path = tmp.path().join("a.p12");
    std::fs::write(
        &p12_a_path,
        export_pkcs12_bundle(&key_a, std::slice::from_ref(&cert_a), "pw-a", "a").unwrap(),
    )
    .unwrap();

    let key_b = CodeSignPrivateKey::generate_p256();
    let cert_b = build_self_signed_x509_cert_with_ou_der(
        &key_b,
        802,
        "Apple Development: Cert B (TEAMBBBB02)",
        team_b,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_b_path = tmp.path().join("b.p12");
    std::fs::write(
        &p12_b_path,
        export_pkcs12_bundle(&key_b, std::slice::from_ref(&cert_b), "pw-b", "b").unwrap(),
    )
    .unwrap();

    // (a) Wildcard profile entitlements (`associated-domains = "*"`, `keychain-access-groups = ["TEAM.*"]`)
    //     must be stripped / narrowed (never embedded verbatim with `*`).
    let wildcard_prof_path = tmp.path().join("wild.mobileprovision");
    let wild_bytes = synth_dev_profile_cms_with_opts(
        team_a,
        "*",
        &cert_a,
        "aaaaaaaa-1111-2222-3333-444444444444",
        false,
        true,
    );
    std::fs::write(&wildcard_prof_path, &wild_bytes).unwrap();
    let app_wild = write_synthetic_ios_app(&tmp.path().join("wild-app"), bid);
    let opts_a = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        p12_path: Some(p12_a_path.clone()),
        p12_password: "pw-a".into(),
        explicit_profile: Some(wildcard_prof_path.clone()),
        ..Default::default()
    };
    sign_built_ios_app_keychainless(
        &app_wild,
        &opts_a,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    let signed_ent = xcloom_sign::read_bundle_embedded_entitlements(&app_wild);
    assert_eq!(
        signed_ent
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some(format!("{team_a}.{bid}").as_str())
    );
    assert!(
        !signed_ent.contains_key("com.apple.developer.associated-domains"),
        "wildcard associated-domains='*' must be stripped: {signed_ent:?}"
    );
    if let Some(groups) = signed_ent
        .get("keychain-access-groups")
        .and_then(|v| v.as_array())
    {
        for item in groups {
            let s = item.as_string().unwrap_or("");
            assert!(
                !s.contains('*'),
                "keychain-access-groups must not contain literal wildcard: {signed_ent:?}"
            );
        }
    }

    // (b) Re-signing an already-signed `product_reuse` bundle with a DIFFERENT `--p12` and
    //     refreshed `--profile` must replace BOTH embedded profile bytes/UUID and signer team.
    let prof_b_path = tmp.path().join("b.mobileprovision");
    let prof_b_bytes = synth_dev_profile_cms_with_opts(
        team_b,
        bid,
        &cert_b,
        "bbbbbbbb-1111-2222-3333-444444444444",
        false,
        false,
    );
    std::fs::write(&prof_b_path, &prof_b_bytes).unwrap();
    let opts_b = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        p12_path: Some(p12_b_path),
        p12_password: "pw-b".into(),
        explicit_profile: Some(prof_b_path),
        ..Default::default()
    };
    let team_after = sign_built_ios_app_keychainless(
        &app_wild,
        &opts_b,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    assert_eq!(team_after, team_b);
    assert_eq!(
        std::fs::read(app_wild.join("embedded.mobileprovision")).unwrap(),
        prof_b_bytes
    );
    let vr_after = xcloom_sign::verify_signature_pure(&app_wild).unwrap();
    assert!(vr_after.valid && !vr_after.adhoc);
    assert_eq!(vr_after.team_id, team_b);

    // (c) Mismatched bundle ID `--profile` must fail closed.
    let wrong_bid_prof = tmp.path().join("wrong-bid.mobileprovision");
    std::fs::write(
        &wrong_bid_prof,
        synth_dev_profile_cms(team_a, "com.other.unrelated", &cert_a),
    )
    .unwrap();
    let opts_wrong_bid = LocalBuildOptions {
        explicit_profile: Some(wrong_bid_prof),
        ..opts_a.clone()
    };
    let err_bid = sign_built_ios_app_keychainless(
        &app_wild,
        &opts_wrong_bid,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap_err();
    assert!(
        format!("{err_bid:#}").contains("does not match app bundle ID"),
        "{err_bid:#}"
    );

    // (d) Expired `--profile` must fail closed.
    let expired_prof = tmp.path().join("expired.mobileprovision");
    std::fs::write(
        &expired_prof,
        synth_dev_profile_cms_with_opts(
            team_a,
            bid,
            &cert_a,
            "cccccccc-1111-2222-3333-444444444444",
            true,
            false,
        ),
    )
    .unwrap();
    let opts_expired = LocalBuildOptions {
        explicit_profile: Some(expired_prof),
        ..opts_a.clone()
    };
    let err_exp = sign_built_ios_app_keychainless(
        &app_wild,
        &opts_expired,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap_err();
    assert!(format!("{err_exp:#}").contains("expired"), "{err_exp:#}");

    // (e) Missing extension profile must fail closed.
    let app_with_ext = write_synthetic_ios_app(&tmp.path().join("ext-missing"), bid);
    write_synthetic_ios_bundle(
        &app_with_ext.join("PlugIns/Widget.appex"),
        "Widget",
        ext_bid,
        "XPC!",
        &minimal_arm64_macho_for_test(),
    );
    let exact_main_prof = tmp.path().join("exact-main.mobileprovision");
    std::fs::write(
        &exact_main_prof,
        synth_dev_profile_cms(team_a, bid, &cert_a),
    )
    .unwrap();
    let opts_missing_ext = LocalBuildOptions {
        explicit_profile: Some(exact_main_prof),
        ..opts_a.clone()
    };
    let err_ext = sign_built_ios_app_keychainless(
        &app_with_ext,
        &opts_missing_ext,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap_err();
    assert!(
        format!("{err_ext:#}").contains(ext_bid),
        "missing extension profile error must name extension bundle ID: {err_ext:#}"
    );

    // (f) Unreadable / missing nested bundle Info.plist must fail closed (never silently skipped).
    let app_bad_ext = write_synthetic_ios_app(&tmp.path().join("ext-bad-plist"), bid);
    let bad_ext_dir = app_bad_ext.join("PlugIns/Broken.appex");
    std::fs::create_dir_all(&bad_ext_dir).unwrap();
    std::fs::write(bad_ext_dir.join("Info.plist"), b"not a valid plist <<<").unwrap();
    let err_corrupt = sign_built_ios_app_keychainless(
        &app_bad_ext,
        &opts_a,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap_err();
    assert!(
        !format!("{err_corrupt:#}").is_empty(),
        "corrupt nested Info.plist must fail closed"
    );
    std::fs::remove_file(bad_ext_dir.join("Info.plist")).unwrap();
    let err_missing = sign_built_ios_app_keychainless(
        &app_bad_ext,
        &opts_a,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap_err();
    assert!(
        format!("{err_missing:#}").contains("missing Info.plist"),
        "{err_missing:#}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn oracle_codesign_verifies_keychainless_signed_ios_app_with_nested_appex_and_wildcard_profile() {
    use std::collections::BTreeMap;
    use std::process::Command;
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let sdk_out = Command::new("xcrun")
        .args(["--sdk", "iphoneos", "--show-sdk-path"])
        .output()
        .expect("xcrun --sdk iphoneos --show-sdk-path");
    assert!(
        sdk_out.status.success(),
        "iphoneos SDK required for codesign oracle: {}",
        String::from_utf8_lossy(&sdk_out.stderr)
    );
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();

    let src_c = tmp.path().join("main.c");
    std::fs::write(&src_c, "int main(void) { return 0; }\n").unwrap();
    let real_bin = tmp.path().join("real_arm64");
    let clang = Command::new("xcrun")
        .args([
            "--sdk",
            "iphoneos",
            "clang",
            "-arch",
            "arm64",
            "-target",
            "arm64-apple-ios17.0",
            "-isysroot",
            &sdk_path,
            src_c.to_str().unwrap(),
            "-o",
            real_bin.to_str().unwrap(),
        ])
        .output()
        .expect("compile real arm64 iphoneos binary");
    assert!(
        clang.status.success(),
        "clang failed: {}",
        String::from_utf8_lossy(&clang.stderr)
    );
    let macho = std::fs::read(&real_bin).unwrap();

    let team = "TEAMORA123";
    let main_bid = "com.example.oracleapp";
    let ext_bid = "com.example.oracleapp.widget";
    let app_dir = tmp.path().join("OracleApp.app");
    write_synthetic_ios_bundle(&app_dir, "OracleApp", main_bid, "APPL", &macho);
    let ext_dir = app_dir.join("PlugIns/Widget.appex");
    write_synthetic_ios_bundle(&ext_dir, "Widget", ext_bid, "XPC!", &macho);

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        901,
        "Apple Development: Oracle (TEAMORA123)",
        team,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_path = tmp.path().join("oracle.p12");
    std::fs::write(
        &p12_path,
        export_pkcs12_bundle(&key, std::slice::from_ref(&cert), "oracle-pw", "ora").unwrap(),
    )
    .unwrap();
    let wild_prof_path = tmp.path().join("wild.mobileprovision");
    std::fs::write(
        &wild_prof_path,
        synth_dev_profile_cms_with_opts(
            team,
            "*",
            &cert,
            "dddddddd-1111-2222-3333-444444444444",
            false,
            true,
        ),
    )
    .unwrap();

    let opts = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        p12_path: Some(p12_path),
        p12_password: "oracle-pw".into(),
        explicit_profile: Some(wild_prof_path),
        ..Default::default()
    };
    let signed_team =
        sign_built_ios_app_keychainless(&app_dir, &opts, "", None, &BTreeMap::new(), None, "Debug")
            .unwrap();
    assert_eq!(signed_team, team);

    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "--verbose=2"])
        .arg(&app_dir)
        .output()
        .expect("invoke /usr/bin/codesign --verify");
    assert!(
        verify.status.success(),
        "codesign --verify --deep --strict failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );

    for (target, expected_bid) in [(&app_dir, main_bid), (&ext_dir, ext_bid)] {
        let dump = Command::new("/usr/bin/codesign")
            .args(["-d", "--entitlements", ":-"])
            .arg(target)
            .output()
            .expect("invoke /usr/bin/codesign -d --entitlements :-");
        assert!(
            dump.status.success(),
            "codesign -d --entitlements failed for {}: {}",
            target.display(),
            String::from_utf8_lossy(&dump.stderr)
        );
        let xml = String::from_utf8_lossy(&dump.stdout);
        assert!(
            xml.contains(&format!("<string>{team}.{expected_bid}</string>")),
            "missing concrete application-identifier in {} entitlements:\n{xml}",
            target.display()
        );
        assert!(
            !xml.contains('*'),
            "literal wildcard '*' leaked into {} entitlements:\n{xml}",
            target.display()
        );
    }
}

fn synth_adhoc_profile_cms(
    team_id: &str,
    bundle_id_pattern: &str,
    cert_der: &[u8],
    uuid: &str,
) -> Vec<u8> {
    let now = std::time::SystemTime::now();
    let exp = now + std::time::Duration::from_secs(86_400 * 90);
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(format!("{team_id}.{bundle_id_pattern}")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String(team_id.into()),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
    let mut pl = plist::Dictionary::new();
    pl.insert("UUID".into(), plist::Value::String(uuid.into()));
    pl.insert("Name".into(), plist::Value::String("Explicit AdHoc".into()));
    pl.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    pl.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    pl.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    pl.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(vec![plist::Value::Data(cert_der.to_vec())]),
    );
    pl.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(vec![plist::Value::String("00008140-0001".into())]),
    );
    pl.insert(
        "CreationDate".into(),
        plist::Value::Date(plist::Date::from(now)),
    );
    pl.insert(
        "ExpirationDate".into(),
        plist::Value::Date(plist::Date::from(exp)),
    );
    let mut xml = Vec::new();
    plist::Value::Dictionary(pl)
        .to_writer_xml(&mut xml)
        .unwrap();
    xcloom_test_support::cms_signed_data(&xml)
}

#[test]
fn explicit_p12_and_profile_pins_explicit_profile_over_prov_cache_and_rejects_cert_mismatch() {
    use std::collections::BTreeMap;
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let team = "TEAMPIN001";
    let bid = "com.example.pinned";

    let key_a = CodeSignPrivateKey::generate_p256();
    let cert_a = build_self_signed_x509_cert_with_ou_der(
        &key_a,
        910,
        "Apple Development: Pin A (TEAMPIN001)",
        team,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_a_path = tmp.path().join("pin-a.p12");
    std::fs::write(
        &p12_a_path,
        export_pkcs12_bundle(&key_a, std::slice::from_ref(&cert_a), "pw-a", "a").unwrap(),
    )
    .unwrap();

    let key_other = CodeSignPrivateKey::generate_p256();
    let cert_other = build_self_signed_x509_cert_with_ou_der(
        &key_other,
        911,
        "Apple Development: Other (TEAMPIN001)",
        team,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();

    // Populate `prov_cache/<team>` with a valid Development profile for `bid` + `cert_a`.
    let prov_cache = tmp.path().join("prov-cache");
    let tdir = prov_cache.join(team);
    std::fs::create_dir_all(&tdir).unwrap();
    let cached_dev_bytes = synth_dev_profile_cms_with_opts(
        team,
        bid,
        &cert_a,
        "11111111-aaaa-bbbb-cccc-000000000001",
        false,
        false,
    );
    std::fs::write(tdir.join("cached-dev.mobileprovision"), &cached_dev_bytes).unwrap();

    // (a) Explicit AdHoc wildcard `--profile` must be embedded verbatim rather than being
    //     silently overridden by the cached Development profile in `prov_cache`.
    let explicit_adhoc_path = tmp.path().join("explicit-adhoc.mobileprovision");
    let explicit_adhoc_bytes =
        synth_adhoc_profile_cms(team, "*", &cert_a, "22222222-aaaa-bbbb-cccc-000000000002");
    std::fs::write(&explicit_adhoc_path, &explicit_adhoc_bytes).unwrap();

    let app = write_synthetic_ios_app(&tmp.path().join("app-pin"), bid);
    let opts_pin = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        p12_path: Some(p12_a_path.clone()),
        p12_password: "pw-a".into(),
        explicit_profile: Some(explicit_adhoc_path),
        ..Default::default()
    };
    let signed_team = sign_built_ios_app_keychainless(
        &app,
        &opts_pin,
        "",
        Some(&prov_cache),
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    assert_eq!(signed_team, team);
    assert_eq!(
        std::fs::read(app.join("embedded.mobileprovision")).unwrap(),
        explicit_adhoc_bytes,
        "explicit AdHoc/wildcard --profile must be pinned instead of falling back to cached Dev profile"
    );
    assert_ne!(
        std::fs::read(app.join("embedded.mobileprovision")).unwrap(),
        cached_dev_bytes
    );

    // (b) Explicit `--profile` whose cert does NOT match `--p12` must FAIL CLOSED even though
    //     `prov_cache` contains a matching profile for `--p12`!
    let mismatched_cert_prof = tmp.path().join("wrong-cert.mobileprovision");
    std::fs::write(
        &mismatched_cert_prof,
        synth_dev_profile_cms_with_opts(
            team,
            bid,
            &cert_other,
            "33333333-aaaa-bbbb-cccc-000000000003",
            false,
            false,
        ),
    )
    .unwrap();
    let opts_mismatch = LocalBuildOptions {
        explicit_profile: Some(mismatched_cert_prof),
        ..opts_pin
    };
    let err = sign_built_ios_app_keychainless(
        &app,
        &opts_mismatch,
        "",
        Some(&prov_cache),
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("does not authorize the provided signing certificate"),
        "explicit --profile with mismatched cert must fail closed: {err:#}"
    );
}

#[test]
fn product_reuse_skips_rewrite_when_credentials_unchanged_and_refreshes_marker_when_changed() {
    use crate::product_reuse::{products_signature, BuildIdentity, ReuseSession};
    use std::collections::{BTreeMap, HashMap};
    use std::process::Command;
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(&args)
            .status()
            .unwrap()
            .success());
    }
    std::fs::write(repo.join("main.swift"), "print(1)\n").unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["add", "main.swift"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["commit", "-q", "-m", "init"])
        .status()
        .unwrap()
        .success());

    let dd = tmp.path().join("dd");
    let cache = tmp.path().join("cache");
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let products_subdir = "Debug-iphoneos";
    let products_dir = dd.join("Build/Products").join(products_subdir);
    let bid = "com.example.reuseapp";
    let app = write_synthetic_ios_app(&products_dir, bid);

    let team_a = "TEAMREU001";
    let key_a = CodeSignPrivateKey::generate_p256();
    let cert_a = build_self_signed_x509_cert_with_ou_der(
        &key_a,
        920,
        "Apple Development: Reuse A (TEAMREU001)",
        team_a,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_a = tmp.path().join("a.p12");
    std::fs::write(
        &p12_a,
        export_pkcs12_bundle(&key_a, std::slice::from_ref(&cert_a), "pw-a", "a").unwrap(),
    )
    .unwrap();
    let prof_a = tmp.path().join("a.mobileprovision");
    std::fs::write(
        &prof_a,
        synth_dev_profile_cms_with_opts(
            team_a,
            bid,
            &cert_a,
            "aaaaaaaa-reuse-0001-0001-000000000001",
            false,
            false,
        ),
    )
    .unwrap();

    let team_b = "TEAMREU002";
    let key_b = CodeSignPrivateKey::generate_p256();
    let cert_b = build_self_signed_x509_cert_with_ou_der(
        &key_b,
        921,
        "Apple Development: Reuse B (TEAMREU002)",
        team_b,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_b = tmp.path().join("b.p12");
    std::fs::write(
        &p12_b,
        export_pkcs12_bundle(&key_b, std::slice::from_ref(&cert_b), "pw-b", "b").unwrap(),
    )
    .unwrap();
    let prof_b = tmp.path().join("b.mobileprovision");
    let prof_b_bytes = synth_dev_profile_cms_with_opts(
        team_b,
        bid,
        &cert_b,
        "bbbbbbbb-reuse-0002-0002-000000000002",
        false,
        false,
    );
    std::fs::write(&prof_b, &prof_b_bytes).unwrap();

    let opts_a = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        p12_path: Some(p12_a),
        p12_password: "pw-a".into(),
        explicit_profile: Some(prof_a),
        ..Default::default()
    };
    let opts_b = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        p12_path: Some(p12_b),
        p12_password: "pw-b".into(),
        explicit_profile: Some(prof_b),
        ..Default::default()
    };

    let cmd = vec![
        "xcodebuild".to_string(),
        "-scheme".to_string(),
        "Demo".to_string(),
        "CODE_SIGNING_ALLOWED=NO".to_string(),
    ];
    let build_env = HashMap::new();
    let id = BuildIdentity {
        command: &cmd,
        build_env: &build_env,
        worktree: &repo,
        derived_data: &dd,
        cache_base: &cache,
        socket_dir: &sock_dir,
        xcode_build: "17A100",
    };

    // Build 1: sign BEFORE `after_real_build`.
    let mut s1 = ReuseSession::with_enabled(&repo, &dd, &cache, products_subdir, true);
    assert!(s1.try_reuse(&id).is_none());
    sign_built_ios_app_keychainless(&app, &opts_a, "", None, &BTreeMap::new(), None, "Debug")
        .unwrap();
    s1.after_real_build(
        &id,
        &serde_json::json!([]),
        "/Applications/Xcode.app",
        false,
    );
    let sig_after_build1 = products_signature(&products_dir).unwrap();

    // Build 2 (unchanged cert A + profile A): hits `current`, SKIPS rewrite, preserves marker.
    let mut s2 = ReuseSession::with_enabled(&repo, &dd, &cache, products_subdir, true);
    let hit2 = s2.try_reuse(&id).expect("expected current hit on build 2");
    assert_eq!(s2.json()["state"], "current");
    let (team2, did_resign2) = ensure_ios_app_signed_keychainless(
        std::path::Path::new(hit2.app_path.as_deref().unwrap()),
        &opts_a,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    assert_eq!(team2, team_a);
    assert!(
        !did_resign2,
        "unchanged cert/profile on current hit must skip in-place rewrite"
    );
    assert_eq!(
        products_signature(&products_dir).unwrap(),
        sig_after_build1,
        "products_signature must stay identical when no re-sign occurred"
    );

    // Build 3 (switched to cert B + profile B): re-signs AND refreshes marker.
    let mut s3 = ReuseSession::with_enabled(&repo, &dd, &cache, products_subdir, true);
    let hit3 = s3.try_reuse(&id).expect("expected current hit on build 3");
    assert_eq!(s3.json()["state"], "current");
    let (team3, did_resign3) = ensure_ios_app_signed_keychainless(
        std::path::Path::new(hit3.app_path.as_deref().unwrap()),
        &opts_b,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    assert_eq!(team3, team_b);
    assert!(did_resign3, "switched cert/profile must re-sign");
    s3.refresh_products_signature().unwrap();
    assert_eq!(
        std::fs::read(app.join("embedded.mobileprovision")).unwrap(),
        prof_b_bytes
    );

    // Build 4 (still cert B + profile B): hits `current` (marker was refreshed!) and skips rewrite.
    let mut s4 = ReuseSession::with_enabled(&repo, &dd, &cache, products_subdir, true);
    let hit4 = s4
        .try_reuse(&id)
        .expect("refreshed marker must yield a current hit on build 4");
    assert_eq!(
        s4.json()["state"],
        "current",
        "expected current hit after refresh_products_signature, got {}",
        s4.json()
    );
    let (team4, did_resign4) = ensure_ios_app_signed_keychainless(
        std::path::Path::new(hit4.app_path.as_deref().unwrap()),
        &opts_b,
        "",
        None,
        &BTreeMap::new(),
        None,
        "Debug",
    )
    .unwrap();
    assert_eq!(team4, team_b);
    assert!(
        !did_resign4,
        "build 4 with same cert B/profile B must skip rewrite"
    );
}

#[test]
fn load_compiled_entitlements_scopes_xcent_search_to_requested_iphoneos_configuration() {
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let app = write_synthetic_ios_app(&tmp.path().join("out"), "com.example.cfg");
    let dd = tmp.path().join("dd");

    let write_xcent = |rel: &str, group: &str| {
        let p = dd.join("Build/Intermediates.noindex").join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut d = plist::Dictionary::new();
        d.insert(
            "com.apple.security.application-groups".into(),
            plist::Value::Array(vec![plist::Value::String(group.into())]),
        );
        plist::Value::Dictionary(d).write_xml_nosync(&p).unwrap();
    };
    // Decoy Release and Simulator intermediates must NOT bleed into a Debug-iphoneos build.
    write_xcent(
        "App.build/Debug-iphonesimulator/Demo.build/Demo.app.xcent",
        "group.sim.decoy",
    );
    write_xcent(
        "App.build/Release-iphoneos/Demo.build/Demo.app.xcent",
        "group.release.decoy",
    );
    write_xcent(
        "App.build/Debug-iphoneos/Demo.build/Demo.app.xcent",
        "group.debug.real",
    );

    let ent = load_compiled_entitlements_for_bundle(
        &app,
        "com.example.cfg",
        &BTreeMap::new(),
        Some(&dd),
        "Debug",
    );
    assert_eq!(
        ent.get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("group.debug.real"),
        "Debug-iphoneos must load only Debug-iphoneos xcent: {ent:?}"
    );
}
