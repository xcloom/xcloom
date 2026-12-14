use super::asc_sync::{
    collect_candidate_local_keys, format_active_certificates_table, is_cert_quota_conflict,
};
use super::*;
use crate::{AscApiError, AscCredentials, AscUploadClient, WaitForBuildOptions};
use axum::extract::Path as AxumPath;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::FutureExt;
use p256::ecdsa::{signature::Verifier, Signature as P256Sig, SigningKey as P256SigningKey};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};
use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
use xcloom_sign::der_cms::{
    build_self_signed_x509_cert_der, build_self_signed_x509_cert_with_ou_der, build_x500_name_cn,
    build_x509_certificate_der, export_pkcs12_bundle, verify_pkcs10_csr_der,
};
use xcloom_sign::profile::{expand_app_identifier_prefix, ProfileChannel, ProvisioningProfileMeta};

fn make_test_asc_creds(dir: &Path) -> (AscCredentials, P256SigningKey) {
    let sk = P256SigningKey::generate();
    let p8 = dir.join("AuthKey_UNIT1.p8");
    fs::write(&p8, sk.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap();
    (
        AscCredentials {
            key_id: "UNIT1".into(),
            issuer_id: "11111111-2222-3333-4444-555555555555".into(),
            p8_path: p8,
        },
        sk,
    )
}

#[allow(clippy::too_many_arguments)]
fn synth_profile_cms(
    team_id: &str,
    app_id_key: &str,
    app_id_val: &str,
    cert_der: &[u8],
    udids: &[&str],
    extra_ent: Option<Dictionary>,
    exp_offset_secs: i64,
) -> Vec<u8> {
    let now = SystemTime::now();
    let exp = if exp_offset_secs >= 0 {
        now + Duration::from_secs(exp_offset_secs as u64)
    } else {
        now - Duration::from_secs((-exp_offset_secs) as u64)
    };
    let mut ent = extra_ent.unwrap_or_default();
    ent.insert(app_id_key.into(), Value::String(app_id_val.into()));
    let mut pl = Dictionary::new();
    if !team_id.is_empty() {
        pl.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String(team_id.into())]),
        );
    }
    pl.insert("Entitlements".into(), Value::Dictionary(ent));
    pl.insert(
        "DeveloperCertificates".into(),
        Value::Array(vec![Value::Data(cert_der.to_vec())]),
    );
    if !udids.is_empty() {
        pl.insert(
            "ProvisionedDevices".into(),
            Value::Array(udids.iter().map(|u| Value::String((*u).into())).collect()),
        );
    }
    pl.insert("ExpirationDate".into(), Value::Date(plist::Date::from(exp)));
    let mut xml = Vec::new();
    Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

#[test]
fn infer_asc_capabilities_covers_all_11_capability_families() {
    let mut ent = Dictionary::new();
    ent.insert(
        "com.apple.developer.aps-environment".into(),
        Value::String("production".into()),
    );
    ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.acme".into())]),
    );
    ent.insert(
        "com.apple.developer.associated-domains".into(),
        Value::Array(vec![Value::String("applinks:acme.com".into())]),
    );
    ent.insert(
        "com.apple.developer.applesignin".into(),
        Value::Array(vec![Value::String("Default".into())]),
    );
    ent.insert(
        "com.apple.developer.ubiquity-kvstore-identifier".into(),
        Value::String("TEAM.com.acme".into()),
    );
    ent.insert(
        "com.apple.developer.in-app-payments".into(),
        Value::Array(vec![Value::String("merchant.acme".into())]),
    );
    ent.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));
    ent.insert("com.apple.developer.SIRI".into(), Value::Boolean(true));
    ent.insert(
        "com.apple.developer.networking.wifi-info".into(),
        Value::Boolean(true),
    );
    ent.insert(
        "com.apple.developer.autofill-credential-provider".into(),
        Value::Boolean(true),
    );
    ent.insert(
        "com.apple.developer.PassKit.pass-type-identifiers".into(),
        Value::Array(vec![Value::String("pass.com.acme".into())]),
    );

    let caps = infer_asc_capabilities_from_entitlements(&ent);
    // Sign in with Apple is `APPLE_ID_AUTH` and Siri is `SIRIKIT` in Apple's documented
    // `CapabilityType` enum (the previous `SIGN_IN_WITH_APPLE` / `SIRI` values are not valid).
    assert_eq!(
        caps,
        vec![
            "ACCESS_WIFI_INFORMATION",
            "APPLE_ID_AUTH",
            "APPLE_PAY",
            "APP_GROUPS",
            "ASSOCIATED_DOMAINS",
            "AUTOFILL_CREDENTIAL_PROVIDER",
            "HEALTHKIT",
            "ICLOUD",
            "PUSH_NOTIFICATIONS",
            "SIRIKIT",
            "WALLET",
        ]
    );
    for c in &caps {
        assert!(
            crate::contract::CAPABILITY_TYPE.contains(&c.as_str()),
            "{c} is not a documented CapabilityType"
        );
    }
}

#[test]
fn infer_asc_capabilities_ignores_false_booleans_empty_arrays_and_blank_strings() {
    let mut ent = Dictionary::new();
    ent.insert("aps-environment".into(), Value::String("   ".into()));
    ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(Vec::new()),
    );
    ent.insert(
        "com.apple.developer.healthkit".into(),
        Value::Boolean(false),
    );
    ent.insert("com.apple.developer.siri".into(), Value::Boolean(false));
    ent.insert(
        "com.apple.developer.networking.wifi-info".into(),
        Value::Boolean(false),
    );
    ent.insert(
        "com.apple.developer.autofill-credential-provider".into(),
        Value::Boolean(false),
    );
    assert!(infer_asc_capabilities_from_entitlements(&ent).is_empty());
}

#[test]
fn profile_satisfies_requested_capabilities_handles_present_missing_and_empty_array_container_keys()
{
    let cert =
        build_self_signed_x509_cert_der(&CodeSignPrivateKey::generate_p256(), "Dev", "US").unwrap();

    // Profile embeds empty `application-groups: []` (standard wildcard/team-scoped ASC profile) + `aps-environment`
    let mut prof_ent = Dictionary::new();
    prof_ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(Vec::new()),
    );
    prof_ent.insert("aps-environment".into(), Value::String("production".into()));
    let prof_cms = synth_profile_cms(
        "T1",
        "application-identifier",
        "T1.com.acme.app",
        &cert,
        &[],
        Some(prof_ent),
        86_400,
    );

    let mut req_ok = Dictionary::new();
    req_ok.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.acme".into())]),
    );
    req_ok.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );
    assert!(profile_satisfies_requested_capabilities(&prof_cms, &req_ok));

    // Adding `HEALTHKIT` to requested entitlements makes the old profile unsatisfied!
    req_ok.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));
    assert!(!profile_satisfies_requested_capabilities(
        &prof_cms, &req_ok
    ));
}

#[test]
fn spki_sha256_matches_rsa2048_and_p256_certs_and_rejects_mismatched_key() {
    let rsa0 = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let rsa1 = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let ec0 = CodeSignPrivateKey::generate_p256();

    let rsa0_cert = build_self_signed_x509_cert_der(&rsa0, "RSA0", "US").unwrap();
    let ec0_cert = build_self_signed_x509_cert_der(&ec0, "EC0", "US").unwrap();

    assert_eq!(
        spki_sha256_of_private_key(&rsa0).unwrap(),
        spki_sha256_of_cert_der(&rsa0_cert).unwrap()
    );
    assert_eq!(
        spki_sha256_of_private_key(&ec0).unwrap(),
        spki_sha256_of_cert_der(&ec0_cert).unwrap()
    );
    assert_ne!(
        spki_sha256_of_private_key(&rsa1).unwrap(),
        spki_sha256_of_cert_der(&rsa0_cert).unwrap()
    );
}

#[test]
fn collect_candidate_local_keys_loads_pem_der_and_p12_and_deduplicates_spki() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    let k1 = CodeSignPrivateKey::generate_p256();
    let k2 = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let c2 = build_self_signed_x509_cert_der(&k2, "K2", "US").unwrap();

    let k1_pem_p = tmp.path().join("k1.key.pem");
    fs::write(&k1_pem_p, k1.to_pkcs8_pem().unwrap()).unwrap();
    // Write duplicate of k1 inside cache_dir to test deduplication
    fs::write(cache_dir.join("dup.pem"), k1.to_pkcs8_pem().unwrap()).unwrap();

    let p12_bytes = export_pkcs12_bundle(&k2, &[c2], "p12-secret", "k2").unwrap();
    let p12_p = tmp.path().join("k2.p12");
    fs::write(&p12_p, &p12_bytes).unwrap();

    let opts = ProvisionOptions {
        candidate_key_paths: vec![k1_pem_p],
        candidate_p12_paths: vec![(p12_p, "p12-secret".into())],
        ..Default::default()
    };
    let keys = collect_candidate_local_keys(&opts, &cache_dir, None);
    assert_eq!(keys.len(), 2, "duplicate SPKI must be deduplicated");
}

#[test]
#[cfg(unix)]
fn write_secret_file_0600_enforces_0600_file_and_0700_parent_dir_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("nested/secrets");
    let secret = dir.join("cert.key.pem");
    write_secret_file_0600(&secret, b"secret-v1").unwrap();
    write_secret_file_0600(&secret, b"secret-v2").unwrap();

    assert_eq!(fs::read(&secret).unwrap(), b"secret-v2");
    let f_mode = fs::metadata(&secret).unwrap().permissions().mode() & 0o777;
    let d_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(f_mode, 0o600);
    assert_eq!(d_mode, 0o700);

    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn parse_asc_iso8601_utc_and_is_asc_cert_expired_handle_rfc3339_and_compact_tz() {
    assert!(parse_asc_iso8601_utc("2035-05-01T00:00:00Z").is_some());
    assert!(parse_asc_iso8601_utc("2020-05-01T00:00:00.000+0000").is_some());
    assert!(parse_asc_iso8601_utc("2020-05-01T12:30:00-0700").is_some());
    assert!(parse_asc_iso8601_utc("").is_none());
    assert!(parse_asc_iso8601_utc("not-a-date").is_none());

    assert!(is_asc_cert_expired(Some("2020-01-01T00:00:00.000+0000")));
    assert!(!is_asc_cert_expired(Some("2099-01-01T00:00:00Z")));
    assert!(!is_asc_cert_expired(None));
    // Revocation only matches known-expired dates; reuse fails closed.
    assert!(!is_asc_cert_expired(Some("not a date")));
    assert!(!is_asc_cert_reusable(Some("not a date")));
    assert!(!is_asc_cert_reusable(None));
    assert!(!is_asc_cert_reusable(Some(
        &(Utc::now() + chrono::Duration::seconds(60)).to_rfc3339()
    )));
    assert!(is_asc_cert_reusable(Some("2099-01-01T00:00:00Z")));
}

#[test]
fn asc_certificate_type_parse_platform_method_matrix_and_universal_compat() {
    assert_eq!(
        AscCertificateType::parse("ios-distribution").unwrap(),
        AscCertificateType::IosDistribution
    );
    assert_eq!(
        AscCertificateType::parse("APPLE_DISTRIBUTION").unwrap(),
        AscCertificateType::Distribution
    );
    assert_eq!(
        AscCertificateType::parse("apple-development").unwrap(),
        AscCertificateType::Development
    );
    assert_eq!(
        AscCertificateType::parse("developer-id").unwrap(),
        AscCertificateType::DeveloperIdApplication
    );
    assert!(AscCertificateType::parse("UNKNOWN_CERT").is_err());

    assert_eq!(
        AscCertificateType::for_platform_and_method(false, ExportMethod::Development),
        AscCertificateType::IosDevelopment
    );
    assert_eq!(
        AscCertificateType::for_platform_and_method(false, ExportMethod::AppStore),
        AscCertificateType::IosDistribution
    );
    assert_eq!(
        AscCertificateType::for_platform_and_method(true, ExportMethod::AppStore),
        AscCertificateType::MacAppDistribution
    );
    assert_eq!(
        AscCertificateType::for_platform_and_method(true, ExportMethod::Enterprise),
        AscCertificateType::DeveloperIdApplication
    );
    assert!(AscCertificateType::IosDistribution
        .compatible_type_strings()
        .contains(&"DISTRIBUTION"));
}

#[test]
fn asc_profile_type_parse_platform_method_requires_devices_and_extensions() {
    assert_eq!(
        AscProfileType::parse("ad-hoc").unwrap(),
        AscProfileType::IosAppAdHoc
    );
    assert_eq!(
        AscProfileType::parse("MAC_APP_STORE").unwrap(),
        AscProfileType::MacAppStore
    );
    assert_eq!(
        AscProfileType::parse("TVOS_APP_DEVELOPMENT").unwrap(),
        AscProfileType::TvOsAppDevelopment
    );
    assert!(AscProfileType::parse("BOGUS").is_err());

    assert!(!AscProfileType::IosAppStore.requires_devices());
    assert!(AscProfileType::IosAppAdHoc.requires_devices());
    assert!(AscProfileType::IosAppDevelopment.requires_devices());
    assert!(AscProfileType::MacAppDevelopment.requires_devices());
    assert!(!AscProfileType::MacAppDirect.requires_devices());

    assert_eq!(AscProfileType::MacAppStore.bundle_platform(), "MAC_OS");
    assert_eq!(
        AscProfileType::MacAppStore.file_extension(),
        "provisionprofile"
    );
    assert_eq!(AscProfileType::IosAppStore.bundle_platform(), "IOS");
    assert_eq!(
        AscProfileType::IosAppStore.file_extension(),
        "mobileprovision"
    );
}

#[test]
fn profile_matches_cert_and_bundle_validates_expiry_wildcard_macos_appid_cert_and_udids() {
    let k1 = CodeSignPrivateKey::generate_p256();
    let k2 = CodeSignPrivateKey::generate_p256();
    let cert1 = build_self_signed_x509_cert_der(&k1, "C1", "US").unwrap();
    let cert2 = build_self_signed_x509_cert_der(&k2, "C2", "US").unwrap();

    // Wildcard iOS profile with device UDID
    let wild = synth_profile_cms(
        "TM99",
        "application-identifier",
        "TM99.com.acme.*",
        &cert1,
        &["00008120-AA11"],
        None,
        86_400,
    );
    assert_eq!(
        profile_matches_cert_and_bundle(&wild, &cert1, "com.acme.demo", &["00008120-aa11"])
            .as_deref(),
        Some("TM99")
    );
    // Wrong bundle prefix -> None
    assert!(profile_matches_cert_and_bundle(&wild, &cert1, "org.other.app", &[]).is_none());
    // Wrong cert -> None
    assert!(profile_matches_cert_and_bundle(&wild, &cert2, "com.acme.demo", &[]).is_none());
    // Missing UDID -> None
    assert!(
        profile_matches_cert_and_bundle(&wild, &cert1, "com.acme.demo", &["00008120-MISSING"])
            .is_none()
    );

    // macOS `com.apple.application-identifier`
    let mac_prof = synth_profile_cms(
        "TMMAC",
        "com.apple.application-identifier",
        "TMMAC.com.acme.mac",
        &cert1,
        &[],
        None,
        86_400,
    );
    assert_eq!(
        profile_matches_cert_and_bundle(&mac_prof, &cert1, "com.acme.mac", &[]).as_deref(),
        Some("TMMAC")
    );

    // Expired profile -> None
    let expired = synth_profile_cms(
        "TM99",
        "application-identifier",
        "TM99.com.acme.demo",
        &cert1,
        &[],
        None,
        -300,
    );
    assert!(profile_matches_cert_and_bundle(&expired, &cert1, "com.acme.demo", &[]).is_none());
}

#[test]
fn try_load_cached_signing_assets_hits_warm_cache_and_misses_on_capability_upgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("warm-cache");
    fs::create_dir_all(&cache).unwrap();

    let k = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&k, "Warm Cert", "US").unwrap();
    let p12 = export_pkcs12_bundle(&k, std::slice::from_ref(&cert), "xcloom", "c1").unwrap();
    let prof = synth_profile_cms(
        "TMWARM",
        "application-identifier",
        "TMWARM.com.acme.warm",
        &cert,
        &[],
        None,
        86_400 * 30,
    );

    write_secret_file_0600(&cache.join("C1.cer"), &cert).unwrap();
    write_secret_file_0600(
        &cache.join("C1.key.pem"),
        k.to_pkcs8_pem().unwrap().as_bytes(),
    )
    .unwrap();
    write_secret_file_0600(&cache.join("C1.p12"), &p12).unwrap();
    write_secret_file_0600(&cache.join("P1.mobileprovision"), &prof).unwrap();

    // Write legacy v1 flat manifest to also prove transparent auto-migration + warm cache hit!
    let legacy_manifest = json!({
        "certs": [{
            "certificate_id": "C1",
            "certificate_type": "DISTRIBUTION",
            "cert_file": "C1.cer",
            "key_file": "C1.key.pem",
            "p12_file": "C1.p12"
        }],
        "profiles": {
            "IOS_APP_STORE:com.acme.warm": "P1.mobileprovision"
        }
    });
    write_secret_file_0600(
        &cache.join("manifest.json"),
        serde_json::to_string_pretty(&legacy_manifest)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();

    let base_req = ProvisionRequest {
        bundle_ids: vec!["com.acme.warm".into()],
        profile_type: AscProfileType::IosAppStore,
        certificate_type: None,
        team_id: None,
        register_devices: Vec::new(),
        cache_dir: Some(cache),
        p12_password: "xcloom".into(),
        force_refresh: false,
    };
    let hit = try_load_cached_signing_assets(&base_req).unwrap();
    assert!(hit.cache_hit);
    assert_eq!(hit.team_id, "TMWARM");

    // Requesting a newly added entitlement (`HEALTHKIT`) invalidates the cached profile -> None!
    let mut new_ent = Dictionary::new();
    new_ent.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));
    let mut ent_map = BTreeMap::new();
    ent_map.insert("com.acme.warm".to_string(), new_ent);
    let miss = try_load_cached_signing_assets_with_options(&ProvisionOptions {
        request: base_req.clone(),
        entitlements_by_bundle_id: ent_map,
        ..Default::default()
    });
    assert!(miss.is_none());

    // `force_refresh: true` also bypasses cache
    let mut forced = base_req;
    forced.force_refresh = true;
    assert!(try_load_cached_signing_assets(&forced).is_none());
}

#[test]
fn resolve_bundle_entitlements_supports_exact_bundle_wildcard_fallback_and_plist_path() {
    let tmp = tempfile::tempdir().unwrap();
    let mut exact_d = Dictionary::new();
    exact_d.insert("aps-environment".into(), Value::String("production".into()));
    let mut wild_d = Dictionary::new();
    wild_d.insert("com.apple.developer.siri".into(), Value::Boolean(true));

    let mut by_id = BTreeMap::new();
    by_id.insert("com.acme.main".into(), exact_d);
    by_id.insert("*".into(), wild_d);

    let p_file = tmp.path().join("ext.entitlements");
    let mut file_d = Dictionary::new();
    file_d.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));
    write_plist_with_format(&p_file, &file_d, PlistFormat::Xml).unwrap();
    let mut paths = BTreeMap::new();
    paths.insert("com.acme.fromfile".into(), p_file);

    let opts = ProvisionOptions {
        entitlements_by_bundle_id: by_id,
        entitlements_paths: paths,
        ..Default::default()
    };
    assert!(resolve_bundle_entitlements(&opts, "com.acme.main")
        .unwrap()
        .unwrap()
        .contains_key("aps-environment"));
    assert!(resolve_bundle_entitlements(&opts, "com.acme.other")
        .unwrap()
        .unwrap()
        .contains_key("com.apple.developer.siri"));

    let opts_paths_only = ProvisionOptions {
        entitlements_paths: opts.entitlements_paths,
        ..Default::default()
    };
    assert!(
        resolve_bundle_entitlements(&opts_paths_only, "com.acme.fromfile")
            .unwrap()
            .unwrap()
            .contains_key("com.apple.developer.healthkit")
    );
}

#[test]
fn decode_asc_base64_strips_multiline_whitespace_and_rejects_corrupt_input() {
    let decoded = decode_asc_base64("  aGVs\nbG8t\r\nd29y bGQ=  ").unwrap();
    assert_eq!(decoded, b"hello-world");
    assert!(decode_asc_base64("%%%not-base64%%%").is_err());
}

#[test]
fn format_active_certificates_table_and_is_cert_quota_conflict_detection() {
    assert!(format_active_certificates_table(&[]).contains("no certificates"));
    let table = format_active_certificates_table(&[AscCertificate {
        id: "C_OLD".into(),
        certificate_type: "IOS_DISTRIBUTION".into(),
        display_name: "Apple Dist".into(),
        serial_number: "99AA".into(),
        expiration_date: Some("2020-01-01T00:00:00Z".into()),
        cert_der: Vec::new(),
    }]);
    assert!(table.contains("C_OLD"));
    assert!(table.contains("[EXPIRED]"));

    // Quota conflicts are recognized from the structured ASC error (status + code + detail on
    // `POST /v1/certificates`), never from free text containing "409".
    let api = |method: &str, path: &str, status: u16, code: &str, detail: &str| -> anyhow::Error {
        AscApiError::from_response(
            method,
            path,
            reqwest::StatusCode::from_u16(status).unwrap(),
            serde_json::to_vec(&json!({"errors": [{"status": status.to_string(), "code": code, "title": "t", "detail": detail}]}))
                .unwrap()
                .as_slice(),
            "",
        )
        .into()
    };
    let quota_detail = "There is a problem with the request entity - You already have a current Distribution certificate or a pending certificate request.";
    assert!(is_cert_quota_conflict(&api(
        "POST",
        "/v1/certificates",
        409,
        "ENTITY_ERROR.ATTRIBUTE.INVALID",
        quota_detail
    )));
    assert!(is_cert_quota_conflict(
        &api(
            "POST",
            "/v1/certificates",
            409,
            "ENTITY_ERROR",
            "Maximum number of certificates generated"
        )
        .context("wrapped")
    ));
    assert!(!is_cert_quota_conflict(&api(
        "POST",
        "/v1/certificates",
        409,
        "ENTITY_ERROR.ATTRIBUTE.INVALID",
        "The CSR is invalid."
    )));
    assert!(!is_cert_quota_conflict(&api(
        "POST",
        "/v1/profiles",
        409,
        "ENTITY_ERROR",
        quota_detail
    )));
    assert!(!is_cert_quota_conflict(&api(
        "POST",
        "/v1/certificates",
        401,
        "NOT_AUTHORIZED",
        "expired token"
    )));
    assert!(!is_cert_quota_conflict(&anyhow::anyhow!(
        "HTTP 409 Conflict"
    )));
    assert!(!is_cert_quota_conflict(&anyhow::anyhow!(
        "Maximum number of certificates generated"
    )));
}

#[test]
fn generate_p256_csr_handles_blank_and_custom_common_name_and_verifies() {
    let (k, csr_der, csr_b64) = generate_p256_csr("   ").unwrap();
    assert_eq!(decode_asc_base64(&csr_b64).unwrap(), csr_der);
    let spki = verify_pkcs10_csr_der(&csr_der).unwrap();
    assert_eq!(spki, k.public_key_spki_der().unwrap());
}

#[tokio::test]
async fn spki_candidate_p12_reuses_active_remote_certificate_without_minting_csr() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());

    let local_key = CodeSignPrivateKey::generate_p256();
    let ca_key = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
    let subj = build_x500_name_cn("Apple Distribution: P12 SPKI Reuse", "US");
    let spki = local_key.public_key_spki_der().unwrap();
    let remote_cert_der =
        build_x509_certificate_der(0x8811, &wwdr.subject_tlv, &subj, &spki, &ca_key, false)
            .unwrap();

    let p12_path = tmp.path().join("existing.p12");
    let p12_bytes = export_pkcs12_bundle(
        &local_key,
        std::slice::from_ref(&remote_cert_der),
        "p12pw",
        "existing",
    )
    .unwrap();
    fs::write(&p12_path, &p12_bytes).unwrap();

    let prof_cms = synth_profile_cms(
        "TMSP",
        "application-identifier",
        "TMSP.com.acme.spki",
        &remote_cert_der,
        &[],
        None,
        86_400,
    );
    let cert_b64 = B64_STD.encode(&remote_cert_der);
    let prof_b64 = B64_STD.encode(&prof_cms);

    let router = Router::new()
        .route(
            "/v1/certificates",
            get(move || {
                let cb = cert_b64.clone();
                async move {
                    Json(json!({
                        "data": [{
                            "id": "CERT_REUSED_P12",
                            "attributes": {
                                "certificateType": "DISTRIBUTION",
                                "displayName": "Apple Distribution: P12 SPKI Reuse",
                                "serialNumber": "8811",
                                "expirationDate": "2030-01-01T00:00:00Z",
                                "certificateContent": cb,
                            }
                        }]
                    }))
                }
            })
            .post(|| async {
                panic!("POST /v1/certificates must NOT be called on SPKI .p12 match!");
                #[allow(unreachable_code)]
                Json(json!({}))
            }),
        )
        .route(
            "/v1/bundleIds",
            get(|| async {
                Json(json!({
                    "data": [{
                        "id": "BID_1",
                        "attributes": {
                            "identifier": "com.acme.spki",
                            "name": "SPKI",
                            "platform": "IOS",
                            "seedId": "TMSP",
                        }
                    }]
                }))
            }),
        )
        .route(
            "/v1/profiles",
            get(move || {
                let pb = prof_b64.clone();
                async move {
                    Json(json!({
                        "data": [{
                            "id": "PROF_1",
                            "attributes": {
                                "name": "Existing",
                                "uuid": "uuid-spki-1",
                                "profileType": "IOS_APP_STORE",
                                "profileState": "ACTIVE",
                                "profileContent": pb,
                            }
                        }]
                    }))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 2).unwrap();
    let assets = client
        .ensure_signing_assets_with_options(&ProvisionOptions {
            request: ProvisionRequest {
                bundle_ids: vec!["com.acme.spki".into()],
                profile_type: AscProfileType::IosAppStore,
                cache_dir: Some(tmp.path().join("fresh-cache")),
                ..Default::default()
            },
            candidate_p12_paths: vec![(p12_path, "p12pw".into())],
            ..Default::default()
        })
        .await
        .unwrap();

    assert!(assets.reused_existing_cert);
    assert_eq!(assets.certificate_id, "CERT_REUSED_P12");
    assert_eq!(assets.team_id, "TMSP");
}

/// Pre-fix behavior revoked the earliest-expiring *valid* certificate under `revoke_expired`.
/// Now `revoke_expired` never touches valid certificates; only an explicitly named id is revoked.
#[tokio::test]
async fn http_409_with_all_unexpired_certs_revokes_only_an_explicitly_named_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());
    let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
    let other_cert =
        build_self_signed_x509_cert_der(&CodeSignPrivateKey::generate_p256(), "Other", "US")
            .unwrap();

    let slots = Arc::new(Mutex::new(vec![
        (
            "C_2029".to_string(),
            "2029-06-01T00:00:00Z".to_string(),
            other_cert.clone(),
        ),
        (
            "C_2027_OLDEST".to_string(),
            "2027-02-01T00:00:00Z".to_string(),
            other_cert,
        ),
    ]));
    let deleted = Arc::new(Mutex::new(Vec::<String>::new()));

    let router = Router::new()
        .route(
            "/v1/certificates",
            get({
                let sl = slots.clone();
                move || {
                    let items: Vec<_> = sl
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(id, exp, der)| {
                            json!({
                                "id": id,
                                "attributes": {
                                    "certificateType": "IOS_DISTRIBUTION",
                                    "displayName": id,
                                    "serialNumber": "11",
                                    "expirationDate": exp,
                                    "certificateContent": B64_STD.encode(der),
                                }
                            })
                        })
                        .collect();
                    async move { Json(json!({ "data": items })) }
                }
            })
            .post({
                let sl = slots.clone();
                let ca = ca_key.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let mut cur = sl.lock().unwrap();
                    if cur.len() >= 2 {
                        return async {
                            (
                                axum::http::StatusCode::CONFLICT,
                                Json(json!({"errors": [{
                                    "status": "409",
                                    "code": "ENTITY_ERROR.ATTRIBUTE.INVALID",
                                    "title": "There is a problem with the request entity",
                                    "detail": "There is a problem with the request entity - You already have a current Distribution certificate or a pending certificate request."
                                }]})),
                            )
                        }
                        .left_future();
                    }
                    let csr_b64 = req["data"]["attributes"]["csrContent"].as_str().unwrap();
                    let spki = verify_pkcs10_csr_der(&B64_STD.decode(csr_b64).unwrap()).unwrap();
                    let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                    let subj = build_x500_name_cn("New Cert", "US");
                    let der = build_x509_certificate_der(
                        0x99,
                        &wwdr.subject_tlv,
                        &subj,
                        &spki,
                        &ca,
                        false,
                    )
                    .unwrap();
                    cur.push(("C_MINTED".into(), "2030-01-01T00:00:00Z".into(), der.clone()));
                    async move {
                        (
                            axum::http::StatusCode::CREATED,
                            Json(json!({
                                "data": {
                                    "id": "C_MINTED",
                                    "attributes": {
                                        "certificateType": "IOS_DISTRIBUTION",
                                        "certificateContent": B64_STD.encode(&der),
                                    }
                                }
                            })),
                        )
                    }
                    .right_future()
                }
            }),
        )
        .route(
            "/v1/certificates/{id}",
            delete({
                let sl = slots.clone();
                let del = deleted.clone();
                move |AxumPath(id): AxumPath<String>| {
                    sl.lock().unwrap().retain(|c| c.0 != id);
                    del.lock().unwrap().push(id);
                    async { axum::http::StatusCode::NO_CONTENT }
                }
            }),
        )
        .route(
            "/v1/bundleIds",
            get(|| async {
                Json(json!({
                    "data": [{"id": "B1", "attributes": {"identifier": "com.acme.q", "seedId": "TQ"}}]
                }))
            }),
        )
        .route(
            "/v1/profiles",
            get(|| async { Json(json!({ "data": [] })) }).post({
                let sl = slots.clone();
                move || {
                    let der = sl
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|c| c.0 == "C_MINTED")
                        .unwrap()
                        .2
                        .clone();
                    let cms = synth_profile_cms(
                        "TQ",
                        "application-identifier",
                        "TQ.com.acme.q",
                        &der,
                        &[],
                        None,
                        86_400,
                    );
                    async move {
                        Json(json!({
                            "data": {
                                "id": "P1",
                                "attributes": {
                                    "uuid": "u1",
                                    "profileType": "IOS_APP_STORE",
                                    "profileState": "ACTIVE",
                                    "profileContent": B64_STD.encode(&cms),
                                }
                            }
                        }))
                    }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 2).unwrap();
    let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let base_req = ProvisionRequest {
        bundle_ids: vec!["com.acme.q".into()],
        profile_type: AscProfileType::IosAppStore,
        cache_dir: Some(tmp.path().join("q-cache")),
        ..Default::default()
    };

    // 1) `revoke_expired` with only valid certificates: actionable error, nothing revoked.
    let err = client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions {
                request: base_req.clone(),
                revoke_expired: true,
                ..Default::default()
            },
            Some(&mint_key),
        )
        .await
        .expect_err("no expired certificate: must not revoke a valid one");
    let txt = format!("{err:#}");
    assert!(
        txt.contains("C_2027_OLDEST") && txt.contains("C_2029"),
        "{txt}"
    );
    assert!(deleted.lock().unwrap().is_empty());

    // 2) Unknown explicit id is rejected before any DELETE.
    let err_unknown = client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions {
                request: base_req.clone(),
                revoke_certificate_ids: vec!["C_DOES_NOT_EXIST".into()],
                ..Default::default()
            },
            Some(&mint_key),
        )
        .await
        .unwrap_err();
    assert!(format!("{err_unknown:#}").contains("C_DOES_NOT_EXIST"));
    assert!(deleted.lock().unwrap().is_empty());

    // 3) Explicitly named certificate: exactly that one is revoked, then minting succeeds.
    let assets = client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions {
                request: base_req,
                revoke_certificate_ids: vec!["C_2027_OLDEST".into()],
                ..Default::default()
            },
            Some(&mint_key),
        )
        .await
        .unwrap();

    assert_eq!(
        assets.revoked_certificate_ids,
        vec!["C_2027_OLDEST".to_string()]
    );
    assert_eq!(*deleted.lock().unwrap(), vec!["C_2027_OLDEST".to_string()]);
}

#[tokio::test]
async fn icloud_capability_enablement_retries_without_settings_and_treats_409_as_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());
    let calls = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));

    // A 409 only counts as "already enabled" when the capability is listed afterwards.
    let router = Router::new()
        .route(
            "/v1/bundleIds/{id}/bundleIdCapabilities",
            get(|AxumPath(id): AxumPath<String>| async move {
                let caps: Vec<serde_json::Value> = if id == "BID_IC" {
                    vec![json!({"id": "C1", "type": "bundleIdCapabilities", "attributes": {"capabilityType": "PUSH_NOTIFICATIONS"}})]
                } else {
                    Vec::new()
                };
                Json(json!({ "data": caps }))
            }),
        )
        .route(
        "/v1/bundleIdCapabilities",
        post({
            let c = calls.clone();
            move |Json(req): Json<serde_json::Value>| {
                c.lock().unwrap().push(req.clone());
                let cap = req["data"]["attributes"]["capabilityType"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let has_settings = req["data"]["attributes"].get("settings").is_some();
                async move {
                    if cap == "ICLOUD" && has_settings {
                        (
                            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"errors": [{"status": "422", "detail": "settings unsupported"}]})),
                        )
                    } else if cap == "PUSH_NOTIFICATIONS" {
                        (
                            axum::http::StatusCode::CONFLICT,
                            Json(json!({"errors": [{"status": "409", "code": "CONFLICT"}]})),
                        )
                    } else {
                        (
                            axum::http::StatusCode::CREATED,
                            Json(json!({"data": {"id": "CAP_OK"}})),
                        )
                    }
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 2).unwrap();
    client
        .enable_bundle_id_capability("BID_IC", "ICLOUD")
        .await
        .unwrap();
    client
        .enable_bundle_id_capability("BID_IC", "PUSH_NOTIFICATIONS")
        .await
        .unwrap();
    assert_eq!(calls.lock().unwrap().len(), 3);

    // A 409 for a capability that is NOT listed afterwards is a real error, not success.
    let err = client
        .enable_bundle_id_capability("BID_OTHER", "PUSH_NOTIFICATIONS")
        .await
        .unwrap_err();
    assert_eq!(AscApiError::find(&err).map(|e| e.status), Some(409));
}

#[tokio::test]
async fn list_bundle_id_capabilities_omits_illegal_limit_query_param() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());
    let seen_queries = Arc::new(Mutex::new(Vec::<Option<String>>::new()));

    let router = Router::new().route(
        "/v1/bundleIds/{id}/bundleIdCapabilities",
        get({
            let seen = seen_queries.clone();
            move |uri: axum::http::Uri| {
                let q = uri.query().map(str::to_string);
                seen.lock().unwrap().push(q.clone());
                async move {
                    if q.as_deref().is_some_and(|raw| raw.contains("limit")) {
                        // Recorded from live Apple App Store Connect API v1 response to
                        // `GET /v1/bundleIds/{id}/bundleIdCapabilities?limit=200` on 2026-12-08.
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(json!({
                                "errors": [{
                                    "id": "00000000-0000-0000-0000-000000000000",
                                    "status": "400",
                                    "code": "PARAMETER_ERROR.ILLEGAL",
                                    "title": "A parameter is not allowed.",
                                    "detail": "The parameter 'limit' can not be used with this request",
                                    "source": { "parameter": "limit" }
                                }]
                            })),
                        );
                    }
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({
                            "data": [
                                {"id": "C1", "type": "bundleIdCapabilities", "attributes": {"capabilityType": "ICLOUD"}},
                                {"id": "C2", "type": "bundleIdCapabilities", "attributes": {"capabilityType": "APP_GROUPS"}}
                            ]
                        })),
                    )
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 1).unwrap();
    let caps = client.list_bundle_id_capabilities("BID_1").await.unwrap();
    assert_eq!(caps, vec!["ICLOUD".to_string(), "APP_GROUPS".to_string()]);
    let queries = seen_queries.lock().unwrap().clone();
    assert_eq!(queries.len(), 1);
    assert!(
        queries[0]
            .as_deref()
            .is_none_or(|raw| !raw.contains("limit")),
        "GET /v1/bundleIds/{{id}}/bundleIdCapabilities must not send limit query param: {queries:?}"
    );
}

#[tokio::test]
async fn universal_certificate_fallback_mints_distribution_when_ios_distribution_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());
    let k = CodeSignPrivateKey::generate_p256();
    let csr = build_pkcs10_csr_der(&k, "Test", "US").unwrap();
    let cert_der = build_self_signed_x509_cert_der(&k, "Univ Dist", "US").unwrap();

    let router = Router::new().route(
        "/v1/certificates",
        post({
            let cd = cert_der.clone();
            move |Json(req): Json<serde_json::Value>| {
                let ctype = req["data"]["attributes"]["certificateType"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let cd2 = cd.clone();
                async move {
                    if ctype == "IOS_DISTRIBUTION" {
                        (
                            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"errors": [{"status": "422"}]})),
                        )
                    } else {
                        assert_eq!(ctype, "DISTRIBUTION");
                        (
                            axum::http::StatusCode::CREATED,
                            Json(json!({
                                "data": {
                                    "id": "C_UNIV",
                                    "attributes": {
                                        "certificateType": "DISTRIBUTION",
                                        "certificateContent": B64_STD.encode(&cd2),
                                    }
                                }
                            })),
                        )
                    }
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 2).unwrap();
    let minted = client
        .try_create_cert_with_universal_fallback(&csr, AscCertificateType::IosDistribution)
        .await
        .unwrap();
    assert_eq!(minted.id, "C_UNIV");
}

#[tokio::test]
async fn create_profile_enforces_non_empty_certs_and_required_devices_for_adhoc_and_dev() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());
    let client = AscUploadClient::new(creds, Some("http://127.0.0.1:9".into()), 1).unwrap();

    let err_no_cert = client
        .create_profile("P", AscProfileType::IosAppStore, "B1", &[], &[])
        .await
        .unwrap_err();
    assert!(err_no_cert.to_string().contains("certificate ID"));

    let err_no_dev = client
        .create_profile(
            "P",
            AscProfileType::IosAppAdHoc,
            "B1",
            &["C1".to_string()],
            &[],
        )
        .await
        .unwrap_err();
    assert!(err_no_dev
        .to_string()
        .contains("requires at least one registered device"));
}

#[test]
fn asc_credentials_from_xcodebuild_flags_and_jwt_es256_signature_verification() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let tmp = tempfile::tempdir().unwrap();
    let (creds, sk) = make_test_asc_creds(tmp.path());

    let flags = vec![
        "-allowProvisioningUpdates".into(),
        "-authenticationKeyID".into(),
        "FLAGKEY9".into(),
        "-authenticationKeyIssuerID".into(),
        "ISS-9".into(),
        "-authenticationKeyPath".into(),
        creds.p8_path.display().to_string(),
    ];
    let parsed = AscCredentials::from_xcodebuild_flags(&flags).unwrap();
    assert_eq!(parsed.key_id, "FLAGKEY9");
    assert_eq!(parsed.issuer_id, "ISS-9");

    // Requesting ttl = 99999 must clamp to Apple's 1200s (20-minute) maximum!
    let jwt = parsed.mint_jwt(99_999).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let hdr: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(hdr["alg"], "ES256");
    assert_eq!(hdr["kid"], "FLAGKEY9");
    assert_eq!(claims["aud"], "appstoreconnect-v1");
    let iat = claims["iat"].as_u64().unwrap();
    let exp = claims["exp"].as_u64().unwrap();
    assert_eq!(exp - iat, 1200);

    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let sig = P256Sig::from_slice(&sig_bytes).unwrap();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    sk.verifying_key()
        .verify(signing_input.as_bytes(), &sig)
        .unwrap();
}

#[tokio::test]
async fn upload_ipa_bytes_rejects_empty_and_out_of_bounds_upload_operations() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());
    let mode = Arc::new(Mutex::new("empty"));

    let router = Router::new().route(
        "/v1/buildUploadFiles",
        post({
            let m = mode.clone();
            move || {
                let cur = *m.lock().unwrap();
                async move {
                    if cur == "empty" {
                        Json(json!({
                            "data": {
                                "id": "BUF_E",
                                "attributes": { "uploadOperations": [] }
                            }
                        }))
                    } else {
                        Json(json!({
                            "data": {
                                "id": "BUF_OOB",
                                "attributes": {
                                    "uploadOperations": [{
                                        "method": "PUT",
                                        "url": "http://127.0.0.1:9/part",
                                        "offset": 50,
                                        "length": 100
                                    }]
                                }
                            }
                        }))
                    }
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 2).unwrap();
    let prep = crate::PreparedBuildUpload {
        app_id: "123".into(),
        build_upload_id: "BU1".into(),
    };
    let err1 = client
        .upload_ipa_bytes(
            &prep,
            "a.ipa",
            bytes::Bytes::from_static(b"1234"),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(err1.to_string().contains("empty uploadOperations"));

    *mode.lock().unwrap() = "oob";
    let err2 = client
        .upload_ipa_bytes(
            &prep,
            "a.ipa",
            bytes::Bytes::from_static(b"1234"),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("exceeds IPA size"));
}

#[tokio::test]
async fn wait_for_build_processing_fails_fast_on_failed_upload_state_with_structured_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());

    let router = Router::new().route(
        "/v1/buildUploads/{id}",
        get(|AxumPath(id): AxumPath<String>| async move {
            assert_eq!(id, "BU_FAIL");
            Json(json!({
                "data": {
                    "id": "BU_FAIL",
                    "attributes": {
                        "state": {
                            "state": "FAILED",
                            "errors": [{
                                "code": "ITMS-90034",
                                "description": "Missing or invalid signature"
                            }]
                        }
                    }
                }
            }))
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 2).unwrap();
    let err = client
        .wait_for_build_processing(&WaitForBuildOptions {
            build_upload_id: Some("BU_FAIL".into()),
            timeout: Duration::from_secs(2),
            poll_interval: Duration::from_millis(5),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("ITMS-90034") && msg.contains("Missing or invalid signature"));
}

mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn proptest_sanitize_asc_bundle_name_alphanumeric_space_invariants(raw in ".*") {
            let s = sanitize_asc_bundle_name(&raw);
            prop_assert!(!s.is_empty());
            prop_assert!(!s.starts_with(' ') && !s.ends_with(' '));
            prop_assert!(!s.contains("  "));
            prop_assert!(s.chars().all(|c| c.is_ascii_alphanumeric() || c == ' '));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_rich_profile_cms(
    uuid: &str,
    name: &str,
    team_id: &str,
    app_id_prefix: &str,
    bundle_pattern: &str,
    cert_der: &[u8],
    udids: &[&str],
    get_task_allow: bool,
    extra_ent: Option<Dictionary>,
    exp_offset_secs: i64,
) -> Vec<u8> {
    let now = SystemTime::now();
    let exp = if exp_offset_secs >= 0 {
        now + Duration::from_secs(exp_offset_secs as u64)
    } else {
        now - Duration::from_secs((-exp_offset_secs) as u64)
    };
    let mut ent = extra_ent.unwrap_or_default();
    ent.insert(
        "application-identifier".into(),
        Value::String(format!("{app_id_prefix}.{bundle_pattern}")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(team_id.into()),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(get_task_allow));
    let mut pl = Dictionary::new();
    pl.insert("UUID".into(), Value::String(uuid.into()));
    pl.insert("Name".into(), Value::String(name.into()));
    pl.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String(team_id.into())]),
    );
    pl.insert(
        "ApplicationIdentifierPrefix".into(),
        Value::Array(vec![Value::String(app_id_prefix.into())]),
    );
    pl.insert("Entitlements".into(), Value::Dictionary(ent));
    pl.insert(
        "DeveloperCertificates".into(),
        Value::Array(vec![Value::Data(cert_der.to_vec())]),
    );
    if !udids.is_empty() {
        pl.insert(
            "ProvisionedDevices".into(),
            Value::Array(udids.iter().map(|u| Value::String((*u).into())).collect()),
        );
    }
    pl.insert(
        "CreationDate".into(),
        Value::Date(plist::Date::from(now - Duration::from_secs(120))),
    );
    pl.insert("ExpirationDate".into(), Value::Date(plist::Date::from(exp)));
    let mut xml = Vec::new();
    Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

fn populate_team_partition(
    cache_root: &Path,
    team_id: &str,
    cert_id: &str,
    key: &CodeSignPrivateKey,
    cert_der: &[u8],
    cert_type: &str,
    profiles: &[(&str, &str, Vec<u8>)],
) {
    let _lock = ProvisionLock::acquire(cache_root).unwrap();
    let tdir = cache_root.join(team_id);
    fs::create_dir_all(&tdir).unwrap();
    let cert_file = format!("{cert_id}.cer");
    let key_file = format!("{cert_id}.key.pem");
    let p12_file = format!("{cert_id}.p12");
    let p12_pw = "team-p12-pw";
    let p12_bytes = export_pkcs12_bundle(key, &[cert_der.to_vec()], p12_pw, cert_id).unwrap();

    write_secret_file_0600(&tdir.join(&cert_file), cert_der).unwrap();
    write_secret_file_0600(
        &tdir.join(&key_file),
        key.to_pkcs8_pem().unwrap().as_bytes(),
    )
    .unwrap();
    write_secret_file_0600(&tdir.join(&p12_file), &p12_bytes).unwrap();

    let mut manifest = TeamProvisionManifest::new(team_id, None);
    let cert_entry = store::build_cached_cert_entry(
        cert_id.to_string(),
        cert_der,
        cert_type.to_string(),
        team_id,
        CertSource::AscIssued,
        &[],
        cert_file,
        key_file,
        p12_file,
        None,
    )
    .unwrap();
    manifest.certs.push(cert_entry);

    for (mkey, fname, pbytes) in profiles {
        write_secret_file_0600(&tdir.join(fname), pbytes).unwrap();
        let meta = ProvisioningProfileMeta::from_bytes(pbytes.clone()).unwrap();
        let pentry = store::build_cached_profile_entry(meta.uuid.clone(), &meta, (*fname).into());
        manifest.profiles.insert((*mkey).into(), pentry);
    }
    save_team_manifest_locked(cache_root, &manifest).unwrap();
}

#[test]
fn multiteam_isolation_shared_bundle_exact_over_wildcard_legacy_prefix_and_entitlement_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_root = tmp.path().join("provisioning");

    // TEAM_ALPHA_01: uses legacy AppIdentifierPrefix `LEGACY9999` != `TEAM_ALPHA_01` for main app,
    // plus wildcard `*` AND exact `.appex` (`com.example.shared.widget`).
    let alpha_key = CodeSignPrivateKey::generate_p256();
    let alpha_cert = build_self_signed_x509_cert_with_ou_der(
        &alpha_key,
        101,
        "Apple Development: Alpha (TEAM_ALPHA_01)",
        "TEAM_ALPHA_01",
        "US",
        -3600,
        86_400 * 300,
    )
    .unwrap();
    let mut alpha_main_ent = Dictionary::new();
    alpha_main_ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );
    alpha_main_ent.insert(
        "keychain-access-groups".into(),
        Value::Array(vec![Value::String("LEGACY9999.*".into())]),
    );
    let alpha_main_prof = synth_rich_profile_cms(
        "uuid-alpha-main",
        "Alpha Shared Main",
        "TEAM_ALPHA_01",
        "LEGACY9999",
        "com.example.shared",
        &alpha_cert,
        &["UDID-ALPHA-1"],
        true,
        Some(alpha_main_ent),
        86_400 * 60,
    );
    let alpha_wild_prof = synth_rich_profile_cms(
        "uuid-alpha-wild",
        "Alpha Wildcard",
        "TEAM_ALPHA_01",
        "TEAM_ALPHA_01",
        "*",
        &alpha_cert,
        &["UDID-ALPHA-1"],
        true,
        None,
        86_400 * 60,
    );
    let alpha_ext_prof = synth_rich_profile_cms(
        "uuid-alpha-ext-exact",
        "Alpha Widget Exact",
        "TEAM_ALPHA_01",
        "TEAM_ALPHA_01",
        "com.example.shared.widget",
        &alpha_cert,
        &["UDID-ALPHA-1"],
        true,
        None,
        86_400 * 60,
    );
    populate_team_partition(
        &cache_root,
        "TEAM_ALPHA_01",
        "CERT_ALPHA",
        &alpha_key,
        &alpha_cert,
        "IOS_DEVELOPMENT",
        &[
            (
                "dev:com.example.shared",
                "alpha_main.mobileprovision",
                alpha_main_prof,
            ),
            ("dev:*", "alpha_wild.mobileprovision", alpha_wild_prof),
            (
                "dev:com.example.shared.widget",
                "alpha_widget.mobileprovision",
                alpha_ext_prof,
            ),
        ],
    );

    // TEAM_BETA_02: shares the EXACT SAME bundle ID `com.example.shared` with its own cert & UDID!
    let beta_key = CodeSignPrivateKey::generate_p256();
    let beta_cert = build_self_signed_x509_cert_with_ou_der(
        &beta_key,
        202,
        "Apple Development: Beta (TEAM_BETA_02)",
        "TEAM_BETA_02",
        "US",
        -3600,
        86_400 * 300,
    )
    .unwrap();
    let beta_main_prof = synth_rich_profile_cms(
        "uuid-beta-main",
        "Beta Shared Main",
        "TEAM_BETA_02",
        "TEAM_BETA_02",
        "com.example.shared",
        &beta_cert,
        &["UDID-BETA-2"],
        true,
        None,
        86_400 * 60,
    );
    populate_team_partition(
        &cache_root,
        "TEAM_BETA_02",
        "CERT_BETA",
        &beta_key,
        &beta_cert,
        "IOS_DEVELOPMENT",
        &[(
            "dev:com.example.shared",
            "beta_main.mobileprovision",
            beta_main_prof,
        )],
    );

    // 1. Omitting `team_id` when 2 teams exist MUST return AmbiguousTeamError listing both!
    let amb_err = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: None,
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.shared".into()],
        ..Default::default()
    })
    .expect_err("omitting team_id with 2 cached teams must fail closed");
    let amb = amb_err
        .downcast_ref::<AmbiguousTeamError>()
        .expect("AmbiguousTeamError downcast");
    assert_eq!(
        amb.cached_team_ids,
        vec!["TEAM_ALPHA_01".to_string(), "TEAM_BETA_02".to_string()]
    );

    // 2. Resolving TEAM_ALPHA_01 gets Alpha cert, legacy AppIdentifierPrefix main profile, exact
    //    .appex profile (beating wildcard *), and wildcard * for watch companion!
    let alpha_res = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some("TEAM_ALPHA_01".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec![
            "com.example.shared".into(),
            "com.example.shared.widget".into(),
            "com.example.shared.watchkitapp".into(),
        ],
        required_device_udid: Some("UDID-ALPHA-1".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(alpha_res.team_id, "TEAM_ALPHA_01");
    assert_eq!(alpha_res.cert_entry.id, "CERT_ALPHA");
    assert_eq!(
        alpha_res.profiles_by_bundle_id["com.example.shared"]
            .meta
            .uuid,
        "uuid-alpha-main"
    );
    assert_eq!(
        alpha_res.profiles_by_bundle_id["com.example.shared"]
            .meta
            .app_id_prefix,
        "LEGACY9999"
    );
    assert_eq!(
        expand_app_identifier_prefix(
            "$(AppIdentifierPrefix)com.example.shared",
            &alpha_res.profiles_by_bundle_id["com.example.shared"].meta
        ),
        "LEGACY9999.com.example.shared"
    );
    assert_eq!(
        alpha_res.profiles_by_bundle_id["com.example.shared.widget"]
            .meta
            .uuid,
        "uuid-alpha-ext-exact",
        "exact .appex profile must beat wildcard *"
    );
    assert_eq!(
        alpha_res.profiles_by_bundle_id["com.example.shared.watchkitapp"]
            .meta
            .uuid,
        "uuid-alpha-wild",
        "wildcard * covers unmatched watch companion"
    );

    // 3. Resolving TEAM_BETA_02 gets Beta cert + Beta profile (0 cross-team bleed!).
    let beta_res = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some("TEAM_BETA_02".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.shared".into()],
        required_device_udid: Some("UDID-BETA-2".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(beta_res.team_id, "TEAM_BETA_02");
    assert_eq!(beta_res.cert_entry.id, "CERT_BETA");
    assert_eq!(
        beta_res.profiles_by_bundle_id["com.example.shared"]
            .meta
            .uuid,
        "uuid-beta-main"
    );
    assert_ne!(
        alpha_res.signing_identity_digest,
        beta_res.signing_identity_digest
    );

    // 4. Signing identity digest changes when profile UUID changes even for the same Team + Cert!
    let d1 = compute_signing_identity_digest(
        "TEAM_ALPHA_01",
        &alpha_res.cert_entry.sha256_fingerprint,
        &BTreeMap::from([("com.example.shared".into(), "uuid-alpha-main".into())]),
    );
    let d2 = compute_signing_identity_digest(
        "TEAM_ALPHA_01",
        &alpha_res.cert_entry.sha256_fingerprint,
        &BTreeMap::from([("com.example.shared".into(), "uuid-alpha-main-v2".into())]),
    );
    assert_ne!(d1, d2);

    // 5. Entitlement subset rejection: requesting `aps-environment = production` against Alpha's
    //    `development` profile MUST fail at resolve time!
    let mut bad_ent = Dictionary::new();
    bad_ent.insert("aps-environment".into(), Value::String("production".into()));
    let ent_err = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some("TEAM_ALPHA_01".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.shared".into()],
        required_device_udid: Some("UDID-ALPHA-1".into()),
        entitlements_by_bundle_id: BTreeMap::from([("com.example.shared".into(), bad_ent)]),
        ..Default::default()
    })
    .expect_err("mismatched aps-environment must be rejected");
    assert!(
        format!("{ent_err:#}").contains("aps-environment"),
        "got: {ent_err:#}"
    );
}

#[test]
fn legacy_flat_migration_is_lossless_and_corrupt_manifest_is_quarantined_never_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("legacy-store");
    fs::create_dir_all(&cache).unwrap();

    // Two different teams stored in a legacy flat cache + one unattributable orphan cert.
    let k1 = CodeSignPrivateKey::generate_p256();
    let c1 = build_self_signed_x509_cert_with_ou_der(
        &k1,
        11,
        "Apple Distribution: One (TEAMONE001)",
        "TEAMONE001",
        "US",
        -3600,
        86_400 * 200,
    )
    .unwrap();
    let p1 = synth_rich_profile_cms(
        "uuid-one",
        "One Store",
        "TEAMONE001",
        "TEAMONE001",
        "com.one.app",
        &c1,
        &[],
        false,
        None,
        86_400 * 60,
    );

    let k_orphan = CodeSignPrivateKey::generate_p256();
    let c_orphan = build_self_signed_x509_cert_der(&k_orphan, "No OU Orphan", "US").unwrap();

    write_secret_file_0600(&cache.join("C1.cer"), &c1).unwrap();
    write_secret_file_0600(
        &cache.join("C1.key.pem"),
        k1.to_pkcs8_pem().unwrap().as_bytes(),
    )
    .unwrap();
    write_secret_file_0600(
        &cache.join("C1.p12"),
        &export_pkcs12_bundle(&k1, std::slice::from_ref(&c1), "pw", "c1").unwrap(),
    )
    .unwrap();
    write_secret_file_0600(&cache.join("P1.mobileprovision"), &p1).unwrap();

    write_secret_file_0600(&cache.join("CORPH.cer"), &c_orphan).unwrap();
    write_secret_file_0600(
        &cache.join("CORPH.key.pem"),
        k_orphan.to_pkcs8_pem().unwrap().as_bytes(),
    )
    .unwrap();
    write_secret_file_0600(
        &cache.join("CORPH.p12"),
        &export_pkcs12_bundle(&k_orphan, std::slice::from_ref(&c_orphan), "pw", "co").unwrap(),
    )
    .unwrap();

    let flat = json!({
        "certs": [
            {
                "certificate_id": "C1",
                "certificate_type": "IOS_DISTRIBUTION",
                "cert_file": "C1.cer",
                "key_file": "C1.key.pem",
                "p12_file": "C1.p12"
            },
            {
                "certificate_id": "CORPH",
                "certificate_type": "IOS_DISTRIBUTION",
                "cert_file": "CORPH.cer",
                "key_file": "CORPH.key.pem",
                "p12_file": "CORPH.p12"
            }
        ],
        "profiles": {
            "IOS_APP_STORE:com.one.app": "P1.mobileprovision"
        }
    });
    write_secret_file_0600(
        &cache.join("manifest.json"),
        serde_json::to_string_pretty(&flat).unwrap().as_bytes(),
    )
    .unwrap();

    let mig = migrate_legacy_flat_store(&cache).unwrap();
    assert!(mig.migrated);
    assert_eq!(mig.migrated_teams, vec!["TEAMONE001".to_string()]);
    assert!(mig.unattributable_files.contains(&"CORPH.cer".to_string()));
    // Non-destructive: old flat files still exist AND new partitioned manifest + legacy/ exist!
    assert!(cache.join("C1.cer").is_file());
    assert!(cache.join("TEAMONE001/manifest.json").is_file());
    assert!(cache.join("legacy/CORPH.cer").is_file());
    assert!(cache.join("legacy/manifest.v1.migrated.json").is_file());

    let loaded = load_team_manifest(&cache, "TEAMONE001").unwrap().unwrap();
    assert_eq!(loaded.schema_version, PROVISION_MANIFEST_SCHEMA_VERSION);
    assert_eq!(loaded.team_id, "TEAMONE001");
    assert_eq!(loaded.certs.len(), 1);
    assert_eq!(loaded.certs[0].team_id, "TEAMONE001");

    // Corrupt manifest.json quarantine test: MUST fail loudly and rename to manifest.json.corrupt.<ts>!
    let corrupt_path = cache.join("TEAMONE001/manifest.json");
    let corrupt_payload = b"{ not valid json !!!";
    write_secret_file_0600(&corrupt_path, corrupt_payload).unwrap();
    let err = load_team_manifest(&cache, "TEAMONE001")
        .expect_err("corrupt manifest must error, never silently default");
    assert!(
        format!("{err:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT"),
        "got: {err:#}"
    );
    assert!(!corrupt_path.exists(), "corrupt file must be moved away");
    let quarantined: Vec<PathBuf> = fs::read_dir(cache.join("TEAMONE001"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("manifest.json.corrupt."))
        })
        .collect();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(fs::read(&quarantined[0]).unwrap(), corrupt_payload);
}

#[test]
fn expiry_24h_margin_requires_refresh_online_and_emits_warning_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("margin-cache");
    let k = CodeSignPrivateKey::generate_p256();
    // Cert valid 30 days, profile expiring in 2 hours (< 24h margin, > now)!
    let cert = build_self_signed_x509_cert_with_ou_der(
        &k,
        77,
        "Apple Development: Margin (TMMARG0001)",
        "TMMARG0001",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let soon_prof = synth_rich_profile_cms(
        "uuid-soon",
        "Soon Expiring",
        "TMMARG0001",
        "TMMARG0001",
        "com.example.margin",
        &cert,
        &["UDID-M1"],
        true,
        None,
        7_200, // 2 hours remaining (< 86_400s!)
    );
    populate_team_partition(
        &cache,
        "TMMARG0001",
        "CERT_M",
        &k,
        &cert,
        "IOS_DEVELOPMENT",
        &[("dev:com.example.margin", "soon.mobileprovision", soon_prof)],
    );

    // Online-capable fresh cache lookup (`require_refresh_margin: true`) MUST miss so ASC refreshes!
    let fresh_miss = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache.clone(),
        team_id: Some("TMMARG0001".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.margin".into()],
        required_device_udid: Some("UDID-M1".into()),
        require_refresh_margin: true,
        ..Default::default()
    });
    assert!(fresh_miss.is_err());

    // Offline lookup (`require_refresh_margin: false`) allows still-valid (> now) bundle WITH warning!
    let offline_ok = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache,
        team_id: Some("TMMARG0001".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.margin".into()],
        required_device_udid: Some("UDID-M1".into()),
        require_refresh_margin: false,
        ..Default::default()
    })
    .expect("still-unexpired profile allowed offline with warning");
    assert!(offline_ok.needs_refresh);
    assert!(
        offline_ok
            .warnings
            .iter()
            .any(|w| w.contains("XCLOOM-SIGN-EXPIRING-SOON")),
        "warnings: {:?}",
        offline_ok.warnings
    );
}

#[test]
fn provision_lock_serializes_concurrent_manifest_updates_without_lost_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(tmp.path().join("concurrent-cache"));
    fs::create_dir_all(&*cache).unwrap();

    let mut handles = Vec::new();
    for idx in 0..6usize {
        let c = cache.clone();
        handles.push(std::thread::spawn(move || {
            let _lock = ProvisionLock::acquire(&c).unwrap();
            let mut m = load_team_manifest(&c, "TEAMCONC01")
                .unwrap()
                .unwrap_or_else(|| TeamProvisionManifest::new("TEAMCONC01", None));
            m.profiles.insert(
                format!("dev:com.example.mod{idx}"),
                CachedProfileEntry {
                    id: format!("P{idx}"),
                    uuid: format!("uuid-{idx}"),
                    team_id: "TEAMCONC01".into(),
                    app_id_prefix: "TEAMCONC01".into(),
                    bundle_id_pattern: format!("com.example.mod{idx}"),
                    profile_channel: ProfileChannel::Development,
                    expiration_unix: 2_000_000_000,
                    cert_sha256s: Vec::new(),
                    devices_hash: String::new(),
                    profile_file: format!("p{idx}.mobileprovision"),
                },
            );
            save_team_manifest_locked(&c, &m).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let final_m = load_team_manifest(&cache, "TEAMCONC01").unwrap().unwrap();
    assert_eq!(
        final_m.profiles.len(),
        6,
        "all 6 concurrent updates must be preserved under flock"
    );
}

#[tokio::test]
async fn ensure_signing_assets_falls_back_to_near_expiry_cache_when_asc_is_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let (creds, _) = make_test_asc_creds(tmp.path());
    let cache = tmp.path().join("offline-fallback-cache");
    let k = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &k,
        88,
        "Apple Development: Offline (TMOFFL0001)",
        "TMOFFL0001",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    // Profile expires in 1 hour (< 24h margin, > now): fresh lookup misses, ASC refresh is
    // attempted, ASC fails (unreachable port), and fallback returns still-valid cached assets!
    let soon_prof = synth_rich_profile_cms(
        "uuid-offline-soon",
        "Offline Soon",
        "TMOFFL0001",
        "TMOFFL0001",
        "com.example.offline",
        &cert,
        &["UDID-OFF-1"],
        true,
        None,
        3_600,
    );
    populate_team_partition(
        &cache,
        "TMOFFL0001",
        "CERT_OFF",
        &k,
        &cert,
        "IOS_DEVELOPMENT",
        &[(
            "IOS_APP_DEVELOPMENT:com.example.offline",
            "off.mobileprovision",
            soon_prof,
        )],
    );

    // Unreachable localhost port -> immediate connection refused.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = listener.local_addr().unwrap();
    drop(listener);

    let client = AscUploadClient::new(creds, Some(format!("http://{dead_addr}")), 1)
        .unwrap()
        .with_retry_policy(crate::RetryPolicy {
            max_attempts: 1,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
        });
    let assets = client
        .ensure_signing_assets_for_team(
            &ProvisionOptions::from_request(ProvisionRequest {
                bundle_ids: vec!["com.example.offline".into()],
                profile_type: AscProfileType::IosAppDevelopment,
                register_devices: vec![("UDID-OFF-1".into(), "Dev Phone".into())],
                cache_dir: Some(cache),
                ..Default::default()
            }),
            Some("TMOFFL0001"),
            None,
        )
        .await
        .expect("still-unexpired cache must succeed offline when ASC is unreachable");
    assert!(assets.cache_hit);
    assert_eq!(assets.team_id, "TMOFFL0001");
    assert_eq!(assets.certificate_id, "CERT_OFF");
}

#[test]
fn resolve_local_signing_bundle_selects_joint_cert_and_profile_when_newer_cert_lacks_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("joint-select-cache");
    let team_id = "TMJOINT001";

    // Older cert A (expires in +90 days, universal DEVELOPMENT type) WITH a matching profile P.
    let key_a = CodeSignPrivateKey::generate_p256();
    let cert_a = build_self_signed_x509_cert_with_ou_der(
        &key_a,
        301,
        "Apple Development: Older (TMJOINT001)",
        team_id,
        "US",
        -3600,
        86_400 * 90,
    )
    .unwrap();

    // Newer cert B (expires in +300 days, exact IOS_DEVELOPMENT type) with NO profile covering it.
    let key_b = CodeSignPrivateKey::generate_p256();
    let cert_b = build_self_signed_x509_cert_with_ou_der(
        &key_b,
        302,
        "Apple Development: Newer (TMJOINT001)",
        team_id,
        "US",
        -3600,
        86_400 * 300,
    )
    .unwrap();

    let prof_a = synth_rich_profile_cms(
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "Joint Dev Profile A",
        team_id,
        team_id,
        "com.example.joint",
        &cert_a,
        &["UDID-JOINT-1"],
        true,
        None,
        86_400 * 60,
    );

    let _lock = ProvisionLock::acquire(&cache).unwrap();
    let tdir = cache.join(team_id);
    fs::create_dir_all(&tdir).unwrap();
    let mut manifest = TeamProvisionManifest::new(team_id, None);

    for (cid, key, der, ctype) in [
        ("CERT_A_OLDER", &key_a, &cert_a, "DEVELOPMENT"),
        ("CERT_B_NEWER", &key_b, &cert_b, "IOS_DEVELOPMENT"),
    ] {
        let cf = format!("{cid}.cer");
        let kf = format!("{cid}.key.pem");
        let pf = format!("{cid}.p12");
        let p12 = export_pkcs12_bundle(key, std::slice::from_ref(der), "pw", cid).unwrap();
        write_secret_file_0600(&tdir.join(&cf), der).unwrap();
        write_secret_file_0600(&tdir.join(&kf), key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
        write_secret_file_0600(&tdir.join(&pf), &p12).unwrap();
        let entry = store::build_cached_cert_entry(
            cid.to_string(),
            der,
            ctype.to_string(),
            team_id,
            CertSource::KeychainImported,
            &[],
            cf,
            kf,
            pf,
            None,
        )
        .unwrap();
        manifest.certs.push(entry);
    }

    let prof_fname = "prof_a.mobileprovision";
    write_secret_file_0600(&tdir.join(prof_fname), &prof_a).unwrap();
    let meta_a = ProvisioningProfileMeta::from_bytes(prof_a).unwrap();
    manifest.profiles.insert(
        "development:com.example.joint".into(),
        store::build_cached_profile_entry(meta_a.uuid.clone(), &meta_a, prof_fname.into()),
    );
    save_team_manifest_locked(&cache, &manifest).unwrap();
    drop(_lock);

    // Must fall through cert B (newer, exact type, no profile) and pick cert A + profile P!
    let resolved = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache.clone(),
        team_id: Some(team_id.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.joint".into()],
        required_device_udid: Some("UDID-JOINT-1".into()),
        ..Default::default()
    })
    .expect("joint (cert, profile) selection must succeed with older cert A + profile P");

    assert_eq!(resolved.team_id, team_id);
    assert_eq!(resolved.cert_entry.id, "CERT_A_OLDER");
    assert_eq!(
        resolved.profiles_by_bundle_id["com.example.joint"]
            .meta
            .uuid,
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    );

    // When neither cert has a matching profile, error reports that all candidate certs were tried.
    let miss = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache,
        team_id: Some(team_id.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.unmatched".into()],
        ..Default::default()
    })
    .expect_err("unmatched bundle must still fail");
    let msg = format!("{miss:#}");
    assert!(
        msg.contains("2 cached"),
        "expected candidate count in error: {msg}"
    );
    assert!(
        msg.contains("com.example.unmatched"),
        "expected bundle in error: {msg}"
    );
}

#[test]
fn resolve_local_signing_bundle_loads_keychain_p12_without_plaintext_key_pem() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_root = tmp.path().join("provisioning");
    let team_id = "TEAMKCP12A";
    let tdir = cache_root.join(team_id);
    fs::create_dir_all(&tdir).unwrap();

    // 1. Keychain-imported entry stored ONLY as encrypted `.p12` + `.p12.password` + `.cer`
    //    (empty `key_file`, ZERO `.key.pem` on disk!).
    let kc_key = CodeSignPrivateKey::generate_p256();
    let kc_cert = build_self_signed_x509_cert_with_ou_der(
        &kc_key,
        501,
        "Apple Development: Keychain P12 Only (TEAMKCP12A)",
        team_id,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_pw = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let p12_bytes =
        export_pkcs12_bundle(&kc_key, std::slice::from_ref(&kc_cert), p12_pw, "kc_p12").unwrap();

    let cert_file = "kc_deadbeef00112233.cer".to_string();
    let p12_file = "kc_deadbeef00112233.p12".to_string();
    let p12_pw_file = format!("{p12_file}.password");
    write_secret_file_0600(&tdir.join(&cert_file), &kc_cert).unwrap();
    write_secret_file_0600(&tdir.join(&p12_file), &p12_bytes).unwrap();
    write_secret_file_0600(&tdir.join(&p12_pw_file), format!("{p12_pw}\n").as_bytes()).unwrap();

    let prof = synth_rich_profile_cms(
        "11111111-2222-3333-4444-555555555555",
        "Keychain P12 Dev",
        team_id,
        team_id,
        "com.example.p12only",
        &kc_cert,
        &["UDID-P12-1"],
        true,
        None,
        86_400 * 90,
    );
    let prof_file = "11111111-2222-3333-4444-555555555555.mobileprovision".to_string();
    write_secret_file_0600(&tdir.join(&prof_file), &prof).unwrap();
    let prof_meta = ProvisioningProfileMeta::from_bytes(prof).unwrap();

    let _lock = ProvisionLock::acquire(&cache_root).unwrap();
    let mut manifest = TeamProvisionManifest::new(team_id, None);
    let entry = store::build_cached_cert_entry(
        "kc_deadbeef00112233".into(),
        &kc_cert,
        "IOS_DEVELOPMENT".into(),
        team_id,
        CertSource::KeychainImported,
        &[],
        cert_file,
        String::new(),
        p12_file,
        Some(p12_pw_file),
    )
    .unwrap();
    manifest.certs.push(entry);
    manifest.profiles.insert(
        "development:com.example.p12only".into(),
        store::build_cached_profile_entry(prof_meta.uuid.clone(), &prof_meta, prof_file),
    );
    save_team_manifest_locked(&cache_root, &manifest).unwrap();
    drop(_lock);

    // Assert zero `.key.pem` files exist anywhere under `tdir`.
    assert!(
        fs::read_dir(&tdir)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().ends_with(".key.pem")),
        "test fixture must contain zero plaintext .key.pem files"
    );

    let resolved = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some(team_id.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.p12only".into()],
        required_device_udid: Some("UDID-P12-1".into()),
        ..Default::default()
    })
    .expect("resolve_local_signing_bundle must succeed purely from .p12 + .p12.password");

    assert_eq!(resolved.team_id, team_id);
    assert!(resolved.key_path.as_os_str().is_empty());
    assert!(resolved.p12_path.is_file());
    assert!(resolved
        .p12_password_path
        .as_ref()
        .is_some_and(|p| p.is_file()));
    assert_eq!(resolved.cert_der, kc_cert);
    assert!(CodeSignPrivateKey::from_pem_or_der(resolved.key_pem.as_bytes()).is_ok());

    let mat = resolved
        .load_signing_material(None)
        .expect("ResolvedSigningBundle::load_signing_material must unlock .p12 directly");
    assert_eq!(mat.certificate_team_id().as_deref(), Some(team_id));

    // Also verify `try_load_cached_signing_assets` -> `ProvisionedAssets::load_signing_material`.
    let cached = try_load_cached_signing_assets(&ProvisionRequest {
        bundle_ids: vec!["com.example.p12only".into()],
        profile_type: AscProfileType::IosAppDevelopment,
        certificate_type: None,
        team_id: Some(team_id.into()),
        register_devices: vec![("UDID-P12-1".into(), "iPhone".into())],
        cache_dir: Some(cache_root.clone()),
        p12_password: String::new(),
        force_refresh: false,
    })
    .expect("try_load_cached_signing_assets must hit .p12-only cache entry");
    assert!(cached.key_path.as_os_str().is_empty());
    let cached_mat = cached
        .load_signing_material(None)
        .expect("ProvisionedAssets::load_signing_material must unlock .p12 directly");
    assert_eq!(cached_mat.certificate_team_id().as_deref(), Some(team_id));

    // 2. Backward compatibility: legacy manifest entries specifying a `.key.pem` file still work.
    let legacy_team = "TEAMLEGAC1";
    let legacy_key = CodeSignPrivateKey::generate_p256();
    let legacy_cert = build_self_signed_x509_cert_with_ou_der(
        &legacy_key,
        502,
        "Apple Development: Legacy PEM (TEAMLEGAC1)",
        legacy_team,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let legacy_prof = synth_rich_profile_cms(
        "66666666-7777-8888-9999-000000000000",
        "Legacy Dev",
        legacy_team,
        legacy_team,
        "com.example.legacy",
        &legacy_cert,
        &["UDID-LEG-1"],
        true,
        None,
        86_400 * 90,
    );
    populate_team_partition(
        &cache_root,
        legacy_team,
        "CERT_LEGACY",
        &legacy_key,
        &legacy_cert,
        "IOS_DEVELOPMENT",
        &[(
            "development:com.example.legacy",
            "legacy.mobileprovision",
            legacy_prof,
        )],
    );
    let legacy_res = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root,
        team_id: Some(legacy_team.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.legacy".into()],
        required_device_udid: Some("UDID-LEG-1".into()),
        ..Default::default()
    })
    .expect("legacy key_file manifest entry must remain resolvable");
    assert!(legacy_res.key_path.is_file());
    let legacy_mat = legacy_res
        .load_signing_material(None)
        .expect("legacy key_file must load signing material cleanly");
    assert_eq!(
        legacy_mat.certificate_team_id().as_deref(),
        Some(legacy_team)
    );
}

#[test]
fn resolve_provisioning_cache_dir_falls_back_to_home_state_when_build_cache_dir_is_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_build_cache_prov = tmp.path().join("external-ssd-cache/provisioning");
    let home_prov = tmp.path().join("home-state/provisioning");
    let env_prov = tmp.path().join("env-override/provisioning");
    let populated_override = tmp.path().join("populated-override/provisioning");
    fs::create_dir_all(&empty_build_cache_prov).unwrap();
    fs::create_dir_all(home_prov.join("TEAMHOME01")).unwrap();
    fs::write(home_prov.join("TEAMHOME01/manifest.json"), "{}").unwrap();
    fs::create_dir_all(populated_override.join("TEAMPOP001")).unwrap();
    fs::write(populated_override.join("TEAMPOP001/manifest.json"), "{}").unwrap();

    // 1. Explicit XCLOOM_PROVISIONING_CACHE_DIR always wins (even in tests).
    assert_eq!(
        resolve_provisioning_cache_dir_with(
            Some(&empty_build_cache_prov),
            Some(&env_prov),
            None,
            Some(&home_prov),
            true,
        ),
        Some(env_prov.clone())
    );

    // 2. Production: when `XCLOOM_CACHE_DIR` moved bulky build caches elsewhere so
    //    `<cache_base>/provisioning` has no entries, fall back to `~/.cache/xcloom/provisioning`.
    assert_eq!(
        resolve_provisioning_cache_dir_with(
            Some(&empty_build_cache_prov),
            None,
            None,
            Some(&home_prov),
            false,
        ),
        Some(home_prov.clone())
    );

    // 3. When explicit override already holds cached team entries, keep it.
    assert_eq!(
        resolve_provisioning_cache_dir_with(
            Some(&populated_override),
            None,
            None,
            Some(&home_prov),
            false,
        ),
        Some(populated_override)
    );

    // 4. Hermetic `XCLOOM_LOCAL_CACHE_DIR` or test process stays isolated and never escapes to home.
    assert_eq!(
        resolve_provisioning_cache_dir_with(
            Some(&empty_build_cache_prov),
            None,
            Some(tmp.path()),
            Some(&home_prov),
            false,
        ),
        Some(empty_build_cache_prov.clone())
    );
    assert_eq!(
        resolve_provisioning_cache_dir_with(
            Some(&empty_build_cache_prov),
            None,
            None,
            Some(&home_prov),
            true,
        ),
        Some(empty_build_cache_prov)
    );
    assert_eq!(
        resolve_provisioning_cache_dir_with(None, None, None, Some(&home_prov), true),
        None
    );
    assert_eq!(
        resolve_provisioning_cache_dir_with(None, None, None, Some(&home_prov), false),
        Some(home_prov)
    );
}

#[test]
fn resolve_local_signing_bundle_readonly_never_mutates_legacy_or_corrupt_store() {
    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let p = entry.path();
                let rel = p.strip_prefix(base).unwrap().to_path_buf();
                if p.is_dir() {
                    out.insert(rel, Vec::new());
                    walk(base, &p, out);
                } else {
                    out.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    let tmp = tempfile::tempdir().unwrap();
    let cache_root = tmp.path().join("provisioning");
    fs::create_dir_all(&cache_root).unwrap();

    // 1. Place a valid legacy flat store at `<cache_root>/manifest.json` that authoritative
    //    `resolve_local_signing_bundle` would migrate on sight.
    let legacy_team = "TEAMLEG001";
    let legacy_key = CodeSignPrivateKey::generate_p256();
    let legacy_cert = build_self_signed_x509_cert_with_ou_der(
        &legacy_key,
        801,
        "Apple Development: Legacy Flat (TEAMLEG001)",
        legacy_team,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let legacy_prof = synth_rich_profile_cms(
        "77777777-8888-9999-aaaa-bbbbbbbbbbbb",
        "Legacy Flat Dev",
        legacy_team,
        legacy_team,
        "com.example.flat",
        &legacy_cert,
        &["UDID-FLAT-1"],
        true,
        None,
        86_400 * 90,
    );
    fs::write(cache_root.join("flat.cer"), &legacy_cert).unwrap();
    fs::write(
        cache_root.join("flat.key.pem"),
        legacy_key.to_pkcs8_pem().unwrap().as_str(),
    )
    .unwrap();
    fs::write(cache_root.join("flat.mobileprovision"), &legacy_prof).unwrap();
    let legacy_manifest = serde_json::json!({
        "certs": [{
            "certificate_id": "CERT_FLAT_1",
            "certificate_type": "IOS_DEVELOPMENT",
            "cert_file": "flat.cer",
            "key_file": "flat.key.pem",
            "p12_file": ""
        }],
        "profiles": {
            "development:com.example.flat": "flat.mobileprovision"
        }
    });
    fs::write(
        cache_root.join("manifest.json"),
        serde_json::to_vec_pretty(&legacy_manifest).unwrap(),
    )
    .unwrap();

    // 2. Place a corrupt team manifest under `<cache_root>/TEAMCORR01/manifest.json` that
    //    authoritative `resolve_local_signing_bundle` would quarantine.
    let corrupt_dir = cache_root.join("TEAMCORR01");
    fs::create_dir_all(&corrupt_dir).unwrap();
    fs::write(corrupt_dir.join("manifest.json"), "{corrupt json").unwrap();

    // 3. Place a valid partitioned team alongside them to confirm read-only resolution still works.
    let good_team = "TEAMGOOD02";
    let good_key = CodeSignPrivateKey::generate_p256();
    let good_cert = build_self_signed_x509_cert_with_ou_der(
        &good_key,
        802,
        "Apple Development: Good Team (TEAMGOOD02)",
        good_team,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let good_prof = synth_rich_profile_cms(
        "88888888-9999-aaaa-bbbb-cccccccccccc",
        "Good Dev",
        good_team,
        good_team,
        "com.example.good",
        &good_cert,
        &["UDID-GOOD-1"],
        true,
        None,
        86_400 * 90,
    );
    populate_team_partition(
        &cache_root,
        good_team,
        "CERT_GOOD_1",
        &good_key,
        &good_cert,
        "IOS_DEVELOPMENT",
        &[(
            "development:com.example.good",
            "good.mobileprovision",
            good_prof,
        )],
    );
    // Remove lock file created by `populate_team_partition` so we also verify read-only never recreates it.
    let _ = fs::remove_file(cache_root.join(".provision.lock"));

    let before = snapshot_tree(&cache_root);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&corrupt_dir, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&cache_root, fs::Permissions::from_mode(0o500)).unwrap();
    }

    // Corrupt team lookup returns explicit corrupt error without quarantining.
    let corrupt_err = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some("TEAMCORR01".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.flat".into()],
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        format!("{corrupt_err:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT"),
        "expected XCLOOM-SIGN-MANIFEST-CORRUPT, got: {corrupt_err:#}"
    );

    // Unscoped lookup sees both TEAMCORR01 and TEAMGOOD02 (AmbiguousTeamError) without migrating legacy.
    let amb_err = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: None,
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.flat".into()],
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        amb_err.downcast_ref::<AmbiguousTeamError>().is_some(),
        "expected AmbiguousTeamError, got: {amb_err:#}"
    );

    // Pending legacy flat store resolves cleanly IN MEMORY under 0500 read-only permissions
    // without migrating or writing to disk, so both --dry-run and real builds pick up legacy stores.
    let legacy_ro = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some(legacy_team.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.flat".into()],
        required_device_udid: Some("UDID-FLAT-1".into()),
        ..Default::default()
    })
    .expect("read-only resolve must match a valid pending legacy flat store in memory under 0500");
    assert_eq!(legacy_ro.team_id, legacy_team);
    assert_eq!(legacy_ro.cert_path, cache_root.join("flat.cer"));
    assert_eq!(
        legacy_ro.primary_profile_path,
        cache_root.join("flat.mobileprovision")
    );

    // Valid partitioned team resolves cleanly even under 0500 read-only permissions.
    let good_res = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some(good_team.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.good".into()],
        required_device_udid: Some("UDID-GOOD-1".into()),
        ..Default::default()
    })
    .expect("read-only resolve must still hit a valid partitioned team under 0500 dir perms");
    assert_eq!(good_res.team_id, good_team);

    let after = snapshot_tree(&cache_root);
    assert_eq!(
        before, after,
        "resolve_local_signing_bundle_readonly must make zero filesystem mutations"
    );
    assert!(legacy_flat_store_pending(&cache_root));
    assert!(!cache_root.join(".provision.lock").exists());

    // Restore permissions and prove non-vacuity: authoritative resolver DOES migrate & succeed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cache_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&corrupt_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let migrated = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache_root.clone(),
        team_id: Some(legacy_team.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.flat".into()],
        ..Default::default()
    })
    .expect("authoritative resolve must migrate the legacy flat store");
    assert_eq!(migrated.team_id, legacy_team);
    assert_eq!(
        migrated.signing_identity_digest,
        legacy_ro.signing_identity_digest,
        "in-memory legacy read-only resolve must compute the exact same signing identity digest as post-migration resolve"
    );
    assert!(!legacy_flat_store_pending(&cache_root));

    // Also test a standalone corrupt legacy flat manifest under 0500: fails closed with
    // XCLOOM-SIGN-MANIFEST-CORRUPT and zero quarantine/disk writes.
    let corrupt_legacy_root = tmp.path().join("corrupt-legacy");
    fs::create_dir_all(&corrupt_legacy_root).unwrap();
    fs::write(corrupt_legacy_root.join("manifest.json"), "{corrupt legacy").unwrap();
    let cl_before = snapshot_tree(&corrupt_legacy_root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&corrupt_legacy_root, fs::Permissions::from_mode(0o500)).unwrap();
    }
    let cl_err = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: corrupt_legacy_root.clone(),
        team_id: None,
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.flat".into()],
        ..Default::default()
    })
    .unwrap_err();
    let cl_after = snapshot_tree(&corrupt_legacy_root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&corrupt_legacy_root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(
        format!("{cl_err:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT"),
        "expected XCLOOM-SIGN-MANIFEST-CORRUPT for corrupt legacy manifest, got: {cl_err:#}"
    );
    assert_eq!(
        cl_before, cl_after,
        "corrupt legacy manifest must never be quarantined in read-only mode"
    );

    // Corrupt legacy manifest ALONGSIDE a valid partitioned team store under 0500:
    // read-only resolution must record a warning and still resolve the valid partitioned team
    // without disk writes.
    let mixed_root = tmp.path().join("corrupt-legacy-plus-valid-team");
    fs::create_dir_all(&mixed_root).unwrap();
    fs::write(mixed_root.join("manifest.json"), "{corrupt legacy").unwrap();
    let mixed_team = "TEAMMX1234";
    let mixed_key = CodeSignPrivateKey::generate_p256();
    let mixed_cert = build_self_signed_x509_cert_with_ou_der(
        &mixed_key,
        304,
        "Apple Development: Mixed (TEAMMX1234)",
        mixed_team,
        "US",
        -3600,
        86_400 * 300,
    )
    .unwrap();
    let mixed_prof = synth_rich_profile_cms(
        "uuid-mixed-1",
        "Mixed App",
        mixed_team,
        mixed_team,
        "com.example.mixed",
        &mixed_cert,
        &["UDID-MIX-1"],
        true,
        None,
        86_400 * 60,
    );
    populate_team_partition(
        &mixed_root,
        mixed_team,
        "CERT_MIXED",
        &mixed_key,
        &mixed_cert,
        "IOS_DEVELOPMENT",
        &[("dev:com.example.mixed", "mixed.mobileprovision", mixed_prof)],
    );
    let mixed_before = snapshot_tree(&mixed_root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mixed_root, fs::Permissions::from_mode(0o500)).unwrap();
    }
    let mixed_res = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: mixed_root.clone(),
        team_id: Some(mixed_team.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.mixed".into()],
        required_device_udid: Some("UDID-MIX-1".into()),
        ..Default::default()
    })
    .expect("corrupt legacy manifest must not block a valid partitioned team in read-only mode");
    let mixed_after = snapshot_tree(&mixed_root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mixed_root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(mixed_res.team_id, mixed_team);
    assert!(
        mixed_res
            .warnings
            .iter()
            .any(|w| w.contains("XCLOOM-SIGN-MANIFEST-CORRUPT")),
        "expected warning noting corrupt legacy manifest, got: {:?}",
        mixed_res.warnings
    );
    assert_eq!(
        mixed_before, mixed_after,
        "corrupt legacy + valid team read-only resolve must make zero filesystem mutations"
    );

    // Authoritative resolve on the same mixed store must ALSO succeed on the very first call
    // (quarantining the corrupt legacy manifest, recording the warning, and matching ReadOnly).
    let mixed_auth = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: mixed_root.clone(),
        team_id: Some(mixed_team.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.mixed".into()],
        required_device_udid: Some("UDID-MIX-1".into()),
        ..Default::default()
    })
    .expect("authoritative resolve must quarantine corrupt legacy manifest and still resolve valid partitioned team on first call");
    assert_eq!(mixed_auth.team_id, mixed_team);
    assert_eq!(
        mixed_auth.signing_identity_digest,
        mixed_res.signing_identity_digest
    );
    assert!(
        mixed_auth
            .warnings
            .iter()
            .any(|w| w.contains("XCLOOM-SIGN-MANIFEST-CORRUPT")),
        "authoritative resolve must record corrupt-legacy quarantine warning, got: {:?}",
        mixed_auth.warnings
    );
    assert!(
        !mixed_root.join("manifest.json").exists(),
        "corrupt legacy manifest must be quarantined away by authoritative resolve"
    );

    // Path traversal in legacy cert `key_file`/`p12_file`/`p12_password_file` is skipped safely.
    let trav_root = tmp.path().join("legacy-traversal");
    fs::create_dir_all(&trav_root).unwrap();
    fs::write(trav_root.join("flat.cer"), &mixed_cert).unwrap();
    fs::write(
        trav_root.join("manifest.json"),
        serde_json::json!({
            "certs": [{
                "certificate_id": "CERT_TRAV",
                "certificate_type": "IOS_DEVELOPMENT",
                "cert_file": "flat.cer",
                "key_file": "../escape.key",
                "p12_file": "flat.p12",
                "p12_password_file": "../escape.pass"
            }],
            "profiles": {}
        })
        .to_string(),
    )
    .unwrap();
    let trav_err = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: trav_root,
        team_id: Some(mixed_team.into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.mixed".into()],
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        format!("{trav_err:#}").contains("no provisioning manifest cached"),
        "traversal cert entry must be ignored in read-only legacy loader, got: {trav_err:#}"
    );
}

#[test]
fn typed_signing_manifest_corrupt_error_survives_context_and_rejects_string_spoofs() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Corrupt partitioned manifest in read-only mode (resolve.rs site).
    let ro_team_root = tmp.path().join("ro-team");
    fs::create_dir_all(ro_team_root.join("TEAMRO0001")).unwrap();
    fs::write(
        ro_team_root.join("TEAMRO0001").join("manifest.json"),
        b"{not json",
    )
    .unwrap();
    let ro_team_err = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: ro_team_root,
        team_id: Some("TEAMRO0001".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.app".into()],
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        is_signing_manifest_corrupt(&ro_team_err),
        "expected SigningManifestCorruptError for read-only team manifest: {ro_team_err:#}"
    );
    assert!(ro_team_err
        .downcast_ref::<SigningManifestCorruptError>()
        .is_some_and(|e| e.message.starts_with("XCLOOM-SIGN-MANIFEST-CORRUPT: ")));
    let ro_team_wrapped = ro_team_err.context("outer resolver context");
    assert!(
        is_signing_manifest_corrupt(&ro_team_wrapped),
        "is_signing_manifest_corrupt must walk anyhow::Error chains through .context(...)"
    );

    // 2. Corrupt legacy flat manifest in read-only mode (store.rs readonly legacy site).
    let ro_legacy_root = tmp.path().join("ro-legacy");
    fs::create_dir_all(&ro_legacy_root).unwrap();
    fs::write(ro_legacy_root.join("manifest.json"), b"{{corrupt legacy").unwrap();
    let ro_legacy_err = resolve_local_signing_bundle_readonly(&LocalSigningResolveRequest {
        cache_root: ro_legacy_root,
        team_id: None,
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.app".into()],
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        is_signing_manifest_corrupt(&ro_legacy_err),
        "expected SigningManifestCorruptError for read-only legacy manifest: {ro_legacy_err:#}"
    );
    assert!(ro_legacy_err
        .to_string()
        .starts_with("XCLOOM-SIGN-MANIFEST-CORRUPT: "));
    let ro_legacy_wrapped = ro_legacy_err.context("outer legacy context");
    assert!(is_signing_manifest_corrupt(&ro_legacy_wrapped));

    // 3. Corrupt partitioned manifest in authoritative quarantine mode (store.rs quarantine site).
    let auth_root = tmp.path().join("auth-team");
    fs::create_dir_all(auth_root.join("TEAMAUTH01")).unwrap();
    fs::write(
        auth_root.join("TEAMAUTH01").join("manifest.json"),
        b"truncated{",
    )
    .unwrap();
    let auth_err = resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: auth_root,
        team_id: Some("TEAMAUTH01".into()),
        channel: ProfileChannel::Development,
        bundle_ids: vec!["com.example.app".into()],
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        is_signing_manifest_corrupt(&auth_err),
        "expected SigningManifestCorruptError from quarantine_corrupt_manifest: {auth_err:#}"
    );
    assert!(auth_err
        .to_string()
        .starts_with("XCLOOM-SIGN-MANIFEST-CORRUPT: "));
    let auth_wrapped = auth_err.context("outer quarantine context");
    assert!(is_signing_manifest_corrupt(&auth_wrapped));

    // 4. Negative checks: untyped string errors (even containing the exact code!) and other typed
    //    errors MUST return `false`.
    let fake_string_err =
        anyhow::anyhow!("XCLOOM-SIGN-MANIFEST-CORRUPT: unrelated string containing error code");
    assert!(
        !is_signing_manifest_corrupt(&fake_string_err),
        "untyped anyhow error whose text contains the code must not classify as SigningManifestCorruptError"
    );
    let ambiguous_err: anyhow::Error = AmbiguousTeamError {
        cached_team_ids: vec!["TEAM1".into(), "TEAM2".into()],
    }
    .into();
    assert!(!is_signing_manifest_corrupt(&ambiguous_err));
    assert!(!is_signing_manifest_corrupt(&anyhow::anyhow!(
        "unrelated I/O error"
    )));
}
