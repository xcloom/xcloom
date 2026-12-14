use super::*;

#[test]
fn parse_security_find_identity_sha1s_extracts_valid_40_hex_fingerprints() {
    let sample = r#"
  1) AABBCCDDEEFF00112233445566778899AABBCCDD "Apple Development: Alice (TEAM123456)"
  2) 0123456789ABCDEF0123456789ABCDEF01234567 "Apple Distribution: Acme Inc (TEAM123456)" (CSSMERR_TP_NOT_TRUSTED)
     2 valid identities found
"#;
    let parsed = parse_security_find_identity_sha1s(sample);
    assert_eq!(parsed.len(), 2);
    assert!(parsed.contains("aabbccddeeff00112233445566778899aabbccdd"));
    assert!(parsed.contains("0123456789abcdef0123456789abcdef01234567"));
}

#[test]
fn identity_channel_classification_distinguishes_dev_and_dist() {
    assert_eq!(
        IdentityChannel::classify_common_name("Apple Development: Jane Doe (ABCDE12345)"),
        IdentityChannel::Development
    );
    assert_eq!(
        IdentityChannel::classify_common_name("iPhone Developer: Jane Doe (ABCDE12345)"),
        IdentityChannel::Development
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Mac Developer: Jane Doe (ABCDE12345)"),
        IdentityChannel::Development
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Apple Distribution: Acme Corp (ABCDE12345)"),
        IdentityChannel::Distribution
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Apple Distribution: Acme Development LLC (T)"),
        IdentityChannel::Distribution,
        "org name containing 'Development' must not override 'Apple Distribution:' prefix"
    );
    assert_eq!(
        IdentityChannel::classify_common_name("iPhone Distribution: Acme Development LLC (T)"),
        IdentityChannel::Distribution
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Developer ID Application: Acme Corp (ABCDE12345)"),
        IdentityChannel::Distribution
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Developer ID Application: Foo Development Inc (T)"),
        IdentityChannel::Distribution
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Developer ID Installer: Foo Development Inc (T)"),
        IdentityChannel::Distribution
    );
    assert_eq!(
        IdentityChannel::classify_common_name("3rd Party Mac Developer Application: Foo (T)"),
        IdentityChannel::Distribution,
        "Mac App Store cert must not match 'Mac Developer'"
    );
    assert_eq!(
        IdentityChannel::classify_common_name("3rd Party Mac Developer Installer: Foo (T)"),
        IdentityChannel::Distribution
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Random Self Signed Cert"),
        IdentityChannel::Unknown
    );
    assert_eq!(
        IdentityChannel::classify_common_name("Acme Development Internal CA"),
        IdentityChannel::Unknown
    );
}

#[test]
fn identity_channel_classification_honors_apple_cert_policy_oids() {
    fn wrap_der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            let len_bytes = (body.len() as u16).to_be_bytes();
            out.push(0x82);
            out.extend_from_slice(&len_bytes);
        }
        out.extend_from_slice(body);
        out
    }

    fn cert_der_with_apple_ext_suffixes(suffixes: &[u8]) -> Vec<u8> {
        let mut exts = Vec::new();
        for &suf in suffixes {
            let mut oid_val = APPLE_CERT_EXT_OID_PREFIX.to_vec();
            oid_val.push(suf);
            let mut ext_body = wrap_der(0x06, &oid_val);
            ext_body.extend_from_slice(&wrap_der(0x04, &[0x05, 0x00]));
            exts.extend_from_slice(&wrap_der(0x30, &ext_body));
        }

        // Valid RFC 5280 v3 X.509 Certificate DER so `x509_parser` parses TBSCertificate cleanly.
        let sig_alg = wrap_der(
            0x30,
            &wrap_der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        ); // ecdsa-with-SHA256
        let mut cn_attr = wrap_der(0x06, &[0x55, 0x04, 0x03]); // OID 2.5.4.3 (CN)
        cn_attr.extend_from_slice(&wrap_der(0x0c, b"Test"));
        let rdn = wrap_der(0x31, &wrap_der(0x30, &cn_attr));
        let name = wrap_der(0x30, &rdn);
        let mut validity_body = wrap_der(0x17, b"260101000000Z");
        validity_body.extend_from_slice(&wrap_der(0x17, b"300101000000Z"));
        let validity = wrap_der(0x30, &validity_body);
        let mut spki_alg = wrap_der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
        spki_alg.extend_from_slice(&wrap_der(
            0x06,
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        ));
        let mut spki_body = wrap_der(0x30, &spki_alg);
        let mut pub_bits = vec![0x00u8, 0x04];
        pub_bits.extend_from_slice(&[0x11u8; 64]);
        spki_body.extend_from_slice(&wrap_der(0x03, &pub_bits));
        let spki = wrap_der(0x30, &spki_body);

        let mut tbs = wrap_der(0xa0, &wrap_der(0x02, &[0x02])); // version v3
        tbs.extend_from_slice(&wrap_der(0x02, &[0x01])); // serialNumber
        tbs.extend_from_slice(&sig_alg); // signature
        tbs.extend_from_slice(&name); // issuer
        tbs.extend_from_slice(&validity); // validity
        tbs.extend_from_slice(&name); // subject
        tbs.extend_from_slice(&spki); // subjectPublicKeyInfo
        if !exts.is_empty() {
            let ext_seq = wrap_der(0x30, &exts);
            tbs.extend_from_slice(&wrap_der(0xa3, &ext_seq)); // [3] extensions
        }

        let mut cert_body = wrap_der(0x30, &tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&wrap_der(0x03, &[0x00, 0x00])); // signatureValue
        wrap_der(0x30, &cert_body)
    }

    let dev_der = cert_der_with_apple_ext_suffixes(&[2]);
    assert_eq!(
        IdentityChannel::classify_certificate(&dev_der, "Ambiguous CN"),
        IdentityChannel::Development
    );
    let dist_der = cert_der_with_apple_ext_suffixes(&[4]);
    assert_eq!(
        IdentityChannel::classify_certificate(&dist_der, "Apple Development: Spoofed (T)"),
        IdentityChannel::Distribution
    );
    let mas_der = cert_der_with_apple_ext_suffixes(&[7]);
    assert_eq!(
        IdentityChannel::classify_certificate(
            &mas_der,
            "3rd Party Mac Developer Application: Foo (T)"
        ),
        IdentityChannel::Distribution
    );
    let dev_id_der = cert_der_with_apple_ext_suffixes(&[13]);
    assert_eq!(
        IdentityChannel::classify_certificate(&dev_id_der, "Developer ID Application: Foo (T)"),
        IdentityChannel::Distribution
    );
    // Fallback to CN when no Apple marker OID is present
    let no_oid_der = cert_der_with_apple_ext_suffixes(&[]);
    assert_eq!(
        IdentityChannel::classify_certificate(
            &no_oid_der,
            "Apple Distribution: Acme Development LLC (T)"
        ),
        IdentityChannel::Distribution
    );
}

#[test]
fn profile_uuid_filename_validation_rejects_path_traversal_and_malformed_values() {
    assert_eq!(
        validated_profile_dest_filename("11111111-2222-3333-4444-555555555555", "mobileprovision")
            .unwrap(),
        "11111111-2222-3333-4444-555555555555.mobileprovision"
    );
    assert_eq!(
        validated_profile_dest_filename("ABCDEF01-2345-6789-abcd-ef0123456789", "provisionprofile")
            .unwrap(),
        "ABCDEF01-2345-6789-abcd-ef0123456789.provisionprofile"
    );
    for bad_uuid in [
        "../../../x",
        "../outside",
        "11111111-2222-3333-4444-55555555555/",
        "11111111-2222-3333-4444-55555555555",   // 35 chars
        "11111111-2222-3333-4444-5555555555555", // 37 chars
        "-1111111-2222-3333-4444-555555555555",
        "",
        "not-a-valid-uuid-at-all-123456789012",
    ] {
        assert!(
            validated_profile_dest_filename(bad_uuid, "mobileprovision").is_err(),
            "expected invalid UUID rejection for '{bad_uuid}'"
        );
    }
    assert!(validated_profile_dest_filename("11111111-2222-3333-4444-555555555555", "sh").is_err());
}

#[test]
fn distribution_only_guard_runs_after_private_key_filter_and_unimported_hint_is_channel_strict() {
    let make_id =
        |cn: &str, ch: IdentityChannel, has_key: bool, fp: &str| KeychainIdentitySummary {
            team_id: "TEAMGUARD1".into(),
            common_name: cn.into(),
            sha1_fingerprint: format!("{fp:0<40}"),
            sha256_fingerprint: format!("{fp:0<64}"),
            serial_hex: "01".into(),
            not_after_unix: 2_000_000_000,
            expired: false,
            channel: ch,
            has_private_key: has_key,
            trusted_by_macos: true,
            matching_local_profile_count: 0,
            imported_in_xcloom: false,
        };

    // Team has a Distribution identity WITH private key and a Development cert WITHOUT private key:
    // must tell the user `--include-distribution`, not "no paired private key"!
    let mut rep = KeychainDiscoveryReport::default();
    rep.identities_by_team.insert(
        "TEAMGUARD1".into(),
        vec![
            make_id(
                "Apple Development: Keyless (TEAMGUARD1)",
                IdentityChannel::Development,
                false,
                "aa",
            ),
            make_id(
                "Apple Distribution: Acme Development LLC (TEAMGUARD1)",
                IdentityChannel::Distribution,
                true,
                "bb",
            ),
            make_id(
                "Unknown Corporate Cert (TEAMGUARD1)",
                IdentityChannel::Unknown,
                true,
                "cc",
            ),
        ],
    );

    // Without Unknown cert, keyless Dev + keyed Dist -> ERR_CODE_DISTRIBUTION_OPT_IN.
    let mut rep_dist_only = KeychainDiscoveryReport::default();
    rep_dist_only.identities_by_team.insert(
        "TEAMGUARD1".into(),
        vec![
            make_id(
                "Apple Development: Keyless (TEAMGUARD1)",
                IdentityChannel::Development,
                false,
                "aa",
            ),
            make_id(
                "Apple Distribution: Acme Development LLC (TEAMGUARD1)",
                IdentityChannel::Distribution,
                true,
                "bb",
            ),
        ],
    );
    let err = select_importable_identity(&rep_dist_only, Some("TEAMGUARD1"), None, None, false)
        .expect_err("must require --include-distribution when only keyed identity is Distribution");
    let kerr = KeychainExportError::find(&err).expect("KeychainExportError");
    assert_eq!(kerr.code, ERR_CODE_DISTRIBUTION_OPT_IN);
    assert!(
        kerr.suggested_command
            .as_deref()
            .is_some_and(|c| c.contains("--include-distribution")),
        "got: {kerr:?}"
    );

    // Requesting an unimported Development identity hint must ignore BOTH Distribution AND Unknown!
    assert!(
        select_unimported_keychain_identity_error(
            &rep,
            Some("TEAMGUARD1"),
            Some(IdentityChannel::Development),
        )
        .is_none(),
        "Distribution and Unknown identities must never trigger a Development import-keychain hint"
    );
}

#[test]
fn ncr005_test_guard_refuses_default_user_and_system_keychains() {
    let err_default = list_keychain_signing_identities(&KeychainDiscoveryOptions::default())
        .expect_err("default keychain must be refused in tests");
    assert!(
        format!("{err_default:#}").contains("NCR005"),
        "got: {err_default:#}"
    );

    let sys_kc = PathBuf::from("/Library")
        .join("Keychains")
        .join("System.keychain");
    let err_sys = import_keychain_identity(&KeychainImportOptions {
        custom_keychain_path: Some(sys_kc),
        is_interactive_tty: true,
        ..Default::default()
    })
    .expect_err("system keychain must be refused in tests");
    assert!(
        format!("{err_sys:#}").contains("NCR005"),
        "got: {err_sys:#}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn hard_tty_guard_returns_structured_code_and_exact_cli_command() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_kc = tmp.path().join("isolated.keychain-db");
    let err = import_keychain_identity(&KeychainImportOptions {
        team_id: Some("TEAMTTY001".to_string()),
        cache_root: Some(tmp.path().join("cache")),
        is_interactive_tty: false,
        custom_keychain_path: Some(fake_kc),
        custom_keychain_password: None,
        ..Default::default()
    })
    .expect_err("non-TTY import without isolated password must fail with XCLOOM-SIGN-TTY-REQUIRED");

    let kerr = KeychainExportError::find(&err).expect("structured KeychainExportError");
    assert_eq!(kerr.code, ERR_CODE_TTY_REQUIRED);
    assert_eq!(
        kerr.suggested_command.as_deref(),
        Some("xcloom sign import-keychain --team-id TEAMTTY001")
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod isolated_keychain_oracle {
    use super::*;
    use crate::provision::{resolve_local_signing_bundle, LocalSigningResolveRequest};
    use plist::{Dictionary, Value};
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::time::Duration;
    use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle_legacy_compatible,
        CodeSignPrivateKey,
    };
    use xcloom_sign::profile::{ProfileChannel, ProvisioningProfileMeta};
    use xcloom_sign::{sign_app_tree_pure, verify_signature_pure};

    struct IsolatedTempKeychain {
        path: PathBuf,
        password: String,
    }

    impl IsolatedTempKeychain {
        fn create(dir: &Path, name: &str, password: &str) -> Self {
            let path = dir.join(name);
            let st = Command::new("/usr/bin/security")
                .args(["create-keychain", "-p", password])
                .arg(&path)
                .output()
                .expect("security create-keychain");
            assert!(
                st.status.success(),
                "create-keychain failed: {}",
                String::from_utf8_lossy(&st.stderr)
            );
            let st2 = Command::new("/usr/bin/security")
                .args(["set-keychain-settings", "-t", "3600"])
                .arg(&path)
                .output()
                .expect("security set-keychain-settings");
            assert!(
                st2.status.success(),
                "set-keychain-settings failed: {}",
                String::from_utf8_lossy(&st2.stderr)
            );
            let st3 = Command::new("/usr/bin/security")
                .args(["unlock-keychain", "-p", password])
                .arg(&path)
                .output()
                .expect("security unlock-keychain");
            assert!(
                st3.status.success(),
                "unlock-keychain failed: {}",
                String::from_utf8_lossy(&st3.stderr)
            );
            Self {
                path,
                password: password.to_string(),
            }
        }

        fn import_p12(&self, p12_path: &Path, p12_pw: &str, non_extractable: bool) {
            let mut cmd = Command::new("/usr/bin/security");
            cmd.arg("import")
                .arg(p12_path)
                .arg("-k")
                .arg(&self.path)
                .args(["-P", p12_pw, "-A"]);
            if non_extractable {
                cmd.arg("-x");
            }
            let out = cmd.output().expect("security import");
            assert!(
                out.status.success(),
                "security import {} failed: {}",
                p12_path.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    impl Drop for IsolatedTempKeychain {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/security")
                .arg("delete-keychain")
                .arg(&self.path)
                .output();
        }
    }

    fn has_backup_exclude_xattr(path: &Path) -> bool {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let c_name = CString::new("com.apple.metadata:com_apple_backup_excludeItem").unwrap();
        let sz = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        sz > 0
    }

    fn synth_dev_profile_cms(
        uuid: &str,
        team_id: &str,
        bundle_id: &str,
        cert_der: &[u8],
        udid: &str,
    ) -> Vec<u8> {
        let now = SystemTime::now();
        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            Value::String(format!("{team_id}.{bundle_id}")),
        );
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(team_id.to_string()),
        );
        ent.insert("get-task-allow".into(), Value::Boolean(true));
        let mut pl = Dictionary::new();
        pl.insert("UUID".into(), Value::String(uuid.to_string()));
        pl.insert("Name".into(), Value::String(format!("Dev {bundle_id}")));
        pl.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String(team_id.to_string())]),
        );
        pl.insert(
            "ApplicationIdentifierPrefix".into(),
            Value::Array(vec![Value::String(team_id.to_string())]),
        );
        pl.insert("Entitlements".into(), Value::Dictionary(ent));
        pl.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(cert_der.to_vec())]),
        );
        pl.insert(
            "ProvisionedDevices".into(),
            Value::Array(vec![Value::String(udid.to_string())]),
        );
        pl.insert(
            "CreationDate".into(),
            Value::Date(plist::Date::from(now - Duration::from_secs(60))),
        );
        pl.insert(
            "ExpirationDate".into(),
            Value::Date(plist::Date::from(now + Duration::from_secs(86_400 * 180))),
        );
        let mut xml = Vec::new();
        Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();

        xcloom_test_support::cms_signed_data(&xml)
    }

    fn synth_minimal_arm64_ios_macho() -> Vec<u8> {
        const LC_SEGMENT_64: u32 = 0x19;
        const LC_BUILD_VERSION: u32 = 0x32;
        const MH_EXECUTE: u32 = 0x2;
        const CPU_TYPE_ARM64: u32 = 0x0100_000c;
        const PLATFORM_IOS: u32 = 2;

        let mut bin = vec![0u8; 0x8000];
        let ncmds: u32 = 3;
        let sizeofcmds: u32 = 152 + 72 + 24;
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        bin[8..12].copy_from_slice(&0u32.to_le_bytes());
        bin[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
        bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 40..c0 + 48].copy_from_slice(&0u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
        bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let c1 = 184usize;
        bin[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        let c2 = 256usize;
        bin[c2..c2 + 4].copy_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
        bin[c2 + 8..c2 + 12].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
        bin[c2 + 12..c2 + 16].copy_from_slice(&0x0011_0000u32.to_le_bytes());
        bin[c2 + 16..c2 + 20].copy_from_slice(&0x0012_0000u32.to_le_bytes());
        bin[c2 + 20..c2 + 24].copy_from_slice(&0u32.to_le_bytes());
        bin
    }

    #[test]
    fn isolated_keychain_discovery_single_id_export_guards_and_codesign_verify_oracle() {
        let tmp = tempfile::tempdir().unwrap();
        let kc_pw = "isolated-test-kc-pw-01";
        let kc = IsolatedTempKeychain::create(tmp.path(), "isolated.keychain-db", kc_pw);

        // 1. Mint ECDSA P-256 Apple-OU-shaped Dev, Dist, Expired, and Non-Extractable certs.
        let dev_key = CodeSignPrivateKey::generate_p256();
        let dev_cert = build_self_signed_x509_cert_with_ou_der(
            &dev_key,
            1001,
            "Apple Development: Isolated QA (TEAMALPH01)",
            "TEAMALPH01",
            "US",
            -3600,
            86_400 * 300,
        )
        .unwrap();

        let dist_key = CodeSignPrivateKey::generate_p256();
        let dist_cert = build_self_signed_x509_cert_with_ou_der(
            &dist_key,
            1002,
            "Apple Distribution: Isolated QA (TEAMALPH01)",
            "TEAMALPH01",
            "US",
            -3600,
            86_400 * 300,
        )
        .unwrap();

        let exp_key = CodeSignPrivateKey::generate_p256();
        let exp_cert = build_self_signed_x509_cert_with_ou_der(
            &exp_key,
            1003,
            "Apple Development: Expired QA (TEAMALPH01)",
            "TEAMALPH01",
            "US",
            -86_400 * 400,
            -86_400 * 10,
        )
        .unwrap();

        let nonext_key = CodeSignPrivateKey::generate_p256();
        let nonext_cert = build_self_signed_x509_cert_with_ou_der(
            &nonext_key,
            1004,
            "Apple Development: NonExtractable QA (TEAMNONX02)",
            "TEAMNONX02",
            "US",
            -3600,
            86_400 * 300,
        )
        .unwrap();

        let p12_pw = "import-p12-pw";
        for (fname, key, cert, non_ext) in [
            ("dev.p12", &dev_key, &dev_cert, false),
            ("dist.p12", &dist_key, &dist_cert, false),
            ("exp.p12", &exp_key, &exp_cert, false),
            ("nonext.p12", &nonext_key, &nonext_cert, true),
        ] {
            let p12_bytes = export_pkcs12_bundle_legacy_compatible(
                key,
                std::slice::from_ref(cert),
                p12_pw,
                fname,
            )
            .unwrap();
            let p = tmp.path().join(fname);
            fs::write(&p, &p12_bytes).unwrap();
            kc.import_p12(&p, p12_pw, non_ext);
        }

        let dev_details = extract_x509_cert_details(&dev_cert).unwrap();
        let dist_details = extract_x509_cert_details(&dist_cert).unwrap();
        let nonext_details = extract_x509_cert_details(&nonext_cert).unwrap();

        // Write a matching local provisioning profile for TEAMALPH01 dev cert.
        let prof_dir = tmp.path().join("profiles");
        fs::create_dir_all(&prof_dir).unwrap();
        let udid = "00008130-ISOLATED0001";
        let prof_bytes = synth_dev_profile_cms(
            "11111111-2222-3333-4444-555555555555",
            "TEAMALPH01",
            "com.example.isolated",
            &dev_cert,
            udid,
        );
        fs::write(prof_dir.join("dev.mobileprovision"), &prof_bytes).unwrap();

        let cache_root = tmp.path().join("provisioning-cache");

        // 2. Read-only discovery (0 private key access, 0 popups!).
        let disc = list_keychain_signing_identities(&KeychainDiscoveryOptions {
            custom_keychain_path: Some(kc.path.clone()),
            profile_dirs: Some(vec![prof_dir.clone()]),
            cache_root: Some(cache_root.clone()),
            include_expired: false,
            now_unix: None,
        })
        .unwrap();
        assert_eq!(
            disc.expired_filtered_count, 1,
            "expired cert must be filtered"
        );
        let alpha_ids = disc
            .identities_by_team
            .get("TEAMALPH01")
            .expect("TEAMALPH01 discovered");
        assert_eq!(alpha_ids.len(), 2, "dev + dist discovered: {alpha_ids:?}");
        let dev_id = alpha_ids
            .iter()
            .find(|i| i.sha256_fingerprint == dev_details.sha256_hex)
            .expect("dev cert found");
        assert_eq!(dev_id.channel, IdentityChannel::Development);
        assert!(dev_id.has_private_key);
        assert_eq!(dev_id.matching_local_profile_count, 1);
        assert!(!dev_id.imported_in_xcloom);

        // 2b. Unimported Keychain hint (`XCLOOM-SIGN-KEYCHAIN-UNIMPORTED`): before importing into
        //     XCLoom store, read-only hint check emits exact `xcloom sign import-keychain --team-id TEAMALPH01`.
        let unimp = check_unimported_keychain_identity_error(
            Some("TEAMALPH01"),
            Some(IdentityChannel::Development),
            Some(&cache_root),
            Some(&kc.path),
        )
        .expect("expected XCLOOM-SIGN-KEYCHAIN-UNIMPORTED before import");
        assert_eq!(unimp.code, ERR_CODE_KEYCHAIN_UNIMPORTED);
        assert_eq!(
            unimp.suggested_command.as_deref(),
            Some("xcloom sign import-keychain --team-id TEAMALPH01")
        );
        assert!(unimp
            .to_string()
            .contains("xcloom sign import-keychain --team-id TEAMALPH01"));

        // 3. Distribution guard: targeting Distribution cert without include_distribution=true MUST fail!
        let dist_err = import_keychain_identity(&KeychainImportOptions {
            team_id: Some("TEAMALPH01".to_string()),
            cert_sha256: Some(dist_details.sha256_hex.clone()),
            cache_root: Some(cache_root.clone()),
            is_interactive_tty: false,
            include_distribution: false,
            custom_keychain_path: Some(kc.path.clone()),
            custom_keychain_password: Some(kc.password.clone()),
            profile_dirs: Some(vec![prof_dir.clone()]),
            ..Default::default()
        })
        .expect_err("distribution export without opt-in must fail");
        assert_eq!(
            KeychainExportError::find(&dist_err).map(|e| e.code.as_str()),
            Some(ERR_CODE_DISTRIBUTION_OPT_IN)
        );

        // 4. Non-extractable key guard (`-x`): MUST fail with XCLOOM-SIGN-KEY-NON-EXTRACTABLE!
        let nonext_err = import_keychain_identity(&KeychainImportOptions {
            team_id: Some("TEAMNONX02".to_string()),
            cert_sha256: Some(nonext_details.sha256_hex.clone()),
            cache_root: Some(cache_root.clone()),
            is_interactive_tty: false,
            include_distribution: false,
            custom_keychain_path: Some(kc.path.clone()),
            custom_keychain_password: Some(kc.password.clone()),
            profile_dirs: Some(vec![prof_dir.clone()]),
            ..Default::default()
        })
        .expect_err("non-extractable key must fail");
        assert_eq!(
            KeychainExportError::find(&nonext_err).map(|e| e.code.as_str()),
            Some(ERR_CODE_KEY_NON_EXTRACTABLE),
            "got: {nonext_err:#}"
        );

        // 5. Default export on TEAMALPH01 selects Development ONLY (skipping Distribution!) with ZERO popups!
        let imported = import_keychain_identity(&KeychainImportOptions {
            team_id: Some("TEAMALPH01".to_string()),
            cache_root: Some(cache_root.clone()),
            is_interactive_tty: false,
            include_distribution: false,
            custom_keychain_path: Some(kc.path.clone()),
            custom_keychain_password: Some(kc.password.clone()),
            profile_dirs: Some(vec![prof_dir.clone()]),
            ..Default::default()
        })
        .expect("single-identity Development export succeeds");

        assert_eq!(imported.team_id, "TEAMALPH01");
        assert_eq!(imported.channel, IdentityChannel::Development);
        assert_eq!(imported.sha256_fingerprint, dev_details.sha256_hex);
        assert_eq!(imported.imported_profiles_count, 1);

        // Verify 0700 dir, 0600 secret files, 64-char hex password, Time Machine exclude xattr,
        // and ZERO plaintext `*.key.pem` files written to disk!
        assert!(
            imported.key_path.is_none(),
            "keychain import must not emit a plaintext .key.pem path"
        );
        let stray_key_pems: Vec<PathBuf> = fs::read_dir(&imported.team_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".key.pem"))
            })
            .collect();
        assert!(
            stray_key_pems.is_empty(),
            "keychain import must write ZERO plaintext .key.pem files, found: {stray_key_pems:?}"
        );
        assert_eq!(
            fs::metadata(&imported.team_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for secret in [
            &imported.cert_path,
            &imported.p12_path,
            &imported.p12_password_path,
            &imported.manifest_path,
        ] {
            assert_eq!(
                fs::metadata(secret).unwrap().permissions().mode() & 0o777,
                0o600,
                "secret file {} must be 0600",
                secret.display()
            );
            assert!(
                has_backup_exclude_xattr(secret),
                "Time Machine exclude xattr missing on {}",
                secret.display()
            );
        }
        assert!(has_backup_exclude_xattr(&imported.team_dir));
        let pw_txt = fs::read_to_string(&imported.p12_password_path).unwrap();
        assert_eq!(
            pw_txt.len(),
            64,
            "32-byte CSPRNG hex password must be 64 chars"
        );
        assert!(pw_txt.chars().all(|c| c.is_ascii_hexdigit()));

        // Re-running discovery now marks Dev cert as `imported_in_xcloom == true` and Dist as `false`!
        let disc_after = list_keychain_signing_identities(&KeychainDiscoveryOptions {
            custom_keychain_path: Some(kc.path.clone()),
            profile_dirs: Some(vec![prof_dir.clone()]),
            cache_root: Some(cache_root.clone()),
            include_expired: false,
            now_unix: None,
        })
        .unwrap();
        let alpha_after = &disc_after.identities_by_team["TEAMALPH01"];
        assert!(
            alpha_after
                .iter()
                .find(|i| i.sha256_fingerprint == dev_details.sha256_hex)
                .unwrap()
                .imported_in_xcloom
        );
        assert!(
            !alpha_after
                .iter()
                .find(|i| i.sha256_fingerprint == dist_details.sha256_hex)
                .unwrap()
                .imported_in_xcloom
        );

        // 6. Explicitly opting into Distribution succeeds too!
        let dist_imported = import_keychain_identity(&KeychainImportOptions {
            team_id: Some("TEAMALPH01".to_string()),
            cert_sha256: Some(dist_details.sha256_hex.clone()),
            cache_root: Some(cache_root.clone()),
            is_interactive_tty: false,
            include_distribution: true,
            custom_keychain_path: Some(kc.path.clone()),
            custom_keychain_password: Some(kc.password.clone()),
            profile_dirs: Some(vec![prof_dir.clone()]),
            ..Default::default()
        })
        .expect("Distribution export succeeds with include_distribution=true");
        assert_eq!(dist_imported.channel, IdentityChannel::Distribution);
        assert_eq!(dist_imported.sha256_fingerprint, dist_details.sha256_hex);

        // 7. End-to-end pure-memory signing from the exported store (.p12 + .p12.password, ZERO
        //    `.key.pem` on disk) + `codesign --verify --deep --strict`!
        let resolved = resolve_local_signing_bundle(&LocalSigningResolveRequest {
            cache_root: cache_root.clone(),
            team_id: Some("TEAMALPH01".to_string()),
            channel: ProfileChannel::Development,
            bundle_ids: vec!["com.example.isolated".to_string()],
            required_device_udid: Some(udid.to_string()),
            ..Default::default()
        })
        .expect("resolve exported bundle from multi-team store");
        assert!(
            resolved.key_path.as_os_str().is_empty(),
            "keychain-imported resolved bundle must not point at a plaintext .key.pem path"
        );
        let material = resolved
            .load_signing_material(None)
            .expect("load signing material directly from .p12 + .p12.password with zero .key.pem");
        assert_eq!(
            material.certificate_team_id().as_deref(),
            Some("TEAMALPH01")
        );

        let app_dir = tmp.path().join("IsolatedSign.app");
        fs::create_dir_all(&app_dir).unwrap();
        let bin_path = app_dir.join("IsolatedSign");
        fs::write(&bin_path, synth_minimal_arm64_ios_macho()).unwrap();
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.example.isolated".into()),
        );
        info.insert(
            "CFBundleExecutable".into(),
            Value::String("IsolatedSign".into()),
        );
        info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
        info.insert(
            "CFBundleShortVersionString".into(),
            Value::String("1.0".into()),
        );
        info.insert("CFBundleVersion".into(), Value::String("1".into()));
        write_plist_with_format(&app_dir.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

        let prof_meta = ProvisioningProfileMeta::from_file(&resolved.primary_profile_path).unwrap();
        fs::write(
            app_dir.join("embedded.mobileprovision"),
            &prof_meta.raw_bytes,
        )
        .unwrap();

        let synth_ent = prof_meta.synthesized_entitlements("TEAMALPH01", "com.example.isolated");
        let mut ent_by_path = BTreeMap::new();
        ent_by_path.insert(app_dir.clone(), synth_ent);

        sign_app_tree_pure(&app_dir, "TEAMALPH01", &ent_by_path, &material)
            .expect("pure-Rust signing from exported keychain store");

        let pure_rep = verify_signature_pure(&app_dir).expect("pure-Rust signature verify");
        assert!(pure_rep.valid);
        assert_eq!(pure_rep.team_id, "TEAMALPH01");
        assert_eq!(pure_rep.identifier, "com.example.isolated");
        assert!(pure_rep.has_cms);

        let cs = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "--verbose=2"])
            .arg(&app_dir)
            .output()
            .expect("invoke /usr/bin/codesign");
        assert!(
            cs.status.success(),
            "Apple codesign --verify --deep --strict failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&cs.stdout),
            String::from_utf8_lossy(&cs.stderr),
        );
    }
}

fn hint_identity(cn: &str, ch: IdentityChannel, fp: &str) -> KeychainIdentitySummary {
    KeychainIdentitySummary {
        team_id: "TEAMHINT01".into(),
        common_name: cn.into(),
        sha1_fingerprint: format!("{fp:0<40}"),
        sha256_fingerprint: format!("{fp:0<64}"),
        serial_hex: "01".into(),
        not_after_unix: 2_000_000_000,
        expired: false,
        channel: ch,
        has_private_key: true,
        trusted_by_macos: true,
        matching_local_profile_count: 0,
        imported_in_xcloom: false,
    }
}

fn hint_report(ids: Vec<KeychainIdentitySummary>) -> KeychainDiscoveryReport {
    let mut rep = KeychainDiscoveryReport::default();
    rep.identities_by_team.insert("TEAMHINT01".into(), ids);
    rep
}

#[test]
fn unimported_hint_fits_the_platform_and_never_offers_a_simulator_to_archive() {
    let dev_id = || {
        hint_identity(
            "Developer ID Application: Example Corp (TEAMHINT01)",
            IdentityChannel::Distribution,
            "d1",
        )
    };
    let apple_dev = || {
        hint_identity(
            "Apple Development: Example Corp (TEAMHINT01)",
            IdentityChannel::Development,
            "a1",
        )
    };
    let ios_archive = KeychainHintTarget {
        platform: Some(ApplePlatform::Ios),
        simulator_alternative: false,
    };

    // iOS archive, Keychain holds Developer ID + Apple Development: Developer ID cannot sign
    // iOS, so the hint names the missing Apple Distribution identity.
    let rep = hint_report(vec![dev_id(), apple_dev()]);
    let err = select_unimported_keychain_identity_error_for(
        &rep,
        Some("TEAMHINT01"),
        Some(IdentityChannel::Distribution),
        &ios_archive,
    )
    .expect("hint");
    assert_eq!(err.code, ERR_CODE_KEYCHAIN_UNIMPORTED);
    assert!(
        err.message.contains("no Apple Distribution identity"),
        "{}",
        err.message
    );
    assert!(!err.message.contains("'Developer ID"), "{}", err.message);
    assert!(!err.message.contains("ios-simulator"), "{}", err.message);
    assert!(
        !err.message.to_ascii_lowercase().contains("locked"),
        "{}",
        err.message
    );
    assert_eq!(
        err.suggested_command.as_deref(),
        Some("xcloom sign import-keychain --team-id TEAMHINT01 --include-distribution")
    );

    // Only Developer ID for an iOS archive: nothing in the Keychain can help, no hint.
    let rep = hint_report(vec![dev_id()]);
    assert!(select_unimported_keychain_identity_error_for(
        &rep,
        Some("TEAMHINT01"),
        Some(IdentityChannel::Distribution),
        &ios_archive,
    )
    .is_none());

    // A macOS archive can use Developer ID.
    let mac_archive = KeychainHintTarget {
        platform: Some(ApplePlatform::MacOs),
        simulator_alternative: false,
    };
    let err = select_unimported_keychain_identity_error_for(
        &rep,
        Some("TEAMHINT01"),
        Some(IdentityChannel::Distribution),
        &mac_archive,
    )
    .expect("hint");
    assert!(
        err.message.contains("'Developer ID Application"),
        "{}",
        err.message
    );

    // An iOS device build may offer the simulator, because `build` accepts it.
    let rep = hint_report(vec![apple_dev()]);
    let err = select_unimported_keychain_identity_error_for(
        &rep,
        Some("TEAMHINT01"),
        Some(IdentityChannel::Development),
        &KeychainHintTarget {
            platform: Some(ApplePlatform::Ios),
            simulator_alternative: true,
        },
    )
    .expect("hint");
    assert!(
        err.message.contains("`--platform ios-simulator`"),
        "{}",
        err.message
    );
    assert_eq!(
        err.suggested_command.as_deref(),
        Some("xcloom sign import-keychain --team-id TEAMHINT01")
    );
}

#[test]
fn identity_scope_reads_the_certificate_role() {
    use IdentityScope::*;
    for (cn, scope) in [
        ("Apple Distribution: A (T)", AnyPlatform),
        ("iPhone Distribution: A (T)", AnyPlatform),
        ("Apple Development: a@b (T)", AnyPlatform),
        ("Developer ID Application: A (T)", MacOsDeveloperId),
        ("Developer ID Installer: A (T)", MacOsDeveloperId),
        ("3rd Party Mac Developer Application: A (T)", MacOs),
        ("Mac Developer: A (T)", MacOs),
        ("Acme Development LLC", Unknown),
    ] {
        assert_eq!(IdentityScope::of_common_name(cn), scope, "{cn}");
    }
    assert!(!MacOsDeveloperId.fits(Some(ApplePlatform::Ios)));
    assert!(!MacOs.fits(Some(ApplePlatform::VisionOs)));
    assert!(MacOsDeveloperId.fits(Some(ApplePlatform::MacOs)));
    assert!(MacOsDeveloperId.fits(None));
    assert!(AnyPlatform.fits(Some(ApplePlatform::WatchOs)));
}
