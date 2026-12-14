use super::*;
use crate::apple_ca::EMBEDDED_APPLE_CA_DERS;
use crate::blob::{
    align_up, align_up_u64, build_code_directory, build_generic_blob, build_requirements_blob,
};
use crate::bundle::build_bundle_code_resources_xml;
use crate::der_cms::{
    build_pkcs10_csr_der, build_self_signed_x509_cert_der, build_x500_name_cn,
    build_x509_certificate_der, encode_entitlements_der, export_pkcs12_bundle, extract_x509_meta,
    verify_pkcs10_csr_der, CodeDirectoryHashType, CodeSignPrivateKey,
};
use crate::hash::{fast_sha1, fast_sha256};
use crate::material::{
    CSMAGIC_BLOBWRAPPER, CSMAGIC_REQUIREMENTS, CSSLOT_ALTERNATE_CODEDIRECTORIES,
    CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURESLOT, CS_ADHOC, CS_EXECSEG_ALLOW_UNSIGNED,
    CS_EXECSEG_MAIN_BINARY, CS_RESTRICT,
};
use crate::seal::{cdhash_only_requirement, check_nested_code_seal};
use crate::slices::CPU_TYPE_ARM64;
use crate::verify::verify_sealed_resources;
use anyhow::Result;
use plist::{Dictionary, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use xcloom_core::macho::{
    parse_macho_build_versions, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_CODEDIRECTORY,
    CSSLOT_ENTITLEMENTS, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE, LC_SEGMENT_64, MH_EXECUTE,
    PLATFORM_MACOS,
};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};

fn sign_fuzz_input(data: &[u8]) -> Result<Vec<u8>> {
    let mut ents = plist::Dictionary::new();
    ents.insert("get-task-allow".into(), plist::Value::Boolean(true));
    let opts = PureSignOptions {
        identifier: "io.xcloom.fuzz".into(),
        team_id: String::new(),
        entitlements: Some(ents),
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: SigningMaterial::AdHoc,
    };
    let settings = SignSettings {
        hardened_runtime: true,
        runtime_version_packed: None,
    };
    sign_macho_bytes_with_settings(data, &opts, &settings)
}

/// `fuzz/regressions/sign_macho/*`: each input must give a clean error (no panic, no
/// unbounded loop over an untrusted count).
#[test]
fn fuzz_regressions_sign_macho_fail_cleanly() {
    let oob_linkedit = include_bytes!(
        "../../../fuzz/regressions/sign_macho/oob-linkedit-after-truncated-codesig-dataoff"
    );
    let err = format!("{:#}", sign_fuzz_input(oob_linkedit).unwrap_err());
    assert!(
        err.contains("LC_CODE_SIGNATURE") || err.contains("load command"),
        "{err}"
    );

    let oob_insert =
        include_bytes!("../../../fuzz/regressions/sign_macho/oob-codesig-insert-past-sizeofcmds");
    assert!(sign_fuzz_input(oob_insert).is_err());

    let nsects = include_bytes!("../../../fuzz/regressions/sign_macho/timeout-segment-nsects-huge");
    // This input also declares a `sizeofcmds` larger than the file, which is rejected before
    // any section is visited; `segment_nsects_beyond_cmdsize_is_rejected_not_clamped` covers
    // the `nsects` bound on its own.
    let err = format!("{:#}", sign_fuzz_input(nsects).unwrap_err());
    assert!(
        err.contains("sizeofcmds") || err.contains("nsects"),
        "{err}"
    );
}

#[test]
fn segment_nsects_beyond_cmdsize_is_rejected_not_clamped() {
    let mut bin = synth_macho_64(0x0100_000c, 2);
    // First load command is `__TEXT` with one section (cmdsize 152): claim 2^31 sections.
    let c0 = 32usize;
    assert_eq!(
        u32::from_le_bytes(bin[c0..c0 + 4].try_into().unwrap()),
        LC_SEGMENT_64
    );
    bin[c0 + 64..c0 + 68].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    let err = format!("{:#}", sign_fuzz_input(&bin).unwrap_err());
    assert!(err.contains("nsects 2147483648"), "{err}");
}

/// Synthesize a valid 64-bit little-endian Mach-O (`arm64` or `x86_64`) binary in pure Rust
/// with 16 KiB-aligned `__TEXT` (`__text` section with `ret`) and `__LINKEDIT` segments,
/// so every signing & tamper-detection test runs identically on Linux and macOS!
pub(crate) fn synth_macho_64(cputype: u32, filetype: u32) -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000]; // 32 KiB (two 16 KiB pages)
                                     // mach_header_64 (32 bytes)
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64 LE -> 0xcffaedfe BE
    bin[4..8].copy_from_slice(&cputype.to_le_bytes());
    bin[8..12].copy_from_slice(&0u32.to_le_bytes()); // cpusubtype
    bin[12..16].copy_from_slice(&filetype.to_le_bytes());
    let ncmds: u32 = 2; // __TEXT + __LINKEDIT
    let sizeofcmds: u32 = 152 + 72; // LC_SEGMENT_64(1 sect = 152) + LC_SEGMENT_64(0 sect = 72)
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes()); // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE

    // Command 0: LC_SEGMENT_64 "__TEXT" at offset 32 (size 152)
    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes()); // vmsize = 16 KiB
    bin[c0 + 40..c0 + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff = 0
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes()); // filesize = 16 KiB
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes()); // maxprot = R|X
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes()); // initprot = R|X
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1

    // Section 0: "__text" in "__TEXT" at c0 + 72 (size 80), file offset 0x1000
    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes()); // addr
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes()); // size = 4 bytes
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes()); // offset = 0x1000 (plenty of headerpad!)
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes()); // align = 2^2
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes()); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // arm64 `ret`

    // Command 1: LC_SEGMENT_64 "__LINKEDIT" at c0 + 152 = 184 (size 72)
    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes()); // vmaddr
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes()); // vmsize
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes()); // fileoff = 16 KiB
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes()); // filesize = 16 KiB
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes()); // maxprot = R
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes()); // initprot = R
    bin
}

/// Flip 1 bit inside the cryptographic signature OCTET STRING at the tail of the embedded CMS blob.
fn flip_one_bit_in_embedded_cms_sig(signed_macho: &mut [u8]) {
    // Locate `CSMAGIC_BLOBWRAPPER` (`0xfade0b01`) inside the Mach-O tail and flip the very last
    // non-padding byte inside its DER `SignerInfo.signature` OCTET STRING!
    let pos = signed_macho
        .windows(4)
        .rposition(|w| w == CSMAGIC_BLOBWRAPPER.to_be_bytes())
        .expect("CSMAGIC_BLOBWRAPPER must exist in CMS-signed Mach-O");
    let wrap_len = u32::from_be_bytes(signed_macho[pos + 4..pos + 8].try_into().unwrap()) as usize;
    // The last field in our CMS `SignedData -> SignerInfo` DER is `der_octet(&raw_sig)`, so the final byte
    // of the wrapper (`pos + wrap_len - 1`) is inside the raw RSA/ECDSA signature bytes!
    signed_macho[pos + wrap_len - 1] ^= 0x01;
}

#[test]
fn rsa2048_and_p256_cms_sign_verify_and_tamper_rejection() {
    let tmp = tempfile::tempdir().unwrap();

    let rsa_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let rsa_cert =
        build_self_signed_x509_cert_der(&rsa_key, "Apple Distribution: Example Corp", "US")
            .unwrap();
    let rsa_mat = SigningMaterial::from_der_and_key(vec![rsa_cert], rsa_key.clone()).unwrap();

    let ec_key = CodeSignPrivateKey::generate_p256();
    let ec_cert =
        build_self_signed_x509_cert_der(&ec_key, "Apple Development: Example Dev", "US").unwrap();
    let ec_mat = SigningMaterial::from_der_and_key(vec![ec_cert], ec_key.clone()).unwrap();

    // Also verify PKCS#10 CSR roundtrip for both RSA-2048 and ECDSA P-256!
    let rsa_csr = build_pkcs10_csr_der(&rsa_key, "XCLoom Provision", "US").unwrap();
    assert_eq!(
        verify_pkcs10_csr_der(&rsa_csr).unwrap(),
        rsa_key.public_key_spki_der().unwrap()
    );
    let ec_csr = build_pkcs10_csr_der(&ec_key, "XCLoom Provision EC", "US").unwrap();
    assert_eq!(
        verify_pkcs10_csr_der(&ec_csr).unwrap(),
        ec_key.public_key_spki_der().unwrap()
    );

    for (label, mat) in [("RSA-2048", rsa_mat), ("ECDSA-P256", ec_mat)] {
        let app_dir = tmp.path().join(format!("Demo_{label}.app"));
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            app_dir.join("Demo"),
            synth_macho_64(0x0100_000c, MH_EXECUTE),
        )
        .unwrap();
        fs::write(app_dir.join("PkgInfo"), b"APPL????").unwrap();
        fs::write(app_dir.join("asset.json"), br#"{"hello":"world"}"#).unwrap();

        let mut info = Dictionary::new();
        info.insert("CFBundleExecutable".into(), Value::String("Demo".into()));
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.example.demo".into()),
        );
        info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
        info.insert("CFBundleVersion".into(), Value::String("42".into()));
        write_entitlements_plist_file(&app_dir.join("Info.plist"), &info).unwrap();

        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            Value::String("TEAM999999.com.example.demo".into()),
        );
        ent.insert("get-task-allow".into(), Value::Boolean(false));
        let mut ent_map = BTreeMap::new();
        ent_map.insert(app_dir.clone(), ent);

        sign_app_tree_pure(&app_dir, "TEAM999999", &ent_map, &mat).unwrap();
        let rep = verify_signature_pure(&app_dir).unwrap();
        assert!(rep.valid, "{label} verify must succeed");
        assert!(!rep.adhoc);
        assert!(rep.has_cms);
        assert_eq!(rep.cms_certs_verified, 1);
        assert!(rep.has_entitlements);
        assert!(rep.has_der_entitlements);
        assert_eq!(rep.team_id, "TEAM999999");
        assert_eq!(rep.identifier, "com.example.demo");

        // 1) Modifying 1 byte in a sealed resource file MUST fail `verify_signature_pure`!
        let orig_asset = fs::read(app_dir.join("asset.json")).unwrap();
        let mut bad_asset = orig_asset.clone();
        bad_asset[2] ^= 0x01;
        fs::write(app_dir.join("asset.json"), &bad_asset).unwrap();
        let err_res = verify_signature_pure(&app_dir)
            .expect_err("1-byte resource tamper must fail verify_signature_pure");
        assert!(
            err_res.to_string().contains("modified after signing"),
            "unexpected error: {err_res}"
        );
        fs::write(app_dir.join("asset.json"), &orig_asset).unwrap();
        assert!(verify_signature_pure(&app_dir).is_ok());

        // 2) Flipping 1 bit in the CMS cryptographic signature MUST fail `verify_signature_pure`!
        let exec_path = app_dir.join("Demo");
        let orig_exec = fs::read(&exec_path).unwrap();
        let mut bad_exec = orig_exec.clone();
        flip_one_bit_in_embedded_cms_sig(&mut bad_exec);
        fs::write(&exec_path, &bad_exec).unwrap();
        let err_cms = verify_signature_pure(&app_dir)
            .expect_err("1-bit CMS signature tamper must fail verify_signature_pure");
        let msg = format!("{err_cms:#}");
        assert!(
            msg.contains("signature") || msg.contains("CMS"),
            "unexpected CMS tamper error: {msg}"
        );
        fs::write(&exec_path, &orig_exec).unwrap();

        // 3) Flipping 1 bit in Mach-O `__TEXT` code page MUST fail `verify_signature_pure`!
        let mut bad_code = orig_exec.clone();
        bad_code[0x1000] ^= 0x80;
        fs::write(&exec_path, &bad_code).unwrap();
        assert!(verify_signature_pure(&app_dir).is_err());
        fs::write(&exec_path, &orig_exec).unwrap();
    }
}

#[test]
fn p12_keystore_import_and_apple_wwdr_chain_autocompletion() {
    let tmp = tempfile::tempdir().unwrap();

    // Issue a leaf RSA-2048 certificate whose X.509 `issuer` matches embedded Apple WWDR G3 (`EMBEDDED_APPLE_CA_DERS[4]`),
    // then export ONLY the leaf certificate + private key into a `.p12` file!
    // `SigningMaterial::from_p12_file` MUST unlock the `.p12`, detect WWDR G3 as issuer, and auto-append
    // both WWDR G3 AND Apple Root CA (`cms_certs_verified == 3`, `is_apple_issued() == true`)!
    let wwdr_g3_der = EMBEDDED_APPLE_CA_DERS[4];
    let wwdr_meta = extract_x509_meta(wwdr_g3_der).unwrap();

    let mock_ca_key = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let leaf_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let leaf_subj = build_x500_name_cn("Apple Distribution: Example Team (TEAM123456)", "US");
    let leaf_spki = leaf_key.public_key_spki_der().unwrap();
    let leaf_cert_der = build_x509_certificate_der(
        0x778899,
        &wwdr_meta.subject_tlv,
        &leaf_subj,
        &leaf_spki,
        &mock_ca_key,
        false,
    )
    .unwrap();

    let p12_bytes =
        export_pkcs12_bundle(&leaf_key, &[leaf_cert_der], "s3cr3t-pass!", "dist").unwrap();
    let p12_path = tmp.path().join("dist.p12");
    fs::write(&p12_path, &p12_bytes).unwrap();

    // Wrong password must fail cleanly
    assert!(SigningMaterial::from_p12_file(&p12_path, "wrong-pass", None).is_err());

    // Correct password unlocks leaf cert + auto-completes WWDR G3 + Apple Root CA!
    let mat = SigningMaterial::from_p12_file(&p12_path, "s3cr3t-pass!", None).unwrap();
    assert!(
        mat.is_apple_issued(),
        "WWDR G3 leaf cert must be detected as Apple-issued"
    );

    let bin_path = tmp.path().join("StandaloneBin");
    fs::write(&bin_path, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&bin_path, "TEAM123456", None, &mat).unwrap();

    let rep = verify_signature_pure(&bin_path).unwrap();
    assert!(rep.valid);
    assert!(rep.apple_generic_anchor);
    assert_eq!(
        rep.cms_certs_verified, 3,
        "expected [Leaf, WWDR G3, Apple Root CA] = 3 certs in CMS chain"
    );
    // The leaf only *names* WWDR G3 as issuer; it was signed by a mock key, so the
    // cryptographic Apple-chain verdict must be negative.
    assert!(!rep.apple_chain_trusted);
    assert!(rep
        .apple_chain_error
        .as_deref()
        .is_some_and(|e| e.contains("does not verify")));
}

#[test]
fn self_signed_cms_is_structurally_valid_but_not_apple_chain_trusted() {
    let tmp = tempfile::tempdir().unwrap();
    let key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let cert = der_cms::build_self_signed_x509_cert_der(&key, "Self Signed Dev", "US").unwrap();
    let mat = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();
    let bin = tmp.path().join("SelfSigned");
    fs::write(&bin, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&bin, "", None, &mat).unwrap();
    let rep = verify_signature_pure(&bin).unwrap();
    assert!(rep.valid && rep.has_cms, "structurally valid CMS signature");
    assert!(
        !rep.apple_chain_trusted,
        "self-signed certificate must not be Apple-trusted"
    );
    assert!(rep.apple_chain.is_empty());
    assert!(rep
        .apple_chain_error
        .as_deref()
        .is_some_and(|e| e.contains("Apple root")));

    let adhoc = tmp.path().join("AdHoc");
    fs::write(&adhoc, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&adhoc, "", None, &SigningMaterial::AdHoc).unwrap();
    let rep = verify_signature_pure(&adhoc).unwrap();
    assert!(rep.valid && !rep.apple_chain_trusted);
    assert!(rep
        .apple_chain_error
        .as_deref()
        .is_some_and(|e| e.contains("ad-hoc")));
}

#[test]
fn team_id_comes_from_certificate_subject_ou_and_mismatch_is_rejected() {
    let key = CodeSignPrivateKey::generate_p256();
    let rdn = |oid: &[u8], v: &str| {
        der_cms::der_set_sorted(vec![der_cms::der_seq(&[
            der_cms::der_tlv(0x06, oid),
            der_cms::der_utf8(v),
        ])])
    };
    let subject = der_cms::der_seq(&[
        rdn(&[0x55, 0x04, 0x03], "Apple Development: Jane (ABCDE12345)"),
        rdn(&[0x55, 0x04, 0x0b], "TEAMAB1234"),
    ]);
    let cert = der_cms::build_x509_certificate_der(
        9,
        &subject,
        &subject,
        &key.public_key_spki_der().unwrap(),
        &key,
        false,
    )
    .unwrap();
    let mat = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();
    assert_eq!(mat.certificate_team_id().as_deref(), Some("TEAMAB1234"));
    assert_eq!(mat.resolve_team_id("").unwrap(), "TEAMAB1234");
    assert_eq!(mat.resolve_team_id("TEAMAB1234").unwrap(), "TEAMAB1234");
    let err = mat.resolve_team_id("OTHER12345").unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");

    // No Team ID in the certificate / ad-hoc: the requested value is used as given.
    let plain_key = CodeSignPrivateKey::generate_p256();
    let plain = der_cms::build_self_signed_x509_cert_der(&plain_key, "No OU", "US").unwrap();
    let plain_mat = SigningMaterial::from_der_and_key(vec![plain], plain_key).unwrap();
    assert_eq!(plain_mat.certificate_team_id(), None);
    assert_eq!(
        plain_mat.resolve_team_id("TEAMXX0000").unwrap(),
        "TEAMXX0000"
    );
    assert_eq!(SigningMaterial::AdHoc.resolve_team_id("").unwrap(), "");
}

#[cfg(feature = "oracle-tests")]
#[test]
fn macos_versioned_framework_signs_preserves_symlinks_and_passes_codesign_strict() {
    let tmp = tempfile::tempdir().unwrap();
    let fw = tmp.path().join("DemoKit.framework");
    let va = fw.join("Versions").join("A");
    let res = va.join("Resources");
    fs::create_dir_all(&res).unwrap();

    // Build a real Mach-O dylib via clang on macOS (or synthesized Mach-O dylib on Linux)
    let dylib_path = va.join("DemoKit");
    #[cfg(target_os = "macos")]
    {
        let c_src = tmp.path().join("demokit.c");
        fs::write(&c_src, "int demokit_version(void) { return 7; }\n").unwrap();
        let st = std::process::Command::new("/usr/bin/clang")
            .args([
                "-dynamiclib",
                "-install_name",
                "@rpath/DemoKit.framework/Versions/A/DemoKit",
            ])
            .arg(&c_src)
            .arg("-o")
            .arg(&dylib_path)
            .status()
            .unwrap();
        assert!(st.success(), "clang -dynamiclib must succeed on macOS");
    }
    #[cfg(not(target_os = "macos"))]
    {
        fs::write(&dylib_path, synth_macho_64(0x0100_000c, 0x6)).unwrap();
    }

    let mut info = Dictionary::new();
    info.insert("CFBundleExecutable".into(), Value::String("DemoKit".into()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.demokit".into()),
    );
    info.insert(
        "CFBundleInfoDictionaryVersion".into(),
        Value::String("6.0".into()),
    );
    info.insert("CFBundleName".into(), Value::String("DemoKit".into()));
    info.insert("CFBundlePackageType".into(), Value::String("FMWK".into()));
    info.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.2.0".into()),
    );
    info.insert("CFBundleVersion".into(), Value::String("12".into()));
    write_entitlements_plist_file(&res.join("Info.plist"), &info).unwrap();
    fs::write(res.join("shader.metal"), b"kernel void k() {}\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("A", fw.join("Versions").join("Current")).unwrap();
        symlink("Versions/Current/DemoKit", fw.join("DemoKit")).unwrap();
        symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
    }

    sign_single_item_pure(&fw, "", None, &SigningMaterial::AdHoc).unwrap();

    // Top-level symlinks and `Versions/Current` MUST remain symlinks (never clobbered!)
    #[cfg(unix)]
    {
        assert!(fs::symlink_metadata(fw.join("Versions").join("Current"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::symlink_metadata(fw.join("DemoKit"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::symlink_metadata(fw.join("Resources"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    let rep = verify_signature_pure(&fw).unwrap();
    assert!(rep.valid);
    assert_eq!(rep.identifier, "com.example.demokit");

    // On macOS, verify with Apple's own `/usr/bin/codesign --verify --deep --strict`!
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "-vvv"])
            .arg(&fw)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "Apple /usr/bin/codesign --verify --deep --strict failed on pure-Rust signed versioned framework:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Also verify a full macOS `.app` containing that versioned `.framework` inside `Contents/Frameworks/`!
    #[cfg(target_os = "macos")]
    {
        let mac_app = tmp.path().join("HostApp.app");
        let contents = mac_app.join("Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::create_dir_all(contents.join("Resources")).unwrap();
        fs::create_dir_all(contents.join("Frameworks")).unwrap();

        let main_c = tmp.path().join("host_main.c");
        fs::write(&main_c, "int main(void) { return 0; }\n").unwrap();
        let st = std::process::Command::new("/usr/bin/clang")
            .arg(&main_c)
            .arg("-o")
            .arg(contents.join("MacOS").join("HostApp"))
            .status()
            .unwrap();
        assert!(st.success());

        let mut app_info = Dictionary::new();
        app_info.insert("CFBundleExecutable".into(), Value::String("HostApp".into()));
        app_info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.example.hostapp".into()),
        );
        app_info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
        app_info.insert(
            "CFBundleShortVersionString".into(),
            Value::String("1.0".into()),
        );
        app_info.insert("CFBundleVersion".into(), Value::String("1".into()));
        write_entitlements_plist_file(&contents.join("Info.plist"), &app_info).unwrap();
        fs::write(contents.join("Resources").join("readme.txt"), b"hello\n").unwrap();

        xcloom_core::fs_clone::clone_or_copy_entry(
            &fw,
            &contents.join("Frameworks").join("DemoKit.framework"),
        )
        .unwrap();

        sign_app_tree_pure(&mac_app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();
        assert!(verify_signature_pure(&mac_app).unwrap().valid);

        let out = std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "-vvv"])
            .arg(&mac_app)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "Apple /usr/bin/codesign --verify --deep --strict failed on macOS .app with nested versioned .framework:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn verify_signature_pure_rejects_malformed_page_shift_and_oversized_n_code_without_panic() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_path = tmp.path().join("AdversarialBin");
    fs::write(&bin_path, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&bin_path, "TEAM01", None, &SigningMaterial::AdHoc).unwrap();
    let valid_bytes = fs::read(&bin_path).unwrap();
    assert!(verify_signature_pure(&bin_path).is_ok());

    let cd_pos = valid_bytes
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .expect("CodeDirectory must exist");

    // 1) Mutate `page_shift` (`cd[39]`) to `255` -> must return `Err`, never shift-overflow panic!
    let mut bad_shift = valid_bytes.clone();
    bad_shift[cd_pos + 39] = 255;
    fs::write(&bin_path, &bad_shift).unwrap();
    let err = verify_signature_pure(&bin_path).unwrap_err();
    assert!(
        err.to_string().contains("page_shift"),
        "unexpected err: {err}"
    );

    // 2) Mutate `page_shift` to `20` (1 MiB) while `n_code == 2` and `code_limit == 32 KiB` (`start >= code_limit`) -> must return `Err`, never slice-panic!
    let mut bad_range = valid_bytes;
    bad_range[cd_pos + 39] = 20;
    fs::write(&bin_path, &bad_range).unwrap();
    let err2 = verify_signature_pure(&bin_path).unwrap_err();
    assert!(
        err2.to_string().contains("exceeds code_limit")
            || err2.to_string().contains("SHA-256 mismatch"),
        "unexpected err2: {err2}"
    );
}

const TEST_LC_BUILD_VERSION: u32 = 0x32;
const TEST_LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
const TEST_PLATFORM_IOS: u32 = xcloom_core::macho::PLATFORM_IOS;

fn synth_macho_64_with_size_and_build_version(
    cputype: u32,
    filetype: u32,
    total_size: usize,
    build_ver: Option<(u32, u32, u32)>,
    sect_offset: u32,
) -> Vec<u8> {
    let mut bin = vec![0x90u8; total_size.max(0x800)];
    bin[..0x800].fill(0);
    let has_bv = build_ver.is_some();
    let ncmds: u32 = if has_bv { 3 } else { 2 };
    let sizeofcmds: u32 = 152 + 72 + if has_bv { 24 } else { 0 };
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&cputype.to_le_bytes());
    bin[8..12].copy_from_slice(&0u32.to_le_bytes());
    bin[12..16].copy_from_slice(&filetype.to_le_bytes());
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x800u64.to_le_bytes());
    bin[c0 + 40..c0 + 48].copy_from_slice(&0u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x800u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&(0x1_0000_0000u64 + sect_offset as u64).to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&sect_offset.to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    let so = sect_offset as usize;
    if so + 4 <= bin.len() {
        bin[so..so + 4].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    }

    let c1 = 184usize;
    let le_sz = (bin.len() - 0x800) as u64;
    bin[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_0800u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x800u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&le_sz.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    if let Some((platform, minos, sdk)) = build_ver {
        let c2 = 256usize;
        bin[c2..c2 + 4].copy_from_slice(&TEST_LC_BUILD_VERSION.to_le_bytes());
        bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
        bin[c2 + 8..c2 + 12].copy_from_slice(&platform.to_le_bytes());
        bin[c2 + 12..c2 + 16].copy_from_slice(&minos.to_le_bytes());
        bin[c2 + 16..c2 + 20].copy_from_slice(&sdk.to_le_bytes());
        bin[c2 + 20..c2 + 24].copy_from_slice(&0u32.to_le_bytes());
    }
    bin
}

fn cached_rsa_material() -> SigningMaterial {
    static MAT: std::sync::OnceLock<SigningMaterial> = std::sync::OnceLock::new();
    MAT.get_or_init(|| {
        let k = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let cert =
            build_self_signed_x509_cert_der(&k, "Apple Distribution: Cached RSA", "US").unwrap();
        SigningMaterial::from_der_and_key(vec![cert], k).unwrap()
    })
    .clone()
}

fn cached_p256_material() -> SigningMaterial {
    static MAT: std::sync::OnceLock<SigningMaterial> = std::sync::OnceLock::new();
    MAT.get_or_init(|| {
        let k = CodeSignPrivateKey::generate_p256();
        let cert =
            build_self_signed_x509_cert_der(&k, "Apple Development: Cached EC", "US").unwrap();
        SigningMaterial::from_der_and_key(vec![cert], k).unwrap()
    })
    .clone()
}

fn mutate_embedded_slot_payload(signed_macho: &mut [u8], slot_magic: u32) {
    let pos = signed_macho
        .windows(4)
        .rposition(|w| w == slot_magic.to_be_bytes())
        .expect("expected CS sub-blob magic in signed Mach-O");
    let len = u32::from_be_bytes(signed_macho[pos + 4..pos + 8].try_into().unwrap()) as usize;
    assert!(len > 8, "slot {slot_magic:#x} must have payload > 8 bytes");
    signed_macho[pos + 8] ^= 0x01;
}

#[test]
fn code_directory_page_boundaries_4095_to_16385_4k_and_16k() {
    let tmp = tempfile::tempdir().unwrap();
    let sizes = [4095usize, 4096, 4097, 8192, 16383, 16384, 16385];
    for &sz in &sizes {
        let code_bytes = vec![0x5au8; sz];
        // Direct `build_code_directory` exact boundary checks (unaligned `sz` preserved!)
        for (shift, page_sz) in [(12u8, 4096usize), (14u8, 16384usize)] {
            let cd = build_code_directory(
                &code_bytes,
                shift,
                "com.test.page",
                "TEAM42",
                true,
                false,
                0,
                0,
                0x800,
                CS_EXECSEG_MAIN_BINARY,
                &[],
            );
            let expected_slots = sz.div_ceil(page_sz);
            let actual_slots = u32::from_be_bytes(cd[28..32].try_into().unwrap()) as usize;
            let actual_limit = u32::from_be_bytes(cd[32..36].try_into().unwrap()) as usize;
            assert_eq!(actual_slots, expected_slots, "sz={sz} shift={shift}");
            assert_eq!(actual_limit, sz);
        }

        // Full Mach-O roundtrip on both x86_64 (4K pages) and arm64 (16K pages)
        for (arch_label, cputype) in [("x86_64", 0x0100_0007u32), ("arm64", 0x0100_000cu32)] {
            let raw = synth_macho_64_with_size_and_build_version(
                cputype,
                MH_EXECUTE,
                sz,
                Some((PLATFORM_MACOS, 0x000e_0000, 0x000e_0000)),
                0x400,
            );
            let p = tmp.path().join(format!("bin_{arch_label}_{sz}"));
            fs::write(&p, &raw).unwrap();
            sign_single_item_pure(&p, "TEAM42", None, &SigningMaterial::AdHoc).unwrap();
            let rep = verify_signature_pure(&p).unwrap();
            assert!(rep.valid);
            assert!(rep.code_slots_verified >= 1);

            // Tamper final byte before `LC_CODE_SIGNATURE` (`code_limit - 1`) -> must fail!
            let mut signed = fs::read(&p).unwrap();
            let cd_pos = signed
                .windows(4)
                .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
                .unwrap();
            let code_limit =
                u32::from_be_bytes(signed[cd_pos + 32..cd_pos + 36].try_into().unwrap()) as usize;
            signed[code_limit - 1] ^= 0x01;
            fs::write(&p, &signed).unwrap();
            let err = verify_signature_pure(&p).unwrap_err();
            assert!(err.to_string().contains("code page"), "err: {err}");
        }
    }
}

#[test]
fn tamper_rejection_slot_minus_1_info_plist_rsa_and_p256() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, mat) in [
        ("rsa", cached_rsa_material()),
        ("p256", cached_p256_material()),
    ] {
        let app = tmp.path().join(format!("Slot1_{name}.app"));
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Exec"), synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
        let mut info = Dictionary::new();
        info.insert("CFBundleExecutable".into(), Value::String("Exec".into()));
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.slot1".into()),
        );
        write_entitlements_plist_file(&app.join("Info.plist"), &info).unwrap();
        sign_single_item_pure(&app, "TEAM11", None, &mat).unwrap();
        assert!(verify_signature_pure(&app).is_ok());

        // Mutate Info.plist after signing -> slot -1 mismatch!
        info.insert("CFBundleVersion".into(), Value::String("999".into()));
        write_entitlements_plist_file(&app.join("Info.plist"), &info).unwrap();
        let err = verify_signature_pure(&app).unwrap_err();
        assert!(
            err.to_string().contains("special slot -1"),
            "expected slot -1 error for {name}, got: {err}"
        );
    }
}

#[test]
fn tamper_rejection_slot_minus_2_requirements_blob() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, mat) in [
        ("rsa", cached_rsa_material()),
        ("p256", cached_p256_material()),
    ] {
        let p = tmp.path().join(format!("slot2_{name}"));
        fs::write(&p, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
        sign_single_item_pure(&p, "TEAM22", None, &mat).unwrap();
        let mut signed = fs::read(&p).unwrap();
        mutate_embedded_slot_payload(&mut signed, CSMAGIC_REQUIREMENTS);
        fs::write(&p, &signed).unwrap();
        let err = verify_signature_pure(&p).unwrap_err();
        assert!(
            err.to_string().contains("special slot -2"),
            "expected slot -2 error for {name}, got: {err}"
        );
    }
}

#[test]
fn tamper_rejection_slot_minus_3_code_resources_xml_and_missing_file() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Slot3.app");
    fs::create_dir_all(app.join("fr.lproj")).unwrap();
    fs::write(app.join("Slot3"), synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    fs::write(app.join("config.plist"), b"data123").unwrap();
    fs::write(
        app.join("fr.lproj/Localizable.strings"),
        b"\"k\" = \"v\";\n",
    )
    .unwrap();
    let mut info = Dictionary::new();
    info.insert("CFBundleExecutable".into(), Value::String("Slot3".into()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.slot3".into()),
    );
    write_entitlements_plist_file(&app.join("Info.plist"), &info).unwrap();
    sign_single_item_pure(&app, "TEAM33", None, &cached_p256_material()).unwrap();
    assert!(verify_signature_pure(&app).is_ok());

    // Optional `.lproj` localization can be stripped cleanly without breaking seal
    fs::remove_file(app.join("fr.lproj/Localizable.strings")).unwrap();
    assert!(verify_signature_pure(&app).is_ok());

    // Deleting a required resource fails verification
    let cfg_bytes = fs::read(app.join("config.plist")).unwrap();
    fs::remove_file(app.join("config.plist")).unwrap();
    let err_missing = verify_signature_pure(&app).unwrap_err();
    assert!(err_missing.to_string().contains("resource missing"));
    fs::write(app.join("config.plist"), &cfg_bytes).unwrap();
    assert!(verify_signature_pure(&app).is_ok());

    // Tampering `_CodeSignature/CodeResources` XML directly fails slot -3!
    let cr_path = app.join("_CodeSignature/CodeResources");
    let mut cr_xml = fs::read(&cr_path).unwrap();
    cr_xml.push(b'\n');
    fs::write(&cr_path, &cr_xml).unwrap();
    let err_cr = verify_signature_pure(&app).unwrap_err();
    assert!(
        err_cr.to_string().contains("special slot -3"),
        "got: {err_cr}"
    );
}

#[test]
#[cfg(unix)]
fn tamper_rejection_slot_minus_3_symlink_target_and_nested_framework_cdhash() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let mac_app = tmp.path().join("Outer.app");
    let contents = mac_app.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::create_dir_all(contents.join("Resources")).unwrap();
    fs::create_dir_all(contents.join("Frameworks/Sub.framework")).unwrap();

    fs::write(
        contents.join("MacOS/Outer"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();
    fs::write(contents.join("Resources/real.txt"), b"ok").unwrap();
    symlink("real.txt", contents.join("Resources/alias.txt")).unwrap();

    let mut app_info = Dictionary::new();
    app_info.insert("CFBundleExecutable".into(), Value::String("Outer".into()));
    app_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.outer".into()),
    );
    write_entitlements_plist_file(&contents.join("Info.plist"), &app_info).unwrap();

    let sub_fw = contents.join("Frameworks/Sub.framework");
    fs::write(sub_fw.join("Sub"), synth_macho_64(0x0100_000c, 0x6)).unwrap();
    let mut fw_info = Dictionary::new();
    fw_info.insert("CFBundleExecutable".into(), Value::String("Sub".into()));
    fw_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.sub".into()),
    );
    write_entitlements_plist_file(&sub_fw.join("Info.plist"), &fw_info).unwrap();

    sign_app_tree_pure(
        &mac_app,
        "TEAM44",
        &BTreeMap::new(),
        &cached_p256_material(),
    )
    .unwrap();
    assert!(verify_signature_pure(&mac_app).is_ok());

    // 1) Retargeting sealed symlink fails verification
    fs::remove_file(contents.join("Resources/alias.txt")).unwrap();
    symlink("other.txt", contents.join("Resources/alias.txt")).unwrap();
    let sym_err = verify_signature_pure(&mac_app).unwrap_err();
    assert!(sym_err.to_string().contains("symlink target modified"));
    fs::remove_file(contents.join("Resources/alias.txt")).unwrap();
    symlink("real.txt", contents.join("Resources/alias.txt")).unwrap();
    assert!(verify_signature_pure(&mac_app).is_ok());

    // 2) Re-signing nested framework with a different team/key changes its cdhash -> outer seal fails!
    sign_single_item_pure(&sub_fw, "OTHERTEAM", None, &SigningMaterial::AdHoc).unwrap();
    let cd_err = verify_signature_pure(&mac_app).unwrap_err();
    assert!(
        cd_err.to_string().contains("nested code cdhash mismatch"),
        "got: {cd_err}"
    );
}

#[test]
fn tamper_rejection_slot_minus_5_xml_entitlements() {
    let tmp = tempfile::tempdir().unwrap();
    let mut ent = Dictionary::new();
    ent.insert("get-task-allow".into(), Value::Boolean(true));
    for (name, mat) in [
        ("rsa", cached_rsa_material()),
        ("p256", cached_p256_material()),
    ] {
        let p = tmp.path().join(format!("slot5_{name}"));
        fs::write(&p, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
        sign_single_item_pure(&p, "TEAM55", Some(ent.clone()), &mat).unwrap();
        let mut signed = fs::read(&p).unwrap();
        mutate_embedded_slot_payload(&mut signed, CSMAGIC_EMBEDDED_ENTITLEMENTS);
        fs::write(&p, &signed).unwrap();
        let err = verify_signature_pure(&p).unwrap_err();
        assert!(
            err.to_string().contains("special slot -5"),
            "expected slot -5 error for {name}, got: {err}"
        );
    }
}

#[test]
fn tamper_rejection_slot_minus_7_der_entitlements() {
    let tmp = tempfile::tempdir().unwrap();
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String("TEAM77.com.acme.der".into()),
    );
    for (name, mat) in [
        ("rsa", cached_rsa_material()),
        ("p256", cached_p256_material()),
    ] {
        let p = tmp.path().join(format!("slot7_{name}"));
        fs::write(&p, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
        sign_single_item_pure(&p, "TEAM77", Some(ent.clone()), &mat).unwrap();
        let mut signed = fs::read(&p).unwrap();
        mutate_embedded_slot_payload(&mut signed, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS);
        fs::write(&p, &signed).unwrap();
        let err = verify_signature_pure(&p).unwrap_err();
        assert!(
            err.to_string().contains("special slot -7"),
            "expected slot -7 error for {name}, got: {err}"
        );
    }
}

#[test]
fn tamper_rejection_stripped_cms_on_non_adhoc_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("non_adhoc");
    fs::write(&p, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&p, "TEAM88", None, &cached_p256_material()).unwrap();

    // Shrink `CSMAGIC_BLOBWRAPPER` length field to 8 (empty wrapper) so `cms_payload` is `None` while `CS_ADHOC` is 0
    let mut signed = fs::read(&p).unwrap();
    let pos = signed
        .windows(4)
        .rposition(|w| w == CSMAGIC_BLOBWRAPPER.to_be_bytes())
        .unwrap();
    signed[pos + 4..pos + 8].copy_from_slice(&8u32.to_be_bytes());
    fs::write(&p, &signed).unwrap();
    let err = verify_signature_pure(&p).unwrap_err();
    assert!(
        err.to_string()
            .contains("missing cryptographic CMS signature"),
        "got: {err}"
    );
}

#[test]
fn universal_fat_macho_x86_64_and_arm64_sign_verify_and_slice_tamper() {
    let tmp = tempfile::tempdir().unwrap();
    let x86_slice = synth_macho_64(0x0100_0007, MH_EXECUTE);
    let arm_slice = synth_macho_64(0x0100_000c, MH_EXECUTE);
    let off0 = 0x4000usize;
    let off1 = align_up(off0 + x86_slice.len(), 0x4000);
    let mut fat = vec![0u8; off1 + arm_slice.len()];
    fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    fat[4..8].copy_from_slice(&2u32.to_be_bytes());
    // arch 0: x86_64
    fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat[12..16].copy_from_slice(&3u32.to_be_bytes());
    fat[16..20].copy_from_slice(&(off0 as u32).to_be_bytes());
    fat[20..24].copy_from_slice(&(x86_slice.len() as u32).to_be_bytes());
    fat[24..28].copy_from_slice(&14u32.to_be_bytes());
    // arch 1: arm64
    fat[28..32].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    fat[32..36].copy_from_slice(&0u32.to_be_bytes());
    fat[36..40].copy_from_slice(&(off1 as u32).to_be_bytes());
    fat[40..44].copy_from_slice(&(arm_slice.len() as u32).to_be_bytes());
    fat[44..48].copy_from_slice(&14u32.to_be_bytes());
    fat[off0..off0 + x86_slice.len()].copy_from_slice(&x86_slice);
    fat[off1..off1 + arm_slice.len()].copy_from_slice(&arm_slice);

    let fat_path = tmp.path().join("UniversalBin");
    fs::write(&fat_path, &fat).unwrap();
    let mut ent = Dictionary::new();
    ent.insert("get-task-allow".into(), Value::Boolean(true));
    sign_single_item_pure(&fat_path, "TEAMFAT", Some(ent), &cached_p256_material()).unwrap();

    let rep = verify_signature_pure(&fat_path).unwrap();
    assert!(rep.valid);
    assert_eq!(rep.team_id, "TEAMFAT");
    // x86_64 (32K / 4K = 8 slots) + arm64 (32K / 16K = 2 slots) = 10 slots
    assert_eq!(rep.code_slots_verified, 10);

    // Flip 1 bit in the second slice (`arm64` `__text`) -> must fail slice 1 verification!
    let mut signed_fat = fs::read(&fat_path).unwrap();
    let arm_new_off = u32::from_be_bytes(signed_fat[36..40].try_into().unwrap()) as usize;
    signed_fat[arm_new_off + 0x1000] ^= 0x01;
    fs::write(&fat_path, &signed_fat).unwrap();
    let err = verify_signature_pure(&fat_path).unwrap_err();
    assert!(err.to_string().contains("slice 1"), "got: {err}");
}

#[test]
fn resigning_already_signed_macho_replaces_existing_lc_code_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("ResignMe");
    fs::write(&p, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();

    sign_single_item_pure(&p, "", None, &SigningMaterial::AdHoc).unwrap();
    let after_first = fs::read(&p).unwrap();
    let ncmds_first = u32::from_le_bytes(after_first[16..20].try_into().unwrap());
    assert_eq!(ncmds_first, 3); // __TEXT, __LINKEDIT, LC_CODE_SIGNATURE

    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String("TEAMRESIGN.ResignMe".into()),
    );
    sign_single_item_pure(&p, "TEAMRESIGN", Some(ent), &cached_rsa_material()).unwrap();
    let after_second = fs::read(&p).unwrap();
    let ncmds_second = u32::from_le_bytes(after_second[16..20].try_into().unwrap());
    assert_eq!(ncmds_second, 3, "re-signing must reuse LC_CODE_SIGNATURE");

    let rep = verify_signature_pure(&p).unwrap();
    assert!(rep.valid);
    assert!(!rep.adhoc);
    assert_eq!(rep.team_id, "TEAMRESIGN");
    assert!(rep.has_entitlements);
}

/// Byte offset of the `LC_CODE_SIGNATURE` command in a little-endian 64-bit Mach-O.
fn find_lc_code_signature(bin: &[u8]) -> usize {
    let ncmds = u32::from_le_bytes(bin[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(bin[off..off + 4].try_into().unwrap());
        if cmd == LC_CODE_SIGNATURE {
            return off;
        }
        off += u32::from_le_bytes(bin[off + 4..off + 8].try_into().unwrap()) as usize;
    }
    panic!("no LC_CODE_SIGNATURE");
}

fn adhoc_opts(ident: &str) -> PureSignOptions {
    PureSignOptions {
        identifier: ident.into(),
        team_id: String::new(),
        entitlements: None,
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: SigningMaterial::AdHoc,
    }
}

#[test]
fn resigning_rejects_malformed_existing_lc_code_signature_dataoff_without_panic() {
    let signed = sign_macho_bytes(
        &synth_macho_64(0x0100_000c, MH_EXECUTE),
        &adhoc_opts("com.a.b"),
    )
    .unwrap();
    let cs = find_lc_code_signature(&signed);
    let len = signed.len() as u32;
    let old_size = u32::from_le_bytes(signed[cs + 12..cs + 16].try_into().unwrap());
    // dataoff inside the header (0 / 64), past the end of the file, or a signature that is not
    // the last thing in the file: all must be clean errors, never a panic or a stale hash.
    for (dataoff, datasize) in [
        (0u32, old_size),
        (64, old_size),
        (len + 4096, old_size),
        (len - 16, old_size),
        (u32::MAX - 8, 64),
    ] {
        let mut bad = signed.clone();
        bad[cs + 8..cs + 12].copy_from_slice(&dataoff.to_le_bytes());
        bad[cs + 12..cs + 16].copy_from_slice(&datasize.to_le_bytes());
        let res = std::panic::catch_unwind(|| sign_macho_bytes(&bad, &adhoc_opts("com.a.b")));
        let res = res.unwrap_or_else(|_| panic!("signer panicked on dataoff {dataoff}"));
        let err = res.expect_err("malformed dataoff must be rejected");
        assert!(err.to_string().contains("LC_CODE_SIGNATURE"), "got: {err}");
    }
    // Trailing non-zero data after the old signature would be silently dropped: refuse.
    let mut trailing = signed.clone();
    trailing.extend_from_slice(b"TRAILING-PAYLOAD");
    let err = sign_macho_bytes(&trailing, &adhoc_opts("com.a.b")).unwrap_err();
    assert!(err.to_string().contains("not at the end"), "got: {err}");
    // A well-formed signature is still replaced.
    let resigned = sign_macho_bytes(&signed, &adhoc_opts("com.a.c")).unwrap();
    assert!(resigned.windows(7).any(|w| w == b"com.a.c"));
}

mod signer_mutation_proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 48,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        /// Structured mutations of header, load-command, and `LC_CODE_SIGNATURE` fields of an
        /// already-signed Mach-O must never panic the signer or the verifier.
        #[test]
        fn signer_and_verifier_never_panic_on_mutated_load_commands(
            field_writes in prop::collection::vec((0usize..256, any::<u32>()), 1..8),
            cs_dataoff in prop::option::of(any::<u32>()),
            cs_datasize in prop::option::of(any::<u32>()),
            cut in prop::option::of(any::<usize>()),
        ) {
            let mut bin = sign_macho_bytes(
                &synth_macho_64(0x0100_000c, MH_EXECUTE),
                &adhoc_opts("com.fuzz.lc"),
            )
            .unwrap();
            let cs = find_lc_code_signature(&bin);
            if let Some(v) = cs_dataoff {
                bin[cs + 8..cs + 12].copy_from_slice(&v.to_le_bytes());
            }
            if let Some(v) = cs_datasize {
                bin[cs + 12..cs + 16].copy_from_slice(&v.to_le_bytes());
            }
            for (word, val) in field_writes {
                let pos = (word * 4).min(bin.len() - 4);
                bin[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
            }
            if let Some(c) = cut {
                bin.truncate(c % (bin.len() + 1));
            }
            let _ = sign_macho_bytes(&bin, &adhoc_opts("com.fuzz.resign"));
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("mutated");
            fs::write(&p, &bin).unwrap();
            let _ = verify_signature_pure(&p);
        }
    }
}

#[test]
fn insufficient_headerpad_returns_clean_error() {
    // `sizeofcmds == 224`, `hdr_len + sizeofcmds + 16 == 272 > sect_offset (256)`
    let tight =
        synth_macho_64_with_size_and_build_version(0x0100_000c, MH_EXECUTE, 0x2000, None, 256);
    let err = sign_macho_bytes(
        &tight,
        &PureSignOptions {
            identifier: "com.acme.tight".into(),
            team_id: String::new(),
            entitlements: None,
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: SigningMaterial::AdHoc,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("insufficient Mach-O headerpad"),
        "got: {err}"
    );
}

#[test]
fn resource_only_bundle_without_executable_signs_and_verifies_cms_and_adhoc() {
    let tmp = tempfile::tempdir().unwrap();
    for (label, mat) in [
        ("adhoc", SigningMaterial::AdHoc),
        ("p256", cached_p256_material()),
    ] {
        let bundle = tmp.path().join(format!("AssetsOnly_{label}.bundle"));
        fs::create_dir_all(&bundle).unwrap();
        fs::write(bundle.join("strings.json"), br#"{"ok":true}"#).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.assetsbundle".into()),
        );
        info.insert("CFBundlePackageType".into(), Value::String("BNDL".into()));
        write_entitlements_plist_file(&bundle.join("Info.plist"), &info).unwrap();

        sign_single_item_pure(&bundle, "TEAMBNDL", None, &mat).unwrap();
        assert!(bundle.join("_CodeSignature/CodeDirectory").is_file());
        assert!(bundle.join("_CodeSignature/CodeSignature").is_file());
        let rep = verify_signature_pure(&bundle).unwrap();
        assert!(rep.valid);
        assert_eq!(
            rep.code_slots_verified, 1,
            "resource-only bundle must seal Info.plist as single unpaged code slot matching Apple codesign"
        );
        assert_eq!(rep.adhoc, label == "adhoc");
        let sig_raw = fs::read(bundle.join("_CodeSignature/CodeSignature")).unwrap();
        if label == "adhoc" {
            assert!(sig_raw.is_empty());
        } else {
            assert_eq!(sig_raw.first().copied(), Some(0x30));
        }

        // Forging nCodeSlots=0 on a resource-only bundle must be rejected (Apple parity).
        if label == "adhoc" {
            let info_raw = fs::read(bundle.join("Info.plist")).unwrap();
            let req_raw = fs::read(bundle.join("_CodeSignature/CodeRequirements")).unwrap();
            let cr_raw = fs::read(bundle.join("_CodeSignature/CodeResources")).unwrap();
            let sp = [
                Sha256::digest(&info_raw).into(),
                Sha256::digest(&req_raw).into(),
                Sha256::digest(&cr_raw).into(),
            ];
            let cd0 = build_code_directory(
                &[],
                12,
                "com.acme.assetsbundle",
                "TEAMBNDL",
                true,
                false,
                0,
                0,
                0,
                0,
                &sp,
            );
            fs::write(bundle.join("_CodeSignature/CodeDirectory"), &cd0).unwrap();
            assert!(
                verify_signature_pure(&bundle).is_err(),
                "verify_signature_pure must reject nCodeSlots=0 resource-only bundle like Apple codesign"
            );
        }
    }

    // Xcode resource-only `.bundle` targets emit `CFBundleExecutable` in `Info.plist` even
    // though no binary is produced on disk (both flat iOS and macOS `Contents/` layouts).
    // Signing and verification must treat them as resource-only bundles, while STILL rejecting
    // a `.bundle` whose declared executable file exists on disk as 0-byte/garbage bytes!
    for (layout, macos_contents) in [("flat", false), ("contents", true)] {
        let bdir = tmp.path().join(format!("XcodeRes_{layout}.bundle"));
        let root = if macos_contents {
            bdir.join("Contents")
        } else {
            bdir.clone()
        };
        fs::create_dir_all(&root).unwrap();
        let res_file = if macos_contents {
            fs::create_dir_all(root.join("Resources")).unwrap();
            root.join("Resources/data.json")
        } else {
            root.join("data.json")
        };
        fs::write(&res_file, br#"{"xc":true}"#).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String(format!("com.acme.xcoderes.{layout}")),
        );
        info.insert(
            "CFBundleExecutable".into(),
            Value::String("XcodeRes".into()),
        );
        info.insert("CFBundlePackageType".into(), Value::String("BNDL".into()));
        write_entitlements_plist_file(&root.join("Info.plist"), &info).unwrap();

        sign_single_item_pure(&bdir, "", None, &SigningMaterial::AdHoc).unwrap();
        let rep = verify_signature_pure(&bdir).unwrap();
        assert!(rep.valid);
        assert_eq!(rep.code_slots_verified, 1);

        // If a garbage or 0-byte file actually exists at the declared CFBundleExecutable path,
        // signing and verification must fail closed!
        let bad_exec = if macos_contents {
            fs::create_dir_all(root.join("MacOS")).unwrap();
            root.join("MacOS/XcodeRes")
        } else {
            root.join("XcodeRes")
        };
        for bad_bytes in [&[][..], b"not a macho".as_slice()] {
            fs::write(&bad_exec, bad_bytes).unwrap();
            assert!(
                sign_single_item_pure(&bdir, "", None, &SigningMaterial::AdHoc).is_err(),
                "resource bundle with existing invalid executable bytes must fail signing"
            );
            assert!(verify_signature_pure(&bdir).is_err());
        }
    }
}

#[test]
fn hardened_runtime_0x20500_pure_header_and_sdk_version_inference() {
    // 1) macOS Mach-O with `LC_BUILD_VERSION` SDK 14.4 (`0x000e_0400`) infers `runtime_version_packed = 0x000e_0400`
    let mac_raw = synth_macho_64_with_size_and_build_version(
        0x0100_000c,
        MH_EXECUTE,
        0x4000,
        Some((PLATFORM_MACOS, 0x000d_0000, 0x000e_0400)),
        0x400,
    );
    let opts = PureSignOptions {
        identifier: "com.acme.hardened".into(),
        team_id: "TEAMHR".into(),
        entitlements: None,
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: cached_p256_material(),
    };
    let signed_mac = sign_macho_bytes_with_settings(
        &mac_raw,
        &opts,
        &SignSettings {
            hardened_runtime: true,
            runtime_version_packed: None,
        },
    )
    .unwrap();
    let cd_pos = signed_mac
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();
    let cd_ver = u32::from_be_bytes(signed_mac[cd_pos + 8..cd_pos + 12].try_into().unwrap());
    let cd_flags = u32::from_be_bytes(signed_mac[cd_pos + 12..cd_pos + 16].try_into().unwrap());
    let ident_off = u32::from_be_bytes(signed_mac[cd_pos + 20..cd_pos + 24].try_into().unwrap());
    let rt_ver = u32::from_be_bytes(signed_mac[cd_pos + 88..cd_pos + 92].try_into().unwrap());
    let pre_enc = u32::from_be_bytes(signed_mac[cd_pos + 92..cd_pos + 96].try_into().unwrap());
    assert_eq!(cd_ver, 0x0002_0500);
    assert_ne!(cd_flags & CS_RUNTIME, 0);
    assert_eq!(ident_off, 96, "0x20500 CodeDirectory header is 96 bytes");
    assert_eq!(rt_ver, 0x000e_0400);
    assert_eq!(pre_enc, 0);

    // Explicit `runtime_version_packed` overrides `LC_BUILD_VERSION.sdk`
    let signed_override = sign_macho_bytes_with_settings(
        &mac_raw,
        &opts,
        &SignSettings {
            hardened_runtime: true,
            runtime_version_packed: Some(0x000f_0200),
        },
    )
    .unwrap();
    let cd_pos2 = signed_override
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();
    assert_eq!(
        u32::from_be_bytes(
            signed_override[cd_pos2 + 88..cd_pos2 + 92]
                .try_into()
                .unwrap()
        ),
        0x000f_0200
    );

    // 2) iOS Mach-O (`PLATFORM_IOS`) ignores `hardened_runtime = true` and stays `0x20400` without `CS_RUNTIME`
    let ios_raw = synth_macho_64_with_size_and_build_version(
        0x0100_000c,
        MH_EXECUTE,
        0x4000,
        Some((TEST_PLATFORM_IOS, 0x0011_0000, 0x0012_0000)),
        0x400,
    );
    let signed_ios = sign_macho_bytes_with_settings(
        &ios_raw,
        &opts,
        &SignSettings {
            hardened_runtime: true,
            runtime_version_packed: None,
        },
    )
    .unwrap();
    let ios_cd = signed_ios
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();
    assert_eq!(
        u32::from_be_bytes(signed_ios[ios_cd + 8..ios_cd + 12].try_into().unwrap()),
        0x0002_0400
    );
    assert_eq!(
        u32::from_be_bytes(signed_ios[ios_cd + 12..ios_cd + 16].try_into().unwrap()) & CS_RUNTIME,
        0
    );
}

#[cfg(feature = "oracle-tests")]
#[test]
fn hardened_runtime_0x20500_passes_apple_codesign_verify_and_dvvv() {
    let tmp = tempfile::tempdir().unwrap();
    let mac_app = tmp.path().join("HardenedApp.app");
    let contents = mac_app.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::create_dir_all(contents.join("Resources")).unwrap();

    let exec_path = contents.join("MacOS/HardenedApp");
    #[cfg(target_os = "macos")]
    {
        let c_src = tmp.path().join("hr_main.c");
        fs::write(&c_src, "int main(void) { return 0; }\n").unwrap();
        let st = std::process::Command::new("/usr/bin/clang")
            .arg(&c_src)
            .arg("-o")
            .arg(&exec_path)
            .status()
            .unwrap();
        assert!(st.success());
    }
    #[cfg(not(target_os = "macos"))]
    {
        fs::write(
            &exec_path,
            synth_macho_64_with_size_and_build_version(
                0x0100_000c,
                MH_EXECUTE,
                0x8000,
                Some((PLATFORM_MACOS, 0x000e_0000, 0x000f_0000)),
                0x400,
            ),
        )
        .unwrap();
    }

    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("HardenedApp".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.hardenedapp".into()),
    );
    info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
    info.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0".into()),
    );
    info.insert("CFBundleVersion".into(), Value::String("1".into()));
    write_entitlements_plist_file(&contents.join("Info.plist"), &info).unwrap();
    fs::write(contents.join("Resources/data.txt"), b"hardened\n").unwrap();

    let mut ent = Dictionary::new();
    ent.insert(
        "com.apple.security.cs.allow-jit".into(),
        Value::Boolean(true),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(mac_app.clone(), ent);

    let n = sign_app_tree_with_settings(
        &mac_app,
        "",
        &ent_map,
        &SigningMaterial::AdHoc,
        &SignSettings {
            hardened_runtime: true,
            runtime_version_packed: None,
        },
    )
    .unwrap();
    assert_eq!(n, 1);

    let rep = verify_signature_pure(&mac_app).unwrap();
    assert!(rep.valid);
    assert!(rep.hardened_runtime);
    assert_eq!(rep.code_directory_version, 0x0002_0500);
    assert_ne!(rep.runtime_version_packed, 0);

    #[cfg(target_os = "macos")]
    {
        let v_out = std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "-vvvv"])
            .arg(&mac_app)
            .output()
            .unwrap();
        assert!(
            v_out.status.success(),
            "codesign --verify --deep --strict -vvvv failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&v_out.stdout),
            String::from_utf8_lossy(&v_out.stderr)
        );

        let d_out = std::process::Command::new("/usr/bin/codesign")
            .args(["-dvvv"])
            .arg(&mac_app)
            .output()
            .unwrap();
        assert!(d_out.status.success());
        let stderr = String::from_utf8_lossy(&d_out.stderr);
        assert!(
            stderr.contains("v=20500") && stderr.contains("runtime"),
            "expected CodeDirectory v=20500 and runtime flag in `codesign -dvvv`, got:\n{stderr}"
        );
    }
}

#[test]
fn exec_seg_flags_reflect_get_task_allow_and_filetype() {
    let mut ent = Dictionary::new();
    ent.insert("get-task-allow".into(), Value::Boolean(true));
    let signed_exec = sign_macho_bytes(
        &synth_macho_64(0x0100_000c, MH_EXECUTE),
        &PureSignOptions {
            identifier: "com.acme.exec".into(),
            team_id: String::new(),
            entitlements: Some(ent.clone()),
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: SigningMaterial::AdHoc,
        },
    )
    .unwrap();
    let cd1 = signed_exec
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();
    let flags1 = u64::from_be_bytes(signed_exec[cd1 + 80..cd1 + 88].try_into().unwrap());
    assert_eq!(flags1, CS_EXECSEG_MAIN_BINARY | CS_EXECSEG_ALLOW_UNSIGNED);

    let signed_dylib = sign_macho_bytes(
        &synth_macho_64(0x0100_000c, 0x6),
        &PureSignOptions {
            identifier: "com.acme.dylib".into(),
            team_id: String::new(),
            entitlements: Some(ent),
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: SigningMaterial::AdHoc,
        },
    )
    .unwrap();
    let cd2 = signed_dylib
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();
    let flags2 = u64::from_be_bytes(signed_dylib[cd2 + 80..cd2 + 88].try_into().unwrap());
    assert_eq!(flags2, 0);
}

#[test]
fn macho_build_versions_parses_single_and_fat_lc_build_version_and_version_min() {
    let single = synth_macho_64_with_size_and_build_version(
        0x0100_000c,
        MH_EXECUTE,
        0x2000,
        Some((TEST_PLATFORM_IOS, 0x0010_0400, 0x0012_0200)),
        0x400,
    );
    let bvs = parse_macho_build_versions(&single).unwrap();
    assert_eq!(bvs.len(), 1);
    assert_eq!(bvs[0].platform_id, TEST_PLATFORM_IOS);
    assert_eq!(bvs[0].minos, "16.4");
    assert_eq!(bvs[0].sdk, "18.2");

    // Legacy `LC_VERSION_MIN_IPHONEOS` (`0x25`, 16 bytes) inside a Fat binary
    let mut legacy = synth_macho_64(0x0100_000c, MH_EXECUTE);
    let c2 = 256usize;
    legacy[16..20].copy_from_slice(&3u32.to_le_bytes());
    legacy[20..24].copy_from_slice(&(224u32 + 16).to_le_bytes());
    legacy[c2..c2 + 4].copy_from_slice(&TEST_LC_VERSION_MIN_IPHONEOS.to_le_bytes());
    legacy[c2 + 4..c2 + 8].copy_from_slice(&16u32.to_le_bytes());
    legacy[c2 + 8..c2 + 12].copy_from_slice(&0x000f_0100u32.to_le_bytes()); // 15.1
    legacy[c2 + 12..c2 + 16].copy_from_slice(&0x0010_0000u32.to_le_bytes()); // 16.0
    let off0 = 0x1000usize;
    let mut fat = vec![0u8; off0 + legacy.len()];
    fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    fat[16..20].copy_from_slice(&(off0 as u32).to_be_bytes());
    fat[20..24].copy_from_slice(&(legacy.len() as u32).to_be_bytes());
    fat[off0..].copy_from_slice(&legacy);
    let fat_bvs = parse_macho_build_versions(&fat).unwrap();
    assert_eq!(fat_bvs.len(), 1);
    assert_eq!(fat_bvs[0].platform_id, TEST_PLATFORM_IOS);
    assert_eq!(fat_bvs[0].minos, "15.1");
    assert_eq!(fat_bvs[0].sdk, "16.0");
}

#[test]
fn plist_xml_and_binary_format_preservation_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = Dictionary::new();
    d.insert("CFBundleName".into(), Value::String("BinTest".into()));
    let xml_p = tmp.path().join("xml.plist");
    let bin_p = tmp.path().join("bin.plist");
    write_plist_with_format(&xml_p, &d, PlistFormat::Xml).unwrap();
    write_plist_with_format(&bin_p, &d, PlistFormat::Binary).unwrap();

    let (_, f_xml) = read_plist_preserving_format(&xml_p).unwrap();
    let (_, f_bin) = read_plist_preserving_format(&bin_p).unwrap();
    assert_eq!(f_xml, PlistFormat::Xml);
    assert_eq!(f_bin, PlistFormat::Binary);
    assert!(fs::read(&bin_p).unwrap().starts_with(b"bplist00"));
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
        fn corrupt_macho_and_superblob_inputs_never_panic(
            prefix_mode in 0u8..4,
            noise in prop::collection::vec(any::<u8>(), 0..512),
        ) {
            let tmp = tempfile::tempdir().unwrap();
            let mut buf = match prefix_mode {
                0 => noise.clone(),
                1 => {
                    let mut v = FAT_MAGIC.to_be_bytes().to_vec();
                    v.extend_from_slice(&noise);
                    v
                }
                2 => {
                    let mut v = 0xfeed_facfu32.to_le_bytes().to_vec();
                    v.extend_from_slice(&noise);
                    v
                }
                _ => {
                    let mut v = sign_macho_bytes(
                        &synth_macho_64_with_size_and_build_version(
                            0x0100_000c,
                            MH_EXECUTE,
                            0x1000,
                            None,
                            0x400,
                        ),
                        &PureSignOptions {
                            identifier: "com.fuzz.bin".into(),
                            team_id: String::new(),
                            entitlements: None,
                            info_plist_bytes: None,
                            code_resources_bytes: None,
                            material: SigningMaterial::AdHoc,
                        },
                    )
                    .unwrap();
                    let start = v.len().saturating_sub(noise.len());
                    for (dst, &src) in v[start..].iter_mut().zip(noise.iter()) {
                        *dst ^= src;
                    }
                    v
                }
            };
            if buf.len() > 2048 {
                buf.truncate(2048);
            }
            let p = tmp.path().join("fuzz_macho");
            fs::write(&p, &buf).unwrap();
            let _ = verify_signature_pure(&p);
            let _ = parse_macho_build_versions(&buf);
            let _ = sign_macho_bytes_with_settings(
                &buf,
                &PureSignOptions {
                    identifier: "com.fuzz.sign".into(),
                    team_id: String::new(),
                    entitlements: None,
                    info_plist_bytes: None,
                    code_resources_bytes: None,
                    material: SigningMaterial::AdHoc,
                },
                &SignSettings {
                    hardened_runtime: true,
                    runtime_version_packed: None,
                },
            );
        }
    }
}

#[test]
fn verify_signature_pure_rejects_zeroed_code_limit_n_code_and_non_sha256_hash_type() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_path = tmp.path().join("ForgeCodeLimit");
    fs::write(&bin_path, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&bin_path, "TEAMCL", None, &SigningMaterial::AdHoc).unwrap();
    let valid = fs::read(&bin_path).unwrap();
    let cd_pos = valid
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();

    // 1) `n_code = 0, code_limit = 0` bypass attempt -> MUST fail!
    let mut zero_code = valid.clone();
    zero_code[cd_pos + 28..cd_pos + 32].copy_from_slice(&0u32.to_be_bytes());
    zero_code[cd_pos + 32..cd_pos + 36].copy_from_slice(&0u32.to_be_bytes());
    fs::write(&bin_path, &zero_code).unwrap();
    let err_zero = verify_signature_pure(&bin_path).unwrap_err();
    assert!(
        err_zero.to_string().contains("code_limit"),
        "got: {err_zero}"
    );

    // 2) `code_limit = 4096 < cs_off` partial-coverage attempt -> MUST fail!
    let mut short_limit = valid.clone();
    short_limit[cd_pos + 28..cd_pos + 32].copy_from_slice(&1u32.to_be_bytes());
    short_limit[cd_pos + 32..cd_pos + 36].copy_from_slice(&4096u32.to_be_bytes());
    fs::write(&bin_path, &short_limit).unwrap();
    let err_short = verify_signature_pure(&bin_path).unwrap_err();
    assert!(
        err_short.to_string().contains("code_limit"),
        "got: {err_short}"
    );

    // 3) `hashType = 1` (SHA-1) or `hashSize != 32` -> MUST fail!
    let mut bad_hash = valid;
    bad_hash[cd_pos + 37] = 1;
    fs::write(&bin_path, &bad_hash).unwrap();
    let err_ht = verify_signature_pure(&bin_path).unwrap_err();
    assert!(err_ht.to_string().contains("hashType"), "got: {err_ht}");
}

#[test]
fn verify_signature_pure_rejects_zeroed_special_slots_and_unverified_entitlements() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("ZeroSlot.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(
        app.join("ZeroSlot"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();
    fs::write(app.join("data.bin"), b"payload").unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("ZeroSlot".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.zeroslot".into()),
    );
    write_entitlements_plist_file(&app.join("Info.plist"), &info).unwrap();

    let mut ent = Dictionary::new();
    ent.insert("get-task-allow".into(), Value::Boolean(true));
    sign_single_item_pure(&app, "TEAMZS", Some(ent), &SigningMaterial::AdHoc).unwrap();
    assert!(verify_signature_pure(&app).unwrap().has_entitlements);

    let exec_p = app.join("ZeroSlot");
    let valid_exec = fs::read(&exec_p).unwrap();
    let cd_pos = valid_exec
        .windows(4)
        .rposition(|w| w == CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();
    let hash_off =
        u32::from_be_bytes(valid_exec[cd_pos + 16..cd_pos + 20].try_into().unwrap()) as usize;

    // Zeroing any bound special slot (`-1` Info.plist, `-2` Requirements, `-3` CodeResources, `-5` XML Ent, `-7` DER Ent)
    // inside an ad-hoc signed binary MUST fail `verify_signature_pure`!
    for slot_num in [1usize, 2, 3, 5, 7] {
        let mut forged = valid_exec.clone();
        let slot_start = cd_pos + hash_off - slot_num * 32;
        forged[slot_start..slot_start + 32].fill(0);
        fs::write(&exec_p, &forged).unwrap();
        let err = verify_signature_pure(&app).expect_err(&format!(
            "zeroing special slot -{slot_num} must be rejected"
        ));
        assert!(
            err.to_string().contains(&format!("slot -{slot_num}")),
            "unexpected error for slot -{slot_num}: {err}"
        );
    }
}

#[test]
fn verify_signature_pure_rejects_unsealed_files_malformed_code_resources_and_escaping_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("SealedGuard.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(
        app.join("SealedGuard"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();
    fs::write(app.join("ok.txt"), b"sealed").unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("SealedGuard".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.sealedguard".into()),
    );
    write_entitlements_plist_file(&app.join("Info.plist"), &info).unwrap();

    sign_single_item_pure(&app, "TEAMGUARD", None, &cached_p256_material()).unwrap();
    assert!(verify_signature_pure(&app).is_ok());

    // 1) Dropping an extra unsealed file inside `.app` after signing MUST fail!
    let planted = app.join("injected_unsealed.dylib");
    fs::write(&planted, b"malicious").unwrap();
    let err_unsealed = verify_signature_pure(&app).unwrap_err();
    assert!(
        err_unsealed.to_string().contains("unsealed file"),
        "got: {err_unsealed}"
    );
    fs::remove_file(&planted).unwrap();
    assert!(verify_signature_pure(&app).is_ok());

    // 2) Malformed `CodeResources` XML (even when bound to slot -3!) MUST fail CLOSED!
    let bad_cr = b"not-a-valid-plist-at-all";
    fs::write(app.join("_CodeSignature/CodeResources"), bad_cr).unwrap();
    sign_macho_file_pure(
        &app.join("SealedGuard"),
        &PureSignOptions {
            identifier: "com.acme.sealedguard".into(),
            team_id: "TEAMGUARD".into(),
            entitlements: None,
            info_plist_bytes: Some(fs::read(app.join("Info.plist")).unwrap()),
            code_resources_bytes: Some(bad_cr.to_vec()),
            material: cached_p256_material(),
        },
    )
    .unwrap();
    let err_malformed = verify_signature_pure(&app).unwrap_err();
    assert!(
        format!("{err_malformed:#}").contains("CodeResources"),
        "got: {err_malformed:#}"
    );

    // 3) `CodeResources` containing `..` traversal or bundle-escaping symlink MUST fail CLOSED!
    let mut esc_sym = Dictionary::new();
    esc_sym.insert("symlink".into(), Value::String("../../etc/passwd".into()));
    let mut f2 = Dictionary::new();
    f2.insert("escape_link".into(), Value::Dictionary(esc_sym));
    let mut cr_root = Dictionary::new();
    cr_root.insert("files2".into(), Value::Dictionary(f2));
    let mut esc_xml = Vec::new();
    Value::Dictionary(cr_root)
        .to_writer_xml(&mut esc_xml)
        .unwrap();
    assert!(
        verify_sealed_resources(&app, &app, Some("SealedGuard"), &esc_xml)
            .unwrap_err()
            .to_string()
            .contains("escapes bundle root")
    );
}

#[cfg(unix)]
#[test]
fn nested_appex_symlink_into_host_app_passes_tree_verify_while_escape_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Host.app");
    let ext = app.join("PlugIns/Action.appex");
    let shared = app.join("Shared.bundle");
    fs::create_dir_all(&ext).unwrap();
    fs::create_dir_all(&shared).unwrap();
    fs::write(shared.join("data.txt"), b"shared").unwrap();

    fs::write(app.join("Host"), synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    fs::write(ext.join("Action"), synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    fs::write(
        app.join("Info.plist"),
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>io.test.host</string><key>CFBundleExecutable</key><string>Host</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>",
    )
    .unwrap();
    fs::write(
        ext.join("Info.plist"),
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>io.test.host.action</string><key>CFBundleExecutable</key><string>Action</string><key>CFBundlePackageType</key><string>XPC!</string></dict></plist>",
    )
    .unwrap();

    // Common iOS app-extension bundle deduplication symlink pointing into the enclosing Host.app.
    std::os::unix::fs::symlink("../../Shared.bundle", ext.join("Shared.bundle")).unwrap();

    let signed_count = sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc)
        .expect("appex symlink confined inside enclosing Host.app must pass sign_app_tree_pure");
    assert_eq!(signed_count, 2);

    // Full host app verification succeeds (matching Apple `codesign --verify --deep --strict Host.app`).
    verify_signature_pure(&app).expect("host app verification must accept confined appex symlink");

    // Standalone verification of Action.appex without enclosing root still rejects `../../Shared.bundle`
    // (matching Apple `codesign --verify --strict Host.app/PlugIns/Action.appex`).
    assert!(verify_signature_pure(&ext)
        .unwrap_err()
        .to_string()
        .contains("escapes bundle root"));

    // Escaping PAST Host.app (`../../../outside`) must still fail closed!
    std::os::unix::fs::symlink("../../../outside", ext.join("Escape.bundle")).unwrap();
    let err = sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc)
        .expect_err("appex symlink escaping enclosing Host.app must fail closed");
    assert!(
        format!("{err:#}").contains("escapes bundle root"),
        "unexpected error: {err:#}"
    );
}

#[cfg(unix)]
#[test]
fn macos_nested_appex_symlink_into_host_app_signs_and_verifies_while_escape_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Host.app");
    let app_contents = app.join("Contents");
    let app_macos = app_contents.join("MacOS");
    let app_res = app_contents.join("Resources");
    let ext = app_contents.join("PlugIns/Action.appex");
    let ext_contents = ext.join("Contents");
    let ext_macos = ext_contents.join("MacOS");
    let ext_res = ext_contents.join("Resources");
    for d in [&app_macos, &app_res, &ext_macos, &ext_res] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(app_res.join("S"), b"shared-macos-resource").unwrap();
    fs::write(
        app_macos.join("Host"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();
    fs::write(
        ext_macos.join("Action"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();
    fs::write(
        app_contents.join("Info.plist"),
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>io.test.macos.host</string><key>CFBundleExecutable</key><string>Host</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>",
    )
    .unwrap();
    fs::write(
        ext_contents.join("Info.plist"),
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>io.test.macos.host.action</string><key>CFBundleExecutable</key><string>Action</string><key>CFBundlePackageType</key><string>XPC!</string></dict></plist>",
    )
    .unwrap();

    // `Host.app/Contents/PlugIns/Action.appex/Contents/Resources/S -> ../../../../Resources/S`
    // resolves to `Host.app/Contents/Resources/S`, inside `Host.app`.
    std::os::unix::fs::symlink("../../../../Resources/S", ext_res.join("S")).unwrap();

    let signed_count = sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc)
        .expect("macOS-layout appex symlink confined inside Host.app must sign cleanly");
    assert_eq!(signed_count, 2);
    verify_signature_pure(&app)
        .expect("macOS-layout host app verification must accept confined appex symlink");

    // Standalone verification of Action.appex without enclosing Host.app still fails closed.
    assert!(verify_signature_pure(&ext)
        .unwrap_err()
        .to_string()
        .contains("escapes bundle root"));

    // Escaping past Host.app (`../../../../../../outside`) must fail closed during tree signing.
    std::os::unix::fs::symlink("../../../../../../outside", ext_res.join("Escape")).unwrap();
    let err = sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc)
        .expect_err("macOS-layout appex symlink escaping Host.app must fail closed");
    assert!(
        format!("{err:#}").contains("escapes bundle root")
            || format!("{err:#}").contains("is not signed"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn universal_fat64_macho_signs_verifies_and_rejects_cross_slice_identity_or_adhoc_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let x86_slice = synth_macho_64(0x0100_0007, MH_EXECUTE);
    let arm_slice = synth_macho_64(0x0100_000c, MH_EXECUTE);
    let off0 = 0x4000usize;
    let off1 = align_up(off0 + x86_slice.len(), 0x4000);
    let mut fat64 = vec![0u8; off1 + arm_slice.len()];
    fat64[0..4].copy_from_slice(&FAT_MAGIC_64.to_be_bytes());
    fat64[4..8].copy_from_slice(&2u32.to_be_bytes());
    // fat_arch_64 entry 0 (32 bytes): x86_64
    fat64[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat64[12..16].copy_from_slice(&3u32.to_be_bytes());
    fat64[16..24].copy_from_slice(&(off0 as u64).to_be_bytes());
    fat64[24..32].copy_from_slice(&(x86_slice.len() as u64).to_be_bytes());
    fat64[32..36].copy_from_slice(&14u32.to_be_bytes());
    // fat_arch_64 entry 1 (32 bytes): arm64
    fat64[40..44].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    fat64[44..48].copy_from_slice(&0u32.to_be_bytes());
    fat64[48..56].copy_from_slice(&(off1 as u64).to_be_bytes());
    fat64[56..64].copy_from_slice(&(arm_slice.len() as u64).to_be_bytes());
    fat64[64..68].copy_from_slice(&14u32.to_be_bytes());
    fat64[off0..off0 + x86_slice.len()].copy_from_slice(&x86_slice);
    fat64[off1..off1 + arm_slice.len()].copy_from_slice(&arm_slice);

    let fat64_path = tmp.path().join("Universal64Bin");
    fs::write(&fat64_path, &fat64).unwrap();
    let mut ent = Dictionary::new();
    ent.insert("get-task-allow".into(), Value::Boolean(true));
    sign_single_item_pure(&fat64_path, "TEAMF64", Some(ent), &cached_p256_material()).unwrap();

    let signed_raw = fs::read(&fat64_path).unwrap();
    assert_eq!(
        u32::from_be_bytes(signed_raw[0..4].try_into().unwrap()),
        FAT_MAGIC_64
    );
    let rep = verify_signature_pure(&fat64_path).unwrap();
    assert!(rep.valid);
    assert!(!rep.adhoc);
    assert!(rep.has_entitlements);
    assert_eq!(rep.code_slots_verified, 10);

    // Splicing an ad-hoc / mismatched-identity `arm64` slice 1 behind a valid CMS-signed `x86_64` slice 0 MUST fail!
    let s0_signed = sign_macho_bytes(
        &x86_slice,
        &PureSignOptions {
            identifier: "com.acme.good".into(),
            team_id: "TEAMGOOD".into(),
            entitlements: None,
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: cached_p256_material(),
        },
    )
    .unwrap();
    let s1_adhoc = sign_macho_bytes(
        &arm_slice,
        &PureSignOptions {
            identifier: "com.acme.good".into(),
            team_id: "TEAMGOOD".into(),
            entitlements: None,
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: SigningMaterial::AdHoc,
        },
    )
    .unwrap();
    let m_off0 = 0x4000usize;
    let m_off1 = align_up(m_off0 + s0_signed.len(), 0x4000);
    let mut mixed_fat = vec![0u8; m_off1 + s1_adhoc.len()];
    mixed_fat[0..4].copy_from_slice(&FAT_MAGIC_64.to_be_bytes());
    mixed_fat[4..8].copy_from_slice(&2u32.to_be_bytes());
    mixed_fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    mixed_fat[16..24].copy_from_slice(&(m_off0 as u64).to_be_bytes());
    mixed_fat[24..32].copy_from_slice(&(s0_signed.len() as u64).to_be_bytes());
    mixed_fat[32..36].copy_from_slice(&14u32.to_be_bytes());
    mixed_fat[40..44].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    mixed_fat[48..56].copy_from_slice(&(m_off1 as u64).to_be_bytes());
    mixed_fat[56..64].copy_from_slice(&(s1_adhoc.len() as u64).to_be_bytes());
    mixed_fat[64..68].copy_from_slice(&14u32.to_be_bytes());
    mixed_fat[m_off0..m_off0 + s0_signed.len()].copy_from_slice(&s0_signed);
    mixed_fat[m_off1..m_off1 + s1_adhoc.len()].copy_from_slice(&s1_adhoc);

    let mixed_path = tmp.path().join("MixedFat64");
    fs::write(&mixed_path, &mixed_fat).unwrap();
    let err_mixed = verify_signature_pure(&mixed_path).unwrap_err();
    assert!(
        err_mixed.to_string().contains("adhoc flag"),
        "got: {err_mixed}"
    );
}

#[test]
fn nested_code_seal_must_name_a_slice_and_its_cdhash_requirement_every_slice() {
    let arm = vec![0xaa; 32];
    let x86 = vec![0xbb; 32];
    let slices = [x86.clone(), arm.clone()];
    let h = |b: &[u8]| hex::encode(&b[..20]);
    let both = format!("cdhash H\"{}\" or cdhash H\"{}\"", h(&arm), h(&x86));
    // codesign's own form: cdhash key = arm64 slice, requirement names both.
    check_nested_code_seal("Helpers/a", &arm[..20], Some(&both), &slices).unwrap();
    // The key may name any slice.
    check_nested_code_seal("Helpers/a", &x86[..20], Some(&both), &slices).unwrap();
    // A requirement naming one slice of a universal binary is rejected.
    let only_x86 = format!("cdhash H\"{}\"", h(&x86));
    let err = check_nested_code_seal("Helpers/a", &x86[..20], Some(&only_x86), &slices)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Helpers/a") && err.contains("slice 1"),
        "{err}"
    );
    // A key naming no slice is a mismatch.
    let err = check_nested_code_seal("Helpers/a", &[0xcc; 20], Some(&both), &slices)
        .unwrap_err()
        .to_string();
    assert!(err.contains("cdhash mismatch"), "{err}");
    assert!(check_nested_code_seal("Helpers/a", &[], None, &slices).is_err());
    // Designated (identifier-based) requirements are not cdhash lists and are not re-evaluated.
    check_nested_code_seal(
        "Frameworks/K.framework",
        &arm[..20],
        Some("identifier \"com.example.k\" and anchor apple generic"),
        &slices,
    )
    .unwrap();
    assert_eq!(cdhash_only_requirement(&both).map(|v| v.len()), Some(2));
    assert!(cdhash_only_requirement("cdhash H\"zz\"").is_none());
    assert!(cdhash_only_requirement("identifier \"x\" or cdhash H\"aa\"").is_none());
}

#[test]
fn broken_app_appex_framework_bundles_refuse_signing_and_verification() {
    let tmp = tempfile::tempdir().unwrap();

    // 1) Exact Backyard Birds partial .app repro: only empty Frameworks/ and PlugIns/ dirs,
    // no Info.plist and no main Mach-O executable.
    let partial_app = tmp.path().join("Backyard Birds.app");
    fs::create_dir_all(partial_app.join("Frameworks")).unwrap();
    fs::create_dir_all(partial_app.join("PlugIns")).unwrap();

    let err_tree = sign_app_tree_pure(&partial_app, "", &BTreeMap::new(), &SigningMaterial::AdHoc)
        .expect_err("signing partial .app missing Info.plist and executable must fail");
    assert!(
        format!("{err_tree:#}").contains("Info.plist"),
        "unexpected error: {err_tree:#}"
    );
    assert!(
        !partial_app.join("_CodeSignature").exists(),
        "failed sign must not create _CodeSignature"
    );

    let err_preserve = sign_app_tree_preserving_entitlements(
        &partial_app,
        "",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .expect_err("sign_app_tree_preserving_entitlements on partial .app must fail");
    assert!(
        format!("{err_preserve:#}").contains("Info.plist"),
        "unexpected error: {err_preserve:#}"
    );
    assert!(!partial_app.join("_CodeSignature").exists());

    let err_single = sign_single_item_pure(&partial_app, "", None, &SigningMaterial::AdHoc)
        .expect_err("sign_single_item_pure on partial .app must fail");
    assert!(
        format!("{err_single:#}").contains("Info.plist"),
        "unexpected error: {err_single:#}"
    );
    assert!(!partial_app.join("_CodeSignature").exists());
    assert!(
        verify_signature_pure(&partial_app).is_err(),
        "verifying partial .app missing Info.plist must fail"
    );

    // 2) Even if a broken .app has synthetic 0-code-slot _CodeSignature blobs written onto it
    // (matching the pre-fix bug output), verify_signature_pure must still refuse it!
    let forged_app = tmp.path().join("ForgedEmpty.app");
    fs::create_dir_all(forged_app.join("_CodeSignature")).unwrap();
    let cr_xml = build_bundle_code_resources_xml(&forged_app, &forged_app, &[], false).unwrap();
    let req_blob = build_requirements_blob("ForgedEmpty", true, false);
    let special = [
        [0u8; 32],
        Sha256::digest(&req_blob).into(),
        Sha256::digest(&cr_xml).into(),
    ];
    let cd = build_code_directory(
        &[],
        12,
        "ForgedEmpty",
        "",
        true,
        false,
        0,
        0,
        0,
        0,
        &special,
    );
    let sig_wrap = build_generic_blob(CSMAGIC_BLOBWRAPPER, &[]);
    fs::write(forged_app.join("_CodeSignature/CodeResources"), &cr_xml).unwrap();
    fs::write(forged_app.join("_CodeSignature/CodeDirectory"), &cd).unwrap();
    fs::write(
        forged_app.join("_CodeSignature/CodeRequirements"),
        &req_blob,
    )
    .unwrap();
    fs::write(forged_app.join("_CodeSignature/CodeSignature"), &sig_wrap).unwrap();
    assert!(
        verify_signature_pure(&forged_app).is_err(),
        "verify_signature_pure must refuse 0-code-slot broken .app missing Info.plist"
    );

    // 3) .app / .appex / .framework with Info.plist missing CFBundleExecutable, missing binary,
    // or pointing to a non-Mach-O file must all refuse signing (without creating _CodeSignature)
    // and refuse verification.
    for (bundle_name, macos_contents) in [
        ("BrokenNoExec.app", false),
        ("BrokenMac.app", true),
        ("BrokenExt.appex", false),
        ("BrokenKit.framework", false),
    ] {
        let bdir = tmp.path().join(bundle_name);
        let root = if macos_contents {
            bdir.join("Contents")
        } else {
            bdir.clone()
        };
        fs::create_dir_all(&root).unwrap();

        // 3a) Info.plist present, CFBundleExecutable absent
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.broken".into()),
        );
        write_entitlements_plist_file(&root.join("Info.plist"), &info).unwrap();
        assert!(
            sign_app_tree_pure(&bdir, "", &BTreeMap::new(), &SigningMaterial::AdHoc).is_err(),
            "{bundle_name} without CFBundleExecutable must fail signing"
        );
        assert!(
            !root.join("_CodeSignature").exists(),
            "{bundle_name} must not write _CodeSignature when CFBundleExecutable is missing"
        );

        // Also verify 0-slot forged signature on an Info.plist-only .app/.appex/.framework fails verify
        let info_raw = fs::read(root.join("Info.plist")).unwrap();
        fs::create_dir_all(root.join("_CodeSignature")).unwrap();
        let cr = build_bundle_code_resources_xml(&bdir, &root, &[], macos_contents).unwrap();
        let rq = build_requirements_blob("com.acme.broken", true, false);
        let sp = [
            Sha256::digest(&info_raw).into(),
            Sha256::digest(&rq).into(),
            Sha256::digest(&cr).into(),
        ];
        let cd0 =
            build_code_directory(&[], 12, "com.acme.broken", "", true, false, 0, 0, 0, 0, &sp);
        fs::write(root.join("_CodeSignature/CodeResources"), &cr).unwrap();
        fs::write(root.join("_CodeSignature/CodeDirectory"), &cd0).unwrap();
        fs::write(root.join("_CodeSignature/CodeRequirements"), &rq).unwrap();
        fs::write(
            root.join("_CodeSignature/CodeSignature"),
            build_generic_blob(CSMAGIC_BLOBWRAPPER, &[]),
        )
        .unwrap();
        assert!(
            verify_signature_pure(&bdir).is_err(),
            "{bundle_name} with 0 code slots and no CFBundleExecutable must fail verify"
        );
        fs::remove_dir_all(root.join("_CodeSignature")).unwrap();

        // 3b) CFBundleExecutable declared, but file does not exist
        info.insert("CFBundleExecutable".into(), Value::String("MainBin".into()));
        write_entitlements_plist_file(&root.join("Info.plist"), &info).unwrap();
        assert!(
            sign_app_tree_pure(&bdir, "", &BTreeMap::new(), &SigningMaterial::AdHoc).is_err(),
            "{bundle_name} with missing executable file must fail signing"
        );
        assert!(!root.join("_CodeSignature").exists());
        assert!(verify_signature_pure(&bdir).is_err());

        // 3c) CFBundleExecutable exists, but is NOT a Mach-O binary
        let exec_path = if macos_contents {
            fs::create_dir_all(root.join("MacOS")).unwrap();
            root.join("MacOS/MainBin")
        } else {
            root.join("MainBin")
        };
        fs::write(&exec_path, b"#!/bin/sh\necho not-a-macho\n").unwrap();
        assert!(
            sign_app_tree_pure(&bdir, "", &BTreeMap::new(), &SigningMaterial::AdHoc).is_err(),
            "{bundle_name} with non-Mach-O executable must fail signing"
        );
        assert!(!root.join("_CodeSignature").exists());
        assert!(verify_signature_pure(&bdir).is_err());
    }
}

fn synth_bsd_ar_archive(member_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(68 + member_payload.len() + 1);
    out.extend_from_slice(b"!<arch>\n");
    let name = format!("{:<16}", "stub.o");
    let date = format!("{:<12}", "1700000000");
    let uid = format!("{:<6}", "501");
    let gid = format!("{:<6}", "20");
    let mode = format!("{:<8}", "100644");
    let size = format!("{:<10}", member_payload.len());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(date.as_bytes());
    out.extend_from_slice(uid.as_bytes());
    out.extend_from_slice(gid.as_bytes());
    out.extend_from_slice(mode.as_bytes());
    out.extend_from_slice(size.as_bytes());
    out.extend_from_slice(b"`\n");
    assert_eq!(out.len(), 68);
    out.extend_from_slice(member_payload);
    if member_payload.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn synth_fat_ar_archive(slices: &[(&[u8], u32, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let header_end = 8 + slices.len() * 20;
    let mut cur_off = (header_end + 7) & !7;
    let mut offsets = Vec::with_capacity(slices.len());
    for (data, cpu, sub) in slices {
        out.extend_from_slice(&cpu.to_be_bytes());
        out.extend_from_slice(&sub.to_be_bytes());
        out.extend_from_slice(&(cur_off as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&3u32.to_be_bytes()); // align = 8
        offsets.push(cur_off);
        cur_off = (cur_off + data.len() + 7) & !7;
    }
    for ((data, _, _), off) in slices.iter().zip(offsets) {
        if out.len() < off {
            out.resize(off, 0);
        }
        out.extend_from_slice(data);
    }
    out
}

#[test]
fn static_ar_archive_framework_signs_verifies_and_preserves_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let thin_ar = synth_bsd_ar_archive(&vec![0xABu8; 6000]); // >4 KiB to exercise page_shift=0
    let fat_ar = synth_fat_ar_archive(&[
        (&synth_bsd_ar_archive(&[0x11u8; 128]), 0x0100_0007, 3),
        (&synth_bsd_ar_archive(&[0x22u8; 256]), CPU_TYPE_ARM64, 0),
    ]);
    let macho =
        synth_macho_64_with_size_and_build_version(CPU_TYPE_ARM64, MH_EXECUTE, 0x4000, None, 0x400);

    // 1) Classifier checks
    let probe = |name: &str, bytes: &[u8]| -> PathBuf {
        let p = tmp.path().join(name);
        fs::write(&p, bytes).unwrap();
        p
    };
    assert!(is_static_ar_archive_file(&probe("thin.a", &thin_ar)));
    assert!(is_static_ar_archive_file(&probe("fat.a", &fat_ar)));
    assert!(!is_static_ar_archive_file(&probe("empty.a", &[])));
    assert!(!is_static_ar_archive_file(&probe(
        "garbage.a",
        b"not a binary"
    )));
    assert!(!is_static_ar_archive_file(&probe(
        "script.a",
        b"#!/bin/sh\necho hi\n"
    )));
    assert!(!is_static_ar_archive_file(&probe(
        "magic_only.a",
        b"!<arch>\n"
    )));
    assert!(!is_static_ar_archive_file(&probe(
        "fake_ar.a",
        &[b"!<arch>\n".as_slice(), &[b'X'; 80]].concat()
    )));
    assert!(!is_static_ar_archive_file(&probe("macho.bin", &macho)));
    assert!(is_signable_macho_file(&tmp.path().join("macho.bin")));
    let mut java_class = vec![0u8; 128];
    java_class[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    java_class[4..8].copy_from_slice(&0x0000_003du32.to_be_bytes()); // Java 17
    assert!(!is_static_ar_archive_file(&probe(
        "Hello.class",
        &java_class
    )));

    // 2) Flat iOS .app with thin & universal static .framework signs cleanly (AdHoc & P-256 CMS)
    for (label, mat) in [
        ("adhoc", SigningMaterial::AdHoc),
        ("p256", cached_p256_material()),
    ] {
        let app = tmp.path().join(format!("FlatAr_{label}.app"));
        fs::create_dir_all(app.join("Frameworks/StaticThin.framework")).unwrap();
        fs::create_dir_all(app.join("Frameworks/StaticFat.framework")).unwrap();
        fs::write(app.join("HostApp"), &macho).unwrap();
        let mut app_info = Dictionary::new();
        app_info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.flatar".into()),
        );
        app_info.insert("CFBundleExecutable".into(), Value::String("HostApp".into()));
        app_info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
        write_entitlements_plist_file(&app.join("Info.plist"), &app_info).unwrap();

        for (fw_name, bytes) in [
            ("StaticThin", thin_ar.as_slice()),
            ("StaticFat", fat_ar.as_slice()),
        ] {
            let fw = app.join("Frameworks").join(format!("{fw_name}.framework"));
            fs::write(fw.join(fw_name), bytes).unwrap();
            fs::write(fw.join("extra.txt"), b"resource-file").unwrap();
            let mut fw_info = Dictionary::new();
            fw_info.insert(
                "CFBundleIdentifier".into(),
                Value::String(format!("com.acme.{fw_name}")),
            );
            fw_info.insert("CFBundleExecutable".into(), Value::String(fw_name.into()));
            fw_info.insert("CFBundlePackageType".into(), Value::String("FMWK".into()));
            write_entitlements_plist_file(&fw.join("Info.plist"), &fw_info).unwrap();
        }

        let count = sign_app_tree_pure(&app, "TEAMAR", &BTreeMap::new(), &mat).unwrap();
        assert_eq!(count, 3, "must sign both static frameworks plus root .app");

        let app_rep = verify_signature_pure(&app).unwrap();
        assert!(app_rep.valid);
        for fw_name in ["StaticThin", "StaticFat"] {
            let fw = app.join("Frameworks").join(format!("{fw_name}.framework"));
            let rep = verify_signature_pure(&fw).unwrap();
            assert!(rep.valid);
            assert_eq!(rep.code_slots_verified, 1, "unpaged single-slot hash");
            assert_eq!(rep.adhoc, label == "adhoc");
            let sig_raw = fs::read(fw.join("_CodeSignature/CodeSignature")).unwrap();
            if label == "adhoc" {
                assert!(
                    sig_raw.is_empty(),
                    "detached ad-hoc CodeSignature must be 0 bytes"
                );
            } else {
                assert_eq!(
                    sig_raw.first().copied(),
                    Some(0x30),
                    "detached CMS CodeSignature must be raw ASN.1 DER SEQUENCE, not BlobWrapper"
                );
            }
        }

        // Tampering 1 byte of the static archive fails both framework and parent .app verification.
        let thin_bin = app.join("Frameworks/StaticThin.framework/StaticThin");
        let mut tampered = fs::read(&thin_bin).unwrap();
        *tampered.last_mut().unwrap() ^= 0x01;
        fs::write(&thin_bin, &tampered).unwrap();
        assert!(verify_signature_pure(&app.join("Frameworks/StaticThin.framework")).is_err());
        assert!(verify_signature_pure(&app).is_err());
    }

    // 3) macOS Contents/ .app with flat + versioned static frameworks & Hardened Runtime
    let mac_app = tmp.path().join("MacAr.app");
    let c = mac_app.join("Contents");
    fs::create_dir_all(c.join("MacOS")).unwrap();
    fs::write(c.join("MacOS/MacAr"), &macho).unwrap();
    let mut mac_info = Dictionary::new();
    mac_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.macar".into()),
    );
    mac_info.insert("CFBundleExecutable".into(), Value::String("MacAr".into()));
    mac_info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
    write_entitlements_plist_file(&c.join("Info.plist"), &mac_info).unwrap();

    let flat_fw = c.join("Frameworks/FlatAr.framework");
    fs::create_dir_all(&flat_fw).unwrap();
    fs::write(flat_fw.join("FlatAr"), &thin_ar).unwrap();
    let mut flat_info = Dictionary::new();
    flat_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.flatar.fw".into()),
    );
    flat_info.insert("CFBundleExecutable".into(), Value::String("FlatAr".into()));
    flat_info.insert("CFBundlePackageType".into(), Value::String("FMWK".into()));
    write_entitlements_plist_file(&flat_fw.join("Info.plist"), &flat_info).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ver_fw = c.join("Frameworks/VerAr.framework");
        let va = ver_fw.join("Versions/A");
        fs::create_dir_all(va.join("Resources")).unwrap();
        fs::write(va.join("VerAr"), &fat_ar).unwrap();
        let mut ver_info = Dictionary::new();
        ver_info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.verar.fw".into()),
        );
        ver_info.insert("CFBundleExecutable".into(), Value::String("VerAr".into()));
        ver_info.insert("CFBundlePackageType".into(), Value::String("FMWK".into()));
        write_entitlements_plist_file(&va.join("Resources/Info.plist"), &ver_info).unwrap();
        symlink("A", ver_fw.join("Versions/Current")).unwrap();
        symlink("Versions/Current/VerAr", ver_fw.join("VerAr")).unwrap();
        symlink("Versions/Current/Resources", ver_fw.join("Resources")).unwrap();
    }

    let hr = SignSettings {
        hardened_runtime: true,
        runtime_version_packed: Some(0x000d_0000),
    };
    sign_app_tree_with_settings(&mac_app, "", &BTreeMap::new(), &SigningMaterial::AdHoc, &hr)
        .unwrap();
    assert!(verify_signature_pure(&mac_app).unwrap().valid);
    assert!(verify_signature_pure(&flat_fw).unwrap().hardened_runtime);

    // 4) Guard preservation: top-level .app and nested .appex with an ar archive MUST fail!
    for bundle_name in ["TopAr.app", "NestedAr.appex"] {
        let b = tmp.path().join(bundle_name);
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("MainBin"), &thin_ar).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.badar".into()),
        );
        info.insert("CFBundleExecutable".into(), Value::String("MainBin".into()));
        write_entitlements_plist_file(&b.join("Info.plist"), &info).unwrap();
        assert!(
            sign_app_tree_pure(&b, "", &BTreeMap::new(), &SigningMaterial::AdHoc).is_err(),
            "{bundle_name} with ar archive main executable must be rejected"
        );
        assert!(!b.join("_CodeSignature").exists());
    }

    // 5) Guard preservation: garbage / zero-byte / fake-ar / missing-exec / missing-Info.plist
    // nested frameworks MUST STILL fail signing without writing _CodeSignature anywhere.
    for (case, has_info, exec_bytes) in [
        ("NoInfo", false, Some(thin_ar.as_slice())),
        ("MissingExec", true, None),
        ("ZeroExec", true, Some(&[][..])),
        ("GarbageExec", true, Some(b"not a binary".as_slice())),
        (
            "FakeArExec",
            true,
            Some(b"!<arch>\nnot-a-valid-ar-header-at-all".as_slice()),
        ),
    ] {
        let app = tmp.path().join(format!("Reject_{case}.app"));
        fs::create_dir_all(app.join("Frameworks/Bad.framework")).unwrap();
        fs::write(app.join("Host"), &macho).unwrap();
        let mut app_info = Dictionary::new();
        app_info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.reject".into()),
        );
        app_info.insert("CFBundleExecutable".into(), Value::String("Host".into()));
        write_entitlements_plist_file(&app.join("Info.plist"), &app_info).unwrap();

        let fw = app.join("Frameworks/Bad.framework");
        if has_info {
            let mut fw_info = Dictionary::new();
            fw_info.insert(
                "CFBundleIdentifier".into(),
                Value::String("com.acme.bad".into()),
            );
            fw_info.insert("CFBundleExecutable".into(), Value::String("Bad".into()));
            write_entitlements_plist_file(&fw.join("Info.plist"), &fw_info).unwrap();
        }
        if let Some(bytes) = exec_bytes {
            fs::write(fw.join("Bad"), bytes).unwrap();
        }
        assert!(
            sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).is_err(),
            "nested framework case {case} must be rejected"
        );
        assert!(!app.join("_CodeSignature").exists());
        assert!(!fw.join("_CodeSignature").exists());
    }
}

/// Build a synthetic CodeDirectory blob (v0x20400) for either SHA-1 (`hashSize=20, hashType=1`)
/// or SHA-256 (`hashSize=32, hashType=2`) covering `code_bytes` (`0..cs_off`) and optional
/// special slots `-2` (Requirements) and `-5` (XML Entitlements).
fn synth_code_directory(
    hash_type: CodeDirectoryHashType,
    code_bytes: &[u8],
    ident: &str,
    team_id: &str,
    flags: u32,
    req_blob: Option<&[u8]>,
    ent_blob: Option<&[u8]>,
) -> Vec<u8> {
    let hsize = hash_type.hash_len();
    let page_shift: u8 = 12; // 4096-byte pages
    let page_sz = 1usize << page_shift;
    let code_limit = code_bytes.len();
    let n_code = code_limit.div_ceil(page_sz);
    let n_special: usize = if ent_blob.is_some() {
        5
    } else if req_blob.is_some() {
        2
    } else {
        0
    };

    let header_len = 88usize; // v0x20400 header
    let ident_off = header_len;
    let team_off = if team_id.is_empty() {
        0usize
    } else {
        ident_off + ident.len() + 1
    };
    let strings_end = if team_id.is_empty() {
        ident_off + ident.len() + 1
    } else {
        team_off + team_id.len() + 1
    };
    let special_start = strings_end;
    let hash_off = special_start + n_special * hsize;
    let total_len = hash_off + n_code * hsize;

    let mut cd = vec![0u8; total_len];
    cd[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd[4..8].copy_from_slice(&(total_len as u32).to_be_bytes());
    cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    cd[12..16].copy_from_slice(&flags.to_be_bytes());
    cd[16..20].copy_from_slice(&(hash_off as u32).to_be_bytes());
    cd[20..24].copy_from_slice(&(ident_off as u32).to_be_bytes());
    cd[24..28].copy_from_slice(&(n_special as u32).to_be_bytes());
    cd[28..32].copy_from_slice(&(n_code as u32).to_be_bytes());
    cd[32..36].copy_from_slice(&(code_limit as u32).to_be_bytes());
    cd[36] = hsize as u8;
    cd[37] = match hash_type {
        CodeDirectoryHashType::Sha1 => 1,
        CodeDirectoryHashType::Sha256 => 2,
    };
    cd[39] = page_shift;
    cd[48..52].copy_from_slice(&(team_off as u32).to_be_bytes());
    cd[ident_off..ident_off + ident.len()].copy_from_slice(ident.as_bytes());
    if !team_id.is_empty() {
        cd[team_off..team_off + team_id.len()].copy_from_slice(team_id.as_bytes());
    }
    if let Some(rb) = req_blob {
        let d = hash_type.digest(rb);
        let s = hash_off - 2 * hsize;
        cd[s..s + hsize].copy_from_slice(&d);
    }
    if let Some(eb) = ent_blob {
        let d = hash_type.digest(eb);
        let s = hash_off - 5 * hsize;
        cd[s..s + hsize].copy_from_slice(&d);
    }
    for i in 0..n_code {
        let start = i * page_sz;
        let end = (start + page_sz).min(code_limit);
        let d = hash_type.digest(&code_bytes[start..end]);
        let dst = hash_off + i * hsize;
        cd[dst..dst + hsize].copy_from_slice(&d);
    }
    cd
}

/// Build a synthetic CMS `SignedData` with SHA-256 `digestAlgorithm`, `messageDigest` over
/// `primary_cd`, and configurable Apple Hash Agility V2 (`1.2.840.113635.100.9.2`) and/or V1
/// (`1.2.840.113635.100.9.1`) attributes.
fn synth_dual_cd_cms(
    primary_cd: &[u8],
    v2_entries: Option<&[(&[u8], Vec<u8>)]>,
    v1_cdhashes_20: Option<&[Vec<u8>]>,
    cert_der: &[u8],
    key: &CodeSignPrivateKey,
) -> Vec<u8> {
    use crate::der_cms::{der_int_i64, der_octet, der_seq, der_set_sorted, der_tlv};
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;

    let meta = extract_x509_meta(cert_der).unwrap();
    let cd_sha256: [u8; 32] = Sha256::digest(primary_cd).into();
    let oid_pkcs7_data = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    let oid_pkcs7_signed_data = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let oid_sha256 = der_tlv(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    );

    let mut attrs = vec![
        der_seq(&[
            der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03],
            ),
            der_set_sorted(vec![oid_pkcs7_data.clone()]),
        ]),
        der_seq(&[
            der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04],
            ),
            der_set_sorted(vec![der_octet(&cd_sha256)]),
        ]),
    ];
    if let Some(entries) = v2_entries {
        let seqs: Vec<Vec<u8>> = entries
            .iter()
            .map(|(oid, digest)| der_seq(&[der_tlv(0x06, oid), der_octet(digest)]))
            .collect();
        attrs.push(der_seq(&[
            der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x02],
            ),
            der_set_sorted(seqs),
        ]));
    }
    if let Some(hashes) = v1_cdhashes_20 {
        let mut items = String::new();
        for h in hashes {
            items.push_str(&format!("\t\t<data>{}</data>\n", B64_STD.encode(h)));
        }
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>cdhashes</key>\n\t<array>\n{items}\t</array>\n</dict>\n</plist>\n"
        );
        attrs.push(der_seq(&[
            der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x01],
            ),
            der_set_sorted(vec![der_octet(xml.as_bytes())]),
        ]));
    }
    let signed_attrs_set = der_set_sorted(attrs);
    let raw_sig = key.sign_der_bytes(&signed_attrs_set);
    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xa0;

    let alg_sha256 = der_seq(&[oid_sha256, vec![0x05, 0x00]]);
    let signer_info = der_seq(&[
        der_int_i64(1),
        der_seq(&[meta.issuer_tlv, meta.serial_tlv]),
        alg_sha256.clone(),
        signed_attrs_implicit,
        key.signature_algorithm_der(),
        der_octet(&raw_sig),
    ]);
    let signed_data = der_seq(&[
        der_int_i64(1),
        der_set_sorted(vec![alg_sha256]),
        der_seq(&[oid_pkcs7_data]),
        der_tlv(0xa0, cert_der),
        der_set_sorted(vec![signer_info]),
    ]);
    der_seq(&[oid_pkcs7_signed_data, der_tlv(0xa0, &signed_data)])
}

/// Replace the `LC_CODE_SIGNATURE` SuperBlob of an already-signed synthetic thin Mach-O.
fn rebuild_macho_with_superblob(signed_base: &[u8], slots: &[(u32, Vec<u8>)]) -> Vec<u8> {
    // Locate LC_CODE_SIGNATURE dataoff and rebuild SuperBlob at cs_off
    let ncmds = u32::from_le_bytes(signed_base[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut cs_cmd_off = None;
    let mut linkedit_cmd_off = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(signed_base[off..off + 4].try_into().unwrap());
        let cmdsize =
            u32::from_le_bytes(signed_base[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == LC_CODE_SIGNATURE {
            cs_cmd_off = Some(off);
        } else if cmd == LC_SEGMENT_64 && &signed_base[off + 8..off + 18] == b"__LINKEDIT" {
            linkedit_cmd_off = Some(off);
        }
        off += cmdsize;
    }
    let cs_cmd = cs_cmd_off.expect("LC_CODE_SIGNATURE present");
    let cs_off =
        u32::from_le_bytes(signed_base[cs_cmd + 8..cs_cmd + 12].try_into().unwrap()) as usize;

    let hdr_sz = 12 + slots.len() * 8;
    let total_sb: usize = hdr_sz + slots.iter().map(|(_, b)| b.len()).sum::<usize>();
    let mut sb = Vec::with_capacity(total_sb);
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(&(total_sb as u32).to_be_bytes());
    sb.extend_from_slice(&(slots.len() as u32).to_be_bytes());
    let mut cur = hdr_sz;
    for (stype, b) in slots {
        sb.extend_from_slice(&stype.to_be_bytes());
        sb.extend_from_slice(&(cur as u32).to_be_bytes());
        cur += b.len();
    }
    for (_, b) in slots {
        sb.extend_from_slice(b);
    }

    let mut out = signed_base[..cs_off].to_vec();
    // Patch LC_CODE_SIGNATURE datasize & __LINKEDIT filesize/vmsize BEFORE hashing? No —
    // caller passes a base whose LC_CODE_SIGNATURE datasize matches sb.len() if needed, or
    // we patch it first and recompute CDs! Here we reserve a fixed padded SuperBlob length.
    out.extend_from_slice(&sb);
    let new_len = out.len();
    out[cs_cmd + 12..cs_cmd + 16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
    if let Some(le) = linkedit_cmd_off {
        let fileoff = u64::from_le_bytes(out[le + 40..le + 48].try_into().unwrap()) as usize;
        let new_fsz = (new_len - fileoff) as u64;
        let new_vsz = align_up_u64(new_fsz.max(0x4000), 0x4000);
        out[le + 32..le + 40].copy_from_slice(&new_vsz.to_le_bytes());
        out[le + 48..le + 56].copy_from_slice(&new_fsz.to_le_bytes());
    }
    out
}

#[test]
fn dual_code_directory_sha1_primary_and_sha256_alternate_verifies_and_rejects_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_path = tmp.path().join("DualCD");
    // Use sign_single_item_pure once to lay out a valid Mach-O with LC_CODE_SIGNATURE
    fs::write(&bin_path, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&bin_path, "TEAMDUAL01", None, &SigningMaterial::AdHoc).unwrap();
    let base_macho = fs::read(&bin_path).unwrap();

    let req_blob = build_requirements_blob("com.acme.dualcd", false, false);
    let ent_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>get-task-allow</key><true/></dict></plist>";
    let ent_blob = build_generic_blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, ent_xml);

    // Helper to assemble a consistent Mach-O with fixed-size SuperBlob (2-pass because
    // LC_CODE_SIGNATURE datasize & __LINKEDIT filesize live in page 0!)
    let build_dual_macho = |key: &CodeSignPrivateKey,
                            cert: &[u8],
                            include_v2: bool,
                            include_v1: bool,
                            alt_ident_override: Option<&str>,
                            corrupt_v2_alt: bool|
     -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        // Find cs_off
        let ncmds = u32::from_le_bytes(base_macho[16..20].try_into().unwrap()) as usize;
        let mut off = 32usize;
        let mut cs_off = 0usize;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(base_macho[off..off + 4].try_into().unwrap());
            let cmdsize =
                u32::from_le_bytes(base_macho[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == LC_CODE_SIGNATURE {
                cs_off =
                    u32::from_le_bytes(base_macho[off + 8..off + 12].try_into().unwrap()) as usize;
                break;
            }
            off += cmdsize;
        }
        // Pass 1: estimate SuperBlob size using dummy CMS of fixed padded size (4096 bytes)
        let cms_slot_size = 4096usize;
        let dummy_cd1 = synth_code_directory(
            CodeDirectoryHashType::Sha1,
            &base_macho[..cs_off],
            "com.acme.dualcd",
            "TEAMDUAL01",
            0,
            Some(&req_blob),
            Some(&ent_blob),
        );
        let dummy_cd2 = synth_code_directory(
            CodeDirectoryHashType::Sha256,
            &base_macho[..cs_off],
            alt_ident_override.unwrap_or("com.acme.dualcd"),
            "TEAMDUAL01",
            0,
            Some(&req_blob),
            Some(&ent_blob),
        );
        let placeholder_cms = build_generic_blob(CSMAGIC_BLOBWRAPPER, &vec![0u8; cms_slot_size]);
        let patched = rebuild_macho_with_superblob(
            &base_macho,
            &[
                (CSSLOT_CODEDIRECTORY, dummy_cd1),
                (CSSLOT_REQUIREMENTS, req_blob.clone()),
                (CSSLOT_ENTITLEMENTS, ent_blob.clone()),
                (CSSLOT_ALTERNATE_CODEDIRECTORIES, dummy_cd2),
                (CSSLOT_SIGNATURESLOT, placeholder_cms),
            ],
        );
        // Pass 2: hash the FINAL patched header bytes `patched[..cs_off]` into both CDs!
        let cd_sha1 = synth_code_directory(
            CodeDirectoryHashType::Sha1,
            &patched[..cs_off],
            "com.acme.dualcd",
            "TEAMDUAL01",
            0,
            Some(&req_blob),
            Some(&ent_blob),
        );
        let cd_sha256 = synth_code_directory(
            CodeDirectoryHashType::Sha256,
            &patched[..cs_off],
            alt_ident_override.unwrap_or("com.acme.dualcd"),
            "TEAMDUAL01",
            0,
            Some(&req_blob),
            Some(&ent_blob),
        );
        let mut alt_digest = CodeDirectoryHashType::Sha256.digest(&cd_sha256);
        if corrupt_v2_alt {
            alt_digest[0] ^= 0xff;
        }
        let primary_sha1_digest = CodeDirectoryHashType::Sha1.digest(&cd_sha1);
        let v2_vec = vec![
            (
                CodeDirectoryHashType::Sha1.oid_bytes(),
                primary_sha1_digest.clone(),
            ),
            (
                CodeDirectoryHashType::Sha256.oid_bytes(),
                alt_digest.clone(),
            ),
        ];
        let v1_vec = vec![primary_sha1_digest, alt_digest[..20].to_vec()];
        let mut cms_der = synth_dual_cd_cms(
            &cd_sha1,
            include_v2.then_some(v2_vec.as_slice()),
            include_v1.then_some(v1_vec.as_slice()),
            cert,
            key,
        );
        assert!(cms_der.len() <= cms_slot_size);
        cms_der.resize(cms_slot_size, 0); // trailing zero padding as in Mach-O SuperBlob
        let cms_blob = build_generic_blob(CSMAGIC_BLOBWRAPPER, &cms_der);
        let final_bin = rebuild_macho_with_superblob(
            &patched,
            &[
                (CSSLOT_CODEDIRECTORY, cd_sha1.clone()),
                (CSSLOT_REQUIREMENTS, req_blob.clone()),
                (CSSLOT_ENTITLEMENTS, ent_blob.clone()),
                (CSSLOT_ALTERNATE_CODEDIRECTORIES, cd_sha256.clone()),
                (CSSLOT_SIGNATURESLOT, cms_blob),
            ],
        );
        (final_bin, cd_sha1, cd_sha256)
    };

    // 1. Valid dual-CD Mach-O (SHA-1 primary + SHA-256 alternate + CMS V2) with RSA-2048 & P-256
    for key in [
        CodeSignPrivateKey::test_fixture_rsa_2048(0),
        CodeSignPrivateKey::generate_p256(),
    ] {
        let cert = build_self_signed_x509_cert_der(&key, "DualCD Signer", "US").unwrap();
        let (valid_dual, cd_sha1, cd_sha256) =
            build_dual_macho(&key, &cert, true, true, None, false);
        fs::write(&bin_path, &valid_dual).unwrap();
        let rep = verify_signature_pure(&bin_path).unwrap();
        assert!(rep.valid && rep.has_cms && rep.has_entitlements);
        assert_eq!(rep.identifier, "com.acme.dualcd");
        // Preferred cdhash MUST be SHA-256 of the SHA-256 alternate CD (Apple parity!)
        assert_eq!(rep.cdhash_sha256, hex::encode(Sha256::digest(&cd_sha256)));

        // 1a. Tamper a code page hash in SHA-1 primary CD -> FAIL!
        let p0 = valid_dual
            .windows(cd_sha1.len())
            .position(|w| w == cd_sha1.as_slice())
            .unwrap();
        let mut bad_p0 = valid_dual.clone();
        bad_p0[p0 + cd_sha1.len() - 1] ^= 0x01;
        fs::write(&bin_path, &bad_p0).unwrap();
        assert!(verify_signature_pure(&bin_path).is_err());

        // 1b. Tamper a code page hash in SHA-256 alternate CD -> FAIL!
        let p1 = valid_dual
            .windows(cd_sha256.len())
            .position(|w| w == cd_sha256.as_slice())
            .unwrap();
        let mut bad_p1 = valid_dual.clone();
        bad_p1[p1 + cd_sha256.len() - 1] ^= 0x01;
        fs::write(&bin_path, &bad_p1).unwrap();
        assert!(verify_signature_pure(&bin_path).is_err());

        // 1c. Tamper special slot -5 (Entitlements) in SHA-1 primary CD -> FAIL!
        let hash_off_0 = u32::from_be_bytes(cd_sha1[16..20].try_into().unwrap()) as usize;
        let mut bad_s0 = valid_dual.clone();
        bad_s0[p0 + hash_off_0 - 5 * 20] ^= 0x01;
        fs::write(&bin_path, &bad_s0).unwrap();
        assert!(verify_signature_pure(&bin_path).is_err());

        // 1d. Tamper special slot -5 (Entitlements) in SHA-256 alternate CD -> FAIL!
        let hash_off_1 = u32::from_be_bytes(cd_sha256[16..20].try_into().unwrap()) as usize;
        let mut bad_s1 = valid_dual.clone();
        bad_s1[p1 + hash_off_1 - 5 * 32] ^= 0x01;
        fs::write(&bin_path, &bad_s1).unwrap();
        assert!(verify_signature_pure(&bin_path).is_err());

        // 1e. Unsupported hashType (3) or mismatched hashSize/hashType (20/2) in alternate CD -> FAIL!
        let mut bad_ht = valid_dual.clone();
        bad_ht[p1 + 37] = 3;
        fs::write(&bin_path, &bad_ht).unwrap();
        assert!(verify_signature_pure(&bin_path).is_err());
        let mut bad_hs = valid_dual.clone();
        bad_hs[p1 + 36] = 20;
        fs::write(&bin_path, &bad_hs).unwrap();
        assert!(verify_signature_pure(&bin_path).is_err());
    }

    // 2. CMS alternate CDHash binding checks (corrupted V2, stripped V2+V1, V1-only fallback, metadata mismatch)
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "DualCD Binding", "US").unwrap();

    // 2a. Corrupt alternate CDHash in signed CMS V2 -> FAIL!
    let (bad_v2_bin, _, _) = build_dual_macho(&key, &cert, true, false, None, true);
    fs::write(&bin_path, &bad_v2_bin).unwrap();
    let err = verify_signature_pure(&bin_path).unwrap_err();
    assert!(
        format!("{err:#}").contains("1.2.840.113635.100.9.2"),
        "{err:#}"
    );

    // 2b. Unbound alternate CD (neither V2 nor V1 in CMS) -> FAIL!
    let (unbound_bin, _, _) = build_dual_macho(&key, &cert, false, false, None, false);
    fs::write(&bin_path, &unbound_bin).unwrap();
    let err = verify_signature_pure(&bin_path).unwrap_err();
    assert!(format!("{err:#}").contains("unbound"), "{err:#}");

    // 2c. Valid V1-only fallback (when V2 absent) -> PASS; corrupted V1 -> FAIL!
    let (v1_only_ok, _, _) = build_dual_macho(&key, &cert, false, true, None, false);
    fs::write(&bin_path, &v1_only_ok).unwrap();
    assert!(verify_signature_pure(&bin_path).unwrap().valid);
    let (v1_only_bad, _, _) = build_dual_macho(&key, &cert, false, true, None, true);
    fs::write(&bin_path, &v1_only_bad).unwrap();
    assert!(verify_signature_pure(&bin_path).is_err());

    // 2d. Alternate CD metadata (ident) mismatch vs primary CD -> FAIL!
    let (ident_mismatch, _, _) =
        build_dual_macho(&key, &cert, true, true, Some("com.evil.other"), false);
    fs::write(&bin_path, &ident_mismatch).unwrap();
    let err = verify_signature_pure(&bin_path).unwrap_err();
    assert!(format!("{err:#}").contains("mismatches primary"), "{err:#}");

    // 3. Standalone SHA-1 ad-hoc Mach-O (hashSize=20, hashType=1) -> PASS, page tamper -> FAIL
    let ncmds = u32::from_le_bytes(base_macho[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut cs_off = 0usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(base_macho[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(base_macho[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == LC_CODE_SIGNATURE {
            cs_off = u32::from_le_bytes(base_macho[off + 8..off + 12].try_into().unwrap()) as usize;
            break;
        }
        off += cmdsize;
    }
    let dummy_sha1 = synth_code_directory(
        CodeDirectoryHashType::Sha1,
        &base_macho[..cs_off],
        "com.acme.sha1only",
        "",
        CS_ADHOC,
        None,
        None,
    );
    let p_sha1 = rebuild_macho_with_superblob(&base_macho, &[(CSSLOT_CODEDIRECTORY, dummy_sha1)]);
    let real_sha1 = synth_code_directory(
        CodeDirectoryHashType::Sha1,
        &p_sha1[..cs_off],
        "com.acme.sha1only",
        "",
        CS_ADHOC,
        None,
        None,
    );
    let final_sha1 =
        rebuild_macho_with_superblob(&p_sha1, &[(CSSLOT_CODEDIRECTORY, real_sha1.clone())]);
    fs::write(&bin_path, &final_sha1).unwrap();
    let rep = verify_signature_pure(&bin_path).unwrap();
    assert!(rep.valid && rep.adhoc);
    assert_eq!(rep.cdhash_sha256, hex::encode(Sha1::digest(&real_sha1)));
    let mut tampered_sha1 = final_sha1;
    tampered_sha1[0x1000] ^= 0xff;
    fs::write(&bin_path, &tampered_sha1).unwrap();
    assert!(verify_signature_pure(&bin_path).is_err());
}

#[test]
fn dual_code_directory_enforces_security_flags_selects_effective_cd_and_sha1_cms_error() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_path = tmp.path().join("DualCDFlags");
    fs::write(&bin_path, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&bin_path, "TEAMFLAG01", None, &SigningMaterial::AdHoc).unwrap();
    let base_macho = fs::read(&bin_path).unwrap();

    let ncmds = u32::from_le_bytes(base_macho[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut cs_off = 0usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(base_macho[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(base_macho[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == LC_CODE_SIGNATURE {
            cs_off = u32::from_le_bytes(base_macho[off + 8..off + 12].try_into().unwrap()) as usize;
            break;
        }
        off += cmdsize;
    }

    // Helper to build a v0x20500 SHA-256 CD with custom runtime version (96-byte header)
    let build_v20500_sha256_cd = |code_bytes: &[u8], flags: u32, rt_packed: u32| -> Vec<u8> {
        let mut cd = synth_code_directory(
            CodeDirectoryHashType::Sha256,
            code_bytes,
            "com.acme.dualflags",
            "",
            flags,
            None,
            None,
        );
        // Re-lay out with 96-byte v0x20500 header (ident_off=96, hash_off=96+ident+1)
        let ident = b"com.acme.dualflags";
        let page_sz = 4096usize;
        let code_limit = code_bytes.len();
        let n_code = code_limit.div_ceil(page_sz);
        let ident_off = 96usize;
        let hash_off = ident_off + ident.len() + 1;
        let total_len = hash_off + n_code * 32;
        cd.clear();
        cd.resize(total_len, 0);
        cd[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
        cd[4..8].copy_from_slice(&(total_len as u32).to_be_bytes());
        cd[8..12].copy_from_slice(&0x0002_0500u32.to_be_bytes());
        cd[12..16].copy_from_slice(&flags.to_be_bytes());
        cd[16..20].copy_from_slice(&(hash_off as u32).to_be_bytes());
        cd[20..24].copy_from_slice(&(ident_off as u32).to_be_bytes());
        cd[28..32].copy_from_slice(&(n_code as u32).to_be_bytes());
        cd[32..36].copy_from_slice(&(code_limit as u32).to_be_bytes());
        cd[36] = 32;
        cd[37] = 2;
        cd[39] = 12;
        cd[88..92].copy_from_slice(&rt_packed.to_be_bytes());
        cd[ident_off..ident_off + ident.len()].copy_from_slice(ident);
        for i in 0..n_code {
            let start = i * page_sz;
            let end = (start + page_sz).min(code_limit);
            let d: [u8; 32] = Sha256::digest(&code_bytes[start..end]).into();
            cd[hash_off + i * 32..hash_off + (i + 1) * 32].copy_from_slice(&d);
        }
        cd
    };

    let assemble_adhoc_dual =
        |primary_flags: u32, alt_flags: u32, alt_rt_packed: u32| -> (Vec<u8>, Vec<u8>) {
            let d0 = synth_code_directory(
                CodeDirectoryHashType::Sha1,
                &base_macho[..cs_off],
                "com.acme.dualflags",
                "",
                primary_flags,
                None,
                None,
            );
            let d1 = build_v20500_sha256_cd(&base_macho[..cs_off], alt_flags, alt_rt_packed);
            let patched = rebuild_macho_with_superblob(
                &base_macho,
                &[
                    (CSSLOT_CODEDIRECTORY, d0),
                    (CSSLOT_ALTERNATE_CODEDIRECTORIES, d1),
                ],
            );
            let c0 = synth_code_directory(
                CodeDirectoryHashType::Sha1,
                &patched[..cs_off],
                "com.acme.dualflags",
                "",
                primary_flags,
                None,
                None,
            );
            let c1 = build_v20500_sha256_cd(&patched[..cs_off], alt_flags, alt_rt_packed);
            let final_bin = rebuild_macho_with_superblob(
                &patched,
                &[
                    (CSSLOT_CODEDIRECTORY, c0),
                    (CSSLOT_ALTERNATE_CODEDIRECTORIES, c1.clone()),
                ],
            );
            (final_bin, c1)
        };

    // 1. Mismatched CS_RUNTIME or CS_RESTRICT between primary SHA-1 CD and alternate SHA-256 CD -> FAIL!
    for (pflags, aflags) in [
        (CS_ADHOC | CS_RUNTIME, CS_ADHOC),
        (CS_ADHOC, CS_ADHOC | CS_RUNTIME),
        (CS_ADHOC | CS_RESTRICT, CS_ADHOC),
        (CS_ADHOC, CS_ADHOC | CS_RESTRICT),
    ] {
        let (mismatch_bin, _) = assemble_adhoc_dual(pflags, aflags, 0);
        fs::write(&bin_path, &mismatch_bin).unwrap();
        let err = verify_signature_pure(&bin_path).unwrap_err();
        assert!(
            format!("{err:#}").contains("metadata/flags")
                && format!("{err:#}").contains("mismatches primary"),
            "expected security flags mismatch error, got: {err:#}"
        );
    }

    // 2. Matching security flags: effective CD MUST be the SHA-256 alternate CD for BOTH
    //    cdhash AND reported version/runtime metadata (primary is v0x20400/rt=0, alt is v0x20500/rt=0x000e0000)!
    let (consistent_bin, alt_cd) =
        assemble_adhoc_dual(CS_ADHOC | CS_RUNTIME, CS_ADHOC | CS_RUNTIME, 0x000e_0000);
    fs::write(&bin_path, &consistent_bin).unwrap();
    let rep = verify_signature_pure(&bin_path).unwrap();
    assert!(rep.valid && rep.adhoc && rep.hardened_runtime);
    assert_eq!(rep.cdhash_sha256, hex::encode(Sha256::digest(&alt_cd)));
    assert_eq!(rep.code_directory_version, 0x0002_0500);
    assert_eq!(rep.runtime_version_packed, 0x000e_0000);

    // 3. Pure-SHA-1 CMS Mach-O (SHA-1 CD + SHA-1 CMS digestAlgorithm) reports the explicit
    //    SHA-1 deprecation error cleanly!
    use crate::der_cms::{der_int_i64, der_octet, der_seq, der_set_sorted, der_tlv};
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "Legacy SHA1 CMS", "US").unwrap();
    let meta = extract_x509_meta(&cert).unwrap();
    let oid_pkcs7_data = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    let oid_pkcs7_signed_data = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let oid_sha1 = der_tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
    let cms_slot_size = 2048usize;
    let d_sha1 = synth_code_directory(
        CodeDirectoryHashType::Sha1,
        &base_macho[..cs_off],
        "com.acme.legacysha1",
        "TEAMOLD001",
        0,
        None,
        None,
    );
    let patched_sha1 = rebuild_macho_with_superblob(
        &base_macho,
        &[
            (CSSLOT_CODEDIRECTORY, d_sha1),
            (
                CSSLOT_SIGNATURESLOT,
                build_generic_blob(CSMAGIC_BLOBWRAPPER, &vec![0u8; cms_slot_size]),
            ),
        ],
    );
    let real_cd = synth_code_directory(
        CodeDirectoryHashType::Sha1,
        &patched_sha1[..cs_off],
        "com.acme.legacysha1",
        "TEAMOLD001",
        0,
        None,
        None,
    );
    let cd_sha1: [u8; 20] = Sha1::digest(&real_cd).into();
    let sattrs = der_set_sorted(vec![
        der_seq(&[
            der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03],
            ),
            der_set_sorted(vec![oid_pkcs7_data.clone()]),
        ]),
        der_seq(&[
            der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04],
            ),
            der_set_sorted(vec![der_octet(&cd_sha1)]),
        ]),
    ]);
    let sig = key.sign_der_bytes(&sattrs);
    let mut sattrs_imp = sattrs;
    sattrs_imp[0] = 0xa0;
    let alg_sha1 = der_seq(&[oid_sha1, vec![0x05, 0x00]]);
    let si = der_seq(&[
        der_int_i64(1),
        der_seq(&[meta.issuer_tlv, meta.serial_tlv]),
        alg_sha1.clone(),
        sattrs_imp,
        key.signature_algorithm_der(),
        der_octet(&sig),
    ]);
    let sd = der_seq(&[
        der_int_i64(1),
        der_set_sorted(vec![alg_sha1]),
        der_seq(&[oid_pkcs7_data]),
        der_tlv(0xa0, &cert),
        der_set_sorted(vec![si]),
    ]);
    let mut sha1_cms = der_seq(&[oid_pkcs7_signed_data, der_tlv(0xa0, &sd)]);
    sha1_cms.resize(cms_slot_size, 0);
    let legacy_bin = rebuild_macho_with_superblob(
        &patched_sha1,
        &[
            (CSSLOT_CODEDIRECTORY, real_cd),
            (
                CSSLOT_SIGNATURESLOT,
                build_generic_blob(CSMAGIC_BLOBWRAPPER, &sha1_cms),
            ),
        ],
    );
    fs::write(&bin_path, &legacy_bin).unwrap();
    let err = verify_signature_pure(&bin_path).unwrap_err();
    assert!(
        format!("{err:#}")
            .contains("unsupported CMS digestAlgorithm SHA-1 (deprecated; SHA-256 required)"),
        "expected explicit SHA-1 CMS deprecation error, got: {err:#}"
    );
}

#[test]
fn fast_sha1_and_fast_sha256_match_reference_digests() {
    let samples: [&[u8]; 4] = [
        b"",
        b"xcloom-sign-commoncrypto-parity",
        &[0x5au8; 4096],
        &[0xa5u8; 300_000],
    ];
    for s in samples {
        let expected1: [u8; 20] = Sha1::digest(s).into();
        let expected256: [u8; 32] = Sha256::digest(s).into();
        assert_eq!(fast_sha1(s), expected1);
        assert_eq!(fast_sha256(s), expected256);
    }
}

#[test]
fn provisioning_profile_meta_legacy_app_id_prefix_selection_and_entitlement_subset_validation() {
    use std::time::{Duration, SystemTime};

    #[allow(clippy::too_many_arguments)]
    fn make_profile(
        uuid: &str,
        name: &str,
        team_id: &str,
        app_id_prefix: &str,
        bundle_pattern: &str,
        cert_ders: &[&[u8]],
        udids: &[&str],
        get_task_allow: bool,
        aps_env: Option<&str>,
        exp_offset_secs: i64,
    ) -> ProvisioningProfileMeta {
        let now = SystemTime::now();
        let exp = if exp_offset_secs >= 0 {
            now + Duration::from_secs(exp_offset_secs as u64)
        } else {
            now - Duration::from_secs((-exp_offset_secs) as u64)
        };
        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            Value::String(format!("{app_id_prefix}.{bundle_pattern}")),
        );
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(team_id.into()),
        );
        ent.insert("get-task-allow".into(), Value::Boolean(get_task_allow));
        ent.insert(
            "keychain-access-groups".into(),
            Value::Array(vec![Value::String(format!("{app_id_prefix}.*"))]),
        );
        ent.insert(
            "com.apple.developer.associated-domains".into(),
            Value::Array(vec![Value::String("applinks:example.com".into())]),
        );
        if let Some(env) = aps_env {
            ent.insert("aps-environment".into(), Value::String(env.into()));
        }

        let mut root = Dictionary::new();
        root.insert("UUID".into(), Value::String(uuid.into()));
        root.insert("Name".into(), Value::String(name.into()));
        root.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String(team_id.into())]),
        );
        root.insert(
            "ApplicationIdentifierPrefix".into(),
            Value::Array(vec![Value::String(app_id_prefix.into())]),
        );
        root.insert("Entitlements".into(), Value::Dictionary(ent));
        root.insert(
            "DeveloperCertificates".into(),
            Value::Array(cert_ders.iter().map(|c| Value::Data(c.to_vec())).collect()),
        );
        if !udids.is_empty() {
            root.insert(
                "ProvisionedDevices".into(),
                Value::Array(udids.iter().map(|u| Value::String((*u).into())).collect()),
            );
        }
        root.insert(
            "CreationDate".into(),
            Value::Date(plist::Date::from(now - Duration::from_secs(60))),
        );
        root.insert("ExpirationDate".into(), Value::Date(plist::Date::from(exp)));

        let mut xml = Vec::new();
        Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
        let cms = xcloom_test_support::cms_signed_data(&xml);
        ProvisioningProfileMeta::from_bytes(cms).unwrap()
    }

    let k1 = CodeSignPrivateKey::generate_p256();
    let cert1 = build_self_signed_x509_cert_der(&k1, "Cert 1", "US").unwrap();
    let cert1_sha256 = hex::encode(Sha256::digest(&cert1));

    // Legacy App ID where ApplicationIdentifierPrefix ("LEGACY7777") != TeamIdentifier ("TEAM123456")!
    let legacy_exact = make_profile(
        "uuid-legacy-exact",
        "Legacy Exact Dev",
        "TEAM123456",
        "LEGACY7777",
        "com.example.legacy",
        &[&cert1],
        &["UDID-001"],
        true,
        Some("development"),
        86_400 * 60,
    );
    assert_eq!(legacy_exact.uuid, "uuid-legacy-exact");
    assert_eq!(legacy_exact.name, "Legacy Exact Dev");
    assert_eq!(legacy_exact.team_id, "TEAM123456");
    assert_eq!(legacy_exact.app_id_prefix, "LEGACY7777");
    assert_eq!(legacy_exact.bundle_id_pattern, "com.example.legacy");
    assert_eq!(legacy_exact.profile_channel, ProfileChannel::Development);
    assert!(legacy_exact.contains_cert_sha256(&cert1_sha256));
    assert!(legacy_exact.contains_device_udid("udid-001"));

    // `expand_app_identifier_prefix` MUST expand to `LEGACY7777.`, NEVER `TEAM123456.`!
    assert_eq!(
        expand_app_identifier_prefix("$(AppIdentifierPrefix)com.example.legacy", &legacy_exact),
        "LEGACY7777.com.example.legacy"
    );
    let synth = legacy_exact.synthesized_entitlements("TEAM123456", "com.example.legacy");
    assert_eq!(
        synth
            .get("application-identifier")
            .and_then(Value::as_string),
        Some("LEGACY7777.com.example.legacy")
    );
    assert_eq!(
        synth
            .get("com.apple.developer.team-identifier")
            .and_then(Value::as_string),
        Some("TEAM123456")
    );

    // `validate_entitlements_subset`: passes with matching expanded entitlements, rejects mismatches!
    let mut good_ent = Dictionary::new();
    good_ent.insert(
        "application-identifier".into(),
        Value::String("$(AppIdentifierPrefix)com.example.legacy".into()),
    );
    good_ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );
    good_ent.insert(
        "com.apple.developer.associated-domains".into(),
        Value::Array(vec![Value::String("applinks:example.com".into())]),
    );
    good_ent.insert(
        "keychain-access-groups".into(),
        Value::Array(vec![Value::String("$(AppIdentifierPrefix)shared".into())]),
    );
    let validated = validate_entitlements_subset(
        &good_ent,
        &legacy_exact,
        "com.example.legacy",
        Some("TEAM123456"),
    )
    .expect("valid subset passes");
    assert_eq!(
        validated
            .get("application-identifier")
            .and_then(Value::as_string),
        Some("LEGACY7777.com.example.legacy")
    );

    // Mismatched `aps-environment`, associated domain, and ungranted iCloud container MUST fail!
    let mut bad_ent = good_ent.clone();
    bad_ent.insert("aps-environment".into(), Value::String("production".into()));
    bad_ent.insert(
        "com.apple.developer.associated-domains".into(),
        Value::Array(vec![Value::String("applinks:evil.example.org".into())]),
    );
    bad_ent.insert(
        "com.apple.developer.icloud-container-identifiers".into(),
        Value::Array(vec![Value::String("iCloud.com.example.legacy".into())]),
    );
    let err = validate_entitlements_subset(
        &bad_ent,
        &legacy_exact,
        "com.example.legacy",
        Some("TEAM123456"),
    )
    .expect_err("mismatched entitlements must fail at build time");
    let msg = format!("{err:#}");
    assert!(msg.contains("aps-environment"), "{msg}");
    assert!(msg.contains("associated-domains"), "{msg}");
    assert!(msg.contains("icloud-container-identifiers"), "{msg}");

    // `select_best_profile`: rejects wrong team, wrong cert, missing UDID, expired; prefers exact > wildcard.
    let wildcard = make_profile(
        "uuid-wild",
        "Wildcard Dev",
        "TEAM123456",
        "TEAM123456",
        "*",
        &[&cert1],
        &["UDID-001"],
        true,
        None,
        86_400 * 60,
    );
    let expired = make_profile(
        "uuid-expired",
        "Expired Exact",
        "TEAM123456",
        "LEGACY7777",
        "com.example.legacy",
        &[&cert1],
        &["UDID-001"],
        true,
        None,
        -300,
    );
    let profiles = vec![wildcard, expired, legacy_exact];
    let picked = select_best_profile(
        &profiles,
        &ProfileSelectionCriteria {
            bundle_id: "com.example.legacy",
            team_id: Some("TEAM123456"),
            channel: Some(ProfileChannel::Development),
            cert_sha256: Some(&cert1_sha256),
            required_udids: &["UDID-001"],
            ..Default::default()
        },
    )
    .expect("exact unexpired match");
    assert_eq!(picked.uuid, "uuid-legacy-exact");

    // Wrong team MUST NOT match!
    assert!(select_best_profile(
        &profiles,
        &ProfileSelectionCriteria {
            bundle_id: "com.example.legacy",
            team_id: Some("OTHERTEAM9"),
            channel: Some(ProfileChannel::Development),
            cert_sha256: Some(&cert1_sha256),
            required_udids: &["UDID-001"],
            ..Default::default()
        },
    )
    .is_none());
}

#[test]
fn adhoc_omits_code_directory_team_id_while_certificate_preserves_it() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Mach-O executable: ad-hoc with non-empty team_id omits TeamIdentifier in CodeDirectory,
    //    while certificate signing preserves TeamIdentifier.
    let macho_adhoc = tmp.path().join("AdHocBin");
    fs::write(&macho_adhoc, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&macho_adhoc, "TEAM123456", None, &SigningMaterial::AdHoc).unwrap();
    let rep_adhoc = verify_signature_pure(&macho_adhoc).unwrap();
    assert!(rep_adhoc.valid);
    assert!(rep_adhoc.adhoc);
    assert!(
        rep_adhoc.team_id.is_empty(),
        "CS_ADHOC Mach-O CodeDirectory must omit TeamIdentifier (not set), got {:?}",
        rep_adhoc.team_id
    );

    let macho_cert = tmp.path().join("CertBin");
    fs::write(&macho_cert, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    sign_single_item_pure(&macho_cert, "TEAM123456", None, &cached_p256_material()).unwrap();
    let rep_cert = verify_signature_pure(&macho_cert).unwrap();
    assert!(rep_cert.valid);
    assert!(!rep_cert.adhoc);
    assert_eq!(rep_cert.team_id, "TEAM123456");

    // 2. Detached resource-only `.bundle`: same contract (`CS_ADHOC` omits TeamIdentifier and
    //    uses minimal 0x20100 header; certificate signing embeds TeamIdentifier in 0x20200).
    let make_res_bundle = |name: &str| {
        let b = tmp.path().join(name);
        fs::create_dir_all(&b).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String(format!("com.example.{name}")),
        );
        info.insert("CFBundlePackageType".into(), Value::String("BNDL".into()));
        let mut info_xml = Vec::new();
        Value::Dictionary(info)
            .to_writer_xml(&mut info_xml)
            .unwrap();
        fs::write(b.join("Info.plist"), &info_xml).unwrap();
        fs::write(b.join("strings.txt"), b"hello").unwrap();
        b
    };

    let b_adhoc = make_res_bundle("AdHocRes.bundle");
    sign_single_item_pure(&b_adhoc, "TEAM123456", None, &SigningMaterial::AdHoc).unwrap();
    let br_adhoc = verify_signature_pure(&b_adhoc).unwrap();
    assert!(br_adhoc.valid);
    assert!(br_adhoc.adhoc);
    assert!(
        br_adhoc.team_id.is_empty(),
        "CS_ADHOC detached CodeDirectory must omit TeamIdentifier, got {:?}",
        br_adhoc.team_id
    );
    assert_eq!(br_adhoc.code_directory_version, 0x0002_0100);

    let b_cert = make_res_bundle("CertRes.bundle");
    sign_single_item_pure(&b_cert, "TEAM123456", None, &cached_p256_material()).unwrap();
    let br_cert = verify_signature_pure(&b_cert).unwrap();
    assert!(br_cert.valid);
    assert!(!br_cert.adhoc);
    assert_eq!(br_cert.team_id, "TEAM123456");
    assert_eq!(br_cert.code_directory_version, 0x0002_0200);
}

#[test]
fn empty_entitlements_dict_emits_xml_and_der_slots_matching_xcode_simulator_signing() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("SimDerApp.app");
    fs::create_dir_all(&app).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.simder".into()),
    );
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("SimDerApp".into()),
    );
    info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
    let mut info_xml = Vec::new();
    Value::Dictionary(info)
        .to_writer_xml(&mut info_xml)
        .unwrap();
    fs::write(app.join("Info.plist"), &info_xml).unwrap();
    fs::write(
        app.join("SimDerApp"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();

    sign_single_item_pure(&app, "", Some(Dictionary::new()), &SigningMaterial::AdHoc).unwrap();

    let rep = verify_signature_pure(&app).unwrap();
    assert!(rep.valid, "signature must verify: {rep:?}");
    assert!(rep.adhoc);
    assert!(
        rep.has_entitlements,
        "explicit empty entitlements dict must emit CSSLOT_ENTITLEMENTS (0xfade7171)"
    );
    assert!(
        rep.has_der_entitlements,
        "explicit empty entitlements dict must emit CSSLOT_DER_ENTITLEMENTS (0xfade7172)"
    );

    // Exact Apple CoreEntitlements DER encoding for empty dict: 70 05 02 01 01 b0 00.
    let der = encode_entitlements_der(&Dictionary::new());
    assert_eq!(der, vec![0x70, 0x05, 0x02, 0x01, 0x01, 0xb0, 0x00]);
    let decoded = xcloom_core::macho::decode_der_entitlements_to_plist(&der).unwrap();
    assert!(decoded.is_empty());
    // `read_embedded_entitlements` still returns `None` for empty dicts so preservation ignores them.
    assert!(read_embedded_entitlements(&app).is_none());
}

#[test]
fn typed_verify_error_kind_classifies_four_linker_seal_omissions_and_excludes_tampering() {
    let td = tempfile::tempdir().unwrap();

    let make_info_xml = |bundle_id: &str, exe: Option<&str>, pkg_type: &str| -> Vec<u8> {
        let mut info = Dictionary::new();
        info.insert("CFBundleIdentifier".into(), Value::String(bundle_id.into()));
        if let Some(e) = exe {
            info.insert("CFBundleExecutable".into(), Value::String(e.into()));
        }
        info.insert("CFBundlePackageType".into(), Value::String(pkg_type.into()));
        let mut xml = Vec::new();
        Value::Dictionary(info).to_writer_xml(&mut xml).unwrap();
        xml
    };

    // 1. MissingCodeSignature: unsigned Mach-O binary (no LC_CODE_SIGNATURE).
    let unsigned_bin = td.path().join("UnsignedBin");
    fs::write(&unsigned_bin, synth_macho_64(0x0100_000c, MH_EXECUTE)).unwrap();
    let err = verify_signature_pure(&unsigned_bin).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        Some(VerifyErrorKind::MissingCodeSignature),
        "got: {err:#}"
    );
    assert!(verify_error_kind(&err)
        .unwrap()
        .is_simulator_linker_seal_omission());
    assert!(err
        .to_string()
        .contains("missing LC_CODE_SIGNATURE in slice 0"));
    let wrapped = err.context("outer verifier context");
    assert_eq!(
        verify_error_kind(&wrapped),
        Some(VerifyErrorKind::MissingCodeSignature),
        "verify_error_kind must survive .context(...) wrapping"
    );

    // 2. MissingInfoPlistSeal: bundle whose Mach-O was signed standalone (slot -1 absent/zero).
    let app_no_info_seal = td.path().join("NoInfoSeal.app");
    fs::create_dir_all(&app_no_info_seal).unwrap();
    let info_xml = make_info_xml("com.example.noinfoseal", Some("NoInfoSeal"), "APPL");
    fs::write(app_no_info_seal.join("Info.plist"), &info_xml).unwrap();
    let standalone_opts = PureSignOptions {
        identifier: "com.example.noinfoseal".into(),
        team_id: String::new(),
        entitlements: None,
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: SigningMaterial::AdHoc,
    };
    let signed_no_info =
        sign_macho_bytes(&synth_macho_64(0x0100_000c, MH_EXECUTE), &standalone_opts).unwrap();
    fs::write(app_no_info_seal.join("NoInfoSeal"), &signed_no_info).unwrap();
    let err = verify_signature_pure(&app_no_info_seal).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        Some(VerifyErrorKind::MissingInfoPlistSeal),
        "got: {err:#}"
    );
    assert!(verify_error_kind(&err)
        .unwrap()
        .is_simulator_linker_seal_omission());
    assert!(err
        .to_string()
        .contains("missing non-zero special slot -1 for bundle Info.plist"));
    let wrapped = err.context("outer bundle verify");
    assert_eq!(
        verify_error_kind(&wrapped),
        Some(VerifyErrorKind::MissingInfoPlistSeal)
    );

    // 3. MissingCodeResources: bundle whose Mach-O seals Info.plist (slot -1) but lacks
    //    `_CodeSignature/CodeResources` on disk.
    let app_no_cr = td.path().join("NoCodeResources.app");
    fs::create_dir_all(&app_no_cr).unwrap();
    let info_xml = make_info_xml("com.example.nocr", Some("NoCodeResources"), "APPL");
    fs::write(app_no_cr.join("Info.plist"), &info_xml).unwrap();
    let info_only_opts = PureSignOptions {
        identifier: "com.example.nocr".into(),
        team_id: String::new(),
        entitlements: None,
        info_plist_bytes: Some(info_xml.clone()),
        code_resources_bytes: None,
        material: SigningMaterial::AdHoc,
    };
    let signed_info_only =
        sign_macho_bytes(&synth_macho_64(0x0100_000c, MH_EXECUTE), &info_only_opts).unwrap();
    fs::write(app_no_cr.join("NoCodeResources"), &signed_info_only).unwrap();
    let err = verify_signature_pure(&app_no_cr).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        Some(VerifyErrorKind::MissingCodeResources),
        "got: {err:#}"
    );
    assert!(verify_error_kind(&err)
        .unwrap()
        .is_simulator_linker_seal_omission());
    assert_eq!(
        err.to_string(),
        "signed bundle missing _CodeSignature/CodeResources"
    );
    let wrapped = err.context("outer missing cr");
    assert_eq!(
        verify_error_kind(&wrapped),
        Some(VerifyErrorKind::MissingCodeResources)
    );

    // 4. MissingCodeResourcesSeal: `_CodeSignature/CodeResources` exists on disk, Info.plist is
    //    sealed in slot -1, but slot -3 in the CodeDirectory is zero/absent.
    fs::create_dir_all(app_no_cr.join("_CodeSignature")).unwrap();
    fs::write(
        app_no_cr.join("_CodeSignature").join("CodeResources"),
        b"<plist version=\"1.0\"><dict/></plist>",
    )
    .unwrap();
    let err = verify_signature_pure(&app_no_cr).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        Some(VerifyErrorKind::MissingCodeResourcesSeal),
        "got: {err:#}"
    );
    assert!(verify_error_kind(&err)
        .unwrap()
        .is_simulator_linker_seal_omission());
    assert!(err
        .to_string()
        .contains("missing non-zero special slot -3 for CodeResources"));
    let wrapped = err.context("outer missing slot -3");
    assert_eq!(
        verify_error_kind(&wrapped),
        Some(VerifyErrorKind::MissingCodeResourcesSeal)
    );

    // 5. Negative check A: tampered code page in a signed Mach-O MUST return `None`.
    let tampered_bin = td.path().join("TamperedBin");
    let mut signed_bytes =
        sign_macho_bytes(&synth_macho_64(0x0100_000c, MH_EXECUTE), &standalone_opts).unwrap();
    // Flip a byte inside `__TEXT` (page 0, well before LC_CODE_SIGNATURE).
    signed_bytes[0x1000] ^= 0xff;
    fs::write(&tampered_bin, &signed_bytes).unwrap();
    let err = verify_signature_pure(&tampered_bin).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        None,
        "tampered code page must NOT classify as VerifyErrorKind, got: {err:#}"
    );

    // 6. Negative check B: Info.plist digest mismatch MUST return `None`.
    let tampered_app = td.path().join("TamperedApp.app");
    fs::create_dir_all(&tampered_app).unwrap();
    let info_xml = make_info_xml("com.example.tampered", Some("TamperedApp"), "APPL");
    fs::write(tampered_app.join("Info.plist"), &info_xml).unwrap();
    fs::write(
        tampered_app.join("TamperedApp"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();
    sign_single_item_pure(&tampered_app, "", None, &SigningMaterial::AdHoc).unwrap();
    let mut modified_info = info_xml.clone();
    modified_info.push(b'\n');
    fs::write(tampered_app.join("Info.plist"), &modified_info).unwrap();
    let err = verify_signature_pure(&tampered_app).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        None,
        "Info.plist digest mismatch must NOT classify as VerifyErrorKind, got: {err:#}"
    );

    // Restore Info.plist and tamper CodeResources digest instead -> MUST return `None`.
    fs::write(tampered_app.join("Info.plist"), &info_xml).unwrap();
    let cr_path = tampered_app.join("_CodeSignature").join("CodeResources");
    let mut cr_bytes = fs::read(&cr_path).unwrap();
    cr_bytes.push(b'\n');
    fs::write(&cr_path, &cr_bytes).unwrap();
    let err = verify_signature_pure(&tampered_app).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        None,
        "CodeResources digest mismatch must NOT classify as VerifyErrorKind, got: {err:#}"
    );

    // 7. Negative check C: detached resource bundle missing CodeResources MUST return `None`.
    let res_bundle = td.path().join("DetachedRes.bundle");
    fs::create_dir_all(&res_bundle).unwrap();
    fs::write(
        res_bundle.join("Info.plist"),
        make_info_xml("com.example.resbundle", None, "BNDL"),
    )
    .unwrap();
    fs::write(res_bundle.join("data.txt"), b"payload").unwrap();
    sign_single_item_pure(&res_bundle, "", None, &SigningMaterial::AdHoc).unwrap();
    fs::remove_file(res_bundle.join("_CodeSignature").join("CodeResources")).unwrap();
    let err = verify_signature_pure(&res_bundle).unwrap_err();
    assert_eq!(
        verify_error_kind(&err),
        None,
        "detached resource bundle error must NOT classify as Mach-O linker seal omission, got: {err:#}"
    );

    // 8. Negative check D: untyped string error mimicking the message MUST return `None`.
    let fake_err = anyhow::anyhow!("missing LC_CODE_SIGNATURE in slice 0");
    assert_eq!(verify_error_kind(&fake_err), None);

    // 9. Negative check E: a properly sealed bundle with an unsigned or linker-signed nested
    //    framework sealed by `cdhash` MUST classify as `NestedCodeItem` (NOT a simulator linker
    //    seal omission), even when wrapped in outer `.context(...)`.
    let nested_host = td.path().join("NestedHost.app");
    let nested_contents = nested_host.join("Contents");
    let nested_macos = nested_contents.join("MacOS");
    let nested_fw = nested_contents.join("Frameworks/Sub.framework");
    fs::create_dir_all(&nested_macos).unwrap();
    fs::create_dir_all(&nested_fw).unwrap();
    fs::write(
        nested_contents.join("Info.plist"),
        make_info_xml("com.example.nestedhost", Some("NestedHost"), "APPL"),
    )
    .unwrap();
    fs::write(
        nested_macos.join("NestedHost"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();
    fs::write(
        nested_fw.join("Info.plist"),
        make_info_xml("com.example.nestedhost.sub", Some("Sub"), "FMWK"),
    )
    .unwrap();
    fs::write(nested_fw.join("Sub"), synth_macho_64(0x0100_000c, 6)).unwrap();
    sign_app_tree_pure(&nested_host, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();
    assert!(verify_signature_pure(&nested_host).unwrap().valid);
    // Replace the sealed nested framework binary with an unsigned Mach-O (MissingCodeSignature).
    fs::write(nested_fw.join("Sub"), synth_macho_64(0x0100_000c, 6)).unwrap();
    let err = verify_signature_pure(&nested_host).unwrap_err();
    assert!(
        err.to_string()
            .contains("verifying nested code item Frameworks/Sub.framework"),
        "expected nested code item error, got: {err:#}"
    );
    assert_eq!(
        verify_error_kind(&err),
        Some(VerifyErrorKind::NestedCodeItem),
        "unsigned nested framework must classify as NestedCodeItem, got: {err:#}"
    );
    assert!(
        !verify_error_kind(&err)
            .unwrap()
            .is_simulator_linker_seal_omission(),
        "NestedCodeItem must NOT be treated as a top-level simulator linker seal omission"
    );
    let wrapped = err.context("outer bundle verification");
    assert_eq!(
        verify_error_kind(&wrapped),
        Some(VerifyErrorKind::NestedCodeItem),
        "NestedCodeItem boundary must remain outermost even when wrapped with .context(...)"
    );
}

#[test]
fn nested_resource_bundle_inside_framework_is_not_independently_signed() {
    let make_info_xml = |bid: &str, exec: Option<&str>, pkg: &str| -> String {
        let exec_entry = exec
            .map(|e| format!("<key>CFBundleExecutable</key><string>{e}</string>"))
            .unwrap_or_default();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{bid}</string>
{exec_entry}
<key>CFBundlePackageType</key><string>{pkg}</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>"#
        )
    };
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("WordPressDemo.app");
    let top_bundle = app.join("TopLevelSPM.bundle");
    let fw = app.join("Frameworks/Gutenberg.framework");
    let fw_res_bundle = fw.join("RCTI18nStrings.bundle");
    let fw_exec_bundle = fw.join("LoadablePlugin.bundle");
    fs::create_dir_all(&top_bundle).unwrap();
    fs::create_dir_all(&fw_res_bundle).unwrap();
    fs::create_dir_all(&fw_exec_bundle).unwrap();

    fs::write(
        app.join("Info.plist"),
        make_info_xml("com.example.wp", Some("WordPressDemo"), "APPL"),
    )
    .unwrap();
    fs::write(
        app.join("WordPressDemo"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();

    // Top-level SPM resource-only .bundle inside .app MUST still be signed.
    fs::write(
        top_bundle.join("Info.plist"),
        make_info_xml("com.example.wp.top", None, "BNDL"),
    )
    .unwrap();
    fs::write(top_bundle.join("strings.txt"), b"top\n").unwrap();

    // Embedded .framework with both a resource-only .bundle and a loadable Mach-O .bundle.
    fs::write(
        fw.join("Info.plist"),
        make_info_xml("com.example.wp.gutenberg", Some("Gutenberg"), "FMWK"),
    )
    .unwrap();
    fs::write(fw.join("Gutenberg"), synth_macho_64(0x0100_000c, 6)).unwrap();

    fs::write(
        fw_res_bundle.join("Info.plist"),
        make_info_xml("com.example.wp.rct", None, "BNDL"),
    )
    .unwrap();
    fs::write(fw_res_bundle.join("en.strings"), b"\"ok\" = \"OK\";\n").unwrap();

    fs::write(
        fw_exec_bundle.join("Info.plist"),
        make_info_xml("com.example.wp.plugin", Some("LoadablePlugin"), "BNDL"),
    )
    .unwrap();
    fs::write(
        fw_exec_bundle.join("LoadablePlugin"),
        synth_macho_64(0x0100_000c, 8),
    )
    .unwrap();

    sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();

    assert!(
        top_bundle.join("_CodeSignature/CodeResources").is_file(),
        "top-level SPM resource .bundle inside .app must remain independently signed"
    );
    assert!(
        !fw_res_bundle.join("_CodeSignature").exists(),
        "resource-only .bundle nested inside .framework must NOT receive its own _CodeSignature"
    );
    assert!(
        fw_exec_bundle
            .join("_CodeSignature/CodeResources")
            .is_file(),
        "executable loadable .bundle nested inside .framework must still be signed"
    );
    assert!(verify_signature_pure(&fw).unwrap().valid);
    assert!(verify_signature_pure(&app).unwrap().valid);

    // Mutating a file inside the framework's resource-only .bundle must break framework
    // verification, proving its files are sealed directly by the enclosing framework's CodeResources.
    fs::write(
        fw_res_bundle.join("en.strings"),
        b"\"ok\" = \"TAMPERED\";\n",
    )
    .unwrap();
    assert!(
        verify_signature_pure(&fw).is_err(),
        "tampering with framework nested resource .bundle must fail framework signature verification"
    );
}

#[test]
fn sign_app_tree_respects_explicit_nested_framework_resource_bundle_policy_without_suffix_sniffing()
{
    let make_info_xml = |bid: &str, exec: Option<&str>, pkg: &str| -> String {
        let exec_entry = exec
            .map(|e| format!("<key>CFBundleExecutable</key><string>{e}</string>"))
            .unwrap_or_default();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{bid}</string>
{exec_entry}
<key>CFBundlePackageType</key><string>{pkg}</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>"#
        )
    };
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("PromotedDemo.app");
    let promoted_fw = app.join("Frameworks/CoreRes_1234567890ABCDEF_PackageProduct.framework");
    let promoted_res_bundle = promoted_fw.join("Pkg_CoreRes.bundle");
    let promoted_unlisted_bundle = promoted_fw.join("Unlisted.bundle");
    let module_fw = app.join("Frameworks/SharedMod.framework");
    let module_listed_bundle = module_fw.join("Pkg_SharedMod.bundle");
    let native_fw = app.join("Frameworks/NativeKit.framework");
    let native_res_bundle = native_fw.join("NativeStrings.bundle");
    for d in [
        &promoted_res_bundle,
        &promoted_unlisted_bundle,
        &module_listed_bundle,
        &native_res_bundle,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        app.join("Info.plist"),
        make_info_xml("com.example.promoted", Some("PromotedDemo"), "APPL"),
    )
    .unwrap();
    fs::write(
        app.join("PromotedDemo"),
        synth_macho_64(0x0100_000c, MH_EXECUTE),
    )
    .unwrap();

    fs::write(
        promoted_fw.join("Info.plist"),
        make_info_xml(
            "Pkg.CoreRes",
            Some("CoreRes_1234567890ABCDEF_PackageProduct"),
            "FMWK",
        ),
    )
    .unwrap();
    fs::write(
        promoted_fw.join("CoreRes_1234567890ABCDEF_PackageProduct"),
        synth_macho_64(0x0100_000c, 6),
    )
    .unwrap();
    fs::write(
        promoted_res_bundle.join("Info.plist"),
        make_info_xml("Pkg.CoreRes.resources", None, "BNDL"),
    )
    .unwrap();
    fs::write(promoted_res_bundle.join("greeting.txt"), b"hello\n").unwrap();
    fs::write(
        promoted_unlisted_bundle.join("Info.plist"),
        make_info_xml("Pkg.CoreRes.unlisted", None, "BNDL"),
    )
    .unwrap();
    fs::write(promoted_unlisted_bundle.join("extra.txt"), b"extra\n").unwrap();

    fs::write(
        module_fw.join("Info.plist"),
        make_info_xml("Pkg.SharedMod", Some("SharedMod"), "FMWK"),
    )
    .unwrap();
    fs::write(module_fw.join("SharedMod"), synth_macho_64(0x0100_000c, 6)).unwrap();
    fs::write(
        module_listed_bundle.join("Info.plist"),
        make_info_xml("Pkg.SharedMod.resources", None, "BNDL"),
    )
    .unwrap();
    fs::write(module_listed_bundle.join("mod.txt"), b"mod\n").unwrap();

    fs::write(
        native_fw.join("Info.plist"),
        make_info_xml("com.example.nativekit", Some("NativeKit"), "FMWK"),
    )
    .unwrap();
    fs::write(native_fw.join("NativeKit"), synth_macho_64(0x0100_000c, 6)).unwrap();
    fs::write(
        native_res_bundle.join("Info.plist"),
        make_info_xml("com.example.nativekit.strings", None, "BNDL"),
    )
    .unwrap();
    fs::write(native_res_bundle.join("en.strings"), b"\"ok\" = \"OK\";\n").unwrap();

    // 1. Default policy (`SealInEnclosingFramework`) must NOT sniff `_PackageProduct.framework`:
    //    NONE of the framework-nested resource-only `.bundle`s receive `_CodeSignature/`.
    sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();
    for b in [
        &promoted_res_bundle,
        &promoted_unlisted_bundle,
        &module_listed_bundle,
        &native_res_bundle,
    ] {
        assert!(
            !b.join("_CodeSignature").exists(),
            "default policy must NOT independently sign framework-nested resource bundle {}",
            b.display()
        );
    }
    assert!(verify_signature_pure(&promoted_fw).unwrap().valid);
    assert!(verify_signature_pure(&module_fw).unwrap().valid);
    assert!(verify_signature_pure(&native_fw).unwrap().valid);
    assert!(verify_signature_pure(&app).unwrap().valid);

    // 2. Explicit `SignListedBundles` signs ONLY the listed bundles (supporting both exact path
    //    and path relative to `root_app`), regardless of framework naming convention.
    let policy = NestedFrameworkResourceBundlePolicy::from_listed_bundles(
        std::collections::BTreeSet::from([
            promoted_res_bundle.clone(),
            PathBuf::from("Frameworks/SharedMod.framework/Pkg_SharedMod.bundle"),
        ]),
    );
    sign_app_tree_with_policy(
        &app,
        "",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
        &policy,
    )
    .unwrap();

    assert!(
        promoted_res_bundle
            .join("_CodeSignature/CodeResources")
            .is_file(),
        "explicitly listed exact bundle path must be independently signed"
    );
    assert!(
        module_listed_bundle
            .join("_CodeSignature/CodeResources")
            .is_file(),
        "explicitly listed relative bundle path inside non-suffixed framework must be independently signed"
    );
    assert!(
        !promoted_unlisted_bundle.join("_CodeSignature").exists(),
        "unlisted sibling bundle even inside *_PackageProduct.framework must remain sealed by enclosing framework"
    );
    assert!(
        !native_res_bundle.join("_CodeSignature").exists(),
        "unlisted native framework resource bundle must remain sealed by enclosing framework"
    );
    assert!(verify_signature_pure(&promoted_res_bundle).unwrap().valid);
    assert!(verify_signature_pure(&module_listed_bundle).unwrap().valid);
    assert!(verify_signature_pure(&promoted_fw).unwrap().valid);
    assert!(verify_signature_pure(&module_fw).unwrap().valid);
    assert!(verify_signature_pure(&native_fw).unwrap().valid);
    assert!(verify_signature_pure(&app).unwrap().valid);

    fs::write(promoted_res_bundle.join("greeting.txt"), b"tampered\n").unwrap();
    assert!(
        verify_signature_pure(&promoted_res_bundle).is_err(),
        "tampering with explicitly signed resource .bundle must fail its own signature verification"
    );

    // 3. `ResignExistingSignedBundles` (used by `resign_app_tree_pure` and
    //    `sign_app_tree_preserving_entitlements`) re-signs nested resource `.bundle`s that
    //    ALREADY carry `_CodeSignature/CodeResources` (restoring a valid signature over the
    //    updated file) while keeping unsigned `.framework/*.bundle`s sealed in their enclosing
    //    framework.
    resign_app_tree_pure(
        &app,
        "NEWTEAM999",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
    )
    .unwrap();
    assert!(verify_signature_pure(&promoted_res_bundle).unwrap().valid);
    assert!(verify_signature_pure(&module_listed_bundle).unwrap().valid);
    assert!(
        !promoted_unlisted_bundle.join("_CodeSignature").exists(),
        "unsigned sibling bundle must stay sealed during resign_app_tree_pure"
    );
    assert!(
        !native_res_bundle.join("_CodeSignature").exists(),
        "unsigned native framework resource bundle must stay sealed during resign_app_tree_pure"
    );
    assert!(verify_signature_pure(&promoted_fw).unwrap().valid);
    assert!(verify_signature_pure(&app).unwrap().valid);

    // Same structural preservation via `sign_app_tree_preserving_entitlements` (CLI/MCP/post-actions).
    fs::write(module_listed_bundle.join("mod.txt"), b"mod-v2\n").unwrap();
    assert!(verify_signature_pure(&module_listed_bundle).is_err());
    sign_app_tree_preserving_entitlements(
        &app,
        "PRESERVETM",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .unwrap();
    assert!(verify_signature_pure(&module_listed_bundle).unwrap().valid);
    assert!(!native_res_bundle.join("_CodeSignature").exists());
    assert!(verify_signature_pure(&app).unwrap().valid);

    // 4. `SignListedBundles` must fail closed if any listed path does not match a nested
    //    framework resource-only `.bundle` under `root_app` (never silently ignoring typos).
    let bad_policy = NestedFrameworkResourceBundlePolicy::from_listed_bundles(
        std::collections::BTreeSet::from([
            promoted_res_bundle.clone(),
            PathBuf::from("Frameworks/SharedMod.framework/NonExistentTypo.bundle"),
        ]),
    );
    let err = sign_app_tree_with_policy(
        &app,
        "",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
        &bad_policy,
    )
    .expect_err("unmatched path in SignListedBundles must fail closed");
    assert!(
        err.to_string().contains("unmatched") && err.to_string().contains("NonExistentTypo.bundle"),
        "unexpected unmatched policy error: {err:#}"
    );
}
