//! Byte comparison against the outputs of the hand-written DER encoder this crate used before
//! it moved to `der` / `x509-cert` / `cms`. The fixtures in `tests/fixtures/legacy_der/` were
//! written by that encoder (commit b74d9eaa) from the inputs below, with X.509 validity anchored
//! at `LEGACY_NOW` and the CMS `signingTime` pinned to the same instant.

use super::encode::{build_apple_cms_signature_at, build_x509_certificate_der_at, X509Template};
use super::*;
use cms::content_info::ContentInfo;
use cms::signed_data::{CertificateSet, SignedData};
use der::{Any, Decode, Encode, EncodingRules};
use plist::{Dictionary, Value};

const LEGACY_NOW: i64 = 1_700_000_000;

macro_rules! legacy {
    ($name:literal) => {
        include_bytes!(concat!("../tests/fixtures/legacy_der/", $name)).as_slice()
    };
}

fn legacy_now() -> chrono::DateTime<Utc> {
    chrono::DateTime::<Utc>::from_timestamp(LEGACY_NOW, 0).unwrap()
}

fn p256_fixture() -> CodeSignPrivateKey {
    CodeSignPrivateKey::P256(Box::new(
        P256SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap(),
    ))
}

fn ent_fixture() -> Dictionary {
    let mut sub = Dictionary::new();
    sub.insert("k-neg".into(), Value::Integer((-129i64).into()));
    sub.insert("k-big".into(), Value::Integer(i64::MAX.into()));
    sub.insert("k-min".into(), Value::Integer(i64::MIN.into()));
    sub.insert("k-zero".into(), Value::Integer(0i64.into()));
    sub.insert("k-false".into(), Value::Boolean(false));
    sub.insert("k-real".into(), Value::Real(1.5));
    let mut d = Dictionary::new();
    d.insert(
        "application-identifier".into(),
        Value::String("ABCDE12345.com.example.app".into()),
    );
    d.insert("get-task-allow".into(), Value::Boolean(true));
    d.insert(
        "keychain-access-groups".into(),
        Value::Array(vec![
            Value::String("ABCDE12345.*".into()),
            Value::Integer(128i64.into()),
            Value::Data(vec![0, 1, 2, 255]),
            Value::Array(vec![]),
            Value::Dictionary(Dictionary::new()),
        ]),
    );
    d.insert("nested".into(), Value::Dictionary(sub));
    d.insert("long-string".into(), Value::String("x".repeat(300)));
    d
}

fn cert_at(
    serial: i64,
    issuer: &[u8],
    subject: &[u8],
    spki: &[u8],
    key: &CodeSignPrivateKey,
    is_ca: bool,
    window: (i64, i64),
) -> Vec<u8> {
    build_x509_certificate_der_at(
        legacy_now(),
        &X509Template {
            serial,
            issuer_name_tlv: issuer,
            subject_name_tlv: subject,
            subject_spki_tlv: spki,
            is_ca,
            not_before_offset_secs: window.0,
            not_after_offset_secs: window.1,
        },
        key,
    )
    .unwrap()
}

const DEFAULT_WINDOW: (i64, i64) = (-3600, 365 * 86_400);

#[test]
fn names_and_entitlements_match_legacy_encoder_bytes() {
    assert_eq!(
        build_x500_name_cn("XCLoom Fixture Signer", "US"),
        legacy!("name_c_cn.der")
    );
    assert_eq!(
        build_x500_name_cn("No Country", "  "),
        legacy!("name_cn_only.der")
    );
    assert_eq!(
        build_x500_name_cn_ou(
            "Apple Development: Fixture (ABCDE12345)",
            "ABCDE12345",
            "US"
        ),
        legacy!("name_c_ou_cn.der")
    );
    assert_eq!(
        encode_entitlements_der(&ent_fixture()),
        legacy!("entitlements.der")
    );
    assert_eq!(
        encode_entitlements_der(&Dictionary::new()),
        legacy!("entitlements_empty.der")
    );
}

#[test]
fn pkcs10_requests_match_legacy_encoder_bytes() {
    let rsa = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let p256 = p256_fixture();
    let csr_rsa = build_pkcs10_csr_der(&rsa, "XCLoom CSR RSA", "US").unwrap();
    assert_eq!(csr_rsa, legacy!("csr_rsa.der"));
    assert_eq!(
        build_pkcs10_csr_der(&p256, "XCLoom CSR P256", "DE").unwrap(),
        legacy!("csr_p256.der")
    );
    assert_eq!(
        build_pkcs10_csr_pem(&rsa, "XCLoom CSR RSA", "US")
            .unwrap()
            .as_bytes(),
        legacy!("csr_rsa.pem")
    );
    // The legacy requests verify with the new verifier and yield the same SPKI.
    for (csr, key) in [
        (legacy!("csr_rsa.der"), &rsa),
        (legacy!("csr_p256.der"), &p256),
    ] {
        assert_eq!(
            verify_pkcs10_csr_der(csr).unwrap(),
            key.public_key_spki_der().unwrap()
        );
    }
}

#[test]
fn x509_certificates_match_legacy_encoder_bytes() {
    let rsa = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let p256 = p256_fixture();
    let rsa_spki = rsa.public_key_spki_der().unwrap();
    let p256_spki = p256.public_key_spki_der().unwrap();

    let ou_name = build_x500_name_cn_ou(
        "Apple Development: Fixture (ABCDE12345)",
        "ABCDE12345",
        "US",
    );
    assert_eq!(
        cert_at(
            0x1234_5678_9abc,
            &ou_name,
            &ou_name,
            &rsa_spki,
            &rsa,
            false,
            DEFAULT_WINDOW
        ),
        legacy!("x509_rsa_self_ou.der")
    );

    let p256_name = build_x500_name_cn("XCLoom P256 Self", "US");
    assert_eq!(
        cert_at(
            1,
            &p256_name,
            &p256_name,
            &p256_spki,
            &p256,
            false,
            DEFAULT_WINDOW
        ),
        legacy!("x509_p256_self.der")
    );

    let ca_name = build_x500_name_cn("XCLoom Fixture CA", "US");
    assert_eq!(
        cert_at(
            7,
            &ca_name,
            &ca_name,
            &p256_spki,
            &p256,
            true,
            DEFAULT_WINDOW
        ),
        legacy!("x509_p256_ca.der")
    );

    let leaf_name = build_x500_name_cn_ou("Fixture Leaf", "TEAMLEAF01", "US");
    assert_eq!(
        cert_at(
            -5,
            &ca_name,
            &leaf_name,
            &rsa_spki,
            &p256,
            false,
            (-86_400, 30 * 86_400)
        ),
        legacy!("x509_rsa_leaf_by_p256_ca.der")
    );

    assert_eq!(
        cert_at(
            i64::MAX,
            &ca_name,
            &ca_name,
            &rsa_spki,
            &rsa,
            false,
            DEFAULT_WINDOW
        ),
        legacy!("x509_rsa_serial_max.der")
    );

    let wwdr_subject = extract_x509_meta(crate::apple_ca::EMBEDDED_APPLE_CA_DERS[4])
        .unwrap()
        .subject_tlv;
    assert_eq!(
        cert_at(
            42,
            &wwdr_subject,
            &build_x500_name_cn_ou("Apple Distribution: Fixture", "ABCDE12345", "US"),
            &rsa_spki,
            &rsa,
            false,
            DEFAULT_WINDOW
        ),
        legacy!("x509_apple_leaf.der")
    );
}

/// The legacy CMS with its `certificates` SET re-encoded in DER order.
fn legacy_cms_with_sorted_certificates(legacy: &[u8]) -> Vec<u8> {
    let ci = ContentInfo::from_ber(legacy).unwrap();
    let mut sd = ci
        .content
        .decode_as_encoding::<SignedData>(EncodingRules::Ber)
        .unwrap();
    let certs: Vec<_> = sd.certificates.take().unwrap().0.into_vec();
    sd.certificates = Some(CertificateSet::try_from(certs).unwrap());
    ContentInfo {
        content_type: ci.content_type,
        content: Any::encode_from(&sd).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[test]
fn cms_signatures_match_legacy_encoder_bytes() {
    let rsa = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let p256 = p256_fixture();
    let cd = b"fixture-code-directory-bytes-0123456789";
    let max_lens: Vec<usize> = std::str::from_utf8(legacy!("cms_max_lens.txt"))
        .unwrap()
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    let build = |certs: &[&[u8]], key: &CodeSignPrivateKey| {
        let certs: Vec<Vec<u8>> = certs.iter().map(|c| c.to_vec()).collect();
        build_apple_cms_signature_at(cd, &certs, key, legacy_now()).unwrap()
    };

    // One certificate: byte-identical, same reserved size.
    let (cms, max) = build(&[legacy!("x509_rsa_self_ou.der")], &rsa);
    assert_eq!(cms, legacy!("cms_rsa_self.der"));
    assert_eq!(max, max_lens[0]);
    let (cms, max) = build(&[legacy!("x509_p256_self.der")], &p256);
    assert_eq!(cms, legacy!("cms_p256_self.der"));
    assert_eq!(max, max_lens[1]);

    // Several certificates: the legacy encoder wrote the `certificates` SET OF in chain order;
    // DER requires sorted order (what `codesign` writes). Everything else, including the
    // signature, is byte-identical. Leaf + WWDR G3 + Apple Root CA happen to be in DER order
    // already (ascending length); leaf + smaller CA are not.
    for (certs, key, legacy, legacy_max, reordered) in [
        (
            vec![legacy!("x509_apple_leaf.der")],
            &rsa,
            legacy!("cms_rsa_apple_chain.der"),
            max_lens[2],
            false,
        ),
        (
            vec![
                legacy!("x509_p256_ca.der"),
                legacy!("x509_rsa_leaf_by_p256_ca.der"),
            ],
            &rsa,
            legacy!("cms_rsa_leaf_and_ca.der"),
            max_lens[3],
            true,
        ),
    ] {
        let (cms, max) = build(&certs, key);
        assert_eq!(cms != legacy, reordered);
        assert_eq!(cms.len(), legacy.len());
        assert_eq!(cms, legacy_cms_with_sorted_certificates(legacy));
        assert_eq!(max, legacy_max);
        verify_apple_cms_signature(legacy, cd).unwrap();
        verify_apple_cms_signature(&cms, cd).unwrap();
    }
}
