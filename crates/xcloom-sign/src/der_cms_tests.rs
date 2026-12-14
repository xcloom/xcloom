use super::*;
use chrono::Duration as ChronoDuration;
use der::asn1::AnyRef;
use der::{Any, Decode, Encode, Tagged};
use plist::{Dictionary, Value};
use proptest::prelude::*;

// OID content octets used to hand-assemble CMS and RFC 3161 fixtures.
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_CT_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const OID_AA_SIGNATURE_TIMESTAMP_TOKEN: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e,
];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// Nesting limit of `der`'s BER reader for indefinite-length containers (`der::reader`'s
/// `MAX_NESTING_DEPTH`); the pre-migration reader used the same bound.
const MAX_BER_DEPTH: usize = 64;

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn der_bit_string(b: &[u8]) -> Vec<u8> {
    der_tlv(0x03, &[&[0x00], b].concat())
}

fn der_printable_str(s: &str) -> Vec<u8> {
    der_tlv(0x13, s.as_bytes())
}

/// Content octets of a single DER TLV.
fn der_value(tlv: &[u8]) -> Vec<u8> {
    AnyRef::from_der(tlv).unwrap().value().to_vec()
}

#[test]
fn der_len_and_tlv_boundary_lengths_0_127_128_255_256_65535_65536() {
    for (len, header) in [
        (0usize, vec![0x04, 0x00]),
        (1, vec![0x04, 0x01]),
        (127, vec![0x04, 0x7f]),
        (128, vec![0x04, 0x81, 0x80]),
        (255, vec![0x04, 0x81, 0xff]),
        (256, vec![0x04, 0x82, 0x01, 0x00]),
        (65_535, vec![0x04, 0x82, 0xff, 0xff]),
        (65_536, vec![0x04, 0x83, 0x01, 0x00, 0x00]),
    ] {
        let body = vec![0xabu8; len];
        let tlv = der_tlv(0x04, &body);
        assert_eq!(&tlv[..header.len()], header.as_slice(), "len {len}");
        assert_eq!(tlv.len(), header.len() + len);
        let decoded = AnyRef::from_der(&tlv).unwrap();
        assert_eq!(decoded.tag(), der::Tag::OctetString);
        assert_eq!(decoded.value(), body.as_slice());
    }
}

#[test]
fn der_int_i64_canonical_minimal_twos_complement_boundaries() {
    assert_eq!(der_int_i64(0), vec![0x02, 0x01, 0x00]);
    assert_eq!(der_int_i64(1), vec![0x02, 0x01, 0x01]);
    assert_eq!(der_int_i64(127), vec![0x02, 0x01, 0x7f]);
    assert_eq!(der_int_i64(128), vec![0x02, 0x02, 0x00, 0x80]);
    assert_eq!(der_int_i64(255), vec![0x02, 0x02, 0x00, 0xff]);
    assert_eq!(der_int_i64(-1), vec![0x02, 0x01, 0xff]);
    assert_eq!(der_int_i64(-128), vec![0x02, 0x01, 0x80]);
    assert_eq!(der_int_i64(-129), vec![0x02, 0x02, 0xff, 0x7f]);
    let min_enc = der_int_i64(i64::MIN);
    assert_eq!(min_enc[0..2], [0x02, 0x08]);
    let max_enc = der_int_i64(i64::MAX);
    assert_eq!(max_enc[0..2], [0x02, 0x08]);
}

#[test]
fn der_set_sorted_x690_lexicographic_ordering() {
    let a = der_utf8("zeta");
    let b = der_utf8("alpha");
    let c = der_bool(true);
    let s1 = der_set_sorted(vec![a.clone(), b.clone(), c.clone()]);
    let s2 = der_set_sorted(vec![c, a, b]);
    assert_eq!(s1, s2);
    assert_eq!(s1[0], 0x31);
}

#[test]
fn encode_entitlements_der_deterministic_nested_dict_array_bool_int_data() {
    let mut sub = Dictionary::new();
    sub.insert("k2".into(), Value::Integer(42.into()));
    sub.insert("k1".into(), Value::Boolean(true));

    let mut d1 = Dictionary::new();
    d1.insert(
        "z-arr".into(),
        Value::Array(vec![
            Value::String("one".into()),
            Value::String("two".into()),
        ]),
    );
    d1.insert("a-sub".into(), Value::Dictionary(sub.clone()));
    d1.insert("m-data".into(), Value::Data(vec![1, 2, 3, 4]));

    let mut d2 = Dictionary::new();
    d2.insert("m-data".into(), Value::Data(vec![1, 2, 3, 4]));
    d2.insert("a-sub".into(), Value::Dictionary(sub));
    d2.insert(
        "z-arr".into(),
        Value::Array(vec![
            Value::String("one".into()),
            Value::String("two".into()),
        ]),
    );

    let der1 = encode_entitlements_der(&d1);
    let der2 = encode_entitlements_der(&d2);
    assert_eq!(der1, der2);
    assert_eq!(der1[0], 0x70); // [APPLICATION 16]
}

#[test]
fn private_key_pem_and_der_roundtrip_rsa2048_and_p256() {
    let rsa = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let rsa_pem = rsa.to_pkcs8_pem().unwrap();
    let rsa_der = rsa.to_pkcs8_der().unwrap();
    let rsa_from_pem = CodeSignPrivateKey::from_pem_or_der(rsa_pem.as_bytes()).unwrap();
    let rsa_from_der = CodeSignPrivateKey::from_pem_or_der(&rsa_der).unwrap();
    assert_eq!(
        rsa.public_key_spki_der().unwrap(),
        rsa_from_pem.public_key_spki_der().unwrap()
    );
    assert_eq!(
        rsa.public_key_spki_der().unwrap(),
        rsa_from_der.public_key_spki_der().unwrap()
    );

    let ec = CodeSignPrivateKey::generate_p256();
    let ec_pem = ec.to_pkcs8_pem().unwrap();
    let ec_der = ec.to_pkcs8_der().unwrap();
    let ec_from_pem = CodeSignPrivateKey::from_pem_or_der(ec_pem.as_bytes()).unwrap();
    let ec_from_der = CodeSignPrivateKey::from_pem_or_der(&ec_der).unwrap();
    assert_eq!(
        ec.public_key_spki_der().unwrap(),
        ec_from_pem.public_key_spki_der().unwrap()
    );
    assert_eq!(
        ec.public_key_spki_der().unwrap(),
        ec_from_der.public_key_spki_der().unwrap()
    );

    assert!(CodeSignPrivateKey::from_pem_or_der(
        b"-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----"
    )
    .is_err());
    assert!(CodeSignPrivateKey::from_pem_or_der(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_err());
}

#[test]
fn pkcs10_csr_pem_and_der_tamper_rejection() {
    let ec = CodeSignPrivateKey::generate_p256();
    let pem = build_pkcs10_csr_pem(&ec, "CSR Test", "US").unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    let mut der = build_pkcs10_csr_der(&ec, "CSR Test", "US").unwrap();
    assert!(verify_pkcs10_csr_der(&der).is_ok());

    // Flip 1 bit in CSR signature -> must fail verification
    let last = der.len() - 1;
    der[last] ^= 0x01;
    assert!(verify_pkcs10_csr_der(&der).is_err());
}

#[test]
fn apple_ca_embedded_chain_completion_across_wwdr_generations() {
    let signer = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let leaf = CodeSignPrivateKey::generate_p256();
    let leaf_spki = leaf.public_key_spki_der().unwrap();
    let subj = build_x500_name_cn("Apple Development: Chain Test", "US");

    // Indices 0..3 = Apple Root CA (G3, G1, G2) -> [Leaf, Root] (2 certs)
    // Indices 3..  = WWDR G5, G3, G6 intermediates -> [Leaf, WWDR, Root] (3 certs)
    for (idx, ca_der) in EMBEDDED_APPLE_CA_DERS.iter().enumerate() {
        let ca_meta = extract_x509_meta(ca_der).unwrap();
        let leaf_der = build_x509_certificate_der(
            0x1234 + idx as i64,
            &ca_meta.subject_tlv,
            &subj,
            &leaf_spki,
            &signer,
            false,
        )
        .unwrap();
        let (chain, is_apple) = order_and_complete_apple_chain(vec![leaf_der], &leaf);
        assert!(is_apple, "idx={idx} must be recognized as Apple-issued");
        let expected_len = if ca_meta.issuer_tlv == ca_meta.subject_tlv {
            2
        } else {
            3
        };
        assert_eq!(
            chain.len(),
            expected_len,
            "unexpected chain len at idx={idx}"
        );
    }
}

fn unix_now() -> i64 {
    Utc::now().timestamp()
}

#[test]
fn embedded_wwdr_intermediates_chain_to_embedded_apple_roots_with_real_signatures() {
    // Real Apple certificates: WWDR G3 / G5 (RSA, sha256WithRSA under Apple Root CA) and WWDR G6
    // (P-384, ecdsa-with-SHA384 under Apple Root CA - G3) must verify cryptographically.
    let roots = embedded_apple_root_ders();
    assert_eq!(roots.len(), 3, "Apple Root CA, G2, G3");
    let pool: Vec<&[u8]> = EMBEDDED_APPLE_CA_DERS.to_vec();
    let at = x509_parser::time::ASN1Time::from_timestamp(unix_now()).unwrap();
    let mut verified = 0;
    for der in EMBEDDED_APPLE_CA_DERS.iter().filter(|d| !roots.contains(d)) {
        let path = walk_certificate_chain(
            der,
            &pool,
            &roots,
            Some(&at),
            0,
            false,
            LeafEkuPolicy::CodeSigning,
        )
        .unwrap_or_else(|e| panic!("embedded intermediate failed to chain: {e:#}"));
        assert_eq!(path.len(), 2, "{path:?}");
        assert!(
            path[0].contains("Worldwide Developer Relations"),
            "{path:?}"
        );
        assert!(path[1].contains("Apple Root CA"), "{path:?}");
        verified += 1;

        // Flip one byte of the intermediate's signature: the link must no longer verify.
        let mut forged = der.to_vec();
        let n = forged.len();
        forged[n - 5] ^= 0x01;
        assert!(walk_certificate_chain(
            &forged,
            &pool,
            &roots,
            Some(&at),
            0,
            false,
            LeafEkuPolicy::CodeSigning,
        )
        .is_err());
    }
    assert_eq!(verified, 3, "WWDR G3, G5, G6");
}

fn name_with_ou(cn: &str, ou: &str) -> Vec<u8> {
    let rdn =
        |oid: &[u8], v: &str| der_set_sorted(vec![der_seq(&[der_tlv(0x06, oid), der_utf8(v)])]);
    der_seq(&[
        rdn(&[0x55, 0x04, 0x03], cn),
        rdn(&[0x55, 0x04, 0x0b], ou),
        der_set_sorted(vec![der_seq(&[
            der_tlv(0x06, &[0x55, 0x04, 0x06]),
            der_printable_str("US"),
        ])]),
    ])
}

#[test]
fn chain_validation_checks_signatures_validity_ca_and_code_signing_usage() {
    let root_key = CodeSignPrivateKey::generate_p256();
    let root_name = build_x500_name_cn("Test Root CA", "US");
    let root = build_x509_certificate_der(
        1,
        &root_name,
        &root_name,
        &root_key.public_key_spki_der().unwrap(),
        &root_key,
        true,
    )
    .unwrap();
    let leaf_key = CodeSignPrivateKey::generate_p256();
    let leaf_name = name_with_ou("Apple Development: Test (ABCDE12345)", "TEAMAB1234");
    let leaf_spki = leaf_key.public_key_spki_der().unwrap();
    let leaf = build_x509_certificate_der(2, &root_name, &leaf_name, &leaf_spki, &root_key, false)
        .unwrap();
    let anchors: Vec<&[u8]> = vec![&root];
    let pool: Vec<&[u8]> = vec![&root];

    let path =
        verify_certificate_chain_with_anchors(&leaf, &pool, &anchors, Some(unix_now())).unwrap();
    assert_eq!(path.len(), 2);
    assert_eq!(certificate_team_id(&leaf).as_deref(), Some("TEAMAB1234"));
    assert_eq!(certificate_team_id(&root), None);

    // Expired (validity ends one year after issuance) and not-yet-valid.
    let later = unix_now() + 400 * 86_400;
    let err =
        verify_certificate_chain_with_anchors(&leaf, &pool, &anchors, Some(later)).unwrap_err();
    assert!(format!("{err:#}").contains("validity"), "{err:#}");
    let earlier = unix_now() - 2 * 86_400;
    assert!(verify_certificate_chain_with_anchors(&leaf, &pool, &anchors, Some(earlier)).is_err());

    // Same issuer name, different key: forged.
    let rogue = CodeSignPrivateKey::generate_p256();
    let forged =
        build_x509_certificate_der(3, &root_name, &leaf_name, &leaf_spki, &rogue, false).unwrap();
    let err = verify_certificate_chain_with_anchors(&forged, &pool, &anchors, Some(unix_now()))
        .unwrap_err();
    assert!(format!("{err:#}").contains("does not verify"), "{err:#}");

    // An issuer that is not a CA cannot extend the chain.
    let mid_key = CodeSignPrivateKey::generate_p256();
    let mid_name = build_x500_name_cn("Not A CA", "US");
    let mid = build_x509_certificate_der(
        4,
        &root_name,
        &mid_name,
        &mid_key.public_key_spki_der().unwrap(),
        &root_key,
        false,
    )
    .unwrap();
    let under_mid =
        build_x509_certificate_der(5, &mid_name, &leaf_name, &leaf_spki, &mid_key, false).unwrap();
    let pool2: Vec<&[u8]> = vec![&root, &mid];
    let err = verify_certificate_chain_with_anchors(&under_mid, &pool2, &anchors, Some(unix_now()))
        .unwrap_err();
    assert!(format!("{err:#}").contains("not a CA"), "{err:#}");

    // A root is never accepted as the code-signing leaf; a self-signed leaf has no Apple root.
    assert!(verify_certificate_chain_with_anchors(&root, &pool, &anchors, None).is_err());
    let self_signed = build_self_signed_x509_cert_der(&leaf_key, "Self Signed", "US").unwrap();
    let err =
        verify_certificate_chain_to_apple_root(&self_signed, &[], Some(unix_now())).unwrap_err();
    assert!(format!("{err:#}").contains("Apple root"), "{err:#}");
}

fn ber_indef(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    out.push(0x80);
    out.extend_from_slice(body);
    out.push(0x00);
    out.push(0x00);
    out
}

fn ber_concat(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    body
}

/// Build a genuine RFC 5652 BER indefinite-length CMS matching Apple's `codesign`/`CMSEncoder`
/// container variants (outer `30 80`, `[0] a0 80`, SignedData `30 80`, optional `encapContentInfo`
/// `30 80`, optional `certificates` `a0 80`, optional `signedAttrs` `a0 80`).
fn build_ber_indef_cms(
    code_directory_bytes: &[u8],
    certs_der: &[Vec<u8>],
    signing_key: &CodeSignPrivateKey,
    indef_encap: bool,
    indef_certs: bool,
    indef_signed_attrs: bool,
) -> Vec<u8> {
    let (issuer_tlv, serial_tlv) = extract_x509_issuer_and_serial(&certs_der[0]).unwrap();
    let cd_sha256: [u8; 32] = Sha256::digest(code_directory_bytes).into();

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
    let oid_content_type = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03],
    );
    let oid_message_digest = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04],
    );

    let attr_ct = der_seq(&[
        oid_content_type,
        der_set_sorted(vec![oid_pkcs7_data.clone()]),
    ]);
    let attr_md = der_seq(&[
        oid_message_digest,
        der_set_sorted(vec![der_octet(&cd_sha256)]),
    ]);

    let signed_attrs_set = der_set_sorted(vec![attr_ct, attr_md]);
    let raw_sig = signing_key.sign_der_bytes(&signed_attrs_set);

    let signed_attrs_field = if indef_signed_attrs {
        ber_indef(0xa0, &der_value(&signed_attrs_set))
    } else {
        let mut s = signed_attrs_set;
        s[0] = 0xa0;
        s
    };

    let alg_sha256 = der_seq(&[oid_sha256, vec![0x05, 0x00]]);
    let issuer_and_serial = der_seq(&[issuer_tlv, serial_tlv]);
    let signer_info = der_seq(&[
        der_int_i64(1),
        issuer_and_serial,
        alg_sha256.clone(),
        signed_attrs_field,
        signing_key.signature_algorithm_der(),
        der_octet(&raw_sig),
    ]);

    let encap = if indef_encap {
        ber_indef(0x30, &oid_pkcs7_data)
    } else {
        der_seq(&[oid_pkcs7_data])
    };

    let mut certs_concat = Vec::new();
    for c in certs_der {
        certs_concat.extend_from_slice(c);
    }
    let certs_field = if indef_certs {
        ber_indef(0xa0, &certs_concat)
    } else {
        der_tlv(0xa0, &certs_concat)
    };

    let sd_body = ber_concat(&[
        der_int_i64(1),
        der_set_sorted(vec![alg_sha256]),
        encap,
        certs_field,
        der_set_sorted(vec![signer_info]),
    ]);
    let signed_data = ber_indef(0x30, &sd_body);
    let ctx0 = ber_indef(0xa0, &signed_data);
    let ci_body = ber_concat(&[oid_pkcs7_signed_data, ctx0]);
    ber_indef(0x30, &ci_body)
}

#[test]
fn ber_indefinite_length_cms_verifies_for_rsa2048_and_p256() {
    let cd = b"synthetic-code-directory-payload-for-ber-cms-test";
    let keys = [
        CodeSignPrivateKey::test_fixture_rsa_2048(0),
        CodeSignPrivateKey::generate_p256(),
    ];
    for (idx, key) in keys.iter().enumerate() {
        let cert =
            build_self_signed_x509_cert_der(key, &format!("BER Test Signer {idx}"), "US").unwrap();
        // Test Apple dev-signed shape, Apple App Store export shape, and indefinite signedAttrs
        for (indef_encap, indef_certs, indef_attrs) in [
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let mut cms = build_ber_indef_cms(
                cd,
                std::slice::from_ref(&cert),
                key,
                indef_encap,
                indef_certs,
                indef_attrs,
            );
            // Strict DER decoding must still reject the BER indefinite-length outer container
            assert!(
                cms::content_info::ContentInfo::from_der(&cms).is_err(),
                "strict DER decoding must still reject 0x80 indefinite length"
            );
            // CMS verifier must accept BER indefinite-length containers
            let ncerts = verify_apple_cms_signature(&cms, cd).unwrap_or_else(|e| {
                panic!(
                    "BER CMS verify failed (idx={idx}, encap={indef_encap}, certs={indef_certs}, attrs={indef_attrs}): {e:#}"
                )
            });
            assert_eq!(ncerts, 1);

            // Trailing zero padding (as emitted in Mach-O SuperBlob slot) must also verify
            cms.extend_from_slice(&[0u8; 16]);
            assert_eq!(verify_apple_cms_signature(&cms, cd).unwrap(), 1);
        }
    }
}

#[test]
fn ber_indefinite_length_cms_rejects_tampered_signature_and_digest() {
    let cd = b"synthetic-code-directory-ber-tamper";
    for key in [
        CodeSignPrivateKey::test_fixture_rsa_2048(1),
        CodeSignPrivateKey::generate_p256(),
    ] {
        let cert = build_self_signed_x509_cert_der(&key, "BER Tamper Signer", "US").unwrap();
        let cms = build_ber_indef_cms(cd, &[cert], &key, true, true, true);
        assert_eq!(verify_apple_cms_signature(&cms, cd).unwrap(), 1);

        // 1. Wrong CodeDirectory bytes -> messageDigest mismatch
        let err = verify_apple_cms_signature(&cms, b"tampered-code-directory").unwrap_err();
        assert!(format!("{err:#}").contains("messageDigest"), "{err:#}");

        // 2. Flip 1 bit in the embedded messageDigest bytes inside signedAttrs
        let expected_hash: [u8; 32] = Sha256::digest(cd).into();
        let md_pos = cms
            .windows(32)
            .position(|w| w == expected_hash.as_slice())
            .expect("messageDigest present in BER CMS");
        let mut bad_md = cms.clone();
        bad_md[md_pos] ^= 0x01;
        let err = verify_apple_cms_signature(&bad_md, cd).unwrap_err();
        assert!(format!("{err:#}").contains("messageDigest"), "{err:#}");

        // 3. Flip 1 bit in the cryptographic signature bytes (right before the 3 trailing EOCs)
        let mut bad_sig = cms.clone();
        let sig_byte = bad_sig.len() - 8; // inside signature OCTET STRING before 00 00 00 00 00 00
        bad_sig[sig_byte] ^= 0x01;
        let err = verify_apple_cms_signature(&bad_sig, cd).unwrap_err();
        assert!(format!("{err:#}").contains("signature"), "{err:#}");
    }
}

#[test]
fn ber_cms_rejects_sha1_and_non_sha256_digest_algorithms() {
    let cd = b"synthetic-code-directory-digest-alg-policy";
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "Digest Alg Policy", "US").unwrap();
    let (issuer_tlv, serial_tlv) = extract_x509_issuer_and_serial(&cert).unwrap();

    let build_with_digest_oid = |oid_bytes: &[u8], md_bytes: &[u8]| -> Vec<u8> {
        let oid_pkcs7_data = der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
        );
        let oid_pkcs7_signed_data = der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
        );
        let oid_digest = der_tlv(0x06, oid_bytes);
        let oid_content_type = der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03],
        );
        let oid_message_digest = der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04],
        );

        let attr_ct = der_seq(&[
            oid_content_type,
            der_set_sorted(vec![oid_pkcs7_data.clone()]),
        ]);
        let attr_md = der_seq(&[
            oid_message_digest,
            der_set_sorted(vec![der_octet(md_bytes)]),
        ]);
        let signed_attrs_set = der_set_sorted(vec![attr_ct, attr_md]);
        let raw_sig = key.sign_der_bytes(&signed_attrs_set);
        let mut signed_attrs_field = signed_attrs_set;
        signed_attrs_field[0] = 0xa0;

        let alg = der_seq(&[oid_digest, vec![0x05, 0x00]]);
        let signer_info = der_seq(&[
            der_int_i64(1),
            der_seq(&[issuer_tlv.clone(), serial_tlv.clone()]),
            alg.clone(),
            signed_attrs_field,
            key.signature_algorithm_der(),
            der_octet(&raw_sig),
        ]);
        let sd = ber_indef(
            0x30,
            &ber_concat(&[
                der_int_i64(1),
                der_set_sorted(vec![alg]),
                der_seq(&[oid_pkcs7_data]),
                ber_indef(0xa0, &cert),
                der_set_sorted(vec![signer_info]),
            ]),
        );
        ber_indef(
            0x30,
            &ber_concat(&[oid_pkcs7_signed_data, ber_indef(0xa0, &sd)]),
        )
    };

    // SHA-1 (1.3.14.3.2.26) MUST be explicitly rejected as deprecated
    let sha1_digest: [u8; 20] = Sha1::digest(cd).into();
    let sha1_cms = build_with_digest_oid(&[0x2b, 0x0e, 0x03, 0x02, 0x1a], &sha1_digest);
    let err = verify_apple_cms_signature(&sha1_cms, cd).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("SHA-1") && msg.contains("SHA-256 required"),
        "{msg}"
    );

    // Non-SHA-256 OID (e.g. SHA-384: 2.16.840.1.101.3.4.2.2) MUST be rejected cleanly
    let sha384_cms = build_with_digest_oid(
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        &[0xaa; 48],
    );
    let err = verify_apple_cms_signature(&sha384_cms, cd).unwrap_err();
    assert!(format!("{err:#}").contains("SHA-256 required"), "{err:#}");
}

#[test]
fn ber_cms_sorts_unsorted_signed_attrs_and_rejects_duplicate_digest_and_trailing_garbage() {
    let cd = b"synthetic-code-directory-set-sort-dup-trailing";
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "BER Sort Signer", "US").unwrap();
    let (issuer_tlv, serial_tlv) = extract_x509_issuer_and_serial(&cert).unwrap();
    let cd_sha256: [u8; 32] = Sha256::digest(cd).into();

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
    let oid_content_type = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03],
    );
    let oid_message_digest = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04],
    );

    let attr_ct = der_seq(&[
        oid_content_type,
        der_set_sorted(vec![oid_pkcs7_data.clone()]),
    ]);
    let attr_md = der_seq(&[
        oid_message_digest,
        der_set_sorted(vec![der_octet(&cd_sha256)]),
    ]);

    let wrap_cms = |signed_attrs_field: Vec<u8>, raw_sig: Vec<u8>| -> Vec<u8> {
        let alg_sha256 = der_seq(&[oid_sha256.clone(), vec![0x05, 0x00]]);
        let signer_info = der_seq(&[
            der_int_i64(1),
            der_seq(&[issuer_tlv.clone(), serial_tlv.clone()]),
            alg_sha256.clone(),
            signed_attrs_field,
            key.signature_algorithm_der(),
            der_octet(&raw_sig),
        ]);
        let sd = ber_indef(
            0x30,
            &ber_concat(&[
                der_int_i64(1),
                der_set_sorted(vec![alg_sha256]),
                ber_indef(0x30, &oid_pkcs7_data),
                ber_indef(0xa0, &cert),
                der_set_sorted(vec![signer_info]),
            ]),
        );
        ber_indef(
            0x30,
            &ber_concat(&[oid_pkcs7_signed_data.clone(), ber_indef(0xa0, &sd)]),
        )
    };

    // (a) Unsorted BER indefinite-length signedAttrs MUST verify against a DER-sorted signature
    let canonical_set = der_set_sorted(vec![attr_ct.clone(), attr_md.clone()]);
    let sig_over_sorted = key.sign_der_bytes(&canonical_set);
    let mut reversed_attrs = vec![attr_ct.clone(), attr_md.clone()];
    reversed_attrs.sort();
    reversed_attrs.reverse();
    assert_ne!(
        ber_concat(&reversed_attrs),
        {
            let mut sorted = vec![attr_ct.clone(), attr_md.clone()];
            sorted.sort();
            ber_concat(&sorted)
        },
        "test fixture attributes must be strictly out of DER order"
    );
    let unsorted_cms = wrap_cms(
        ber_indef(0xa0, &ber_concat(&reversed_attrs)),
        sig_over_sorted,
    );
    assert_eq!(
        verify_apple_cms_signature(&unsorted_cms, cd).unwrap(),
        1,
        "unsorted BER indefinite-length signedAttrs must canonicalize via der_set_sorted"
    );

    // (b) Duplicate messageDigest attribute MUST be rejected even if validly signed
    let dup_attrs_set = der_set_sorted(vec![attr_ct, attr_md.clone(), attr_md]);
    let dup_sig = key.sign_der_bytes(&dup_attrs_set);
    let dup_cms = wrap_cms(ber_indef(0xa0, &der_value(&dup_attrs_set)), dup_sig);
    let err = verify_apple_cms_signature(&dup_cms, cd).unwrap_err();
    assert!(
        format!("{err:#}").contains("duplicate messageDigest"),
        "{err:#}"
    );

    // (c) Non-zero trailing garbage after outer ContentInfo MUST be rejected
    let mut with_nonzero = unsorted_cms.clone();
    with_nonzero.push(0x01);
    let err = verify_apple_cms_signature(&with_nonzero, cd).unwrap_err();
    assert!(format!("{err:#}").contains("non-zero trailing"), "{err:#}");

    let mut with_padded_garbage = unsorted_cms.clone();
    with_padded_garbage.extend_from_slice(&[0x00, 0x00, 0xde, 0xad]);
    let err = verify_apple_cms_signature(&with_padded_garbage, cd).unwrap_err();
    assert!(format!("{err:#}").contains("non-zero trailing"), "{err:#}");

    // Pure zero padding after outer ContentInfo (SuperBlob slot padding) still succeeds
    let mut with_zero_pad = unsorted_cms;
    with_zero_pad.extend_from_slice(&[0x00; 12]);
    assert_eq!(verify_apple_cms_signature(&with_zero_pad, cd).unwrap(), 1);
}

#[test]
fn ber_tlv_rejects_primitive_indef_missing_misplaced_eoc_overflow_depth_and_truncations() {
    // The CMS verifier decodes with `der` in BER mode; `Any::from_ber` is that reader on a
    // single TLV, and every case is also fed to the verifier itself.
    let cd = b"ber-truncation-cd";

    // (a) Primitive tags with indefinite length 0x80 MUST be rejected (X.690 §8.1.3.6)
    for prim_tag in [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0c, 0x13, 0x80, 0x81] {
        // Well-formed EOC right after the length octet: only the primitive form is wrong.
        let clean = vec![prim_tag, 0x80, 0x00, 0x00];
        let err = Any::from_ber(&clean).unwrap_err();
        assert_eq!(
            err.kind(),
            der::ErrorKind::IndefiniteLength,
            "expected primitive indefinite-length rejection for tag {prim_tag:#04x}, got: {err}"
        );
        assert!(verify_apple_cms_signature(&clean, cd).is_err());
        let bad = vec![prim_tag, 0x80, 0x01, 0x00, 0x00];
        assert!(Any::from_ber(&bad).is_err());
        assert!(verify_apple_cms_signature(&bad, cd).is_err());
        // Inside an otherwise valid indefinite-length SEQUENCE
        let nested = [&[0x30, 0x80][..], &bad, &[0x00, 0x00]].concat();
        assert!(Any::from_ber(&nested).is_err());
        assert!(verify_apple_cms_signature(&nested, cd).is_err());
    }

    // (b) Missing / truncated / malformed EOC MUST be rejected
    for bad in [
        &[0x30, 0x80][..],
        &[0x30, 0x80, 0x02, 0x01, 0x01],
        &[0x30, 0x80, 0x02, 0x01, 0x01, 0x00],
        &[0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x01],
    ] {
        assert!(Any::from_ber(bad).is_err(), "accepted {bad:02x?}");
        assert!(verify_apple_cms_signature(bad, cd).is_err());
    }

    // (c) Misplaced EOC (top-level or inside definite-length container) MUST be rejected
    assert!(Any::from_ber(&[0x00, 0x00]).is_err());
    let def_with_eoc = [0x30u8, 0x02, 0x00, 0x00];
    let outer = Any::from_ber(&def_with_eoc).unwrap();
    assert!(Any::from_ber(outer.value()).is_err());
    assert!(verify_apple_cms_signature(&def_with_eoc, cd).is_err());

    // (d) Oversized / overflowing / non-minimal definite length octets MUST be rejected
    for bad in [
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00],
        vec![0x30, 0xff, 0x01, 0x02],
        vec![0x30, 0x81, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00],
        vec![0x30, 0x82, 0x00, 0x80],
    ] {
        assert!(Any::from_ber(&bad).is_err(), "BER accepted {bad:02x?}");
        assert!(Any::from_der(&bad).is_err(), "DER accepted {bad:02x?}");
        assert!(verify_apple_cms_signature(&bad, cd).is_err());
        assert!(extract_x509_meta(&bad).is_err());
        assert!(verify_pkcs10_csr_der(&bad).is_err());
    }

    // (e) Excessive nesting depth exceeding MAX_BER_DEPTH MUST fail without stack overflow
    let make_nested = |levels: usize| -> Vec<u8> {
        let mut v = Vec::with_capacity(levels * 4 + 3);
        for _ in 0..levels {
            v.extend_from_slice(&[0x30, 0x80]);
        }
        v.extend_from_slice(&[0x05, 0x00]); // NULL leaf at depth == levels
        for _ in 0..levels {
            v.extend_from_slice(&[0x00, 0x00]);
        }
        v
    };
    assert!(Any::from_ber(&make_nested(MAX_BER_DEPTH)).is_ok());
    let over_err = Any::from_ber(&make_nested(MAX_BER_DEPTH + 1)).unwrap_err();
    assert_eq!(over_err.kind(), der::ErrorKind::NestingDepth, "{over_err}");
    assert!(Any::from_ber(&make_nested(500)).is_err());
    let at_limit = verify_apple_cms_signature(&make_nested(MAX_BER_DEPTH), cd).unwrap_err();
    assert!(!format!("{at_limit:#}").contains("nested"), "{at_limit:#}");
    let over_cms = verify_apple_cms_signature(&make_nested(MAX_BER_DEPTH + 1), cd).unwrap_err();
    assert!(
        format!("{over_cms:#}").contains("too many nested"),
        "{over_cms:#}"
    );
    assert!(verify_apple_cms_signature(&make_nested(500), cd).is_err());

    // (f) Truncation at EVERY byte offset of a valid BER CMS must return Err and never panic
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "BER Truncation Signer", "US").unwrap();
    let valid_cms = build_ber_indef_cms(cd, &[cert], &key, true, true, true);
    assert_eq!(verify_apple_cms_signature(&valid_cms, cd).unwrap(), 1);
    for cut in 0..valid_cms.len() {
        assert!(
            verify_apple_cms_signature(&valid_cms[..cut], cd).is_err(),
            "truncated BER CMS at offset {cut}/{} unexpectedly verified",
            valid_cms.len()
        );
    }
}

/// Build a synthetic X.509 v3 certificate with configurable `ExtendedKeyUsage` (`codeSigning`
/// vs `timeStamping`) and custom validity window (in days relative to now).
#[allow(clippy::too_many_arguments)]
fn build_x509_cert_with_eku_and_window(
    serial: i64,
    issuer_name_tlv: &[u8],
    subject_name_tlv: &[u8],
    subject_spki_tlv: &[u8],
    issuer_signing_key: &CodeSignPrivateKey,
    is_ca: bool,
    eku_oid: Option<&[u8]>,
    not_before_offset_secs: i64,
    not_after_offset_secs: i64,
) -> Vec<u8> {
    let now = Utc::now();
    let not_before = (now + ChronoDuration::seconds(not_before_offset_secs))
        .format("%y%m%d%H%M%SZ")
        .to_string();
    let not_after = (now + ChronoDuration::seconds(not_after_offset_secs))
        .format("%y%m%d%H%M%SZ")
        .to_string();

    let version_explicit = der_tlv(0xa0, &der_int_i64(2));
    let serial_tlv = der_int_i64(serial.max(1));
    let sig_alg = issuer_signing_key.signature_algorithm_der();
    let validity = der_seq(&[
        der_tlv(0x17, not_before.as_bytes()),
        der_tlv(0x17, not_after.as_bytes()),
    ]);
    let bc_val = if is_ca {
        der_seq(&[der_bool(true)])
    } else {
        der_seq(&[])
    };
    let ext_bc = der_seq(&[
        der_tlv(0x06, &[0x55, 0x1d, 0x13]),
        der_bool(true),
        der_octet(&bc_val),
    ]);
    let ku_bits = if is_ca {
        der_tlv(0x03, &[0x01, 0x06])
    } else {
        der_tlv(0x03, &[0x07, 0x80])
    };
    let ext_ku = der_seq(&[
        der_tlv(0x06, &[0x55, 0x1d, 0x0f]),
        der_bool(true),
        der_octet(&ku_bits),
    ]);
    let mut exts = vec![ext_bc, ext_ku];
    if let Some(oid) = eku_oid {
        let eku_val = der_seq(&[der_tlv(0x06, oid)]);
        exts.push(der_seq(&[
            der_tlv(0x06, &[0x55, 0x1d, 0x25]),
            der_bool(true),
            der_octet(&eku_val),
        ]));
    }
    let exts_explicit = der_tlv(0xa3, &der_seq(&exts));
    let tbs = der_seq(&[
        version_explicit,
        serial_tlv,
        sig_alg.clone(),
        issuer_name_tlv.to_vec(),
        validity,
        subject_name_tlv.to_vec(),
        subject_spki_tlv.to_vec(),
        exts_explicit,
    ]);
    let sig = issuer_signing_key.sign_der_bytes(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

fn sign_rsa_pkcs1_with_digest(
    key: &CodeSignPrivateKey,
    digest_alg: CmsDigestAlg,
    msg: &[u8],
) -> Vec<u8> {
    match (key, digest_alg) {
        (CodeSignPrivateKey::Rsa(k), CmsDigestAlg::Sha1) => {
            const PKCS1V15_SHA1_PREFIX: &[u8] = &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ];
            let scheme = rsa::Pkcs1v15Sign {
                hash_len: Some(20),
                prefix: PKCS1V15_SHA1_PREFIX.into(),
            };
            let digest: [u8; 20] = Sha1::digest(msg).into();
            k.sign(scheme, &digest).unwrap()
        }
        (CodeSignPrivateKey::Rsa(k), CmsDigestAlg::Sha256) => {
            RsaSigningKey::<Sha256>::new((**k).clone())
                .sign(msg)
                .to_vec()
        }
        (CodeSignPrivateKey::Rsa(k), CmsDigestAlg::Sha384) => {
            RsaSigningKey::<Sha384>::new((**k).clone())
                .sign(msg)
                .to_vec()
        }
        (CodeSignPrivateKey::Rsa(k), CmsDigestAlg::Sha512) => {
            RsaSigningKey::<Sha512>::new((**k).clone())
                .sign(msg)
                .to_vec()
        }
        (CodeSignPrivateKey::P256(_), CmsDigestAlg::Sha256) => key.sign_der_bytes(msg),
        _ => panic!("unsupported test key/digest combination"),
    }
}

fn build_synthetic_rfc3161_timestamp_token(
    outer_sig_bytes: &[u8],
    imprint_alg: CmsDigestAlg,
    ts_digest_alg: CmsDigestAlg,
    ts_sig_alg_der: Vec<u8>,
    tsa_certs: &[Vec<u8>],
    tsa_key: &CodeSignPrivateKey,
    gen_time_utc: &str,
) -> Vec<u8> {
    build_synthetic_rfc3161_timestamp_token_with_econtent(
        outer_sig_bytes,
        imprint_alg,
        ts_digest_alg,
        ts_sig_alg_der,
        tsa_certs,
        tsa_key,
        gen_time_utc,
        der_octet,
    )
}

/// [`build_synthetic_rfc3161_timestamp_token`] with a caller-chosen encoding of the `eContent`
/// OCTET STRING around the DER `TSTInfo`.
#[allow(clippy::too_many_arguments)]
fn build_synthetic_rfc3161_timestamp_token_with_econtent(
    outer_sig_bytes: &[u8],
    imprint_alg: CmsDigestAlg,
    ts_digest_alg: CmsDigestAlg,
    ts_sig_alg_der: Vec<u8>,
    tsa_certs: &[Vec<u8>],
    tsa_key: &CodeSignPrivateKey,
    gen_time_utc: &str,
    econtent: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let alg_oid_for = |a: CmsDigestAlg| match a {
        CmsDigestAlg::Sha1 => OID_SHA1,
        CmsDigestAlg::Sha256 => OID_SHA256,
        CmsDigestAlg::Sha384 => OID_SHA384,
        CmsDigestAlg::Sha512 => OID_SHA512,
    };
    let imprint_hash = imprint_alg.digest(outer_sig_bytes);
    let msg_imprint = der_seq(&[
        der_seq(&[der_tlv(0x06, alg_oid_for(imprint_alg)), vec![0x05, 0x00]]),
        der_octet(&imprint_hash),
    ]);
    // Synthetic TSA policy OID 1.2.840.113635.100.2.3
    let policy_oid = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x02, 0x03],
    );
    let tst_info = der_seq(&[
        der_int_i64(1),
        policy_oid,
        msg_imprint,
        der_int_i64(0x123456),
        der_tlv(0x18, gen_time_utc.as_bytes()),
    ]);

    let (tsa_issuer, tsa_serial) = extract_x509_issuer_and_serial(&tsa_certs[0]).unwrap();
    let tst_digest = ts_digest_alg.digest(&tst_info);
    let attr_ct = der_seq(&[
        der_tlv(0x06, OID_CONTENT_TYPE),
        der_set_sorted(vec![der_tlv(0x06, OID_CT_TST_INFO)]),
    ]);
    let attr_md = der_seq(&[
        der_tlv(0x06, OID_MESSAGE_DIGEST),
        der_set_sorted(vec![der_octet(&tst_digest)]),
    ]);
    let signed_attrs_set = der_set_sorted(vec![attr_ct, attr_md]);
    let ts_sig = sign_rsa_pkcs1_with_digest(tsa_key, ts_digest_alg, &signed_attrs_set);
    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xa0;

    let ts_dalg_der = der_seq(&[der_tlv(0x06, alg_oid_for(ts_digest_alg)), vec![0x05, 0x00]]);
    let ts_signer_info = der_seq(&[
        der_int_i64(1),
        der_seq(&[tsa_issuer, tsa_serial]),
        ts_dalg_der.clone(),
        signed_attrs_implicit,
        ts_sig_alg_der,
        der_octet(&ts_sig),
    ]);
    let mut certs_cat = Vec::new();
    for c in tsa_certs {
        certs_cat.extend_from_slice(c);
    }
    let encap = der_seq(&[
        der_tlv(0x06, OID_CT_TST_INFO),
        der_tlv(0xa0, &econtent(&tst_info)),
    ]);
    let signed_data = der_seq(&[
        der_int_i64(3),
        der_set_sorted(vec![ts_dalg_der]),
        encap,
        der_tlv(0xa0, &certs_cat),
        der_set_sorted(vec![ts_signer_info]),
    ]);
    der_seq(&[
        der_tlv(0x06, OID_PKCS7_SIGNED_DATA),
        der_tlv(0xa0, &signed_data),
    ])
}

fn build_custom_cms(
    cd: &[u8],
    cert: &[u8],
    key: &CodeSignPrivateKey,
    sig_alg_der: Vec<u8>,
    unsigned_attrs_tlv: Option<Vec<u8>>,
    extra_sd_trailing: Option<Vec<u8>>,
) -> (Vec<u8>, Vec<u8>) {
    let (issuer_tlv, serial_tlv) = extract_x509_issuer_and_serial(cert).unwrap();
    let cd_sha256: [u8; 32] = Sha256::digest(cd).into();
    let oid_pkcs7_data = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    let oid_sha256 = der_tlv(0x06, OID_SHA256);

    let attr_ct = der_seq(&[
        der_tlv(0x06, OID_CONTENT_TYPE),
        der_set_sorted(vec![oid_pkcs7_data.clone()]),
    ]);
    let attr_md = der_seq(&[
        der_tlv(0x06, OID_MESSAGE_DIGEST),
        der_set_sorted(vec![der_octet(&cd_sha256)]),
    ]);
    let signed_attrs_set = der_set_sorted(vec![attr_ct, attr_md]);
    let raw_sig = key.sign_der_bytes(&signed_attrs_set);
    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xa0;

    let alg_sha256 = der_seq(&[oid_sha256, vec![0x05, 0x00]]);
    let mut si_fields = vec![
        der_int_i64(1),
        der_seq(&[issuer_tlv, serial_tlv]),
        alg_sha256.clone(),
        signed_attrs_implicit,
        sig_alg_der,
        der_octet(&raw_sig),
    ];
    if let Some(u) = unsigned_attrs_tlv {
        si_fields.push(u);
    }
    let signer_info = der_seq(&si_fields);
    let mut sd_fields = vec![
        der_int_i64(1),
        der_set_sorted(vec![alg_sha256]),
        der_seq(&[oid_pkcs7_data]),
        der_tlv(0xa0, cert),
        der_set_sorted(vec![signer_info]),
    ];
    if let Some(extra) = extra_sd_trailing {
        sd_fields.push(extra);
    }
    let signed_data = der_seq(&sd_fields);
    let cms = der_seq(&[
        der_tlv(0x06, OID_PKCS7_SIGNED_DATA),
        der_tlv(0xa0, &signed_data),
    ]);
    (cms, raw_sig)
}

#[test]
fn cms_signature_algorithm_strict_validation_rsa_and_p256() {
    let cd = b"synthetic-cd-sigalg-validation";
    let rsa_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let rsa_cert = build_self_signed_x509_cert_der(&rsa_key, "RSA SigAlg", "US").unwrap();
    let ec_key = CodeSignPrivateKey::generate_p256();
    let ec_cert = build_self_signed_x509_cert_der(&ec_key, "EC SigAlg", "US").unwrap();

    // Valid RSA signatureAlgorithm encodings: sha256WithRSAEncryption & rsaEncryption (NULL or absent)
    for valid_rsa_alg in [
        der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), vec![0x05, 0x00]]),
        der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA)]),
        der_seq(&[der_tlv(0x06, OID_RSA_ENCRYPTION), vec![0x05, 0x00]]),
        der_seq(&[der_tlv(0x06, OID_RSA_ENCRYPTION)]),
    ] {
        let (cms, _) = build_custom_cms(cd, &rsa_cert, &rsa_key, valid_rsa_alg, None, None);
        assert_eq!(verify_apple_cms_signature(&cms, cd).unwrap(), 1);
    }

    // Valid ECDSA P-256 signatureAlgorithm: ecdsa-with-SHA256 with omitted parameters
    let valid_ec_alg = der_seq(&[der_tlv(0x06, OID_ECDSA_WITH_SHA256)]);
    let (ec_cms, _) = build_custom_cms(cd, &ec_cert, &ec_key, valid_ec_alg, None, None);
    assert_eq!(verify_apple_cms_signature(&ec_cms, cd).unwrap(), 1);

    // Tampered / weak / mismatched / malformed RSA signatureAlgorithm OIDs MUST FAIL
    let bad_rsa_algs: Vec<(&str, Vec<u8>)> = vec![
        (
            "sha1WithRSA",
            der_seq(&[der_tlv(0x06, OID_SHA1_WITH_RSA), vec![0x05, 0x00]]),
        ),
        (
            "md5WithRSA",
            der_seq(&[
                der_tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04],
                ),
                vec![0x05, 0x00],
            ]),
        ),
        (
            "sha384WithRSA",
            der_seq(&[der_tlv(0x06, OID_SHA384_WITH_RSA), vec![0x05, 0x00]]),
        ),
        (
            "key-mismatch ecdsa",
            der_seq(&[der_tlv(0x06, OID_ECDSA_WITH_SHA256)]),
        ),
        (
            "unknown OID",
            der_seq(&[der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x63],
            )]),
        ),
        (
            "non-NULL params",
            der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), der_int_i64(1)]),
        ),
    ];
    // AlgorithmIdentifiers that are not `SEQUENCE { OID, ANY OPTIONAL }` fail while decoding
    // the SignerInfo, before the algorithm is looked at.
    let malformed_rsa_algs: Vec<(&str, Vec<u8>)> = vec![
        (
            "trailing bytes after NULL",
            der_seq(&[
                der_tlv(0x06, OID_SHA256_WITH_RSA),
                vec![0x05, 0x00],
                vec![0x05, 0x00],
            ]),
        ),
        ("empty SEQUENCE", der_seq(&[])),
    ];
    for (name, alg) in malformed_rsa_algs {
        let (cms, _) = build_custom_cms(cd, &rsa_cert, &rsa_key, alg, None, None);
        let err = verify_apple_cms_signature(&cms, cd).expect_err(&format!(
            "RSA CMS with malformed signatureAlgorithm ({name}) must fail"
        ));
        assert!(
            format!("{err:#}").contains("decoding CMS SignedData"),
            "expected SignedData decode error for {name}, got: {err:#}"
        );
    }
    for (name, alg) in bad_rsa_algs {
        let (cms, _) = build_custom_cms(cd, &rsa_cert, &rsa_key, alg, None, None);
        let err = verify_apple_cms_signature(&cms, cd).expect_err(&format!(
            "RSA CMS with bad signatureAlgorithm ({name}) must fail"
        ));
        assert!(
            format!("{err:#}").contains("signatureAlgorithm"),
            "expected signatureAlgorithm error for {name}, got: {err:#}"
        );
    }

    // Tampered / weak / mismatched / malformed P-256 signatureAlgorithm OIDs MUST FAIL
    let bad_ec_algs: Vec<(&str, Vec<u8>)> = vec![
        (
            "key-mismatch sha256WithRSA",
            der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), vec![0x05, 0x00]]),
        ),
        (
            "key-mismatch rsaEncryption",
            der_seq(&[der_tlv(0x06, OID_RSA_ENCRYPTION), vec![0x05, 0x00]]),
        ),
        (
            "bare id-ecPublicKey",
            der_seq(&[der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])]),
        ),
        (
            "ecdsa-with-SHA1",
            der_seq(&[der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01])]),
        ),
        (
            "ecdsa-with-SHA256 with forbidden NULL param",
            der_seq(&[der_tlv(0x06, OID_ECDSA_WITH_SHA256), vec![0x05, 0x00]]),
        ),
    ];
    for (name, alg) in bad_ec_algs {
        let (cms, _) = build_custom_cms(cd, &ec_cert, &ec_key, alg, None, None);
        let err = verify_apple_cms_signature(&cms, cd).expect_err(&format!(
            "P-256 CMS with bad signatureAlgorithm ({name}) must fail"
        ));
        assert!(
            format!("{err:#}").contains("signatureAlgorithm"),
            "expected signatureAlgorithm error for {name}, got: {err:#}"
        );
    }
}

#[test]
fn rfc3161_timestamp_token_verifies_and_rejects_all_tampering() {
    let cd = b"synthetic-cd-rfc3161-timestamp";
    let signer_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let signer_cert =
        build_self_signed_x509_cert_der(&signer_key, "Outer CMS Signer", "US").unwrap();

    // Synthetic TSA hierarchy: Root CA -> TSA Leaf (with id-kp-timeStamping EKU 1.3.6.1.5.5.7.3.8)
    let tsa_root_key = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let tsa_root_name = build_x500_name_cn("Synthetic TSA Root CA", "US");
    let tsa_root_spki = tsa_root_key.public_key_spki_der().unwrap();
    let tsa_root_cert = build_x509_cert_with_eku_and_window(
        1,
        &tsa_root_name,
        &tsa_root_name,
        &tsa_root_spki,
        &tsa_root_key,
        true,
        None,
        -86400 * 365,
        86400 * 365,
    );

    let tsa_leaf_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let tsa_leaf_name = build_x500_name_cn("Synthetic TSA Signer", "US");
    let tsa_leaf_spki = tsa_leaf_key.public_key_spki_der().unwrap();
    // id-kp-timeStamping = 1.3.6.1.5.5.7.3.8
    let oid_kp_timestamping = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
    let tsa_leaf_cert = build_x509_cert_with_eku_and_window(
        2,
        &tsa_root_name,
        &tsa_leaf_name,
        &tsa_leaf_spki,
        &tsa_root_key,
        false,
        Some(oid_kp_timestamping),
        -86400 * 30,
        86400 * 30,
    );
    let gen_time = Utc::now();
    let gen_time_utc = gen_time.format("%Y%m%d%H%M%SZ").to_string();
    let gen_time_unix = gen_time.timestamp();

    // First compute outer signature bytes
    let (plain_cms, outer_sig) = build_custom_cms(
        cd,
        &signer_cert,
        &signer_key,
        signer_key.signature_algorithm_der(),
        None,
        None,
    );
    let plain_check = verify_apple_cms_signature_with_chain(&plain_cms, cd, unix_now()).unwrap();
    assert!(!plain_check.has_timestamp);
    assert_eq!(plain_check.timestamp_verified, None);
    assert_eq!(plain_check.timestamp_apple_chain_trusted, None);
    assert_eq!(plain_check.timestamp_error, None);

    // 1. Valid synthetic RFC 3161 timestamps:
    //    (a) SHA-256 imprint + RSA SHA-1 TSA (Apple's real Developer ID TSA profile)
    //    (b) SHA-256 imprint + RSA SHA-256 TSA
    //    (c) SHA-384 imprint + RSA SHA-384 TSA
    //    (d) SHA-1 imprint + P-256 SHA-256 TSA
    let ec_tsa_key = CodeSignPrivateKey::generate_p256();
    let ec_tsa_cert = build_x509_cert_with_eku_and_window(
        3,
        &tsa_root_name,
        &build_x500_name_cn("Synthetic EC TSA", "US"),
        &ec_tsa_key.public_key_spki_der().unwrap(),
        &tsa_root_key,
        false,
        Some(oid_kp_timestamping),
        -86400 * 30,
        86400 * 30,
    );
    struct TsCase<'a> {
        imprint_alg: CmsDigestAlg,
        ts_dalg: CmsDigestAlg,
        ts_salg: Vec<u8>,
        tsa_chain: Vec<Vec<u8>>,
        tsa_key: &'a CodeSignPrivateKey,
    }
    let cases = [
        TsCase {
            imprint_alg: CmsDigestAlg::Sha256,
            ts_dalg: CmsDigestAlg::Sha1,
            ts_salg: der_seq(&[der_tlv(0x06, OID_RSA_ENCRYPTION), vec![0x05, 0x00]]),
            tsa_chain: vec![tsa_leaf_cert.clone(), tsa_root_cert.clone()],
            tsa_key: &tsa_leaf_key,
        },
        TsCase {
            imprint_alg: CmsDigestAlg::Sha256,
            ts_dalg: CmsDigestAlg::Sha256,
            ts_salg: der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), vec![0x05, 0x00]]),
            tsa_chain: vec![tsa_leaf_cert.clone(), tsa_root_cert.clone()],
            tsa_key: &tsa_leaf_key,
        },
        TsCase {
            imprint_alg: CmsDigestAlg::Sha384,
            ts_dalg: CmsDigestAlg::Sha384,
            ts_salg: der_seq(&[der_tlv(0x06, OID_SHA384_WITH_RSA), vec![0x05, 0x00]]),
            tsa_chain: vec![tsa_leaf_cert.clone(), tsa_root_cert.clone()],
            tsa_key: &tsa_leaf_key,
        },
        TsCase {
            imprint_alg: CmsDigestAlg::Sha1,
            ts_dalg: CmsDigestAlg::Sha256,
            ts_salg: der_seq(&[der_tlv(0x06, OID_ECDSA_WITH_SHA256)]),
            tsa_chain: vec![ec_tsa_cert.clone(), tsa_root_cert.clone()],
            tsa_key: &ec_tsa_key,
        },
    ];

    for TsCase {
        imprint_alg,
        ts_dalg,
        ts_salg,
        tsa_chain,
        tsa_key,
    } in &cases
    {
        let token = build_synthetic_rfc3161_timestamp_token(
            &outer_sig,
            *imprint_alg,
            *ts_dalg,
            ts_salg.clone(),
            tsa_chain,
            tsa_key,
            &gen_time_utc,
        );
        let ts_attr = der_seq(&[
            der_tlv(0x06, OID_AA_SIGNATURE_TIMESTAMP_TOKEN),
            der_set_sorted(vec![token.clone()]),
        ]);
        let uattrs = der_tlv(0xa1, &ts_attr);
        let (cms_with_ts, _) = build_custom_cms(
            cd,
            &signer_cert,
            &signer_key,
            signer_key.signature_algorithm_der(),
            Some(uattrs),
            None,
        );
        // Against embedded Apple roots, a non-Apple (third-party) TSA MUST fail overall CMS
        // verification (matching Apple `codesign`).
        let err = verify_apple_cms_signature_with_chain(&cms_with_ts, cd, unix_now())
            .expect_err("third-party TSA must fail overall verification against Apple roots");
        assert!(
            format!("{err:#}").contains("TSA certificate chain validation failed"),
            "{err:#}"
        );

        // Against the caller-supplied synthetic TSA root anchor, overall CMS verification
        // succeeds and reports verified + trusted timestamp status!
        let check = verify_apple_cms_signature_with_anchors(
            &cms_with_ts,
            cd,
            &[],
            &[tsa_root_cert.as_slice()],
            unix_now(),
        )
        .unwrap();
        assert!(check.has_timestamp);
        assert_eq!(check.timestamp_verified, Some(true));
        assert_eq!(check.timestamp_apple_chain_trusted, Some(true));
        assert_eq!(check.timestamp_error, None);

        // Against synthetic root anchor, TSA chain validates at genTime with timeStamping EKU!
        let pool: Vec<&[u8]> = tsa_chain.iter().map(Vec::as_slice).collect();
        let path = verify_tsa_certificate_chain_with_anchors(
            &tsa_chain[0],
            &pool,
            &[tsa_root_cert.as_slice()],
            Some(gen_time_unix),
        )
        .unwrap();
        assert_eq!(path.len(), 2);
    }

    // Verify TSA chain rejects a root-issued leaf cert with codeSigning EKU (lacking timeStamping EKU)
    let oid_kp_codesigning = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
    let cs_only_leaf = build_x509_cert_with_eku_and_window(
        99,
        &tsa_root_name,
        &build_x500_name_cn("CodeSign Not TSA", "US"),
        &tsa_leaf_spki,
        &tsa_root_key,
        false,
        Some(oid_kp_codesigning),
        -86400 * 30,
        86400 * 30,
    );
    let eku_err = verify_tsa_certificate_chain_with_anchors(
        &cs_only_leaf,
        &[&cs_only_leaf, &tsa_root_cert],
        &[&tsa_root_cert],
        Some(gen_time_unix),
    )
    .unwrap_err();
    assert!(
        format!("{eku_err:#}").contains("timeStamping"),
        "{eku_err:#}"
    );

    // 2. Tamper cases on a valid timestamped CMS: ALL MUST FAIL!
    let valid_token = build_synthetic_rfc3161_timestamp_token(
        &outer_sig,
        CmsDigestAlg::Sha256,
        CmsDigestAlg::Sha256,
        der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), vec![0x05, 0x00]]),
        &[tsa_leaf_cert.clone(), tsa_root_cert.clone()],
        &tsa_leaf_key,
        &gen_time_utc,
    );
    let wrap_with_token = |tok: Vec<u8>| {
        let ts_attr = der_seq(&[
            der_tlv(0x06, OID_AA_SIGNATURE_TIMESTAMP_TOKEN),
            der_set_sorted(vec![tok]),
        ]);
        build_custom_cms(
            cd,
            &signer_cert,
            &signer_key,
            signer_key.signature_algorithm_der(),
            Some(der_tlv(0xa1, &ts_attr)),
            None,
        )
        .0
    };

    // 2a. Tamper TSTInfo bytes (flip 1 bit in genTime ASCII) -> FAIL!
    let mut bad_tst = valid_token.clone();
    let gt_pos = bad_tst
        .windows(gen_time_utc.len())
        .position(|w| w == gen_time_utc.as_bytes())
        .expect("genTime present in token");
    bad_tst[gt_pos + 13] ^= 0x01;
    assert!(verify_apple_cms_signature(&wrap_with_token(bad_tst), cd).is_err());

    // 2b. Tampered messageImprint (validly re-signed by TSA over WRONG outer signature bytes) -> FAIL!
    let wrong_imprint_token = build_synthetic_rfc3161_timestamp_token(
        b"wrong-outer-signature-bytes",
        CmsDigestAlg::Sha256,
        CmsDigestAlg::Sha256,
        der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), vec![0x05, 0x00]]),
        &[tsa_leaf_cert.clone(), tsa_root_cert.clone()],
        &tsa_leaf_key,
        &gen_time_utc,
    );
    let err = verify_apple_cms_signature(&wrap_with_token(wrong_imprint_token), cd).unwrap_err();
    assert!(format!("{err:#}").contains("messageImprint"), "{err:#}");

    // 2c. Flip 1 bit in TSA SignerInfo signature (near end of token) -> FAIL!
    let mut bad_tsa_sig = valid_token.clone();
    let last = bad_tsa_sig.len() - 4;
    bad_tsa_sig[last] ^= 0x01;
    assert!(verify_apple_cms_signature(&wrap_with_token(bad_tsa_sig), cd).is_err());

    // 2d. Zero out 64 bytes inside timestamp token (Report 76 Developer ID tamper case) -> FAIL!
    let mut zeroed_ts = valid_token.clone();
    let zstart = zeroed_ts.len() - 80;
    for b in &mut zeroed_ts[zstart..zstart + 64] {
        *b = 0;
    }
    assert!(verify_apple_cms_signature(&wrap_with_token(zeroed_ts), cd).is_err());

    // 2e. Bad TSA signatureAlgorithm (ECDSA OID on RSA TSA key) -> FAIL!
    let bad_tsa_alg_token = build_synthetic_rfc3161_timestamp_token(
        &outer_sig,
        CmsDigestAlg::Sha256,
        CmsDigestAlg::Sha256,
        der_seq(&[der_tlv(0x06, OID_ECDSA_WITH_SHA256)]),
        &[tsa_leaf_cert.clone(), tsa_root_cert.clone()],
        &tsa_leaf_key,
        &gen_time_utc,
    );
    assert!(verify_apple_cms_signature(&wrap_with_token(bad_tsa_alg_token), cd).is_err());

    // 2f. Duplicate signatureTimeStampToken attribute -> FAIL!
    let ts_attr = der_seq(&[
        der_tlv(0x06, OID_AA_SIGNATURE_TIMESTAMP_TOKEN),
        der_set_sorted(vec![valid_token.clone()]),
    ]);
    let mut dup_body = ts_attr.clone();
    dup_body.extend_from_slice(&ts_attr);
    let (dup_ts_cms, _) = build_custom_cms(
        cd,
        &signer_cert,
        &signer_key,
        signer_key.signature_algorithm_der(),
        Some(der_tlv(0xa1, &dup_body)),
        None,
    );
    assert!(verify_apple_cms_signature(&dup_ts_cms, cd).is_err());

    // 2g. Malformed unsignedAttrs (non-SEQUENCE child) & unexpected trailing tag 0xa2 -> FAIL!
    let (bad_uattr_cms, _) = build_custom_cms(
        cd,
        &signer_cert,
        &signer_key,
        signer_key.signature_algorithm_der(),
        Some(der_tlv(0xa1, &der_int_i64(42))),
        None,
    );
    assert!(verify_apple_cms_signature(&bad_uattr_cms, cd).is_err());
    let (bad_tag_cms, _) = build_custom_cms(
        cd,
        &signer_cert,
        &signer_key,
        signer_key.signature_algorithm_der(),
        Some(der_tlv(0xa2, &[])),
        None,
    );
    assert!(verify_apple_cms_signature(&bad_tag_cms, cd).is_err());

    // 2h. Extra trailing element in SignedData after signerInfos (Report 76 fuzz #947) -> FAIL!
    let (extra_sd_cms, _) = build_custom_cms(
        cd,
        &signer_cert,
        &signer_key,
        signer_key.signature_algorithm_der(),
        None,
        Some(vec![0x05, 0x00]),
    );
    assert!(verify_apple_cms_signature(&extra_sd_cms, cd).is_err());

    // 2i. Tampered SignedData.digestAlgorithms (SHA-384 instead of SHA-256) & bad version tag -> FAIL!
    let mut bad_sd_dalg = plain_cms.clone();
    let sha256_pos = bad_sd_dalg
        .windows(OID_SHA256.len())
        .position(|w| w == OID_SHA256)
        .expect("SignedData.digestAlgorithms SHA-256 OID present");
    bad_sd_dalg[sha256_pos + OID_SHA256.len() - 1] = 0x02; // SHA-384
    assert!(verify_apple_cms_signature(&bad_sd_dalg, cd).is_err());

    let mut bad_sd_ver = plain_cms;
    let ver_pos = bad_sd_ver
        .windows(3)
        .position(|w| w == [0x02, 0x01, 0x01])
        .expect("SignedData.version INTEGER 1 present");
    bad_sd_ver[ver_pos] = 0x49;
    assert!(verify_apple_cms_signature(&bad_sd_ver, cd).is_err());
}

#[test]
fn rfc3161_timestamp_past_gentime_validates_expired_certs_and_rejects_out_of_window() {
    let cd = b"synthetic-cd-past-gentime-expired-certs";
    let now = Utc::now();
    let now_unix = now.timestamp();
    let oid_kp_codesigning = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
    let oid_kp_timestamping = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

    // Outer Root CA (currently valid) -> Outer Code-Signing Leaf (EXPIRED 30 days ago: [-90d .. -30d])
    let outer_root_key = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let outer_root_name = build_x500_name_cn("Synthetic Outer Root CA", "US");
    let outer_root_cert = build_x509_cert_with_eku_and_window(
        10,
        &outer_root_name,
        &outer_root_name,
        &outer_root_key.public_key_spki_der().unwrap(),
        &outer_root_key,
        true,
        None,
        -86400 * 365,
        86400 * 365,
    );
    let outer_leaf_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let outer_leaf_cert = build_x509_cert_with_eku_and_window(
        11,
        &outer_root_name,
        &build_x500_name_cn("Expired Developer ID Signer", "US"),
        &outer_leaf_key.public_key_spki_der().unwrap(),
        &outer_root_key,
        false,
        Some(oid_kp_codesigning),
        -86400 * 90,
        -86400 * 30,
    );

    // TSA Root CA (currently valid) -> TSA Leaf (EXPIRED 40 days ago: [-80d .. -40d])
    let tsa_root_key = CodeSignPrivateKey::generate_p256();
    let tsa_root_name = build_x500_name_cn("Synthetic Past TSA Root CA", "US");
    let tsa_root_cert = build_x509_cert_with_eku_and_window(
        20,
        &tsa_root_name,
        &tsa_root_name,
        &tsa_root_key.public_key_spki_der().unwrap(),
        &tsa_root_key,
        true,
        None,
        -86400 * 365,
        86400 * 365,
    );
    let tsa_leaf_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let tsa_leaf_cert = build_x509_cert_with_eku_and_window(
        21,
        &tsa_root_name,
        &build_x500_name_cn("Expired TSA Signer", "US"),
        &tsa_leaf_key.public_key_spki_der().unwrap(),
        &tsa_root_key,
        false,
        Some(oid_kp_timestamping),
        -86400 * 80,
        -86400 * 40,
    );

    // 1. Without a timestamp, the expired outer signer cert is NOT trusted at `now_unix`
    let (untimestamped_cms, outer_sig) = build_custom_cms(
        cd,
        &outer_leaf_cert,
        &outer_leaf_key,
        outer_leaf_key.signature_algorithm_der(),
        None,
        None,
    );
    let untimestamped_check = verify_apple_cms_signature_with_anchors(
        &untimestamped_cms,
        cd,
        &[outer_root_cert.as_slice()],
        &[tsa_root_cert.as_slice()],
        now_unix,
    )
    .unwrap();
    assert!(!untimestamped_check.has_timestamp);
    assert!(
        !untimestamped_check.apple_chain_trusted,
        "expired outer cert without timestamp must be untrusted at now"
    );

    let build_with_gentime = |offset_days: i64, certs: Vec<Vec<u8>>| -> Vec<u8> {
        let gt = (now + ChronoDuration::days(offset_days))
            .format("%Y%m%d%H%M%SZ")
            .to_string();
        let token = build_synthetic_rfc3161_timestamp_token(
            &outer_sig,
            CmsDigestAlg::Sha256,
            CmsDigestAlg::Sha256,
            der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), vec![0x05, 0x00]]),
            &certs,
            &tsa_leaf_key,
            &gt,
        );
        let ts_attr = der_seq(&[
            der_tlv(0x06, OID_AA_SIGNATURE_TIMESTAMP_TOKEN),
            der_set_sorted(vec![token]),
        ]);
        build_custom_cms(
            cd,
            &outer_leaf_cert,
            &outer_leaf_key,
            outer_leaf_key.signature_algorithm_der(),
            Some(der_tlv(0xa1, &ts_attr)),
            None,
        )
        .0
    };

    // 2. With genTime = now - 60d (inside BOTH expired TSA cert [-80d..-40d] AND expired outer
    //    signer cert [-90d..-30d]) while `at_unix = now_unix`: BOTH chains MUST validate!
    let valid_past_cms =
        build_with_gentime(-60, vec![tsa_leaf_cert.clone(), tsa_root_cert.clone()]);
    let check = verify_apple_cms_signature_with_anchors(
        &valid_past_cms,
        cd,
        &[outer_root_cert.as_slice()],
        &[tsa_root_cert.as_slice()],
        now_unix,
    )
    .expect("expired outer + TSA certs valid at past genTime must pass");
    assert!(check.has_timestamp);
    assert_eq!(check.timestamp_verified, Some(true));
    assert_eq!(check.timestamp_apple_chain_trusted, Some(true));
    assert_eq!(check.timestamp_error, None);
    assert!(
        check.apple_chain_trusted,
        "outer signer cert must be evaluated at verified genTime, got: {:?}",
        check.apple_chain_error
    );

    // 3. genTime BEFORE TSA cert notBefore (-100d < -80d) -> MUST FAIL overall verification!
    let before_tsa_cms =
        build_with_gentime(-100, vec![tsa_leaf_cert.clone(), tsa_root_cert.clone()]);
    let err_before = verify_apple_cms_signature_with_anchors(
        &before_tsa_cms,
        cd,
        &[outer_root_cert.as_slice()],
        &[tsa_root_cert.as_slice()],
        now_unix,
    )
    .expect_err("genTime before TSA cert validity must fail overall verification");
    assert!(
        format!("{err_before:#}").contains("validity period"),
        "{err_before:#}"
    );

    // 4. genTime AFTER TSA cert notAfter (-10d > -40d) -> MUST FAIL overall verification!
    let after_tsa_cms = build_with_gentime(-10, vec![tsa_leaf_cert.clone(), tsa_root_cert.clone()]);
    let err_after = verify_apple_cms_signature_with_anchors(
        &after_tsa_cms,
        cd,
        &[outer_root_cert.as_slice()],
        &[tsa_root_cert.as_slice()],
        now_unix,
    )
    .expect_err("genTime after TSA cert validity must fail overall verification");
    assert!(
        format!("{err_after:#}").contains("validity period"),
        "{err_after:#}"
    );

    // 5. Tampered TSA leaf cert signature (1-bit flip) -> MUST FAIL overall verification!
    let mut forged_tsa_leaf = tsa_leaf_cert.clone();
    let n = forged_tsa_leaf.len();
    forged_tsa_leaf[n - 5] ^= 0x01;
    let bad_tsa_cert_cms = build_with_gentime(-60, vec![forged_tsa_leaf, tsa_root_cert.clone()]);
    assert!(verify_apple_cms_signature_with_anchors(
        &bad_tsa_cert_cms,
        cd,
        &[outer_root_cert.as_slice()],
        &[tsa_root_cert.as_slice()],
        now_unix,
    )
    .is_err());
}

#[test]
fn rfc3161_econtent_accepts_every_ber_octet_string_form_and_rejects_malformed_ones() {
    let outer_sig = b"outer-signature-bytes-for-econtent-forms";
    let tsa_key = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let tsa_name = build_x500_name_cn("Synthetic Econtent TSA", "US");
    let tsa_cert = build_x509_cert_with_eku_and_window(
        5,
        &tsa_name,
        &tsa_name,
        &tsa_key.public_key_spki_der().unwrap(),
        &tsa_key,
        false,
        Some(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08]),
        -86400,
        86400,
    );
    let gen_time = Utc::now();
    let gen_time_utc = gen_time.format("%Y%m%d%H%M%SZ").to_string();
    let token = |econtent: &dyn Fn(&[u8]) -> Vec<u8>| {
        build_synthetic_rfc3161_timestamp_token_with_econtent(
            outer_sig,
            CmsDigestAlg::Sha256,
            CmsDigestAlg::Sha256,
            der_seq(&[der_tlv(0x06, OID_SHA256_WITH_RSA), vec![0x05, 0x00]]),
            std::slice::from_ref(&tsa_cert),
            &tsa_key,
            &gen_time_utc,
            econtent,
        )
    };
    let split = |tst: &[u8]| -> (Vec<u8>, Vec<u8>) {
        let mid = tst.len() / 2;
        (der_octet(&tst[..mid]), der_octet(&tst[mid..]))
    };

    type EcontentForm = Box<dyn Fn(&[u8]) -> Vec<u8>>;
    let accepted: Vec<(&str, EcontentForm)> = vec![
        ("primitive", Box::new(|tst: &[u8]| der_octet(tst))),
        (
            "constructed indefinite, two segments",
            Box::new(move |tst: &[u8]| {
                let (a, b) = split(tst);
                ber_indef(0x24, &[a, b].concat())
            }),
        ),
        (
            "constructed indefinite, one segment",
            Box::new(|tst: &[u8]| ber_indef(0x24, &der_octet(tst))),
        ),
        (
            "constructed definite, two segments",
            Box::new(move |tst: &[u8]| {
                let (a, b) = split(tst);
                der_tlv(0x24, &[a, b].concat())
            }),
        ),
    ];
    for (name, form) in &accepted {
        let tok = token(form.as_ref());
        let verified = verify_rfc3161_timestamp_token(&tok, outer_sig)
            .unwrap_or_else(|e| panic!("{name}: {e:#}"));
        assert_eq!(verified.gen_time_unix, gen_time.timestamp(), "{name}");
        assert_eq!(verified.tsa_cert_der, tsa_cert, "{name}");
    }

    let rejected: Vec<(&str, EcontentForm)> = vec![
        (
            "constructed definite holding the TSTInfo SEQUENCE directly",
            Box::new(|tst: &[u8]| der_tlv(0x24, tst)),
        ),
        (
            "constructed indefinite holding the TSTInfo SEQUENCE directly",
            Box::new(|tst: &[u8]| ber_indef(0x24, tst)),
        ),
        (
            "constructed definite with a nested constructed segment",
            Box::new(|tst: &[u8]| der_tlv(0x24, &der_tlv(0x24, &der_octet(tst)))),
        ),
        (
            "constructed indefinite with a nested constructed segment",
            Box::new(|tst: &[u8]| ber_indef(0x24, &ber_indef(0x24, &der_octet(tst)))),
        ),
        ("not an OCTET STRING", Box::new(|tst: &[u8]| tst.to_vec())),
    ];
    for (name, form) in &rejected {
        let tok = token(form.as_ref());
        assert!(
            verify_rfc3161_timestamp_token(&tok, outer_sig).is_err(),
            "{name} must be rejected"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_asn1_der_tlv_and_int_roundtrip(
        payload in prop::collection::vec(any::<u8>(), 0..=600),
        tag in prop::sample::select(vec![0x04u8, 0x0cu8, 0x13u8, 0x30u8, 0x31u8]),
        num in any::<i64>(),
    ) {
        let tlv = der_tlv(tag, &payload);
        prop_assert_eq!(tlv[0], tag);
        let decoded = AnyRef::from_der(&tlv).unwrap();
        prop_assert_eq!(decoded.value(), payload.as_slice());
        prop_assert_eq!(decoded.to_der().unwrap(), tlv);

        let int_tlv = der_int_i64(num);
        prop_assert_eq!(int_tlv[0], 0x02);
        let ivl = int_tlv[1] as usize;
        prop_assert!((1..=8).contains(&ivl));
        prop_assert_eq!(int_tlv.len(), 2 + ivl);
        let slice = &int_tlv[2..];
        let sign_ext = if (slice[0] & 0x80) != 0 { 0xffu8 } else { 0x00u8 };
        let mut be8 = [sign_ext; 8];
        be8[8 - ivl..].copy_from_slice(slice);
        prop_assert_eq!(i64::from_be_bytes(be8), num);
        prop_assert_eq!(i64::from_der(&int_tlv).unwrap(), num);
    }

    #[test]
    fn proptest_core_entitlements_der_order_independence(
        entries in prop::collection::vec(
            ("[a-z][a-z0-9.\\-]{1,20}", any::<bool>(), -10_000i64..=10_000i64, "[a-zA-Z0-9._]{0,16}"),
            1..=16,
        ),
    ) {
        let mut forward = Dictionary::new();
        for (i, (k, b, n, s)) in entries.iter().enumerate() {
            let v = match i % 3 {
                0 => Value::Boolean(*b),
                1 => Value::Integer((*n).into()),
                _ => Value::String(s.clone()),
            };
            forward.insert(k.clone(), v);
        }
        let mut reverse = Dictionary::new();
        let kv: Vec<_> = forward.iter().collect();
        for (k, v) in kv.into_iter().rev() {
            reverse.insert(k.clone(), v.clone());
        }
        let enc_f = encode_entitlements_der(&forward);
        let enc_r = encode_entitlements_der(&reverse);
        prop_assert_eq!(&enc_f, &enc_r);
        prop_assert_eq!(enc_f[0], 0x70);
        let root = AnyRef::from_der(&enc_f).unwrap();
        prop_assert_eq!(root.to_der().unwrap(), enc_f.clone());
    }

    #[test]
    fn proptest_corrupt_der_csr_x509_and_cms_never_panic(
        raw in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let _ = Any::from_der(&raw);
        let _ = Any::from_ber(&raw);
        let _ = extract_x509_meta(&raw);
        let _ = verify_pkcs10_csr_der(&raw);
        let _ = verify_apple_cms_signature(&raw, b"dummy-cd");
        let _ = verify_apple_cms_signature_with_chain(&raw, b"dummy-cd", 0);
        let _ = verify_certificate_chain_to_apple_root(&raw, &[&raw], Some(0));
        let _ = certificate_team_id(&raw);
        let _ = parse_certificates_pem_or_der(&raw);
    }

    #[test]
    fn proptest_ber_adversarial_streams_nesting_eoc_primitive_and_oversized_lengths(
        // Biased toward BER structural tokens: SEQUENCE/SET/ctx0, 0x80 indef, 0x00 EOC,
        // primitive tags, oversized length octets 0x84/0x85/0xff.
        tokens in prop::collection::vec(
            prop::sample::select(vec![
                0x00u8, 0x01, 0x02, 0x04, 0x05, 0x06, 0x30, 0x31, 0x80, 0x81, 0x82, 0x84, 0x85,
                0xa0, 0xa1, 0xff,
            ]),
            0..=256,
        ),
        prim_tag in any::<u8>().prop_filter("primitive non-zero tag", |t| (*t & 0x20) == 0 && *t != 0 && (*t & 0x1f) != 0x1f),
        nesting in 0usize..=96,
        bad_len_hdr in 0x84u8..=0xffu8,
        tail in prop::collection::vec(any::<u8>(), 0..=8),
    ) {
        // 1. Adversarial BER token streams never panic
        let _ = Any::from_ber(&tokens);
        let _ = verify_apple_cms_signature(&tokens, b"dummy-cd");

        // 2. Primitive tag with 0x80 indefinite length MUST always fail
        let mut prim_indef = vec![prim_tag, 0x80];
        prim_indef.extend_from_slice(&tail);
        prim_indef.extend_from_slice(&[0x00, 0x00]);
        prop_assert!(Any::from_ber(&prim_indef).is_err());
        prop_assert!(verify_apple_cms_signature(&prim_indef, b"dummy-cd").is_err());

        // 3. Nested 0x30 0x80 ... 0x00 0x00 respects MAX_BER_DEPTH
        let mut nested = Vec::with_capacity(nesting * 4 + 2);
        for _ in 0..nesting {
            nested.extend_from_slice(&[0x30, 0x80]);
        }
        nested.extend_from_slice(&[0x05, 0x00]);
        for _ in 0..nesting {
            nested.extend_from_slice(&[0x00, 0x00]);
        }
        let res = Any::from_ber(&nested);
        if nesting <= MAX_BER_DEPTH {
            prop_assert!(res.is_ok());
        } else {
            prop_assert!(res.is_err());
        }
        prop_assert!(verify_apple_cms_signature(&nested, b"dummy-cd").is_err());

        // 4. Oversized definite length headers (0x84 with huge length or n > 4) always fail
        // without allocating proportional to the untrusted length field.
        let mut oversized = vec![0x30, bad_len_hdr, 0xff, 0xff, 0xff, 0xff];
        oversized.extend_from_slice(&tail);
        prop_assert!(Any::from_ber(&oversized).is_err());
        prop_assert!(Any::from_der(&oversized).is_err());
        prop_assert!(verify_apple_cms_signature(&oversized, b"dummy-cd").is_err());

        // 5. Adversarial timestamp token bytes never panic and never falsely verify
        prop_assert!(verify_rfc3161_timestamp_token(&tokens, b"outer-sig").is_err());
    }
}

#[test]
fn private_keys_and_their_encodings_are_wiped_on_drop() {
    use p256::elliptic_curve::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
    fn wipes_on_drop<T: ZeroizeOnDrop>(_: &T) {}

    for key in [
        CodeSignPrivateKey::test_fixture_rsa_2048(1),
        CodeSignPrivateKey::generate_p256(),
    ] {
        wipes_on_drop(&key);
        let mut pem: Zeroizing<String> = key.to_pkcs8_pem().unwrap();
        let der: Zeroizing<Vec<u8>> = key.to_pkcs8_der().unwrap();
        wipes_on_drop(&pem);
        wipes_on_drop(&der);
        assert!(pem.contains("BEGIN PRIVATE KEY"));
        pem.zeroize();
        assert!(pem.is_empty());
    }
}
