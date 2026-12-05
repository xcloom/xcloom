//! DER encoders: X.500 names, Apple DER entitlements, PKCS#10 requests, X.509 certificates, and
//! the detached CMS `SignedData` that goes into a code signature.
//!
//! Everything is built from `der`, `x509-cert`, and `cms` types. Two pieces stay local:
//! - `TbsCertificateV3` / `CertificateV3`: x509-cert 0.3 keeps `TbsCertificate` fields private and
//!   only its `builder` feature can construct one. That feature requires `signature` 3, while
//!   `p256` 0.13 and `rsa` 0.9 implement `signature` 2, so the RFC 5280 SEQUENCE is declared here
//!   with the `der` derive macro and x509-cert's own field types.
//! - Apple's CoreEntitlements DER (`0xfade7172` payload) and the hash-agility signed attributes
//!   (`1.2.840.113635.100.9.1` / `.2`) have no crate; they are expressed with `der` types.

use super::{CodeSignPrivateKey, OID_APPLE_AGILITY_V1, OID_APPLE_AGILITY_V2};
use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use const_oid::db::{rfc4519, rfc5280, rfc5911, rfc5912};
use der::asn1::{
    BitString, ObjectIdentifier, OctetString, OctetStringRef, SetOfVec, Utf8StringRef,
};
use der::{Any, Decode, Encode, Length, Sequence, Tag, TagNumber};
use plist::{Dictionary, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use x509_cert::attr::{Attribute, AttributeTypeAndValue};
use x509_cert::certificate::Version;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::ext::{Extension, Extensions};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::request::{CertReq, CertReqInfo};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::Certificate;

fn der_err(e: der::Error) -> anyhow::Error {
    anyhow::anyhow!("DER: {e}")
}

/// DER bytes of a value that cannot fail to encode except past the 4 GiB length limit.
fn to_der_infallible(v: &impl Encode) -> Vec<u8> {
    v.to_der()
        .expect("DER value exceeds the 4 GiB length limit")
}

// --- Raw TLV helpers kept for callers and tests that assemble fixtures by hand ---

/// `tag || DER length || body`. The length octets come from `der::Length`.
pub fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = Length::try_from(body.len()).expect("DER value exceeds the 4 GiB length limit");
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    len.encode_to_vec(&mut out)
        .expect("DER length always encodes");
    out.extend_from_slice(body);
    out
}

/// DER `SEQUENCE` over already-encoded items.
pub fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &items.concat())
}

/// DER `SET OF` over already-encoded items, sorted by their encodings (X.690 §11.6).
pub fn der_set_sorted(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    der_tlv(0x31, &items.concat())
}

/// DER `INTEGER` (minimal two's complement).
pub fn der_int_i64(val: i64) -> Vec<u8> {
    to_der_infallible(&val)
}

/// DER `UTF8String`.
pub fn der_utf8(s: &str) -> Vec<u8> {
    to_der_infallible(&Utf8StringRef::new(s).expect("UTF8String length fits in DER"))
}

/// DER `OCTET STRING`.
pub fn der_octet(b: &[u8]) -> Vec<u8> {
    to_der_infallible(&OctetStringRef::new(b).expect("OCTET STRING length fits in DER"))
}

// --- X.500 names ---

fn rdn(oid: ObjectIdentifier, value: Any) -> RelativeDistinguishedName {
    let mut rdn = RelativeDistinguishedName::default();
    rdn.insert(AttributeTypeAndValue { oid, value })
        .expect("a single-attribute RDN is always a valid SET");
    rdn
}

fn utf8_any(s: &str) -> Any {
    Any::encode_from(&Utf8StringRef::new(s).expect("UTF8String length fits in DER"))
        .expect("UTF8String always encodes")
}

/// Build an X.500 `Name` DER SEQUENCE (`C=<country>, CN=<common_name>`).
pub fn build_x500_name_cn(common_name: &str, country: &str) -> Vec<u8> {
    build_x500_name_cn_ou(common_name, "", country)
}

/// Build an X.500 `Name` DER SEQUENCE (`C=<country>, OU=<org_unit>, CN=<common_name>`).
///
/// `C` is a `PrintableString`; `OU` and `CN` are `UTF8String`s. Empty `C`/`OU` are omitted.
pub fn build_x500_name_cn_ou(common_name: &str, org_unit: &str, country: &str) -> Vec<u8> {
    let mut rdns = RdnSequence::default();
    let country = country.trim();
    if !country.is_empty() {
        let value = Any::new(Tag::PrintableString, country.as_bytes())
            .expect("PrintableString length fits in DER");
        rdns.push(rdn(rfc4519::COUNTRY_NAME, value));
    }
    let org_unit = org_unit.trim();
    if !org_unit.is_empty() {
        rdns.push(rdn(rfc4519::ORGANIZATIONAL_UNIT_NAME, utf8_any(org_unit)));
    }
    rdns.push(rdn(rfc4519::COMMON_NAME, utf8_any(common_name)));
    to_der_infallible(&rdns)
}

// --- Apple CoreEntitlements DER ---

/// `SEQUENCE { UTF8String key, value }`, one entry of a CoreEntitlements dictionary.
#[derive(Sequence)]
struct EntitlementPair<'a> {
    key: Utf8StringRef<'a>,
    value: Any,
}

/// `[CONTEXT 16]` (`0xb0`), the CoreEntitlements dictionary container.
const ENTITLEMENTS_DICT_TAG: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(16),
};

/// `[APPLICATION 16]` (`0x70`), the CoreEntitlements root.
const ENTITLEMENTS_ROOT_TAG: Tag = Tag::Application {
    constructed: true,
    number: TagNumber(16),
};

fn entitlements_dict(dict: &Dictionary) -> der::Result<Any> {
    // plist::Dictionary iterates in insertion order; CoreEntitlements wants keys sorted bytewise.
    let mut pairs: Vec<(&str, &Value)> = dict.iter().map(|(k, v)| (k.as_str(), v)).collect();
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    let mut body = Vec::new();
    for (key, value) in pairs {
        if let Some(value) = entitlements_value(value)? {
            EntitlementPair {
                key: Utf8StringRef::new(key)?,
                value,
            }
            .encode_to_vec(&mut body)?;
        }
    }
    Any::new(ENTITLEMENTS_DICT_TAG, body)
}

/// One plist value in CoreEntitlements DER; dates, reals, and UIDs have no encoding and are
/// skipped, as Apple's encoder does.
fn entitlements_value(value: &Value) -> der::Result<Option<Any>> {
    Ok(Some(match value {
        Value::Boolean(b) => Any::encode_from(b)?,
        Value::Integer(i) => match i.as_signed() {
            Some(n) => Any::encode_from(&n)?,
            None => return Ok(None),
        },
        Value::String(s) => Any::encode_from(&Utf8StringRef::new(s)?)?,
        Value::Data(d) => Any::encode_from(&OctetStringRef::new(d)?)?,
        Value::Array(items) => {
            let mut encoded = Vec::with_capacity(items.len());
            for item in items {
                if let Some(v) = entitlements_value(item)? {
                    encoded.push(v);
                }
            }
            Any::encode_from(&encoded)?
        }
        Value::Dictionary(sub) => entitlements_dict(sub)?,
        _ => return Ok(None),
    }))
}

/// Encode Apple CoreEntitlements DER (`0xfade7172` payload):
/// `[APPLICATION 16] (0x70) { INTEGER 1, [CONTEXT 16] (0xb0) { SEQUENCE(UTF8String key, DER value)... } }`
pub fn encode_entitlements_der(dict: &Dictionary) -> Vec<u8> {
    let encode = || -> der::Result<Vec<u8>> {
        let mut body = 1i64.to_der()?;
        entitlements_dict(dict)?.encode_to_vec(&mut body)?;
        Any::new(ENTITLEMENTS_ROOT_TAG, body)?.to_der()
    };
    encode().expect("entitlements DER exceeds the 4 GiB length limit")
}

// --- Algorithm identifiers ---

pub(super) fn sha256_algorithm() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: rfc5912::ID_SHA_256,
        parameters: Some(Any::null()),
    }
}

impl CodeSignPrivateKey {
    /// `AlgorithmIdentifier` of the SHA-256 signatures this key makes.
    pub(super) fn signature_algorithm(&self) -> AlgorithmIdentifierOwned {
        match self {
            // sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
            Self::Rsa(_) => AlgorithmIdentifierOwned {
                oid: rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
                parameters: Some(Any::null()),
            },
            // ecdsa-with-SHA256 (1.2.840.10045.4.3.2), parameters absent
            Self::P256(_) => AlgorithmIdentifierOwned {
                oid: rfc5912::ECDSA_WITH_SHA_256,
                parameters: None,
            },
        }
    }

    pub fn signature_algorithm_der(&self) -> Vec<u8> {
        to_der_infallible(&self.signature_algorithm())
    }
}

// --- RFC 2986 PKCS#10 certification requests ---

/// Build an RFC 2986 PKCS#10 DER `CertificationRequest` signed with SHA-256 (`RSA-2048` or `P-256`).
pub fn build_pkcs10_csr_der(
    signing_key: &CodeSignPrivateKey,
    common_name: &str,
    country: &str,
) -> Result<Vec<u8>> {
    let info = CertReqInfo {
        version: x509_cert::request::Version::V1,
        subject: Name::from_der(&build_x500_name_cn(common_name, country)).map_err(der_err)?,
        public_key: SubjectPublicKeyInfoOwned::from_der(&signing_key.public_key_spki_der()?)
            .map_err(der_err)?,
        attributes: Default::default(),
    };
    let signature = signing_key.sign_der_bytes(&info.to_der().map_err(der_err)?);
    let req = CertReq {
        info,
        algorithm: signing_key.signature_algorithm(),
        signature: BitString::from_bytes(&signature).map_err(der_err)?,
    };
    req.to_der().map_err(der_err)
}

/// Build a PEM-encoded RFC 2986 PKCS#10 CSR (`-----BEGIN CERTIFICATE REQUEST-----`).
pub fn build_pkcs10_csr_pem(
    signing_key: &CodeSignPrivateKey,
    common_name: &str,
    country: &str,
) -> Result<String> {
    let der = build_pkcs10_csr_der(signing_key, common_name, country)?;
    let b64 = B64_STD.encode(&der);
    let mut pem = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE REQUEST-----\n");
    Ok(pem)
}

/// Cryptographically verify a DER-encoded RFC 2986 PKCS#10 `CertificationRequest` and return
/// the verified `SubjectPublicKeyInfo` DER TLV.
pub fn verify_pkcs10_csr_der(csr_der: &[u8]) -> Result<Vec<u8>> {
    let req = CertReq::from_der(csr_der)
        .map_err(der_err)
        .context("decoding PKCS#10 CertificationRequest")?;
    let spki = req.info.public_key.to_der().map_err(der_err)?;
    let signed = req.info.to_der().map_err(der_err)?;
    let signature = req
        .signature
        .as_bytes()
        .context("PKCS#10 signature is not a valid 0-unused-bits BIT STRING")?;
    super::verify_spki_sha256_signature(&spki, &signed, signature)
        .context("verifying PKCS#10 CSR self-signature")?;
    Ok(spki)
}

// --- RFC 5280 X.509 v3 certificates ---

/// RFC 5280 `TBSCertificate` with the fields this crate emits (v3, no unique IDs).
#[derive(Sequence)]
struct TbsCertificateV3 {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: Version,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    extensions: Extensions,
}

/// RFC 5280 `Certificate`.
#[derive(Sequence)]
struct CertificateV3 {
    tbs_certificate: TbsCertificateV3,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

/// RFC 5280 `Time` for a UTC instant: `UTCTime` through 2049, `GeneralizedTime` after.
fn x509_time(at: DateTime<Utc>) -> Result<Time> {
    let secs = u64::try_from(at.timestamp()).context("X.509 time before 1970")?;
    Ok(Time::from(
        der::DateTime::from_unix_duration(Duration::from_secs(secs)).map_err(der_err)?,
    ))
}

fn extension(oid: ObjectIdentifier, critical: bool, value: &impl Encode) -> Result<Extension> {
    Ok(Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value.to_der().map_err(der_err)?).map_err(der_err)?,
    })
}

/// Build an X.509 v3 DER certificate signed by `issuer_signing_key`.
pub fn build_x509_certificate_der(
    serial: i64,
    issuer_name_tlv: &[u8],
    subject_name_tlv: &[u8],
    subject_spki_tlv: &[u8],
    issuer_signing_key: &CodeSignPrivateKey,
    is_ca: bool,
) -> Result<Vec<u8>> {
    build_x509_certificate_der_with_validity(
        serial,
        issuer_name_tlv,
        subject_name_tlv,
        subject_spki_tlv,
        issuer_signing_key,
        is_ca,
        -3600,
        365 * 86_400,
    )
}

/// Build an X.509 v3 DER certificate with explicit `(not_before_offset_secs, not_after_offset_secs)`
/// relative to current UTC time.
#[allow(clippy::too_many_arguments)]
pub fn build_x509_certificate_der_with_validity(
    serial: i64,
    issuer_name_tlv: &[u8],
    subject_name_tlv: &[u8],
    subject_spki_tlv: &[u8],
    issuer_signing_key: &CodeSignPrivateKey,
    is_ca: bool,
    not_before_offset_secs: i64,
    not_after_offset_secs: i64,
) -> Result<Vec<u8>> {
    build_x509_certificate_der_at(
        Utc::now(),
        &X509Template {
            serial,
            issuer_name_tlv,
            subject_name_tlv,
            subject_spki_tlv,
            is_ca,
            not_before_offset_secs,
            not_after_offset_secs,
        },
        issuer_signing_key,
    )
}

/// Inputs of [`build_x509_certificate_der_at`].
pub(super) struct X509Template<'a> {
    pub serial: i64,
    pub issuer_name_tlv: &'a [u8],
    pub subject_name_tlv: &'a [u8],
    pub subject_spki_tlv: &'a [u8],
    pub is_ca: bool,
    pub not_before_offset_secs: i64,
    pub not_after_offset_secs: i64,
}

/// [`build_x509_certificate_der_with_validity`] with the validity window anchored at `now`.
pub(super) fn build_x509_certificate_der_at(
    now: DateTime<Utc>,
    t: &X509Template<'_>,
    issuer_signing_key: &CodeSignPrivateKey,
) -> Result<Vec<u8>> {
    let validity = Validity::new(
        x509_time(now + ChronoDuration::seconds(t.not_before_offset_secs))?,
        x509_time(now + ChronoDuration::seconds(t.not_after_offset_secs))?,
    );
    // BasicConstraints (2.5.29.19) and KeyUsage (2.5.29.15), both critical; leaf certificates
    // also get ExtendedKeyUsage id-kp-codeSigning (1.3.6.1.5.5.7.3.3).
    let mut extensions = vec![
        extension(
            rfc5280::ID_CE_BASIC_CONSTRAINTS,
            true,
            &BasicConstraints {
                ca: t.is_ca,
                path_len_constraint: None,
            },
        )?,
        extension(
            rfc5280::ID_CE_KEY_USAGE,
            true,
            &KeyUsage(if t.is_ca {
                KeyUsages::KeyCertSign | KeyUsages::CRLSign
            } else {
                KeyUsages::DigitalSignature.into()
            }),
        )?,
    ];
    if !t.is_ca {
        extensions.push(extension(
            rfc5280::ID_CE_EXT_KEY_USAGE,
            false,
            &ExtendedKeyUsage(vec![rfc5280::ID_KP_CODE_SIGNING]),
        )?);
    }
    let signature_algorithm = issuer_signing_key.signature_algorithm();
    let tbs_certificate = TbsCertificateV3 {
        version: Version::V3,
        serial_number: SerialNumber::new(&t.serial.max(1).to_be_bytes()).map_err(der_err)?,
        signature: signature_algorithm.clone(),
        issuer: Name::from_der(t.issuer_name_tlv)
            .map_err(der_err)
            .context("decoding issuer Name")?,
        validity,
        subject: Name::from_der(t.subject_name_tlv)
            .map_err(der_err)
            .context("decoding subject Name")?,
        subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(t.subject_spki_tlv)
            .map_err(der_err)
            .context("decoding subject SubjectPublicKeyInfo")?,
        extensions,
    };
    let signature = issuer_signing_key.sign_der_bytes(&tbs_certificate.to_der().map_err(der_err)?);
    CertificateV3 {
        tbs_certificate,
        signature_algorithm,
        signature: BitString::from_bytes(&signature).map_err(der_err)?,
    }
    .to_der()
    .map_err(der_err)
}

/// Build a self-signed X.509 v3 code-signing certificate DER in pure Rust.
pub fn build_self_signed_x509_cert_der(
    signing_key: &CodeSignPrivateKey,
    common_name: &str,
    country: &str,
) -> Result<Vec<u8>> {
    let name = build_x500_name_cn(common_name, country);
    let spki = signing_key.public_key_spki_der()?;
    build_x509_certificate_der(1, &name, &name, &spki, signing_key, false)
}

/// Build a self-signed X.509 v3 code-signing certificate DER carrying an explicit subject `OU`
/// (Team ID) and validity window.
pub fn build_self_signed_x509_cert_with_ou_der(
    signing_key: &CodeSignPrivateKey,
    serial: i64,
    common_name: &str,
    org_unit: &str,
    country: &str,
    not_before_offset_secs: i64,
    not_after_offset_secs: i64,
) -> Result<Vec<u8>> {
    let name = build_x500_name_cn_ou(common_name, org_unit, country);
    let spki = signing_key.public_key_spki_der()?;
    build_x509_certificate_der_with_validity(
        serial,
        &name,
        &name,
        &spki,
        signing_key,
        false,
        not_before_offset_secs,
        not_after_offset_secs,
    )
}

// --- RFC 5652 CMS SignedData for code signatures ---

/// Apple hash agility V2 attribute value: `SEQUENCE { digestAlgorithm OID, digest OCTET STRING }`.
#[derive(Sequence)]
pub(super) struct AppleCdHash {
    pub digest_algorithm: ObjectIdentifier,
    pub digest: OctetString,
}

fn attribute(oid: ObjectIdentifier, value: Any) -> der::Result<Attribute> {
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![value])?,
    })
}

/// Build an RFC 5652 detached CMS `SignedData` DER blob over `code_directory_bytes`,
/// including Apple Hash Agility V1 (`1.2.840.113635.100.9.1`) and V2 (`1.2.840.113635.100.9.2`) signed attributes.
pub fn build_apple_cms_signature(
    code_directory_bytes: &[u8],
    certs_der: &[Vec<u8>],
    signing_key: &CodeSignPrivateKey,
) -> Result<Vec<u8>> {
    build_apple_cms_signature_sized(code_directory_bytes, certs_der, signing_key)
        .map(|(cms, _)| cms)
}

/// Like [`build_apple_cms_signature`], and also returns an upper bound on the CMS length that does
/// not depend on the signed bytes.
///
/// DER-encoded ECDSA signatures change length with the data they sign. A caller that reserves space
/// from a trial signature (and then hashes that reserved size into what gets signed) must reserve
/// for the longest encoding, or the reserved size varies from one input to the next.
///
/// The `certificates` field is a DER `SET OF`, so certificates appear in DER order, not chain
/// order (Apple's `codesign` output is ordered the same way).
pub fn build_apple_cms_signature_sized(
    code_directory_bytes: &[u8],
    certs_der: &[Vec<u8>],
    signing_key: &CodeSignPrivateKey,
) -> Result<(Vec<u8>, usize)> {
    build_apple_cms_signature_at(
        code_directory_bytes,
        certs_der,
        signing_key,
        super::cms_signing_time(),
    )
}

/// [`build_apple_cms_signature_sized`] with an explicit `signingTime`.
pub(super) fn build_apple_cms_signature_at(
    code_directory_bytes: &[u8],
    certs_der: &[Vec<u8>],
    signing_key: &CodeSignPrivateKey,
    signing_time: DateTime<Utc>,
) -> Result<(Vec<u8>, usize)> {
    if certs_der.is_empty() {
        anyhow::bail!("at least one signing certificate is required");
    }
    let (ordered_certs, _) = super::order_and_complete_apple_chain(certs_der.to_vec(), signing_key);
    let mut certificates = Vec::with_capacity(ordered_certs.len());
    for der in &ordered_certs {
        certificates.push(CertificateChoices::Certificate(
            Certificate::from_der(der)
                .map_err(der_err)
                .context("decoding X.509 certificate for the CMS certificate set")?,
        ));
    }
    let leaf = match &certificates[0] {
        CertificateChoices::Certificate(c) => c.tbs_certificate(),
        CertificateChoices::Other(_) => unreachable!("built from X.509 certificates above"),
    };
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: leaf.issuer().clone(),
        serial_number: leaf.serial_number().clone(),
    });

    let cd_sha256: [u8; 32] = Sha256::digest(code_directory_bytes).into();
    let cdhash_20_b64 = B64_STD.encode(&cd_sha256[..20]);
    let cdhashes_plist_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>cdhashes</key>\n\t<array>\n\t\t<data>\n\t\t{cdhash_20_b64}\n\t\t</data>\n\t</array>\n</dict>\n</plist>\n"
    );
    let signing_time = x509_time(signing_time)?;

    let build = || -> der::Result<(Vec<u8>, usize)> {
        // DER SET OF: SetOfVec sorts the attributes by their encodings.
        let signed_attrs = SetOfVec::try_from(vec![
            attribute(
                rfc5911::ID_CONTENT_TYPE,
                Any::encode_from(&rfc5911::ID_DATA)?,
            )?,
            attribute(rfc5911::ID_SIGNING_TIME, Any::encode_from(&signing_time)?)?,
            attribute(
                rfc5911::ID_MESSAGE_DIGEST,
                Any::encode_from(&OctetStringRef::new(&cd_sha256)?)?,
            )?,
            attribute(
                OID_APPLE_AGILITY_V1,
                Any::encode_from(&OctetStringRef::new(cdhashes_plist_xml.as_bytes())?)?,
            )?,
            attribute(
                OID_APPLE_AGILITY_V2,
                Any::encode_from(&AppleCdHash {
                    digest_algorithm: rfc5912::ID_SHA_256,
                    digest: OctetString::new(cd_sha256)?,
                })?,
            )?,
        ])?;
        // RFC 5652 §5.4: the signature covers the DER `SET OF` (tag 0x31); SignerInfo carries the
        // same attributes as `[0] IMPLICIT`.
        let raw_sig = signing_key.sign_der_bytes(&signed_attrs.to_der()?);
        let signer_info = SignerInfo {
            version: CmsVersion::V1,
            sid,
            digest_alg: sha256_algorithm(),
            signed_attrs: Some(signed_attrs),
            signature_algorithm: signing_key.signature_algorithm(),
            signature: OctetString::new(raw_sig.as_slice())?,
            unsigned_attrs: None,
        };
        let signed_data = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: SetOfVec::try_from(vec![sha256_algorithm()])?,
            // Detached: no eContent.
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: rfc5911::ID_DATA,
                econtent: None,
            },
            certificates: Some(CertificateSet::try_from(certificates)?),
            crls: None,
            signer_infos: SignerInfos::try_from(vec![signer_info])?,
        };
        let cms = ContentInfo {
            content_type: rfc5911::ID_SIGNED_DATA,
            content: Any::encode_from(&signed_data)?,
        }
        .to_der()?;
        let max_len = cms.len()
            + signing_key
                .max_signature_len()
                .saturating_sub(raw_sig.len());
        Ok((cms, max_len))
    };
    build().map_err(der_err)
}
