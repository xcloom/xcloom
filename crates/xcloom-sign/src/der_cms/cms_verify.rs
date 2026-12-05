//! Verification of the detached CMS `SignedData` in a code signature, including the RFC 3161
//! `signatureTimeStampToken` in its unsigned attributes.
//!
//! Apple's `codesign` and `CMSEncoder` write BER (indefinite-length containers), so both the
//! signature and the timestamp token are decoded with `der` in BER mode (`EncodingRules::Ber`)
//! into `cms` types. Signed attributes are re-encoded as DER and sorted before the signature
//! check (RFC 5652 §5.4).
//!
//! `TSTInfo` is declared here with the `der` derive macro: the RustCrypto `x509-tsp` crate
//! defines it too, but its 0.2 line pulls in `cmpv2`, and its `GeneralizedTime` field rejects the
//! fractional seconds RFC 3161 allows in `genTime`. The token's `SignedData` decodes through
//! `xcloom_core::cms_ber`, so that `eContent` reads as an OCTET STRING in every BER form.

use super::encode::{der_set_sorted, AppleCdHash};
use super::{
    verify_spki_signature, CmsDigestAlg, CodeDirectoryHashType, SpkiKeyKind, OID_APPLE_AGILITY_V1,
    OID_APPLE_AGILITY_V2,
};
use anyhow::{bail, Context, Result};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{CertificateSet, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use const_oid::db::{rfc3161, rfc5911, rfc5912};
use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Any, Decode, Encode, EncodingRules, Reader, Sequence, SliceReader, Tag, Tagged};
use plist::Value;
use sha2::{Digest, Sha256};
use x509_cert::attr::{Attribute, Attributes};
use x509_cert::ext::Extensions;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

fn der_err(e: der::Error) -> anyhow::Error {
    anyhow::anyhow!("ASN.1: {e}")
}

/// RFC 3161 `TSTInfo`.
#[derive(Sequence)]
struct TstInfo {
    version: u8,
    policy: ObjectIdentifier,
    message_imprint: MessageImprint,
    serial_number: Int,
    /// `GeneralizedTime`, possibly with fractional seconds; parsed by [`parse_gen_time`].
    gen_time: Any,
    accuracy: Option<Accuracy>,
    #[asn1(default = "Default::default")]
    ordering: bool,
    nonce: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    tsa: Option<Any>,
    #[asn1(
        context_specific = "1",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    extensions: Option<Extensions>,
}

#[derive(Sequence)]
struct MessageImprint {
    hash_algorithm: AlgorithmIdentifierOwned,
    hashed_message: OctetString,
}

#[derive(Sequence)]
struct Accuracy {
    seconds: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    millis: Option<Int>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    micros: Option<Int>,
}

/// `TSTInfo.genTime` as Unix seconds: UTC (`Z`), seconds present, fraction allowed and dropped.
fn parse_gen_time(any: &Any) -> Result<i64> {
    use x509_parser::asn1_rs::GeneralizedTime;
    if any.tag() != Tag::GeneralizedTime {
        bail!("RFC 3161 TSTInfo genTime is not GeneralizedTime");
    }
    let raw = any.value();
    let text = String::from_utf8_lossy(raw);
    if raw.len() < 15 || !raw[..14].iter().all(u8::is_ascii_digit) || raw.last() != Some(&b'Z') {
        bail!("RFC 3161 TSTInfo genTime '{text}' must be YYYYMMDDHHMMSS[.f]Z (UTC)");
    }
    let parsed = GeneralizedTime::from_bytes(raw)
        .map_err(|e| anyhow::anyhow!("malformed RFC 3161 TSTInfo genTime '{text}': {e}"))?;
    let at = parsed.utc_datetime().map_err(|e| {
        anyhow::anyhow!("invalid calendar timestamp in TSTInfo genTime '{text}': {e}")
    })?;
    Ok(at.unix_timestamp())
}

/// Decode the BER `ContentInfo` holding `SignedData` at the start of `bytes`. Returns the
/// `SignedData` and the number of bytes the `ContentInfo` occupied.
fn decode_signed_data(bytes: &[u8]) -> Result<(SignedData, usize)> {
    let mut reader = SliceReader::new_with_encoding_rules(bytes, EncodingRules::Ber)
        .map_err(der_err)
        .context("CMS is empty or too large")?;
    let ci = ContentInfo::decode(&mut reader)
        .map_err(der_err)
        .context("decoding CMS ContentInfo")?;
    let consumed = usize::try_from(reader.position()).map_err(der_err)?;
    if ci.content_type != rfc5911::ID_SIGNED_DATA {
        bail!("CMS ContentInfo OID is not pkcs7-signedData");
    }
    let sd = ci
        .content
        .decode_as_encoding::<SignedData>(EncodingRules::Ber)
        .map_err(der_err)
        .context("decoding CMS SignedData")?;
    Ok((sd, consumed))
}

/// X.509 certificates of a `SignedData` certificate set with their DER encodings.
fn embedded_certificates(set: Option<&CertificateSet>) -> Result<Vec<(Vec<u8>, &Certificate)>> {
    let mut out = Vec::new();
    for choice in set.iter().flat_map(|set| set.0.iter()) {
        if let CertificateChoices::Certificate(cert) = choice {
            out.push((cert.to_der().map_err(der_err)?, cert));
        }
    }
    Ok(out)
}

fn single_signer_info<'a>(infos: &'a SignerInfos, label: &str) -> Result<&'a SignerInfo> {
    match infos.0.as_slice() {
        [one] => Ok(one),
        other => bail!(
            "{label} SignedData must contain exactly one SignerInfo (found {})",
            other.len()
        ),
    }
}

/// Index of the certificate `sid` names. `subjectKeyIdentifier` selects the first certificate.
fn signer_index(
    sid: &SignerIdentifier,
    certs: &[(Vec<u8>, &Certificate)],
    label: &str,
) -> Result<usize> {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => certs
            .iter()
            .position(|(_, c)| {
                c.tbs_certificate().issuer() == &ias.issuer
                    && c.tbs_certificate().serial_number() == &ias.serial_number
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{label} SignerInfo issuer/serial matches none of the embedded certificates"
                )
            }),
        SignerIdentifier::SubjectKeyIdentifier(_) => Ok(0),
    }
}

fn absent_or_null(alg: &AlgorithmIdentifierOwned) -> bool {
    alg.parameters.as_ref().is_none_or(Any::is_null)
}

fn require_absent_or_null_params(alg: &AlgorithmIdentifierOwned, label: &str) -> Result<()> {
    if !absent_or_null(alg) {
        bail!(
            "{label} has invalid non-NULL parameters {:02x?}",
            alg.parameters.as_ref().map(Any::value)
        );
    }
    Ok(())
}

/// Check `SignerInfo.signatureAlgorithm` against the signer key type and digest.
fn validate_cms_signature_algorithm(
    alg: &AlgorithmIdentifierOwned,
    spki_der: &[u8],
    digest_alg: CmsDigestAlg,
    label: &str,
) -> Result<()> {
    let oid = alg.oid;
    match (super::spki_key_kind(spki_der)?, digest_alg) {
        (SpkiKeyKind::Rsa, d) => {
            let (expected, name) = match d {
                CmsDigestAlg::Sha1 => (rfc5912::SHA_1_WITH_RSA_ENCRYPTION, "sha1WithRSAEncryption"),
                CmsDigestAlg::Sha256 => (
                    rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
                    "sha256WithRSAEncryption",
                ),
                CmsDigestAlg::Sha384 => (
                    rfc5912::SHA_384_WITH_RSA_ENCRYPTION,
                    "sha384WithRSAEncryption",
                ),
                CmsDigestAlg::Sha512 => (
                    rfc5912::SHA_512_WITH_RSA_ENCRYPTION,
                    "sha512WithRSAEncryption",
                ),
            };
            if oid != expected && oid != rfc5912::RSA_ENCRYPTION {
                bail!(
                    "incompatible {label} OID {oid} for RSA + {} signer (expected {name} or rsaEncryption)",
                    d.name()
                );
            }
            require_absent_or_null_params(alg, label)
        }
        (SpkiKeyKind::P256, CmsDigestAlg::Sha256) => {
            if oid != rfc5912::ECDSA_WITH_SHA_256 {
                bail!(
                    "incompatible {label} OID {oid} for ECDSA P-256 + SHA-256 signer (expected ecdsa-with-SHA256)"
                );
            }
            if let Some(p) = &alg.parameters {
                bail!(
                    "{label} ecdsa-with-SHA256 must omit parameters, found {:02x?}",
                    p.to_der().unwrap_or_default()
                );
            }
            Ok(())
        }
        (SpkiKeyKind::P256, other) => {
            bail!("unsupported digest {} for ECDSA P-256 signer", other.name())
        }
    }
}

/// DER `SET OF` the signature covers: each attribute re-encoded as DER, sorted (RFC 5652 §5.4,
/// X.690 §11.6), regardless of the order and length form they arrived in.
fn signed_attrs_der(attrs: &Attributes) -> Result<Vec<u8>> {
    let mut encoded = Vec::with_capacity(attrs.len());
    for a in attrs.iter() {
        encoded.push(a.to_der().map_err(der_err)?);
    }
    Ok(der_set_sorted(encoded))
}

/// First value of an attribute as an OCTET STRING, if it is one.
fn octet_value(attr: &Attribute) -> Option<Vec<u8>> {
    let first = attr.values.iter().next()?;
    let os = first
        .decode_as_encoding::<OctetString>(EncodingRules::Ber)
        .ok()?;
    Some(os.as_bytes().to_vec())
}

pub(super) struct VerifiedTimestampToken {
    pub gen_time_unix: i64,
    pub tsa_cert_der: Vec<u8>,
    pub tsa_all_certs_der: Vec<Vec<u8>>,
}

/// Cryptographically verify an RFC 3161 `TimeStampToken` (`ContentInfo` -> `SignedData` ->
/// `TSTInfo`) embedded in `SignerInfo.unsignedAttrs` (`id-aa-signatureTimeStampToken`).
pub(super) fn verify_rfc3161_timestamp_token(
    token_bytes: &[u8],
    outer_sig_bytes: &[u8],
) -> Result<VerifiedTimestampToken> {
    let sd = xcloom_core::cms_ber::decode_signed_data_ber(token_bytes)
        .context("decoding RFC 3161 TimeStampToken")?;
    let encap = &sd.encap_content_info;
    if encap.econtent_type != rfc3161::ID_CT_TST_INFO {
        bail!("RFC 3161 encapContentInfo eContentType is not id-ct-TSTInfo");
    }
    let tst_bytes = &encap
        .econtent
        .as_ref()
        .context("RFC 3161 encapContentInfo missing [0] EXPLICIT eContent")?
        .0;

    let tst = TstInfo::from_ber(tst_bytes)
        .map_err(der_err)
        .context("decoding RFC 3161 TSTInfo")?;
    if tst.version != 1 {
        bail!("RFC 3161 TSTInfo version must be v1(1)");
    }
    let imprint_alg = &tst.message_imprint.hash_algorithm;
    require_absent_or_null_params(imprint_alg, "TSTInfo messageImprint hashAlgorithm")?;
    let mi_alg = CmsDigestAlg::from_oid(&imprint_alg.oid)?;
    let hashed_message = tst.message_imprint.hashed_message.as_bytes();
    if hashed_message.len() != mi_alg.digest_len() {
        bail!(
            "RFC 3161 TSTInfo messageImprint {} length {} != {}",
            mi_alg.name(),
            hashed_message.len(),
            mi_alg.digest_len()
        );
    }
    if hashed_message != mi_alg.digest(outer_sig_bytes).as_slice() {
        bail!(
            "RFC 3161 TSTInfo messageImprint {} mismatch against CMS SignerInfo.signature",
            mi_alg.name()
        );
    }
    let gen_time_unix = parse_gen_time(&tst.gen_time)?;

    let tsa_certs = embedded_certificates(sd.certificates.as_ref())?;
    if tsa_certs.is_empty() {
        bail!("RFC 3161 TimeStampToken contains 0 embedded X.509 certificates");
    }
    let si = single_signer_info(&sd.signer_infos, "RFC 3161 TimeStampToken")?;
    let tsa_idx = signer_index(&si.sid, &tsa_certs, "RFC 3161")?;
    let tsa_spki = tsa_certs[tsa_idx]
        .1
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(der_err)?;

    require_absent_or_null_params(&si.digest_alg, "RFC 3161 SignerInfo digestAlgorithm")?;
    let ts_digest_alg = CmsDigestAlg::from_oid(&si.digest_alg.oid)?;

    let attrs = si
        .signed_attrs
        .as_ref()
        .context("RFC 3161 SignerInfo missing signedAttrs [0] IMPLICIT")?;
    let mut msg_digest: Option<Vec<u8>> = None;
    for attr in attrs.iter() {
        if attr.values.is_empty() {
            bail!("RFC 3161 SignerInfo signedAttrs attribute value is not non-empty SET");
        }
        if attr.oid == rfc5911::ID_MESSAGE_DIGEST {
            if msg_digest.is_some() {
                bail!("RFC 3161 SignerInfo signedAttrs contains duplicate messageDigest");
            }
            if attr.values.len() != 1 {
                bail!("RFC 3161 SignerInfo messageDigest value must be a single OCTET STRING");
            }
            msg_digest = Some(octet_value(attr).context(
                "RFC 3161 SignerInfo messageDigest value must be a single OCTET STRING",
            )?);
        } else if attr.oid == rfc5911::ID_CONTENT_TYPE {
            let matches = attr.values.len() == 1
                && attr.values.iter().next().is_some_and(|v| {
                    v.decode_as::<ObjectIdentifier>()
                        .is_ok_and(|oid| oid == rfc3161::ID_CT_TST_INFO)
                });
            if !matches {
                bail!("RFC 3161 SignerInfo contentType attribute does not match id-ct-TSTInfo");
            }
        }
    }
    let msg_digest = msg_digest.context("RFC 3161 SignerInfo signedAttrs missing messageDigest")?;
    if msg_digest != ts_digest_alg.digest(tst_bytes) {
        bail!(
            "RFC 3161 SignerInfo messageDigest {} mismatch against TSTInfo",
            ts_digest_alg.name()
        );
    }

    validate_cms_signature_algorithm(
        &si.signature_algorithm,
        &tsa_spki,
        ts_digest_alg,
        "RFC 3161 SignerInfo signatureAlgorithm",
    )?;
    verify_spki_signature(
        &tsa_spki,
        ts_digest_alg,
        &signed_attrs_der(attrs)?,
        si.signature.as_bytes(),
    )
    .context("verifying RFC 3161 TSA SignerInfo signature")?;

    Ok(VerifiedTimestampToken {
        gen_time_unix,
        tsa_cert_der: tsa_certs[tsa_idx].0.clone(),
        tsa_all_certs_der: tsa_certs.into_iter().map(|(der, _)| der).collect(),
    })
}

pub(super) struct VerifiedOuterCms {
    pub certs: usize,
    pub signer_der: Vec<u8>,
    pub all_ders: Vec<Vec<u8>>,
    pub timestamp: Option<VerifiedTimestampToken>,
}

/// Apple hash agility cdhash lists found in the signed attributes.
#[derive(Default)]
struct AgilityAttrs {
    /// V2 (`1.2.840.113635.100.9.2`): `(digest OID, digest)` pairs.
    v2: Option<Vec<(ObjectIdentifier, Vec<u8>)>>,
    /// V1 (`1.2.840.113635.100.9.1`): XML plist with a `cdhashes` array of truncated hashes.
    v1_plist: Option<Vec<u8>>,
}

fn parse_agility_v2(attr: &Attribute) -> Result<Vec<(ObjectIdentifier, Vec<u8>)>> {
    if attr.values.is_empty() {
        bail!("CMS Apple cdhashes (1.2.840.113635.100.9.2) value is not non-empty SET");
    }
    let mut entries = Vec::with_capacity(attr.values.len());
    for value in attr.values.iter() {
        let entry = value
            .decode_as_encoding::<AppleCdHash>(EncodingRules::Ber)
            .map_err(der_err)
            .context(
                "CMS Apple cdhashes (1.2.840.113635.100.9.2) entry is not SEQUENCE { OID, OCTET STRING }",
            )?;
        entries.push((entry.digest_algorithm, entry.digest.as_bytes().to_vec()));
    }
    Ok(entries)
}

/// Bind the primary and alternate CodeDirectories through Apple hash agility V2, or V1 when
/// V2 is absent.
fn check_agility(
    agility: &AgilityAttrs,
    code_directory_bytes: &[u8],
    primary_hash_type: Option<CodeDirectoryHashType>,
    alt_code_directories: &[(CodeDirectoryHashType, &[u8])],
) -> Result<()> {
    if let Some(v2) = &agility.v2 {
        if let Some(pht) = primary_hash_type {
            let p_oid = pht.oid();
            if v2.iter().any(|(o, _)| *o == p_oid) {
                let p_digest = pht.digest(code_directory_bytes);
                if !v2.iter().any(|(o, d)| *o == p_oid && *d == p_digest) {
                    bail!(
                        "CMS cdhashes (1.2.840.113635.100.9.2) {} digest mismatch against primary CodeDirectory",
                        pht.name()
                    );
                }
            }
        }
        for (alt_ht, alt_cd) in alt_code_directories {
            let expected_oid = alt_ht.oid();
            let expected_digest = alt_ht.digest(alt_cd);
            if !v2
                .iter()
                .any(|(o, d)| *o == expected_oid && *d == expected_digest)
            {
                bail!(
                    "CMS cdhashes (1.2.840.113635.100.9.2) missing or mismatched {} digest for alternate CodeDirectory",
                    alt_ht.name()
                );
            }
        }
    } else if !alt_code_directories.is_empty() {
        let Some(v1_xml) = &agility.v1_plist else {
            bail!(
                "alternate CodeDirectory is unbound by CMS cdhashes attribute (1.2.840.113635.100.9.2 / .1)"
            );
        };
        let v1_val = plist::from_bytes::<Value>(v1_xml)
            .context("malformed CMS Apple cdhashes (1.2.840.113635.100.9.1) plist")?;
        let arr = v1_val
            .as_dictionary()
            .and_then(|d| d.get("cdhashes"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "CMS Apple cdhashes (1.2.840.113635.100.9.1) missing cdhashes array"
                )
            })?;
        for (alt_ht, alt_cd) in alt_code_directories {
            let expected_20 = &alt_ht.digest(alt_cd)[..20];
            if !arr
                .iter()
                .filter_map(|v| v.as_data())
                .any(|d| d == expected_20)
            {
                bail!(
                    "CMS cdhashes (1.2.840.113635.100.9.1) missing or mismatched {} digest for alternate CodeDirectory",
                    alt_ht.name()
                );
            }
        }
    }
    Ok(())
}

/// Verified CMS: certificate count, signer/embedded certificate DERs, and optional verified RFC 3161 timestamp.
pub(super) fn verify_apple_cms_signature_inner(
    cms_der: &[u8],
    code_directory_bytes: &[u8],
    primary_hash_type: Option<CodeDirectoryHashType>,
    alt_code_directories: &[(CodeDirectoryHashType, &[u8])],
) -> Result<VerifiedOuterCms> {
    // Trailing all-zero padding inside the Mach-O SuperBlob slot after ContentInfo is allowed;
    // any non-zero trailing byte is rejected.
    let (sd, consumed) = decode_signed_data(cms_der)?;
    if cms_der[consumed..].iter().any(|&b| b != 0) {
        bail!("unexpected non-zero trailing data after CMS ContentInfo at offset {consumed}");
    }
    let certs = embedded_certificates(sd.certificates.as_ref())?;
    if certs.is_empty() {
        bail!("CMS SignedData contains 0 X.509 certificates");
    }
    let si = single_signer_info(&sd.signer_infos, "CMS")?;
    let signer_idx = signer_index(&si.sid, &certs, "CMS")?;
    let signer_spki = certs[signer_idx]
        .1
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(der_err)?;

    // digestAlgorithm must be SHA-256.
    let doid = si.digest_alg.oid;
    if doid == rfc5912::ID_SHA_256 {
        require_absent_or_null_params(&si.digest_alg, "CMS SignerInfo digestAlgorithm")?;
        if !sd
            .digest_algorithms
            .iter()
            .any(|a| a.oid == rfc5912::ID_SHA_256)
        {
            bail!("CMS SignedData.digestAlgorithms does not include SHA-256");
        }
    } else if doid == rfc5912::ID_SHA_1 {
        bail!("unsupported CMS digestAlgorithm SHA-1 (deprecated; SHA-256 required)");
    } else {
        bail!("unsupported CMS digestAlgorithm OID {doid} (SHA-256 required)");
    }

    let attrs = si
        .signed_attrs
        .as_ref()
        .context("CMS SignerInfo missing signedAttrs [0] IMPLICIT")?;
    let mut msg_digest_count = 0usize;
    let mut msg_digest: Option<Vec<u8>> = None;
    let mut agility = AgilityAttrs::default();
    for attr in attrs.iter() {
        if attr.oid == rfc5911::ID_MESSAGE_DIGEST {
            msg_digest_count += 1;
            if msg_digest_count > 1 {
                bail!("CMS signedAttrs contains duplicate messageDigest attribute");
            }
            msg_digest = octet_value(attr);
        } else if attr.oid == OID_APPLE_AGILITY_V2 {
            if agility.v2.is_some() {
                bail!("CMS signedAttrs contains duplicate Apple cdhashes (1.2.840.113635.100.9.2) attribute");
            }
            agility.v2 = Some(parse_agility_v2(attr)?);
        } else if attr.oid == OID_APPLE_AGILITY_V1 {
            agility.v1_plist = octet_value(attr);
        }
    }
    let msg_digest = msg_digest
        .ok_or_else(|| anyhow::anyhow!("CMS signedAttrs missing messageDigest attribute"))?;
    if msg_digest.len() != 32 {
        bail!(
            "CMS SHA-256 messageDigest length {} != 32",
            msg_digest.len()
        );
    }
    let expected: [u8; 32] = Sha256::digest(code_directory_bytes).into();
    if msg_digest != expected {
        bail!("CMS messageDigest SHA-256 mismatch against CodeDirectory");
    }
    check_agility(
        &agility,
        code_directory_bytes,
        primary_hash_type,
        alt_code_directories,
    )?;

    validate_cms_signature_algorithm(
        &si.signature_algorithm,
        &signer_spki,
        CmsDigestAlg::Sha256,
        "CMS SignerInfo signatureAlgorithm",
    )?;
    let sig_bytes = si.signature.as_bytes();
    verify_spki_signature(
        &signer_spki,
        CmsDigestAlg::Sha256,
        &signed_attrs_der(attrs)?,
        sig_bytes,
    )
    .context("verifying CMS SignerInfo signature")?;

    // Optional [1] IMPLICIT unsignedAttrs, including the RFC 3161 signatureTimeStampToken.
    let mut verified_timestamp: Option<VerifiedTimestampToken> = None;
    for attr in si.unsigned_attrs.iter().flat_map(|u| u.iter()) {
        if attr.values.is_empty() {
            bail!("CMS unsignedAttrs attribute value must be a non-empty SET");
        }
        if attr.oid != rfc3161::ID_AA_TIME_STAMP_TOKEN {
            continue;
        }
        if verified_timestamp.is_some() {
            bail!("CMS unsignedAttrs contains duplicate signatureTimeStampToken attribute");
        }
        let token = match attr.values.as_slice() {
            [one] if one.tag() == Tag::Sequence => one.to_der().map_err(der_err)?,
            _ => bail!(
                "CMS signatureTimeStampToken attribute must contain a single ContentInfo SEQUENCE"
            ),
        };
        verified_timestamp = Some(
            verify_rfc3161_timestamp_token(&token, sig_bytes)
                .context("verifying RFC 3161 signatureTimeStampToken in unsignedAttrs")?,
        );
    }

    Ok(VerifiedOuterCms {
        certs: certs.len(),
        signer_der: certs[signer_idx].0.clone(),
        all_ders: certs.iter().map(|(der, _)| der.clone()).collect(),
        timestamp: verified_timestamp,
    })
}
