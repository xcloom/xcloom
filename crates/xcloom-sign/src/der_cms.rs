use crate::apple_ca::EMBEDDED_APPLE_CA_DERS;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::Utc;
use const_oid::db::rfc5912;
use der::asn1::ObjectIdentifier;
use ecdsa::signature::{Signer as _, Verifier as _};
use p12_keystore::{
    Certificate as P12Cert, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm,
    Pkcs12Archive, PrivateKey as P12PrivKey, PrivateKeyChain,
};
use p256::ecdsa::{
    DerSignature as P256DerSig, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::elliptic_curve::zeroize::{ZeroizeOnDrop, Zeroizing};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
    LineEnding,
};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::{
    Signature as RsaPkcs1Sig, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::sync::OnceLock;

mod cms_verify;
mod encode;

#[cfg(test)]
use cms_verify::verify_rfc3161_timestamp_token;

pub use encode::{
    build_apple_cms_signature, build_apple_cms_signature_sized, build_pkcs10_csr_der,
    build_pkcs10_csr_pem, build_self_signed_x509_cert_der, build_self_signed_x509_cert_with_ou_der,
    build_x500_name_cn, build_x500_name_cn_ou, build_x509_certificate_der,
    build_x509_certificate_der_with_validity, der_int_i64, der_octet, der_seq, der_set_sorted,
    der_tlv, der_utf8, encode_entitlements_der, verify_pkcs10_csr_der,
};

/// Apple hash agility V1 signed attribute (`cdhashes` XML plist).
const OID_APPLE_AGILITY_V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113635.100.9.1");
/// Apple hash agility V2 signed attribute (`SEQUENCE { digest OID, digest }` per CodeDirectory).
const OID_APPLE_AGILITY_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113635.100.9.2");

// --- PEM / DER / PKCS#12 (.p12) Certificate & Signing Key Loading ---

/// A signing private key. Both variants wipe their secret scalars on drop (`rsa::RsaPrivateKey`
/// and `p256::ecdsa::SigningKey` are `ZeroizeOnDrop`), and every encoded copy this type hands
/// out is wrapped in [`Zeroizing`].
#[derive(Clone)]
pub enum CodeSignPrivateKey {
    Rsa(Box<RsaPrivateKey>),
    P256(Box<P256SigningKey>),
}

impl ZeroizeOnDrop for CodeSignPrivateKey {}

const _: () = {
    const fn wipes_on_drop<T: ZeroizeOnDrop>() {}
    wipes_on_drop::<RsaPrivateKey>();
    wipes_on_drop::<P256SigningKey>();
};

impl CodeSignPrivateKey {
    /// Generate a fresh RSA-2048 private key in pure Rust (required by Apple ASC `/v1/certificates`).
    pub fn generate_rsa_2048() -> Result<Self> {
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let key = RsaPrivateKey::new(&mut rng, 2048).context("generating RSA-2048 key")?;
        Ok(Self::Rsa(Box::new(key)))
    }

    /// Generate a fresh ECDSA P-256 (`prime256v1`) private key in pure Rust.
    pub fn generate_p256() -> Self {
        let key = P256SigningKey::generate();
        Self::P256(Box::new(key))
    }

    /// Instant (`< 0.5 ms` in debug builds) cached RSA-2048 fixture key for unit & integration tests,
    /// bypassing 500 rounds of unoptimized Miller-Rabin prime search while exercising full 2048-bit RSA cryptography.
    #[doc(hidden)]
    pub fn test_fixture_rsa_2048(slot: u8) -> Self {
        const P0: [u8; 128] = [
            0xe4, 0xda, 0xd5, 0x03, 0x1d, 0x59, 0xe8, 0xff, 0xc5, 0x52, 0xfe, 0x96, 0x8a, 0x39,
            0xa0, 0x8f, 0x5d, 0x08, 0x48, 0x1a, 0xad, 0x4b, 0xa6, 0x3d, 0xff, 0xef, 0x76, 0xfd,
            0xc2, 0x4e, 0x7b, 0x07, 0xa9, 0x75, 0xc3, 0x95, 0xb8, 0x72, 0x4b, 0x37, 0xb2, 0x0d,
            0x87, 0xf9, 0x7c, 0x0f, 0xcf, 0xea, 0x43, 0xd1, 0x1e, 0x54, 0x69, 0xc7, 0xcf, 0xb7,
            0xb1, 0x17, 0x11, 0x35, 0x98, 0x34, 0x34, 0x58, 0x1b, 0xe4, 0x06, 0x8a, 0xc9, 0x9f,
            0x78, 0x70, 0x20, 0x18, 0xcc, 0xbd, 0x01, 0xa0, 0xc3, 0xe8, 0xc2, 0x76, 0x0c, 0xfd,
            0xe3, 0xe3, 0xf3, 0xe9, 0xb2, 0x58, 0xb3, 0xa1, 0x3b, 0xc7, 0x11, 0x51, 0xea, 0x52,
            0x82, 0xbc, 0x9d, 0xf3, 0x54, 0xcd, 0x60, 0xb1, 0xd6, 0xb6, 0x90, 0xbd, 0xea, 0xf4,
            0x35, 0x73, 0xbe, 0xef, 0xcf, 0xc9, 0xec, 0x65, 0x7e, 0x78, 0x56, 0x88, 0x3f, 0x0c,
            0x34, 0x89,
        ];
        const Q0: [u8; 128] = [
            0xda, 0x7d, 0x62, 0xa4, 0xad, 0x04, 0x96, 0x6d, 0x31, 0x6a, 0xaa, 0x3b, 0x16, 0xaf,
            0x3a, 0x12, 0xbb, 0x55, 0x14, 0xeb, 0x81, 0x61, 0xdd, 0x96, 0x96, 0x77, 0xbb, 0x43,
            0x96, 0x0a, 0x3b, 0xf7, 0x3e, 0xde, 0x46, 0x7b, 0x2a, 0x4a, 0xe9, 0xd4, 0x8a, 0x60,
            0xd8, 0xfe, 0xb3, 0x68, 0x2d, 0xa4, 0x27, 0xd1, 0xad, 0x7b, 0x88, 0xd5, 0x6d, 0xbd,
            0x4e, 0x15, 0x8b, 0x1d, 0x2c, 0x8e, 0xdd, 0xb6, 0xd8, 0xc5, 0xde, 0xcb, 0xde, 0xe5,
            0x33, 0x13, 0x23, 0xa0, 0xb6, 0x17, 0xb7, 0x35, 0x4d, 0x52, 0xc6, 0xdb, 0xec, 0xaf,
            0x72, 0x36, 0x92, 0x1e, 0xd4, 0xdd, 0x7b, 0xba, 0x95, 0x98, 0x91, 0xfc, 0x55, 0x9e,
            0x44, 0xac, 0x80, 0x81, 0xc1, 0x59, 0xa5, 0x4a, 0x9f, 0x4f, 0x60, 0xef, 0xf3, 0x87,
            0x9c, 0xcd, 0x1c, 0x53, 0x57, 0x67, 0x0c, 0x68, 0x03, 0x23, 0x31, 0xd9, 0xff, 0x0e,
            0x4f, 0xc7,
        ];
        const P1: [u8; 128] = [
            0xee, 0xd2, 0x51, 0x1e, 0x56, 0xbd, 0xd9, 0x97, 0x9b, 0xe8, 0xe2, 0xe3, 0x8f, 0x86,
            0x28, 0x31, 0x4d, 0xc3, 0xc3, 0xfd, 0xbb, 0x63, 0x19, 0xeb, 0xf9, 0x27, 0x17, 0x8c,
            0xa4, 0x39, 0xbb, 0x34, 0x92, 0x19, 0xa3, 0x07, 0x63, 0x63, 0xf2, 0xcd, 0xde, 0xbd,
            0xa2, 0x00, 0x2c, 0x02, 0xc6, 0xe7, 0x07, 0x92, 0xd1, 0x7d, 0xff, 0x4e, 0x10, 0xe2,
            0x8f, 0x4a, 0x5e, 0xf4, 0x97, 0x1f, 0xf0, 0x81, 0xc3, 0x3f, 0xe9, 0x16, 0x13, 0xe4,
            0x03, 0xbe, 0x8d, 0xa3, 0x89, 0x77, 0x99, 0x36, 0x1b, 0x4b, 0x9e, 0xe4, 0xbe, 0x85,
            0x71, 0x62, 0xa9, 0x80, 0x23, 0x55, 0x3f, 0xde, 0xea, 0x8d, 0x6f, 0xcf, 0x87, 0x88,
            0xa0, 0x46, 0x85, 0xa6, 0xf6, 0xd7, 0x6c, 0x7a, 0x66, 0x74, 0x29, 0x30, 0xfc, 0xc1,
            0xb9, 0x06, 0x89, 0xc7, 0x64, 0xf4, 0xbc, 0xa9, 0x30, 0x57, 0x87, 0x39, 0x45, 0xec,
            0x57, 0x71,
        ];
        const Q1: [u8; 128] = [
            0xc8, 0x2b, 0x02, 0x84, 0xbc, 0x6d, 0xed, 0x0c, 0xaf, 0x5c, 0xe1, 0x23, 0xf5, 0x99,
            0x80, 0x78, 0x94, 0xe3, 0x6f, 0x1e, 0xd3, 0x1c, 0xbd, 0x8d, 0x65, 0xcc, 0x41, 0x9d,
            0x1a, 0x5d, 0x35, 0xe9, 0xb1, 0x72, 0x44, 0x1b, 0xc9, 0x94, 0x6c, 0xe1, 0xa1, 0x28,
            0x15, 0x22, 0xea, 0x90, 0x9c, 0x42, 0xf6, 0x47, 0x64, 0xcf, 0x85, 0xe1, 0xb9, 0x78,
            0x7d, 0xe4, 0xe3, 0xe9, 0x3d, 0x3c, 0x56, 0xe9, 0xb9, 0xef, 0xf1, 0x37, 0xc2, 0x71,
            0xf5, 0x3a, 0x98, 0xdb, 0x0c, 0xe1, 0xaf, 0xd9, 0x2a, 0xf9, 0xaf, 0xb8, 0x68, 0xf6,
            0xf3, 0xf6, 0x1d, 0xe1, 0xae, 0x07, 0xd4, 0x37, 0x4f, 0x50, 0x0a, 0x1d, 0x09, 0xce,
            0xa3, 0x3e, 0x2a, 0xcb, 0x96, 0xd5, 0xb9, 0xf1, 0x63, 0xb1, 0x6d, 0x46, 0x4d, 0x49,
            0x87, 0xb4, 0xb5, 0x36, 0xca, 0x88, 0x64, 0x0f, 0xc9, 0x7c, 0x59, 0x75, 0xa2, 0x22,
            0x76, 0x3d,
        ];

        static KEYS: OnceLock<[CodeSignPrivateKey; 2]> = OnceLock::new();
        let pair = KEYS.get_or_init(|| {
            let build_one = |p: &[u8; 128], q: &[u8; 128]| -> CodeSignPrivateKey {
                let mut k = RsaPrivateKey::from_primes(
                    vec![
                        BoxedUint::from_be_slice(p, 1024).expect("1024-bit RSA prime p"),
                        BoxedUint::from_be_slice(q, 1024).expect("1024-bit RSA prime q"),
                    ],
                    BoxedUint::from(65537u32),
                )
                .expect("valid 2048-bit RSA primes");
                let _ = k.precompute();
                CodeSignPrivateKey::Rsa(Box::new(k))
            };
            [build_one(&P0, &Q0), build_one(&P1, &Q1)]
        });
        pair[(slot as usize) & 1].clone()
    }

    pub fn from_pem_or_der(raw: &[u8]) -> Result<Self> {
        if let Ok(txt) = std::str::from_utf8(raw)
            && txt.contains("-----BEGIN")
        {
            if let Ok(k) = RsaPrivateKey::from_pkcs8_pem(txt) {
                return Ok(Self::Rsa(Box::new(k)));
            }
            if let Ok(k) = RsaPrivateKey::from_pkcs1_pem(txt) {
                return Ok(Self::Rsa(Box::new(k)));
            }
            if let Ok(k) = P256SigningKey::from_pkcs8_pem(txt) {
                return Ok(Self::P256(Box::new(k)));
            }
            if let Ok(sec1) = p256::SecretKey::from_sec1_pem(txt) {
                return Ok(Self::P256(Box::new(P256SigningKey::from(sec1))));
            }
            bail!("unsupported PEM private key format (expected PKCS#8/PKCS#1 RSA or PKCS#8/SEC1 ECDSA P-256)");
        }
        if let Ok(k) = RsaPrivateKey::from_pkcs8_der(raw) {
            return Ok(Self::Rsa(Box::new(k)));
        }
        if let Ok(k) = RsaPrivateKey::from_pkcs1_der(raw) {
            return Ok(Self::Rsa(Box::new(k)));
        }
        if let Ok(k) = P256SigningKey::from_pkcs8_der(raw) {
            return Ok(Self::P256(Box::new(k)));
        }
        if let Ok(sec1) = p256::SecretKey::from_sec1_der(raw) {
            return Ok(Self::P256(Box::new(P256SigningKey::from(sec1))));
        }
        bail!("unsupported DER private key format");
    }

    /// PKCS#8 DER encoding; the buffer is wiped when the returned value is dropped.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        let doc = match self {
            Self::Rsa(k) => k.to_pkcs8_der().context("encoding RSA PKCS#8 DER")?,
            Self::P256(k) => k.to_pkcs8_der().context("encoding P-256 PKCS#8 DER")?,
        };
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    /// PKCS#8 PEM encoding; the text is wiped when the returned value is dropped.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        match self {
            Self::Rsa(k) => k
                .to_pkcs8_pem(LineEnding::LF)
                .context("encoding RSA PKCS#8 PEM"),
            Self::P256(k) => k
                .to_pkcs8_pem(LineEnding::LF)
                .context("encoding P-256 PKCS#8 PEM"),
        }
    }

    pub fn public_key_spki_der(&self) -> Result<Vec<u8>> {
        match self {
            Self::Rsa(k) => Ok(k
                .to_public_key()
                .to_public_key_der()
                .context("encoding RSA SubjectPublicKeyInfo DER")?
                .into_vec()),
            Self::P256(k) => Ok(k
                .verifying_key()
                .to_public_key_der()
                .context("encoding P-256 SubjectPublicKeyInfo DER")?
                .into_vec()),
        }
    }

    /// Longest value [`Self::sign_der_bytes`] can return for this key: RSA signatures have the
    /// modulus length; DER-encoded ECDSA P-256 signatures are at most 72 bytes.
    pub fn max_signature_len(&self) -> usize {
        match self {
            Self::Rsa(k) => k.size(),
            Self::P256(_) => 72,
        }
    }

    pub fn sign_der_bytes(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Rsa(k) => {
                let signer = RsaSigningKey::<Sha256>::new((**k).clone());
                signer.sign(msg).to_vec()
            }
            Self::P256(k) => {
                let sig: P256DerSig = k.sign(msg);
                sig.as_bytes().to_vec()
            }
        }
    }

    pub fn public_key_spki_needle(&self) -> Vec<u8> {
        match self {
            Self::Rsa(k) => k.n().to_be_bytes_trimmed_vartime().into_vec(),
            Self::P256(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        }
    }
}

/// Parse a `.p12` / `.pfx` PKCS#12 archive (supporting both macOS Keychain legacy PBES1 3DES/RC2,
/// modern OpenSSL 3 PBES2 AES-256, and key bags with or without `localKeyId` attributes) in pure Rust!
pub fn parse_pkcs12_bundle(
    p12_bytes: &[u8],
    password: &str,
) -> Result<(CodeSignPrivateKey, Vec<Vec<u8>>)> {
    let archive = Pkcs12Archive::from_pkcs12(p12_bytes, password).map_err(|e| {
        anyhow::anyhow!("failed to unlock PKCS#12 (.p12) bundle (check password): {e}")
    })?;

    let mut key_opt: Option<CodeSignPrivateKey> = None;
    for kbag in &archive.keys {
        if let Ok(pk) = CodeSignPrivateKey::from_pem_or_der(kbag.key.as_der()) {
            key_opt = Some(pk);
            break;
        }
    }

    let mut certs_der: Vec<Vec<u8>> = Vec::new();
    for cbag in &archive.certs {
        let der = cbag.cert.as_der().to_vec();
        if !certs_der.contains(&der) {
            certs_der.push(der);
        }
    }

    let key = key_opt.ok_or_else(|| {
        anyhow::anyhow!("PKCS#12 (.p12) bundle contains no supported RSA/P-256 private key")
    })?;
    if certs_der.is_empty() {
        bail!("PKCS#12 (.p12) bundle contains a private key but no X.509 certificate");
    }
    Ok((key, certs_der))
}

/// Export a private key + X.509 DER certificate chain as a password-protected PKCS#12 (`.p12`) archive in pure Rust!
pub fn export_pkcs12_bundle(
    private_key: &CodeSignPrivateKey,
    certs_der: &[Vec<u8>],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>> {
    export_pkcs12_bundle_with_legacy(private_key, certs_der, password, alias, false)
}

/// Export a PKCS#12 (`.p12`) archive using legacy PBES1 3DES + HMAC-SHA1 compatible with macOS
/// `security import` / `SecKeychainItemImport`.
pub fn export_pkcs12_bundle_legacy_compatible(
    private_key: &CodeSignPrivateKey,
    certs_der: &[Vec<u8>],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>> {
    export_pkcs12_bundle_with_legacy(private_key, certs_der, password, alias, true)
}

fn export_pkcs12_bundle_with_legacy(
    private_key: &CodeSignPrivateKey,
    certs_der: &[Vec<u8>],
    password: &str,
    alias: &str,
    legacy_macos_compat: bool,
) -> Result<Vec<u8>> {
    if certs_der.is_empty() {
        bail!("cannot export PKCS#12 bundle with zero certificates");
    }
    let (ordered_certs, _) = order_and_complete_apple_chain(certs_der.to_vec(), private_key);
    let pkcs8_der = private_key.to_pkcs8_der()?;
    let p12_key = P12PrivKey::from_der(&pkcs8_der)
        .map_err(|e| anyhow::anyhow!("invalid PKCS#8 private key for PKCS#12 export: {e}"))?;

    let mut p12_certs = Vec::with_capacity(ordered_certs.len());
    for c_der in &ordered_certs {
        let c = P12Cert::from_der(c_der)
            .map_err(|e| anyhow::anyhow!("invalid X.509 DER cert for PKCS#12 export: {e}"))?;
        p12_certs.push(c);
    }

    let key_id: [u8; 20] = Sha1::digest(&ordered_certs[0]).into();
    let chain = PrivateKeyChain::new(key_id.as_slice(), p12_key, p12_certs);
    let mut ks = KeyStore::new();
    ks.add_entry(
        if alias.trim().is_empty() {
            "xcloom-signing"
        } else {
            alias.trim()
        },
        KeyStoreEntry::PrivateKeyChain(chain),
    );
    let mut writer = ks.writer(password);
    if legacy_macos_compat {
        writer = writer
            .encryption_algorithm(EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc)
            .mac_algorithm(MacAlgorithm::HmacSha1);
    }
    writer
        .write()
        .map_err(|e| anyhow::anyhow!("encoding PKCS#12 (.p12) archive: {e}"))
}

const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";

fn extract_pem_certificates_with_first_error(raw: &[u8]) -> (Vec<Vec<u8>>, Option<anyhow::Error>) {
    let txt = String::from_utf8_lossy(raw);
    let mut certs = Vec::new();
    let mut first_err: Option<anyhow::Error> = None;
    let mut rest: &str = &txt;

    while let Some(s) = rest.find(PEM_CERT_BEGIN) {
        let after = &rest[s + PEM_CERT_BEGIN.len()..];
        let next_begin = after.find(PEM_CERT_BEGIN);
        let Some(e) = after.find(PEM_CERT_END) else {
            if first_err.is_none() {
                first_err = Some(anyhow::anyhow!("unterminated PEM certificate block"));
            }
            if let Some(nb) = next_begin {
                rest = &after[nb..];
                continue;
            }
            break;
        };
        if let Some(nb) = next_begin
            && nb < e
        {
            if first_err.is_none() {
                first_err = Some(anyhow::anyhow!("unterminated PEM certificate block"));
            }
            rest = &after[nb..];
            continue;
        }
        let b64: String = after[..e].chars().filter(|c| !c.is_whitespace()).collect();
        match B64_STD.decode(&b64) {
            Ok(der) if der.first() == Some(&0x30) => certs.push(der),
            Ok(_) => {
                if first_err.is_none() {
                    first_err = Some(anyhow::anyhow!(
                        "decoded PEM certificate block is not a DER SEQUENCE"
                    ));
                }
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err =
                        Some(anyhow::Error::new(err).context("decoding PEM certificate base64"));
                }
            }
        }
        rest = &after[e + PEM_CERT_END.len()..];
    }
    (certs, first_err)
}

/// Lenient PEM/DER certificate parser for multi-certificate dumps (such as macOS
/// `security find-certificate -a -p`), skipping individual corrupt or unterminated PEM blocks
/// and tolerating non-UTF-8 header bytes outside base64 bodies.
pub fn parse_certificates_pem_lenient(raw: &[u8]) -> Vec<Vec<u8>> {
    let txt = String::from_utf8_lossy(raw);
    if txt.contains(PEM_CERT_BEGIN) {
        return extract_pem_certificates_with_first_error(raw).0;
    }
    if raw.first() == Some(&0x30) {
        return vec![raw.to_vec()];
    }
    Vec::new()
}

pub fn parse_certificates_pem_or_der(raw: &[u8]) -> Result<Vec<Vec<u8>>> {
    let txt = String::from_utf8_lossy(raw);
    if txt.contains(PEM_CERT_BEGIN) {
        let (certs, first_err) = extract_pem_certificates_with_first_error(raw);
        if !certs.is_empty() {
            return Ok(certs);
        }
        return Err(
            first_err.unwrap_or_else(|| anyhow::anyhow!("no certificates found in PEM input"))
        );
    }
    if raw.first() == Some(&0x30) {
        return Ok(vec![raw.to_vec()]);
    }
    bail!("unrecognized certificate input (expected PEM or DER X.509)");
}

#[derive(Debug, Clone)]
pub struct X509CertMeta {
    pub serial_tlv: Vec<u8>,
    pub issuer_tlv: Vec<u8>,
    pub subject_tlv: Vec<u8>,
    pub spki_tlv: Vec<u8>,
}

/// Extract `(serial, issuer, subject, SubjectPublicKeyInfo)` from a DER X.509 certificate as the
/// exact TLV bytes found in the certificate (via `x509-parser`).
pub fn extract_x509_meta(cert_der: &[u8]) -> Result<X509CertMeta> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("parsing X.509 certificate: {e}"))?;
    let tbs = &cert.tbs_certificate;
    Ok(X509CertMeta {
        // x509-parser exposes the serial's content octets; the header is re-added.
        serial_tlv: der_tlv(0x02, tbs.raw_serial()),
        issuer_tlv: tbs.issuer().as_raw().to_vec(),
        subject_tlv: tbs.subject().as_raw().to_vec(),
        spki_tlv: tbs.public_key().raw.to_vec(),
    })
}

pub fn extract_x509_issuer_and_serial(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let m = extract_x509_meta(cert_der)?;
    Ok((m.issuer_tlv, m.serial_tlv))
}

/// Reorder `certs_der` so the leaf certificate matching `signing_key` is first, then automatically
/// complete any missing Apple WWDR G3/G5/G6 & Apple Root CA certificates from our embedded CA bundle!
/// Returns `(ordered_certs_der, is_apple_issued)`.
pub fn order_and_complete_apple_chain(
    certs_der: Vec<Vec<u8>>,
    signing_key: &CodeSignPrivateKey,
) -> (Vec<Vec<u8>>, bool) {
    if certs_der.is_empty() {
        return (certs_der, false);
    }
    let exact_spki = signing_key.public_key_spki_der().ok();
    let pub_needle = signing_key.public_key_spki_needle();

    let leaf_idx = certs_der
        .iter()
        .position(|c| {
            if let (Some(spki), Ok(meta)) = (&exact_spki, extract_x509_meta(c))
                && &meta.spki_tlv == spki
            {
                return true;
            }
            !pub_needle.is_empty()
                && c.len() >= pub_needle.len()
                && c.windows(pub_needle.len())
                    .any(|w| w == pub_needle.as_slice())
        })
        .unwrap_or(0);

    let mut ordered = Vec::with_capacity(certs_der.len() + 2);
    ordered.push(certs_der[leaf_idx].clone());
    for (idx, c) in certs_der.into_iter().enumerate() {
        if idx != leaf_idx && !ordered.contains(&c) {
            ordered.push(c);
        }
    }

    let apple_cas = embedded_apple_ca_metas();

    let mut is_apple = false;
    // Walk issuer chain starting from leaf certificate up to root
    let mut cur_idx = 0usize;
    while cur_idx < ordered.len() && ordered.len() < 8 {
        let Ok(cur_meta) = extract_x509_meta(&ordered[cur_idx]) else {
            break;
        };
        if apple_cas.iter().any(|(_, am)| {
            am.subject_tlv == cur_meta.issuer_tlv || am.subject_tlv == cur_meta.subject_tlv
        }) {
            is_apple = true;
        }
        if cur_meta.issuer_tlv == cur_meta.subject_tlv {
            break; // Reached self-signed Root CA
        }
        // Check if issuer is already in `ordered`
        if let Some(existing_pos) = ordered.iter().position(|c| {
            extract_x509_meta(c)
                .map(|m| m.subject_tlv == cur_meta.issuer_tlv)
                .unwrap_or(false)
        }) {
            if existing_pos > cur_idx {
                cur_idx = existing_pos;
                continue;
            }
            break;
        }
        // Otherwise look up in embedded Apple CA store!
        if let Some((ca_der, _)) = apple_cas
            .iter()
            .find(|(_, am)| am.subject_tlv == cur_meta.issuer_tlv)
        {
            is_apple = true;
            ordered.push(ca_der.to_vec());
            cur_idx = ordered.len() - 1;
        } else {
            break;
        }
    }

    (ordered, is_apple)
}

/// Process-wide pinned CMS `signingTime` (Unix seconds); `i64::MIN` means "not pinned".
static PINNED_SIGNING_TIME: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(i64::MIN);

/// Pin the CMS `signingTime` attribute for every signature made by this process.
///
/// Signatures embed the wall-clock second, so signing the same input twice is only byte-identical
/// when both runs fall in the same second. Callers that need reproducible output (and tests that
/// assert it) pin the time; `None` restores the default.
pub fn pin_cms_signing_time(unix_secs: Option<i64>) {
    PINNED_SIGNING_TIME.store(
        unix_secs.unwrap_or(i64::MIN),
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// `signingTime` for a new CMS signature: the pinned value, else a valid `SOURCE_DATE_EPOCH`
/// (the reproducible-builds convention), else the current time.
fn cms_signing_time() -> chrono::DateTime<Utc> {
    let pinned = PINNED_SIGNING_TIME.load(std::sync::atomic::Ordering::SeqCst);
    let fixed = if pinned != i64::MIN {
        Some(pinned)
    } else {
        std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
    };
    fixed
        .and_then(|secs| chrono::DateTime::<Utc>::from_timestamp(secs, 0))
        .unwrap_or_else(Utc::now)
}

/// Supported Apple CodeDirectory hash algorithms (`CS_HASHTYPE_SHA1 = 1`, `CS_HASHTYPE_SHA256 = 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeDirectoryHashType {
    Sha1,
    Sha256,
}

impl CodeDirectoryHashType {
    pub fn from_header(hash_size: u8, hash_type: u8) -> Result<Self> {
        match (hash_size, hash_type) {
            (20, 1) => Ok(Self::Sha1),
            (32, 2) => Ok(Self::Sha256),
            _ => bail!(
                "unsupported CodeDirectory hashSize={hash_size} hashType={hash_type} (expected SHA-1 20/1 or SHA-256 32/2)"
            ),
        }
    }

    pub fn hash_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    /// Digest algorithm OID (`id-sha1` / `id-sha256`).
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha1 => rfc5912::ID_SHA_1,
            Self::Sha256 => rfc5912::ID_SHA_256,
        }
    }

    /// DER content octets of [`Self::oid`].
    pub fn oid_bytes(self) -> &'static [u8] {
        static SHA1: ObjectIdentifier = rfc5912::ID_SHA_1;
        static SHA256: ObjectIdentifier = rfc5912::ID_SHA_256;
        match self {
            Self::Sha1 => SHA1.as_bytes(),
            Self::Sha256 => SHA256.as_bytes(),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmsDigestAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl CmsDigestAlg {
    fn from_oid(oid: &ObjectIdentifier) -> Result<Self> {
        Ok(match *oid {
            rfc5912::ID_SHA_1 => Self::Sha1,
            rfc5912::ID_SHA_256 => Self::Sha256,
            rfc5912::ID_SHA_384 => Self::Sha384,
            rfc5912::ID_SHA_512 => Self::Sha512,
            other => bail!("unsupported digestAlgorithm OID {other}"),
        })
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpkiKeyKind {
    Rsa,
    P256,
}

fn spki_key_kind(spki_tlv: &[u8]) -> Result<SpkiKeyKind> {
    if RsaPublicKey::from_public_key_der(spki_tlv).is_ok() {
        Ok(SpkiKeyKind::Rsa)
    } else if P256VerifyingKey::from_public_key_der(spki_tlv).is_ok() {
        Ok(SpkiKeyKind::P256)
    } else {
        bail!("unsupported SubjectPublicKeyInfo algorithm");
    }
}

fn verify_spki_signature(
    spki_tlv: &[u8],
    digest_alg: CmsDigestAlg,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    if let Ok(rsa_pub) = RsaPublicKey::from_public_key_der(spki_tlv) {
        match digest_alg {
            CmsDigestAlg::Sha1 => {
                // RFC 8017 §9.2 PKCS#1 v1.5 DigestInfo prefix for SHA-1 (1.3.14.3.2.26 + NULL)
                const PKCS1V15_SHA1_PREFIX: &[u8] = &[
                    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
                    0x04, 0x14,
                ];
                let scheme = rsa::Pkcs1v15Sign {
                    hash_len: Some(20),
                    prefix: PKCS1V15_SHA1_PREFIX.into(),
                };
                let digest: [u8; 20] = Sha1::digest(msg).into();
                rsa_pub.verify(scheme, &digest, sig_bytes).map_err(|e| {
                    anyhow::anyhow!("RSA SHA-1 cryptographic signature verification failed: {e}")
                })?;
            }
            CmsDigestAlg::Sha256 | CmsDigestAlg::Sha384 | CmsDigestAlg::Sha512 => {
                let sig = RsaPkcs1Sig::try_from(sig_bytes)
                    .map_err(|e| anyhow::anyhow!("invalid RSA signature bytes: {e}"))?;
                let res = match digest_alg {
                    CmsDigestAlg::Sha256 => {
                        RsaVerifyingKey::<Sha256>::new(rsa_pub).verify(msg, &sig)
                    }
                    CmsDigestAlg::Sha384 => {
                        RsaVerifyingKey::<Sha384>::new(rsa_pub).verify(msg, &sig)
                    }
                    CmsDigestAlg::Sha512 => {
                        RsaVerifyingKey::<Sha512>::new(rsa_pub).verify(msg, &sig)
                    }
                    CmsDigestAlg::Sha1 => unreachable!(),
                };
                res.map_err(|e| {
                    anyhow::anyhow!(
                        "RSA {} cryptographic signature verification failed: {e}",
                        digest_alg.name()
                    )
                })?;
            }
        }
        Ok(())
    } else if let Ok(ec_vk) = P256VerifyingKey::from_public_key_der(spki_tlv) {
        if digest_alg != CmsDigestAlg::Sha256 {
            bail!(
                "ECDSA P-256 signature verification requires SHA-256, got {}",
                digest_alg.name()
            );
        }
        let sig = P256DerSig::from_bytes(sig_bytes)
            .map_err(|e| anyhow::anyhow!("invalid ECDSA P-256 signature bytes: {e}"))?;
        ec_vk.verify(msg, &sig).map_err(|e| {
            anyhow::anyhow!("ECDSA P-256 cryptographic signature verification failed: {e}")
        })?;
        Ok(())
    } else {
        bail!("unsupported SubjectPublicKeyInfo algorithm");
    }
}

fn verify_spki_sha256_signature(spki_tlv: &[u8], msg: &[u8], sig_bytes: &[u8]) -> Result<()> {
    verify_spki_signature(spki_tlv, CmsDigestAlg::Sha256, msg, sig_bytes)
}

/// Cryptographically verify an RFC 5652 detached CMS `SignedData` signature over `code_directory_bytes`:
/// 1. Parses BER outer containers (`ContentInfo` -> `SignedData` -> embedded DER X.509 `certificates` & `SignerInfo`).
/// 2. Matches `SignerInfo.sid` (`IssuerAndSerialNumber`) to the embedded signer certificate.
/// 3. Requires SHA-256 `digestAlgorithm`, verifies the single `signedAttrs` `messageDigest` (`1.2.840.113549.1.9.4`) equals `SHA-256(code_directory_bytes)`, and validates `SignerInfo.signatureAlgorithm` strictly against the signer certificate's public key type.
/// 4. Cryptographically verifies the RSA or ECDSA P-256 SHA-256 signature over DER-reencoded sorted `signedAttrs` `SET OF` (`0x31`) using the signer certificate's `SubjectPublicKeyInfo`.
/// 5. Parses `unsignedAttrs` (`[1] IMPLICIT`) when present and cryptographically verifies any RFC 3161 `signatureTimeStampToken` (`1.2.840.113549.1.9.16.2.14`).
///
/// Returns the number of embedded X.509 certificates verified in the CMS container.
///
/// This proves the CMS is structurally valid and signed by the key in the signer certificate. It
/// does **not** prove the certificate was issued by Apple; use
/// [`verify_apple_cms_signature_with_chain`] for that.
pub fn verify_apple_cms_signature(cms_der: &[u8], code_directory_bytes: &[u8]) -> Result<usize> {
    Ok(
        cms_verify::verify_apple_cms_signature_inner(cms_der, code_directory_bytes, None, &[])?
            .certs,
    )
}

/// Result of [`verify_apple_cms_signature_with_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsSignatureCheck {
    /// Number of X.509 certificates embedded in the CMS.
    pub certs: usize,
    /// The signer certificate chains, with every signature verified, to an Apple root CA embedded
    /// in XCLoom, every certificate on the path is inside its validity period at the check time,
    /// intermediates are CAs, and the leaf allows code signing.
    pub apple_chain_trusted: bool,
    /// Subjects from the signer certificate up to the Apple root (empty when untrusted).
    pub apple_chain: Vec<String>,
    /// Why the chain is not trusted (`None` when trusted).
    pub apple_chain_error: Option<String>,
    /// Whether an RFC 3161 `signatureTimeStampToken` was present in `SignerInfo.unsignedAttrs`.
    pub has_timestamp: bool,
    /// `None` when no timestamp is present; `Some(true)` when the timestamp's structure,
    /// `TSTInfo.messageImprint`, `messageDigest`, and TSA signature verified cryptographically.
    /// (Any tampered or malformed timestamp causes CMS verification to fail with `Err`.)
    pub timestamp_verified: Option<bool>,
    /// `None` when no timestamp is present; `Some(true)` when the TSA certificate chains to an
    /// embedded Apple root at `TSTInfo.genTime` with `timeStamping` EKU.
    pub timestamp_apple_chain_trusted: Option<bool>,
    /// Why the timestamp TSA certificate chain is not Apple-trusted (`None` when trusted or absent).
    pub timestamp_error: Option<String>,
    /// Lowercase 64-char hex SHA-256 of the leaf CMS signer certificate.
    pub signer_cert_sha256: Option<String>,
}

/// Verify a CMS code signature (see [`verify_apple_cms_signature`]) and additionally validate the
/// signer certificate chain against the embedded Apple roots at `at_unix` (seconds since epoch).
/// When an RFC 3161 `signatureTimeStampToken` is present, its TSA chain must also validate against
/// the embedded Apple roots at `TSTInfo.genTime` (or overall verification fails with `Err`), and
/// the outer signer certificate chain is then evaluated at `TSTInfo.genTime`.
/// A structurally valid, untimestamped CMS signed by a self-signed or forged certificate returns
/// `Ok` with `apple_chain_trusted == false`.
pub fn verify_apple_cms_signature_with_chain(
    cms_der: &[u8],
    code_directory_bytes: &[u8],
    at_unix: i64,
) -> Result<CmsSignatureCheck> {
    verify_apple_cms_signature_with_chain_and_alternates(
        cms_der,
        code_directory_bytes,
        None,
        &[],
        at_unix,
    )
}

/// Verify a CMS code signature with optional primary CodeDirectory hash type and alternate
/// CodeDirectories (bound via Apple Hash Agility V2 `1.2.840.113635.100.9.2` or V1 `.1`), plus
/// Apple root chain validation for both the signer certificate and any RFC 3161 TSA certificate.
///
/// If an RFC 3161 `signatureTimeStampToken` is present, its TSA certificate chain MUST validate
/// against the embedded Apple roots at `TSTInfo.genTime` with `id-kp-timeStamping` EKU; otherwise
/// overall verification fails (`Err`), matching Apple `codesign`. When the timestamp validates,
/// the outer signer certificate chain is evaluated at `TSTInfo.genTime` rather than `at_unix`.
pub fn verify_apple_cms_signature_with_chain_and_alternates(
    cms_der: &[u8],
    code_directory_bytes: &[u8],
    primary_hash_type: Option<CodeDirectoryHashType>,
    alt_code_directories: &[(CodeDirectoryHashType, &[u8])],
    at_unix: i64,
) -> Result<CmsSignatureCheck> {
    let apple_roots = embedded_apple_root_ders();
    verify_apple_cms_signature_with_anchors_impl(
        cms_der,
        code_directory_bytes,
        primary_hash_type,
        alt_code_directories,
        EMBEDDED_APPLE_CA_DERS,
        &apple_roots,
        EMBEDDED_APPLE_CA_DERS,
        &apple_roots,
        at_unix,
    )
}

/// Verify a CMS code signature against caller-supplied trust anchors for the outer signer chain
/// (`outer_anchors`) and any RFC 3161 TSA chain (`tsa_anchors`).
pub fn verify_apple_cms_signature_with_anchors(
    cms_der: &[u8],
    code_directory_bytes: &[u8],
    outer_anchors: &[&[u8]],
    tsa_anchors: &[&[u8]],
    at_unix: i64,
) -> Result<CmsSignatureCheck> {
    verify_apple_cms_signature_with_anchors_impl(
        cms_der,
        code_directory_bytes,
        None,
        &[],
        outer_anchors,
        outer_anchors,
        tsa_anchors,
        tsa_anchors,
        at_unix,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_apple_cms_signature_with_anchors_impl(
    cms_der: &[u8],
    code_directory_bytes: &[u8],
    primary_hash_type: Option<CodeDirectoryHashType>,
    alt_code_directories: &[(CodeDirectoryHashType, &[u8])],
    outer_extra_pool: &[&[u8]],
    outer_anchors: &[&[u8]],
    tsa_extra_pool: &[&[u8]],
    tsa_anchors: &[&[u8]],
    at_unix: i64,
) -> Result<CmsSignatureCheck> {
    let verified = cms_verify::verify_apple_cms_signature_inner(
        cms_der,
        code_directory_bytes,
        primary_hash_type,
        alt_code_directories,
    )?;

    let (
        effective_outer_time,
        has_timestamp,
        timestamp_verified,
        timestamp_apple_chain_trusted,
        timestamp_error,
    ) = if let Some(ts) = verified.timestamp {
        let mut tsa_pool: Vec<&[u8]> = ts.tsa_all_certs_der.iter().map(Vec::as_slice).collect();
        tsa_pool.extend_from_slice(tsa_extra_pool);
        verify_tsa_certificate_chain_with_anchors(
            &ts.tsa_cert_der,
            &tsa_pool,
            tsa_anchors,
            Some(ts.gen_time_unix),
        )
        .context("RFC 3161 timestamp TSA certificate chain validation failed")?;
        (ts.gen_time_unix, true, Some(true), Some(true), None)
    } else {
        (at_unix, false, None, None, None)
    };

    let mut outer_pool: Vec<&[u8]> = verified.all_ders.iter().map(Vec::as_slice).collect();
    outer_pool.extend_from_slice(outer_extra_pool);
    let (apple_chain_trusted, apple_chain, apple_chain_error) =
        match verify_certificate_chain_with_anchors(
            &verified.signer_der,
            &outer_pool,
            outer_anchors,
            Some(effective_outer_time),
        ) {
            Ok(path) => (true, path, None),
            Err(e) => (false, Vec::new(), Some(format!("{e:#}"))),
        };

    let signer_cert_sha256 = (!verified.signer_der.is_empty())
        .then(|| hex::encode(Sha256::digest(&verified.signer_der)));

    Ok(CmsSignatureCheck {
        certs: verified.certs,
        apple_chain_trusted,
        apple_chain,
        apple_chain_error,
        has_timestamp,
        timestamp_verified,
        timestamp_apple_chain_trusted,
        timestamp_error,
        signer_cert_sha256,
    })
}

const MAX_CERT_CHAIN_DEPTH: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafEkuPolicy {
    CodeSigning,
    TimeStamping,
}

/// `EMBEDDED_APPLE_CA_DERS` with their parsed metadata, parsed once per process.
fn embedded_apple_ca_metas() -> &'static [(&'static [u8], X509CertMeta)] {
    static METAS: OnceLock<Vec<(&'static [u8], X509CertMeta)>> = OnceLock::new();
    METAS.get_or_init(|| {
        EMBEDDED_APPLE_CA_DERS
            .iter()
            .filter_map(|&der| extract_x509_meta(der).ok().map(|m| (der, m)))
            .collect()
    })
}

/// Self-signed Apple root CAs embedded in XCLoom (the trust anchors for chain validation).
pub fn embedded_apple_root_ders() -> Vec<&'static [u8]> {
    embedded_apple_ca_metas()
        .iter()
        .filter(|(_, m)| m.issuer_tlv == m.subject_tlv)
        .map(|(der, _)| *der)
        .collect()
}

/// Validate `leaf_der` up to one of the embedded Apple root CAs. Issuers are looked up in
/// `extra_certs` (e.g. the CMS certificate bag) and the embedded Apple CAs; every link's signature
/// is verified cryptographically. With `at_unix = Some(t)` every certificate must be valid at `t`.
/// Returns the subjects along the path, leaf first.
pub fn verify_certificate_chain_to_apple_root(
    leaf_der: &[u8],
    extra_certs: &[&[u8]],
    at_unix: Option<i64>,
) -> Result<Vec<String>> {
    let mut pool: Vec<&[u8]> = extra_certs.to_vec();
    pool.extend(EMBEDDED_APPLE_CA_DERS.iter().copied());
    verify_certificate_chain_with_anchors(leaf_der, &pool, &embedded_apple_root_ders(), at_unix)
}

/// Validate an RFC 3161 TSA leaf certificate (`timeStamping` EKU required) up to an embedded Apple
/// root CA at `at_unix` (typically `TSTInfo.genTime`).
pub fn verify_tsa_certificate_chain_to_apple_root(
    leaf_der: &[u8],
    extra_certs: &[&[u8]],
    at_unix: Option<i64>,
) -> Result<Vec<String>> {
    let mut pool: Vec<&[u8]> = extra_certs.to_vec();
    pool.extend(EMBEDDED_APPLE_CA_DERS.iter().copied());
    verify_tsa_certificate_chain_with_anchors(leaf_der, &pool, &embedded_apple_root_ders(), at_unix)
}

/// Chain validation against caller-supplied trust anchors (exact DER match); see
/// [`verify_certificate_chain_to_apple_root`].
pub fn verify_certificate_chain_with_anchors(
    leaf_der: &[u8],
    pool: &[&[u8]],
    anchors: &[&[u8]],
    at_unix: Option<i64>,
) -> Result<Vec<String>> {
    verify_certificate_chain_with_anchors_and_policy(
        leaf_der,
        pool,
        anchors,
        at_unix,
        LeafEkuPolicy::CodeSigning,
    )
}

/// TSA chain validation (`id-kp-timeStamping` EKU required on leaf) against caller-supplied trust
/// anchors; see [`verify_tsa_certificate_chain_to_apple_root`].
pub fn verify_tsa_certificate_chain_with_anchors(
    leaf_der: &[u8],
    pool: &[&[u8]],
    anchors: &[&[u8]],
    at_unix: Option<i64>,
) -> Result<Vec<String>> {
    verify_certificate_chain_with_anchors_and_policy(
        leaf_der,
        pool,
        anchors,
        at_unix,
        LeafEkuPolicy::TimeStamping,
    )
}

fn verify_certificate_chain_with_anchors_and_policy(
    leaf_der: &[u8],
    pool: &[&[u8]],
    anchors: &[&[u8]],
    at_unix: Option<i64>,
    leaf_policy: LeafEkuPolicy,
) -> Result<Vec<String>> {
    let at = at_unix
        .map(|t| {
            x509_parser::time::ASN1Time::from_timestamp(t)
                .map_err(|e| anyhow::anyhow!("invalid validation time {t}: {e}"))
        })
        .transpose()?;
    walk_certificate_chain(leaf_der, pool, anchors, at.as_ref(), 0, true, leaf_policy)
}

fn walk_certificate_chain(
    der: &[u8],
    pool: &[&[u8]],
    anchors: &[&[u8]],
    at: Option<&x509_parser::time::ASN1Time>,
    depth: usize,
    is_leaf: bool,
    leaf_policy: LeafEkuPolicy,
) -> Result<Vec<String>> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| anyhow::anyhow!("unparseable X.509 certificate: {e}"))?;
    let name = cert.subject().to_string();
    if let Some(t) = at
        && !cert.validity().is_valid_at(*t)
    {
        bail!(
            "certificate '{name}' is outside its validity period ({} .. {})",
            cert.validity().not_before,
            cert.validity().not_after
        );
    }
    if is_leaf {
        match leaf_policy {
            LeafEkuPolicy::CodeSigning => {
                if let Ok(Some(eku)) = cert.extended_key_usage()
                    && !(eku.value.code_signing || eku.value.any)
                {
                    bail!(
                            "signer certificate '{name}' does not allow code signing (extendedKeyUsage)"
                        );
                }
            }
            LeafEkuPolicy::TimeStamping => {
                let allows_ts = matches!(
                    cert.extended_key_usage(),
                    Ok(Some(eku)) if eku.value.time_stamping || eku.value.any
                );
                if !allows_ts {
                    bail!(
                        "TSA certificate '{name}' does not allow RFC 3161 timeStamping (extendedKeyUsage)"
                    );
                }
            }
        }
    } else {
        let is_ca = matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca);
        if !is_ca {
            bail!("issuer certificate '{name}' is not a CA (basicConstraints)");
        }
        if let Ok(Some(ku)) = cert.key_usage()
            && !ku.value.key_cert_sign()
        {
            bail!("issuer certificate '{name}' may not sign certificates (keyUsage)");
        }
    }
    if anchors.contains(&der) {
        if is_leaf {
            bail!("root certificate '{name}' cannot be the leaf signing certificate");
        }
        return Ok(vec![name]);
    }
    if depth >= MAX_CERT_CHAIN_DEPTH {
        bail!(
            "certificate chain exceeds {MAX_CERT_CHAIN_DEPTH} links without reaching an Apple root"
        );
    }
    let issuer_raw = cert.issuer().as_raw();
    let mut last_err: Option<anyhow::Error> = None;
    for cand_der in pool {
        if *cand_der == der {
            continue;
        }
        let Ok((_, cand)) = X509Certificate::from_der(cand_der) else {
            continue;
        };
        if cand.subject().as_raw() != issuer_raw {
            continue;
        }
        if cert.verify_signature(Some(cand.public_key())).is_err() {
            last_err = Some(anyhow::anyhow!(
                "signature on '{name}' does not verify with the key of '{}'",
                cand.subject()
            ));
            continue;
        }
        match walk_certificate_chain(cand_der, pool, anchors, at, depth + 1, false, leaf_policy) {
            Ok(mut path) => {
                path.insert(0, name);
                return Ok(path);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!(
            "certificate '{name}' (issuer '{}') does not chain to an Apple root CA",
            cert.issuer()
        )
    }))
}

/// Apple Team ID of a signing certificate: its subject `OU` when it has the 10-character
/// uppercase-alphanumeric Team ID form (Apple Development / Distribution certificates).
pub fn certificate_team_id(cert_der: &[u8]) -> Option<String> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let ou = cert
        .subject()
        .iter_organizational_unit()
        .find_map(|a| a.as_str().ok().map(|s| s.trim().to_string()))?;
    (ou.len() == 10
        && ou
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
    .then_some(ou)
}

/// Raw subject `OU` (Organizational Unit) attribute of an X.509 certificate, if present.
pub fn certificate_subject_ou(cert_der: &[u8]) -> Option<String> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;

    cert.subject()
        .iter_organizational_unit()
        .find_map(|a| a.as_str().ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
}

/// Team ID parsed from an X.509 signing certificate's subject `OU` for multi-team provisioning
/// store partitioning. Accepts standard 10-char Apple Team IDs as well as valid synthetic test
/// Team IDs (`[A-Z0-9_-]{4,32}`) while filtering out Apple CA OUs (`G3`, `G4`, `G5`, `G6`,
/// `Apple Certification Authority`, `Apple Worldwide Developer Relations`).
pub fn certificate_provisioning_team_id(cert_der: &[u8]) -> Option<String> {
    if let Some(strict) = certificate_team_id(cert_der) {
        return Some(strict);
    }
    let ou = certificate_subject_ou(cert_der)?;
    if ou.eq_ignore_ascii_case("Apple Certification Authority")
        || ou.eq_ignore_ascii_case("Apple Worldwide Developer Relations")
        || matches!(ou.as_str(), "G2" | "G3" | "G4" | "G5" | "G6")
    {
        return None;
    }
    if (4..=32).contains(&ou.len())
        && ou
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Some(ou);
    }
    None
}

/// Parsed X.509 certificate metadata for multi-team provisioning store & Keychain discovery.
#[derive(Debug, Clone)]
pub struct X509CertDetails {
    pub sha256_hex: String,
    pub sha1_hex: String,
    pub serial_hex: String,
    pub common_name: String,
    pub organizational_unit: Option<String>,
    /// Team ID extracted from subject `OU` (standard 10-char Apple Team ID or valid test OU).
    pub team_id: Option<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub spki_sha256_hex: String,
    pub issuer_cn: String,
    pub issuer_ou: Option<String>,
    pub is_self_signed: bool,
}

/// Parse rich X.509 metadata (`CN`, `OU`/Team ID, serial, validity timestamps, SHA-1/SHA-256,
/// SPKI SHA-256, issuer) from a DER certificate via `x509-parser`.
pub fn extract_x509_cert_details(cert_der: &[u8]) -> Result<X509CertDetails> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("parsing X.509 DER certificate: {e}"))?;
    let sha256_hex = hex::encode(Sha256::digest(cert_der));
    let sha1_hex = hex::encode(Sha1::digest(cert_der));
    let serial_hex = hex::encode_upper(cert.raw_serial());
    let common_name = cert
        .subject()
        .iter_common_name()
        .find_map(|a| a.as_str().ok().map(|s| s.trim().to_string()))
        .unwrap_or_default();
    let organizational_unit = cert
        .subject()
        .iter_organizational_unit()
        .find_map(|a| a.as_str().ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());
    let team_id = certificate_provisioning_team_id(cert_der);
    let not_before_unix = cert.validity().not_before.timestamp();
    let not_after_unix = cert.validity().not_after.timestamp();
    let spki_sha256_hex = hex::encode(Sha256::digest(cert.public_key().raw));
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .find_map(|a| a.as_str().ok().map(|s| s.trim().to_string()))
        .unwrap_or_default();
    let issuer_ou = cert
        .issuer()
        .iter_organizational_unit()
        .find_map(|a| a.as_str().ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());
    let is_self_signed = cert.issuer().as_raw() == cert.subject().as_raw();

    Ok(X509CertDetails {
        sha256_hex,
        sha1_hex,
        serial_hex,
        common_name,
        organizational_unit,
        team_id,
        not_before_unix,
        not_after_unix,
        spki_sha256_hex,
        issuer_cn,
        issuer_ou,
        is_self_signed,
    })
}

/// Returns `true` if `cert_der`'s issuer is an Apple Worldwide Developer Relations (WWDR) CA
/// (G2/G3/G4/G5/G6 or legacy WWDR).
pub fn is_apple_wwdr_issued(cert_der: &[u8]) -> bool {
    extract_x509_cert_details(cert_der)
        .map(|d| {
            d.issuer_cn
                .contains("Apple Worldwide Developer Relations Certification Authority")
        })
        .unwrap_or(false)
}

/// Complete a leaf certificate's chain with Apple WWDR intermediates (G3/G4/G5/G6 from both
/// `extra_intermediates` and embedded Apple CAs) and check whether a complete WWDR chain is
/// present (including cryptographic chain verification to an embedded Apple Root CA when the
/// leaf is WWDR-issued).
///
/// Returns `(ordered_chain, has_wwdr_chain)`.
pub fn complete_and_check_wwdr_chain(
    certs_der: Vec<Vec<u8>>,
    signing_key: Option<&CodeSignPrivateKey>,
    extra_intermediates: &[Vec<u8>],
) -> (Vec<Vec<u8>>, bool) {
    if certs_der.is_empty() {
        return (certs_der, false);
    }
    let mut pool = certs_der;
    for extra in extra_intermediates {
        if !extra.is_empty() && !pool.contains(extra) {
            pool.push(extra.clone());
        }
    }

    let ordered = if let Some(key) = signing_key {
        let (ord, _) = order_and_complete_apple_chain(pool, key);
        ord
    } else {
        // Order leaf first and append matching issuers from extra_intermediates + EMBEDDED_APPLE_CA_DERS
        let mut ord = vec![pool[0].clone()];
        let mut candidates: Vec<Vec<u8>> = pool.into_iter().skip(1).collect();
        for &ca in EMBEDDED_APPLE_CA_DERS {
            let v = ca.to_vec();
            if !candidates.contains(&v) {
                candidates.push(v);
            }
        }
        let mut cur_idx = 0usize;
        while cur_idx < ord.len() && ord.len() < 8 {
            let Ok(cur_meta) = extract_x509_meta(&ord[cur_idx]) else {
                break;
            };
            if cur_meta.issuer_tlv == cur_meta.subject_tlv {
                break;
            }
            if let Some(pos) = ord.iter().position(|c| {
                extract_x509_meta(c)
                    .map(|m| m.subject_tlv == cur_meta.issuer_tlv)
                    .unwrap_or(false)
            }) {
                if pos > cur_idx {
                    cur_idx = pos;
                    continue;
                }
                break;
            }
            if let Some(next_ca) = candidates.iter().find(|c| {
                extract_x509_meta(c)
                    .map(|m| m.subject_tlv == cur_meta.issuer_tlv)
                    .unwrap_or(false)
            }) {
                ord.push(next_ca.clone());
                cur_idx = ord.len() - 1;
            } else {
                break;
            }
        }
        ord
    };

    let has_wwdr_intermediate = ordered.iter().skip(1).any(|c| {
        extract_x509_cert_details(c)
            .map(|d| {
                d.common_name
                    .contains("Apple Worldwide Developer Relations Certification Authority")
            })
            .unwrap_or(false)
    });
    if !has_wwdr_intermediate {
        return (ordered, false);
    }

    let now = Utc::now().timestamp();
    let extra_refs: Vec<&[u8]> = ordered[1..].iter().map(Vec::as_slice).collect();
    let chain_ok =
        verify_certificate_chain_to_apple_root(&ordered[0], &extra_refs, Some(now)).is_ok();
    (ordered, chain_ok)
}

#[cfg(test)]
#[path = "der_cms_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "der_cms_legacy_tests.rs"]
mod legacy_tests;
