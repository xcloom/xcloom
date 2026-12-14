use crate::der_cms::{
    certificate_team_id, order_and_complete_apple_chain, parse_certificates_pem_or_der,
    parse_pkcs12_bundle, CodeSignPrivateKey,
};
use anyhow::{bail, Context, Result};
use plist::Dictionary;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ExportMethod;

pub(crate) const CSMAGIC_REQUIREMENT: u32 = 0xfade_0c00;
pub(crate) const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
pub(crate) const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

pub(crate) const CSSLOT_REQUIREMENTS: u32 = 2;
pub(crate) const CSSLOT_ALTERNATE_CODEDIRECTORIES: u32 = 0x1000;
pub(crate) const CSSLOT_ALTERNATE_CODEDIRECTORY_MAX: u32 = 5;
pub(crate) const CSSLOT_SIGNATURESLOT: u32 = 0x10000;

pub(crate) const CS_ADHOC: u32 = 0x0000_0002;
pub(crate) const CS_RESTRICT: u32 = 0x0000_0800;
pub const CS_RUNTIME: u32 = 0x0001_0000;
pub(crate) const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub(crate) const CS_SECURITY_FLAGS_MASK: u32 =
    CS_ADHOC | CS_LINKER_SIGNED | CS_RUNTIME | CS_RESTRICT;
pub(crate) const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
pub(crate) const CS_EXECSEG_ALLOW_UNSIGNED: u64 = 0x10;

#[derive(Clone, Default)]
pub enum SigningMaterial {
    #[default]
    AdHoc,
    Certificate {
        certs_der: Vec<Vec<u8>>,
        private_key: CodeSignPrivateKey,
        is_apple_issued: bool,
    },
}

impl SigningMaterial {
    pub fn from_files(
        cert_path: &Path,
        key_path: &Path,
        extra_chain: Option<&Path>,
    ) -> Result<Self> {
        let mut certs_der = parse_certificates_pem_or_der(
            &fs::read(cert_path)
                .with_context(|| format!("reading cert {}", cert_path.display()))?,
        )?;
        if let Some(chain_p) = extra_chain {
            let more = parse_certificates_pem_or_der(
                &fs::read(chain_p)
                    .with_context(|| format!("reading cert chain {}", chain_p.display()))?,
            )?;
            certs_der.extend(more);
        }
        let key_raw = p256::elliptic_curve::zeroize::Zeroizing::new(
            fs::read(key_path)
                .with_context(|| format!("reading private key {}", key_path.display()))?,
        );
        let private_key = CodeSignPrivateKey::from_pem_or_der(&key_raw)?;
        let (ordered_certs, is_apple_issued) =
            order_and_complete_apple_chain(certs_der, &private_key);
        Ok(Self::Certificate {
            certs_der: ordered_certs,
            private_key,
            is_apple_issued,
        })
    }

    pub fn from_p12_file(
        p12_path: &Path,
        password: &str,
        extra_chain: Option<&Path>,
    ) -> Result<Self> {
        let raw = p256::elliptic_curve::zeroize::Zeroizing::new(
            fs::read(p12_path)
                .with_context(|| format!("reading PKCS#12 file {}", p12_path.display()))?,
        );
        let (private_key, mut certs_der) = parse_pkcs12_bundle(&raw, password)?;
        if let Some(chain_p) = extra_chain {
            let more = parse_certificates_pem_or_der(
                &fs::read(chain_p)
                    .with_context(|| format!("reading cert chain {}", chain_p.display()))?,
            )?;
            certs_der.extend(more);
        }
        let (ordered_certs, is_apple_issued) =
            order_and_complete_apple_chain(certs_der, &private_key);
        Ok(Self::Certificate {
            certs_der: ordered_certs,
            private_key,
            is_apple_issued,
        })
    }

    pub fn from_der_and_key(
        certs_der: Vec<Vec<u8>>,
        private_key: CodeSignPrivateKey,
    ) -> Result<Self> {
        if certs_der.is_empty() {
            bail!("at least one DER X.509 certificate is required");
        }
        let (ordered_certs, is_apple_issued) =
            order_and_complete_apple_chain(certs_der, &private_key);
        Ok(Self::Certificate {
            certs_der: ordered_certs,
            private_key,
            is_apple_issued,
        })
    }

    pub fn is_adhoc(&self) -> bool {
        matches!(self, Self::AdHoc)
    }

    /// Team ID carried by the signing (leaf) certificate's subject `OU`, if any.
    pub fn certificate_team_id(&self) -> Option<String> {
        match self {
            Self::AdHoc => None,
            Self::Certificate { certs_der, .. } => {
                certs_der.first().and_then(|c| certificate_team_id(c))
            }
        }
    }

    /// Team ID to embed in the CodeDirectory. With a certificate that carries a Team ID (subject
    /// `OU`), that ID is used, and an explicitly `requested` different ID is an error: the Team ID
    /// in the signature must belong to the signing certificate. Without one (ad-hoc, or a
    /// certificate with no Team ID) the `requested` value is used as given (may be empty).
    pub fn resolve_team_id(&self, requested: &str) -> Result<String> {
        let requested = requested.trim();
        match self.certificate_team_id() {
            Some(cert_team) if !requested.is_empty() && requested != cert_team => bail!(
                "--team-id '{requested}' does not match the signing certificate's Team ID '{cert_team}' (subject OU)"
            ),
            Some(cert_team) => Ok(cert_team),
            None => Ok(requested.to_string()),
        }
    }

    /// `true` when the leaf's issuer *name* matches an embedded Apple CA (used to pick the
    /// `anchor apple generic` designated requirement). This is a name match, not proof of Apple
    /// issuance; [`SignatureVerifyReport::apple_chain_trusted`] carries the cryptographic verdict.
    pub fn is_apple_issued(&self) -> bool {
        match self {
            Self::AdHoc => false,
            Self::Certificate {
                is_apple_issued, ..
            } => *is_apple_issued,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignSettings {
    pub hardened_runtime: bool,
    pub runtime_version_packed: Option<u32>,
}

#[derive(Clone)]
pub struct PureSignOptions {
    pub identifier: String,
    pub team_id: String,
    pub entitlements: Option<Dictionary>,
    pub info_plist_bytes: Option<Vec<u8>>,
    pub code_resources_bytes: Option<Vec<u8>>,
    pub material: SigningMaterial,
}

/// Signing requirements discovered by offline archive/packaging inspection before consulting
/// an external provisioning source (such as App Store Connect or a local provisioning store).
#[derive(Debug, Clone)]
pub struct SigningNeeds {
    pub team_id: String,
    pub is_macos_bundle: bool,
    pub export_method: ExportMethod,
    pub requested_identity: String,
    pub is_dist_cert: bool,
    pub use_pure_rust: bool,
    pub target_bundle_ids: Vec<String>,
    pub archived_entitlements_by_bundle_id: BTreeMap<String, Dictionary>,
    pub missing_signing_cert: bool,
    pub missing_any_profile: bool,
}

impl SigningNeeds {
    /// True when local Keychain/profiles did not fully satisfy the signing request and an
    /// external provisioning store or ASC auto-provisioning can supply missing assets.
    pub fn needs_external_assets(&self) -> bool {
        self.requested_identity != "-"
            && (self.missing_signing_cert || self.missing_any_profile)
            && !self.target_bundle_ids.is_empty()
    }
}

/// Externally resolved signing assets handed back to an offline packager (`xcloom-pack`).
#[derive(Clone, Default)]
pub struct ResolvedSigning {
    pub team_id: Option<String>,
    pub signing_material: Option<SigningMaterial>,
    pub extra_profile_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureVerifyReport {
    pub path: String,
    pub valid: bool,
    pub identifier: String,
    pub team_id: String,
    pub adhoc: bool,
    #[serde(default)]
    pub hardened_runtime: bool,
    #[serde(default)]
    pub code_directory_version: u32,
    #[serde(default)]
    pub runtime_version_packed: u32,
    pub apple_generic_anchor: bool,
    pub has_cms: bool,
    pub cms_certs_verified: usize,
    pub has_entitlements: bool,
    pub has_der_entitlements: bool,
    pub code_slots_verified: usize,
    /// SHA-256 cdhash of the preferred slice (arm64e, then arm64, else the first), which is the
    /// one `codesign -dv` shows on Apple silicon.
    pub cdhash_sha256: String,
    /// SHA-256 cdhash of every slice, in file order (one entry for a thin binary).
    #[serde(default)]
    pub slice_cdhashes: Vec<String>,
    /// `valid` means the signature is structurally and cryptographically consistent with the
    /// bundle. This flag additionally requires that every CMS signer certificate chains, with
    /// verified signatures, to an Apple root CA embedded in XCLoom and that every certificate on
    /// the path is inside its validity period now. Always `false` for ad-hoc signatures.
    #[serde(default)]
    pub apple_chain_trusted: bool,
    /// Subjects from the signer certificate up to the Apple root (slice 0), when trusted.
    #[serde(default)]
    pub apple_chain: Vec<String>,
    /// Why the chain is not trusted (ad-hoc, self-signed, forged, expired, ...).
    #[serde(default)]
    pub apple_chain_error: Option<String>,
    /// Whether an RFC 3161 `signatureTimeStampToken` was present in CMS `unsignedAttrs`.
    #[serde(default)]
    pub has_timestamp: bool,
    /// `None` when no timestamp is present; `Some(true)` when the RFC 3161 timestamp token
    /// verified cryptographically (`TSTInfo.messageImprint`, `messageDigest`, TSA signature).
    #[serde(default)]
    pub timestamp_verified: Option<bool>,
    /// `None` when no timestamp is present; `Some(true)` when the TSA certificate chains to an
    /// embedded Apple root at `TSTInfo.genTime` with `timeStamping` EKU.
    #[serde(default)]
    pub timestamp_apple_chain_trusted: Option<bool>,
    /// Why the timestamp TSA certificate chain is not Apple-trusted (`None` when trusted or absent).
    #[serde(default)]
    pub timestamp_error: Option<String>,
    /// Lowercase 64-char hex SHA-256 of the leaf CMS signer certificate (slice 0), `None` for ad-hoc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_cert_sha256: Option<String>,
    /// Unique lowercase 64-char hex SHA-256 fingerprints of all CMS signer certificates across slices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slice_signer_cert_sha256s: Vec<String>,
}
