pub mod apple_ca;
pub mod bundle_spm;
pub mod der_cms;
pub mod entitlements_policy;
pub mod keychain_local;
pub mod profile;
pub mod sdk;
mod verify;

pub use entitlements_policy::{
    apply_shared_data_entitlements_policy, drop_macos_only_entitlements,
    is_high_risk_entitlement_key, replace_root_id_prefix, signed_entitlements_for,
    BundleEntitlements, BundleEntitlementsInput, CompiledEntitlements, EntitlementsPolicy,
    HIGH_RISK_ENTITLEMENT_KEYS, SHARED_DATA_ENTITLEMENT_KEYS,
};
pub use keychain_local::{
    classify_codesign_keychain_error, default_local_profile_dirs,
    discover_local_keychain_signing_plan, discover_local_keychain_signing_plan_for_channel,
    enrich_identities_with_public_certs, find_base_bundle_profile_fallback_hint,
    format_dev_suffix_profile_mismatch_error, format_keychain_fallback_notice,
    is_ios_device_identity_common_name, is_keychain_fallback_disabled_by_env,
    is_macos_default_keychain_locked, load_profiles_with_paths, match_local_keychain_signing,
    match_local_keychain_signing_with_channel, parse_security_find_identity_all_output,
    parse_security_find_identity_output, prepare_macos_codesign_bundle_plans,
    probe_macos_keychain_codesigning_identities, probe_macos_keychain_dev_identities,
    read_bundle_embedded_entitlements, run_codesign_bounded, run_command_with_timeout,
    sign_app_tree_with_macos_codesign, sign_app_tree_with_macos_codesign_with_extensions,
    sign_codesign_bundle_plans, sign_macho_file_with_macos_codesign, CodesignBundlePlan,
    CodesignPlanRequest, DiscoveredProfile, LocalKeychainIdentity, LocalKeychainMatch,
    LocalKeychainSigningPlan, DEFAULT_CODESIGN_TIMEOUT, DEFAULT_SECURITY_TIMEOUT,
};
pub use profile::{
    bundle_id_pattern_matches, collect_entitlements_subset_violations, entitlement_narrowing_notes,
    entitlement_pattern_allows, entitlement_value_allowed, entitlement_violations,
    expand_app_identifier_prefix, expand_entitlements_app_identifier_prefix,
    is_macos_local_entitlement_key, profile_app_id_matches,
    profile_matches_cert_and_bundle_checked, resolve_entitlements_intersected_with_profile,
    select_best_profile, strip_raw_wildcard_entitlements, ungranted_entitlements,
    validate_entitlements_subset, ProfileChannel, ProfileSelectionCriteria,
    ProvisioningProfileMeta,
};
pub use verify::verify_signature_pure;

use anyhow::{bail, Context, Result};
use der_cms::{
    build_apple_cms_signature, certificate_team_id, encode_entitlements_der,
    order_and_complete_apple_chain, parse_certificates_pem_or_der, parse_pkcs12_bundle,
    CodeSignPrivateKey,
};
use plist::{Dictionary, Value};
use rayon::prelude::*;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::macho::{parse_macho_build_versions, PLATFORM_MACCATALYST, PLATFORM_MACOS};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};
use xcloom_core::toolchain::SemanticVersion;

#[cfg(target_os = "macos")]
mod apple_cc_hash {
    unsafe extern "C" {
        fn CC_SHA1(data: *const u8, len: u32, md: *mut u8) -> *mut u8;
        fn CC_SHA256(data: *const u8, len: u32, md: *mut u8) -> *mut u8;
    }

    pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
        if data.len() <= u32::MAX as usize {
            let mut out = [0u8; 20];
            unsafe {
                CC_SHA1(data.as_ptr(), data.len() as u32, out.as_mut_ptr());
            }
            out
        } else {
            use sha1::{Digest as _, Sha1};
            Sha1::digest(data).into()
        }
    }

    pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        if data.len() <= u32::MAX as usize {
            let mut out = [0u8; 32];
            unsafe {
                CC_SHA256(data.as_ptr(), data.len() as u32, out.as_mut_ptr());
            }
            out
        } else {
            use sha2::{Digest as _, Sha256};
            Sha256::digest(data).into()
        }
    }
}

#[inline]
pub(crate) fn fast_sha1(data: &[u8]) -> [u8; 20] {
    #[cfg(target_os = "macos")]
    {
        apple_cc_hash::sha1_bytes(data)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Sha1::digest(data).into()
    }
}

#[inline]
pub(crate) fn fast_sha256(data: &[u8]) -> [u8; 32] {
    #[cfg(target_os = "macos")]
    {
        apple_cc_hash::sha256_bytes(data)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Sha256::digest(data).into()
    }
}

pub(crate) const MH_CIGAM: u32 = 0xcefaedfe;
pub(crate) const MH_MAGIC: u32 = 0xfeedface;
pub(crate) const MH_CIGAM_64: u32 = 0xcffaedfe;
pub(crate) const MH_MAGIC_64: u32 = 0xfeedfacf;
pub(crate) const FAT_MAGIC: u32 = 0xcafebabe;
pub(crate) const FAT_MAGIC_64: u32 = 0xcafebabf;
const LC_SEGMENT: u32 = 0x01;
const LC_SEGMENT_64: u32 = 0x19;
pub(crate) const LC_CODE_SIGNATURE: u32 = 0x1d;
const MH_EXECUTE: u32 = 0x2;

const CSMAGIC_REQUIREMENT: u32 = 0xfade_0c00;
pub(crate) const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
pub(crate) const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
pub(crate) const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
pub(crate) const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;
pub(crate) const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
pub(crate) const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;

pub(crate) const CSSLOT_CODEDIRECTORY: u32 = 0;
pub(crate) const CSSLOT_REQUIREMENTS: u32 = 2;
pub(crate) const CSSLOT_ENTITLEMENTS: u32 = 5;
pub(crate) const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
pub(crate) const CSSLOT_ALTERNATE_CODEDIRECTORIES: u32 = 0x1000;
pub(crate) const CSSLOT_ALTERNATE_CODEDIRECTORY_MAX: u32 = 5;
pub(crate) const CSSLOT_SIGNATURESLOT: u32 = 0x10000;

pub(crate) const CS_ADHOC: u32 = 0x0000_0002;
const CS_RESTRICT: u32 = 0x0000_0800;
pub const CS_RUNTIME: u32 = 0x0001_0000;
pub(crate) const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub(crate) const CS_SECURITY_FLAGS_MASK: u32 =
    CS_ADHOC | CS_LINKER_SIGNED | CS_RUNTIME | CS_RESTRICT;
const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
const CS_EXECSEG_ALLOW_UNSIGNED: u64 = 0x10;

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

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

fn align_up_u64(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

fn build_generic_blob(magic: u32, payload: &[u8]) -> Vec<u8> {
    let total = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_requirements_blob(ident: &str, adhoc: bool, is_apple_issued: bool) -> Vec<u8> {
    if adhoc || ident.is_empty() {
        let mut out = Vec::with_capacity(12);
        out.extend_from_slice(&CSMAGIC_REQUIREMENTS.to_be_bytes());
        out.extend_from_slice(&12u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // count = 0
        return out;
    }
    let id_bytes = ident.as_bytes();
    let padded_id_len = align_up(id_bytes.len(), 4);

    let single = if is_apple_issued {
        // Apple Designated Requirement: `anchor apple generic and identifier "<ident>"`
        let single_req_len = 8 + 4 + 4 + 4 + 4 + 4 + padded_id_len;
        let mut req = Vec::with_capacity(single_req_len);
        req.extend_from_slice(&CSMAGIC_REQUIREMENT.to_be_bytes());
        req.extend_from_slice(&(single_req_len as u32).to_be_bytes());
        req.extend_from_slice(&1u32.to_be_bytes()); // kind = 1 (exprForm)
        req.extend_from_slice(&6u32.to_be_bytes()); // opAnd = 6
        req.extend_from_slice(&15u32.to_be_bytes()); // opAppleGenericAnchor = 15
        req.extend_from_slice(&2u32.to_be_bytes()); // opIdent = 2
        req.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
        req.extend_from_slice(id_bytes);
        req.resize(single_req_len, 0u8);
        req
    } else {
        // Self-signed / non-Apple certificate Designated Requirement: `identifier "<ident>"`
        let single_req_len = 8 + 4 + 4 + 4 + padded_id_len;
        let mut req = Vec::with_capacity(single_req_len);
        req.extend_from_slice(&CSMAGIC_REQUIREMENT.to_be_bytes());
        req.extend_from_slice(&(single_req_len as u32).to_be_bytes());
        req.extend_from_slice(&1u32.to_be_bytes()); // kind = 1 (exprForm)
        req.extend_from_slice(&2u32.to_be_bytes()); // opIdent = 2
        req.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
        req.extend_from_slice(id_bytes);
        req.resize(single_req_len, 0u8);
        req
    };

    let total_len = 20 + single.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CSMAGIC_REQUIREMENTS.to_be_bytes());
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes()); // count = 1
    out.extend_from_slice(&3u32.to_be_bytes()); // kSecDesignatedRequirementType = 3
    out.extend_from_slice(&20u32.to_be_bytes()); // offset = 20
    out.extend_from_slice(&single);
    out
}

fn serialize_entitlements_xml(dict: &Dictionary) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    Value::Dictionary(dict.clone()).to_writer_xml(&mut buf)?;
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn build_code_directory(
    code_bytes: &[u8],
    page_shift: u8,
    ident: &str,
    team_id: &str,
    adhoc: bool,
    hardened_runtime: bool,
    runtime_version_packed: u32,
    exec_seg_base: u64,
    exec_seg_limit: u64,
    exec_seg_flags: u64,
    special_hashes: &[[u8; 32]],
) -> Vec<u8> {
    let code_limit = code_bytes.len();
    let (page_size, n_code_slots) = if code_limit == 0 {
        (0usize, 0usize)
    } else if page_shift == 0 {
        // Apple `CS_CodeDirectory` convention: `pageSize == 0` denotes infinite page size
        // (one whole-file hash covering `0..code_limit`, used for generic / non-Mach-O bundles).
        (code_limit, 1usize)
    } else {
        let ps = 1usize << page_shift;
        (ps, code_limit.div_ceil(ps))
    };

    let mut n_special = special_hashes.len();
    while n_special > 0 && special_hashes[n_special - 1] == [0u8; 32] {
        n_special -= 1;
    }

    // `CS_CodeDirectory` v0x20400 base header is 88 bytes; v0x20500 appends `runtime: u32` + `preEncryptOffset: u32` (96 bytes).
    let hdr_len = if hardened_runtime { 96usize } else { 88usize };
    let ident_offset = hdr_len;
    let ident_c = format!("{ident}\0");
    // Apple AMFI rejects `CS_ADHOC` (`flags=0x2(adhoc)`) binaries whose CodeDirectory sets a
    // non-empty `TeamIdentifier` (`Broken signature with Team ID fatal`). Apple `codesign --sign -`
    // always omits `TeamIdentifier` (`teamOffset = 0` / `TeamIdentifier=not set`) on ad-hoc
    // signatures while preserving `<TEAM>.<bundle_id>` inside `__TEXT,__entitlements`.
    let cd_team_id = if adhoc { "" } else { team_id };
    let team_offset = if cd_team_id.is_empty() {
        0usize
    } else {
        ident_offset + ident_c.len()
    };
    let team_c = if cd_team_id.is_empty() {
        String::new()
    } else {
        format!("{cd_team_id}\0")
    };

    let pre_hash_pos = ident_offset + ident_c.len() + team_c.len();
    let hash_offset = pre_hash_pos + n_special * 32;
    let total_len = hash_offset + n_code_slots * 32;

    let cd_version: u32 = if hardened_runtime {
        0x0002_0500
    } else {
        0x0002_0400
    };
    let mut flags: u32 = if adhoc { CS_ADHOC } else { 0 };
    if hardened_runtime {
        flags |= CS_RUNTIME;
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&cd_version.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(hash_offset as u32).to_be_bytes());
    out.extend_from_slice(&(ident_offset as u32).to_be_bytes());
    out.extend_from_slice(&(n_special as u32).to_be_bytes());
    out.extend_from_slice(&(n_code_slots as u32).to_be_bytes());

    let code_limit_u32 = code_limit.min(u32::MAX as usize) as u32;
    let code_limit_64 = if code_limit > u32::MAX as usize {
        code_limit as u64
    } else {
        0u64
    };
    out.extend_from_slice(&code_limit_u32.to_be_bytes());
    out.push(32u8);
    out.push(2u8);
    out.push(0u8);
    out.push(page_shift);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(team_offset as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&code_limit_64.to_be_bytes());
    out.extend_from_slice(&exec_seg_base.to_be_bytes());
    out.extend_from_slice(&exec_seg_limit.to_be_bytes());
    out.extend_from_slice(&exec_seg_flags.to_be_bytes());
    if hardened_runtime {
        out.extend_from_slice(&runtime_version_packed.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // preEncryptOffset = 0
    }
    debug_assert_eq!(out.len(), hdr_len);

    out.extend_from_slice(ident_c.as_bytes());
    if !team_c.is_empty() {
        out.extend_from_slice(team_c.as_bytes());
    }

    for s in (1..=n_special).rev() {
        out.extend_from_slice(&special_hashes[s - 1]);
    }
    debug_assert_eq!(out.len(), hash_offset);

    let page_hashes: Vec<[u8; 32]> = (0..n_code_slots)
        .into_par_iter()
        .map(|idx| {
            let start = idx * page_size;
            let end = (start + page_size).min(code_limit);
            fast_sha256(&code_bytes[start..end])
        })
        .collect();
    for h in page_hashes {
        out.extend_from_slice(&h);
    }
    debug_assert_eq!(out.len(), total_len);
    out
}

/// Build an Apple-format detached `CS_CodeDirectory` for non-Mach-O bundles (`Format=bundle` for
/// resource-only `.bundle`s hashing `Info.plist`, and `Format=bundle with generic` for static `ar`
/// `.framework`s hashing the archive file).
///
/// Uses unpaged `pageSize = 0` (`nCodeSlots = 1`, single SHA-256 of the entire `code_bytes`) and
/// Apple's exact minimal header version (`0x20100` 48-byte header when no `team_id` and
/// `code_limit <= u32::MAX`, `0x20200` 52-byte header when `team_id` is set, `0x20300` 64-byte
/// header when `code_limit > u32::MAX`) because non-Mach-O bundles have no Mach-O exec segment.
fn build_detached_code_directory(
    code_bytes: &[u8],
    ident: &str,
    team_id: &str,
    adhoc: bool,
    hardened_runtime: bool,
    special_hashes: &[[u8; 32]],
) -> Vec<u8> {
    let code_limit = code_bytes.len();
    let n_code_slots = usize::from(code_limit > 0);

    let mut n_special = special_hashes.len();
    while n_special > 0 && special_hashes[n_special - 1] == [0u8; 32] {
        n_special -= 1;
    }

    // Match Apple `codesign --sign -`: `CS_ADHOC` detached CodeDirectories also omit
    // `TeamIdentifier` (`teamOffset = 0`, header v0x20100 when `code_limit <= u32::MAX`).
    let cd_team_id = if adhoc { "" } else { team_id };
    let (cd_version, hdr_len): (u32, usize) = if code_limit > u32::MAX as usize {
        (0x0002_0300, 64)
    } else if !cd_team_id.is_empty() {
        (0x0002_0200, 52)
    } else {
        (0x0002_0100, 48)
    };

    let ident_offset = hdr_len;
    let ident_c = format!("{ident}\0");
    let team_offset = if cd_team_id.is_empty() {
        0usize
    } else {
        ident_offset + ident_c.len()
    };
    let team_c = if cd_team_id.is_empty() {
        String::new()
    } else {
        format!("{cd_team_id}\0")
    };

    let pre_hash_pos = ident_offset + ident_c.len() + team_c.len();
    let hash_offset = pre_hash_pos + n_special * 32;
    let total_len = hash_offset + n_code_slots * 32;

    let mut flags: u32 = if adhoc { CS_ADHOC } else { 0 };
    if hardened_runtime {
        flags |= CS_RUNTIME;
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&cd_version.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(hash_offset as u32).to_be_bytes());
    out.extend_from_slice(&(ident_offset as u32).to_be_bytes());
    out.extend_from_slice(&(n_special as u32).to_be_bytes());
    out.extend_from_slice(&(n_code_slots as u32).to_be_bytes());
    let code_limit_u32 = code_limit.min(u32::MAX as usize) as u32;
    out.extend_from_slice(&code_limit_u32.to_be_bytes());
    out.push(32u8); // hashSize
    out.push(2u8); // hashType = SHA-256
    out.push(0u8); // platform
    out.push(0u8); // pageSize = 0 (infinite / unpaged single hash)
    out.extend_from_slice(&0u32.to_be_bytes()); // spare2
    out.extend_from_slice(&0u32.to_be_bytes()); // scatterOffset (0x20100)
    if cd_version >= 0x0002_0200 {
        out.extend_from_slice(&(team_offset as u32).to_be_bytes());
    }
    if cd_version >= 0x0002_0300 {
        out.extend_from_slice(&0u32.to_be_bytes()); // spare3
        out.extend_from_slice(&(code_limit as u64).to_be_bytes());
    }
    debug_assert_eq!(out.len(), hdr_len);

    out.extend_from_slice(ident_c.as_bytes());
    if !team_c.is_empty() {
        out.extend_from_slice(team_c.as_bytes());
    }
    for s in (1..=n_special).rev() {
        out.extend_from_slice(&special_hashes[s - 1]);
    }
    debug_assert_eq!(out.len(), hash_offset);
    if n_code_slots == 1 {
        let h: [u8; 32] = Sha256::digest(code_bytes).into();
        out.extend_from_slice(&h);
    }
    debug_assert_eq!(out.len(), total_len);
    out
}

fn resolve_macos_hardened_runtime(
    raw_slice: &[u8],
    info_plist_bytes: Option<&[u8]>,
    settings: &SignSettings,
) -> (bool, u32) {
    if !settings.hardened_runtime {
        return (false, 0);
    }
    let bvs = parse_macho_build_versions(raw_slice).unwrap_or_default();
    let is_macos = if !bvs.is_empty() {
        bvs.iter()
            .any(|bv| bv.platform_id == PLATFORM_MACOS || bv.platform_id == PLATFORM_MACCATALYST)
    } else if let Some(ib) = info_plist_bytes {
        let is_iphone = plist::from_bytes::<Value>(ib)
            .ok()
            .and_then(|v| v.into_dictionary())
            .and_then(|d| d.get("LSRequiresIPhoneOS").and_then(|v| v.as_boolean()))
            .unwrap_or(false);
        !is_iphone
    } else {
        true
    };
    if !is_macos {
        return (false, 0);
    }
    let runtime_v = settings
        .runtime_version_packed
        .or_else(|| {
            bvs.iter()
                .filter_map(|bv| SemanticVersion::parse(&bv.sdk).ok()?.to_macho_packed().ok())
                .find(|&p| p != 0)
        })
        .unwrap_or(0x000e_0000); // default macOS 14.0.0 (`0x000e_0000`)
    (true, runtime_v)
}

fn assemble_superblob(slots: &[(u32, Vec<u8>)], pad_to_len: Option<usize>) -> Result<Vec<u8>> {
    let idx_bytes = 12 + slots.len() * 8;
    let payload_sum: usize = slots.iter().map(|(_, b)| b.len()).sum();
    let natural_len = idx_bytes + payload_sum;
    let final_len = match pad_to_len {
        Some(target) => {
            if natural_len > target {
                bail!("CS_SuperBlob natural size {natural_len} exceeded reserved size {target}");
            }
            target
        }
        None => natural_len,
    };

    let mut out = Vec::with_capacity(final_len);
    out.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    out.extend_from_slice(&(final_len as u32).to_be_bytes());
    out.extend_from_slice(&(slots.len() as u32).to_be_bytes());

    let mut cur_off = idx_bytes as u32;
    for (stype, b) in slots {
        out.extend_from_slice(&stype.to_be_bytes());
        out.extend_from_slice(&cur_off.to_be_bytes());
        cur_off += b.len() as u32;
    }
    for (_, b) in slots {
        out.extend_from_slice(b);
    }
    if out.len() < final_len {
        out.resize(final_len, 0u8);
    }
    Ok(out)
}

fn sign_single_macho_64_le(
    raw: &[u8],
    opts: &PureSignOptions,
    settings: &SignSettings,
) -> Result<Vec<u8>> {
    if raw.len() < 28 {
        bail!("Mach-O slice too small ({} bytes)", raw.len());
    }
    let magic = u32::from_be_bytes(raw[0..4].try_into().unwrap());
    let is_64 = match magic {
        MH_CIGAM_64 => true,
        MH_CIGAM => false,
        _ => bail!(
            "pure-Rust signer expects little-endian Mach-O (arm64/arm64_32/x86_64), got magic {magic:#x}"
        ),
    };
    let hdr_len = if is_64 { 32usize } else { 28usize };

    let cputype = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let filetype = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    let ncmds = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(raw[20..24].try_into().unwrap()) as usize;

    let page_shift: u8 = if cputype == 0x0100_000c || cputype == 0x0200_000c {
        14
    } else {
        12
    };
    let vm_page_align: u64 = 1u64 << page_shift;

    let cmds_end = hdr_len
        .checked_add(sizeofcmds)
        .filter(|e| *e <= raw.len())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Mach-O sizeofcmds ({sizeofcmds}) exceeds the {}-byte slice",
                raw.len()
            )
        })?;

    let mut linkedit_cmd_off: Option<usize> = None;
    let mut linkedit_fileoff = 0u64;
    let mut codesig_cmd_off: Option<usize> = None;
    let mut text_fileoff = 0u64;
    let mut text_filesize = 0u64;
    let mut min_sect_off = usize::MAX;

    // Every load command is at least 8 bytes, so `ncmds` can never exceed `sizeofcmds / 8`.
    if ncmds > sizeofcmds / 8 {
        bail!("Mach-O ncmds {ncmds} cannot fit in sizeofcmds {sizeofcmds}");
    }
    let mut off = hdr_len;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|e| e > cmds_end) {
            bail!("truncated Mach-O load commands");
        }
        let cmd = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|e| e > cmds_end) {
            bail!("invalid Mach-O load command size {cmdsize}");
        }
        if is_64 && cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let segname = raw[off + 8..off + 24]
                .split(|&b| b == 0)
                .next()
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("");
            let fileoff = u64::from_le_bytes(raw[off + 40..off + 48].try_into().unwrap());
            let filesize = u64::from_le_bytes(raw[off + 48..off + 56].try_into().unwrap());
            let nsects = u32::from_le_bytes(raw[off + 64..off + 68].try_into().unwrap()) as usize;
            if segname == "__TEXT" {
                text_fileoff = fileoff;
                text_filesize = filesize;
            } else if segname == "__LINKEDIT" {
                linkedit_cmd_off = Some(off);
                linkedit_fileoff = fileoff;
            }
            if nsects > (cmdsize - 72) / 80 {
                bail!(
                    "LC_SEGMENT_64 nsects {nsects} does not fit in its {cmdsize}-byte load command"
                );
            }
            for s_idx in 0..nsects {
                let s_pos = off + 72 + s_idx * 80;
                if s_pos + 80 <= off + cmdsize {
                    let s_off = u32::from_le_bytes(raw[s_pos + 48..s_pos + 52].try_into().unwrap())
                        as usize;
                    let s_sz = u64::from_le_bytes(raw[s_pos + 40..s_pos + 48].try_into().unwrap());
                    if s_off > 0 && s_sz > 0 && s_off < min_sect_off {
                        min_sect_off = s_off;
                    }
                }
            }
        } else if !is_64 && cmd == LC_SEGMENT && cmdsize >= 56 {
            let segname = raw[off + 8..off + 24]
                .split(|&b| b == 0)
                .next()
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("");
            let fileoff = u32::from_le_bytes(raw[off + 32..off + 36].try_into().unwrap()) as u64;
            let filesize = u32::from_le_bytes(raw[off + 36..off + 40].try_into().unwrap()) as u64;
            let nsects = u32::from_le_bytes(raw[off + 48..off + 52].try_into().unwrap()) as usize;
            if segname == "__TEXT" {
                text_fileoff = fileoff;
                text_filesize = filesize;
            } else if segname == "__LINKEDIT" {
                linkedit_cmd_off = Some(off);
                linkedit_fileoff = fileoff;
            }
            if nsects > (cmdsize - 56) / 68 {
                bail!("LC_SEGMENT nsects {nsects} does not fit in its {cmdsize}-byte load command");
            }
            for s_idx in 0..nsects {
                let s_pos = off + 56 + s_idx * 68;
                if s_pos + 68 <= off + cmdsize {
                    let s_off = u32::from_le_bytes(raw[s_pos + 40..s_pos + 44].try_into().unwrap())
                        as usize;
                    let s_sz =
                        u32::from_le_bytes(raw[s_pos + 36..s_pos + 40].try_into().unwrap()) as u64;
                    if s_off > 0 && s_sz > 0 && s_off < min_sect_off {
                        min_sect_off = s_off;
                    }
                }
            }
        } else if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            codesig_cmd_off = Some(off);
        }
        off += cmdsize;
    }

    let linkedit_off =
        linkedit_cmd_off.ok_or_else(|| anyhow::anyhow!("Mach-O missing __LINKEDIT segment"))?;
    let mut buf = raw.to_vec();

    let (cs_cmd_pos, code_limit) = if let Some(existing_cs) = codesig_cmd_off {
        let old_dataoff =
            u32::from_le_bytes(buf[existing_cs + 8..existing_cs + 12].try_into().unwrap()) as usize;
        let old_datasize =
            u32::from_le_bytes(buf[existing_cs + 12..existing_cs + 16].try_into().unwrap())
                as usize;
        // The old signature must sit inside `__LINKEDIT`, after the load commands, and within the
        // file; everything after it may only be zero padding. Otherwise truncating at `dataoff` would
        // either cut into the header/code or leave stale signature bytes that get hashed as code.
        let old_end = old_dataoff.checked_add(old_datasize);
        if old_dataoff < cmds_end
            || (old_dataoff as u64) < linkedit_fileoff
            || old_end.is_none_or(|e| e > raw.len())
        {
            bail!(
                "invalid existing LC_CODE_SIGNATURE (dataoff {old_dataoff}, datasize {old_datasize}) for a {}-byte Mach-O with __LINKEDIT at {linkedit_fileoff}",
                raw.len()
            );
        }
        if raw[old_end.unwrap_or(raw.len())..].iter().any(|&b| b != 0) {
            bail!(
                "existing LC_CODE_SIGNATURE (dataoff {old_dataoff}, datasize {old_datasize}) is not at the end of the Mach-O; refusing to drop trailing data"
            );
        }
        buf.truncate(old_dataoff);
        let aligned = align_up(buf.len(), 16);
        buf.resize(aligned, 0u8);
        (existing_cs, aligned)
    } else {
        let new_end_of_cmds = hdr_len + sizeofcmds + 16;
        if new_end_of_cmds > min_sect_off
            || new_end_of_cmds > raw.len()
            || raw[cmds_end..new_end_of_cmds].iter().any(|&b| b != 0)
        {
            bail!(
                "insufficient Mach-O headerpad to insert LC_CODE_SIGNATURE ({new_end_of_cmds} > {})",
                min_sect_off.min(raw.len())
            );
        }
        let aligned = align_up(buf.len(), 16);
        buf.resize(aligned, 0u8);
        let cs_pos = hdr_len + sizeofcmds;
        buf[16..20].copy_from_slice(&((ncmds + 1) as u32).to_le_bytes());
        buf[20..24].copy_from_slice(&((sizeofcmds + 16) as u32).to_le_bytes());
        buf[cs_pos..cs_pos + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        buf[cs_pos + 4..cs_pos + 8].copy_from_slice(&16u32.to_le_bytes());
        (cs_pos, aligned)
    };

    let req_blob = build_requirements_blob(
        &opts.identifier,
        opts.material.is_adhoc(),
        opts.material.is_apple_issued(),
    );
    let ent_blobs: Option<(Vec<u8>, Vec<u8>)> = if let Some(ref ent_dict) = opts.entitlements {
        let xml = serialize_entitlements_xml(ent_dict)?;
        let der = encode_entitlements_der(ent_dict);
        Some((
            build_generic_blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, &xml),
            build_generic_blob(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, &der),
        ))
    } else {
        None
    };

    let mut special_hashes = [[0u8; 32]; 7];
    if let Some(ref info_bytes) = opts.info_plist_bytes {
        special_hashes[0] = Sha256::digest(info_bytes).into();
    }
    special_hashes[1] = Sha256::digest(&req_blob).into();
    if let Some(ref cr_bytes) = opts.code_resources_bytes {
        special_hashes[2] = Sha256::digest(cr_bytes).into();
    }
    if let Some((ref xml_b, ref der_b)) = ent_blobs {
        special_hashes[4] = Sha256::digest(xml_b).into();
        special_hashes[6] = Sha256::digest(der_b).into();
    }

    let get_task_allow = opts
        .entitlements
        .as_ref()
        .and_then(|d| {
            d.get("get-task-allow")
                .or_else(|| d.get("com.apple.security.get-task-allow"))
        })
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    let mut exec_seg_flags = if filetype == MH_EXECUTE {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };
    if filetype == MH_EXECUTE && get_task_allow {
        exec_seg_flags |= CS_EXECSEG_ALLOW_UNSIGNED;
    }

    let (use_hardened_rt, rt_packed) =
        resolve_macos_hardened_runtime(raw, opts.info_plist_bytes.as_deref(), settings);

    let dummy_cd = build_code_directory(
        &buf[..code_limit],
        page_shift,
        &opts.identifier,
        &opts.team_id,
        opts.material.is_adhoc(),
        use_hardened_rt,
        rt_packed,
        text_fileoff,
        text_filesize,
        exec_seg_flags,
        &special_hashes,
    );
    // Size the signature slot from a trial signature. The reserved size is written into the load
    // commands, which are hashed into the CodeDirectory, so it must not depend on the bytes being
    // signed: reserve for the longest signature encoding the key can produce.
    let sig_wrapper_reserve = match &opts.material {
        SigningMaterial::AdHoc => build_generic_blob(CSMAGIC_BLOBWRAPPER, &[]).len(),
        SigningMaterial::Certificate {
            certs_der,
            private_key,
            ..
        } => {
            let (cms, cms_max_len) =
                der_cms::build_apple_cms_signature_sized(&dummy_cd, certs_der, private_key)?;
            build_generic_blob(CSMAGIC_BLOBWRAPPER, &cms).len() + (cms_max_len - cms.len())
        }
    };

    let mut slot_count = 3usize;
    let mut sub_bytes = dummy_cd.len() + req_blob.len() + sig_wrapper_reserve;
    if let Some((ref xb, ref db)) = ent_blobs {
        slot_count += 2;
        sub_bytes += xb.len() + db.len();
    }
    let extra_slack = if opts.material.is_adhoc() { 0 } else { 16 };
    let reserved_superblob_len = align_up(12 + slot_count * 8 + sub_bytes + extra_slack, 16);

    if is_64 {
        let le_fileoff = u64::from_le_bytes(
            buf[linkedit_off + 40..linkedit_off + 48]
                .try_into()
                .unwrap(),
        );
        let new_le_filesize = (code_limit as u64 + reserved_superblob_len as u64)
            .checked_sub(le_fileoff)
            .ok_or_else(|| anyhow::anyhow!("code_limit precedes __LINKEDIT fileoff"))?;
        let new_le_vmsize = align_up_u64(new_le_filesize, vm_page_align);
        buf[linkedit_off + 32..linkedit_off + 40].copy_from_slice(&new_le_vmsize.to_le_bytes());
        buf[linkedit_off + 48..linkedit_off + 56].copy_from_slice(&new_le_filesize.to_le_bytes());
    } else {
        let le_fileoff = u32::from_le_bytes(
            buf[linkedit_off + 32..linkedit_off + 36]
                .try_into()
                .unwrap(),
        ) as u64;
        let new_le_filesize = (code_limit as u64 + reserved_superblob_len as u64)
            .checked_sub(le_fileoff)
            .ok_or_else(|| anyhow::anyhow!("code_limit precedes 32-bit __LINKEDIT fileoff"))?;
        let new_le_vmsize = align_up_u64(new_le_filesize, vm_page_align) as u32;
        buf[linkedit_off + 28..linkedit_off + 32].copy_from_slice(&new_le_vmsize.to_le_bytes());
        buf[linkedit_off + 36..linkedit_off + 40]
            .copy_from_slice(&(new_le_filesize as u32).to_le_bytes());
    }

    buf[cs_cmd_pos + 8..cs_cmd_pos + 12].copy_from_slice(&(code_limit as u32).to_le_bytes());
    buf[cs_cmd_pos + 12..cs_cmd_pos + 16]
        .copy_from_slice(&(reserved_superblob_len as u32).to_le_bytes());

    let real_cd = build_code_directory(
        &buf[..code_limit],
        page_shift,
        &opts.identifier,
        &opts.team_id,
        opts.material.is_adhoc(),
        use_hardened_rt,
        rt_packed,
        text_fileoff,
        text_filesize,
        exec_seg_flags,
        &special_hashes,
    );
    let real_sig_wrapper = match &opts.material {
        SigningMaterial::AdHoc => build_generic_blob(CSMAGIC_BLOBWRAPPER, &[]),
        SigningMaterial::Certificate {
            certs_der,
            private_key,
            ..
        } => {
            let cms = build_apple_cms_signature(&real_cd, certs_der, private_key)?;
            build_generic_blob(CSMAGIC_BLOBWRAPPER, &cms)
        }
    };

    let mut slots: Vec<(u32, Vec<u8>)> = Vec::with_capacity(slot_count);
    slots.push((CSSLOT_CODEDIRECTORY, real_cd));
    slots.push((CSSLOT_REQUIREMENTS, req_blob));
    if let Some((xb, db)) = ent_blobs {
        slots.push((CSSLOT_ENTITLEMENTS, xb));
        slots.push((CSSLOT_DER_ENTITLEMENTS, db));
    }
    slots.push((CSSLOT_SIGNATURESLOT, real_sig_wrapper));

    let superblob = assemble_superblob(&slots, Some(reserved_superblob_len))?;
    buf.extend_from_slice(&superblob);
    Ok(buf)
}

/// Sign a single-arch 64-bit/32-bit or Universal Fat Mach-O binary buffer in pure Rust!
pub fn sign_macho_bytes(raw: &[u8], opts: &PureSignOptions) -> Result<Vec<u8>> {
    sign_macho_bytes_with_settings(raw, opts, &SignSettings::default())
}

/// Sign a single-arch 64-bit/32-bit or Universal Fat Mach-O binary buffer with explicit [`SignSettings`].
pub fn sign_macho_bytes_with_settings(
    raw: &[u8],
    opts: &PureSignOptions,
    settings: &SignSettings,
) -> Result<Vec<u8>> {
    if raw.len() < 8 {
        bail!("file too short to be Mach-O");
    }
    let magic_be = u32::from_be_bytes(raw[0..4].try_into().unwrap());
    if magic_be == FAT_MAGIC {
        let nfat = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
        if nfat == 0 || 8usize.saturating_add(nfat.saturating_mul(20)) > raw.len() {
            bail!("invalid Universal Fat header");
        }
        let mut slices = Vec::with_capacity(nfat);
        for i in 0..nfat {
            let p = 8 + i * 20;
            let cputype = u32::from_be_bytes(raw[p..p + 4].try_into().unwrap());
            let cpusubtype = u32::from_be_bytes(raw[p + 4..p + 8].try_into().unwrap());
            let off = u32::from_be_bytes(raw[p + 8..p + 12].try_into().unwrap()) as usize;
            let sz = u32::from_be_bytes(raw[p + 12..p + 16].try_into().unwrap()) as usize;
            let end = off
                .checked_add(sz)
                .ok_or_else(|| anyhow::anyhow!("Universal Fat slice {i} offset overflow"))?;
            if end > raw.len() {
                bail!("Universal Fat slice {i} out of bounds");
            }
            let align = u32::from_be_bytes(raw[p + 16..p + 20].try_into().unwrap()).clamp(4, 20);
            let signed_slice = sign_single_macho_64_le(&raw[off..end], opts, settings)?;
            slices.push((cputype, cpusubtype, align, signed_slice));
        }
        let mut out = Vec::new();
        out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        out.extend_from_slice(&(nfat as u32).to_be_bytes());
        out.resize(8 + nfat * 20, 0u8);
        for (i, (cputype, cpusubtype, align, sbytes)) in slices.into_iter().enumerate() {
            let step = 1usize << align;
            let aligned_off = align_up(out.len(), step);
            out.resize(aligned_off, 0u8);
            let sz = sbytes.len();
            out.extend_from_slice(&sbytes);
            let p = 8 + i * 20;
            out[p..p + 4].copy_from_slice(&cputype.to_be_bytes());
            out[p + 4..p + 8].copy_from_slice(&cpusubtype.to_be_bytes());
            out[p + 8..p + 12].copy_from_slice(&(aligned_off as u32).to_be_bytes());
            out[p + 12..p + 16].copy_from_slice(&(sz as u32).to_be_bytes());
            out[p + 16..p + 20].copy_from_slice(&align.to_be_bytes());
        }
        return Ok(out);
    } else if magic_be == FAT_MAGIC_64 {
        let nfat = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
        if nfat == 0 || 8usize.saturating_add(nfat.saturating_mul(32)) > raw.len() {
            bail!("invalid Universal Fat-64 header");
        }
        let mut slices = Vec::with_capacity(nfat);
        for i in 0..nfat {
            let p = 8 + i * 32;
            let cputype = u32::from_be_bytes(raw[p..p + 4].try_into().unwrap());
            let cpusubtype = u32::from_be_bytes(raw[p + 4..p + 8].try_into().unwrap());
            let off_u64 = u64::from_be_bytes(raw[p + 8..p + 16].try_into().unwrap());
            let sz_u64 = u64::from_be_bytes(raw[p + 16..p + 24].try_into().unwrap());
            let off = usize::try_from(off_u64)
                .map_err(|_| anyhow::anyhow!("Universal Fat-64 slice {i} offset overflow"))?;
            let sz = usize::try_from(sz_u64)
                .map_err(|_| anyhow::anyhow!("Universal Fat-64 slice {i} size overflow"))?;
            let end = off
                .checked_add(sz)
                .ok_or_else(|| anyhow::anyhow!("Universal Fat-64 slice {i} range overflow"))?;
            if end > raw.len() {
                bail!("Universal Fat-64 slice {i} out of bounds");
            }
            let align = u32::from_be_bytes(raw[p + 24..p + 28].try_into().unwrap()).clamp(4, 20);
            let reserved = u32::from_be_bytes(raw[p + 28..p + 32].try_into().unwrap());
            let signed_slice = sign_single_macho_64_le(&raw[off..end], opts, settings)?;
            slices.push((cputype, cpusubtype, align, reserved, signed_slice));
        }
        let mut out = Vec::new();
        out.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
        out.extend_from_slice(&(nfat as u32).to_be_bytes());
        out.resize(8 + nfat * 32, 0u8);
        for (i, (cputype, cpusubtype, align, reserved, sbytes)) in slices.into_iter().enumerate() {
            let step = 1usize << align;
            let aligned_off = align_up(out.len(), step);
            out.resize(aligned_off, 0u8);
            let sz = sbytes.len();
            out.extend_from_slice(&sbytes);
            let p = 8 + i * 32;
            out[p..p + 4].copy_from_slice(&cputype.to_be_bytes());
            out[p + 4..p + 8].copy_from_slice(&cpusubtype.to_be_bytes());
            out[p + 8..p + 16].copy_from_slice(&(aligned_off as u64).to_be_bytes());
            out[p + 16..p + 24].copy_from_slice(&(sz as u64).to_be_bytes());
            out[p + 24..p + 28].copy_from_slice(&align.to_be_bytes());
            out[p + 28..p + 32].copy_from_slice(&reserved.to_be_bytes());
        }
        return Ok(out);
    }
    sign_single_macho_64_le(raw, opts, settings)
}

pub fn sign_macho_file(path: &Path, opts: &PureSignOptions) -> Result<()> {
    sign_macho_file_with_settings(path, opts, &SignSettings::default())
}

pub fn sign_macho_file_pure(path: &Path, opts: &PureSignOptions) -> Result<()> {
    sign_macho_file_with_settings(path, opts, &SignSettings::default())
}

fn unique_sign_tmp_path(target_path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SIGN_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let fname = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("macho");
    let pid = std::process::id();
    let seq = SIGN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce: u64 = rand::random();
    target_path.with_file_name(format!(".{fname}.vxsign.{pid}.{seq}.{nonce:016x}.tmp"))
}

pub fn sign_macho_file_with_settings(
    path: &Path,
    opts: &PureSignOptions,
    settings: &SignSettings,
) -> Result<()> {
    let target_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = fs::read(&target_path)
        .with_context(|| format!("reading Mach-O {}", target_path.display()))?;
    let signed = sign_macho_bytes_with_settings(&raw, opts, settings)?;
    let perms = fs::metadata(&target_path).ok().map(|m| m.permissions());
    let tmp = unique_sign_tmp_path(&target_path);
    fs::write(&tmp, &signed)?;
    if let Some(p) = perms {
        let _ = fs::set_permissions(&tmp, p);
    }
    if let Err(err) = fs::rename(&tmp, &target_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

// --- Apple Bundle (`_CodeSignature/CodeResources` + macOS Versioned Framework + Nested Bundles) ---

pub(crate) fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Resolve the concrete sealed content root of a bundle:
/// - macOS versioned `.framework` (`Foo.framework/Versions/A` via `Versions/Current`): `(Versions/A, true)`
/// - macOS `Contents/` bundle (`App.app/Contents`): `(App.app/Contents, true)`
/// - iOS / watchOS / tvOS / visionOS flat bundle (`App.app`, `Foo.framework`): `(item_path, false)`
pub(crate) fn resolve_bundle_seal_root(item_path: &Path) -> Result<(PathBuf, bool)> {
    let versions_dir = item_path.join("Versions");
    if versions_dir.is_dir() && !is_regular_non_symlink_file(&item_path.join("Info.plist")) {
        let current_link = versions_dir.join("Current");
        if let Ok(target) = fs::read_link(&current_link) {
            let cand = if target.is_relative() {
                versions_dir.join(&target)
            } else {
                target
            };
            if cand.is_dir() {
                return Ok((cand, true));
            }
        }
        if current_link.is_dir()
            && let Ok(real) = fs::canonicalize(&current_link)
        {
            return Ok((real, true));
        }
        for e in fs::read_dir(&versions_dir)?.flatten() {
            let p = e.path();
            if let Ok(sm) = fs::symlink_metadata(&p)
                && sm.is_dir()
                && !sm.file_type().is_symlink()
            {
                return Ok((p, true));
            }
        }
    }
    if item_path.join("Contents").is_dir()
        && !is_regular_non_symlink_file(&item_path.join("Info.plist"))
    {
        return Ok((item_path.join("Contents"), true));
    }
    Ok((item_path.to_path_buf(), false))
}

/// `rules2` nested-code locations of a macOS `Contents/` seal root (`^(Frameworks|...|MacOS|...)/`).
pub(crate) fn is_in_macos_nested_code_location(rel: &str) -> bool {
    const CONTAINERS: [&str; 10] = [
        "Frameworks/",
        "SharedFrameworks/",
        "PlugIns/",
        "Plug-ins/",
        "XPCServices/",
        "Helpers/",
        "MacOS/",
        "Library/Automator/",
        "Library/Spotlight/",
        "Library/LoginItems/",
    ];
    CONTAINERS.iter().any(|c| rel.starts_with(c))
}

/// `true` when `path` is a thin or universal Mach-O whose (first) slice is an executable, dylib,
/// or loadable bundle (`MH_EXECUTE`, `MH_DYLIB`, `MH_BUNDLE`): code that must carry its own
/// signature. Detection is by magic and header, never by file extension; Java `.class` files that
/// share `0xCAFEBABE` are rejected because their "first slice" is not a Mach-O header.
pub fn is_signable_macho_file(path: &Path) -> bool {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 32];
    let Ok(n) = f.read(&mut hdr) else {
        return false;
    };
    if n < 16 {
        return false;
    }
    let thin_filetype = |h: &[u8]| -> Option<u32> {
        let magic = u32::from_be_bytes(h[0..4].try_into().ok()?);
        match magic {
            MH_CIGAM_64 | MH_CIGAM => Some(u32::from_le_bytes(h[12..16].try_into().ok()?)),
            MH_MAGIC_64 | MH_MAGIC => Some(u32::from_be_bytes(h[12..16].try_into().ok()?)),
            _ => None,
        }
    };
    let filetype = match u32::from_be_bytes(hdr[0..4].try_into().unwrap()) {
        FAT_MAGIC | FAT_MAGIC_64 => {
            let is64 = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) == FAT_MAGIC_64;
            let nfat = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
            if !(1..=64).contains(&nfat) || n < 24 {
                return false;
            }
            let off = if is64 {
                if n < 32 {
                    return false;
                }
                u64::from_be_bytes(hdr[16..24].try_into().unwrap())
            } else {
                u64::from(u32::from_be_bytes(hdr[16..20].try_into().unwrap()))
            };
            let mut slice_hdr = [0u8; 16];
            if f.seek(SeekFrom::Start(off)).is_err() || f.read_exact(&mut slice_hdr).is_err() {
                return false;
            }
            thin_filetype(&slice_hdr)
        }
        _ => thin_filetype(&hdr[..16]),
    };
    matches!(filetype, Some(0x2 | 0x6 | 0x8))
}

const BSD_AR_MAGIC: &[u8; 8] = b"!<arch>\n";

/// Validate that `slice_off..slice_off + slice_len` starts with the BSD `ar` archive magic
/// (`!<arch>\n`) followed by at least one structurally valid 60-byte `ar_hdr` whose `ar_fmag` is
/// ``"`\n"`` and whose decimal `ar_size` fits inside the slice.
fn is_valid_bsd_ar_slice<R: std::io::Read + std::io::Seek>(
    r: &mut R,
    slice_off: u64,
    slice_len: u64,
) -> bool {
    if slice_len < 68 {
        return false;
    }
    let mut head = [0u8; 68];
    if r.seek(std::io::SeekFrom::Start(slice_off)).is_err() || r.read_exact(&mut head).is_err() {
        return false;
    }
    if &head[0..8] != BSD_AR_MAGIC || &head[66..68] != b"`\n" {
        return false;
    }
    let Ok(size_str) = std::str::from_utf8(&head[56..66]) else {
        return false;
    };
    let Ok(member_size) = size_str.trim().parse::<u64>() else {
        return false;
    };
    68u64
        .checked_add(member_size)
        .is_some_and(|end| end <= slice_len)
}

/// `true` when `path` is a real BSD `ar` static archive (`!<arch>\n` with a valid member header)
/// or a universal Mach-O FAT archive (`FAT_MAGIC` / `FAT_MAGIC_64`, e.g. from `lipo -create`)
/// whose slices are all valid BSD `ar` static archives.
pub fn is_static_ar_archive_file(path: &Path) -> bool {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    let file_len = meta.len();
    if file_len < 68 {
        return false;
    }
    let mut hdr = [0u8; 8];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    if &hdr == BSD_AR_MAGIC {
        return is_valid_bsd_ar_slice(&mut f, 0, file_len);
    }
    let magic = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let (entry_sz, is64) = match magic {
        FAT_MAGIC => (20usize, false),
        FAT_MAGIC_64 => (32usize, true),
        _ => return false,
    };
    let nfat = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if !(1..=64).contains(&nfat) {
        return false;
    }
    let table_len = match nfat.checked_mul(entry_sz) {
        Some(n) if 8u64.saturating_add(n as u64) <= file_len => n,
        _ => return false,
    };
    let mut table = vec![0u8; table_len];
    if f.seek(SeekFrom::Start(8)).is_err() || f.read_exact(&mut table).is_err() {
        return false;
    }
    for i in 0..nfat {
        let p = i * entry_sz;
        let (off, sz) = if is64 {
            (
                u64::from_be_bytes(table[p + 8..p + 16].try_into().unwrap()),
                u64::from_be_bytes(table[p + 16..p + 24].try_into().unwrap()),
            )
        } else {
            (
                u64::from(u32::from_be_bytes(table[p + 8..p + 12].try_into().unwrap())),
                u64::from(u32::from_be_bytes(
                    table[p + 12..p + 16].try_into().unwrap(),
                )),
            )
        };
        if off.checked_add(sz).is_none_or(|end| end > file_len)
            || !is_valid_bsd_ar_slice(&mut f, off, sz)
        {
            return false;
        }
    }
    true
}

/// A directory that is a code bundle: a `.framework`, or a directory with a code-bundle extension
/// and an `Info.plist` (flat) or `Contents/Info.plist` (macOS). Compiled resource folders that also
/// carry an `Info.plist` (`.storyboardc`, `.nib`) are not code and are sealed as resources.
pub(crate) fn is_code_bundle_dir(p: &Path) -> bool {
    let Some(ext) = p.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    if ext == "framework" {
        return true;
    }
    matches!(
        ext,
        "app"
            | "appex"
            | "xpc"
            | "bundle"
            | "plugin"
            | "systemextension"
            | "kext"
            | "dext"
            | "qlgenerator"
            | "mdimporter"
            | "saver"
            | "prefPane"
    ) && (is_regular_non_symlink_file(&p.join("Info.plist"))
        || is_regular_non_symlink_file(&p.join("Contents/Info.plist")))
}

/// Canonical path of a bundle's main executable (`CFBundleExecutable`), which is signed as part of
/// the bundle itself rather than as a separate nested item.
fn bundle_main_executable(bundle: &Path) -> Option<PathBuf> {
    let (seal_root, _) = resolve_bundle_seal_root(bundle).ok()?;
    let info = [
        seal_root.join("Info.plist"),
        seal_root.join("Resources/Info.plist"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    let (pl, _) = read_plist_preserving_format(&info).ok()?;
    let exec = pl
        .get("CFBundleExecutable")?
        .as_string()?
        .trim()
        .to_string();
    if exec.is_empty() || exec.contains('/') {
        return None;
    }
    [seal_root.join("MacOS").join(&exec), seal_root.join(&exec)]
        .into_iter()
        .find(|p| p.is_file())
        .and_then(|p| fs::canonicalize(p).ok())
}

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_SUBTYPE_ARM64E: u32 = 2;
const LC_UUID: u32 = 0x1b;

/// `(cputype, cpusubtype)` of a thin Mach-O slice header (either byte order).
pub(crate) fn slice_cpu(slice: &[u8]) -> (u32, u32) {
    if slice.len() < 12 {
        return (0, 0);
    }
    let rd = |b: &[u8], le: bool| {
        let a: [u8; 4] = b.try_into().unwrap();
        if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    match u32::from_be_bytes(slice[0..4].try_into().unwrap()) {
        MH_CIGAM_64 | MH_CIGAM => (rd(&slice[4..8], true), rd(&slice[8..12], true)),
        MH_MAGIC_64 | MH_MAGIC => (rd(&slice[4..8], false), rd(&slice[8..12], false)),
        _ => (0, 0),
    }
}

/// The slice codesign treats as "the" code of a universal binary on an Apple silicon host
/// (`Architecture::local()` best match): arm64e, then arm64, else the first slice. Used for the
/// `cdhash` key of nested code, the reported cdhash, and the default identifier's unique suffix,
/// so the output does not depend on the machine XCLoom runs on.
pub(crate) fn preferred_slice_index(cpus: &[(u32, u32)]) -> usize {
    cpus.iter()
        .position(|&(t, s)| t == CPU_TYPE_ARM64 && (s & 0x00ff_ffff) == CPU_SUBTYPE_ARM64E)
        .or_else(|| cpus.iter().position(|&(t, _)| t == CPU_TYPE_ARM64))
        .unwrap_or(0)
}

/// Architecture slices of a thin or universal Mach-O, best effort (malformed input yields fewer
/// or no slices; the verifier does the strict parsing).
pub(crate) fn macho_slices_lenient(raw: &[u8]) -> Vec<&[u8]> {
    if raw.len() < 8 {
        return Vec::new();
    }
    let magic = u32::from_be_bytes(raw[0..4].try_into().unwrap());
    let (entry, is64) = match magic {
        FAT_MAGIC => (20usize, false),
        FAT_MAGIC_64 => (32usize, true),
        MH_CIGAM_64 | MH_CIGAM | MH_MAGIC_64 | MH_MAGIC => return vec![raw],
        _ => return Vec::new(),
    };
    let nfat = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for i in 0..nfat.min(64) {
        let p = 8 + i * entry;
        if p + entry > raw.len() {
            break;
        }
        let (off, sz) = if is64 {
            (
                u64::from_be_bytes(raw[p + 8..p + 16].try_into().unwrap()) as usize,
                u64::from_be_bytes(raw[p + 16..p + 24].try_into().unwrap()) as usize,
            )
        } else {
            (
                u32::from_be_bytes(raw[p + 8..p + 12].try_into().unwrap()) as usize,
                u32::from_be_bytes(raw[p + 12..p + 16].try_into().unwrap()) as usize,
            )
        };
        if let Some(s) = off.checked_add(sz).and_then(|end| raw.get(off..end)) {
            out.push(s);
        }
    }
    out
}

fn preferred_slice(raw: &[u8]) -> Option<&[u8]> {
    let slices = macho_slices_lenient(raw);
    let cpus: Vec<_> = slices.iter().map(|s| slice_cpu(s)).collect();
    slices.get(preferred_slice_index(&cpus)).copied()
}

/// Header length and the load-command bytes of a little-endian thin slice.
pub(crate) fn slice_load_commands(slice: &[u8]) -> Option<(usize, usize, &[u8])> {
    let hdr_len = match u32::from_be_bytes(slice.get(0..4)?.try_into().ok()?) {
        MH_CIGAM_64 => 32usize,
        MH_CIGAM => 28usize,
        _ => return None,
    };
    let ncmds = u32::from_le_bytes(slice.get(16..20)?.try_into().ok()?) as usize;
    let sizeofcmds = u32::from_le_bytes(slice.get(20..24)?.try_into().ok()?) as usize;
    let cmds = slice.get(hdr_len..hdr_len.checked_add(sizeofcmds)?)?;
    Some((hdr_len, ncmds, cmds))
}

pub(crate) fn find_load_command(cmds: &[u8], ncmds: usize, wanted: u32) -> Option<&[u8]> {
    let mut off = 0usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(cmds.get(off..off + 4)?.try_into().ok()?);
        let size = u32::from_le_bytes(cmds.get(off + 4..off + 8)?.try_into().ok()?) as usize;
        if size < 8 {
            return None;
        }
        let body = cmds.get(off..off.checked_add(size)?)?;
        if cmd == wanted {
            return Some(body);
        }
        off += size;
    }
    None
}

/// (CodeDirectory, XML entitlements payload, DER entitlements payload) of one slice's signature.
pub(crate) type SignatureBlobs<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>);

/// Blobs of the embedded signature of one slice.
pub(crate) fn slice_signature_blobs(slice: &[u8]) -> Option<SignatureBlobs<'_>> {
    let (_, ncmds, cmds) = slice_load_commands(slice)?;
    let lc = find_load_command(cmds, ncmds, LC_CODE_SIGNATURE)?;
    let doff = u32::from_le_bytes(lc.get(8..12)?.try_into().ok()?) as usize;
    let dsz = u32::from_le_bytes(lc.get(12..16)?.try_into().ok()?) as usize;
    let sb = slice.get(doff..doff.checked_add(dsz)?)?;
    if u32::from_be_bytes(sb.get(0..4)?.try_into().ok()?) != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let count = u32::from_be_bytes(sb.get(8..12)?.try_into().ok()?) as usize;
    let (mut cd, mut xml, mut der) = (None, None, None);
    for i in 0..count.min(64) {
        let idx = sb.get(12 + i * 8..20 + i * 8)?;
        let stype = u32::from_be_bytes(idx[0..4].try_into().ok()?);
        let soff = u32::from_be_bytes(idx[4..8].try_into().ok()?) as usize;
        let slen = u32::from_be_bytes(sb.get(soff + 4..soff + 8)?.try_into().ok()?) as usize;
        let blob = sb.get(soff..soff.checked_add(slen)?)?;
        if blob.len() < 8 {
            continue;
        }
        match stype {
            CSSLOT_CODEDIRECTORY => cd = Some(blob),
            CSSLOT_ENTITLEMENTS => xml = Some(&blob[8..]),
            CSSLOT_DER_ENTITLEMENTS => der = Some(&blob[8..]),
            _ => {}
        }
    }
    Some((cd?, xml, der))
}

/// `true` when the Mach-O file at `path` carries a real code signature in any slice, as opposed
/// to none or only the ad-hoc one the linker writes (`CS_LINKER_SIGNED`), which seals no
/// resources and is regenerated by tools such as `strip`.
pub fn has_real_code_signature(path: &Path) -> bool {
    let Ok(raw) = fs::read(path) else {
        return false;
    };
    macho_slices_lenient(&raw).iter().any(|s| {
        slice_signature_blobs(s)
            .and_then(|(cd, _, _)| cd.get(12..16))
            .is_some_and(|f| u32::from_be_bytes(f.try_into().unwrap()) & CS_LINKER_SIGNED == 0)
    })
}

/// Identifier of an existing real (not linker-generated) signature of a Mach-O file.
fn existing_signature_identifier(raw: &[u8]) -> Option<String> {
    let (cd, _, _) = slice_signature_blobs(preferred_slice(raw)?)?;
    let flags = u32::from_be_bytes(cd.get(12..16)?.try_into().ok()?);
    if flags & CS_LINKER_SIGNED != 0 {
        return None;
    }
    let ident_off = u32::from_be_bytes(cd.get(20..24)?.try_into().ok()?) as usize;
    let ident = cd
        .get(ident_off..)?
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())?;
    (!ident.is_empty()).then(|| ident.to_string())
}

/// codesign's default identifier for a Mach-O without an Info.plist: the file name without its
/// last extension (`libKit.dylib` -> `libKit`); when signing ad-hoc and that has no `.`, `-` plus
/// the hex of the binary's identification (`"UUID"` + `LC_UUID` of the preferred slice, or SHA-1
/// of its header and load commands without one), so ad-hoc tools named alike stay distinct.
fn default_macho_identifier(path: &Path, raw: &[u8], adhoc: bool) -> String {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("binary")
        .to_string();
    if !adhoc || name.contains('.') {
        return name;
    }
    let Some(slice) = preferred_slice(raw) else {
        return name;
    };
    let Some((hdr_len, ncmds, cmds)) = slice_load_commands(slice) else {
        return name;
    };
    let unique = match find_load_command(cmds, ncmds, LC_UUID).filter(|c| c.len() == 24) {
        Some(c) => [b"UUID".as_slice(), &c[8..24]].concat(),
        None => {
            let mut h = Sha1::new();
            h.update(&slice[..28.min(hdr_len)]);
            h.update(cmds);
            h.finalize().to_vec()
        }
    };
    format!("{name}-{}", hex::encode(unique))
}

/// Entitlements embedded in the current signature of a code item (bundle: its main executable;
/// otherwise the Mach-O itself), read from the preferred slice. `None` when unsigned,
/// linker-signed, or signed without entitlements.
pub fn read_embedded_entitlements(item: &Path) -> Option<Dictionary> {
    let exe = if item.is_dir() {
        bundle_main_executable(item)?
    } else {
        item.to_path_buf()
    };
    let raw = fs::read(exe).ok()?;
    let (_, xml, der) = slice_signature_blobs(preferred_slice(&raw)?)?;
    let dict = match (xml, der) {
        (Some(x), _) => plist::from_bytes::<Value>(x).ok()?.into_dictionary()?,
        (None, Some(d)) => xcloom_core::macho::decode_der_entitlements_to_plist(d).ok()?,
        (None, None) => return None,
    };
    (!dict.is_empty()).then_some(dict)
}

/// The cdhashes named by a requirement made only of `cdhash H"..."` clauses joined by `or` (what
/// codesign seals ad-hoc nested code with); `None` for any other requirement.
fn cdhash_only_requirement(req: &str) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for clause in req.split(" or ") {
        let hex_str = clause
            .trim()
            .strip_prefix("cdhash H\"")?
            .strip_suffix('"')?;
        out.push(hex::decode(hex_str).ok()?);
    }
    (!out.is_empty()).then_some(out)
}

fn cdhash_prefix_matches(full: &[u8], sealed: &[u8]) -> bool {
    !sealed.is_empty() && full.len() >= sealed.len() && &full[..sealed.len()] == sealed
}

/// A sealed nested-code entry must name one of the nested item's slices in `cdhash`, and a
/// cdhash-only requirement must accept every slice: codesign evaluates it against the slice the
/// host runs, so a requirement listing one slice of a universal binary fails on the other hosts.
pub(crate) fn check_nested_code_seal(
    rel: &str,
    sealed_cdhash: &[u8],
    requirement: Option<&str>,
    slice_cdhashes: &[Vec<u8>],
) -> Result<()> {
    if !slice_cdhashes
        .iter()
        .any(|h| cdhash_prefix_matches(h, sealed_cdhash))
    {
        bail!("sealed nested code cdhash mismatch after signing: {rel}");
    }
    if let Some(listed) = requirement.and_then(cdhash_only_requirement) {
        for (i, h) in slice_cdhashes.iter().enumerate() {
            if !listed.iter().any(|l| cdhash_prefix_matches(h, l)) {
                bail!(
                    "sealed nested code '{rel}': its requirement names no cdhash of slice {i} (of {}), so codesign rejects it on hosts that run that slice",
                    slice_cdhashes.len()
                );
            }
        }
    }
    Ok(())
}

fn extract_nested_code_seal(item_path: &Path, enclosing_root: &Path) -> Option<(Vec<u8>, String)> {
    let rep =
        verify::verify_signature_pure_with_enclosing_root(item_path, Some(enclosing_root)).ok()?;
    if rep.cdhash_sha256.len() < 40 {
        return None;
    }
    let cdhash_20 = hex::decode(&rep.cdhash_sha256[..40]).ok()?;
    let req_str = if rep.adhoc || rep.identifier.is_empty() {
        // Like codesign: the preferred slice first, then every other slice in file order.
        let mut hashes: Vec<&str> = vec![&rep.cdhash_sha256[..40]];
        for h in &rep.slice_cdhashes {
            if h.len() >= 40 && !hashes.contains(&&h[..40]) {
                hashes.push(&h[..40]);
            }
        }
        hashes
            .iter()
            .map(|h| format!("cdhash H\"{h}\""))
            .collect::<Vec<_>>()
            .join(" or ")
    } else if rep.apple_generic_anchor {
        format!("anchor apple generic and identifier \"{}\"", rep.identifier)
    } else {
        format!("identifier \"{}\"", rep.identifier)
    };
    Some((cdhash_20, req_str))
}

fn build_bundle_code_resources_xml(
    enclosing_root: &Path,
    seal_root: &Path,
    excluded_exec_rels: &[String],
    is_macos_layout: bool,
) -> Result<Vec<u8>> {
    let mut files1 = Dictionary::new();
    let mut files2 = Dictionary::new();

    let mut rel_files = Vec::new();
    let mut rel_symlinks = Vec::new();
    let mut nested_code_items = Vec::new();
    collect_bundle_files(
        seal_root,
        seal_root,
        is_macos_layout,
        excluded_exec_rels,
        &mut rel_files,
        &mut rel_symlinks,
        &mut nested_code_items,
    )?;
    rel_files.sort();
    rel_symlinks.sort();
    nested_code_items.sort();

    for (rel, full_path) in nested_code_items {
        // Nested code must already be signed (inner-to-outer order); never drop it from the seal.
        let (cdhash_20, req_str) = extract_nested_code_seal(&full_path, enclosing_root)
            .ok_or_else(|| {
                anyhow::anyhow!(
                "nested code '{rel}' in '{}' is not signed; sign nested code before its container",
                seal_root.display()
            )
            })?;
        let mut d2 = Dictionary::new();
        d2.insert("cdhash".into(), Value::Data(cdhash_20));
        d2.insert("requirement".into(), Value::String(req_str));
        files2.insert(rel, Value::Dictionary(d2));
    }

    for (rel, target) in rel_symlinks {
        if rel == "Info.plist"
            || rel == "PkgInfo"
            || rel.starts_with("_CodeSignature/")
            || excluded_exec_rels.iter().any(|e| e == &rel)
        {
            continue;
        }
        let mut d2 = Dictionary::new();
        d2.insert("symlink".into(), Value::String(target));
        files2.insert(rel, Value::Dictionary(d2));
    }

    let hashed: Vec<(String, Vec<u8>, Vec<u8>, bool)> = rel_files
        .into_par_iter()
        .filter(|rel| {
            if rel.starts_with("_CodeSignature/") {
                return false;
            }
            if is_macos_layout && (rel == "Info.plist" || rel == "PkgInfo") {
                return false;
            }
            if excluded_exec_rels.iter().any(|e| e == rel) {
                return false;
            }
            let fname = rel.rsplit('/').next().unwrap_or(rel.as_str());
            if fname == ".DS_Store" || fname.starts_with("._") {
                return false;
            }
            if fname == "locversion.plist" && rel.contains(".lproj/") {
                return false;
            }
            true
        })
        .map(|rel| -> Result<(String, Vec<u8>, Vec<u8>, bool)> {
            let full = seal_root.join(&rel);
            let data = fs::read(&full)?;
            let (h1_arr, h2_arr) = if data.len() >= 256 * 1024 {
                rayon::join(|| fast_sha1(&data), || fast_sha256(&data))
            } else {
                (fast_sha1(&data), fast_sha256(&data))
            };
            let h1 = h1_arr.to_vec();
            let h2 = h2_arr.to_vec();
            let is_opt_lproj = rel.contains(".lproj/")
                && !rel.starts_with("Base.lproj/")
                && !rel.starts_with("Resources/Base.lproj/");
            Ok((rel, h1, h2, is_opt_lproj))
        })
        .collect::<Result<Vec<_>>>()?;

    for (rel, h1, h2, is_opt) in hashed {
        let include_in_v1 = if is_macos_layout {
            rel.starts_with("Resources/") || rel == "version.plist"
        } else {
            rel != "embedded.mobileprovision" && rel != "embedded.provisionprofile"
        };
        if include_in_v1 {
            if is_opt {
                let mut d1 = Dictionary::new();
                d1.insert("hash".into(), Value::Data(h1));
                d1.insert("optional".into(), Value::Boolean(true));
                files1.insert(rel.clone(), Value::Dictionary(d1));
            } else {
                files1.insert(rel.clone(), Value::Data(h1));
            }
        }
        // Top-level Info.plist & PkgInfo are omitted from v2 files2 (`omit = true, weight = 20`),
        // whereas macOS `Resources/Info.plist` IS sealed in v2 files2.
        if rel != "Info.plist" && rel != "PkgInfo" {
            let mut d2 = Dictionary::new();
            d2.insert("hash2".into(), Value::Data(h2));
            if is_opt {
                d2.insert("optional".into(), Value::Boolean(true));
            }
            files2.insert(rel, Value::Dictionary(d2));
        }
    }

    let mut rules1 = Dictionary::new();
    let mut rules2 = Dictionary::new();

    if is_macos_layout {
        let mut lproj_rule = Dictionary::new();
        lproj_rule.insert("optional".into(), Value::Boolean(true));
        lproj_rule.insert("weight".into(), Value::Real(1000.0));
        let mut locver_rule = Dictionary::new();
        locver_rule.insert("omit".into(), Value::Boolean(true));
        locver_rule.insert("weight".into(), Value::Real(1100.0));
        let mut base_rule = Dictionary::new();
        base_rule.insert("weight".into(), Value::Real(1010.0));
        let mut nested10 = Dictionary::new();
        nested10.insert("nested".into(), Value::Boolean(true));
        nested10.insert("weight".into(), Value::Real(10.0));

        rules1.insert("^Resources/".into(), Value::Boolean(true));
        rules1.insert(
            "^Resources/.*\\.lproj/".into(),
            Value::Dictionary(lproj_rule.clone()),
        );
        rules1.insert(
            "^Resources/.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule.clone()),
        );
        rules1.insert(
            "^Resources/Base\\.lproj/".into(),
            Value::Dictionary(base_rule.clone()),
        );
        rules1.insert("^version.plist$".into(), Value::Boolean(true));

        let mut dsym_rule = Dictionary::new();
        dsym_rule.insert("weight".into(), Value::Real(11.0));
        rules2.insert(".*\\.dSYM($|/)".into(), Value::Dictionary(dsym_rule));
        let mut ds_rule = Dictionary::new();
        ds_rule.insert("omit".into(), Value::Boolean(true));
        ds_rule.insert("weight".into(), Value::Real(2000.0));
        rules2.insert("^(.*/)?\\.DS_Store$".into(), Value::Dictionary(ds_rule));
        rules2.insert(
            "^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/".into(),
            Value::Dictionary(nested10.clone()),
        );
        rules2.insert("^.*".into(), Value::Boolean(true));
        let mut omit20 = Dictionary::new();
        omit20.insert("omit".into(), Value::Boolean(true));
        omit20.insert("weight".into(), Value::Real(20.0));
        rules2.insert("^Info\\.plist$".into(), Value::Dictionary(omit20.clone()));
        rules2.insert("^PkgInfo$".into(), Value::Dictionary(omit20));
        let mut w20 = Dictionary::new();
        w20.insert("weight".into(), Value::Real(20.0));
        rules2.insert("^Resources/".into(), Value::Dictionary(w20.clone()));
        rules2.insert(
            "^Resources/.*\\.lproj/".into(),
            Value::Dictionary(lproj_rule),
        );
        rules2.insert(
            "^Resources/.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule),
        );
        rules2.insert(
            "^Resources/Base\\.lproj/".into(),
            Value::Dictionary(base_rule),
        );
        rules2.insert("^[^/]+$".into(), Value::Dictionary(nested10));
        rules2.insert(
            "^embedded\\.provisionprofile$".into(),
            Value::Dictionary(w20.clone()),
        );
        rules2.insert("^version\\.plist$".into(), Value::Dictionary(w20));
    } else {
        rules1.insert("^.*".into(), Value::Boolean(true));
        let mut lproj_rule = Dictionary::new();
        lproj_rule.insert("optional".into(), Value::Boolean(true));
        lproj_rule.insert("weight".into(), Value::Real(1000.0));
        rules1.insert("^.*\\.lproj/".into(), Value::Dictionary(lproj_rule.clone()));
        let mut locver_rule = Dictionary::new();
        locver_rule.insert("omit".into(), Value::Boolean(true));
        locver_rule.insert("weight".into(), Value::Real(1100.0));
        rules1.insert(
            "^.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule.clone()),
        );
        let mut base_rule = Dictionary::new();
        base_rule.insert("weight".into(), Value::Real(1010.0));
        rules1.insert(
            "^Base\\.lproj/".into(),
            Value::Dictionary(base_rule.clone()),
        );
        rules1.insert("^version.plist$".into(), Value::Boolean(true));

        let mut dsym_rule = Dictionary::new();
        dsym_rule.insert("weight".into(), Value::Real(11.0));
        rules2.insert(".*\\.dSYM($|/)".into(), Value::Dictionary(dsym_rule));
        let mut ds_rule = Dictionary::new();
        ds_rule.insert("omit".into(), Value::Boolean(true));
        ds_rule.insert("weight".into(), Value::Real(2000.0));
        rules2.insert("^(.*/)?\\.DS_Store$".into(), Value::Dictionary(ds_rule));
        rules2.insert("^.*".into(), Value::Boolean(true));
        rules2.insert("^.*\\.lproj/".into(), Value::Dictionary(lproj_rule));
        rules2.insert(
            "^.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule),
        );
        rules2.insert("^Base\\.lproj/".into(), Value::Dictionary(base_rule));
        let mut omit20 = Dictionary::new();
        omit20.insert("omit".into(), Value::Boolean(true));
        omit20.insert("weight".into(), Value::Real(20.0));
        rules2.insert("^Info\\.plist$".into(), Value::Dictionary(omit20.clone()));
        rules2.insert("^PkgInfo$".into(), Value::Dictionary(omit20));
        let mut w20 = Dictionary::new();
        w20.insert("weight".into(), Value::Real(20.0));
        rules2.insert(
            "^embedded\\.provisionprofile$".into(),
            Value::Dictionary(w20.clone()),
        );
        rules2.insert("^version\\.plist$".into(), Value::Dictionary(w20));
    }

    let mut root = Dictionary::new();
    root.insert("files".into(), Value::Dictionary(files1));
    root.insert("files2".into(), Value::Dictionary(files2));
    root.insert("rules".into(), Value::Dictionary(rules1));
    root.insert("rules2".into(), Value::Dictionary(rules2));

    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml)?;
    Ok(xml)
}

fn collect_bundle_files(
    root: &Path,
    cur: &Path,
    is_macos_layout: bool,
    excluded_exec_rels: &[String],
    out_files: &mut Vec<String>,
    out_symlinks: &mut Vec<(String, String)>,
    out_nested_code: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(cur).with_context(|| format!("reading {}", cur.display()))? {
        let entry = entry?;
        let p = entry.path();
        let sm = fs::symlink_metadata(&p)?;
        let rel = p
            .strip_prefix(root)?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == ".DS_Store" || fname.starts_with("._") {
            continue;
        }
        if sm.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&p) {
                out_symlinks.push((rel, target.to_string_lossy().into_owned()));
            }
            continue;
        }
        // In macOS nested-code locations, code (bundles and Mach-O executables / dylibs, found by
        // magic) is sealed by `cdhash`; plain sub-directories are walked and plain files are hashed.
        if is_macos_layout
            && is_in_macos_nested_code_location(&rel)
            && !excluded_exec_rels.iter().any(|e| e == &rel)
        {
            let is_nested_code = if sm.is_dir() {
                is_code_bundle_dir(&p)
            } else {
                sm.is_file() && is_signable_macho_file(&p)
            };
            if is_nested_code {
                out_nested_code.push((rel, p));
                continue;
            }
        }
        if sm.is_dir() {
            collect_bundle_files(
                root,
                &p,
                is_macos_layout,
                excluded_exec_rels,
                out_files,
                out_symlinks,
                out_nested_code,
            )?;
        } else if sm.is_file() {
            out_files.push(rel);
        }
    }
    Ok(())
}

/// Kind of main executable carried by a validated Apple bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BundleExecutableKind {
    /// Standard thin or universal Mach-O binary (`MH_EXECUTE`, `MH_DYLIB`, `MH_BUNDLE`).
    MachO,
    /// Real BSD `ar` static archive (thin `!<arch>\n` or universal FAT archive wrapping `ar`
    /// slices) inside a `.framework` bundle, signed with detached `_CodeSignature` blobs
    /// (`Format=bundle with generic`) matching Apple `codesign`.
    StaticArArchive,
}

/// Validated main executable of an Apple bundle.
pub(crate) struct ValidatedBundleExecutable {
    pub(crate) path: PathBuf,
    pub(crate) rel_path: String,
    pub(crate) kind: BundleExecutableKind,
}

/// Validated layout of an Apple bundle directory prior to signing or verifying.
pub(crate) struct ValidatedBundle {
    pub(crate) seal_root: PathBuf,
    pub(crate) is_macos_layout: bool,
    pub(crate) bundle_id: String,
    pub(crate) info_raw: Vec<u8>,
    /// Path of `Info.plist` relative to `seal_root` (`"Info.plist"` or `"Resources/Info.plist"`).
    pub(crate) info_rel: String,
    /// Present whenever the bundle declares `CFBundleExecutable` (Mach-O binary, or a real BSD
    /// `ar` static archive inside a `.framework`).
    pub(crate) executable: Option<ValidatedBundleExecutable>,
}

/// Bundle extensions that must always carry a non-empty `CFBundleExecutable` pointing to a regular
/// Mach-O binary (or, for `.framework`, a real BSD `ar` static archive), unlike resource-only
/// `.bundle` packages.
fn bundle_requires_main_executable(item_path: &Path) -> bool {
    matches!(
        item_path.extension().and_then(|s| s.to_str()),
        Some("app" | "appex" | "framework" | "xpc" | "systemextension" | "kext" | "dext")
    )
}

/// Validate that a bundle directory has a readable `Info.plist` (flat `Info.plist`, macOS
/// `Contents/Info.plist`, or macOS versioned framework `Versions/<V>/Resources/Info.plist`) and,
/// whenever required by the bundle type or declared via `CFBundleExecutable`, a regular non-symlink
/// Mach-O main executable (or, for `.framework`, a real BSD `ar` static archive) inside the bundle.
pub(crate) fn validate_bundle_for_codesign(item_path: &Path) -> Result<ValidatedBundle> {
    if !item_path.is_dir() {
        bail!(
            "signing target is not a valid bundle directory: {}",
            item_path.display()
        );
    }
    let (seal_root, is_macos_layout) = resolve_bundle_seal_root(item_path)?;

    let (info_path, info_rel) = [
        (seal_root.join("Info.plist"), "Info.plist".to_string()),
        (
            seal_root.join("Resources").join("Info.plist"),
            "Resources/Info.plist".to_string(),
        ),
    ]
    .into_iter()
    .find(|(p, _)| is_regular_non_symlink_file(p))
    .ok_or_else(|| {
        anyhow::anyhow!(
            "bundle '{}' is missing Info.plist (bundle format unrecognized, invalid, or unsuitable)",
            item_path.display()
        )
    })?;

    let info_raw = fs::read(&info_path)
        .with_context(|| format!("reading bundle Info.plist at {}", info_path.display()))?;
    let (pl, _) = read_plist_preserving_format(&info_path)
        .with_context(|| format!("parsing bundle Info.plist at {}", info_path.display()))?;

    let bundle_id = pl
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .trim()
        .to_string();
    let exec_name = pl
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(ref exec) = exec_name
        && (exec.contains('/') || exec.contains('\\') || exec == "." || exec == "..")
    {
        bail!(
            "invalid CFBundleExecutable '{exec}' in {}",
            seal_root.display()
        );
    }

    let is_framework = item_path.extension().and_then(|s| s.to_str()) == Some("framework");
    let is_resource_bundle = item_path.extension().and_then(|s| s.to_str()) == Some("bundle");
    let executable = match exec_name {
        Some(exec) => {
            let p_macos = seal_root.join("MacOS").join(&exec);
            let p_direct = seal_root.join(&exec);
            let found = if is_regular_non_symlink_file(&p_macos) {
                Some((p_macos.clone(), format!("MacOS/{exec}")))
            } else if is_regular_non_symlink_file(&p_direct) {
                Some((p_direct.clone(), exec.clone()))
            } else {
                None
            };
            match found {
                Some((exec_path, exec_rel)) => {
                    let kind = if is_signable_macho_file(&exec_path) {
                        BundleExecutableKind::MachO
                    } else if is_framework && is_static_ar_archive_file(&exec_path) {
                        BundleExecutableKind::StaticArArchive
                    } else {
                        bail!(
                            "bundle '{}' main executable '{}' is not a valid Mach-O binary (bundle format unrecognized, invalid, or unsuitable)",
                            item_path.display(),
                            exec_path.display()
                        );
                    };
                    Some(ValidatedBundleExecutable {
                        path: exec_path,
                        rel_path: exec_rel,
                        kind,
                    })
                }
                None => {
                    // Xcode resource-only `type: bundle` targets with `GENERATE_INFOPLIST_FILE`
                    // emit `CFBundleExecutable=<Name>` in `Info.plist` while producing no binary
                    // on disk. Match Apple `codesign` by treating `.bundle` as resource-only when
                    // no entry exists at `MacOS/<exec>` or `<exec>`; if a non-regular/symlink
                    // entry exists there, or for any other bundle extension (`.app`, `.appex`,
                    // `.framework`, `.xpc`, ...), fail closed.
                    let any_entry_exists = fs::symlink_metadata(&p_macos).is_ok()
                        || fs::symlink_metadata(&p_direct).is_ok();
                    if is_resource_bundle && !any_entry_exists {
                        None
                    } else {
                        bail!(
                            "bundle '{}' declares CFBundleExecutable '{}' in Info.plist, but no regular executable file exists in {} (bundle format unrecognized, invalid, or unsuitable)",
                            item_path.display(),
                            exec,
                            seal_root.display()
                        );
                    }
                }
            }
        }
        None => {
            if bundle_requires_main_executable(item_path) {
                bail!(
                    "bundle '{}' is missing a non-empty CFBundleExecutable in Info.plist (bundle format unrecognized, invalid, or unsuitable)",
                    item_path.display()
                );
            }
            None
        }
    };

    Ok(ValidatedBundle {
        seal_root,
        is_macos_layout,
        bundle_id,
        info_raw,
        info_rel,
        executable,
    })
}

/// Sign a single Apple bundle (`.app`, `.appex`, flat or macOS versioned `.framework`, or `.bundle`)
/// or standalone `.dylib` / Mach-O executable in pure Rust!
pub fn sign_single_item_pure(
    item_path: &Path,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
) -> Result<()> {
    sign_single_item_with_settings(
        item_path,
        team_id,
        entitlements,
        material,
        &SignSettings::default(),
    )
}

/// Fast incremental bundle re-sign when ONLY the bundle's main Mach-O executable changed while
/// every resource, Info.plist, and nested code item sealed in `_CodeSignature/CodeResources` is
/// byte-for-byte unchanged. Falls back cleanly to full `sign_single_item_pure` if
/// `_CodeSignature/CodeResources` is missing or the bundle is non-Mach-O.
pub fn sign_single_item_reusing_code_resources_pure(
    item_path: &Path,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
) -> Result<()> {
    let validated = validate_bundle_for_codesign(item_path)?;
    let existing_cr_path = validated.seal_root.join("_CodeSignature/CodeResources");
    if !existing_cr_path.is_file() {
        return sign_single_item_pure(item_path, team_id, entitlements, material);
    }
    let Some(exec) = validated.executable else {
        return sign_single_item_pure(item_path, team_id, entitlements, material);
    };
    if !matches!(exec.kind, BundleExecutableKind::MachO) {
        return sign_single_item_pure(item_path, team_id, entitlements, material);
    }
    let cr_xml = fs::read(&existing_cr_path)?;
    let default_stem = item_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("bundle")
        .to_string();
    let ident = if !validated.bundle_id.is_empty() {
        validated.bundle_id
    } else {
        default_stem
    };
    let exec_path = fs::canonicalize(&exec.path).unwrap_or(exec.path);
    sign_macho_file_with_settings(
        &exec_path,
        &PureSignOptions {
            identifier: ident,
            team_id: team_id.to_string(),
            entitlements,
            info_plist_bytes: Some(validated.info_raw),
            code_resources_bytes: Some(cr_xml),
            material: material.clone(),
        },
        &SignSettings::default(),
    )
}

/// Sign a single Apple bundle or Mach-O binary with explicit [`SignSettings`] (such as Hardened Runtime `0x20500`).
pub fn sign_single_item_with_settings(
    item_path: &Path,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<()> {
    sign_single_item_with_settings_in_root(
        item_path,
        None,
        team_id,
        entitlements,
        material,
        settings,
    )
}

fn sign_single_item_with_settings_in_root(
    item_path: &Path,
    enclosing_root: Option<&Path>,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<()> {
    if item_path.is_file() {
        // Keep the identifier of an existing real signature (codesign
        // `--preserve-metadata=identifier`); otherwise use codesign's default for a bare Mach-O.
        let raw = fs::read(item_path)
            .with_context(|| format!("reading Mach-O {}", item_path.display()))?;
        let ident = existing_signature_identifier(&raw)
            .unwrap_or_else(|| default_macho_identifier(item_path, &raw, material.is_adhoc()));
        return sign_macho_file_with_settings(
            item_path,
            &PureSignOptions {
                identifier: ident,
                team_id: team_id.to_string(),
                entitlements,
                info_plist_bytes: None,
                code_resources_bytes: None,
                material: material.clone(),
            },
            settings,
        );
    }

    let validated = validate_bundle_for_codesign(item_path)?;
    let seal_root = validated.seal_root;
    let is_macos_layout = validated.is_macos_layout;
    let info_raw = validated.info_raw;

    let default_stem = item_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("bundle")
        .to_string();

    let ident = if !validated.bundle_id.is_empty() {
        validated.bundle_id
    } else {
        default_stem
    };

    let cs_dir = seal_root.join("_CodeSignature");
    if cs_dir.exists() {
        fs::remove_dir_all(&cs_dir)?;
    }
    fs::create_dir_all(&cs_dir)?;

    let mut excluded_exec_rels = Vec::new();
    let resolved_exec = validated.executable.map(|exec| {
        excluded_exec_rels.push(exec.rel_path);
        let real_exec = fs::canonicalize(&exec.path).unwrap_or(exec.path);
        if let Ok(canon_root) = fs::canonicalize(&seal_root)
            && let Ok(real_rel) = real_exec.strip_prefix(&canon_root)
        {
            let s = real_rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !excluded_exec_rels.contains(&s) {
                excluded_exec_rels.push(s);
            }
        }
        (real_exec, exec.kind)
    });
    // For resource-only `.bundle` packages with no `CFBundleExecutable`, Apple `codesign`
    // treats `Info.plist` as the bundle's main executable (sealed by code slot 0 and excluded
    // from `CodeResources` `files` / `files2`).
    if resolved_exec.is_none() {
        excluded_exec_rels.push(validated.info_rel);
    }

    let confinement_root = enclosing_root
        .filter(|root| item_path.starts_with(root))
        .unwrap_or(item_path);
    let cr_xml = build_bundle_code_resources_xml(
        confinement_root,
        &seal_root,
        &excluded_exec_rels,
        is_macos_layout,
    )?;
    fs::write(cs_dir.join("CodeResources"), &cr_xml)?;

    match resolved_exec {
        Some((exec_path, BundleExecutableKind::MachO)) => {
            sign_macho_file_with_settings(
                &exec_path,
                &PureSignOptions {
                    identifier: ident,
                    team_id: team_id.to_string(),
                    entitlements,
                    info_plist_bytes: Some(info_raw),
                    code_resources_bytes: Some(cr_xml),
                    material: material.clone(),
                },
                settings,
            )?;
        }
        other => {
            // Detached `_CodeSignature/{CodeDirectory,CodeRequirements,CodeSignature}` bundle:
            // - `StaticArArchive`: `Format=bundle with generic`, hashing the full `ar` archive.
            // - `None` (resource-only `.bundle`): `Format=bundle`, hashing `Info.plist` as its
            //   single unpaged code slot (`pageSize = 0`, `nCodeSlots = 1`, `codeLimit = info.len()`),
            //   matching Apple `codesign` exactly.
            let code_bytes = match other {
                Some((exec_path, BundleExecutableKind::StaticArArchive)) => fs::read(&exec_path)
                    .with_context(|| {
                        format!(
                            "reading static archive framework binary {}",
                            exec_path.display()
                        )
                    })?,
                _ => info_raw.clone(),
            };
            let req_blob =
                build_requirements_blob(&ident, material.is_adhoc(), material.is_apple_issued());
            let special_hashes = [
                Sha256::digest(&info_raw).into(),
                Sha256::digest(&req_blob).into(),
                Sha256::digest(&cr_xml).into(),
            ];
            let cd = build_detached_code_directory(
                &code_bytes,
                &ident,
                team_id,
                material.is_adhoc(),
                settings.hardened_runtime,
                &special_hashes,
            );
            // Apple `BundleDiskRep` stores detached `_CodeSignature/CodeSignature` as raw CMS
            // SignedData DER bytes (or 0 bytes for ad-hoc), NOT wrapped in `CSMAGIC_BLOBWRAPPER`.
            let sig_bytes = match material {
                SigningMaterial::AdHoc => Vec::new(),
                SigningMaterial::Certificate {
                    certs_der,
                    private_key,
                    ..
                } => build_apple_cms_signature(&cd, certs_der, private_key)?,
            };
            fs::write(cs_dir.join("CodeDirectory"), &cd)?;
            fs::write(cs_dir.join("CodeRequirements"), &req_blob)?;
            fs::write(cs_dir.join("CodeSignature"), &sig_bytes)?;
        }
    }
    Ok(())
}

/// Recursively sign an entire `.app` tree (innermost `.dylib`/`.bundle`/`.framework`/`.appex` outward to root `.app`) in pure Rust!
pub fn sign_app_tree_pure(
    root_app: &Path,
    team_id: &str,
    entitlements_by_bundle: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
) -> Result<usize> {
    sign_app_tree_with_settings(
        root_app,
        team_id,
        entitlements_by_bundle,
        material,
        &SignSettings::default(),
    )
}

/// Recursively sign an entire `.app` tree with explicit [`SignSettings`] (such as macOS Hardened Runtime `0x20500`).
pub fn sign_app_tree_with_settings(
    root_app: &Path,
    team_id: &str,
    entitlements_by_bundle: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<usize> {
    sign_app_tree_impl(
        root_app,
        team_id,
        entitlements_by_bundle,
        material,
        settings,
        false,
    )
    .map(|r| r.signed_items)
}

/// Outcome of [`sign_app_tree_preserving_entitlements`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct TreeSignReport {
    pub signed_items: usize,
    /// Items with no explicit entitlements that kept the entitlements of their previous signature.
    pub preserved_entitlements: Vec<PathBuf>,
    /// Nested app, extension, XPC and system-extension bundles signed without any entitlements.
    pub nested_bundles_without_entitlements: Vec<PathBuf>,
}

/// Re-sign a whole `.app` tree the way `codesign --preserve-metadata=entitlements` re-signs each
/// item: an item listed in `explicit` gets those entitlements; every other item keeps the
/// entitlements of its current signature (none when it was unsigned or linker-signed). Nested
/// code therefore never silently loses its own entitlements (such as an extension's app group).
/// Use [`resolve_code_item`] to key `explicit` by a nested path or bundle identifier.
pub fn sign_app_tree_preserving_entitlements(
    root_app: &Path,
    team_id: &str,
    explicit: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<TreeSignReport> {
    sign_app_tree_impl(root_app, team_id, explicit, material, settings, true)
}

/// Every code item the tree signer signs under `root_app`, the root included: nested code
/// bundles and standalone Mach-O files (bundle main executables are part of their bundle).
pub fn code_items(root_app: &Path) -> Vec<PathBuf> {
    if root_app.is_file() {
        return vec![root_app.to_path_buf()];
    }
    let mut items = BTreeMap::new();
    items.insert(root_app.to_path_buf(), ());
    let mut main_executables = std::collections::BTreeSet::new();
    main_executables.extend(bundle_main_executable(root_app));
    discover_nested_signables(root_app, &mut items, &mut main_executables);
    // A bundle's main executable is signed together with its bundle (it carries the bundle's
    // Info.plist / CodeResources hashes), not as a separate standalone item.
    items.retain(|p, _| {
        !p.is_file() || fs::canonicalize(p).map_or(true, |c| !main_executables.contains(&c))
    });
    items.into_keys().collect()
}

fn bundle_identifier(bundle: &Path) -> Option<String> {
    let (seal_root, _) = resolve_bundle_seal_root(bundle).ok()?;
    let info = [
        seal_root.join("Info.plist"),
        seal_root.join("Resources/Info.plist"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    let (pl, _) = read_plist_preserving_format(&info).ok()?;
    Some(pl.get("CFBundleIdentifier")?.as_string()?.to_string())
}

/// Resolve `key` to one code item of `root_app` (see [`code_items`]): a path relative to the root
/// (`PlugIns/Share.appex`, `Contents/Helpers/agent`; `.` is the root), or the
/// `CFBundleIdentifier` of a bundle in the tree. Errors when nothing or more than one item matches.
pub fn resolve_code_item(root_app: &Path, key: &str) -> Result<PathBuf> {
    use std::path::Component;
    let items = code_items(root_app);
    let rel: PathBuf = Path::new(key)
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    if rel.as_os_str().is_empty() {
        return Ok(root_app.to_path_buf());
    }
    if let Some(p) = items
        .iter()
        .find(|p| p.strip_prefix(root_app).is_ok_and(|r| r == rel))
    {
        return Ok(p.clone());
    }
    let hits: Vec<&PathBuf> = items
        .iter()
        .filter(|p| p.is_dir() && bundle_identifier(p).as_deref() == Some(key))
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => bail!(
            "'{key}' names no code item in {}: give a nested code path relative to it (for example PlugIns/Share.appex or Contents/Helpers/tool) or the CFBundleIdentifier of a nested bundle",
            root_app.display()
        ),
        many => bail!(
            "bundle identifier '{key}' matches {} bundles in {}; give the nested path instead",
            many.len(),
            root_app.display()
        ),
    }
}

fn sign_app_tree_impl(
    root_app: &Path,
    team_id: &str,
    explicit: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
    preserve_existing: bool,
) -> Result<TreeSignReport> {
    let preserved = std::sync::Mutex::new(Vec::new());
    let unentitled = std::sync::Mutex::new(Vec::new());
    let entitlements_for = |p: &PathBuf| -> Option<Dictionary> {
        if let Some(d) = explicit.get(p) {
            return Some(d.clone());
        }
        if !preserve_existing {
            return None;
        }
        let kept = read_embedded_entitlements(p)?;
        preserved.lock().unwrap().push(p.clone());
        Some(kept)
    };
    let sign_one = |p: &PathBuf| -> Result<()> {
        let ent = entitlements_for(p);
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ent.is_none()
            && p.as_path() != root_app
            && matches!(ext, "app" | "appex" | "xpc" | "systemextension")
        {
            unentitled.lock().unwrap().push(p.clone());
        }
        sign_single_item_with_settings_in_root(p, Some(root_app), team_id, ent, material, settings)
    };

    let items = code_items(root_app);
    if root_app.is_file() {
        sign_one(&root_app.to_path_buf())?;
        return Ok(TreeSignReport {
            signed_items: 1,
            preserved_entitlements: preserved.into_inner().unwrap(),
            nested_bundles_without_entitlements: Vec::new(),
        });
    }
    if !root_app.is_dir() {
        bail!(
            "signing target does not exist or is neither a regular file nor a bundle directory: {}",
            root_app.display()
        );
    }

    // Validate every bundle directory up front so broken/partial bundles fail cleanly without
    // writing `_CodeSignature` files anywhere in the tree.
    for p in &items {
        if p.is_dir() {
            validate_bundle_for_codesign(p)?;
        }
    }

    let mut tiers: BTreeMap<usize, Vec<PathBuf>> = BTreeMap::new();
    for p in &items {
        tiers
            .entry(p.components().count())
            .or_default()
            .push(p.clone());
    }

    let mut total_signed = 0usize;
    for (_depth, tier_paths) in tiers.into_iter().rev() {
        total_signed += tier_paths.len();
        tier_paths.par_iter().try_for_each(sign_one)?;
    }

    // Self-check: every item we signed, and the whole tree from the root, must verify. This catches
    // nested code that escaped the seal ("a sealed resource is missing or invalid") before any
    // caller ships the bundle.
    items.par_iter().try_for_each(|p| -> Result<()> {
        verify::verify_signature_pure_with_enclosing_root(p, Some(root_app))
            .map(|_| ())
            .with_context(|| format!("post-sign self-check failed for '{}'", p.display()))
    })?;
    let mut preserved_entitlements = preserved.into_inner().unwrap();
    preserved_entitlements.sort();
    let mut nested_bundles_without_entitlements = unentitled.into_inner().unwrap();
    nested_bundles_without_entitlements.sort();
    Ok(TreeSignReport {
        signed_items: total_signed,
        preserved_entitlements,
        nested_bundles_without_entitlements,
    })
}

/// Collect nested code inside `dir`: code bundles (see [`is_code_bundle_dir`]) and Mach-O
/// executables / dylibs / loadable bundles found by magic (plus any `*.dylib`), so extension-less
/// helpers such as `Contents/MacOS/helper` or `Contents/Helpers/cli` are signed too. The main
/// executable of every discovered bundle is recorded in `main_executables`.
fn discover_nested_signables(
    dir: &Path,
    out: &mut BTreeMap<PathBuf, ()>,
    main_executables: &mut std::collections::BTreeSet<PathBuf>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if sm.is_file() {
            if ext == "dylib" || is_signable_macho_file(&p) {
                out.insert(p, ());
            }
            continue;
        }
        if ext == "dSYM" {
            continue;
        }
        if is_code_bundle_dir(&p) {
            out.insert(p.clone(), ());
            main_executables.extend(bundle_main_executable(&p));
        }
        discover_nested_signables(&p, out, main_executables);
    }
}

pub fn load_entitlements_plist_file(path: &Path) -> Result<Dictionary> {
    let (dict, _) = read_plist_preserving_format(path)?;
    Ok(dict)
}

pub fn write_entitlements_plist_file(path: &Path, dict: &Dictionary) -> Result<()> {
    write_plist_with_format(path, dict, PlistFormat::Xml)
}

#[cfg(test)]
mod tests;
