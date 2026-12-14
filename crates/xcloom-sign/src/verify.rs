use crate::bundle::{
    validate_bundle_for_codesign, BundleExecutableKind, ValidatedBundleExecutable,
};
use crate::der_cms::{
    verify_apple_cms_signature_with_chain_and_alternates, CmsSignatureCheck, CodeDirectoryHashType,
};
use crate::material::{
    SignatureVerifyReport, CSMAGIC_BLOBWRAPPER, CSSLOT_ALTERNATE_CODEDIRECTORIES,
    CSSLOT_ALTERNATE_CODEDIRECTORY_MAX, CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURESLOT, CS_ADHOC,
    CS_LINKER_SIGNED, CS_RUNTIME, CS_SECURITY_FLAGS_MASK,
};
use crate::seal::check_nested_code_seal;
use crate::slices::{preferred_slice_index, slice_cpu};
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::macho::{
    parse_macho_load_commands, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_CODEDIRECTORY,
    CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE,
    MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64,
};

/// Structured failure categories emitted by [`verify_signature_pure`] for Mach-O
/// linker-signed bundle seal omissions that callers may classify distinctly from
/// cryptographic tampering or digest mismatches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyErrorKind {
    MissingCodeSignature,
    MissingInfoPlistSeal,
    MissingCodeResources,
    MissingCodeResourcesSeal,
    NestedCodeItem,
}

impl VerifyErrorKind {
    /// `true` for the four Mach-O linker-signed bundle seal omissions emitted on unsigned or
    /// linker-signed simulator binaries (never tampered code pages, digest mismatches,
    /// broken detached resource bundles, or nested code item verification failures).
    pub fn is_simulator_linker_seal_omission(self) -> bool {
        matches!(
            self,
            Self::MissingCodeSignature
                | Self::MissingInfoPlistSeal
                | Self::MissingCodeResources
                | Self::MissingCodeResourcesSeal
        )
    }
}

/// Typed verification error returned by [`verify_signature_pure`] preserving the exact
/// human-readable diagnostic message alongside a structured [`VerifyErrorKind`].
#[derive(Debug)]
pub struct VerifyError {
    pub kind: VerifyErrorKind,
    pub message: String,
    source: Option<anyhow::Error>,
}

impl VerifyError {
    fn new(kind: VerifyErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
        }
    }

    fn with_source(
        kind: VerifyErrorKind,
        message: impl Into<String>,
        source: anyhow::Error,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            source: Some(source),
        }
    }
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e.as_ref() as &(dyn std::error::Error + 'static))
    }
}

/// Return the outermost [`VerifyErrorKind`] in `err`'s `anyhow::Error` chain.
///
/// Nested code item failures wrap their cause in [`VerifyErrorKind::NestedCodeItem`], so
/// walking the chain stops at the nested boundary and never misclassifies an unsigned or
/// linker-signed nested framework as a top-level simulator seal omission.
pub fn verify_error_kind(err: &anyhow::Error) -> Option<VerifyErrorKind> {
    err.chain()
        .find_map(|c| c.downcast_ref::<VerifyError>().map(|e| e.kind))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Aggregated Apple-chain & RFC 3161 timestamp verdict across all CMS signatures of one verified item.
struct ChainAggregate {
    trusted: bool,
    path: Vec<String>,
    error: Option<String>,
    seen: bool,
    has_timestamp: bool,
    ts_verified: bool,
    ts_apple_trusted: bool,
    ts_error: Option<String>,
    signer_cert_sha256: Option<String>,
    slice_signer_cert_sha256s: Vec<String>,
}

struct ChainSummary {
    apple_chain_trusted: bool,
    apple_chain: Vec<String>,
    apple_chain_error: Option<String>,
    has_timestamp: bool,
    timestamp_verified: Option<bool>,
    timestamp_apple_chain_trusted: Option<bool>,
    timestamp_error: Option<String>,
    signer_cert_sha256: Option<String>,
    slice_signer_cert_sha256s: Vec<String>,
}

impl ChainAggregate {
    fn new() -> Self {
        Self {
            trusted: true,
            path: Vec::new(),
            error: None,
            seen: false,
            has_timestamp: false,
            ts_verified: true,
            ts_apple_trusted: true,
            ts_error: None,
            signer_cert_sha256: None,
            slice_signer_cert_sha256s: Vec::new(),
        }
    }

    fn add(&mut self, check: CmsSignatureCheck) -> usize {
        if !self.seen {
            self.path = check.apple_chain.clone();
            self.signer_cert_sha256 = check.signer_cert_sha256.clone();
        }
        if let Some(fp) = check.signer_cert_sha256
            && !self.slice_signer_cert_sha256s.contains(&fp)
        {
            self.slice_signer_cert_sha256s.push(fp);
        }
        self.seen = true;
        self.trusted &= check.apple_chain_trusted;
        if self.error.is_none() {
            self.error = check.apple_chain_error;
        }
        if check.has_timestamp {
            self.has_timestamp = true;
            self.ts_verified &= check.timestamp_verified.unwrap_or(false);
            self.ts_apple_trusted &= check.timestamp_apple_chain_trusted.unwrap_or(false);
            if self.ts_error.is_none() {
                self.ts_error = check.timestamp_error;
            }
        }
        check.certs
    }

    fn finish(self) -> ChainSummary {
        if !self.seen {
            return ChainSummary {
                apple_chain_trusted: false,
                apple_chain: Vec::new(),
                apple_chain_error: Some(
                    "no CMS signature (ad-hoc): not signed by an Apple-issued certificate".into(),
                ),
                has_timestamp: false,
                timestamp_verified: None,
                timestamp_apple_chain_trusted: None,
                timestamp_error: None,
                signer_cert_sha256: None,
                slice_signer_cert_sha256s: Vec::new(),
            };
        }
        let (apple_chain_trusted, apple_chain, apple_chain_error) = if self.trusted {
            (true, self.path, None)
        } else {
            (false, Vec::new(), self.error)
        };
        let (timestamp_verified, timestamp_apple_chain_trusted, timestamp_error) =
            if self.has_timestamp {
                (
                    Some(self.ts_verified),
                    Some(self.ts_apple_trusted),
                    if self.ts_apple_trusted {
                        None
                    } else {
                        self.ts_error
                    },
                )
            } else {
                (None, None, None)
            };
        ChainSummary {
            apple_chain_trusted,
            apple_chain,
            apple_chain_error,
            has_timestamp: self.has_timestamp,
            timestamp_verified,
            timestamp_apple_chain_trusted,
            timestamp_error,
            signer_cert_sha256: self.signer_cert_sha256,
            slice_signer_cert_sha256s: self.slice_signer_cert_sha256s,
        }
    }
}

fn validate_sealed_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') || rel.contains('\\') {
        bail!("invalid non-relative CodeResources entry path: '{rel}'");
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("path traversal segment forbidden in CodeResources entry: '{rel}'");
        }
    }
    Ok(())
}

fn resolve_sealed_path_no_symlink_parents(seal_root: &Path, rel: &str) -> Result<PathBuf> {
    validate_sealed_rel_path(rel)?;
    let parts: Vec<&str> = rel.split('/').collect();
    let mut cur = seal_root.to_path_buf();
    for &parent_seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(parent_seg);
        if let Ok(sm) = fs::symlink_metadata(&cur)
            && sm.file_type().is_symlink()
        {
            bail!("intermediate directory symlink forbidden in sealed path: {rel}");
        }
    }
    if let Some(&leaf) = parts.last() {
        cur.push(leaf);
    }
    Ok(cur)
}

fn validate_confined_symlink_target(
    bundle_root: &Path,
    seal_root: &Path,
    rel: &str,
    target: &str,
) -> Result<()> {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\0')
        || target.contains('\\')
    {
        bail!("sealed symlink '{rel}' points to forbidden target '{target}'");
    }
    let mut depth_stack: Vec<&str> = Vec::new();
    if let Ok(seal_sub) = seal_root.strip_prefix(bundle_root) {
        for c in seal_sub.components() {
            if let std::path::Component::Normal(os) = c
                && let Some(s) = os.to_str()
            {
                depth_stack.push(s);
            }
        }
    }
    let rel_parts: Vec<&str> = rel.split('/').collect();
    for &seg in &rel_parts[..rel_parts.len().saturating_sub(1)] {
        depth_stack.push(seg);
    }
    for t_seg in target.split('/') {
        match t_seg {
            "" | "." => {}
            ".." => {
                if depth_stack.pop().is_none() {
                    bail!("sealed symlink '{rel}' -> '{target}' escapes bundle root");
                }
            }
            other => depth_stack.push(other),
        }
    }
    Ok(())
}

fn scan_for_unsealed_bundle_entries(
    seal_root: &Path,
    cur_dir: &Path,
    exec_rel: Option<&str>,
    files2: &Dictionary,
) -> Result<()> {
    for entry in fs::read_dir(cur_dir).with_context(|| format!("scanning {}", cur_dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        let sm = fs::symlink_metadata(&p)?;
        let rel = p
            .strip_prefix(seal_root)?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");

        if rel == "_CodeSignature" {
            if sm.file_type().is_symlink() || !sm.is_dir() {
                bail!("_CodeSignature must be a real directory");
            }
            for cs_entry in fs::read_dir(&p)? {
                let cs_p = cs_entry?.path();
                let cs_name = cs_p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(
                    cs_name,
                    "CodeResources"
                        | "CodeDirectory"
                        | "CodeRequirements"
                        | "CodeRequirements-1"
                        | "CodeSignature"
                ) {
                    bail!("unexpected unsealed file inside _CodeSignature: {cs_name}");
                }
            }
            continue;
        }

        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == ".DS_Store" || (fname == "locversion.plist" && rel.contains(".lproj/")) {
            continue;
        }
        if rel == "Info.plist" || rel == "PkgInfo" {
            if sm.file_type().is_symlink() {
                bail!("bundle {rel} must not be a symlink");
            }
            continue;
        }
        if exec_rel == Some(rel.as_str()) {
            if sm.file_type().is_symlink() {
                bail!("bundle executable {rel} must not be a symlink");
            }
            continue;
        }

        let f2_dict = files2.get(&rel).and_then(|v| v.as_dictionary());
        if sm.file_type().is_symlink() {
            if f2_dict.and_then(|d| d.get("symlink")).is_none() {
                bail!("unsealed symlink added to bundle after signing: {rel}");
            }
            continue;
        }
        if sm.is_dir() {
            if f2_dict.and_then(|d| d.get("cdhash")).is_some() {
                // Nested code bundle is sealed via `cdhash` and verified recursively in `verify_sealed_resources`.
                continue;
            }
            scan_for_unsealed_bundle_entries(seal_root, &p, exec_rel, files2)?;
        } else if sm.is_file() {
            let is_sealed = f2_dict
                .map(|d| d.contains_key("hash2") || d.contains_key("cdhash"))
                .unwrap_or(false);
            if !is_sealed {
                bail!("unsealed file added to bundle after signing: {rel}");
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_sealed_resources(
    bundle_root: &Path,
    seal_root: &Path,
    exec_rel: Option<&str>,
    cr: &[u8],
) -> Result<()> {
    let cr_val =
        plist::from_bytes::<Value>(cr).context("malformed _CodeSignature/CodeResources plist")?;
    let cr_dict = cr_val
        .into_dictionary()
        .ok_or_else(|| anyhow::anyhow!("_CodeSignature/CodeResources root must be a dictionary"))?;
    let files2 = cr_dict
        .get("files2")
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| {
            anyhow::anyhow!("_CodeSignature/CodeResources missing 'files2' dictionary")
        })?;

    for (rel, entry_val) in files2 {
        let ed = entry_val.as_dictionary().ok_or_else(|| {
            anyhow::anyhow!("malformed non-dictionary entry in CodeResources files2 for '{rel}'")
        })?;
        let full_p = resolve_sealed_path_no_symlink_parents(seal_root, rel)?;
        let is_opt = ed
            .get("optional")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        if let Some(expected_h2) = ed.get("hash2").and_then(|v| v.as_data()) {
            let Ok(sm) = fs::symlink_metadata(&full_p) else {
                if !is_opt {
                    bail!("sealed bundle resource missing: {rel}");
                }
                continue;
            };
            if sm.file_type().is_symlink() || !sm.is_file() {
                bail!("sealed bundle resource replaced with non-regular file or symlink: {rel}");
            }
            let actual_h2: [u8; 32] = Sha256::digest(&fs::read(&full_p)?).into();
            if actual_h2.as_slice() != expected_h2 {
                bail!("sealed bundle resource modified after signing: {rel}");
            }
        } else if let Some(expected_sym) = ed.get("symlink").and_then(|v| v.as_string()) {
            validate_confined_symlink_target(bundle_root, seal_root, rel, expected_sym)?;
            let Ok(actual_sym) = fs::read_link(&full_p) else {
                if !is_opt {
                    bail!("sealed bundle symlink missing: {rel}");
                }
                continue;
            };
            let actual_str = actual_sym.to_string_lossy();
            validate_confined_symlink_target(bundle_root, seal_root, rel, &actual_str)?;
            if actual_str != expected_sym {
                bail!("sealed bundle symlink target modified: {rel}");
            }
        } else if let Some(expected_cdhash) = ed.get("cdhash").and_then(|v| v.as_data()) {
            let Ok(sm) = fs::symlink_metadata(&full_p) else {
                if !is_opt {
                    bail!("sealed nested bundle missing: {rel}");
                }
                continue;
            };
            if sm.file_type().is_symlink() {
                bail!("sealed nested code item replaced with symlink: {rel}");
            }
            let nested_rep = verify_signature_pure_with_enclosing_root(&full_p, Some(bundle_root))
                .map_err(|err| {
                    anyhow::Error::new(VerifyError::with_source(
                        VerifyErrorKind::NestedCodeItem,
                        format!("verifying nested code item {rel}"),
                        err,
                    ))
                })?;
            let slice_hashes: Vec<Vec<u8>> = nested_rep
                .slice_cdhashes
                .iter()
                .map(|h| hex::decode(h).unwrap_or_default())
                .collect();
            check_nested_code_seal(
                rel,
                expected_cdhash,
                ed.get("requirement").and_then(|v| v.as_string()),
                &slice_hashes,
            )?;
        } else {
            bail!("CodeResources files2 entry '{rel}' lacks hash2, symlink, or cdhash");
        }
    }

    scan_for_unsealed_bundle_entries(seal_root, seal_root, exec_rel, files2)?;
    Ok(())
}

fn special_slot_nonzero(
    cd: &[u8],
    hash_off: usize,
    n_special: usize,
    slot_num: usize,
    hash_size: usize,
) -> Option<&[u8]> {
    if slot_num == 0
        || hash_size == 0
        || n_special < slot_num
        || hash_off < slot_num.saturating_mul(hash_size)
    {
        return None;
    }
    let start = hash_off - slot_num * hash_size;
    let slice = &cd[start..start + hash_size];
    if slice.iter().all(|&b| b == 0) {
        None
    } else {
        Some(slice)
    }
}

struct VerifiedCodeDirectory<'a> {
    hash_type: CodeDirectoryHashType,
    cd_bytes: &'a [u8],
    cd_hash: Vec<u8>,
    ident: String,
    team_id: String,
    cd_ver: u32,
    flags: u32,
    n_code: usize,
    rt_packed: u32,
    has_ent: bool,
    has_der_ent: bool,
}

#[allow(clippy::too_many_arguments)]
fn verify_macho_code_directory<'a>(
    cd: &'a [u8],
    slot_label: &str,
    slice: &[u8],
    slice_idx: usize,
    cs_off: usize,
    info_bytes: Option<&[u8]>,
    req_blob: Option<&[u8]>,
    has_seal_root: bool,
    cr_bytes: Option<&[u8]>,
    ent_blob: Option<&[u8]>,
    der_ent_blob: Option<&[u8]>,
) -> Result<VerifiedCodeDirectory<'a>> {
    if cd.len() < 44 || u32::from_be_bytes(cd[0..4].try_into().unwrap()) != CSMAGIC_CODEDIRECTORY {
        bail!("invalid {slot_label} CodeDirectory header in slice {slice_idx}");
    }
    let hash_type = CodeDirectoryHashType::from_header(cd[36], cd[37])
        .map_err(|e| anyhow::anyhow!("{e} in {slot_label} CodeDirectory of slice {slice_idx}"))?;
    let hsize = hash_type.hash_len();
    let cd_ver = u32::from_be_bytes(cd[8..12].try_into().unwrap());
    let flags = u32::from_be_bytes(cd[12..16].try_into().unwrap());
    let hash_off = u32::from_be_bytes(cd[16..20].try_into().unwrap()) as usize;
    let ident_off = u32::from_be_bytes(cd[20..24].try_into().unwrap()) as usize;
    let n_special = u32::from_be_bytes(cd[24..28].try_into().unwrap()) as usize;
    let n_code = u32::from_be_bytes(cd[28..32].try_into().unwrap()) as usize;
    let code_limit_32 = u32::from_be_bytes(cd[32..36].try_into().unwrap()) as usize;
    let page_shift = cd[39];
    let team_off = if cd_ver >= 0x20200 && cd.len() >= 52 {
        u32::from_be_bytes(cd[48..52].try_into().unwrap()) as usize
    } else {
        0
    };
    let code_limit_64 = if cd_ver >= 0x20300 && cd.len() >= 64 {
        u64::from_be_bytes(cd[56..64].try_into().unwrap()) as usize
    } else {
        0
    };
    let code_limit = if code_limit_64 > 0 {
        code_limit_64
    } else {
        code_limit_32
    };
    if ident_off >= cd.len()
        || code_limit > slice.len()
        || hash_off < n_special.saturating_mul(hsize)
        || hash_off.saturating_add(n_code.saturating_mul(hsize)) > cd.len()
    {
        bail!("corrupt {slot_label} CodeDirectory layout in slice {slice_idx}");
    }
    if code_limit != cs_off {
        bail!(
            "{slot_label} CodeDirectory code_limit ({code_limit}) does not cover LC_CODE_SIGNATURE offset ({cs_off}) in slice {slice_idx}"
        );
    }

    let ident = cd[ident_off..]
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("")
        .to_string();
    let team_id = if team_off > 0 && team_off < cd.len() {
        cd[team_off..]
            .split(|&b| b == 0)
            .next()
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };

    if page_shift > 30 {
        bail!("invalid {slot_label} CodeDirectory page_shift {page_shift} (> 30) in slice {slice_idx}");
    }
    let page_sz = if page_shift == 0 {
        code_limit.max(1)
    } else {
        1usize << page_shift
    };
    let expected_n_code = code_limit.div_ceil(page_sz);
    if n_code == 0 || n_code != expected_n_code {
        bail!(
            "{slot_label} CodeDirectory n_code={n_code} mismatches expected {expected_n_code} (exceeds code_limit {code_limit} / page_sz {page_sz}) in slice {slice_idx}"
        );
    }
    for idx in 0..n_code {
        let start = idx.checked_mul(page_sz).ok_or_else(|| {
            anyhow::anyhow!("code page {idx} offset overflow in slice {slice_idx}")
        })?;
        if start >= code_limit {
            bail!(
                "code page {idx} offset {start} exceeds code_limit {code_limit} in slice {slice_idx}"
            );
        }
        let end = start.saturating_add(page_sz).min(code_limit);
        let actual = hash_type.digest(&slice[start..end]);
        let expected = &cd[hash_off + idx * hsize..hash_off + (idx + 1) * hsize];
        if actual.as_slice() != expected {
            bail!(
                "code page {idx} {} mismatch ({start}..{end}) in {slot_label} CodeDirectory of slice {slice_idx}",
                hash_type.name()
            );
        }
    }

    // Slot -1: Info.plist (mandatory & non-zero whenever verifying a bundle with Info.plist)
    if let Some(ib) = info_bytes {
        let Some(expected) = special_slot_nonzero(cd, hash_off, n_special, 1, hsize) else {
            return Err(VerifyError::new(
                VerifyErrorKind::MissingInfoPlistSeal,
                format!(
                    "{slot_label} CodeDirectory missing non-zero special slot -1 for bundle Info.plist in slice {slice_idx}"
                ),
            )
            .into());
        };
        let digest = hash_type.digest(ib);
        if digest.as_slice() != expected {
            bail!(
                "Info.plist {} mismatch against special slot -1 in {slot_label} CodeDirectory",
                hash_type.name()
            );
        }
    }

    // Slot -2: Requirements
    match (
        req_blob,
        special_slot_nonzero(cd, hash_off, n_special, 2, hsize),
    ) {
        (Some(rb), Some(expected)) => {
            let digest = hash_type.digest(rb);
            if digest.as_slice() != expected {
                bail!(
                    "Requirements {} mismatch against special slot -2 in {slot_label} CodeDirectory",
                    hash_type.name()
                );
            }
        }
        (Some(_), None) => {
            bail!(
                "CS_SuperBlob Requirements blob is unbound by special slot -2 in {slot_label} CodeDirectory of slice {slice_idx}"
            );
        }
        (None, Some(_)) => {
            bail!(
                "{slot_label} CodeDirectory special slot -2 requires CSSLOT_REQUIREMENTS blob in slice {slice_idx}"
            );
        }
        (None, None) => {}
    }

    // Slot -3: CodeResources (mandatory & non-zero whenever verifying any bundle directory)
    if has_seal_root {
        let Some(cr) = cr_bytes else {
            return Err(VerifyError::new(
                VerifyErrorKind::MissingCodeResources,
                "signed bundle missing _CodeSignature/CodeResources",
            )
            .into());
        };
        let Some(expected) = special_slot_nonzero(cd, hash_off, n_special, 3, hsize) else {
            return Err(VerifyError::new(
                VerifyErrorKind::MissingCodeResourcesSeal,
                format!(
                    "{slot_label} CodeDirectory missing non-zero special slot -3 for CodeResources in slice {slice_idx}"
                ),
            )
            .into());
        };
        let digest = hash_type.digest(cr);
        if digest.as_slice() != expected {
            bail!(
                "CodeResources {} mismatch against special slot -3 in {slot_label} CodeDirectory",
                hash_type.name()
            );
        }
    }

    // Slot -5: XML Entitlements (`0xfade7171`)
    let verified_has_ent = match (
        ent_blob,
        special_slot_nonzero(cd, hash_off, n_special, 5, hsize),
    ) {
        (Some(eb), Some(expected)) => {
            if u32::from_be_bytes(eb[0..4].try_into().unwrap()) != CSMAGIC_EMBEDDED_ENTITLEMENTS {
                bail!("invalid CSSLOT_ENTITLEMENTS magic in slice {slice_idx}");
            }
            let digest = hash_type.digest(eb);
            if digest.as_slice() != expected {
                bail!(
                    "Entitlements XML {} mismatch against special slot -5 in {slot_label} CodeDirectory",
                    hash_type.name()
                );
            }
            true
        }
        (Some(_), None) => {
            bail!(
                "CS_SuperBlob XML Entitlements blob is unbound by special slot -5 in {slot_label} CodeDirectory of slice {slice_idx}"
            );
        }
        (None, Some(_)) => {
            bail!(
                "{slot_label} CodeDirectory special slot -5 requires CSSLOT_ENTITLEMENTS blob in slice {slice_idx}"
            );
        }
        (None, None) => false,
    };

    // Slot -7: DER Entitlements (`0xfade7172`)
    let verified_has_der_ent = match (
        der_ent_blob,
        special_slot_nonzero(cd, hash_off, n_special, 7, hsize),
    ) {
        (Some(deb), Some(expected)) => {
            if u32::from_be_bytes(deb[0..4].try_into().unwrap())
                != CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
            {
                bail!("invalid CSSLOT_DER_ENTITLEMENTS magic in slice {slice_idx}");
            }
            let digest = hash_type.digest(deb);
            if digest.as_slice() != expected {
                bail!(
                    "DER Entitlements {} mismatch against special slot -7 in {slot_label} CodeDirectory",
                    hash_type.name()
                );
            }
            true
        }
        (Some(_), None) => {
            bail!(
                "CS_SuperBlob DER Entitlements blob is unbound by special slot -7 in {slot_label} CodeDirectory of slice {slice_idx}"
            );
        }
        (None, Some(_)) => {
            bail!(
                "{slot_label} CodeDirectory special slot -7 requires CSSLOT_DER_ENTITLEMENTS blob in slice {slice_idx}"
            );
        }
        (None, None) => false,
    };

    let rt_packed = if cd_ver >= 0x20500 && cd.len() >= 92 {
        u32::from_be_bytes(cd[88..92].try_into().unwrap())
    } else {
        0
    };
    let cd_hash = hash_type.digest(cd);

    Ok(VerifiedCodeDirectory {
        hash_type,
        cd_bytes: cd,
        cd_hash,
        ident,
        team_id,
        cd_ver,
        flags,
        n_code,
        rt_packed,
        has_ent: verified_has_ent,
        has_der_ent: verified_has_der_ent,
    })
}

/// Non-Mach-O bundle signed via detached `_CodeSignature/{CodeDirectory,CodeRequirements,CodeResources,CodeSignature}`:
/// either a `.framework` carrying a BSD `ar` static archive (`StaticArArchive`) or a resource-only
/// `.bundle` (`None`).
fn verify_detached_bundle_signature(
    path: &Path,
    confinement_root: &Path,
    seal_root: &Path,
    info_raw: Vec<u8>,
    cr: Option<Vec<u8>>,
    detached_exec: Option<ValidatedBundleExecutable>,
) -> Result<SignatureVerifyReport> {
    let (static_exec_path, static_exec_rel) = match detached_exec {
        Some(ValidatedBundleExecutable {
            path: ep,
            rel_path: exec_rel,
            kind: BundleExecutableKind::StaticArArchive,
        }) => (Some(ep), Some(exec_rel)),
        _ => (None, None),
    };
    let cd_p = seal_root.join("_CodeSignature").join("CodeDirectory");
    if !cd_p.is_file() {
        bail!(
            "bundle missing Mach-O executable and _CodeSignature/CodeDirectory: {}",
            seal_root.display()
        );
    }
    let cd = fs::read(&cd_p)?;
    if cd.len() < 44 || u32::from_be_bytes(cd[0..4].try_into().unwrap()) != CSMAGIC_CODEDIRECTORY {
        bail!(
            "invalid _CodeSignature/CodeDirectory in {}",
            seal_root.display()
        );
    }
    let hash_type = CodeDirectoryHashType::from_header(cd[36], cd[37])
        .map_err(|e| anyhow::anyhow!("{e} in {}", seal_root.display()))?;
    let hsize = hash_type.hash_len();
    let cd_ver = u32::from_be_bytes(cd[8..12].try_into().unwrap());
    let flags = u32::from_be_bytes(cd[12..16].try_into().unwrap());
    let hash_off = u32::from_be_bytes(cd[16..20].try_into().unwrap()) as usize;
    let ident_off = u32::from_be_bytes(cd[20..24].try_into().unwrap()) as usize;
    let n_special = u32::from_be_bytes(cd[24..28].try_into().unwrap()) as usize;
    let n_code = u32::from_be_bytes(cd[28..32].try_into().unwrap()) as usize;
    let code_limit_32 = u32::from_be_bytes(cd[32..36].try_into().unwrap()) as usize;
    let page_shift = cd[39];
    let team_off = if cd_ver >= 0x20200 && cd.len() >= 52 {
        u32::from_be_bytes(cd[48..52].try_into().unwrap()) as usize
    } else {
        0
    };
    let code_limit_64 = if cd_ver >= 0x20300 && cd.len() >= 64 {
        u64::from_be_bytes(cd[56..64].try_into().unwrap()) as usize
    } else {
        0
    };
    let code_limit = if code_limit_64 > 0 {
        code_limit_64
    } else {
        code_limit_32
    };
    if ident_off >= cd.len()
        || hash_off > cd.len()
        || hash_off < n_special.saturating_mul(hsize)
        || hash_off.saturating_add(n_code.saturating_mul(hsize)) > cd.len()
    {
        bail!("corrupt CodeDirectory offsets in {}", seal_root.display());
    }
    let ident = cd[ident_off..]
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("")
        .to_string();
    let team_id = if team_off > 0 && team_off < cd.len() {
        cd[team_off..]
            .split(|&b| b == 0)
            .next()
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };

    // Both static `ar` frameworks (hashing the archive) and resource-only `.bundle`
    // packages (hashing `Info.plist`) must carry >= 1 valid code slot matching Apple
    // `codesign --verify --strict`; `n_code == 0` is always rejected.
    let (expected_code_bytes, code_label): (Vec<u8>, &str) =
        if let Some(ref exec_path) = static_exec_path {
            let bytes = fs::read(exec_path).with_context(|| {
                format!(
                    "reading static archive framework binary {}",
                    exec_path.display()
                )
            })?;
            (bytes, "static archive")
        } else {
            (info_raw.clone(), "resource bundle Info.plist")
        };
    if expected_code_bytes.is_empty() || code_limit != expected_code_bytes.len() {
        bail!(
            "CodeDirectory code_limit ({code_limit}) mismatches {code_label} size ({}) in {}",
            expected_code_bytes.len(),
            seal_root.display()
        );
    }
    if page_shift > 30 {
        bail!(
            "invalid CodeDirectory page_shift {page_shift} (> 30) in {}",
            seal_root.display()
        );
    }
    let page_sz = if page_shift == 0 {
        code_limit.max(1)
    } else {
        1usize << page_shift
    };
    let expected_n_code = code_limit.div_ceil(page_sz);
    if n_code == 0 || n_code != expected_n_code {
        bail!(
            "CodeDirectory n_code={n_code} mismatches expected {expected_n_code} for {code_label} in {}",
            seal_root.display()
        );
    }
    for idx in 0..n_code {
        let start = idx.checked_mul(page_sz).ok_or_else(|| {
            anyhow::anyhow!("code page {idx} offset overflow in {}", seal_root.display())
        })?;
        let end = start.saturating_add(page_sz).min(code_limit);
        let actual = hash_type.digest(&expected_code_bytes[start..end]);
        let expected = &cd[hash_off + idx * hsize..hash_off + (idx + 1) * hsize];
        if actual.as_slice() != expected {
            bail!(
                "{code_label} code slot {idx} {} mismatch ({start}..{end}) in {}",
                hash_type.name(),
                seal_root.display()
            );
        }
    }
    let code_slots_verified = n_code;

    let Some(expected_info) = special_slot_nonzero(&cd, hash_off, n_special, 1, hsize) else {
        bail!("resource bundle CodeDirectory missing special slot -1 for Info.plist");
    };
    let info_digest = hash_type.digest(&info_raw);
    if info_digest.as_slice() != expected_info {
        bail!(
            "Info.plist {} mismatch against special slot -1",
            hash_type.name()
        );
    }
    let req_p = seal_root.join("_CodeSignature").join("CodeRequirements");
    let mut req_bytes_opt = None;
    if let Some(expected_req) = special_slot_nonzero(&cd, hash_off, n_special, 2, hsize) {
        if !req_p.is_file() {
            bail!("resource bundle missing _CodeSignature/CodeRequirements bound by slot -2");
        }
        let req_bytes = fs::read(&req_p)?;
        let digest = hash_type.digest(&req_bytes);
        if digest.as_slice() != expected_req {
            bail!(
                "Requirements {} mismatch against special slot -2",
                hash_type.name()
            );
        }
        req_bytes_opt = Some(req_bytes);
    } else if req_p.is_file() {
        bail!("resource bundle _CodeSignature/CodeRequirements is unbound by special slot -2");
    }
    let Some(ref cr_b) = cr else {
        bail!("resource bundle missing _CodeSignature/CodeResources");
    };
    let Some(expected_cr) = special_slot_nonzero(&cd, hash_off, n_special, 3, hsize) else {
        bail!("resource bundle CodeDirectory missing special slot -3 for CodeResources");
    };
    let cr_digest = hash_type.digest(cr_b);
    if cr_digest.as_slice() != expected_cr {
        bail!(
            "CodeResources {} mismatch against special slot -3",
            hash_type.name()
        );
    }
    verify_sealed_resources(
        confinement_root,
        seal_root,
        static_exec_rel.as_deref(),
        cr_b,
    )?;

    let apple_generic_anchor = req_bytes_opt
        .as_deref()
        .map(|rb| {
            rb.len() >= 40
                && u32::from_be_bytes(rb[32..36].try_into().unwrap()) == 6
                && u32::from_be_bytes(rb[36..40].try_into().unwrap()) == 15
        })
        .unwrap_or(false);

    let sig_p = seal_root.join("_CodeSignature").join("CodeSignature");
    let is_adhoc = (flags & (CS_ADHOC | CS_LINKER_SIGNED)) != 0;
    let mut cms_certs = 0usize;
    let mut has_cms = false;
    let mut chain = ChainAggregate::new();
    if sig_p.is_file() {
        let sw = fs::read(&sig_p)?;
        let cms_slice = if sw.is_empty() {
            None
        } else if sw.len() >= 8
            && u32::from_be_bytes(sw[0..4].try_into().unwrap()) == CSMAGIC_BLOBWRAPPER
        {
            (sw.len() > 8).then_some(&sw[8..])
        } else {
            Some(sw.as_slice())
        };
        if let Some(cms_der) = cms_slice {
            has_cms = true;
            cms_certs = chain.add(verify_apple_cms_signature_with_chain_and_alternates(
                cms_der,
                &cd,
                Some(hash_type),
                &[],
                unix_now(),
            )?);
        }
    }
    let summary = chain.finish();
    if !is_adhoc && !has_cms {
        bail!("non-adhoc resource bundle missing CMS signature");
    }
    let rt_packed = if cd_ver >= 0x20500 && cd.len() >= 92 {
        u32::from_be_bytes(cd[88..92].try_into().unwrap())
    } else {
        0
    };
    let cd_digest = hash_type.digest(&cd);
    Ok(SignatureVerifyReport {
        path: path.display().to_string(),
        valid: true,
        identifier: ident,
        team_id,
        adhoc: is_adhoc,
        hardened_runtime: (flags & CS_RUNTIME) != 0,
        code_directory_version: cd_ver,
        runtime_version_packed: rt_packed,
        apple_generic_anchor,
        has_cms,
        cms_certs_verified: cms_certs,
        has_entitlements: false,
        has_der_entitlements: false,
        code_slots_verified,
        cdhash_sha256: hex::encode(&cd_digest),
        slice_cdhashes: vec![hex::encode(cd_digest)],
        apple_chain_trusted: summary.apple_chain_trusted,
        apple_chain: summary.apple_chain,
        apple_chain_error: summary.apple_chain_error,
        has_timestamp: summary.has_timestamp,
        timestamp_verified: summary.timestamp_verified,
        timestamp_apple_chain_trusted: summary.timestamp_apple_chain_trusted,
        timestamp_error: summary.timestamp_error,
        signer_cert_sha256: summary.signer_cert_sha256,
        slice_signer_cert_sha256s: summary.slice_signer_cert_sha256s,
    })
}

fn split_macho_slices<'a>(raw: &'a [u8], macho_path: &Path) -> Result<Vec<&'a [u8]>> {
    let fat_magic = if raw.len() >= 8 {
        Some(u32::from_be_bytes(raw[0..4].try_into().unwrap()))
    } else {
        None
    };
    match fat_magic {
        Some(FAT_MAGIC) => {
            let nfat = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
            if nfat == 0 || 8usize.saturating_add(nfat.saturating_mul(20)) > raw.len() {
                bail!("invalid Universal Fat header in {}", macho_path.display());
            }
            let mut out = Vec::with_capacity(nfat);
            for i in 0..nfat {
                let p = 8 + i * 20;
                let off = u32::from_be_bytes(raw[p + 8..p + 12].try_into().unwrap()) as usize;
                let sz = u32::from_be_bytes(raw[p + 12..p + 16].try_into().unwrap()) as usize;
                let end = off
                    .checked_add(sz)
                    .ok_or_else(|| anyhow::anyhow!("Fat slice {i} offset overflow"))?;
                if sz == 0 || end > raw.len() {
                    bail!("Fat slice {i} out of bounds in {}", macho_path.display());
                }
                out.push(&raw[off..end]);
            }
            Ok(out)
        }
        Some(FAT_MAGIC_64) => {
            let nfat = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
            if nfat == 0 || 8usize.saturating_add(nfat.saturating_mul(32)) > raw.len() {
                bail!(
                    "invalid Universal Fat-64 header in {}",
                    macho_path.display()
                );
            }
            let mut out = Vec::with_capacity(nfat);
            for i in 0..nfat {
                let p = 8 + i * 32;
                let off_u64 = u64::from_be_bytes(raw[p + 8..p + 16].try_into().unwrap());
                let sz_u64 = u64::from_be_bytes(raw[p + 16..p + 24].try_into().unwrap());
                let off = usize::try_from(off_u64)
                    .map_err(|_| anyhow::anyhow!("Fat-64 slice {i} offset overflow"))?;
                let sz = usize::try_from(sz_u64)
                    .map_err(|_| anyhow::anyhow!("Fat-64 slice {i} size overflow"))?;
                let end = off
                    .checked_add(sz)
                    .ok_or_else(|| anyhow::anyhow!("Fat-64 slice {i} range overflow"))?;
                if sz == 0 || end > raw.len() {
                    bail!("Fat-64 slice {i} out of bounds in {}", macho_path.display());
                }
                out.push(&raw[off..end]);
            }
            Ok(out)
        }
        _ => Ok(vec![raw]),
    }
}

struct ParsedSuperBlob<'a> {
    cs_off: usize,
    cd_blob: &'a [u8],
    alt_cd_blobs: Vec<(u32, &'a [u8])>,
    req_blob: Option<&'a [u8]>,
    ent_blob: Option<&'a [u8]>,
    der_ent_blob: Option<&'a [u8]>,
    cms_payload: Option<&'a [u8]>,
}

fn parse_slice_superblob<'a>(
    slice: &'a [u8],
    slice_idx: usize,
    macho_path: &Path,
) -> Result<ParsedSuperBlob<'a>> {
    if slice.len() < 28 {
        bail!("Mach-O slice {slice_idx} truncated ({} bytes)", slice.len());
    }
    let magic = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let hdr_len = match magic {
        MH_CIGAM_64 | MH_MAGIC_64 => 32usize,
        MH_CIGAM | MH_MAGIC => 28usize,
        _ => bail!(
            "target slice {slice_idx} is not a Mach-O binary: {}",
            macho_path.display()
        ),
    };
    if slice.len() < hdr_len {
        bail!("Mach-O slice {slice_idx} header truncated");
    }

    let (hdr, cmds) = parse_macho_load_commands(slice)
        .with_context(|| format!("parsing Mach-O load commands in slice {slice_idx}"))?;
    let read_u32 = |bytes: &[u8]| -> u32 {
        let arr: [u8; 4] = bytes.try_into().unwrap();
        if hdr.big_endian {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        }
    };
    let mut cs_range: Option<(usize, usize)> = None;
    for lc in cmds {
        if lc.cmd == LC_CODE_SIGNATURE {
            if lc.cmdsize < 16 {
                bail!("truncated LC_CODE_SIGNATURE command in slice {slice_idx}");
            }
            let doff = read_u32(&lc.data[8..12]) as usize;
            let dsz = read_u32(&lc.data[12..16]) as usize;
            cs_range = Some((doff, dsz));
            break;
        }
    }
    let (cs_off, cs_sz) = cs_range.ok_or_else(|| {
        anyhow::Error::new(VerifyError::new(
            VerifyErrorKind::MissingCodeSignature,
            format!("missing LC_CODE_SIGNATURE in slice {slice_idx}"),
        ))
    })?;
    if cs_off == 0 || cs_sz < 12 || cs_off.saturating_add(cs_sz) > slice.len() {
        bail!("LC_CODE_SIGNATURE range out of bounds in slice {slice_idx}");
    }
    let sb = &slice[cs_off..cs_off + cs_sz];
    if u32::from_be_bytes(sb[0..4].try_into().unwrap()) != CSMAGIC_EMBEDDED_SIGNATURE {
        bail!("invalid CS_SuperBlob magic in slice {slice_idx}");
    }
    let count = u32::from_be_bytes(sb[8..12].try_into().unwrap()) as usize;
    if 12 + count.saturating_mul(8) > sb.len() {
        bail!("CS_SuperBlob index table exceeds blob size in slice {slice_idx}");
    }

    let mut cd_blob: Option<&[u8]> = None;
    let mut alt_cd_blobs: Vec<(u32, &[u8])> = Vec::new();
    let mut req_blob: Option<&[u8]> = None;
    let mut ent_blob: Option<&[u8]> = None;
    let mut der_ent_blob: Option<&[u8]> = None;
    let mut cms_payload: Option<&[u8]> = None;

    for i in 0..count {
        let stype = u32::from_be_bytes(sb[12 + i * 8..16 + i * 8].try_into().unwrap());
        let soff = u32::from_be_bytes(sb[16 + i * 8..20 + i * 8].try_into().unwrap()) as usize;
        if soff + 8 > sb.len() {
            bail!("CS_SuperBlob sub-blob header out of bounds in slice {slice_idx}");
        }
        let slen = u32::from_be_bytes(sb[soff + 4..soff + 8].try_into().unwrap()) as usize;
        if slen < 8 || soff.saturating_add(slen) > sb.len() {
            bail!("CS_SuperBlob sub-blob length out of bounds in slice {slice_idx}");
        }
        let b = &sb[soff..soff + slen];
        match stype {
            CSSLOT_CODEDIRECTORY => {
                if cd_blob.is_some() {
                    bail!("duplicate CSSLOT_CODEDIRECTORY in slice {slice_idx}");
                }
                cd_blob = Some(b);
            }
            s if (CSSLOT_ALTERNATE_CODEDIRECTORIES
                ..CSSLOT_ALTERNATE_CODEDIRECTORIES + CSSLOT_ALTERNATE_CODEDIRECTORY_MAX)
                .contains(&s) =>
            {
                if alt_cd_blobs.iter().any(|(existing, _)| *existing == s) {
                    bail!("duplicate alternate CodeDirectory slot {s:#x} in slice {slice_idx}");
                }
                alt_cd_blobs.push((s, b));
            }
            CSSLOT_REQUIREMENTS => req_blob = Some(b),
            CSSLOT_ENTITLEMENTS if slen > 8 => ent_blob = Some(b),
            CSSLOT_DER_ENTITLEMENTS if slen > 8 => der_ent_blob = Some(b),
            CSSLOT_SIGNATURESLOT if slen > 8 => cms_payload = Some(&b[8..]),
            _ => {}
        }
    }

    let cd_blob = cd_blob.ok_or_else(|| {
        anyhow::anyhow!("CS_SuperBlob missing CodeDirectory in slice {slice_idx}")
    })?;
    Ok(ParsedSuperBlob {
        cs_off,
        cd_blob,
        alt_cd_blobs,
        req_blob,
        ent_blob,
        der_ent_blob,
        cms_payload,
    })
}

struct SliceVerifyContext<'a> {
    macho_path: &'a Path,
    info_bytes: Option<&'a [u8]>,
    has_seal_root: bool,
    cr_bytes: Option<&'a [u8]>,
}

struct MachoVerifyAggregate {
    total_code_slots: usize,
    first_ident: String,
    first_team: String,
    agg_adhoc: bool,
    agg_hardened: bool,
    agg_cd_ver: u32,
    first_rt_packed: u32,
    agg_apple_anchor: bool,
    agg_has_cms: bool,
    agg_cms_certs: usize,
    agg_chain: ChainAggregate,
    agg_has_ent: bool,
    agg_has_der_ent: bool,
    slice_cdhashes: Vec<String>,
    slice_cpus: Vec<(u32, u32)>,
}

impl MachoVerifyAggregate {
    fn new(slice_count: usize) -> Self {
        Self {
            total_code_slots: 0,
            first_ident: String::new(),
            first_team: String::new(),
            agg_adhoc: false,
            agg_hardened: true,
            agg_cd_ver: u32::MAX,
            first_rt_packed: 0,
            agg_apple_anchor: true,
            agg_has_cms: true,
            agg_cms_certs: usize::MAX,
            agg_chain: ChainAggregate::new(),
            agg_has_ent: true,
            agg_has_der_ent: true,
            slice_cdhashes: Vec::with_capacity(slice_count),
            slice_cpus: Vec::with_capacity(slice_count),
        }
    }
}

fn verify_macho_slice(
    slice: &[u8],
    slice_idx: usize,
    ctx: &SliceVerifyContext<'_>,
    agg: &mut MachoVerifyAggregate,
) -> Result<()> {
    let sb = parse_slice_superblob(slice, slice_idx, ctx.macho_path)?;
    let primary_cd = verify_macho_code_directory(
        sb.cd_blob,
        "primary",
        slice,
        slice_idx,
        sb.cs_off,
        ctx.info_bytes,
        sb.req_blob,
        ctx.has_seal_root,
        ctx.cr_bytes,
        sb.ent_blob,
        sb.der_ent_blob,
    )?;
    let is_adhoc = (primary_cd.flags & (CS_ADHOC | CS_LINKER_SIGNED)) != 0;

    let mut verified_alts: Vec<VerifiedCodeDirectory<'_>> =
        Vec::with_capacity(sb.alt_cd_blobs.len());
    for (slot_id, alt_blob) in &sb.alt_cd_blobs {
        let label = format!("alternate({slot_id:#x})");
        let alt_cd = verify_macho_code_directory(
            alt_blob,
            &label,
            slice,
            slice_idx,
            sb.cs_off,
            ctx.info_bytes,
            sb.req_blob,
            ctx.has_seal_root,
            ctx.cr_bytes,
            sb.ent_blob,
            sb.der_ent_blob,
        )?;
        let alt_sec_flags = alt_cd.flags & CS_SECURITY_FLAGS_MASK;
        let primary_sec_flags = primary_cd.flags & CS_SECURITY_FLAGS_MASK;
        if alt_cd.ident != primary_cd.ident
            || alt_cd.team_id != primary_cd.team_id
            || alt_sec_flags != primary_sec_flags
        {
            bail!(
                "alternate CodeDirectory {slot_id:#x} metadata/flags ('{}' / '{}' / flags={alt_sec_flags:#x}) mismatches primary ('{}' / '{}' / flags={primary_sec_flags:#x}) in slice {slice_idx}",
                alt_cd.ident,
                alt_cd.team_id,
                primary_cd.ident,
                primary_cd.team_id
            );
        }
        verified_alts.push(alt_cd);
    }

    let apple_anchor = sb
        .req_blob
        .map(|rb| {
            rb.len() >= 40
                && u32::from_be_bytes(rb[32..36].try_into().unwrap()) == 6 // opAnd
                && u32::from_be_bytes(rb[36..40].try_into().unwrap()) == 15 // opAppleGenericAnchor
        })
        .unwrap_or(false);

    let alt_cms_refs: Vec<(CodeDirectoryHashType, &[u8])> = verified_alts
        .iter()
        .map(|a| (a.hash_type, a.cd_bytes))
        .collect();
    let cms_cert_cnt = if let Some(cms_der) = sb.cms_payload {
        agg.agg_chain.add(
            verify_apple_cms_signature_with_chain_and_alternates(
                cms_der,
                primary_cd.cd_bytes,
                Some(primary_cd.hash_type),
                &alt_cms_refs,
                unix_now(),
            )
            .with_context(|| format!("verifying CMS signature in slice {slice_idx}"))?,
        )
    } else if !is_adhoc {
        bail!(
            "non-adhoc CodeDirectory is missing cryptographic CMS signature in slice {slice_idx}"
        );
    } else {
        0
    };

    // Match Apple's effective CodeDirectory selection: prefer the SHA-256 CodeDirectory
    // (primary if SHA-256, else SHA-256 alternate, else primary SHA-1) consistently for
    // BOTH cdhash and reported flags/version/runtime metadata.
    let effective_cd: &VerifiedCodeDirectory<'_> =
        if primary_cd.hash_type == CodeDirectoryHashType::Sha256 {
            &primary_cd
        } else if let Some(sha256_alt) = verified_alts
            .iter()
            .find(|a| a.hash_type == CodeDirectoryHashType::Sha256)
        {
            sha256_alt
        } else {
            &primary_cd
        };

    agg.total_code_slots += effective_cd.n_code;
    let slice_hardened = (effective_cd.flags & CS_RUNTIME) != 0;
    let effective_adhoc = (effective_cd.flags & (CS_ADHOC | CS_LINKER_SIGNED)) != 0;
    agg.slice_cdhashes.push(hex::encode(&effective_cd.cd_hash));
    agg.slice_cpus.push(slice_cpu(slice));
    if slice_idx == 0 {
        agg.first_ident = effective_cd.ident.clone();
        agg.first_team = effective_cd.team_id.clone();
        agg.agg_adhoc = effective_adhoc;
        agg.first_rt_packed = effective_cd.rt_packed;
    } else {
        if effective_adhoc != agg.agg_adhoc {
            bail!(
                "Fat slice {slice_idx} adhoc flag ({effective_adhoc}) mismatches slice 0 ({})",
                agg.agg_adhoc
            );
        }
        if effective_cd.ident != agg.first_ident || effective_cd.team_id != agg.first_team {
            bail!(
                "Fat slice {slice_idx} signing identity/team ('{}' / '{}') mismatches slice 0 ('{}' / '{}')",
                effective_cd.ident,
                effective_cd.team_id,
                agg.first_ident,
                agg.first_team
            );
        }
    }
    agg.agg_hardened &= slice_hardened;
    agg.agg_cd_ver = agg.agg_cd_ver.min(effective_cd.cd_ver);
    agg.agg_apple_anchor &= apple_anchor;
    agg.agg_has_cms &= sb.cms_payload.is_some();
    agg.agg_cms_certs = agg.agg_cms_certs.min(cms_cert_cnt);
    agg.agg_has_ent &= effective_cd.has_ent;
    agg.agg_has_der_ent &= effective_cd.has_der_ent;
    Ok(())
}

/// Cross-platform pure-Rust cryptographic Mach-O & Apple bundle signature verifier (Linux & macOS).
pub fn verify_signature_pure(path: &Path) -> Result<SignatureVerifyReport> {
    verify_signature_pure_with_enclosing_root(path, None)
}

/// Like [`verify_signature_pure`], but confines relative symlinks inside nested bundles (such as
/// `Host.app/PlugIns/Ext.appex/Shared.bundle -> ../../Shared.bundle`) to `enclosing_root` when
/// `path` lies inside `enclosing_root`, matching Apple `codesign --verify --deep --strict`.
pub(crate) fn verify_signature_pure_with_enclosing_root(
    path: &Path,
    enclosing_root: Option<&Path>,
) -> Result<SignatureVerifyReport> {
    let confinement_root = enclosing_root
        .filter(|root| path.starts_with(root))
        .unwrap_or(path);
    let (seal_root_opt, exec_rel_opt, macho_path, info_bytes, cr_bytes) = if path.is_dir() {
        let validated = validate_bundle_for_codesign(path)?;
        let seal_root = validated.seal_root;
        let info_raw = validated.info_raw;
        let cr_p = seal_root.join("_CodeSignature").join("CodeResources");
        let cr = if cr_p.is_file() {
            Some(fs::read(&cr_p)?)
        } else {
            None
        };
        match validated.executable {
            Some(ValidatedBundleExecutable {
                path: ep,
                rel_path: exec_rel,
                kind: BundleExecutableKind::MachO,
            }) => (Some(seal_root), Some(exec_rel), ep, Some(info_raw), cr),
            detached_exec => {
                return verify_detached_bundle_signature(
                    path,
                    confinement_root,
                    &seal_root,
                    info_raw,
                    cr,
                    detached_exec,
                );
            }
        }
    } else {
        (None, None, path.to_path_buf(), None, None)
    };

    let raw = fs::read(&macho_path)?;
    let slices = split_macho_slices(&raw, &macho_path)?;
    let slice_ctx = SliceVerifyContext {
        macho_path: &macho_path,
        info_bytes: info_bytes.as_deref(),
        has_seal_root: seal_root_opt.is_some(),
        cr_bytes: cr_bytes.as_deref(),
    };
    let mut agg = MachoVerifyAggregate::new(slices.len());
    for (slice_idx, slice) in slices.iter().enumerate() {
        verify_macho_slice(slice, slice_idx, &slice_ctx, &mut agg)?;
    }

    if agg.total_code_slots == 0 {
        bail!("no Mach-O code slots verified in {}", macho_path.display());
    }
    if let (Some(seal_root), Some(cr)) = (&seal_root_opt, &cr_bytes) {
        verify_sealed_resources(confinement_root, seal_root, exec_rel_opt.as_deref(), cr)?;
    }
    let summary = agg.agg_chain.finish();

    Ok(SignatureVerifyReport {
        apple_chain_trusted: summary.apple_chain_trusted,
        apple_chain: summary.apple_chain,
        apple_chain_error: summary.apple_chain_error,
        has_timestamp: summary.has_timestamp,
        timestamp_verified: summary.timestamp_verified,
        timestamp_apple_chain_trusted: summary.timestamp_apple_chain_trusted,
        timestamp_error: summary.timestamp_error,
        signer_cert_sha256: summary.signer_cert_sha256,
        slice_signer_cert_sha256s: summary.slice_signer_cert_sha256s,
        path: path.display().to_string(),
        valid: true,
        identifier: agg.first_ident,
        team_id: agg.first_team,
        adhoc: agg.agg_adhoc,
        hardened_runtime: agg.agg_hardened,
        code_directory_version: if agg.agg_cd_ver == u32::MAX {
            0
        } else {
            agg.agg_cd_ver
        },
        runtime_version_packed: agg.first_rt_packed,
        apple_generic_anchor: agg.agg_apple_anchor,
        has_cms: agg.agg_has_cms,
        cms_certs_verified: if agg.agg_cms_certs == usize::MAX {
            0
        } else {
            agg.agg_cms_certs
        },
        has_entitlements: agg.agg_has_ent,
        has_der_entitlements: agg.agg_has_der_ent,
        code_slots_verified: agg.total_code_slots,
        cdhash_sha256: agg
            .slice_cdhashes
            .get(preferred_slice_index(&agg.slice_cpus))
            .cloned()
            .unwrap_or_default(),
        slice_cdhashes: agg.slice_cdhashes,
    })
}
