use crate::hash::fast_sha256;
use crate::material::{
    SignSettings, CSMAGIC_REQUIREMENT, CSMAGIC_REQUIREMENTS, CS_ADHOC, CS_RUNTIME,
};
use anyhow::{bail, Result};
use plist::{Dictionary, Value};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use xcloom_core::macho::{
    parse_macho_build_versions, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_SIGNATURE,
    PLATFORM_MACCATALYST, PLATFORM_MACOS,
};
use xcloom_core::toolchain::SemanticVersion;

pub(crate) fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

pub(crate) fn align_up_u64(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

pub(crate) fn build_generic_blob(magic: u32, payload: &[u8]) -> Vec<u8> {
    let total = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub(crate) fn build_requirements_blob(ident: &str, adhoc: bool, is_apple_issued: bool) -> Vec<u8> {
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

pub(crate) fn serialize_entitlements_xml(dict: &Dictionary) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    Value::Dictionary(dict.clone()).to_writer_xml(&mut buf)?;
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_code_directory(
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
pub(crate) fn build_detached_code_directory(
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

pub(crate) fn resolve_macos_hardened_runtime(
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

pub(crate) fn assemble_superblob(
    slots: &[(u32, Vec<u8>)],
    pad_to_len: Option<usize>,
) -> Result<Vec<u8>> {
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
