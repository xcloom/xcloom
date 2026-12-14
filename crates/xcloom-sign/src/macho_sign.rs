use crate::blob::{
    align_up, align_up_u64, assemble_superblob, build_code_directory, build_generic_blob,
    build_requirements_blob, resolve_macos_hardened_runtime, serialize_entitlements_xml,
};
use crate::der_cms::{self, build_apple_cms_signature, encode_entitlements_der};
use crate::material::{
    PureSignOptions, SignSettings, SigningMaterial, CSMAGIC_BLOBWRAPPER, CSSLOT_REQUIREMENTS,
    CSSLOT_SIGNATURESLOT, CS_EXECSEG_ALLOW_UNSIGNED, CS_EXECSEG_MAIN_BINARY,
};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::macho::{
    CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_ENTITLEMENTS, CSSLOT_CODEDIRECTORY,
    CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE,
    LC_SEGMENT, LC_SEGMENT_64, MH_CIGAM, MH_CIGAM_64, MH_EXECUTE,
};

struct MachoSignLayout {
    is_64: bool,
    hdr_len: usize,
    filetype: u32,
    ncmds: usize,
    sizeofcmds: usize,
    cmds_end: usize,
    page_shift: u8,
    vm_page_align: u64,
    linkedit_cmd_off: usize,
    linkedit_fileoff: u64,
    codesig_cmd_off: Option<usize>,
    text_fileoff: u64,
    text_filesize: u64,
    min_sect_off: usize,
}

fn inspect_macho_sign_layout(raw: &[u8]) -> Result<MachoSignLayout> {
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

    let linkedit_cmd_off =
        linkedit_cmd_off.ok_or_else(|| anyhow::anyhow!("Mach-O missing __LINKEDIT segment"))?;

    Ok(MachoSignLayout {
        is_64,
        hdr_len,
        filetype,
        ncmds,
        sizeofcmds,
        cmds_end,
        page_shift,
        vm_page_align,
        linkedit_cmd_off,
        linkedit_fileoff,
        codesig_cmd_off,
        text_fileoff,
        text_filesize,
        min_sect_off,
    })
}

fn prepare_codesig_slot(raw: &[u8], layout: &MachoSignLayout) -> Result<(Vec<u8>, usize, usize)> {
    let mut buf = raw.to_vec();
    let (cs_cmd_pos, code_limit) = if let Some(existing_cs) = layout.codesig_cmd_off {
        let old_dataoff =
            u32::from_le_bytes(buf[existing_cs + 8..existing_cs + 12].try_into().unwrap()) as usize;
        let old_datasize =
            u32::from_le_bytes(buf[existing_cs + 12..existing_cs + 16].try_into().unwrap())
                as usize;
        // The old signature must sit inside `__LINKEDIT`, after the load commands, and within the
        // file; everything after it may only be zero padding. Otherwise truncating at `dataoff` would
        // either cut into the header/code or leave stale signature bytes that get hashed as code.
        let old_end = old_dataoff.checked_add(old_datasize);
        if old_dataoff < layout.cmds_end
            || (old_dataoff as u64) < layout.linkedit_fileoff
            || old_end.is_none_or(|e| e > raw.len())
        {
            bail!(
                "invalid existing LC_CODE_SIGNATURE (dataoff {old_dataoff}, datasize {old_datasize}) for a {}-byte Mach-O with __LINKEDIT at {}",
                raw.len(),
                layout.linkedit_fileoff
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
        let new_end_of_cmds = layout.hdr_len + layout.sizeofcmds + 16;
        if new_end_of_cmds > layout.min_sect_off
            || new_end_of_cmds > raw.len()
            || raw[layout.cmds_end..new_end_of_cmds]
                .iter()
                .any(|&b| b != 0)
        {
            bail!(
                "insufficient Mach-O headerpad to insert LC_CODE_SIGNATURE ({new_end_of_cmds} > {})",
                layout.min_sect_off.min(raw.len())
            );
        }
        let aligned = align_up(buf.len(), 16);
        buf.resize(aligned, 0u8);
        let cs_pos = layout.hdr_len + layout.sizeofcmds;
        buf[16..20].copy_from_slice(&((layout.ncmds + 1) as u32).to_le_bytes());
        buf[20..24].copy_from_slice(&((layout.sizeofcmds + 16) as u32).to_le_bytes());
        buf[cs_pos..cs_pos + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        buf[cs_pos + 4..cs_pos + 8].copy_from_slice(&16u32.to_le_bytes());
        (cs_pos, aligned)
    };
    Ok((buf, cs_cmd_pos, code_limit))
}

fn patch_linkedit_and_codesig_bounds(
    buf: &mut [u8],
    layout: &MachoSignLayout,
    cs_cmd_pos: usize,
    code_limit: usize,
    reserved_superblob_len: usize,
) -> Result<()> {
    let linkedit_off = layout.linkedit_cmd_off;
    if layout.is_64 {
        let le_fileoff = u64::from_le_bytes(
            buf[linkedit_off + 40..linkedit_off + 48]
                .try_into()
                .unwrap(),
        );
        let new_le_filesize = (code_limit as u64 + reserved_superblob_len as u64)
            .checked_sub(le_fileoff)
            .ok_or_else(|| anyhow::anyhow!("code_limit precedes __LINKEDIT fileoff"))?;
        let new_le_vmsize = align_up_u64(new_le_filesize, layout.vm_page_align);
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
        let new_le_vmsize = align_up_u64(new_le_filesize, layout.vm_page_align) as u32;
        buf[linkedit_off + 28..linkedit_off + 32].copy_from_slice(&new_le_vmsize.to_le_bytes());
        buf[linkedit_off + 36..linkedit_off + 40]
            .copy_from_slice(&(new_le_filesize as u32).to_le_bytes());
    }

    buf[cs_cmd_pos + 8..cs_cmd_pos + 12].copy_from_slice(&(code_limit as u32).to_le_bytes());
    buf[cs_cmd_pos + 12..cs_cmd_pos + 16]
        .copy_from_slice(&(reserved_superblob_len as u32).to_le_bytes());
    Ok(())
}

pub(crate) fn sign_single_macho_64_le(
    raw: &[u8],
    opts: &PureSignOptions,
    settings: &SignSettings,
) -> Result<Vec<u8>> {
    let layout = inspect_macho_sign_layout(raw)?;
    let (mut buf, cs_cmd_pos, code_limit) = prepare_codesig_slot(raw, &layout)?;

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
    let mut exec_seg_flags = if layout.filetype == MH_EXECUTE {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };
    if layout.filetype == MH_EXECUTE && get_task_allow {
        exec_seg_flags |= CS_EXECSEG_ALLOW_UNSIGNED;
    }

    let (use_hardened_rt, rt_packed) =
        resolve_macos_hardened_runtime(raw, opts.info_plist_bytes.as_deref(), settings);

    let dummy_cd = build_code_directory(
        &buf[..code_limit],
        layout.page_shift,
        &opts.identifier,
        &opts.team_id,
        opts.material.is_adhoc(),
        use_hardened_rt,
        rt_packed,
        layout.text_fileoff,
        layout.text_filesize,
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

    patch_linkedit_and_codesig_bounds(
        &mut buf,
        &layout,
        cs_cmd_pos,
        code_limit,
        reserved_superblob_len,
    )?;

    let real_cd = build_code_directory(
        &buf[..code_limit],
        layout.page_shift,
        &opts.identifier,
        &opts.team_id,
        opts.material.is_adhoc(),
        use_hardened_rt,
        rt_packed,
        layout.text_fileoff,
        layout.text_filesize,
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

pub(crate) fn unique_sign_tmp_path(target_path: &Path) -> PathBuf {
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
