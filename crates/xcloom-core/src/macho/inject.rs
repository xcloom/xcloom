use super::parse::checked_segment_nsects;
use super::{
    cstr_nul_trimmed, is_thin_macho_magic, read_u32, read_u64, write_u32, write_u64, FAT_CIGAM,
    FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE, LC_DATA_IN_CODE,
    LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
    LC_FUNCTION_STARTS, LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB,
};
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::Path;

fn align_up_usize(val: usize, align: usize) -> Result<usize> {
    debug_assert!(align.is_power_of_two());
    val.checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or_else(|| anyhow::anyhow!("Mach-O size alignment overflow"))
}

fn align_up_u64(val: u64, align: u64) -> Result<u64> {
    debug_assert!(align.is_power_of_two());
    val.checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or_else(|| anyhow::anyhow!("Mach-O u64 alignment overflow"))
}

#[derive(Debug, Clone, Copy)]
struct LinkeditLoc {
    cmd_off: usize,
    fileoff: u64,
    orig_vmsize: u64,
}

#[derive(Debug, Clone, Copy)]
struct CodeSigLoc {
    cmd_off: usize,
    cmdsize: usize,
    dataoff: usize,
    datasize: usize,
}

fn record_nonzero_offset(first_data_off: &mut usize, off: u64) -> Result<()> {
    if off > 0 {
        let o = usize::try_from(off)
            .map_err(|_| anyhow::anyhow!("Mach-O data offset {off} overflows usize"))?;
        if o < *first_data_off {
            *first_data_off = o;
        }
    }
    Ok(())
}

/// Inject `LC_LOAD_DYLIB` (`install_name`) into a single 64-bit or 32-bit thin Mach-O slice.
/// Returns `(updated_bytes, true)` when injected, or `(original_bytes, false)` when `install_name`
/// is already present in `LC_LOAD_DYLIB` or `LC_LOAD_WEAK_DYLIB`.
fn inject_single_macho_slice(slice: &[u8], install_name: &str) -> Result<(Vec<u8>, bool)> {
    if slice.len() < 28 {
        bail!("file too small to be Mach-O ({} bytes)", slice.len());
    }
    let raw_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let Some((is_64, be)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O slice magic {raw_be:#x}");
    };
    let hdr_size = if is_64 { 32usize } else { 28usize };
    if slice.len() < hdr_size {
        bail!("truncated Mach-O header ({} < {hdr_size})", slice.len());
    }

    let cputype = read_u32(slice, 4, be)?;
    let ncmds = read_u32(slice, 16, be)? as usize;
    let sizeofcmds = read_u32(slice, 20, be)? as usize;
    let cmds_end = hdr_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if cmds_end > slice.len() {
        bail!(
            "Mach-O sizeofcmds ({sizeofcmds}) exceeds slice length ({})",
            slice.len()
        );
    }
    if ncmds > sizeofcmds / 8 {
        bail!("Mach-O ncmds ({ncmds}) cannot fit in sizeofcmds ({sizeofcmds})");
    }

    let mut already_present = false;
    let mut first_data_off = slice.len();
    let mut linkedit: Option<LinkeditLoc> = None;
    let mut codesig: Option<CodeSigLoc> = None;

    let mut off = hdr_size;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|e| e > cmds_end) {
            bail!("truncated Mach-O load command at {off}");
        }
        let cmd = read_u32(slice, off, be)?;
        let cmdsize = read_u32(slice, off + 4, be)? as usize;
        let cmd_end = off
            .checked_add(cmdsize)
            .ok_or_else(|| anyhow::anyhow!("Mach-O cmdsize overflow"))?;
        if cmdsize < 8 || cmd_end > cmds_end {
            bail!("invalid Mach-O cmdsize {cmdsize} at {off}");
        }

        match cmd {
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB => {
                if cmdsize < 12 {
                    bail!("truncated dylib load command ({cmdsize} bytes) at {off}");
                }
                let name_off = read_u32(slice, off + 8, be)? as usize;
                if name_off < 12 || name_off >= cmdsize {
                    bail!("invalid dylib name offset {name_off} in cmdsize {cmdsize}");
                }
                let dylib_path = cstr_nul_trimmed(&slice[off + name_off..cmd_end]);
                if dylib_path == install_name {
                    already_present = true;
                }
            }
            LC_SEGMENT_64 if is_64 => {
                if cmdsize < 72 {
                    bail!("truncated LC_SEGMENT_64 ({cmdsize} < 72) at {off}");
                }
                let segname = cstr_nul_trimmed(&slice[off + 8..off + 24]);
                let vmsize = read_u64(slice, off + 32, be)?;
                let fileoff = read_u64(slice, off + 40, be)?;
                let filesize = read_u64(slice, off + 48, be)?;
                let nsects_raw = read_u32(slice, off + 64, be)?;
                let Some(nsects) = checked_segment_nsects(nsects_raw, cmdsize, true) else {
                    bail!("LC_SEGMENT_64 nsects ({nsects_raw}) exceeds cmdsize ({cmdsize})");
                };
                if segname == "__LINKEDIT" {
                    linkedit = Some(LinkeditLoc {
                        cmd_off: off,
                        fileoff,
                        orig_vmsize: vmsize,
                    });
                }
                if nsects == 0 && filesize > 0 && segname != "__PAGEZERO" {
                    record_nonzero_offset(&mut first_data_off, fileoff)?;
                }
                for i in 0..nsects {
                    let sp = off + 72 + i * 80;
                    let s_size = read_u64(slice, sp + 40, be)?;
                    let s_off = read_u32(slice, sp + 48, be)? as u64;
                    let s_flags = read_u32(slice, sp + 64, be)?;
                    let is_zerofill = matches!(s_flags & 0xff, 0x01 | 0x0c | 0x12);
                    if !is_zerofill && s_size > 0 {
                        record_nonzero_offset(&mut first_data_off, s_off)?;
                    }
                }
            }
            LC_SEGMENT if !is_64 => {
                if cmdsize < 56 {
                    bail!("truncated LC_SEGMENT ({cmdsize} < 56) at {off}");
                }
                let segname = cstr_nul_trimmed(&slice[off + 8..off + 24]);
                let vmsize = read_u32(slice, off + 28, be)? as u64;
                let fileoff = read_u32(slice, off + 32, be)? as u64;
                let filesize = read_u32(slice, off + 36, be)? as u64;
                let nsects_raw = read_u32(slice, off + 48, be)?;
                let Some(nsects) = checked_segment_nsects(nsects_raw, cmdsize, false) else {
                    bail!("LC_SEGMENT nsects ({nsects_raw}) exceeds cmdsize ({cmdsize})");
                };
                if segname == "__LINKEDIT" {
                    linkedit = Some(LinkeditLoc {
                        cmd_off: off,
                        fileoff,
                        orig_vmsize: vmsize,
                    });
                }
                if nsects == 0 && filesize > 0 && segname != "__PAGEZERO" {
                    record_nonzero_offset(&mut first_data_off, fileoff)?;
                }
                for i in 0..nsects {
                    let sp = off + 56 + i * 68;
                    let s_size = read_u32(slice, sp + 36, be)? as u64;
                    let s_off = read_u32(slice, sp + 40, be)? as u64;
                    let s_flags = read_u32(slice, sp + 56, be)?;
                    let is_zerofill = matches!(s_flags & 0xff, 0x01 | 0x0c | 0x12);
                    if !is_zerofill && s_size > 0 {
                        record_nonzero_offset(&mut first_data_off, s_off)?;
                    }
                }
            }
            LC_SYMTAB if cmdsize >= 24 => {
                let symoff = read_u32(slice, off + 8, be)? as u64;
                let nsyms = read_u32(slice, off + 12, be)?;
                let stroff = read_u32(slice, off + 16, be)? as u64;
                let strsize = read_u32(slice, off + 20, be)?;
                if nsyms > 0 {
                    record_nonzero_offset(&mut first_data_off, symoff)?;
                }
                if strsize > 0 {
                    record_nonzero_offset(&mut first_data_off, stroff)?;
                }
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY if cmdsize >= 48 => {
                for pair_off in [8usize, 16, 24, 32, 40] {
                    let d_off = read_u32(slice, off + pair_off, be)? as u64;
                    let d_sz = read_u32(slice, off + pair_off + 4, be)?;
                    if d_sz > 0 {
                        record_nonzero_offset(&mut first_data_off, d_off)?;
                    }
                }
            }
            LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE
            | LC_DYLD_EXPORTS_TRIE
            | LC_DYLD_CHAINED_FIXUPS
                if cmdsize >= 16 =>
            {
                let d_off = read_u32(slice, off + 8, be)? as u64;
                let d_sz = read_u32(slice, off + 12, be)?;
                if d_sz > 0 {
                    record_nonzero_offset(&mut first_data_off, d_off)?;
                }
            }
            LC_CODE_SIGNATURE => {
                if cmdsize < 16 {
                    bail!("truncated LC_CODE_SIGNATURE ({cmdsize} < 16) at {off}");
                }
                if codesig.is_some() {
                    bail!("Mach-O slice contains multiple LC_CODE_SIGNATURE load commands");
                }
                let dataoff = read_u32(slice, off + 8, be)? as usize;
                let datasize = read_u32(slice, off + 12, be)? as usize;
                codesig = Some(CodeSigLoc {
                    cmd_off: off,
                    cmdsize,
                    dataoff,
                    datasize,
                });
            }
            _ => {}
        }

        off = cmd_end;
    }

    if off != cmds_end {
        bail!("Mach-O load commands ended at {off}, expected {cmds_end}");
    }

    if already_present {
        return Ok((slice.to_vec(), false));
    }

    let cmd_align = if is_64 { 8usize } else { 4usize };
    let name_bytes = install_name.as_bytes();
    let raw_cmd_len = 24usize
        .checked_add(name_bytes.len())
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| anyhow::anyhow!("install_name length overflow"))?;
    let aligned_cmdsize = align_up_usize(raw_cmd_len, cmd_align)?;

    let mut out = slice.to_vec();
    let mut cur_ncmds = ncmds;
    let mut cur_sizeofcmds = sizeofcmds;
    let vm_page_align: u64 = if matches!(cputype, 0x0100_000c | 0x0200_000c) {
        0x4000
    } else {
        0x1000
    };

    // Strip invalidated LC_CODE_SIGNATURE load command and its trailing SuperBlob so re-signing
    // starts from a clean unsigned Mach-O.
    if let Some(cs) = codesig {
        let cs_end = cs
            .dataoff
            .checked_add(cs.datasize)
            .ok_or_else(|| anyhow::anyhow!("LC_CODE_SIGNATURE range overflow"))?;
        if cs.dataoff < cmds_end || cs_end > out.len() {
            bail!(
                "invalid LC_CODE_SIGNATURE range {}..{} in {}-byte Mach-O",
                cs.dataoff,
                cs_end,
                out.len()
            );
        }
        if let Some(le) = linkedit
            && (cs.dataoff as u64) < le.fileoff
        {
            bail!(
                "LC_CODE_SIGNATURE dataoff ({}) precedes __LINKEDIT fileoff ({})",
                cs.dataoff,
                le.fileoff
            );
        }
        if out[cs_end..].iter().any(|&b| b != 0) {
            bail!(
                "LC_CODE_SIGNATURE ({}..{}) is not at the end of the Mach-O slice; refusing to drop trailing data",
                cs.dataoff,
                cs_end
            );
        }

        out.truncate(cs.dataoff);
        if first_data_off > out.len() {
            first_data_off = out.len();
        }

        // Remove the LC_CODE_SIGNATURE command from the load-command table, compacting any
        // subsequent commands left and zeroing the freed headerpad tail.
        let after_cs = cs.cmd_off + cs.cmdsize;
        if after_cs < cmds_end {
            out.copy_within(after_cs..cmds_end, cs.cmd_off);
        }
        out[cmds_end - cs.cmdsize..cmds_end].fill(0);
        cur_ncmds -= 1;
        cur_sizeofcmds -= cs.cmdsize;

        if let Some(le) = linkedit {
            let adj_le_off = if le.cmd_off > cs.cmd_off {
                le.cmd_off - cs.cmdsize
            } else {
                le.cmd_off
            };
            let new_le_filesize = (cs.dataoff as u64).saturating_sub(le.fileoff);
            let mut new_le_vmsize = align_up_u64(new_le_filesize, vm_page_align)?;
            if new_le_vmsize == 0 && le.orig_vmsize > 0 {
                new_le_vmsize = vm_page_align;
            }
            if is_64 {
                write_u64(&mut out, adj_le_off + 32, new_le_vmsize, be);
                write_u64(&mut out, adj_le_off + 48, new_le_filesize, be);
            } else {
                let vm32 = u32::try_from(new_le_vmsize)
                    .map_err(|_| anyhow::anyhow!("32-bit __LINKEDIT vmsize overflow"))?;
                let fs32 = u32::try_from(new_le_filesize)
                    .map_err(|_| anyhow::anyhow!("32-bit __LINKEDIT filesize overflow"))?;
                write_u32(&mut out, adj_le_off + 28, vm32, be);
                write_u32(&mut out, adj_le_off + 36, fs32, be);
            }
            // If __LINKEDIT had no remaining payload (`new_le_filesize == 0`), its empty `fileoff`
            // at the truncated end of the slice is only the segment anchor, not data before headerpad,
            // UNLESS `le.fileoff < first_data_off`, which `first_data_off.min(out.len())` already bounds.
        }
    }

    const CODE_SIGNATURE_CMD_RESERVE: usize = 16;
    let required_pad = aligned_cmdsize
        .checked_add(CODE_SIGNATURE_CMD_RESERVE)
        .ok_or_else(|| anyhow::anyhow!("Mach-O required headerpad overflow"))?;

    let new_cmd_pos = hdr_size + cur_sizeofcmds;
    let data_floor = first_data_off.min(out.len());
    let available_pad = data_floor.saturating_sub(new_cmd_pos);
    if data_floor < new_cmd_pos || available_pad < required_pad {
        bail!(
            "insufficient Mach-O header padding to inject LC_LOAD_DYLIB '{install_name}': need {required_pad} bytes ({aligned_cmdsize} for LC_LOAD_DYLIB + {CODE_SIGNATURE_CMD_RESERVE} reserved for LC_CODE_SIGNATURE) at offset {new_cmd_pos}, earliest data offset is {data_floor} ({available_pad} bytes available; link with -Wl,-headerpad,0x80)"
        );
    }
    let reserved_end = new_cmd_pos + required_pad;
    if out[new_cmd_pos..reserved_end].iter().any(|&b| b != 0) {
        bail!(
            "non-zero bytes found in Mach-O headerpad region {new_cmd_pos}..{reserved_end}; refusing to overwrite"
        );
    }

    write_u32(&mut out, new_cmd_pos, LC_LOAD_DYLIB, be);
    write_u32(&mut out, new_cmd_pos + 4, aligned_cmdsize as u32, be);
    write_u32(&mut out, new_cmd_pos + 8, 24u32, be); // dylib.name.offset
    write_u32(&mut out, new_cmd_pos + 12, 2u32, be); // dylib.timestamp
    write_u32(&mut out, new_cmd_pos + 16, 0x0001_0000u32, be); // dylib.current_version (1.0.0)
    write_u32(&mut out, new_cmd_pos + 20, 0x0001_0000u32, be); // dylib.compatibility_version (1.0.0)
    out[new_cmd_pos + 24..new_cmd_pos + 24 + name_bytes.len()].copy_from_slice(name_bytes);

    let updated_ncmds =
        u32::try_from(cur_ncmds + 1).map_err(|_| anyhow::anyhow!("Mach-O ncmds overflow"))?;
    let updated_sizeofcmds = u32::try_from(cur_sizeofcmds + aligned_cmdsize)
        .map_err(|_| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    write_u32(&mut out, 16, updated_ncmds, be);
    write_u32(&mut out, 20, updated_sizeofcmds, be);

    Ok((out, true))
}

fn inject_macho_inner(macho_bytes: &[u8], install_name: &str) -> Result<(Vec<u8>, bool)> {
    if install_name.is_empty() || install_name.as_bytes().contains(&0) {
        bail!("LC_LOAD_DYLIB install_name must be non-empty and must not contain NUL bytes");
    }
    if macho_bytes.len() < 8 {
        bail!("Mach-O buffer too short ({} bytes)", macho_bytes.len());
    }
    let raw_be = u32::from_be_bytes(macho_bytes[0..4].try_into().unwrap());

    match raw_be {
        FAT_MAGIC | FAT_CIGAM => {
            let be = raw_be == FAT_MAGIC;
            let nfat = read_u32(macho_bytes, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid Universal FAT nfat_arch {nfat}");
            }
            let table_end = 8usize
                .checked_add(nfat * 20)
                .ok_or_else(|| anyhow::anyhow!("FAT header overflow"))?;
            if table_end > macho_bytes.len() {
                bail!("truncated Universal FAT header table");
            }

            let mut entries = Vec::with_capacity(nfat);
            let mut any_changed = false;
            for i in 0..nfat {
                let p = 8 + i * 20;
                let cputype = read_u32(macho_bytes, p, be)?;
                let cpusubtype = read_u32(macho_bytes, p + 4, be)?;
                let offset = read_u32(macho_bytes, p + 8, be)? as usize;
                let size = read_u32(macho_bytes, p + 12, be)? as usize;
                let align = read_u32(macho_bytes, p + 16, be)?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT slice {i} range overflow"))?;
                if offset < table_end || end > macho_bytes.len() {
                    bail!("FAT slice {i} range {offset}..{end} out of bounds");
                }
                let (new_slice, changed) =
                    inject_single_macho_slice(&macho_bytes[offset..end], install_name)
                        .with_context(|| format!("injecting FAT slice {i}"))?;
                if changed {
                    any_changed = true;
                }
                entries.push((cputype, cpusubtype, align, new_slice));
            }

            if !any_changed {
                return Ok((macho_bytes.to_vec(), false));
            }

            let mut hdr = vec![0u8; table_end];
            write_u32(&mut hdr, 0, FAT_MAGIC, be);
            write_u32(&mut hdr, 4, nfat as u32, be);
            let mut body = Vec::new();
            let mut cur_off = table_end;
            for (i, (cputype, cpusubtype, align, slice_bytes)) in entries.into_iter().enumerate() {
                let shift = align.min(20);
                let align_bytes = (1usize << shift).max(16);
                let aligned_off = align_up_usize(cur_off, align_bytes)?;
                body.resize(body.len() + (aligned_off - cur_off), 0);
                let off_u32 = u32::try_from(aligned_off)
                    .map_err(|_| anyhow::anyhow!("FAT32 slice {i} offset exceeds u32::MAX"))?;
                let sz_u32 = u32::try_from(slice_bytes.len())
                    .map_err(|_| anyhow::anyhow!("FAT32 slice {i} size exceeds u32::MAX"))?;
                let p = 8 + i * 20;
                write_u32(&mut hdr, p, cputype, be);
                write_u32(&mut hdr, p + 4, cpusubtype, be);
                write_u32(&mut hdr, p + 8, off_u32, be);
                write_u32(&mut hdr, p + 12, sz_u32, be);
                write_u32(&mut hdr, p + 16, shift, be);
                cur_off = aligned_off
                    .checked_add(slice_bytes.len())
                    .ok_or_else(|| anyhow::anyhow!("FAT32 body size overflow"))?;
                body.extend_from_slice(&slice_bytes);
            }
            hdr.extend_from_slice(&body);
            Ok((hdr, true))
        }
        FAT_MAGIC_64 | FAT_CIGAM_64 => {
            let be = raw_be == FAT_MAGIC_64;
            let nfat = read_u32(macho_bytes, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid Universal FAT64 nfat_arch {nfat}");
            }
            let table_end = 8usize
                .checked_add(nfat * 32)
                .ok_or_else(|| anyhow::anyhow!("FAT64 header overflow"))?;
            if table_end > macho_bytes.len() {
                bail!("truncated Universal FAT64 header table");
            }

            let mut entries = Vec::with_capacity(nfat);
            let mut any_changed = false;
            for i in 0..nfat {
                let p = 8 + i * 32;
                let cputype = read_u32(macho_bytes, p, be)?;
                let cpusubtype = read_u32(macho_bytes, p + 4, be)?;
                let offset = usize::try_from(read_u64(macho_bytes, p + 8, be)?)
                    .map_err(|_| anyhow::anyhow!("FAT64 slice {i} offset overflow"))?;
                let size = usize::try_from(read_u64(macho_bytes, p + 16, be)?)
                    .map_err(|_| anyhow::anyhow!("FAT64 slice {i} size overflow"))?;
                let align = read_u32(macho_bytes, p + 24, be)?;
                let reserved = read_u32(macho_bytes, p + 28, be)?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT64 slice {i} range overflow"))?;
                if offset < table_end || end > macho_bytes.len() {
                    bail!("FAT64 slice {i} range {offset}..{end} out of bounds");
                }
                let (new_slice, changed) =
                    inject_single_macho_slice(&macho_bytes[offset..end], install_name)
                        .with_context(|| format!("injecting FAT64 slice {i}"))?;
                if changed {
                    any_changed = true;
                }
                entries.push((cputype, cpusubtype, align, reserved, new_slice));
            }

            if !any_changed {
                return Ok((macho_bytes.to_vec(), false));
            }

            let mut hdr = vec![0u8; table_end];
            write_u32(&mut hdr, 0, FAT_MAGIC_64, be);
            write_u32(&mut hdr, 4, nfat as u32, be);
            let mut body = Vec::new();
            let mut cur_off = table_end;
            for (i, (cputype, cpusubtype, align, reserved, slice_bytes)) in
                entries.into_iter().enumerate()
            {
                let shift = align.min(20);
                let align_bytes = (1usize << shift).max(16);
                let aligned_off = align_up_usize(cur_off, align_bytes)?;
                body.resize(body.len() + (aligned_off - cur_off), 0);
                let p = 8 + i * 32;
                write_u32(&mut hdr, p, cputype, be);
                write_u32(&mut hdr, p + 4, cpusubtype, be);
                write_u64(&mut hdr, p + 8, aligned_off as u64, be);
                write_u64(&mut hdr, p + 16, slice_bytes.len() as u64, be);
                write_u32(&mut hdr, p + 24, shift, be);
                write_u32(&mut hdr, p + 28, reserved, be);
                cur_off = aligned_off
                    .checked_add(slice_bytes.len())
                    .ok_or_else(|| anyhow::anyhow!("FAT64 body size overflow"))?;
                body.extend_from_slice(&slice_bytes);
            }
            hdr.extend_from_slice(&body);
            Ok((hdr, true))
        }
        _ => inject_single_macho_slice(macho_bytes, install_name),
    }
}

/// Pure-Rust Mach-O `LC_LOAD_DYLIB` injector supporting 64-bit/32-bit thin binaries and Universal
/// Fat (`FAT_MAGIC` & `FAT_MAGIC_64`) containers.
///
/// - Idempotent: returns `Ok(macho_bytes.to_vec())` unchanged when `install_name` is already
///   present in `LC_LOAD_DYLIB` or `LC_LOAD_WEAK_DYLIB` across all slices.
/// - Verifies header padding before the earliest non-zero section/data offset
///   (`first_data_off - (hdr_size + sizeofcmds) >= aligned_cmdsize + 16`), reserving 16 bytes for
///   the `LC_CODE_SIGNATURE` load command the signer must re-add after stripping.
/// - Strips any invalidated `LC_CODE_SIGNATURE` load command and trailing SuperBlob so
///   `xcloom_sign::sign_app_tree_pure` re-signs the binary cleanly.
pub fn inject_lc_load_dylib(macho_bytes: &[u8], install_name: &str) -> Result<Vec<u8>> {
    let (out, _) = inject_macho_inner(macho_bytes, install_name)?;
    Ok(out)
}

/// Atomically inject `LC_LOAD_DYLIB` (`install_name`) into the Mach-O binary at `path`.
/// Returns `Ok(false)` without rewriting disk if `install_name` is already present in all slices,
/// or `Ok(true)` when injected.
pub fn inject_lc_load_dylib_in_place(path: &Path, install_name: &str) -> Result<bool> {
    let sm = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting Mach-O metadata: {}", path.display()))?;
    if sm.file_type().is_symlink() {
        bail!(
            "refusing to inject LC_LOAD_DYLIB into symlink: {}",
            path.display()
        );
    }
    if !sm.is_file() {
        bail!("Mach-O path is not a regular file: {}", path.display());
    }
    let raw = fs::read(path).with_context(|| format!("reading Mach-O {}", path.display()))?;
    let (updated, changed) = inject_macho_inner(&raw, install_name)
        .with_context(|| format!("injecting LC_LOAD_DYLIB into {}", path.display()))?;
    if !changed {
        return Ok(false);
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("macho");
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.xcloom-inject.{}.{seq}.tmp",
        std::process::id()
    ));
    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("creating temp Mach-O {}", tmp_path.display()))?;
        f.write_all(&updated)
            .with_context(|| format!("writing updated Mach-O for {}", path.display()))?;
        f.set_permissions(sm.permissions())
            .with_context(|| format!("preserving permissions on {}", path.display()))?;
        crate::fs_safe::sync_to_disk(&f).ok();
        drop(f);
        fs::rename(&tmp_path, path)
            .with_context(|| format!("atomically replacing {}", path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(true)
}
