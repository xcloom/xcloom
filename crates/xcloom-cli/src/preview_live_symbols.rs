//! Fast read-only Mach-O `LC_SYMTAB` inspection verifying Swift dynamic-replacement `TX` slots
//! before starting `xcloom preview --live`.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use xcloom_core::macho::{
    parse_macho_load_commands, FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, LC_SYMTAB,
    MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64,
};

/// Cap individual symtab/strtab reads to avoid pathological allocations on malformed binaries.
const MAX_SYMTAB_READ_BYTES: usize = 128 * 1024 * 1024;
const MAX_LOAD_CMDS_BYTES: usize = 4 * 1024 * 1024;
const MAX_FAT_ARCHES: usize = 64;

/// Read-only inspection result for Swift dynamic-replacement `TX` slots in a host `.app` binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct HostBinaryTxCheck {
    pub(crate) executable_path: PathBuf,
    pub(crate) has_swift_tx_slots: bool,
    pub(crate) tx_symbol_count: usize,
    pub(crate) swift_symbol_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sample_tx_symbol: Option<String>,
}

fn read_u32(buf: &[u8], off: usize, be: bool) -> Result<u32> {
    let b: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("Mach-O u32 read out of bounds at {off}"))?
        .try_into()
        .unwrap();
    Ok(if be {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    })
}

fn read_u64(buf: &[u8], off: usize, be: bool) -> Result<u64> {
    let b: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or_else(|| anyhow::anyhow!("Mach-O u64 read out of bounds at {off}"))?
        .try_into()
        .unwrap();
    Ok(if be {
        u64::from_be_bytes(b)
    } else {
        u64::from_le_bytes(b)
    })
}

fn read_exact_at(file: &mut File, offset: u64, len: usize, what: &str) -> Result<Vec<u8>> {
    if len > MAX_SYMTAB_READ_BYTES {
        bail!("{what} size {len} exceeds maximum allowed {MAX_SYMTAB_READ_BYTES} bytes");
    }
    file.seek(SeekFrom::Start(offset))
        .with_context(|| format!("seeking to {what} at offset {offset}"))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)
        .with_context(|| format!("reading {what} ({len} bytes at offset {offset})"))?;
    Ok(buf)
}

fn is_swift_mangled_symbol(sym: &str) -> bool {
    sym.starts_with("_$s")
        || sym.starts_with("$s")
        || sym.starts_with("_$S")
        || sym.starts_with("$S")
}

/// Matches Swift `DynamicReplacementChainEntry` symbols (`_$s...TX`) rebound by `hot_rebind.c`.
pub(crate) fn is_swift_tx_slot_symbol(sym: &str) -> bool {
    is_swift_mangled_symbol(sym) && sym.len() >= 7 && sym.ends_with("TX")
}

fn cstr_at(strtab: &[u8], off: usize) -> &str {
    let tail = &strtab[off..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).unwrap_or("")
}

fn scan_macho_slice_symtab(
    file: &mut File,
    slice_offset: u64,
    slice_size: u64,
    tx_count: &mut usize,
    swift_count: &mut usize,
    sample_tx: &mut Option<String>,
) -> Result<()> {
    if slice_size < 28 {
        bail!("Mach-O slice too small ({slice_size} bytes)");
    }
    let magic_buf = read_exact_at(file, slice_offset, 4, "Mach-O magic")?;
    let raw_be = u32::from_be_bytes([magic_buf[0], magic_buf[1], magic_buf[2], magic_buf[3]]);
    let (is_64, be) = match raw_be {
        MH_MAGIC_64 => (true, true),
        MH_CIGAM_64 => (true, false),
        MH_MAGIC => (false, true),
        MH_CIGAM => (false, false),
        _ => bail!("unrecognized Mach-O magic {raw_be:#x}"),
    };
    let hdr_size: usize = if is_64 { 32 } else { 28 };
    if (hdr_size as u64) > slice_size {
        bail!("truncated Mach-O header");
    }
    let mut hdr_and_cmds = read_exact_at(file, slice_offset, hdr_size, "Mach-O header")?;
    let sizeofcmds = read_u32(&hdr_and_cmds, 20, be)? as usize;
    if sizeofcmds > MAX_LOAD_CMDS_BYTES {
        bail!("Mach-O sizeofcmds {sizeofcmds} exceeds limit");
    }
    if (hdr_size as u64).saturating_add(sizeofcmds as u64) > slice_size {
        bail!("Mach-O load commands exceed slice length");
    }
    hdr_and_cmds.resize(hdr_size + sizeofcmds, 0);
    file.read_exact(&mut hdr_and_cmds[hdr_size..])
        .with_context(|| {
            format!(
                "reading Mach-O load commands ({sizeofcmds} bytes at offset {})",
                slice_offset + hdr_size as u64
            )
        })?;

    let (hdr_info, cmds) = parse_macho_load_commands(&hdr_and_cmds)?;
    let be = hdr_info.big_endian;
    let mut symtabs: Vec<(u64, usize, u64, usize)> = Vec::new();
    for lc in cmds {
        if lc.cmd == LC_SYMTAB && lc.cmdsize >= 24 {
            let symoff = u64::from(read_u32(lc.data, 8, be)?);
            let nsyms = read_u32(lc.data, 12, be)? as usize;
            let stroff = u64::from(read_u32(lc.data, 16, be)?);
            let strsize = read_u32(lc.data, 20, be)? as usize;
            symtabs.push((symoff, nsyms, stroff, strsize));
        }
    }

    let nlist_size: usize = if is_64 { 16 } else { 12 };
    for (symoff, nsyms, stroff, strsize) in symtabs {
        if nsyms == 0 || strsize == 0 {
            continue;
        }
        let sym_bytes_len = nsyms
            .checked_mul(nlist_size)
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB nsyms overflow"))?;
        if symoff.saturating_add(sym_bytes_len as u64) > slice_size
            || stroff.saturating_add(strsize as u64) > slice_size
        {
            bail!("LC_SYMTAB table bounds exceed Mach-O slice");
        }
        let sym_bytes = read_exact_at(
            file,
            slice_offset + symoff,
            sym_bytes_len,
            "LC_SYMTAB nlist",
        )?;
        let strtab = read_exact_at(file, slice_offset + stroff, strsize, "LC_SYMTAB strtab")?;

        for i in 0..nsyms {
            let p = i * nlist_size;
            let n_strx = read_u32(&sym_bytes, p, be)? as usize;
            let n_type = sym_bytes[p + 4];
            // Skip STAB debug entries and undefined symbols; keep N_SECT defined symbols.
            if (n_type & 0xe0) != 0 || (n_type & 0x0e) != 0x0e {
                continue;
            }
            if n_strx >= strtab.len() {
                continue;
            }
            let sym = cstr_at(&strtab, n_strx);
            if sym.is_empty() || !is_swift_mangled_symbol(sym) {
                continue;
            }
            *swift_count = swift_count.saturating_add(1);
            if is_swift_tx_slot_symbol(sym) {
                *tx_count = tx_count.saturating_add(1);
                if sample_tx.is_none() {
                    *sample_tx = Some(sym.to_string());
                }
            }
        }
    }
    Ok(())
}

/// Inspect a Mach-O file (thin 32/64-bit or fat/fat64) in read-only mode and count defined Swift
/// symbols and Swift dynamic-replacement `TX` slots.
pub(crate) fn scan_macho_file_swift_tx_slots(
    path: &Path,
) -> Result<(usize, usize, Option<String>)> {
    let mut file =
        File::open(path).with_context(|| format!("opening Mach-O binary {}", path.display()))?;
    let file_len = file
        .metadata()
        .with_context(|| format!("reading metadata of {}", path.display()))?
        .len();
    if file_len < 8 {
        bail!("file too small to be Mach-O ({file_len} bytes)");
    }

    let mut tx_count = 0usize;
    let mut swift_count = 0usize;
    let mut sample_tx: Option<String> = None;

    let head = read_exact_at(&mut file, 0, 8, "Mach-O header prefix")?;
    let raw_be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    match raw_be {
        FAT_MAGIC | FAT_CIGAM => {
            let be = raw_be == FAT_MAGIC;
            let nfat = read_u32(&head, 4, be)? as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("unreasonable fat nfat_arch {nfat}");
            }
            let table = read_exact_at(&mut file, 8, nfat * 20, "fat_arch table")?;
            for i in 0..nfat {
                let offset = u64::from(read_u32(&table, i * 20 + 8, be)?);
                let size = u64::from(read_u32(&table, i * 20 + 12, be)?);
                if offset.saturating_add(size) > file_len {
                    bail!("fat_arch slice out of bounds");
                }
                scan_macho_slice_symtab(
                    &mut file,
                    offset,
                    size,
                    &mut tx_count,
                    &mut swift_count,
                    &mut sample_tx,
                )?;
            }
        }
        FAT_MAGIC_64 | FAT_CIGAM_64 => {
            let be = raw_be == FAT_MAGIC_64;
            let nfat = read_u32(&head, 4, be)? as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("unreasonable fat64 nfat_arch {nfat}");
            }
            let table = read_exact_at(&mut file, 8, nfat * 32, "fat_arch_64 table")?;
            for i in 0..nfat {
                let offset = read_u64(&table, i * 32 + 8, be)?;
                let size = read_u64(&table, i * 32 + 16, be)?;
                if offset.saturating_add(size) > file_len {
                    bail!("fat_arch_64 slice out of bounds");
                }
                scan_macho_slice_symtab(
                    &mut file,
                    offset,
                    size,
                    &mut tx_count,
                    &mut swift_count,
                    &mut sample_tx,
                )?;
            }
        }
        _ => {
            scan_macho_slice_symtab(
                &mut file,
                0,
                file_len,
                &mut tx_count,
                &mut swift_count,
                &mut sample_tx,
            )?;
        }
    }

    Ok((tx_count, swift_count, sample_tx))
}

/// Inspect an `.app` bundle's active code image (`SingleBinary`, Xcode `<Exec>.debug.dylib`
/// companion, or `XcloomTwoLayer` code dylib, plus the launch executable and embedded user
/// frameworks if still 0 `TX` slots) to determine whether Swift hot-reload dynamic-replacement
/// `TX` slots are present.
pub(crate) fn inspect_app_bundle_swift_tx_slots(app_dir: &Path) -> Result<HostBinaryTxCheck> {
    let observed = xcloom_core::macho::observe_app_layout(app_dir)?;
    let executable_path = observed.code_image_path.clone();
    let (mut tx_symbol_count, mut swift_symbol_count, mut sample_tx_symbol) =
        scan_macho_file_swift_tx_slots(&observed.code_image_path)?;

    if tx_symbol_count == 0 && observed.launch_executable_path != observed.code_image_path {
        let (launch_tx, launch_swift, launch_sample) =
            scan_macho_file_swift_tx_slots(&observed.launch_executable_path)?;
        tx_symbol_count = tx_symbol_count.saturating_add(launch_tx);
        swift_symbol_count = swift_symbol_count.saturating_add(launch_swift);
        if sample_tx_symbol.is_none() {
            sample_tx_symbol = launch_sample;
        }
    }

    if tx_symbol_count == 0 {
        let frameworks_dir = app_dir.join("Frameworks");
        if let Ok(entries) = fs::read_dir(&frameworks_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_framework = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("framework"));
                if !is_framework || !path.is_dir() {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let fw_bin = path.join(stem);
                if !fw_bin.is_file() {
                    continue;
                }
                if let Ok((fw_tx, fw_swift, fw_sample)) = scan_macho_file_swift_tx_slots(&fw_bin) {
                    tx_symbol_count = tx_symbol_count.saturating_add(fw_tx);
                    swift_symbol_count = swift_symbol_count.saturating_add(fw_swift);
                    if sample_tx_symbol.is_none() {
                        sample_tx_symbol = fw_sample;
                    }
                }
            }
        }
    }

    Ok(HostBinaryTxCheck {
        executable_path,
        has_swift_tx_slots: tx_symbol_count > 0,
        tx_symbol_count,
        swift_symbol_count,
        sample_tx_symbol,
    })
}

/// Actionable startup warning emitted when a live-preview host binary contains 0 Swift `TX` slots.
pub(crate) fn format_missing_tx_slots_warning(
    check: &HostBinaryTxCheck,
    is_prebuilt_target: bool,
) -> String {
    let exec_name = check
        .executable_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App");
    if is_prebuilt_target {
        format!(
            "XCLOOM-PREVIEW-NO-TX-SLOTS: prebuilt --target executable '{exec_name}' has 0 Swift dynamic-replacement TX slots (swift_symbols={}). Swift hot reload will be a no-op because the binary was built without '-Xfrontend -enable-implicit-dynamic -Xfrontend -enable-private-imports' and '-Wl,-interposable'. Rebuild from source with `xcloom preview --live --repo <path>` (omit `--target`) or rebuild your target with those flags.",
            check.swift_symbol_count
        )
    } else {
        format!(
            "XCLOOM-PREVIEW-NO-TX-SLOTS: built executable '{exec_name}' has 0 Swift dynamic-replacement TX slots (swift_symbols={}). Verify that OTHER_SWIFT_FLAGS and OTHER_LDFLAGS in your project include `$(inherited)` so `-Xfrontend -enable-implicit-dynamic` and `-Wl,-interposable` are preserved.",
            check.swift_symbol_count
        )
    }
}

#[cfg(test)]
#[path = "preview_live_symbols_tests.rs"]
mod tests;
