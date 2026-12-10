//! Fast read-only Mach-O `LC_SYMTAB` inspection verifying Swift dynamic-replacement `TX` slots
//! before starting `xcloom preview --live`.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;
const LC_SYMTAB: u32 = 0x02;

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
    let hdr = read_exact_at(file, slice_offset, hdr_size, "Mach-O header")?;
    let ncmds = read_u32(&hdr, 16, be)? as usize;
    let sizeofcmds = read_u32(&hdr, 20, be)? as usize;
    if sizeofcmds > MAX_LOAD_CMDS_BYTES {
        bail!("Mach-O sizeofcmds {sizeofcmds} exceeds limit");
    }
    if (hdr_size as u64).saturating_add(sizeofcmds as u64) > slice_size {
        bail!("Mach-O load commands exceed slice length");
    }
    let cmds = read_exact_at(
        file,
        slice_offset + hdr_size as u64,
        sizeofcmds,
        "Mach-O load commands",
    )?;

    let mut symtabs: Vec<(u64, usize, u64, usize)> = Vec::new();
    let mut off = 0usize;
    for _ in 0..ncmds {
        if off + 8 > cmds.len() {
            bail!("truncated Mach-O load command at {off}");
        }
        let cmd = read_u32(&cmds, off, be)?;
        let cmdsize = read_u32(&cmds, off + 4, be)? as usize;
        if cmdsize < 8 || off.saturating_add(cmdsize) > cmds.len() {
            bail!("invalid Mach-O load command size {cmdsize} at {off}");
        }
        if cmd == LC_SYMTAB && cmdsize >= 24 {
            let symoff = u64::from(read_u32(&cmds, off + 8, be)?);
            let nsyms = read_u32(&cmds, off + 12, be)? as usize;
            let stroff = u64::from(read_u32(&cmds, off + 16, be)?);
            let strsize = read_u32(&cmds, off + 20, be)? as usize;
            symtabs.push((symoff, nsyms, stroff, strsize));
        }
        off += cmdsize;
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
mod tests {
    use super::*;

    /// Build a minimal valid 64-bit little-endian Mach-O containing one `LC_SYMTAB` with the
    /// supplied `N_SECT` defined symbol names.
    fn synthetic_macho64_with_symbols(symbols: &[&str]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut str_offsets = Vec::with_capacity(symbols.len());
        for sym in symbols {
            str_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(sym.as_bytes());
            strtab.push(0);
        }

        let hdr_size = 32u32;
        let symtab_cmd_size = 24u32;
        let symoff = hdr_size + symtab_cmd_size;
        let nsyms = symbols.len() as u32;
        let stroff = symoff + nsyms * 16;
        let strsize = strtab.len() as u32;

        let mut buf = Vec::new();
        // mach_header_64 (little-endian)
        buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        buf.extend_from_slice(&symtab_cmd_size.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // symtab_command
        buf.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        buf.extend_from_slice(&symtab_cmd_size.to_le_bytes());
        buf.extend_from_slice(&symoff.to_le_bytes());
        buf.extend_from_slice(&nsyms.to_le_bytes());
        buf.extend_from_slice(&stroff.to_le_bytes());
        buf.extend_from_slice(&strsize.to_le_bytes());

        // nlist_64 entries (n_type = 0x0f = N_SECT | N_EXT, n_sect = 1)
        for off in str_offsets {
            buf.extend_from_slice(&off.to_le_bytes());
            buf.push(0x0f); // n_type: N_SECT | N_EXT
            buf.push(1); // n_sect
            buf.extend_from_slice(&0u16.to_le_bytes()); // n_desc
            buf.extend_from_slice(&0x1000u64.to_le_bytes()); // n_value
        }

        buf.extend_from_slice(&strtab);
        buf
    }

    fn write_minimal_app(dir: &Path, name: &str, macho: &[u8]) -> PathBuf {
        let app = dir.join(format!("{name}.app"));
        fs::create_dir_all(&app).unwrap();
        let plist_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n\
             <key>CFBundleExecutable</key><string>{name}</string>\n\
             <key>CFBundleIdentifier</key><string>com.example.{name}</string>\n\
             </dict></plist>\n"
        );
        fs::write(app.join("Info.plist"), plist_xml).unwrap();
        fs::write(app.join(name), macho).unwrap();
        app
    }

    #[test]
    fn detects_swift_tx_slots_when_present_and_warns_when_absent() {
        let td = tempfile::tempdir().unwrap();

        let with_tx = synthetic_macho64_with_symbols(&[
            "_$s12XCLoomT3Demo11ContentViewV4bodyQrvg",
            "_$s12XCLoomT3Demo11ContentViewV4bodyQrvgTX",
            "_main",
        ]);
        let app_ready = write_minimal_app(td.path(), "ReadyApp", &with_tx);
        let ready = inspect_app_bundle_swift_tx_slots(&app_ready).unwrap();
        assert!(ready.has_swift_tx_slots);
        assert_eq!(ready.tx_symbol_count, 1);
        assert_eq!(ready.swift_symbol_count, 2);
        assert_eq!(
            ready.sample_tx_symbol.as_deref(),
            Some("_$s12XCLoomT3Demo11ContentViewV4bodyQrvgTX")
        );

        let without_tx =
            synthetic_macho64_with_symbols(&["_$s12XCLoomT3Demo11ContentViewV4bodyQrvg", "_main"]);
        let app_plain = write_minimal_app(td.path(), "PlainApp", &without_tx);
        let plain = inspect_app_bundle_swift_tx_slots(&app_plain).unwrap();
        assert!(!plain.has_swift_tx_slots);
        assert_eq!(plain.tx_symbol_count, 0);
        assert_eq!(plain.swift_symbol_count, 1);

        let warning = format_missing_tx_slots_warning(&plain, true);
        assert!(warning.contains("XCLOOM-PREVIEW-NO-TX-SLOTS"), "{warning}");
        assert!(warning.contains("-enable-implicit-dynamic"), "{warning}");
        assert!(warning.contains("-Wl,-interposable"), "{warning}");
        assert!(
            warning.contains("xcloom preview --live --repo"),
            "{warning}"
        );
    }

    #[test]
    fn scans_debug_dylib_companion_for_swift_tx_slots() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("DebugDylibApp.app");
        fs::create_dir_all(&app).unwrap();
        let plist_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n\
             <key>CFBundleExecutable</key><string>DebugDylibApp</string>\n\
             <key>CFBundleIdentifier</key><string>com.example.DebugDylibApp</string>\n\
             </dict></plist>\n";
        fs::write(app.join("Info.plist"), plist_xml).unwrap();

        // Tiny stub executable with 0 Swift symbols that loads @rpath/DebugDylibApp.debug.dylib.
        let mut stub_padded = vec![0u8; 0x2000];
        stub_padded[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        stub_padded[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        stub_padded[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        stub_padded[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        stub_padded[20..24].copy_from_slice(&152u32.to_le_bytes()); // LC_SEGMENT_64 (__TEXT)
        let c0 = 32usize;
        stub_padded[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        stub_padded[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        stub_padded[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        stub_padded[c0 + 32..c0 + 40].copy_from_slice(&0x2000u64.to_le_bytes());
        stub_padded[c0 + 48..c0 + 56].copy_from_slice(&0x2000u64.to_le_bytes());
        stub_padded[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
        let s0 = c0 + 72;
        stub_padded[s0..s0 + 6].copy_from_slice(b"__text");
        stub_padded[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        stub_padded[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        stub_padded[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        let stub = xcloom_core::macho::inject_lc_load_dylib(
            &stub_padded,
            "@rpath/DebugDylibApp.debug.dylib",
        )
        .unwrap();
        fs::write(app.join("DebugDylibApp"), &stub).unwrap();

        let debug_dylib = synthetic_macho64_with_symbols(&[
            "_$s13DebugDylibApp11ContentViewV4bodyQrvg",
            "_$s13DebugDylibApp11ContentViewV4bodyQrvgTX",
        ]);
        fs::write(app.join("DebugDylibApp.debug.dylib"), &debug_dylib).unwrap();

        let check = inspect_app_bundle_swift_tx_slots(&app).unwrap();
        assert!(
            check.has_swift_tx_slots,
            "expected TX slots from .debug.dylib companion: {check:?}"
        );
        assert_eq!(check.tx_symbol_count, 1);
        assert_eq!(check.swift_symbol_count, 2);
        assert_eq!(
            check.sample_tx_symbol.as_deref(),
            Some("_$s13DebugDylibApp11ContentViewV4bodyQrvgTX")
        );

        // Missing linked `.debug.dylib` companion must fail closed instead of silently reporting 0 TX slots.
        fs::remove_file(app.join("DebugDylibApp.debug.dylib")).unwrap();
        let err = inspect_app_bundle_swift_tx_slots(&app)
            .expect_err("missing linked debug dylib companion must fail closed");
        assert!(
            matches!(
                err.downcast_ref::<xcloom_core::macho::CodeIdentityError>(),
                Some(xcloom_core::macho::CodeIdentityError::MissingDebugDylibCompanion(_))
            ),
            "expected MissingDebugDylibCompanion, got: {err:#}"
        );
    }

    #[test]
    fn scans_two_layer_code_dylib_for_swift_tx_slots() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("TwoLayerTxApp.app");
        fs::create_dir_all(app.join("Frameworks")).unwrap();
        let plist_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n\
             <key>CFBundleExecutable</key><string>TwoLayerTxApp</string>\n\
             <key>CFBundleIdentifier</key><string>com.example.TwoLayerTxApp</string>\n\
             <key>XCLoomCodeDylibRelPath</key><string>Frameworks/libXCLoomAppCode.dylib</string>\n\
             </dict></plist>\n";
        fs::write(app.join("Info.plist"), plist_xml).unwrap();
        let stub = synthetic_macho64_with_symbols(&["_main"]);
        let code_dylib = synthetic_macho64_with_symbols(&[
            "_$s13TwoLayerTxApp11ContentViewV4bodyQrvg",
            "_$s13TwoLayerTxApp11ContentViewV4bodyQrvgTX",
        ]);
        fs::write(app.join("TwoLayerTxApp"), &stub).unwrap();
        fs::write(app.join("Frameworks/libXCLoomAppCode.dylib"), &code_dylib).unwrap();

        let check = inspect_app_bundle_swift_tx_slots(&app).unwrap();
        assert!(check.has_swift_tx_slots);
        assert_eq!(check.tx_symbol_count, 1);
        assert_eq!(
            check.executable_path,
            app.join("Frameworks/libXCLoomAppCode.dylib")
        );
    }
}
