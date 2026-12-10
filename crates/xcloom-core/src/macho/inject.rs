use super::parse::{checked_segment_nsects, enumerate_macho_file_slices, MAX_MACHO_SIZEOFCMDS};
use super::{
    cstr_nul_trimmed, is_thin_macho_magic, read_u32, read_u64, write_u32, write_u64, FAT_CIGAM,
    FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE, LC_DATA_IN_CODE,
    LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_DYSYMTAB,
    LC_FUNCTION_STARTS, LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB,
    LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB,
};
use crate::fs_safe::open_bounded_regular_file;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Reserved bytes kept free after injected `LC_LOAD_DYLIB` commands so code signing can
/// re-add `LC_CODE_SIGNATURE` (16 bytes).
pub const LC_CODE_SIGNATURE_CMD_RESERVE: usize = 16;

/// Maximum headerpad slack scanned past `cmds_end` to detect non-zero bytes before Stage 3.
const MAX_HEADERPAD_SLACK_SCAN: usize = 64 * 1024;
const SYMTAB_CHUNK_BYTES: usize = 64 * 1024;
const STRTAB_STREAM_CHUNK_BYTES: usize = 256 * 1024;
const OBJC_CLASSNAME_CHUNK_BYTES: usize = 64 * 1024;
const MAX_RUNTIME_COMPAT_OBJC_CLASSNAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_RUNTIME_COMPAT_SYMS: usize = 500_000;
/// Bounded per-symbol name length during sequential `strtab` streaming (deep Swift mangled
/// names reach ~5 KiB in real iOS apps). Kept strictly below [`STRTAB_STREAM_CHUNK_BYTES`] so
/// any symbol straddling a chunk boundary fits inside one slid-and-refilled chunk.
const MAX_STREAM_SYM_NAME_BYTES: usize = 16 * 1024;
const MAX_OBJC_CLASSNAME_LEN: usize = 512;

const _: () = assert!(MAX_STREAM_SYM_NAME_BYTES < STRTAB_STREAM_CHUNK_BYTES);

/// Measured Mach-O load-command table and raw header-padding headroom.
///
/// - `free_headerpad_bytes` is the raw headroom (`first_data_offset - load_commands_end_offset`)
///   before stripping any existing `LC_CODE_SIGNATURE` load command; [`inject_lc_load_dylib`]
///   additionally reclaims an existing `LC_CODE_SIGNATURE` command's bytes when present and
///   reserves 16 bytes for the re-signed `LC_CODE_SIGNATURE`.
/// - `first_sect_offset` falls back to the slice length when no non-zerofill section exists.
/// - `first_data_offset` is the minimum across non-zerofill sections, non-`__PAGEZERO` sectionless
///   segments, linkedit tables, and the slice length.
/// - For Universal FAT binaries, [`inspect_macho_headerpad`] reports the slice with the smallest
///   `free_headerpad_bytes` because that limiting slice governs `LC_LOAD_DYLIB` injection headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoHeaderpadInfo {
    pub macho_header_bytes: u64,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub load_commands_end_offset: u64,
    pub first_sect_offset: u64,
    pub first_data_offset: u64,
    pub free_headerpad_bytes: u64,
}

/// Read-only `LC_LOAD_DYLIB` headroom for one Mach-O slice, computed with the same
/// `LC_CODE_SIGNATURE` reclaim, 16-byte reserve, and zero-slack rules that
/// [`inject_lc_load_dylib`] enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceInjectionHeadroom {
    pub is_64: bool,
    /// End of existing load commands before stripping `LC_CODE_SIGNATURE` (`hdr_size + sizeofcmds`).
    pub cmds_end_offset: u64,
    /// Earliest non-zero data/section/linkedit offset (`data_floor` in `inject_lc_load_dylib`).
    pub data_floor_offset: u64,
    /// Bytes reclaimed by stripping an existing `LC_CODE_SIGNATURE` load command (`0` if unsigned).
    pub reclaimed_codesig_cmd_bytes: u64,
    /// Offset of the first non-zero byte inside the headerpad slack `[cmds_end_offset..data_floor_offset]`
    /// (scanned up to 64 KiB past `cmds_end_offset`), if any.
    pub first_nonzero_pad_offset: Option<u64>,
    /// Existing `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` paths present in this slice so idempotent
    /// re-injection skips commands that are already loaded.
    pub existing_dylib_loads: Vec<String>,
}

impl SliceInjectionHeadroom {
    /// Load-command insertion offset after stripping any existing `LC_CODE_SIGNATURE` command.
    pub fn post_strip_cmds_end(&self) -> u64 {
        self.cmds_end_offset
            .saturating_sub(self.reclaimed_codesig_cmd_bytes)
    }

    /// Raw free headerpad before reclaiming any existing `LC_CODE_SIGNATURE` load command.
    pub fn raw_free_bytes(&self) -> u64 {
        self.data_floor_offset.saturating_sub(self.cmds_end_offset)
    }

    /// Total free headerpad after stripping `LC_CODE_SIGNATURE` (`data_floor - post_strip_cmds_end`),
    /// matching [`inject_lc_load_dylib`]'s `available_pad`.
    pub fn post_strip_available_bytes(&self) -> u64 {
        self.data_floor_offset
            .saturating_sub(self.post_strip_cmds_end())
    }

    /// Net bytes usable for new `LC_LOAD_DYLIB` commands after reserving
    /// [`LC_CODE_SIGNATURE_CMD_RESERVE`] (16 bytes) for re-signing.
    pub fn usable_bytes(&self) -> u64 {
        self.post_strip_available_bytes()
            .saturating_sub(LC_CODE_SIGNATURE_CMD_RESERVE as u64)
    }
}

/// Outcome of checking a batch of `LC_LOAD_DYLIB` install names against [`InjectionHeadroom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InjectionHeadroomCheck {
    pub fits: bool,
    /// Net usable bytes for new `LC_LOAD_DYLIB` commands on the limiting slice (after the 16-byte
    /// `LC_CODE_SIGNATURE` reserve).
    pub available_bytes: u64,
    /// Total aligned `LC_LOAD_DYLIB` command bytes needed for install names not already loaded on
    /// the limiting slice (`0` when every requested install name is already present).
    pub required_bytes: u64,
    /// Reserved `LC_CODE_SIGNATURE` command bytes (`16` when `required_bytes > 0`, else `0`).
    pub reserve_bytes: u64,
    /// Total post-strip free bytes on the limiting slice (`available_pad` in `inject_lc_load_dylib`).
    pub post_strip_available_bytes: u64,
    /// Total post-strip bytes required on the limiting slice (`required_bytes + reserve_bytes`).
    pub post_strip_required_bytes: u64,
    /// Offset of the first non-zero byte inside the required injection region when non-zero
    /// padding blocks [`inject_lc_load_dylib`].
    pub nonzero_pad_offset: Option<u64>,
    /// Post-strip load-command insertion start offset on the limiting slice.
    pub injection_start_offset: u64,
}

/// Read-only `LC_LOAD_DYLIB` injection headroom across all slices of a thin or Universal Mach-O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionHeadroom {
    /// Per-slice headroom details used for exact multi-dylib and idempotent batch checks.
    pub slices: Vec<SliceInjectionHeadroom>,
}

impl InjectionHeadroom {
    /// Build an [`InjectionHeadroom`] from validated per-slice measurements.
    pub fn from_slices(slices: Vec<SliceInjectionHeadroom>) -> Result<Self> {
        if slices.is_empty() {
            bail!("Mach-O binary has zero slices");
        }
        Ok(Self { slices })
    }

    /// Minimum [`SliceInjectionHeadroom::usable_bytes`] across all slices.
    pub fn usable_bytes(&self) -> u64 {
        self.slices
            .iter()
            .map(SliceInjectionHeadroom::usable_bytes)
            .min()
            .unwrap_or(0)
    }

    /// Minimum [`SliceInjectionHeadroom::post_strip_available_bytes`] across all slices.
    pub fn post_strip_available_bytes(&self) -> u64 {
        self.slices
            .iter()
            .map(SliceInjectionHeadroom::post_strip_available_bytes)
            .min()
            .unwrap_or(0)
    }

    /// Pure zero-I/O preflight checking whether sequentially injecting all `install_names` into
    /// every slice will fit using [`inject_lc_load_dylib`]'s exact formula (accounting for
    /// `LC_CODE_SIGNATURE` reclaim, 16-byte re-signing reserve, zero-slack validation, and
    /// idempotent skipping of install names already present in a slice).
    pub fn check_install_names(&self, install_names: &[&str]) -> Result<InjectionHeadroomCheck> {
        if self.slices.is_empty() {
            bail!("Mach-O injection headroom contains zero slices");
        }
        let mut unique_names: Vec<&str> = Vec::with_capacity(install_names.len());
        for &name in install_names {
            // Validate every requested install name up front (even if already present).
            let _ = lc_load_dylib_cmdsize(name, true)?;
            if !unique_names.contains(&name) {
                unique_names.push(name);
            }
        }

        let mut worst_fail: Option<((u64, u8), InjectionHeadroomCheck)> = None;
        let mut tightest_pass: Option<(u64, InjectionHeadroomCheck)> = None;

        for slice in &self.slices {
            let mut needed_cmds = 0u64;
            for &name in &unique_names {
                if slice.existing_dylib_loads.iter().any(|d| d == name) {
                    continue;
                }
                let cmd_sz = lc_load_dylib_cmdsize(name, slice.is_64)? as u64;
                needed_cmds = needed_cmds
                    .checked_add(cmd_sz)
                    .ok_or_else(|| anyhow::anyhow!("Mach-O required headerpad overflow"))?;
            }
            let reserve = if needed_cmds > 0 {
                LC_CODE_SIGNATURE_CMD_RESERVE as u64
            } else {
                0
            };
            let post_strip_required = needed_cmds
                .checked_add(reserve)
                .ok_or_else(|| anyhow::anyhow!("Mach-O required headerpad overflow"))?;
            let post_strip_avail = slice.post_strip_available_bytes();
            let start_off = slice.post_strip_cmds_end();
            let reserved_end = start_off
                .checked_add(post_strip_required)
                .ok_or_else(|| anyhow::anyhow!("Mach-O headerpad end offset overflow"))?;
            let nonzero_pad_offset = if needed_cmds > 0 && post_strip_avail >= post_strip_required {
                slice
                    .first_nonzero_pad_offset
                    .filter(|&nz| nz < reserved_end)
            } else {
                None
            };
            let fits = post_strip_avail >= post_strip_required && nonzero_pad_offset.is_none();
            let check = InjectionHeadroomCheck {
                fits,
                available_bytes: slice.usable_bytes(),
                required_bytes: needed_cmds,
                reserve_bytes: reserve,
                post_strip_available_bytes: post_strip_avail,
                post_strip_required_bytes: post_strip_required,
                nonzero_pad_offset,
                injection_start_offset: start_off,
            };
            if !fits {
                let shortfall = post_strip_required.saturating_sub(post_strip_avail);
                let rank = (shortfall, u8::from(nonzero_pad_offset.is_some()));
                if worst_fail.is_none_or(|(prev_rank, _)| rank > prev_rank) {
                    worst_fail = Some((rank, check));
                }
            } else {
                let slack = post_strip_avail - post_strip_required;
                // Prefer reporting a slice that actually requires injection over an already-injected no-op slice.
                let prefer = match tightest_pass {
                    None => true,
                    Some((prev_slack, prev_check)) => {
                        (check.required_bytes > 0 && prev_check.required_bytes == 0)
                            || ((check.required_bytes > 0) == (prev_check.required_bytes > 0)
                                && slack < prev_slack)
                    }
                };
                if prefer {
                    tightest_pass = Some((slack, check));
                }
            }
        }

        if let Some((_, fail)) = worst_fail {
            Ok(fail)
        } else if let Some((_, pass)) = tightest_pass {
            Ok(pass)
        } else {
            bail!("Mach-O injection headroom contains zero slices")
        }
    }
}

/// Read-only static runtime-compatibility summary extracted from a thin or Universal Mach-O file
/// via bounded `O_NOFOLLOW` I/O (linked dylibs, `LC_SYMTAB` / `LC_DYSYMTAB` symbols, and
/// `__TEXT,__objc_classname` class names).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachoRuntimeCompatSummary {
    pub dylib_loads: Vec<String>,
    pub matched_symbol_needles: Vec<String>,
    /// Number of unique non-`N_STAB` `LC_SYMTAB` string-table entries inspected (deduplicated by `n_strx`).
    pub scanned_symbols: usize,
    pub scanned_objc_classes: usize,
    pub truncated: bool,
    pub truncation_reason: Option<String>,
}

/// Exact aligned byte size of an `LC_LOAD_DYLIB` load command for `install_name`
/// (`align_up(24 + install_name.len() + 1, is_64 ? 8 : 4)`).
pub fn lc_load_dylib_cmdsize(install_name: &str, is_64: bool) -> Result<usize> {
    if install_name.is_empty() || install_name.as_bytes().contains(&0) {
        bail!("LC_LOAD_DYLIB install_name must be non-empty and must not contain NUL bytes");
    }
    let cmd_align = if is_64 { 8usize } else { 4usize };
    let raw_cmd_len = 24usize
        .checked_add(install_name.len())
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| anyhow::anyhow!("install_name length overflow"))?;
    align_up_usize(raw_cmd_len, cmd_align)
}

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

#[derive(Debug, Clone, Copy)]
pub(super) struct SymtabLoc {
    pub(super) symoff: usize,
    pub(super) nsyms: usize,
    pub(super) stroff: usize,
    pub(super) strsize: usize,
}

#[derive(Debug, Clone, Copy)]
struct DysymtabRanges {
    iextdefsym: usize,
    nextdefsym: usize,
    iundefsym: usize,
    nundefsym: usize,
}

#[derive(Debug, Clone, Copy)]
struct SectionRange {
    offset: usize,
    size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DylibCollectMode {
    None,
    InjectionIdempotency,
    All,
}

struct ScannedMachoSlice {
    is_64: bool,
    be: bool,
    cputype: u32,
    headerpad: MachoHeaderpadInfo,
    linkedit: Option<LinkeditLoc>,
    codesig: Option<CodeSigLoc>,
    dylib_loads: Vec<String>,
    symtabs: Vec<SymtabLoc>,
    dysymtab: Option<DysymtabRanges>,
    objc_classnames: Vec<SectionRange>,
}

struct FatEntry {
    cputype: u32,
    cpusubtype: u32,
    offset: usize,
    size: usize,
    align: u32,
    reserved: u32,
}

enum ParsedFat {
    Thin,
    Fat {
        is_64: bool,
        be: bool,
        table_end: usize,
        entries: Vec<FatEntry>,
    },
}

fn record_nonzero_offset(first_off: &mut usize, off: u64) -> Result<()> {
    if off > 0 {
        let o = usize::try_from(off)
            .map_err(|_| anyhow::anyhow!("Mach-O data offset {off} overflows usize"))?;
        if o < *first_off {
            *first_off = o;
        }
    }
    Ok(())
}

fn parse_fat_container(macho_bytes: &[u8]) -> Result<ParsedFat> {
    if macho_bytes.len() < 8 {
        bail!("Mach-O buffer too short ({} bytes)", macho_bytes.len());
    }
    let raw_be = u32::from_be_bytes(macho_bytes[0..4].try_into().unwrap());
    let (is_64, be) = match raw_be {
        FAT_MAGIC => (false, true),
        FAT_CIGAM => (false, false),
        FAT_MAGIC_64 => (true, true),
        FAT_CIGAM_64 => (true, false),
        _ => return Ok(ParsedFat::Thin),
    };
    let kind = if is_64 { "FAT64" } else { "FAT" };
    let nfat = read_u32(macho_bytes, 4, be)? as usize;
    if nfat == 0 || nfat > 64 {
        bail!("invalid Universal {kind} nfat_arch {nfat}");
    }
    let entry_size = if is_64 { 32usize } else { 20usize };
    let table_end = 8usize
        .checked_add(nfat * entry_size)
        .ok_or_else(|| anyhow::anyhow!("{kind} header overflow"))?;
    if table_end > macho_bytes.len() {
        bail!("truncated Universal {kind} header table");
    }

    let mut entries = Vec::with_capacity(nfat);
    for i in 0..nfat {
        let p = 8 + i * entry_size;
        let cputype = read_u32(macho_bytes, p, be)?;
        let cpusubtype = read_u32(macho_bytes, p + 4, be)?;
        let (offset, size, align, reserved) = if is_64 {
            let offset = usize::try_from(read_u64(macho_bytes, p + 8, be)?)
                .map_err(|_| anyhow::anyhow!("FAT64 slice {i} offset overflow"))?;
            let size = usize::try_from(read_u64(macho_bytes, p + 16, be)?)
                .map_err(|_| anyhow::anyhow!("FAT64 slice {i} size overflow"))?;
            let align = read_u32(macho_bytes, p + 24, be)?;
            let reserved = read_u32(macho_bytes, p + 28, be)?;
            (offset, size, align, reserved)
        } else {
            let offset = read_u32(macho_bytes, p + 8, be)? as usize;
            let size = read_u32(macho_bytes, p + 12, be)? as usize;
            let align = read_u32(macho_bytes, p + 16, be)?;
            (offset, size, align, 0)
        };
        let end = offset
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("{kind} slice {i} range overflow"))?;
        if offset < table_end || end > macho_bytes.len() {
            bail!("{kind} slice {i} range {offset}..{end} out of bounds");
        }
        entries.push(FatEntry {
            cputype,
            cpusubtype,
            offset,
            size,
            align,
            reserved,
        });
    }

    Ok(ParsedFat::Fat {
        is_64,
        be,
        table_end,
        entries,
    })
}

fn scan_macho_slice_header(
    header_and_cmds: &[u8],
    slice_len: usize,
    collect_dylibs: DylibCollectMode,
) -> Result<ScannedMachoSlice> {
    if slice_len < 28 || header_and_cmds.len() < 28 {
        bail!("file too small to be Mach-O ({slice_len} bytes)");
    }
    let raw_be = u32::from_be_bytes(header_and_cmds[0..4].try_into().unwrap());
    let Some((is_64, be)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O slice magic {raw_be:#x}");
    };
    let hdr_size = if is_64 { 32usize } else { 28usize };
    if slice_len < hdr_size || header_and_cmds.len() < hdr_size {
        bail!("truncated Mach-O header ({slice_len} < {hdr_size})");
    }

    let cputype = read_u32(header_and_cmds, 4, be)?;
    let ncmds_u32 = read_u32(header_and_cmds, 16, be)?;
    let sizeofcmds_u32 = read_u32(header_and_cmds, 20, be)?;
    let ncmds = ncmds_u32 as usize;
    let sizeofcmds = sizeofcmds_u32 as usize;
    let cmds_end = hdr_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if cmds_end > slice_len || cmds_end > header_and_cmds.len() {
        bail!("Mach-O sizeofcmds ({sizeofcmds}) exceeds slice length ({slice_len})");
    }
    if ncmds > sizeofcmds / 8 {
        bail!("Mach-O ncmds ({ncmds}) cannot fit in sizeofcmds ({sizeofcmds})");
    }

    let mut first_sect_off = slice_len;
    let mut first_data_off = slice_len;
    let mut linkedit: Option<LinkeditLoc> = None;
    let mut codesig: Option<CodeSigLoc> = None;
    let mut dylib_loads: Vec<String> = Vec::new();
    let mut symtabs: Vec<SymtabLoc> = Vec::new();
    let mut dysymtab: Option<DysymtabRanges> = None;
    let mut objc_classnames: Vec<SectionRange> = Vec::new();

    let mut off = hdr_size;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|e| e > cmds_end) {
            bail!("truncated Mach-O load command at {off}");
        }
        let cmd = read_u32(header_and_cmds, off, be)?;
        let cmdsize = read_u32(header_and_cmds, off + 4, be)? as usize;
        let cmd_end = off
            .checked_add(cmdsize)
            .ok_or_else(|| anyhow::anyhow!("Mach-O cmdsize overflow"))?;
        if cmdsize < 8 || cmd_end > cmds_end {
            bail!("invalid Mach-O cmdsize {cmdsize} at {off}");
        }

        match cmd {
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB => {
                if matches!(
                    collect_dylibs,
                    DylibCollectMode::InjectionIdempotency | DylibCollectMode::All
                ) {
                    if cmdsize < 12 {
                        bail!("truncated dylib load command ({cmdsize} bytes) at {off}");
                    }
                    let name_off = read_u32(header_and_cmds, off + 8, be)? as usize;
                    if name_off < 12 || name_off >= cmdsize {
                        bail!("invalid dylib name offset {name_off} in cmdsize {cmdsize}");
                    }
                    let dylib_path = cstr_nul_trimmed(&header_and_cmds[off + name_off..cmd_end]);
                    if !dylib_path.is_empty() && !dylib_loads.contains(&dylib_path) {
                        dylib_loads.push(dylib_path);
                    }
                }
            }
            LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB | LC_LOAD_UPWARD_DYLIB => {
                if collect_dylibs == DylibCollectMode::All {
                    if cmdsize < 12 {
                        bail!("truncated dylib load command ({cmdsize} bytes) at {off}");
                    }
                    let name_off = read_u32(header_and_cmds, off + 8, be)? as usize;
                    if name_off < 12 || name_off >= cmdsize {
                        bail!("invalid dylib name offset {name_off} in cmdsize {cmdsize}");
                    }
                    let dylib_path = cstr_nul_trimmed(&header_and_cmds[off + name_off..cmd_end]);
                    if !dylib_path.is_empty() && !dylib_loads.contains(&dylib_path) {
                        dylib_loads.push(dylib_path);
                    }
                }
            }
            LC_SEGMENT_64 if is_64 => {
                if cmdsize < 72 {
                    bail!("truncated LC_SEGMENT_64 ({cmdsize} < 72) at {off}");
                }
                let segname = cstr_nul_trimmed(&header_and_cmds[off + 8..off + 24]);
                let vmsize = read_u64(header_and_cmds, off + 32, be)?;
                let fileoff = read_u64(header_and_cmds, off + 40, be)?;
                let filesize = read_u64(header_and_cmds, off + 48, be)?;
                let nsects_raw = read_u32(header_and_cmds, off + 64, be)?;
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
                    let s_size = read_u64(header_and_cmds, sp + 40, be)?;
                    let s_off = read_u32(header_and_cmds, sp + 48, be)? as u64;
                    let s_flags = read_u32(header_and_cmds, sp + 64, be)?;
                    let is_zerofill = matches!(s_flags & 0xff, 0x01 | 0x0c | 0x12);
                    if !is_zerofill && s_size > 0 {
                        record_nonzero_offset(&mut first_sect_off, s_off)?;
                        record_nonzero_offset(&mut first_data_off, s_off)?;
                        if segname == "__TEXT"
                            && s_off > 0
                            && cstr_nul_trimmed(&header_and_cmds[sp..sp + 16]) == "__objc_classname"
                            && let Ok(sec_size) = usize::try_from(s_size)
                        {
                            objc_classnames.push(SectionRange {
                                offset: s_off as usize,
                                size: sec_size,
                            });
                        }
                    }
                }
            }
            LC_SEGMENT if !is_64 => {
                if cmdsize < 56 {
                    bail!("truncated LC_SEGMENT ({cmdsize} < 56) at {off}");
                }
                let segname = cstr_nul_trimmed(&header_and_cmds[off + 8..off + 24]);
                let vmsize = read_u32(header_and_cmds, off + 28, be)? as u64;
                let fileoff = read_u32(header_and_cmds, off + 32, be)? as u64;
                let filesize = read_u32(header_and_cmds, off + 36, be)? as u64;
                let nsects_raw = read_u32(header_and_cmds, off + 48, be)?;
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
                    let s_size = read_u32(header_and_cmds, sp + 36, be)? as u64;
                    let s_off = read_u32(header_and_cmds, sp + 40, be)? as u64;
                    let s_flags = read_u32(header_and_cmds, sp + 56, be)?;
                    let is_zerofill = matches!(s_flags & 0xff, 0x01 | 0x0c | 0x12);
                    if !is_zerofill && s_size > 0 {
                        record_nonzero_offset(&mut first_sect_off, s_off)?;
                        record_nonzero_offset(&mut first_data_off, s_off)?;
                        if segname == "__TEXT"
                            && s_off > 0
                            && cstr_nul_trimmed(&header_and_cmds[sp..sp + 16]) == "__objc_classname"
                        {
                            objc_classnames.push(SectionRange {
                                offset: s_off as usize,
                                size: s_size as usize,
                            });
                        }
                    }
                }
            }
            LC_SYMTAB => {
                if cmdsize < 24 {
                    bail!("truncated LC_SYMTAB ({cmdsize} < 24) at {off}");
                }
                let symoff = read_u32(header_and_cmds, off + 8, be)? as u64;
                let nsyms = read_u32(header_and_cmds, off + 12, be)?;
                let stroff = read_u32(header_and_cmds, off + 16, be)? as u64;
                let strsize = read_u32(header_and_cmds, off + 20, be)?;
                if nsyms > 0 {
                    record_nonzero_offset(&mut first_data_off, symoff)?;
                }
                if strsize > 0 {
                    record_nonzero_offset(&mut first_data_off, stroff)?;
                }
                symtabs.push(SymtabLoc {
                    symoff: symoff as usize,
                    nsyms: nsyms as usize,
                    stroff: stroff as usize,
                    strsize: strsize as usize,
                });
            }
            LC_DYSYMTAB => {
                if cmdsize < 80 {
                    bail!("truncated LC_DYSYMTAB ({cmdsize} < 80) at {off}");
                }
                dysymtab = Some(DysymtabRanges {
                    iextdefsym: read_u32(header_and_cmds, off + 16, be)? as usize,
                    nextdefsym: read_u32(header_and_cmds, off + 20, be)? as usize,
                    iundefsym: read_u32(header_and_cmds, off + 24, be)? as usize,
                    nundefsym: read_u32(header_and_cmds, off + 28, be)? as usize,
                });
                for pair_off in [32usize, 40, 48, 56, 64, 72] {
                    let d_off = read_u32(header_and_cmds, off + pair_off, be)? as u64;
                    let d_cnt = read_u32(header_and_cmds, off + pair_off + 4, be)?;
                    if d_cnt > 0 {
                        record_nonzero_offset(&mut first_data_off, d_off)?;
                    }
                }
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                if cmdsize < 48 {
                    bail!("truncated LC_DYLD_INFO ({cmdsize} < 48) at {off}");
                }
                for pair_off in [8usize, 16, 24, 32, 40] {
                    let d_off = read_u32(header_and_cmds, off + pair_off, be)? as u64;
                    let d_sz = read_u32(header_and_cmds, off + pair_off + 4, be)?;
                    if d_sz > 0 {
                        record_nonzero_offset(&mut first_data_off, d_off)?;
                    }
                }
            }
            LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE
            | LC_DYLD_EXPORTS_TRIE
            | LC_DYLD_CHAINED_FIXUPS => {
                if cmdsize < 16 {
                    bail!("truncated linkedit data command {cmd:#x} ({cmdsize} < 16) at {off}");
                }
                let d_off = read_u32(header_and_cmds, off + 8, be)? as u64;
                let d_sz = read_u32(header_and_cmds, off + 12, be)?;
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
                let dataoff = read_u32(header_and_cmds, off + 8, be)? as usize;
                let datasize = read_u32(header_and_cmds, off + 12, be)? as usize;
                if datasize > 0 {
                    record_nonzero_offset(&mut first_data_off, dataoff as u64)?;
                }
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

    let first_sect_off = first_sect_off.min(slice_len);
    let first_data_off = first_data_off.min(slice_len);
    let free_headerpad_bytes = first_data_off.saturating_sub(cmds_end) as u64;

    Ok(ScannedMachoSlice {
        is_64,
        be,
        cputype,
        headerpad: MachoHeaderpadInfo {
            macho_header_bytes: hdr_size as u64,
            ncmds: ncmds_u32,
            sizeofcmds: sizeofcmds_u32,
            load_commands_end_offset: cmds_end as u64,
            first_sect_offset: first_sect_off as u64,
            first_data_offset: first_data_off as u64,
            free_headerpad_bytes,
        },
        linkedit,
        codesig,
        dylib_loads,
        symtabs,
        dysymtab,
        objc_classnames,
    })
}

fn scan_macho_slice(slice: &[u8], collect_dylibs: DylibCollectMode) -> Result<ScannedMachoSlice> {
    scan_macho_slice_header(slice, slice.len(), collect_dylibs)
}

fn find_first_nonzero_pad_in_file(
    file: &mut File,
    slice_offset: u64,
    cmds_end: usize,
    data_floor: usize,
) -> Result<Option<u64>> {
    let scan_end = data_floor.min(cmds_end.saturating_add(MAX_HEADERPAD_SLACK_SCAN));
    if cmds_end >= scan_end {
        return Ok(None);
    }
    let mut remaining = scan_end - cmds_end;
    let mut cur_rel = cmds_end;
    file.seek(SeekFrom::Start(slice_offset + cmds_end as u64))?;
    let mut buf = [0u8; 4096];
    while remaining > 0 {
        let take = remaining.min(buf.len());
        file.read_exact(&mut buf[..take])?;
        if let Some(pos) = buf[..take].iter().position(|&b| b != 0) {
            return Ok(Some((cur_rel + pos) as u64));
        }
        cur_rel += take;
        remaining -= take;
    }
    Ok(None)
}

/// Canonical post-strip headroom calculation shared between read-only preflight
/// ([`inspect_macho_file_injection_headroom`]) and [`inject_lc_load_dylib`], returning
/// `(new_cmd_pos, data_floor, SliceInjectionHeadroom)`.
fn compute_slice_headroom(
    scanned: &ScannedMachoSlice,
    slice_len: usize,
) -> Result<(usize, usize, SliceInjectionHeadroom)> {
    let hdr_size = scanned.headerpad.macho_header_bytes as usize;
    let cmds_end = scanned.headerpad.load_commands_end_offset as usize;
    let mut cur_sizeofcmds = scanned.headerpad.sizeofcmds as usize;
    let mut first_data_off = scanned.headerpad.first_data_offset as usize;
    let mut effective_len = slice_len;
    let mut reclaimed = 0usize;

    if let Some(cs) = scanned.codesig {
        let cs_end = cs
            .dataoff
            .checked_add(cs.datasize)
            .ok_or_else(|| anyhow::anyhow!("LC_CODE_SIGNATURE range overflow"))?;
        if cs.dataoff < cmds_end || cs_end > slice_len {
            bail!(
                "invalid LC_CODE_SIGNATURE range {}..{} in {slice_len}-byte Mach-O",
                cs.dataoff,
                cs_end
            );
        }
        if let Some(le) = scanned.linkedit
            && (cs.dataoff as u64) < le.fileoff
        {
            bail!(
                "LC_CODE_SIGNATURE dataoff ({}) precedes __LINKEDIT fileoff ({})",
                cs.dataoff,
                le.fileoff
            );
        }
        effective_len = cs.dataoff;
        if first_data_off > effective_len {
            first_data_off = effective_len;
        }
        cur_sizeofcmds = cur_sizeofcmds.saturating_sub(cs.cmdsize);
        reclaimed = cs.cmdsize;
    }

    let new_cmd_pos = hdr_size + cur_sizeofcmds;
    let data_floor = first_data_off.min(effective_len);

    Ok((
        new_cmd_pos,
        data_floor,
        SliceInjectionHeadroom {
            is_64: scanned.is_64,
            cmds_end_offset: cmds_end as u64,
            data_floor_offset: data_floor as u64,
            reclaimed_codesig_cmd_bytes: reclaimed as u64,
            first_nonzero_pad_offset: None,
            existing_dylib_loads: scanned.dylib_loads.clone(),
        },
    ))
}

fn read_slice_header_and_cmds(
    file: &mut File,
    slice_offset: u64,
    slice_size: u64,
) -> Result<(Vec<u8>, usize)> {
    let slice_len = usize::try_from(slice_size)
        .map_err(|_| anyhow::anyhow!("Mach-O slice size {slice_size} overflows usize"))?;
    file.seek(SeekFrom::Start(slice_offset))?;
    let mut hdr = [0u8; 32];
    file.read_exact(&mut hdr[..28])?;
    let raw_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let Some((is_64, be)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O slice magic {raw_be:#x}");
    };
    let hdr_size = if is_64 {
        file.read_exact(&mut hdr[28..32])?;
        32usize
    } else {
        28usize
    };
    let sizeofcmds = read_u32(&hdr[..hdr_size], 20, be)? as usize;
    if sizeofcmds > MAX_MACHO_SIZEOFCMDS {
        bail!("unreasonable Mach-O sizeofcmds {sizeofcmds}");
    }
    let cmds_end = hdr_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if cmds_end > slice_len {
        bail!("Mach-O sizeofcmds ({sizeofcmds}) exceeds slice length ({slice_len})");
    }
    let mut buf = vec![0u8; cmds_end];
    buf[..hdr_size].copy_from_slice(&hdr[..hdr_size]);
    file.read_exact(&mut buf[hdr_size..])?;
    Ok((buf, slice_len))
}

/// Inspect Mach-O load-command header-padding headroom (`first_data_offset - (hdr_size + sizeofcmds)`)
/// for a 64-bit/32-bit thin Mach-O or Universal FAT (`FAT_MAGIC` / `FAT_MAGIC_64`) binary.
///
/// For Universal FAT binaries, validates every slice and returns the slice with the smallest
/// `free_headerpad_bytes` so the limiting slice determines injection headroom.
pub fn inspect_macho_headerpad(macho_bytes: &[u8]) -> Result<MachoHeaderpadInfo> {
    match parse_fat_container(macho_bytes)? {
        ParsedFat::Thin => Ok(scan_macho_slice(macho_bytes, DylibCollectMode::None)?.headerpad),
        ParsedFat::Fat { is_64, entries, .. } => {
            let kind = if is_64 { "FAT64" } else { "FAT" };
            let mut limiting: Option<MachoHeaderpadInfo> = None;
            for (i, e) in entries.iter().enumerate() {
                let info = scan_macho_slice(
                    &macho_bytes[e.offset..e.offset + e.size],
                    DylibCollectMode::None,
                )
                .with_context(|| format!("inspecting {kind} slice {i}"))?
                .headerpad;
                if limiting.is_none_or(|cur| info.free_headerpad_bytes < cur.free_headerpad_bytes) {
                    limiting = Some(info);
                }
            }
            limiting.ok_or_else(|| anyhow::anyhow!("{kind} Mach-O has zero slices"))
        }
    }
}

/// Header-only (`O(sizeofcmds)` + bounded 64 KiB slack check) read-only `LC_LOAD_DYLIB` injection
/// headroom inspector for a regular Mach-O file on disk (`O_NOFOLLOW`, thin or Universal FAT).
pub fn inspect_macho_file_injection_headroom(path: &Path) -> Result<InjectionHeadroom> {
    let (mut file, _) = open_bounded_regular_file(path, None, None)
        .map_err(|e| e.into_anyhow("Mach-O binary", path, None, None))?;
    let ranges = enumerate_macho_file_slices(&mut file)
        .with_context(|| format!("enumerating Mach-O slices in {}", path.display()))?;
    let mut slices = Vec::with_capacity(ranges.len());
    for (i, (offset, size)) in ranges.into_iter().enumerate() {
        let (hdr_cmds, slice_len) = read_slice_header_and_cmds(&mut file, offset, size)
            .with_context(|| format!("reading Mach-O slice {i} headers in {}", path.display()))?;
        let scanned =
            scan_macho_slice_header(&hdr_cmds, slice_len, DylibCollectMode::InjectionIdempotency)
                .with_context(|| format!("scanning Mach-O slice {i} in {}", path.display()))?;
        let (_, data_floor, mut slice) = compute_slice_headroom(&scanned, slice_len)
            .with_context(|| format!("computing headroom for slice {i} in {}", path.display()))?;
        slice.first_nonzero_pad_offset = find_first_nonzero_pad_in_file(
            &mut file,
            offset,
            scanned.headerpad.load_commands_end_offset as usize,
            data_floor,
        )
        .with_context(|| {
            format!(
                "verifying headerpad slack for slice {i} in {}",
                path.display()
            )
        })?;
        slices.push(slice);
    }
    InjectionHeadroom::from_slices(slices)
}

struct ObjcClassnameScan<'a> {
    symbol_substrings: &'a [&'a str],
    exact_objc_classes: &'a [&'a str],
    sub_matched: &'a mut [bool],
    objc_exact_matched: &'a mut [bool],
    scanned_objc_classes: &'a mut usize,
    truncated: &'a mut bool,
    truncation_reason: &'a mut Option<String>,
}

fn scan_objc_classname_section(
    file: &mut File,
    slice_offset: u64,
    sec: SectionRange,
    slice_len: usize,
    scan: &mut ObjcClassnameScan<'_>,
) -> Result<()> {
    let Some(sec_end) = sec.offset.checked_add(sec.size) else {
        *scan.truncated = true;
        scan.truncation_reason
            .get_or_insert_with(|| "__TEXT,__objc_classname section range overflow".to_string());
        return Ok(());
    };
    if sec_end > slice_len {
        *scan.truncated = true;
        scan.truncation_reason.get_or_insert_with(|| {
            "__TEXT,__objc_classname section bounds exceed slice length".to_string()
        });
        return Ok(());
    }
    let bytes_to_scan = if sec.size > MAX_RUNTIME_COMPAT_OBJC_CLASSNAME_BYTES {
        *scan.truncated = true;
        scan.truncation_reason.get_or_insert_with(|| {
            format!(
                "__TEXT,__objc_classname section ({} MiB) exceeds {} MiB scan cap",
                sec.size / (1024 * 1024),
                MAX_RUNTIME_COMPAT_OBJC_CLASSNAME_BYTES / (1024 * 1024)
            )
        });
        MAX_RUNTIME_COMPAT_OBJC_CLASSNAME_BYTES
    } else {
        sec.size
    };
    if bytes_to_scan == 0 {
        return Ok(());
    }

    file.seek(SeekFrom::Start(slice_offset + sec.offset as u64))?;
    let mut chunk = vec![0u8; OBJC_CLASSNAME_CHUNK_BYTES.min(bytes_to_scan)];
    let mut carry: Vec<u8> = Vec::with_capacity(128);
    let mut dropping_overlong = false;
    let mut remaining = bytes_to_scan;

    let mut match_name = |raw: &[u8]| {
        if raw.is_empty() {
            return;
        }
        *scan.scanned_objc_classes = scan.scanned_objc_classes.saturating_add(1);
        let Ok(name) = std::str::from_utf8(raw) else {
            return;
        };
        for (idx, &exact) in scan.exact_objc_classes.iter().enumerate() {
            if !scan.objc_exact_matched[idx] && name == exact {
                scan.objc_exact_matched[idx] = true;
            }
        }
        for (idx, &sub) in scan.symbol_substrings.iter().enumerate() {
            if !scan.sub_matched[idx] && name.contains(sub) {
                scan.sub_matched[idx] = true;
            }
        }
    };

    while remaining > 0 {
        let take = remaining.min(chunk.len());
        file.read_exact(&mut chunk[..take])?;
        let mut cursor = 0usize;
        while cursor < take {
            let slice = &chunk[cursor..take];
            match slice.iter().position(|&b| b == 0) {
                Some(nul_rel) => {
                    if !dropping_overlong {
                        if carry.is_empty() {
                            match_name(&slice[..nul_rel]);
                        } else {
                            let avail = MAX_OBJC_CLASSNAME_LEN.saturating_sub(carry.len());
                            if nul_rel <= avail {
                                carry.extend_from_slice(&slice[..nul_rel]);
                                match_name(&carry);
                            }
                            carry.clear();
                        }
                    } else {
                        carry.clear();
                        dropping_overlong = false;
                    }
                    cursor += nul_rel + 1;
                }
                None => {
                    if !dropping_overlong {
                        if carry.len() + slice.len() <= MAX_OBJC_CLASSNAME_LEN {
                            carry.extend_from_slice(slice);
                        } else {
                            carry.clear();
                            dropping_overlong = true;
                        }
                    }
                    cursor = take;
                }
            }
        }
        remaining -= take;
    }
    if bytes_to_scan == sec.size && !dropping_overlong && !carry.is_empty() {
        match_name(&carry);
    }
    Ok(())
}

pub(super) struct SymtabStrtabScan<'a> {
    pub(super) exact_symbols: &'a [&'a str],
    pub(super) symbol_substrings: &'a [&'a str],
    pub(super) exact_matched: &'a mut [bool],
    pub(super) sub_matched: &'a mut [bool],
    pub(super) scanned_symbols: &'a mut usize,
    pub(super) truncated: &'a mut bool,
    pub(super) truncation_reason: &'a mut Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StrtabStreamLimits {
    pub(super) chunk_bytes: usize,
    pub(super) max_sym_bytes: usize,
}

/// Stream only the sorted, deduplicated non-`N_STAB` `n_strx` offsets in a single forward pass
/// over `LC_SYMTAB`'s string table using a `256 KiB` sliding buffer.
///
/// Only exact offsets in `str_offsets` are inspected so debug file paths referenced solely by
/// `N_STAB` records are never matched, while suffix-shared symbols inside the same C-string stay
/// inside the active chunk and symbols crossing a chunk boundary slide and refill sequentially.
fn scan_symtab_sorted_strtab(
    file: &mut File,
    slice_offset: u64,
    st: SymtabLoc,
    str_offsets: &[u32],
    path: &Path,
    scan: &mut SymtabStrtabScan<'_>,
) -> Result<()> {
    scan_symtab_sorted_strtab_with_limits(
        file,
        slice_offset,
        st,
        str_offsets,
        path,
        StrtabStreamLimits {
            chunk_bytes: STRTAB_STREAM_CHUNK_BYTES,
            max_sym_bytes: MAX_STREAM_SYM_NAME_BYTES,
        },
        scan,
    )
}

pub(super) fn scan_symtab_sorted_strtab_with_limits<R: Read + Seek>(
    reader: &mut R,
    slice_offset: u64,
    st: SymtabLoc,
    str_offsets: &[u32],
    path: &Path,
    limits: StrtabStreamLimits,
    scan: &mut SymtabStrtabScan<'_>,
) -> Result<()> {
    debug_assert!(limits.max_sym_bytes < limits.chunk_bytes);
    if str_offsets.is_empty() || st.strsize == 0 {
        return Ok(());
    }
    let chunk_cap = limits.chunk_bytes.min(st.strsize);
    let mut chunk = vec![0u8; chunk_cap];
    let mut buf_start = 0usize;
    let mut buf_len = 0usize;
    let mut file_cursor: Option<usize> = None;

    for &off_u32 in str_offsets {
        let off = off_u32 as usize;
        if off >= st.strsize {
            continue;
        }
        if buf_len == 0 || off < buf_start || off >= buf_start + buf_len {
            let to_read = (st.strsize - off).min(chunk_cap);
            if file_cursor != Some(off) {
                reader
                    .seek(SeekFrom::Start(
                        slice_offset + st.stroff as u64 + off as u64,
                    ))
                    .with_context(|| {
                        format!("seeking LC_SYMTAB string table in {}", path.display())
                    })?;
            }
            reader
                .read_exact(&mut chunk[..to_read])
                .with_context(|| format!("reading LC_SYMTAB string table in {}", path.display()))?;
            buf_start = off;
            buf_len = to_read;
            file_cursor = Some(off + to_read);
        }

        let mut rel = off - buf_start;
        let mut avail = buf_len - rel;
        let mut search_len = avail.min(limits.max_sym_bytes + 1);
        let mut nul_pos = chunk[rel..rel + search_len].iter().position(|&b| b == 0);

        if nul_pos.is_none() && avail <= limits.max_sym_bytes && buf_start + buf_len < st.strsize {
            chunk.copy_within(rel..buf_len, 0);
            let tail = avail;
            let next_pos = buf_start + buf_len;
            let to_read = (st.strsize - next_pos).min(chunk_cap - tail);
            if file_cursor != Some(next_pos) {
                reader
                    .seek(SeekFrom::Start(
                        slice_offset + st.stroff as u64 + next_pos as u64,
                    ))
                    .with_context(|| {
                        format!("seeking LC_SYMTAB string table in {}", path.display())
                    })?;
            }
            reader
                .read_exact(&mut chunk[tail..tail + to_read])
                .with_context(|| format!("reading LC_SYMTAB string table in {}", path.display()))?;
            buf_start = off;
            buf_len = tail + to_read;
            file_cursor = Some(next_pos + to_read);
            rel = 0;
            avail = buf_len;
            search_len = avail.min(limits.max_sym_bytes + 1);
            nul_pos = chunk[..search_len].iter().position(|&b| b == 0);
        }

        let (sym_bytes, sym_truncated) = match nul_pos {
            Some(nul) => (&chunk[rel..rel + nul], false),
            None if avail > limits.max_sym_bytes => {
                *scan.truncated = true;
                scan.truncation_reason.get_or_insert_with(|| {
                    format!(
                        "LC_SYMTAB symbol name exceeded {}-byte bounded stream cap",
                        limits.max_sym_bytes
                    )
                });
                (&chunk[rel..rel + limits.max_sym_bytes], true)
            }
            None => (&chunk[rel..rel + avail], false),
        };

        if sym_bytes.is_empty() {
            continue;
        }
        let sym = match std::str::from_utf8(sym_bytes) {
            Ok(s) => s,
            Err(err) if sym_truncated && err.error_len().is_none() && err.valid_up_to() > 0 => {
                // Bounded stream cap cut mid multi-byte UTF-8 codepoint.
                std::str::from_utf8(&sym_bytes[..err.valid_up_to()]).unwrap_or("")
            }
            Err(_) => continue,
        };
        if sym.is_empty() {
            continue;
        }
        *scan.scanned_symbols = scan.scanned_symbols.saturating_add(1);
        if !sym_truncated {
            for (idx, &exact) in scan.exact_symbols.iter().enumerate() {
                if !scan.exact_matched[idx] && sym == exact {
                    scan.exact_matched[idx] = true;
                }
            }
        }
        for (idx, &sub) in scan.symbol_substrings.iter().enumerate() {
            if !scan.sub_matched[idx] && sym.contains(sub) {
                scan.sub_matched[idx] = true;
            }
        }
        if scan.exact_matched.iter().all(|&m| m) && scan.sub_matched.iter().all(|&m| m) {
            break;
        }
    }
    Ok(())
}

/// Bounded read-only static runtime-compatibility scanner for a regular Mach-O file on disk
/// (`O_NOFOLLOW`, thin or Universal FAT).
///
/// Inspects linked dylibs, bounded streaming `LC_SYMTAB` (falling back to `LC_DYSYMTAB`
/// external-defined and undefined ranges when debug `N_STAB` symbols push `nsyms` above the scan
/// cap), and `__TEXT,__objc_classname` (which survives Release stripping).
pub fn inspect_macho_file_runtime_compat(
    path: &Path,
    exact_symbols: &[&str],
    symbol_substrings: &[&str],
    exact_objc_classes: &[&str],
) -> Result<MachoRuntimeCompatSummary> {
    let (mut file, _) = open_bounded_regular_file(path, None, None)
        .map_err(|e| e.into_anyhow("Mach-O binary", path, None, None))?;
    let ranges = enumerate_macho_file_slices(&mut file)
        .with_context(|| format!("enumerating Mach-O slices in {}", path.display()))?;

    let mut dylib_loads = BTreeSet::new();
    let mut exact_matched = vec![false; exact_symbols.len()];
    let mut sub_matched = vec![false; symbol_substrings.len()];
    let mut objc_exact_matched = vec![false; exact_objc_classes.len()];
    let mut scanned_symbols = 0usize;
    let mut scanned_objc_classes = 0usize;
    let mut truncated = false;
    let mut truncation_reason: Option<String> = None;

    for (i, (offset, size)) in ranges.into_iter().enumerate() {
        let (hdr_cmds, slice_len) = read_slice_header_and_cmds(&mut file, offset, size)
            .with_context(|| format!("reading Mach-O slice {i} headers in {}", path.display()))?;
        let scanned = scan_macho_slice_header(&hdr_cmds, slice_len, DylibCollectMode::All)
            .with_context(|| format!("scanning Mach-O slice {i} in {}", path.display()))?;
        for d in scanned.dylib_loads {
            dylib_loads.insert(d);
        }

        let need_sym_scan = !exact_symbols.is_empty() || !symbol_substrings.is_empty();
        if need_sym_scan && !(exact_matched.iter().all(|&m| m) && sub_matched.iter().all(|&m| m)) {
            let nlist_size = if scanned.is_64 { 16usize } else { 12usize };
            let records_per_chunk = (SYMTAB_CHUNK_BYTES / nlist_size).max(1);
            let mut chunk_buf = vec![0u8; records_per_chunk * nlist_size];

            for st in &scanned.symtabs {
                if st.nsyms == 0 || st.strsize == 0 {
                    continue;
                }
                let Some(sym_bytes) = st.nsyms.checked_mul(nlist_size) else {
                    truncated = true;
                    truncation_reason.get_or_insert_with(|| "LC_SYMTAB size overflow".to_string());
                    continue;
                };
                let Some(sym_end) = st.symoff.checked_add(sym_bytes) else {
                    truncated = true;
                    truncation_reason.get_or_insert_with(|| "LC_SYMTAB range overflow".to_string());
                    continue;
                };
                let Some(str_end) = st.stroff.checked_add(st.strsize) else {
                    truncated = true;
                    truncation_reason
                        .get_or_insert_with(|| "LC_SYMTAB string table range overflow".to_string());
                    continue;
                };
                if sym_end > slice_len || str_end > slice_len {
                    truncated = true;
                    truncation_reason.get_or_insert_with(|| {
                        "LC_SYMTAB table bounds exceed Mach-O slice length".to_string()
                    });
                    continue;
                }

                // Build bounded symbol index ranges: full table when `nsyms` fits within
                // `MAX_RUNTIME_COMPAT_SYMS`, otherwise `LC_DYSYMTAB` undefined imports FIRST
                // (so `_ptrace` is never starved by >500k exports) followed by external-defined
                // symbols. The string table is always streamed sequentially via sorted `n_strx`
                // offsets so >32 MiB string tables never allocate full `strtab` or fall back to
                // random per-symbol seeks.
                let mut sym_ranges: Vec<(usize, usize)> = Vec::with_capacity(2);
                if st.nsyms <= MAX_RUNTIME_COMPAT_SYMS {
                    sym_ranges.push((0, st.nsyms));
                } else if let Some(dy) = scanned.dysymtab {
                    let mut budget = MAX_RUNTIME_COMPAT_SYMS;
                    for (start, cnt) in
                        [(dy.iundefsym, dy.nundefsym), (dy.iextdefsym, dy.nextdefsym)]
                    {
                        if cnt == 0 {
                            continue;
                        }
                        if start.checked_add(cnt).is_none_or(|e| e > st.nsyms) {
                            truncated = true;
                            truncation_reason.get_or_insert_with(|| {
                                "LC_DYSYMTAB symbol range exceeds LC_SYMTAB nsyms".to_string()
                            });
                            continue;
                        }
                        let take = cnt.min(budget);
                        if take < cnt {
                            truncated = true;
                            truncation_reason.get_or_insert_with(|| {
                                format!(
                                    "undefined/external symbol count ({}) exceeds {MAX_RUNTIME_COMPAT_SYMS}-symbol scan cap",
                                    dy.nundefsym.saturating_add(dy.nextdefsym)
                                )
                            });
                        }
                        if take > 0 {
                            sym_ranges.push((start, take));
                            budget -= take;
                        }
                    }
                } else {
                    truncated = true;
                    truncation_reason.get_or_insert_with(|| {
                        format!(
                            "LC_SYMTAB symbol count ({}) exceeds {MAX_RUNTIME_COMPAT_SYMS}-symbol scan cap without LC_DYSYMTAB",
                            st.nsyms
                        )
                    });
                    sym_ranges.push((0, MAX_RUNTIME_COMPAT_SYMS));
                }

                if sym_ranges.is_empty() {
                    continue;
                }

                let planned_syms: usize = sym_ranges.iter().map(|(_, cnt)| *cnt).sum();
                let mut str_offsets: Vec<u32> = Vec::with_capacity(planned_syms);
                for (range_start, range_count) in sym_ranges {
                    let mut done = 0usize;
                    while done < range_count {
                        let batch = (range_count - done).min(records_per_chunk);
                        let byte_len = batch * nlist_size;
                        let sym_file_off =
                            offset + (st.symoff + (range_start + done) * nlist_size) as u64;
                        file.seek(SeekFrom::Start(sym_file_off)).with_context(|| {
                            format!("seeking LC_SYMTAB records in {}", path.display())
                        })?;
                        file.read_exact(&mut chunk_buf[..byte_len])
                            .with_context(|| {
                                format!("reading LC_SYMTAB records in {}", path.display())
                            })?;

                        for rec_idx in 0..batch {
                            let p = rec_idx * nlist_size;
                            let n_type = chunk_buf[p + 4];
                            if (n_type & 0xe0) != 0 {
                                continue;
                            }
                            let n_strx = read_u32(&chunk_buf, p, scanned.be)?;
                            if (n_strx as usize) < st.strsize {
                                str_offsets.push(n_strx);
                            }
                        }
                        done += batch;
                    }
                }
                str_offsets.sort_unstable();
                str_offsets.dedup();

                let mut sym_scan = SymtabStrtabScan {
                    exact_symbols,
                    symbol_substrings,
                    exact_matched: &mut exact_matched,
                    sub_matched: &mut sub_matched,
                    scanned_symbols: &mut scanned_symbols,
                    truncated: &mut truncated,
                    truncation_reason: &mut truncation_reason,
                };
                scan_symtab_sorted_strtab(
                    &mut file,
                    offset,
                    *st,
                    &str_offsets,
                    path,
                    &mut sym_scan,
                )?;
                if exact_matched.iter().all(|&m| m) && sub_matched.iter().all(|&m| m) {
                    break;
                }
            }
        }

        // Always inspect `__TEXT,__objc_classname` when any ObjC-class or substring needles remain
        // unmatched so statically linked SDKs are detected even in stripped Release binaries.
        let need_objc_scan = !exact_objc_classes.is_empty() || !symbol_substrings.is_empty();
        let all_objc_matched =
            objc_exact_matched.iter().all(|&m| m) && sub_matched.iter().all(|&m| m);
        if need_objc_scan && !all_objc_matched {
            let mut objc_scan = ObjcClassnameScan {
                symbol_substrings,
                exact_objc_classes,
                sub_matched: &mut sub_matched,
                objc_exact_matched: &mut objc_exact_matched,
                scanned_objc_classes: &mut scanned_objc_classes,
                truncated: &mut truncated,
                truncation_reason: &mut truncation_reason,
            };
            for &sec in &scanned.objc_classnames {
                scan_objc_classname_section(&mut file, offset, sec, slice_len, &mut objc_scan)
                    .with_context(|| {
                        format!(
                            "scanning __TEXT,__objc_classname in slice {i} of {}",
                            path.display()
                        )
                    })?;
            }
        }
    }

    let mut matched = BTreeSet::new();
    for (idx, &m) in exact_matched.iter().enumerate() {
        if m {
            matched.insert(exact_symbols[idx].to_string());
        }
    }
    for (idx, &m) in sub_matched.iter().enumerate() {
        if m {
            matched.insert(symbol_substrings[idx].to_string());
        }
    }
    for (idx, &m) in objc_exact_matched.iter().enumerate() {
        if m {
            matched.insert(exact_objc_classes[idx].to_string());
        }
    }

    Ok(MachoRuntimeCompatSummary {
        dylib_loads: dylib_loads.into_iter().collect(),
        matched_symbol_needles: matched.into_iter().collect(),
        scanned_symbols,
        scanned_objc_classes,
        truncated,
        truncation_reason,
    })
}

/// Inject `LC_LOAD_DYLIB` (`install_name`) into a single 64-bit or 32-bit thin Mach-O slice.
/// Returns `(updated_bytes, true)` when injected, or `(original_bytes, false)` when `install_name`
/// is already present in `LC_LOAD_DYLIB` or `LC_LOAD_WEAK_DYLIB`.
fn inject_single_macho_slice(slice: &[u8], install_name: &str) -> Result<(Vec<u8>, bool)> {
    let scanned = scan_macho_slice(slice, DylibCollectMode::InjectionIdempotency)?;
    if scanned.dylib_loads.iter().any(|d| d == install_name) {
        return Ok((slice.to_vec(), false));
    }

    let is_64 = scanned.is_64;
    let be = scanned.be;
    let ncmds = scanned.headerpad.ncmds as usize;
    let sizeofcmds = scanned.headerpad.sizeofcmds as usize;
    let cmds_end = scanned.headerpad.load_commands_end_offset as usize;
    let aligned_cmdsize = lc_load_dylib_cmdsize(install_name, is_64)?;
    let (new_cmd_pos, data_floor, headroom) = compute_slice_headroom(&scanned, slice.len())?;

    let mut out = slice.to_vec();
    let mut cur_ncmds = ncmds;
    let mut cur_sizeofcmds = sizeofcmds;
    let vm_page_align: u64 = if matches!(scanned.cputype, 0x0100_000c | 0x0200_000c) {
        0x4000
    } else {
        0x1000
    };

    // Strip invalidated LC_CODE_SIGNATURE load command and its trailing SuperBlob so re-signing
    // starts from a clean unsigned Mach-O.
    if let Some(cs) = scanned.codesig {
        let cs_end = cs.dataoff + cs.datasize;
        if out[cs_end..].iter().any(|&b| b != 0) {
            bail!(
                "LC_CODE_SIGNATURE ({}..{}) is not at the end of the Mach-O slice; refusing to drop trailing data",
                cs.dataoff,
                cs_end
            );
        }

        out.truncate(cs.dataoff);

        // Remove the LC_CODE_SIGNATURE command from the load-command table, compacting any
        // subsequent commands left and zeroing the freed headerpad tail.
        let after_cs = cs.cmd_off + cs.cmdsize;
        if after_cs < cmds_end {
            out.copy_within(after_cs..cmds_end, cs.cmd_off);
        }
        out[cmds_end - cs.cmdsize..cmds_end].fill(0);
        cur_ncmds -= 1;
        cur_sizeofcmds -= cs.cmdsize;

        if let Some(le) = scanned.linkedit {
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
        }
    }

    let required_pad = aligned_cmdsize
        .checked_add(LC_CODE_SIGNATURE_CMD_RESERVE)
        .ok_or_else(|| anyhow::anyhow!("Mach-O required headerpad overflow"))?;

    let available_pad = headroom.post_strip_available_bytes() as usize;
    if data_floor < new_cmd_pos || available_pad < required_pad {
        bail!(
            "insufficient Mach-O header padding to inject LC_LOAD_DYLIB '{install_name}': need {required_pad} bytes ({aligned_cmdsize} for LC_LOAD_DYLIB + {LC_CODE_SIGNATURE_CMD_RESERVE} reserved for LC_CODE_SIGNATURE) at offset {new_cmd_pos}, earliest data offset is {data_floor} ({available_pad} bytes available; link with -Wl,-headerpad,0x80)"
        );
    }
    let reserved_end = new_cmd_pos + required_pad;
    if out[new_cmd_pos..reserved_end].iter().any(|&b| b != 0) {
        bail!(
            "non-zero bytes found in Mach-O headerpad region {new_cmd_pos}..{reserved_end}; refusing to overwrite"
        );
    }

    let name_bytes = install_name.as_bytes();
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
    match parse_fat_container(macho_bytes)? {
        ParsedFat::Thin => inject_single_macho_slice(macho_bytes, install_name),
        ParsedFat::Fat {
            is_64,
            be,
            table_end,
            entries,
        } => {
            let kind = if is_64 { "FAT64" } else { "FAT" };
            let nfat = entries.len();
            let mut updated_slices = Vec::with_capacity(nfat);
            let mut any_changed = false;
            for (i, e) in entries.into_iter().enumerate() {
                let (new_slice, changed) = inject_single_macho_slice(
                    &macho_bytes[e.offset..e.offset + e.size],
                    install_name,
                )
                .with_context(|| format!("injecting {kind} slice {i}"))?;
                if changed {
                    any_changed = true;
                }
                updated_slices.push((e, new_slice));
            }
            if !any_changed {
                return Ok((macho_bytes.to_vec(), false));
            }

            let mut hdr = vec![0u8; table_end];
            write_u32(
                &mut hdr,
                0,
                if is_64 { FAT_MAGIC_64 } else { FAT_MAGIC },
                be,
            );
            write_u32(&mut hdr, 4, nfat as u32, be);
            let mut body = Vec::new();
            let mut cur_off = table_end;
            let entry_size = if is_64 { 32usize } else { 20usize };
            for (i, (e, slice_bytes)) in updated_slices.into_iter().enumerate() {
                let shift = e.align.min(20);
                let align_bytes = (1usize << shift).max(16);
                let aligned_off = align_up_usize(cur_off, align_bytes)?;
                body.resize(body.len() + (aligned_off - cur_off), 0);
                let p = 8 + i * entry_size;
                write_u32(&mut hdr, p, e.cputype, be);
                write_u32(&mut hdr, p + 4, e.cpusubtype, be);
                if is_64 {
                    write_u64(&mut hdr, p + 8, aligned_off as u64, be);
                    write_u64(&mut hdr, p + 16, slice_bytes.len() as u64, be);
                    write_u32(&mut hdr, p + 24, shift, be);
                    write_u32(&mut hdr, p + 28, e.reserved, be);
                } else {
                    let off_u32 = u32::try_from(aligned_off)
                        .map_err(|_| anyhow::anyhow!("FAT32 slice {i} offset exceeds u32::MAX"))?;
                    let sz_u32 = u32::try_from(slice_bytes.len())
                        .map_err(|_| anyhow::anyhow!("FAT32 slice {i} size exceeds u32::MAX"))?;
                    write_u32(&mut hdr, p + 8, off_u32, be);
                    write_u32(&mut hdr, p + 12, sz_u32, be);
                    write_u32(&mut hdr, p + 16, shift, be);
                }
                cur_off = aligned_off
                    .checked_add(slice_bytes.len())
                    .ok_or_else(|| anyhow::anyhow!("{kind} body size overflow"))?;
                body.extend_from_slice(&slice_bytes);
            }
            hdr.extend_from_slice(&body);
            Ok((hdr, true))
        }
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
