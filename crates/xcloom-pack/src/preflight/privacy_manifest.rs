//! Offline Apple `PrivacyInfo.xcprivacy` Required-Reason API Audit (`ITMS-91053` / `ITMS-91056`).
//!
//! Audits a root `.app` bundle and every nested `.framework`, `.appex`, `.app`, `.xpc`, and
//! loadable `.bundle` against Apple's "Describing use of required reason API" specification:
//! - Parses Thin (32/64-bit, LE/BE), `FAT_MAGIC`, and `FAT_MAGIC_64` Mach-O slices via bounded
//!   `Read + Seek` I/O (zero panics on malformed or truncated binaries, skipping `__TEXT,__text`).
//! - Matches exact undefined external symbols (`LC_SYMTAB` `N_UNDF | N_EXT` and
//!   `LC_DYLD_CHAINED_FIXUPS` imports), `__TEXT,__objc_methname` null-terminated ObjC selectors,
//!   and exact `NSURL*` / `NSFile*` constant names in `__TEXT,__cstring`.
//! - Audits each code-owning bundle independently against its own `PrivacyInfo.xcprivacy`
//!   manifest(s) (supporting XML and binary plists, macOS `Contents/Resources/` and versioned
//!   framework `Versions/*/Resources/` layouts). Manifests in resource-only `.bundle`s count for
//!   the framework or extension that contains them. Inside the app itself they are SDK manifests
//!   (SwiftPM / CocoaPods privacy bundles of statically linked SDKs): a category the app binary
//!   uses that only they declare is a warning, one that no manifest declares is an error.

use super::{
    push_unique_preflight_issue, PreflightIssue, MAX_252_WALK_DEPTH, MAX_252_WALK_VISITED,
};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use xcloom_core::config::ExportMethod;
use xcloom_core::macho::is_macho_or_fat_file;
use xcloom_sign::is_static_ar_archive_file;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;

const MH_CORE: u32 = 0x04;
const MH_DSYM: u32 = 0x0a;

const LC_SEGMENT: u32 = 0x01;
const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_UNDF: u8 = 0x00;
const N_PBUD: u8 = 0x0c;
const N_EXT: u8 = 0x01;

const DYLD_CHAINED_IMPORT: u32 = 1;
const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

const MAX_LOAD_COMMANDS_BYTES: usize = 16 * 1024 * 1024;
const MAX_MACHO_SCAN_TABLE_BYTES: usize = 128 * 1024 * 1024;
const MAX_PRIVACY_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REPORTED_SYMBOLS: usize = 5;

/// Official Apple Required-Reason API categories declared under `NSPrivacyAccessedAPITypes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrivacyApiCategory {
    FileTimestamp,
    SystemBootTime,
    DiskSpace,
    ActiveKeyboards,
    UserDefaults,
}

impl PrivacyApiCategory {
    pub const ALL: [Self; 5] = [
        Self::FileTimestamp,
        Self::SystemBootTime,
        Self::DiskSpace,
        Self::ActiveKeyboards,
        Self::UserDefaults,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileTimestamp => "NSPrivacyAccessedAPICategoryFileTimestamp",
            Self::SystemBootTime => "NSPrivacyAccessedAPICategorySystemBootTime",
            Self::DiskSpace => "NSPrivacyAccessedAPICategoryDiskSpace",
            Self::ActiveKeyboards => "NSPrivacyAccessedAPICategoryActiveKeyboards",
            Self::UserDefaults => "NSPrivacyAccessedAPICategoryUserDefaults",
        }
    }

    pub fn from_api_type(s: &str) -> Option<Self> {
        match s {
            "NSPrivacyAccessedAPICategoryFileTimestamp" => Some(Self::FileTimestamp),
            "NSPrivacyAccessedAPICategorySystemBootTime" => Some(Self::SystemBootTime),
            "NSPrivacyAccessedAPICategoryDiskSpace" => Some(Self::DiskSpace),
            "NSPrivacyAccessedAPICategoryActiveKeyboards" => Some(Self::ActiveKeyboards),
            "NSPrivacyAccessedAPICategoryUserDefaults" => Some(Self::UserDefaults),
            _ => None,
        }
    }

    /// Official Apple-approved reason codes for this category.
    pub const fn valid_reasons(self) -> &'static [&'static str] {
        match self {
            Self::FileTimestamp => &["DDA9.1", "C617.1", "3B52.1", "0A2A.1"],
            Self::SystemBootTime => &["35F9.1", "8FFB.1", "3D61.1"],
            Self::DiskSpace => &["85F4.1", "E174.1", "7D9E.1", "B728.1"],
            Self::ActiveKeyboards => &["3EC4.1", "54BD.1"],
            Self::UserDefaults => &["CA92.1", "1C8F.1", "C56D.1", "AC6B.1"],
        }
    }

    pub fn is_valid_reason(self, reason: &str) -> bool {
        self.valid_reasons().contains(&reason)
    }

    fn allowed_reasons_display(self) -> String {
        self.valid_reasons().join(", ")
    }
}

/// Match exact undefined external symbols (`LC_SYMTAB` `N_UNDF | N_EXT` and
/// `LC_DYLD_CHAINED_FIXUPS` imports) to an official Required-Reason API category.
fn match_undef_symbol(sym: &str) -> Option<PrivacyApiCategory> {
    match sym {
        // File Timestamp C/POSIX functions (including $INODE64 variants)
        "_stat"
        | "_stat$INODE64"
        | "_fstat"
        | "_fstat$INODE64"
        | "_fstatat"
        | "_fstatat$INODE64"
        | "_lstat"
        | "_lstat$INODE64"
        | "_getattrlist"
        | "_getattrlist$INODE64"
        | "_getattrlistbulk"
        | "_getattrlistbulk$INODE64"
        | "_fgetattrlist"
        | "_fgetattrlist$INODE64"
        | "_getattrlistat"
        | "_getattrlistat$INODE64"
        // File Timestamp Foundation constant symbols
        | "_NSURLContentModificationDateKey"
        | "NSURLContentModificationDateKey"
        | "_NSURLCreationDateKey"
        | "NSURLCreationDateKey"
        | "_NSFileCreationDate"
        | "NSFileCreationDate"
        | "_NSFileModificationDate"
        | "NSFileModificationDate" => Some(PrivacyApiCategory::FileTimestamp),

        // System Boot Time C functions (Apple's official list: systemUptime + mach_absolute_time)
        "_mach_absolute_time" => Some(PrivacyApiCategory::SystemBootTime),

        // Disk Space C/POSIX functions & Foundation constant symbols
        "_statfs"
        | "_statfs$INODE64"
        | "_statvfs"
        | "_statvfs$INODE64"
        | "_fstatfs"
        | "_fstatfs$INODE64"
        | "_fstatvfs"
        | "_fstatvfs$INODE64"
        | "_NSURLVolumeAvailableCapacityKey"
        | "NSURLVolumeAvailableCapacityKey"
        | "_NSURLVolumeAvailableCapacityForImportantUsageKey"
        | "NSURLVolumeAvailableCapacityForImportantUsageKey"
        | "_NSURLVolumeAvailableCapacityForOpportunisticUsageKey"
        | "NSURLVolumeAvailableCapacityForOpportunisticUsageKey"
        | "_NSURLVolumeTotalCapacityKey"
        | "NSURLVolumeTotalCapacityKey"
        | "_NSFileSystemFreeSize"
        | "NSFileSystemFreeSize"
        | "_NSFileSystemSize"
        | "NSFileSystemSize" => Some(PrivacyApiCategory::DiskSpace),

        // User Defaults ObjC class reference
        "_OBJC_CLASS_$_NSUserDefaults" | "_OBJC_METACLASS_$_NSUserDefaults" => {
            Some(PrivacyApiCategory::UserDefaults)
        }

        _ => None,
    }
}

/// Match exact null-terminated Objective-C selector entries from `__TEXT,__objc_methname`.
fn match_objc_selector(sel: &str) -> Option<PrivacyApiCategory> {
    match sel {
        "fileModificationDate" | "fileCreationDate" => Some(PrivacyApiCategory::FileTimestamp),
        "systemUptime" => Some(PrivacyApiCategory::SystemBootTime),
        "activeInputModes" => Some(PrivacyApiCategory::ActiveKeyboards),
        "standardUserDefaults" | "initWithSuiteName:" => Some(PrivacyApiCategory::UserDefaults),
        _ => None,
    }
}

/// Match ONLY exact null-terminated Foundation `NSURL*` / `NSFile*` constant names from
/// `__TEXT,__cstring` (never short or generic strings).
fn match_cstring_constant(s: &str) -> Option<PrivacyApiCategory> {
    match s {
        "NSURLContentModificationDateKey"
        | "NSURLCreationDateKey"
        | "NSFileCreationDate"
        | "NSFileModificationDate" => Some(PrivacyApiCategory::FileTimestamp),
        "NSURLVolumeAvailableCapacityKey"
        | "NSURLVolumeAvailableCapacityForImportantUsageKey"
        | "NSURLVolumeAvailableCapacityForOpportunisticUsageKey"
        | "NSURLVolumeTotalCapacityKey"
        | "NSFileSystemFreeSize"
        | "NSFileSystemSize" => Some(PrivacyApiCategory::DiskSpace),
        _ => None,
    }
}

/// Classifiers for the references one Mach-O makes: imported symbols (`LC_SYMTAB` undefined
/// externals and `LC_DYLD_CHAINED_FIXUPS` imports), `__TEXT,__objc_methname` selectors, and
/// `__TEXT,__cstring` literals. One scanner serves every check that asks "does this binary use
/// API X" (Required-Reason APIs here, protected-resource purpose strings in `purpose_strings`).
pub(crate) struct MachoRefMatchers<C> {
    pub undef: fn(&str) -> Option<C>,
    pub selector: fn(&str) -> Option<C>,
    pub cstring: fn(&str) -> Option<C>,
}

/// References found per category, each with the symbols or strings that matched.
pub(crate) type MachoRefHits<C> = BTreeMap<C, BTreeSet<String>>;

const REQUIRED_REASON_MATCHERS: MachoRefMatchers<PrivacyApiCategory> = MachoRefMatchers {
    undef: match_undef_symbol,
    selector: match_objc_selector,
    cstring: match_cstring_constant,
};

fn read_u32_endian(buf: &[u8], off: usize, be: bool) -> Result<u32> {
    let arr: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("Mach-O u32 read out of bounds at {off}"))?
        .try_into()
        .unwrap();
    Ok(if be {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

fn read_u64_endian(buf: &[u8], off: usize, be: bool) -> Result<u64> {
    let arr: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or_else(|| anyhow::anyhow!("Mach-O u64 read out of bounds at {off}"))?
        .try_into()
        .unwrap();
    Ok(if be {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    })
}

fn cstr_nul_trimmed(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("")
}

fn read_bounded_slice<R: Read + Seek>(
    r: &mut R,
    abs_off: u64,
    len: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if len > MAX_MACHO_SCAN_TABLE_BYTES {
        bail!(
            "Mach-O {label} size ({len} bytes) exceeds safety limit ({MAX_MACHO_SCAN_TABLE_BYTES})"
        );
    }
    r.seek(SeekFrom::Start(abs_off))?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .with_context(|| format!("reading Mach-O {label} ({len} bytes at {abs_off})"))?;
    Ok(buf)
}

fn scan_nul_terminated_section<C: Ord>(
    bytes: &[u8],
    matcher: fn(&str) -> Option<C>,
    out: &mut MachoRefHits<C>,
) {
    for raw in bytes.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(raw)
            && let Some(cat) = matcher(s)
        {
            out.entry(cat).or_default().insert(s.to_string());
        }
    }
}

fn scan_chained_fixups_imports<C: Ord>(
    payload: &[u8],
    be: bool,
    matchers: &MachoRefMatchers<C>,
    out: &mut MachoRefHits<C>,
) -> Result<()> {
    if payload.len() < 28 {
        bail!(
            "truncated LC_DYLD_CHAINED_FIXUPS header ({} bytes)",
            payload.len()
        );
    }
    let version = read_u32_endian(payload, 0, be)?;
    let imports_offset = read_u32_endian(payload, 8, be)? as usize;
    let symbols_offset = read_u32_endian(payload, 12, be)? as usize;
    let imports_count = read_u32_endian(payload, 16, be)? as usize;
    let imports_format = read_u32_endian(payload, 20, be)?;
    let symbols_format = read_u32_endian(payload, 24, be)?;

    if version != 0 || imports_count == 0 || symbols_format != 0 {
        return Ok(());
    }
    if symbols_offset > payload.len() {
        bail!("LC_DYLD_CHAINED_FIXUPS symbols_offset ({symbols_offset}) exceeds payload");
    }
    let symbols = &payload[symbols_offset..];
    let entry_size = match imports_format {
        DYLD_CHAINED_IMPORT => 4usize,
        DYLD_CHAINED_IMPORT_ADDEND => 8usize,
        DYLD_CHAINED_IMPORT_ADDEND64 => 16usize,
        _ => return Ok(()),
    };
    let table_end = imports_count
        .checked_mul(entry_size)
        .and_then(|v| imports_offset.checked_add(v))
        .ok_or_else(|| anyhow::anyhow!("LC_DYLD_CHAINED_FIXUPS imports table overflow"))?;
    if table_end > payload.len() {
        bail!(
            "LC_DYLD_CHAINED_FIXUPS imports table {imports_offset}..{table_end} exceeds payload ({})",
            payload.len()
        );
    }

    for i in 0..imports_count {
        let p = imports_offset + i * entry_size;
        let name_off = match imports_format {
            DYLD_CHAINED_IMPORT | DYLD_CHAINED_IMPORT_ADDEND => {
                let raw = read_u32_endian(payload, p, be)?;
                ((raw >> 9) & 0x7f_ffff) as usize
            }
            DYLD_CHAINED_IMPORT_ADDEND64 => {
                let raw = read_u64_endian(payload, p, be)?;
                (raw >> 32) as usize
            }
            _ => unreachable!(),
        };
        if name_off >= symbols.len() {
            bail!(
                "LC_DYLD_CHAINED_FIXUPS import name_offset {name_off} out of bounds ({})",
                symbols.len()
            );
        }
        let sym = cstr_nul_trimmed(&symbols[name_off..]);
        if let Some(cat) = (matchers.undef)(sym) {
            out.entry(cat).or_default().insert(sym.to_string());
        }
    }
    Ok(())
}

fn scan_single_macho_slice<R: Read + Seek, C: Ord>(
    r: &mut R,
    slice_off: u64,
    slice_sz: u64,
    matchers: &MachoRefMatchers<C>,
    out: &mut MachoRefHits<C>,
) -> Result<()> {
    if slice_sz < 28 {
        bail!("Mach-O slice shorter than 28 bytes ({slice_sz})");
    }
    r.seek(SeekFrom::Start(slice_off))?;
    let mut hdr = [0u8; 32];
    r.read_exact(&mut hdr[..28])?;
    let raw_be = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let (is_64, be) = match raw_be {
        MH_MAGIC_64 => (true, true),
        MH_CIGAM_64 => (true, false),
        MH_MAGIC => (false, true),
        MH_CIGAM => (false, false),
        other => bail!("unrecognized Mach-O magic {other:#x}"),
    };
    let hdr_size = if is_64 {
        if slice_sz < 32 {
            bail!("truncated 64-bit Mach-O header ({slice_sz} < 32)");
        }
        r.read_exact(&mut hdr[28..32])?;
        32usize
    } else {
        28usize
    };

    let filetype = read_u32_endian(&hdr, 12, be)?;
    if filetype == MH_DSYM || filetype == MH_CORE {
        return Ok(());
    }
    let ncmds = read_u32_endian(&hdr, 16, be)? as usize;
    let sizeofcmds = read_u32_endian(&hdr, 20, be)? as usize;
    if sizeofcmds > MAX_LOAD_COMMANDS_BYTES {
        bail!("unreasonable Mach-O sizeofcmds {sizeofcmds}");
    }
    let cmds_end_u64 = (hdr_size as u64)
        .checked_add(sizeofcmds as u64)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if cmds_end_u64 > slice_sz {
        bail!("Mach-O sizeofcmds ({sizeofcmds}) exceeds slice size ({slice_sz})");
    }

    let mut cmds = vec![0u8; sizeofcmds];
    r.read_exact(&mut cmds)?;

    let mut symtabs: Vec<(u64, usize, u64, usize)> = Vec::new();
    let mut chained_fixups: Vec<(u64, usize)> = Vec::new();
    let mut objc_methname_ranges: Vec<(u64, usize)> = Vec::new();
    let mut cstring_ranges: Vec<(u64, usize)> = Vec::new();

    let mut off = 0usize;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|e| e > cmds.len()) {
            bail!("truncated Mach-O load command at {off}");
        }
        let cmd = read_u32_endian(&cmds, off, be)?;
        let cmdsize = read_u32_endian(&cmds, off + 4, be)? as usize;
        let cmd_end = off
            .checked_add(cmdsize)
            .ok_or_else(|| anyhow::anyhow!("Mach-O cmdsize overflow"))?;
        if cmdsize < 8 || cmd_end > cmds.len() {
            bail!("invalid Mach-O cmdsize {cmdsize} at {off}");
        }

        match cmd {
            LC_SYMTAB => {
                if cmdsize < 24 {
                    bail!("truncated LC_SYMTAB ({cmdsize} < 24)");
                }
                let symoff = read_u32_endian(&cmds, off + 8, be)? as u64;
                let nsyms = read_u32_endian(&cmds, off + 12, be)? as usize;
                let stroff = read_u32_endian(&cmds, off + 16, be)? as u64;
                let strsize = read_u32_endian(&cmds, off + 20, be)? as usize;
                symtabs.push((symoff, nsyms, stroff, strsize));
            }
            LC_DYLD_CHAINED_FIXUPS => {
                if cmdsize < 16 {
                    bail!("truncated LC_DYLD_CHAINED_FIXUPS ({cmdsize} < 16)");
                }
                let dataoff = read_u32_endian(&cmds, off + 8, be)? as u64;
                let datasize = read_u32_endian(&cmds, off + 12, be)? as usize;
                if datasize > 0 {
                    chained_fixups.push((dataoff, datasize));
                }
            }
            LC_SEGMENT_64 | LC_SEGMENT => {
                let seg_hdr = if cmd == LC_SEGMENT_64 {
                    72usize
                } else {
                    56usize
                };
                let sect_sz = if cmd == LC_SEGMENT_64 {
                    80usize
                } else {
                    68usize
                };
                if cmdsize < seg_hdr {
                    bail!("truncated segment command ({cmdsize} < {seg_hdr})");
                }
                let segname = cstr_nul_trimmed(&cmds[off + 8..off + 24]);
                let nsects = if cmd == LC_SEGMENT_64 {
                    read_u32_endian(&cmds, off + 64, be)? as usize
                } else {
                    read_u32_endian(&cmds, off + 48, be)? as usize
                };
                let needed_cmd = nsects
                    .checked_mul(sect_sz)
                    .and_then(|v| v.checked_add(seg_hdr))
                    .ok_or_else(|| anyhow::anyhow!("Mach-O segment nsects overflow"))?;
                if needed_cmd > cmdsize {
                    bail!("Mach-O segment nsects ({nsects}) exceeds cmdsize ({cmdsize})");
                }
                for i in 0..nsects {
                    let sp = off + seg_hdr + i * sect_sz;
                    let sectname = cstr_nul_trimmed(&cmds[sp..sp + 16]);
                    let s_seg_raw = cstr_nul_trimmed(&cmds[sp + 16..sp + 32]);
                    let effective_seg = if s_seg_raw.is_empty() {
                        segname
                    } else {
                        s_seg_raw
                    };
                    if effective_seg != "__TEXT" {
                        continue;
                    }
                    let is_methname = sectname == "__objc_methname";
                    let is_cstring = sectname == "__cstring";
                    if !is_methname && !is_cstring {
                        continue;
                    }
                    let (s_size, s_offset, s_flags) = if cmd == LC_SEGMENT_64 {
                        (
                            read_u64_endian(&cmds, sp + 40, be)?,
                            read_u32_endian(&cmds, sp + 48, be)? as u64,
                            read_u32_endian(&cmds, sp + 64, be)?,
                        )
                    } else {
                        (
                            read_u32_endian(&cmds, sp + 36, be)? as u64,
                            read_u32_endian(&cmds, sp + 40, be)? as u64,
                            read_u32_endian(&cmds, sp + 56, be)?,
                        )
                    };
                    let sect_type = s_flags & 0xff;
                    let is_zerofill = matches!(sect_type, 0x01 | 0x0c | 0x12);
                    if is_zerofill || s_size == 0 {
                        continue;
                    }
                    let s_end = s_offset
                        .checked_add(s_size)
                        .ok_or_else(|| anyhow::anyhow!("Mach-O section range overflow"))?;
                    if s_end > slice_sz {
                        bail!(
                            "Mach-O section '{effective_seg},{sectname}' range {s_offset}..{s_end} exceeds slice ({slice_sz})"
                        );
                    }
                    let sz_usize = usize::try_from(s_size)
                        .map_err(|_| anyhow::anyhow!("Mach-O section size overflow"))?;
                    if is_methname {
                        objc_methname_ranges.push((s_offset, sz_usize));
                    } else {
                        cstring_ranges.push((s_offset, sz_usize));
                    }
                }
            }
            _ => {}
        }
        off = cmd_end;
    }

    // 1. LC_SYMTAB undefined external symbols (`N_UNDF | N_EXT`)
    let nlist_size = if is_64 { 16usize } else { 12usize };
    for (symoff, nsyms, stroff, strsize) in symtabs {
        if nsyms == 0 {
            continue;
        }
        let sym_bytes = nsyms
            .checked_mul(nlist_size)
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB symtab size overflow"))?;
        let sym_end = symoff
            .checked_add(sym_bytes as u64)
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB symtab range overflow"))?;
        let str_end = stroff
            .checked_add(strsize as u64)
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB strtab range overflow"))?;
        if sym_end > slice_sz || str_end > slice_sz {
            bail!("LC_SYMTAB table out of bounds for {slice_sz}-byte slice");
        }
        let abs_symoff = slice_off
            .checked_add(symoff)
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB symoff overflow"))?;
        let abs_stroff = slice_off
            .checked_add(stroff)
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB stroff overflow"))?;
        let symtab = read_bounded_slice(r, abs_symoff, sym_bytes, "LC_SYMTAB symtab")?;
        let strtab = read_bounded_slice(r, abs_stroff, strsize, "LC_SYMTAB strtab")?;

        for i in 0..nsyms {
            let p = i * nlist_size;
            let n_type = symtab[p + 4];
            if (n_type & N_STAB) != 0 {
                continue;
            }
            let sym_kind = n_type & N_TYPE;
            let is_undef_ext = (sym_kind == N_UNDF || sym_kind == N_PBUD) && (n_type & N_EXT) != 0;
            if !is_undef_ext {
                continue;
            }
            let n_strx = read_u32_endian(&symtab, p, be)? as usize;
            if n_strx == 0 {
                continue;
            }
            if n_strx >= strtab.len() {
                bail!(
                    "LC_SYMTAB n_strx {n_strx} out of bounds for strsize {}",
                    strtab.len()
                );
            }
            let sym = cstr_nul_trimmed(&strtab[n_strx..]);
            if let Some(cat) = (matchers.undef)(sym) {
                out.entry(cat).or_default().insert(sym.to_string());
            }
        }
    }

    // 2. LC_DYLD_CHAINED_FIXUPS imported symbols
    for (dataoff, datasize) in chained_fixups {
        let data_end = dataoff
            .checked_add(datasize as u64)
            .ok_or_else(|| anyhow::anyhow!("LC_DYLD_CHAINED_FIXUPS range overflow"))?;
        if data_end > slice_sz {
            bail!("LC_DYLD_CHAINED_FIXUPS range {dataoff}..{data_end} exceeds slice ({slice_sz})");
        }
        let abs_off = slice_off
            .checked_add(dataoff)
            .ok_or_else(|| anyhow::anyhow!("LC_DYLD_CHAINED_FIXUPS file offset overflow"))?;
        let payload = read_bounded_slice(r, abs_off, datasize, "LC_DYLD_CHAINED_FIXUPS")?;
        scan_chained_fixups_imports(&payload, be, matchers, out)?;
    }

    // 3. __TEXT,__objc_methname null-terminated selector entries
    for (s_off, s_len) in objc_methname_ranges {
        let abs_off = slice_off
            .checked_add(s_off)
            .ok_or_else(|| anyhow::anyhow!("__objc_methname file offset overflow"))?;
        let data = read_bounded_slice(r, abs_off, s_len, "__TEXT,__objc_methname")?;
        scan_nul_terminated_section(&data, matchers.selector, out);
    }

    // 4. __TEXT,__cstring exact NSURL*/NSFile* constant names
    for (s_off, s_len) in cstring_ranges {
        let abs_off = slice_off
            .checked_add(s_off)
            .ok_or_else(|| anyhow::anyhow!("__cstring file offset overflow"))?;
        let data = read_bounded_slice(r, abs_off, s_len, "__TEXT,__cstring")?;
        scan_nul_terminated_section(&data, matchers.cstring, out);
    }

    Ok(())
}

fn scan_macho_reader_refs<R: Read + Seek, C: Ord>(
    r: &mut R,
    matchers: &MachoRefMatchers<C>,
) -> Result<MachoRefHits<C>> {
    let file_len = r.seek(SeekFrom::End(0))?;
    if file_len < 28 {
        bail!("Mach-O buffer too small ({file_len} bytes)");
    }
    r.seek(SeekFrom::Start(0))?;
    let mut magic_hdr = [0u8; 8];
    r.read_exact(&mut magic_hdr)?;
    let raw_be = u32::from_be_bytes([magic_hdr[0], magic_hdr[1], magic_hdr[2], magic_hdr[3]]);

    let mut out: MachoRefHits<C> = BTreeMap::new();
    match raw_be {
        FAT_MAGIC | FAT_CIGAM => {
            let be = raw_be == FAT_MAGIC;
            let nfat = read_u32_endian(&magic_hdr, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid FAT nfat_arch {nfat}");
            }
            let table_bytes = nfat * 20;
            let table_end = 8u64 + table_bytes as u64;
            if table_end > file_len {
                bail!("FAT32 header table ({table_end}) exceeds file length ({file_len})");
            }
            let mut table = vec![0u8; table_bytes];
            r.read_exact(&mut table)?;
            for i in 0..nfat {
                let offset = read_u32_endian(&table, i * 20 + 8, be)? as u64;
                let size = read_u32_endian(&table, i * 20 + 12, be)? as u64;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT32 slice {i} range overflow"))?;
                if offset < table_end || size < 28 || end > file_len {
                    bail!(
                        "FAT32 slice {i} range {offset}..{end} out of bounds for {file_len}-byte file"
                    );
                }
                scan_single_macho_slice(r, offset, size, matchers, &mut out)?;
            }
        }
        FAT_MAGIC_64 | FAT_CIGAM_64 => {
            let be = raw_be == FAT_MAGIC_64;
            let nfat = read_u32_endian(&magic_hdr, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid FAT64 nfat_arch {nfat}");
            }
            let table_bytes = nfat * 32;
            let table_end = 8u64 + table_bytes as u64;
            if table_end > file_len {
                bail!("FAT64 header table ({table_end}) exceeds file length ({file_len})");
            }
            let mut table = vec![0u8; table_bytes];
            r.read_exact(&mut table)?;
            for i in 0..nfat {
                let offset = read_u64_endian(&table, i * 32 + 8, be)?;
                let size = read_u64_endian(&table, i * 32 + 16, be)?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT64 slice {i} range overflow"))?;
                if offset < table_end || size < 28 || end > file_len {
                    bail!(
                        "FAT64 slice {i} range {offset}..{end} out of bounds for {file_len}-byte file"
                    );
                }
                scan_single_macho_slice(r, offset, size, matchers, &mut out)?;
            }
        }
        MH_MAGIC_64 | MH_CIGAM_64 | MH_MAGIC | MH_CIGAM => {
            scan_single_macho_slice(r, 0, file_len, matchers, &mut out)?;
        }
        other => bail!("unrecognized Mach-O magic {other:#x}"),
    }
    Ok(out)
}

/// Scan an in-memory Mach-O buffer (Thin 32/64-bit, `FAT_MAGIC`, or `FAT_MAGIC_64`) for Apple
/// Required-Reason API references. Returns an error (never panics) on malformed or truncated input.
pub fn scan_macho_bytes_required_reason_apis(
    buf: &[u8],
) -> Result<BTreeMap<PrivacyApiCategory, BTreeSet<String>>> {
    let mut cursor = Cursor::new(buf);
    scan_macho_reader_refs(&mut cursor, &REQUIRED_REASON_MATCHERS)
}

/// Scan a Mach-O binary on disk for Apple Required-Reason API references via bounded `File + Seek`
/// I/O across all slices.
pub fn scan_macho_file_required_reason_apis(
    path: &Path,
) -> Result<BTreeMap<PrivacyApiCategory, BTreeSet<String>>> {
    scan_macho_file_refs(path, &REQUIRED_REASON_MATCHERS)
}

/// Scan a Mach-O binary on disk (every slice) with caller-supplied classifiers.
pub(crate) fn scan_macho_file_refs<C: Ord>(
    path: &Path,
    matchers: &MachoRefMatchers<C>,
) -> Result<MachoRefHits<C>> {
    let mut f = File::open(path).with_context(|| format!("opening Mach-O {}", path.display()))?;
    scan_macho_reader_refs(&mut f, matchers)
}

/// Fast header sniff to decide whether a regular file is a linked Mach-O (Thin or Universal FAT)
/// while rejecting static `ar` archives and `0xCAFEBABE` Java `.class` files.
fn is_scannable_macho_file(path: &Path, file_len: u64) -> bool {
    if file_len < 28 {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 8];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    if &hdr == b"!<arch>\n" || &hdr == b"!<thin>\n" {
        return false;
    }
    let raw_be = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    match raw_be {
        MH_MAGIC_64 | MH_CIGAM_64 | MH_MAGIC | MH_CIGAM => true,
        FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64 => {
            !is_static_ar_archive_file(path) && is_macho_or_fat_file(path)
        }
        _ => false,
    }
}

/// Check whether `parent_rel` (a `PrivacyInfo.xcprivacy`'s parent path relative to its owning
/// bundle or resource `.bundle` root) matches Apple's privacy manifest resolution paths:
/// `<bundle>/PrivacyInfo.xcprivacy`, `<bundle>/Resources/PrivacyInfo.xcprivacy`,
/// `<bundle>/Contents/Resources/PrivacyInfo.xcprivacy`, or
/// `<bundle>/Versions/<ver>/Resources/PrivacyInfo.xcprivacy`.
pub(crate) fn is_apple_privacy_manifest_location(parent_rel: &Path) -> bool {
    let comps: Vec<&str> = parent_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect();
    match comps.as_slice() {
        [] | ["Resources"] | ["Contents", "Resources"] => true,
        ["Versions", ver, "Resources"] if !ver.is_empty() => true,
        _ => false,
    }
}

fn posix_rel_label(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

struct BundleAuditUnit {
    label: String,
    binaries: BTreeMap<PathBuf, String>,
    /// Manifests at the bundle's own Apple-defined location.
    manifests: BTreeMap<PathBuf, String>,
    /// Manifests inside resource-only `.bundle`s nested in this bundle.
    resource_bundle_manifests: BTreeMap<PathBuf, String>,
}

struct WalkCtx<'a> {
    app_dir: &'a Path,
    app_label: &'a str,
    canon_app_root: &'a Path,
    visited: usize,
    units: Vec<BundleAuditUnit>,
}

fn record_bundle_file(
    ctx: &WalkCtx<'_>,
    unit: &mut BundleAuditUnit,
    unit_root: &Path,
    file_path: &Path,
    canon_file: PathBuf,
    file_len: u64,
) {
    let fname = file_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if fname == "PrivacyInfo.xcprivacy" {
        let rel_to_unit = file_path.strip_prefix(unit_root).unwrap_or(file_path);
        let parent_rel = rel_to_unit.parent().unwrap_or_else(|| Path::new(""));
        if is_apple_privacy_manifest_location(parent_rel) {
            let disp = format!(
                "{}/{}",
                ctx.app_label,
                posix_rel_label(ctx.app_dir, file_path)
            );
            unit.manifests.entry(canon_file).or_insert(disp);
        }
        return;
    }
    if is_scannable_macho_file(&canon_file, file_len) {
        let bin_name = if fname.is_empty() {
            canon_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("binary")
                .to_string()
        } else {
            fname.to_string()
        };
        unit.binaries.entry(canon_file).or_insert(bin_name);
    }
}

fn walk_bundle_unit(
    ctx: &mut WalkCtx<'_>,
    unit_root: &Path,
    unit_label: String,
    start_depth: usize,
) -> BundleAuditUnit {
    let mut unit = BundleAuditUnit {
        label: unit_label,
        binaries: BTreeMap::new(),
        manifests: BTreeMap::new(),
        resource_bundle_manifests: BTreeMap::new(),
    };
    let Ok(canon_unit_root) = fs::canonicalize(unit_root) else {
        return unit;
    };
    if !canon_unit_root.starts_with(ctx.canon_app_root) {
        return unit;
    }
    let unit_is_framework = unit_root.extension().and_then(|s| s.to_str()) == Some("framework");
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    visited_dirs.insert(canon_unit_root.clone());

    let mut stack: Vec<(PathBuf, usize)> = vec![(unit_root.to_path_buf(), start_depth)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_252_WALK_DEPTH || ctx.visited > MAX_252_WALK_VISITED {
            break;
        }
        ctx.visited += 1;

        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted.sort();

        for p in sorted {
            ctx.visited += 1;
            if ctx.visited > MAX_252_WALK_VISITED {
                break;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname == ".DS_Store" || fname.starts_with("._") || fname == "_CodeSignature" {
                continue;
            }
            let Ok(sm) = fs::symlink_metadata(&p) else {
                continue;
            };

            if sm.file_type().is_symlink() {
                let Ok(canon_t) = fs::canonicalize(&p) else {
                    continue;
                };
                if !canon_t.starts_with(&canon_unit_root) {
                    continue;
                }
                let Ok(tmeta) = fs::metadata(&canon_t) else {
                    continue;
                };
                if tmeta.is_file() {
                    record_bundle_file(ctx, &mut unit, unit_root, &p, canon_t, tmeta.len());
                } else if tmeta.is_dir()
                    && unit_is_framework
                    && depth < MAX_252_WALK_DEPTH
                    && visited_dirs.insert(canon_t)
                {
                    stack.push((p, depth + 1));
                }
                continue;
            }

            if sm.is_file() {
                let Ok(canon_f) = fs::canonicalize(&p) else {
                    continue;
                };
                if !canon_f.starts_with(&canon_unit_root) {
                    continue;
                }
                record_bundle_file(ctx, &mut unit, unit_root, &p, canon_f, sm.len());
                continue;
            }

            if !sm.is_dir() {
                continue;
            }

            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            if matches!(ext.as_str(), "framework" | "appex" | "app" | "xpc") {
                let child_label = posix_rel_label(ctx.app_dir, &p);
                let child_unit = walk_bundle_unit(ctx, &p, child_label, depth + 1);
                ctx.units.push(child_unit);
                continue;
            }

            if ext == "bundle" {
                let child_label = posix_rel_label(ctx.app_dir, &p);
                let child_unit = walk_bundle_unit(ctx, &p, child_label, depth + 1);
                if child_unit.binaries.is_empty() {
                    // Resource-only `.bundle` (CocoaPods/SwiftPM privacy bundle): its manifests
                    // belong to the enclosing code bundle; see `audit_single_bundle_unit`.
                    for (k, v) in child_unit
                        .manifests
                        .into_iter()
                        .chain(child_unit.resource_bundle_manifests)
                    {
                        unit.resource_bundle_manifests.entry(k).or_insert(v);
                    }
                } else {
                    // Loadable executable `.bundle`: audited independently against its own manifest.
                    ctx.units.push(child_unit);
                }
                continue;
            }

            let Ok(canon_d) = fs::canonicalize(&p) else {
                continue;
            };
            if canon_d.starts_with(&canon_unit_root)
                && depth < MAX_252_WALK_DEPTH
                && visited_dirs.insert(canon_d)
            {
                stack.push((p, depth + 1));
            }
        }
    }

    unit
}

fn parse_and_validate_privacy_manifest(
    path: &Path,
    manifest_disp: &str,
    severity: &str,
    declared_out: &mut BTreeSet<PrivacyApiCategory>,
    issues: &mut Vec<PreflightIssue>,
) {
    let push_91056 = |issues: &mut Vec<PreflightIssue>, msg: String| {
        push_unique_preflight_issue(
            issues,
            PreflightIssue {
                code: "ITMS-91056".into(),
                severity: severity.into(),
                message: msg,
            },
        );
    };

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': unable to read metadata ({e})"
                ),
            );
            return;
        }
    };
    if meta.len() == 0 {
        push_91056(
            issues,
            format!("Invalid privacy manifest '{manifest_disp}': file is empty"),
        );
        return;
    }
    if meta.len() > MAX_PRIVACY_MANIFEST_BYTES {
        push_91056(
            issues,
            format!(
                "Invalid privacy manifest '{manifest_disp}': file size ({} bytes) exceeds safety limit ({MAX_PRIVACY_MANIFEST_BYTES} bytes)",
                meta.len()
            ),
        );
        return;
    }

    let val = match plist::Value::from_file(path) {
        Ok(v) => v,
        Err(e) => {
            push_91056(
                issues,
                format!("Invalid privacy manifest '{manifest_disp}': malformed plist ({e})"),
            );
            return;
        }
    };

    let Some(root) = val.as_dictionary() else {
        push_91056(
            issues,
            format!(
                "Invalid privacy manifest '{manifest_disp}': root plist value must be a dictionary"
            ),
        );
        return;
    };

    if let Some(tracking) = root.get("NSPrivacyTracking")
        && tracking.as_boolean().is_none()
    {
        push_91056(
            issues,
            format!(
                "Invalid privacy manifest '{manifest_disp}': NSPrivacyTracking must be a boolean"
            ),
        );
    }

    if let Some(domains) = root.get("NSPrivacyTrackingDomains") {
        match domains.as_array() {
            Some(arr) if arr.iter().all(|v| v.as_string().is_some()) => {}
            _ => push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': NSPrivacyTrackingDomains must be an array of strings"
                ),
            ),
        }
    }

    if let Some(collected) = root.get("NSPrivacyCollectedDataTypes") {
        match collected.as_array() {
            Some(arr) if arr.iter().all(|v| v.as_dictionary().is_some()) => {}
            _ => push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': NSPrivacyCollectedDataTypes must be an array of dictionaries"
                ),
            ),
        }
    }

    let Some(api_types_val) = root.get("NSPrivacyAccessedAPITypes") else {
        return;
    };
    let Some(api_types) = api_types_val.as_array() else {
        push_91056(
            issues,
            format!(
                "Invalid privacy manifest '{manifest_disp}': NSPrivacyAccessedAPITypes must be an array"
            ),
        );
        return;
    };

    for (idx, item) in api_types.iter().enumerate() {
        let Some(entry) = item.as_dictionary() else {
            push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': NSPrivacyAccessedAPITypes[{idx}] must be a dictionary"
                ),
            );
            continue;
        };

        let Some(cat_str) = entry
            .get("NSPrivacyAccessedAPIType")
            .and_then(|v| v.as_string())
        else {
            push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': NSPrivacyAccessedAPITypes[{idx}] is missing a valid NSPrivacyAccessedAPIType string"
                ),
            );
            continue;
        };

        let Some(category) = PrivacyApiCategory::from_api_type(cat_str) else {
            let known: Vec<&str> = PrivacyApiCategory::ALL.iter().map(|c| c.as_str()).collect();
            push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': unknown NSPrivacyAccessedAPIType '{cat_str}' (expected one of: {})",
                    known.join(", ")
                ),
            );
            continue;
        };

        let Some(reasons_val) = entry.get("NSPrivacyAccessedAPITypeReasons") else {
            push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': NSPrivacyAccessedAPITypes[{idx}] ('{}') is missing NSPrivacyAccessedAPITypeReasons array",
                    category.as_str()
                ),
            );
            continue;
        };

        let Some(reasons) = reasons_val.as_array() else {
            push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': NSPrivacyAccessedAPITypeReasons for '{}' must be an array",
                    category.as_str()
                ),
            );
            continue;
        };

        if reasons.is_empty() {
            push_91056(
                issues,
                format!(
                    "Invalid privacy manifest '{manifest_disp}': NSPrivacyAccessedAPITypeReasons for '{}' must not be empty (allowed reasons: {})",
                    category.as_str(),
                    category.allowed_reasons_display()
                ),
            );
            continue;
        }

        let mut any_valid_reason = false;
        for reason_val in reasons {
            let Some(reason) = reason_val.as_string() else {
                push_91056(
                    issues,
                    format!(
                        "Invalid privacy manifest '{manifest_disp}': NSPrivacyAccessedAPITypeReasons for '{}' contains a non-string entry",
                        category.as_str()
                    ),
                );
                continue;
            };
            if category.is_valid_reason(reason) {
                any_valid_reason = true;
            } else {
                push_91056(
                    issues,
                    format!(
                        "Invalid privacy manifest '{manifest_disp}': invalid reason code '{reason}' for '{}' (allowed reasons: {})",
                        category.as_str(),
                        category.allowed_reasons_display()
                    ),
                );
            }
        }

        if any_valid_reason {
            declared_out.insert(category);
        }
    }
}

fn format_capped_symbols(symbols: &BTreeSet<String>) -> String {
    let shown: Vec<&str> = symbols
        .iter()
        .take(MAX_REPORTED_SYMBOLS)
        .map(String::as_str)
        .collect();
    if symbols.len() > MAX_REPORTED_SYMBOLS {
        format!(
            "{} (+{} more)",
            shown.join(", "),
            symbols.len() - MAX_REPORTED_SYMBOLS
        )
    } else {
        shown.join(", ")
    }
}

/// Audits one code bundle. For the app itself (`is_app_root`) manifests in nested resource bundles
/// are SDK manifests: a category the app binary uses that only they declare is an
/// `XCLOOM-PRIVACY-SDK-ONLY` warning (statically linked SDKs put their calls in the app binary and
/// Apple accepts their resource-bundle manifest), and one that no manifest declares is an
/// `ITMS-91053` error. For every other bundle, resource-bundle manifests count as its own.
fn audit_single_bundle_unit(
    unit: &BundleAuditUnit,
    severity: &str,
    is_app_root: bool,
    issues: &mut Vec<PreflightIssue>,
) {
    // 1. Parse and validate every PrivacyInfo.xcprivacy belonging to this bundle unit.
    let mut declared: BTreeSet<PrivacyApiCategory> = BTreeSet::new();
    for (manifest_path, manifest_disp) in &unit.manifests {
        parse_and_validate_privacy_manifest(
            manifest_path,
            manifest_disp,
            severity,
            &mut declared,
            issues,
        );
    }
    let mut declared_by_sdk: BTreeMap<PrivacyApiCategory, Vec<&str>> = BTreeMap::new();
    for (manifest_path, manifest_disp) in &unit.resource_bundle_manifests {
        let mut cats = BTreeSet::new();
        parse_and_validate_privacy_manifest(
            manifest_path,
            manifest_disp,
            severity,
            &mut cats,
            issues,
        );
        for cat in cats {
            if is_app_root {
                declared_by_sdk.entry(cat).or_default().push(manifest_disp);
            } else {
                declared.insert(cat);
            }
        }
    }

    // 2. Scan every Mach-O binary directly owned by this bundle unit.
    let mut detected: BTreeMap<PrivacyApiCategory, (BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    for (bin_path, bin_name) in &unit.binaries {
        let Ok(hits) = scan_macho_file_required_reason_apis(bin_path) else {
            // Malformed/truncated Mach-O binaries are handled safely without panicking
            // (structural Mach-O errors are surfaced by ITMS-90086 / XCLOOM-252-MACHO).
            continue;
        };
        for (cat, syms) in hits {
            let entry = detected.entry(cat).or_default();
            entry.0.insert(bin_name.clone());
            entry.1.extend(syms);
        }
    }

    // 3. Emit ITMS-91053 for any referenced Required-Reason API category missing a valid declaration.
    for (cat, (bin_names, syms)) in detected {
        if declared.contains(&cat) {
            continue;
        }
        if let Some(sdk_manifests) = declared_by_sdk.get(&cat) {
            push_unique_preflight_issue(
                issues,
                sdk_only_declaration_notice(&unit.label, &bin_names, cat, sdk_manifests),
            );
            continue;
        }
        let bin_desc = if bin_names.len() == 1 {
            format!("binary '{}'", bin_names.iter().next().unwrap())
        } else {
            let names: Vec<String> = bin_names.iter().map(|n| format!("'{n}'")).collect();
            format!("binaries {}", names.join(", "))
        };
        let sym_desc = format_capped_symbols(&syms);
        let (cat_name, reasons) = (cat.as_str(), cat.allowed_reasons_display());
        let label = &unit.label;
        let msg = match (is_app_root, unit.manifests.is_empty()) {
            (true, true) => format!(
                "Missing API declaration in app '{label}': {bin_desc} references required-reason API category '{cat_name}' (matched symbols: {sym_desc}), but the app has no root PrivacyInfo.xcprivacy; add one to the app target declaring {cat_name} with an approved reason code ({reasons})"
            ),
            (true, false) => format!(
                "Missing API declaration in app '{label}': {bin_desc} references required-reason API category '{cat_name}' (matched symbols: {sym_desc}), which the app's root PrivacyInfo.xcprivacy does not validly declare in NSPrivacyAccessedAPITypes; declare {cat_name} with an approved reason code ({reasons})"
            ),
            (false, true) => format!(
                "Missing API declaration in bundle '{label}': {bin_desc} references required-reason API category '{cat_name}' (matched symbols: {sym_desc}), but no PrivacyInfo.xcprivacy manifest was found in this bundle; add PrivacyInfo.xcprivacy declaring {cat_name} with an approved reason code ({reasons})"
            ),
            (false, false) => format!(
                "Missing API declaration in bundle '{label}': {bin_desc} references required-reason API category '{cat_name}' (matched symbols: {sym_desc}), which is not validly declared in PrivacyInfo.xcprivacy NSPrivacyAccessedAPITypes; declare {cat_name} with an approved reason code ({reasons})"
            ),
        };
        push_unique_preflight_issue(
            issues,
            PreflightIssue {
                code: "ITMS-91053".into(),
                severity: severity.into(),
                message: msg,
            },
        );
    }
}

/// Warning for a category the app binary uses that only SDK resource-bundle manifests declare.
fn sdk_only_declaration_notice(
    app_label: &str,
    bin_names: &BTreeSet<String>,
    cat: PrivacyApiCategory,
    sdk_manifests: &[&str],
) -> PreflightIssue {
    let cat_name = cat.as_str();
    let bins: Vec<String> = bin_names.iter().map(|n| format!("'{n}'")).collect();
    PreflightIssue {
        code: "XCLOOM-PRIVACY-SDK-ONLY".into(),
        severity: "warning".into(),
        message: format!(
            "App '{app_label}' binary {} references {cat_name}. {cat_name} is declared only by SDK manifests ({}). That covers calls made by those statically linked SDKs; if the app's own code calls these APIs, declare {cat_name} in the app's root PrivacyInfo.xcprivacy.",
            bins.join(", "),
            sdk_manifests.join(", ")
        ),
    }
}

/// `ITMS-91053` warning when the app bundle has no `PrivacyInfo.xcprivacy` of its own at the
/// location Apple reads (`PrivacyInfo.xcprivacy`, or `Contents/Resources/` on macOS).
fn root_manifest_absence_notice(
    app_dir: &Path,
    app_label: &str,
    is_macos_bundle: bool,
) -> Option<PreflightIssue> {
    let root_rel = if is_macos_bundle {
        "Contents/Resources/PrivacyInfo.xcprivacy"
    } else {
        "PrivacyInfo.xcprivacy"
    };
    let present = fs::symlink_metadata(app_dir.join(root_rel))
        .map(|m| m.is_file())
        .unwrap_or(false);
    (!present).then(|| PreflightIssue {
        code: "ITMS-91053".into(),
        severity: "warning".into(),
        message: format!(
            "Root PrivacyInfo.xcprivacy manifest absent from App Store bundle '{app_label}' (expected at '{root_rel}'). Manifests inside bundled SDKs cover only those SDKs, not the app's own data collection, tracking domains, or required-reason API use; add one to the app target."
        ),
    })
}

/// Audit a root `.app` bundle (and every nested `.framework`, `.appex`, `.app`, `.xpc`, and
/// `.bundle` inside it) for Apple `PrivacyInfo.xcprivacy` Required-Reason API compliance
/// (`ITMS-91053` and `ITMS-91056`).
///
/// Severity policy:
/// - `ExportMethod::AppStore` on iOS/iPadOS/tvOS/visionOS/watchOS (`!is_macos_bundle`): `"error"`
///   for both `ITMS-91053` and `ITMS-91056`.
/// - `ExportMethod::AppStore` on macOS (`Contents/MacOS` layout): `"warning"` (Apple enforces
///   required-reason API rejections on mobile/spatial platforms, not macOS).
/// - `Development` / `AdHoc` / `Enterprise`: `"warning"` so local builds receive actionable
///   pre-TestFlight feedback without failing dev builds.
pub fn audit_app_privacy_manifests(app_dir: &Path, method: ExportMethod) -> Vec<PreflightIssue> {
    let is_macos_bundle =
        app_dir.join("Contents").join("MacOS").is_dir() && !app_dir.join("Info.plist").is_file();
    audit_app_privacy_manifests_with_layout(app_dir, method, is_macos_bundle)
}

/// Same as [`audit_app_privacy_manifests`], accepting an explicit `is_macos_bundle` flag
/// (`Contents/MacOS` layout) from callers that have already classified the bundle.
pub fn audit_app_privacy_manifests_with_layout(
    app_dir: &Path,
    method: ExportMethod,
    is_macos_bundle: bool,
) -> Vec<PreflightIssue> {
    let mut issues = Vec::new();
    let Ok(app_meta) = fs::symlink_metadata(app_dir) else {
        return issues;
    };
    if app_meta.file_type().is_symlink() || !app_meta.is_dir() {
        return issues;
    }
    let Ok(canon_app_root) = fs::canonicalize(app_dir) else {
        return issues;
    };
    let app_label = app_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.app")
        .to_string();

    let mut ctx = WalkCtx {
        app_dir,
        app_label: &app_label,
        canon_app_root: &canon_app_root,
        visited: 0,
        units: Vec::new(),
    };
    let root_unit = walk_bundle_unit(&mut ctx, app_dir, app_label.clone(), 0);

    let severity = if method == ExportMethod::AppStore && !is_macos_bundle {
        "error"
    } else {
        "warning"
    };

    // Audit root bundle first, then nested bundles in deterministic label order.
    let mut root_issues = Vec::new();
    audit_single_bundle_unit(&root_unit, severity, true, &mut root_issues);
    // An app binary that uses required-reason APIs without a root manifest already got an
    // `ITMS-91053` error saying so; the absence notice is for every other App Store app.
    let root_absence_reported =
        root_unit.manifests.is_empty() && root_issues.iter().any(|i| i.code == "ITMS-91053");
    if method == ExportMethod::AppStore
        && !root_absence_reported
        && let Some(notice) = root_manifest_absence_notice(app_dir, &app_label, is_macos_bundle)
    {
        issues.push(notice);
    }
    issues.extend(root_issues);
    ctx.units.sort_by(|a, b| a.label.cmp(&b.label));
    for unit in &ctx.units {
        audit_single_bundle_unit(unit, severity, false, &mut issues);
    }

    issues
}
