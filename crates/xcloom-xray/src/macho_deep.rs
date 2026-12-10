use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MH_MAGIC: u32 = 0xfeedface;
const MH_CIGAM: u32 = 0xcefaedfe;
const MH_MAGIC_64: u32 = 0xfeedfacf;
const MH_CIGAM_64: u32 = 0xcffaedfe;
const FAT_MAGIC: u32 = 0xcafebabe;
const FAT_CIGAM: u32 = 0xbebafeca;
const FAT_MAGIC_64: u32 = 0xcafebabf;
const FAT_CIGAM_64: u32 = 0xbfbafeca;

const LC_SEGMENT: u32 = 0x01;
const LC_SYMTAB: u32 = 0x02;
const LC_LOAD_DYLIB: u32 = 0x0c;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;

const S_MOD_INIT_FUNC_POINTERS: u32 = 0x09;
const S_INIT_FUNC_OFFSETS: u32 = 0x16; // Xcode 15+ ld_prime __TEXT,__init_offsets (4-byte offsets)!

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MachoSliceBuildVersion {
    pub arch: String,
    pub platform: String,
    pub platform_id: u32,
    pub minos: String,
    pub sdk: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MachoBinaryAudit {
    pub relative_path: String,
    pub total_file_bytes: u64,
    pub archs: Vec<String>,
    pub uuids: Vec<String>,
    #[serde(default)]
    pub build_versions: Vec<MachoSliceBuildVersion>,
    pub has_simulator_or_x86_slice: bool,
    pub encrypted: bool,
    pub machine_code_bytes: u64,
    pub swift_metadata_bytes: u64,
    pub swift_reflection_str_bytes: u64,
    pub objc_metadata_bytes: u64,
    pub const_and_rodata_bytes: u64,
    pub linkedit_bytes: u64,
    pub code_signature_bytes: u64,
    pub symtab_symbol_count: u32,
    pub symtab_bytes: u64,
    pub static_initializer_count: usize,
    pub objc_nonlazy_load_class_count: usize,
    pub objc_class_count: usize,
    pub linked_dylibs: Vec<String>,
    pub sections: BTreeMap<String, u64>,
    /// Mach-O `filetype` of the first slice (`MH_EXECUTE` = 2, `MH_DYLIB` = 6, `MH_BUNDLE` = 8).
    #[serde(default)]
    pub filetype: u32,
    /// Per-slice sizes from the fat header; empty for a thin binary.
    #[serde(default)]
    pub fat_slices: Vec<MachoSliceSize>,
    /// What `LC_SYMTAB` still holds, summed over all slices.
    #[serde(default)]
    pub symtab: SymtabBreakdown,
    /// Load-command and free header-padding layout (minimum-headroom slice for FAT binaries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headerpad: Option<xcloom_core::macho::MachoHeaderpadInfo>,
    /// Reason `headerpad` could not be measured (for example, a universal `!<arch>` static
    /// archive or a malformed load-command table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headerpad_unavailable_reason: Option<String>,
}

pub const MH_EXECUTE: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MachoSliceSize {
    pub arch: String,
    pub bytes: u64,
}

/// `LC_SYMTAB` entries by kind. Byte counts are the `nlist` entries plus the string-table bytes
/// their names occupy. The linker points several entries at one string (a debug-map stab and
/// the symbol it describes, equal names, a name that is the tail of a longer one), so each
/// string-table byte is counted once, under the kind that keeps it longest: a byte that an
/// undefined symbol also names is not saved by stripping the local entry that shares it. The
/// three byte counts together never exceed the slice's `nlist` array plus its string table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SymtabBreakdown {
    /// `N_STAB` debugger entries plus non-external (local) symbols: what
    /// `STRIP_STYLE=non-global` removes.
    pub local_symbols: u32,
    pub local_bytes: u64,
    /// Defined external symbols. A dylib exports these; in an executable nothing links against
    /// them, so `STRIP_STYLE=all` removes them (except `REFERENCED_DYNAMICALLY` ones).
    pub global_symbols: u32,
    pub global_bytes: u64,
    /// Defined external symbols marked `REFERENCED_DYNAMICALLY` (such as `__mh_execute_header`),
    /// which `strip` always keeps.
    pub dynamic_referenced_symbols: u32,
    /// Undefined symbols: the imports dyld binds, which every strip style keeps.
    pub undefined_symbols: u32,
    pub undefined_bytes: u64,
}

/// File offsets and counts from one `symtab_command`.
struct SymtabCommand {
    symoff: usize,
    nsyms: usize,
    stroff: usize,
    strsize: usize,
}

/// Classify every `nlist` entry of one slice's `LC_SYMTAB`.
fn classify_symtab(
    slice: &[u8],
    is_64: bool,
    be: bool,
    cmd: SymtabCommand,
    out: &mut SymtabBreakdown,
) {
    let SymtabCommand {
        symoff,
        nsyms,
        stroff,
        strsize,
    } = cmd;
    let entry = nlist_size(is_64);
    let Some(strtab) = stroff
        .checked_add(strsize)
        .and_then(|end| slice.get(stroff..end))
    else {
        return;
    };
    // Per string-table byte, the longest-kept kind that names it (`StrOwner` order).
    let mut owner = vec![StrOwner::None; strtab.len()];
    let max = slice.len().saturating_sub(symoff) / entry;
    for i in 0..nsyms.min(max) {
        let Some(raw) = i
            .checked_mul(entry)
            .and_then(|off| symoff.checked_add(off))
            .and_then(|p| Some(p..p.checked_add(entry)?))
            .and_then(|range| slice.get(range))
        else {
            break;
        };
        let strx = if be {
            u32::from_be_bytes(raw[0..4].try_into().unwrap())
        } else {
            u32::from_le_bytes(raw[0..4].try_into().unwrap())
        } as usize;
        let n_type = raw[4];
        let n_desc = if be {
            u16::from_be_bytes([raw[6], raw[7]])
        } else {
            u16::from_le_bytes([raw[6], raw[7]])
        };
        let n_value_nonzero = raw[8..].iter().any(|&b| b != 0);
        let kind = if n_type & 0xe0 != 0 || n_type & 0x01 == 0 {
            out.local_symbols += 1;
            out.local_bytes += entry as u64;
            StrOwner::Local
        } else if n_type & 0x0e == 0 && !n_value_nonzero {
            out.undefined_symbols += 1;
            out.undefined_bytes += entry as u64;
            StrOwner::Undefined
        } else if n_desc & 0x10 != 0 {
            out.dynamic_referenced_symbols += 1;
            StrOwner::DynamicReferenced
        } else {
            out.global_symbols += 1;
            out.global_bytes += entry as u64;
            StrOwner::Global
        };
        // The name with its NUL (or up to the end of a table that lacks one). `n_strx == 0` is
        // the empty name (<mach-o/nlist.h>), so the entry owns no string bytes.
        if strx == 0 {
            continue;
        }
        if let Some(rest) = owner.get_mut(strx..) {
            let len = strtab[strx..]
                .iter()
                .position(|&b| b == 0)
                .map_or(rest.len(), |n| n + 1);
            for o in &mut rest[..len] {
                *o = (*o).max(kind);
            }
        }
    }
    for o in owner {
        match o {
            StrOwner::Local => out.local_bytes += 1,
            StrOwner::Global => out.global_bytes += 1,
            StrOwner::Undefined => out.undefined_bytes += 1,
            StrOwner::None | StrOwner::DynamicReferenced => {}
        }
    }
}

/// Size of one `nlist` (32-bit) or `nlist_64` entry.
fn nlist_size(is_64: bool) -> usize {
    if is_64 {
        16
    } else {
        12
    }
}

/// Which kind of symbol a string-table byte is kept for, in the order strip styles remove them:
/// `non-global` removes `Local`, `all` also removes `Global`, nothing removes the last two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StrOwner {
    None,
    Local,
    Global,
    DynamicReferenced,
    Undefined,
}

fn arch_label(cputype: u32, cpusubtype: u32) -> &'static str {
    let sub = cpusubtype & 0x00ff_ffff;
    match cputype {
        0x0100_000c => {
            if sub == 2 {
                "arm64e"
            } else {
                "arm64"
            }
        }
        0x0200_000c => "arm64_32",
        0x0100_0007 => "x86_64",
        0x0000_000c => "armv7",
        0x0000_0007 => "i386",
        _ => "unknown",
    }
}

fn cstr_fixed(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// Adds an untrusted size or count to a running total; a total that overflows means the sizes
/// in the file are corrupt, so it is an error instead of a wrapped (wrong) statistic.
fn add_checked<T: num_like::CheckedAdd>(acc: &mut T, add: T, what: &str) -> Result<()> {
    *acc = acc
        .checked_add_value(add)
        .ok_or_else(|| anyhow::anyhow!("Mach-O {what} total overflows (corrupt size fields)"))?;
    Ok(())
}

mod num_like {
    pub trait CheckedAdd: Sized + Copy {
        fn checked_add_value(self, rhs: Self) -> Option<Self>;
    }
    impl CheckedAdd for u64 {
        fn checked_add_value(self, rhs: Self) -> Option<Self> {
            self.checked_add(rhs)
        }
    }
    impl CheckedAdd for u32 {
        fn checked_add_value(self, rhs: Self) -> Option<Self> {
            self.checked_add(rhs)
        }
    }
    impl CheckedAdd for usize {
        fn checked_add_value(self, rhs: Self) -> Option<Self> {
            self.checked_add(rhs)
        }
    }
}

fn parse_slice_64(
    slice: &[u8],
    audit: &mut MachoBinaryAudit,
    count_runtime_classes: bool,
) -> Result<()> {
    if slice.len() < 28 {
        bail!("Mach-O slice too small");
    }
    let raw_magic = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let (is_64, be) = match raw_magic {
        MH_MAGIC_64 => (true, true),
        MH_CIGAM_64 => (true, false),
        MH_MAGIC => (false, true),
        MH_CIGAM => (false, false),
        _ => return Ok(()),
    };
    let hdr_len = if is_64 { 32usize } else { 28usize };
    if slice.len() < hdr_len {
        bail!("truncated Mach-O header");
    }
    let r32 = |off: usize| -> u32 {
        let a: [u8; 4] = slice[off..off + 4].try_into().unwrap();
        if be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    };
    let r64 = |off: usize| -> u64 {
        let a: [u8; 8] = slice[off..off + 8].try_into().unwrap();
        if be {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        }
    };

    let cputype = r32(4);
    let cpusubtype = r32(8);
    let ncmds = r32(16) as usize;
    if count_runtime_classes {
        audit.filetype = r32(12);
    }
    let arch = arch_label(cputype, cpusubtype);
    if !audit.archs.iter().any(|x| x == arch) {
        audit.archs.push(arch.to_string());
    }
    if arch == "x86_64" || arch == "i386" {
        audit.has_simulator_or_x86_slice = true;
    }

    let mut off = hdr_len;
    for _ in 0..ncmds {
        if off + 8 > slice.len() {
            break;
        }
        let cmd = r32(off);
        let cmdsize = r32(off + 4) as usize;
        if cmdsize < 8 || off + cmdsize > slice.len() {
            break;
        }

        match cmd {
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
                    off += cmdsize;
                    continue;
                }
                let segname = cstr_fixed(&slice[off + 8..off + 24]);
                let filesize = if cmd == LC_SEGMENT_64 {
                    r64(off + 48)
                } else {
                    r32(off + 36) as u64
                };
                let raw_nsects = if cmd == LC_SEGMENT_64 {
                    r32(off + 64)
                } else {
                    r32(off + 48)
                };
                let nsects = xcloom_core::macho::checked_segment_nsects(
                    raw_nsects,
                    cmdsize,
                    cmd == LC_SEGMENT_64,
                )
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "segment {segname} nsects {raw_nsects} does not fit in its {cmdsize}-byte load command"
                    )
                })?;
                if segname == "__LINKEDIT" {
                    add_checked(&mut audit.linkedit_bytes, filesize, "__LINKEDIT size")?;
                }
                let ptr_bytes = if cmd == LC_SEGMENT_64 { 8u64 } else { 4u64 };
                for i in 0..nsects {
                    let sp = off + seg_hdr + i * sect_sz;
                    if sp + sect_sz > off + cmdsize {
                        break;
                    }
                    let sectname = cstr_fixed(&slice[sp..sp + 16]);
                    let s_seg = cstr_fixed(&slice[sp + 16..sp + 32]);
                    let s_size = if cmd == LC_SEGMENT_64 {
                        r64(sp + 40)
                    } else {
                        r32(sp + 36) as u64
                    };
                    let s_flags = if cmd == LC_SEGMENT_64 {
                        r32(sp + 64)
                    } else {
                        r32(sp + 56)
                    };
                    let key = format!("{s_seg},{sectname}");
                    add_checked(
                        audit.sections.entry(key).or_insert(0),
                        s_size,
                        "per-section size",
                    )?;

                    if count_runtime_classes {
                        let sect_type = s_flags & 0xff;
                        let as_count = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
                        if sect_type == S_MOD_INIT_FUNC_POINTERS || sectname == "__mod_init_func" {
                            add_checked(
                                &mut audit.static_initializer_count,
                                as_count(s_size / ptr_bytes),
                                "static initializer count",
                            )?;
                        } else if sect_type == S_INIT_FUNC_OFFSETS || sectname == "__init_offsets" {
                            add_checked(
                                &mut audit.static_initializer_count,
                                as_count(s_size / 4),
                                "static initializer count",
                            )?;
                        }
                        if sectname == "__objc_nlclslist" {
                            add_checked(
                                &mut audit.objc_nonlazy_load_class_count,
                                as_count(s_size / ptr_bytes),
                                "ObjC non-lazy class count",
                            )?;
                        } else if sectname == "__objc_classlist" {
                            add_checked(
                                &mut audit.objc_class_count,
                                as_count(s_size / ptr_bytes),
                                "ObjC class count",
                            )?;
                        }
                    }

                    if sectname == "__text"
                        || sectname == "__stubs"
                        || sectname == "__stub_helper"
                        || sectname == "__objc_stubs"
                    {
                        add_checked(&mut audit.machine_code_bytes, s_size, "machine code size")?;
                    } else if sectname.starts_with("__swift5_") {
                        add_checked(
                            &mut audit.swift_metadata_bytes,
                            s_size,
                            "Swift metadata size",
                        )?;
                        if sectname == "__swift5_reflstr" || sectname == "__swift5_fieldmd" {
                            add_checked(
                                &mut audit.swift_reflection_str_bytes,
                                s_size,
                                "Swift reflection size",
                            )?;
                        }
                    } else if sectname.starts_with("__objc_") {
                        add_checked(&mut audit.objc_metadata_bytes, s_size, "ObjC metadata size")?;
                    } else {
                        add_checked(
                            &mut audit.const_and_rodata_bytes,
                            s_size,
                            "const/rodata size",
                        )?;
                    }
                }
            }
            LC_SYMTAB if cmdsize >= 24 => {
                let nsyms = r32(off + 12);
                let strsize = r32(off + 20) as u64;
                let cmd = SymtabCommand {
                    symoff: r32(off + 8) as usize,
                    nsyms: nsyms as usize,
                    stroff: r32(off + 16) as usize,
                    strsize: strsize as usize,
                };
                classify_symtab(slice, is_64, be, cmd, &mut audit.symtab);
                add_checked(&mut audit.symtab_symbol_count, nsyms, "symbol count")?;
                // nsyms * 16 + strsize fits in u64 for any u32 inputs.
                add_checked(
                    &mut audit.symtab_bytes,
                    (nsyms as u64) * nlist_size(is_64) as u64 + strsize,
                    "symbol table size",
                )?;
            }
            LC_CODE_SIGNATURE if cmdsize >= 16 => {
                add_checked(
                    &mut audit.code_signature_bytes,
                    r32(off + 12) as u64,
                    "code signature size",
                )?;
            }
            LC_ENCRYPTION_INFO_64 if cmdsize >= 24 => {
                if r32(off + 16) != 0 {
                    audit.encrypted = true;
                }
            }
            LC_UUID if cmdsize >= 24 => {
                let b = &slice[off + 8..off + 24];
                let u = format!(
                    "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                    b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
                );
                audit.uuids.push(u);
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB if cmdsize >= 24 => {
                let str_off = r32(off + 8) as usize;
                if str_off < cmdsize {
                    let s = cstr_fixed(&slice[off + str_off..off + cmdsize]);
                    if !s.is_empty() && !audit.linked_dylibs.contains(&s) {
                        audit.linked_dylibs.push(s);
                    }
                }
            }
            _ => {}
        }
        off += cmdsize;
    }
    Ok(())
}

pub fn is_probably_macho(buf: &[u8]) -> bool {
    if buf.len() < 28 {
        return false;
    }
    let m = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    match m {
        MH_MAGIC_64 | MH_CIGAM_64 | 0xfeedface | 0xcefaedfe => true,
        FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64 => {
            // Disambiguate Java .class (also 0xcafebabe) from Mach-O Fat header (nfat_arch <= 16)
            let be = m == FAT_MAGIC || m == FAT_MAGIC_64;
            let nfat = if be {
                u32::from_be_bytes(buf[4..8].try_into().unwrap())
            } else {
                u32::from_le_bytes(buf[4..8].try_into().unwrap())
            };
            (1..=16).contains(&nfat)
        }
        _ => false,
    }
}

fn map_core_build_versions(
    versions: Vec<xcloom_core::macho::MachoBuildVersion>,
) -> Vec<MachoSliceBuildVersion> {
    versions
        .into_iter()
        .map(|v| {
            let platform = v.platform_name().to_string();
            MachoSliceBuildVersion {
                arch: v.arch,
                platform,
                platform_id: v.platform_id,
                minos: v.minos,
                sdk: v.sdk,
            }
        })
        .collect()
}

/// Inspect per-slice `LC_BUILD_VERSION` (and legacy `LC_VERSION_MIN_*`) headers directly from disk via `xcloom_core::macho`.
pub fn inspect_macho_file_build_versions(
    path: &std::path::Path,
) -> Result<Vec<MachoSliceBuildVersion>> {
    let versions = xcloom_core::macho::macho_file_build_versions(path)?;
    Ok(map_core_build_versions(versions))
}

pub fn inspect_macho_deep(rel_path: &str, buf: &[u8]) -> Result<MachoBinaryAudit> {
    if !is_probably_macho(buf) {
        bail!("not a Mach-O binary");
    }
    let mut audit = MachoBinaryAudit {
        relative_path: rel_path.to_string(),
        total_file_bytes: buf.len() as u64,
        ..Default::default()
    };

    if let Ok(versions) = xcloom_core::macho::parse_macho_build_versions(buf) {
        audit.build_versions = map_core_build_versions(versions);
        if audit
            .build_versions
            .iter()
            .any(|v| v.platform.ends_with("-simulator"))
        {
            audit.has_simulator_or_x86_slice = true;
        }
    }

    let m = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    if matches!(m, FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64) {
        let is_fat64 = matches!(m, FAT_MAGIC_64 | FAT_CIGAM_64);
        let be = matches!(m, FAT_MAGIC | FAT_MAGIC_64);
        let nfat = if be {
            u32::from_be_bytes(buf[4..8].try_into().unwrap())
        } else {
            u32::from_le_bytes(buf[4..8].try_into().unwrap())
        } as usize;
        let entry_len = if is_fat64 { 32 } else { 20 };
        let header_end =
            8usize
                .checked_add(nfat.checked_mul(entry_len).ok_or_else(|| {
                    anyhow::anyhow!("Mach-O fat header table overflow (nfat={nfat})")
                })?)
                .ok_or_else(|| anyhow::anyhow!("Mach-O fat header table overflow"))?;
        if nfat == 0 || header_end > buf.len() {
            bail!(
                "truncated Mach-O {} header table (nfat={nfat}, need {header_end} bytes, have {})",
                if is_fat64 { "FAT64" } else { "FAT" },
                buf.len()
            );
        }
        for i in 0..nfat {
            let p = 8 + i * entry_len;
            let cputype_raw = u32::from_be_bytes(buf[p..p + 4].try_into().unwrap());
            let cpusubtype_raw = u32::from_be_bytes(buf[p + 4..p + 8].try_into().unwrap());
            let (cputype, cpusubtype) = if be {
                (cputype_raw, cpusubtype_raw)
            } else {
                (cputype_raw.swap_bytes(), cpusubtype_raw.swap_bytes())
            };
            let (off_u64, sz_u64) = if is_fat64 {
                let o = if be {
                    u64::from_be_bytes(buf[p + 8..p + 16].try_into().unwrap())
                } else {
                    u64::from_le_bytes(buf[p + 8..p + 16].try_into().unwrap())
                };
                let s = if be {
                    u64::from_be_bytes(buf[p + 16..p + 24].try_into().unwrap())
                } else {
                    u64::from_le_bytes(buf[p + 16..p + 24].try_into().unwrap())
                };
                (o, s)
            } else {
                let o = if be {
                    u32::from_be_bytes(buf[p + 8..p + 12].try_into().unwrap())
                } else {
                    u32::from_le_bytes(buf[p + 8..p + 12].try_into().unwrap())
                } as u64;
                let s = if be {
                    u32::from_be_bytes(buf[p + 12..p + 16].try_into().unwrap())
                } else {
                    u32::from_le_bytes(buf[p + 12..p + 16].try_into().unwrap())
                } as u64;
                (o, s)
            };
            let off = usize::try_from(off_u64)
                .map_err(|_| anyhow::anyhow!("Mach-O fat slice {i} offset overflow"))?;
            let sz = usize::try_from(sz_u64)
                .map_err(|_| anyhow::anyhow!("Mach-O fat slice {i} size overflow"))?;
            let end = off
                .checked_add(sz)
                .ok_or_else(|| anyhow::anyhow!("Mach-O fat slice {i} range overflow"))?;
            let sub = buf.get(off..end).ok_or_else(|| {
                anyhow::anyhow!(
                    "Mach-O fat slice {i} range {off}..{end} exceeds file length {}",
                    buf.len()
                )
            })?;
            audit.fat_slices.push(MachoSliceSize {
                arch: arch_label(cputype, cpusubtype).to_string(),
                bytes: sz_u64,
            });
            parse_slice_64(sub, &mut audit, i == 0)?;
        }
    } else {
        parse_slice_64(buf, &mut audit, true)?;
    }

    match xcloom_core::macho::inspect_macho_headerpad(buf) {
        Ok(hp) => audit.headerpad = Some(hp),
        Err(err) => audit.headerpad_unavailable_reason = Some(format!("{err:#}")),
    }

    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack_ver(maj: u32, min: u32, pat: u32) -> u32 {
        (maj << 16) | (min << 8) | pat
    }

    fn build_macho_slice_with_cmds(
        cputype: u32,
        cpusubtype: u32,
        cmds: &[(u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut cmd_blob = Vec::new();
        for &(cmd_id, ref payload) in cmds {
            let cmdsize = (8 + payload.len() + 7) & !7;
            cmd_blob.extend_from_slice(&cmd_id.to_le_bytes());
            cmd_blob.extend_from_slice(&(cmdsize as u32).to_le_bytes());
            cmd_blob.extend_from_slice(payload);
            cmd_blob.resize(cmd_blob.len() + (cmdsize - 8 - payload.len()), 0);
        }
        let mut out = Vec::with_capacity(32 + cmd_blob.len());
        out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        out.extend_from_slice(&cputype.to_le_bytes());
        out.extend_from_slice(&cpusubtype.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        out.extend_from_slice(&(cmd_blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&cmd_blob);
        out
    }

    /// 64-bit little-endian `nlist_64` entry.
    fn nlist64(strx: u32, n_type: u8, n_desc: u16, value: u64) -> Vec<u8> {
        let mut e = strx.to_le_bytes().to_vec();
        e.extend([n_type, 1]);
        e.extend(n_desc.to_le_bytes());
        e.extend(value.to_le_bytes());
        e
    }

    /// An entry with `n_strx == 0` has the empty name and owns none of the string table; the
    /// table's leading padding is not counted for it. Offsets past the end are ignored.
    #[test]
    fn symtab_skips_empty_names_and_out_of_range_offsets() {
        const N_EXT_SECT: u8 = 0x0f;
        let mut slice = nlist64(0, N_EXT_SECT, 0, 0x1000);
        slice.extend(nlist64(2, N_EXT_SECT, 0, 0x2000));
        let stroff = slice.len();
        slice.extend(b" \0_a\0");
        let cmd = SymtabCommand {
            symoff: 0,
            nsyms: 2,
            stroff,
            strsize: 5,
        };
        let mut out = SymtabBreakdown::default();
        classify_symtab(&slice, true, false, cmd, &mut out);
        assert_eq!(out.global_symbols, 2);
        assert_eq!(out.global_bytes, 2 * 16 + 3, "{out:?}");

        let mut out = SymtabBreakdown::default();
        let huge = SymtabCommand {
            symoff: usize::MAX - 4,
            nsyms: usize::MAX,
            stroff: usize::MAX - 1,
            strsize: 10,
        };
        classify_symtab(&slice, true, false, huge, &mut out);
        assert_eq!(out, SymtabBreakdown::default());
    }

    #[test]
    fn macho_deep_surfaces_lc_build_version_single_slice_and_file_api() {
        let mut bv_payload = Vec::new();
        bv_payload.extend_from_slice(&2u32.to_le_bytes()); // PLATFORM_IOS
        bv_payload.extend_from_slice(&pack_ver(17, 0, 0).to_le_bytes());
        bv_payload.extend_from_slice(&pack_ver(18, 2, 1).to_le_bytes());
        bv_payload.extend_from_slice(&0u32.to_le_bytes()); // ntools = 0

        let slice = build_macho_slice_with_cmds(
            0x0100_000c,
            0,
            &[
                (LC_UUID, vec![0xAB; 16]),
                (0x32, bv_payload), // LC_BUILD_VERSION
            ],
        );

        let audit = inspect_macho_deep("ShopApp", &slice).unwrap();
        assert_eq!(audit.archs, vec!["arm64"]);
        let hp = audit.headerpad.expect("headerpad must be populated");
        assert_eq!(hp.macho_header_bytes, 32);
        assert_eq!(hp.ncmds, 2);
        assert_eq!(hp.load_commands_end_offset, 32 + hp.sizeofcmds as u64);
        assert_eq!(
            hp.free_headerpad_bytes,
            hp.first_data_offset
                .saturating_sub(hp.load_commands_end_offset)
        );
        assert!(!audit.has_simulator_or_x86_slice);
        assert_eq!(audit.build_versions.len(), 1);
        assert_eq!(
            audit.build_versions[0],
            MachoSliceBuildVersion {
                arch: "arm64".into(),
                platform: "ios".into(),
                platform_id: 2,
                minos: "17.0".into(),
                sdk: "18.2.1".into(),
            }
        );

        let tmp = tempfile::tempdir().unwrap();
        let fpath = tmp.path().join("ShopApp");
        std::fs::write(&fpath, &slice).unwrap();
        let file_bvs = inspect_macho_file_build_versions(&fpath).unwrap();
        assert_eq!(file_bvs, audit.build_versions);
    }

    #[test]
    fn macho_deep_surfaces_fat_universal_build_versions_and_simulator_slice_detection() {
        let make_bv = |plat: u32, minos: u32, sdk: u32| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&plat.to_le_bytes());
            b.extend_from_slice(&minos.to_le_bytes());
            b.extend_from_slice(&sdk.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b
        };
        let s_dev = build_macho_slice_with_cmds(
            0x0100_000c,
            2, // arm64e
            &[(0x32, make_bv(2, pack_ver(16, 4, 0), pack_ver(18, 0, 0)))],
        );
        let s_sim = build_macho_slice_with_cmds(
            0x0100_000c,
            0, // arm64 ios-simulator!
            &[(0x32, make_bv(7, pack_ver(16, 4, 0), pack_ver(18, 0, 0)))],
        );

        let off1 = 64usize;
        let off2 = (off1 + s_dev.len() + 15) & !15;
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        for (cpu, sub, o, l) in [
            (0x0100_000cu32, 2u32, off1, s_dev.len()),
            (0x0100_000cu32, 0u32, off2, s_sim.len()),
        ] {
            fat.extend_from_slice(&cpu.to_be_bytes());
            fat.extend_from_slice(&sub.to_be_bytes());
            fat.extend_from_slice(&(o as u32).to_be_bytes());
            fat.extend_from_slice(&(l as u32).to_be_bytes());
            fat.extend_from_slice(&4u32.to_be_bytes());
        }
        fat.resize(off1, 0);
        fat.extend_from_slice(&s_dev);
        fat.resize(off2, 0);
        fat.extend_from_slice(&s_sim);

        let audit = inspect_macho_deep("UniversalFw", &fat).unwrap();
        //Even without x86_64, `ios-simulator` LC_BUILD_VERSION flags `has_simulator_or_x86_slice`!
        assert!(audit.has_simulator_or_x86_slice);
        assert_eq!(audit.build_versions.len(), 2);
        assert_eq!(audit.build_versions[0].platform, "ios");
        assert_eq!(audit.build_versions[0].arch, "arm64e");
        assert_eq!(audit.build_versions[1].platform, "ios-simulator");
        assert_eq!(audit.build_versions[1].minos, "16.4");
        assert_eq!(audit.build_versions[1].sdk, "18.0");
    }

    #[test]
    fn macho_deep_falls_back_to_legacy_lc_version_min_commands() {
        let mut vmin = Vec::new();
        vmin.extend_from_slice(&pack_ver(15, 0, 0).to_le_bytes());
        vmin.extend_from_slice(&pack_ver(16, 2, 0).to_le_bytes());
        // LC_VERSION_MIN_IPHONEOS = 0x25
        let slice = build_macho_slice_with_cmds(0x0100_000c, 0, &[(0x25, vmin)]);
        let audit = inspect_macho_deep("LegacyFramework", &slice).unwrap();
        assert_eq!(audit.build_versions.len(), 1);
        assert_eq!(audit.build_versions[0].platform, "ios");
        assert_eq!(audit.build_versions[0].minos, "15.0");
        assert_eq!(audit.build_versions[0].sdk, "16.2");
    }

    #[test]
    fn macho_deep_rejects_java_class_cafebabe_and_truncated_inputs() {
        let mut java_class = vec![0u8; 64];
        java_class[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
        java_class[4..8].copy_from_slice(&55u32.to_be_bytes()); // Java 11 major version = 55 > 16!
        assert!(!is_probably_macho(&java_class));
        assert!(inspect_macho_deep("Main.class", &java_class).is_err());
        assert!(!is_probably_macho(&[0xfe, 0xed, 0xfa]));
    }

    #[test]
    fn macho_deep_counts_encryption_codesign_and_linked_dylibs() {
        let mut enc = Vec::new();
        enc.extend_from_slice(&0x1000u32.to_le_bytes()); // cryptoff
        enc.extend_from_slice(&0x4000u32.to_le_bytes()); // cryptsize
        enc.extend_from_slice(&1u32.to_le_bytes()); // cryptid = 1 (FairPlay encrypted!)
        enc.extend_from_slice(&0u32.to_le_bytes()); // pad

        let mut cs = Vec::new();
        cs.extend_from_slice(&0x8000u32.to_le_bytes());
        cs.extend_from_slice(&4096u32.to_le_bytes());

        let mut dylib = Vec::new();
        dylib.extend_from_slice(&24u32.to_le_bytes()); // name offset = 24
        dylib.extend_from_slice(&0u32.to_le_bytes());
        dylib.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        dylib.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        dylib.extend_from_slice(b"@rpath/CorePayments.framework/CorePayments\0");

        let slice = build_macho_slice_with_cmds(
            0x0100_000c,
            0,
            &[
                (LC_ENCRYPTION_INFO_64, enc),
                (LC_CODE_SIGNATURE, cs),
                (LC_LOAD_DYLIB, dylib.clone()),
                (LC_LOAD_WEAK_DYLIB, dylib), // duplicate path deduplicated!
            ],
        );
        let audit = inspect_macho_deep("App", &slice).unwrap();
        assert!(audit.encrypted);
        assert_eq!(audit.code_signature_bytes, 4096);
        assert_eq!(
            audit.linked_dylibs,
            vec!["@rpath/CorePayments.framework/CorePayments"]
        );
    }

    #[test]
    fn macho_deep_supports_fat64_and_propagates_corrupt_fat_slice_errors() {
        let slice = build_macho_slice_with_cmds(0x0100_000c, 0, &[(LC_UUID, vec![0xCD; 16])]);

        // 1. Valid big-endian FAT_MAGIC_64 (0xcafebabf) parses cleanly.
        let off = 64u64;
        let mut fat64 = Vec::new();
        fat64.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
        fat64.extend_from_slice(&1u32.to_be_bytes());
        fat64.extend_from_slice(&0x0100_000cu32.to_be_bytes()); // cputype
        fat64.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
        fat64.extend_from_slice(&off.to_be_bytes()); // offset (u64)
        fat64.extend_from_slice(&(slice.len() as u64).to_be_bytes()); // size (u64)
        fat64.extend_from_slice(&4u32.to_be_bytes()); // align
        fat64.extend_from_slice(&0u32.to_be_bytes()); // reserved
        fat64.resize(off as usize, 0);
        fat64.extend_from_slice(&slice);

        assert!(is_probably_macho(&fat64));
        let audit = inspect_macho_deep("Fat64App", &fat64).unwrap();
        assert_eq!(audit.archs, vec!["arm64"]);
        assert_eq!(audit.fat_slices.len(), 1);
        assert_eq!(audit.fat_slices[0].bytes, slice.len() as u64);

        // 2. Valid little-endian FAT_CIGAM_64 (0xbfbafeca) parses cleanly too.
        let mut fat64_le = Vec::new();
        fat64_le.extend_from_slice(&FAT_CIGAM_64.to_be_bytes());
        fat64_le.extend_from_slice(&1u32.to_le_bytes());
        fat64_le.extend_from_slice(&0x0100_000cu32.to_le_bytes());
        fat64_le.extend_from_slice(&0u32.to_le_bytes());
        fat64_le.extend_from_slice(&off.to_le_bytes());
        fat64_le.extend_from_slice(&(slice.len() as u64).to_le_bytes());
        fat64_le.extend_from_slice(&4u32.to_le_bytes());
        fat64_le.extend_from_slice(&0u32.to_le_bytes());
        fat64_le.resize(off as usize, 0);
        fat64_le.extend_from_slice(&slice);
        assert!(is_probably_macho(&fat64_le));
        let audit_le = inspect_macho_deep("Fat64LeApp", &fat64_le).unwrap();
        assert_eq!(audit_le.archs, vec!["arm64"]);

        // 3. Corrupt Mach-O slice inside a FAT32 binary (oversized `nsects` and truncated slice)
        //    MUST propagate `parse_slice_64` error (never silently swallowed by `let _ = ...`).
        let mut bad_seg_payload = vec![0u8; 64]; // LC_SEGMENT_64 payload after 8-byte lc header -> cmdsize=72
        bad_seg_payload[0..6].copy_from_slice(b"__TEXT");
        bad_seg_payload[56..60].copy_from_slice(&999u32.to_le_bytes()); // nsects = 999 > fits in cmdsize=72
        let bad_slice =
            build_macho_slice_with_cmds(0x0100_000c, 0, &[(LC_SEGMENT_64, bad_seg_payload)]);
        let mut bad_fat = Vec::new();
        bad_fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        bad_fat.extend_from_slice(&1u32.to_be_bytes());
        bad_fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
        bad_fat.extend_from_slice(&0u32.to_be_bytes());
        bad_fat.extend_from_slice(&64u32.to_be_bytes());
        bad_fat.extend_from_slice(&(bad_slice.len() as u32).to_be_bytes());
        bad_fat.extend_from_slice(&4u32.to_be_bytes());
        bad_fat.resize(64, 0);
        bad_fat.extend_from_slice(&bad_slice);
        let err = inspect_macho_deep("CorruptFat", &bad_fat)
            .expect_err("corrupt FAT slice must propagate parse_slice_64 error");
        assert!(err.to_string().contains("nsects"), "{err}");

        let mut trunc_fat = Vec::new();
        trunc_fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        trunc_fat.extend_from_slice(&1u32.to_be_bytes());
        trunc_fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
        trunc_fat.extend_from_slice(&0u32.to_be_bytes());
        trunc_fat.extend_from_slice(&64u32.to_be_bytes());
        trunc_fat.extend_from_slice(&12u32.to_be_bytes()); // < 28 byte minimum Mach-O slice
        trunc_fat.extend_from_slice(&4u32.to_be_bytes());
        trunc_fat.resize(76, 0);
        assert!(
            inspect_macho_deep("TruncFat", &trunc_fat).is_err(),
            "truncated FAT slice must propagate parse_slice_64 error"
        );
    }
}
