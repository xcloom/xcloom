use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use xcloom_core::macho::{
    parse_macho_load_commands, FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE,
    LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB,
    LC_UUID, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64,
};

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

pub use xcloom_core::macho::MH_EXECUTE;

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
    if !matches!(raw_magic, MH_MAGIC_64 | MH_CIGAM_64 | MH_MAGIC | MH_CIGAM) {
        return Ok(());
    }
    let (hdr, cmds) = parse_macho_load_commands(slice)?;
    let (is_64, be) = (hdr.is_64, hdr.big_endian);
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

    if count_runtime_classes {
        audit.filetype = hdr.filetype;
    }
    let arch = arch_label(hdr.cputype, hdr.cpusubtype);
    if !audit.archs.iter().any(|x| x == arch) {
        audit.archs.push(arch.to_string());
    }
    if arch == "x86_64" || arch == "i386" {
        audit.has_simulator_or_x86_slice = true;
    }

    for lc in cmds {
        let (off, cmd, cmdsize) = (lc.offset, lc.cmd, lc.cmdsize);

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
#[path = "macho_deep_tests.rs"]
mod tests;
