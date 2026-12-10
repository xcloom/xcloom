//! Compiler-backed Swift 5 Mach-O ABI layout, vtable-order, and generic-signature verifier.
//!
//! Parses Swift 5 metadata directly from compiled `.o` objects (produced by `swift-frontend`) and
//! linked baseline Mach-O executables via the `object` crate:
//! - `__TEXT,__swift5_fieldmd` (`_$s...MF`): stored properties (including macro-expanded `@State`,
//!   `@Observable`, and cross-file inferred property types), enum cases & payloads, and superclass.
//! - Address-ordered `...Tq` method/witness descriptors attached to each nominal/protocol descriptor
//!   (`_$s...Mn` / `_$s...Mp`), catching vtable/witness-table additions, removals, and slot swaps.
//! - Generic signature headers & normalized requirements (`TargetTypeGenericContextDescriptorHeader`)
//!   inside `Mn`, catching generic parameter and protocol/same-type constraint changes.
//! - Protocol conformances (`_$s...Mc`) newly attached to existing types.
//! - Underlying types of opaque result types (`_$s...QOMQ`, [`opaque`]), which callers in
//!   unchanged files keep reading from the baseline.
//!
//! Fails closed (`needs_full_ota`) whenever reflection metadata or reflection names are disabled
//! (`-disable-reflection-metadata` / `-disable-reflection-names`) or any symbolic type reference
//! cannot be normalized to a canonical symbol name.

use anyhow::{anyhow, bail, Context, Result};
use object::macho;
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64, MachOFile64};
use object::{
    Architecture, Endianness, Object, ObjectKind, ObjectSection, ObjectSymbol, RelocationFlags,
    RelocationTarget, SectionIndex, SymbolIndex, SymbolSection,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

#[path = "hot_layout_opaque.rs"]
mod opaque;
pub use opaque::{OpaqueSubstitutions, OpaqueTypeAbi};

#[path = "hot_layout_overlay.rs"]
mod overlay;
pub(crate) use overlay::verify_patch_objects_against_baselines_with_overlay;
pub use overlay::{
    check_module_presence_in_baseline, extract_new_abi_overlay, merge_overlay_into_baseline,
    AcceptedPatchAbiOverlay,
};

/// Upper bound on Mach-O binary size read for ABI verification (1 GiB).
const MAX_MACHO_ABI_BYTES: u64 = 1024 * 1024 * 1024;

pub(super) fn read_bounded_macho_bytes(path: &Path) -> Result<Vec<u8>> {
    use xcloom_core::fs_safe::{read_bounded_regular_bytes, BoundedReadError};
    match read_bounded_regular_bytes(path, MAX_MACHO_ABI_BYTES, None) {
        Ok(bytes) => Ok(bytes),
        Err(BoundedReadError::Symlink) => {
            let canon = std::fs::canonicalize(path)
                .with_context(|| format!("resolving Mach-O symlink {}", path.display()))?;
            read_bounded_regular_bytes(&canon, MAX_MACHO_ABI_BYTES, None)
                .map_err(|e| e.into_anyhow("Mach-O binary", path, None, None))
        }
        Err(err) => Err(err.into_anyhow("Mach-O binary", path, None, None)),
    }
}

/// Extract the Swift module name from a mangled Swift symbol (`_$s<len><Module>...`).
pub(super) fn extract_swift_mangled_module(sym: &str) -> Option<&str> {
    let rest = sym.strip_prefix("_$s")?;
    let digit_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_end == 0 {
        return None;
    }
    let len: usize = rest.get(..digit_end)?.parse().ok()?;
    if len == 0 {
        return None;
    }
    let end = digit_end.checked_add(len)?;
    rest.get(digit_end..end)
}

/// Detect a nominal/protocol type-kind swap (`struct` <-> `class`/`actor` <-> `enum` <-> `protocol`)
/// where Swift changes the mangled type suffix (`V`/`C`/`O` for nominal types, bare stem for
/// protocols) so the patched type would otherwise appear brand-new.
fn find_swapped_type_kind_in_baseline(
    mangled_base: &str,
    patch_kind: DescriptorKind,
    baseline: &SwiftBinaryAbi,
) -> Option<String> {
    if !mangled_base.starts_with("_$s") || mangled_base.len() <= 4 {
        return None;
    }
    match patch_kind {
        DescriptorKind::Nominal => {
            let last = *mangled_base.as_bytes().last()?;
            if !matches!(last, b'V' | b'C' | b'O') {
                return None;
            }
            let stem = &mangled_base[..mangled_base.len() - 1];
            for &other in b"VCO" {
                if other == last {
                    continue;
                }
                let cand = format!("{stem}{}", other as char);
                if baseline
                    .types
                    .get(&cand)
                    .is_some_and(|b| b.descriptor_kind == DescriptorKind::Nominal)
                {
                    return Some(cand);
                }
            }
            if baseline
                .types
                .get(stem)
                .is_some_and(|b| b.descriptor_kind == DescriptorKind::Protocol)
            {
                return Some(stem.to_string());
            }
            None
        }
        DescriptorKind::Protocol => {
            for &other in b"VCO" {
                let cand = format!("{mangled_base}{}", other as char);
                if baseline
                    .types
                    .get(&cand)
                    .is_some_and(|b| b.descriptor_kind == DescriptorKind::Nominal)
                {
                    return Some(cand);
                }
            }
            None
        }
    }
}

/// One normalized field or enum case from `__TEXT,__swift5_fieldmd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftFieldRecordAbi {
    pub name: String,
    pub flags: u32,
    pub mangled_type: String,
}

/// One normalized generic requirement from a `TypeContextDescriptor` (`Mn`) or
/// `ProtocolDescriptor` (`Mp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftGenericRequirementAbi {
    pub flags: u32,
    pub param: String,
    pub content: String,
}

/// Extracted compiler ABI fingerprint for one Swift nominal type (`Mn`) or protocol (`Mp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftTypeAbi {
    /// Canonical mangled type base (e.g. `_$s4Demo6MyViewV`, without `Mn`/`MF`/`Mp` suffix).
    pub mangled_base: String,
    pub descriptor_kind: DescriptorKind,
    pub field_kind: Option<u16>,
    pub superclass: Option<String>,
    pub fields: Option<Vec<SwiftFieldRecordAbi>>,
    pub has_field_descriptor: bool,
    pub reflection_names_present: bool,
    pub ordered_tq_methods: Vec<String>,
    pub generic_header: Option<(u16, u16, u16, u16)>,
    pub generic_params: Vec<u8>,
    pub generic_requirements: Vec<SwiftGenericRequirementAbi>,
    pub conformances: BTreeSet<String>,
    /// Protocol descriptor (`Mp`) header flags, `(num_requirements_in_signature, num_requirements)`,
    /// space-separated ordered `AssociatedTypeNames`, and ordered `TargetProtocolRequirement` flags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_flags: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_req_counts: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub associated_type_names: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocol_requirement_flags: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DescriptorKind {
    Nominal,
    Protocol,
}

/// Extracted ABI table for an entire Mach-O image (`.o` object or linked executable).
#[derive(Debug, Clone, Default)]
pub struct SwiftBinaryAbi {
    pub types: BTreeMap<String, SwiftTypeAbi>,
    /// All protocol conformance descriptors (`_$s...Mc`) indexed by their resolved conforming
    /// owner mangled base, including extension conformances declared in separate `.swift` files
    /// that do not emit the nominal type's `Mn`/`MF` in the same `.o`.
    pub conformances_by_owner: BTreeMap<String, BTreeSet<String>>,
    /// Conformance descriptors whose owner could not be resolved (checked fail-closed against
    /// baseline conformances).
    pub unresolved_conformances: BTreeSet<String>,
    pub has_fieldmd_section: bool,
    /// Underlying types of every opaque result type (`_$s...QOMQ`), keyed by declaration.
    pub opaque_types: BTreeMap<String, OpaqueTypeAbi>,
    /// Swift module names that define at least one nominal type (`Mn`), protocol (`Mp`), or
    /// opaque-result (`QOMQ`) descriptor in this image.
    pub defined_swift_modules: BTreeSet<String>,
}

/// A concrete ABI/layout incompatibility requiring a Full OTA rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryLayoutChange {
    FieldsChanged {
        mangled_base: String,
        detail: String,
    },
    KindOrSuperclassChanged {
        mangled_base: String,
        detail: String,
    },
    VtableOrderOrMethodsChanged {
        mangled_base: String,
        detail: String,
    },
    GenericSignatureChanged {
        mangled_base: String,
        detail: String,
    },
    ConformanceAdded {
        mangled_base: String,
        conformance: String,
    },
    UnverifiableReflectionMetadata {
        mangled_base: String,
        detail: String,
    },
    /// The concrete type behind a declaration's `some P` result changed; `mangled_base` names the
    /// declaration.
    OpaqueUnderlyingTypeChanged {
        mangled_base: String,
        detail: String,
    },
}

impl std::fmt::Display for BinaryLayoutChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FieldsChanged {
                mangled_base,
                detail,
            } => write!(f, "{mangled_base}: stored layout/cases changed ({detail})"),
            Self::KindOrSuperclassChanged {
                mangled_base,
                detail,
            } => write!(
                f,
                "{mangled_base}: type kind or superclass changed ({detail})"
            ),
            Self::VtableOrderOrMethodsChanged {
                mangled_base,
                detail,
            } => write!(
                f,
                "{mangled_base}: vtable/witness method table changed ({detail})"
            ),
            Self::GenericSignatureChanged {
                mangled_base,
                detail,
            } => write!(f, "{mangled_base}: generic signature changed ({detail})"),
            Self::ConformanceAdded {
                mangled_base,
                conformance,
            } => write!(
                f,
                "{mangled_base}: new protocol conformance added ({conformance})"
            ),
            Self::UnverifiableReflectionMetadata {
                mangled_base,
                detail,
            } => write!(
                f,
                "{mangled_base}: unverifiable Swift reflection metadata ({detail})"
            ),
            Self::OpaqueUnderlyingTypeChanged {
                mangled_base,
                detail,
            } => write!(
                f,
                "{mangled_base}: underlying type of the opaque result type changed ({detail}); baseline code the patch does not replace would keep the old type's metadata"
            ),
        }
    }
}

#[derive(Debug, Clone)]
struct SectionBlob<'a> {
    segment: String,
    name: String,
    addr: u64,
    data: &'a [u8],
}

#[derive(Debug, Clone)]
struct SymEntry {
    name: String,
    addr: u64,
    section: Option<SectionIndex>,
}

#[derive(Debug, Clone)]
enum RelocAtOffset {
    /// Pair of `SUBTRACTOR(sub_sym)` + `UNSIGNED(tgt_sym)` (used for Mach-O 32-bit relative pointers in `.o`).
    Diff { tgt: SymbolIndex, sub: SymbolIndex },
    /// Direct GOT / external pointer relocation (`ARM64_RELOC_POINTER_TO_GOT`, `X86_64_RELOC_GOT`, etc.).
    External(SymbolIndex),
}

#[derive(Debug, Clone)]
enum ResolvedTarget {
    Null,
    /// Target resolved inside a section of this Mach-O image `(section_idx, offset_in_section, vmaddr)`.
    SectionOffset(SectionIndex, usize, u64),
    /// Target resolved directly to an external or symbolic name (e.g. `_$s7SwiftUI5StateVMn`).
    ExternalSymbol(String),
}

struct MachoAbiView<'a> {
    is_relocatable: bool,
    sections: HashMap<SectionIndex, SectionBlob<'a>>,
    section_order: Vec<SectionIndex>,
    symbols: HashMap<SymbolIndex, SymEntry>,
    /// Defined symbols keyed by `(section_index, offset_in_section)`.
    syms_by_sec_off: HashMap<(SectionIndex, usize), Vec<String>>,
    /// Defined symbols keyed by virtual address.
    syms_by_addr: HashMap<u64, Vec<String>>,
    /// Relocations keyed by `(section_index, offset_in_section)`.
    relocs: HashMap<(SectionIndex, usize), RelocAtOffset>,
    /// External symbol binds from `LC_DYLD_CHAINED_FIXUPS`, keyed by target slot virtual address.
    chained_binds: HashMap<u64, String>,
    /// Local pointer rebases from `LC_DYLD_CHAINED_FIXUPS`, keyed by slot vmaddr -> target vmaddr.
    chained_rebases: HashMap<u64, u64>,
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| anyhow!("u16 offset overflow at +{off}"))?;
    let b: [u8; 2] = data
        .get(off..end)
        .ok_or_else(|| anyhow!("u16 out of bounds at +{off}"))?
        .try_into()
        .unwrap();
    Ok(u16::from_le_bytes(b))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| anyhow!("u32 offset overflow at +{off}"))?;
    let b: [u8; 4] = data
        .get(off..end)
        .ok_or_else(|| anyhow!("u32 out of bounds at +{off}"))?
        .try_into()
        .unwrap();
    Ok(u32::from_le_bytes(b))
}

fn read_i32_le(data: &[u8], off: usize) -> Result<i32> {
    Ok(read_u32_le(data, off)? as i32)
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| anyhow!("u64 offset overflow at +{off}"))?;
    let b: [u8; 8] = data
        .get(off..end)
        .ok_or_else(|| anyhow!("u64 out of bounds at +{off}"))?
        .try_into()
        .unwrap();
    Ok(u64::from_le_bytes(b))
}

fn read_cstr(data: &[u8], off: usize) -> Result<String> {
    let slice = data
        .get(off..)
        .ok_or_else(|| anyhow!("cstr offset +{off} out of bounds"))?;
    let end = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow!("unterminated cstr at +{off}"))?;
    Ok(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn select_macho_slice(bytes: &[u8]) -> Result<&[u8]> {
    if bytes.len() >= 4 {
        let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic_be == macho::FAT_MAGIC || magic_be == macho::FAT_CIGAM {
            let fat = MachOFatFile32::parse(bytes).context("parsing FAT32 Mach-O header")?;
            let arches = fat.arches();
            let chosen = arches
                .iter()
                .find(|a| a.architecture() == Architecture::Aarch64)
                .or_else(|| {
                    arches
                        .iter()
                        .find(|a| a.architecture() == Architecture::X86_64)
                })
                .or_else(|| arches.first())
                .ok_or_else(|| anyhow!("FAT32 Mach-O has no slices"))?;
            return chosen
                .data(bytes)
                .map_err(|e| anyhow!("reading FAT32 Mach-O slice: {e}"));
        }
        if magic_be == macho::FAT_MAGIC_64 || magic_be == macho::FAT_CIGAM_64 {
            let fat = MachOFatFile64::parse(bytes).context("parsing FAT64 Mach-O header")?;
            let arches = fat.arches();
            let chosen = arches
                .iter()
                .find(|a| a.architecture() == Architecture::Aarch64)
                .or_else(|| {
                    arches
                        .iter()
                        .find(|a| a.architecture() == Architecture::X86_64)
                })
                .or_else(|| arches.first())
                .ok_or_else(|| anyhow!("FAT64 Mach-O has no slices"))?;
            return chosen
                .data(bytes)
                .map_err(|e| anyhow!("reading FAT64 Mach-O slice: {e}"));
        }
    }
    Ok(bytes)
}

fn parse_chained_fixups(
    file: &MachOFile64<'_, Endianness>,
    slice: &[u8],
) -> (HashMap<u64, String>, HashMap<u64, u64>) {
    let mut binds = HashMap::new();
    let mut rebases = HashMap::new();
    let endian = file.endian();
    let Ok(mut cmds) = file.macho_load_commands() else {
        return (binds, rebases);
    };

    // Map Mach-O segment file offset -> vmaddr and record `__TEXT` base vmaddr for offset rebases.
    let mut seg_mappings: Vec<(u64, u64, u64)> = Vec::new(); // (fileoff, filesize, vmaddr)
    let mut text_base_vmaddr: u64 = 0;
    let mut fixups_range: Option<(usize, usize)> = None;
    while let Ok(Some(cmd)) = cmds.next() {
        if let Ok(Some((seg, _))) = cmd.segment_64() {
            let foff = seg.fileoff.get(endian);
            let fsize = seg.filesize.get(endian);
            let vmaddr = seg.vmaddr.get(endian);
            if seg.segname.starts_with(b"__TEXT\0") {
                text_base_vmaddr = vmaddr;
            }
            if fsize > 0 {
                seg_mappings.push((foff, fsize, vmaddr));
            }
        } else if cmd.cmd() == macho::LC_DYLD_CHAINED_FIXUPS
            && let Ok(ld) = cmd.data::<macho::LinkeditDataCommand<Endianness>>()
        {
            let off = ld.dataoff.get(endian) as usize;
            let sz = ld.datasize.get(endian) as usize;
            if off.checked_add(sz).is_some_and(|end| end <= slice.len()) {
                fixups_range = Some((off, sz));
            }
        }
    }
    let Some((base_off, base_sz)) = fixups_range else {
        return (binds, rebases);
    };
    let blob = &slice[base_off..base_off + base_sz];
    if blob.len() < 28 {
        return (binds, rebases);
    }

    let starts_off = read_u32_le(blob, 4).unwrap_or(0) as usize;
    let imports_off = read_u32_le(blob, 8).unwrap_or(0) as usize;
    let symbols_off = read_u32_le(blob, 12).unwrap_or(0) as usize;
    let imports_count = read_u32_le(blob, 16).unwrap_or(0) as usize;
    let imports_format = read_u32_le(blob, 20).unwrap_or(0);
    let Some(elem_size) = (match imports_format {
        1 => Some(4usize),
        2 => Some(8usize),
        3 => Some(16usize),
        _ => None,
    }) else {
        return (binds, rebases);
    };
    if symbols_off >= blob.len() || imports_off > blob.len() || imports_count > 1_000_000 {
        return (binds, rebases);
    }
    let max_possible_imports = (blob.len() - imports_off) / elem_size;
    let bounded_imports = imports_count.min(max_possible_imports);
    let mut import_names: Vec<String> = Vec::with_capacity(bounded_imports);
    for i in 0..bounded_imports {
        let Some(off) = i
            .checked_mul(elem_size)
            .and_then(|d| imports_off.checked_add(d))
        else {
            break;
        };
        let name_off = match imports_format {
            1 => {
                let Ok(w) = read_u32_le(blob, off) else { break };
                (w >> 9) as usize
            }
            2 => {
                let Ok(w) = read_u32_le(blob, off) else { break };
                (w >> 9) as usize
            }
            3 => {
                let Some(hi_off) = off.checked_add(4) else {
                    break;
                };
                let Ok(hi) = read_u32_le(blob, hi_off) else {
                    break;
                };
                hi as usize
            }
            _ => break,
        };
        let sym_name = read_cstr(blob, symbols_off.saturating_add(name_off)).unwrap_or_default();
        import_names.push(sym_name);
    }

    let fileoff_to_vmaddr = |file_off: u64| -> Option<u64> {
        for &(foff, fsize, vmaddr) in &seg_mappings {
            if file_off >= foff && file_off < foff.saturating_add(fsize) {
                return Some(vmaddr.saturating_add(file_off - foff));
            }
        }
        None
    };

    let Ok(seg_count) = read_u32_le(blob, starts_off) else {
        return (binds, rebases);
    };
    for s in 0..(seg_count as usize).min(256) {
        let Some(seg_rel_off) = s
            .checked_mul(4)
            .and_then(|d| starts_off.checked_add(4)?.checked_add(d))
        else {
            break;
        };
        let Ok(seg_info_rel) = read_u32_le(blob, seg_rel_off) else {
            break;
        };
        if seg_info_rel == 0 {
            continue;
        }
        let Some(seg_off) = starts_off.checked_add(seg_info_rel as usize) else {
            continue;
        };
        if seg_off.checked_add(22).is_none_or(|end| end > blob.len()) {
            continue;
        }
        let seg_size = read_u32_le(blob, seg_off).unwrap_or(0) as usize;
        let seg_end = if seg_size >= 22 {
            seg_off.saturating_add(seg_size).min(blob.len())
        } else {
            blob.len()
        };
        let page_size = read_u16_le(blob, seg_off + 4).unwrap_or(0) as u64;
        let ptr_fmt = read_u16_le(blob, seg_off + 6).unwrap_or(0);
        let Ok(seg_file_off) = read_u64_le(blob, seg_off + 8) else {
            continue;
        };
        let page_count = read_u16_le(blob, seg_off + 20).unwrap_or(0) as usize;
        if page_size == 0 || page_count > 65_536 {
            continue;
        }
        for p in 0..page_count {
            let Some(p_off) = p
                .checked_mul(2)
                .and_then(|d| seg_off.checked_add(22)?.checked_add(d))
            else {
                break;
            };
            if p_off + 2 > seg_end {
                break;
            }
            let Ok(page_start) = read_u16_le(blob, p_off) else {
                break;
            };
            let starts = collect_chained_page_starts(blob, seg_off, seg_end, page_start);
            for start_offset in starts {
                let mut cur_file_off = seg_file_off
                    .saturating_add((p as u64).saturating_mul(page_size))
                    .saturating_add(start_offset as u64);
                let mut steps = 0usize;
                while steps < 65_536 {
                    let Ok(cur_usize) = usize::try_from(cur_file_off) else {
                        break;
                    };
                    let Ok(raw) = read_u64_le(slice, cur_usize) else {
                        break;
                    };
                    steps += 1;
                    let (is_bind, ordinal, rebase_target, next_bytes): (bool, usize, u64, u64) =
                        match ptr_fmt {
                            // DYLD_CHAINED_PTR_64 (2): target is absolute 36-bit vmaddr
                            2 => (
                                (raw >> 63) != 0,
                                (raw & 0x00FF_FFFF) as usize,
                                raw & 0xF_FFFF_FFFF,
                                ((raw >> 51) & 0xFFF) * 4,
                            ),
                            // DYLD_CHAINED_PTR_64_OFFSET (6): target is 36-bit offset from __TEXT
                            6 => (
                                (raw >> 63) != 0,
                                (raw & 0x00FF_FFFF) as usize,
                                text_base_vmaddr.saturating_add(raw & 0xF_FFFF_FFFF),
                                ((raw >> 51) & 0xFFF) * 4,
                            ),
                            // DYLD_CHAINED_PTR_ARM64E (1, stride 8, unauth vmaddr)
                            // DYLD_CHAINED_PTR_ARM64E_OFFSET/KERNEL (7, stride 4, unauth vm offset)
                            // DYLD_CHAINED_PTR_ARM64E_USERLAND (9, stride 8, unauth vm offset)
                            // DYLD_CHAINED_PTR_ARM64E_USERLAND24 (12, stride 8, unauth vm offset, 24-bit bind)
                            1 | 7 | 9 | 12 => {
                                let is_auth = (raw >> 63) != 0;
                                let is_bind = ((raw >> 62) & 1) != 0;
                                let stride = if ptr_fmt == 7 { 4 } else { 8 };
                                let next = ((raw >> 51) & 0x7FF) * stride;
                                let ord_mask: u64 =
                                    if ptr_fmt == 12 { 0x00FF_FFFF } else { 0xFFFF };
                                let target = if is_auth {
                                    text_base_vmaddr.saturating_add(raw & 0xFFFF_FFFF)
                                } else if ptr_fmt == 1 {
                                    raw & 0x7FF_FFFF_FFFF
                                } else {
                                    text_base_vmaddr.saturating_add(raw & 0x7FF_FFFF_FFFF)
                                };
                                (is_bind, (raw & ord_mask) as usize, target, next)
                            }
                            _ => break,
                        };
                    if let Some(vmaddr) = fileoff_to_vmaddr(cur_file_off) {
                        if is_bind {
                            if let Some(sym_name) = import_names.get(ordinal) {
                                binds.insert(vmaddr, sym_name.clone());
                            }
                        } else if rebase_target != 0 {
                            rebases.insert(vmaddr, rebase_target);
                        }
                    }
                    if next_bytes == 0 {
                        break;
                    }
                    cur_file_off = cur_file_off.saturating_add(next_bytes);
                }
            }
        }
    }
    (binds, rebases)
}

/// Expand one `dyld_chained_starts_in_segment.page_start[p]` entry into concrete byte offsets
/// within that page, supporting both single-start entries and `DYLD_CHAINED_PTR_START_MULTI`
/// (`0x8000`) overflow start lists terminated by `DYLD_CHAINED_PTR_START_LAST` (`0x8000`).
pub(crate) fn collect_chained_page_starts(
    blob: &[u8],
    seg_off: usize,
    seg_end: usize,
    page_start: u16,
) -> Vec<u16> {
    const START_NONE: u16 = 0xFFFF;
    const START_MULTI: u16 = 0x8000;
    const START_LAST: u16 = 0x8000;
    const MAX_OVERFLOW_STARTS_PER_PAGE: usize = 4_096;

    if page_start == START_NONE {
        return Vec::new();
    }
    if (page_start & START_MULTI) == 0 {
        return vec![page_start];
    }
    let mut overflow_idx = (page_start & !START_MULTI) as usize;
    let mut out = Vec::new();
    let cap = seg_end.min(blob.len());
    for _ in 0..MAX_OVERFLOW_STARTS_PER_PAGE {
        let Some(entry_off) = overflow_idx
            .checked_mul(2)
            .and_then(|d| seg_off.checked_add(22)?.checked_add(d))
        else {
            break;
        };
        if entry_off + 2 > cap {
            break;
        }
        let Ok(entry) = read_u16_le(blob, entry_off) else {
            break;
        };
        out.push(entry & !START_LAST);
        if (entry & START_LAST) != 0 {
            break;
        }
        overflow_idx = overflow_idx.saturating_add(1);
    }
    out
}

impl<'a> MachoAbiView<'a> {
    fn parse(file: &'a MachOFile64<'a, Endianness>, slice: &'a [u8]) -> Result<Self> {
        let is_relocatable = file.kind() == ObjectKind::Relocatable;
        let mut sections = HashMap::new();
        let mut section_order = Vec::new();
        let mut relocs = HashMap::new();

        for sec in file.sections() {
            let idx = sec.index();
            let seg = sec.segment_name()?.unwrap_or("").to_string();
            let name = sec.name()?.to_string();
            let data = sec.data()?;
            let addr = sec.address();
            sections.insert(
                idx,
                SectionBlob {
                    segment: seg,
                    name,
                    addr,
                    data,
                },
            );
            section_order.push(idx);

            if is_relocatable {
                let mut raw_at_off: HashMap<usize, Vec<(u8, u8, bool, SymbolIndex)>> =
                    HashMap::new();
                for (off, rel) in sec.relocations() {
                    let off_usize = off as usize;
                    if let RelocationTarget::Symbol(sym_idx) = rel.target()
                        && let RelocationFlags::MachO {
                            r_type,
                            r_pcrel,
                            r_length,
                        } = rel.flags()
                    {
                        raw_at_off
                            .entry(off_usize)
                            .or_default()
                            .push((r_type, r_length, r_pcrel, sym_idx));
                    }
                }
                let arch = file.architecture();
                for (off_usize, entries) in raw_at_off {
                    let sub_type = match arch {
                        Architecture::Aarch64 => macho::ARM64_RELOC_SUBTRACTOR,
                        Architecture::X86_64 => macho::X86_64_RELOC_SUBTRACTOR,
                        _ => macho::ARM64_RELOC_SUBTRACTOR,
                    };
                    let uns_type = match arch {
                        Architecture::Aarch64 => macho::ARM64_RELOC_UNSIGNED,
                        Architecture::X86_64 => macho::X86_64_RELOC_UNSIGNED,
                        _ => macho::ARM64_RELOC_UNSIGNED,
                    };
                    let mut sub_sym = None;
                    let mut uns_sym = None;
                    let mut other_sym = None;
                    for &(r_type, _r_len, _pcrel, sym_idx) in &entries {
                        if r_type == sub_type {
                            sub_sym = Some(sym_idx);
                        } else if r_type == uns_type {
                            uns_sym = Some(sym_idx);
                        } else {
                            other_sym = Some(sym_idx);
                        }
                    }
                    if let (Some(sub), Some(tgt)) = (sub_sym, uns_sym) {
                        relocs.insert((idx, off_usize), RelocAtOffset::Diff { tgt, sub });
                    } else if let Some(sym) = other_sym.or(uns_sym) {
                        relocs.insert((idx, off_usize), RelocAtOffset::External(sym));
                    }
                }
            }
        }

        let mut symbols = HashMap::new();
        let mut syms_by_sec_off: HashMap<(SectionIndex, usize), Vec<String>> = HashMap::new();
        let mut syms_by_addr: HashMap<u64, Vec<String>> = HashMap::new();

        for sym in file.symbols() {
            let name = match sym.name() {
                Ok(n) if !n.is_empty() => n.to_string(),
                _ => continue,
            };
            let sec_opt = match sym.section() {
                SymbolSection::Section(sidx) => Some(sidx),
                _ => None,
            };
            let addr = sym.address();
            symbols.insert(
                sym.index(),
                SymEntry {
                    name: name.clone(),
                    addr,
                    section: sec_opt,
                },
            );
            if let Some(sidx) = sec_opt
                && let Some(sec) = sections.get(&sidx)
                && addr >= sec.addr
            {
                let off = (addr - sec.addr) as usize;
                syms_by_sec_off
                    .entry((sidx, off))
                    .or_default()
                    .push(name.clone());
                syms_by_addr.entry(addr).or_default().push(name);
            }
        }

        let (chained_binds, chained_rebases) = if is_relocatable {
            (HashMap::new(), HashMap::new())
        } else {
            parse_chained_fixups(file, slice)
        };

        Ok(Self {
            is_relocatable,
            sections,
            section_order,
            symbols,
            syms_by_sec_off,
            syms_by_addr,
            relocs,
            chained_binds,
            chained_rebases,
        })
    }

    fn find_section(&self, seg: &str, name: &str) -> Option<&SectionBlob<'a>> {
        self.section_order
            .iter()
            .filter_map(|idx| self.sections.get(idx))
            .find(|s| s.segment == seg && s.name == name)
    }

    fn find_section_by_addr(&self, addr: u64) -> Option<(SectionIndex, usize)> {
        for idx in &self.section_order {
            if let Some(sec) = self.sections.get(idx) {
                let end = sec.addr.saturating_add(sec.data.len() as u64);
                if addr >= sec.addr && addr < end {
                    return Some((*idx, (addr - sec.addr) as usize));
                }
            }
        }
        None
    }

    /// Resolve a 32-bit Mach-O relative pointer located at `(sec_idx, off_in_sec)`.
    /// `indirect_bit_mask`: pass `true` for Swift `TargetRelativeIndirectablePointer` where bit 0
    /// flags indirection (`val & !1`).
    fn resolve_rel32(
        &self,
        sec_idx: SectionIndex,
        off_in_sec: usize,
        indirect_bit_mask: bool,
    ) -> Result<(ResolvedTarget, bool)> {
        let sec = self
            .sections
            .get(&sec_idx)
            .ok_or_else(|| anyhow!("missing section {sec_idx:?}"))?;
        let raw_i32 = read_i32_le(sec.data, off_in_sec)?;
        let is_indirect = indirect_bit_mask && ((raw_i32 & 1) != 0);
        let addend_i32 = if is_indirect { raw_i32 & !1 } else { raw_i32 };

        if self.is_relocatable
            && let Some(rel) = self.relocs.get(&(sec_idx, off_in_sec))
        {
            return match rel {
                RelocAtOffset::External(sym_idx) => {
                    let sym = self
                        .symbols
                        .get(sym_idx)
                        .ok_or_else(|| anyhow!("missing reloc symbol {sym_idx:?}"))?;
                    Ok((
                        ResolvedTarget::ExternalSymbol(sym.name.clone()),
                        is_indirect,
                    ))
                }
                RelocAtOffset::Diff { tgt, sub } => {
                    let tgt_sym = self
                        .symbols
                        .get(tgt)
                        .ok_or_else(|| anyhow!("missing diff target symbol {tgt:?}"))?;
                    let sub_sym = self
                        .symbols
                        .get(sub)
                        .ok_or_else(|| anyhow!("missing diff subtractor symbol {sub:?}"))?;
                    // In Mach-O ARM64_RELOC_SUBTRACTOR + UNSIGNED:
                    // final_rel_value = (tgt_addr - sub_addr) + addend_i32,
                    // where the field itself is at `field_addr = sec.addr + off_in_sec`, and
                    // `sub_addr + (-addend_adjust)` cancels `field_addr` so the target address is:
                    // `tgt_addr + (addend_i32 + (field_addr - sub_addr))`!
                    if let Some(tgt_sec_idx) = tgt_sym.section {
                        let field_addr = sec.addr.wrapping_add(off_in_sec as u64);
                        let delta_from_sub = (field_addr as i128) - (sub_sym.addr as i128);
                        let extra = (addend_i32 as i128).saturating_add(delta_from_sub);
                        let target_addr_i128 = (tgt_sym.addr as i128).saturating_add(extra);
                        if let Ok(target_addr) = u64::try_from(target_addr_i128) {
                            let tgt_sec = self
                                .sections
                                .get(&tgt_sec_idx)
                                .ok_or_else(|| anyhow!("missing target section {tgt_sec_idx:?}"))?;
                            if target_addr >= tgt_sec.addr
                                && usize::try_from(target_addr - tgt_sec.addr)
                                    .is_ok_and(|off| off <= tgt_sec.data.len())
                            {
                                let tgt_off = (target_addr - tgt_sec.addr) as usize;
                                return Ok((
                                    ResolvedTarget::SectionOffset(
                                        tgt_sec_idx,
                                        tgt_off,
                                        target_addr,
                                    ),
                                    is_indirect,
                                ));
                            }
                        }
                    }
                    Ok((
                        ResolvedTarget::ExternalSymbol(tgt_sym.name.clone()),
                        is_indirect,
                    ))
                }
            };
        }

        if addend_i32 == 0 {
            return Ok((ResolvedTarget::Null, is_indirect));
        }

        let field_addr = sec.addr.wrapping_add(off_in_sec as u64);
        let target_addr = field_addr.wrapping_add(addend_i32 as i64 as u64);
        if let Some((t_sec, t_off)) = self.find_section_by_addr(target_addr) {
            Ok((
                ResolvedTarget::SectionOffset(t_sec, t_off, target_addr),
                is_indirect,
            ))
        } else {
            Err(anyhow!(
                "relative pointer at {:#x} -> {:#x} points outside all Mach-O sections",
                field_addr,
                target_addr
            ))
        }
    }

    fn preferred_symbol_at(&self, sec_idx: SectionIndex, off: usize, addr: u64) -> Option<String> {
        let candidates = self
            .syms_by_sec_off
            .get(&(sec_idx, off))
            .or_else(|| self.syms_by_addr.get(&addr))?;
        // Prefer canonical Swift `_$s...` symbols over anonymous local `l_...` / `L_...` labels.
        candidates
            .iter()
            .find(|s| s.starts_with("_$s"))
            .or_else(|| candidates.iter().find(|s| s.starts_with("_symbolic ")))
            .or_else(|| candidates.first())
            .cloned()
    }

    /// Normalize a Swift `__swift5_typeref` symbolic mangled type string at `(sec_idx, start_off)`
    /// into a deterministic, position-independent canonical representation.
    fn decode_typeref(&self, sec_idx: SectionIndex, start_off: usize) -> Result<String> {
        let sec = self
            .sections
            .get(&sec_idx)
            .ok_or_else(|| anyhow!("missing typeref section {sec_idx:?}"))?;

        // Fast & exact canonical path: Swift emits `_symbolic <mangled>` symbols at the exact
        // start of every `__swift5_typeref` entry in both `.o` and unstripped Debug executables.
        // We STILL decode the underlying bytes and verify every `0x01`/`0x02` symbolic reference
        // when no `_symbolic ` label is present, and combine `_symbolic ` ONLY if byte decoding
        // hits an indirect linked GOT slot whose chained fixup has no static nlist name.
        let symbolic_label = self
            .syms_by_sec_off
            .get(&(sec_idx, start_off))
            .and_then(|v| v.iter().find(|s| s.starts_with("_symbolic ")))
            .cloned();

        let data = sec.data;
        if start_off >= data.len() {
            bail!("typeref offset +{start_off} out of bounds");
        }
        let mut out = String::new();
        let mut pos = start_off;
        while pos < data.len() {
            let b = data[pos];
            if b == 0 {
                return Ok(out);
            }
            if (0x01..=0x17).contains(&b) {
                // 4-byte relative symbolic reference (`0x01` direct, `0x02` indirect GOT, etc.)
                if pos + 5 > data.len() {
                    bail!("truncated symbolic ref 0x{b:02x} in typeref at +{pos}");
                }
                let ref_off = pos + 1;
                let resolved_name = self.resolve_symbolic_ref_name(sec_idx, ref_off, b)?;
                match resolved_name {
                    Some(sym_name) => {
                        // Canonicalize direct (`0x01`) vs indirect (`0x02`) into one unified
                        // `<sym>` token so a `.o` referencing a symbol via GOT matches a linked
                        // executable referencing the same symbol directly (or vice versa)!
                        out.push('<');
                        out.push_str(&canonicalize_descriptor_sym(&sym_name));
                        out.push('>');
                    }
                    None => {
                        if let Some(ref lbl) = symbolic_label {
                            // Unstripped Debug executable: `_symbolic ...` is emitted by swiftc
                            // itself with the full mangled target names for every placeholder.
                            return Ok(format!("sym:{lbl}"));
                        }
                        bail!(
                            "unresolved Swift symbolic type reference (kind=0x{b:02x}) at {}+{ref_off}",
                            sec.name
                        );
                    }
                }
                pos += 5;
            } else if (0x18..=0x1F).contains(&b) {
                // 8-byte absolute symbolic reference (fail closed if encountered unresolved).
                if let Some(ref lbl) = symbolic_label {
                    return Ok(format!("sym:{lbl}"));
                }
                bail!("unsupported 8-byte Swift symbolic ref 0x{b:02x} at +{pos}");
            } else {
                out.push(b as char);
                pos += 1;
            }
        }
        bail!("unterminated Swift typeref starting at +{start_off}");
    }

    fn resolve_symbolic_ref_name(
        &self,
        sec_idx: SectionIndex,
        ref_off: usize,
        kind_byte: u8,
    ) -> Result<Option<String>> {
        let (target, _) = self.resolve_rel32(sec_idx, ref_off, false)?;
        match target {
            ResolvedTarget::Null => Ok(None),
            ResolvedTarget::ExternalSymbol(name) => Ok(Some(name)),
            ResolvedTarget::SectionOffset(t_sec, t_off, t_addr) => {
                if let Some(name) = self.preferred_symbol_at(t_sec, t_off, t_addr) {
                    // For `0x02` indirect GOT references, strip `l_got.` prefix if present.
                    if let Some(stripped) = name.strip_prefix("l_got.") {
                        return Ok(Some(format!("_{stripped}")));
                    }
                    return Ok(Some(name));
                }
                // In linked executables, `0x02` points into `__DATA_CONST,__got` / `__DATA,__got`
                // where chained fixups bind external SDK symbols (no nlist symbol at the GOT slot).
                if kind_byte == 0x02 {
                    if let Some(bound) = self.chained_binds.get(&t_addr) {
                        return Ok(Some(bound.clone()));
                    }
                    if let Some(&rebased) = self.chained_rebases.get(&t_addr)
                        && let Some((r_sec, r_off)) = self.find_section_by_addr(rebased)
                        && let Some(name) = self.preferred_symbol_at(r_sec, r_off, rebased)
                    {
                        return Ok(Some(name));
                    }
                }
                Ok(None)
            }
        }
    }

    fn resolve_cstr_ptr(&self, sec_idx: SectionIndex, off: usize) -> Result<Option<String>> {
        let (target, _) = self.resolve_rel32(sec_idx, off, false)?;
        match target {
            ResolvedTarget::Null => Ok(None),
            ResolvedTarget::SectionOffset(t_sec, t_off, _) => {
                let sec = self
                    .sections
                    .get(&t_sec)
                    .ok_or_else(|| anyhow!("missing cstr target section"))?;
                Ok(Some(read_cstr(sec.data, t_off)?))
            }
            ResolvedTarget::ExternalSymbol(s) => Ok(Some(s)),
        }
    }

    fn resolve_typeref_ptr(&self, sec_idx: SectionIndex, off: usize) -> Result<Option<String>> {
        let (target, _) = self.resolve_rel32(sec_idx, off, false)?;
        match target {
            ResolvedTarget::Null => Ok(None),
            ResolvedTarget::SectionOffset(t_sec, t_off, _) => {
                // Always decode `__swift5_typeref` bytes canonically into `<_$s...Mn>` tokens so
                // `.o` files (with local `_symbolic` labels) and linked/stripped executables
                // produce identical representations without depending on local symbol survival.
                Ok(Some(self.decode_typeref(t_sec, t_off)?))
            }
            ResolvedTarget::ExternalSymbol(s) => Ok(Some(s)),
        }
    }

    fn resolve_descriptor_symbol_ptr(
        &self,
        sec_idx: SectionIndex,
        off: usize,
        indirect_bit_mask: bool,
    ) -> Result<Option<String>> {
        self.resolve_descriptor_symbol_ptr_ex(sec_idx, off, indirect_bit_mask, false)
    }

    fn resolve_descriptor_symbol_ptr_ex(
        &self,
        sec_idx: SectionIndex,
        off: usize,
        indirect_bit_mask: bool,
        force_indirect: bool,
    ) -> Result<Option<String>> {
        let (target, is_indirect) = self.resolve_rel32(sec_idx, off, indirect_bit_mask)?;
        let follow_indirect = is_indirect || force_indirect;
        match target {
            ResolvedTarget::Null => Ok(None),
            ResolvedTarget::ExternalSymbol(name) => Ok(Some(canonicalize_descriptor_sym(&name))),
            ResolvedTarget::SectionOffset(t_sec, t_off, t_addr) => {
                if follow_indirect {
                    if let Some(bound) = self.chained_binds.get(&t_addr) {
                        return Ok(Some(canonicalize_descriptor_sym(bound)));
                    }
                    if let Some(&rebased) = self.chained_rebases.get(&t_addr)
                        && let Some((r_sec, r_off)) = self.find_section_by_addr(rebased)
                        && let Some(name) = self.preferred_symbol_at(r_sec, r_off, rebased)
                    {
                        return Ok(Some(canonicalize_descriptor_sym(&name)));
                    }
                }
                if let Some(name) = self.preferred_symbol_at(t_sec, t_off, t_addr) {
                    let clean = name
                        .strip_prefix("l_got.")
                        .map(|s| format!("_{s}"))
                        .unwrap_or(name);
                    return Ok(Some(canonicalize_descriptor_sym(&clean)));
                }
                if let Some(bound) = self.chained_binds.get(&t_addr) {
                    return Ok(Some(canonicalize_descriptor_sym(bound)));
                }
                if let Some(&rebased) = self.chained_rebases.get(&t_addr)
                    && let Some((r_sec, r_off)) = self.find_section_by_addr(rebased)
                    && let Some(name) = self.preferred_symbol_at(r_sec, r_off, rebased)
                {
                    return Ok(Some(canonicalize_descriptor_sym(&name)));
                }
                Ok(None)
            }
        }
    }
}

fn canonicalize_descriptor_sym(raw: &str) -> String {
    raw.strip_prefix("l_got.")
        .map(|s| format!("_{s}"))
        .unwrap_or_else(|| raw.to_string())
}

fn strip_swift_descriptor_suffix(sym: &str) -> Option<(&str, &'static str)> {
    if !sym.starts_with("_$s") {
        return None;
    }
    for suf in ["MF", "Mn", "Mp", "Tq", "Mc"] {
        if let Some(base) = sym.strip_suffix(suf)
            && !base.is_empty()
        {
            return Some((base, suf));
        }
    }
    None
}

/// Extract compiler-backed Swift 5 ABI metadata from a Mach-O `.o` file or linked executable.
pub fn extract_swift_binary_abi(bytes: &[u8]) -> Result<SwiftBinaryAbi> {
    let slice = select_macho_slice(bytes)?;
    let file = MachOFile64::<Endianness>::parse(slice).with_context(|| {
        format!(
            "parsing 64-bit Mach-O binary (len={}, magic={:02x?}) for Swift ABI extraction",
            slice.len(),
            slice.get(..16)
        )
    })?;
    let view = MachoAbiView::parse(&file, slice)?;

    let mut abi = SwiftBinaryAbi {
        types: BTreeMap::new(),
        conformances_by_owner: BTreeMap::new(),
        unresolved_conformances: BTreeSet::new(),
        has_fieldmd_section: view.find_section("__TEXT", "__swift5_fieldmd").is_some(),
        opaque_types: opaque::collect(&view),
        defined_swift_modules: BTreeSet::new(),
    };
    for decl in abi.opaque_types.keys() {
        if let Some(mod_name) = extract_swift_mangled_module(decl) {
            abi.defined_swift_modules.insert(mod_name.to_string());
        }
    }

    // 1. Collect all `Mn` (nominal type) and `Mp` (protocol) descriptors and their address-ordered
    //    `Tq` method / witness descriptors in the same section.
    let mut descriptors_by_sec: HashMap<SectionIndex, Vec<(usize, String, DescriptorKind)>> =
        HashMap::new();
    let mut tqs_by_sec: HashMap<SectionIndex, Vec<(usize, String)>> = HashMap::new();
    let mut field_descs: Vec<(SectionIndex, usize, String)> = Vec::new();
    let mut conformances: Vec<(SectionIndex, usize, String)> = Vec::new();

    for sym in view.symbols.values() {
        let Some(sidx) = sym.section else { continue };
        let Some(sec) = view.sections.get(&sidx) else {
            continue;
        };
        if sym.addr < sec.addr {
            continue;
        }
        let off = (sym.addr - sec.addr) as usize;
        if let Some((base, suf)) = strip_swift_descriptor_suffix(&sym.name) {
            match suf {
                "Mn" => {
                    descriptors_by_sec.entry(sidx).or_default().push((
                        off,
                        base.to_string(),
                        DescriptorKind::Nominal,
                    ));
                }
                "Mp" => {
                    descriptors_by_sec.entry(sidx).or_default().push((
                        off,
                        base.to_string(),
                        DescriptorKind::Protocol,
                    ));
                }
                "Tq" => {
                    tqs_by_sec
                        .entry(sidx)
                        .or_default()
                        .push((off, sym.name.clone()));
                }
                "MF" => {
                    // Protocol existential field descriptors end with `_pMF` (skip non-nominal).
                    if !base.ends_with("_p") {
                        field_descs.push((sidx, off, base.to_string()));
                    }
                }
                "Mc" => {
                    conformances.push((sidx, off, sym.name.clone()));
                }
                _ => {}
            }
        }
    }

    // 2. Register nominal/protocol descriptors, attach address-ordered `Tq` method descriptors,
    //    and parse generic headers + requirements from `Mn`.
    for (sidx, mut descs) in descriptors_by_sec {
        descs.sort_by_key(|(off, _, _)| *off);
        descs.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

        let mut tqs = tqs_by_sec.remove(&sidx).unwrap_or_default();
        tqs.sort_by_key(|(off, _)| *off);

        for i in 0..descs.len() {
            let (start_off, ref base, kind) = descs[i];
            let end_off = descs
                .get(i + 1)
                .map(|(next_off, _, _)| *next_off)
                .unwrap_or(usize::MAX);

            let ordered_tqs: Vec<String> = tqs
                .iter()
                .filter(|(tq_off, _)| *tq_off >= start_off && *tq_off < end_off)
                .map(|(_, name)| name.clone())
                .collect();

            let (parsed_generic, parsed_proto) = if kind == DescriptorKind::Nominal {
                (
                    parse_nominal_generic_signature(&view, sidx, start_off)?,
                    None,
                )
            } else {
                let proto = parse_protocol_descriptor(&view, sidx, start_off)?;
                (
                    ParsedGenericSignature {
                        header: None,
                        params: Vec::new(),
                        requirements: proto.requirements,
                    },
                    Some((
                        proto.flags,
                        proto.req_counts,
                        proto.associated_type_names,
                        proto.requirement_flags,
                    )),
                )
            };

            if let Some(mod_name) = extract_swift_mangled_module(base) {
                abi.defined_swift_modules.insert(mod_name.to_string());
            }
            let entry = abi
                .types
                .entry(base.clone())
                .or_insert_with(|| SwiftTypeAbi {
                    mangled_base: base.clone(),
                    descriptor_kind: kind,
                    field_kind: None,
                    superclass: None,
                    fields: None,
                    has_field_descriptor: false,
                    reflection_names_present: true,
                    ordered_tq_methods: Vec::new(),
                    generic_header: None,
                    generic_params: Vec::new(),
                    generic_requirements: Vec::new(),
                    conformances: BTreeSet::new(),
                    protocol_flags: None,
                    protocol_req_counts: None,
                    associated_type_names: None,
                    protocol_requirement_flags: Vec::new(),
                });
            entry.ordered_tq_methods = ordered_tqs;
            entry.generic_header = parsed_generic.header;
            entry.generic_params = parsed_generic.params;
            entry.generic_requirements = parsed_generic.requirements;
            if let Some((flags, req_counts, assoc_names, req_flags)) = parsed_proto {
                entry.protocol_flags = Some(flags);
                entry.protocol_req_counts = Some(req_counts);
                entry.associated_type_names = assoc_names;
                entry.protocol_requirement_flags = req_flags;
            }
        }
    }

    // 3. Parse `__swift5_fieldmd` (`FieldDescriptor`) for every `_$s...MF` symbol.
    for (sidx, off, base) in field_descs {
        let sec = view
            .sections
            .get(&sidx)
            .ok_or_else(|| anyhow!("missing __swift5_fieldmd section"))?;
        let records_start = off
            .checked_add(16)
            .ok_or_else(|| anyhow!("FieldDescriptor offset overflow for {base} at +{off}"))?;
        if records_start > sec.data.len() {
            bail!("truncated FieldDescriptor for {base} at +{off}");
        }
        let superclass = view.resolve_typeref_ptr(sidx, off + 4)?;
        let field_kind = read_u16_le(sec.data, off + 8)?;
        let record_size = read_u16_le(sec.data, off + 10)? as usize;
        let num_fields = read_u32_le(sec.data, off + 12)? as usize;
        if record_size < 12 {
            bail!("invalid FieldDescriptor record_size {record_size} for {base}");
        }
        let max_fields = (sec.data.len() - records_start) / record_size;
        if num_fields > max_fields {
            bail!(
                "truncated FieldDescriptor for {base}: num_fields={num_fields} exceeds section capacity ({max_fields})"
            );
        }
        let mut fields = Vec::with_capacity(num_fields);
        let mut all_names_present = true;
        for f_idx in 0..num_fields {
            let rec_off = f_idx
                .checked_mul(record_size)
                .and_then(|d| records_start.checked_add(d))
                .ok_or_else(|| anyhow!("FieldRecord offset overflow #{f_idx} for {base}"))?;
            if rec_off
                .checked_add(12)
                .is_none_or(|end| end > sec.data.len())
            {
                bail!("truncated FieldRecord #{f_idx} for {base}");
            }
            let flags = read_u32_le(sec.data, rec_off)?;
            let mangled_type = view
                .resolve_typeref_ptr(sidx, rec_off + 4)?
                .unwrap_or_default();
            let field_name = view.resolve_cstr_ptr(sidx, rec_off + 8)?;
            let name = match field_name {
                Some(n) if !n.is_empty() => n,
                _ => {
                    all_names_present = false;
                    String::new()
                }
            };
            fields.push(SwiftFieldRecordAbi {
                name,
                flags,
                mangled_type,
            });
        }

        let entry = abi
            .types
            .entry(base.clone())
            .or_insert_with(|| SwiftTypeAbi {
                mangled_base: base,
                descriptor_kind: DescriptorKind::Nominal,
                field_kind: None,
                superclass: None,
                fields: None,
                has_field_descriptor: false,
                reflection_names_present: true,
                ordered_tq_methods: Vec::new(),
                generic_header: None,
                generic_params: Vec::new(),
                generic_requirements: Vec::new(),
                conformances: BTreeSet::new(),
                protocol_flags: None,
                protocol_req_counts: None,
                associated_type_names: None,
                protocol_requirement_flags: Vec::new(),
            });
        entry.has_field_descriptor = true;
        entry.field_kind = Some(field_kind);
        entry.superclass = superclass;
        entry.fields = Some(fields);
        entry.reflection_names_present = all_names_present;
    }

    // 4. Attach protocol conformances (`_$s<type>...Mc`) to the exact conforming nominal type.
    //    `TargetProtocolConformanceDescriptor` is 16 bytes:
    //      +0  Protocol (RelativeIndirectablePointer)
    //      +4  TypeRef (TargetTypeReference: raw 32-bit relative offset, NO bit-0 indirection bit)
    //      +8  WitnessTablePattern
    //      +12 ConformanceFlags (`type_ref_kind = (flags >> 3) & 0x7`: 0=Direct, 1=Indirect GOT)
    //    Record into BOTH `abi.types[owner].conformances` (when `Mn`/`MF` is in this image) AND
    //    `abi.conformances_by_owner[owner]` (so separate-file `extension Foo: Proto {}` patches
    //    that emit no `Mn`/`MF` for `Foo` are still tracked and diffed fail-closed).
    for (sidx, off, conf) in conformances {
        let mut exact_owner: Option<String> = None;
        if let Some(sec) = view.sections.get(&sidx)
            && off.checked_add(16).is_some_and(|end| end <= sec.data.len())
            && let Ok(c_flags) = read_u32_le(sec.data, off + 12)
        {
            let type_ref_kind = (c_flags >> 3) & 0x7;
            let resolved = match type_ref_kind {
                0 => view
                    .resolve_descriptor_symbol_ptr_ex(sidx, off + 4, false, false)
                    .ok()
                    .flatten(),
                1 => view
                    .resolve_descriptor_symbol_ptr_ex(sidx, off + 4, false, true)
                    .ok()
                    .flatten(),
                _ => None,
            };
            if let Some(sym_name) = resolved {
                if let Some((base, "Mn")) = strip_swift_descriptor_suffix(&sym_name) {
                    exact_owner = Some(base.to_string());
                } else if sym_name.starts_with("_$s") {
                    exact_owner = Some(sym_name);
                }
            }
        }
        let owner = exact_owner.or_else(|| {
            abi.types
                .keys()
                .filter(|base| conf.starts_with(base.as_str()))
                .max_by_key(|base| base.len())
                .cloned()
        });
        if let Some(owner) = owner {
            if let Some(ty) = abi.types.get_mut(&owner) {
                ty.conformances.insert(conf.clone());
            }
            abi.conformances_by_owner
                .entry(owner)
                .or_default()
                .insert(conf);
        } else {
            abi.unresolved_conformances.insert(conf);
        }
    }

    Ok(abi)
}

#[derive(Default)]
struct ParsedGenericSignature {
    header: Option<(u16, u16, u16, u16)>,
    params: Vec<u8>,
    requirements: Vec<SwiftGenericRequirementAbi>,
}

/// Parse `TargetTypeGenericContextDescriptorHeader` + params + requirements from a Swift 5
/// `TypeContextDescriptor` (`Mn`) when `flags & 0x80` (`IsGeneric`) is set.
fn parse_nominal_generic_signature(
    view: &MachoAbiView<'_>,
    sidx: SectionIndex,
    mn_off: usize,
) -> Result<ParsedGenericSignature> {
    let sec = view
        .sections
        .get(&sidx)
        .ok_or_else(|| anyhow!("missing descriptor section"))?;
    if mn_off
        .checked_add(28)
        .is_none_or(|end| end > sec.data.len())
    {
        return Ok(ParsedGenericSignature::default());
    }
    let flags = read_u32_le(sec.data, mn_off)?;
    let kind = flags & 0x1F;
    let is_generic = (flags & 0x80) != 0;
    if !is_generic {
        return Ok(ParsedGenericSignature::default());
    }

    // Fixed descriptor body sizes per Swift 5 ABI (`include/swift/ABI/Metadata.h`):
    // - Class (16): 11 * 4 = 44 bytes (+ optional foreign/singleton metadata init, absent on generics)
    // - Struct (17): 7 * 4 = 28 bytes
    // - Enum (18): 7 * 4 = 28 bytes
    let generic_hdr_off = match kind {
        16 => mn_off.checked_add(44),
        17 | 18 => mn_off.checked_add(28),
        _ => return Ok(ParsedGenericSignature::default()),
    }
    .ok_or_else(|| anyhow!("generic descriptor offset overflow at +{mn_off}"))?;
    let params_off = generic_hdr_off
        .checked_add(16)
        .ok_or_else(|| anyhow!("generic header offset overflow at +{generic_hdr_off}"))?;
    if params_off > sec.data.len() {
        bail!("truncated TargetTypeGenericContextDescriptorHeader at +{generic_hdr_off}");
    }
    // TargetTypeGenericContextDescriptorHeader:
    // +0: instantiationCache (i32), +4: defaultInstantiationPattern (i32)
    // +8: numParams (u16), +10: numRequirements (u16)
    // +12: numKeyArguments (u16), +14: numExtraArguments (u16)
    let num_params = read_u16_le(sec.data, generic_hdr_off + 8)?;
    let num_reqs = read_u16_le(sec.data, generic_hdr_off + 10)?;
    let num_key = read_u16_le(sec.data, generic_hdr_off + 12)?;
    let num_extra = read_u16_le(sec.data, generic_hdr_off + 14)?;

    let params_len = num_params as usize;
    let params_end = params_off
        .checked_add(params_len)
        .ok_or_else(|| anyhow!("generic params offset overflow at +{params_off}"))?;
    if params_end > sec.data.len() {
        bail!("truncated generic parameters at +{params_off}");
    }
    let params = sec.data[params_off..params_end].to_vec();
    let padded_params = params_len
        .checked_add(3)
        .map(|v| v & !3)
        .ok_or_else(|| anyhow!("generic params padding overflow"))?;
    let reqs_off = params_off
        .checked_add(padded_params)
        .ok_or_else(|| anyhow!("generic requirements offset overflow"))?;
    let reqs = parse_generic_requirements_at(view, sidx, reqs_off, num_reqs as usize)?;

    Ok(ParsedGenericSignature {
        header: Some((num_params, num_reqs, num_key, num_extra)),
        params,
        requirements: reqs,
    })
}

struct ParsedProtocolDescriptor {
    flags: u32,
    req_counts: (u32, u32),
    associated_type_names: Option<String>,
    requirements: Vec<SwiftGenericRequirementAbi>,
    requirement_flags: Vec<u32>,
}

/// Parse `TargetProtocolDescriptor` (`Mp`):
/// `+0 Flags`, `+4 Parent`, `+8 Name`, `+12 NumRequirementsInSignature`, `+16 NumRequirements`,
/// `+20 AssociatedTypeNames` (relative cstr), followed by `NumRequirementsInSignature` 12-byte
/// `TargetGenericRequirementDescriptor` entries (inheritance + `associatedtype` constraints),
/// followed by `NumRequirements` 8-byte `TargetProtocolRequirement` entries.
fn parse_protocol_descriptor(
    view: &MachoAbiView<'_>,
    sidx: SectionIndex,
    mp_off: usize,
) -> Result<ParsedProtocolDescriptor> {
    let sec = view
        .sections
        .get(&sidx)
        .ok_or_else(|| anyhow!("missing protocol descriptor section"))?;
    let trailing_off = mp_off
        .checked_add(24)
        .ok_or_else(|| anyhow!("TargetProtocolDescriptor offset overflow at +{mp_off}"))?;
    if trailing_off > sec.data.len() {
        bail!("truncated TargetProtocolDescriptor at +{mp_off}");
    }
    let flags = read_u32_le(sec.data, mp_off)?;
    let num_reqs_in_sig = read_u32_le(sec.data, mp_off + 12)?;
    let num_reqs = read_u32_le(sec.data, mp_off + 16)?;
    let associated_type_names = view.resolve_cstr_ptr(sidx, mp_off + 20)?;

    let requirements =
        parse_generic_requirements_at(view, sidx, trailing_off, num_reqs_in_sig as usize)?;
    let proto_reqs_off = (num_reqs_in_sig as usize)
        .checked_mul(12)
        .and_then(|d| trailing_off.checked_add(d))
        .ok_or_else(|| anyhow!("protocol requirements table offset overflow at +{mp_off}"))?;
    let num_reqs_usize = num_reqs as usize;
    let max_proto_reqs = sec.data.len().saturating_sub(proto_reqs_off) / 8;
    if num_reqs_usize > max_proto_reqs {
        bail!(
            "truncated TargetProtocolRequirement table at +{proto_reqs_off}: count={num_reqs_usize} exceeds capacity ({max_proto_reqs})"
        );
    }
    let mut requirement_flags = Vec::with_capacity(num_reqs_usize);
    for i in 0..num_reqs_usize {
        let roff = proto_reqs_off + i * 8;
        requirement_flags.push(read_u32_le(sec.data, roff)?);
    }
    Ok(ParsedProtocolDescriptor {
        flags,
        req_counts: (num_reqs_in_sig, num_reqs),
        associated_type_names,
        requirements,
        requirement_flags,
    })
}

fn parse_generic_requirements_at(
    view: &MachoAbiView<'_>,
    sidx: SectionIndex,
    reqs_off: usize,
    num_reqs_usize: usize,
) -> Result<Vec<SwiftGenericRequirementAbi>> {
    let sec = view
        .sections
        .get(&sidx)
        .ok_or_else(|| anyhow!("missing descriptor section"))?;
    let max_reqs = sec.data.len().saturating_sub(reqs_off) / 12;
    if num_reqs_usize > max_reqs {
        bail!("truncated generic requirements at +{reqs_off}: count={num_reqs_usize} exceeds capacity ({max_reqs})");
    }

    let mut reqs = Vec::with_capacity(num_reqs_usize);
    for r in 0..num_reqs_usize {
        let roff = r
            .checked_mul(12)
            .and_then(|d| reqs_off.checked_add(d))
            .ok_or_else(|| anyhow!("generic requirement #{r} offset overflow"))?;
        if roff.checked_add(12).is_none_or(|end| end > sec.data.len()) {
            bail!("truncated generic requirement #{r} at +{roff}");
        }
        let r_flags = read_u32_le(sec.data, roff)?;
        let param = view
            .resolve_typeref_ptr(sidx, roff + 4)?
            .unwrap_or_default();
        let req_kind = r_flags & 0x1F;
        let content = match req_kind {
            0 => {
                // Protocol requirement: TargetRelativeIndirectablePointer to ProtocolDescriptor (`Mp`)
                let raw = read_i32_le(sec.data, roff + 8)?;
                view.resolve_descriptor_symbol_ptr(sidx, roff + 8, true)?
                    .ok_or_else(|| {
                        anyhow!(
                            "unresolved protocol descriptor in generic requirement #{r} (sec={}, off={:#x}, raw={:#x}, binds={})",
                            sec.name,
                            roff + 8,
                            raw,
                            view.chained_binds.len()
                        )
                    })?
            }
            1 | 2 | 4 => {
                // SameType / BaseClass / SameShape: relative pointer to `__swift5_typeref`
                view.resolve_typeref_ptr(sidx, roff + 8)?
                    .ok_or_else(|| anyhow!("unresolved typeref in generic requirement #{r}"))?
            }
            3 => {
                // SameConformance: relative pointer to ProtocolConformanceDescriptor (`Mc`)
                view.resolve_descriptor_symbol_ptr(sidx, roff + 8, true)?
                    .unwrap_or_else(|| {
                        format!(
                            "conformance_raw:{:#x}",
                            read_u32_le(sec.data, roff + 8).unwrap_or(0)
                        )
                    })
            }
            0x1F => {
                // Layout constraint (e.g. AnyObject)
                format!("layout:{:#x}", read_u32_le(sec.data, roff + 8)?)
            }
            other => {
                format!(
                    "kind{other}:{:#x}",
                    read_u32_le(sec.data, roff + 8).unwrap_or(0)
                )
            }
        };
        reqs.push(SwiftGenericRequirementAbi {
            flags: r_flags,
            param,
            content,
        });
    }
    Ok(reqs)
}

/// Compare compiled patch `.o` ABI snapshots against the running app's baseline executable ABI.
///
/// New types absent from `baseline` are allowed (hot-patch supports adding new types).
/// Any existing type whose stored fields, enum cases, kind/superclass, ordered `Tq` vtable/witness
/// slots, generic signature/constraints, or reflection metadata availability changed produces a
/// fail-closed [`BinaryLayoutChange`], and so does an existing declaration whose opaque result
/// type now has a different underlying type.
pub fn diff_swift_binary_abi(
    baseline: &SwiftBinaryAbi,
    patch_objs: &[SwiftBinaryAbi],
) -> Vec<BinaryLayoutChange> {
    let mut changes = Vec::new();
    let any_patch_types = patch_objs.iter().any(|p| !p.types.is_empty());
    let any_patch_conformances = patch_objs
        .iter()
        .any(|p| !p.conformances_by_owner.is_empty() || !p.unresolved_conformances.is_empty());
    let any_patch_opaque = patch_objs.iter().any(|p| !p.opaque_types.is_empty());
    let any_patch_nominal = patch_objs.iter().any(|p| {
        p.types
            .values()
            .any(|t| t.descriptor_kind == DescriptorKind::Nominal)
    });

    // Fail closed if the baseline executable is stripped or lacks `__swift5_fieldmd`:
    // without baseline Swift descriptors we cannot prove whether a patched type or extension
    // conformance is brand-new or alters an existing type.
    if any_patch_nominal && !baseline.has_fieldmd_section {
        changes.push(BinaryLayoutChange::UnverifiableReflectionMetadata {
            mangled_base: "<baseline>".into(),
            detail: "baseline executable is missing __TEXT,__swift5_fieldmd (was -disable-reflection-metadata used?)".into(),
        });
        return changes;
    }
    // A target of free functions has opaque descriptors and no type descriptors; only a baseline
    // with neither has lost its symbol table.
    let baseline_stripped = baseline.types.is_empty()
        && (any_patch_types
            || any_patch_conformances
            || (any_patch_opaque && baseline.opaque_types.is_empty()));
    if baseline_stripped {
        changes.push(BinaryLayoutChange::UnverifiableReflectionMetadata {
            mangled_base: "<baseline>".into(),
            detail: "baseline executable contains no readable Swift type descriptors (symbol table stripped?)".into(),
        });
        return changes;
    }

    // Track brand-new nominal/protocol types introduced exclusively in this patch set so their
    // own conformances are allowed, while conformances added to any existing baseline or external
    // type (including separate-file `extension Foo: Proto {}`) trigger `ConformanceAdded`.
    let patch_new_types: BTreeSet<&str> = patch_objs
        .iter()
        .flat_map(|p| p.types.keys().map(String::as_str))
        .filter(|base| !baseline.types.contains_key(*base))
        .collect();
    let all_baseline_conformances: BTreeSet<&str> = baseline
        .conformances_by_owner
        .values()
        .flat_map(|set| set.iter().map(String::as_str))
        .chain(baseline.unresolved_conformances.iter().map(String::as_str))
        .collect();

    for patch in patch_objs {
        for (mangled_base, p_ty) in &patch.types {
            let Some(b_ty) = baseline.types.get(mangled_base) else {
                if let Some(prev_base) =
                    find_swapped_type_kind_in_baseline(mangled_base, p_ty.descriptor_kind, baseline)
                {
                    changes.push(BinaryLayoutChange::KindOrSuperclassChanged {
                        mangled_base: mangled_base.clone(),
                        detail: format!("type kind changed from '{prev_base}' to '{mangled_base}'"),
                    });
                }
                continue;
            };

            // Fail closed if reflection metadata or reflection names are missing on EITHER side
            // for an existing nominal type (covers both `-disable-reflection-metadata` and
            // `@objc enum`, which emits no `__swift5_fieldmd` descriptor so raw-value edits cannot
            // be proven ABI-compatible from Swift reflection metadata alone).
            if b_ty.descriptor_kind == DescriptorKind::Nominal {
                if !b_ty.has_field_descriptor || !p_ty.has_field_descriptor {
                    changes.push(BinaryLayoutChange::UnverifiableReflectionMetadata {
                        mangled_base: mangled_base.clone(),
                        detail: "missing __swift5_fieldmd descriptor for nominal type (@objc enum raw values are not stored in reflection metadata, or -disable-reflection-metadata enabled)".into(),
                    });
                    continue;
                }
                if !b_ty.reflection_names_present || !p_ty.reflection_names_present {
                    changes.push(BinaryLayoutChange::UnverifiableReflectionMetadata {
                        mangled_base: mangled_base.clone(),
                        detail: "missing field reflection names for nominal type (is -disable-reflection-names enabled?)".into(),
                    });
                    continue;
                }
            } else if b_ty.protocol_flags != p_ty.protocol_flags
                || b_ty.protocol_req_counts != p_ty.protocol_req_counts
                || b_ty.associated_type_names != p_ty.associated_type_names
                || b_ty.protocol_requirement_flags != p_ty.protocol_requirement_flags
            {
                changes.push(BinaryLayoutChange::VtableOrderOrMethodsChanged {
                    mangled_base: mangled_base.clone(),
                    detail: format!(
                        "protocol descriptor changed: counts {:?} -> {:?}, associated_types {:?} -> {:?}, req_flags {} -> {}",
                        b_ty.protocol_req_counts,
                        p_ty.protocol_req_counts,
                        b_ty.associated_type_names,
                        p_ty.associated_type_names,
                        b_ty.protocol_requirement_flags.len(),
                        p_ty.protocol_requirement_flags.len(),
                    ),
                });
            }

            if b_ty.field_kind != p_ty.field_kind || b_ty.superclass != p_ty.superclass {
                changes.push(BinaryLayoutChange::KindOrSuperclassChanged {
                    mangled_base: mangled_base.clone(),
                    detail: format!(
                        "kind {:?} -> {:?}, superclass {:?} -> {:?}",
                        b_ty.field_kind, p_ty.field_kind, b_ty.superclass, p_ty.superclass
                    ),
                });
            }

            if b_ty.fields != p_ty.fields {
                changes.push(BinaryLayoutChange::FieldsChanged {
                    mangled_base: mangled_base.clone(),
                    detail: format!(
                        "baseline {} field(s) -> patch {} field(s)",
                        b_ty.fields.as_ref().map_or(0, Vec::len),
                        p_ty.fields.as_ref().map_or(0, Vec::len),
                    ),
                });
            }

            if b_ty.ordered_tq_methods != p_ty.ordered_tq_methods {
                changes.push(BinaryLayoutChange::VtableOrderOrMethodsChanged {
                    mangled_base: mangled_base.clone(),
                    detail: format!(
                        "baseline {} Tq slot(s) -> patch {} Tq slot(s)",
                        b_ty.ordered_tq_methods.len(),
                        p_ty.ordered_tq_methods.len(),
                    ),
                });
            }

            if b_ty.generic_header != p_ty.generic_header
                || b_ty.generic_params != p_ty.generic_params
                || b_ty.generic_requirements != p_ty.generic_requirements
            {
                changes.push(BinaryLayoutChange::GenericSignatureChanged {
                    mangled_base: mangled_base.clone(),
                    detail: format!(
                        "header {:?} -> {:?}, requirements {} -> {}",
                        b_ty.generic_header,
                        p_ty.generic_header,
                        b_ty.generic_requirements.len(),
                        p_ty.generic_requirements.len(),
                    ),
                });
            }
        }

        // Diff protocol conformances across all owners (same-file, separate-file extensions, and
        // retroactive external-type conformances), skipping only brand-new patch-defined types.
        for (owner, p_confs) in &patch.conformances_by_owner {
            if patch_new_types.contains(owner.as_str()) {
                continue;
            }
            let b_confs = baseline.conformances_by_owner.get(owner);
            for conf in p_confs {
                if !b_confs.is_some_and(|set| set.contains(conf))
                    && !all_baseline_conformances.contains(conf.as_str())
                {
                    changes.push(BinaryLayoutChange::ConformanceAdded {
                        mangled_base: owner.clone(),
                        conformance: conf.clone(),
                    });
                }
            }
        }
        for conf in &patch.unresolved_conformances {
            if !all_baseline_conformances.contains(conf.as_str()) {
                changes.push(BinaryLayoutChange::ConformanceAdded {
                    mangled_base: "<unresolved>".into(),
                    conformance: conf.clone(),
                });
            }
        }
        opaque::diff(&baseline.opaque_types, &patch.opaque_types, &mut changes);
    }
    changes
}

/// Resolve the active Swift code image inside an `.app` bundle via `observe_app_layout`.
pub fn resolve_app_bundle_executable(app_bundle: &Path) -> Option<std::path::PathBuf> {
    xcloom_core::macho::observe_app_layout(app_bundle)
        .ok()
        .map(|obs| obs.code_image_path)
}

/// Resolve the baseline Swift code image for a hot-index target, failing closed on bad companions.
pub(super) fn resolve_target_baseline_code_image(
    app_bundle_path: &Path,
    executable_path: &Path,
) -> Option<Result<std::path::PathBuf>> {
    use xcloom_core::macho::{
        observe_app_layout, observe_executable_code_image, CodeIdentityError,
    };
    let has_app = !app_bundle_path.as_os_str().is_empty();
    let has_exe = !executable_path.as_os_str().is_empty();
    if has_app {
        let res = match observe_app_layout(app_bundle_path) {
            Ok(obs) => Ok(obs.code_image_path),
            Err(e)
                if has_exe
                    && matches!(
                        e.downcast_ref::<CodeIdentityError>(),
                        Some(CodeIdentityError::MissingInfoPlist(_))
                    ) =>
            {
                observe_executable_code_image(executable_path).map(|o| o.code_image_path)
            }
            Err(e) => Err(e),
        };
        Some(res)
    } else if has_exe {
        Some(observe_executable_code_image(executable_path).map(|o| o.code_image_path))
    } else {
        None
    }
}

/// Verify compiled patch `.o` files against the target's baseline Mach-O executable before linking.
/// Fails closed if any `.o` fails reflection metadata extraction or diverges in ABI/layout.
pub fn verify_patch_objects_against_baseline_binary(
    baseline_binary: &Path,
    patch_obj_paths: &[std::path::PathBuf],
) -> Vec<BinaryLayoutChange> {
    verify_patch_objects_against_baselines_with_overlay(
        &[baseline_binary.to_path_buf()],
        "",
        false,
        &AcceptedPatchAbiOverlay::default(),
        patch_obj_paths,
    )
    .0
}

#[cfg(test)]
#[path = "hot_layout_binary_tests.rs"]
mod tests;
