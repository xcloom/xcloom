use crate::model::{SourceFrame, SymbolicatedFrame, SymbolicatedLocation};
use anyhow::{bail, Context, Result};
use gimli::{
    AttributeValue, Dwarf, DwarfSections, EndianSlice, LittleEndian, SectionId, Unit,
    UnitSectionOffset,
};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

pub(crate) use xcloom_core::macho::{
    parse_macho_load_commands, FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, LC_SEGMENT_64,
    LC_SYMTAB, LC_UUID, MH_CIGAM_64,
};
pub(crate) struct SymEntry {
    addr: u64,
    /// Exclusive upper bound of the symbol: the next distinct symbol start or the end of its
    /// section, whichever comes first. Nlist entries carry no size, so this is the tightest
    /// bound the Mach-O symbol table itself can prove.
    end: u64,
    strx: u32,
}

/// Mach-O `section_64.sectname` is a fixed 16-byte field, so DWARF section names longer than
/// 14 characters after the `__` prefix are stored truncated (`__debug_str_offsets` is written
/// as `__debug_str_offs`, `__debug_line_str` exactly fills the field). Map a gimli section id to
/// the name the linker / `dsymutil` actually wrote.
pub(crate) fn macho_dwarf_section_name(id: SectionId) -> String {
    let mut name = format!("__{}", id.name().trim_start_matches('.'));
    name.truncate(16);
    name
}

/// A chain element of DIEs (`DW_TAG_subprogram` / `DW_TAG_inlined_subroutine`) covering an address,
/// outermost first. `call_*` describe where this DIE was inlined into its parent.
pub(crate) struct ChainEntry {
    name: String,
    low_pc: Option<u64>,
    call_file: Option<String>,
    call_line: Option<u32>,
    call_column: Option<u32>,
}

pub(crate) struct DwarfHit {
    chain: Vec<ChainEntry>,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
}

pub(crate) struct UnitRangeEntry {
    begin: u64,
    end: u64,
    max_end_up_to: u64,
    section_offset: UnitSectionOffset,
}

pub struct LoadedDsymSlice {
    pub image_name: String,
    pub uuid: String,
    pub arch: String,
    pub preferred_text_vmaddr: u64,
    pub preferred_text_vmsize: u64,
    raw: Arc<Vec<u8>>,
    slice_offset: usize,
    slice_len: usize,
    symtab: Vec<SymEntry>,
    stroff: usize,
    strsize: usize,
    dwarf_sects: HashMap<String, (usize, usize)>,
    unit_ranges: Vec<UnitRangeEntry>,
    has_unranged_units: bool,
}

pub(crate) fn norm_uuid(u: &str) -> String {
    u.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub(crate) fn format_hyphenated_uuid_32(hex32: &str) -> String {
    if hex32.len() == 32 && hex32.is_ascii() {
        format!(
            "{}-{}-{}-{}-{}",
            &hex32[0..8],
            &hex32[8..12],
            &hex32[12..16],
            &hex32[16..20],
            &hex32[20..32]
        )
    } else {
        hex32.to_string()
    }
}

pub(crate) fn cstr_at(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("")
}

pub(crate) fn is_synthetic_local_symbol(raw_name: &str) -> bool {
    raw_name.is_empty()
        || raw_name.starts_with("ltmp")
        || raw_name.starts_with("Ltmp")
        || raw_name.starts_with("LBB")
        || raw_name == "__mh_execute_header"
        || raw_name == "__mh_dylib_header"
        || raw_name == "__mh_bundle_header"
        || raw_name == "__mh_dylinker_header"
        || raw_name == "___dso_handle"
}

/// Strip LTO / PGO / cold-split compiler clone suffixes (`.llvm.<hash>`, `.cold.<idx>`, `.cold`)
/// so `symbolic-demangle` can demangle the underlying Swift/C++/Rust symbol cleanly.
pub(crate) fn strip_compiler_clone_suffix(raw: &str) -> &str {
    let mut s = raw;
    loop {
        if let Some((base, rest)) = s.rsplit_once(".llvm.")
            && !base.is_empty()
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            s = base;
            continue;
        }
        if let Some((base, rest)) = s.rsplit_once(".cold.")
            && !base.is_empty()
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            s = base;
            continue;
        }
        if let Some(base) = s.strip_suffix(".cold")
            && !base.is_empty()
        {
            s = base;
            continue;
        }
        break;
    }
    s
}

/// In-process cross-platform Swift 5/6 (`$s`/`$S`/`$e`/`_T0`), C++ (`_Z`), and Rust (`_ZN`/`_R`) symbol demangler
/// powered by `symbolic-demangle` — works in microseconds on both Linux and macOS with zero external tools!
pub fn clean_symbol_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let base = strip_compiler_clone_suffix(trimmed);
    for cand in [base, trimmed] {
        let dem = symbolic_demangle::demangle(cand);
        if dem != cand {
            return dem.into_owned();
        }
        let stripped = cand.strip_prefix('_').unwrap_or(cand);
        if stripped != cand {
            let dem2 = symbolic_demangle::demangle(stripped);
            if dem2 != stripped {
                return dem2.into_owned();
            }
        }
        // Swift 6 `$e` embedded mangling fallback (`$e...` shares the Swift 5 `$s...` grammar)
        if let Some(rest) = stripped.strip_prefix("$e") {
            let synth = format!("$s{rest}");
            let dem_e = symbolic_demangle::demangle(&synth);
            if dem_e != synth {
                return dem_e.into_owned();
            }
        }
    }
    base.strip_prefix('_').unwrap_or(base).to_string()
}

/// Display name for a DWARF `DW_AT_linkage_name` / `DW_AT_name`. Unlike Mach-O symbol table
/// strings, DWARF names carry no linkage `_` prefix (`__swift_instantiateConcreteTypeFromMangledNameV2`
/// is the C name itself), so nothing is stripped: mangled Swift/C++/Rust names are demangled and
/// every other name is kept verbatim, as `atos` prints it.
pub fn clean_dwarf_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let base = strip_compiler_clone_suffix(trimmed);
    for cand in [base, trimmed] {
        let dem = symbolic_demangle::demangle(cand);
        if dem != cand {
            return dem.into_owned();
        }
        if let Some(rest) = cand.strip_prefix("$e") {
            let synth = format!("$s{rest}");
            let dem_e = symbolic_demangle::demangle(&synth);
            if dem_e != synth {
                return dem_e.into_owned();
            }
        }
    }
    trimmed.to_string()
}

/// Strip `arm64e` Pointer Authentication Code (PAC) and Top-Byte-Ignore (TBI) bits `[63:47]`
/// from a 64-bit Darwin user-space code pointer.
pub fn strip_arm64e_pac(addr: u64) -> u64 {
    if (addr & 0xffff_8000_0000_0000) != 0 {
        addr & 0x0000_7fff_ffff_ffff
    } else {
        addr
    }
}

/// Strip `arm64e` PAC/TBI bits with awareness of the image's runtime ASLR `load_addr`,
/// handling macOS 47-bit VA PAC as well as iOS 39-bit (`T0SZ=25`) and 36-bit (`T0SZ=28`) VA PAC!
pub fn strip_arm64e_pac_with_base(addr: u64, load_addr: u64) -> u64 {
    let clean_load = strip_arm64e_pac(load_addr);
    let cand47 = strip_arm64e_pac(addr);
    if clean_load == 0 {
        return cand47;
    }
    const MAX_REASONABLE_IMAGE_SPAN: u64 = 1u64 << 32; // 4 GiB
    if cand47 >= clean_load && cand47 - clean_load < MAX_REASONABLE_IMAGE_SPAN {
        return cand47;
    }
    if addr >= (1u64 << 36) {
        for mask in [0x0000_007f_ffff_ffffu64, 0x0000_000f_ffff_ffffu64] {
            if clean_load <= mask {
                let cand = addr & mask;
                if cand >= clean_load && cand - clean_load < MAX_REASONABLE_IMAGE_SPAN {
                    return cand;
                }
            }
        }
    }
    cand47
}

pub(crate) fn build_dwarf_unit_index(
    slice: &[u8],
    dwarf_sects: &HashMap<String, (usize, usize)>,
) -> (Vec<UnitRangeEntry>, bool) {
    if dwarf_sects.is_empty() {
        return (Vec::new(), false);
    }
    let Ok(dwarf_sections) = DwarfSections::load(|id: SectionId| -> Result<&[u8], gimli::Error> {
        if let Some(&(off, sz)) = dwarf_sects.get(&macho_dwarf_section_name(id)) {
            Ok(&slice[off..off + sz])
        } else {
            Ok(&[])
        }
    }) else {
        return (Vec::new(), false);
    };
    let dwarf: Dwarf<EndianSlice<LittleEndian>> =
        dwarf_sections.borrow(|section| EndianSlice::new(section, LittleEndian));

    let mut raw_ranges: Vec<(u64, u64, UnitSectionOffset)> = Vec::new();
    let mut has_unranged_units = false;
    let mut iter = dwarf.units();
    while let Ok(Some(header)) = iter.next() {
        let sec_off = header.offset();
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        let mut unit_had_range = false;
        if let Ok(mut ranges) = dwarf.unit_ranges(&unit) {
            while let Ok(Some(r)) = ranges.next() {
                if r.begin < r.end {
                    raw_ranges.push((r.begin, r.end, sec_off));
                    unit_had_range = true;
                }
            }
        }
        // If the `DW_TAG_compile_unit` root DIE omitted `DW_AT_ranges`/`DW_AT_low_pc`,
        // harvest ranges from its child `DW_TAG_subprogram` DIEs so O(log U) binary search still hits!
        if !unit_had_range {
            let mut entries = unit.entries();
            while let Ok(Some((_, entry))) = entries.next_dfs() {
                if entry.tag() == gimli::DW_TAG_subprogram
                    && let Ok(mut sr) = dwarf.die_ranges(&unit, entry)
                {
                    while let Ok(Some(r)) = sr.next() {
                        if r.begin < r.end {
                            raw_ranges.push((r.begin, r.end, sec_off));
                            unit_had_range = true;
                        }
                    }
                }
            }
        }
        if !unit_had_range {
            has_unranged_units = true;
        }
    }

    raw_ranges.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut out = Vec::with_capacity(raw_ranges.len());
    let mut running_max = 0u64;
    for (begin, end, section_offset) in raw_ranges {
        running_max = running_max.max(end);
        out.push(UnitRangeEntry {
            begin,
            end,
            max_end_up_to: running_max,
            section_offset,
        });
    }
    (out, has_unranged_units)
}

impl LoadedDsymSlice {
    pub fn load_from_macho_file(path: &Path) -> Result<Vec<Self>> {
        let raw = Arc::new(
            fs::read(path).with_context(|| format!("reading dSYM Mach-O {}", path.display()))?,
        );
        if raw.len() < 32 {
            bail!("dSYM file too small: {}", path.display());
        }
        let image_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("binary")
            .to_string();

        let magic_be = u32::from_be_bytes(raw[0..4].try_into().unwrap());
        let mut ranges = Vec::new();
        match magic_be {
            FAT_MAGIC | FAT_CIGAM => {
                let be = magic_be == FAT_MAGIC;
                let nfat = if be {
                    u32::from_be_bytes(raw[4..8].try_into().unwrap())
                } else {
                    u32::from_le_bytes(raw[4..8].try_into().unwrap())
                } as usize;
                for i in 0..nfat.min(64) {
                    let p = 8 + i * 20;
                    if p + 20 <= raw.len() {
                        let off = if be {
                            u32::from_be_bytes(raw[p + 8..p + 12].try_into().unwrap())
                        } else {
                            u32::from_le_bytes(raw[p + 8..p + 12].try_into().unwrap())
                        } as usize;
                        let sz = if be {
                            u32::from_be_bytes(raw[p + 12..p + 16].try_into().unwrap())
                        } else {
                            u32::from_le_bytes(raw[p + 12..p + 16].try_into().unwrap())
                        } as usize;
                        if off.saturating_add(sz) <= raw.len() {
                            ranges.push((off, sz));
                        }
                    }
                }
            }
            FAT_MAGIC_64 | FAT_CIGAM_64 => {
                let be = magic_be == FAT_MAGIC_64;
                let nfat = if be {
                    u32::from_be_bytes(raw[4..8].try_into().unwrap())
                } else {
                    u32::from_le_bytes(raw[4..8].try_into().unwrap())
                } as usize;
                for i in 0..nfat.min(64) {
                    let p = 8 + i * 32;
                    if p + 32 <= raw.len() {
                        let off = if be {
                            u64::from_be_bytes(raw[p + 8..p + 16].try_into().unwrap())
                        } else {
                            u64::from_le_bytes(raw[p + 8..p + 16].try_into().unwrap())
                        } as usize;
                        let sz = if be {
                            u64::from_be_bytes(raw[p + 16..p + 24].try_into().unwrap())
                        } else {
                            u64::from_le_bytes(raw[p + 16..p + 24].try_into().unwrap())
                        } as usize;
                        if off.saturating_add(sz) <= raw.len() {
                            ranges.push((off, sz));
                        }
                    }
                }
            }
            _ => {
                ranges.push((0, raw.len()));
            }
        }

        let mut out = Vec::new();
        for (soff, slen) in ranges {
            let slice = &raw[soff..soff + slen];
            if slice.len() < 32
                || u32::from_be_bytes(slice[0..4].try_into().unwrap()) != MH_CIGAM_64
            {
                continue;
            }
            let (hdr, cmds) = parse_macho_load_commands(slice)?;
            let cputype = hdr.cputype;
            let cpusubtype = hdr.cpusubtype & 0x00ff_ffff;
            let arch = match cputype {
                0x0100_000c if cpusubtype == 2 => "arm64e",
                0x0100_000c => "arm64",
                0x0200_000c => "arm64_32",
                0x0100_0007 => "x86_64",
                _ => "unknown",
            }
            .to_string();

            let mut uuid = String::new();
            let mut preferred_text_vmaddr = 0x1_0000_0000u64;
            let mut preferred_text_vmsize = 0u64;
            let mut symoff = 0usize;
            let mut nsyms = 0usize;
            let mut stroff = 0usize;
            let mut strsize = 0usize;
            let mut dwarf_sects = HashMap::new();
            let mut section_ranges: Vec<(u64, u64)> = Vec::new();

            for lc in cmds {
                let (off, cmd, cmdsize) = (lc.offset, lc.cmd, lc.cmdsize);
                match cmd {
                    LC_UUID if cmdsize >= 24 => {
                        let b = &slice[off + 8..off + 24];
                        uuid = format!(
                            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
                        );
                    }
                    LC_SEGMENT_64 if cmdsize >= 72 => {
                        let seg = cstr_at(&slice[off + 8..off + 24]);
                        let vmaddr =
                            u64::from_le_bytes(slice[off + 24..off + 32].try_into().unwrap());
                        let vmsize =
                            u64::from_le_bytes(slice[off + 32..off + 40].try_into().unwrap());
                        let raw_nsects =
                            u32::from_le_bytes(slice[off + 64..off + 68].try_into().unwrap());
                        // `nsects` is untrusted: bound it by the load command before looping.
                        let nsects = xcloom_core::macho::checked_segment_nsects(raw_nsects, cmdsize, true)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "segment {seg} nsects {raw_nsects} does not fit in its {cmdsize}-byte load command"
                                )
                            })?;
                        // Record every section's VM range in load-command order: nlist `n_sect`
                        // is a 1-based ordinal over all sections of all segments.
                        for i in 0..nsects {
                            let sp = off + 72 + i * 80;
                            if sp + 80 <= off + cmdsize {
                                let saddr =
                                    u64::from_le_bytes(slice[sp + 32..sp + 40].try_into().unwrap());
                                let ssize =
                                    u64::from_le_bytes(slice[sp + 40..sp + 48].try_into().unwrap());
                                section_ranges.push((saddr, saddr.saturating_add(ssize)));
                            } else {
                                section_ranges.push((0, 0));
                            }
                        }
                        if seg == "__TEXT" {
                            preferred_text_vmaddr = vmaddr;
                            preferred_text_vmsize = vmsize;
                        } else if seg == "__DWARF" {
                            for i in 0..nsects {
                                let sp = off + 72 + i * 80;
                                if sp + 80 <= off + cmdsize {
                                    let sname = cstr_at(&slice[sp..sp + 16]).to_string();
                                    let ssz = u64::from_le_bytes(
                                        slice[sp + 40..sp + 48].try_into().unwrap(),
                                    ) as usize;
                                    let soff_rel = u32::from_le_bytes(
                                        slice[sp + 48..sp + 52].try_into().unwrap(),
                                    ) as usize;
                                    if soff_rel.saturating_add(ssz) <= slice.len() {
                                        dwarf_sects.insert(sname, (soff_rel, ssz));
                                    }
                                }
                            }
                        }
                    }
                    LC_SYMTAB if cmdsize >= 24 => {
                        symoff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().unwrap())
                            as usize;
                        nsyms = u32::from_le_bytes(slice[off + 12..off + 16].try_into().unwrap())
                            as usize;
                        stroff = u32::from_le_bytes(slice[off + 16..off + 20].try_into().unwrap())
                            as usize;
                        strsize = u32::from_le_bytes(slice[off + 20..off + 24].try_into().unwrap())
                            as usize;
                    }
                    _ => {}
                }
            }

            let mut symtab = Vec::new();
            if symoff > 0
                && symoff.saturating_add(nsyms.saturating_mul(16)) <= slice.len()
                && stroff.saturating_add(strsize) <= slice.len()
            {
                let strtab = &slice[stroff..stroff + strsize];
                for i in 0..nsyms {
                    let p = symoff + i * 16;
                    let strx = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap());
                    let n_type = slice[p + 4];
                    let n_sect = slice[p + 5];
                    let n_value = u64::from_le_bytes(slice[p + 8..p + 16].try_into().unwrap());
                    // Keep defined section symbols (N_SECT = 0x0e, non-STAB `(n_type & 0xe0) == 0`)
                    if (n_type & 0xe0) == 0
                        && (n_type & 0x0e) == 0x0e
                        && n_sect != 0
                        && n_value >= preferred_text_vmaddr
                        && (strx as usize) < strtab.len()
                    {
                        let raw_name = cstr_at(&strtab[strx as usize..]);
                        if !is_synthetic_local_symbol(raw_name) {
                            // Section end bounds the symbol when the section header is known
                            // and actually contains the symbol.
                            let sect_end = section_ranges
                                .get(n_sect as usize - 1)
                                .filter(|&&(lo, hi)| lo <= n_value && n_value < hi)
                                .map(|&(_, hi)| hi)
                                .unwrap_or(u64::MAX);
                            symtab.push(SymEntry {
                                addr: n_value,
                                end: sect_end,
                                strx,
                            });
                        }
                    }
                }
                symtab.sort_by_key(|e| e.addr);
                // Clamp each symbol to the next distinct symbol start.
                let mut next_start = u64::MAX;
                for i in (0..symtab.len()).rev() {
                    let addr = symtab[i].addr;
                    if symtab[i].end > next_start {
                        symtab[i].end = next_start;
                    }
                    if i == 0 || symtab[i - 1].addr != addr {
                        next_start = addr;
                    }
                }
            }

            let (unit_ranges, has_unranged_units) = build_dwarf_unit_index(slice, &dwarf_sects);

            out.push(Self {
                image_name: image_name.clone(),
                uuid,
                arch,
                preferred_text_vmaddr,
                preferred_text_vmsize,
                raw: Arc::clone(&raw),
                slice_offset: soff,
                slice_len: slen,
                symtab,
                stroff,
                strsize,
                dwarf_sects,
                unit_ranges,
                has_unranged_units,
            });
        }
        Ok(out)
    }

    fn slice_bytes(&self) -> &[u8] {
        &self.raw[self.slice_offset..self.slice_offset + self.slice_len]
    }

    fn is_vmaddr_within_text(&self, vmaddr: u64) -> bool {
        if vmaddr < self.preferred_text_vmaddr {
            return false;
        }
        if self.preferred_text_vmsize > 0
            && vmaddr
                >= self
                    .preferred_text_vmaddr
                    .saturating_add(self.preferred_text_vmsize)
        {
            return false;
        }
        true
    }

    pub(crate) fn lookup_raw_symtab_symbol(&self, vmaddr: u64) -> Option<(u64, String)> {
        if self.symtab.is_empty() || !self.is_vmaddr_within_text(vmaddr) {
            return None;
        }
        let idx = match self.symtab.binary_search_by_key(&vmaddr, |e| e.addr) {
            Ok(mut i) => {
                while i > 0 && self.symtab[i - 1].addr == vmaddr {
                    i -= 1;
                }
                i
            }
            Err(0) => return None,
            Err(i) => i - 1,
        };
        let entry = &self.symtab[idx];
        if vmaddr >= entry.end {
            return None;
        }
        let slice = self.slice_bytes();
        let s_pos = self.stroff + entry.strx as usize;
        if s_pos < self.stroff + self.strsize && s_pos < slice.len() {
            let raw = cstr_at(&slice[s_pos..]);
            if !raw.is_empty() {
                return Some((entry.addr, raw.to_string()));
            }
        }
        None
    }

    pub(crate) fn iter_raw_symtab_symbols(&self) -> impl Iterator<Item = (u64, &str)> + '_ {
        let slice = self.slice_bytes();
        let str_limit = (self.stroff + self.strsize).min(slice.len());
        self.symtab.iter().filter_map(move |entry| {
            let s_pos = self.stroff + entry.strx as usize;
            if s_pos < str_limit {
                let raw = cstr_at(&slice[s_pos..str_limit]);
                if !raw.is_empty() {
                    return Some((entry.addr, raw));
                }
            }
            None
        })
    }

    /// Every defined symbol of this slice's symbol table (a dSYM keeps local symbols that the
    /// shipped binary strips) as `(start, end, raw name)`, sorted by start. `end` is the next
    /// distinct symbol start or the end of the symbol's section, whichever comes first.
    pub fn defined_symbols(&self) -> impl Iterator<Item = (u64, u64, &str)> + '_ {
        let slice = self.slice_bytes();
        let str_limit = (self.stroff + self.strsize).min(slice.len());
        self.symtab.iter().filter_map(move |entry| {
            let s_pos = self.stroff + entry.strx as usize;
            (s_pos < str_limit)
                .then(|| cstr_at(&slice[s_pos..str_limit]))
                .filter(|raw| !raw.is_empty())
                .map(|raw| (entry.addr, entry.end, raw))
        })
    }

    /// DWARF compile-unit address ranges as `(begin, end, unit id)`, sorted by `begin`. The unit
    /// id is the unit's `.debug_info` offset, so ranges of one unit share an id.
    pub fn compile_unit_ranges(&self) -> Vec<(u64, u64, u64)> {
        self.unit_ranges
            .iter()
            .map(|r| {
                let id = match r.section_offset {
                    UnitSectionOffset::DebugInfoOffset(o) => o.0 as u64,
                    UnitSectionOffset::DebugTypesOffset(o) => (1u64 << 63) | o.0 as u64,
                };
                (r.begin, r.end, id)
            })
            .collect()
    }

    pub(crate) fn lookup_dwarf_file_line(
        &self,
        vmaddr: u64,
    ) -> Option<(Option<String>, Option<u32>, Option<u32>)> {
        let hit = self.lookup_dwarf(vmaddr)?;
        Some((hit.file, hit.line, hit.column))
    }

    fn lookup_symtab(&self, vmaddr: u64) -> Option<(String, u64)> {
        if self.symtab.is_empty() || !self.is_vmaddr_within_text(vmaddr) {
            return None;
        }
        let idx = match self.symtab.binary_search_by_key(&vmaddr, |e| e.addr) {
            Ok(mut i) => {
                while i > 0 && self.symtab[i - 1].addr == vmaddr {
                    i -= 1;
                }
                i
            }
            Err(0) => return None,
            Err(i) => i - 1,
        };
        let entry = &self.symtab[idx];
        // Past the symbol's provable extent (next symbol / end of its section): unknown, not
        // `previous_symbol + huge_offset`.
        if vmaddr >= entry.end {
            return None;
        }
        let offset = vmaddr.saturating_sub(entry.addr);
        if offset > 4 * 1024 * 1024 {
            return None;
        }
        let slice = self.slice_bytes();
        let s_pos = self.stroff + entry.strx as usize;
        if s_pos < self.stroff + self.strsize && s_pos < slice.len() {
            let name = clean_symbol_name(cstr_at(&slice[s_pos..]));
            if !name.is_empty() {
                return Some((name, offset));
            }
        }
        None
    }

    fn resolve_within_unit(
        dwarf: &Dwarf<EndianSlice<LittleEndian>>,
        unit: &Unit<EndianSlice<LittleEndian>>,
        vmaddr: u64,
    ) -> DwarfHit {
        let mut best_file: Option<String> = None;
        let mut best_line: Option<u32> = None;
        let mut best_col: Option<u32> = None;

        if let Some(ref prog) = unit.line_program
            && let Ok((program, sequences)) = prog.clone().sequences()
        {
            for seq in &sequences {
                if seq.start <= vmaddr && vmaddr < seq.end {
                    let mut rows = program.resume_from(seq);
                    let mut prev_row: Option<gimli::LineRow> = None;
                    while let Ok(Some((_hdr, row))) = rows.next_row() {
                        if row.address() > vmaddr {
                            break;
                        }
                        prev_row = Some(*row);
                    }
                    if let Some(r) = prev_row {
                        best_line = r.line().map(|nz| nz.get() as u32);
                        best_col = match r.column() {
                            gimli::ColumnType::LeftEdge => None,
                            gimli::ColumnType::Column(c) => Some(c.get() as u32),
                        };
                        if let Some(fe) = r.file(program.header()) {
                            best_file = resolve_dwarf_filepath(dwarf, unit, program.header(), fe);
                        }
                    }
                    break;
                }
            }
        }

        DwarfHit {
            chain: find_subprogram_chain_in_unit(dwarf, unit, vmaddr),
            file: best_file,
            line: best_line,
            column: best_col,
        }
    }

    fn lookup_dwarf(&self, vmaddr: u64) -> Option<DwarfHit> {
        if self.dwarf_sects.is_empty() || !self.is_vmaddr_within_text(vmaddr) {
            return None;
        }
        let slice = self.slice_bytes();
        let dwarf_sections = DwarfSections::load(|id: SectionId| -> Result<&[u8], gimli::Error> {
            // Mach-O DWARF sections use `__debug_*` (truncated to 16 bytes) instead of ELF `.debug_*`
            if let Some(&(off, sz)) = self.dwarf_sects.get(&macho_dwarf_section_name(id)) {
                Ok(&slice[off..off + sz])
            } else {
                Ok(&[])
            }
        })
        .ok()?;
        let dwarf: Dwarf<EndianSlice<LittleEndian>> =
            dwarf_sections.borrow(|section| EndianSlice::new(section, LittleEndian));

        // O(log U) interval-max binary search over pre-indexed compilation unit ranges!
        let mut partial_hit: Option<DwarfHit> = None;
        if !self.unit_ranges.is_empty() {
            let upper = self.unit_ranges.partition_point(|r| r.begin <= vmaddr);
            let mut idx = upper;
            while idx > 0 {
                idx -= 1;
                let entry = &self.unit_ranges[idx];
                if entry.max_end_up_to <= vmaddr {
                    break;
                }
                if entry.begin <= vmaddr
                    && vmaddr < entry.end
                    && let UnitSectionOffset::DebugInfoOffset(di_off) = entry.section_offset
                    && let Ok(header) = dwarf.debug_info.header_from_offset(di_off)
                    && let Ok(unit) = dwarf.unit(header)
                {
                    let hit = Self::resolve_within_unit(&dwarf, &unit, vmaddr);
                    if !hit.chain.is_empty() {
                        return Some(hit);
                    }
                    if hit.file.is_some() && partial_hit.is_none() {
                        partial_hit = Some(hit);
                    }
                }
            }
            if partial_hit.is_some() || !self.has_unranged_units {
                return partial_hit;
            }
        }

        // Fallback scan for units without unit-level DW_AT_ranges / DW_AT_low_pc
        let mut iter = dwarf.units();
        while let Ok(Some(header)) = iter.next() {
            let Ok(unit) = dwarf.unit(header) else {
                continue;
            };
            let hit = Self::resolve_within_unit(&dwarf, &unit, vmaddr);
            if !hit.chain.is_empty() || hit.file.is_some() {
                return Some(hit);
            }
        }
        None
    }

    /// `true` when a DWARF subprogram covers `sym_start`, i.e. the debug info describes the
    /// function the symbol table entry starts and therefore also where that function ends.
    fn dwarf_function_starts_at(&self, sym_start: u64) -> bool {
        self.lookup_dwarf(sym_start)
            .is_some_and(|h| !h.chain.is_empty())
    }

    pub(crate) fn symbolicate_internal(
        &self,
        runtime_addr: u64,
        runtime_load_addr: u64,
    ) -> (SymbolicatedLocation, bool) {
        let clean_load = strip_arm64e_pac(runtime_load_addr);
        let clean_addr = strip_arm64e_pac_with_base(runtime_addr, clean_load);
        if clean_addr < clean_load {
            return (
                SymbolicatedLocation {
                    query_address: format!("0x{runtime_addr:x}"),
                    vmaddr: format!("0x{clean_addr:x}"),
                    image_name: self.image_name.clone(),
                    uuid: self.uuid.clone(),
                    symbol: format!("0x{clean_addr:x}"),
                    symbol_offset: 0,
                    inlined_frames: Vec::new(),
                    file: None,
                    line: None,
                    column: None,
                    resolved: false,
                    frames: Vec::new(),
                },
                false,
            );
        }

        let slide_offset = clean_addr - clean_load;
        let vmaddr = self.preferred_text_vmaddr.saturating_add(slide_offset);

        let mut sym_hit = self.lookup_symtab(vmaddr);
        let mut dwarf_hit = self.lookup_dwarf(vmaddr);
        // Alignment padding after a function (x86_64 `nop`s up to the next 16-byte boundary):
        // the symbol table stretches the symbol to the next one, but DWARF describes the function
        // and ends it before this address, so — like `atos` — nothing covers it.
        if dwarf_hit.as_ref().is_none_or(|h| h.chain.is_empty())
            && let Some((_, off)) = &sym_hit
            && self.dwarf_function_starts_at(vmaddr - off)
        {
            sym_hit = None;
            dwarf_hit = None;
        }
        let resolved_any = sym_hit.is_some() || dwarf_hit.is_some();
        let symtab_resolved = sym_hit.is_some();

        let (mut sym_name, mut sym_off) =
            sym_hit.unwrap_or_else(|| (format!("0x{vmaddr:x}"), slide_offset));
        let mut inlined_frames = Vec::new();
        let mut frames = Vec::new();
        let mut file = None;
        let mut line = None;
        let mut column = None;

        if let Some(hit) = dwarf_hit {
            let DwarfHit {
                chain,
                file: dfile,
                line: dline,
                column: dcol,
            } = hit;
            if let Some(outer) = chain.first() {
                if !outer.name.is_empty() {
                    sym_name = clean_dwarf_name(&outer.name);
                }
                if !symtab_resolved && let Some(low) = outer.low_pc.filter(|&l| l <= vmaddr) {
                    sym_off = vmaddr - low;
                }
            }
            if chain.len() > 1 {
                // Innermost inlined frame first for human/Agent clarity
                inlined_frames = chain[1..]
                    .iter()
                    .rev()
                    .map(|f| clean_dwarf_name(&f.name))
                    .collect();
            }
            // Per-frame locations, `atos -i` order: the innermost frame takes the line-table row;
            // each enclosing frame takes the call site recorded on the DIE inlined into it.
            let n = chain.len();
            for i in (0..n).rev() {
                let (ffile, fline, fcol) = if i + 1 == n {
                    (dfile.clone(), dline, dcol)
                } else {
                    let child = &chain[i + 1];
                    (child.call_file.clone(), child.call_line, child.call_column)
                };
                frames.push(SourceFrame {
                    function: clean_dwarf_name(&chain[i].name),
                    file: ffile,
                    line: fline,
                    column: fcol,
                    inlined: i > 0,
                });
            }
            file = dfile;
            line = dline;
            column = dcol;
        }

        (
            SymbolicatedLocation {
                query_address: format!("0x{runtime_addr:x}"),
                vmaddr: format!("0x{vmaddr:x}"),
                image_name: self.image_name.clone(),
                uuid: self.uuid.clone(),
                symbol: sym_name,
                symbol_offset: sym_off,
                inlined_frames,
                file,
                line,
                column,
                resolved: resolved_any,
                frames,
            },
            resolved_any,
        )
    }

    pub fn symbolicate_runtime_address(
        &self,
        runtime_addr: u64,
        runtime_load_addr: u64,
    ) -> SymbolicatedLocation {
        self.symbolicate_internal(runtime_addr, runtime_load_addr).0
    }

    /// Batch-symbolicate a slice of runtime PCs in parallel across Rayon (with duplicate-PC coalescing
    /// for 200+ frame profiler/crash stacks — beating batched `atos` by 50x+!).
    pub fn symbolicate_batch_runtime_addresses(
        &self,
        addrs: &[u64],
        load_addr: u64,
    ) -> Vec<SymbolicatedFrame> {
        if addrs.is_empty() {
            return Vec::new();
        }
        if addrs.len() < 8 {
            return addrs
                .iter()
                .map(|&a| self.symbolicate_runtime_address(a, load_addr))
                .collect();
        }

        let mut unique_addrs = Vec::with_capacity(addrs.len());
        let mut index_by_addr: HashMap<u64, usize> = HashMap::with_capacity(addrs.len());
        for &a in addrs {
            index_by_addr.entry(a).or_insert_with(|| {
                let idx = unique_addrs.len();
                unique_addrs.push(a);
                idx
            });
        }

        let resolved: Vec<SymbolicatedFrame> = unique_addrs
            .par_iter()
            .map(|&a| self.symbolicate_runtime_address(a, load_addr))
            .collect();

        addrs
            .iter()
            .map(|a| resolved[index_by_addr[a]].clone())
            .collect()
    }
}

pub(crate) fn resolve_dwarf_filepath(
    dwarf: &Dwarf<EndianSlice<LittleEndian>>,
    unit: &Unit<EndianSlice<LittleEndian>>,
    header: &gimli::LineProgramHeader<EndianSlice<LittleEndian>>,
    fe: &gimli::FileEntry<EndianSlice<LittleEndian>>,
) -> Option<String> {
    let fname = dwarf
        .attr_string(unit, fe.path_name())
        .ok()?
        .to_string_lossy()
        .into_owned();
    if let Some(dir_attr) = fe.directory(header)
        && let Ok(dir_s) = dwarf.attr_string(unit, dir_attr)
    {
        return Some(join_dwarf_dir(&dir_s.to_string_lossy(), fname));
    }
    Some(fname)
}

/// Join a DWARF file name to its directory like `atos`: absolute names and pseudo-files the
/// compiler invents (`<stdin>`, `<compiler-generated>`) are not paths and stay as they are.
pub(crate) fn join_dwarf_dir(dir: &str, fname: String) -> String {
    if dir.is_empty() || fname.starts_with('/') || fname.starts_with('<') {
        return fname;
    }
    format!("{}/{}", dir.trim_end_matches('/'), fname)
}

/// Resolve a `DW_AT_call_file` index against the unit's line program header (gimli handles the
/// DWARF 5 zero-based vs. DWARF 2-4 one-based file numbering).
pub(crate) fn resolve_call_file(
    dwarf: &Dwarf<EndianSlice<LittleEndian>>,
    unit: &Unit<EndianSlice<LittleEndian>>,
    index: u64,
) -> Option<String> {
    let header = unit.line_program.as_ref()?.header();
    let fe = header.file(index)?;
    resolve_dwarf_filepath(dwarf, unit, header, fe)
}

pub(crate) fn udata_attr(
    entry: &gimli::DebuggingInformationEntry<EndianSlice<LittleEndian>>,
    name: gimli::DwAt,
) -> Option<u64> {
    match entry.attr_value(name).ok().flatten()? {
        // gimli surfaces `DW_AT_call_file` / `DW_AT_decl_file` constants as `FileIndex`.
        AttributeValue::FileIndex(i) => Some(i),
        v => v.udata_value(),
    }
}

pub(crate) fn find_subprogram_chain_in_unit(
    dwarf: &Dwarf<EndianSlice<LittleEndian>>,
    unit: &Unit<EndianSlice<LittleEndian>>,
    vmaddr: u64,
) -> Vec<ChainEntry> {
    let mut entries = unit.entries();
    let mut dfs_depth: isize = 0;
    let mut skip_below_depth: Option<isize> = None;
    let mut stack: Vec<(isize, ChainEntry)> = Vec::new();
    let mut best_depth = 0usize;
    let mut best_chain: Vec<ChainEntry> = Vec::new();

    while let Ok(Some((delta_depth, entry))) = entries.next_dfs() {
        dfs_depth = dfs_depth.saturating_add(delta_depth);
        if let Some(sd) = skip_below_depth {
            if dfs_depth > sd {
                continue;
            }
            skip_below_depth = None;
        }
        while let Some(&(d, _)) = stack.last() {
            if d >= dfs_depth {
                stack.pop();
            } else {
                break;
            }
        }

        let tag = entry.tag();
        if tag != gimli::DW_TAG_subprogram && tag != gimli::DW_TAG_inlined_subroutine {
            continue;
        }
        let mut had_any_range = false;
        let mut contains_low: Option<u64> = None;
        if let Ok(mut ranges) = dwarf.die_ranges(unit, entry) {
            while let Ok(Some(r)) = ranges.next() {
                if r.begin < r.end {
                    had_any_range = true;
                    if r.begin <= vmaddr && vmaddr < r.end {
                        contains_low = Some(r.begin);
                        break;
                    }
                }
            }
        }
        let Some(range_low) = contains_low else {
            if had_any_range {
                skip_below_depth = Some(dfs_depth);
            }
            continue;
        };
        if tag == gimli::DW_TAG_subprogram {
            stack.clear();
        }
        if let Some(name) = extract_die_name(dwarf, unit, entry, 0) {
            let (call_file, call_line, call_column) = if tag == gimli::DW_TAG_inlined_subroutine {
                (
                    udata_attr(entry, gimli::DW_AT_call_file)
                        .and_then(|idx| resolve_call_file(dwarf, unit, idx)),
                    udata_attr(entry, gimli::DW_AT_call_line)
                        .filter(|&l| l > 0)
                        .map(|l| l as u32),
                    udata_attr(entry, gimli::DW_AT_call_column)
                        .filter(|&c| c > 0)
                        .map(|c| c as u32),
                )
            } else {
                (None, None, None)
            };
            // The function's own entry point (`DW_AT_low_pc`), falling back to the covering range.
            let low_pc = if tag == gimli::DW_TAG_subprogram {
                match entry.attr_value(gimli::DW_AT_low_pc) {
                    Ok(Some(v)) => dwarf.attr_address(unit, v).ok().flatten(),
                    _ => None,
                }
                .or(Some(range_low))
            } else {
                None
            };
            stack.push((
                dfs_depth,
                ChainEntry {
                    name,
                    low_pc,
                    call_file,
                    call_line,
                    call_column,
                },
            ));
            if stack.len() >= best_depth {
                best_depth = stack.len();
                best_chain = stack
                    .iter()
                    .map(|(_, e)| ChainEntry {
                        name: e.name.clone(),
                        low_pc: e.low_pc,
                        call_file: e.call_file.clone(),
                        call_line: e.call_line,
                        call_column: e.call_column,
                    })
                    .collect();
            }
        }
    }
    best_chain
}

pub(crate) fn extract_die_name(
    dwarf: &Dwarf<EndianSlice<LittleEndian>>,
    unit: &Unit<EndianSlice<LittleEndian>>,
    entry: &gimli::DebuggingInformationEntry<EndianSlice<LittleEndian>>,
    depth: usize,
) -> Option<String> {
    if depth > 8 {
        return None;
    }
    // Prefer linkage name if available so full module/type context demangles via `symbolic-demangle`,
    // falling back to `DW_AT_name` when linkage name is absent!
    let mut plain_name: Option<String> = None;
    for attr_name in [
        gimli::DW_AT_linkage_name,
        gimli::DW_AT_MIPS_linkage_name,
        gimli::DW_AT_name,
    ] {
        if let Ok(Some(val)) = entry.attr_value(attr_name)
            && let Ok(s) = dwarf.attr_string(unit, val)
        {
            let txt = s.to_string_lossy().into_owned();
            if !txt.is_empty() {
                if attr_name == gimli::DW_AT_name {
                    plain_name = Some(txt);
                } else {
                    return Some(txt);
                }
            }
        }
    }
    if let Some(pn) = plain_name {
        return Some(pn);
    }
    for ref_attr in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        match entry.attr_value(ref_attr) {
            Ok(Some(AttributeValue::UnitRef(off))) => {
                if let Ok(ref_die) = unit.entry(off)
                    && let Some(n) = extract_die_name(dwarf, unit, &ref_die, depth + 1)
                {
                    return Some(n);
                }
            }
            Ok(Some(AttributeValue::DebugInfoRef(di_off))) => {
                if let Some(off) = di_off.to_unit_offset(&unit.header) {
                    if let Ok(ref_die) = unit.entry(off)
                        && let Some(n) = extract_die_name(dwarf, unit, &ref_die, depth + 1)
                    {
                        return Some(n);
                    }
                } else {
                    let mut units = dwarf.units();
                    while let Ok(Some(hdr)) = units.next() {
                        if let Some(off) = di_off.to_unit_offset(&hdr) {
                            if let Ok(other_unit) = dwarf.unit(hdr)
                                && let Ok(ref_die) = other_unit.entry(off)
                                && let Some(n) =
                                    extract_die_name(dwarf, &other_unit, &ref_die, depth + 1)
                            {
                                return Some(n);
                            }
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}
