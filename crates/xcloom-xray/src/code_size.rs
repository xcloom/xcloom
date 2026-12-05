//! Per-function and per-module size attribution for one Mach-O binary without a LinkMap.
//!
//! Function boundaries come from `LC_FUNCTION_STARTS`, which lists every function the linker
//! emitted, including the local ones a Release build strips from the symbol table. A function's
//! size is the distance to the next function start (or the end of its section). Measuring to the
//! next *symbol* instead is wrong once local symbols are stripped: a global symbol then absorbs
//! every unnamed function behind it, often from other modules.
//!
//! Names come from the binary's symbol table and, when a matching dSYM is available, from the
//! dSYM's full symbol table. Modules come from DWARF when a dSYM is available: all functions of
//! one compile unit (one source file) belong to one module, chosen by a vote over the Swift
//! module names mangled into the unit's function names. This matches what a LinkMap reports,
//! where code is charged to the object file that emitted it, so a generic specialization lands
//! in the module that instantiated it. Without a dSYM a function is attributed only when its
//! own symbol names a Swift module; everything else is reported as unattributed.
//!
//! Data sections have no equivalent of `LC_FUNCTION_STARTS`. They are sized symbol to symbol
//! only when the symbol table still has local symbols (a dSYM or an unstripped binary).

use crate::reachability::decode_function_starts;
use crate::symbols::{
    demangle_symbol, is_swift_mangled_metadata_raw, select_preferred_macho_slice_64,
    swift_leading_identifiers, swift_module_of, SymbolAttributionSummary,
    MAX_RETAINED_SYMBOL_DIFF_ENTRIES,
};
use std::collections::{HashMap, HashSet};
pub use xcloom_sym::DsymIndex;
use xcloom_sym::LoadedDsymSlice;

const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_FUNCTION_STARTS: u32 = 0x26;

/// `source` of a summary built from `LC_FUNCTION_STARTS` and the binary's own symbol table.
pub const SOURCE_FUNCTION_STARTS: &str = "function-starts";
/// `source` of a summary built from `LC_FUNCTION_STARTS` plus a matching dSYM.
pub const SOURCE_FUNCTION_STARTS_DSYM: &str = "function-starts+dsym";
/// Module label for ObjC method symbols (`-[Class sel]`), which carry no module name.
const OBJC_MODULE: &str = "Objective-C";

#[derive(Debug, Clone, Copy)]
struct Section {
    addr: u64,
    end: u64,
}

/// Load-command facts of one 64-bit Mach-O slice that size attribution needs.
#[derive(Debug, Default)]
pub struct BinaryLayout {
    /// `LC_UUID`, uppercase and hyphenated.
    pub uuid: Option<String>,
    sections: Vec<Section>,
    /// Sorted, deduplicated function start addresses.
    function_starts: Vec<u64>,
    /// Defined section symbols as `(address, raw name, external)`.
    symbols: Vec<(u64, String, bool)>,
}

/// Names and DWARF compile units from the dSYM that matches a binary's UUID.
#[derive(Debug, Default, Clone)]
pub struct DsymFacts {
    /// Path of the dSYM the facts were read from.
    pub path: String,
    /// `(address, raw name)` of every defined symbol, local ones included.
    pub symbols: Vec<(u64, String)>,
    /// `(begin, end, unit id)` of every compile-unit range, sorted by `begin`.
    pub units: Vec<(u64, u64, u64)>,
}

impl DsymFacts {
    pub fn from_slice(ds: &LoadedDsymSlice, path: String) -> Self {
        Self {
            path,
            symbols: ds
                .defined_symbols()
                .map(|(addr, _, name)| (addr, name.to_string()))
                .collect(),
            units: ds.compile_unit_ranges(),
        }
    }

    fn unit_at(&self, addr: u64) -> Option<u64> {
        let idx = self.units.partition_point(|u| u.0 <= addr).checked_sub(1)?;
        let (_, end, id) = self.units[idx];
        (addr < end).then_some(id)
    }
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le_u64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn is_assembler_label_symbol(name: &str) -> bool {
    name.is_empty()
        || name.starts_with("ltmp")
        || name.starts_with("Ltmp")
        || name.starts_with("LBB")
        || matches!(
            name,
            "__mh_execute_header" | "__mh_dylib_header" | "__mh_bundle_header" | "___dso_handle"
        )
}

/// Parse sections, `LC_UUID`, `LC_FUNCTION_STARTS` and defined symbols of the preferred 64-bit
/// slice (arm64 first in a fat binary). `None` when the bytes are not a parseable Mach-O.
pub fn parse_binary_layout(raw: &[u8]) -> Option<BinaryLayout> {
    let slice = select_preferred_macho_slice_64(raw)?;
    let ncmds = le_u32(slice, 16)? as usize;
    let mut layout = BinaryLayout::default();
    let mut text_vmaddr = 0u64;
    let mut fn_starts_cmd = None;
    let mut symtab_cmd = None;

    let mut off = 32usize;
    for _ in 0..ncmds {
        let (Some(cmd), Some(cmdsize)) = (le_u32(slice, off), le_u32(slice, off + 4)) else {
            break;
        };
        let cmdsize = cmdsize as usize;
        if cmdsize < 8 || off + cmdsize > slice.len() {
            break;
        }
        match cmd {
            LC_SEGMENT_64 if cmdsize >= 72 => {
                let segname = &slice[off + 8..off + 24];
                if segname.starts_with(b"__TEXT\0") {
                    text_vmaddr = le_u64(slice, off + 24)?;
                }
                let nsects = xcloom_core::macho::checked_segment_nsects(
                    le_u32(slice, off + 64)?,
                    cmdsize,
                    true,
                )?;
                for i in 0..nsects {
                    let sp = off + 72 + i * 80;
                    let addr = le_u64(slice, sp + 32)?;
                    let size = le_u64(slice, sp + 40)?;
                    layout.sections.push(Section {
                        addr,
                        end: addr.saturating_add(size),
                    });
                }
            }
            LC_UUID if cmdsize >= 24 => {
                let b = &slice[off + 8..off + 24];
                layout.uuid = Some(format!(
                    "{}-{}-{}-{}-{}",
                    hex::encode_upper(&b[0..4]),
                    hex::encode_upper(&b[4..6]),
                    hex::encode_upper(&b[6..8]),
                    hex::encode_upper(&b[8..10]),
                    hex::encode_upper(&b[10..16])
                ));
            }
            LC_FUNCTION_STARTS if cmdsize >= 16 => {
                fn_starts_cmd = Some((
                    le_u32(slice, off + 8)? as usize,
                    le_u32(slice, off + 12)? as usize,
                ));
            }
            LC_SYMTAB if cmdsize >= 24 => {
                symtab_cmd = Some((
                    le_u32(slice, off + 8)? as usize,
                    le_u32(slice, off + 12)? as usize,
                    le_u32(slice, off + 16)? as usize,
                    le_u32(slice, off + 20)? as usize,
                ));
            }
            _ => {}
        }
        off += cmdsize;
    }

    if let Some((doff, dsz)) = fn_starts_cmd {
        layout.function_starts = decode_function_starts(slice, doff, dsz, text_vmaddr);
        layout.function_starts.sort_unstable();
        layout.function_starts.dedup();
    }
    if let Some((symoff, nsyms, stroff, strsize)) = symtab_cmd {
        let strtab = slice.get(stroff..stroff.checked_add(strsize)?)?;
        let entries = slice.get(symoff..symoff.checked_add(nsyms.checked_mul(16)?)?)?;
        for e in entries.as_chunks::<16>().0 {
            let strx = le_u32(e, 0)? as usize;
            let (n_type, n_sect) = (e[4], e[5]);
            let n_value = le_u64(e, 8)?;
            let defined_in_section = (n_type & 0xe0) == 0 && (n_type & 0x0e) == 0x0e;
            if !defined_in_section || n_sect == 0 || n_value == 0 || strx >= strtab.len() {
                continue;
            }
            let tail = &strtab[strx..];
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            let name = std::str::from_utf8(&tail[..end]).unwrap_or("");
            if !is_assembler_label_symbol(name) {
                layout
                    .symbols
                    .push((n_value, name.to_string(), n_type & 0x01 != 0));
            }
        }
    }
    Some(layout)
}

/// Reads module names out of symbol names. With a full symbol table the binary's Swift module
/// descriptors (`$s4GRDBMXM`) list the modules that really exist, which rules out associated
/// type names that lead some mangled names.
struct ModuleNamer<'a> {
    known: HashSet<&'a str>,
}

impl<'a> ModuleNamer<'a> {
    fn new(names: impl Iterator<Item = &'a str>) -> Self {
        let known = names
            .filter(|n| n.ends_with("MXM"))
            .filter_map(swift_module_of)
            .collect();
        Self { known }
    }

    fn swift_module(&self, raw: &'a str) -> Option<&'a str> {
        let (first, second) = swift_leading_identifiers(raw)?;
        if self.known.is_empty() || self.known.contains(first) {
            return Some(first);
        }
        second.filter(|s| self.known.contains(s))
    }

    /// Module a symbol name proves on its own: its Swift module, or the ObjC label for
    /// `-[Class sel]` methods. C names prove nothing.
    fn module(&self, raw: &'a str) -> Option<&'a str> {
        let bare = raw.strip_prefix('_').unwrap_or(raw);
        if bare.starts_with("-[") || bare.starts_with("+[") {
            return Some(OBJC_MODULE);
        }
        self.swift_module(raw)
    }
}

/// One sized range: a function, or a data symbol when data can be sized.
struct Piece<'a> {
    bytes: u64,
    name: Option<&'a str>,
    unit: Option<u64>,
}

/// Size every function (and, with a full symbol table, every data symbol) of a binary and
/// attribute it to a module, using the dSYM in `dsyms` whose UUID matches the binary. `None`
/// when the bytes are not a Mach-O or it has neither function starts nor symbols.
pub fn attribute_macho_code(
    raw: &[u8],
    dsyms: &DsymIndex,
    top_n: usize,
) -> Option<SymbolAttributionSummary> {
    let layout = parse_binary_layout(raw)?;
    let facts = layout.uuid.as_deref().and_then(|uuid| {
        let slice = dsyms.get_by_uuid(uuid)?;
        let path = dsyms.path_for_uuid(uuid)?.display().to_string();
        Some(DsymFacts::from_slice(&slice, path))
    });
    attribute_layout(&layout, facts.as_ref(), top_n)
}

/// Function names from the dSYM that matches the binary in `raw`: its symbol table, which keeps
/// the local symbols stripping removed from the binary, keyed by start address. Empty when no
/// dSYM in `dsyms` matches. Names are raw (mangled); `symbols::demangle_symbol` renders them.
pub fn dsym_symbol_names(raw: &[u8], dsyms: &DsymIndex) -> HashMap<u64, String> {
    let Some(ds) = parse_binary_layout(raw)
        .and_then(|l| l.uuid)
        .and_then(|uuid| dsyms.get_by_uuid(&uuid))
    else {
        return HashMap::new();
    };
    let mut names = HashMap::new();
    for (addr, _, name) in ds.defined_symbols() {
        if !is_assembler_label_symbol(name) {
            names.entry(addr).or_insert_with(|| name.to_string());
        }
    }
    names
}

fn collect_pieces<'a>(
    layout: &'a BinaryLayout,
    dsym: Option<&'a DsymFacts>,
) -> (Vec<Piece<'a>>, bool) {
    let mut names: HashMap<u64, &str> = HashMap::new();
    for (addr, name) in dsym.map(|d| d.symbols.as_slice()).unwrap_or_default() {
        if !is_assembler_label_symbol(name) {
            names.entry(*addr).or_insert(name.as_str());
        }
    }
    for (addr, name, _) in &layout.symbols {
        names.entry(*addr).or_insert(name.as_str());
    }
    let mut symbol_addrs: Vec<u64> = names.keys().copied().collect();
    symbol_addrs.sort_unstable();
    // Local symbols left in the binary, or a dSYM, mean every data symbol has a name, so the
    // distance to the next symbol is a real size.
    let full_symtab = dsym.is_some() || layout.symbols.iter().any(|s| !s.2);

    let in_range = |v: &[u64], s: &Section| -> (usize, usize) {
        (
            v.partition_point(|&a| a < s.addr),
            v.partition_point(|&a| a < s.end),
        )
    };
    let mut pieces = Vec::new();
    for sect in &layout.sections {
        let (lo, hi) = in_range(&layout.function_starts, sect);
        let starts: &[u64] = if lo < hi {
            &layout.function_starts[lo..hi]
        } else if full_symtab {
            let (lo, hi) = in_range(&symbol_addrs, sect);
            &symbol_addrs[lo..hi]
        } else {
            &[]
        };
        for (i, &addr) in starts.iter().enumerate() {
            let next = starts.get(i + 1).copied().unwrap_or(sect.end);
            if next <= addr {
                continue;
            }
            pieces.push(Piece {
                bytes: next - addr,
                name: names.get(&addr).copied(),
                unit: dsym.and_then(|d| d.unit_at(addr)),
            });
        }
    }
    (pieces, full_symtab)
}

/// Module of each compile unit: the Swift module most of its named functions mangle in
/// (ties broken by bytes, then name).
fn vote_unit_modules<'a>(pieces: &[Piece<'a>], namer: &ModuleNamer<'a>) -> HashMap<u64, &'a str> {
    let mut votes: HashMap<u64, HashMap<&'a str, (usize, u64)>> = HashMap::new();
    for p in pieces {
        let module = p.name.and_then(|n| namer.swift_module(n));
        if let (Some(unit), Some(m)) = (p.unit, module) {
            let v = votes.entry(unit).or_default().entry(m).or_default();
            v.0 += 1;
            v.1 += p.bytes;
        }
    }
    votes
        .into_iter()
        .filter_map(|(unit, mods)| {
            mods.into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(m, _)| (unit, m))
        })
        .collect()
}

fn attribute_layout(
    layout: &BinaryLayout,
    dsym: Option<&DsymFacts>,
    top_n: usize,
) -> Option<SymbolAttributionSummary> {
    let (pieces, full_symtab) = collect_pieces(layout, dsym);
    if pieces.is_empty() {
        return None;
    }
    let namer = ModuleNamer::new(pieces.iter().filter_map(|p| p.name));
    let unit_modules = vote_unit_modules(&pieces, &namer);

    let mut mod_totals: HashMap<&str, (u64, usize)> = HashMap::new();
    let mut sym_totals: HashMap<&str, (u64, Option<&str>)> = HashMap::new();
    let (mut attributed, mut unattributed, mut swift_meta) = (0u64, 0u64, 0u64);
    for p in &pieces {
        let module = p
            .unit
            .and_then(|u| unit_modules.get(&u).copied())
            .or_else(|| p.name.and_then(|n| namer.module(n)));
        match module {
            Some(m) => {
                let e = mod_totals.entry(m).or_default();
                e.0 += p.bytes;
                e.1 += 1;
                attributed += p.bytes;
            }
            None => unattributed += p.bytes,
        }
        if let Some(name) = p.name {
            if is_swift_mangled_metadata_raw(name) {
                swift_meta += p.bytes;
            }
            let e = sym_totals.entry(name).or_insert((0, module));
            e.0 += p.bytes;
        }
    }

    let mut sized: Vec<(&str, u64, Option<&str>)> = sym_totals
        .into_iter()
        .map(|(s, (b, m))| (s, b, m))
        .collect();
    sized.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    sized.truncate(MAX_RETAINED_SYMBOL_DIFF_ENTRIES.max(top_n));
    let source = if dsym.is_some() {
        SOURCE_FUNCTION_STARTS_DSYM
    } else {
        SOURCE_FUNCTION_STARTS
    };
    let mut summary =
        SymbolAttributionSummary::with_totals(source, attributed, unattributed, swift_meta);
    summary.dsym_paths = dsym.map(|d| vec![d.path.clone()]).unwrap_or_default();
    summary.data_unsized_reason = (!full_symtab).then(|| match layout.uuid.as_deref() {
        Some(uuid) => format!(
            "data sections not sized: local symbols are stripped and no loaded dSYM has UUID {uuid}"
        ),
        None => "data sections not sized: local symbols are stripped and the binary has no UUID to match a dSYM".to_string(),
    });
    for (raw, bytes, module) in sized {
        let module = module
            .unwrap_or(crate::symbols::UNATTRIBUTED_MODULE)
            .to_string();
        let dem = demangle_symbol(raw);
        summary.insert_symbol(dem, module, bytes);
    }
    for (module, (bytes, count)) in mod_totals {
        summary.insert_module(module.to_string(), bytes, count);
    }
    summary.rebuild_tops(top_n);
    Some(summary)
}

#[cfg(test)]
#[path = "code_size_tests.rs"]
mod tests;
