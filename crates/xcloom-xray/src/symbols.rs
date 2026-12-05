use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

pub(crate) const MAX_RETAINED_SYMBOL_DIFF_ENTRIES: usize = 8_192;

/// Module label for bytes whose module could not be determined.
pub const UNATTRIBUTED_MODULE: &str = "unattributed";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleSizeEntry {
    pub module: String,
    pub bytes: u64,
    pub symbol_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolSizeEntry {
    pub symbol: String,
    pub module: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SymbolAttributionSummary {
    pub source: String,
    /// Bytes charged to a named module.
    pub total_attributed_bytes: u64,
    /// Sized bytes whose module could not be determined (no symbol name or DWARF unit).
    #[serde(default)]
    pub unattributed_bytes: u64,
    pub swift_witness_and_metadata_bytes: u64,
    /// dSYMs whose symbols and DWARF units were used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dsym_paths: Vec<String>,
    /// Why data sections were left out of the totals, when they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_unsized_reason: Option<String>,
    pub top_modules: Vec<ModuleSizeEntry>,
    pub top_symbols: Vec<SymbolSizeEntry>,
    /// Full module byte map retained across Baseline vs Candidate PR diffs!
    #[serde(default)]
    pub module_bytes: BTreeMap<String, u64>,
    /// Retained demangled symbol byte map (up to top 8,192 symbols) for exact symbol-level PR diffs!
    #[serde(default, skip_serializing)]
    pub symbol_bytes: BTreeMap<String, u64>,
    #[serde(default, skip_serializing)]
    module_symbol_counts: HashMap<String, usize>,
    #[serde(default, skip_serializing)]
    symbol_modules: HashMap<String, String>,
}

impl SymbolAttributionSummary {
    /// Merge another binary's symbol attribution into this summary (for multi-framework `.app`/`.ipa` bundles).
    pub fn merge(&mut self, other: SymbolAttributionSummary, top_n: usize) {
        if self.source.is_empty() || other.source == "xcode-linkmap" {
            self.source = other.source;
        } else if !self.source.split(", ").any(|s| s == other.source) {
            self.source = format!("{}, {}", self.source, other.source);
        }
        self.total_attributed_bytes = self
            .total_attributed_bytes
            .saturating_add(other.total_attributed_bytes);
        self.unattributed_bytes = self
            .unattributed_bytes
            .saturating_add(other.unattributed_bytes);
        self.dsym_paths.extend(other.dsym_paths);
        self.data_unsized_reason =
            match (self.data_unsized_reason.take(), other.data_unsized_reason) {
                (Some(a), Some(b)) if a != b => Some(format!("{a}; {b}")),
                (a, b) => a.or(b),
            };
        self.swift_witness_and_metadata_bytes = self
            .swift_witness_and_metadata_bytes
            .saturating_add(other.swift_witness_and_metadata_bytes);

        if !other.module_bytes.is_empty() {
            for (m, b) in other.module_bytes {
                *self.module_bytes.entry(m).or_insert(0) += b;
            }
            for (m, c) in other.module_symbol_counts {
                *self.module_symbol_counts.entry(m).or_insert(0) += c;
            }
        } else {
            for m in other.top_modules {
                *self.module_bytes.entry(m.module.clone()).or_insert(0) += m.bytes;
                *self.module_symbol_counts.entry(m.module).or_insert(0) += m.symbol_count;
            }
        }

        if !other.symbol_bytes.is_empty() {
            for (s, b) in other.symbol_bytes {
                *self.symbol_bytes.entry(s).or_insert(0) += b;
            }
            for (s, m) in other.symbol_modules {
                self.symbol_modules.entry(s).or_insert(m);
            }
        } else {
            for s in other.top_symbols {
                *self.symbol_bytes.entry(s.symbol.clone()).or_insert(0) += s.bytes;
                self.symbol_modules.entry(s.symbol).or_insert(s.module);
            }
        }

        // Cap symbol_bytes if merging many large frameworks
        if self.symbol_bytes.len() > MAX_RETAINED_SYMBOL_DIFF_ENTRIES {
            let mut all_syms: Vec<(String, u64)> =
                std::mem::take(&mut self.symbol_bytes).into_iter().collect();
            all_syms.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            all_syms.truncate(MAX_RETAINED_SYMBOL_DIFF_ENTRIES);
            self.symbol_bytes = all_syms.into_iter().collect();
        }

        self.rebuild_tops(top_n);
    }

    pub fn effective_module_bytes(&self) -> BTreeMap<String, u64> {
        if !self.module_bytes.is_empty() {
            return self.module_bytes.clone();
        }
        let mut out = BTreeMap::new();
        for m in &self.top_modules {
            *out.entry(m.module.clone()).or_insert(0) += m.bytes;
        }
        out
    }

    pub fn effective_symbol_bytes(&self) -> BTreeMap<String, u64> {
        if !self.symbol_bytes.is_empty() {
            return self.symbol_bytes.clone();
        }
        let mut out = BTreeMap::new();
        for s in &self.top_symbols {
            *out.entry(s.symbol.clone()).or_insert(0) += s.bytes;
        }
        out
    }

    /// Empty summary with its totals set; fill it with `insert_*` and `rebuild_tops`.
    pub(crate) fn with_totals(
        source: &str,
        attributed: u64,
        unattributed: u64,
        swift_meta: u64,
    ) -> Self {
        Self {
            source: source.to_string(),
            total_attributed_bytes: attributed,
            unattributed_bytes: unattributed,
            swift_witness_and_metadata_bytes: swift_meta,
            ..Self::default()
        }
    }

    /// Add bytes for one (demangled) symbol; the first module recorded for a symbol wins.
    pub(crate) fn insert_symbol(&mut self, symbol: String, module: String, bytes: u64) {
        *self.symbol_bytes.entry(symbol.clone()).or_insert(0) += bytes;
        self.symbol_modules.entry(symbol).or_insert(module);
    }

    pub(crate) fn insert_module(&mut self, module: String, bytes: u64, symbol_count: usize) {
        *self.module_bytes.entry(module.clone()).or_insert(0) += bytes;
        *self.module_symbol_counts.entry(module).or_insert(0) += symbol_count;
    }

    /// Recompute `top_modules` / `top_symbols` from the full maps.
    pub(crate) fn rebuild_tops(&mut self, top_n: usize) {
        let mut mods: Vec<ModuleSizeEntry> = self
            .module_bytes
            .iter()
            .map(|(m, &b)| ModuleSizeEntry {
                module: m.clone(),
                bytes: b,
                symbol_count: self.module_symbol_counts.get(m).copied().unwrap_or(1),
            })
            .collect();
        mods.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.module.cmp(&b.module)));
        mods.truncate(top_n);
        self.top_modules = mods;

        let mut syms: Vec<SymbolSizeEntry> = self
            .symbol_bytes
            .iter()
            .map(|(s, &b)| SymbolSizeEntry {
                symbol: s.clone(),
                module: self
                    .symbol_modules
                    .get(s)
                    .cloned()
                    .unwrap_or_else(|| "unknown".into()),
                bytes: b,
            })
            .collect();
        syms.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.symbol.cmp(&b.symbol)));
        syms.truncate(top_n);
        self.top_symbols = syms;
    }
}

pub(crate) fn demangle_symbol(raw: &str) -> String {
    let d = symbolic_demangle::demangle(raw);
    if d != raw {
        return d.into_owned();
    }
    let s = raw.strip_prefix('_').unwrap_or(raw);
    if s != raw {
        let d2 = symbolic_demangle::demangle(s);
        if d2 != s {
            return d2.into_owned();
        }
    }
    s.to_string()
}

fn is_swift_witness_or_metadata(demangled: &str) -> bool {
    demangled.contains("protocol witness table")
        || demangled.contains("type metadata")
        || demangled.contains("nominal type descriptor")
        || demangled.contains("protocol conformance descriptor")
        || demangled.contains("reflection metadata")
}

pub(crate) fn is_swift_mangled_metadata_raw(sname: &str) -> bool {
    let bare = sname.strip_prefix('_').unwrap_or(sname);
    (bare.starts_with("$s") || bare.starts_with("$S"))
        && (bare.ends_with("WP")
            || bare.ends_with("Mc")
            || bare.ends_with("Mn")
            || bare.ends_with("Mf")
            || bare.ends_with("Ma")
            || bare.ends_with("Mr")
            || bare.ends_with("Wl")
            || bare.ends_with('N')
            || bare.contains("WV"))
}

/// Extract clean Swift/C/Archive module name from an Xcode LinkMap `# Object Files:` path:
/// e.g. `/DerivedData/.../Sentry.build/Objects-normal/arm64/SentryClient.o` -> `Sentry`
/// e.g. `/path/libWebRTC.a(peer_connection.o)` -> `libWebRTC.a`
fn module_from_object_path(obj_path: &str) -> String {
    let trimmed = obj_path.trim();
    if trimmed == "linker synthesized" || trimmed.is_empty() {
        return "linker-synthesized".into();
    }
    if let Some((before_paren, _)) = trimmed.rsplit_once('(') {
        let archive_name = before_paren.rsplit('/').next().unwrap_or(before_paren);
        if !archive_name.is_empty() {
            return archive_name.to_string();
        }
    }
    for seg in trimmed.split('/').rev() {
        if let Some(stem) = seg.strip_suffix(".build")
            && !stem.is_empty()
        {
            return stem.to_string();
        }
        if let Some(stem) = seg.strip_suffix(".framework")
            && !stem.is_empty()
        {
            return stem.to_string();
        }
    }
    let fname = trimmed.rsplit('/').next().unwrap_or(trimmed);
    fname.strip_suffix(".o").unwrap_or(fname).to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkMapSectionRef<'a> {
    pub address: u64,
    pub size: u64,
    pub segment: &'a str,
    pub section: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkMapSymbolRef<'a> {
    pub address: u64,
    pub size: u64,
    pub file_index: u32,
    pub name: &'a str,
}

#[derive(Debug, Default)]
pub(crate) struct ParsedLinkMapRef<'a> {
    pub path: Option<&'a str>,
    pub arch: Option<&'a str>,
    pub object_files: HashMap<u32, &'a str>,
    pub sections: Vec<LinkMapSectionRef<'a>>,
    pub symbols: Vec<LinkMapSymbolRef<'a>>,
}

fn parse_linkmap_hex_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(hex, 16).ok()
}

/// Zero-copy parser for Apple `ld64` / `ld_prime` `-map` LinkMap files.
///
/// Shared by both [`parse_xcode_linkmap`] and `order_verify` so LinkMap parsing lives in one place.
pub(crate) fn parse_xcode_linkmap_ref<'a>(text: &'a str) -> ParsedLinkMapRef<'a> {
    #[derive(PartialEq, Eq)]
    enum SectionState {
        None,
        ObjectFiles,
        Sections,
        Symbols,
    }

    let mut state = SectionState::None;
    let mut parsed = ParsedLinkMapRef::default();

    for line in text.lines() {
        let l = line.trim_end();
        if l.is_empty() {
            continue;
        }
        if let Some(rest) = l.strip_prefix("# Path:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                parsed.path = Some(trimmed);
            }
            continue;
        } else if let Some(rest) = l.strip_prefix("# Arch:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                parsed.arch = Some(trimmed);
            }
            continue;
        } else if l.starts_with("# Object files:") || l.starts_with("# Object Files:") {
            state = SectionState::ObjectFiles;
            continue;
        } else if l.starts_with("# Sections:") {
            state = SectionState::Sections;
            continue;
        } else if l.starts_with("# Symbols:") {
            state = SectionState::Symbols;
            continue;
        } else if l.starts_with("# Dead Stripped Symbols:") {
            break;
        } else if l.starts_with('#') {
            continue;
        }

        match state {
            SectionState::ObjectFiles => {
                if let Some(rest) = l.trim_start().strip_prefix('[')
                    && let Some((idx_s, path_s)) = rest.split_once(']')
                    && let Ok(idx) = idx_s.trim().parse::<u32>()
                {
                    parsed.object_files.insert(idx, path_s.trim());
                }
            }
            SectionState::Sections => {
                // Format: `0x100004000\t0x00001000\t__TEXT\t__text`
                let mut cols = l.split('\t').map(str::trim).filter(|c| !c.is_empty());
                let Some(addr_s) = cols.next() else { continue };
                let Some(size_s) = cols.next() else { continue };
                let Some(segment) = cols.next() else { continue };
                let Some(section) = cols.next() else { continue };
                let (Some(address), Some(size)) =
                    (parse_linkmap_hex_u64(addr_s), parse_linkmap_hex_u64(size_s))
                else {
                    continue;
                };
                parsed.sections.push(LinkMapSectionRef {
                    address,
                    size,
                    segment,
                    section,
                });
            }
            SectionState::Symbols => {
                // Format: `0x100004000\t0x00000240\t[  1] _$s...`
                let mut cols = l.splitn(3, '\t');
                let Some(addr_s) = cols.next() else { continue };
                let Some(size_s) = cols.next() else { continue };
                let Some(tail) = cols.next() else { continue };

                let Some(address) = parse_linkmap_hex_u64(addr_s) else {
                    continue;
                };
                let Some(size) = parse_linkmap_hex_u64(size_s) else {
                    continue;
                };
                if size == 0 {
                    continue;
                }

                let (file_index, name) = if let Some(r) = tail.trim_start().strip_prefix('[') {
                    if let Some((idx_s, sname)) = r.split_once(']') {
                        (idx_s.trim().parse::<u32>().unwrap_or(0), sname.trim())
                    } else {
                        (0, tail.trim())
                    }
                } else {
                    (0, tail.trim())
                };
                if name.is_empty() {
                    continue;
                }

                parsed.symbols.push(LinkMapSymbolRef {
                    address,
                    size,
                    file_index,
                    name,
                });
            }
            SectionState::None => {}
        }
    }

    parsed
}

/// Parse an Xcode `-map` LinkMap file (`# Object Files:`, `# Sections:`, `# Symbols:`) in pure Rust (~10-20 ms),
/// attributing every byte of code & data down to individual modules/libraries and demangled Swift/C++/ObjC symbols!
pub fn parse_xcode_linkmap(text: &str, top_n: usize) -> Result<SymbolAttributionSummary> {
    let parsed = parse_xcode_linkmap_ref(text);
    let obj_modules: HashMap<u32, String> = parsed
        .object_files
        .iter()
        .map(|(&idx, &path)| (idx, module_from_object_path(path)))
        .collect();
    let mut mod_totals: HashMap<String, (u64, usize)> = HashMap::new();
    let mut raw_sym_totals: HashMap<&str, (u64, u32)> = HashMap::new();
    let mut total_bytes = 0u64;
    let mut swift_meta_bytes = 0u64;

    for sym in parsed.symbols {
        let mod_name = obj_modules
            .get(&sym.file_index)
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let entry = mod_totals.entry(mod_name).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(sym.size);
        entry.1 = entry.1.saturating_add(1);
        total_bytes = total_bytes.saturating_add(sym.size);

        if is_swift_mangled_metadata_raw(sym.name) {
            swift_meta_bytes = swift_meta_bytes.saturating_add(sym.size);
        }
        let sym_entry = raw_sym_totals
            .entry(sym.name)
            .or_insert((0, sym.file_index));
        sym_entry.0 = sym_entry.0.saturating_add(sym.size);
    }

    let mut raw_symbols: Vec<(u64, u32, &str)> = raw_sym_totals
        .into_iter()
        .map(|(sname, (sz, fidx))| (sz, fidx, sname))
        .collect();
    raw_symbols.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(b.2)));

    let retain_limit = raw_symbols
        .len()
        .min(MAX_RETAINED_SYMBOL_DIFF_ENTRIES.max(top_n));
    let mut symbol_bytes = BTreeMap::new();
    let mut symbol_modules = HashMap::with_capacity(retain_limit);
    let mut top_symbols = Vec::with_capacity(top_n.min(retain_limit));

    for (idx, (sz, fidx, sname)) in raw_symbols.into_iter().take(retain_limit).enumerate() {
        let dem = demangle_symbol(sname);
        if idx < top_n && is_swift_witness_or_metadata(&dem) && swift_meta_bytes == 0 {
            swift_meta_bytes = swift_meta_bytes.saturating_add(sz);
        }
        let mod_name = obj_modules
            .get(&fidx)
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let sym_total = symbol_bytes.entry(dem.clone()).or_insert(0u64);
        *sym_total = sym_total.saturating_add(sz);
        symbol_modules
            .entry(dem.clone())
            .or_insert_with(|| mod_name.clone());
        if top_symbols.len() < top_n {
            top_symbols.push(SymbolSizeEntry {
                symbol: dem,
                module: mod_name,
                bytes: sz,
            });
        }
    }

    let mut module_bytes = BTreeMap::new();
    let mut module_symbol_counts = HashMap::with_capacity(mod_totals.len());
    let mut top_modules: Vec<ModuleSizeEntry> = Vec::with_capacity(mod_totals.len());
    for (module, (bytes, symbol_count)) in mod_totals {
        module_bytes.insert(module.clone(), bytes);
        module_symbol_counts.insert(module.clone(), symbol_count);
        top_modules.push(ModuleSizeEntry {
            module,
            bytes,
            symbol_count,
        });
    }
    top_modules.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.module.cmp(&b.module)));
    top_modules.truncate(top_n);

    Ok(SymbolAttributionSummary {
        source: "xcode-linkmap".into(),
        total_attributed_bytes: total_bytes,
        swift_witness_and_metadata_bytes: swift_meta_bytes,
        top_modules,
        top_symbols,
        module_bytes,
        symbol_bytes,
        module_symbol_counts,
        symbol_modules,
        ..Default::default()
    })
}

/// Swift module mangled at the start of a Swift 5 symbol (`_$s10HackerNews...` -> `HackerNews`).
/// `None` for non-Swift names and for names that start with a standard substitution (`$sSa`,
/// `$sSo`, `$ss`), whose first identifier is not a module.
pub(crate) fn swift_module_of(raw_sym: &str) -> Option<&str> {
    swift_leading_identifiers(raw_sym).map(|(first, _)| first)
}

/// The first two plain identifiers of a Swift 5 mangled name. Most names start with their
/// module; associated-type entities start with the type name instead
/// (`$s5Value4GRDB...` is `GRDB.<...>.Value`), so callers that know the binary's modules check
/// the second identifier too.
pub(crate) fn swift_leading_identifiers(raw_sym: &str) -> Option<(&str, Option<&str>)> {
    fn ident(s: &str) -> Option<(&str, &str)> {
        if s.starts_with('0') {
            return None;
        }
        let digits = s.bytes().take_while(u8::is_ascii_digit).count();
        let len: usize = s[..digits].parse().ok()?;
        let id = s.get(digits..digits + len)?;
        (len > 0 && len <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .then(|| (id, &s[digits + len..]))
    }
    let s = raw_sym.strip_prefix('_').unwrap_or(raw_sym);
    let rest = s.strip_prefix("$s").or_else(|| s.strip_prefix("$S"))?;
    let (first, tail) = ident(rest)?;
    Some((first, ident(tail).map(|(second, _)| second)))
}

/// Select preferred 64-bit Mach-O slice from raw or Universal/Fat bytes (preferring arm64/arm64e over x86_64).
pub(crate) fn select_preferred_macho_slice_64(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() < 32 {
        return None;
    }
    let magic = u32::from_be_bytes(raw[0..4].try_into().ok()?);
    if magic == 0xcafebabe || magic == 0xbebafeca {
        let be = magic == 0xcafebabe;
        let nfat = if be {
            u32::from_be_bytes(raw[4..8].try_into().ok()?)
        } else {
            u32::from_le_bytes(raw[4..8].try_into().ok()?)
        } as usize;
        if nfat == 0 || nfat > 32 || 8 + nfat * 20 > raw.len() {
            return None;
        }
        let mut best: Option<&[u8]> = None;
        for i in 0..nfat {
            let p = 8 + i * 20;
            let cputype = if be {
                u32::from_be_bytes(raw[p..p + 4].try_into().ok()?)
            } else {
                u32::from_le_bytes(raw[p..p + 4].try_into().ok()?)
            };
            let off = if be {
                u32::from_be_bytes(raw[p + 8..p + 12].try_into().ok()?)
            } else {
                u32::from_le_bytes(raw[p + 8..p + 12].try_into().ok()?)
            } as usize;
            let sz = if be {
                u32::from_be_bytes(raw[p + 12..p + 16].try_into().ok()?)
            } else {
                u32::from_le_bytes(raw[p + 12..p + 16].try_into().ok()?)
            } as usize;
            let Some(sub) = raw.get(off..off.saturating_add(sz)) else {
                continue;
            };
            if sub.len() >= 32 && u32::from_be_bytes(sub[0..4].try_into().ok()?) == 0xcffaedfe {
                if cputype == 0x0100_000c {
                    return Some(sub); // Prefer arm64/arm64e immediately!
                }
                if best.is_none() {
                    best = Some(sub);
                }
            }
        }
        best
    } else if magic == 0xcffaedfe {
        Some(raw)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xcode_linkmap_and_demangles_swift_symbols() {
        let sample = "\
# Path: /Build/Products/Release-iphoneos/Demo.app/Demo
# Arch: arm64
# Object files:
[  0] linker synthesized
[  1] /DerivedData/Demo/Build/Intermediates.noindex/Sentry.build/Objects-normal/arm64/SentryClient.o
[  2] /DerivedData/Demo/Build/Intermediates.noindex/DemoCore.build/Objects-normal/arm64/FeedView.o
# Sections:
# Address\tSize\tSegment\tSection
0x100004000\t0x00001000\t__TEXT\t__text
# Symbols:
# Address\tSize\tFile\tName
0x100004000\t0x00000800\t[  1] _SentryInitClient
0x100004800\t0x00000600\t[  2] _$s7SwiftUI4ViewPAAE7paddingyQrAA4EdgeO3SetV_14CoreFoundation7CGFloatVSgtF
0x100004E00\t0x00000200\t[  2] _$s8DemoCore8FeedItemVAA12IdentifiableAAWP
# Dead Stripped Symbols:
<<dead>>\t0x00000900\t[  1] _UnusedFunc
";
        let sum = parse_xcode_linkmap(sample, 10).unwrap();
        assert_eq!(sum.total_attributed_bytes, 0x800 + 0x600 + 0x200);
        assert_eq!(sum.swift_witness_and_metadata_bytes, 0x200);
        assert_eq!(sum.top_modules[0].module, "DemoCore");
        assert_eq!(sum.top_modules[0].bytes, 0x800);
        assert_eq!(sum.top_modules[1].module, "Sentry");
        assert_eq!(sum.top_modules[1].bytes, 0x800);
        assert_eq!(sum.module_bytes.get("Sentry"), Some(&0x800));
        assert_eq!(sum.module_bytes.get("DemoCore"), Some(&0x800));
        assert!(sum.top_symbols[1].symbol.contains("SwiftUI"));
        assert_eq!(sum.symbol_bytes.len(), 3);
    }

    #[test]
    fn select_preferred_macho_slice_64_prefers_arm64_over_x86_64_in_fat_binaries() {
        let mut x86 = vec![0u8; 64];
        x86[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        x86[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // x86_64

        let mut arm64 = vec![0u8; 64];
        arm64[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        arm64[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        arm64[32] = 0x77;

        let mut fat = Vec::new();
        fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        // Put x86_64 FIRST in fat header, arm64 SECOND — selector MUST still pick arm64!
        for (cpu, off) in [(0x0100_0007u32, 64u32), (0x0100_000cu32, 128u32)] {
            fat.extend_from_slice(&cpu.to_be_bytes());
            fat.extend_from_slice(&0u32.to_be_bytes());
            fat.extend_from_slice(&off.to_be_bytes());
            fat.extend_from_slice(&64u32.to_be_bytes());
            fat.extend_from_slice(&4u32.to_be_bytes());
        }
        fat.resize(64, 0);
        fat.extend_from_slice(&x86);
        fat.resize(128, 0);
        fat.extend_from_slice(&arm64);

        let chosen = select_preferred_macho_slice_64(&fat).unwrap();
        assert_eq!(chosen[32], 0x77);
    }

    #[test]
    fn demangle_symbol_handles_swift_cpp_objc_and_c_linkage_prefixes() {
        assert!(demangle_symbol("_$s4Shop4CartV5totalSivg").contains("Shop.Cart.total"));
        assert!(demangle_symbol("__ZN4core6engine4initEv").contains("core::engine::init"));
        assert_eq!(
            demangle_symbol("-[ViewController viewDidLoad]"),
            "-[ViewController viewDidLoad]"
        );
        assert_eq!(demangle_symbol("_plain_c_helper"), "plain_c_helper");
    }

    #[test]
    fn symbol_attribution_merge_aggregates_multi_binary_modules_deterministically() {
        let lm1 = "\
# Object files:
[  1] /Build/CoreUI.build/Objects-normal/arm64/Button.o
# Symbols:
0x100004000\t0x00001000\t[  1] _CoreButtonDraw
";
        let lm2 = "\
# Object files:
[  1] /Build/CoreUI.build/Objects-normal/arm64/Theme.o
[  2] /Build/NetKit.build/Objects-normal/arm64/Http.o
# Symbols:
0x100004000\t0x00002000\t[  1] _CoreThemeApply
0x100006000\t0x00000800\t[  2] _NetFetch
";
        let mut s1 = parse_xcode_linkmap(lm1, 10).unwrap();
        let s2 = parse_xcode_linkmap(lm2, 10).unwrap();
        s1.merge(s2, 10);
        assert_eq!(s1.total_attributed_bytes, 0x3800);
        assert_eq!(s1.effective_module_bytes().get("CoreUI"), Some(&0x3000));
        assert_eq!(s1.effective_module_bytes().get("NetKit"), Some(&0x800));
    }
}
