use crate::dwarf::{format_hyphenated_uuid_32, norm_uuid, LoadedDsymSlice};
use crate::model::{SymbolicatedFrame, SymbolicatedLocation};
use crate::swiftui_witness::SwiftUiBodyWitnessInfo;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use xcloom_core::macho::parse_macho_uuids;

/// Lazy-loading `.dSYM` index: scans only 4 KB `LC_UUID` headers up front (~0.2ms),
/// loading full DWARF/SYMTAB bytes on demand only for UUIDs actually referenced by the crash or query!
pub struct DsymIndex {
    pub(crate) paths_by_uuid: HashMap<String, PathBuf>,
    pub(crate) ordered_uuids: Vec<(String, String)>, // (norm_uuid, file_name)
    loaded: Mutex<HashMap<String, Arc<LoadedDsymSlice>>>,
}

impl DsymIndex {
    /// Construct an empty in-memory `DsymIndex` for demangling & inspecting `.ips` v1/v2 crash reports
    /// when external `.dSYM` bundles are unavailable.
    pub fn empty() -> Self {
        Self {
            paths_by_uuid: HashMap::new(),
            ordered_uuids: Vec::new(),
            loaded: Mutex::new(HashMap::new()),
        }
    }

    /// Build a lazy-loading `DsymIndex` from pre-matched `(uuid, macho_path)` entries.
    pub fn from_uuid_paths(entries: impl IntoIterator<Item = (String, PathBuf)>) -> Self {
        let mut paths_by_uuid = HashMap::new();
        let mut ordered_uuids = Vec::new();
        for (raw_uuid, path) in entries {
            let key = norm_uuid(&raw_uuid);
            if key.is_empty() || paths_by_uuid.contains_key(&key) {
                continue;
            }
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            ordered_uuids.push((key.clone(), fname));
            paths_by_uuid.insert(key, path);
        }
        Self {
            paths_by_uuid,
            ordered_uuids,
            loaded: Mutex::new(HashMap::new()),
        }
    }

    /// Number of distinct Mach-O UUIDs registered in this index.
    pub fn uuid_count(&self) -> usize {
        self.paths_by_uuid.len()
    }

    /// Registered Mach-O UUIDs (upper-case, hyphenated), in load order.
    pub fn uuids(&self) -> Vec<String> {
        self.ordered_uuids
            .iter()
            .map(|(norm, _)| format_hyphenated_uuid_32(norm))
            .collect()
    }

    /// Path of the symbol file registered for `uuid`.
    pub fn path_for_uuid(&self, uuid: &str) -> Option<&Path> {
        self.paths_by_uuid
            .get(&norm_uuid(uuid))
            .map(PathBuf::as_path)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let mut dwarf_files = Vec::new();
        collect_dwarf_machos(path, &mut dwarf_files)?;
        if dwarf_files.is_empty() {
            bail!(
                "no DWARF / Mach-O symbol files found under {}",
                path.display()
            );
        }
        let index = Self::from_files(dwarf_files);
        if index.paths_by_uuid.is_empty() {
            bail!(
                "found files under {}, but none had valid Mach-O UUIDs",
                path.display()
            );
        }
        Ok(index)
    }

    /// Index every `.dSYM`, `.xcarchive`, directory or Mach-O file in `paths`. Unreadable paths
    /// and files without a Mach-O UUID are skipped, so the result may be empty.
    pub fn load_paths(paths: &[PathBuf]) -> Self {
        let mut dwarf_files = Vec::new();
        for p in paths {
            let _ = collect_dwarf_machos(p, &mut dwarf_files);
        }
        Self::from_files(dwarf_files)
    }

    fn from_files(mut dwarf_files: Vec<PathBuf>) -> Self {
        // Sort main app binary before smaller extensions/watch binaries by file size descending
        dwarf_files
            .sort_by_key(|p| std::cmp::Reverse(fs::metadata(p).map(|m| m.len()).unwrap_or(0)));

        let mut paths_by_uuid = HashMap::new();
        let mut ordered_uuids = Vec::new();
        for f in dwarf_files {
            let fname = f
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if let Ok(uuids) = parse_macho_uuids(&f) {
                for u in uuids {
                    let key = norm_uuid(&u.uuid);
                    if !key.is_empty() && !paths_by_uuid.contains_key(&key) {
                        ordered_uuids.push((key.clone(), fname.clone()));
                        paths_by_uuid.insert(key, f.clone());
                    }
                }
            }
        }
        Self {
            paths_by_uuid,
            ordered_uuids,
            loaded: Mutex::new(HashMap::new()),
        }
    }

    pub fn primary_slice(&self, image_hint: Option<&str>) -> Option<Arc<LoadedDsymSlice>> {
        if let Some(hint) = image_hint
            && let Some((u, _)) = self.ordered_uuids.iter().find(|(_, n)| n == hint)
        {
            return self.get_by_uuid(u);
        }
        self.ordered_uuids
            .first()
            .and_then(|(u, _)| self.get_by_uuid(u))
    }

    pub fn get_by_uuid(&self, uuid: &str) -> Option<Arc<LoadedDsymSlice>> {
        let key = norm_uuid(uuid);
        if key.is_empty() {
            return None;
        }
        if let Some(existing) = self.loaded.lock().unwrap().get(&key).cloned() {
            return Some(existing);
        }
        let path = self.paths_by_uuid.get(&key)?;
        let slices = LoadedDsymSlice::load_from_macho_file(path).ok()?;
        let mut guard = self.loaded.lock().unwrap();
        for s in slices {
            let sk = norm_uuid(&s.uuid);
            guard.insert(sk, Arc::new(s));
        }
        guard.get(&key).cloned()
    }

    /// Batch-symbolicate runtime addresses against the primary dSYM slice in parallel via Rayon.
    pub fn symbolicate_batch_runtime_addresses(
        &self,
        addrs: &[u64],
        load_addr: u64,
    ) -> Vec<SymbolicatedFrame> {
        if let Some(ds) = self.primary_slice(None) {
            ds.symbolicate_batch_runtime_addresses(addrs, load_addr)
        } else {
            addrs
                .iter()
                .map(|&a| SymbolicatedFrame {
                    query_address: format!("0x{a:x}"),
                    vmaddr: format!("0x{a:x}"),
                    image_name: String::from("??"),
                    uuid: String::new(),
                    symbol: format!("0x{a:x}"),
                    symbol_offset: a.saturating_sub(load_addr),
                    inlined_frames: Vec::new(),
                    file: None,
                    line: None,
                    column: None,
                    resolved: false,
                    frames: Vec::new(),
                })
                .collect()
        }
    }

    pub fn symbolicate_batch_with_image(
        &self,
        addrs: &[u64],
        load_addr: u64,
        image_hint: Option<&str>,
    ) -> Result<Vec<SymbolicatedFrame>> {
        let ds = self
            .primary_slice(image_hint)
            .ok_or_else(|| anyhow::anyhow!("no matching dSYM slice found"))?;
        Ok(ds.symbolicate_batch_runtime_addresses(addrs, load_addr))
    }

    /// Resolve `(image_uuid, pc_offset)` against the matching `.dSYM` / unstripped Mach-O slice
    /// without requiring the runtime ASLR load address.
    pub fn symbolicate_uuid_offset(
        &self,
        uuid: &str,
        pc_offset: u64,
    ) -> Option<SymbolicatedLocation> {
        self.get_by_uuid(uuid)
            .map(|ds| ds.symbolicate_pc_offset(pc_offset))
    }

    /// Resolve `(image_uuid, pc_offset)` to a `SwiftUI.View.body` or `SwiftUI.ViewModifier.body`
    /// protocol witness thunk and its concrete implementation DWARF `File.swift:line`.
    pub fn resolve_swiftui_body_witness(
        &self,
        uuid: &str,
        pc_offset: u64,
    ) -> Option<SwiftUiBodyWitnessInfo> {
        self.get_by_uuid(uuid)
            .and_then(|ds| ds.resolve_swiftui_body_witness_at_offset(pc_offset))
    }
}

pub(crate) fn collect_dwarf_machos(path: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    if ext == "xcarchive" {
        let dsyms = path.join("dSYMs");
        if dsyms.is_dir() {
            return collect_dwarf_machos(&dsyms, out);
        }
    }
    if ext == "dSYM" {
        let dw = path.join("Contents").join("Resources").join("DWARF");
        if dw.is_dir() {
            for e in fs::read_dir(&dw)? {
                let p = e?.path();
                if let Ok(sm) = fs::symlink_metadata(&p)
                    && sm.is_file()
                    && !sm.file_type().is_symlink()
                {
                    out.push(p);
                }
            }
        }
        return Ok(());
    }
    for e in fs::read_dir(path).with_context(|| format!("reading {}", path.display()))? {
        let p = e?.path();
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        if sm.is_dir() {
            let p_ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if p_ext == "dSYM" || p_ext == "xcarchive" {
                collect_dwarf_machos(&p, out)?;
            }
        } else if sm.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

pub fn parse_hex_or_dec_u64(s: &str) -> Result<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Ok(u64::from_str_radix(h, 16)?)
    } else {
        Ok(t.parse::<u64>()?)
    }
}
