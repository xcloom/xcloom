//! Bounded local `.dSYM` / Mach-O UUID discovery and crash symbolication.

use super::header::extract_ips_image_refs;
use super::model::{
    DsymDiscoveryOptions, DsymDiscoveryReport, DsymDiscoveryResult, DEFAULT_DSYM_SCAN_MAX_DEPTH,
    DEFAULT_DSYM_SCAN_MAX_ENTRIES,
};
use crate::{format_hyphenated_uuid_32, norm_uuid, DsymIndex, SymbolicatedCrashReport};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use xcloom_core::config::home_dir;
use xcloom_core::macho::{is_macho_or_fat_file, parse_macho_uuids};

/// Default local roots searched for UUID-matched `.dSYM` bundles and unstripped Mach-O binaries.
pub fn default_dsym_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = home_dir();
    #[cfg(target_os = "macos")]
    {
        roots.push(
            home.join("Library")
                .join("Developer")
                .join("Xcode")
                .join("DerivedData"),
        );
        roots.push(
            home.join("Library")
                .join("Developer")
                .join("Xcode")
                .join("Archives"),
        );
    }
    let cache_root = xcloom_core::cache_root::cache_root();
    let home_cache = xcloom_core::cache_root::home_state_dir_in(&home);
    if cache_root != home_cache {
        roots.push(cache_root);
    }
    roots.push(home_cache);
    if let Ok(cwd) = std::env::current_dir() {
        let local_xcloom = cwd.join(".xcloom");
        if local_xcloom.is_dir() {
            roots.push(local_xcloom);
        }
    }
    roots.retain(|p| p.is_dir());
    roots
}

pub(super) fn should_skip_dsym_scan_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "Index.noindex"
            | "ModuleCache.noindex"
            | "SDKStatCaches.noindex"
            | "Logs"
            | "Test"
            | "SourcePackages"
    )
}

pub(super) fn should_skip_candidate_file_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "swift"
            | "m"
            | "mm"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "o"
            | "pcm"
            | "swiftmodule"
            | "swiftdoc"
            | "swiftinterface"
            | "swiftsourceinfo"
            | "plist"
            | "json"
            | "yaml"
            | "yml"
            | "toml"
            | "xml"
            | "txt"
            | "md"
            | "log"
            | "ips"
            | "crash"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "svg"
            | "pdf"
            | "car"
            | "nib"
            | "storyboardc"
            | "strings"
            | "xcstrings"
            | "zip"
            | "tar"
            | "gz"
            | "a"
            | "tbd"
            | "d"
            | "dia"
            | "lock"
    )
}

struct DsymScanState {
    required_norm: HashSet<String>,
    /// `norm_uuid -> (path, is_from_dsym_bundle)`
    matched: HashMap<String, (PathBuf, bool)>,
    entries_scanned: usize,
    max_entries: usize,
    max_depth: usize,
    truncated: bool,
}

impl DsymScanState {
    fn all_matched_with_dsym(&self) -> bool {
        !self.required_norm.is_empty()
            && self
                .required_norm
                .iter()
                .all(|u| self.matched.get(u).is_some_and(|(_, is_dsym)| *is_dsym))
    }

    fn inspect_macho_file(&mut self, path: &Path, is_dsym_bundle: bool) {
        if !is_dsym_bundle && should_skip_candidate_file_ext(path) {
            return;
        }
        if !is_macho_or_fat_file(path) {
            return;
        }
        let Ok(uuids) = parse_macho_uuids(path) else {
            return;
        };
        for u in uuids {
            let key = norm_uuid(&u.uuid);
            if !self.required_norm.contains(&key) {
                continue;
            }
            let should_insert = match self.matched.get(&key) {
                None => true,
                // Upgrade an unstripped binary match when a full `.dSYM` bundle is found.
                Some((_, existing_is_dsym)) => !*existing_is_dsym && is_dsym_bundle,
            };
            if should_insert {
                self.matched
                    .insert(key, (path.to_path_buf(), is_dsym_bundle));
            }
        }
    }

    fn scan_path(&mut self, path: &Path, depth: usize) {
        if self.all_matched_with_dsym() || self.truncated {
            return;
        }
        if self.entries_scanned >= self.max_entries {
            self.truncated = true;
            return;
        }
        let Ok(sm) = fs::symlink_metadata(path) else {
            return;
        };
        if sm.file_type().is_symlink() {
            return;
        }
        self.entries_scanned += 1;

        if sm.file_type().is_file() {
            let in_dsym = path
                .ancestors()
                .any(|a| a.extension().and_then(|s| s.to_str()) == Some("dSYM"));
            self.inspect_macho_file(path, in_dsym);
            return;
        }
        if !sm.file_type().is_dir() {
            return;
        }

        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext == "dSYM" {
            let dwarf_dir = path.join("Contents").join("Resources").join("DWARF");
            if let Ok(dm) = fs::symlink_metadata(&dwarf_dir)
                && !dm.file_type().is_symlink()
                && dm.file_type().is_dir()
                && let Ok(rd) = fs::read_dir(&dwarf_dir)
            {
                for entry in rd.flatten() {
                    if self.entries_scanned >= self.max_entries {
                        self.truncated = true;
                        return;
                    }
                    let p = entry.path();
                    if let Ok(em) = fs::symlink_metadata(&p)
                        && !em.file_type().is_symlink()
                        && em.file_type().is_file()
                    {
                        self.entries_scanned += 1;
                        self.inspect_macho_file(&p, true);
                    }
                }
            }
            return;
        }

        if depth >= self.max_depth {
            return;
        }

        if ext == "xcarchive" {
            let dsyms = path.join("dSYMs");
            if dsyms.exists() {
                self.scan_path(&dsyms, depth + 1);
            }
            let products = path.join("Products");
            if products.exists() {
                self.scan_path(&products, depth + 1);
            }
            return;
        }

        let Ok(rd) = fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        // Inspect `.dSYM` bundles before regular files/directories at the same level.
        children.sort_by(|a, b| {
            let a_dsym = a.extension().and_then(|s| s.to_str()) == Some("dSYM");
            let b_dsym = b.extension().and_then(|s| s.to_str()) == Some("dSYM");
            b_dsym.cmp(&a_dsym).then_with(|| a.cmp(b))
        });

        for child in children {
            if self.all_matched_with_dsym() || self.truncated {
                break;
            }
            if let Some(name) = child.file_name().and_then(|s| s.to_str())
                && should_skip_dsym_scan_dir(name)
            {
                continue;
            }
            self.scan_path(&child, depth + 1);
        }
    }
}

/// Build products sit at a fixed depth under a search root: xcloom builds in
/// `<cache>/derived-data/<repo>/{direct-build,Build}/Products/<config>/*.dSYM` and Xcode in
/// `DerivedData/<project>/Build/Products/<config>/*.dSYM`. List those bundles directly, newest
/// configuration folder first, so they are inspected before the bounded tree walk can run out
/// of entries in unrelated cache folders.
pub(super) fn product_dsym_bundles(root: &Path) -> Vec<PathBuf> {
    fn real_dirs(dir: &Path) -> Vec<PathBuf> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        rd.flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect()
    }
    let mut config_dirs: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for base in [root.join("derived-data"), root.to_path_buf()] {
        for repo in real_dirs(&base) {
            for products in ["direct-build/Products", "Build/Products"] {
                for cfg in real_dirs(&repo.join(products)) {
                    let mtime = fs::metadata(&cfg)
                        .and_then(|m| m.modified())
                        .unwrap_or(UNIX_EPOCH);
                    config_dirs.push((mtime, cfg));
                }
            }
        }
    }
    config_dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    config_dirs
        .into_iter()
        .flat_map(|(_, cfg)| real_dirs(&cfg))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("dSYM"))
        .collect()
}

/// A symbolicated crash report with the provenance of its dSYMs and any warnings.
#[derive(Debug, Clone, Serialize)]
pub struct CrashSymbolication {
    #[serde(flatten)]
    pub report: SymbolicatedCrashReport,
    #[serde(rename = "dsym_discovery", skip_serializing_if = "Option::is_none")]
    pub discovery: Option<DsymDiscoveryReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Symbolicate the text of an `.ips` / `.crash` report. Without `dsym`, or when `dsym` matches
/// none of the report's app images, UUID-matched dSYMs are discovered with `opts` exactly as
/// `xcloom crash` does; the mismatch case adds a warning naming both sets of UUIDs.
pub fn symbolicate_crash_text(
    raw: &str,
    dsym: Option<&Path>,
    opts: &DsymDiscoveryOptions,
) -> Result<CrashSymbolication> {
    let image_uuids: Vec<String> = extract_ips_image_refs(raw)?
        .into_iter()
        .filter(|im| !im.is_system_image)
        .map(|im| im.uuid)
        .collect();
    let mut warnings = Vec::new();
    if let Some(dsym_path) = dsym {
        let idx = DsymIndex::load(dsym_path)?;
        if image_uuids.is_empty() || image_uuids.iter().any(|u| idx.path_for_uuid(u).is_some()) {
            return Ok(CrashSymbolication {
                report: idx.symbolicate_ips_crash(raw)?,
                discovery: None,
                warnings,
            });
        }
        warnings.push(format!(
            "--dsym {} matches no image in the crash report (dSYM UUIDs: {}; report image UUIDs: {}); searching for matching dSYMs as `xcloom crash` does",
            dsym_path.display(),
            idx.uuids().join(", "),
            image_uuids.join(", ")
        ));
    }
    let disc = discover_matching_dsyms(&image_uuids, opts)?;
    Ok(CrashSymbolication {
        report: disc.index.symbolicate_ips_crash(raw)?,
        discovery: Some(disc.provenance()),
        warnings,
    })
}

impl CrashSymbolication {
    /// The error for a run given an explicit `dsym` that resolved nothing: the dSYM matches no
    /// app image and discovery found no other dSYM for them either. `None` when any dSYM matched.
    pub fn explicit_dsym_failure(&self, dsym: Option<&Path>) -> Option<String> {
        let dsym = dsym?;
        if !self.report.matched_dsyms.is_empty() {
            return None;
        }
        let missing = self
            .discovery
            .as_ref()
            .map(|d| d.missing_uuids.join(", "))
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "none listed".into());
        Some(format!(
            "--dsym {} does not match the crash report, and no dSYM with the report's image UUIDs ({missing}) was found; nothing was symbolicated. Pass the dSYM from the build that crashed (`dwarfdump --uuid <App.dSYM>` shows its UUIDs)",
            dsym.display()
        ))
    }
}

/// Walk search roots (bounded depth/entries, symlink-safe) to locate `.dSYM/Contents/Resources/DWARF/*`
/// and unstripped Mach-O binaries matching `required_uuids`, loading matches into a lazy [`DsymIndex`].
pub fn discover_matching_dsyms(
    required_uuids: &[String],
    opts: &DsymDiscoveryOptions,
) -> Result<DsymDiscoveryResult> {
    let mut ordered_req: Vec<(String, String)> = Vec::new();
    let mut required_norm: HashSet<String> = HashSet::new();
    for raw in required_uuids {
        let norm = norm_uuid(raw);
        if norm.len() >= 16 && required_norm.insert(norm.clone()) {
            ordered_req.push((norm.clone(), format_hyphenated_uuid_32(&norm)));
        }
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen_roots: HashSet<PathBuf> = HashSet::new();
    for p in &opts.extra_dsym_paths {
        if seen_roots.insert(p.clone()) {
            roots.push(p.clone());
        }
    }
    let explicit_count = roots.len();
    let configured_roots = if opts.search_roots.is_empty() && opts.use_default_roots {
        default_dsym_search_roots()
    } else {
        opts.search_roots.clone()
    };
    for p in configured_roots {
        if seen_roots.insert(p.clone()) {
            roots.push(p);
        }
    }

    let mut state = DsymScanState {
        required_norm,
        matched: HashMap::new(),
        entries_scanned: 0,
        max_entries: if opts.max_entries == 0 {
            DEFAULT_DSYM_SCAN_MAX_ENTRIES
        } else {
            opts.max_entries
        },
        max_depth: if opts.max_depth == 0 {
            DEFAULT_DSYM_SCAN_MAX_DEPTH
        } else {
            opts.max_depth
        },
        truncated: false,
    };

    if !ordered_req.is_empty() {
        // Explicit `--dsym` paths first, then build products at their fixed depth, then the
        // bounded walk of the remaining roots.
        let (explicit, walked) = roots.split_at(explicit_count);
        for root in explicit {
            state.scan_path(root, 0);
        }
        for root in walked {
            for bundle in product_dsym_bundles(root) {
                if state.all_matched_with_dsym() || state.truncated {
                    break;
                }
                state.scan_path(&bundle, 0);
            }
        }
        for root in walked {
            if state.all_matched_with_dsym() || state.truncated {
                break;
            }
            state.scan_path(root, 0);
        }
    }

    let mut matched_uuids = Vec::new();
    let mut missing_uuids = Vec::new();
    let mut loaded_paths_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut index_entries: Vec<(String, PathBuf)> = Vec::new();

    for (norm, canonical) in ordered_req {
        if let Some((path, _)) = state.matched.get(&norm) {
            matched_uuids.push(canonical.clone());
            loaded_paths_set.insert(path.clone());
            index_entries.push((canonical, path.clone()));
        } else {
            missing_uuids.push(canonical);
        }
    }

    let index = DsymIndex::from_uuid_paths(index_entries);
    Ok(DsymDiscoveryResult {
        index,
        matched_uuids,
        missing_uuids,
        searched_roots: roots,
        loaded_dsym_paths: loaded_paths_set.into_iter().collect(),
        entries_scanned: state.entries_scanned,
        truncated: state.truncated,
    })
}
