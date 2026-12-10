//! The active Xcode's tool specifications compared with the engine's table.
//!
//! [`super::tool_options`] lists every build setting of Xcode's Swift, Clang, Ld, Libtool,
//! AssetCatalogCompiler, MetalCompiler, MetalLinker, and their five domain-extension
//! specifications (`watchOSShared`, `tvOSShared`, `xrOSShared`, `Embedded-Simulator`,
//! `DarwinLibtool`) that changes a command line or tool environment, as of the Xcode build it was
//! generated from, together with a canonical SHA-256 hash of each option's semantic rule closure
//! (flag names, arguments, conditions, value mappings, architectures, file types, enclosing
//! spec-block identifier and domain, environment bindings, and the transitive closure of
//! referenced helper options and external default providers from `CoreBuildSystem.xcspec`,
//! `NativeBuildSystem.xcspec`, `CopyPNGFile.xcspec`, and `Embedded-Simulator.xcspec` build-system
//! properties, with cosmetic UI metadata stripped) and a per-spec-block template header hash
//! (`CommandLine`, `ExecPath`, `SourceFileOption`, `OverridingProperties`, etc.). Product-type and
//! platform-plist `DefaultBuildProperties` remain tracked separately by [`super::snapshot`].
//! Eligibility decides from it which settings a target may set. A different Xcode build can add an
//! option, drop one, give one a new default, move it to another tool, change how it maps to
//! command-line flags, or change a spec block's command template; the table does not know, so a
//! target using that option would be built as if the engine's Xcode were installed.
//! [`check_active_xcode`] reads every copy of the fifteen guarded specifications the active Xcode
//! ships (under `SwiftBuild.framework` and `XCBuild.framework`, including SwiftBuild's split
//! Universal, Apple platform, and SWBCore plugins, failing closed if a split set is incomplete),
//! cached per Xcode build, and returns the differences; eligibility turns the ones that reach a
//! target into `xcode-spec-drift` inputs.

use super::tool_options::{TOOL_OPTIONS, TOOL_OPTIONS_XCODE_BUILD, TOOL_SPEC_BLOCKS};
use super::xcspec::{
    collect_xcspec_files, parse_tool_specs, CertifiedRuleSet, ParsedRuleStore, ParsedSpecBlock,
    ParsedToolOption, OPTIONAL_OLDER_XCODE_SPEC_FILES, TOOL_SPEC_FILES,
};
use crate::pbxproj_build::unique_cache_tmp_path;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use xcloom_core::fs_safe::read_bounded_regular_bytes;

/// How one option differs between the engine's table and the active Xcode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OptionDrift {
    /// The active Xcode declares an option the table does not.
    Added { default: String },
    /// The table has an option the active Xcode no longer declares.
    Removed { default: String },
    /// Both declare it, with a different default, for a different tool (`table_tool` is the
    /// table's, [`ToolOptionDrift::tool`] the active Xcode's), or with a different canonical
    /// command-line rule closure (`table_rule_hash` vs `live_rule_hash`).
    Changed {
        table_default: String,
        live_default: String,
        table_tool: String,
        table_rule_hash: String,
        live_rule_hash: String,
    },
}

/// One option that differs, with the tool whose specification declares it: the active Xcode's
/// for [`OptionDrift::Added`] and [`OptionDrift::Changed`], the table's for
/// [`OptionDrift::Removed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOptionDrift {
    pub name: String,
    pub tool: String,
    pub drift: OptionDrift,
}

/// Options of `live` that differ from `table` (`(name, default, tool, rule_hash, conditions)`
/// rows), sorted by name. `Condition` changes are already captured by `rule_hash`.
pub fn diff_tool_options(
    table: &[(&str, &str, &str, &str, &[&str])],
    live: &[ParsedToolOption],
) -> Vec<ToolOptionDrift> {
    let table: BTreeMap<&str, (&str, &str, &str)> = table
        .iter()
        .map(|(n, d, t, r, _)| (*n, (*d, *t, *r)))
        .collect();
    let live_by_name: BTreeMap<&str, &ParsedToolOption> =
        live.iter().map(|o| (o.name.as_str(), o)).collect();
    let mut out = Vec::new();
    for (name, o) in &live_by_name {
        let drift = match table.get(name) {
            None => OptionDrift::Added {
                default: o.default.clone(),
            },
            Some((d, t, r)) if *d != o.default || *t != o.tool || *r != o.rule_hash => {
                OptionDrift::Changed {
                    table_default: (*d).to_string(),
                    live_default: o.default.clone(),
                    table_tool: (*t).to_string(),
                    table_rule_hash: (*r).to_string(),
                    live_rule_hash: o.rule_hash.clone(),
                }
            }
            Some(_) => continue,
        };
        out.push(ToolOptionDrift {
            name: (*name).to_string(),
            tool: o.tool.clone(),
            drift,
        });
    }
    for (name, (d, t, _)) in &table {
        if !live_by_name.contains_key(name) {
            out.push(ToolOptionDrift {
                name: (*name).to_string(),
                tool: (*t).to_string(),
                drift: OptionDrift::Removed {
                    default: (*d).to_string(),
                },
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// How one spec block's template header differs between the engine's table and the active Xcode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlockDrift {
    /// The active Xcode declares a compiler, linker or tool spec block the table does not.
    Added,
    /// The table has a spec block the active Xcode no longer declares.
    Removed,
    /// Both declare it, with a different canonical template header hash.
    Changed {
        table_header_hash: String,
        live_header_hash: String,
    },
}

/// One specification block whose non-option header template differs from the table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecBlockDrift {
    pub tool: String,
    pub identifier: String,
    pub domain: String,
    pub drift: BlockDrift,
}

/// Spec blocks of `live` that differ from `table` (`(tool, identifier, domain, header_hash)`
/// rows), sorted by `(tool, identifier, domain)`.
pub fn diff_spec_blocks(
    table: &[(&str, &str, &str, &str)],
    live: &[ParsedSpecBlock],
) -> Vec<SpecBlockDrift> {
    let table: BTreeMap<(&str, &str, &str), &str> = table
        .iter()
        .map(|(tool, id, domain, h)| ((*tool, *id, *domain), *h))
        .collect();
    let live_by_key: BTreeMap<(&str, &str, &str), &ParsedSpecBlock> = live
        .iter()
        .map(|b| {
            (
                (b.tool.as_str(), b.identifier.as_str(), b.domain.as_str()),
                b,
            )
        })
        .collect();
    let mut out = Vec::new();
    for (&(tool, id, domain), b) in &live_by_key {
        let drift = match table.get(&(tool, id, domain)) {
            None => BlockDrift::Added,
            Some(th) if *th != b.header_hash => BlockDrift::Changed {
                table_header_hash: (*th).to_string(),
                live_header_hash: b.header_hash.clone(),
            },
            Some(_) => continue,
        };
        out.push(SpecBlockDrift {
            tool: tool.to_string(),
            identifier: id.to_string(),
            domain: domain.to_string(),
            drift,
        });
    }
    for &(tool, id, domain) in table.keys() {
        if !live_by_key.contains_key(&(tool, id, domain)) {
            out.push(SpecBlockDrift {
                tool: tool.to_string(),
                identifier: id.to_string(),
                domain: domain.to_string(),
                drift: BlockDrift::Removed,
            });
        }
    }
    out.sort_by(|a, b| {
        (&a.tool, &a.identifier, &a.domain).cmp(&(&b.tool, &b.identifier, &b.domain))
    });
    out
}

/// The result of reading the active Xcode's specifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ActiveXcodeSpecs {
    /// No Xcode at the developer directory (Linux, or Command Line Tools only): there is nothing
    /// to compare, and the build cannot run the Direct engine anyway.
    NoXcode,
    /// Test-only bypass assuming the active Xcode matches the checked-in table (compiled out of
    /// production builds).
    #[cfg(any(test, feature = "test-support"))]
    TestAssumeMatched,
    /// The specifications were read: `spec_sets` distinct copies, `options` options in the first.
    Compared {
        xcode_build: String,
        spec_sets: usize,
        options: usize,
        drift: Vec<ToolOptionDrift>,
        spec_block_drift: Vec<SpecBlockDrift>,
    },
    /// An Xcode is installed but its specifications could not be read, so nothing can be
    /// checked: every build falls back.
    Unreadable { xcode_build: String, reason: String },
}

/// What [`ActiveXcodeSpecs::Unreadable`] names as the build when `version.plist` cannot be read.
const UNKNOWN_XCODE_BUILD: &str = "(unknown build)";

/// The build of the Xcode at `developer_dir` (`ProductBuildVersion` of the `version.plist` beside
/// it), or what to report instead: [`ActiveXcodeSpecs::NoXcode`] when there is no Xcode (no
/// `version.plist`, and the directory is not an `.app`'s `Contents/Developer`: Command Line
/// Tools, Linux), [`ActiveXcodeSpecs::Unreadable`] when there is one whose `version.plist` is
/// missing, unreadable, malformed or names no build.
fn xcode_build_version(developer_dir: &Path) -> Result<String, ActiveXcodeSpecs> {
    let Some(contents) = developer_dir.parent() else {
        return Err(ActiveXcodeSpecs::NoXcode);
    };
    let plist = contents.join("version.plist");
    let in_app = developer_dir.ends_with("Contents/Developer")
        && developer_dir.is_dir()
        && contents
            .parent()
            .and_then(Path::extension)
            .is_some_and(|e| e == "app");
    if fs::symlink_metadata(&plist).is_err() && !in_app {
        return Err(ActiveXcodeSpecs::NoXcode);
    }
    let unreadable = |reason: String| ActiveXcodeSpecs::Unreadable {
        xcode_build: UNKNOWN_XCODE_BUILD.to_string(),
        reason,
    };
    let v = plist::Value::from_file(&plist)
        .map_err(|e| unreadable(format!("reading {}: {e}", plist.display())))?;
    v.as_dictionary()
        .and_then(|d| d.get("ProductBuildVersion"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| unreadable(format!("{} names no ProductBuildVersion", plist.display())))
}

/// Modification time of the Xcode's `version.plist` in nanoseconds (0 when unknown): an Xcode
/// update in place rewrites it.
fn version_plist_mtime(developer_dir: &Path) -> u128 {
    developer_dir
        .parent()
        .and_then(|c| fs::metadata(c.join("version.plist")).ok())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

/// Returns `true` only for pre-Xcode-27 `ProductBuildVersion` strings (e.g. Xcode 26.6 `17F113`
/// or Xcode 16 `16F6`) whose leading build major is `< 27`, where `DarwinLibtool.xcspec` did not
/// exist yet. Xcode 27+ (`27B52`, etc.) and malformed/unknown build strings return `false` so a
/// broken Xcode 27 installation missing `DarwinLibtool.xcspec` fails closed as `Unreadable`.
pub(crate) fn xcode_build_allows_optional_older_specs(xcode_build: &str) -> bool {
    let digits: String = xcode_build
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().is_ok_and(|major| major < 27)
}

/// Complete sets of [`TOOL_SPEC_FILES`] (in that order) under the build systems Xcode ships.
///
/// Each single directory containing every entry of [`TOOL_SPEC_FILES`] (such as
/// `XCBSpecifications.ideplugin/Contents/Resources`) yields one set. Within a framework, files
/// outside any already-matched complete directory (such as SwiftBuild's split
/// `SWBUniversalPlatformPlugin` and `SWBApplePlatformPlugin` bundles) are assembled into a split
/// set when together they cover every entry of [`TOOL_SPEC_FILES`]. A build system this Xcode does
/// not ship (no framework directory) is skipped; one whose directory cannot be listed fails, since
/// a skipped copy could hold the options that differ.
fn spec_sets(
    developer_dir: &Path,
    allow_optional_older: bool,
) -> Result<Vec<Vec<Option<PathBuf>>>, String> {
    let Some(shared) = developer_dir.parent().map(|c| c.join("SharedFrameworks")) else {
        return Ok(Vec::new());
    };
    let mut sets: Vec<Vec<Option<PathBuf>>> = Vec::new();
    for fw in ["SwiftBuild.framework", "XCBuild.framework"] {
        let fw = shared.join(fw);
        if fs::symlink_metadata(&fw).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            continue;
        }
        let mut files = Vec::new();
        collect_xcspec_files(&fw, &mut files).map_err(|e| format!("{e:#}"))?;
        files.sort();
        let mut by_dir: BTreeMap<PathBuf, BTreeMap<String, PathBuf>> = BTreeMap::new();
        for f in files {
            if let (Some(dir), Some(name)) = (f.parent(), f.file_name().and_then(|n| n.to_str())) {
                by_dir
                    .entry(dir.to_path_buf())
                    .or_default()
                    .insert(name.to_string(), f);
            }
        }
        // Only pre-Xcode-27 builds (`allow_optional_older == true`) may omit an optional spec
        // (such as `DarwinLibtool.xcspec`), and even then only when it is completely absent from
        // the framework. On Xcode 27+, or whenever the file appears anywhere inside the framework,
        // every specification set must include it.
        let present_in_fw: BTreeSet<&str> = TOOL_SPEC_FILES
            .iter()
            .copied()
            .filter(|want| by_dir.values().any(|names| names.contains_key(*want)))
            .collect();
        let required_for_fw: Vec<&str> = TOOL_SPEC_FILES
            .iter()
            .copied()
            .filter(|want| {
                !allow_optional_older
                    || !OPTIONAL_OLDER_XCODE_SPEC_FILES.contains(want)
                    || present_in_fw.contains(want)
            })
            .collect();
        let mut complete_dirs: Vec<PathBuf> = Vec::new();
        for (dir, names) in &by_dir {
            if required_for_fw.iter().all(|f| names.contains_key(*f)) {
                complete_dirs.push(dir.clone());
                sets.push(
                    TOOL_SPEC_FILES
                        .iter()
                        .map(|f| names.get(*f).cloned())
                        .collect(),
                );
            }
        }
        let mut by_name: BTreeMap<&str, Vec<PathBuf>> = BTreeMap::new();
        for (dir, names) in &by_dir {
            if complete_dirs.iter().any(|c| dir.starts_with(c)) {
                continue;
            }
            for want in TOOL_SPEC_FILES {
                if let Some(path) = names.get(*want) {
                    by_name.entry(*want).or_default().push(path.clone());
                }
            }
        }
        if !by_name.is_empty() {
            let missing: Vec<&str> = required_for_fw
                .iter()
                .copied()
                .filter(|f| !by_name.get(*f).is_some_and(|v| !v.is_empty()))
                .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "incomplete split specification set under {} (missing {})",
                    fw.display(),
                    missing.join(", ")
                ));
            }
            let count = required_for_fw
                .iter()
                .map(|f| by_name[*f].len())
                .max()
                .unwrap_or(0);
            for idx in 0..count {
                sets.push(
                    TOOL_SPEC_FILES
                        .iter()
                        .map(|f| {
                            by_name
                                .get(*f)
                                .map(|cands| cands[idx.min(cands.len() - 1)].clone())
                        })
                        .collect(),
                );
            }
        }
    }
    Ok(sets)
}

/// On-disk self-verifying cache entry combining the Xcode drift comparison with the preserved
/// semantic option rule bodies and spec-block headers (`ParsedRuleStore`) for EVERY distinct
/// scanned specification set. Every reload recomputes each option's canonical SHA-256 `rule_hash`
/// and each spec block's `header_hash` across all sets, checks exact equality against
/// [`TOOL_OPTIONS`], [`TOOL_SPEC_BLOCKS`], `comparison.drift`, and `comparison.spec_block_drift`,
/// and verifies canonical relative order across certified Layer A option groups before accepting
/// the entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DiskSpecCacheEntry {
    comparison: ActiveXcodeSpecs,
    rules_by_set: Vec<ParsedRuleStore>,
}

/// Upper bound on a cached spec JSON file loaded from disk (32 MiB).
const MAX_SPEC_CACHE_BYTES: u64 = 32 * 1024 * 1024;

/// Verify a cached [`DiskSpecCacheEntry`] reloaded from disk by recomputing EVERY option's
/// canonical SHA-256 `rule_hash` and EVERY spec block's `header_hash` across ALL distinct
/// specification sets, checking exact equality against [`TOOL_OPTIONS`], [`TOOL_SPEC_BLOCKS`],
/// `comparison.drift`, and `comparison.spec_block_drift`, and verifying relative `spec_order`
/// across certified Layer A option groups.
///
/// Returns `false` on ANY tampering, hash mismatch, missing rule/block, relative-order tamper,
/// or drift inconsistency so the caller fails closed and re-parses from the active Xcode
/// `.xcspec` files.
fn verify_disk_cache_entry(entry: &DiskSpecCacheEntry, expected_xcode_build: &str) -> bool {
    let ActiveXcodeSpecs::Compared {
        xcode_build,
        spec_sets,
        options,
        drift,
        spec_block_drift,
    } = &entry.comparison
    else {
        return false;
    };
    if xcode_build != expected_xcode_build
        || *spec_sets == 0
        || *options == 0
        || entry.rules_by_set.len() != *spec_sets
    {
        return false;
    }
    let Some(first_store) = entry.rules_by_set.first() else {
        return false;
    };
    if first_store.options.len() != *options {
        return false;
    }

    let mut recomputed_drift: Vec<ToolOptionDrift> = Vec::new();
    let mut recomputed_block_drift: Vec<SpecBlockDrift> = Vec::new();
    let mut first_blocks: Option<Vec<crate::product_spec::xcspec::ParsedSpecBlock>> = None;

    for store in &entry.rules_by_set {
        let Some(recomputed_options) = store.recompute_and_verify_options() else {
            return false;
        };
        if recomputed_options.is_empty() {
            return false;
        }
        let Some(recomputed_blocks) = store.recompute_and_verify_blocks() else {
            return false;
        };
        for d in diff_tool_options(TOOL_OPTIONS, &recomputed_options) {
            if !recomputed_drift.contains(&d) {
                recomputed_drift.push(d);
            }
        }
        for b in diff_spec_blocks(TOOL_SPEC_BLOCKS, &recomputed_blocks) {
            if !recomputed_block_drift.contains(&b) {
                recomputed_block_drift.push(b);
            }
        }
        if first_blocks.is_none() {
            first_blocks = Some(recomputed_blocks);
        }
    }
    recomputed_drift.sort_by(|a, b| a.name.cmp(&b.name));
    recomputed_block_drift.sort_by(|a, b| {
        (&a.tool, &a.identifier, &a.domain).cmp(&(&b.tool, &b.identifier, &b.domain))
    });
    if recomputed_drift != *drift || recomputed_block_drift != *spec_block_drift {
        return false;
    }

    let drifted_names: BTreeSet<&str> = drift.iter().map(|d| d.name.as_str()).collect();
    for &(name, s_default, s_tool, s_hash, s_conds) in TOOL_OPTIONS {
        if drifted_names.contains(name) {
            continue;
        }
        let Some(stored) = first_store.options.get(name) else {
            return false;
        };
        if stored.default != s_default || stored.tool != s_tool || stored.rule_hash != s_hash {
            return false;
        }
        if stored.conditions.len() != s_conds.len()
            || stored
                .conditions
                .iter()
                .zip(s_conds.iter())
                .any(|(a, b)| a != b)
        {
            return false;
        }
    }
    let drifted_blocks: BTreeSet<(&str, &str, &str)> = spec_block_drift
        .iter()
        .map(|b| (b.tool.as_str(), b.identifier.as_str(), b.domain.as_str()))
        .collect();
    let Some(first_blocks) = first_blocks else {
        return false;
    };
    let first_block_map: BTreeMap<(&str, &str, &str), &str> = first_blocks
        .iter()
        .map(|b| {
            (
                (b.tool.as_str(), b.identifier.as_str(), b.domain.as_str()),
                b.header_hash.as_str(),
            )
        })
        .collect();
    for &(tool, id, domain, s_hash) in TOOL_SPEC_BLOCKS {
        if drifted_blocks.contains(&(tool, id, domain)) {
            continue;
        }
        if first_block_map.get(&(tool, id, domain)) != Some(&s_hash) {
            return false;
        }
    }
    for store in &entry.rules_by_set {
        if !super::rule_eval::verify_store_layer_a_relative_orders(store, &drifted_names) {
            return false;
        }
    }
    true
}

/// Build a [`CertifiedRuleSet`] from a comparison + parsed rule store, admitting ONLY options
/// that have zero drift across every scanned spec set AND whose recomputed SHA-256 rule hash
/// equals the compiled-in static [`TOOL_OPTIONS`] hash.
fn certified_rules_from_compared(
    comparison: &ActiveXcodeSpecs,
    store: &ParsedRuleStore,
) -> Option<Arc<CertifiedRuleSet>> {
    let ActiveXcodeSpecs::Compared {
        xcode_build, drift, ..
    } = comparison
    else {
        return None;
    };
    let drifted_names: BTreeSet<&str> = drift.iter().map(|d| d.name.as_str()).collect();
    let mut certified = CertifiedRuleSet::from_verified(xcode_build.clone(), store);
    certified
        .options
        .retain(|name, _| !drifted_names.contains(name.as_str()));
    Some(Arc::new(certified))
}

/// Compare the specifications of the Xcode at `developer_dir` with [`TOOL_OPTIONS`] and
/// [`TOOL_SPEC_BLOCKS`] (no cache), returning both the drift summary and the preserved semantic
/// rule stores (one per distinct scanned specification set).
pub(crate) fn check_xcode_at_with_rules(
    developer_dir: &Path,
) -> (ActiveXcodeSpecs, Vec<ParsedRuleStore>) {
    let xcode_build = match xcode_build_version(developer_dir) {
        Ok(build) => build,
        Err(specs) => return (specs, Vec::new()),
    };
    let unreadable = |reason: String| {
        (
            ActiveXcodeSpecs::Unreadable {
                xcode_build: xcode_build.clone(),
                reason,
            },
            Vec::new(),
        )
    };
    let allow_optional_older = xcode_build_allows_optional_older_specs(&xcode_build);
    let sets = match spec_sets(developer_dir, allow_optional_older) {
        Ok(sets) => sets,
        Err(reason) => return unreadable(reason),
    };
    if sets.is_empty() {
        return unreadable(format!(
            "no specification set with {} under SharedFrameworks/SwiftBuild.framework or XCBuild.framework",
            TOOL_SPEC_FILES.join(", ")
        ));
    }
    let mut seen_content: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut drift: Vec<ToolOptionDrift> = Vec::new();
    let mut spec_block_drift: Vec<SpecBlockDrift> = Vec::new();
    let mut options = 0usize;
    let mut rule_stores: Vec<ParsedRuleStore> = Vec::new();
    for set in &sets {
        // The files of this set, read once: the bytes hashed to skip a duplicate copy are the
        // bytes parsed. Tag absent optional specs (`0u8`) distinctly from present files (`1u8`)
        // so an absent spec cannot collide with an empty present file.
        let mut h = Sha256::new();
        let mut texts: Vec<(PathBuf, String)> = Vec::with_capacity(TOOL_SPEC_FILES.len());
        for (want, path_opt) in TOOL_SPEC_FILES.iter().zip(set.iter()) {
            let Some(path) = path_opt else {
                h.update([0u8]);
                texts.push((PathBuf::from(want), "()".to_string()));
                continue;
            };
            let bytes = match read_bounded_regular_bytes(path, MAX_SPEC_CACHE_BYTES, None) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return unreadable(format!("reading {}: {}", path.display(), e.short_reason()));
                }
            };
            h.update([1u8]);
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
            match String::from_utf8(bytes) {
                Ok(text) => texts.push((path.clone(), text)),
                Err(e) => return unreadable(format!("reading {}: {e}", path.display())),
            }
        }
        if !seen_content.insert(h.finalize().into()) {
            continue;
        }
        let live = match parse_tool_specs(texts.iter().map(|(p, t)| (p.as_path(), t.as_str()))) {
            Ok(live) if !live.options.is_empty() => live,
            Ok(_) => {
                let first = set
                    .iter()
                    .flatten()
                    .next()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                return unreadable(format!("no options in {first}"));
            }
            Err(e) => return unreadable(format!("{e:#}")),
        };
        if options == 0 {
            options = live.options.len();
        }
        for d in diff_tool_options(TOOL_OPTIONS, &live.options) {
            if !drift.contains(&d) {
                drift.push(d);
            }
        }
        for b in diff_spec_blocks(TOOL_SPEC_BLOCKS, &live.blocks) {
            if !spec_block_drift.contains(&b) {
                spec_block_drift.push(b);
            }
        }
        rule_stores.push(live.rule_store);
    }
    drift.sort_by(|a, b| a.name.cmp(&b.name));
    spec_block_drift.sort_by(|a, b| {
        (&a.tool, &a.identifier, &a.domain).cmp(&(&b.tool, &b.identifier, &b.domain))
    });
    (
        ActiveXcodeSpecs::Compared {
            xcode_build,
            spec_sets: seen_content.len(),
            options,
            drift,
            spec_block_drift,
        },
        rule_stores,
    )
}

/// Compare the specifications of the Xcode at `developer_dir` with [`TOOL_OPTIONS`] and
/// [`TOOL_SPEC_BLOCKS`] (no cache).
pub fn check_xcode_at(developer_dir: &Path) -> ActiveXcodeSpecs {
    check_xcode_at_with_rules(developer_dir).0
}

/// Bumped when the comparison or the cached format changes.
const CACHE_VERSION: &str = "xcspec-guard-v6";

/// SHA-256 of [`TOOL_OPTIONS`] and [`TOOL_SPEC_BLOCKS`], so a cache entry written against another
/// table is not reused.
fn table_digest() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| {
        let mut h = Sha256::new();
        for (name, default, tool, rule_hash, conditions) in TOOL_OPTIONS {
            for part in [name, default, tool, rule_hash] {
                h.update(part.as_bytes());
                h.update(b"\0");
            }
            h.update((conditions.len() as u64).to_le_bytes());
            for cond in *conditions {
                h.update(cond.as_bytes());
                h.update(b"\0");
            }
        }
        h.update(b"\x1e");
        for (tool, identifier, domain, header_hash) in TOOL_SPEC_BLOCKS {
            for part in [tool, identifier, domain, header_hash] {
                h.update(part.as_bytes());
                h.update(b"\0");
            }
        }
        hex::encode(h.finalize())
    })
}

/// On-disk cache file for the Xcode at `developer_dir`: keyed by this xcloom's version and
/// table, the developer directory, the Xcode build and its `version.plist` modification time.
fn cache_file(
    cache_dir: &Path,
    developer_dir: &Path,
    xcode_build: &str,
    version_mtime: u128,
) -> PathBuf {
    let dd = developer_dir.to_string_lossy();
    let mtime = version_mtime.to_string();
    let parts: [&str; 7] = [
        CACHE_VERSION,
        env!("CARGO_PKG_VERSION"),
        TOOL_OPTIONS_XCODE_BUILD,
        table_digest(),
        &dd,
        xcode_build,
        &mtime,
    ];
    let mut h = Sha256::new();
    for part in parts {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
    cache_dir
        .join(CACHE_VERSION)
        .join(format!("{}.json", hex::encode(h.finalize())))
}

/// In-process results by `(developer_dir, xcode_build, version.plist mtime)`.
type MemoEntry = (Arc<ActiveXcodeSpecs>, Option<Arc<CertifiedRuleSet>>);
type Memo = Mutex<BTreeMap<(PathBuf, String, u128), MemoEntry>>;

fn global_memo() -> &'static Memo {
    static MEMO: OnceLock<Memo> = OnceLock::new();
    MEMO.get_or_init(Default::default)
}

/// Per-`developer_dir` cached rule sets keyed by normalized `developer_dir` and validated against
/// `version.plist` modification time so switching `DEVELOPER_DIR` or upgrading Xcode in a
/// long-lived process never serves stale rules from another Xcode, and `Unreadable`/`NoXcode`
/// clears any previous entry for that `developer_dir`.
type ActiveRulesByDir = Mutex<BTreeMap<PathBuf, (u128, Arc<CertifiedRuleSet>)>>;

fn active_rules_map() -> &'static ActiveRulesByDir {
    static RULES_BY_DIR: OnceLock<ActiveRulesByDir> = OnceLock::new();
    RULES_BY_DIR.get_or_init(Default::default)
}

fn normalize_developer_dir_key(dd: &Path) -> PathBuf {
    fs::canonicalize(dd).unwrap_or_else(|_| dd.to_path_buf())
}

fn store_active_rules(dd: &Path, mtime: u128, rules: Option<Arc<CertifiedRuleSet>>) {
    let key = normalize_developer_dir_key(dd);
    let mut map = active_rules_map().lock().unwrap();
    match rules {
        Some(r) => {
            map.insert(key, (mtime, r));
        }
        None => {
            map.remove(&key);
        }
    }
}

/// [`check_xcode_at`] for the active Xcode (`developer_dir`, else `DEVELOPER_DIR`, else the
/// `xcode-select` link, without a subprocess), memoized in-process and, when `cache_dir` is given,
/// on disk per Xcode build. An unreadable Xcode is not cached: it is read again next time.
///
/// In this crate's unit tests it returns [`ActiveXcodeSpecs::TestAssumeMatched`], or what a test
/// installed with `test_specs::install`, so fixtures do not depend on the host's Xcode; other
/// crates' tests get the same after `test_specs::assume_matched` (feature `test-support`).
pub fn check_active_xcode(
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Arc<ActiveXcodeSpecs> {
    if let Some(specs) = test_specs::installed(developer_dir, cache_dir) {
        return specs;
    }
    let Some(dd) = crate::spm_graph::resolve_effective_developer_dir_fast(developer_dir) else {
        return Arc::new(ActiveXcodeSpecs::NoXcode);
    };
    let mtime = version_plist_mtime(&dd);
    let (specs, rules) = check_memoized_with_rules(global_memo(), &dd, cache_dir);
    store_active_rules(&dd, mtime, rules);
    specs
}

/// Hash-certified option rules for the active Xcode (`developer_dir`, else `DEVELOPER_DIR`, else
/// `xcode-select`), sharing the in-process memo and self-verifying disk cache with
/// [`check_active_xcode`].
pub fn active_certified_rules(
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Option<Arc<CertifiedRuleSet>> {
    if let Some(override_rules) = test_specs::installed_rules() {
        return override_rules;
    }
    if let Some(bypass_rules) = test_specs::bypass_rules() {
        return bypass_rules;
    }
    let dd = crate::spm_graph::resolve_effective_developer_dir_fast(developer_dir)?;
    let mtime = version_plist_mtime(&dd);
    let (_, rules) = check_memoized_with_rules(global_memo(), &dd, cache_dir);
    store_active_rules(&dd, mtime, rules.clone());
    rules
}

/// Hash-certified option rules for `developer_dir` (or the current effective Xcode when `None`),
/// scoped by normalized `developer_dir` and `version.plist` mtime so switching Xcode or hitting
/// `NoXcode` / `Unreadable` never returns stale rules from another Xcode.
pub fn certified_rules_for_developer_dir(
    developer_dir: Option<&Path>,
) -> Option<Arc<CertifiedRuleSet>> {
    if let Some(override_rules) = test_specs::installed_rules() {
        return override_rules;
    }
    if let Some(bypass_rules) = test_specs::bypass_rules() {
        return bypass_rules;
    }
    let dd = crate::spm_graph::resolve_effective_developer_dir_fast(developer_dir)?;
    let mtime = version_plist_mtime(&dd);
    let key = normalize_developer_dir_key(&dd);
    if let Some((cached_mtime, cached_rules)) = active_rules_map().lock().unwrap().get(&key)
        && *cached_mtime == mtime
    {
        return Some(Arc::clone(cached_rules));
    }
    active_certified_rules(Some(&dd), None)
}

/// Hash-certified option rules currently loaded for the active Xcode (O(1) after
/// [`check_active_xcode`], scoped by the active `developer_dir` and `version.plist` mtime, lazily
/// populated on first call on macOS, `None` when no Xcode is available or unreadable; under
/// [`ActiveXcodeSpecs::TestAssumeMatched`] returns the recorded Xcode 27.2 Layer A rule snapshot
/// unless overridden by `test_specs::install_rules`).
pub fn current_certified_rules() -> Option<Arc<CertifiedRuleSet>> {
    certified_rules_for_developer_dir(None)
}

/// [`check_active_xcode`] for the resolved developer directory `dd`, memoized in `memo`.
#[cfg(test)]
fn check_memoized(memo: &Memo, dd: &Path, cache_dir: Option<&Path>) -> Arc<ActiveXcodeSpecs> {
    check_memoized_with_rules(memo, dd, cache_dir).0
}

fn check_memoized_with_rules(memo: &Memo, dd: &Path, cache_dir: Option<&Path>) -> MemoEntry {
    let build = match xcode_build_version(dd) {
        Ok(build) => build,
        Err(specs) => return (Arc::new(specs), None),
    };
    let mtime = version_plist_mtime(dd);
    let key = (normalize_developer_dir_key(dd), build, mtime);
    if let Some(hit) = memo.lock().unwrap().get(&key) {
        return hit.clone();
    }
    let disk = cache_dir.map(|c| cache_file(c, dd, &key.1, mtime));
    let (comparison, stores) = load_or_compare_with_rules(dd, &key.1, disk.as_deref());
    let rules = stores
        .first()
        .and_then(|s| certified_rules_from_compared(&comparison, s));
    let entry = (Arc::new(comparison), rules);
    if !matches!(*entry.0, ActiveXcodeSpecs::Unreadable { .. }) {
        memo.lock().unwrap().insert(key, entry.clone());
    }
    entry
}

/// The cached comparison and verified rule stores for Xcode `xcode_build` at `developer_dir` from
/// `disk`, else a fresh [`check_xcode_at_with_rules`] written there when it completed.
///
/// Every disk reload runs [`verify_disk_cache_entry`], recomputing every cached rule's SHA-256
/// hash (including `spec_order`) and every spec-block header hash across all specification sets
/// and checking exact equality against [`TOOL_OPTIONS`], [`TOOL_SPEC_BLOCKS`],
/// `comparison.drift`, and `comparison.spec_block_drift`; any tampering or mismatch rejects the
/// cache file and re-parses from the active Xcode `.xcspec` files. Each writer renames its own
/// temporary file into place, so concurrent runs leave one whole entry.
fn load_or_compare_with_rules(
    developer_dir: &Path,
    xcode_build: &str,
    disk: Option<&Path>,
) -> (ActiveXcodeSpecs, Vec<ParsedRuleStore>) {
    let cached = disk
        .and_then(|p| read_bounded_regular_bytes(p, MAX_SPEC_CACHE_BYTES, None).ok())
        .and_then(|b| serde_json::from_slice::<DiskSpecCacheEntry>(&b).ok())
        .filter(|entry| verify_disk_cache_entry(entry, xcode_build));
    if let Some(entry) = cached {
        return (entry.comparison, entry.rules_by_set);
    }
    let (fresh, stores) = check_xcode_at_with_rules(developer_dir);
    if let (Some(p), ActiveXcodeSpecs::Compared { .. }) = (disk, &fresh)
        && !stores.is_empty()
        && let (Some(parent), Some(stem)) = (p.parent(), p.file_stem().and_then(|s| s.to_str()))
        && fs::create_dir_all(parent).is_ok()
    {
        let payload = DiskSpecCacheEntry {
            comparison: fresh.clone(),
            rules_by_set: stores.clone(),
        };
        if let Ok(json) = serde_json::to_vec(&payload) {
            let tmp = unique_cache_tmp_path(parent, stem, "json");
            if fs::write(&tmp, json).is_err() || fs::rename(&tmp, p).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
    (fresh, stores)
}

#[cfg(test)]
fn load_or_compare(
    developer_dir: &Path,
    xcode_build: &str,
    disk: Option<&Path>,
) -> ActiveXcodeSpecs {
    load_or_compare_with_rules(developer_dir, xcode_build, disk).0
}

/// What [`check_active_xcode`] returns in tests: this crate's unit tests (by default, or what a
/// test installed on its thread) and other crates' tests that opted in with
/// [`test_specs::assume_matched`].
#[cfg(any(test, feature = "test-support"))]
pub mod test_specs {
    use super::ActiveXcodeSpecs;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};

    /// Set for the whole process: every [`super::check_active_xcode`] reports
    /// [`ActiveXcodeSpecs::TestAssumeMatched`]. On from the start in this crate's unit tests.
    static ASSUME_MATCHED: AtomicBool = AtomicBool::new(cfg!(test));

    /// Recorded hash-certified Xcode 27.2 (`TOOL_OPTIONS_XCODE_BUILD`) Layer A `.xcspec` rule
    /// snapshot used by T0 unit tests under `TestAssumeMatched` / `assume_matched()`, verified
    /// against `TOOL_OPTIONS` via [`super::CertifiedRuleSet::from_verified`] on first load so T0
    /// tests exercise the single spec-driven Layer A evaluator on both macOS and Linux.
    pub fn recorded_layer_a_rules() -> Arc<super::CertifiedRuleSet> {
        static RECORDED: OnceLock<Arc<super::CertifiedRuleSet>> = OnceLock::new();
        Arc::clone(RECORDED.get_or_init(|| {
            let store: super::ParsedRuleStore =
                serde_json::from_str(include_str!("layer_a_test_snapshot.json"))
                    .expect("parse committed Layer A xcspec test snapshot");
            let rules = super::CertifiedRuleSet::from_verified(
                super::TOOL_OPTIONS_XCODE_BUILD.to_string(),
                &store,
            );
            assert!(
                crate::product_spec::rule_eval::CERTIFIED_LAYER_A_ORDER_GROUPS
                    .iter()
                    .all(|group| {
                        crate::product_spec::rule_eval::verify_batch_relative_order(&rules, group)
                            .is_ok()
                            && group.iter().all(|name| rules.get(name).is_some())
                    }),
                "committed Layer A xcspec test snapshot failed certification against TOOL_OPTIONS"
            );
            Arc::new(rules)
        }))
    }

    /// From now on, every [`super::check_active_xcode`] in this process reports
    /// [`ActiveXcodeSpecs::TestAssumeMatched`]: for tests whose fixtures must build on the Direct
    /// engine whichever Xcode the host has. Process-wide because the check can run on any thread
    /// of a build.
    pub fn assume_matched() {
        ASSUME_MATCHED.store(true, Ordering::Relaxed);
    }

    pub(super) fn bypass_for_flag(enabled: bool) -> Option<Arc<ActiveXcodeSpecs>> {
        enabled.then(|| Arc::new(ActiveXcodeSpecs::TestAssumeMatched))
    }

    pub(super) fn installed(
        developer_dir: Option<&Path>,
        cache_dir: Option<&Path>,
    ) -> Option<Arc<ActiveXcodeSpecs>> {
        #[cfg(test)]
        if let Some(specs) = on_this_thread::take_call(developer_dir, cache_dir) {
            return Some(specs);
        }
        #[cfg(not(test))]
        let _ = (developer_dir, cache_dir);
        bypass_for_flag(ASSUME_MATCHED.load(Ordering::Relaxed))
    }

    pub(super) fn bypass_rules() -> Option<Option<Arc<super::CertifiedRuleSet>>> {
        #[cfg(test)]
        if let Some(specs) = on_this_thread::peek_specs() {
            return match *specs {
                ActiveXcodeSpecs::TestAssumeMatched | ActiveXcodeSpecs::Compared { .. } => {
                    Some(Some(recorded_layer_a_rules()))
                }
                ActiveXcodeSpecs::NoXcode | ActiveXcodeSpecs::Unreadable { .. } => Some(None),
            };
        }
        ASSUME_MATCHED
            .load(Ordering::Relaxed)
            .then(|| Some(recorded_layer_a_rules()))
    }

    pub(super) fn installed_rules() -> Option<Option<Arc<super::CertifiedRuleSet>>> {
        #[cfg(test)]
        {
            on_this_thread::get_rules()
        }
        #[cfg(not(test))]
        {
            None
        }
    }

    #[cfg(test)]
    pub(crate) use on_this_thread::{install, install_rules};

    #[cfg(test)]
    mod on_this_thread {
        use super::super::CertifiedRuleSet;
        use super::ActiveXcodeSpecs;
        use std::cell::RefCell;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;

        /// `(developer_dir, cache_dir)` a `check_active_xcode` call was given.
        pub(crate) type Call = (Option<PathBuf>, Option<PathBuf>);

        struct Installed {
            specs: Arc<ActiveXcodeSpecs>,
            calls: Vec<Call>,
        }

        thread_local! {
            static INSTALLED: RefCell<Option<Installed>> = const { RefCell::new(None) };
            static INSTALLED_RULES: RefCell<Option<Option<Arc<CertifiedRuleSet>>>> =
                const { RefCell::new(None) };
        }

        /// Until the guard drops, `check_active_xcode` on this thread returns `specs` and records
        /// its arguments.
        pub(crate) fn install(specs: ActiveXcodeSpecs) -> Guard {
            INSTALLED.with(|i| {
                *i.borrow_mut() = Some(Installed {
                    specs: Arc::new(specs),
                    calls: Vec::new(),
                })
            });
            Guard(())
        }

        /// Until the guard drops, `current_certified_rules` and `active_certified_rules` on this
        /// thread return `rules`.
        pub(crate) fn install_rules(rules: Option<Arc<CertifiedRuleSet>>) -> RulesGuard {
            INSTALLED_RULES.with(|r| {
                *r.borrow_mut() = Some(rules);
            });
            RulesGuard(())
        }

        pub(crate) struct RulesGuard(());

        impl Drop for RulesGuard {
            fn drop(&mut self) {
                INSTALLED_RULES.with(|r| *r.borrow_mut() = None);
            }
        }

        pub(super) fn peek_specs() -> Option<Arc<ActiveXcodeSpecs>> {
            INSTALLED.with(|i| i.borrow().as_ref().map(|x| Arc::clone(&x.specs)))
        }

        pub(super) fn get_rules() -> Option<Option<Arc<CertifiedRuleSet>>> {
            INSTALLED_RULES.with(|r| r.borrow().clone())
        }

        pub(crate) struct Guard(());

        impl Guard {
            /// The calls made on this thread since [`install`].
            pub(crate) fn calls(&self) -> Vec<Call> {
                INSTALLED.with(|i| {
                    i.borrow()
                        .as_ref()
                        .map(|x| x.calls.clone())
                        .unwrap_or_default()
                })
            }
        }

        impl Drop for Guard {
            fn drop(&mut self) {
                INSTALLED.with(|i| *i.borrow_mut() = None);
            }
        }

        /// What a test installed on this thread, recording the call's arguments.
        pub(super) fn take_call(
            developer_dir: Option<&Path>,
            cache_dir: Option<&Path>,
        ) -> Option<Arc<ActiveXcodeSpecs>> {
            INSTALLED.with(|i| {
                i.borrow_mut().as_mut().map(|x| {
                    x.calls.push((
                        developer_dir.map(Path::to_path_buf),
                        cache_dir.map(Path::to_path_buf),
                    ));
                    x.specs.clone()
                })
            })
        }
    }
}

#[cfg(not(any(test, feature = "test-support")))]
mod test_specs {
    use super::{ActiveXcodeSpecs, CertifiedRuleSet};
    use std::path::Path;
    use std::sync::Arc;

    pub(super) fn installed(_: Option<&Path>, _: Option<&Path>) -> Option<Arc<ActiveXcodeSpecs>> {
        None
    }

    pub(super) fn bypass_rules() -> Option<Option<Arc<CertifiedRuleSet>>> {
        None
    }

    pub(super) fn installed_rules() -> Option<Option<Arc<CertifiedRuleSet>>> {
        None
    }
}

#[cfg(test)]
#[path = "live_tests.rs"]
mod tests;
