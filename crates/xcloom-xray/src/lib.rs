pub mod arm64;
pub mod car;
pub mod code_size;
pub mod dead_strip;
pub mod macho_deep;
pub mod order_file;
pub mod order_verify;
pub mod reachability;
pub mod report;
mod strip_audit;
pub mod symbols;
pub mod thinning;

pub use arm64::{
    decode_arm64_stream_targets, decode_arm64_word, Arm64DecodedTarget, Arm64TargetKind,
};
pub use car::AssetKind;
pub use dead_strip::{DeadFunctionEntry, DeadStripAudit, UnusedResourceEntry};
pub use macho_deep::{
    inspect_macho_deep, inspect_macho_file_build_versions, MachoBinaryAudit,
    MachoSliceBuildVersion, MachoSliceSize, SymtabBreakdown,
};
pub use order_file::{
    generate_startup_order_file, parse_apple_sample_output, profile_process_order,
    resolve_raw_pc_trace, sanitizer_coverage_build_flags, write_order_probe_c,
    LiveSampleOrderOptions, OrderBuildFlags, SampleContext, TracedOrderReport,
    MIN_SAMPLED_ORDER_SYMBOLS, XCLOOM_ORDER_PROBE_C,
};
pub use order_verify::{
    analyze_linkmap_file_order_contribution, analyze_linkmap_order_contribution,
    build_alternating_schedule, classify_linkmap_object, parse_order_file_symbols,
    render_linkmap_leaderboard_markdown, render_order_verify_json, render_order_verify_markdown,
    verify_macho_order_layout, verify_order_file_ab, AbArm, AbRoundMeasurement, AbScheduleStep,
    AbVerifyTarget, HotSymbolContribution, LaunchRusageSample, LinkMapOrderAnalysis,
    MachoOrderLayoutCheck, OrderFileEntry, OrderVerifyOptions, OrderVerifyReport,
    OrderVerifyStatus, PackageLaunchContribution, PackageOwnerKind,
};
pub use reachability::{
    analyze_macho_reachability, evaluate_reachability_graph, extract_macho_reachability_graph,
    MachoReachabilityGraph, ReachabilitySummary,
};
pub use thinning::{ThinningEstimate, THINNING_DEVICE};

use anyhow::{bail, Context, Result};
use car::{parse_assets_car, CarSummary};
use code_size::{attribute_macho_code, DsymIndex};
use dead_strip::{
    collect_json_resource_tokens, collect_plist_resource_tokens, extract_macho_dead_strip_facts,
    finalize_dead_strip_audit, MachoDeadStripFacts, MAX_JSON_RESOURCE_SCAN_BYTES,
    MAX_PLIST_RESOURCE_SCAN_BYTES,
};
use macho_deep::is_probably_macho;
use plist::Value;
use rayon::prelude::*;
use reachability::extract_imported_external_symbols;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;
use strip_audit::symtab_insight;
use symbols::{demangle_symbol, parse_xcode_linkmap, SymbolAttributionSummary};
use xcloom_core::zip_read::ZipArchiveReader;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSizeEntry {
    pub path: String,
    pub category: String,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub each_bytes: u64,
    pub wasted_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ColdStartAudit {
    pub total_static_initializers: usize,
    pub total_objc_nonlazy_load_classes: usize,
    pub total_objc_classes: usize,
    pub embedded_dynamic_libraries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayInsight {
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub estimated_savings_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayReport {
    pub target_path: String,
    pub app_name: String,
    pub bundle_id: String,
    pub short_version: String,
    pub build_version: String,
    /// Total install size in bytes (alias of `uncompressed_bytes` for consistent JSON queries).
    #[serde(default)]
    pub total_bytes: u64,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    /// `true` when `compressed_bytes` (and the thinned figures derived from it) come from fixed
    /// per-file-type ratios rather than a ZIP's recorded sizes: every target except an `.ipa`.
    #[serde(default)]
    pub compressed_is_estimate: bool,
    /// Estimated download for one iPhone after App Thinning; `None` when it cannot be
    /// estimated (see `thinned_unavailable_reason`).
    pub thinned_compressed_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinning: Option<ThinningEstimate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinned_unavailable_reason: Option<String>,
    pub categories: Vec<(String, u64)>,
    pub binaries: Vec<MachoBinaryAudit>,
    pub asset_catalogs: BTreeMap<String, CarSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_attribution: Option<SymbolAttributionSummary>,
    pub duplicates: Vec<DuplicateGroup>,
    pub cold_start: ColdStartAudit,
    #[serde(default)]
    pub dead_strip: DeadStripAudit,
    pub insights: Vec<XrayInsight>,
    pub top_files: Vec<FileSizeEntry>,
    #[serde(default, skip_serializing)]
    pub all_file_sizes: BTreeMap<String, u64>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayDiffReport {
    pub baseline_uncompressed_bytes: u64,
    pub candidate_uncompressed_bytes: u64,
    pub delta_uncompressed_bytes: i64,
    pub delta_uncompressed_pct: f64,
    pub baseline_compressed_bytes: u64,
    pub candidate_compressed_bytes: u64,
    pub delta_compressed_bytes: i64,
    /// Either side's compressed size is an estimate (see [`XrayReport::compressed_is_estimate`]).
    #[serde(default)]
    pub compressed_is_estimate: bool,
    pub baseline_thinned_compressed_bytes: Option<u64>,
    pub candidate_thinned_compressed_bytes: Option<u64>,
    /// `None` when either side has no thinned estimate.
    pub delta_thinned_compressed_bytes: Option<i64>,
    pub baseline_static_initializers: usize,
    pub candidate_static_initializers: usize,
    pub module_deltas: Vec<(String, i64)>,
    pub symbol_deltas: Vec<(String, i64)>,
    pub top_file_deltas: Vec<(String, i64)>,
}

struct AnalyzedItem {
    entry: FileSizeEntry,
    macho: Option<MachoBinaryAudit>,
    car: Option<(String, CarSummary)>,
    /// An `Assets.car` that failed to parse.
    car_parse_failed: bool,
    sym_attr: Option<SymbolAttributionSummary>,
    dead_facts: Option<MachoDeadStripFacts>,
    reach_graph: Option<MachoReachabilityGraph>,
    imported_syms: Option<HashSet<String>>,
    plist_tokens: Option<HashSet<String>>,
}

fn categorize_path(rel_path: &str, is_macho: bool) -> &'static str {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".car") {
        "Asset Catalogs (CAR)"
    } else if rel_path.contains("Frameworks/") || lower.ends_with(".dylib") {
        "Frameworks & Dylibs"
    } else if rel_path.contains("PlugIns/")
        || rel_path.contains("Extensions/")
        || lower.contains(".appex/")
    {
        "App Extensions"
    } else if is_macho {
        "Mach-O Binaries"
    } else if lower.contains(".mlmodelc/") || lower.ends_with(".mil") || lower.ends_with(".mlmodel")
    {
        "ML Models"
    } else if lower.contains(".lproj/")
        || lower.ends_with(".loctable")
        || lower.ends_with(".strings")
    {
        "Localizations"
    } else if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".heic")
        || lower.ends_with(".pdf")
        || lower.ends_with(".ttf")
        || lower.ends_with(".otf")
        || lower.ends_with(".mp4")
        || lower.ends_with(".m4a")
        || lower.ends_with(".wav")
    {
        "Media & Fonts"
    } else {
        "Other Resources"
    }
}

fn estimate_compressed_size(rel_path: &str, uncomp_len: u64) -> u64 {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".car")
        || lower.ends_with(".mp4")
        || lower.ends_with(".heic")
    {
        (uncomp_len as f64 * 0.96) as u64
    } else {
        (uncomp_len as f64 * 0.43) as u64
    }
}

fn stream_file_sha256(path: &Path) -> Result<(u64, String, [u8; 32])> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    let mut first32 = [0u8; 32];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if total == 0 {
            let take = n.min(32);
            first32[..take].copy_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize()), first32))
}

fn analyze_in_memory_bytes(
    rel_path: String,
    compressed_bytes: u64,
    bytes: &[u8],
    dsyms: &DsymIndex,
) -> AnalyzedItem {
    let macho = if is_probably_macho(bytes) {
        inspect_macho_deep(&rel_path, bytes).ok()
    } else {
        None
    };
    analyze_in_memory_bytes_with_macho(rel_path, compressed_bytes, bytes, dsyms, macho)
}

fn analyze_in_memory_bytes_with_macho(
    rel_path: String,
    compressed_bytes: u64,
    bytes: &[u8],
    dsyms: &DsymIndex,
    macho: Option<MachoBinaryAudit>,
) -> AnalyzedItem {
    let sha256 = hex::encode(Sha256::digest(bytes));
    let is_dsym = rel_path.contains(".dSYM/");

    let lower = rel_path.to_ascii_lowercase();
    let sym_attr = if macho.is_some() && !is_dsym {
        attribute_macho_code(bytes, dsyms, 15).map(|mut s| {
            if let Some(reason) = s.data_unsized_reason.take() {
                s.data_unsized_reason = Some(format!("{rel_path}: {reason}"));
            }
            s
        })
    } else if lower.ends_with("linkmap.txt") && bytes.len() <= 64 * 1024 * 1024 {
        std::str::from_utf8(bytes)
            .ok()
            .and_then(|txt| parse_xcode_linkmap(txt, 15).ok())
    } else {
        None
    };

    let (dead_facts, reach_graph, imported_syms) = if macho.is_some() && !is_dsym {
        let df = extract_macho_dead_strip_facts(bytes);
        let imp = extract_imported_external_symbols(bytes);
        let rg = extract_macho_reachability_graph(bytes).map(|mut g| {
            // Stripped binaries leave most functions unnamed; the matching dSYM names them.
            let names = code_size::dsym_symbol_names(bytes, dsyms);
            if !names.is_empty() {
                g.name_unnamed_functions(|addr| names.get(&addr).map(|n| demangle_symbol(n)));
            }
            g
        });
        (df, rg, (!imp.is_empty()).then_some(imp))
    } else {
        (None, None, None)
    };

    let plist_tokens = if !is_dsym {
        if (lower.ends_with(".plist") || lower.ends_with(".xcprivacy"))
            && bytes.len() <= MAX_PLIST_RESOURCE_SCAN_BYTES
        {
            let mut set = HashSet::new();
            collect_plist_resource_tokens(bytes, &mut set);
            (!set.is_empty()).then_some(set)
        } else if lower.ends_with(".json") && bytes.len() <= MAX_JSON_RESOURCE_SCAN_BYTES {
            let mut set = HashSet::new();
            collect_json_resource_tokens(bytes, &mut set);
            (!set.is_empty()).then_some(set)
        } else {
            None
        }
    } else {
        None
    };

    let car = if rel_path.ends_with(".car") {
        parse_assets_car(bytes, 30)
            .ok()
            .map(|c| (rel_path.clone(), c))
    } else {
        None
    };
    let car_parse_failed = rel_path.ends_with(".car") && car.is_none();

    let cat = categorize_path(&rel_path, macho.is_some()).to_string();
    let entry = FileSizeEntry {
        path: rel_path,
        category: cat,
        uncompressed_bytes: bytes.len() as u64,
        compressed_bytes,
        sha256,
    };
    AnalyzedItem {
        entry,
        macho,
        car,
        car_parse_failed,
        sym_attr,
        dead_facts,
        reach_graph,
        imported_syms,
        plist_tokens,
    }
}

/// Stream-analyze an `.ipa` / `.zip` one entry at a time so multi-GB game/ML IPAs never buffer all files in RAM!
fn analyze_from_ipa(
    ipa_path: &Path,
    dsyms: &DsymIndex,
) -> Result<(Vec<AnalyzedItem>, Option<Vec<u8>>, u64)> {
    let mut zr = ZipArchiveReader::open(ipa_path)?;
    let metas: Vec<_> = zr
        .entries()
        .iter()
        .filter(|m| !m.is_dir() && !m.is_symlink() && m.name.starts_with("Payload/"))
        .cloned()
        .collect();

    let app_prefix = metas
        .iter()
        .find_map(|m| {
            let rest = m.name.strip_prefix("Payload/")?;
            let app_seg = rest.split('/').next()?;
            if app_seg.ends_with(".app") {
                Some(format!("Payload/{app_seg}/"))
            } else {
                None
            }
        })
        .unwrap_or_else(|| "Payload/".to_string());

    let mut analyzed = Vec::with_capacity(metas.len());
    let mut info_plist_bytes = None;
    let mut payload_compressed_sum = 0u64;

    for m in metas {
        let rel = m
            .name
            .strip_prefix(&app_prefix)
            .unwrap_or(&m.name)
            .to_string();
        payload_compressed_sum += m.compressed_size;
        let data = zr.read_member_bytes(&m)?;
        if (rel == "Info.plist" || rel == "Contents/Info.plist") && info_plist_bytes.is_none() {
            info_plist_bytes = Some(data.clone());
        }
        let item = analyze_in_memory_bytes(rel, m.compressed_size, &data, dsyms);
        // `data` drops immediately at end of loop iteration — O(single_entry) peak RAM!
        analyzed.push(item);
    }

    let ipa_disk = fs::metadata(ipa_path)?.len();
    let effective_comp = if payload_compressed_sum > 0 {
        payload_compressed_sum
    } else {
        ipa_disk
    };
    Ok((analyzed, info_plist_bytes, effective_comp))
}

fn analyze_from_app_dir(
    app_dir: &Path,
    dsyms: &DsymIndex,
) -> Result<(Vec<AnalyzedItem>, Option<Vec<u8>>, u64)> {
    let mut paths = Vec::new();
    walk_dir_files(app_dir, &mut paths)?;

    let mut info_plist_bytes = None;
    for cand in ["Info.plist", "Contents/Info.plist"] {
        let ip = app_dir.join(cand);
        if let Ok(sm) = fs::symlink_metadata(&ip)
            && !sm.file_type().is_symlink()
            && sm.file_type().is_file()
            && sm.len() <= MAX_PLIST_RESOURCE_SCAN_BYTES as u64
        {
            info_plist_bytes = fs::read(&ip).ok();
            break;
        }
    }

    let analyzed: Vec<AnalyzedItem> = paths
        .into_par_iter()
        .map(|p| -> Result<AnalyzedItem> {
            let rel = p
                .strip_prefix(app_dir)?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let meta_len = fs::metadata(&p)?.len();
            let est_comp = estimate_compressed_size(&rel, meta_len);

            // Stream-hash large (> 4 MB) non-CAR / non-Mach-O media & ML files in 64 KB chunks!
            let lower = rel.to_ascii_lowercase();
            let maybe_special = lower.ends_with(".car")
                || lower.ends_with("linkmap.txt")
                || meta_len <= 4 * 1024 * 1024;
            if !maybe_special {
                let (sz, sha, first32) = stream_file_sha256(&p)?;
                if !is_probably_macho(&first32) {
                    let cat = categorize_path(&rel, false).to_string();
                    return Ok(AnalyzedItem {
                        entry: FileSizeEntry {
                            path: rel,
                            category: cat,
                            uncompressed_bytes: sz,
                            compressed_bytes: est_comp,
                            sha256: sha,
                        },
                        macho: None,
                        car: None,
                        car_parse_failed: false,
                        sym_attr: None,
                        dead_facts: None,
                        reach_graph: None,
                        imported_syms: None,
                        plist_tokens: None,
                    });
                }
            }
            let bytes = fs::read(&p)?;
            Ok(analyze_in_memory_bytes(rel, est_comp, &bytes, dsyms))
        })
        .collect::<Result<Vec<_>>>()?;

    let est_total_comp = analyzed.iter().map(|i| i.entry.compressed_bytes).sum();
    Ok((analyzed, info_plist_bytes, est_total_comp))
}

fn walk_dir_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        let sm = fs::symlink_metadata(&p)?;
        if sm.file_type().is_symlink() {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == ".DS_Store" || fname.starts_with("._") {
            continue;
        }
        if sm.is_dir() {
            walk_dir_files(&p, out)?;
        } else if sm.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

enum SimulatorSliceDisposition {
    /// Fat binary containing an `x86_64` or `i386` slice alongside another slice;
    /// stripping the x86 slice via `lipo -remove` is genuinely applicable.
    FatWithRemovableX86 {
        removable_arch: &'static str,
        x86_slices: u64,
        total_slices: u64,
    },
    /// Fat binary combining device and non-x86 simulator slices (e.g. `arm64e` ios + `arm64` ios-simulator).
    FatWithEmbeddedArmSimulator { sim_slices: u64, total_slices: u64 },
    /// Thin simulator-only binary (e.g. single-slice `arm64` `ios-simulator`) — not strippable with `lipo`.
    SimulatorOnly { archs: String, platforms: String },
}

fn classify_simulator_slice_disposition(b: &MachoBinaryAudit) -> Option<SimulatorSliceDisposition> {
    if !b.has_simulator_or_x86_slice || b.relative_path.contains(".dSYM/") {
        return None;
    }

    if !b.build_versions.is_empty() && b.build_versions.iter().all(|v| v.platform == "macos") {
        return None;
    }

    let total_slices = b.build_versions.len().max(b.archs.len()).max(1) as u64;
    let is_fat = total_slices > 1;
    let has_x86_64 = b.archs.iter().any(|a| a == "x86_64");
    let has_i386 = b.archs.iter().any(|a| a == "i386");
    let has_x86 = has_x86_64 || has_i386;

    let sim_platforms: Vec<&str> = b
        .build_versions
        .iter()
        .filter(|v| v.platform.ends_with("-simulator"))
        .map(|v| v.platform.as_str())
        .collect();
    let has_sim_platform = !sim_platforms.is_empty();
    let has_device_platform = b
        .build_versions
        .iter()
        .any(|v| !v.platform.ends_with("-simulator"));

    if is_fat && has_x86 {
        let x86_slices = if !b.build_versions.is_empty() {
            b.build_versions
                .iter()
                .filter(|v| v.arch == "x86_64" || v.arch == "i386")
                .count()
                .max(1) as u64
        } else {
            b.archs
                .iter()
                .filter(|a| a.as_str() == "x86_64" || a.as_str() == "i386")
                .count()
                .max(1) as u64
        };
        let removable_arch = if has_x86_64 { "x86_64" } else { "i386" };
        return Some(SimulatorSliceDisposition::FatWithRemovableX86 {
            removable_arch,
            x86_slices,
            total_slices,
        });
    }

    if is_fat && has_sim_platform && has_device_platform {
        return Some(SimulatorSliceDisposition::FatWithEmbeddedArmSimulator {
            sim_slices: sim_platforms.len() as u64,
            total_slices,
        });
    }

    if has_sim_platform {
        let mut uniq_plats: Vec<&str> = Vec::new();
        for p in sim_platforms {
            if !uniq_plats.contains(&p) {
                uniq_plats.push(p);
            }
        }
        let archs = if b.archs.is_empty() {
            "unknown".to_string()
        } else {
            b.archs.join("+")
        };
        return Some(SimulatorSliceDisposition::SimulatorOnly {
            archs,
            platforms: uniq_plats.join(", "),
        });
    }

    None
}

/// Inspect an `.ipa`, `.xcarchive`, `.app` bundle, or Mach-O binary in pure Rust!
pub fn analyze_target(path: &Path) -> Result<XrayReport> {
    analyze_target_with_linkmap(path, None)
}

/// Inspect an `.ipa`, `.xcarchive`, `.app` bundle, or Mach-O binary with an optional Xcode `-map` `LinkMap.txt`
/// for exact module-level and symbol-level size attribution.
pub fn analyze_target_with_linkmap(path: &Path, linkmap_path: Option<&Path>) -> Result<XrayReport> {
    analyze_target_with_inputs(
        path,
        &XrayInputs {
            linkmap: linkmap_path.map(Path::to_path_buf),
            ..Default::default()
        },
    )
}

/// Optional inputs of an X-Ray run, shared by the CLI and the MCP tool.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XrayInputs {
    /// Xcode `-map` LinkMap for object-level module and symbol attribution.
    #[serde(default)]
    pub linkmap: Option<PathBuf>,
    /// `.dSYM` bundles, `.xcarchive`s or DWARF files to use in addition to the dSYMs found next
    /// to the target (see [`sibling_dsym_bundles`]). The CLI flag and MCP key are `dsym`.
    #[serde(default, alias = "dsym")]
    pub dsyms: Vec<PathBuf>,
}

/// dSYM bundles stored next to an X-Ray target: `<archive>/dSYMs/*.dSYM` for an `.xcarchive`,
/// otherwise `*.dSYM` in the folder holding the `.app`/`.ipa` (where Xcode and xcloom write build
/// products). For a binary inside a bundle, the folder holding the bundle is searched.
pub fn sibling_dsym_bundles(target: &Path) -> Vec<PathBuf> {
    let ext_of = |p: &Path| {
        p.extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let mut dirs = Vec::new();
    if ext_of(target) == "xcarchive" {
        dirs.push(target.join("dSYMs"));
    } else if let Some(parent) = target.parent() {
        dirs.push(parent.to_path_buf());
        if matches!(ext_of(parent).as_str(), "app" | "framework" | "appex")
            && let Some(grand) = parent.parent()
        {
            dirs.push(grand.to_path_buf());
        }
    }
    let mut out: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| fs::read_dir(d).ok())
        .flat_map(|rd| rd.flatten().map(|e| e.path()))
        .filter(|p| ext_of(p) == "dsym" && p.is_dir())
        .collect();
    out.sort();
    out
}

/// Inspect an `.ipa`, `.xcarchive`, `.app` bundle, or Mach-O binary. Functions are sized from
/// `LC_FUNCTION_STARTS`; dSYMs from `inputs.dsyms` and [`sibling_dsym_bundles`] name stripped
/// functions and attribute them to modules through DWARF.
pub fn analyze_target_with_inputs(path: &Path, inputs: &XrayInputs) -> Result<XrayReport> {
    let t0 = Instant::now();
    if fs::symlink_metadata(path).is_err() {
        bail!("X-Ray target does not exist: {}", path.display());
    }
    let linkmap_path = inputs.linkmap.as_deref();
    let mut dsym_paths = inputs.dsyms.clone();
    dsym_paths.extend(sibling_dsym_bundles(path));
    let dsyms = DsymIndex::load_paths(&dsym_paths);
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_bundle = !path.is_file() || ext == "ipa" || ext == "zip";
    let is_zip = path.is_file() && (ext == "ipa" || ext == "zip");
    let (analyzed, info_plist_bytes, total_compressed) = if is_zip {
        analyze_from_ipa(path, &dsyms)?
    } else if path.is_file() {
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if !is_probably_macho(&bytes) {
            bail!(
                "unsupported X-Ray file target {} (expected .ipa, .xcarchive, .app, or Mach-O)",
                path.display()
            );
        }
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Binary")
            .to_string();
        let est_comp = estimate_compressed_size(&fname, bytes.len() as u64);
        let macho = inspect_macho_deep(&fname, &bytes)?;
        let item = analyze_in_memory_bytes_with_macho(fname, est_comp, &bytes, &dsyms, Some(macho));
        (vec![item], None, est_comp)
    } else if path.is_dir() && ext == "xcarchive" {
        let apps_dir = path.join("Products").join("Applications");
        let app_dir = fs::read_dir(&apps_dir)
            .with_context(|| format!("reading {}", apps_dir.display()))?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
            .ok_or_else(|| anyhow::anyhow!("no .app inside {}", apps_dir.display()))?;
        analyze_from_app_dir(&app_dir, &dsyms)?
    } else if path.is_dir() {
        analyze_from_app_dir(path, &dsyms)?
    } else {
        bail!(
            "unsupported X-Ray target {} (expected .ipa, .xcarchive, .app, or Mach-O)",
            path.display()
        );
    };

    let mut app_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("App")
        .to_string();
    let mut bundle_id = String::from("unknown");
    let mut short_version = String::from("0.0");
    let mut build_version = String::from("0");

    let mut catalog_tokens_by_source: Vec<(String, HashSet<String>)> = Vec::new();
    if let Some(ref ib) = info_plist_bytes {
        let mut info_tokens = HashSet::new();
        collect_plist_resource_tokens(ib, &mut info_tokens);
        if !info_tokens.is_empty() {
            catalog_tokens_by_source.push(("Info.plist".to_string(), info_tokens));
        }
        if let Ok(Value::Dictionary(d)) = Value::from_reader(Cursor::new(ib)) {
            if let Some(n) = d
                .get("CFBundleDisplayName")
                .or_else(|| d.get("CFBundleName"))
                .and_then(|v| v.as_string())
            {
                app_name = n.to_string();
            }
            if let Some(b) = d.get("CFBundleIdentifier").and_then(|v| v.as_string()) {
                bundle_id = b.to_string();
            }
            if let Some(sv) = d
                .get("CFBundleShortVersionString")
                .and_then(|v| v.as_string())
            {
                short_version = sv.to_string();
            }
            if let Some(bv) = d.get("CFBundleVersion").and_then(|v| v.as_string()) {
                build_version = bv.to_string();
            }
        }
    }

    let mut total_uncompressed = 0u64;
    let mut cat_map: HashMap<String, u64> = HashMap::new();
    let mut binaries = Vec::new();
    let mut asset_catalogs = BTreeMap::new();
    let mut by_hash: HashMap<String, Vec<(String, u64)>> = HashMap::new();
    let mut files = Vec::with_capacity(analyzed.len());
    let mut merged_macho_sym_attr: Option<SymbolAttributionSummary> = None;
    let mut in_bundle_linkmap_attr: Option<SymbolAttributionSummary> = None;
    let mut macho_dead_facts = Vec::new();
    let mut reach_graphs = Vec::new();
    let mut bundle_imported_symbols: HashSet<String> = HashSet::new();
    let mut unparsed_cars: Vec<String> = Vec::new();

    for item in analyzed {
        if item.car_parse_failed {
            unparsed_cars.push(item.entry.path.clone());
        }
        total_uncompressed += item.entry.uncompressed_bytes;
        *cat_map.entry(item.entry.category.clone()).or_insert(0) += item.entry.uncompressed_bytes;
        if item.entry.uncompressed_bytes >= 4096 && !item.entry.path.ends_with("PkgInfo") {
            by_hash
                .entry(item.entry.sha256.clone())
                .or_default()
                .push((item.entry.path.clone(), item.entry.uncompressed_bytes));
        }
        if let Some(m) = item.macho {
            binaries.push(m);
        }
        if let Some((cp, cs)) = item.car {
            asset_catalogs.insert(cp, cs);
        }
        if let Some(sa) = item.sym_attr {
            if sa.source == "xcode-linkmap" {
                let take = in_bundle_linkmap_attr
                    .as_ref()
                    .map(|p| sa.total_attributed_bytes > p.total_attributed_bytes)
                    .unwrap_or(true);
                if take {
                    in_bundle_linkmap_attr = Some(sa);
                }
            } else {
                match &mut merged_macho_sym_attr {
                    None => merged_macho_sym_attr = Some(sa),
                    Some(existing) => existing.merge(sa, 15),
                }
            }
        }
        if let Some(df) = item.dead_facts {
            macho_dead_facts.push(df);
        }
        if let Some(rg) = item.reach_graph {
            reach_graphs.push(rg);
        }
        if let Some(imp) = item.imported_syms {
            bundle_imported_symbols.extend(imp);
        }
        if let Some(pt) = item.plist_tokens {
            catalog_tokens_by_source.push((item.entry.path.clone(), pt));
        }
        files.push(item.entry);
    }

    let mut bundle_referenced_selectors: HashSet<String> = HashSet::new();
    for df in &macho_dead_facts {
        bundle_referenced_selectors.extend(df.referenced_selectors.iter().cloned());
    }
    let non_dsym_bin_count = binaries
        .iter()
        .filter(|b| !b.relative_path.contains(".dSYM/"))
        .count();
    let has_peer_binaries = non_dsym_bin_count > 1;
    let reachability_summaries: Vec<ReachabilitySummary> = reach_graphs
        .iter()
        .map(|rg| {
            evaluate_reachability_graph(
                rg,
                &bundle_referenced_selectors,
                &bundle_imported_symbols,
                has_peer_binaries,
            )
        })
        .collect();

    let mut best_sym_attr = in_bundle_linkmap_attr.or(merged_macho_sym_attr);
    if let Some(lmp) = linkmap_path {
        let lm_meta =
            fs::metadata(lmp).with_context(|| format!("stat LinkMap {}", lmp.display()))?;
        if lm_meta.len() > 256 * 1024 * 1024 {
            bail!(
                "LinkMap {} exceeds 256 MB safety bound ({} bytes)",
                lmp.display(),
                lm_meta.len()
            );
        }
        let raw_lm = fs::read_to_string(lmp)
            .with_context(|| format!("reading LinkMap {}", lmp.display()))?;
        best_sym_attr = Some(parse_xcode_linkmap(&raw_lm, 15)?);
    }

    binaries.sort_by_key(|a| std::cmp::Reverse(a.total_file_bytes));
    files.sort_by_key(|a| std::cmp::Reverse(a.uncompressed_bytes));

    let bundle_file_pairs: Vec<(String, u64)> = files
        .iter()
        .map(|f| (f.path.clone(), f.uncompressed_bytes))
        .collect();
    let mut car_facet_pairs: Vec<(String, AssetKind, u64)> = Vec::new();
    for (car_path, cs) in &asset_catalogs {
        for fb in &cs.asset_breakdown {
            car_facet_pairs.push((
                format!("{car_path}::{}", fb.facet_name),
                fb.asset_kind,
                fb.total_bytes,
            ));
        }
    }
    let dead_strip = finalize_dead_strip_audit(
        macho_dead_facts,
        reachability_summaries,
        &catalog_tokens_by_source,
        &bundle_file_pairs,
        &car_facet_pairs,
    );

    let mut categories: Vec<(String, u64)> = cat_map.into_iter().collect();
    categories.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut duplicates: Vec<DuplicateGroup> = by_hash
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(sha256, mut v)| {
            let each = v[0].1;
            let wasted = each * (v.len() as u64 - 1);
            v.sort_by(|a, b| a.0.cmp(&b.0));
            DuplicateGroup {
                sha256,
                each_bytes: each,
                wasted_bytes: wasted,
                paths: v.into_iter().map(|x| x.0).collect(),
            }
        })
        .collect();
    duplicates.sort_by_key(|a| std::cmp::Reverse(a.wasted_bytes));

    let embedded_dylibs = binaries
        .iter()
        .filter(|b| {
            !b.relative_path.contains(".dSYM/")
                && (b.relative_path.contains("Frameworks/") || b.relative_path.ends_with(".dylib"))
        })
        .count();
    let cold_start = ColdStartAudit {
        total_static_initializers: binaries
            .iter()
            .filter(|b| !b.relative_path.contains(".dSYM/"))
            .map(|b| b.static_initializer_count)
            .sum(),
        total_objc_nonlazy_load_classes: binaries
            .iter()
            .filter(|b| !b.relative_path.contains(".dSYM/"))
            .map(|b| b.objc_nonlazy_load_class_count)
            .sum(),
        total_objc_classes: binaries
            .iter()
            .filter(|b| !b.relative_path.contains(".dSYM/"))
            .map(|b| b.objc_class_count)
            .sum(),
        embedded_dynamic_libraries: embedded_dylibs,
    };

    unparsed_cars.sort();
    let thinning_result = thinning::estimate_iphone_thinning(&thinning::ThinningInputs {
        files: &files,
        binaries: &binaries,
        cars: &asset_catalogs,
        unparsed_cars: &unparsed_cars,
        is_bundle,
    });
    let thinned_compressed_bytes = thinning_result
        .as_ref()
        .ok()
        .map(|t| total_compressed.saturating_sub(t.total_removed()));
    let (thinning, thinned_unavailable_reason) = match thinning_result {
        Ok(t) => (Some(t), None),
        Err(reason) => (None, Some(reason)),
    };

    let insights = generate_insights(
        total_uncompressed,
        thinned_compressed_bytes,
        &binaries,
        &asset_catalogs,
        &duplicates,
        &cold_start,
        &dead_strip,
    );

    let mut all_file_sizes = BTreeMap::new();
    for f in &files {
        all_file_sizes.insert(f.path.clone(), f.uncompressed_bytes);
    }
    files.truncate(200);

    Ok(XrayReport {
        target_path: path.display().to_string(),
        app_name,
        bundle_id,
        short_version,
        build_version,
        total_bytes: total_uncompressed,
        uncompressed_bytes: total_uncompressed,
        compressed_bytes: total_compressed,
        compressed_is_estimate: !is_zip,
        thinned_compressed_bytes,
        thinning,
        thinned_unavailable_reason,
        categories,
        binaries,
        asset_catalogs,
        symbol_attribution: best_sym_attr,
        duplicates,
        cold_start,
        dead_strip,
        insights,
        top_files: files,
        all_file_sizes,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn generate_insights(
    uncompressed_bytes: u64,
    thinned_compressed_bytes: Option<u64>,
    binaries: &[MachoBinaryAudit],
    cars: &BTreeMap<String, CarSummary>,
    duplicates: &[DuplicateGroup],
    cold_start: &ColdStartAudit,
    dead_strip: &DeadStripAudit,
) -> Vec<XrayInsight> {
    let mut out = Vec::new();

    for b in binaries {
        match classify_simulator_slice_disposition(b) {
            Some(SimulatorSliceDisposition::FatWithRemovableX86 {
                removable_arch,
                x86_slices,
                total_slices,
            }) => {
                out.push(XrayInsight {
                    severity: "HIGH".into(),
                    title: format!("Simulator {removable_arch} slice inside {}", b.relative_path),
                    detail: format!(
                        "Strip non-device slices with `lipo -remove {removable_arch}` before App Store packaging."
                    ),
                    estimated_savings_bytes: b.total_file_bytes.saturating_mul(x86_slices)
                        / total_slices.max(1),
                });
            }
            Some(SimulatorSliceDisposition::FatWithEmbeddedArmSimulator {
                sim_slices,
                total_slices,
            }) => {
                out.push(XrayInsight {
                    severity: "HIGH".into(),
                    title: format!("Embedded simulator slice inside {}", b.relative_path),
                    detail: "Binary mixes device and simulator Mach-O slices; ship only the device slice from its .xcframework before App Store packaging.".into(),
                    estimated_savings_bytes: b.total_file_bytes.saturating_mul(sim_slices)
                        / total_slices.max(1),
                });
            }
            Some(SimulatorSliceDisposition::SimulatorOnly { archs, platforms }) => {
                out.push(XrayInsight {
                    severity: "INFO".into(),
                    title: format!("Simulator-only {archs} binary ({})", b.relative_path),
                    detail: format!(
                        "Built for {platforms} ({archs} thin slice); rebuild for a device target before App Store packaging (not strippable with `lipo`)."
                    ),
                    estimated_savings_bytes: 0,
                });
            }
            None => {}
        }
    }

    out.extend(symtab_insight(binaries));

    let total_refl: u64 = binaries
        .iter()
        .filter(|b| !b.relative_path.contains(".dSYM/"))
        .map(|b| b.swift_reflection_str_bytes)
        .sum();
    if total_refl > 512 * 1024 {
        out.push(XrayInsight {
            severity: "LOW".into(),
            title: "Swift reflection field metadata (__swift5_reflstr / __swift5_fieldmd)".into(),
            detail: "If runtime `Mirror` introspection is unused, `SWIFT_REFLECTION_METADATA_LEVEL=none` strips reflection strings.".into(),
            estimated_savings_bytes: (total_refl as f64 * 0.80) as u64,
        });
    }

    if dead_strip.dead_function_count > 0 {
        // Static analysis cannot prove code unused, so this insight is never HIGH: it is at most
        // MEDIUM, and only when medium-confidence candidates add up to a meaningful size.
        let severity = if dead_strip.medium_confidence_candidate_bytes >= 256 * 1024 {
            "MEDIUM"
        } else if dead_strip.medium_confidence_candidate_bytes >= 16 * 1024 {
            "LOW"
        } else {
            "INFO"
        };
        let samples: Vec<String> = dead_strip
            .dead_functions
            .iter()
            .take(3)
            .map(|f| format!("{} [{}]", f.symbol, f.confidence))
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} functions with no static reference found ({} medium-confidence, {} Swift types without references)",
                dead_strip.dead_function_count,
                dead_strip.medium_confidence_candidate_count,
                dead_strip.dead_swift_type_count
            ),
            detail: format!(
                "Candidates only (largest: {}): no reference was found from LC_MAIN, initializers, dyld exports, ObjC selectors, or Swift metadata. Dynamic dispatch, reflection, dlsym, selectors built from strings, and Storyboard/XIB references are invisible to this scan, so this is not proof the code is unused. Review candidates against tests or runtime coverage, and let `-dead_strip` / `DEAD_CODE_STRIPPING=YES` remove only what the linker can prove unused. Upper bound: {} bytes.",
                samples.join(", "),
                dead_strip.estimated_reclaimable_code_bytes
            ),
            estimated_savings_bytes: dead_strip.medium_confidence_candidate_bytes,
        });
    }

    if dead_strip.unused_vector_glyph_count > 0 {
        let samples: Vec<&str> = dead_strip
            .unused_vector_glyphs
            .iter()
            .take(3)
            .map(|r| r.path.as_str())
            .collect();
        out.push(XrayInsight {
            severity: "LOW".into(),
            title: format!(
                "{} unreferenced custom SF Symbol vector glyphs (.symbolset)",
                dead_strip.unused_vector_glyph_count
            ),
            detail: format!(
                "Compiled VectorGlyph renditions in `Assets.car` with zero symbol-name or `ImageResource` references (largest: {}).",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.unused_vector_glyph_bytes,
        });
    }

    if dead_strip.unused_car_facet_count > 0 {
        let severity = if dead_strip.unused_car_facet_bytes >= 512 * 1024 {
            "HIGH"
        } else if dead_strip.unused_car_facet_bytes >= 32 * 1024 {
            "MEDIUM"
        } else {
            "LOW"
        };
        let samples: Vec<&str> = dead_strip
            .unused_car_facets
            .iter()
            .take(3)
            .map(|r| r.path.as_str())
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} unreferenced Assets.car facets",
                dead_strip.unused_car_facet_count
            ),
            detail: format!(
                "Not referenced in `__cstring`/`__ustring`, decoded Swift small-string literals, property lists, or Swift `ImageResource`/`ColorResource` symbols (largest: {}). Short names that could not be confirmed are listed separately as `low_confidence_unused_car_facets`.",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.unused_car_facet_bytes,
        });
    }

    let car_dup_wasted: u64 = cars
        .values()
        .map(|c| c.duplicate_rendition_wasted_bytes)
        .sum();
    if car_dup_wasted > 4096 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: "Duplicate identical renditions inside Assets.car".into(),
            detail: "Multiple catalog assets contain byte-identical compressed renditions (matched by SHA-256). Consolidate duplicate imagesets.".into(),
            estimated_savings_bytes: car_dup_wasted,
        });
    }

    if dead_strip.unused_resource_count > 0 {
        let severity = if dead_strip.unused_resource_bytes >= 1024 * 1024 {
            "HIGH"
        } else if dead_strip.unused_resource_bytes >= 32 * 1024 {
            "MEDIUM"
        } else {
            "LOW"
        };
        let samples: Vec<&str> = dead_strip
            .unused_resources
            .iter()
            .take(3)
            .map(|r| r.path.as_str())
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} potentially unused loose bundle resources",
                dead_strip.unused_resource_count
            ),
            detail: format!(
                "No references found in Mach-O `__cstring`/`__ustring`, decoded Swift small-string literals, or property lists (largest: {}). Confirm, then remove dead files or move active images into `Assets.car`. Short names that could not be confirmed are listed separately as `low_confidence_unused_resources`.",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.unused_resource_bytes,
        });
    }

    if dead_strip.unreferenced_objc_selector_count > 0 {
        let severity = if dead_strip.estimated_dead_objc_bytes >= 32 * 1024
            || dead_strip.unreferenced_objc_selector_count >= 25
        {
            "MEDIUM"
        } else {
            "LOW"
        };
        let samples: Vec<&str> = dead_strip
            .sample_unreferenced_selectors
            .iter()
            .take(3)
            .map(|s| s.as_str())
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} unreferenced Objective-C selectors/methods",
                dead_strip.unreferenced_objc_selector_count
            ),
            detail: format!(
                "Defined in `__objc_classlist`/`__objc_methname` with zero callers in `__objc_selrefs` (e.g. {}). Remove dead `@objc` methods or enable `DEAD_CODE_STRIPPING=YES`.",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.estimated_dead_objc_bytes,
        });
    }

    let uncomp_car: u64 = cars.values().map(|c| c.uncompressed_bitmap_bytes).sum();
    if uncomp_car > 256 * 1024 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: "Uncompressed BGRA/ARGB bitmaps inside Assets.car".into(),
            detail: "Enable lossy/ASTC texture compression or vector symbols on large raster renditions in `.xcassets`.".into(),
            estimated_savings_bytes: (uncomp_car as f64 * 0.65) as u64,
        });
    }

    let dup_wasted: u64 = duplicates.iter().map(|d| d.wasted_bytes).sum();
    if dup_wasted > 64 * 1024 {
        let sample = duplicates
            .first()
            .map(|d| d.paths.join(" == "))
            .unwrap_or_default();
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: format!(
                "{} duplicate file groups across bundle tree",
                duplicates.len()
            ),
            detail: format!(
                "Deduplicate shared resources into a common framework (largest: {sample})."
            ),
            estimated_savings_bytes: dup_wasted,
        });
    }

    if cold_start.total_objc_nonlazy_load_classes > 0 || cold_start.total_static_initializers > 25 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: "Pre-main() cold-start overhead detected".into(),
            detail: format!(
                "{} static initializers (`__init_offsets`/`__mod_init_func`) and {} Objective-C `+load` classes execute synchronously before `main()`. Generate a linker order file via `--emit-order-file`.",
                cold_start.total_static_initializers, cold_start.total_objc_nonlazy_load_classes
            ),
            estimated_savings_bytes: 0,
        });
    }
    if cold_start.embedded_dynamic_libraries > 6 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: format!(
                "{} embedded dynamic frameworks slow dyld launch",
                cold_start.embedded_dynamic_libraries
            ),
            detail: "Apple recommends <= 6 non-system dynamic frameworks; merge internal Swift packages statically or enable Mergeable Libraries (`MERGED_BINARY_TYPE=automatic`).".into(),
            estimated_savings_bytes: 0,
        });
    }

    // The cellular threshold applies to the single-device download, so only the thinned
    // estimate is compared against it.
    match thinned_compressed_bytes {
        Some(t) if t > 200_000_000 => out.push(XrayInsight {
            severity: "HIGH".into(),
            title: "Estimated App-Thinned OTA exceeds Apple's 200 MB cellular threshold".into(),
            detail: "Users on cellular connections may be prompted before downloading.".into(),
            estimated_savings_bytes: 0,
        }),
        Some(_) if uncompressed_bytes > 50_000_000 => out.push(XrayInsight {
            severity: "INFO".into(),
            title: "Above 50 MB App Clip / lightweight install tier".into(),
            detail:
                "Estimated App-Thinned OTA download is under Apple's 200 MB cellular threshold."
                    .into(),
            estimated_savings_bytes: 0,
        }),
        _ => {}
    }

    out
}

fn compute_sorted_deltas(
    base_map: &BTreeMap<String, u64>,
    cand_map: &BTreeMap<String, u64>,
    limit: usize,
) -> Vec<(String, i64)> {
    let mut map: HashMap<String, i64> = HashMap::new();
    for (k, v) in base_map {
        *map.entry(k.clone()).or_insert(0) -= *v as i64;
    }
    for (k, v) in cand_map {
        *map.entry(k.clone()).or_insert(0) += *v as i64;
    }
    let mut deltas: Vec<(String, i64)> = map.into_iter().filter(|(_, d)| *d != 0).collect();
    deltas.sort_by(|a, b| {
        b.1.unsigned_abs()
            .cmp(&a.1.unsigned_abs())
            .then_with(|| a.0.cmp(&b.0))
    });
    deltas.truncate(limit);
    deltas
}

pub fn diff_reports(base: &XrayReport, cand: &XrayReport) -> XrayDiffReport {
    let d_uncomp = cand.uncompressed_bytes as i64 - base.uncompressed_bytes as i64;
    let d_pct = if base.uncompressed_bytes > 0 {
        (d_uncomp as f64 / base.uncompressed_bytes as f64) * 100.0
    } else {
        0.0
    };
    let d_comp = cand.compressed_bytes as i64 - base.compressed_bytes as i64;
    let d_thinned = match (base.thinned_compressed_bytes, cand.thinned_compressed_bytes) {
        (Some(b), Some(c)) => Some(c as i64 - b as i64),
        _ => None,
    };

    let mut file_map: HashMap<String, i64> = HashMap::new();
    if !base.all_file_sizes.is_empty() || !cand.all_file_sizes.is_empty() {
        for (p, sz) in &base.all_file_sizes {
            *file_map.entry(p.clone()).or_insert(0) -= *sz as i64;
        }
        for (p, sz) in &cand.all_file_sizes {
            *file_map.entry(p.clone()).or_insert(0) += *sz as i64;
        }
    } else {
        for f in &base.top_files {
            *file_map.entry(f.path.clone()).or_insert(0) -= f.uncompressed_bytes as i64;
        }
        for f in &cand.top_files {
            *file_map.entry(f.path.clone()).or_insert(0) += f.uncompressed_bytes as i64;
        }
    }
    let mut top_file_deltas: Vec<(String, i64)> =
        file_map.into_iter().filter(|(_, d)| *d != 0).collect();
    top_file_deltas.sort_by(|a, b| {
        b.1.unsigned_abs()
            .cmp(&a.1.unsigned_abs())
            .then_with(|| a.0.cmp(&b.0))
    });
    top_file_deltas.truncate(20);

    let base_mods = base
        .symbol_attribution
        .as_ref()
        .map(|s| s.effective_module_bytes())
        .unwrap_or_default();
    let cand_mods = cand
        .symbol_attribution
        .as_ref()
        .map(|s| s.effective_module_bytes())
        .unwrap_or_default();
    let module_deltas = compute_sorted_deltas(&base_mods, &cand_mods, 20);

    let base_syms = base
        .symbol_attribution
        .as_ref()
        .map(|s| s.effective_symbol_bytes())
        .unwrap_or_default();
    let cand_syms = cand
        .symbol_attribution
        .as_ref()
        .map(|s| s.effective_symbol_bytes())
        .unwrap_or_default();
    let symbol_deltas = compute_sorted_deltas(&base_syms, &cand_syms, 20);

    XrayDiffReport {
        baseline_uncompressed_bytes: base.uncompressed_bytes,
        candidate_uncompressed_bytes: cand.uncompressed_bytes,
        delta_uncompressed_bytes: d_uncomp,
        delta_uncompressed_pct: d_pct,
        baseline_compressed_bytes: base.compressed_bytes,
        candidate_compressed_bytes: cand.compressed_bytes,
        delta_compressed_bytes: d_comp,
        compressed_is_estimate: base.compressed_is_estimate || cand.compressed_is_estimate,
        baseline_thinned_compressed_bytes: base.thinned_compressed_bytes,
        candidate_thinned_compressed_bytes: cand.thinned_compressed_bytes,
        delta_thinned_compressed_bytes: d_thinned,
        baseline_static_initializers: base.cold_start.total_static_initializers,
        candidate_static_initializers: cand.cold_start.total_static_initializers,
        module_deltas,
        symbol_deltas,
        top_file_deltas,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{render_markdown_report, render_terminal_diff, render_terminal_summary};

    /// Every analyzer the `macho_xray` fuzz target drives, on one input. None may panic.
    fn run_xray_fuzz_body(data: &[u8]) {
        let _ = macho_deep::is_probably_macho(data);
        let _ = inspect_macho_deep("Fuzz.app/Fuzz", data);
        let _ = attribute_macho_code(data, &DsymIndex::empty(), 16);
        let _ = extract_macho_reachability_graph(data);
        let empty = std::collections::HashSet::new();
        let _ = analyze_macho_reachability(data, &empty, &empty);
        let _ = dead_strip::extract_macho_dead_strip_facts(data);
    }

    /// `fuzz/regressions/macho_xray/*`: untrusted `nsects` and section sizes must give a clean
    /// "not parseable" / error result instead of a 2^32-iteration loop or a wrapped u64 sum.
    #[test]
    fn fuzz_regressions_macho_xray_fail_cleanly() {
        let symtab = include_bytes!(
            "../../../fuzz/regressions/macho_xray/timeout-symtab-segment-nsects-u32max"
        );
        let reach = include_bytes!(
            "../../../fuzz/regressions/macho_xray/timeout-reachability-segment-nsects-huge"
        );
        let rodata =
            include_bytes!("../../../fuzz/regressions/macho_xray/overflow-const-rodata-bytes-sum");
        let sections =
            include_bytes!("../../../fuzz/regressions/macho_xray/overflow-sections-map-sum");
        for data in [&symtab[..], &reach[..], &rodata[..], &sections[..]] {
            run_xray_fuzz_body(data);
        }

        assert!(attribute_macho_code(symtab, &DsymIndex::empty(), 16).is_none());
        assert!(dead_strip::extract_macho_dead_strip_facts(symtab).is_none());
        assert!(extract_macho_reachability_graph(reach).is_none());
        for data in [&rodata[..], &sections[..]] {
            let err = format!(
                "{:#}",
                inspect_macho_deep("Fuzz.app/Fuzz", data).unwrap_err()
            );
            assert!(err.contains("overflows") || err.contains("nsects"), "{err}");
        }
    }

    #[test]
    fn oversized_nsects_is_rejected_by_every_section_walker() {
        // One LC_SEGMENT_64 (cmdsize 72, no room for any section) that claims 2^32 - 1 sections.
        let mut m = vec![0u8; 32 + 72];
        m[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        m[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        m[12..16].copy_from_slice(&2u32.to_le_bytes());
        m[16..20].copy_from_slice(&1u32.to_le_bytes());
        m[20..24].copy_from_slice(&72u32.to_le_bytes());
        m[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        m[36..40].copy_from_slice(&72u32.to_le_bytes());
        m[40..46].copy_from_slice(b"__TEXT");
        m[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(attribute_macho_code(&m, &DsymIndex::empty(), 4).is_none());
        assert!(extract_macho_reachability_graph(&m).is_none());
        assert!(dead_strip::extract_macho_dead_strip_facts(&m).is_none());
        let err = format!("{:#}", inspect_macho_deep("Fuzz", &m).unwrap_err());
        assert!(err.contains("nsects 4294967295"), "{err}");
    }

    fn pad16(s: &str) -> [u8; 16] {
        let mut b = [0u8; 16];
        let src = s.as_bytes();
        let n = src.len().min(16);
        b[..n].copy_from_slice(&src[..n]);
        b
    }

    struct RawSectSpec<'a> {
        seg: &'a str,
        sect: &'a str,
        vmaddr: u64,
        flags: u32,
        data: Vec<u8>,
    }

    /// Build a valid 64-bit arm64 Mach-O binary from arbitrary `(__TEXT / __DATA)` sections and `LC_SYMTAB` entries!
    fn build_custom_macho_64(
        sects: &[RawSectSpec<'_>],
        symbols: &[(u8, u64, &str)], // (1-based sect_idx, vmaddr, name)
    ) -> Vec<u8> {
        let mut text_sects: Vec<&RawSectSpec<'_>> = Vec::new();
        let mut data_sects: Vec<&RawSectSpec<'_>> = Vec::new();
        for s in sects {
            if s.seg == "__DATA" {
                data_sects.push(s);
            } else {
                text_sects.push(s);
            }
        }

        let has_data = !data_sects.is_empty();
        let ncmds: u32 = 1 + 1 + u32::from(has_data) + 1; // LC_UUID + __TEXT + optional __DATA + LC_SYMTAB
        let text_cmd_sz = 72 + text_sects.len() * 80;
        let data_cmd_sz = if has_data {
            72 + data_sects.len() * 80
        } else {
            0
        };
        let sizeofcmds = 24 + text_cmd_sz + data_cmd_sz + 24;
        let hdr_end = (32 + sizeofcmds + 15) & !15;

        let mut cursor = hdr_end;
        let mut text_offs = Vec::new();
        for s in &text_sects {
            cursor = (cursor + 7) & !7;
            text_offs.push(cursor);
            cursor += s.data.len();
        }
        let text_file_end = (cursor + 15) & !15;
        cursor = text_file_end;

        let data_file_start = cursor;
        let mut data_offs = Vec::new();
        for s in &data_sects {
            cursor = (cursor + 7) & !7;
            data_offs.push(cursor);
            cursor += s.data.len();
        }
        let data_file_end = (cursor + 15) & !15;
        cursor = data_file_end;

        let mut strtab = vec![0u8];
        let mut nlist = Vec::new();
        for &(n_sect, n_val, name) in symbols {
            // `local:` names are written without N_EXT, as in an unstripped binary.
            let (name, n_type) = match name.strip_prefix("local:") {
                Some(local) => (local, 0x0e), // N_SECT
                None => (name, 0x0f),         // N_SECT | N_EXT
            };
            let strx = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            nlist.extend_from_slice(&strx.to_le_bytes());
            nlist.push(n_type);
            nlist.push(n_sect);
            nlist.extend_from_slice(&0u16.to_le_bytes());
            nlist.extend_from_slice(&n_val.to_le_bytes());
        }
        let symoff = cursor;
        cursor += nlist.len();
        let stroff = cursor;

        let mut buf = Vec::with_capacity(stroff + strtab.len());
        // mach_header_64
        buf.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf.extend_from_slice(&ncmds.to_le_bytes());
        buf.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());

        // LC_UUID
        buf.extend_from_slice(&0x1bu32.to_le_bytes());
        buf.extend_from_slice(&24u32.to_le_bytes());
        buf.extend_from_slice(&[0x42; 16]);

        // LC_SEGMENT_64 (__TEXT): map file [0..text_file_end] at vmaddr 0x1_0000_0000
        let text_vmsize = (text_file_end as u64).max(0x10_0000);
        buf.extend_from_slice(&0x19u32.to_le_bytes());
        buf.extend_from_slice(&(text_cmd_sz as u32).to_le_bytes());
        buf.extend_from_slice(&pad16("__TEXT"));
        buf.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf.extend_from_slice(&text_vmsize.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&(text_file_end as u64).to_le_bytes());
        buf.extend_from_slice(&5u32.to_le_bytes());
        buf.extend_from_slice(&5u32.to_le_bytes());
        buf.extend_from_slice(&(text_sects.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());

        for (s, &foff) in text_sects.iter().zip(text_offs.iter()) {
            let vm = if s.vmaddr != 0 {
                s.vmaddr
            } else {
                0x1_0000_0000u64 + foff as u64
            };
            buf.extend_from_slice(&pad16(s.sect));
            buf.extend_from_slice(&pad16("__TEXT"));
            buf.extend_from_slice(&vm.to_le_bytes());
            buf.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
            buf.extend_from_slice(&(foff as u32).to_le_bytes());
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&s.flags.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
        }

        // Optional LC_SEGMENT_64 (__DATA): map [data_file_start..data_file_end] at 0x1_0020_0000
        if has_data {
            let data_fsize = (data_file_end - data_file_start) as u64;
            let data_vmsize = data_fsize.max(0x4_0000);
            buf.extend_from_slice(&0x19u32.to_le_bytes());
            buf.extend_from_slice(&(data_cmd_sz as u32).to_le_bytes());
            buf.extend_from_slice(&pad16("__DATA"));
            buf.extend_from_slice(&0x1_0020_0000u64.to_le_bytes());
            buf.extend_from_slice(&data_vmsize.to_le_bytes());
            buf.extend_from_slice(&(data_file_start as u64).to_le_bytes());
            buf.extend_from_slice(&data_fsize.to_le_bytes());
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&(data_sects.len() as u32).to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());

            for (s, &foff) in data_sects.iter().zip(data_offs.iter()) {
                let vm = if s.vmaddr != 0 {
                    s.vmaddr
                } else {
                    0x1_0020_0000u64 + (foff - data_file_start) as u64
                };
                buf.extend_from_slice(&pad16(s.sect));
                buf.extend_from_slice(&pad16("__DATA"));
                buf.extend_from_slice(&vm.to_le_bytes());
                buf.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
                buf.extend_from_slice(&(foff as u32).to_le_bytes());
                buf.extend_from_slice(&3u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&s.flags.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
            }
        }

        // LC_SYMTAB
        buf.extend_from_slice(&0x02u32.to_le_bytes());
        buf.extend_from_slice(&24u32.to_le_bytes());
        buf.extend_from_slice(&(symoff as u32).to_le_bytes());
        buf.extend_from_slice(&(symbols.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(stroff as u32).to_le_bytes());
        buf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

        for (s, &foff) in text_sects.iter().zip(text_offs.iter()) {
            buf.resize(foff, 0);
            buf.extend_from_slice(&s.data);
        }
        buf.resize(text_file_end, 0);
        for (s, &foff) in data_sects.iter().zip(data_offs.iter()) {
            buf.resize(foff, 0);
            buf.extend_from_slice(&s.data);
        }
        buf.resize(data_file_end, 0);
        buf.extend_from_slice(&nlist);
        buf.extend_from_slice(&strtab);
        buf
    }

    #[test]
    fn pr_diff_pinpoints_module_symbol_and_thinned_ota_deltas() {
        let tmp = tempfile::tempdir().unwrap();
        let base_app = tmp.path().join("Base.app");
        let cand_app = tmp.path().join("Cand.app");
        fs::create_dir_all(&base_app).unwrap();
        fs::create_dir_all(&cand_app).unwrap();

        // Base: CoreFeed (4 KB) + Sentry (8 KB)
        let base_bin = build_custom_macho_64(
            &[RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0x1_0001_0000,
                flags: 0x8000_0400,
                data: vec![0x90; 12 * 1024],
            }],
            &[
                (1, 0x1_0001_0000, "local:_$s8CoreFeed8FeedViewV4bodyQrvg"),
                (1, 0x1_0001_1000, "_$s6Sentry12SentryClientC5startyyFZ"),
            ],
        );
        fs::write(base_app.join("DemoApp"), &base_bin).unwrap();

        // Candidate: CoreFeed (4 KB + 28 KB witness table) + Sentry (150 KB = +142 KB regression!)
        let cand_text_len = (4 + 28 + 150) * 1024;
        let cand_bin = build_custom_macho_64(
            &[RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0x1_0001_0000,
                flags: 0x8000_0400,
                data: vec![0x90; cand_text_len],
            }],
            &[
                (1, 0x1_0001_0000, "local:_$s8CoreFeed8FeedViewV4bodyQrvg"),
                (
                    1,
                    0x1_0001_1000,
                    "_$s8CoreFeed8FeedItemVAA12IdentifiableAAWP",
                ),
                (
                    1,
                    0x1_0001_1000 + 28 * 1024,
                    "_$s6Sentry12SentryClientC5startyyFZ",
                ),
            ],
        );
        fs::write(cand_app.join("DemoApp"), &cand_bin).unwrap();

        let base_rep = analyze_target(&base_app).unwrap();
        let cand_rep = analyze_target(&cand_app).unwrap();
        let diff = diff_reports(&base_rep, &cand_rep);

        assert!(diff.delta_thinned_compressed_bytes.unwrap() > 0);
        // Sentry grew by +142 KB (145,408 bytes), CoreFeed grew by +28 KB (28,672 bytes)
        assert_eq!(diff.module_deltas[0], ("Sentry".to_string(), 142 * 1024));
        assert_eq!(diff.module_deltas[1], ("CoreFeed".to_string(), 28 * 1024));

        // Symbol deltas contain both the Sentry function growth and the Swift protocol witness table!
        assert!(
            diff.symbol_deltas
                .iter()
                .any(|(s, d)| s.contains("Sentry") && *d == 142 * 1024),
            "got symbol_deltas: {:?}",
            diff.symbol_deltas
        );
        assert!(
            diff.symbol_deltas
                .iter()
                .any(|(s, d)| s.contains("protocol witness table") && *d == 28 * 1024),
            "got symbol_deltas: {:?}",
            diff.symbol_deltas
        );

        let md = render_markdown_report(&cand_rep, Some(&diff));
        assert!(md.contains("Est. App-Thinned OTA"));
        assert!(md.contains("### Module Size Deltas"));
        // 142 KiB = 145,408 bytes, shown in decimal units.
        assert!(md.contains("| `Sentry` | +145.4 KB |"));
        assert!(md.contains("### Symbol Size Deltas"));
        assert!(md.contains("protocol witness table"));

        let term = render_terminal_diff(&cand_rep, &diff);
        assert!(term.contains("Module Size Deltas:"));
        assert!(term.contains("Sentry"));
        assert!(term.contains("Symbol Size Deltas:"));
    }

    #[test]
    fn unreferenced_code_insight_is_never_high_and_never_recommends_deletion() {
        let entry = |sym: &str, bytes: u64, confidence: &str| DeadFunctionEntry {
            symbol: sym.into(),
            address: "0x1".into(),
            bytes,
            confidence: confidence.into(),
            reason: "test".into(),
        };
        // 100 candidates / 897 KB, as reported for a system app: mostly low-confidence code.
        let audit = DeadStripAudit {
            dead_function_count: 100,
            estimated_reclaimable_code_bytes: 897 * 1024,
            medium_confidence_candidate_count: 2,
            medium_confidence_candidate_bytes: 300 * 1024,
            dead_functions: vec![
                entry("-[Widget refresh]", 400 * 1024, "low"),
                entry("helper", 300 * 1024, "medium"),
            ],
            ..Default::default()
        };
        let insights = generate_insights(
            0,
            Some(0),
            &[],
            &BTreeMap::new(),
            &[],
            &ColdStartAudit::default(),
            &audit,
        );
        let ins = insights
            .iter()
            .find(|i| i.title.contains("no static reference"))
            .expect("unreferenced-code insight");
        assert_ne!(ins.severity, "HIGH");
        assert!(ins.detail.contains("not proof"), "{}", ins.detail);
        assert!(
            !ins.detail.contains("remove unused types"),
            "{}",
            ins.detail
        );
        assert_eq!(ins.estimated_savings_bytes, 300 * 1024);

        let low_only = DeadStripAudit {
            dead_function_count: 100,
            estimated_reclaimable_code_bytes: 897 * 1024,
            dead_functions: vec![entry("-[Widget refresh]", 897 * 1024, "low")],
            ..Default::default()
        };
        let insights = generate_insights(
            0,
            Some(0),
            &[],
            &BTreeMap::new(),
            &[],
            &ColdStartAudit::default(),
            &low_only,
        );
        let ins = insights
            .iter()
            .find(|i| i.title.contains("no static reference"))
            .unwrap();
        assert_eq!(ins.severity, "INFO");
    }

    #[test]
    fn dead_strip_scanner_detects_unused_objc_selectors_and_loose_resources() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Shop.app");
        fs::create_dir_all(app.join("Images")).unwrap();
        fs::create_dir_all(app.join("Config")).unwrap();
        fs::create_dir_all(app.join("_CodeSignature")).unwrap();
        fs::create_dir_all(app.join("Classifier.mlmodelc")).unwrap();

        // Info.plist references `LaunchGuide.pdf`
        let info_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>Shop</string>
    <key>CFBundleIdentifier</key><string>com.example.shop</string>
    <key>CFBundleName</key><string>Shop</string>
    <key>CustomDoc</key><string>LaunchGuide.pdf</string>
</dict>
</plist>"#;
        fs::write(app.join("Info.plist"), info_plist).unwrap();

        // Build `__objc_methname`, `__objc_classname`, `__cstring`, `__ustring`, and `__DATA` ObjC class metadata!
        // Selectors in `__objc_methname` (starting at known VMAddr 0x1_0002_0000? Let's use file-offset-derived VMAddrs? No, even cleaner:
        // let's compute exact offsets within `__objc_methname` and `__DATA,__objc_const` using explicit section VMAddrs? Wait:
        // in `build_custom_macho_64`, `fileoff` of sections is sequential from `hdr_end`, so `map_vmaddr` uses `seg.vmaddr + delta`!
        // Therefore section `vmaddr` MUST equal `seg.vmaddr + (sect_fileoff - seg.fileoff)`!).
        // Let's construct a binary first with empty placeholders or compute exact `hdr_end`!
        // 4 text sections + 3 data sections -> ncmds = 4, text_cmd_sz = 72 + 4*80 = 392, data_cmd_sz = 72 + 3*80 = 312,
        // sizeofcmds = 24 + 392 + 312 + 24 = 752 -> 32 + 752 = 784 (already 16-byte aligned! hdr_end = 784 = 0x310).
        let hdr_end: u64 = 784;
        let text_base: u64 = 0x1_0000_0000;

        let text_code = vec![0xC0u8; 256]; // at 0x310 (len 256 -> ends 0x410)
                                           // __objc_methname at 0x410:
        let mut methnames = Vec::new();
        let push_str = |buf: &mut Vec<u8>, s: &str| -> u64 {
            let off = buf.len() as u64;
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
            off
        };
        let sel_active_off = push_str(&mut methnames, "activeCheckoutTap:");
        let sel_dead_off = push_str(&mut methnames, "unusedLegacyPromo:");
        let sel_viewdidload_off = push_str(&mut methnames, "viewDidLoad");
        let sel_cxx_off = push_str(&mut methnames, ".cxx_destruct");
        // An ivar name: `__objc_methname` holds it, but it is not a method.
        let sel_orphan_off = push_str(&mut methnames, "$__lazy_storage_$_statementCache");
        let sel_prop_get_off = push_str(&mut methnames, "promoTitle");
        let sel_prop_set_off = push_str(&mut methnames, "setPromoTitle:");
        while methnames.len() % 8 != 0 {
            methnames.push(0);
        }
        let methname_foff = hdr_end + text_code.len() as u64; // 0x410
        let methname_vm = text_base + methname_foff;

        // __cstring right after methnames:
        let mut cstrings = Vec::new();
        let cls_name_off = push_str(&mut cstrings, "CheckoutController");
        let _ = push_str(&mut cstrings, "hero_banner"); // matches Images/hero_banner@3x.png
        let _ = push_str(&mut cstrings, "Config/active_routes.json");
        let prop_name_off = push_str(&mut cstrings, "promoTitle");
        let prop_attr_off = push_str(&mut cstrings, "T@\"NSString\",N,C,V_promoTitle");
        while cstrings.len() % 8 != 0 {
            cstrings.push(0);
        }
        let cstring_foff = methname_foff + methnames.len() as u64;
        let cstring_vm = text_base + cstring_foff;

        // __ustring (UTF-16LE) right after cstrings: "vip_card\0" -> matches Images/vip_card@2x.heic
        let mut ustrings = Vec::new();
        for u in "vip_card".encode_utf16().chain(std::iter::once(0u16)) {
            ustrings.extend_from_slice(&u.to_le_bytes());
        }
        while ustrings.len() % 8 != 0 {
            ustrings.push(0);
        }

        // __DATA starts at `data_base = 0x1_0020_0000`:
        // Section 1 in __DATA: `__objc_const` at `data_base + 0`:
        // - `method_list_t` at +0 (8 + 6 * 24 = 152 bytes)
        // - `class_ro_t` at +152 (72 bytes)
        // - `property_list_t` at +224 (8 + 16 = 24 bytes)
        // - `objc_class` at +248 (40 bytes)
        let data_base: u64 = 0x1_0020_0000;
        let mut objc_const = Vec::new();
        objc_const.extend_from_slice(&24u32.to_le_bytes()); // entsize = 24
        objc_const.extend_from_slice(&6u32.to_le_bytes()); // count = 6 methods
        for (sel_off, imp_off) in [
            (sel_active_off, 0u64),
            (sel_dead_off, 64u64),
            (sel_viewdidload_off, 128u64),
            (sel_cxx_off, 192u64),
            (sel_prop_get_off, 224u64),
            (sel_prop_set_off, 240u64),
        ] {
            objc_const.extend_from_slice(&(methname_vm + sel_off).to_le_bytes()); // name
            objc_const.extend_from_slice(&cstring_vm.to_le_bytes()); // types
            objc_const.extend_from_slice(&(text_base + hdr_end + imp_off).to_le_bytes());
            // imp
        }
        assert_eq!(objc_const.len(), 152);

        let ro_vm = data_base + 152;
        let props_vm = data_base + 224;
        objc_const.extend_from_slice(&0u32.to_le_bytes()); // flags
        objc_const.extend_from_slice(&8u32.to_le_bytes()); // instanceStart
        objc_const.extend_from_slice(&16u32.to_le_bytes()); // instanceSize
        objc_const.extend_from_slice(&0u32.to_le_bytes()); // reserved
        objc_const.extend_from_slice(&0u64.to_le_bytes()); // ivarLayout
        objc_const.extend_from_slice(&(cstring_vm + cls_name_off).to_le_bytes()); // name = "CheckoutController"
        objc_const.extend_from_slice(&data_base.to_le_bytes()); // baseMethodList = data_base + 0
        objc_const.extend_from_slice(&0u64.to_le_bytes()); // baseProtocols
        objc_const.extend_from_slice(&0u64.to_le_bytes()); // ivars
        objc_const.extend_from_slice(&0u64.to_le_bytes()); // weakIvarLayout
        objc_const.extend_from_slice(&props_vm.to_le_bytes()); // baseProperties
        assert_eq!(objc_const.len(), 224);
        objc_const.extend_from_slice(&16u32.to_le_bytes()); // property entsize
        objc_const.extend_from_slice(&1u32.to_le_bytes()); // property count
        objc_const.extend_from_slice(&(cstring_vm + prop_name_off).to_le_bytes());
        objc_const.extend_from_slice(&(cstring_vm + prop_attr_off).to_le_bytes());

        let cls_vm = data_base + 248;
        objc_const.extend_from_slice(&((1u64 << 63) | 3).to_le_bytes()); // external bind isa -> must be safely ignored!
        objc_const.extend_from_slice(&0u64.to_le_bytes()); // superclass
        objc_const.extend_from_slice(&0u64.to_le_bytes()); // cache1
        objc_const.extend_from_slice(&0u64.to_le_bytes()); // cache2
        objc_const.extend_from_slice(&(ro_vm | 0x2).to_le_bytes()); // bits (with Swift flag bit 0x2 set!)
        assert_eq!(objc_const.len(), 288);

        // `__objc_classlist`: 1 pointer to `cls_vm`
        let classlist = cls_vm.to_le_bytes().to_vec();
        // `__objc_selrefs`: ONLY references `activeCheckoutTap:` (the ivar name and the property
        // accessors have no selector reference either).
        let selrefs = (methname_vm + sel_active_off).to_le_bytes().to_vec();
        let _ = sel_orphan_off;

        let bin = build_custom_macho_64(
            &[
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__text",
                    vmaddr: 0,
                    flags: 0x8000_0400,
                    data: text_code,
                },
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__objc_methname",
                    vmaddr: 0,
                    flags: 0x02,
                    data: methnames,
                },
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__cstring",
                    vmaddr: 0,
                    flags: 0x02,
                    data: cstrings,
                },
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__ustring",
                    vmaddr: 0,
                    flags: 0,
                    data: ustrings,
                },
                RawSectSpec {
                    seg: "__DATA",
                    sect: "__objc_const",
                    vmaddr: 0,
                    flags: 0,
                    data: objc_const,
                },
                RawSectSpec {
                    seg: "__DATA",
                    sect: "__objc_classlist",
                    vmaddr: 0,
                    flags: 0,
                    data: classlist,
                },
                RawSectSpec {
                    seg: "__DATA",
                    sect: "__objc_selrefs",
                    vmaddr: 0,
                    flags: 0,
                    data: selrefs,
                },
            ],
            &[
                (
                    1,
                    text_base + hdr_end,
                    "-[CheckoutController activeCheckoutTap:]",
                ),
                (
                    1,
                    text_base + hdr_end + 64,
                    "-[CheckoutController unusedLegacyPromo:]",
                ),
                (
                    1,
                    text_base + hdr_end + 128,
                    "-[CheckoutController viewDidLoad]",
                ),
                (
                    1,
                    text_base + hdr_end + 192,
                    "-[CheckoutController .cxx_destruct]",
                ),
            ],
        );
        fs::write(app.join("Shop"), &bin).unwrap();

        // Write referenced resources (must NOT be flagged!)
        fs::write(app.join("LaunchGuide.pdf"), vec![0x25; 4_000]).unwrap();
        fs::write(app.join("Images/hero_banner@3x.png"), vec![0x89; 8_000]).unwrap();
        fs::write(app.join("Images/vip_card@2x.heic"), vec![0x11; 6_000]).unwrap();
        fs::write(app.join("Config/active_routes.json"), br#"{"ok":true}"#).unwrap();
        // Write system / compiled internals (must NOT be flagged!)
        fs::write(app.join("_CodeSignature/CodeResources"), b"<plist/>").unwrap();
        fs::write(app.join("Classifier.mlmodelc/metadata.json"), b"[]").unwrap();

        // Write UNUSED loose resources (MUST be flagged!)
        fs::write(
            app.join("Images/unused_campaign_v1.png"),
            vec![0xAA; 40_000],
        )
        .unwrap();
        fs::write(
            app.join("Config/stale_experiments.json"),
            vec![b' '; 15_000],
        )
        .unwrap();

        let rep = analyze_target(&app).unwrap();
        // Only the real, unreferenced method-list entry counts: not the ivar name sitting in
        // `__objc_methname`, and not the accessors of the declared `promoTitle` property.
        assert_eq!(
            rep.dead_strip.sample_unreferenced_selectors,
            vec!["-[CheckoutController unusedLegacyPromo:]".to_string()]
        );
        assert_eq!(rep.dead_strip.unreferenced_objc_selector_count, 1);
        // Verify lifecycle & referenced methods are NOT flagged
        assert!(!rep
            .dead_strip
            .sample_unreferenced_selectors
            .iter()
            .any(|s| s.contains("viewDidLoad")
                || s.contains("cxx_destruct")
                || s.contains("activeCheckoutTap")));

        assert_eq!(
            rep.dead_strip.unused_resource_count, 2,
            "got unused resources: {:?}",
            rep.dead_strip.unused_resources
        );
        assert_eq!(rep.dead_strip.unused_resource_bytes, 55_000);
        assert_eq!(
            rep.dead_strip.unused_resources[0].path,
            "Images/unused_campaign_v1.png"
        );
        assert_eq!(
            rep.dead_strip.unused_resources[1].path,
            "Config/stale_experiments.json"
        );

        // Verify XrayInsight surfaces both dead ObjC methods and unused bundle resources
        assert!(rep
            .insights
            .iter()
            .any(|i| i.title.contains("unused loose bundle resources")
                && i.estimated_savings_bytes == 55_000));
        assert!(rep
            .insights
            .iter()
            .any(|i| i.title.contains("unreferenced Objective-C selectors")));

        let term_sum = render_terminal_summary(&rep);
        assert!(term_sum.contains("Dead-Strip & Unused Resource Audit:"));
        assert!(term_sum.contains("Images/unused_campaign_v1.png"));
    }

    #[test]
    fn startup_order_file_orders_load_inits_main_swift_metadata_and_hot_symbols() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("LaunchDemo.xcarchive");
        let app_dir = archive.join("Products/Applications/LaunchDemo.app");
        let dsym_dir = archive.join("dSYMs/LaunchDemo.app.dSYM/Contents/Resources/DWARF");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&dsym_dir).unwrap();

        // 2 text sections (__text, __init_offsets) + 1 data section (__mod_init_func):
        // ncmds = 4 -> sizeofcmds = 24 + (72+160) + (72+80) + 24 = 432 -> 32 + 432 = 464 = 0x1d0.
        let text_start_off: u32 = 0x1d0;
        let text_vm = 0x1_0000_0000u64 + text_start_off as u64;

        // Place `__init_offsets` pointing to `text_start_off + 0x140` (`__GLOBAL__sub_I_Boot`!)
        let init_offsets_bytes = (text_start_off + 0x140).to_le_bytes().to_vec();
        // Place `__mod_init_func` pointing to `text_vm + 0x180` (`_init_analytics_sdk`!)
        let mod_init_bytes = (text_vm + 0x180).to_le_bytes().to_vec();

        let syms = [
            // Intentionally put cold symbol FIRST in address order to prove tier reordering works!
            (1u8, text_vm, "_cold_archive_export_helper"),
            (1u8, text_vm + 0x40, "_$s10LaunchDemo8RootViewVMa"),
            (1u8, text_vm + 0x80, "_$s10LaunchDemo11SessionDataCMr"),
            (1u8, text_vm + 0xC0, "_$s10LaunchDemo8RootViewV4bodyQrvg"),
            (
                1u8,
                text_vm + 0x100,
                "-[AppDelegate application:didFinishLaunchingWithOptions:]",
            ),
            (1u8, text_vm + 0x140, "__GLOBAL__sub_I_Boot"),
            (1u8, text_vm + 0x180, "_init_analytics_sdk"),
            (1u8, text_vm + 0x1C0, "+[EarlyCrashGuard load]"),
            (1u8, text_vm + 0x200, "_main"),
        ];

        // Stripped `.app` binary (empty symtab!) + full companion `.dSYM` inside `.xcarchive`!
        let stripped_app_bin = build_custom_macho_64(
            &[
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__text",
                    vmaddr: 0,
                    flags: 0x8000_0400,
                    data: vec![0xC0; 0x300],
                },
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__init_offsets",
                    vmaddr: 0,
                    flags: 0x16,
                    data: init_offsets_bytes.clone(),
                },
                RawSectSpec {
                    seg: "__DATA",
                    sect: "__mod_init_func",
                    vmaddr: 0,
                    flags: 0x09,
                    data: mod_init_bytes.clone(),
                },
            ],
            &[],
        );
        let full_dsym_bin = build_custom_macho_64(
            &[
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__text",
                    vmaddr: 0,
                    flags: 0x8000_0400,
                    data: vec![0xC0; 0x300],
                },
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__init_offsets",
                    vmaddr: 0,
                    flags: 0x16,
                    data: init_offsets_bytes,
                },
                RawSectSpec {
                    seg: "__DATA",
                    sect: "__mod_init_func",
                    vmaddr: 0,
                    flags: 0x09,
                    data: mod_init_bytes,
                },
            ],
            &syms,
        );

        fs::write(app_dir.join("LaunchDemo"), &stripped_app_bin).unwrap();
        fs::write(dsym_dir.join("LaunchDemo"), &full_dsym_bin).unwrap();

        let order_txt = generate_startup_order_file(&archive).unwrap();
        // The static generator guesses from names/sections and must say so in its header.
        assert!(
            order_txt.contains("# Mode: static-heuristic") && order_txt.contains("not measured"),
            "static order file must be labelled as a heuristic:\n{order_txt}"
        );
        let sym_lines: Vec<&str> = order_txt
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();

        let pos_of = |name: &str| -> usize {
            sym_lines
                .iter()
                .position(|&s| s == name)
                .unwrap_or_else(|| panic!("missing `{name}` in order file:\n{order_txt}"))
        };

        let p_load = pos_of("+[EarlyCrashGuard load]");
        let p_init1 = pos_of("__GLOBAL__sub_I_Boot");
        let p_init2 = pos_of("_init_analytics_sdk");
        let p_main = pos_of("_main");
        let p_launch = pos_of("-[AppDelegate application:didFinishLaunchingWithOptions:]");
        let p_ma = pos_of("_$s10LaunchDemo8RootViewVMa");
        let p_mr = pos_of("_$s10LaunchDemo11SessionDataCMr");
        let p_body = pos_of("_$s10LaunchDemo8RootViewV4bodyQrvg");
        let p_cold = pos_of("_cold_archive_export_helper");

        assert!(p_load < p_init1);
        assert!(p_init1 < p_init2);
        assert!(p_init2 < p_main);
        assert!(p_launch < p_ma);
        assert!(p_ma < p_body);
        assert!(p_mr < p_body);
        assert!(p_body < p_cold);
    }

    #[test]
    fn linkmap_override_diff_pinpoints_exact_object_archive_modules() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Demo.app");
        fs::create_dir_all(&app).unwrap();
        let bin = build_custom_macho_64(
            &[RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0x1_0000_4000,
                flags: 0x8000_0400,
                data: vec![0x90; 4096],
            }],
            &[(1, 0x1_0000_4000, "_main")],
        );
        fs::write(app.join("Demo"), &bin).unwrap();

        let lm_base = tmp.path().join("base-linkmap.txt");
        let lm_cand = tmp.path().join("cand-linkmap.txt");
        fs::write(
            &lm_base,
            "# Object files:\n[  1] /Build/Sentry.build/Objects-normal/arm64/Client.o\n# Symbols:\n0x100004000\t0x00001000\t[  1] _SentryStart\n",
        )
        .unwrap();
        fs::write(
            &lm_cand,
            "# Object files:\n[  1] /Build/Sentry.build/Objects-normal/arm64/Client.o\n[  2] /Libs/libWebRTC.a(peer.o)\n# Symbols:\n0x100004000\t0x00024800\t[  1] _SentryStart\n0x100028800\t0x00010000\t[  2] __ZN6webrtc14PeerConnection4InitEv\n",
        )
        .unwrap();

        let r_base = analyze_target_with_linkmap(&app, Some(&lm_base)).unwrap();
        let r_cand = analyze_target_with_linkmap(&app, Some(&lm_cand)).unwrap();
        let diff = diff_reports(&r_base, &r_cand);

        assert_eq!(diff.module_deltas[0], ("Sentry".to_string(), 0x23800));
        assert_eq!(diff.module_deltas[1], ("libWebRTC.a".to_string(), 0x10000));
        assert!(diff
            .symbol_deltas
            .iter()
            .any(|(s, d)| s.contains("webrtc::PeerConnection::Init") && *d == 0x10000));
    }

    #[test]
    fn deep_assets_car_audit_detects_duplicates_swift_image_resources_and_unused_facets() {
        use xcloom_car::{compile_xcassets, CompileXcassetsOptions};

        let tmp = tempfile::tempdir().unwrap();
        let xcassets = tmp.path().join("Assets.xcassets");
        let app_dir = tmp.path().join("CatalogDemo.app");
        fs::create_dir_all(&xcassets).unwrap();
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            xcassets.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        // Build two distinct valid PNG payloads (using raw dataset or valid minimal PNG? Let's use `.dataset` with JSON/binary payloads
        // AND/OR valid minimal 1x1 PNGs? Wait: let's write BOTH `.dataset` and `.colorset` or a real PNG! Actually a valid 4x4 PNG or `.dataset` > 128B works everywhere!).
        // Even better: let's create `.dataset` entries >= 256B so `payload_sha256` duplicate detection & facet sizing work identically on Linux & macOS!
        let make_dataset = |name: &str, filename: &str, payload: &[u8]| {
            let dir = xcassets.join(format!("{name}.dataset"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(filename), payload).unwrap();
            fs::write(
                dir.join("Contents.json"),
                format!(
                    r#"{{"data":[{{"filename":"{filename}","idiom":"universal"}}],"info":{{"author":"xcode","version":1}}}}"#
                ),
            )
            .unwrap();
        };

        let shared_blob = vec![0x5Au8; 8_192];
        let unique_active_blob = vec![0xA5u8; 4_096];
        let unique_swift_blob = vec![0x3Cu8; 6_144];
        let unused_promo_blob = vec![0xE7u8; 12_288];

        // 1. Referenced via `__cstring` ("active_hero_config")
        make_dataset("active_hero_config", "hero.bin", &unique_active_blob);
        // 2. Referenced ONLY via Xcode 15+ Swift `ImageResource.onboardingWelcomeCard` in `LC_SYMTAB` (kebab-case in catalog!)
        make_dataset("onboarding-welcome-card", "welcome.bin", &unique_swift_blob);
        // 3 & 4. Identical payload bytes -> duplicate rendition SHA-256 group!
        make_dataset("dup_banner_primary", "b1.bin", &shared_blob);
        make_dataset("dup_banner_copy", "b2.bin", &shared_blob);
        // 5. Completely unreferenced facet -> must be flagged in `unused_car_facets`!
        make_dataset("unused_winter_2022_promo", "dead.bin", &unused_promo_blob);

        let compiled =
            compile_xcassets(&xcassets, &app_dir, &CompileXcassetsOptions::ios("17.0")).unwrap();
        assert!(compiled.car_path.is_file());

        // Build ARM64 Mach-O binary referencing:
        // - `"active_hero_config"` + `"dup_banner_primary"` + `"dup_banner_copy"` in `__cstring`
        // - `_$s21DeveloperToolsSupport13ImageResourceV4DemoE21onboardingWelcomeCardACvgZ` in `LC_SYMTAB` (reachable from `_main` via BL!)
        let mut cstrings = Vec::new();
        for lit in [
            "active_hero_config",
            "dup_banner_primary",
            "dup_banner_copy",
        ] {
            cstrings.extend_from_slice(lit.as_bytes());
            cstrings.push(0);
        }
        while cstrings.len() % 8 != 0 {
            cstrings.push(0);
        }

        // `_main` at +0 calls `BL +0x20` (`onboardingWelcomeCard` getter) so ARM64 reachability marks it LIVE!
        // Also include an UNREACHABLE `ImageResource.unusedWinter2022Promo` getter at +0x40 to prove dead auto-generated asset getters do NOT suppress unused facet detection!!
        let mut code = vec![0u8; 0x80];
        let bl_to_live: u32 = 0x9400_0000 | ((0x20u32 / 4) & 0x03ff_ffff);
        let ret_insn: u32 = 0xd65f_03c0;
        code[0..4].copy_from_slice(&bl_to_live.to_le_bytes());
        code[4..8].copy_from_slice(&ret_insn.to_le_bytes());
        code[0x20..0x24].copy_from_slice(&ret_insn.to_le_bytes());
        code[0x40..0x44].copy_from_slice(&ret_insn.to_le_bytes());

        // 2 text sections -> ncmds = 3, sizeofcmds = 24 + (72 + 160) + 24 = 280 -> 32 + 280 = 312 -> aligned hdr_end = 320 = 0x140.
        let code_vm = 0x1_0000_0140u64;
        let bin = build_custom_macho_64(
            &[
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__text",
                    vmaddr: 0,
                    flags: 0x8000_0400,
                    data: code,
                },
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__cstring",
                    vmaddr: 0,
                    flags: 0x02,
                    data: cstrings,
                },
            ],
            &[
                (1, code_vm, "_main"),
                (
                    1,
                    code_vm + 0x20,
                    "_$s21DeveloperToolsSupport13ImageResourceV4DemoE21onboardingWelcomeCardACvgZ",
                ),
                (
                    1,
                    code_vm + 0x40,
                    "_$s21DeveloperToolsSupport13ImageResourceV4DemoE21unusedWinter2022PromoACvgZ",
                ),
            ],
        );
        fs::write(app_dir.join("CatalogDemo"), &bin).unwrap();

        let rep = analyze_target(&app_dir).unwrap();
        let car = rep
            .asset_catalogs
            .get("Assets.car")
            .expect("Assets.car summary");
        assert_eq!(car.facet_count, 5);
        assert_eq!(car.asset_breakdown.len(), 5);
        assert!(
            car.duplicate_rendition_wasted_bytes > 0,
            "expected duplicate rendition wasted bytes > 0"
        );
        assert_eq!(car.duplicate_renditions.len(), 1);
        assert_eq!(car.duplicate_renditions[0].count, 2);

        // Verify unused facet detection:
        // - `active_hero_config`, `dup_banner_primary`, `dup_banner_copy` matched via `__cstring`
        // - `onboarding-welcome-card` matched via LIVE Swift `ImageResource.onboardingWelcomeCard`
        // - `unused_winter_2022_promo` had ONLY a DEAD unreachable `ImageResource.unusedWinter2022Promo` getter -> MUST BE FLAGGED!
        assert_eq!(
            rep.dead_strip.unused_car_facet_count, 1,
            "unused_car_facets: {:?}",
            rep.dead_strip.unused_car_facets
        );
        assert_eq!(
            rep.dead_strip.unused_car_facets[0].path,
            "Assets.car::unused_winter_2022_promo"
        );
        assert!(rep
            .insights
            .iter()
            .any(|i| i.title.contains("unreferenced Assets.car facets")));
        assert!(rep.insights.iter().any(|i| i
            .title
            .contains("Duplicate identical renditions inside Assets.car")));
    }

    #[test]
    fn cross_binary_framework_import_reachability_flags_unused_dylib_exports() {
        let tmp = tempfile::tempdir().unwrap();
        let app_dir = tmp.path().join("MultiBin.app");
        let fw_dir = app_dir.join("Frameworks/AnalyticsKit.framework");
        fs::create_dir_all(&fw_dir).unwrap();

        let ret_insn: u32 = 0xd65f_03c0;

        // 1. Main app (`MH_EXECUTE`, filetype = 2): defines `_main` AND imports undefined external `_AnalyticsTrackLaunch` (`n_type = 0x01`, `n_sect = 0`, `n_value = 0`)!
        let mut app_code = vec![0u8; 64];
        app_code[0..4].copy_from_slice(&ret_insn.to_le_bytes());
        // 1 text section -> ncmds = 3, sizeofcmds = 24 + (72 + 80) + 24 = 200 -> 32 + 200 = 232 -> aligned hdr_end = 240 = 0xF0.
        let app_code_vm = 0x1_0000_00F0u64;
        let mut app_bin = build_custom_macho_64(
            &[RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0,
                flags: 0x8000_0400,
                data: app_code,
            }],
            &[
                (1, app_code_vm, "_main"),
                (0, 0, "_AnalyticsTrackLaunch"), // placeholder patched to N_UNDF | N_EXT (0x01) below
            ],
        );
        // Patch 2nd nlist entry's `n_type` from `0x0f` to `0x01` (`N_UNDF | N_EXT`)!
        // symoff is right after aligned text_file_end: hdr_end (240) + 64 = 304 -> aligned to 16 = 304; 2nd nlist at 304 + 16 = 320 (`n_type` at 324).
        app_bin[324] = 0x01;
        fs::write(app_dir.join("MultiBin"), &app_bin).unwrap();

        // 2. Embedded framework (`MH_DYLIB`, filetype = 6):
        //    - `+0x000` (64B): `_AnalyticsTrackLaunch` (exported, imported by MultiBin!) -> `BL +0x040` (`_analyticsInternalSerialize`)
        //    - `+0x040` (64B): `_analyticsInternalSerialize` (internal helper called by live export -> LIVE!)
        //    - `+0x080` (256B): `_AnalyticsUnusedDebugDump` (exported in dylib, NEVER imported by MultiBin -> DEAD!) -> `BL +0x180`
        //    - `+0x180` (128B): `_analyticsDeadHelper` (called ONLY by dead export -> DEAD!)
        let mut dylib_code = vec![0u8; 0x200];
        let bl_pos =
            |rel_bytes: i32| -> u32 { 0x9400_0000 | (((rel_bytes / 4) as u32) & 0x03ff_ffff) };
        dylib_code[0x000..0x004].copy_from_slice(&bl_pos(0x40).to_le_bytes());
        dylib_code[0x004..0x008].copy_from_slice(&ret_insn.to_le_bytes());
        dylib_code[0x040..0x044].copy_from_slice(&ret_insn.to_le_bytes());
        dylib_code[0x080..0x084].copy_from_slice(&bl_pos(0x100).to_le_bytes());
        dylib_code[0x084..0x088].copy_from_slice(&ret_insn.to_le_bytes());
        dylib_code[0x180..0x184].copy_from_slice(&ret_insn.to_le_bytes());

        let mut dylib_bin = build_custom_macho_64(
            &[RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0,
                flags: 0x8000_0400,
                data: dylib_code,
            }],
            &[
                (1, app_code_vm, "_AnalyticsTrackLaunch"),
                (1, app_code_vm + 0x040, "_analyticsInternalSerialize"),
                (1, app_code_vm + 0x080, "_AnalyticsUnusedDebugDump"),
                (1, app_code_vm + 0x180, "_analyticsDeadHelper"),
            ],
        );
        // Set `mach_header_64.filetype` (offset 12..16) to `0x06` (`MH_DYLIB`)!
        dylib_bin[12..16].copy_from_slice(&6u32.to_le_bytes());
        fs::write(fw_dir.join("AnalyticsKit"), &dylib_bin).unwrap();

        let rep = analyze_target(&app_dir).unwrap();
        assert_eq!(
            rep.dead_strip.dead_function_count, 2,
            "expected 2 dead dylib functions, got: {:?}",
            rep.dead_strip.dead_functions
        );
        assert_eq!(rep.dead_strip.estimated_reclaimable_code_bytes, 256 + 128);
        assert!(rep
            .dead_strip
            .dead_functions
            .iter()
            .any(|f| f.symbol == "AnalyticsUnusedDebugDump" && f.bytes == 256));
        assert!(rep
            .dead_strip
            .dead_functions
            .iter()
            .any(|f| f.symbol == "analyticsDeadHelper" && f.bytes == 128));
        assert!(!rep
            .dead_strip
            .dead_functions
            .iter()
            .any(|f| f.symbol.contains("AnalyticsTrackLaunch")
                || f.symbol.contains("analyticsInternalSerialize")));
    }

    #[test]
    fn end_to_end_symbolset_vector_glyph_audit_and_lc_build_version_report() {
        use crate::report::render_html_treemap;
        use xcloom_car::{compile_xcassets, CompileXcassetsOptions};

        let tmp = tempfile::tempdir().unwrap();
        let xcassets = tmp.path().join("Assets.xcassets");
        let app_dir = tmp.path().join("SymbolDemo.app");
        fs::create_dir_all(&xcassets).unwrap();
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            xcassets.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        // A real SF Symbol template: actool (and so XCLoom) rejects one without guides.
        let svg_doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3300 2200">
 <g id="Notes"><text id="template-version">5.0</text></g>
 <g id="Guides">
  <line id="Capline-S" x1="263" y1="635.54" x2="3036" y2="635.54"/>
  <line id="Baseline-S" x1="263" y1="706.0" x2="3036" y2="706.0"/>
  <line id="Capline-M" x1="263" y1="1435.54" x2="3036" y2="1435.54"/>
  <line id="Baseline-M" x1="263" y1="1506.0" x2="3036" y2="1506.0"/>
  <line id="Capline-L" x1="263" y1="2235.54" x2="3036" y2="2235.54"/>
  <line id="Baseline-L" x1="263" y1="2306.0" x2="3036" y2="2306.0"/>
  <line id="left-margin-Regular-M" x1="1391.3" y1="1350" x2="1391.3" y2="1550"/>
  <line id="right-margin-Regular-M" x1="1508.7" y1="1350" x2="1508.7" y2="1550"/>
 </g>
 <g id="Symbols">
  <g id="Regular-M"><path d="M1395 1436 L1465 1436 L1430 1506 Z"/></g>
 </g>
</svg>"#;

        let make_symbolset = |parent: &Path, name: &str| {
            let dir = parent.join(format!("{name}.symbolset"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("symbol.svg"), svg_doc).unwrap();
            fs::write(
                dir.join("Contents.json"),
                r#"{"info":{"author":"xcode","version":1},"symbols":[{"filename":"symbol.svg","idiom":"universal"}]}"#,
            )
            .unwrap();
        };

        // 1. Referenced via `__cstring` `"wallet.pass.fill"`
        make_symbolset(&xcassets, "wallet.pass.fill");
        // 2. UNREFERENCED sibling `"wallet.pass"` (with ONLY a dead `ImageResource.walletPass` getter!) — must NOT be masked by `"wallet.pass.fill"`!
        make_symbolset(&xcassets, "wallet.pass");
        // 3. Referenced via `Info.plist` (`"badge.verified"`)
        make_symbolset(&xcassets, "badge.verified");
        // 4. Namespaced `Brand/sparkle.fill.symbolset` (`provides-namespace: true`) referenced via LIVE `ImageResource.Brand.sparkleFill`!
        let brand_dir = xcassets.join("Brand");
        fs::create_dir_all(&brand_dir).unwrap();
        fs::write(
            brand_dir.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#,
        )
        .unwrap();
        make_symbolset(&brand_dir, "sparkle.fill");

        let compiled =
            compile_xcassets(&xcassets, &app_dir, &CompileXcassetsOptions::ios("17.0")).unwrap();
        assert!(compiled.car_path.is_file());

        let info_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>SymbolDemo</string>
    <key>CFBundleIdentifier</key><string>com.example.symboldemo</string>
    <key>CFBundleDisplayName</key><string>SymbolDemo</string>
    <key>CFBundleShortVersionString</key><string>2.4.0</string>
    <key>CFBundleVersion</key><string>42</string>
    <key>VerifiedBadgeSymbol</key><string>badge.verified</string>
</dict>
</plist>"#;
        fs::write(app_dir.join("Info.plist"), info_plist).unwrap();

        let mut cstrings = Vec::new();
        cstrings.extend_from_slice(b"wallet.pass.fill\0");
        while cstrings.len() % 8 != 0 {
            cstrings.push(0);
        }

        // `_main` at +0 calls `BL +0x20` (`ImageResource.Brand.sparkleFill` -> LIVE!), leaving `+0x40` (`ImageResource.walletPass`) DEAD!
        let mut code = vec![0u8; 0x60];
        let bl_to_live: u32 = 0x9400_0000 | ((0x20u32 / 4) & 0x03ff_ffff);
        let ret_insn: u32 = 0xd65f_03c0;
        code[0..4].copy_from_slice(&bl_to_live.to_le_bytes());
        code[4..8].copy_from_slice(&ret_insn.to_le_bytes());
        code[0x20..0x24].copy_from_slice(&ret_insn.to_le_bytes());
        code[0x40..0x44].copy_from_slice(&ret_insn.to_le_bytes());

        // Inject `LC_BUILD_VERSION` (`0x32`, 24B: platform=2 ios, minos=17.0, sdk=18.2, ntools=0) by replacing `LC_UUID` in `build_custom_macho_64`!
        let code_vm = 0x1_0000_0140u64;
        let mut bin = build_custom_macho_64(
            &[
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__text",
                    vmaddr: 0,
                    flags: 0x8000_0400,
                    data: code,
                },
                RawSectSpec {
                    seg: "__TEXT",
                    sect: "__cstring",
                    vmaddr: 0,
                    flags: 0x02,
                    data: cstrings,
                },
            ],
            &[
                (1, code_vm, "_main"),
                (
                    1,
                    code_vm + 0x20,
                    "_$s21DeveloperToolsSupport13ImageResourceV4DemoE5BrandO11sparkleFillACvgZ",
                ),
                (
                    1,
                    code_vm + 0x40,
                    "_$s21DeveloperToolsSupport13ImageResourceV4DemoE10walletPassACvgZ",
                ),
            ],
        );
        // Replace first 24-byte load command at offset 32..56 with `LC_BUILD_VERSION`!
        bin[32..36].copy_from_slice(&0x32u32.to_le_bytes());
        bin[36..40].copy_from_slice(&24u32.to_le_bytes());
        bin[40..44].copy_from_slice(&2u32.to_le_bytes()); // PLATFORM_IOS
        bin[44..48].copy_from_slice(&(17u32 << 16).to_le_bytes()); // minos 17.0
        bin[48..52].copy_from_slice(&((18u32 << 16) | (2u32 << 8)).to_le_bytes()); // sdk 18.2
        bin[52..56].copy_from_slice(&0u32.to_le_bytes()); // ntools = 0
        fs::write(app_dir.join("SymbolDemo"), &bin).unwrap();

        let rep = analyze_target(&app_dir).unwrap();

        // 1. Verify `LC_BUILD_VERSION` surfaced on `MachoBinaryAudit`, terminal summary, and Markdown report!
        assert_eq!(rep.binaries.len(), 1);
        assert_eq!(rep.binaries[0].build_versions.len(), 1);
        assert_eq!(rep.binaries[0].build_versions[0].platform, "ios");
        assert_eq!(rep.binaries[0].build_versions[0].minos, "17.0");
        assert_eq!(rep.binaries[0].build_versions[0].sdk, "18.2");

        // 2. Verify `AssetKind::VectorGlyph` classification & unused `.symbolset` detection!
        let car = rep.asset_catalogs.get("Assets.car").unwrap();
        assert_eq!(car.facet_count, 4);
        assert!(car
            .asset_breakdown
            .iter()
            .all(|f| f.asset_kind == AssetKind::VectorGlyph));

        assert_eq!(rep.dead_strip.audited_vector_glyph_count, 4);
        assert_eq!(
            rep.dead_strip.unused_vector_glyph_count, 1,
            "unused_vector_glyphs: {:?}",
            rep.dead_strip.unused_vector_glyphs
        );
        assert_eq!(
            rep.dead_strip.unused_vector_glyphs[0].path,
            "Assets.car::wallet.pass"
        );
        assert!(rep
            .insights
            .iter()
            .any(|i| i.title.contains("vector glyphs (.symbolset)")));

        let term = render_terminal_summary(&rep);
        assert!(term.contains("ios minos 17.0 sdk 18.2"), "term:\n{term}");
        assert!(
            term.contains("Unused Vector Glyphs (.symbolset): 1 / 4"),
            "term:\n{term}"
        );

        let md = render_markdown_report(&rep, None);
        assert!(
            md.contains("Mach-O Slice Build Versions (`LC_BUILD_VERSION`)"),
            "md:\n{md}"
        );
        assert!(
            md.contains("| `SymbolDemo` | `arm64` | `ios` | `17.0` | `18.2` |"),
            "md:\n{md}"
        );
        assert!(
            md.contains("Unused Custom SF Symbols (`.symbolset` VectorGlyph)"),
            "md:\n{md}"
        );

        let html = render_html_treemap(&rep);
        assert!(html.contains("SymbolDemo"));
    }

    #[test]
    fn ipa_streaming_archive_analysis_preserves_compressed_sizes_and_build_versions() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let ipa_path = tmp.path().join("Demo.ipa");

        let mut bin = build_custom_macho_64(
            &[RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0x1_0000_0200,
                flags: 0x8000_0400,
                data: vec![0xd6, 0x5f, 0x03, 0xc0],
            }],
            &[(1, 0x1_0000_0200, "_main")],
        );
        bin[32..36].copy_from_slice(&0x32u32.to_le_bytes());
        bin[36..40].copy_from_slice(&24u32.to_le_bytes());
        bin[40..44].copy_from_slice(&2u32.to_le_bytes());
        bin[44..48].copy_from_slice(&(18u32 << 16).to_le_bytes());
        bin[48..52].copy_from_slice(&(26u32 << 16).to_le_bytes());
        bin[52..56].copy_from_slice(&0u32.to_le_bytes());

        // Minimal ZIP (stored method=0) containing `Payload/Demo.app/Demo`
        let name = b"Payload/Demo.app/Demo";
        let crc = {
            let mut c = 0xffff_ffffu32;
            for &b in &bin {
                c ^= b as u32;
                for _ in 0..8 {
                    c = if (c & 1) != 0 {
                        (c >> 1) ^ 0xedb8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        };
        let mut zip_bytes = Vec::new();
        // Local file header
        zip_bytes.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        zip_bytes.extend_from_slice(&20u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // stored
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(name);
        zip_bytes.extend_from_slice(&bin);

        let cd_off = zip_bytes.len() as u32;
        zip_bytes.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        zip_bytes.extend_from_slice(&20u16.to_le_bytes());
        zip_bytes.extend_from_slice(&20u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u32.to_le_bytes());
        zip_bytes.extend_from_slice(&0u32.to_le_bytes());
        zip_bytes.extend_from_slice(name);
        let cd_sz = (zip_bytes.len() as u32) - cd_off;

        zip_bytes.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&1u16.to_le_bytes());
        zip_bytes.extend_from_slice(&1u16.to_le_bytes());
        zip_bytes.extend_from_slice(&cd_sz.to_le_bytes());
        zip_bytes.extend_from_slice(&cd_off.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());

        let mut f = fs::File::create(&ipa_path).unwrap();
        f.write_all(&zip_bytes).unwrap();

        let rep = analyze_target(&ipa_path).unwrap();
        assert_eq!(rep.binaries.len(), 1);
        assert_eq!(rep.binaries[0].relative_path, "Demo");
        assert_eq!(rep.binaries[0].build_versions[0].minos, "18.0");
        assert_eq!(rep.binaries[0].build_versions[0].sdk, "26.0");
    }

    fn build_macho_with_build_version(cputype: u32, cpusubtype: u32, platform: u32) -> Vec<u8> {
        let mut bv_payload = Vec::new();
        bv_payload.extend_from_slice(&platform.to_le_bytes());
        bv_payload.extend_from_slice(&(18u32 << 16).to_le_bytes());
        bv_payload.extend_from_slice(&((18u32 << 16) | (2u32 << 8)).to_le_bytes());
        bv_payload.extend_from_slice(&0u32.to_le_bytes());
        let cmdsize: u32 = 24;
        let mut out = Vec::with_capacity(4096);
        out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        out.extend_from_slice(&cputype.to_le_bytes());
        out.extend_from_slice(&cpusubtype.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&cmdsize.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0x32u32.to_le_bytes()); // LC_BUILD_VERSION
        out.extend_from_slice(&cmdsize.to_le_bytes());
        out.extend_from_slice(&bv_payload);
        out.resize(4096, 0);
        out
    }

    fn build_fat_macho(slices: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let mut fat = Vec::new();
        fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
        fat.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut cursor = (8 + slices.len() * 20 + 15) & !15;
        let mut offsets = Vec::with_capacity(slices.len());
        for (cpu, sub, bytes) in slices {
            offsets.push(cursor);
            fat.extend_from_slice(&cpu.to_be_bytes());
            fat.extend_from_slice(&sub.to_be_bytes());
            fat.extend_from_slice(&(cursor as u32).to_be_bytes());
            fat.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            fat.extend_from_slice(&4u32.to_be_bytes());
            cursor = (cursor + bytes.len() + 15) & !15;
        }
        for (idx, (_, _, bytes)) in slices.iter().enumerate() {
            fat.resize(offsets[idx], 0);
            fat.extend_from_slice(bytes);
        }
        fat
    }

    #[test]
    fn thin_arm64_simulator_binary_is_labeled_simulator_only_without_lipo_x86_64_or_fake_savings() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("PodsApp.app");
        fs::create_dir_all(&app).unwrap();

        // Thin single-slice arm64 Mach-O with LC_BUILD_VERSION platform = 7 (PLATFORM_IOSSIMULATOR).
        let thin_sim = build_macho_with_build_version(0x0100_000c, 0, 7);
        fs::write(app.join("PodsApp"), &thin_sim).unwrap();

        let rep = analyze_target(&app).unwrap();
        assert_eq!(rep.binaries.len(), 1);
        assert_eq!(rep.binaries[0].archs, vec!["arm64"]);
        assert!(rep.binaries[0].has_simulator_or_x86_slice);

        // Must NOT emit "Simulator x86_64 slice", must NOT suggest `lipo -remove x86_64`,
        // and must NOT fabricate a 50% savings estimate or thinned OTA deduction.
        assert!(
            !rep.insights
                .iter()
                .any(|i| i.title.contains("x86_64") || i.detail.contains("lipo -remove x86_64")),
            "thin arm64 simulator binary falsely flagged as x86_64: {:?}",
            rep.insights
        );
        let sim_insight = rep
            .insights
            .iter()
            .find(|i| i.title.contains("Simulator-only arm64 binary"))
            .unwrap_or_else(|| {
                panic!(
                    "expected accurate simulator-only insight, got: {:?}",
                    rep.insights
                )
            });
        assert_eq!(sim_insight.severity, "INFO");
        assert_eq!(sim_insight.estimated_savings_bytes, 0);
        assert_eq!(rep.thinned_compressed_bytes, Some(rep.compressed_bytes));
    }

    #[test]
    fn fat_arm64_plus_x86_64_binary_emits_lipo_remove_x86_64_insight_and_half_savings() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("UniversalSim.app");
        fs::create_dir_all(&app).unwrap();

        // Fat binary containing arm64 (ios-simulator) + x86_64 (ios-simulator).
        let arm64_sim = build_macho_with_build_version(0x0100_000c, 0, 7);
        let x86_sim = build_macho_with_build_version(0x0100_0007, 0, 7);
        let fat = build_fat_macho(&[(0x0100_000c, 0, arm64_sim), (0x0100_0007, 0, x86_sim)]);
        let fat_len = fat.len() as u64;
        fs::write(app.join("UniversalSim"), &fat).unwrap();

        let rep = analyze_target(&app).unwrap();
        assert_eq!(rep.binaries.len(), 1);
        assert_eq!(rep.binaries[0].archs, vec!["arm64", "x86_64"]);

        let x86_insight = rep
            .insights
            .iter()
            .find(|i| i.title.contains("Simulator x86_64 slice"))
            .unwrap_or_else(|| {
                panic!(
                    "expected Simulator x86_64 slice insight for fat binary, got: {:?}",
                    rep.insights
                )
            });
        assert_eq!(x86_insight.severity, "HIGH");
        assert!(x86_insight.detail.contains("lipo -remove x86_64"));
        assert_eq!(x86_insight.estimated_savings_bytes, fat_len / 2);
        assert!(rep.thinned_compressed_bytes.unwrap() < rep.compressed_bytes);
    }

    #[test]
    fn fat_device_plus_arm64_simulator_binary_avoids_broken_lipo_x86_64_advice() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("MixedArm.app");
        fs::create_dir_all(&app).unwrap();

        let arm64e_dev = build_macho_with_build_version(0x0100_000c, 2, 2); // ios
        let arm64_sim = build_macho_with_build_version(0x0100_000c, 0, 7); // ios-simulator
        let fat = build_fat_macho(&[(0x0100_000c, 2, arm64e_dev), (0x0100_000c, 0, arm64_sim)]);
        let fat_len = fat.len() as u64;
        fs::write(app.join("MixedArm"), &fat).unwrap();

        let rep = analyze_target(&app).unwrap();
        assert!(!rep
            .insights
            .iter()
            .any(|i| i.detail.contains("lipo -remove x86_64")));
        let sim_insight = rep
            .insights
            .iter()
            .find(|i| i.title.contains("Embedded simulator slice"))
            .unwrap_or_else(|| {
                panic!(
                    "expected Embedded simulator slice insight, got: {:?}",
                    rep.insights
                )
            });
        assert_eq!(sim_insight.severity, "HIGH");
        assert_eq!(sim_insight.estimated_savings_bytes, fat_len / 2);
    }

    #[test]
    fn bundled_json_and_binary_plist_catalogs_mark_referenced_assets_used_and_keep_unreferenced_flagged(
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("CatalogDemo.app");
        fs::create_dir_all(app.join("Images")).unwrap();

        // Info.plist
        let mut info = plist::Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("dev.xcloom.catalog".into()),
        );
        info.insert("CFBundleName".into(), Value::String("CatalogDemo".into()));
        Value::Dictionary(info)
            .to_file_xml(app.join("Info.plist"))
            .unwrap();

        // Minimal Mach-O binary so dead_strip analyzer runs
        let bin = build_macho_with_build_version(0x0100_000c, 0, 7);
        fs::write(app.join("CatalogDemo"), &bin).unwrap();

        // JSON catalog referencing `hero_card_banner` (by stem) and `Images/scene_cover_01.png` (by path),
        // PLUS prose sentences and URLs that MUST NOT hide unused assets!
        fs::write(
            app.join("catalog.json"),
            r#"{"cards":[{"hero":"hero_card_banner","cover":"Images/scene_cover_01.png","description":"Welcome to our home page with dark logo and bg","url":"https://example.com/orphan_url_image.png"}]}"#,
        )
        .unwrap();

        // Self-referential loose JSON file whose own content mentions its own stem/filename:
        // must NEVER exempt itself from unused-resource detection!
        fs::write(
            app.join("self_referential_orphan.json"),
            r#"{"id":"self_referential_orphan","file":"self_referential_orphan.json"}"#,
        )
        .unwrap();

        // Binary plist catalog referencing `plist_badge_icon.png` and `plist_theme_backdrop`
        let mut pdict = plist::Dictionary::new();
        pdict.insert("icon".into(), Value::String("plist_badge_icon.png".into()));
        pdict.insert(
            "themes".into(),
            Value::Array(vec![Value::String("plist_theme_backdrop".into())]),
        );
        pdict.insert(
            "privacy_copy".into(),
            Value::String("Uses dark logo on home screen".into()),
        );
        Value::Dictionary(pdict)
            .to_file_binary(app.join("ThemeCatalog.plist"))
            .unwrap();

        // Assets referenced ONLY via JSON or binary plist (never in Mach-O)
        let dummy_png = vec![0x89u8; 4096];
        fs::write(app.join("hero_card_banner.png"), &dummy_png).unwrap();
        fs::write(app.join("Images/scene_cover_01.png"), &dummy_png).unwrap();
        fs::write(app.join("plist_badge_icon.png"), &dummy_png).unwrap();
        fs::write(app.join("plist_theme_backdrop.jpg"), &dummy_png).unwrap();

        // Genuinely unreferenced assets (including words appearing inside prose/URLs above!)
        fs::write(app.join("truly_orphan_unused_artwork.png"), &dummy_png).unwrap();
        fs::write(app.join("home.png"), &dummy_png).unwrap();
        fs::write(app.join("logo.png"), &dummy_png).unwrap();
        fs::write(app.join("orphan_url_image.png"), &dummy_png).unwrap();

        let rep = analyze_target(&app).unwrap();
        assert_eq!(rep.total_bytes, rep.uncompressed_bytes);

        let unused_paths: Vec<&str> = rep
            .dead_strip
            .unused_resources
            .iter()
            .chain(rep.dead_strip.low_confidence_unused_resources.iter())
            .map(|e| e.path.as_str())
            .collect();

        assert!(
            !unused_paths.iter().any(|p| p.contains("hero_card_banner")),
            "JSON-referenced asset must not be flagged unused: {unused_paths:?}"
        );
        assert!(
            !unused_paths.iter().any(|p| p.contains("scene_cover_01")),
            "JSON path-referenced asset must not be flagged unused: {unused_paths:?}"
        );
        assert!(
            !unused_paths.iter().any(|p| p.contains("plist_badge_icon")),
            "binary plist-referenced asset must not be flagged unused: {unused_paths:?}"
        );
        assert!(
            !unused_paths
                .iter()
                .any(|p| p.contains("plist_theme_backdrop")),
            "binary plist stem-referenced asset must not be flagged unused: {unused_paths:?}"
        );
        for must_be_unused in [
            "truly_orphan_unused_artwork.png",
            "home.png",
            "logo.png",
            "orphan_url_image.png",
            "self_referential_orphan.json",
        ] {
            assert!(
                unused_paths.iter().any(|p| p.contains(must_be_unused)),
                "asset '{must_be_unused}' must still be flagged unused (prose/URL/self-ref must not hide it): {unused_paths:?}"
            );
        }

        let compact = crate::report::build_compact_summary_json(&rep);
        assert_eq!(compact["total_bytes"], rep.uncompressed_bytes);
        assert_eq!(compact["uncompressed_bytes"], rep.uncompressed_bytes);
        let human = crate::report::render_compact_summary(&rep, None);
        assert!(human.contains("XCLoom X-Ray Summary"), "{human}");
    }

    #[test]
    fn xray_bundle_preserves_fat_static_archive_with_headerpad_unavailable_reason() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("ArchiveBundle.app");
        let fw = app.join("Frameworks").join("Foo.framework");
        fs::create_dir_all(&fw).unwrap();

        // Universal FAT32 binary whose slice is an ar static archive (`!<arch>\n`), not a Mach-O
        // executable/dylib. `inspect_macho_deep` must keep auditing it instead of dropping it from
        // `report.binaries`, while recording why `headerpad` is unavailable.
        let mut ar_slice = b"!<arch>\n".to_vec();
        ar_slice.resize(64, b' ');
        let slice_off = 64u32;
        let mut fat_ar = Vec::new();
        fat_ar.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
        fat_ar.extend_from_slice(&1u32.to_be_bytes());
        fat_ar.extend_from_slice(&0x0100_000cu32.to_be_bytes()); // arm64
        fat_ar.extend_from_slice(&0u32.to_be_bytes());
        fat_ar.extend_from_slice(&slice_off.to_be_bytes());
        fat_ar.extend_from_slice(&(ar_slice.len() as u32).to_be_bytes());
        fat_ar.extend_from_slice(&4u32.to_be_bytes());
        fat_ar.resize(slice_off as usize, 0);
        fat_ar.extend_from_slice(&ar_slice);
        fs::write(fw.join("Foo"), &fat_ar).unwrap();

        let rep = analyze_target(&app).unwrap();
        let entry = rep
            .binaries
            .iter()
            .find(|b| b.relative_path == "Frameworks/Foo.framework/Foo")
            .expect("FAT static archive inside Frameworks/ must remain in report.binaries");
        assert_eq!(entry.fat_slices.len(), 1);
        assert_eq!(entry.fat_slices[0].arch, "arm64");
        assert!(entry.headerpad.is_none());
        let reason = entry
            .headerpad_unavailable_reason
            .as_deref()
            .expect("headerpad_unavailable_reason must explain why headerpad was not measured");
        assert!(!reason.is_empty());
    }

    #[test]
    fn xray_bare_file_reports_headerpad_and_fails_closed_on_corrupt_macho() {
        let td = tempfile::tempdir().unwrap();

        // 1. Valid thin 64-bit Mach-O with 1 LC_SEGMENT_64 + 1 section at offset 2248.
        let seg_sz = 72u32 + 80;
        let mut valid = vec![0u8; 4096];
        for (i, w) in [0xfeed_facfu32, 0x0100_000c, 0, 2, 1, seg_sz, 0, 0]
            .into_iter()
            .enumerate()
        {
            valid[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        valid[32..36].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
        valid[36..40].copy_from_slice(&seg_sz.to_le_bytes());
        valid[40..46].copy_from_slice(b"__TEXT");
        valid[80..88].copy_from_slice(&4096u64.to_le_bytes());
        valid[96..100].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1
        valid[104 + 40..104 + 48].copy_from_slice(&16u64.to_le_bytes());
        valid[104 + 48..104 + 52].copy_from_slice(&2248u32.to_le_bytes());
        let valid_path = td.path().join("ValidBin");
        fs::write(&valid_path, &valid).unwrap();

        let rep = analyze_target(&valid_path).unwrap();
        assert_eq!(rep.binaries.len(), 1);
        let hp = rep.binaries[0]
            .headerpad
            .expect("valid bare Mach-O must populate headerpad");
        assert_eq!(hp.free_headerpad_bytes, 2248 - (32 + seg_sz as u64));
        assert!(rep.binaries[0].headerpad_unavailable_reason.is_none());

        // 2. Corrupt bare Mach-O (LC_SEGMENT_64 nsects=999 exceeds cmdsize) fails closed.
        let mut corrupt = valid;
        corrupt[96..100].copy_from_slice(&999u32.to_le_bytes());
        let corrupt_path = td.path().join("CorruptBin");
        fs::write(&corrupt_path, &corrupt).unwrap();
        let err = analyze_target(&corrupt_path)
            .expect_err("corrupt bare Mach-O must fail closed instead of returning empty binaries");
        assert!(err.to_string().contains("nsects"), "{err:#}");
    }
}
