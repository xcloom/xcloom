use crate::car::AssetKind;
use crate::code_size::DsymIndex;
use crate::dead_strip::{collect_plist_resource_tokens, finalize_dead_strip_audit};
use crate::ingest::{
    analyze_from_app_dir, analyze_from_ipa, analyze_in_memory_bytes_with_macho,
    estimate_compressed_size,
};
use crate::insights::generate_insights;
use crate::macho_deep::{inspect_macho_deep, is_probably_macho};
use crate::model::{ColdStartAudit, DuplicateGroup, XrayReport};
use crate::reachability::{evaluate_reachability_graph, ReachabilitySummary};
use crate::symbols::{parse_xcode_linkmap, SymbolAttributionSummary};
use crate::thinning;
use anyhow::{bail, Context, Result};
use plist::Value;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Instant;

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
