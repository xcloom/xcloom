use crate::{XrayDiffReport, XrayReport};
use serde_json::json;
pub use xcloom_core::units::{format_bytes as fmt_bytes, format_signed_bytes as fmt_signed_bytes};

fn confidence_tag(confidence: &str) -> String {
    if confidence.is_empty() {
        String::new()
    } else {
        format!("  [{confidence}]")
    }
}

fn fmt_opt_bytes(v: Option<u64>) -> String {
    v.map(fmt_bytes)
        .unwrap_or_else(|| "unavailable".to_string())
}

fn fmt_opt_signed_bytes(v: Option<i64>) -> String {
    v.map(fmt_signed_bytes)
        .unwrap_or_else(|| "unavailable".to_string())
}

/// `Compressed` for sizes read from an `.ipa`, `Compressed (est.)` otherwise.
fn compressed_label(is_estimate: bool) -> &'static str {
    if is_estimate {
        "Compressed (est.)"
    } else {
        "Compressed"
    }
}

/// Why the compressed figures of a non-`.ipa` target are estimates.
const COMPRESSED_ESTIMATE_NOTE: &str = "compressed sizes are estimated (96% of the file for images and Assets.car, 43% for everything else); run xray on the exported .ipa for sizes read from the ZIP";

/// One line saying what the thinned estimate removed, or why there is no estimate. For a
/// target without recorded ZIP sizes it also says the compressed figures are estimated.
pub fn thinning_explanation(r: &XrayReport) -> String {
    let line = thinning_removed_line(r);
    if r.compressed_is_estimate {
        format!("{line}; {COMPRESSED_ESTIMATE_NOTE}")
    } else {
        line
    }
}

fn thinning_removed_line(r: &XrayReport) -> String {
    match (&r.thinning, &r.thinned_unavailable_reason) {
        (Some(t), _) if t.total_removed() == 0 => format!(
            "Thinning ({}): nothing to remove (no other-idiom or other-scale renditions, extra slices, or dSYMs), so the thinned estimate equals the compressed size",
            t.device
        ),
        (Some(t), _) => format!(
            "Thinning ({}): removes {} other-idiom assets, {} other-scale assets, {} other-arch slices, {} dSYMs",
            t.device,
            fmt_bytes(t.other_idiom_asset_bytes),
            fmt_bytes(t.other_scale_asset_bytes),
            fmt_bytes(t.other_arch_slice_bytes),
            fmt_bytes(t.dsym_bytes)
        ),
        (None, Some(reason)) => format!("Est. Thinned OTA unavailable: {reason}"),
        (None, None) => "Est. Thinned OTA unavailable".to_string(),
    }
}

pub fn render_terminal_summary(r: &XrayReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "XCLoom X-Ray  {} ({} v{} #{})  [{:.0} ms]\n",
        r.app_name, r.bundle_id, r.short_version, r.build_version, r.elapsed_ms
    ));
    out.push_str(&format!(
        "  Install Size:   {:>10}   {}: {:>10}   Est. Thinned OTA: {:>10}\n",
        fmt_bytes(r.uncompressed_bytes),
        compressed_label(r.compressed_is_estimate),
        fmt_bytes(r.compressed_bytes),
        fmt_opt_bytes(r.thinned_compressed_bytes),
    ));
    out.push_str(&format!("  {}\n", thinning_explanation(r)));
    out.push_str(&format!(
        "  Cold-Start:     {} static initializers, {} ObjC +load classes, {} embedded dylibs\n\n",
        r.cold_start.total_static_initializers,
        r.cold_start.total_objc_nonlazy_load_classes,
        r.cold_start.embedded_dynamic_libraries
    ));

    out.push_str("  Category Breakdown:\n");
    for (cat, sz) in &r.categories {
        let pct = if r.uncompressed_bytes > 0 {
            (*sz as f64 / r.uncompressed_bytes as f64) * 100.0
        } else {
            0.0
        };
        out.push_str(&format!(
            "    {:<24} {:>10}  ({:>5.1}%)\n",
            cat,
            fmt_bytes(*sz),
            pct
        ));
    }

    if !r.binaries.is_empty() {
        out.push_str("\n  Top Mach-O Binaries:\n");
        for b in r.binaries.iter().take(8) {
            let bv_suffix = if b.build_versions.is_empty() {
                String::new()
            } else {
                let parts: Vec<String> = b
                    .build_versions
                    .iter()
                    .map(|v| format!("{}: {} minos {} sdk {}", v.arch, v.platform, v.minos, v.sdk))
                    .collect();
                format!("  {{{}}}", parts.join("; "))
            };
            out.push_str(&format!(
                "    {:<44} {:>9}  [code {}, swift {}, symtab {}]{}\n",
                b.relative_path,
                fmt_bytes(b.total_file_bytes),
                fmt_bytes(b.machine_code_bytes),
                fmt_bytes(b.swift_metadata_bytes),
                fmt_bytes(b.symtab_bytes),
                bv_suffix,
            ));
        }
    }

    if !r.asset_catalogs.is_empty() {
        let total_car: u64 = r.asset_catalogs.values().map(|c| c.total_bytes).sum();
        let total_rend: usize = r.asset_catalogs.values().map(|c| c.rendition_count).sum();
        let total_car_dup: u64 = r
            .asset_catalogs
            .values()
            .map(|c| c.duplicate_rendition_wasted_bytes)
            .sum();
        out.push_str(&format!(
            "\n  Compiled Asset Catalogs (Assets.car): {} across {} renditions (dup waste: {})\n",
            fmt_bytes(total_car),
            total_rend,
            fmt_bytes(total_car_dup)
        ));
        let mut all_rends: Vec<(&str, &crate::car::CarAssetRendition)> = r
            .asset_catalogs
            .iter()
            .flat_map(|(p, c)| c.top_renditions.iter().map(move |ar| (p.as_str(), ar)))
            .collect();
        all_rends.sort_by_key(|a| std::cmp::Reverse(a.1.bytes));
        for (_car_p, ar) in all_rends.into_iter().take(6) {
            // Idiom tells the phone and pad copies of one icon apart; they share name and size.
            let idiom = if ar.idiom.is_empty() {
                String::new()
            } else {
                format!(" {}", ar.idiom)
            };
            out.push_str(&format!(
                "    {:<38} {:>9}  [{} {}x{}@{:.0}x{idiom} {}]\n",
                ar.name,
                fmt_bytes(ar.bytes),
                ar.kind,
                ar.width,
                ar.height,
                ar.scale,
                ar.pixel_format
            ));
        }
    }

    if let Some(ref sym) = r.symbol_attribution
        && (!sym.top_modules.is_empty() || sym.unattributed_bytes > 0)
    {
        out.push_str(&format!(
                "\n  Symbol & Module Attribution ({}, {} attributed, {} unattributed, {} Swift metadata/witness):\n",
                sym.source,
                fmt_bytes(sym.total_attributed_bytes),
                fmt_bytes(sym.unattributed_bytes),
                fmt_bytes(sym.swift_witness_and_metadata_bytes)
            ));
        for p in &sym.dsym_paths {
            out.push_str(&format!("    dSYM used (UUID matches the binary): {p}\n"));
        }
        for m in sym.top_modules.iter().take(6) {
            out.push_str(&format!(
                "    [Module] {:<35} {:>9}  ({} symbols)\n",
                m.module,
                fmt_bytes(m.bytes),
                m.symbol_count
            ));
        }
        if sym.unattributed_bytes > 0 {
            let why = if sym.dsym_paths.is_empty() && sym.source != "xcode-linkmap" {
                "no symbol names a module; pass --dsym <App.dSYM> or keep the dSYM next to the app"
            } else {
                "neither a symbol name nor a DWARF unit names a module"
            };
            out.push_str(&format!(
                "    {:<44} {:>9}  ({why})\n",
                "[Unattributed]",
                fmt_bytes(sym.unattributed_bytes)
            ));
        }
        if let Some(ref reason) = sym.data_unsized_reason {
            out.push_str(&format!("    Note: {reason}\n"));
        }
        for s in sym.top_symbols.iter().take(5) {
            let short_sym: String = s.symbol.chars().take(64).collect();
            out.push_str(&format!(
                "    [Symbol] {:<64} {:>9}  ({})\n",
                short_sym,
                fmt_bytes(s.bytes),
                s.module
            ));
        }
    }

    if r.dead_strip.dead_function_count > 0
        || r.dead_strip.dead_swift_type_count > 0
        || r.dead_strip.unreferenced_objc_selector_count > 0
        || r.dead_strip.unused_resource_count > 0
        || r.dead_strip.unused_car_facet_count > 0
        || r.dead_strip.unused_vector_glyph_count > 0
        || r.dead_strip.low_confidence_unused_car_facet_count > 0
        || r.dead_strip.low_confidence_unused_resource_count > 0
    {
        out.push_str("\n  Dead-Strip & Unused Resource Audit:\n");
        if r.dead_strip.dead_function_count > 0 {
            out.push_str(&format!(
                "    Unreferenced Code Candidates (static analysis, not proof): {} / {} functions, up to {} ({} medium-confidence, {})\n",
                r.dead_strip.dead_function_count,
                r.dead_strip.total_analyzed_functions,
                fmt_bytes(r.dead_strip.estimated_reclaimable_code_bytes),
                r.dead_strip.medium_confidence_candidate_count,
                fmt_bytes(r.dead_strip.medium_confidence_candidate_bytes)
            ));
            out.push_str(
                "      Dynamic dispatch, reflection, dlsym and Storyboard/XIB references are invisible here; confirm before removing anything.\n",
            );
            for df in r.dead_strip.dead_functions.iter().take(5) {
                out.push_str(&format!(
                    "      - {:<48} {:>9}  ({}, {} confidence)\n",
                    df.symbol,
                    fmt_bytes(df.bytes),
                    df.address,
                    if df.confidence.is_empty() {
                        "unknown"
                    } else {
                        df.confidence.as_str()
                    }
                ));
            }
        }
        if r.dead_strip.dead_swift_type_count > 0 {
            out.push_str(&format!(
                "    Swift Types Without Static References (candidates): {} ({})\n",
                r.dead_strip.dead_swift_type_count,
                r.dead_strip
                    .dead_swift_types
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if r.dead_strip.unreferenced_objc_selector_count > 0 {
            out.push_str(&format!(
                "    Unreferenced ObjC Selectors: {} / {} defined (~{} est. dead bytes)\n",
                r.dead_strip.unreferenced_objc_selector_count,
                r.dead_strip.defined_objc_selectors,
                fmt_bytes(r.dead_strip.estimated_dead_objc_bytes)
            ));
            for sel in r.dead_strip.sample_unreferenced_selectors.iter().take(5) {
                out.push_str(&format!("      - {sel}\n"));
            }
        }
        if r.dead_strip.unused_vector_glyph_count > 0 {
            out.push_str(&format!(
                "    Unused Vector Glyphs (.symbolset): {} / {} ({} reclaimable)\n",
                r.dead_strip.unused_vector_glyph_count,
                r.dead_strip.audited_vector_glyph_count,
                fmt_bytes(r.dead_strip.unused_vector_glyph_bytes)
            ));
            for vg in r.dead_strip.unused_vector_glyphs.iter().take(5) {
                out.push_str(&format!(
                    "      - {:<42} {:>9}\n",
                    vg.path,
                    fmt_bytes(vg.bytes)
                ));
            }
        }
        if r.dead_strip.unused_car_facet_count > 0 {
            out.push_str(&format!(
                "    Unused Assets.car Facets:    {} ({} reclaimable)\n",
                r.dead_strip.unused_car_facet_count,
                fmt_bytes(r.dead_strip.unused_car_facet_bytes)
            ));
            for fc in r.dead_strip.unused_car_facets.iter().take(5) {
                out.push_str(&format!(
                    "      - {:<42} {:>9}{}\n",
                    fc.path,
                    fmt_bytes(fc.bytes),
                    confidence_tag(&fc.confidence)
                ));
            }
        }
        if r.dead_strip.unused_resource_count > 0 {
            out.push_str(&format!(
                "    Unused Loose Resources:      {} files ({} reclaimable)\n",
                r.dead_strip.unused_resource_count,
                fmt_bytes(r.dead_strip.unused_resource_bytes)
            ));
            for res in r.dead_strip.unused_resources.iter().take(5) {
                out.push_str(&format!(
                    "      - {:<42} {:>9}{}\n",
                    res.path,
                    fmt_bytes(res.bytes),
                    confidence_tag(&res.confidence)
                ));
            }
        }
        let low_count = r.dead_strip.low_confidence_unused_car_facet_count
            + r.dead_strip.low_confidence_unused_resource_count;
        if low_count > 0 {
            out.push_str(&format!(
                "    Not Confirmed Unused (low confidence): {} ({}); short names a Swift binary may reference inline, verify before removing\n",
                low_count,
                fmt_bytes(
                    r.dead_strip.low_confidence_unused_car_facet_bytes
                        + r.dead_strip.low_confidence_unused_resource_bytes
                )
            ));
            for e in r
                .dead_strip
                .low_confidence_unused_car_facets
                .iter()
                .chain(&r.dead_strip.low_confidence_unused_resources)
                .take(5)
            {
                out.push_str(&format!(
                    "      ? {:<42} {:>9}{}\n",
                    e.path,
                    fmt_bytes(e.bytes),
                    confidence_tag(&e.confidence)
                ));
            }
        }
    }

    if !r.insights.is_empty() {
        out.push_str("\n  Optimization Insights:\n");
        for ins in &r.insights {
            let sav = if ins.estimated_savings_bytes > 0 {
                format!(" (~{} savings)", fmt_bytes(ins.estimated_savings_bytes))
            } else {
                String::new()
            };
            out.push_str(&format!(
                "    [{}] {}{}: {}\n",
                ins.severity, ins.title, sav, ins.detail
            ));
        }
    }
    out
}

/// Compact terminal summary (`xcloom xray --summary`): totals, optional baseline delta,
/// cold-start counts, categories, dead-strip totals, and top insights without full symbol/rendition/file tables.
pub fn render_compact_summary(r: &XrayReport, diff: Option<&XrayDiffReport>) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "XCLoom X-Ray Summary  {} ({} v{} #{})  [{:.0} ms]\n",
        r.app_name, r.bundle_id, r.short_version, r.build_version, r.elapsed_ms
    ));
    out.push_str(&format!(
        "  Install Size:   {:>10}   {}: {:>10}   Est. Thinned OTA: {:>10}\n",
        fmt_bytes(r.uncompressed_bytes),
        compressed_label(r.compressed_is_estimate),
        fmt_bytes(r.compressed_bytes),
        fmt_opt_bytes(r.thinned_compressed_bytes),
    ));
    if let Some(d) = diff {
        out.push_str(&format!(
            "  Baseline Delta: Install {} ({:+.2}%), {} {}, Est. Thinned OTA {}\n",
            fmt_signed_bytes(d.delta_uncompressed_bytes),
            d.delta_uncompressed_pct,
            compressed_label(d.compressed_is_estimate),
            fmt_signed_bytes(d.delta_compressed_bytes),
            fmt_opt_signed_bytes(d.delta_thinned_compressed_bytes),
        ));
    }
    out.push_str(&format!(
        "  Cold-Start:     {} static initializers, {} ObjC +load classes, {} embedded dylibs\n",
        r.cold_start.total_static_initializers,
        r.cold_start.total_objc_nonlazy_load_classes,
        r.cold_start.embedded_dynamic_libraries
    ));
    if !r.categories.is_empty() {
        let parts: Vec<String> = r
            .categories
            .iter()
            .take(6)
            .map(|(cat, sz)| format!("{cat} {}", fmt_bytes(*sz)))
            .collect();
        out.push_str(&format!("  Categories:     {}\n", parts.join(", ")));
    }
    let dup_wasted: u64 = r.duplicates.iter().map(|d| d.wasted_bytes).sum();
    if !r.duplicates.is_empty() {
        out.push_str(&format!(
            "  Duplicates:     {} group(s) ({} wasted)\n",
            r.duplicates.len(),
            fmt_bytes(dup_wasted)
        ));
    }
    let ds = &r.dead_strip;
    let unused_total =
        ds.unused_resource_count + ds.unused_car_facet_count + ds.unused_vector_glyph_count;
    let unused_bytes =
        ds.unused_resource_bytes + ds.unused_car_facet_bytes + ds.unused_vector_glyph_bytes;
    if ds.dead_function_count > 0 || unused_total > 0 {
        out.push_str(&format!(
            "  Dead-Strip:     {} unreferenced fn(s) (~{}), {} unused asset(s) (~{})\n",
            ds.dead_function_count,
            fmt_bytes(ds.estimated_reclaimable_code_bytes),
            unused_total,
            fmt_bytes(unused_bytes),
        ));
    }
    if !r.insights.is_empty() {
        out.push_str("  Top Findings:\n");
        for ins in r.insights.iter().take(5) {
            let sav = if ins.estimated_savings_bytes > 0 {
                format!(" (~{} savings)", fmt_bytes(ins.estimated_savings_bytes))
            } else {
                String::new()
            };
            out.push_str(&format!("    [{}] {}{}\n", ins.severity, ins.title, sav));
        }
    }
    out
}

/// Compact JSON summary object for `xcloom xray --summary --json`: totals + top findings without
/// the multi-tens-of-KB full symbol/asset/file dump.
pub fn build_compact_summary_json(r: &XrayReport) -> serde_json::Value {
    let total_bytes = if r.total_bytes > 0 {
        r.total_bytes
    } else {
        r.uncompressed_bytes
    };
    let top_binaries: Vec<serde_json::Value> = r
        .binaries
        .iter()
        .take(5)
        .map(|b| {
            json!({
                "relative_path": b.relative_path,
                "total_file_bytes": b.total_file_bytes,
                "machine_code_bytes": b.machine_code_bytes,
                "swift_metadata_bytes": b.swift_metadata_bytes,
                "symtab_bytes": b.symtab_bytes,
            })
        })
        .collect();
    let top_files: Vec<serde_json::Value> = r
        .top_files
        .iter()
        .take(10)
        .map(|f| {
            json!({
                "path": f.path,
                "category": f.category,
                "uncompressed_bytes": f.uncompressed_bytes,
                "compressed_bytes": f.compressed_bytes,
            })
        })
        .collect();
    let car_total_bytes: u64 = r.asset_catalogs.values().map(|c| c.total_bytes).sum();
    let car_renditions: usize = r.asset_catalogs.values().map(|c| c.rendition_count).sum();
    let car_dup_wasted: u64 = r
        .asset_catalogs
        .values()
        .map(|c| c.duplicate_rendition_wasted_bytes)
        .sum();
    let dup_wasted_bytes: u64 = r.duplicates.iter().map(|d| d.wasted_bytes).sum();
    let ds = &r.dead_strip;
    let top_unused_resources: Vec<&crate::UnusedResourceEntry> =
        ds.unused_resources.iter().take(5).collect();
    let top_unused_car_facets: Vec<&crate::UnusedResourceEntry> =
        ds.unused_car_facets.iter().take(5).collect();
    let top_unused_vector_glyphs: Vec<&crate::UnusedResourceEntry> =
        ds.unused_vector_glyphs.iter().take(5).collect();
    let top_dead_functions: Vec<&crate::DeadFunctionEntry> =
        ds.dead_functions.iter().take(5).collect();
    let top_insights: Vec<&crate::XrayInsight> = r.insights.iter().take(8).collect();
    json!({
        "target_path": r.target_path,
        "app_name": r.app_name,
        "bundle_id": r.bundle_id,
        "short_version": r.short_version,
        "build_version": r.build_version,
        "total_bytes": total_bytes,
        "uncompressed_bytes": r.uncompressed_bytes,
        "compressed_bytes": r.compressed_bytes,
        "compressed_is_estimate": r.compressed_is_estimate,
        "thinned_compressed_bytes": r.thinned_compressed_bytes,
        "elapsed_ms": r.elapsed_ms,
        "categories": r.categories,
        "cold_start": r.cold_start,
        "binaries_count": r.binaries.len(),
        "top_binaries": top_binaries,
        "asset_catalogs_count": r.asset_catalogs.len(),
        "asset_catalog_total_bytes": car_total_bytes,
        "asset_catalog_renditions": car_renditions,
        "asset_catalog_duplicate_wasted_bytes": car_dup_wasted,
        "duplicates_count": r.duplicates.len(),
        "duplicates_wasted_bytes": dup_wasted_bytes,
        "dead_strip": {
            "dead_function_count": ds.dead_function_count,
            "total_analyzed_functions": ds.total_analyzed_functions,
            "estimated_reclaimable_code_bytes": ds.estimated_reclaimable_code_bytes,
            "dead_swift_type_count": ds.dead_swift_type_count,
            "unreferenced_objc_selector_count": ds.unreferenced_objc_selector_count,
            "unused_resource_count": ds.unused_resource_count,
            "unused_resource_bytes": ds.unused_resource_bytes,
            "unused_car_facet_count": ds.unused_car_facet_count,
            "unused_car_facet_bytes": ds.unused_car_facet_bytes,
            "unused_vector_glyph_count": ds.unused_vector_glyph_count,
            "unused_vector_glyph_bytes": ds.unused_vector_glyph_bytes,
            "low_confidence_unused_count": ds.low_confidence_unused_car_facet_count + ds.low_confidence_unused_resource_count,
            "top_unused_resources": top_unused_resources,
            "top_unused_car_facets": top_unused_car_facets,
            "top_unused_vector_glyphs": top_unused_vector_glyphs,
            "top_dead_functions": top_dead_functions,
        },
        "insights_count": r.insights.len(),
        "top_insights": top_insights,
        "top_files": top_files,
    })
}

pub fn render_terminal_diff(r: &XrayReport, d: &XrayDiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "XCLoom X-Ray PR Diff — {} ({})\n",
        r.app_name, r.bundle_id
    ));
    out.push_str(&format!(
        "  Install Size:      {} -> {}  ({} / {:+.2}%)\n",
        fmt_bytes(d.baseline_uncompressed_bytes),
        fmt_bytes(d.candidate_uncompressed_bytes),
        fmt_signed_bytes(d.delta_uncompressed_bytes),
        d.delta_uncompressed_pct
    ));
    out.push_str(&format!(
        "  {:<18} {} -> {}  ({})\n",
        format!("{} Size:", compressed_label(d.compressed_is_estimate)),
        fmt_bytes(d.baseline_compressed_bytes),
        fmt_bytes(d.candidate_compressed_bytes),
        fmt_signed_bytes(d.delta_compressed_bytes)
    ));
    out.push_str(&format!(
        "  Est. Thinned OTA:  {} -> {}  ({})\n",
        fmt_opt_bytes(d.baseline_thinned_compressed_bytes),
        fmt_opt_bytes(d.candidate_thinned_compressed_bytes),
        fmt_opt_signed_bytes(d.delta_thinned_compressed_bytes)
    ));
    out.push_str(&format!(
        "  Static Inits:      {} -> {}  ({:+})\n",
        d.baseline_static_initializers,
        d.candidate_static_initializers,
        d.candidate_static_initializers as i64 - d.baseline_static_initializers as i64
    ));

    if !d.module_deltas.is_empty() {
        out.push_str("\n  Module Size Deltas:\n");
        for (m, delta) in d.module_deltas.iter().take(10) {
            out.push_str(&format!("    {:<40} {:>12}\n", m, fmt_signed_bytes(*delta)));
        }
    }

    if !d.symbol_deltas.is_empty() {
        out.push_str("\n  Symbol Size Deltas:\n");
        for (sym, delta) in d.symbol_deltas.iter().take(10) {
            let short_sym: String = sym.chars().take(60).collect();
            out.push_str(&format!(
                "    {:<60} {:>12}\n",
                short_sym,
                fmt_signed_bytes(*delta)
            ));
        }
    }

    if !d.top_file_deltas.is_empty() {
        out.push_str("\n  Largest File Deltas:\n");
        for (path, delta) in d.top_file_deltas.iter().take(10) {
            out.push_str(&format!(
                "    {:<48} {:>12}\n",
                path,
                fmt_signed_bytes(*delta)
            ));
        }
    }

    out
}

pub fn render_markdown_report(r: &XrayReport, diff: Option<&XrayDiffReport>) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "## XCLoom Binary X-Ray — `{}` (`{}`)\n\n",
        r.app_name, r.bundle_id
    ));

    if let Some(d) = diff {
        md.push_str("| Metric | Baseline | Candidate | Delta |\n| :--- | ---: | ---: | ---: |\n");
        md.push_str(&format!(
            "| **Install Size** | {} | {} | **{}** ({:+.2}%) |\n",
            fmt_bytes(d.baseline_uncompressed_bytes),
            fmt_bytes(d.candidate_uncompressed_bytes),
            fmt_signed_bytes(d.delta_uncompressed_bytes),
            d.delta_uncompressed_pct
        ));
        md.push_str(&format!(
            "| **{} Download** | {} | {} | **{}** |\n",
            compressed_label(d.compressed_is_estimate),
            fmt_bytes(d.baseline_compressed_bytes),
            fmt_bytes(d.candidate_compressed_bytes),
            fmt_signed_bytes(d.delta_compressed_bytes),
        ));
        md.push_str(&format!(
            "| **Est. App-Thinned OTA** | {} | {} | **{}** |\n",
            fmt_opt_bytes(d.baseline_thinned_compressed_bytes),
            fmt_opt_bytes(d.candidate_thinned_compressed_bytes),
            fmt_opt_signed_bytes(d.delta_thinned_compressed_bytes),
        ));
        md.push_str(&format!(
            "| **Static Initializers (`__mod_init_func`)** | {} | {} | {:+} |\n\n",
            d.baseline_static_initializers,
            d.candidate_static_initializers,
            d.candidate_static_initializers as i64 - d.baseline_static_initializers as i64
        ));

        if !d.module_deltas.is_empty() {
            md.push_str("### Module Size Deltas\n\n| Module | Delta |\n| :--- | ---: |\n");
            for (module, delta) in d.module_deltas.iter().take(12) {
                md.push_str(&format!(
                    "| `{}` | {} |\n",
                    module,
                    fmt_signed_bytes(*delta)
                ));
            }
            md.push('\n');
        }

        if !d.symbol_deltas.is_empty() {
            md.push_str("### Symbol Size Deltas\n\n| Symbol | Delta |\n| :--- | ---: |\n");
            for (sym, delta) in d.symbol_deltas.iter().take(12) {
                let safe_sym = sym.replace('|', "\\|").replace('`', "'");
                md.push_str(&format!(
                    "| `{}` | {} |\n",
                    safe_sym,
                    fmt_signed_bytes(*delta)
                ));
            }
            md.push('\n');
        }

        if !d.top_file_deltas.is_empty() {
            md.push_str("### Largest Component Deltas\n\n| Component | Delta |\n| :--- | ---: |\n");
            for (path, delta) in d.top_file_deltas.iter().take(12) {
                md.push_str(&format!("| `{}` | {} |\n", path, fmt_signed_bytes(*delta)));
            }
            md.push('\n');
        }
    } else {
        md.push_str(&format!(
            "- **Install Size**: **{}**  |  **{} Download**: **{}**  |  **Est. Thinned OTA**: **{}**\n",
            fmt_bytes(r.uncompressed_bytes),
            compressed_label(r.compressed_is_estimate),
            fmt_bytes(r.compressed_bytes),
            fmt_opt_bytes(r.thinned_compressed_bytes)
        ));
        md.push_str(&format!("- {}\n", thinning_explanation(r)));
        md.push_str(&format!(
            "- **Cold-Start Audit**: `{}` static initializers, `{}` ObjC `+load` classes, `{}` embedded dylibs\n\n",
            r.cold_start.total_static_initializers,
            r.cold_start.total_objc_nonlazy_load_classes,
            r.cold_start.embedded_dynamic_libraries
        ));
    }

    md.push_str(
        "### Breakdown by Category\n\n| Category | Install Size | Share |\n| :--- | ---: | ---: |\n",
    );
    for (cat, sz) in &r.categories {
        let pct = if r.uncompressed_bytes > 0 {
            (*sz as f64 / r.uncompressed_bytes as f64) * 100.0
        } else {
            0.0
        };
        md.push_str(&format!("| {} | {} | {:.1}% |\n", cat, fmt_bytes(*sz), pct));
    }
    md.push('\n');

    if r.binaries.iter().any(|b| !b.build_versions.is_empty()) {
        md.push_str(
            "### Mach-O Slice Build Versions (`LC_BUILD_VERSION`)\n\n| Binary | Arch | Platform | Min OS (`minos`) | SDK (`sdk`) |\n| :--- | :--- | :--- | :--- | :--- |\n",
        );
        for b in r.binaries.iter().take(12) {
            for bv in &b.build_versions {
                md.push_str(&format!(
                    "| `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                    b.relative_path, bv.arch, bv.platform, bv.minos, bv.sdk
                ));
            }
        }
        md.push('\n');
    }

    if r.dead_strip.dead_function_count > 0
        || r.dead_strip.dead_swift_type_count > 0
        || r.dead_strip.unreferenced_objc_selector_count > 0
        || r.dead_strip.unused_resource_count > 0
        || r.dead_strip.unused_car_facet_count > 0
        || r.dead_strip.unused_vector_glyph_count > 0
        || r.dead_strip.low_confidence_unused_car_facet_count > 0
        || r.dead_strip.low_confidence_unused_resource_count > 0
    {
        md.push_str("### Dead Code & Unused Resource Audit\n\n");
        if r.dead_strip.dead_function_count > 0 {
            md.push_str(&format!(
                "- **Unreferenced Code Candidates** (static analysis, not proof): `{}` / `{}` functions, up to {} (`{}` medium-confidence, {}). Dynamic dispatch, reflection, `dlsym` and Storyboard/XIB references are invisible to this scan.\n",
                r.dead_strip.dead_function_count,
                r.dead_strip.total_analyzed_functions,
                fmt_bytes(r.dead_strip.estimated_reclaimable_code_bytes),
                r.dead_strip.medium_confidence_candidate_count,
                fmt_bytes(r.dead_strip.medium_confidence_candidate_bytes)
            ));
        }
        if r.dead_strip.dead_swift_type_count > 0 {
            md.push_str(&format!(
                "- **Swift Types Without Static References** (candidates): `{}`\n",
                r.dead_strip.dead_swift_type_count
            ));
        }
        if r.dead_strip.unreferenced_objc_selector_count > 0 {
            md.push_str(&format!(
                "- **Unreferenced ObjC Selectors**: `{}` / `{}` defined (~{} est. dead bytes)\n",
                r.dead_strip.unreferenced_objc_selector_count,
                r.dead_strip.defined_objc_selectors,
                fmt_bytes(r.dead_strip.estimated_dead_objc_bytes)
            ));
        }
        if r.dead_strip.unused_vector_glyph_count > 0 {
            md.push_str(&format!(
                "- **Unused Custom SF Symbols (`.symbolset` VectorGlyph)**: `{}` / `{}` ({} reclaimable)\n",
                r.dead_strip.unused_vector_glyph_count,
                r.dead_strip.audited_vector_glyph_count,
                fmt_bytes(r.dead_strip.unused_vector_glyph_bytes)
            ));
        }
        if r.dead_strip.unused_car_facet_count > 0 {
            md.push_str(&format!(
                "- **Unused `Assets.car` Facets**: `{}` ({} reclaimable)\n",
                r.dead_strip.unused_car_facet_count,
                fmt_bytes(r.dead_strip.unused_car_facet_bytes)
            ));
        }
        if r.dead_strip.unused_resource_count > 0 {
            md.push_str(&format!(
                "- **Unused Loose Bundle Resources**: `{}` files ({} reclaimable)\n",
                r.dead_strip.unused_resource_count,
                fmt_bytes(r.dead_strip.unused_resource_bytes)
            ));
        }
        let low_count = r.dead_strip.low_confidence_unused_car_facet_count
            + r.dead_strip.low_confidence_unused_resource_count;
        if low_count > 0 {
            md.push_str(&format!(
                "- **Not Confirmed Unused (low confidence)**: `{}` ({} facets, {} files; {}). Names of at most 15 UTF-8 bytes in a Swift binary can be referenced through inline immediates this scan may miss; verify before removing.\n",
                low_count,
                r.dead_strip.low_confidence_unused_car_facet_count,
                r.dead_strip.low_confidence_unused_resource_count,
                fmt_bytes(
                    r.dead_strip.low_confidence_unused_car_facet_bytes
                        + r.dead_strip.low_confidence_unused_resource_bytes
                )
            ));
        }
        md.push('\n');
    }

    if !r.insights.is_empty() {
        md.push_str("### Findings & Actionable Savings\n\n");
        for ins in &r.insights {
            let sav = if ins.estimated_savings_bytes > 0 {
                format!(
                    " *(est. savings: {})*",
                    fmt_bytes(ins.estimated_savings_bytes)
                )
            } else {
                String::new()
            };
            md.push_str(&format!(
                "- **[{}]** **{}**{}: {}\n",
                ins.severity, ins.title, sav, ins.detail
            ));
        }
    }
    md
}

/// Self-contained zero-network interactive HTML Treemap report (Emerge-style local single-file viewer).
pub fn render_html_treemap(r: &XrayReport) -> String {
    let items: Vec<serde_json::Value> = r
        .top_files
        .iter()
        .take(120)
        .map(|f| {
            json!({
                "path": f.path,
                "category": f.category,
                "bytes": f.uncompressed_bytes,
                "human": fmt_bytes(f.uncompressed_bytes),
            })
        })
        .collect();
    let data_json = serde_json::to_string(&json!({
        "app": r.app_name,
        "bundle_id": r.bundle_id,
        "version": format!("{} ({})", r.short_version, r.build_version),
        "install_human": fmt_bytes(r.uncompressed_bytes),
        "download_label": compressed_label(r.compressed_is_estimate),
        "download_human": fmt_bytes(r.compressed_bytes),
        "thinned_human": fmt_opt_bytes(r.thinned_compressed_bytes),
        "items": items,
        "insights": r.insights,
    }))
    .unwrap_or_else(|_| "{}".to_string())
    .replace("</", "<\\/");
    let safe_title = r
        .app_name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>XCLoom X-Ray — {app}</title>
<style>
  :root {{ --bg:#0d1117; --card:#161b22; --fg:#e6edf3; --muted:#8b949e; --border:#30363d; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:var(--bg); color:var(--fg); padding:24px; }}
  h1 {{ margin:0 0 6px; font-size:20px; }}
  .sub {{ color:var(--muted); font-size:13px; margin-bottom:18px; }}
  #map {{ position:relative; width:100%; height:520px; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
  .cell {{ position:absolute; box-sizing:border-box; border:1px solid rgba(13,17,23,.75); padding:5px 7px; overflow:hidden; font-size:11px; line-height:1.25; cursor:default; transition:opacity .12s; }}
  .cell:hover {{ opacity:.88; outline:1px solid #fff; z-index:5; }}
  .ins {{ margin-top:18px; background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 18px; }}
  .ins li {{ margin:6px 0; font-size:13px; }}
</style>
</head>
<body>
<h1 id="hdr"></h1>
<div class="sub" id="sub"></div>
<div id="map"></div>
<div class="ins"><strong>Optimization Insights</strong><ul id="ins"></ul></div>
<script>
const DATA = {data_json};
document.getElementById('hdr').textContent = `${{DATA.app}} (${{DATA.bundle_id}}) — ${{DATA.version}}`;
document.getElementById('sub').textContent = `Install Size: ${{DATA.install_human}}  ·  ${{DATA.download_label}}: ${{DATA.download_human}}  ·  Est. Thinned OTA: ${{DATA.thinned_human}}`;
const COLORS = {{
  "Mach-O Binaries":"#2f81f7","Frameworks & Dylibs":"#8957e5","Asset Catalogs (CAR)":"#2ea043",
  "App Extensions":"#d29922","ML Models":"#f778ba","Localizations":"#3fb950","Media & Fonts":"#db6d28","Other Resources":"#484f58"
}};
function layout(items, x, y, w, h) {{
  if (!items.length || w <= 1 || h <= 1) return [];
  if (items.length === 1) return [{{...items[0], x, y, w, h}}];
  const total = items.reduce((s,i)=>s+i.bytes, 0) || 1;
  let acc = 0, split = 0;
  for (let i=0; i<items.length; i++) {{ acc += items[i].bytes; if (acc >= total/2) {{ split = Math.max(1, i+1); break; }} }}
  if (split >= items.length) split = items.length - 1;
  const a = items.slice(0, split), b = items.slice(split);
  const ratio = a.reduce((s,i)=>s+i.bytes,0) / total;
  if (w >= h) {{
    const w1 = w * ratio;
    return layout(a, x, y, w1, h).concat(layout(b, x+w1, y, w-w1, h));
  }} else {{
    const h1 = h * ratio;
    return layout(a, x, y, w, h1).concat(layout(b, x, y+h1, w, h-h1));
  }}
}}
function render() {{
  const el = document.getElementById('map');
  el.innerHTML = '';
  const rects = layout(DATA.items, 0, 0, el.clientWidth, el.clientHeight);
  for (const r of rects) {{
    const d = document.createElement('div');
    d.className = 'cell';
    d.style.left = r.x+'px'; d.style.top = r.y+'px'; d.style.width = Math.max(0,r.w)+'px'; d.style.height = Math.max(0,r.h)+'px';
    d.style.background = COLORS[r.category] || '#30363d';
    d.title = `${{r.path}}\n${{r.category}} — ${{r.human}}`;
    if (r.w > 54 && r.h > 26) {{
      const b = document.createElement('b');
      b.textContent = r.path.split('/').pop();
      d.appendChild(b);
      d.appendChild(document.createElement('br'));
      d.appendChild(document.createTextNode(r.human));
    }}
    el.appendChild(d);
  }}
}}
for (const i of (DATA.insights||[])) {{
  const li = document.createElement('li');
  li.textContent = `[${{i.severity}}] ${{i.title}} — ${{i.detail}}`;
  document.getElementById('ins').appendChild(li);
}}
window.addEventListener('resize', render);
render();
</script>
</body>
</html>
"##,
        app = safe_title,
        data_json = data_json
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ColdStartAudit, DeadStripAudit, FileSizeEntry, MachoBinaryAudit, MachoSliceBuildVersion,
        UnusedResourceEntry, XrayInsight,
    };
    use std::collections::BTreeMap;

    fn minimal_report() -> XrayReport {
        XrayReport {
            target_path: "/tmp/Demo.app".into(),
            app_name: "Demo".into(),
            bundle_id: "dev.xcloom.demo".into(),
            short_version: "1.0.0".into(),
            build_version: "1".into(),
            total_bytes: 2 * 1024 * 1024,
            uncompressed_bytes: 2 * 1024 * 1024,
            compressed_bytes: 1024 * 1024,
            compressed_is_estimate: false,
            thinned_compressed_bytes: Some(900 * 1024),
            thinning: None,
            thinned_unavailable_reason: None,
            categories: vec![("Mach-O Binaries".into(), 2 * 1024 * 1024)],
            binaries: Vec::new(),
            asset_catalogs: BTreeMap::new(),
            symbol_attribution: None,
            duplicates: Vec::new(),
            cold_start: ColdStartAudit::default(),
            dead_strip: DeadStripAudit::default(),
            insights: Vec::new(),
            top_files: Vec::new(),
            all_file_sizes: BTreeMap::new(),
            elapsed_ms: 1.5,
        }
    }

    #[test]
    fn fmt_bytes_and_signed_bytes_format_b_kb_mb_and_signs_cleanly() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(2048), "2.0 KB");
        assert_eq!(fmt_bytes(2_000_000), "2.00 MB");
        assert_eq!(fmt_bytes(11_937_741), "11.94 MB");
        assert_eq!(fmt_signed_bytes(0), "0 B");
        assert_eq!(fmt_signed_bytes(1000), "+1.0 KB");
        assert_eq!(fmt_signed_bytes(-1000), "-1.0 KB");
    }

    #[test]
    fn terminal_summary_labels_rendition_idiom_and_unattributed_bytes() {
        let mut r = minimal_report();
        let icon = |idiom: &str| crate::car::CarAssetRendition {
            name: "AppIcon".into(),
            kind: "Icon Image".into(),
            asset_kind: Default::default(),
            width: 1024,
            height: 1024,
            scale: 1.0,
            idiom: idiom.into(),
            appearance: String::new(),
            pixel_format: "BGRA".into(),
            compression: String::new(),
            bytes: 1_200_000,
            payload_sha256: String::new(),
        };
        r.asset_catalogs.insert(
            "Assets.car".into(),
            crate::car::CarSummary {
                total_bytes: 2_400_000,
                rendition_count: 2,
                top_renditions: vec![icon("phone"), icon("pad")],
                ..Default::default()
            },
        );
        let mut sym = crate::symbols::SymbolAttributionSummary::with_totals(
            "function-starts",
            40_000,
            2_550_000,
            0,
        );
        sym.insert_module("Shop".into(), 40_000, 12);
        sym.data_unsized_reason = Some("data sections not sized: test".into());
        sym.rebuild_tops(5);
        r.symbol_attribution = Some(sym);

        let term = render_terminal_summary(&r);
        assert!(
            term.contains("[Icon Image 1024x1024@1x phone BGRA]"),
            "{term}"
        );
        assert!(
            term.contains("[Icon Image 1024x1024@1x pad BGRA]"),
            "{term}"
        );
        assert!(
            term.contains("(function-starts, 40.0 KB attributed, 2.55 MB unattributed"),
            "{term}"
        );
        assert!(term.contains("[Unattributed]"), "{term}");
        assert!(term.contains("pass --dsym <App.dSYM>"), "{term}");
        assert!(
            term.contains("Note: data sections not sized: test"),
            "{term}"
        );
    }

    #[test]
    fn html_treemap_escapes_script_breakout_and_html_title_characters() {
        let mut r = minimal_report();
        r.app_name = "Evil</title><script>alert(1)</script>".into();
        r.top_files.push(FileSizeEntry {
            path: "</script><img src=x onerror=alert(1)>".into(),
            category: "Other Resources".into(),
            uncompressed_bytes: 4096,
            compressed_bytes: 2048,
            sha256: "00".into(),
        });
        let html = render_html_treemap(&r);
        assert!(!html.contains("</title><script>"));
        assert!(html.contains("&lt;/title&gt;"));
        assert!(!html.contains("\"</script>"));
        assert!(html.contains("<\\/script>"));
    }

    #[test]
    fn markdown_report_escapes_pipes_and_backticks_in_symbol_deltas() {
        let r = minimal_report();
        let diff = XrayDiffReport {
            baseline_uncompressed_bytes: 1000,
            candidate_uncompressed_bytes: 2000,
            delta_uncompressed_bytes: 1000,
            delta_uncompressed_pct: 100.0,
            baseline_compressed_bytes: 500,
            candidate_compressed_bytes: 1000,
            delta_compressed_bytes: 500,
            compressed_is_estimate: true,
            baseline_thinned_compressed_bytes: Some(450),
            candidate_thinned_compressed_bytes: Some(900),
            delta_thinned_compressed_bytes: Some(450),
            baseline_static_initializers: 1,
            candidate_static_initializers: 3,
            module_deltas: vec![("Core".into(), 1000)],
            symbol_deltas: vec![("closure `a|b` in fn".into(), 1000)],
            top_file_deltas: vec![("Demo".into(), 1000)],
        };
        let md = render_markdown_report(&r, Some(&diff));
        assert!(md.contains("closure 'a\\|b' in fn"));
        assert!(md.contains("| **Compressed (est.) Download** |"));
    }

    #[test]
    fn compressed_sizes_without_zip_records_are_labelled_estimates() {
        let mut r = minimal_report();
        let measured = render_terminal_summary(&r);
        assert!(measured.contains("   Compressed:"), "{measured}");
        assert!(!measured.contains("estimated"), "{measured}");
        assert!(render_html_treemap(&r).contains("\"download_label\":\"Compressed\""));
        r.compressed_is_estimate = true;
        let term = render_terminal_summary(&r);
        assert!(term.contains("Compressed (est.):"), "{term}");
        assert!(term.contains("compressed sizes are estimated"), "{term}");
        assert!(render_markdown_report(&r, None).contains("**Compressed (est.) Download**"));
    }

    #[test]
    fn terminal_and_markdown_reports_surface_multi_slice_build_versions() {
        let mut r = minimal_report();
        r.binaries.push(MachoBinaryAudit {
            relative_path: "Frameworks/PayKit.framework/PayKit".into(),
            total_file_bytes: 65_536,
            archs: vec!["arm64".into(), "arm64e".into()],
            build_versions: vec![
                MachoSliceBuildVersion {
                    arch: "arm64".into(),
                    platform: "ios".into(),
                    platform_id: 2,
                    minos: "16.0".into(),
                    sdk: "18.2".into(),
                },
                MachoSliceBuildVersion {
                    arch: "arm64e".into(),
                    platform: "ios".into(),
                    platform_id: 2,
                    minos: "17.4".into(),
                    sdk: "26.0".into(),
                },
            ],
            ..Default::default()
        });
        let term = render_terminal_summary(&r);
        assert!(term.contains("arm64: ios minos 16.0 sdk 18.2; arm64e: ios minos 17.4 sdk 26.0"));
        let md = render_markdown_report(&r, None);
        assert!(md.contains(
            "| `Frameworks/PayKit.framework/PayKit` | `arm64e` | `ios` | `17.4` | `26.0` |"
        ));
    }

    #[test]
    fn reports_render_vector_glyph_only_dead_strip_section_when_present() {
        let mut r = minimal_report();
        r.dead_strip.audited_vector_glyph_count = 3;
        r.dead_strip.unused_vector_glyph_count = 1;
        r.dead_strip.unused_vector_glyph_bytes = 4000;
        r.dead_strip.unused_vector_glyphs.push(UnusedResourceEntry {
            path: "Assets.car::custom.badge.star".into(),
            bytes: 4000,
            ..Default::default()
        });
        r.insights.push(XrayInsight {
            severity: "LOW".into(),
            title: "1 unreferenced custom SF Symbol vector glyphs (.symbolset)".into(),
            detail: "Remove custom.badge.star".into(),
            estimated_savings_bytes: 4096,
        });
        let term = render_terminal_summary(&r);
        assert!(term.contains("Unused Vector Glyphs (.symbolset): 1 / 3 (4.0 KB reclaimable)"));
        assert!(term.contains("Assets.car::custom.badge.star"));
        let md = render_markdown_report(&r, None);
        assert!(md.contains("Unused Custom SF Symbols (`.symbolset` VectorGlyph)"));
    }
}
