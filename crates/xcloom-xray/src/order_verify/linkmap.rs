//! Order-file symbol parsing, LinkMap object classification, and package launch attribution.

use super::model::{
    HotSymbolContribution, LinkMapOrderAnalysis, OrderFileEntry, PackageLaunchContribution,
    PackageOwnerKind, MAX_LINKMAP_BYTES, MAX_TRACKED_PAGES_PER_SYMBOL, TOP_HOT_SYMBOLS_PER_PACKAGE,
};
use crate::order_file::{
    arch_label_for_cputype, is_entry_or_launch_symbol, is_hot_startup_symbol, is_orderable_symbol,
    load_slice_func_table, page_size_for_cputype, ARM64_PAGE_BYTES, X86_64_PAGE_BYTES,
};
use crate::symbols::{demangle_symbol, parse_xcode_linkmap_ref, LinkMapSymbolRef};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

fn is_known_arch_prefix(prefix: &str) -> bool {
    matches!(
        prefix,
        "arm64" | "arm64e" | "arm64_32" | "x86_64" | "x86_64h" | "armv7" | "armv7s" | "i386"
    )
}

/// Parse an Apple `ld64` / `ld_prime` `-order_file` into deduplicated symbol entries preserving order.
///
/// Supports comments (`#`), blank lines, optional architecture prefixes (`arm64:_foo`), and optional
/// object-file qualifiers (`foo.o:_bar`), while preserving C++ `::` namespaces and ObjC `[Class sel]`.
pub fn parse_order_file_symbols(text: &str) -> Vec<OrderFileEntry> {
    let mut entries = Vec::new();
    let mut seen: HashSet<(Option<String>, Option<String>, String)> = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut rest = trimmed;
        let mut arch: Option<String> = None;
        let mut object_file: Option<String> = None;

        if let Some((prefix, after)) = rest.split_once(':')
            && !after.starts_with(':')
            && is_known_arch_prefix(prefix.trim())
        {
            arch = Some(prefix.trim().to_string());
            rest = after;
        }

        if let Some((prefix, after)) = rest.split_once(':')
            && !after.starts_with(':')
            && prefix.trim().ends_with(".o")
        {
            object_file = Some(prefix.trim().to_string());
            rest = after;
        }

        let symbol = rest.trim();
        if symbol.is_empty() {
            continue;
        }
        let key = (arch.clone(), object_file.clone(), symbol.to_string());
        if seen.insert(key) {
            entries.push(OrderFileEntry {
                arch,
                object_file,
                symbol: symbol.to_string(),
            });
        }
    }

    entries
}

fn clean_archive_package_name(archive_filename: &str) -> String {
    let without_ext = archive_filename
        .strip_suffix(".a")
        .unwrap_or(archive_filename);
    let stripped = without_ext
        .strip_prefix("lib")
        .filter(|s| !s.is_empty())
        .unwrap_or(without_ext);
    stripped.to_string()
}

fn extract_archive_name(path: &str) -> Option<&str> {
    let (before_paren, _) = path.rsplit_once('(')?;
    let fname = before_paren.rsplit('/').next().unwrap_or(before_paren);
    if fname.ends_with(".a") && fname.len() > 2 {
        Some(fname)
    } else {
        None
    }
}

fn extract_innermost_build_target<'a>(segments: &[&'a str]) -> Option<&'a str> {
    for &seg in segments.iter().rev() {
        if let Some(stem) = seg.strip_suffix(".build")
            && !stem.is_empty()
            && stem != "Pods"
        {
            return Some(stem);
        }
    }
    None
}

fn extract_framework_name<'a>(segments: &[&'a str]) -> Option<&'a str> {
    for &seg in segments.iter().rev() {
        if let Some(stem) = seg.strip_suffix(".framework")
            && !stem.is_empty()
        {
            return Some(stem);
        }
        if let Some(stem) = seg.strip_suffix(".xcframework")
            && !stem.is_empty()
        {
            return Some(stem);
        }
    }
    None
}

fn binary_name_from_linkmap_path(linkmap_binary_path: Option<&str>) -> Option<String> {
    let raw = linkmap_binary_path?.trim();
    if raw.is_empty() {
        return None;
    }
    let last = raw.rsplit('/').next()?;
    if last.is_empty() {
        return None;
    }
    Some(last.to_string())
}

/// Classify a LinkMap `# Object files:` entry into its owning package/pod/SwiftPM module/app target.
pub fn classify_linkmap_object(
    obj_path: &str,
    app_target_hint: Option<&str>,
) -> (String, PackageOwnerKind) {
    let trimmed = obj_path.trim();
    if trimmed.is_empty() || trimmed == "linker synthesized" {
        return (
            "linker-synthesized".to_string(),
            PackageOwnerKind::LinkerSynthesized,
        );
    }

    let archive_file = extract_archive_name(trimmed);
    let path_without_member = trimmed.rsplit_once('(').map(|(p, _)| p).unwrap_or(trimmed);
    let segments: Vec<&str> = path_without_member
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    let has_pods_segment = segments
        .iter()
        .any(|&s| s == "Pods" || s == "Pods.build" || s.starts_with("Pods-"));
    if has_pods_segment {
        if let Some(target) = extract_innermost_build_target(&segments) {
            return (target.to_string(), PackageOwnerKind::CocoaPod);
        }
        if let Some(arch) = archive_file {
            return (clean_archive_package_name(arch), PackageOwnerKind::CocoaPod);
        }
        if let Some(pos) = segments.iter().position(|&s| s == "Pods")
            && let Some(&next) = segments.get(pos + 1)
            && !matches!(
                next,
                "Build" | "Headers" | "Target Support Files" | "Local Podspecs" | "Products"
            )
        {
            return (next.to_string(), PackageOwnerKind::CocoaPod);
        }
        if let Some(fw) = extract_framework_name(&segments) {
            return (fw.to_string(), PackageOwnerKind::CocoaPod);
        }
    }

    if let Some(pos) = segments.iter().position(|&s| s == "SourcePackages") {
        if let Some(&sub) = segments.get(pos + 1)
            && matches!(sub, "checkouts" | "artifacts" | "repositories")
            && let Some(&pkg) = segments.get(pos + 2)
            && !pkg.is_empty()
        {
            return (pkg.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(target) = extract_innermost_build_target(&segments) {
            return (target.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(arch) = archive_file {
            return (
                clean_archive_package_name(arch),
                PackageOwnerKind::SwiftPackage,
            );
        }
        if let Some(fw) = extract_framework_name(&segments) {
            return (fw.to_string(), PackageOwnerKind::SwiftPackage);
        }
    }

    if segments.contains(&"PackageFrameworks")
        && let Some(fw) = extract_framework_name(&segments)
    {
        return (fw.to_string(), PackageOwnerKind::SwiftPackage);
    }

    if let Some(pos) = segments.iter().position(|&s| s == ".build") {
        if segments.get(pos + 1) == Some(&"checkouts")
            && let Some(&pkg) = segments.get(pos + 2)
            && !pkg.is_empty()
        {
            return (pkg.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(target) = extract_innermost_build_target(&segments) {
            return (target.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(arch) = archive_file {
            return (
                clean_archive_package_name(arch),
                PackageOwnerKind::SwiftPackage,
            );
        }
        if let Some(fw) = extract_framework_name(&segments) {
            return (fw.to_string(), PackageOwnerKind::SwiftPackage);
        }
    }

    if let Some(arch) = archive_file {
        let pkg_name = clean_archive_package_name(arch);
        let kind = if pkg_name.starts_with("Pods-") || pkg_name.starts_with("Pods_") {
            PackageOwnerKind::CocoaPod
        } else {
            PackageOwnerKind::StaticLibrary
        };
        return (pkg_name, kind);
    }

    if let Some(fw) = extract_framework_name(&segments) {
        return (fw.to_string(), PackageOwnerKind::Framework);
    }

    if let Some(target) = extract_innermost_build_target(&segments) {
        let kind = if app_target_hint
            .map(|h| h.eq_ignore_ascii_case(target))
            .unwrap_or(false)
        {
            PackageOwnerKind::AppTarget
        } else {
            PackageOwnerKind::Module
        };
        return (target.to_string(), kind);
    }

    let fname = segments.last().copied().unwrap_or(trimmed);
    let stem = fname
        .strip_suffix(".swift.o")
        .or_else(|| fname.strip_suffix(".o"))
        .unwrap_or(fname);
    if let Some(app) = app_target_hint
        && (stem.eq_ignore_ascii_case(app) || stem == "main" || segments.contains(&app))
    {
        return (app.to_string(), PackageOwnerKind::AppTarget);
    }

    (stem.to_string(), PackageOwnerKind::Module)
}

fn page_size_for_arch_str(arch: &str) -> u64 {
    let lower = arch.trim().to_ascii_lowercase();
    if lower.starts_with("x86_64") || lower == "i386" || lower.starts_with("armv7") {
        X86_64_PAGE_BYTES
    } else {
        ARM64_PAGE_BYTES
    }
}

pub(super) fn signed_delta_i64(after: u64, before: u64) -> i64 {
    let delta = i128::from(after) - i128::from(before);
    delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

pub(super) fn order_entry_matches_arch(entry_arch: Option<&str>, target_arch: &str) -> bool {
    match entry_arch {
        None => true,
        Some(a) => a.eq_ignore_ascii_case(target_arch),
    }
}

fn clamp_symbol_size_to_text_ranges(
    start: u64,
    size: u64,
    text_ranges: &[(u64, u64)],
    max_span_bytes: u64,
) -> u64 {
    let range_bound = if text_ranges.is_empty() {
        max_span_bytes
    } else {
        text_ranges
            .iter()
            .find(|&&(s, e)| start >= s && start < e)
            .map(|&(_, e)| e.saturating_sub(start))
            .unwrap_or(0)
    };
    size.min(range_bound).min(max_span_bytes)
}

pub(super) fn pages_spanned_by_range(
    start: u64,
    size: u64,
    page_size: u64,
    max_span_bytes: u64,
    out: &mut BTreeSet<u64>,
) {
    let effective_size = size
        .min(max_span_bytes)
        .min(MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size));
    if effective_size == 0 || page_size == 0 {
        return;
    }
    let first = start / page_size;
    let raw_last = start.saturating_add(effective_size).saturating_sub(1) / page_size;
    let last = raw_last.min(first.saturating_add(MAX_TRACKED_PAGES_PER_SYMBOL - 1));
    for p in first..=last {
        out.insert(p);
    }
}

pub(super) fn merged_interval_bytes(intervals: &[(u64, u64)]) -> u64 {
    if intervals.is_empty() {
        return 0;
    }
    let mut sorted = intervals.to_vec();
    sorted.sort_unstable();
    let mut total = 0u64;
    let (mut cur_s, mut cur_e) = sorted[0];
    for (s, e) in sorted.into_iter().skip(1) {
        if s <= cur_e {
            cur_e = cur_e.max(e);
        } else {
            total = total.saturating_add(cur_e.saturating_sub(cur_s));
            cur_s = s;
            cur_e = e;
        }
    }
    total.saturating_add(cur_e.saturating_sub(cur_s))
}

pub(super) fn is_static_heuristic_startup_symbol(sym: &str) -> bool {
    (sym.starts_with("+[") && sym.ends_with(" load]"))
        || sym.contains("_GLOBAL__sub_I_")
        || sym.contains("__cxx_global_var_init")
        || is_entry_or_launch_symbol(sym)
        || is_hot_startup_symbol(sym)
}

fn symbol_matches_order_entry(sym_name: &str, entry_sym: &str) -> bool {
    if sym_name == entry_sym {
        return true;
    }
    if !entry_sym.starts_with('_')
        && !entry_sym.starts_with("+[")
        && !entry_sym.starts_with("-[")
        && let Some(stripped) = sym_name.strip_prefix('_')
    {
        return stripped == entry_sym;
    }
    false
}

pub(super) fn object_path_matches_qualifier(obj_path: &str, qualifier: &str) -> bool {
    if let Some((_, member)) = obj_path.rsplit_once('(') {
        let m = member.trim_end_matches(')');
        if m == qualifier || m.ends_with(&format!("/{qualifier}")) {
            return true;
        }
    }
    let fname = obj_path.rsplit('/').next().unwrap_or(obj_path);
    fname == qualifier || obj_path.ends_with(&format!("/{qualifier}"))
}

/// Analyze a LinkMap with an optional `.order` file and optional Mach-O binary, computing exact
/// static page-locality before vs after ordering and the ranked per-package cold-launch leaderboard.
pub fn analyze_linkmap_order_contribution(
    linkmap_text: &str,
    order_file_text: Option<&str>,
    macho_path: Option<&Path>,
) -> Result<LinkMapOrderAnalysis> {
    let parsed = parse_xcode_linkmap_ref(linkmap_text);
    if parsed.symbols.is_empty() {
        bail!("LinkMap contains no parsed symbols under `# Symbols:`");
    }

    let macho_table = match macho_path {
        Some(p) => Some(load_slice_func_table(p)?),
        None => None,
    };

    let (arch, page_size_bytes) = if let Some(ref tbl) = macho_table {
        (
            arch_label_for_cputype(tbl.cputype, tbl.cpusubtype).to_string(),
            page_size_for_cputype(tbl.cputype),
        )
    } else if let Some(a) = parsed.arch {
        (a.to_string(), page_size_for_arch_str(a))
    } else {
        ("arm64".to_string(), ARM64_PAGE_BYTES)
    };

    let mut text_ranges: Vec<(u64, u64)> = parsed
        .sections
        .iter()
        .filter(|s| s.segment == "__TEXT" && s.section == "__text" && s.size > 0)
        .map(|s| (s.address, s.address.saturating_add(s.size)))
        .collect();
    if text_ranges.is_empty()
        && let Some(ref tbl) = macho_table
        && tbl.text_sect_range.1 > tbl.text_sect_range.0
    {
        text_ranges.push(tbl.text_sect_range);
    }

    let code_symbols: Vec<LinkMapSymbolRef<'_>> = if text_ranges.is_empty() {
        parsed.symbols.clone()
    } else {
        parsed
            .symbols
            .iter()
            .copied()
            .filter(|sym| {
                text_ranges
                    .iter()
                    .any(|&(s, e)| sym.address >= s && sym.address < e)
            })
            .collect()
    };

    if code_symbols.is_empty() {
        bail!("LinkMap contains no executable `__TEXT,__text` symbols");
    }

    let app_hint = binary_name_from_linkmap_path(parsed.path)
        .or_else(|| macho_table.as_ref().map(|t| t.label.clone()));

    let mut obj_owners: HashMap<u32, (String, PackageOwnerKind)> =
        HashMap::with_capacity(parsed.object_files.len());
    for (&idx, &raw_path) in &parsed.object_files {
        obj_owners.insert(idx, classify_linkmap_object(raw_path, app_hint.as_deref()));
    }

    // Build exact & underscore-stripped lookup tables over code symbols for fast O(1) order matching.
    let mut by_exact: HashMap<&str, Vec<usize>> = HashMap::with_capacity(code_symbols.len());
    let mut by_stripped: HashMap<&str, Vec<usize>> = HashMap::with_capacity(code_symbols.len());
    for (idx, sym) in code_symbols.iter().enumerate() {
        by_exact.entry(sym.name).or_default().push(idx);
        if let Some(stripped) = sym.name.strip_prefix('_') {
            by_stripped.entry(stripped).or_default().push(idx);
        }
    }

    let mut hot_indices: Vec<usize> = Vec::new();
    let mut seen_hot_idx: HashSet<usize> = HashSet::new();
    let mut matched_order_symbols = 0usize;
    let mut unmatched_order_symbols = 0usize;
    let hot_symbol_source: String;

    if let Some(order_txt) = order_file_text {
        hot_symbol_source = "order-file".to_string();
        let order_entries = parse_order_file_symbols(order_txt);
        if order_entries.is_empty() {
            bail!("order file contains no orderable symbols");
        }
        for entry in &order_entries {
            if !order_entry_matches_arch(entry.arch.as_deref(), &arch) {
                continue;
            }
            let candidates: Option<&Vec<usize>> =
                by_exact.get(entry.symbol.as_str()).or_else(|| {
                    if !entry.symbol.starts_with('_')
                        && !entry.symbol.starts_with("+[")
                        && !entry.symbol.starts_with("-[")
                    {
                        by_stripped.get(entry.symbol.as_str())
                    } else {
                        None
                    }
                });

            let mut matched_this = false;
            if let Some(idxs) = candidates {
                for &cidx in idxs {
                    let sym = code_symbols[cidx];
                    if !symbol_matches_order_entry(sym.name, &entry.symbol) {
                        continue;
                    }
                    if let Some(ref obj_q) = entry.object_file {
                        let raw_obj = parsed
                            .object_files
                            .get(&sym.file_index)
                            .copied()
                            .unwrap_or("");
                        if !object_path_matches_qualifier(raw_obj, obj_q) {
                            continue;
                        }
                    }
                    matched_this = true;
                    if seen_hot_idx.insert(cidx) {
                        hot_indices.push(cidx);
                    }
                }
            }
            if matched_this {
                matched_order_symbols += 1;
            } else {
                unmatched_order_symbols += 1;
            }
        }
    } else {
        hot_symbol_source = "static-heuristic".to_string();
        for (idx, sym) in code_symbols.iter().enumerate() {
            if is_orderable_symbol(sym.name)
                && is_static_heuristic_startup_symbol(sym.name)
                && seen_hot_idx.insert(idx)
            {
                hot_indices.push(idx);
            }
        }
        matched_order_symbols = hot_indices.len();
    }

    let max_text_span_bytes = text_ranges
        .iter()
        .map(|&(s, e)| e.saturating_sub(s))
        .fold(0u64, u64::saturating_add);
    let max_span_bytes = if max_text_span_bytes > 0 {
        max_text_span_bytes.min(MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size_bytes))
    } else {
        MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size_bytes)
    };

    let mut before_pages: BTreeSet<u64> = BTreeSet::new();
    let mut hot_intervals: Vec<(u64, u64)> = Vec::with_capacity(hot_indices.len());
    for &idx in &hot_indices {
        let sym = code_symbols[idx];
        let clamped_size =
            clamp_symbol_size_to_text_ranges(sym.address, sym.size, &text_ranges, max_span_bytes);
        pages_spanned_by_range(
            sym.address,
            clamped_size,
            page_size_bytes,
            max_span_bytes,
            &mut before_pages,
        );
        hot_intervals.push((sym.address, sym.address.saturating_add(clamped_size)));
    }
    let hot_symbol_bytes = merged_interval_bytes(&hot_intervals);
    let hot_pages_before = before_pages.len();

    let packed_start = text_ranges.iter().map(|&(s, _)| s).min().unwrap_or(0);
    let hot_pages_after = if hot_symbol_bytes == 0 {
        0
    } else {
        let packed_end = packed_start.saturating_add(hot_symbol_bytes);
        let first_p = packed_start / page_size_bytes;
        let last_p = packed_end.saturating_sub(1) / page_size_bytes;
        usize::try_from(last_p.saturating_sub(first_p).saturating_add(1)).unwrap_or(usize::MAX)
    };
    let estimated_page_reduction = hot_pages_before.saturating_sub(hot_pages_after);

    struct PkgAcc<'a> {
        kind: PackageOwnerKind,
        total_code_bytes: u64,
        total_symbol_count: usize,
        hot_intervals: Vec<(u64, u64)>,
        hot_pages: BTreeSet<u64>,
        hot_symbols: Vec<(u64, u64, &'a str, usize)>,
    }

    let mut pkg_map: HashMap<String, PkgAcc<'_>> = HashMap::new();
    let mut total_code_bytes = 0u64;

    for (idx, sym) in code_symbols.iter().enumerate() {
        let clamped_size =
            clamp_symbol_size_to_text_ranges(sym.address, sym.size, &text_ranges, max_span_bytes);
        total_code_bytes = total_code_bytes.saturating_add(clamped_size);
        let (pkg_name, pkg_kind) = obj_owners
            .get(&sym.file_index)
            .cloned()
            .unwrap_or_else(|| ("unknown".to_string(), PackageOwnerKind::Module));

        let acc = pkg_map.entry(pkg_name).or_insert_with(|| PkgAcc {
            kind: pkg_kind,
            total_code_bytes: 0,
            total_symbol_count: 0,
            hot_intervals: Vec::new(),
            hot_pages: BTreeSet::new(),
            hot_symbols: Vec::new(),
        });
        acc.total_code_bytes = acc.total_code_bytes.saturating_add(clamped_size);
        acc.total_symbol_count += 1;

        if seen_hot_idx.contains(&idx) {
            acc.hot_intervals
                .push((sym.address, sym.address.saturating_add(clamped_size)));
            let mut sym_pages = BTreeSet::new();
            pages_spanned_by_range(
                sym.address,
                clamped_size,
                page_size_bytes,
                max_span_bytes,
                &mut sym_pages,
            );
            acc.hot_pages.extend(sym_pages.iter().copied());
            acc.hot_symbols
                .push((clamped_size, sym.address, sym.name, sym_pages.len()));
        }
    }

    let mut leaderboard: Vec<PackageLaunchContribution> = Vec::with_capacity(pkg_map.len());
    for (package, mut acc) in pkg_map {
        let pkg_hot_bytes = merged_interval_bytes(&acc.hot_intervals);
        let cold_bytes = acc.total_code_bytes.saturating_sub(pkg_hot_bytes);
        let share_of_startup_pct = if hot_symbol_bytes > 0 {
            (pkg_hot_bytes as f64 / hot_symbol_bytes as f64) * 100.0
        } else {
            0.0
        };
        let hot_symbol_count = acc.hot_symbols.len();
        acc.hot_symbols
            .sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(b.2)));
        let top_hot_symbols = acc
            .hot_symbols
            .into_iter()
            .take(TOP_HOT_SYMBOLS_PER_PACKAGE)
            .map(
                |(bytes, address, raw, pages_touched)| HotSymbolContribution {
                    raw_symbol: raw.to_string(),
                    symbol: demangle_symbol(raw),
                    address,
                    bytes,
                    pages_touched,
                },
            )
            .collect();

        leaderboard.push(PackageLaunchContribution {
            package,
            kind: acc.kind,
            total_code_bytes: acc.total_code_bytes,
            hot_startup_bytes: pkg_hot_bytes,
            hot_pages_touched: acc.hot_pages.len(),
            cold_bytes,
            share_of_startup_pct,
            hot_symbol_count,
            total_symbol_count: acc.total_symbol_count,
            top_hot_symbols,
        });
    }

    leaderboard.sort_by(|a, b| {
        b.hot_startup_bytes
            .cmp(&a.hot_startup_bytes)
            .then_with(|| b.hot_pages_touched.cmp(&a.hot_pages_touched))
            .then_with(|| b.total_code_bytes.cmp(&a.total_code_bytes))
            .then_with(|| a.package.cmp(&b.package))
    });

    Ok(LinkMapOrderAnalysis {
        arch,
        page_size_bytes,
        hot_symbol_source,
        total_code_bytes,
        hot_symbol_bytes,
        hot_pages_before,
        hot_pages_after,
        estimated_page_reduction,
        matched_order_symbols,
        unmatched_order_symbols,
        package_leaderboard: leaderboard,
    })
}

/// Read LinkMap (and optional `.order` file) from disk and run [`analyze_linkmap_order_contribution`].
pub fn analyze_linkmap_file_order_contribution(
    linkmap_path: &Path,
    order_file_path: Option<&Path>,
    macho_path: Option<&Path>,
) -> Result<LinkMapOrderAnalysis> {
    let meta = fs::metadata(linkmap_path)
        .with_context(|| format!("stat LinkMap {}", linkmap_path.display()))?;
    if meta.len() > MAX_LINKMAP_BYTES {
        bail!(
            "LinkMap {} exceeds 256 MB safety limit ({} bytes)",
            linkmap_path.display(),
            meta.len()
        );
    }
    let raw_bytes = fs::read(linkmap_path)
        .with_context(|| format!("reading LinkMap {}", linkmap_path.display()))?;
    let linkmap_text = String::from_utf8_lossy(&raw_bytes);

    let order_owned = match order_file_path {
        Some(p) => Some(
            fs::read_to_string(p).with_context(|| format!("reading order file {}", p.display()))?,
        ),
        None => None,
    };

    analyze_linkmap_order_contribution(&linkmap_text, order_owned.as_deref(), macho_path)
}
