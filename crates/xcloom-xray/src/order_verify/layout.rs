//! Static Mach-O `LC_SYMTAB` hot-page layout comparison for ordered vs baseline binaries.

use super::linkmap::{
    merged_interval_bytes, order_entry_matches_arch, pages_spanned_by_range, signed_delta_i64,
};
use super::model::{MachoOrderLayoutCheck, OrderFileEntry, MAX_TRACKED_PAGES_PER_SYMBOL};
use crate::order_file::{
    arch_label_for_cputype, load_slice_func_table, page_size_for_cputype, SliceFuncTable,
};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

fn match_order_entries_in_macho_table(
    table: &SliceFuncTable,
    order_entries: &[OrderFileEntry],
    page_size: u64,
) -> (usize, u64, usize, u64, Option<u64>, Vec<u64>) {
    let target_arch = arch_label_for_cputype(table.cputype, table.cpusubtype);
    let max_text_bytes = table
        .text_sect_range
        .1
        .saturating_sub(table.text_sect_range.0)
        .min(MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size));
    let mut by_exact: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_stripped: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, span) in table.spans.iter().enumerate() {
        for sym in &span.symbols {
            by_exact.entry(sym.as_str()).or_default().push(idx);
            if let Some(stripped) = sym.strip_prefix('_') {
                by_stripped.entry(stripped).or_default().push(idx);
            }
        }
    }

    let mut matched_entries = 0usize;
    let mut seen_spans: HashSet<usize> = HashSet::new();
    let mut pages: BTreeSet<u64> = BTreeSet::new();
    let mut intervals: Vec<(u64, u64)> = Vec::new();
    let mut min_addr: Option<u64> = None;
    let mut max_end: Option<u64> = None;
    let mut ordered_first_addrs: Vec<u64> = Vec::new();

    for entry in order_entries {
        if !order_entry_matches_arch(entry.arch.as_deref(), target_arch) {
            continue;
        }
        let candidates = by_exact.get(entry.symbol.as_str()).or_else(|| {
            if !entry.symbol.starts_with('_')
                && !entry.symbol.starts_with("+[")
                && !entry.symbol.starts_with("-[")
            {
                by_stripped.get(entry.symbol.as_str())
            } else {
                None
            }
        });

        if let Some(idxs) = candidates
            && !idxs.is_empty()
        {
            matched_entries += 1;
            if let Some(&first_sp) = idxs.first() {
                ordered_first_addrs.push(table.spans[first_sp].start_vm);
            }
            for &sp_idx in idxs {
                if seen_spans.insert(sp_idx) {
                    let sp = &table.spans[sp_idx];
                    let sz = sp.end_vm.saturating_sub(sp.start_vm).min(max_text_bytes);
                    pages_spanned_by_range(sp.start_vm, sz, page_size, max_text_bytes, &mut pages);
                    let end_clamped = sp.start_vm.saturating_add(sz);
                    intervals.push((sp.start_vm, end_clamped));
                    min_addr = Some(min_addr.map_or(sp.start_vm, |m| m.min(sp.start_vm)));
                    max_end = Some(max_end.map_or(end_clamped, |m| m.max(end_clamped)));
                }
            }
        }
    }

    let hot_bytes = merged_interval_bytes(&intervals);
    let span_bytes = match (min_addr, max_end) {
        (Some(lo), Some(hi)) => hi.saturating_sub(lo),
        _ => 0,
    };
    (
        matched_entries,
        hot_bytes,
        pages.len(),
        span_bytes,
        min_addr,
        ordered_first_addrs,
    )
}

pub(super) fn verify_macho_order_layout_with_digests(
    baseline_path: &Path,
    ordered_path: &Path,
    order_entries: &[OrderFileEntry],
    page_size_override: Option<u64>,
) -> Result<(MachoOrderLayoutCheck, [u8; 32], [u8; 32])> {
    if order_entries.is_empty() {
        bail!("order file contains no orderable symbols");
    }

    let base_table = load_slice_func_table(baseline_path)
        .with_context(|| format!("inspecting baseline Mach-O {}", baseline_path.display()))?;
    let ord_table = load_slice_func_table(ordered_path)
        .with_context(|| format!("inspecting ordered Mach-O {}", ordered_path.display()))?;

    let arch = arch_label_for_cputype(ord_table.cputype, ord_table.cpusubtype).to_string();
    let page_size_bytes =
        page_size_override.unwrap_or_else(|| page_size_for_cputype(ord_table.cputype));
    if page_size_bytes == 0 {
        bail!("page_size_bytes must be greater than zero");
    }

    let (
        matched_baseline_symbols,
        hot_symbol_bytes_before,
        hot_pages_before,
        hot_span_bytes_before,
        _base_min_addr,
        _base_addrs,
    ) = match_order_entries_in_macho_table(&base_table, order_entries, page_size_bytes);

    let (
        matched_ordered_symbols,
        hot_symbol_bytes_after,
        hot_pages_after,
        hot_span_bytes_after,
        ord_min_addr,
        ord_addrs,
    ) = match_order_entries_in_macho_table(&ord_table, order_entries, page_size_bytes);

    let total_order_symbols = order_entries
        .iter()
        .filter(|e| order_entry_matches_arch(e.arch.as_deref(), &arch))
        .count();
    let unmatched_order_symbols = total_order_symbols.saturating_sub(matched_ordered_symbols);
    let page_reduction = signed_delta_i64(hot_pages_before as u64, hot_pages_after as u64);

    let leading_text_offset_bytes = match ord_min_addr {
        Some(min_a) => min_a.saturating_sub(ord_table.text_sect_range.0),
        None => 0,
    };

    let order_concordance_pct = if ord_addrs.len() <= 1 {
        if matched_ordered_symbols > 0 {
            100.0
        } else {
            0.0
        }
    } else {
        let total_pairs = ord_addrs.len() - 1;
        let in_order = ord_addrs.windows(2).filter(|w| w[0] <= w[1]).count();
        (in_order as f64 / total_pairs as f64) * 100.0
    };

    let contiguous_leading_verified = matched_ordered_symbols > 0
        && hot_pages_after <= hot_pages_before
        && hot_span_bytes_after <= hot_span_bytes_before
        && leading_text_offset_bytes < page_size_bytes
        && order_concordance_pct >= 95.0;

    let check = MachoOrderLayoutCheck {
        arch,
        page_size_bytes,
        total_order_symbols,
        matched_baseline_symbols,
        matched_ordered_symbols,
        unmatched_order_symbols,
        hot_symbol_bytes_before,
        hot_symbol_bytes_after,
        hot_pages_before,
        hot_pages_after,
        page_reduction,
        hot_span_bytes_before,
        hot_span_bytes_after,
        leading_text_offset_bytes,
        order_concordance_pct,
        contiguous_leading_verified,
    };
    Ok((
        check,
        base_table.primary_macho_sha256,
        ord_table.primary_macho_sha256,
    ))
}

/// Pure-Rust Mach-O `LC_SYMTAB` + `LC_FUNCTION_STARTS` layout check confirming whether the ordered
/// symbols moved into contiguous leading pages in the relinked binary.
pub fn verify_macho_order_layout(
    baseline_path: &Path,
    ordered_path: &Path,
    order_entries: &[OrderFileEntry],
    page_size_override: Option<u64>,
) -> Result<MachoOrderLayoutCheck> {
    let (check, _, _) = verify_macho_order_layout_with_digests(
        baseline_path,
        ordered_path,
        order_entries,
        page_size_override,
    )?;
    Ok(check)
}
