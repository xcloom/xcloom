use crate::model::{XrayDiffReport, XrayReport};
use std::collections::{BTreeMap, HashMap};

pub(crate) fn compute_sorted_deltas(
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
