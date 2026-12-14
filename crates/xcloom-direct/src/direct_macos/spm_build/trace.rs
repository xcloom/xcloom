//! SwiftPM build trace span generation and profiling summaries.

use super::{direct_profile_enabled, Instant, SpmTargetProfile};

pub(super) fn build_spm_trace_spans(
    recs: &[SpmTargetProfile],
    mut extra: Vec<xcloom_core::trace::BuildTraceSpan>,
) -> Vec<xcloom_core::trace::BuildTraceSpan> {
    let mut spans = Vec::with_capacity(recs.len() * 2 + extra.len());
    spans.append(&mut extra);
    for r in recs {
        let active_start = (r.start_ms + r.wait_iface_ms) as f64;
        let end_ms = (r.end_ms as f64).max(active_start + 0.1);
        if r.mode == "hit" || r.mode == "abi-pruned" {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: if r.mode == "abi-pruned" {
                    format!("ABI-pruned {}", r.name)
                } else {
                    format!("Cached {}", r.name)
                },
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: active_start,
                duration_ms: (end_ms - active_start).max(0.1),
                cached: true,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            continue;
        }
        let mut cursor = active_start;
        let before_count = spans.len();
        if r.plugin_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Plugin {}", r.name),
                category: "script".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.plugin_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.plugin_ms as f64;
        }
        if r.res_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Resources {}", r.name),
                category: "resource".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.res_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.res_ms as f64;
        }
        if r.c_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Compile C/ObjC {}", r.name),
                category: "compile-c".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.c_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.c_ms as f64;
        }
        cursor += r.emit_wait_ms as f64;
        if r.emit_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Emit module {}", r.name),
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.emit_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.emit_ms as f64;
        }
        let ar_cas = r.ar_ms + r.cas_ms;
        let codegen_budget_end = (end_ms - ar_cas as f64).max(active_start);
        cursor += r.codegen_wait_ms as f64;
        if r.codegen_ms > 0 {
            let cg_dur = (r.codegen_ms as f64).min((codegen_budget_end - active_start).max(0.1));
            let cg_start = cursor
                .min((codegen_budget_end - cg_dur).max(active_start))
                .max(active_start);
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Compile Swift {}", r.name),
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cg_start,
                duration_ms: cg_dur,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor = (cg_start + cg_dur).min(codegen_budget_end);
        }
        if ar_cas > 0 {
            let ar_start = cursor.min((end_ms - ar_cas as f64).max(active_start));
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Archive & CAS {}", r.name),
                category: "link".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: ar_start,
                duration_ms: ar_cas as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
        if spans.len() == before_count {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Build {}", r.name),
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: active_start,
                duration_ms: (end_ms - active_start).max(0.1),
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
    }
    spans
}

pub(super) fn log_spm_profile_summary(recs: &mut [SpmTargetProfile], spm_phase_start: Instant) {
    if direct_profile_enabled() {
        let total_spm_ms = spm_phase_start.elapsed().as_millis() as u64;
        let sum_plugin: u64 = recs.iter().map(|r| r.plugin_ms).sum();
        let sum_res: u64 = recs.iter().map(|r| r.res_ms).sum();
        let sum_c: u64 = recs.iter().map(|r| r.c_ms).sum();
        let sum_emit: u64 = recs.iter().map(|r| r.emit_ms).sum();
        let sum_codegen: u64 = recs.iter().map(|r| r.codegen_ms).sum();
        let sum_ar: u64 = recs.iter().map(|r| r.ar_ms).sum();
        let sum_cas: u64 = recs.iter().map(|r| r.cas_ms).sum();
        eprintln!(
        "[direct-profile] spm_summary wall_ms={total_spm_ms} targets={} sum_plugin={sum_plugin} sum_res={sum_res} sum_c={sum_c} sum_emit={sum_emit} sum_codegen={sum_codegen} sum_ar={sum_ar} sum_cas={sum_cas}",
        recs.len()
    );
        recs.sort_by(|a, b| {
            let da = a.end_ms.saturating_sub(a.start_ms + a.wait_iface_ms);
            let db = b.end_ms.saturating_sub(b.start_ms + b.wait_iface_ms);
            db.cmp(&da)
        });
        let show_all = std::env::var_os("XCLOOM_DIRECT_PROFILE_ALL").is_some();
        let active_limit = if show_all { recs.len() } else { 25 };
        eprintln!("[direct-profile] spm_top25_active:");
        for r in recs.iter().take(active_limit) {
            let active = r.end_ms.saturating_sub(r.start_ms + r.wait_iface_ms);
            eprintln!(
            "  {:<28} active={:6}ms end={:6}ms wait_dep={:5}ms emit_w={:5}ms emit={:5}ms cg_w={:5}ms cg={:6}ms c={:6}ms res={:4}ms plug={:4}ms ar={:4}ms cas={:4}ms sw={:3} cf={:3} leaf={} mode={} slots={}",
            r.name, active, r.end_ms, r.wait_iface_ms, r.emit_wait_ms, r.emit_ms,
            r.codegen_wait_ms, r.codegen_ms, r.c_ms, r.res_ms, r.plugin_ms, r.ar_ms, r.cas_ms,
            r.swift_files, r.c_files, r.is_leaf, r.mode, r.slots
        );
        }
        recs.sort_by_key(|a| std::cmp::Reverse(a.end_ms));
        let tail_limit = if show_all { recs.len() } else { 20 };
        eprintln!("[direct-profile] spm_top20_tail_end_ms:");
        for r in recs.iter().take(tail_limit) {
            let active = r.end_ms.saturating_sub(r.start_ms + r.wait_iface_ms);
            eprintln!(
            "  {:<28} end={:6}ms start={:5}ms wait_dep={:5}ms active={:6}ms emit={:5}ms cg={:6}ms c={:6}ms sw={:3} cf={:3} leaf={} mode={} slots={}",
                r.name, r.end_ms, r.start_ms, r.wait_iface_ms, active, r.emit_ms, r.codegen_ms, r.c_ms,
                r.swift_files, r.c_files, r.is_leaf, r.mode, r.slots
            );
        }
    }
}
