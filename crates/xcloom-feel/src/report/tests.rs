use super::symbolicate::resolve_frame_with_symbolicator;
use super::*;
use xcloom_sym::SwiftUiBodyWitnessKind;

fn make_loc(symbol: &str, file: &str, line: u32) -> xcloom_sym::SymbolicatedLocation {
    xcloom_sym::SymbolicatedLocation {
        query_address: "0x0".to_string(),
        vmaddr: "0x0".to_string(),
        image_name: "DemoApp".to_string(),
        uuid: "AABBCCDDEEFF00112233445566778899".to_string(),
        symbol: symbol.to_string(),
        symbol_offset: 0,
        inlined_frames: Vec::new(),
        file: Some(file.to_string()),
        line: Some(line),
        column: Some(1),
        frames: vec![xcloom_sym::SourceFrame {
            function: symbol.to_string(),
            file: Some(file.to_string()),
            line: Some(line),
            column: Some(1),
            inlined: false,
        }],
        resolved: true,
    }
}

#[test]
fn dwarf_return_address_attribution_uses_pc_as_is_for_frame_0_and_pc_minus_1_for_callers() {
    assert_eq!(dwarf_lookup_offset_for_frame(0x1040, 0), 0x1040);
    assert_eq!(dwarf_lookup_offset_for_frame(0x1040, 1), 0x103f);
    assert_eq!(dwarf_lookup_offset_for_frame(0x1040, 2), 0x103f);
    assert_eq!(dwarf_lookup_offset_for_frame(0, 1), 0);

    let mut seen_offsets = Vec::new();
    let make_frame = |pc_offset: u64, sym: Option<&str>| DemangledFrame {
        address: format!("0x{:x}", 0x1_0000_0000u64 + pc_offset),
        raw_symbol: sym.map(str::to_string),
        demangled_symbol: sym.map(str::to_string),
        image: Some("DemoApp".to_string()),
        image_uuid: Some("AABBCCDDEEFF00112233445566778899".to_string()),
        image_load_address: Some("0x100000000".to_string()),
        pc_offset: Some(pc_offset),
        file: None,
        line: None,
        column: None,
    };

    // Frame 0: interrupted PC at 0x1040 resolves 0x1040 directly (line 42).
    let mut f0 = make_frame(0x1040, Some("leafWork"));
    assert!(resolve_frame_with_symbolicator(&mut f0, 0, |_uuid, off| {
        seen_offsets.push((0usize, off));
        match off {
            0x1040 => Some(make_loc("leafWork", "Worker.swift", 42)),
            0x103f => Some(make_loc("leafWork", "Worker.swift", 41)),
            _ => None,
        }
    }));
    assert_eq!(
        f0.pc_offset,
        Some(0x1040),
        "raw pc_offset must stay unchanged for display"
    );
    assert_eq!(f0.line, Some(42));
    assert_eq!(seen_offsets, vec![(0, 0x1040)]);

    // Frame 1: return address at 0x1040 resolves 0x103f (call site line 41), keeping raw 0x1040.
    seen_offsets.clear();
    let mut f1 = make_frame(0x1040, Some("callerWork"));
    assert!(resolve_frame_with_symbolicator(&mut f1, 1, |_uuid, off| {
        seen_offsets.push((1usize, off));
        match off {
            0x1040 => Some(make_loc("callerWork", "Caller.swift", 42)),
            0x103f => Some(make_loc("callerWork", "Caller.swift", 41)),
            _ => None,
        }
    }));
    assert_eq!(
        f1.pc_offset,
        Some(0x1040),
        "raw pc_offset must stay unchanged for display"
    );
    assert_eq!(f1.file.as_deref(), Some("Caller.swift"));
    assert_eq!(f1.line, Some(41));
    assert_eq!(seen_offsets[0], (1, 0x103f));

    // Frame 2: noreturn call at end of callerFn where return address 0x2000 lands on nextFn.
    let mut f2 = make_frame(0x2000, Some("nextFn"));
    assert!(resolve_frame_with_symbolicator(&mut f2, 2, |_uuid, off| {
        match off {
            0x1fff => Some(make_loc("callerFn", "Caller.swift", 88)),
            0x2000 => Some(make_loc("nextFn", "Next.swift", 1)),
            _ => None,
        }
    }));
    assert_eq!(
        f2.pc_offset,
        Some(0x2000),
        "raw pc_offset must stay unchanged for display"
    );
    assert_eq!(f2.demangled_symbol.as_deref(), Some("callerFn"));
    assert_eq!(f2.file.as_deref(), Some("Caller.swift"));
    assert_eq!(f2.line, Some(88));
}

#[test]
fn truncated_sancov_snapshot_surfaces_partial_metric_state_with_dropped_count() {
    let jsonl = concat!(
        "{\"event\":\"probe_init\",\"ts_ms\":0.0,\"pid\":910,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":2000.0,",
        "\"body_counter_state\":\"sancov_raw\",\"discovered_body_symbols\":2,\"scanned_user_images\":2,",
        "\"skipped_shared_cache_images\":64,\"mach_arch\":\"arm64\",\"observer_active\":true,",
        "\"watcher_active\":true,\"runloop_iterations\":24,\"interaction_hook_calls\":0}\n",
        "{\"event\":\"body_eval_summary\",\"ts_ms\":500.0,\"state\":\"sancov_raw\",",
        "\"reason\":\"compiler SanitizerCoverage PC counters recorded\",\"total_evals\":0,",
        "\"discovered_body_symbols\":2,\"discovered_body_symbol_names\":[],\"per_view\":{},",
        "\"sancov_truncated\":true,\"sancov_dropped\":37,",
        "\"sancov_counts\":[{\"image_uuid\":\"AABBCCDDEEFF00112233445566778899\",",
        "\"image_load_address\":\"0x104000000\",\"func_pc_offset\":16384,\"eval_count\":7}]}\n",
        "{\"event\":\"probe_summary\",\"ts_ms\":500.0,\"total_hitches\":0,\"hitches_truncated\":false,",
        "\"hitches_dropped\":0,\"ring_dropped\":0,\"sancov_truncated\":true,\"sancov_dropped\":37,",
        "\"max_hitch_ms\":0.0,\"body_counter_state\":\"sancov_raw\",\"body_counter_reason\":\"sancov\",",
        "\"total_body_evals\":0,\"discovered_body_symbols\":2,\"dead_tap_count\":0,\"idle_spin_count\":0,",
        "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
        "\"watcher_active\":true,\"runloop_iterations\":24,\"interaction_hook_calls\":0}\n"
    );

    let mut report = FeelAuditReport::from_probe_jsonl(jsonl).unwrap();
    let meta = report.probe_metadata.as_measured().unwrap();
    assert!(meta.sancov_truncated);
    assert_eq!(meta.sancov_dropped, 37);

    // Resolving sancov witnesses must yield MetricState::Partial with dropped == 37,
    // NEVER silent MetricState::Measured with dropped == 0.
    report.resolve_sancov_counts_with(
        |uuid| uuid == "AABBCCDDEEFF00112233445566778899",
        |_uuid, pc_offset| {
            (pc_offset == 16384).then(|| xcloom_sym::SwiftUiBodyWitnessInfo {
                raw_symbol: "_$s7DemoApp11FeedRowViewV7SwiftUI0D0AadEP4body4BodyQzvgTW".to_string(),
                short_name: "FeedRowView".to_string(),
                qualified_type: "DemoApp.FeedRowView".to_string(),
                demangled_symbol:
                    "protocol witness for SwiftUI.View.body.getter in DemoApp.FeedRowView"
                        .to_string(),
                kind: SwiftUiBodyWitnessKind::View,
                file: Some("FeedRowView.swift".to_string()),
                line: Some(14),
                column: Some(5),
            })
        },
    );

    assert!(
        report.body_evaluations.is_partial() && !report.body_evaluations.is_measured(),
        "truncated sancov must surface MetricState::Partial, got: {:#?}",
        report.body_evaluations
    );
    let (body, dropped, reason) = report.body_evaluations.as_partial().unwrap();
    assert_eq!(dropped, 37);
    assert_eq!(body.dropped, 37);
    assert_eq!(body.total_evals, 7);
    assert_eq!(body.per_view.get("FeedRowView"), Some(&7));
    assert!(reason.contains("37"), "reason={reason}");

    // Explicit measured summary with sancov_truncated=true also marks Partial immediately.
    let explicit_jsonl = concat!(
        "{\"event\":\"probe_init\",\"ts_ms\":0.0,\"pid\":911,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":2000.0,",
        "\"body_counter_state\":\"measured\",\"discovered_body_symbols\":1,\"scanned_user_images\":1,",
        "\"skipped_shared_cache_images\":64,\"mach_arch\":\"arm64\",\"observer_active\":true,",
        "\"watcher_active\":true,\"runloop_iterations\":10,\"interaction_hook_calls\":0}\n",
        "{\"event\":\"body_eval_summary\",\"ts_ms\":100.0,\"state\":\"measured\",\"reason\":null,",
        "\"total_evals\":3,\"discovered_body_symbols\":1,\"discovered_body_symbol_names\":[],",
        "\"per_view\":{\"Card\":3},\"sancov_truncated\":true,\"sancov_dropped\":12}\n",
        "{\"event\":\"probe_summary\",\"ts_ms\":100.0,\"total_hitches\":0,\"ring_dropped\":0,",
        "\"sancov_truncated\":true,\"sancov_dropped\":12,\"max_hitch_ms\":0.0,",
        "\"body_counter_state\":\"measured\",\"body_counter_reason\":null,\"total_body_evals\":3,",
        "\"discovered_body_symbols\":1,\"dead_tap_count\":0,\"idle_spin_count\":0,",
        "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
        "\"watcher_active\":true,\"runloop_iterations\":10,\"interaction_hook_calls\":0}\n"
    );
    let explicit_rep = FeelAuditReport::from_probe_jsonl(explicit_jsonl).unwrap();
    let (exp_body, exp_dropped, _) = explicit_rep
        .body_evaluations
        .as_partial()
        .expect("explicit measured body summary with sancov_dropped > 0 must be Partial");
    assert_eq!(exp_dropped, 12);
    assert_eq!(exp_body.dropped, 12);
}
