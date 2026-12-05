pub mod flicker;
pub mod probe_source;
pub mod report;
pub mod scroll_jump;

pub use flicker::{
    analyze_frame_sequence, detect_sibling_jitter, pixel_luma, ElementBoundingBox, FlickerPolarity,
    FrameSequenceAnalyzer, RgbaFrame, SiblingJitterEvent, VisualFlickerEvent,
    VisualStabilityReport, FLICKER_MAX_REVERT_BASELINE_DIFF, FLICKER_MIN_LUMA_DELTA,
    FLICKER_MIN_PIXEL_RATIO, FLICKER_MIN_REVERT_STEP,
};
pub use probe_source::{
    assert_zero_objc_mutation_symbols, compile_feel_probe_dylib,
    compile_feel_probe_dylib_for_platform, compile_feel_sancov_runtime_object,
    compile_feel_scroll_probe_dylib_ios_simulator, feel_body_coverage_clang_flags,
    feel_body_coverage_swift_flags, inspect_probe_undefined_symbols_nm, probe_injection_env,
    probe_ios_simulator_source_sha256, probe_source_sha256, sancov_runtime_source_sha256,
    validate_feel_probe_platform, validate_keyboard_detach_gap, ColorStyle, DynamicTypeSize,
    KeyboardDetachKind, KeyboardDetachReport, KeyboardDetachViolation, KeyboardGeometrySample,
    LayoutDirection, TraitOverride, TraitSweepMatrix, TraitSweepProtocol,
    DEFAULT_HITCH_BUDGET_120HZ_MS, DEFAULT_HITCH_BUDGET_60HZ_MS, FORBIDDEN_OBJC_MUTATION_SYMBOLS,
    XCLOOM_FEEL_PROBE_C, XCLOOM_FEEL_SANCOV_BODY_RT_C, XCLOOM_FEEL_SCROLL_SENSOR_IOS_OBJC,
};
pub use report::{
    demangle_stack_frames, demangle_symbol, dwarf_lookup_offset_for_frame,
    max_events_in_sliding_window, resolve_frame_with_dsym, resolve_frame_with_dsym_at_index,
    BodyEvaluationReport, BodyViewLocation, BudgetEvaluation, BudgetViolation, CapturedFrame,
    DeadInteractionTarget, DemangledFrame, EventRingBuffer, FeelAuditReport, FeelBudget,
    FeelReport, HitchEvent, HitchReport, IdleCpuSpin, IdleQuiescenceReport, MetricState,
    ProbeMetadata, SampledFrame, SampledStack, SancovPcCounter, ScrollAnchorJump, TraitSweepRecord,
    SCROLL_JUMPS_UNAVAILABLE_REASON,
};
pub use scroll_jump::{
    DetectedScrollJump, ScrollAnchorSample, ScrollJumpDetector, ScrollJumpDetectorConfig,
    ScrollJumpReason, ScrollViewFrameSnapshot, DEFAULT_SCROLL_JUMP_THRESHOLD_PT,
    DEFAULT_SCROLL_MAX_FRAME_GAP_MS, DEFAULT_SCROLL_STATIONARY_EPS_PT,
};

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;
    use tempfile::TempDir;

    fn make_partial_flash_frame(
        width: u32,
        height: u32,
        timestamp_ms: f64,
        base_gray: u8,
        flash_gray: u8,
        flash_rows: u32,
    ) -> RgbaFrame {
        let mut rgba = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            let v = if y < flash_rows {
                flash_gray
            } else {
                base_gray
            };
            for _ in 0..width {
                rgba.extend_from_slice(&[v, v, v, 255]);
            }
        }
        RgbaFrame::new(width, height, timestamp_ms, rgba)
    }

    #[test]
    fn flicker_unavailable_on_empty_or_single_frame() {
        let empty = analyze_frame_sequence(&[]);
        assert!(empty.is_unavailable());
        assert!(empty.unavailable_reason().unwrap().contains("at least 2"));

        let one = vec![RgbaFrame::solid_rgb(16, 16, 0.0, 20, 20, 20)];
        let single = analyze_frame_sequence(&one);
        assert!(single.is_unavailable());
        assert!(single.unavailable_reason().unwrap().contains("received 1"));

        let bad_dims = vec![
            RgbaFrame::solid_rgb(16, 16, 0.0, 20, 20, 20),
            RgbaFrame::solid_rgb(8, 8, 8.33, 20, 20, 20),
        ];
        assert!(analyze_frame_sequence(&bad_dims).is_unavailable());
    }

    #[test]
    fn flicker_detects_one_and_two_frame_flashes_and_passes_smooth_fade() {
        // 1-frame white flash
        let one_frame_flash = vec![
            RgbaFrame::solid_rgb(16, 16, 0.0, 20, 20, 20),
            RgbaFrame::solid_rgb(16, 16, 8.33, 250, 250, 250),
            RgbaFrame::solid_rgb(16, 16, 16.66, 22, 22, 22),
            RgbaFrame::solid_rgb(16, 16, 24.99, 22, 22, 22),
        ];
        let rep = analyze_frame_sequence(&one_frame_flash)
            .as_measured()
            .expect("valid 4-frame sequence must be measured")
            .clone();
        assert_eq!(rep.flickers.len(), 1);
        assert_eq!(rep.flickers[0].code, "VISUAL_FLICKER");
        assert_eq!(rep.flickers[0].spike_start_frame, 1);
        assert_eq!(rep.flickers[0].spike_end_frame, 1);
        assert_eq!(rep.flickers[0].revert_frame, 2);
        assert_eq!(rep.flickers[0].polarity, FlickerPolarity::BrightFlash);

        // 2-frame dark flash
        let two_frame_flash = vec![
            RgbaFrame::solid_rgb(16, 16, 0.0, 235, 235, 235),
            RgbaFrame::solid_rgb(16, 16, 8.33, 10, 10, 10),
            RgbaFrame::solid_rgb(16, 16, 16.66, 12, 12, 12),
            RgbaFrame::solid_rgb(16, 16, 24.99, 230, 230, 230),
        ];
        let rep2 = analyze_frame_sequence(&two_frame_flash)
            .as_measured()
            .expect("2-frame flash must be measured")
            .clone();
        assert_eq!(rep2.flickers.len(), 1);
        assert_eq!(rep2.flickers[0].spike_start_frame, 1);
        assert_eq!(rep2.flickers[0].spike_end_frame, 2);
        assert_eq!(rep2.flickers[0].revert_frame, 3);
        assert_eq!(rep2.flickers[0].polarity, FlickerPolarity::DarkFlash);

        // 20% region flash triggers (>= 15%), while 5% region flash does not
        let region_20pct = vec![
            RgbaFrame::solid_rgb(20, 20, 0.0, 15, 15, 15),
            make_partial_flash_frame(20, 20, 8.33, 15, 245, 4), // 4/20 = 20%
            RgbaFrame::solid_rgb(20, 20, 16.66, 15, 15, 15),
        ];
        let rep20 = analyze_frame_sequence(&region_20pct)
            .as_measured()
            .unwrap()
            .clone();
        assert_eq!(rep20.flickers.len(), 1);

        let region_5pct = vec![
            RgbaFrame::solid_rgb(20, 20, 0.0, 15, 15, 15),
            make_partial_flash_frame(20, 20, 8.33, 15, 245, 1), // 1/20 = 5%
            RgbaFrame::solid_rgb(20, 20, 16.66, 15, 15, 15),
        ];
        let rep5 = analyze_frame_sequence(&region_5pct)
            .as_measured()
            .unwrap()
            .clone();
        assert!(rep5.flickers.is_empty());

        // Smooth monotonic fade and fast 2-step monotonic fade produce 0 false positives
        let smooth_fade: Vec<RgbaFrame> = [0u8, 42, 85, 128, 170, 212, 255]
            .into_iter()
            .enumerate()
            .map(|(i, v)| RgbaFrame::solid_rgb(16, 16, i as f64 * 8.33, v, v, v))
            .collect();
        let rep_fade = analyze_frame_sequence(&smooth_fade)
            .as_measured()
            .unwrap()
            .clone();
        assert!(rep_fade.is_stable());

        let fast_fade = vec![
            RgbaFrame::solid_rgb(16, 16, 0.0, 0, 0, 0),
            RgbaFrame::solid_rgb(16, 16, 8.33, 130, 130, 130),
            RgbaFrame::solid_rgb(16, 16, 16.66, 255, 255, 255),
        ];
        let rep_fast = analyze_frame_sequence(&fast_fade)
            .as_measured()
            .unwrap()
            .clone();
        assert!(rep_fast.is_stable());
    }

    #[test]
    fn sibling_jitter_detects_oscillation_and_ignores_smooth_scroll() {
        let box_at = |id: &str, y: f64| ElementBoundingBox {
            id: id.to_string(),
            x: 16.0,
            y,
            width: 320.0,
            height: 44.0,
        };

        let jitter_frames = vec![
            RgbaFrame::solid_rgb(8, 8, 0.0, 240, 240, 240).with_boxes(vec![
                box_at("HeaderRow", 100.0),
                box_at("ScrollingRow", 200.0),
            ]),
            RgbaFrame::solid_rgb(8, 8, 8.33, 240, 240, 240).with_boxes(vec![
                box_at("HeaderRow", 108.0),
                box_at("ScrollingRow", 212.0),
            ]),
            RgbaFrame::solid_rgb(8, 8, 16.66, 240, 240, 240).with_boxes(vec![
                box_at("HeaderRow", 100.0),
                box_at("ScrollingRow", 224.0),
            ]),
            RgbaFrame::solid_rgb(8, 8, 24.99, 240, 240, 240).with_boxes(vec![
                box_at("HeaderRow", 108.0),
                box_at("ScrollingRow", 236.0),
            ]),
        ];

        let rep = analyze_frame_sequence(&jitter_frames)
            .as_measured()
            .unwrap()
            .clone();
        assert_eq!(rep.sibling_jitters.len(), 1);
        assert_eq!(rep.sibling_jitters[0].code, "SIBLING_JITTER");
        assert_eq!(rep.sibling_jitters[0].element_id, "HeaderRow");
        assert!(rep.sibling_jitters[0].max_displacement_pt >= 8.0);
    }

    #[test]
    fn keyboard_detach_gap_detector_handles_attached_detached_overlap_and_unavailable() {
        assert!(validate_keyboard_detach_gap(&[], 1.0).is_unavailable());

        let hidden_only = vec![KeyboardGeometrySample {
            frame_index: 0,
            timestamp_ms: 0.0,
            input_bottom_y: 800.0,
            keyboard_top_y: 852.0,
            keyboard_visible: false,
        }];
        assert!(validate_keyboard_detach_gap(&hidden_only, 1.0).is_unavailable());

        let attached = vec![
            KeyboardGeometrySample {
                frame_index: 0,
                timestamp_ms: 0.0,
                input_bottom_y: 520.0,
                keyboard_top_y: 520.5,
                keyboard_visible: true,
            },
            KeyboardGeometrySample {
                frame_index: 1,
                timestamp_ms: 8.33,
                input_bottom_y: 516.0,
                keyboard_top_y: 516.0,
                keyboard_visible: true,
            },
        ];
        let attached_rep = validate_keyboard_detach_gap(&attached, 1.0)
            .as_measured()
            .unwrap()
            .clone();
        assert!(attached_rep.is_attached());
        assert_eq!(attached_rep.visible_frame_count, 2);

        let detached = vec![
            KeyboardGeometrySample {
                frame_index: 0,
                timestamp_ms: 0.0,
                input_bottom_y: 500.0,
                keyboard_top_y: 518.5,
                keyboard_visible: true,
            },
            KeyboardGeometrySample {
                frame_index: 1,
                timestamp_ms: 8.33,
                input_bottom_y: 530.0,
                keyboard_top_y: 520.0,
                keyboard_visible: true,
            },
        ];
        let detached_rep = validate_keyboard_detach_gap(&detached, 1.0)
            .as_measured()
            .unwrap()
            .clone();
        assert_eq!(detached_rep.violations.len(), 2);
        assert_eq!(detached_rep.violations[0].code, "KEYBOARD_DETACH_GAP");
        assert_eq!(
            detached_rep.violations[0].kind,
            KeyboardDetachKind::DetachedGap
        );
        assert_eq!(
            detached_rep.violations[1].kind,
            KeyboardDetachKind::OverlapCollision
        );
    }

    #[test]
    fn trait_sweep_matrix_generates_all_eight_single_process_combinations() {
        let matrix = TraitSweepMatrix::standard((393, 852));
        assert_eq!(matrix.overrides.len(), 8);

        let unique: HashSet<_> = matrix
            .overrides
            .iter()
            .map(|o| (o.style, o.dynamic_type, o.direction, o.viewport))
            .collect();
        assert_eq!(unique.len(), 8);

        let json = matrix.to_probe_protocol_json().unwrap();
        let decoded: TraitSweepProtocol = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.protocol, "xcloom.feel.trait_sweep.v1");
        assert!(decoded.single_process);
        assert_eq!(decoded.batches.len(), 8);
    }

    #[test]
    fn missing_probe_report_returns_unavailable_and_fails_strict_budget() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("does-not-exist.jsonl");

        let report = FeelAuditReport::from_probe_report_path(&missing);
        assert!(report.probe_metadata.is_unavailable());
        assert!(report.hitches.is_unavailable());
        assert!(report.body_evaluations.is_unavailable());
        assert!(report.scroll_jumps.is_unavailable());
        assert!(report.dead_interactions.is_unavailable());
        assert!(report.idle_quiescence.is_unavailable());
        assert!(report.visual_stability.is_unavailable());
        assert!(report.keyboard_geometry.is_unavailable());

        let eval = FeelBudget::strict().evaluate(&report);
        assert!(!eval.passed);
        assert_eq!(eval.measured_domains, 0);
        assert!(eval.has_violation_code("TELEMETRY_UNAVAILABLE"));

        let empty_report = FeelAuditReport::from_probe_jsonl("   \n  ").unwrap();
        assert!(empty_report.hitches.is_unavailable());
        assert!(!FeelBudget::strict().evaluate(&empty_report).passed);
    }

    #[test]
    fn symbolic_demangle_formats_swift_macho_and_dladdr_symbols() {
        let mach_o_sym = "_$s4Host27simulateExpensiveSqliteStepyyF";
        let dladdr_sym = "$s4Host27simulateExpensiveSqliteStepyyF";
        let dem_mach = demangle_symbol(mach_o_sym);
        let dem_dl = demangle_symbol(dladdr_sym);

        assert!(
            dem_mach.contains("simulateExpensiveSqliteStep"),
            "got {dem_mach}"
        );
        assert_eq!(dem_mach, dem_dl);

        let body_sym = "_$s7DemoApp11ContentViewV4bodyQrvg";
        let dem_body = demangle_symbol(body_sym);
        assert!(
            dem_body.contains("ContentView") && dem_body.contains("body"),
            "got {dem_body}"
        );

        let cloned_sym = "_$s4Host27simulateExpensiveSqliteStepyyF.llvm.1234";
        assert!(demangle_symbol(cloned_sym).contains("simulateExpensiveSqliteStep"));

        let swift6_sym = "_$e4Host27simulateExpensiveSqliteStepyyF";
        assert!(demangle_symbol(swift6_sym).contains("simulateExpensiveSqliteStep"));

        assert_eq!(
            demangle_symbol("CFRunLoopRunSpecific"),
            "CFRunLoopRunSpecific"
        );
        assert_eq!(
            demangle_symbol("-[UIScrollView setContentOffset:]"),
            "-[UIScrollView setContentOffset:]"
        );
    }

    #[test]
    fn feel_budget_evaluates_all_violation_categories_and_sixty_hz_threshold() {
        let jsonl = concat!(
            "{\"event\":\"probe_init\",\"pid\":42,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,",
            "\"body_counter_state\":\"measured\",\"discovered_body_symbols\":1,",
            "\"scanned_user_images\":1,\"skipped_shared_cache_images\":120,\"mach_arch\":\"arm64\",",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":12,",
            "\"scroll_hook_calls\":2,\"interaction_hook_calls\":1}\n",
            "{\"event\":\"hitch\",\"code\":\"MAIN_THREAD_HITCH\",\"duration_ms\":12.500,",
            "\"budget_ms\":8.330,\"sample_overhead_us\":8.200,",
            "\"frames\":[{\"address\":\"0x1000\",\"symbol\":\"_$s4Host27simulateExpensiveSqliteStepyyF\",\"image\":\"Host\"}]}\n",
            "{\"event\":\"body_eval_summary\",\"state\":\"measured\",\"reason\":null,",
            "\"total_evals\":7,\"discovered_body_symbols\":1,",
            "\"discovered_body_symbol_names\":[\"_$s7DemoApp11ContentViewV4bodyQrvg\"],",
            "\"per_view\":{\"ChatRow\":7}}\n",
            "{\"event\":\"scroll_anchor_jump\",\"code\":\"SCROLL_ANCHOR_JUMP\",\"scroll_view\":\"Chat\",",
            "\"delta_pt\":12.0,\"previous_offset_pt\":10.0,\"current_offset_pt\":22.0,",
            "\"user_tracking\":false,\"animated\":false}\n",
            "{\"event\":\"dead_interaction_target\",\"code\":\"DEAD_INTERACTION_TARGET\",\"target\":\"GhostBtn\",",
            "\"window_ms\":301.0,\"body_evals\":0,\"scroll_or_route_events\":0,\"side_effect_signals\":0}\n",
            "{\"event\":\"idle_cpu_spin\",\"code\":\"IDLE_CPU_SPIN\",\"callbacks_in_window\":9,",
            "\"window_ms\":100.0,\"settle_ms\":150.0}\n",
            "{\"event\":\"probe_summary\",\"total_hitches\":1,\"max_hitch_ms\":12.500,",
            "\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
            "\"total_body_evals\":7,\"discovered_body_symbols\":1,\"scroll_jump_count\":1,",
            "\"dead_tap_count\":1,\"idle_spin_count\":1,\"idle_quiescence_checked\":true,\"idle_quiescent\":false,",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":12,",
            "\"scroll_hook_calls\":2,\"interaction_hook_calls\":1}\n"
        );

        let frames = vec![
            RgbaFrame::solid_rgb(8, 8, 0.0, 20, 20, 20),
            RgbaFrame::solid_rgb(8, 8, 8.33, 250, 250, 250),
            RgbaFrame::solid_rgb(8, 8, 16.66, 20, 20, 20),
        ];
        let kb = vec![KeyboardGeometrySample {
            frame_index: 0,
            timestamp_ms: 0.0,
            input_bottom_y: 500.0,
            keyboard_top_y: 512.0,
            keyboard_visible: true,
        }];

        let report = FeelAuditReport::from_probe_jsonl(jsonl)
            .unwrap()
            .with_visual_frames(&frames)
            .with_keyboard_samples(&kb, 1.0);

        assert_eq!(report.discovered_body_symbols.len(), 1);
        assert!(report.discovered_body_symbols[0].contains("ContentView"));

        let eval_120 = FeelBudget::strict().evaluate(&report);
        assert!(!eval_120.passed);
        assert!(eval_120.has_violation_code("MAIN_THREAD_HITCH"));
        assert!(eval_120.has_violation_code("EXCESSIVE_BODY_EVALS"));
        assert!(eval_120.has_violation_code("SCROLL_ANCHOR_JUMP"));
        assert!(eval_120.has_violation_code("DEAD_INTERACTION_TARGET"));
        assert!(eval_120.has_violation_code("IDLE_CPU_SPIN"));
        assert!(eval_120.has_violation_code("VISUAL_FLICKER"));
        assert!(eval_120.has_violation_code("KEYBOARD_DETACH_GAP"));

        // Under 60Hz budget (16.67ms), the 12.5ms stall does not trip MAIN_THREAD_HITCH.
        let eval_60 = FeelBudget::sixty_hz().evaluate(&report);
        assert!(!eval_60.has_violation_code("MAIN_THREAD_HITCH"));
        assert!(eval_60.has_violation_code("SCROLL_ANCHOR_JUMP"));
    }

    #[test]
    fn probe_init_only_or_inactive_hooks_never_mark_domains_measured() {
        // 02-1: A probe_init-only log (no probe_summary) must mark hitches, scroll_jumps, and
        // dead_interactions Unavailable and fail evaluation with measured_domains == 0.
        let init_only = concat!(
            "{\"event\":\"probe_init\",\"pid\":77,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,",
            "\"body_counter_state\":\"unsupported_abi\",\"discovered_body_symbols\":0,",
            "\"scanned_user_images\":1,\"skipped_shared_cache_images\":50,\"mach_arch\":\"arm64\",",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":0,",
            "\"scroll_hook_calls\":0,\"interaction_hook_calls\":0}\n"
        );
        let init_rep = FeelAuditReport::from_probe_jsonl(init_only).unwrap();
        assert!(init_rep.hitches.is_unavailable());
        assert!(init_rep.scroll_jumps.is_unavailable());
        assert!(init_rep.dead_interactions.is_unavailable());
        let init_eval = FeelBudget::strict().evaluate(&init_rep);
        assert!(!init_eval.passed);
        assert_eq!(init_eval.measured_domains, 0);
        assert!(init_eval.has_violation_code("TELEMETRY_UNAVAILABLE"));

        // 02-1: probe_summary present with active observer/watcher + runloop_iterations > 0,
        // but 0 scroll/interaction hook calls -> only hitches is Measured; scroll & dead taps Unavailable.
        let no_hooks = concat!(
            "{\"event\":\"probe_init\",\"pid\":78,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,",
            "\"body_counter_state\":\"unsupported_abi\",\"discovered_body_symbols\":0,",
            "\"scanned_user_images\":1,\"skipped_shared_cache_images\":50,\"mach_arch\":\"arm64\",",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":5,",
            "\"scroll_hook_calls\":0,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"probe_summary\",\"total_hitches\":0,\"max_hitch_ms\":0.0,",
            "\"body_counter_state\":\"unsupported_abi\",\"body_counter_reason\":\"none\",",
            "\"total_body_evals\":0,\"discovered_body_symbols\":0,\"scroll_jump_count\":0,",
            "\"dead_tap_count\":0,\"idle_spin_count\":0,\"idle_quiescence_checked\":false,\"idle_quiescent\":false,",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":5,",
            "\"scroll_hook_calls\":0,\"interaction_hook_calls\":0}\n"
        );
        let no_hooks_rep = FeelAuditReport::from_probe_jsonl(no_hooks).unwrap();
        assert!(no_hooks_rep.hitches.is_measured());
        assert!(no_hooks_rep.scroll_jumps.is_unavailable());
        assert!(no_hooks_rep.dead_interactions.is_unavailable());

        // 02-1: probe_summary with watcher_active=false or runloop_iterations=0 -> hitches Unavailable.
        let inactive_sampler = concat!(
            "{\"event\":\"probe_summary\",\"total_hitches\":0,\"max_hitch_ms\":0.0,",
            "\"body_counter_state\":\"unsupported_abi\",\"body_counter_reason\":\"none\",",
            "\"total_body_evals\":0,\"discovered_body_symbols\":0,\"scroll_jump_count\":0,",
            "\"dead_tap_count\":0,\"idle_spin_count\":0,\"idle_quiescence_checked\":false,\"idle_quiescent\":false,",
            "\"observer_active\":true,\"watcher_active\":false,\"runloop_iterations\":5,",
            "\"scroll_hook_calls\":0,\"interaction_hook_calls\":0}\n"
        );
        let inactive_rep = FeelAuditReport::from_probe_jsonl(inactive_sampler).unwrap();
        assert!(inactive_rep.hitches.is_unavailable());
        assert!(!FeelBudget::strict().evaluate(&inactive_rep).passed);
    }

    #[test]
    fn looser_collection_hitch_budget_fails_stricter_evaluation_budget() {
        // 02-2: Probe collected at 16.67ms (60Hz) with 0 hitches MUST NOT pass strict 8.33ms (120Hz)
        // evaluation because stalls between 8.33ms and 16.67ms were never recorded.
        let jsonl_60hz = concat!(
            "{\"event\":\"probe_init\",\"pid\":88,\"hitch_budget_ms\":16.67,\"idle_settle_ms\":150.0,",
            "\"body_counter_state\":\"measured\",\"discovered_body_symbols\":1,",
            "\"scanned_user_images\":1,\"skipped_shared_cache_images\":40,\"mach_arch\":\"arm64\",",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":20,",
            "\"scroll_hook_calls\":3,\"interaction_hook_calls\":1}\n",
            "{\"event\":\"probe_summary\",\"total_hitches\":0,\"max_hitch_ms\":0.0,",
            "\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
            "\"total_body_evals\":1,\"discovered_body_symbols\":1,\"scroll_jump_count\":0,",
            "\"dead_tap_count\":0,\"idle_spin_count\":0,\"idle_quiescence_checked\":true,\"idle_quiescent\":true,",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":20,",
            "\"scroll_hook_calls\":3,\"interaction_hook_calls\":1}\n"
        );
        let report = FeelAuditReport::from_probe_jsonl(jsonl_60hz).unwrap();

        let eval_strict = FeelBudget::strict().evaluate(&report);
        assert!(
            !eval_strict.passed,
            "16.67ms probe must fail strict 8.33ms budget even when other domains are clean"
        );
        assert!(eval_strict.has_violation_code("HITCH_BUDGET_MISMATCH"));
        assert!(eval_strict
            .unavailable_metrics
            .iter()
            .any(|m| m.starts_with("hitches:")));

        // Evaluating against the matching 60Hz (16.67ms) budget passes.
        let eval_60 = FeelBudget::sixty_hz().evaluate(&report);
        assert!(eval_60.passed, "violations: {:?}", eval_60.violations);
    }

    #[test]
    fn sibling_jitter_rejects_single_scroll_and_button_press_and_marks_missing_boxes_unavailable() {
        let box_at = |id: &str, y: f64| ElementBoundingBox {
            id: id.to_string(),
            x: 16.0,
            y,
            width: 120.0,
            height: 44.0,
        };

        // 02-8: Single button press & release (100 -> 104 -> 100) must NOT trigger SIBLING_JITTER.
        let button_press = vec![
            RgbaFrame::solid_rgb(8, 8, 0.0, 200, 200, 200).with_boxes(vec![box_at("Btn", 100.0)]),
            RgbaFrame::solid_rgb(8, 8, 8.33, 200, 200, 200).with_boxes(vec![box_at("Btn", 104.0)]),
            RgbaFrame::solid_rgb(8, 8, 16.66, 200, 200, 200).with_boxes(vec![box_at("Btn", 100.0)]),
        ];
        let btn_rep = analyze_frame_sequence(&button_press)
            .as_measured()
            .unwrap()
            .clone();
        assert!(btn_rep.sibling_jitters.is_empty());
        assert!(btn_rep.jitter.is_measured());

        // 02-8: Single scroll down then scroll up (200 -> 240 -> 280 -> 240 -> 200) must NOT trigger.
        let scroll_down_up = vec![
            RgbaFrame::solid_rgb(8, 8, 0.0, 200, 200, 200).with_boxes(vec![box_at("Row", 200.0)]),
            RgbaFrame::solid_rgb(8, 8, 8.33, 200, 200, 200).with_boxes(vec![box_at("Row", 240.0)]),
            RgbaFrame::solid_rgb(8, 8, 16.66, 200, 200, 200).with_boxes(vec![box_at("Row", 280.0)]),
            RgbaFrame::solid_rgb(8, 8, 24.99, 200, 200, 200).with_boxes(vec![box_at("Row", 240.0)]),
            RgbaFrame::solid_rgb(8, 8, 33.32, 200, 200, 200).with_boxes(vec![box_at("Row", 200.0)]),
        ];
        let scroll_rep = analyze_frame_sequence(&scroll_down_up)
            .as_measured()
            .unwrap()
            .clone();
        assert!(scroll_rep.sibling_jitters.is_empty());
        assert!(scroll_rep.jitter.is_measured());

        // 02-8: Raw frames without element bounding boxes must mark jitter explicitly Unavailable.
        let raw_frames = vec![
            RgbaFrame::solid_rgb(8, 8, 0.0, 50, 50, 50),
            RgbaFrame::solid_rgb(8, 8, 8.33, 50, 50, 50),
            RgbaFrame::solid_rgb(8, 8, 16.66, 50, 50, 50),
        ];
        let raw_rep = analyze_frame_sequence(&raw_frames)
            .as_measured()
            .unwrap()
            .clone();
        assert!(raw_rep.jitter.is_unavailable());
        assert!(raw_rep
            .jitter
            .unavailable_reason()
            .unwrap()
            .contains("bounding boxes"));
    }

    #[test]
    fn streaming_frame_analyzer_keeps_bounded_window_and_matches_batch() {
        // 02-6: Streaming analyzer never buffers more than 4 luma frames regardless of total length.
        let mut analyzer = FrameSequenceAnalyzer::new();
        for i in 0..30usize {
            let v = if i == 10 { 250u8 } else { 20u8 };
            let frame = RgbaFrame::solid_rgb(16, 16, i as f64 * 8.33, v, v, v);
            analyzer.push_frame(&frame);
            assert!(
                analyzer.buffered_window_len() <= 3,
                "post-push window must stay bounded <= 3, got {}",
                analyzer.buffered_window_len()
            );
        }
        let rep = analyzer.finish().as_measured().unwrap().clone();
        assert_eq!(rep.frame_count, 30);
        assert_eq!(rep.flickers.len(), 1);
        assert_eq!(rep.flickers[0].spike_start_frame, 10);
        assert_eq!(rep.flickers[0].revert_frame, 11);
        assert!(rep.jitter.is_unavailable());
    }

    #[test]
    fn dynamic_type_accessibility_xxxl_serializes_matching_probe_id() {
        // 02-12: AccessibilityXXXL must serialize as "accessibility_xxxl", not "accessibility_x_x_x_l".
        let serialized = serde_json::to_string(&DynamicTypeSize::AccessibilityXXXL).unwrap();
        assert_eq!(serialized, "\"accessibility_xxxl\"");
        let parsed: DynamicTypeSize = serde_json::from_str(&serialized).unwrap();
        assert_eq!(parsed, DynamicTypeSize::AccessibilityXXXL);

        let matrix = TraitSweepMatrix::standard((393, 852));
        let json = matrix.to_probe_protocol_json().unwrap();
        assert!(json.contains("\"accessibility_xxxl\""));
        assert!(!json.contains("accessibility_x_x_x_l"));
    }

    #[test]
    fn forged_feel_audit_report_json_cannot_bypass_probe_evidence_checks() {
        // 02-1: Hand-crafted FeelAuditReport with probe_metadata=unavailable and hitches=measured([])
        // must fail FeelBudget::evaluate with UNVERIFIED_PROBE_EVIDENCE and TELEMETRY_UNAVAILABLE.
        let forged_json = r#"{
            "probe_metadata": { "state": "unavailable", "reason": "forged" },
            "hitches": {
                "state": "measured",
                "value": { "budget_ms": 8.33, "max_hitch_ms": 0.0, "hitches": [] }
            },
            "body_evaluations": { "state": "unavailable", "reason": "none" },
            "discovered_body_symbols": [],
            "scroll_jumps": { "state": "unavailable", "reason": "none" },
            "dead_interactions": { "state": "unavailable", "reason": "none" },
            "idle_quiescence": { "state": "unavailable", "reason": "none" },
            "visual_stability": { "state": "unavailable", "reason": "none" },
            "keyboard_geometry": { "state": "unavailable", "reason": "none" },
            "trait_sweeps": []
        }"#;
        let forged: FeelAuditReport = serde_json::from_str(forged_json).unwrap();
        let eval = FeelBudget::strict().evaluate(&forged);
        assert!(!eval.passed);
        assert_eq!(eval.measured_domains, 0);
        assert!(eval.has_violation_code("UNVERIFIED_PROBE_EVIDENCE"));
        assert!(eval.has_violation_code("TELEMETRY_UNAVAILABLE"));

        // Forged probe_metadata with observer_active=false or scroll_hook_calls=0 also fails.
        let inactive_meta_json = r#"{
            "probe_metadata": {
                "state": "measured",
                "value": {
                    "pid": 123,
                    "hitch_budget_ms": 8.33,
                    "idle_settle_ms": 150.0,
                    "body_counter_state": "unsupported_abi",
                    "discovered_body_symbols": 0,
                    "scanned_user_images": 1,
                    "skipped_shared_cache_images": 10,
                    "mach_arch": "arm64",
                    "observer_active": false,
                    "watcher_active": true,
                    "runloop_iterations": 10,
                    "scroll_hook_calls": 0,
                    "interaction_hook_calls": 0
                }
            },
            "hitches": {
                "state": "measured",
                "value": { "budget_ms": 8.33, "max_hitch_ms": 0.0, "hitches": [] }
            },
            "body_evaluations": { "state": "unavailable", "reason": "none" },
            "discovered_body_symbols": [],
            "scroll_jumps": { "state": "measured", "value": [] },
            "dead_interactions": { "state": "measured", "value": [] },
            "idle_quiescence": { "state": "unavailable", "reason": "none" },
            "visual_stability": { "state": "unavailable", "reason": "none" },
            "keyboard_geometry": { "state": "unavailable", "reason": "none" },
            "trait_sweeps": []
        }"#;
        let inactive: FeelAuditReport = serde_json::from_str(inactive_meta_json).unwrap();
        let eval2 = FeelBudget::strict().evaluate(&inactive);
        assert!(!eval2.passed);
        assert_eq!(eval2.measured_domains, 0);
        assert!(eval2.has_violation_code("UNVERIFIED_PROBE_EVIDENCE"));
    }

    #[test]
    fn feel_probe_platform_validation_accepts_macos_and_ios_simulator_and_rejects_unsupported() {
        assert_eq!(validate_feel_probe_platform("macos").unwrap(), "macos");
        assert_eq!(validate_feel_probe_platform("macOS").unwrap(), "macos");
        assert_eq!(
            validate_feel_probe_platform("ios-simulator").unwrap(),
            "ios-simulator"
        );
        assert_eq!(
            validate_feel_probe_platform("iOS-Simulator").unwrap(),
            "ios-simulator"
        );
        let td = TempDir::new().unwrap();
        for unsupported in ["ios", "ios-device", "tvos"] {
            let err = compile_feel_probe_dylib_for_platform(td.path(), unsupported).unwrap_err();
            assert!(
                err.to_string().contains("XCLOOM-FEEL-PLATFORM-UNSUPPORTED"),
                "expected XCLOOM-FEEL-PLATFORM-UNSUPPORTED for {unsupported}, got: {err}"
            );
        }
    }

    #[test]
    fn monotonic_ts_ms_hitch_truncation_and_scroll_jumps_unavailable_without_scroll_hooks() {
        let probe_jsonl = concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.000,\"epoch_ms\":1763560000000,\"pid\":501,",
            "\"hitch_budget_ms\":16.67,\"idle_settle_ms\":150.0,\"body_counter_state\":\"measured\",",
            "\"discovered_body_symbols\":4,\"scanned_user_images\":2,\"skipped_shared_cache_images\":80,",
            "\"mach_arch\":\"arm64\",\"observer_active\":true,\"watcher_active\":true,",
            "\"runloop_iterations\":120,\"interaction_hook_calls\":1}\n",
            "{\"event\":\"hitch\",\"ts_ms\":1250.500,\"code\":\"MAIN_THREAD_HITCH\",\"duration_ms\":24.250,",
            "\"budget_ms\":16.670,\"sample_overhead_us\":9.100,",
            "\"frames\":[{\"address\":\"0x2000\",\"symbol\":\"_$s4Host27simulateExpensiveSqliteStepyyF\",\"image\":\"Host\"}]}\n",
            "{\"event\":\"body_eval_summary\",\"ts_ms\":2999.000,\"state\":\"measured\",\"reason\":null,",
            "\"total_evals\":3,\"discovered_body_symbols\":4,",
            "\"discovered_body_symbol_names\":[\"_$s7DemoApp11ContentViewV4bodyQrvg\"],",
            "\"per_view\":{\"ContentView\":3}}\n",
            "{\"event\":\"dead_interaction_target\",\"ts_ms\":2100.250,\"code\":\"DEAD_INTERACTION_TARGET\",",
            "\"target\":\"SubmitBtn\",\"window_ms\":305.0,\"body_evals\":0,\"scroll_or_route_events\":0,",
            "\"side_effect_signals\":0}\n",
            "{\"event\":\"idle_cpu_spin\",\"ts_ms\":2400.000,\"code\":\"IDLE_CPU_SPIN\",",
            "\"callbacks_in_window\":6,\"window_ms\":100.0,\"settle_ms\":150.0}\n",
            "{\"event\":\"trait_sweep_step\",\"ts_ms\":2500.000,\"override_id\":\"dark-large-ltr-393x852\",",
            "\"style\":\"dark\",\"dynamic_type\":\"large\",\"direction\":\"ltr\",\"width_pt\":393,\"height_pt\":852}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":3000.125,\"epoch_ms\":1763560003000,",
            "\"total_hitches\":1,\"hitches_truncated\":true,\"hitches_dropped\":12,\"ring_dropped\":5,",
            "\"max_hitch_ms\":24.250,\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
            "\"total_body_evals\":3,\"discovered_body_symbols\":4,\"dead_tap_count\":1,\"idle_spin_count\":1,",
            "\"idle_quiescence_checked\":true,\"idle_quiescent\":false,\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":120,\"interaction_hook_calls\":1}\n"
        );
        let rep = FeelAuditReport::from_probe_jsonl(probe_jsonl).unwrap();
        let meta = rep.probe_metadata.as_measured().unwrap();
        assert_eq!(meta.ts_ms, Some(0.0));
        assert_eq!(meta.epoch_ms, Some(1763560000000));
        assert_eq!(meta.summary_ts_ms, Some(3000.125));
        assert!(meta.hitches_truncated);
        assert_eq!(meta.hitches_dropped, 12);
        assert_eq!(meta.ring_dropped, 5);
        assert_eq!(meta.scroll_hook_calls, 0);

        let hitches = rep.hitches.as_measured().unwrap();
        assert_eq!(hitches.hitches.len(), 1);
        assert_eq!(hitches.hitches[0].ts_ms, Some(1250.5));
        assert!(hitches.hitches_truncated);
        assert_eq!(hitches.hitches_dropped, 12);
        assert_eq!(hitches.ring_dropped, 5);
        assert!(hitches.hitches[0].frames[0]
            .demangled_symbol
            .as_deref()
            .is_some_and(|s| s.contains("simulateExpensiveSqliteStep")));

        let (body, dropped, body_reason) = rep
            .body_evaluations
            .as_partial()
            .expect("ring_dropped > 0 must mark body_evaluations Partial");
        assert_eq!(dropped, 5);
        assert_eq!(body.dropped, 5);
        assert_eq!(body.total_evals, 3);
        assert_eq!(body.per_view.get("ContentView"), Some(&3));
        assert!(body_reason.contains("5"));

        // Scroll jumps MUST be explicitly Unavailable (never Measured(0) or Measured([])).
        assert!(rep.scroll_jumps.is_unavailable());
        assert_eq!(
            rep.scroll_jumps.unavailable_reason(),
            Some(SCROLL_JUMPS_UNAVAILABLE_REASON)
        );
        let serialized = serde_json::to_value(&rep.scroll_jumps).unwrap();
        assert_eq!(serialized["state"], "unavailable");
        assert_eq!(serialized["reason"], SCROLL_JUMPS_UNAVAILABLE_REASON);
        assert!(serialized.get("value").is_none());

        assert_eq!(
            rep.dead_interactions.as_measured().unwrap()[0].ts_ms,
            Some(2100.25)
        );
        assert_eq!(
            rep.idle_quiescence.as_measured().unwrap().spins[0].ts_ms,
            Some(2400.0)
        );
        assert_eq!(rep.trait_sweeps[0].ts_ms, Some(2500.0));

        // JSON round-trip preserves monotonic ts_ms and unavailable scroll_jumps.
        let roundtrip: FeelAuditReport =
            serde_json::from_str(&serde_json::to_string(&rep).unwrap()).unwrap();
        assert_eq!(roundtrip, rep);

        // Legacy JSONL without ts_ms still parses cleanly with ts_ms == None.
        let legacy = concat!(
            "{\"event\":\"probe_init\",\"pid\":502,\"hitch_budget_ms\":16.67,\"idle_settle_ms\":150.0,",
            "\"body_counter_state\":\"unsupported_abi\",\"discovered_body_symbols\":0,",
            "\"scanned_user_images\":1,\"skipped_shared_cache_images\":10,\"mach_arch\":\"arm64\",",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":10,",
            "\"scroll_hook_calls\":0,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"hitch\",\"code\":\"MAIN_THREAD_HITCH\",\"duration_ms\":19.0,",
            "\"budget_ms\":16.67,\"sample_overhead_us\":5.0,\"frames\":[]}\n",
            "{\"event\":\"probe_summary\",\"total_hitches\":1,\"max_hitch_ms\":19.0,",
            "\"body_counter_state\":\"unsupported_abi\",\"body_counter_reason\":null,",
            "\"total_body_evals\":0,\"discovered_body_symbols\":0,\"scroll_jump_count\":0,",
            "\"dead_tap_count\":0,\"idle_spin_count\":0,\"idle_quiescence_checked\":false,",
            "\"idle_quiescent\":false,\"observer_active\":true,\"watcher_active\":true,",
            "\"runloop_iterations\":10,\"scroll_hook_calls\":0,\"interaction_hook_calls\":0}\n"
        );
        let legacy_rep = FeelAuditReport::from_probe_jsonl(legacy).unwrap();
        assert_eq!(legacy_rep.probe_metadata.as_measured().unwrap().ts_ms, None);
        assert_eq!(
            legacy_rep.hitches.as_measured().unwrap().hitches[0].ts_ms,
            None
        );
        assert_eq!(
            legacy_rep.scroll_jumps.unavailable_reason(),
            Some(SCROLL_JUMPS_UNAVAILABLE_REASON)
        );
    }

    #[test]
    fn ring_overflow_marks_body_evaluations_partial_with_dropped_count() {
        let jsonl = concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.000,\"epoch_ms\":1763560000000,\"pid\":605,",
            "\"hitch_budget_ms\":16.670,\"idle_settle_ms\":150.000,\"body_counter_state\":\"measured\",",
            "\"discovered_body_symbols\":3,\"scanned_user_images\":1,\"skipped_shared_cache_images\":60,",
            "\"mach_arch\":\"arm64\",\"observer_active\":true,\"watcher_active\":true,",
            "\"runloop_iterations\":90,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"body_eval_summary\",\"ts_ms\":1500.000,\"state\":\"measured\",\"reason\":null,",
            "\"total_evals\":4585,\"discovered_body_symbols\":3,\"discovered_body_symbol_names\":[],",
            "\"per_view\":{\"BodyRoot\":44,\"ReviewCardView\":41,\"ReviewRowView\":4359}}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":1500.000,\"epoch_ms\":1763560001500,",
            "\"total_hitches\":0,\"hitches_truncated\":false,\"hitches_dropped\":0,\"ring_dropped\":141,",
            "\"max_hitch_ms\":0.000,\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
            "\"total_body_evals\":4585,\"discovered_body_symbols\":3,\"dead_tap_count\":0,\"idle_spin_count\":0,",
            "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":90,\"interaction_hook_calls\":0}\n"
        );
        let rep = FeelAuditReport::from_probe_jsonl(jsonl).unwrap();
        assert!(
            rep.body_evaluations.is_partial() && !rep.body_evaluations.is_measured(),
            "ring_dropped > 0 MUST mark body_evaluations Partial (never Measured): {:#?}",
            rep.body_evaluations
        );
        let (body, dropped, reason) = rep.body_evaluations.as_partial().unwrap();
        assert_eq!(dropped, 141);
        assert_eq!(body.dropped, 141);
        assert_eq!(body.total_evals, 4585);
        assert_eq!(body.per_view.get("ReviewRowView"), Some(&4359));
        assert!(reason.contains("141"), "reason={reason}");

        let serialized = serde_json::to_value(&rep.body_evaluations).unwrap();
        assert_eq!(serialized["state"], "partial");
        assert_eq!(serialized["dropped"], 141);
        assert_eq!(serialized["value"]["dropped"], 141);
        assert_eq!(serialized["value"]["total_evals"], 4585);

        let eval = FeelBudget::sixty_hz().evaluate(&rep);
        assert!(
            eval.unavailable_metrics
                .iter()
                .any(|m| m.contains("body_evaluations (partial, dropped=141)")),
            "budget evaluation must surface partial body_evaluations with dropped=141: {:#?}",
            eval.unavailable_metrics
        );
    }

    fn naive_max_in_window(sorted_ts: &[u64], window_ns: u64) -> usize {
        let mut best = 0usize;
        for i in 0..sorted_ts.len() {
            let mut count = 0usize;
            for j in i..sorted_ts.len() {
                if sorted_ts[j].saturating_sub(sorted_ts[i]) <= window_ns {
                    count += 1;
                }
            }
            best = best.max(count);
        }
        best
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_event_ring_buffer_preserves_newest_window(
            cap in 1usize..=32,
            items in prop::collection::vec(0u64..10_000, 0..=96)
        ) {
            let mut ring = EventRingBuffer::new(cap);
            for &x in &items {
                ring.push(x);
            }
            prop_assert_eq!(ring.capacity(), cap);
            prop_assert_eq!(ring.len(), items.len().min(cap));
            prop_assert_eq!(ring.dropped(), items.len().saturating_sub(cap));

            let expected_start = items.len().saturating_sub(cap);
            let collected: Vec<u64> = ring.iter().into_iter().copied().collect();
            prop_assert_eq!(collected, items[expected_start..].to_vec());
        }

        #[test]
        fn prop_sliding_window_matches_naive_and_is_monotonic(
            deltas in prop::collection::vec(0u64..50_000_000, 0..=48),
            w1 in 1u64..200_000_000,
            w2_add in 0u64..200_000_000
        ) {
            let mut ts = Vec::with_capacity(deltas.len());
            let mut acc = 0u64;
            for d in deltas {
                acc = acc.saturating_add(d);
                ts.push(acc);
            }
            let c1 = max_events_in_sliding_window(&ts, w1);
            let c2 = max_events_in_sliding_window(&ts, w1.saturating_add(w2_add));
            prop_assert_eq!(c1, naive_max_in_window(&ts, w1));
            prop_assert!(c2 >= c1);
        }

        #[test]
        fn prop_monotonic_luma_ramps_never_trigger_flicker(
            mut levels in prop::collection::vec(0u8..=255, 2..=10),
            descending in any::<bool>()
        ) {
            levels.sort_unstable();
            if descending {
                levels.reverse();
            }
            let frames: Vec<RgbaFrame> = levels
                .into_iter()
                .enumerate()
                .map(|(i, v)| RgbaFrame::solid_rgb(8, 8, i as f64 * 8.33, v, v, v))
                .collect();
            let state = analyze_frame_sequence(&frames);
            let rep = state.as_measured().expect("valid ramp must be measured");
            prop_assert!(rep.flickers.is_empty());
        }

        #[test]
        fn prop_single_frame_high_contrast_burst_always_detected(
            base in 0u8..=40,
            spike in 180u8..=255,
            prefix_len in 1usize..=4,
            suffix_len in 1usize..=4
        ) {
            let mut frames = Vec::with_capacity(prefix_len + 1 + suffix_len);
            let mut idx = 0usize;
            for _ in 0..prefix_len {
                frames.push(RgbaFrame::solid_rgb(8, 8, idx as f64 * 8.33, base, base, base));
                idx += 1;
            }
            frames.push(RgbaFrame::solid_rgb(8, 8, idx as f64 * 8.33, spike, spike, spike));
            idx += 1;
            for _ in 0..suffix_len {
                frames.push(RgbaFrame::solid_rgb(8, 8, idx as f64 * 8.33, base, base, base));
                idx += 1;
            }

            let state = analyze_frame_sequence(&frames);
            let rep = state.as_measured().expect("valid burst must be measured");
            prop_assert_eq!(rep.flickers.len(), 1);
            prop_assert_eq!(rep.flickers[0].spike_start_frame, prefix_len);
            prop_assert_eq!(rep.flickers[0].revert_frame, prefix_len + 1);
            prop_assert_eq!(rep.flickers[0].polarity, FlickerPolarity::BrightFlash);
        }
    }

    #[test]
    fn assert_zero_objc_mutation_symbols_rejects_swizzlers_and_allows_readonly_imports() {
        let safe_imports: Vec<String> = [
            "_objc_msgSend",
            "_objc_retain",
            "_objc_release",
            "_OBJC_CLASS_$_CADisplayLink",
            "_OBJC_CLASS_$_UIScrollView",
            "_CFRunLoopAddObserver",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_zero_objc_mutation_symbols(&safe_imports).expect("read-only imports must pass");

        for forbidden in FORBIDDEN_OBJC_MUTATION_SYMBOLS {
            let bad = vec!["_objc_msgSend".to_string(), format!("_{forbidden}")];
            let err = assert_zero_objc_mutation_symbols(&bad)
                .expect_err("forbidden ObjC runtime mutation symbol must fail gate");
            assert!(
                err.to_string().contains("XCLOOM-FEEL-UNSAFE-OBJC-MUTATION"),
                "unexpected error for {forbidden}: {err}"
            );
            assert!(
                !XCLOOM_FEEL_SCROLL_SENSOR_IOS_OBJC.contains(forbidden),
                "XCLOOM_FEEL_SCROLL_SENSOR_IOS_OBJC must never reference '{forbidden}'"
            );
        }
    }

    #[test]
    fn report_parses_enriched_cadisplaylink_scroll_anchor_jump_events() {
        let jsonl = concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.0,\"pid\":1234,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,\"body_counter_state\":\"unsupported_abi\",\"discovered_body_symbols\":0,\"scanned_user_images\":1,\"skipped_shared_cache_images\":10,\"mach_arch\":\"arm64\",\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":30,\"scroll_hook_calls\":42,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"scroll_anchor_jump\",\"ts_ms\":412.5,\"code\":\"SCROLL_ANCHOR_JUMP\",\"scroll_view\":\"FeedScrollView\",\"delta_pt\":96.0,\"delta_x_pt\":0.0,\"delta_y_pt\":96.0,\"previous_offset_pt\":112.0,\"current_offset_pt\":120.0,\"content_size_delta_y_pt\":96.0,\"frame_timestamp_ms\":123456.78,\"user_tracking\":false,\"animated\":false,\"reason\":\"uncompensated_content_insert\"}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":500.0,\"total_hitches\":0,\"max_hitch_ms\":0.0,\"body_counter_state\":\"unsupported_abi\",\"body_counter_reason\":null,\"total_body_evals\":0,\"discovered_body_symbols\":0,\"scroll_jump_count\":1,\"dead_tap_count\":0,\"idle_spin_count\":0,\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":30,\"scroll_hook_calls\":42,\"interaction_hook_calls\":0}\n"
        );
        let report = FeelAuditReport::from_probe_jsonl(jsonl).expect("parse enriched scroll JSONL");
        let jumps = report
            .scroll_jumps
            .as_measured()
            .expect("scroll_jumps must be Measured when scroll_hook_calls > 0");
        assert_eq!(jumps.len(), 1);
        assert_eq!(jumps[0].scroll_view, "FeedScrollView");
        assert_eq!(jumps[0].delta_y_pt, Some(96.0));
        assert_eq!(jumps[0].content_size_delta_y_pt, Some(96.0));
        assert_eq!(jumps[0].frame_timestamp_ms, Some(123456.78));
        assert_eq!(
            jumps[0].reason.as_deref(),
            Some("uncompensated_content_insert")
        );

        let eval = FeelBudget::strict().evaluate(&report);
        assert!(!eval.passed);
        assert!(eval.has_violation_code("SCROLL_ANCHOR_JUMP"));
    }

    #[test]
    fn hitch_3ms_sampled_stacks_aslr_frame_fields_and_dead_tap_occluding_view_roundtrip() {
        let jsonl = concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.0,\"pid\":900,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":2000.0,",
            "\"body_counter_state\":\"sancov_raw\",\"discovered_body_symbols\":2,\"scanned_user_images\":1,",
            "\"skipped_shared_cache_images\":64,\"mach_arch\":\"arm64\",\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":24,\"interaction_hook_calls\":1}\n",
            "{\"event\":\"hitch\",\"ts_ms\":42.0,\"code\":\"MAIN_THREAD_HITCH\",\"duration_ms\":19.5,",
            "\"budget_ms\":8.33,\"sample_overhead_us\":11.2,\"sample_count\":6,",
            "\"frames\":[{\"address\":\"0x104004120\",\"symbol\":\"_$s7RunMini14SlowLayoutViewV9busyStallyyF\",",
            "\"image\":\"RunMini\",\"image_uuid\":\"AABBCCDDEEFF00112233445566778899\",",
            "\"image_load_address\":\"0x104000000\",\"pc_offset\":16672}],",
            "\"sampled_stacks\":[{\"sample_count\":5,\"frames\":[{\"address\":\"0x104004120\",",
            "\"symbol\":\"_$s7RunMini14SlowLayoutViewV9busyStallyyF\",\"image\":\"RunMini\",",
            "\"image_uuid\":\"AABBCCDDEEFF00112233445566778899\",",
            "\"image_load_address\":\"0x104000000\",\"pc_offset\":16672}]},",
            "{\"sample_count\":1,\"frames\":[{\"address\":\"0x104004200\",\"symbol\":null,",
            "\"image\":\"RunMini\",\"image_uuid\":\"AABBCCDDEEFF00112233445566778899\",",
            "\"image_load_address\":\"0x104000000\",\"pc_offset\":16896}]}]}\n",
            "{\"event\":\"body_eval_summary\",\"ts_ms\":500.0,\"state\":\"sancov_raw\",",
            "\"reason\":\"compiler SanitizerCoverage PC counters recorded\",\"total_evals\":0,",
            "\"discovered_body_symbols\":2,\"discovered_body_symbol_names\":[],\"per_view\":{},",
            "\"sancov_counts\":[{\"image_uuid\":\"AABBCCDDEEFF00112233445566778899\",",
            "\"image_load_address\":\"0x104000000\",\"func_pc_offset\":16384,\"eval_count\":7}]}\n",
            "{\"event\":\"dead_interaction_target\",\"ts_ms\":350.0,\"code\":\"DEAD_INTERACTION_TARGET\",",
            "\"target\":\"CheckoutBtn\",\"window_ms\":301.2,\"body_evals\":0,\"scroll_or_route_events\":0,",
            "\"side_effect_signals\":0,\"hit_view_class\":\"TransparentScrimView\",",
            "\"accessibility_label\":\"Checkout\",\"occluding_view\":\"TransparentScrimView(alpha=0.00,transparent_overlay)\"}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":500.0,\"total_hitches\":1,\"max_hitch_ms\":19.5,",
            "\"body_counter_state\":\"sancov_raw\",\"body_counter_reason\":\"sancov\",",
            "\"total_body_evals\":0,\"discovered_body_symbols\":2,\"dead_tap_count\":1,\"idle_spin_count\":0,",
            "\"idle_quiescence_checked\":true,\"idle_quiescent\":true,\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":24,\"interaction_hook_calls\":1}\n"
        );

        let report = FeelReport::from_probe_jsonl(jsonl).expect("parse v2 probe JSONL");
        let meta = report.probe_metadata.as_measured().unwrap();
        assert_eq!(meta.idle_settle_ms, 2000.0);
        assert_eq!(report.sancov_counts.len(), 1);
        assert_eq!(report.sancov_counts[0].eval_count, 7);

        let hitches = report.hitches.as_measured().unwrap();
        assert_eq!(hitches.hitches[0].sample_count, Some(6));
        assert_eq!(hitches.hitches[0].sampled_stacks.len(), 2);
        assert_eq!(hitches.hitches[0].sampled_stacks[0].sample_count, 5);
        let top_frame: &SampledFrame = &hitches.hitches[0].frames[0];
        assert_eq!(
            top_frame.image_uuid.as_deref(),
            Some("AABBCCDDEEFF00112233445566778899")
        );
        assert_eq!(top_frame.image_load_address.as_deref(), Some("0x104000000"));
        assert_eq!(top_frame.pc_offset, Some(16672));
        assert!(top_frame
            .demangled_symbol
            .as_deref()
            .is_some_and(|s| s.contains("SlowLayoutView") && s.contains("busyStall")));

        let dead = &report.dead_interactions.as_measured().unwrap()[0];
        assert_eq!(dead.hit_view_class.as_deref(), Some("TransparentScrimView"));
        assert_eq!(dead.accessibility_label.as_deref(), Some("Checkout"));
        assert!(dead
            .occluding_view
            .as_deref()
            .is_some_and(|s| s.contains("TransparentScrimView")));

        let eval = FeelBudget::strict().evaluate(&report);
        assert!(!eval.passed);
        assert!(eval.has_violation_code("MAIN_THREAD_HITCH"));
        assert!(eval.has_violation_code("DEAD_INTERACTION_TARGET"));
        assert!(eval
            .violations
            .iter()
            .any(|v| v.code == "DEAD_INTERACTION_TARGET" && v.detail.contains("occluding_view")));

        let roundtrip: FeelReport =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(roundtrip, report);
    }

    #[cfg(target_os = "macos")]
    fn shared_sancov_test_bin() -> std::path::PathBuf {
        use sha2::{Digest, Sha256};
        use std::process::Command;

        static BIN_CACHE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        BIN_CACHE
            .get_or_init(|| {
                const OBJ_A_SRC: &str = r#"#include <stdint.h>
__attribute__((noinline)) int fa1(int x) { return x + 1; }
__attribute__((noinline)) int fa2(int x) { return x + 2; }
__attribute__((noinline)) int bg_worker_step(int x) { return (x * 3) + 1; }
__attribute__((noinline)) int main_ui_step(int x) { return (x * 5) + 2; }
"#;
                const OBJ_B_SRC: &str = r#"#include <stdint.h>
__attribute__((noinline)) int fb1(int x) { return x + 10; }
__attribute__((noinline)) int fb2(int x) { return x + 20; }
"#;
                const MAIN_SRC: &str = r#"#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int fa1(int x);
extern int fa2(int x);
extern int fb1(int x);
extern int fb2(int x);
extern int bg_worker_step(int x);
extern int main_ui_step(int x);

typedef struct {
    char image_uuid[36];
    uintptr_t image_load_address;
    uint64_t func_pc_offset;
    uint64_t eval_count;
} XCLoomSancovEntry;

extern size_t xcloom_sancov_snapshot(XCLoomSancovEntry *out, size_t max_entries, uint64_t *out_total_hits);
extern uint64_t xcloom_sancov_total_hits(void);
extern uint64_t xcloom_sancov_main_thread_hits(void);
extern uint64_t xcloom_sancov_last_snapshot_dropped(void);

#if defined(__aarch64__) || defined(__arm64__)
#define STRIP_PAC(addr) ((((uintptr_t)(addr)) & 0xffff800000000000ULL) != 0ULL ? (((uintptr_t)(addr)) & 0x00007fffffffffffULL) : ((uintptr_t)(addr)))
#else
#define STRIP_PAC(addr) ((uintptr_t)(addr))
#endif

static void *bg_once_worker(void *arg) {
    (void)arg;
    volatile int acc = 0;
    for (int i = 0; i < 37; i++) {
        acc += bg_worker_step(i);
    }
    (void)acc;
    return NULL;
}

static int run_pthread_mode(void) {
    uint64_t t0 = xcloom_sancov_total_hits();
    uint64_t m0 = xcloom_sancov_main_thread_hits();

    pthread_t th1;
    if (pthread_create(&th1, NULL, bg_once_worker, NULL) != 0) return 2;
    pthread_join(th1, NULL);

    uint64_t t_after_bg = xcloom_sancov_total_hits();
    uint64_t m_after_bg = xcloom_sancov_main_thread_hits();

    volatile int acc = 0;
    for (int i = 0; i < 5; i++) {
        acc += main_ui_step(i);
    }
    (void)acc;

    uint64_t t_after_main = xcloom_sancov_total_hits();
    uint64_t m_after_main = xcloom_sancov_main_thread_hits();

    printf(
        "{\"t0\":%llu,\"m0\":%llu,\"t_after_bg\":%llu,\"m_after_bg\":%llu,"
        "\"t_after_main\":%llu,\"m_after_main\":%llu}\n",
        (unsigned long long)t0,
        (unsigned long long)m0,
        (unsigned long long)t_after_bg,
        (unsigned long long)m_after_bg,
        (unsigned long long)t_after_main,
        (unsigned long long)m_after_main
    );
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "pthread") == 0) {
        return run_pthread_mode();
    }

    volatile int acc = 0;
    for (int i = 0; i < 7; i++) acc += fa2(i);
    for (int i = 0; i < 3; i++) acc += fb2(i);
    (void)acc;

    XCLoomSancovEntry entries[64];
    uint64_t total_hits = 0;
    size_t n = xcloom_sancov_snapshot(entries, 64, &total_hits);
    uint64_t dropped_full = xcloom_sancov_last_snapshot_dropped();
    uint64_t fast_total = xcloom_sancov_total_hits();
    uint64_t main_total = xcloom_sancov_main_thread_hits();

    uintptr_t p_fa1 = STRIP_PAC((const void *)&fa1);
    uintptr_t p_fa2 = STRIP_PAC((const void *)&fa2);
    uintptr_t p_fb1 = STRIP_PAC((const void *)&fb1);
    uintptr_t p_fb2 = STRIP_PAC((const void *)&fb2);
    uintptr_t p_main = STRIP_PAC((const void *)&main);

    uint64_t c_fa1 = 0, c_fa2 = 0, c_fb1 = 0, c_fb2 = 0, c_main = 0;
    for (size_t i = 0; i < n; i++) {
        uintptr_t pc = entries[i].image_load_address + (uintptr_t)entries[i].func_pc_offset;
        if (pc == p_fa1) c_fa1 += entries[i].eval_count;
        else if (pc == p_fa2) c_fa2 += entries[i].eval_count;
        else if (pc == p_fb1) c_fb1 += entries[i].eval_count;
        else if (pc == p_fb2) c_fb2 += entries[i].eval_count;
        else if (pc == p_main) c_main += entries[i].eval_count;
    }

    XCLoomSancovEntry small_entries[2];
    uint64_t trunc_total = 0;
    size_t trunc_n = xcloom_sancov_snapshot(small_entries, 2, &trunc_total);
    uint64_t trunc_dropped = xcloom_sancov_last_snapshot_dropped();

    printf(
        "{\"entries\":%zu,\"total_hits\":%llu,\"fast_total\":%llu,\"main_total\":%llu,"
        "\"dropped_full\":%llu,\"fa1\":%llu,\"fa2\":%llu,\"fb1\":%llu,\"fb2\":%llu,"
        "\"main\":%llu,\"trunc_n\":%zu,\"trunc_total\":%llu,\"trunc_dropped\":%llu}\n",
        n,
        (unsigned long long)total_hits,
        (unsigned long long)fast_total,
        (unsigned long long)main_total,
        (unsigned long long)dropped_full,
        (unsigned long long)c_fa1,
        (unsigned long long)c_fa2,
        (unsigned long long)c_fb1,
        (unsigned long long)c_fb2,
        (unsigned long long)c_main,
        trunc_n,
        (unsigned long long)trunc_total,
        (unsigned long long)trunc_dropped
    );
    return 0;
}
"#;

                let cov_flags = feel_body_coverage_clang_flags();
                let mut hasher = Sha256::new();
                hasher.update(b"xcloom-feel-sancov-test-bin-v1\0");
                hasher.update(XCLOOM_FEEL_SANCOV_BODY_RT_C.as_bytes());
                hasher.update(b"\0");
                hasher.update(OBJ_A_SRC.as_bytes());
                hasher.update(b"\0");
                hasher.update(OBJ_B_SRC.as_bytes());
                hasher.update(b"\0");
                hasher.update(MAIN_SRC.as_bytes());
                for fl in &cov_flags {
                    hasher.update(b"\0");
                    hasher.update(fl.as_bytes());
                }
                let digest: String = hasher.finalize()[..12]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let cache_dir = std::env::temp_dir().join("xcloom-feel-sancov-test-cache");
                let cached_bin = cache_dir.join(format!("sancov_shared_test_bin_{digest}"));
                if cached_bin.is_file() {
                    return cached_bin;
                }

                let td = TempDir::new().unwrap();
                let rt_obj = compile_feel_sancov_runtime_object(&td.path().join("rt"), "macos")
                    .expect("compile sancov_body_rt.o");

                let obj_a_c = td.path().join("obj_a.c");
                let obj_b_c = td.path().join("obj_b.c");
                let main_c = td.path().join("main_driver.c");
                let obj_a_o = td.path().join("obj_a.o");
                let obj_b_o = td.path().join("obj_b.o");
                let main_o = td.path().join("main_driver.o");
                let bin = td.path().join("sancov_shared_test_bin");

                std::fs::write(&obj_a_c, OBJ_A_SRC).unwrap();
                std::fs::write(&obj_b_c, OBJ_B_SRC).unwrap();
                std::fs::write(&main_c, MAIN_SRC).unwrap();

                std::thread::scope(|s| {
                    let jobs = [(&obj_a_c, &obj_a_o), (&obj_b_c, &obj_b_o), (&main_c, &main_o)];
                    let handles: Vec<_> = jobs
                        .into_iter()
                        .map(|(src, obj)| {
                            let cov = &cov_flags;
                            s.spawn(move || {
                                let mut cmd = Command::new("clang");
                                cmd.args(["-c", "-O0", "-Wall", "-Wextra", "-Werror"]);
                                for fl in cov {
                                    cmd.arg(fl);
                                }
                                let out = cmd.arg("-o").arg(obj).arg(src).output().unwrap();
                                assert!(
                                    out.status.success(),
                                    "clang -c {} failed: {}",
                                    src.display(),
                                    String::from_utf8_lossy(&out.stderr)
                                );
                            })
                        })
                        .collect();
                    for h in handles {
                        h.join().unwrap();
                    }
                });

                let link = Command::new("clang")
                    .arg("-o")
                    .arg(&bin)
                    .arg(&obj_a_o)
                    .arg(&obj_b_o)
                    .arg(&main_o)
                    .arg(&rt_obj)
                    .output()
                    .unwrap();
                assert!(
                    link.status.success(),
                    "clang link failed: {}",
                    String::from_utf8_lossy(&link.stderr)
                );

                if std::fs::create_dir_all(&cache_dir).is_ok() {
                    let stage = cache_dir.join(format!(
                        ".sancov_shared_test_bin_{digest}.{}.tmp",
                        std::process::id()
                    ));
                    if std::fs::copy(&bin, &stage).is_ok() {
                        if std::fs::rename(&stage, &cached_bin).is_ok() {
                            return cached_bin;
                        }
                        let _ = std::fs::remove_file(&stage);
                        if cached_bin.is_file() {
                            return cached_bin;
                        }
                    }
                }
                // Fallback if temp cache dir is not writable: keep TempDir alive via mem::forget.
                std::mem::forget(td);
                bin
            })
            .clone()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn multi_object_sancov_pcs_init_dedupes_image_slots_and_reports_truncation() {
        use std::process::Command;

        let bin = shared_sancov_test_bin();
        let run = Command::new(&bin).arg("multi").output().unwrap();
        assert!(
            run.status.success(),
            "sancov_shared_test_bin multi failed: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        assert_eq!(
            doc["entries"], 3,
            "expected exactly 3 non-zero entries (no orphan slots): {doc}"
        );
        assert_eq!(
            doc["total_hits"], 11,
            "expected 7 + 3 + 1 = 11 total hits: {doc}"
        );
        assert_eq!(
            doc["fast_total"], 11,
            "expected O(1) total_hits == 11: {doc}"
        );
        assert_eq!(
            doc["main_total"], 11,
            "expected O(1) main_thread_hits == 11: {doc}"
        );
        assert_eq!(
            doc["dropped_full"], 0,
            "expected 0 dropped in full snapshot: {doc}"
        );
        assert_eq!(doc["fa1"], 0, "never-called fa1 must have 0 hits: {doc}");
        assert_eq!(doc["fa2"], 7, "fa2 must have exact 7 hits: {doc}");
        assert_eq!(
            doc["fb1"], 0,
            "never-called fb1 must have 0 hits (no off-by-one shift): {doc}"
        );
        assert_eq!(doc["fb2"], 3, "fb2 must have exact 3 hits: {doc}");
        assert_eq!(doc["main"], 1, "main must have exact 1 hit: {doc}");
        assert_eq!(
            doc["trunc_n"], 2,
            "truncated snapshot cap must hold 2 entries: {doc}"
        );
        assert_eq!(
            doc["trunc_total"], 11,
            "truncated snapshot total_hits must remain 11: {doc}"
        );
        assert_eq!(
            doc["trunc_dropped"], 1,
            "truncated snapshot must report 1 dropped entry: {doc}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sancov_main_thread_hits_ignores_background_pthreads() {
        use std::process::Command;

        let bin = shared_sancov_test_bin();
        let run = Command::new(&bin).arg("pthread").output().unwrap();
        assert!(
            run.status.success(),
            "sancov_shared_test_bin pthread failed: {}",
            String::from_utf8_lossy(&run.stderr)
        );

        let doc: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        let t0 = doc["t0"].as_u64().unwrap();
        let m0 = doc["m0"].as_u64().unwrap();
        let t_after_bg = doc["t_after_bg"].as_u64().unwrap();
        let m_after_bg = doc["m_after_bg"].as_u64().unwrap();
        let t_after_main = doc["t_after_main"].as_u64().unwrap();
        let m_after_main = doc["m_after_main"].as_u64().unwrap();
        assert_eq!(
            t_after_bg - t0,
            38,
            "background pthread (1 worker entry + 37 steps) must increment total_hits by 38: {doc}"
        );
        assert_eq!(
            m_after_bg - m0,
            0,
            "background pthread calls must leave main_thread_hits unchanged: {doc}"
        );
        assert_eq!(
            t_after_main - t_after_bg,
            5,
            "main-thread calls must increment total_hits by 5: {doc}"
        );
        assert_eq!(
            m_after_main - m_after_bg,
            5,
            "main-thread calls must increment main_thread_hits by 5: {doc}"
        );
    }
}
