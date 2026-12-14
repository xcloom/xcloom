use super::*;
use tempfile::TempDir;
use xcloom_sandbox::{encode_rgba_to_png, RgbaFrame as SandboxRgbaFrame};

fn write_solid_png(path: &Path, w: u32, h: u32, r: u8, g: u8, b: u8) {
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        rgba.extend_from_slice(&[r, g, b, 255]);
    }
    let frame = SandboxRgbaFrame::new(w, h, rgba).unwrap();
    let png = encode_rgba_to_png(&frame).unwrap();
    fs::write(path, png).unwrap();
}

#[test]
fn inspect_report_fails_nonzero_and_mcp_error_on_missing_invalid_or_failed_report() {
    // 02-5: Missing file -> CLI Err & MCP Err (isError=true).
    let td = TempDir::new().unwrap();
    let missing = td.path().join("missing.jsonl");
    assert!(run_feel_sub(
        FeelSub::InspectReport {
            report_json: missing.clone(),
            sixty_hz: false,
            dsym: Vec::new(),
        },
        true,
    )
    .is_err());
    let mcp_missing = run_mcp_feel(&json!({
        "action": "inspect_report",
        "report_path": missing,
    }))
    .unwrap_err();
    let missing_json: Value = serde_json::from_str(&mcp_missing.to_string()).unwrap();
    assert_eq!(missing_json["ok"], false);
    assert_eq!(missing_json["evaluation"]["passed"], false);

    // 02-5: Invalid JSONL -> CLI Err & MCP Err.
    let invalid = td.path().join("bad.jsonl");
    fs::write(&invalid, "not-valid-json\n").unwrap();
    assert!(run_feel_sub(
        FeelSub::InspectReport {
            report_json: invalid.clone(),
            sixty_hz: false,
            dsym: Vec::new(),
        },
        false,
    )
    .is_err());
    assert!(run_mcp_feel(&json!({
        "action": "inspect_report",
        "report_path": invalid,
    }))
    .is_err());

    // 02-5: Valid JSONL that fails budget (probe_init only) -> CLI Err & MCP Err.
    let init_only = td.path().join("init_only.jsonl");
    fs::write(
        &init_only,
        "{\"event\":\"probe_init\",\"pid\":1,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,\"body_counter_state\":\"unsupported_abi\",\"discovered_body_symbols\":0,\"scanned_user_images\":1,\"skipped_shared_cache_images\":10,\"mach_arch\":\"arm64\"}\n",
    )
    .unwrap();
    assert!(run_feel_sub(
        FeelSub::InspectReport {
            report_json: init_only.clone(),
            sixty_hz: false,
            dsym: Vec::new(),
        },
        false,
    )
    .is_err());
    assert!(run_mcp_feel(&json!({
        "action": "inspect_report",
        "report_path": init_only,
    }))
    .is_err());

    // Passing report -> CLI Ok & MCP Ok.
    let clean = td.path().join("clean.jsonl");
    fs::write(
        &clean,
        concat!(
            "{\"event\":\"probe_init\",\"pid\":2,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,",
            "\"body_counter_state\":\"measured\",\"discovered_body_symbols\":1,",
            "\"scanned_user_images\":1,\"skipped_shared_cache_images\":10,\"mach_arch\":\"arm64\",",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":10,",
            "\"scroll_hook_calls\":2,\"interaction_hook_calls\":1}\n",
            "{\"event\":\"probe_summary\",\"total_hitches\":0,\"max_hitch_ms\":0.0,",
            "\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
            "\"total_body_evals\":1,\"discovered_body_symbols\":1,\"scroll_jump_count\":0,",
            "\"dead_tap_count\":0,\"idle_spin_count\":0,\"idle_quiescence_checked\":true,\"idle_quiescent\":true,",
            "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":10,",
            "\"scroll_hook_calls\":2,\"interaction_hook_calls\":1}\n"
        ),
    )
    .unwrap();
    assert!(run_feel_sub(
        FeelSub::InspectReport {
            report_json: clean.clone(),
            sixty_hz: false,
            dsym: Vec::new(),
        },
        false,
    )
    .is_ok());
    let ok_out: Value = serde_json::from_str(
        &run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": clean,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ok_out["ok"], true);
    assert_eq!(ok_out["evaluation"]["passed"], true);
}

#[test]
fn audit_frames_fails_on_any_corrupt_png_instead_of_dropping_it() {
    // 02-6: 3 valid PNGs + 1 corrupt PNG (where the flicker frame was corrupt) MUST fail,
    // never silently drop the corrupt frame and report flickers=0 stable=true.
    let td = TempDir::new().unwrap();
    let dir = td.path().join("frames_corrupt");
    fs::create_dir_all(&dir).unwrap();
    write_solid_png(&dir.join("frame-0.png"), 12, 12, 20, 20, 20);
    fs::write(dir.join("frame-1.png"), b"not-a-valid-png").unwrap();
    write_solid_png(&dir.join("frame-2.png"), 12, 12, 20, 20, 20);
    write_solid_png(&dir.join("frame-3.png"), 12, 12, 20, 20, 20);

    assert!(run_feel_sub(
        FeelSub::AuditFrames {
            frames_dir: dir.clone(),
            fps: 120,
        },
        false,
    )
    .is_err());

    let err = run_mcp_feel(&json!({
        "action": "audit_frames",
        "frames_dir": dir,
        "fps": 120,
    }))
    .unwrap_err();
    let payload: Value = serde_json::from_str(&err.to_string()).unwrap();
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["stable"], false);
    assert_eq!(payload["visual_stability"]["state"], "unavailable");
    assert!(!payload["decode_errors"].as_array().unwrap().is_empty());
}

#[test]
fn audit_frames_sorts_unpadded_ffmpeg_names_naturally_and_marks_jitter_unavailable() {
    // 02-7 & 02-8: Unpadded frame-0..frame-11 monotonic ramp must sort naturally
    // (frame-2 < frame-10) so it produces 0 false flickers, and jitter must be Unavailable.
    let td = TempDir::new().unwrap();
    let dir = td.path().join("frames_natural");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..12u8 {
        let v = i * 22; // monotonic ramp 0..242
        write_solid_png(&dir.join(format!("frame-{i}.png")), 12, 12, v, v, v);
    }

    let res: Value = serde_json::from_str(
        &run_mcp_feel(&json!({
            "action": "audit_frames",
            "frames_dir": dir,
            "fps": 120,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["valid_png_count"], 12);
    assert_eq!(res["flicker_count"], 0);
    assert_eq!(res["jitter"]["state"], "unavailable");
    assert_eq!(
        res["visual_stability"]["value"]["jitter"]["state"],
        "unavailable"
    );
}

#[test]
fn audit_frames_returns_ok_false_and_error_when_flicker_detected() {
    let td = TempDir::new().unwrap();
    let dir = td.path().join("frames_flicker");
    fs::create_dir_all(&dir).unwrap();
    // Alternating black/white frames produce severe flicker instability.
    write_solid_png(&dir.join("frame-0.png"), 12, 12, 10, 10, 10);
    write_solid_png(&dir.join("frame-1.png"), 12, 12, 245, 245, 245);
    write_solid_png(&dir.join("frame-2.png"), 12, 12, 10, 10, 10);
    write_solid_png(&dir.join("frame-3.png"), 12, 12, 245, 245, 245);

    let (rep, err_opt) = execute_audit_frames(&dir, 120).unwrap();
    assert_eq!(rep["ok"], false, "flicker must set ok=false: {rep}");
    assert_eq!(rep["flicker_stable"], false);
    let Some(AuditFramesFailure::Unstable(reason)) = &err_opt else {
        panic!("flicker must return an instability reason: {err_opt:?}");
    };
    assert!(
        reason.contains("overall stability: ") && !reason.contains("Some("),
        "{reason}"
    );
    assert!(run_feel_sub(
        FeelSub::AuditFrames {
            frames_dir: dir.clone(),
            fps: 120,
        },
        false,
    )
    .is_err());
    assert!(run_mcp_feel(&json!({
        "action": "audit_frames",
        "frames_dir": dir,
        "fps": 120,
    }))
    .is_err());
}

#[test]
fn mcp_feel_rejects_out_of_range_u32_arguments() {
    // 02-10: width=4294967689 (2^32 + 393) must fail u32::try_from instead of truncating to 393.
    let err = run_mcp_feel(&json!({
        "action": "trait_matrix",
        "width": 4_294_967_689u64,
        "height": 852,
    }))
    .unwrap_err();
    assert!(
        err.to_string().contains("u32"),
        "expected u32 range error, got: {err}"
    );

    assert!(run_mcp_feel(&json!({
        "action": "trait_matrix",
        "width": 393,
        "height": -1,
    }))
    .is_err());
}

#[test]
fn trait_matrix_cli_text_formats_viewport_dimensions_and_accessibility_xxxl() {
    // 02-12: Text formatting must print (393x852) and accessibility_xxxl (never nullxnull or accessibility_x_x_x_l).
    let report = execute_trait_matrix(393, 852).unwrap();
    let text = format_trait_matrix_text(&report, 393, 852);
    assert!(text.contains("(393x852)"), "got:\n{text}");
    assert!(!text.contains("null"), "got:\n{text}");
    assert!(text.contains("accessibility_xxxl"), "got:\n{text}");
    assert!(!text.contains("accessibility_x_x_x_l"), "got:\n{text}");
}

#[test]
fn inspect_report_rejects_forged_feel_audit_report_json_cli_and_mcp() {
    // Finding #1 (02-1): Hand-crafted FeelAuditReport JSON with probe_metadata=unavailable,
    // hitches=measured([]), and forged passed=true must fail BOTH CLI and MCP.
    let td = TempDir::new().unwrap();
    let forged_path = td.path().join("forged.json");
    let forged = json!({
        "probe_metadata": { "state": "unavailable", "reason": "not run" },
        "hitches": {
            "state": "measured",
            "value": { "budget_ms": 8.33, "max_hitch_ms": 0.0, "hitches": [] }
        },
        "body_evaluations": { "state": "unavailable", "reason": "not run" },
        "discovered_body_symbols": [],
        "scroll_jumps": { "state": "unavailable", "reason": "not run" },
        "dead_interactions": { "state": "unavailable", "reason": "not run" },
        "idle_quiescence": { "state": "unavailable", "reason": "not run" },
        "visual_stability": { "state": "unavailable", "reason": "not run" },
        "keyboard_geometry": { "state": "unavailable", "reason": "not run" },
        "trait_sweeps": [],
        "passed": true
    });
    fs::write(&forged_path, serde_json::to_vec_pretty(&forged).unwrap()).unwrap();

    assert!(
        run_feel_sub(
            FeelSub::InspectReport {
                report_json: forged_path.clone(),
                sixty_hz: false,
                dsym: Vec::new(),
            },
            true,
        )
        .is_err(),
        "CLI inspect-report must fail on forged FeelAuditReport JSON"
    );

    let mcp_err = run_mcp_feel(&json!({
        "action": "inspect_report",
        "report_path": forged_path,
    }))
    .expect_err("MCP xcloom_feel(inspect_report) must return Err on forged FeelAuditReport JSON");
    let payload: Value = serde_json::from_str(&mcp_err.to_string()).unwrap();
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["evaluation"]["passed"], false);
    assert_eq!(payload["evaluation"]["measured_domains"], 0);
    assert!(
        payload["evaluation"]["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["code"] == "UNVERIFIED_PROBE_EVIDENCE"),
        "expected UNVERIFIED_PROBE_EVIDENCE violation, got: {payload}"
    );

    // Forged FeelAuditReport JSON claiming hitch_budget_ms=16.67 in probe_metadata while
    // self-reporting budget_ms=8.33 in hitches must fail strict 120Hz with HITCH_BUDGET_MISMATCH.
    let loose_meta_path = td.path().join("loose_meta.json");
    let loose_meta = json!({
        "probe_metadata": {
            "state": "measured",
            "value": {
                "pid": 99,
                "hitch_budget_ms": 16.67,
                "idle_settle_ms": 150.0,
                "body_counter_state": "unsupported_abi",
                "discovered_body_symbols": 0,
                "scanned_user_images": 1,
                "skipped_shared_cache_images": 10,
                "mach_arch": "arm64",
                "observer_active": true,
                "watcher_active": true,
                "runloop_iterations": 12,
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
        "scroll_jumps": { "state": "unavailable", "reason": "none" },
        "dead_interactions": { "state": "unavailable", "reason": "none" },
        "idle_quiescence": { "state": "unavailable", "reason": "none" },
        "visual_stability": { "state": "unavailable", "reason": "none" },
        "keyboard_geometry": { "state": "unavailable", "reason": "none" },
        "trait_sweeps": [],
        "passed": true
    });
    fs::write(
        &loose_meta_path,
        serde_json::to_vec_pretty(&loose_meta).unwrap(),
    )
    .unwrap();
    let loose_err = run_mcp_feel(&json!({
        "action": "inspect_report",
        "report_path": loose_meta_path,
    }))
    .expect_err("loose probe_metadata.hitch_budget_ms must fail strict 120Hz budget");
    let loose_payload: Value = serde_json::from_str(&loose_err.to_string()).unwrap();
    assert_eq!(loose_payload["evaluation"]["passed"], false);
    assert!(
        loose_payload["evaluation"]["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["code"] == "HITCH_BUDGET_MISMATCH"),
        "expected HITCH_BUDGET_MISMATCH, got: {loose_payload}"
    );
}

#[test]
fn audit_frames_reports_null_stable_and_flicker_only_scope_when_jitter_unavailable() {
    // Finding #3: Raw PNG audit has no element bounding boxes (jitter=unavailable),
    // so clean frames must report stable=null, flicker_stable=true, stable_scope="flicker_only".
    let td = TempDir::new().unwrap();
    let dir = td.path().join("clean_frames");
    fs::create_dir_all(&dir).unwrap();
    write_solid_png(&dir.join("frame-0.png"), 12, 12, 40, 40, 40);
    write_solid_png(&dir.join("frame-1.png"), 12, 12, 40, 40, 40);
    write_solid_png(&dir.join("frame-2.png"), 12, 12, 40, 40, 40);

    let res: Value = serde_json::from_str(
        &run_mcp_feel(&json!({
            "action": "audit_frames",
            "frames_dir": dir,
            "fps": 120,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["flicker_count"], 0);
    assert!(
        res["stable"].is_null(),
        "expected stable=null when jitter unavailable, got: {res}"
    );
    assert_eq!(res["flicker_stable"], true);
    assert_eq!(res["stable_scope"], "flicker_only");
    assert_eq!(res["jitter_state"], "unavailable");
}

#[test]
fn build_probe_rejects_unsupported_platforms_cli_and_mcp() {
    // Requesting ios, ios-device, or unknown platforms must fail immediately with
    // XCLOOM-FEEL-PLATFORM-UNSUPPORTED on both CLI and MCP without writing a dylib.
    use clap::Parser;
    let td = TempDir::new().unwrap();
    let out = td.path().join("probe.dylib");
    let parsed = crate::Cli::try_parse_from([
        "xcloom",
        "feel",
        "build-probe",
        "--out",
        out.to_str().unwrap(),
        "--platform",
        "ios-simulator",
        "--json",
    ])
    .expect("CLI must accept --platform ios-simulator");
    assert!(parsed.json);

    for platform in ["ios", "ios-device", "tvos"] {
        let cli_err = run_feel_sub(
            FeelSub::BuildProbe {
                out: out.clone(),
                platform: platform.to_string(),
            },
            true,
        )
        .expect_err("CLI build-probe must reject unsupported platform");
        assert!(
            cli_err
                .to_string()
                .contains("XCLOOM-FEEL-PLATFORM-UNSUPPORTED"),
            "expected XCLOOM-FEEL-PLATFORM-UNSUPPORTED for CLI {platform}, got: {cli_err}"
        );
        assert!(
            !out.exists(),
            "unsupported CLI platform must not write a dylib"
        );

        let mcp_err = run_mcp_feel(&json!({
            "action": "build_probe",
            "out": out,
            "platform": platform,
        }))
        .expect_err("MCP build_probe must reject unsupported platform");
        assert!(
            mcp_err
                .to_string()
                .contains("XCLOOM-FEEL-PLATFORM-UNSUPPORTED"),
            "expected XCLOOM-FEEL-PLATFORM-UNSUPPORTED for MCP {platform}, got: {mcp_err}"
        );
        assert!(
            !out.exists(),
            "unsupported MCP platform must not write a dylib"
        );
    }
}

#[test]
fn inspect_report_cli_and_mcp_report_scroll_jumps_unavailable_with_hitch_ts_ms_and_body_counts() {
    let td = TempDir::new().unwrap();
    let clean_probe = td.path().join("hitch_core_clean.jsonl");
    fs::write(
        &clean_probe,
        concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.000,\"epoch_ms\":1763560000000,\"pid\":303,",
            "\"hitch_budget_ms\":16.670,\"idle_settle_ms\":150.000,\"body_counter_state\":\"measured\",",
            "\"discovered_body_symbols\":2,\"scanned_user_images\":1,\"skipped_shared_cache_images\":40,",
            "\"mach_arch\":\"arm64\",\"observer_active\":true,\"watcher_active\":true,",
            "\"runloop_iterations\":64,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"body_eval_summary\",\"ts_ms\":1200.500,\"state\":\"measured\",\"reason\":null,",
            "\"total_evals\":2,\"discovered_body_symbols\":2,",
            "\"discovered_body_symbol_names\":[\"_$s7DemoApp11ContentViewV4bodyQrvg\"],",
            "\"per_view\":{\"ContentView\":2}}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":1200.500,\"epoch_ms\":1763560001200,",
            "\"total_hitches\":0,\"hitches_truncated\":false,\"hitches_dropped\":0,\"ring_dropped\":0,",
            "\"max_hitch_ms\":0.000,\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
            "\"total_body_evals\":2,\"discovered_body_symbols\":2,\"dead_tap_count\":0,\"idle_spin_count\":0,",
            "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":64,\"interaction_hook_calls\":0}\n"
        ),
    )
    .unwrap();

    let (cli_json, cli_err) = execute_inspect_report(&clean_probe, true, &[]).unwrap();
    assert!(
        cli_err.is_none(),
        "clean probe should pass 60Hz budget: {cli_err:?}"
    );
    let mcp_json: Value = serde_json::from_str(
        &run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": clean_probe,
            "sixty_hz": true,
        }))
        .unwrap(),
    )
    .unwrap();

    for (label, payload) in [("CLI", &cli_json), ("MCP", &mcp_json)] {
        assert_eq!(payload["ok"], true, "{label} ok");
        assert_eq!(
            payload["report"]["probe_metadata"]["value"]["ts_ms"], 0.0,
            "{label} init ts_ms"
        );
        assert_eq!(
            payload["report"]["probe_metadata"]["value"]["summary_ts_ms"], 1200.5,
            "{label} summary ts_ms"
        );
        assert_eq!(
            payload["report"]["hitches"]["state"], "measured",
            "{label} hitches measured"
        );
        assert_eq!(
            payload["report"]["body_evaluations"]["state"], "measured",
            "{label} body measured"
        );
        assert_eq!(
            payload["report"]["body_evaluations"]["value"]["total_evals"], 2,
            "{label} total_evals"
        );
        assert_eq!(
            payload["report"]["body_evaluations"]["value"]["per_view"]["ContentView"], 2,
            "{label} per_view"
        );
        assert_eq!(
            payload["report"]["scroll_jumps"]["state"], "unavailable",
            "{label} scroll_jumps must be unavailable"
        );
        assert_eq!(
            payload["report"]["scroll_jumps"]["reason"],
            xcloom_feel::SCROLL_JUMPS_UNAVAILABLE_REASON,
            "{label} scroll_jumps reason"
        );
        assert!(
            payload["report"]["scroll_jumps"].get("value").is_none(),
            "{label} scroll_jumps must never fabricate a numeric 0 or empty array value"
        );
        let unavail_list = payload["evaluation"]["unavailable_metrics"]
            .as_array()
            .unwrap();
        assert!(
            unavail_list.iter().any(|v| v.as_str().is_some_and(|s| {
                s.contains("scroll_jumps")
                    && s.contains(xcloom_feel::SCROLL_JUMPS_UNAVAILABLE_REASON)
            })),
            "{label} evaluation.unavailable_metrics must list scroll_jumps: {unavail_list:?}"
        );
    }

    // Also verify hitch stack frames + monotonic ts_ms surface on BOTH CLI and MCP when a hitch occurs.
    let hitch_probe = td.path().join("hitch_core_stall.jsonl");
    fs::write(
        &hitch_probe,
        concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.000,\"epoch_ms\":1763560000000,\"pid\":304,",
            "\"hitch_budget_ms\":16.670,\"idle_settle_ms\":150.000,\"body_counter_state\":\"measured\",",
            "\"discovered_body_symbols\":1,\"scanned_user_images\":1,\"skipped_shared_cache_images\":40,",
            "\"mach_arch\":\"arm64\",\"observer_active\":true,\"watcher_active\":true,",
            "\"runloop_iterations\":32,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"hitch\",\"ts_ms\":412.250,\"code\":\"MAIN_THREAD_HITCH\",\"duration_ms\":38.500,",
            "\"budget_ms\":16.670,\"sample_overhead_us\":7.500,",
            "\"frames\":[{\"address\":\"0x4000\",\"symbol\":\"_$s4Host27simulateExpensiveSqliteStepyyF\",\"image\":\"Host\"}]}\n",
            "{\"event\":\"body_eval_summary\",\"ts_ms\":900.000,\"state\":\"measured\",\"reason\":null,",
            "\"total_evals\":1,\"discovered_body_symbols\":1,\"discovered_body_symbol_names\":[],",
            "\"per_view\":{\"FeedView\":1}}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":900.000,\"epoch_ms\":1763560000900,",
            "\"total_hitches\":1,\"hitches_truncated\":false,\"hitches_dropped\":0,\"ring_dropped\":0,",
            "\"max_hitch_ms\":38.500,\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
            "\"total_body_evals\":1,\"discovered_body_symbols\":1,\"dead_tap_count\":0,\"idle_spin_count\":0,",
            "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":32,\"interaction_hook_calls\":0}\n"
        ),
    )
    .unwrap();

    let (cli_hitch, cli_hitch_err) = execute_inspect_report(&hitch_probe, true, &[]).unwrap();
    assert!(cli_hitch_err.is_some());
    let mcp_hitch_err = run_mcp_feel(&json!({
        "action": "inspect_report",
        "report_path": hitch_probe,
        "sixty_hz": true,
    }))
    .unwrap_err();
    let mcp_hitch: Value = serde_json::from_str(&mcp_hitch_err.to_string()).unwrap();

    for (label, payload) in [("CLI", &cli_hitch), ("MCP", &mcp_hitch)] {
        assert_eq!(payload["ok"], false, "{label}");
        assert_eq!(
            payload["report"]["scroll_jumps"]["state"], "unavailable",
            "{label}"
        );
        assert_eq!(
            payload["report"]["scroll_jumps"]["reason"],
            xcloom_feel::SCROLL_JUMPS_UNAVAILABLE_REASON,
            "{label}"
        );
        let h0 = &payload["report"]["hitches"]["value"]["hitches"][0];
        assert_eq!(h0["ts_ms"], 412.25, "{label} hitch ts_ms");
        assert!(
            h0["frames"][0]["demangled_symbol"]
                .as_str()
                .is_some_and(|s| s.contains("simulateExpensiveSqliteStep")),
            "{label} demangled frame: {h0}"
        );
    }
}

#[test]
fn build_sancov_rt_and_inspect_report_dsym_cli_wiring() {
    use clap::Parser;

    let td = TempDir::new().unwrap();
    let report_p = td.path().join("probe.jsonl");
    let missing_dsym = td.path().join("Missing.dSYM");
    let parsed = crate::Cli::try_parse_from([
        "xcloom",
        "feel",
        "inspect-report",
        report_p.to_str().unwrap(),
        "--dsym",
        missing_dsym.to_str().unwrap(),
        "--json",
    ])
    .expect("CLI must accept feel inspect-report --dsym");
    assert!(parsed.json);

    let err = execute_inspect_report(&report_p, false, &[missing_dsym]).unwrap_err();
    assert!(
        err.to_string().contains("--dsym path does not exist"),
        "missing --dsym must fail explicitly, got: {err}"
    );

    let flags_rep = execute_build_sancov_rt(None, "ios-simulator", true).unwrap();
    assert_eq!(flags_rep["ok"], true);
    assert_eq!(flags_rep["platform"], "ios-simulator");
    assert_eq!(
        flags_rep["swift_flags"],
        json!(feel_body_coverage_swift_flags())
    );
    assert_eq!(
        flags_rep["clang_flags"],
        json!(feel_body_coverage_clang_flags())
    );

    let mcp_flags: Value = serde_json::from_str(
        &run_mcp_feel(&json!({
            "action": "build_sancov_rt",
            "platform": "macos",
            "print_flags": true,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(mcp_flags["ok"], true);
    assert_eq!(
        mcp_flags["swift_flags"],
        json!(feel_body_coverage_swift_flags())
    );

    #[cfg(target_os = "macos")]
    {
        let obj_out = td.path().join("xcloom_sancov_body_rt.o");
        let built = execute_build_sancov_rt(Some(&obj_out), "macos", false).unwrap();
        assert_eq!(built["ok"], true);
        assert!(obj_out.is_file());
        assert!(built["bytes"].as_u64().unwrap_or(0) > 0);
    }
}

// T1: compiles the real ios-simulator feel probe with clang.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn build_probe_ios_simulator_includes_scroll_sensor_and_exports_sweep_pause_hook() {
    let td = TempDir::new().unwrap();
    let out = td.path().join("libXCLoomFeelProbe.dylib");
    let rep = execute_build_probe(&out, "ios-simulator").unwrap();
    assert_eq!(rep["ok"], true);
    assert_eq!(rep["platform"], "ios-simulator");
    assert_eq!(rep["scroll_sensor_enabled"], true);
    assert_eq!(
        rep["source_sha256"].as_str(),
        Some(probe_ios_simulator_source_sha256().as_str())
    );
    assert_eq!(rep["macho_platform_id"], 7);

    let nm_out = std::process::Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&out)
        .output()
        .expect("nm -gU on compiled ios-simulator feel probe");
    assert!(nm_out.status.success());
    let syms = String::from_utf8_lossy(&nm_out.stdout);
    assert!(
        syms.contains("xcloom_feel_set_sweep_paused"),
        "ios-simulator feel probe must export xcloom_feel_set_sweep_paused; got:\n{syms}"
    );
    assert!(
        syms.contains("xcloom_feel_is_sweep_paused"),
        "ios-simulator feel probe must export xcloom_feel_is_sweep_paused; got:\n{syms}"
    );
    // Verify scroll_sensor.m was compiled & linked (UIKit/QuartzCore linked).
    let otool_l = std::process::Command::new("/usr/bin/otool")
        .args(["-L"])
        .arg(&out)
        .output()
        .expect("otool -L on compiled ios-simulator feel probe");
    assert!(otool_l.status.success());
    let libs = String::from_utf8_lossy(&otool_l.stdout);
    assert!(
        libs.contains("UIKit") && libs.contains("QuartzCore"),
        "ios-simulator feel probe must link UIKit & QuartzCore from scroll_sensor.m; got:\n{libs}"
    );
}
