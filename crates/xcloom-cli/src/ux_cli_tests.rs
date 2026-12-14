use super::*;
use serde_json::json;

#[test]
fn mcp_ux_rejects_unknown_keys_and_wrong_types() {
    let err = parse_mcp_ux_explore_options(&json!({
        "action": "explore",
        "bundle_id": "com.example.App",
        "bogus_key": true
    }))
    .unwrap_err();
    assert!(err.to_string().contains("invalid xcloom_ux parameters"));

    let err = parse_mcp_ux_explore_options(&json!({
        "action": "explore",
        "bundle_id": "com.example.App",
        "max_depth": "5"
    }))
    .unwrap_err();
    assert!(err.to_string().contains("invalid xcloom_ux parameters"));

    let err = parse_mcp_ux_explore_options(&json!({
        "action": "explore",
        "bundle_id": "com.example.App",
        "check_variants": "dark"
    }))
    .unwrap_err();
    assert!(err.to_string().contains("invalid xcloom_ux parameters"));

    let err = parse_mcp_ux_explore_options(&json!({
        "action": "explore",
        "bundle_id": "com.example.App",
        "out_dir": "../escape"
    }))
    .unwrap_err();
    assert!(err.to_string().contains(".."));

    let opts = parse_mcp_ux_explore_options(&json!({
        "action": "explore",
        "bundle_id": "com.example.App",
        "max_depth": 2,
        "check_variants": ["dark", "ax-xxxl"],
        "out_dir": "./out/ux"
    }))
    .unwrap();
    assert_eq!(opts.max_depth, 2);
    assert_eq!(
        opts.check_variants,
        vec![UxVariantKind::Dark, UxVariantKind::AxXxxl]
    );
}

#[test]
fn mcp_ux_report_and_verify_pack_strict_parsing_rejects_unknown_keys_wrong_types_and_bad_ext() {
    // Valid report payload parses cleanly through request dispatcher.
    let req = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "out_dir": "./ux-report",
        "inline_images": true,
        "repro_pack": "./ux-report/demo.uxpack.tar.gz"
    }))
    .unwrap();
    match req {
        McpUxRequest::Report(opts) => {
            assert_eq!(opts.graph_path, PathBuf::from("./ux-explore/ux-graph.json"));
            assert_eq!(opts.out_dir, PathBuf::from("./ux-report"));
            assert!(opts.inline_images);
            assert_eq!(
                opts.repro_pack,
                Some(PathBuf::from("./ux-report/demo.uxpack.tar.gz"))
            );
        }
        _ => panic!("expected Report request"),
    }

    // `inline_images: null` defaults cleanly to false.
    let req_null = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "inline_images": null
    }))
    .unwrap();
    match req_null {
        McpUxRequest::Report(opts) => assert!(!opts.inline_images),
        _ => panic!("expected Report request"),
    }

    // `.xclr` repro pack extension must be rejected (reserved for encrypted `xcloom repro` capsules).
    let err = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "repro_pack": "./ux-report/demo.xclr"
    }))
    .unwrap_err();
    assert!(err.to_string().contains(".tar.gz or .tgz"));

    // Unknown key (and explore-only keys) rejected strictly on action: "report".
    let err = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "bogus_key": 1
    }))
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("invalid xcloom_ux report parameters"));

    let err = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "max_depth": 3
    }))
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("invalid xcloom_ux report parameters"));

    // Wrong type for inline_images (string instead of bool) rejected strictly.
    let err = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "inline_images": "true"
    }))
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("invalid xcloom_ux report parameters"));

    // Missing required graph_path rejected strictly.
    let err = parse_mcp_ux_request(&json!({
        "action": "report",
        "out_dir": "./ux-report"
    }))
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("invalid xcloom_ux report parameters"));

    // Path traversal in out_dir or repro_pack rejected strictly.
    let err = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "out_dir": "../escape"
    }))
    .unwrap_err();
    assert!(err.to_string().contains(".."));

    let err = parse_mcp_ux_request(&json!({
        "action": "report",
        "graph_path": "./ux-explore/ux-graph.json",
        "repro_pack": "../escape.tar.gz"
    }))
    .unwrap_err();
    assert!(err.to_string().contains(".."));

    // Valid `verify_pack` payload parses cleanly.
    let req_vp = parse_mcp_ux_request(&json!({
        "action": "verify_pack",
        "pack_path": "./ux-report/demo.uxpack.tar.gz"
    }))
    .unwrap();
    match req_vp {
        McpUxRequest::VerifyPack(p) => {
            assert_eq!(p, PathBuf::from("./ux-report/demo.uxpack.tar.gz"));
        }
        _ => panic!("expected VerifyPack request"),
    }

    // `verify_pack` rejects unknown keys, wrong types, and empty pack_path.
    assert!(parse_mcp_ux_request(&json!({
        "action": "verify_pack",
        "pack_path": "./demo.tar.gz",
        "extra": true
    }))
    .unwrap_err()
    .to_string()
    .contains("invalid xcloom_ux verify_pack parameters"));

    assert!(parse_mcp_ux_request(&json!({
        "action": "verify_pack",
        "pack_path": 123
    }))
    .unwrap_err()
    .to_string()
    .contains("invalid xcloom_ux verify_pack parameters"));

    assert!(parse_mcp_ux_request(&json!({
        "action": "verify_pack",
        "pack_path": "   "
    }))
    .unwrap_err()
    .to_string()
    .contains("pack_path must not be empty"));

    // Unknown action rejected strictly.
    let err = parse_mcp_ux_request(&json!({
        "action": "bogus"
    }))
    .unwrap_err();
    assert!(err.to_string().contains("unknown xcloom_ux action"));
}

#[test]
fn mcp_ux_session_actions_enforce_deny_unknown_fields_and_input_validation() {
    // Valid session_start
    match parse_mcp_ux_request(&json!({
        "action": "session_start",
        "session_dir": "./my-session",
        "bundle_id": "com.example.App",
        "settle_ms": 1200
    }))
    .unwrap()
    {
        McpUxRequest::SessionStart(opts) => {
            assert_eq!(opts.session_dir, PathBuf::from("./my-session"));
            assert_eq!(opts.bundle_id.as_deref(), Some("com.example.App"));
            assert_eq!(opts.settle_ms, 1200);
        }
        _ => panic!("expected SessionStart"),
    }

    // Valid session_step variants
    match parse_mcp_ux_request(&json!({
        "action": "session_step",
        "session_dir": "./my-session",
        "step_action": "tap",
        "target": "@e2"
    }))
    .unwrap()
    {
        McpUxRequest::SessionStep { step_action, .. } => {
            assert_eq!(
                step_action,
                UxSessionStepAction::Tap {
                    target: "@e2".to_string()
                }
            );
        }
        _ => panic!("expected SessionStep"),
    }
    match parse_mcp_ux_request(&json!({
        "action": "session_step",
        "session_dir": "./my-session",
        "step_action": "swipe",
        "direction": "up",
        "distance": 320.0
    }))
    .unwrap()
    {
        McpUxRequest::SessionStep { step_action, .. } => {
            assert_eq!(
                step_action,
                UxSessionStepAction::Swipe {
                    direction: "up".to_string(),
                    distance: 320.0
                }
            );
        }
        _ => panic!("expected SessionStep"),
    }
    match parse_mcp_ux_request(&json!({
        "action": "session_step",
        "step_action": "type",
        "text": "hello",
        "target": "id:email"
    }))
    .unwrap()
    {
        McpUxRequest::SessionStep { step_action, .. } => {
            assert_eq!(
                step_action,
                UxSessionStepAction::Type {
                    text: "hello".to_string(),
                    target: Some("id:email".to_string())
                }
            );
        }
        _ => panic!("expected SessionStep"),
    }
    assert!(matches!(
        parse_mcp_ux_request(&json!({
            "action": "session_checkpoint",
            "session_dir": "./my-session",
            "name": "before_checkout"
        }))
        .unwrap(),
        McpUxRequest::SessionCheckpoint { .. }
    ));
    assert!(matches!(
        parse_mcp_ux_request(&json!({
            "action": "session_backtrack",
            "session_dir": "./my-session",
            "snapshot_name": "before_checkout"
        }))
        .unwrap(),
        McpUxRequest::SessionBacktrack { .. }
    ));
    assert!(matches!(
        parse_mcp_ux_request(&json!({
            "action": "session_status",
            "session_dir": "./my-session"
        }))
        .unwrap(),
        McpUxRequest::SessionStatus(_)
    ));
    assert!(matches!(
        parse_mcp_ux_request(&json!({
            "action": "session_stop",
            "session_dir": "./my-session",
            "restore_root": true
        }))
        .unwrap(),
        McpUxRequest::SessionStop {
            restore_root: true,
            ..
        }
    ));

    // Strict deny_unknown_fields on every session_* action
    for bad_payload in [
        json!({"action": "session_start", "bogus": 1}),
        json!({"action": "session_step", "step_action": "back", "bogus": 1}),
        json!({"action": "session_checkpoint", "name": "ok", "bogus": 1}),
        json!({"action": "session_backtrack", "bogus": 1}),
        json!({"action": "session_status", "bogus": 1}),
        json!({"action": "session_stop", "bogus": 1}),
    ] {
        assert!(
            parse_mcp_ux_request(&bad_payload).is_err(),
            "expected unknown field error for {bad_payload}"
        );
    }

    // Invalid checkpoint name and path traversal rejected strictly
    assert!(parse_mcp_ux_request(&json!({
        "action": "session_checkpoint",
        "name": "../escape"
    }))
    .is_err());
    assert!(parse_mcp_ux_request(&json!({
        "action": "session_status",
        "session_dir": "../escape"
    }))
    .is_err());
    assert!(parse_mcp_ux_request(&json!({
        "action": "session_step",
        "step_action": "swipe",
        "direction": "diagonal"
    }))
    .is_err());

    // `owner_pid` validation on session_start (accepts > 0, rejects 0)
    match parse_mcp_ux_request(&json!({
        "action": "session_start",
        "bundle_id": "com.example.App",
        "owner_pid": 42424
    }))
    .unwrap()
    {
        McpUxRequest::SessionStart(opts) => assert_eq!(opts.owner_pid, Some(42424)),
        _ => panic!("expected SessionStart"),
    }
    assert!(parse_mcp_ux_request(&json!({
        "action": "session_start",
        "bundle_id": "com.example.App",
        "owner_pid": 0
    }))
    .is_err());

    // Reserved checkpoint name `root` rejected strictly
    assert!(parse_mcp_ux_request(&json!({
        "action": "session_checkpoint",
        "name": "root"
    }))
    .is_err());

    // Incompatible fields rejected strictly per `step_action`
    for bad_step in [
        json!({"action": "session_step", "step_action": "tap", "target": "@e1", "direction": "up"}),
        json!({"action": "session_step", "step_action": "tap", "target": "@e1", "distance": 120.0}),
        json!({"action": "session_step", "step_action": "tap", "target": "@e1", "text": "x"}),
        json!({"action": "session_step", "step_action": "swipe", "direction": "up", "target": "@e1"}),
        json!({"action": "session_step", "step_action": "swipe", "direction": "up", "text": "x"}),
        json!({"action": "session_step", "step_action": "type", "text": "hi", "direction": "up"}),
        json!({"action": "session_step", "step_action": "type", "text": "hi", "distance": 120.0}),
        json!({"action": "session_step", "step_action": "back", "target": "@e1"}),
        json!({"action": "session_step", "step_action": "back", "direction": "right"}),
        json!({"action": "session_step", "step_action": "relaunch", "text": "hi"}),
    ] {
        assert!(
            parse_mcp_ux_request(&bad_step).is_err(),
            "expected incompatible field rejection for {bad_step}"
        );
    }

    // Diverged backtrack must map to non-zero CliError (`ux_backtrack_diverged`), while
    // non-diverged backtrack succeeds cleanly.
    let diverged_res = UxSessionBacktrackResult {
        schema_version: 1,
        ok: false,
        session_id: "s1".to_string(),
        session_dir: PathBuf::from("./ux-session"),
        snapshot_name: "typed_form".to_string(),
        from_node_id: "n2".to_string(),
        expected_node_id: "n2".to_string(),
        current_node_id: "unknown".to_string(),
        diverged: true,
        warnings: vec!["diverged".to_string()],
        findings: Vec::new(),
        screenshot_path: PathBuf::from("./ux-session/assets/bt.png"),
        tree_summary: xcloom_sim::UxSessionTreeSummary {
            fingerprint: "s_unknown".to_string(),
            title: "Unknown".to_string(),
            viewport_width: 393.0,
            viewport_height: 852.0,
            element_count: 1,
            interactive_count: 0,
            elements: Vec::new(),
        },
        restores_performed: 1,
    };
    let err = check_backtrack_result_ok(&diverged_res).unwrap_err();
    assert!(err.to_string().contains("diverged"));
    let mut ok_res = diverged_res;
    ok_res.ok = true;
    ok_res.diverged = false;
    ok_res.current_node_id = "n2".to_string();
    assert!(check_backtrack_result_ok(&ok_res).is_ok());
}

#[test]
fn format_ux_explore_human_includes_scope_footer() {
    let graph = UxExploreGraph {
        schema_version: 1,
        ok: true,
        passed: true,
        verdict: "pass".to_string(),
        generated_at_unix: 0,
        udid: "SIM-UDID".to_string(),
        device_name: "iPhone 17 Pro".to_string(),
        bundle_id: "com.example.App".to_string(),
        app_path: None,
        out_dir: PathBuf::from("./ux-explore"),
        graph_path: PathBuf::from("./ux-explore/ux-graph.json"),
        leased_by_explore: false,
        released_and_shut_down: false,
        slim_source: None,
        elapsed_ms: 420,
        budget: xcloom_sim::UxBudgetStatus {
            strategy: "bfs".to_string(),
            max_depth: 3,
            max_nodes: 24,
            max_edges: 64,
            max_seconds: 120,
            stop_reason: "exhausted".to_string(),
        },
        cow_stats: xcloom_sim::UxCowStats::default(),
        shared_not_isolated: xcloom_sim::UxSharedStateIsolation {
            status: "none".to_string(),
            app_groups: Vec::new(),
            reason: None,
        },
        feel_probe: xcloom_sim::UxFeelProbeStatus {
            status: "unavailable".to_string(),
            reason: "not enabled".to_string(),
        },
        variant_nodes_capped_at: None,
        summary: xcloom_sim::UxExploreSummary {
            nodes_discovered: 3,
            edges_explored: 4,
            ..Default::default()
        },
        nodes: Vec::new(),
        edges: Vec::new(),
        findings: Vec::new(),
    };
    let rendered = format_ux_explore_human(&graph);
    assert!(rendered.contains("xcloom ux explore: com.example.App"));
    assert!(rendered.contains(
        "  scope: unattended smoke crawl (dead taps, crashes, OSLog, layout); use `xcloom ux session` for intent-driven flows\n"
    ));
}

#[test]
fn format_ux_session_step_human_renders_some_and_none_visual_diff() {
    let mut step = UxSessionStepResult {
        schema_version: 1,
        ok: true,
        session_id: "s1".to_string(),
        session_dir: PathBuf::from("./ux-session"),
        step_index: 1,
        edge_id: "e1".to_string(),
        status: "ok".to_string(),
        action: "tap".to_string(),
        from_node_id: "n0".to_string(),
        to_node_id: "n1".to_string(),
        current_node_id: "n1".to_string(),
        is_loop_edge: false,
        dead_tap: false,
        crashed: false,
        visual_mismatch_pct: Some(12.345),
        tree_diff: xcloom_sim::TreeDiffSummary::default(),
        oslog_errors: Vec::new(),
        crashes: Vec::new(),
        new_findings: Vec::new(),
        all_findings_count: 0,
        screenshot_path: PathBuf::from("./ux-session/assets/e1_after.png"),
        graph_path: PathBuf::from("./ux-session/ux-graph.json"),
        tree_summary: xcloom_sim::UxSessionTreeSummary {
            fingerprint: "fp".to_string(),
            title: "Home".to_string(),
            viewport_width: 393.0,
            viewport_height: 852.0,
            element_count: 1,
            interactive_count: 1,
            elements: Vec::new(),
        },
    };
    let rendered_some = format_ux_session_step_human(&step);
    assert!(
        rendered_some.contains("visual_diff=12.35%"),
        "expected percentage formatting: {rendered_some}"
    );
    step.visual_mismatch_pct = None;
    let rendered_none = format_ux_session_step_human(&step);
    assert!(
        rendered_none.contains("visual_diff=n/a "),
        "expected n/a when visual_mismatch_pct is None: {rendered_none}"
    );
    assert!(!rendered_none.contains("100.00%") && !rendered_none.contains("0.00%"));
}
