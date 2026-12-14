use super::*;
use crate::hot_reload::{HotPatchCompileResult, StoredLayoutCheck};
use tempfile::TempDir;

#[test]
fn node_telemetry_hud_recompute_health_transitions_ok_warn_and_hitch() {
    let mut hud = NodeTelemetryHud {
        fps: Some(60.0),
        hitch_ms: Some(1.5),
        ..Default::default()
    };
    hud.recompute_health();
    assert_eq!(hud.health, "ok");

    hud.hitch_ms = Some(10.0);
    hud.recompute_health();
    assert_eq!(hud.health, "warn");

    hud.hitch_ms = Some(18.2);
    hud.recompute_health();
    assert_eq!(hud.health, "hitch");
}

#[test]
fn diff_stat_formatting_clean_vs_changed() {
    assert_eq!(DiffStat::clean().summary, "clean");
    assert_eq!(DiffStat::from_counts(0, 0, 0).summary, "clean");
    assert_eq!(DiffStat::from_counts(2, 14, 3).summary, "+14 / -3 (2f)");
}

#[test]
fn validate_node_id_accepts_safe_ids_and_rejects_traversal_or_overlong() {
    assert!(validate_node_id("root").is_ok());
    assert!(validate_node_id("node-1a2b_3c4d").is_ok());
    for bad in ["", "../root", "node/1", "node space", &"x".repeat(65)] {
        assert!(validate_node_id(bad).is_err());
    }
}

#[test]
fn motion_capture_requires_live_host_and_records_http_capture_intervals_only() {
    use std::io::{Read, Write};
    let tmp = TempDir::new().unwrap();
    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("MotionTest")).unwrap();

    // 1. No live host: capture is refused instead of synthesizing frames.
    let err = ws
        .capture_motion_burst_from_host("root", 5, None)
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("motion capture unavailable"),
        "{err:#}"
    );
    assert!(ws.list_node_motion_frames("root").unwrap().is_empty());

    // 2. A loopback host serving real PNG frames: frames and capture intervals are recorded,
    // and hitch telemetry is NOT derived from HTTP polling.
    let png = xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
        width: 4,
        height: 4,
        pixels: vec![200; 64],
    })
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let png_srv = png.clone();
    let srv = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                png_srv.len()
            );
            conn.write_all(hdr.as_bytes()).unwrap();
            conn.write_all(&png_srv).unwrap();
        }
    });
    let metas = ws
        .capture_motion_burst_from_host("root", 3, Some(port))
        .unwrap();
    srv.join().unwrap();
    assert_eq!(metas.len(), 3);
    assert_eq!(metas[0].capture_interval_ms, 0.0);
    assert_eq!(ws.list_node_motion_frames("root").unwrap(), metas);
    assert_eq!(ws.read_node_motion_png("root", 0).unwrap(), png);
    assert!(ws.read_node_motion_png("root", 99).is_err());
    assert_eq!(ws.get_node("root").unwrap().telemetry.hitch_ms, None);
    assert_eq!(ws.get_node("root").unwrap().telemetry.health, "unknown");
}

#[test]
fn fresh_nodes_have_no_frame_tree_or_telemetry_and_audit_reports_no_evidence() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("Home.swift"), "struct Home {}\n").unwrap();
    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("Honest")).unwrap();
    let child = ws
        .fork_node("root", Some("Child"), BranchAxis::Variant, None, None)
        .unwrap();
    for id in ["root", child.id.as_str()] {
        let n = ws.get_node(id).unwrap();
        assert!(!n.frame_png_path.exists(), "no synthesized frame for {id}");
        assert!(
            !n.tree_json_path.as_ref().unwrap().exists(),
            "no sample tree for {id}"
        );
        assert_eq!(n.telemetry.fps, None);
        assert_eq!(n.telemetry.hitch_ms, None);
        assert_eq!(n.telemetry.rss_bytes, None);
        assert_eq!(n.telemetry.health, "unknown");
        let preview = ws.node_preview_state(id).unwrap();
        assert!(!preview.live);
        assert!(preview.frame.is_none());
        assert!(preview.note.contains("No live preview"));

        let err = ws.audit_node(id).unwrap_err();
        assert!(err.downcast_ref::<NoLayoutEvidence>().is_some(), "{err:#}");
        let rep = ws.audit_node_report(id).unwrap();
        assert!(!rep.passed);
        assert_eq!(rep.score, 0);
        assert_eq!(rep.evidence, "none");
    }
    let cmp = ws.compare_nodes("root", &child.id).unwrap();
    assert!(cmp.visual_diff.is_none() && cmp.changed_ratio.is_none());
    assert!(cmp
        .visual_unavailable_reason
        .unwrap()
        .contains("no frame captured"));
    let pr = ws.export_pr_bundle(&child.id, None).unwrap_err();
    assert!(format!("{pr:#}").contains("cannot export PR visual evidence"));
}

#[test]
fn variants_without_agent_need_agent_and_agent_runs_report_edited_no_changes_or_failed() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("Home.swift"), "struct Home {}\n").unwrap();
    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("Agents")).unwrap();

    let idle = ws.spawn_prompt_variants("root", "Polish", 2, None).unwrap();
    assert!(idle
        .iter()
        .all(|n| n.agent_status.as_deref() == Some("needs_agent")));
    assert!(idle
        .iter()
        .all(|n| n.prompt.as_deref().is_some_and(|p| p.starts_with("Polish"))));

    let edited = ws
        .spawn_prompt_variants("root", "Edit", 1, Some("printf 'x' >> Home.swift"))
        .unwrap();
    assert_eq!(edited[0].agent_status.as_deref(), Some("edited"));
    assert_eq!(edited[0].patch_gen, 1);

    let noop = ws
        .spawn_prompt_variants("root", "Noop", 1, Some("true"))
        .unwrap();
    assert_eq!(noop[0].agent_status.as_deref(), Some("no_changes"));
    assert_eq!(noop[0].patch_gen, 0);

    let failed = ws
        .spawn_prompt_variants("root", "Fail", 1, Some("echo boom >&2; exit 3"))
        .unwrap();
    assert_eq!(failed[0].agent_status.as_deref(), Some("failed"));
    assert!(failed[0].last_diagnostics[0].message.contains("boom"));
}

#[test]
fn prepared_variant_runs_execute_without_holding_the_graph_lock() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("Home.swift"), "struct Home {}\n").unwrap();
    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("Lockless")).unwrap();
    let (nodes, runs) = ws
        .prepare_prompt_variants("root", "Slow", 1, Some("printf 'y' >> Home.swift"))
        .unwrap();
    assert_eq!(nodes[0].agent_status.as_deref(), Some("queued"));
    // While the agent "runs", another process view can still take the lock and mutate the graph.
    let mut other = CanvasWorkspace::init_or_load(tmp.path(), None).unwrap();
    other
        .update_node("root", Some((1.0, 2.0)), None, None, None)
        .unwrap();
    let outcome = runs[0].run();
    assert!(outcome.exit_ok && outcome.changed);
    let done = ws.finish_prompt_variant(&outcome).unwrap();
    assert_eq!(done.agent_status.as_deref(), Some("edited"));
    assert_eq!(ws.get_node("root").unwrap().pos, (1.0, 2.0));
}

#[test]
fn spawn_prompt_variants_injects_hig_layout_critique_into_agent_prompt() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("Sources")).unwrap();
    fs::write(tmp.path().join("Sources/Home.swift"), "struct Home {}\n").unwrap();

    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("CritiqueParent")).unwrap();
    let tree_path = ws.get_node("root").unwrap().tree_json_path.clone().unwrap();
    fs::write(
        &tree_path,
        serde_json::to_vec(&serde_json::json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@e9", "role": "Button", "label": "Tiny…", "frame": { "x": 10, "y": 40, "w": 24, "h": 24 } }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let spawned = ws
        .spawn_prompt_variants("root", "Polish checkout CTA", 1, None)
        .unwrap();
    let prompt = spawned[0].prompt.as_deref().unwrap();
    assert!(
        prompt.contains("HIG_TAP_TARGET_TOO_SMALL"),
        "prompt={prompt}"
    );
    assert!(prompt.contains("TEXT_TRUNCATION"), "prompt={prompt}");
    assert!(
        prompt.contains("openHacking/DuoKit")
            && prompt.contains("iPhone-Duo-by-Examples")
            && prompt.contains("NavigationSplitView")
            && prompt.contains("GeometryProxy.reservedRegions"),
        "prompt missing open-source reuse directive: {prompt}"
    );
}

#[test]
fn iphone_duo_continuity_pair_fold_toggle_fanout_options_and_wide_auto_layout() {
    let tmp = TempDir::new().unwrap();
    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("AuroraPay")).unwrap();

    // 1. Default 4-way fanout MUST remain exact 4 children!
    let f4 = ws.fanout_node("root").unwrap();
    assert_eq!(f4.len(), 4);

    // 2. fanout_node_with_options(include_pseudo_2x=true, include_duo=true) -> 7 children
    let f7 = ws.fanout_node_with_options("root", true, true).unwrap();
    assert_eq!(f7.len(), 7);
    assert_eq!((f7[5].env.width_pt, f7[5].env.height_pt), (466, 678));
    assert_eq!(f7[5].env.duo_posture.as_deref(), Some("folded"));
    assert_eq!((f7[6].env.width_pt, f7[6].env.height_pt), (951, 669));
    assert_eq!(f7[6].env.duo_posture.as_deref(), Some("unfolded"));

    // 3. spawn_duo_continuity_pair + live toggle_node_duo_fold round-trip + tent preset
    let pair = ws.spawn_duo_continuity_pair("root").unwrap();
    assert_eq!(pair.len(), 2);
    let cover = &pair[0];
    let unfolded = &pair[1];
    assert!(cover.label.contains("iPhone Duo · Cover (466×678)"));
    assert!(unfolded.label.contains("iPhone Duo · Unfolded (951×669)"));
    assert!(cover.env.is_iphone_duo());
    assert!(unfolded.env.is_iphone_duo());
    let tent = NodeEnvProfile::default().iphone_duo_tent_preset();
    assert_eq!(tent.duo_posture.as_deref(), Some("tent"));
    assert_eq!((tent.width_pt, tent.height_pt), (669, 951));
    assert_eq!(tent.infer_duo_posture(), Some("tent"));

    let portrait = NodeEnvProfile::default().iphone_duo_unfolded_portrait_preset();
    assert_eq!((portrait.width_pt, portrait.height_pt), (669, 951));
    assert_eq!(portrait.infer_duo_posture(), Some("unfolded_portrait"));

    // Non-Duo explicit device_model must never infer a Duo posture even if duo_posture was set.
    let non_duo = NodeEnvProfile {
        device_model: Some("iphone-18-pro".to_string()),
        duo_posture: Some("unfolded".to_string()),
        ..NodeEnvProfile::default()
    };
    assert_eq!(non_duo.infer_duo_posture(), None);

    let toggled_to_unfolded = ws.toggle_node_duo_fold(&cover.id).unwrap();
    assert_eq!(
        (
            toggled_to_unfolded.env.width_pt,
            toggled_to_unfolded.env.height_pt
        ),
        (951, 669)
    );
    assert_eq!(
        toggled_to_unfolded.env.duo_posture.as_deref(),
        Some("unfolded")
    );

    let toggled_back_to_folded = ws.toggle_node_duo_fold(&cover.id).unwrap();
    assert_eq!(
        (
            toggled_back_to_folded.env.width_pt,
            toggled_back_to_folded.env.height_pt
        ),
        (466, 678)
    );
    assert_eq!(
        toggled_back_to_folded.env.duo_posture.as_deref(),
        Some("folded")
    );

    // 4. Child forked to the right of unfolded 951pt node gets wide column spacing in auto_layout_tree!
    let right_of_unfolded = ws
        .fork_node(
            &unfolded.id,
            Some("Detail Variant"),
            BranchAxis::Variant,
            None,
            None,
        )
        .unwrap();
    ws.auto_layout_tree().unwrap();
    let u_after = ws.get_node(&unfolded.id).unwrap();
    let r_after = ws.get_node(&right_of_unfolded.id).unwrap();
    assert!(
        r_after.pos.0 - u_after.pos.0 >= 951.0,
        "expected wide unfolded column gap >= 951pt, got {} -> {}",
        u_after.pos.0,
        r_after.pos.0
    );
}

#[test]
fn inspect_and_apply_node_modifier_rewrite_in_confined_worktree() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("Sources")).unwrap();
    fs::write(
        tmp.path().join("Sources/CardView.swift"),
        "struct CardView {\n    func view() { Text(\"Pay\").padding(12).cornerRadius(8) }\n}\n",
    )
    .unwrap();

    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("ModNode")).unwrap();
    let (path, mods) = ws.inspect_node_modifiers("root", None).unwrap();
    assert_eq!(path, "Sources/CardView.swift");
    assert_eq!(mods.len(), 2);

    let (updated, changed, after_mods) = ws
        .apply_node_modifier_rewrite(
            "root",
            &path,
            &crate::modifiers::ModifierRewriteRequest {
                byte_start: Some(mods[0].byte_start),
                byte_end: Some(mods[0].byte_end),
                numeric_value: Some(24.0),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(updated.contains(".padding(24).cornerRadius(8)"));
    assert_eq!(changed.numeric_value, Some(24.0));
    assert_eq!(after_mods.len(), 2);
}

#[test]
fn finish_hot_patch_preserves_direct_binary_layout_check_over_precompile_cst() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("Sources")).unwrap();
    fs::write(
        tmp.path().join("Sources/CardView.swift"),
        "struct CardView {\n    var count: Int = 0\n    func label() -> String { \"v1\" }\n}\n",
    )
    .unwrap();

    let mut ws = CanvasWorkspace::init_or_load(tmp.path(), Some("BinaryVerdict")).unwrap();

    // 1. Pre-compile CST saw no stored-property change, while Direct binary ABI verification
    //    rejected the patch (e.g. opaque type / conformance / vtable mismatch).
    let prepared_body = ws
        .prepare_hot_patch(
            "root",
            "Sources/CardView.swift",
            "struct CardView {\n    var count: Int = 0\n    func label() -> String { \"v2\" }\n}\n",
            Some("App"),
            Vec::new(),
            None,
        )
        .unwrap();
    assert!(!prepared_body.layout_check.requires_full_rebuild);

    let binary_reject = StoredLayoutCheck {
        requires_full_rebuild: true,
        reason: Some("XCLOOM-HOT-ABI-CHANGED: opaque underlying type changed".into()),
        ..StoredLayoutCheck::default()
    };
    let compile_res = HotPatchCompileResult {
        dylib_path: prepared_body.compile_req.output_dir.join("patch.dylib"),
        compile_ms: 12.0,
        reload_ms: None,
        reloaded: false,
        remote_status: Some(serde_json::json!({
            "relaunch_required": true,
            "reason": "XCLOOM-HOT-ABI-CHANGED: opaque underlying type changed",
        })),
        succeeded: true,
        diagnostics: Vec::new(),
        rebound_symbols: 0,
        rebound_swift: 0,
        rebound_objc: 0,
        layout_check: Some(binary_reject.clone()),
        compile_engine: Some("direct_hot".into()),
    };
    let out = ws
        .finish_hot_patch(prepared_body, compile_res, DiffStat::default())
        .unwrap();
    let out_chk = out.layout_check.as_ref().expect("merged layout_check");
    assert!(out_chk.requires_full_rebuild);
    assert_eq!(out_chk.reason, binary_reject.reason);
    assert_eq!(ws.get_node("root").unwrap().status, "full_rebuild_required");

    // 2. Reverse case: pre-compile CST flagged a conservative edit, while Direct binary ABI
    //    verification proved the patch ABI-compatible (`Some(StoredLayoutCheck::default())`).
    let prepared_cst_flag = ws
        .prepare_hot_patch(
            "root",
            "Sources/CardView.swift",
            "struct CardView {\n    var count: Int = 0\n    var extra: Int = 1\n    func label() -> String { \"v3\" }\n}\n",
            Some("App"),
            Vec::new(),
            None,
        )
        .unwrap();
    assert!(prepared_cst_flag.layout_check.requires_full_rebuild);

    let direct_ok = HotPatchCompileResult {
        dylib_path: prepared_cst_flag
            .compile_req
            .output_dir
            .join("patch2.dylib"),
        compile_ms: 10.0,
        reload_ms: Some(4.0),
        reloaded: true,
        remote_status: None,
        succeeded: true,
        diagnostics: Vec::new(),
        rebound_symbols: 1,
        rebound_swift: 1,
        rebound_objc: 0,
        layout_check: Some(StoredLayoutCheck::default()),
        compile_engine: Some("direct_hot".into()),
    };
    let out_ok = ws
        .finish_hot_patch(prepared_cst_flag, direct_ok, DiffStat::default())
        .unwrap();
    assert!(!out_ok.layout_check.as_ref().unwrap().requires_full_rebuild);
    assert_eq!(ws.get_node("root").unwrap().status, "patched");

    // 3. Standalone fallback (`layout_check: None`) falls back to `prepared.layout_check`.
    let prepared_fallback = ws
        .prepare_hot_patch(
            "root",
            "Sources/CardView.swift",
            "struct CardView {\n    var count: Int = 0\n    var extra: Int = 1\n    var another: Int = 2\n    func label() -> String { \"v4\" }\n}\n",
            Some("App"),
            Vec::new(),
            None,
        )
        .unwrap();
    assert!(prepared_fallback.layout_check.requires_full_rebuild);
    let standalone_res = HotPatchCompileResult {
        dylib_path: prepared_fallback
            .compile_req
            .output_dir
            .join("patch3.dylib"),
        compile_ms: 8.0,
        reload_ms: None,
        reloaded: false,
        remote_status: None,
        succeeded: true,
        diagnostics: Vec::new(),
        rebound_symbols: 0,
        rebound_swift: 0,
        rebound_objc: 0,
        layout_check: None,
        compile_engine: None,
    };
    let out_fb = ws
        .finish_hot_patch(prepared_fallback, standalone_res, DiffStat::default())
        .unwrap();
    assert!(out_fb.layout_check.as_ref().unwrap().requires_full_rebuild);
    assert_eq!(ws.get_node("root").unwrap().status, "full_rebuild_required");
}
