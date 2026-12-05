use super::*;
use serde_json::{json, Value};

#[test]
fn mcp_pr_bundle_confines_out_dir_inside_repo_root() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    assert!(confine_mcp_out_dir(&repo, "../outside").is_err());
    assert!(confine_mcp_out_dir(&repo, "build/../../outside").is_err());
    assert!(confine_mcp_out_dir(&repo, "/tmp/outside-pr").is_err());

    #[cfg(unix)]
    {
        let ext = td.path().join("ext_target");
        fs::create_dir_all(&ext).unwrap();
        std::os::unix::fs::symlink(&ext, repo.join("evil_link")).unwrap();
        assert!(confine_mcp_out_dir(&repo, "evil_link/pr").is_err());
    }

    let ok_p = confine_mcp_out_dir(&repo, "build/pr-evidence").unwrap();
    assert!(ok_p.ends_with("build/pr-evidence"));
}

#[test]
fn mcp_patch_without_autocompile_increments_version_checkpoints() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/View.swift"), "let v = 0\n").unwrap();

    let r1: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "patch",
            "repo_dir": repo,
            "node_id": "root",
            "path": "Sources/View.swift",
            "content": "let v = 1\n",
            "auto_compile": false,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(r1["checkpoint"]["version"].as_u64(), Some(1));

    let r2: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "patch",
            "repo_dir": repo,
            "node_id": "root",
            "path": "Sources/View.swift",
            "content": "let v = 2\n",
            "auto_compile": false,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(r2["checkpoint"]["version"].as_u64(), Some(2));

    let versions: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "versions",
            "repo_dir": repo,
            "node_id": "root",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(versions["ok"], true);
    assert_eq!(versions["count"], 2);
    assert_eq!(versions["versions"].as_array().map(|a| a.len()), Some(2));
}

#[test]
fn mcp_canvas_audit_detects_small_tap_target_and_overflow() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let ws = CanvasWorkspace::init_or_load(&repo, Some("Home")).unwrap();
    let tree_p = ws.get_node("root").unwrap().tree_json_path.clone().unwrap();
    fs::write(
        &tree_p,
        serde_json::to_vec(&json!({
            "viewport": {"w": 393.0, "h": 852.0},
            "elements": [
                {"id": "@e1", "role": "Button", "label": "Close", "frame": {"x": 12.0, "y": 12.0, "w": 24.0, "h": 24.0}},
                {"id": "@e2", "role": "View", "label": "Card", "frame": {"x": 350.0, "y": 80.0, "w": 120.0, "h": 60.0}}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let rep: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "audit",
            "repo_dir": repo,
            "node_id": "root",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rep["passed"].as_bool(), Some(false));
    let codes: Vec<&str> = rep["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["code"].as_str())
        .collect();
    assert!(codes.contains(&"HIG_TAP_TARGET_TOO_SMALL"));
    assert!(codes.contains(&"VIEWPORT_OVERFLOW"));
}

#[test]
fn mcp_canvas_modifiers_inspects_and_rewrites_byte_span_precisely() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/HeroView.swift"),
        "import SwiftUI\nstruct HeroView: View {\n    var body: some View {\n        Text(\"Hi\").padding(12).cornerRadius(8)\n    }\n}\n",
    )
    .unwrap();

    let inspected: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "modifiers",
            "repo_dir": repo,
            "node_id": "root",
            "path": "Sources/HeroView.swift",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(inspected["modifiers"].as_array().map(|a| a.len()), Some(2));

    let rewritten: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "rewrite_modifier",
            "repo_dir": repo,
            "node_id": "root",
            "path": "Sources/HeroView.swift",
            "index": 0,
            "numeric_value": 24.0,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        rewritten["updated_modifier"]["raw_text"].as_str(),
        Some(".padding(24)")
    );
    let updated_disk = fs::read_to_string(repo.join("Sources/HeroView.swift")).unwrap();
    assert!(updated_disk.contains(".padding(24).cornerRadius(8)"));
}

fn spawn_mock_preview_host(max_requests: usize) -> (u16, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let png = xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
        width: 2,
        height: 2,
        pixels: vec![128; 16],
    })
    .unwrap();
    let handle = std::thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut s, _)) = listener.accept() else {
                break;
            };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(500)));
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let (ctype, body): (&str, Vec<u8>) = if req.starts_with("GET /frame") {
                ("image/png", png.clone())
            } else if req.starts_with("GET /tree") {
                ("application/json", br#"{"elements":[]}"#.to_vec())
            } else {
                (
                    "application/json",
                    br#"{"ok":true,"rss_bytes":4096}"#.to_vec(),
                )
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(&body);
        }
    });
    (port, handle)
}

#[test]
fn mcp_canvas_motion_captures_and_lists_burst_frames() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let err = run_mcp_canvas(&json!({
        "action": "motion",
        "repo_dir": repo,
        "node_id": "root",
        "capture": 5,
    }))
    .unwrap_err();
    assert!(format!("{err:#}").contains("motion capture unavailable"));

    let (port, srv) = spawn_mock_preview_host(5);
    let cap: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "motion",
            "repo_dir": repo,
            "node_id": "root",
            "capture": 5,
            "control_port": port,
        }))
        .unwrap(),
    )
    .unwrap();
    srv.join().unwrap();
    assert_eq!(cap["frames"].as_array().map(|a| a.len()), Some(5));
    assert_eq!(cap["timing"], json!("http_poll"));
    assert!(cap["frames"][1]["capture_interval_ms"].is_number());

    let listed: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "motion",
            "repo_dir": repo,
            "node_id": "root",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(listed["frames"].as_array().map(|a| a.len()), Some(5));
}

#[test]
fn mcp_canvas_act_with_capture_motion_and_branch_flow() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let act = |port: Option<u16>| {
        run_mcp_canvas(&json!({
            "action": "act",
            "repo_dir": repo,
            "node_id": "root",
            "op": "tap",
            "target": "@e1",
            "branch_flow": true,
            "capture_motion": true,
            "motion_frames": 4,
            "control_port": port,
        }))
    };

    assert!(format!("{:#}", act(None).unwrap_err()).contains("motion capture unavailable"));

    let (port, srv) = spawn_mock_preview_host(7);
    let out: Value = serde_json::from_str(&act(Some(port)).unwrap()).unwrap();
    srv.join().unwrap();
    assert_ne!(out["node"]["id"].as_str(), Some("root"));
    assert_eq!(out["live_dispatched"], json!(true));
    assert_eq!(out["agent_response"]["ok"], json!(true));
    assert_eq!(out["motion_frames"].as_array().map(|a| a.len()), Some(4));
}

#[test]
fn mcp_canvas_fanout_with_pseudo_2x_creates_five_nodes() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let out: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "fanout",
            "repo_dir": repo,
            "node_id": "root",
            "include_pseudo_2x": true,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["count"], 5);
    assert_eq!(out["spawned"].as_array().map(|a| a.len()), Some(5));
}

#[test]
fn mcp_canvas_seed_and_apply_seed_roundtrip() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let mut ws = CanvasWorkspace::init_or_load(&repo, Some("SeedTest")).unwrap();
    let cont = ws.get_node("root").unwrap().container_dir.clone().unwrap();
    fs::create_dir_all(&cont).unwrap();
    fs::write(cont.join("session.json"), r#"{"token":"ok"}"#).unwrap();
    let child = ws
        .fork_node("root", Some("Child"), BranchAxis::Variant, None, None)
        .unwrap();

    let _ = run_mcp_canvas(&json!({
        "action": "seed",
        "repo_dir": repo,
        "node_id": "root",
    }))
    .unwrap();
    let applied: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "apply_seed",
            "repo_dir": repo,
            "node_id": child.id,
        }))
        .unwrap(),
    )
    .unwrap();
    let dst = PathBuf::from(applied["applied_to"].as_str().unwrap());
    assert!(dst.join("session.json").is_file());
}

#[test]
fn mcp_canvas_hot_flags_includes_implicit_dynamic_and_private_imports() {
    let out: Value =
        serde_json::from_str(&run_mcp_canvas(&json!({ "action": "hot_flags" })).unwrap()).unwrap();
    let flags: Vec<&str> = out["swiftc_flags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(flags.contains(&"-enable-implicit-dynamic"));
    assert!(flags.contains(&"-enable-private-imports"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canvas_cli_audit_modifiers_and_motion_commands_succeed() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/Card.swift"),
        "import SwiftUI\nstruct Card: View { var body: some View { Text(\"A\").opacity(0.5) } }\n",
    )
    .unwrap();

    let no_ev = run_canvas_sub(
        CanvasSub::Audit {
            repo: repo.clone(),
            node: "root".into(),
            json: true,
        },
        crate::output::Output::new(false),
    )
    .await
    .unwrap_err();
    assert!(format!("{no_ev:#}").contains("no layout evidence"));
    let mcp_rep: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({ "action": "audit", "repo_dir": repo, "node_id": "root" }))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mcp_rep["evidence"], json!("none"));
    assert_eq!(mcp_rep["passed"], json!(false));

    let tree_p = CanvasWorkspace::init_or_load(&repo, None)
        .unwrap()
        .get_node("root")
        .unwrap()
        .tree_json_path
        .clone()
        .unwrap();
    fs::write(
        &tree_p,
        br#"{"elements":[{"id":"@e1","role":"UIButton","label":"OK","frame":{"x":10,"y":10,"w":60,"h":48}}]}"#,
    )
    .unwrap();
    run_canvas_sub(
        CanvasSub::Audit {
            repo: repo.clone(),
            node: "root".into(),
            json: true,
        },
        crate::output::Output::new(false),
    )
    .await
    .unwrap();

    run_canvas_sub(
        CanvasSub::Modifiers(Box::new(CanvasModifiersArgs {
            repo: repo.clone(),
            node: "root".into(),
            file: Some("Sources/Card.swift".into()),
            rewrite_index: Some(0),
            byte_start: None,
            byte_end: None,
            value: Some(0.85),
            secondary_value: None,
            preset: None,
            module_name: None,
            auto_compile: false,
            json: true,
        })),
        crate::output::Output::new(false),
    )
    .await
    .unwrap();
    assert!(fs::read_to_string(repo.join("Sources/Card.swift"))
        .unwrap()
        .contains(".opacity(0.85)"));

    let ws_after = CanvasWorkspace::init_or_load(&repo, None).unwrap();
    assert_eq!(ws_after.get_node("root").unwrap().patch_gen, 1);
    assert_eq!(ws_after.list_node_versions("root").unwrap().len(), 1);

    let exp_png = td.path().join("motion_f0.png");
    let motion_cmd = || CanvasSub::Motion {
        repo: repo.clone(),
        node: "root".into(),
        capture: Some(3),
        export_frame: Some(0),
        out: Some(exp_png.clone()),
        json: true,
    };
    assert!(
        run_canvas_sub(motion_cmd(), crate::output::Output::new(false))
            .await
            .is_err()
    );
    assert!(!exp_png.exists());
    let (mport, msrv) = spawn_mock_preview_host(3);
    {
        let mut ws = CanvasWorkspace::init_or_load(&repo, None).unwrap();
        ws.get_node_mut("root").unwrap().control_port = Some(mport);
        ws.save().unwrap();
    }
    run_canvas_sub(motion_cmd(), crate::output::Output::new(false))
        .await
        .unwrap();
    msrv.join().unwrap();
    assert!(exp_png.is_file());
    {
        let mut ws = CanvasWorkspace::init_or_load(&repo, None).unwrap();
        ws.get_node_mut("root").unwrap().control_port = None;
        ws.save().unwrap();
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hit_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hit_clone = hit_flag.clone();
    let srv_handle = std::thread::spawn(move || {
        let _ = listener.set_nonblocking(false);
        for _ in 0..4 {
            let Ok((mut s, _)) = listener.accept() else {
                break;
            };
            use std::io::{Read, Write};
            let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body: &[u8] = if req.starts_with("POST /act ") {
                hit_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                br#"{"ok":true}"#
            } else {
                br#"{"ok":true,"rss_bytes":123456}"#
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(body);
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
    });

    let act_json: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "act",
            "repo_dir": repo,
            "node_id": "root",
            "op": "tap",
            "target": "@e1",
            "control_port": port,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(act_json["live_dispatched"].as_bool(), Some(true));
    assert!(hit_flag.load(std::sync::atomic::Ordering::SeqCst));
    let _ = srv_handle.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canvas_cli_and_mcp_broadcast_compose_comparison_strip_and_detect_hit_mismatch() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("bcast_repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "struct App {}\n").unwrap();

    let mut ws = CanvasWorkspace::init_or_load(&repo, Some("Baseline")).unwrap();
    let n2 = ws
        .fork_node("root", Some("Variant B"), BranchAxis::Variant, None, None)
        .unwrap();
    let png_a = xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
        width: 24,
        height: 36,
        pixels: vec![200; 24 * 36 * 4],
    })
    .unwrap();
    let png_b = xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
        width: 24,
        height: 36,
        pixels: vec![90; 24 * 36 * 4],
    })
    .unwrap();
    ws.store_captured_frame("root", &png_a, "live_host", MACOS_PREVIEW_HOST_KIND)
        .unwrap();
    ws.store_captured_frame(&n2.id, &png_b, "live_host", MACOS_PREVIEW_HOST_KIND)
        .unwrap();

    let t_root = ws.get_node("root").unwrap().tree_json_path.clone().unwrap();
    let t_n2 = ws.get_node(&n2.id).unwrap().tree_json_path.clone().unwrap();
    fs::write(
        &t_root,
        serde_json::to_vec(&json!({
            "viewport": {"w": 393.0, "h": 852.0},
            "elements": [{"id": "pay_btn", "role": "Button", "label": "Pay Now", "frame": {"x": 150.0, "y": 400.0, "w": 90.0, "h": 44.0}}]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &t_n2,
        serde_json::to_vec(&json!({
            "viewport": {"w": 393.0, "h": 852.0},
            "elements": [{"id": "cancel_btn", "role": "Button", "label": "Cancel", "frame": {"x": 150.0, "y": 400.0, "w": 90.0, "h": 44.0}}]
        }))
        .unwrap(),
    )
    .unwrap();

    let png_for_a = png_a.clone();
    let host_a = axum::Router::new()
        .route(
            "/frame",
            axum::routing::get(move || {
                let bytes = png_for_a.clone();
                async move { ([(axum::http::header::CONTENT_TYPE, "image/png")], bytes) }
            }),
        )
        .route(
            "/act",
            axum::routing::post(|| async { axum::Json(json!({ "ok": true })) }),
        );
    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let task_a = tokio::spawn(async move {
        let _ = axum::serve(listener_a, host_a).await;
    });

    let png_for_b = png_b.clone();
    let host_b = axum::Router::new()
        .route(
            "/frame",
            axum::routing::get(move || {
                let bytes = png_for_b.clone();
                async move { ([(axum::http::header::CONTENT_TYPE, "image/png")], bytes) }
            }),
        )
        .route(
            "/act",
            axum::routing::post(|| async { axum::Json(json!({ "ok": true })) }),
        );
    let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = listener_b.local_addr().unwrap().port();
    let task_b = tokio::spawn(async move {
        let _ = axum::serve(listener_b, host_b).await;
    });

    ws.get_node_mut("root").unwrap().control_port = Some(port_a);
    ws.get_node_mut(&n2.id).unwrap().control_port = Some(port_b);
    ws.save().unwrap();

    let strip_copy = repo.join("out_strip.png");
    let mcp_str = run_mcp_canvas_async(json!({
        "action": "broadcast",
        "repo_dir": repo,
        "node_ids": ["root", n2.id],
        "kind": "tap",
        "x": 0.5,
        "y": 0.5,
        "out_png": "out_strip.png",
    }))
    .await
    .unwrap();
    task_a.abort();
    task_b.abort();
    let bcast_val: Value = serde_json::from_str(&mcp_str).unwrap();
    assert_eq!(bcast_val["ok"], json!(true));
    assert_eq!(bcast_val["hit_mismatch"], json!(true));
    assert!(strip_copy.is_file());
}

#[test]
fn canvas_duo_presets_duo_pair_and_fold_toggle_work_in_cli_and_mcp() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("duo_app");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/MainView.swift"), "struct MainView {}\n").unwrap();
    let _ = CanvasWorkspace::init_or_load(&repo, Some("Duo Root")).unwrap();

    let folded_fork: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "fork",
            "repo_dir": repo,
            "node_id": "root",
            "device_model": "iphone-duo",
            "duo_posture": "folded",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        folded_fork["env"]["device_model"].as_str(),
        Some("iphone-duo")
    );
    assert_eq!(folded_fork["env"]["duo_posture"].as_str(), Some("folded"));
    assert_eq!(folded_fork["env"]["width_pt"].as_u64(), Some(466));
    assert_eq!(folded_fork["env"]["height_pt"].as_u64(), Some(678));

    let unfolded_fork: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "fork",
            "repo_dir": repo,
            "node_id": "root",
            "device_model": "iphone-duo",
            "duo_posture": "unfolded",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(unfolded_fork["env"]["width_pt"].as_u64(), Some(951));
    assert_eq!(unfolded_fork["env"]["height_pt"].as_u64(), Some(669));

    let custom_override = resolve_fork_duo_env(
        &NodeEnvProfile::default(),
        Some("iphone-duo"),
        Some("unfolded"),
        Some(900),
        Some(640),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        (custom_override.width_pt, custom_override.height_pt),
        (900, 640)
    );

    let pair: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "act",
            "repo_dir": repo,
            "node_id": "root",
            "op": "duo_pair",
        }))
        .unwrap(),
    )
    .unwrap();
    let pair_arr = pair.as_array().expect("duo_pair returns 2-node array");
    assert_eq!(pair_arr.len(), 2);
    let cover_id = pair_arr[0]["id"].as_str().unwrap();
    assert_eq!(pair_arr[0]["env"]["width_pt"].as_u64(), Some(466));
    assert_eq!(pair_arr[1]["env"]["width_pt"].as_u64(), Some(951));

    let toggled: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "act",
            "repo_dir": repo,
            "node_id": cover_id,
            "op": "fold_toggle",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(toggled["env"]["duo_posture"].as_str(), Some("unfolded"));
    assert_eq!(toggled["env"]["width_pt"].as_u64(), Some(951));
    assert_eq!(toggled["env"]["height_pt"].as_u64(), Some(669));
}

#[test]
fn mcp_canvas_attach_clip_and_record_clip_enforce_validation_and_confinement() {
    let tmp = tempfile::TempDir::new().unwrap();
    let repo = tmp.path().to_str().unwrap();

    run_mcp_canvas(&json!({
        "action": "init",
        "repo_dir": repo,
    }))
    .unwrap();

    let mut ftyp = Vec::new();
    ftyp.extend_from_slice(&16u32.to_be_bytes());
    ftyp.extend_from_slice(b"ftypisom\x00\x00\x02\x00");
    let mut mvhd_payload = vec![0u8; 100];
    mvhd_payload[12..16].copy_from_slice(&1000u32.to_be_bytes());
    mvhd_payload[16..20].copy_from_slice(&1800u32.to_be_bytes());
    let mut mvhd = Vec::new();
    mvhd.extend_from_slice(&((8 + mvhd_payload.len()) as u32).to_be_bytes());
    mvhd.extend_from_slice(b"mvhd");
    mvhd.extend_from_slice(&mvhd_payload);
    let mut moov = Vec::new();
    moov.extend_from_slice(&((8 + mvhd.len()) as u32).to_be_bytes());
    moov.extend_from_slice(b"moov");
    moov.extend_from_slice(&mvhd);
    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&ftyp);
    mp4.extend_from_slice(&moov);

    let clip_file = tmp.path().join("clip.mp4");
    fs::write(&clip_file, &mp4).unwrap();

    let attached: Value = serde_json::from_str(
        &run_mcp_canvas(&json!({
            "action": "attach_clip",
            "repo_dir": repo,
            "node_id": "root",
            "video_path": "clip.mp4",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(attached["ok"], json!(true));
    assert_eq!(attached["motion_video"]["duration_ms"], json!(1800));
    assert_eq!(attached["motion_video"]["bytes"], json!(mp4.len() as u64));

    assert!(run_mcp_canvas(&json!({
        "action": "attach_clip",
        "repo_dir": repo,
        "node_id": "root",
        "video_path": "../outside.mp4",
    }))
    .is_err());

    let bad_file = tmp.path().join("bad.mp4");
    fs::write(&bad_file, b"not an mp4").unwrap();
    assert!(run_mcp_canvas(&json!({
        "action": "attach_clip",
        "repo_dir": repo,
        "node_id": "root",
        "video_path": "bad.mp4",
    }))
    .is_err());

    assert!(run_mcp_canvas(&json!({
        "action": "record_clip",
        "repo_dir": repo,
        "node_id": "root",
        "udid": "booted",
        "duration_secs": 2,
    }))
    .is_err());
    assert!(run_mcp_canvas(&json!({
        "action": "record_clip",
        "repo_dir": repo,
        "node_id": "root",
        "udid": "550E8400-E29B-41D4-A716-446655440000",
        "duration_secs": 0,
    }))
    .is_err());
    assert!(run_mcp_canvas(&json!({
        "action": "record_clip",
        "repo_dir": repo,
        "node_id": "root",
        "udid": "550E8400-E29B-41D4-A716-446655440000",
        "duration_secs": 16,
    }))
    .is_err());
}

#[cfg(unix)]
#[test]
fn record_signal_guard_preserves_sighup_sig_ign_under_nohup() {
    use std::os::unix::process::CommandExt;
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    if let (Ok(ready_path), Ok(go_path), Ok(done_path)) = (
        std::env::var("XCLOOM_TEST_NOHUP_READY"),
        std::env::var("XCLOOM_TEST_NOHUP_GO"),
        std::env::var("XCLOOM_TEST_NOHUP_DONE"),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let res = rt.block_on(run_record_clip_with_signal_guard(move |cancel| {
            fs::write(&ready_path, "ready").unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && !Path::new(&go_path).exists() {
                if cancel.wait_step(Duration::from_millis(2)) {
                    bail!("unexpectedly canceled under SIGHUP=SIG_IGN");
                }
            }
            if cancel.wait_step(Duration::from_millis(10)) {
                bail!("SIGHUP=SIG_IGN was un-ignored and canceled recording");
            }
            fs::write(&done_path, "survived_nohup").unwrap();
            Ok(())
        }));
        res.expect("record-clip signal guard must preserve SIGHUP=SIG_IGN under nohup");
        return;
    }

    let exe = std::env::current_exe().expect("current test executable");
    let tmp = tempfile::TempDir::new().unwrap();
    let ready = tmp.path().join("ready");
    let go = tmp.path().join("go");
    let done = tmp.path().join("done");
    let mut cmd = std::process::Command::new(&exe);
    cmd.args([
        "--exact",
        "canvas_cli::tests::record_signal_guard_preserves_sighup_sig_ign_under_nohup",
        "--nocapture",
    ])
    .env("XCLOOM_TEST_NOHUP_READY", &ready)
    .env("XCLOOM_TEST_NOHUP_GO", &go)
    .env("XCLOOM_TEST_NOHUP_DONE", &done)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            let mut ign: libc::sigaction = std::mem::zeroed();
            ign.sa_sigaction = libc::SIG_IGN;
            libc::sigemptyset(&mut ign.sa_mask);
            ign.sa_flags = 0;
            if libc::sigaction(libc::SIGHUP, &ign, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().expect("spawn nohup helper");
    let gate = (Mutex::new(false), Condvar::new());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready.exists() && Instant::now() < deadline {
        let g = gate.0.lock().unwrap();
        let _ = gate.1.wait_timeout(g, Duration::from_millis(2));
    }
    assert!(ready.exists(), "nohup helper did not become ready");
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) };
    assert_eq!(rc, 0);
    fs::write(&go, "sent").unwrap();
    let out = child.wait_with_output().expect("wait nohup helper");
    assert!(
        out.status.success(),
        "run_record_clip_with_signal_guard must preserve SIGHUP=SIG_IGN via xcloom-core TerminationSignalGuard (status={:?}, stderr={})",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&done).unwrap_or_default(),
        "survived_nohup"
    );
}

#[cfg(unix)]
#[test]
fn record_clip_signal_guard_finishes_cleanup_and_reraises_sigint_sigterm_sighup() {
    use std::os::unix::process::ExitStatusExt;
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    if let (Ok(ready_path), Ok(cleanup_path)) = (
        std::env::var("XCLOOM_TEST_RERAISE_READY"),
        std::env::var("XCLOOM_TEST_RERAISE_CLEANUP"),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = rt.block_on(run_record_clip_with_signal_guard(move |cancel| {
            fs::write(&ready_path, "ready").unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if cancel.wait_step(Duration::from_millis(2)) {
                    fs::write(&cleanup_path, "cleaned_up").unwrap();
                    bail!(
                        "motion clip recording canceled during startup; {}",
                        xcloom_canvas::format_lock_recovery_hint(Some(
                            "550E8400-E29B-41D4-A716-446655440000"
                        ))
                    );
                }
            }
            Ok(())
        }));
        return;
    }

    let exe = std::env::current_exe().expect("current test executable");
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path();

    std::thread::scope(|s| {
        for (sig, sig_name) in [
            (libc::SIGINT, "INT"),
            (libc::SIGTERM, "TERM"),
            (libc::SIGHUP, "HUP"),
        ] {
            let exe = &exe;
            s.spawn(move || {
                use std::os::unix::process::CommandExt;

                let gate = (Mutex::new(false), Condvar::new());
                let ready = root.join(format!("ready_{sig_name}"));
                let cleanup = root.join(format!("cleanup_{sig_name}"));
                let mut cmd = std::process::Command::new(exe);
                cmd.args([
                    "--exact",
                    "canvas_cli::tests::record_clip_signal_guard_finishes_cleanup_and_reraises_sigint_sigterm_sighup",
                    "--nocapture",
                ])
                .env("XCLOOM_TEST_RERAISE_READY", &ready)
                .env("XCLOOM_TEST_RERAISE_CLEANUP", &cleanup)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped());
                unsafe {
                    cmd.pre_exec(move || {
                        let mut dfl: libc::sigaction = std::mem::zeroed();
                        dfl.sa_sigaction = libc::SIG_DFL;
                        libc::sigemptyset(&mut dfl.sa_mask);
                        dfl.sa_flags = 0;
                        if libc::sigaction(sig, &dfl, std::ptr::null_mut()) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                let child = cmd.spawn().expect("spawn signal re-raise helper");

                let wait_ready = Instant::now() + Duration::from_secs(5);
                while !ready.exists() && Instant::now() < wait_ready {
                    let g = gate.0.lock().unwrap();
                    let _ = gate.1.wait_timeout(g, Duration::from_millis(2));
                }
                assert!(
                    ready.exists(),
                    "helper did not become ready for SIG{sig_name}"
                );

                let rc = unsafe { libc::kill(child.id() as libc::pid_t, sig) };
                assert_eq!(rc, 0, "kill(SIG{sig_name}) failed");

                let output = child
                    .wait_with_output()
                    .expect("wait signal re-raise helper");
                let stderr_text = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stderr_text.contains("recording lock may not have been released")
                        && stderr_text.contains(
                            "xcrun simctl shutdown 550E8400-E29B-41D4-A716-446655440000 && xcloom sim boot 550E8400-E29B-41D4-A716-446655440000"
                        ),
                    "CLI must flush recording lock warning and portable recovery command to stderr before re-raising SIG{sig_name}; got stderr={stderr_text:?}"
                );
                assert_eq!(
                    fs::read_to_string(&cleanup).unwrap_or_default(),
                    "cleaned_up",
                    "cleanup must finish before re-raising SIG{sig_name}"
                );
                assert_eq!(
                    output.status.signal(),
                    Some(sig),
                    "CLI record-clip must re-raise SIG{sig_name} after cleanup instead of swallowing it (got status={:?})",
                    output.status
                );
            });
        }
    });
}

#[test]
fn canvas_list_results_are_objects_with_ok_for_cli_and_mcp() {
    let doc = populate_doc(&["a", "b"], 3);
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["count"], 2);
    assert_eq!(doc["spawned"], json!(["a", "b"]));
    assert_eq!(doc["skipped_over_limit"], 3);
    assert_eq!(doc["populate_limit"], xcloom_canvas::POPULATE_SCREEN_LIMIT);
    let screens = screens_doc::<String>(&[]);
    assert_eq!(screens["ok"], true);
    assert_eq!(screens["screens"], json!([]));
}

#[test]
fn canvas_act_sends_bearer_token_to_hot_agent_and_fails_without_matching_token() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let expected_token = "canvas-act-test-token-42";
    let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_bg = Arc::clone(&seen_auth);

    // Real 4x4 RGBA PNG so `store_captured_frame` validates and saves it end-to-end.
    let valid_png = xcloom_sandbox::encode_rgba_to_png(
        &xcloom_sandbox::RgbaFrame::new(4, 4, vec![255; 4 * 4 * 4]).unwrap(),
    )
    .unwrap();
    let png_bg = valid_png.clone();

    let server = std::thread::spawn(move || {
        // Handle 4 requests from one canvas act call: POST /act, GET /frame, GET /tree, GET /status.
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let first_line = req.lines().next().unwrap_or("");
            let auth_val = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_default();
            seen_bg
                .lock()
                .unwrap()
                .push(format!("{first_line} | {auth_val}"));

            let authorized = auth_val == format!("Bearer {expected_token}");
            if !authorized {
                let body = r#"{"ok":false,"code":"unauthorized","error":"missing or invalid runner token"}"#;
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                break;
            }
            if first_line.starts_with("POST /act ") {
                let body = r#"{"ok":true,"op":"swipe","direction":"up","patch_gen":1}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if first_line.starts_with("GET /frame ") {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    png_bg.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&png_bg);
            } else if first_line.starts_with("GET /tree ") {
                let body = r#"{"ok":true,"elements":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            } else {
                let body = r#"{"ok":true,"rss_bytes":123456}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        }
    });

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join(".xcloom")).unwrap();
    // Write hot-session.json (using `runner_token`, matching `hot_reload_cli::load_hot_session_token`)
    // so fallback token resolution from repo session works even when XCLOOM_RUNNER_TOKEN is unset
    // and port is not registered in-process.
    fs::write(
        repo.join(".xcloom/hot-session.json"),
        serde_json::to_vec(&json!({ "port": port, "runner_token": expected_token })).unwrap(),
    )
    .unwrap();
    let mut ws = CanvasWorkspace::init_or_load(&repo, Some("AuthAct")).unwrap();
    let outcome = execute_canvas_act_with_optional_live_port(
        &mut ws,
        "root",
        json!({ "op": "swipe", "direction": "up" }),
        false,
        None,
        false,
        6,
        Some(port),
    )
    .expect("canvas act must authenticate using Bearer token");
    server.join().unwrap();

    assert!(outcome.live_dispatched);
    assert_eq!(
        outcome
            .agent_response
            .as_ref()
            .and_then(|v| v["op"].as_str()),
        Some("swipe")
    );
    let recorded = seen_auth.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        4,
        "expected POST /act + GET /frame + GET /tree + GET /status, got {recorded:?}"
    );
    for line in &recorded {
        assert!(
            line.contains(&format!("Bearer {expected_token}")),
            "every request to HotAgent must carry Authorization: Bearer token; got {line:?}"
        );
    }

    // Also verify mismatched token fails explicitly with HTTP 401.
    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();
    let bad_server = std::thread::spawn(move || {
        let (mut stream, _) = bad_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let body =
            r#"{"ok":false,"code":"unauthorized","error":"missing or invalid runner token"}"#;
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    });
    fs::write(
        repo.join(".xcloom/hot-session.json"),
        serde_json::to_vec(&json!({ "port": bad_port, "runner_token": "wrong-token" })).unwrap(),
    )
    .unwrap();
    let err = match execute_canvas_act_with_optional_live_port(
        &mut ws,
        "root",
        json!({ "op": "tap", "label": "Go" }),
        false,
        None,
        false,
        6,
        Some(bad_port),
    ) {
        Ok(_) => panic!("wrong Bearer token must fail with HTTP 401"),
        Err(e) => e,
    };
    bad_server.join().unwrap();
    assert!(
        format!("{err:#}").contains("HTTP 401"),
        "expected HTTP 401 error, got: {err:#}"
    );
}
