use super::http_util::PNG_SIGNATURE;
#[cfg(target_os = "macos")]
use super::routes::hosts::{await_hot_agent_ready_port, ChildBootGuard};
use super::routes::live::{
    select_auto_stream_backend, spawn_frame_pump, FrameSource, StreamBackend,
};
use super::state::shared_canvas_http_client;
use super::*;
use crate::dag::{
    BranchAxis, CanvasEvent, CanvasGraph, CanvasWorkspace, FrameNode, PrEvidenceBundle,
    PromoteResult, MACOS_PREVIEW_HOST_KIND,
};
use crate::layout_audit::LayoutAuditReport;
use crate::live_stream::{
    axe_mjpeg_stream_args, latest_frame_channel, LiveStreamCoordinator, RawStreamFrame,
    AXE_MAX_STREAM_FPS, MAX_STREAM_TARGET_HZ, MEDIA_KIND_PNG,
};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use axum::http::{header, StatusCode};
use axum::Json;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

/// Loopback stand-in for a preview host's control server (`/act`, `/frame`, `/tree`,
/// `/status`) serving a real PNG; `/act` on `@missing` answers 404 like the hot agent.
fn spawn_mock_preview_host() -> (u16, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let png = xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
        width: 4,
        height: 8,
        pixels: [30, 120, 220, 255].repeat(32),
    })
    .unwrap();
    let handle = std::thread::spawn(move || loop {
        let Ok((mut conn, _)) = listener.accept() else {
            break;
        };
        // Read the full request (headers + Content-Length body, possibly split across packets).
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = conn.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&raw).to_string();
            if let Some(hdr_end) = text.find("\r\n\r\n") {
                let want = text[..hdr_end]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if raw.len() >= hdr_end + 4 + want {
                    break;
                }
            }
        }
        let req = String::from_utf8_lossy(&raw).to_string();
        let (status, ctype, body): (&str, &str, Vec<u8>) = if req.starts_with("GET /quit") {
            break;
        } else if req.starts_with("POST /act") && req.contains("@missing") {
            (
                "404 Not Found",
                "application/json",
                br#"{"ok":false,"error":"target not found: @missing"}"#.to_vec(),
            )
        } else if req.starts_with("POST /act") {
            (
                "200 OK",
                "application/json",
                br#"{"ok":true,"tapped":"@e1"}"#.to_vec(),
            )
        } else if req.starts_with("GET /frame") {
            ("200 OK", "image/png", png.clone())
        } else if req.starts_with("GET /tree") {
            (
                "200 OK",
                "application/json",
                br#"{"viewport":{"width":393,"height":852},"elements":[{"id":"@e1","role":"UIButton","label":"Continue","frame":{"x":20,"y":40,"w":120,"h":48}}]}"#.to_vec(),
            )
        } else if req.starts_with("GET /status") {
            (
                "200 OK",
                "application/json",
                br#"{"ok":true,"rss_bytes":1234}"#.to_vec(),
            )
        } else {
            (
                "404 Not Found",
                "application/json",
                br#"{"ok":false}"#.to_vec(),
            )
        };
        let hdr = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = conn.write_all(hdr.as_bytes());
        let _ = conn.write_all(&body);
    });
    (port, handle)
}

fn stop_mock_preview_host(port: u16, handle: std::thread::JoinHandle<()>) {
    use std::io::Write;
    if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
        let _ = s.write_all(b"GET /quit HTTP/1.1\r\n\r\n");
    }
    handle.join().unwrap();
}

fn make_plain_fixture_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("Sources/DemoApp")).expect("mkdir");
    fs::write(
        root.join("Sources/DemoApp/ContentView.swift"),
        "public func bannerTitle() -> String {\n    return \"Baseline\"\n}\n",
    )
    .expect("write swift");
    fs::write(
        root.join("Sources/DemoApp/CheckoutScreen.swift"),
        "public struct CheckoutScreen {}\n#Preview {\n    CheckoutScreen()\n}\n",
    )
    .expect("write preview screen");
    dir
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn copy_dir_recursive_test(src: &std::path::Path, dst: &std::path::Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file_type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive_test(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), &dst_path).expect("copy file");
        }
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn make_git_fixture_repo() -> TempDir {
    static SEED_GIT_REPO: std::sync::OnceLock<TempDir> = std::sync::OnceLock::new();
    let seed = SEED_GIT_REPO.get_or_init(|| {
        let dir = make_plain_fixture_repo();
        let root = dir.path();

        let init = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "core.fsync=none", "init", "-q"])
            .status();
        if init.is_ok_and(|s| s.success()) {
            let _ = fs::remove_dir_all(root.join(".git/hooks"));
            let cfg_path = root.join(".git/config");
            if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
                cfg.push_str(
                    "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
                );
                let _ = fs::write(&cfg_path, cfg);
            }
            let _ = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["add", "."])
                .status();
            let _ = Command::new("git")
                .arg("-C")
                .arg(root)
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "-c",
                    "core.fsync=none",
                    "-c",
                    "gc.auto=0",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    "initial",
                ])
                .status();
        }
        dir
    });

    let dir = TempDir::new().expect("tempdir");
    copy_dir_recursive_test(seed.path(), dir.path());
    dir
}

#[tokio::test]
async fn axum_canvas_routes_and_security_confinement_e2e() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("CheckoutHome")).expect("state");
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());

    // 1. GET / -> Bundled @xyflow/react XCLoom Canvas Studio HTML + GET /preview/root
    let res = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html_bytes = to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();
    #[cfg(feature = "studio-ui")]
    {
        assert!(html.contains("XCLoom Canvas Studio"));
        assert!(html.contains("react-flow"));
    }
    #[cfg(not(feature = "studio-ui"))]
    assert!(html.contains("XCLoom Canvas (Headless API)"));
    assert!(html.contains("/api/canvas/events"));

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/preview/root")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let prev_html = String::from_utf8(
        to_bytes(res.into_body(), 512 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(prev_html.contains("XCLoom macOS host preview"));
    assert!(prev_html.contains("not an iOS Simulator"));

    // 2. GET /api/canvas/graph -> initial root node
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/graph")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let graph: CanvasGraph =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(graph.nodes.len(), 1);
    assert_eq!(graph.root_node_id, "root");

    // 3. POST /api/canvas/nodes/root/fork -> creates isolated Variant node
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/fork")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"label":"Hero Card B","axis":"variant"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let variant: FrameNode =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(variant.parent_id.as_deref(), Some("root"));
    assert_eq!(variant.axis, BranchAxis::Variant);

    // 4. GET /files + GET /file on forked node
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/canvas/nodes/{}/files", variant.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let files_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert!(files_json["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("Sources/DemoApp/ContentView.swift")));

    // 5. Security confinement: path traversal, absolute path, internal .git, and symlink escape must return 400/403!
    for bad_path in [
        "../../outside.swift",
        "/etc/passwd",
        ".git/config",
        ".xcloom/canvas/canvas_graph.json",
    ] {
        let payload = json!({
            "path": bad_path,
            "content": "// malicious",
            "auto_compile": false
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(SESSION_TOKEN_HEADER, tok.as_str())
                    .uri(format!("/api/canvas/nodes/{}/patch", variant.id))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            matches!(
                res.status(),
                StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
            ),
            "expected 400/403 for {bad_path}, got {}",
            res.status()
        );
    }

    #[cfg(unix)]
    {
        let outside = TempDir::new().unwrap();
        let secret_target = outside.path().join("escape.swift");
        fs::write(&secret_target, "// untouched").unwrap();
        let link_in_wt = variant
            .worktree_dir
            .join("Sources/DemoApp/SymlinkEscape.swift");
        std::os::unix::fs::symlink(&secret_target, &link_in_wt).unwrap();

        let payload = json!({
            "path": "Sources/DemoApp/SymlinkEscape.swift",
            "content": "// overwritten!",
            "auto_compile": false
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(SESSION_TOKEN_HEADER, tok.as_str())
                    .uri(format!("/api/canvas/nodes/{}/patch", variant.id))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert_eq!(fs::read_to_string(&secret_target).unwrap(), "// untouched");
        let _ = fs::remove_file(&link_in_wt);
    }

    // 6. Valid POST /patch v1 & v2 + GET /versions + POST /versions/1/restore!
    for (idx, title) in [(1, "Variant V1"), (2, "Variant V2")] {
        let valid_patch = json!({
            "path": "Sources/DemoApp/ContentView.swift",
            "content": format!("public func bannerTitle() -> String {{\n    return \"{title}\"\n}}\n"),
            "auto_compile": false
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(SESSION_TOKEN_HEADER, tok.as_str())
                    .uri(format!("/api/canvas/nodes/{}/patch", variant.id))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&valid_patch).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let patch_resp: NodePatchResponse =
            serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(patch_resp.node.patch_gen, idx);
    }
    assert!(
        fs::read_to_string(repo.path().join("Sources/DemoApp/ContentView.swift"))
            .unwrap()
            .contains("Baseline")
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/canvas/nodes/{}/versions", variant.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ver_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(ver_json["versions"].as_array().unwrap().len(), 2);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!(
                    "/api/canvas/nodes/{}/versions/1/restore",
                    variant.id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(fs::read_to_string(
        variant
            .worktree_dir
            .join("Sources/DemoApp/ContentView.swift")
    )
    .unwrap()
    .contains("Variant V1"));

    // 7. Companion UX routes: Spatial Pin Comments, Prompt Variants, Compare, Seed, Populate, PR Bundle!
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}/comments", variant.id))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"x_norm":0.42,"y_norm":0.28,"element_id":"@e2","text":"Tighten card padding"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}/variants", variant.id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"prompt":"Compact hero header","count":2}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let spawned_vars: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(spawned_vars["nodes"].as_array().unwrap().len(), 2);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/canvas/compare?a=root&b={}", variant.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cmp_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 2 * 1024 * 1024).await.unwrap()).unwrap();
    // Neither node has a host-captured frame: no fabricated heatmap, an explicit reason instead.
    assert!(cmp_json["diff_png_base64"].is_null());
    assert!(cmp_json["changed_ratio"].is_null());
    assert!(cmp_json["visual_unavailable_reason"]
        .as_str()
        .unwrap()
        .contains("no frame captured"));
    assert!(cmp_json["unified_diff"]
        .as_str()
        .unwrap()
        .contains("Variant V1"));

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/seed")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}/apply-seed", variant.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/populate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Populate creates one worktree per screen: it must be confirmed explicitly.
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let pop_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(pop_json["needs_confirmation"], json!(true));
    assert!(pop_json["would_create"].as_u64().unwrap() >= 1);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/populate")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"confirm":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // PR visual evidence requires host-captured frames for both nodes.
    let pr_req = || {
        Request::builder()
            .method("POST")
            .header(SESSION_TOKEN_HEADER, tok.as_str())
            .uri(format!("/api/canvas/nodes/{}/pr-bundle", variant.id))
            .body(Body::empty())
            .unwrap()
    };
    let res = app.clone().oneshot(pr_req()).await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    {
        let ws = state.workspace.lock().await;
        for (id, shade) in [("root", 10u8), (variant.id.as_str(), 240u8)] {
            let png = xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
                width: 6,
                height: 6,
                pixels: [shade, shade, shade, 255].repeat(36),
            })
            .unwrap();
            ws.store_captured_frame(id, &png, "live_host", MACOS_PREVIEW_HOST_KIND)
                .unwrap();
        }
    }
    let res = app.clone().oneshot(pr_req()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let pr_bundle: PrEvidenceBundle =
        serde_json::from_slice(&to_bytes(res.into_body(), 2 * 1024 * 1024).await.unwrap()).unwrap();
    assert!(pr_bundle.markdown.contains("XCLoom Canvas Visual Evidence"));
    assert!(pr_bundle.markdown_path.is_file());

    // 8. POST /fanout (5-way with include_pseudo_2x) + POST /act (branch_flow: true)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}/fanout", variant.id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"include_pseudo_2x":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let fanned: Vec<FrameNode> =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(fanned.len(), 5);
    let compact_node = fanned
        .iter()
        .find(|n| n.env.width_pt == 375 && n.env.height_pt == 667)
        .expect("compact 375x667 fanout node");
    let compact_prev = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/preview/{}", compact_node.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(compact_prev.status(), StatusCode::OK);
    let compact_html = String::from_utf8(
        to_bytes(compact_prev.into_body(), 512 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(compact_html.contains("let envWidthPt = 375;"));
    assert!(compact_html.contains("let envHeightPt = 667;"));

    let (act_host_port, act_host_thread) = spawn_mock_preview_host();
    {
        let mut ws = state.workspace.lock().await;
        ws.get_node_mut(&variant.id).unwrap().control_port = Some(act_host_port);
        ws.save().unwrap();
    }
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}/act", variant.id))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"target":"@e3","op":"tap","branch_flow":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    stop_mock_preview_host(act_host_port, act_host_thread);
    assert_eq!(res.status(), StatusCode::OK);
    let act_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(act_json["branched"], json!(true));
    assert_eq!(act_json["node"]["axis"], json!("flow"));

    // 9. POST /promote & DELETE leaf node (and verify root deletion is 403 Forbidden)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}/promote", variant.id))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"branch_name":"hero-winner","apply_to_root":false}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let promoted: PromoteResult =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert!(promoted.patch_path.is_file());

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}", fanned[0].id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn live_sse_stream_broadcasts_canvas_mutations_in_real_time() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("LiveSSE")).unwrap();
    let tok = state.session_token().to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_canvas_router(state);

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = shared_canvas_http_client();
    let mut sse_resp = client
        .get(format!("http://{addr}/api/canvas/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    let created: FrameNode = client
        .post(format!("http://{addr}/api/canvas/nodes/root/fork"))
        .header(SESSION_TOKEN_HEADER, tok.as_str())
        .json(&json!({ "label": "SSE Variant" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let _ = client
        .patch(format!("http://{addr}/api/canvas/nodes/{}", created.id))
        .header(SESSION_TOKEN_HEADER, tok.as_str())
        .json(&json!({ "pos": [520.0, 220.0] }))
        .send()
        .await
        .unwrap();

    let _ = client
        .post(format!("http://{addr}/api/canvas/layout"))
        .header(SESSION_TOKEN_HEADER, tok.as_str())
        .send()
        .await
        .unwrap();

    let _ = client
        .delete(format!("http://{addr}/api/canvas/nodes/{}", created.id))
        .header(SESSION_TOKEN_HEADER, tok.as_str())
        .send()
        .await
        .unwrap();

    let mut buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if buf.contains("event: node_added")
            && buf.contains("event: node_updated")
            && buf.contains("event: graph_reset")
            && buf.contains("event: node_deleted")
        {
            break;
        }
        if let Ok(Ok(Some(chunk))) =
            tokio::time::timeout(Duration::from_millis(500), sse_resp.chunk()).await
        {
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    }

    server_task.abort();
    assert!(buf.contains("event: node_added"), "SSE log: {buf}");
    assert!(buf.contains("event: node_updated"), "SSE log: {buf}");
    assert!(buf.contains("event: graph_reset"), "SSE log: {buf}");
    assert!(buf.contains("event: node_deleted"), "SSE log: {buf}");
}

#[tokio::test]
async fn csrf_origin_dns_rebinding_and_extra_swift_flags_lockdown() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("CsrfGuard")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state);

    let patch_body = serde_json::to_vec(&json!({
        "path": "Sources/DemoApp/ContentView.swift",
        "content": "public func bannerTitle() -> String { \"CSRF\" }\n",
        "auto_compile": false
    }))
    .unwrap();

    // 1. Cross-origin & cross-port localhost POST (Content-Type: text/plain & application/json) -> 403 Forbidden
    for (uri, origin) in [
        ("/api/canvas/nodes/root/patch", "https://evil.example"),
        ("/api/canvas/nodes/root/promote", "https://evil.example"),
        (
            "/api/canvas/nodes/root/variants",
            "http://attacker.localhost:8080",
        ),
        ("/api/canvas/nodes/root/patch", "null"),
        ("/api/canvas/nodes/root/patch", "http://192.168.1.99:7878"),
        ("/api/canvas/nodes/root/patch", "http://localhost:3000"),
        ("/api/canvas/nodes/root/patch", "http://localhost:5173"),
        ("/api/canvas/nodes/root/patch", "http://127.0.0.1:3000"),
        ("/api/canvas/nodes/root/patch", "http://[::1]:3000"),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(SESSION_TOKEN_HEADER, tok.as_str())
                    .uri(uri)
                    .header("host", "localhost:7878")
                    .header("origin", origin)
                    .header("content-type", "text/plain")
                    .body(Body::from(patch_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for Origin={origin} on {uri}"
        );
    }

    // 1b. Sec-Fetch-Site: same-site (sent by browsers from localhost:3000 -> localhost:7878!) MUST be rejected (403)!
    for bad_sec_site in ["same-site", "cross-site"] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(SESSION_TOKEN_HEADER, tok.as_str())
                    .uri("/api/canvas/nodes/root/patch")
                    .header("host", "localhost:7878")
                    .header("sec-fetch-site", bad_sec_site)
                    .header("content-type", "application/json")
                    .body(Body::from(patch_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for Sec-Fetch-Site={bad_sec_site}"
        );
    }

    // 2. DNS rebinding via non-local Host header -> 403 Forbidden
    for bad_host in [
        "rebind.attacker.example:7878",
        "127-0-0-1.nip.io:7878",
        "evil.localhost:7878",
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/canvas/graph")
                    .header("host", bad_host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for Host={bad_host}"
        );
    }

    // 3. Exact same-port loopback Origins (`localhost:<P>` <-> `127.0.0.1:<P>`) & matching LAN literal IP:port succeed!
    for (host, origin) in [
        ("127.0.0.1:7878", "http://127.0.0.1:7878"),
        ("127.0.0.1:7878", "http://localhost:7878"),
        ("localhost:7878", "http://127.0.0.1:7878"),
        ("localhost:7878", "http://localhost:7878"),
        ("[::1]:7878", "http://[::1]:7878"),
        ("192.168.1.42:7878", "http://192.168.1.42:7878"),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(SESSION_TOKEN_HEADER, tok.as_str())
                    .uri("/api/canvas/nodes/root/patch")
                    .header("host", host)
                    .header("origin", origin)
                    .header("sec-fetch-site", "same-origin")
                    .header("content-type", "application/json")
                    .body(Body::from(patch_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "expected 200 OK for Host={host}, Origin={origin}"
        );
    }

    // 4. Untrusted HTTP extra_swift_flags -> 403 Forbidden!
    let plugin_rce_payload = json!({
        "path": "Sources/DemoApp/ContentView.swift",
        "content": "public func bannerTitle() -> String { \"Safe\" }\n",
        "auto_compile": true,
        "extra_swift_flags": ["-load-plugin-executable", "/tmp/evil#EvilMacro"]
    });
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/patch")
                .header("host", "127.0.0.1:7878")
                .header("origin", "http://127.0.0.1:7878")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&plugin_rce_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[tokio::test]
async fn http_patch_auto_compile_preserves_frame_on_syntax_error() {
    let repo = make_git_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("DiagTest")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());

    // 1. Valid Swift hot-patch compiles .dylib & records last_patch_ms
    let ok_patch = json!({
        "path": "Sources/DemoApp/ContentView.swift",
        "content": "public func bannerTitle() -> String {\n    return \"Compiled V1\"\n}\n",
        "module_name": "DemoApp",
        "auto_compile": true
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/patch")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&ok_patch).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ok_resp: NodePatchResponse =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert!(ok_resp.compiled);
    assert!(ok_resp.diagnostics.is_empty());
    assert!(ok_resp.node.telemetry.last_patch_ms.is_some());

    // A host captured a last-good frame (no host is running in this test).
    {
        let ws = state.workspace.lock().await;
        let png = xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
            width: 3,
            height: 5,
            pixels: [9, 99, 199, 255].repeat(15),
        })
        .unwrap();
        ws.store_captured_frame("root", &png, "live_host", MACOS_PREVIEW_HOST_KIND)
            .unwrap();
    }

    let good_png = to_bytes(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/canvas/nodes/root/frame.png")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body(),
        2 * 1024 * 1024,
    )
    .await
    .unwrap();
    assert!(good_png.starts_with(PNG_SIGNATURE));

    // 2. Syntax error returns structured diagnostics while keeping last-good PNG intact!
    let bad_patch = json!({
        "path": "Sources/DemoApp/ContentView.swift",
        "content": "public func bannerTitle() -> String {\n    let broken: Int = \"not_an_int\"\n    return \"oops\"\n}\n",
        "module_name": "DemoApp",
        "auto_compile": true
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/patch")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&bad_patch).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bad_resp: NodePatchResponse =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert!(!bad_resp.compiled);
    assert!(!bad_resp.diagnostics.is_empty());

    let preserved_png = to_bytes(
        app.oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/frame.png")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .into_body(),
        2 * 1024 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(good_png, preserved_png);
}

#[tokio::test]
async fn axum_canvas_v2_motion_modifiers_and_hig_audit_routes_e2e() {
    let repo = make_plain_fixture_repo();
    fs::write(
        repo.path().join("Sources/DemoApp/HeroCard.swift"),
        r#"import SwiftUI
struct HeroCard: View {
let title: String
var body: some View {
    Text(title)
        .padding(.horizontal, 16)
        .cornerRadius(12)
        .opacity(0.9)
}
}
"#,
    )
    .unwrap();

    let state = CanvasServerState::from_repo(repo.path(), Some("Canvas2Routes")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());

    // 1. GET & POST `/api/canvas/nodes/root/modifiers` (bidirectional byte-span rewrite)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/modifiers?path=Sources/DemoApp/HeroCard.swift")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let mod_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    let mods = mod_json["modifiers"].as_array().unwrap();
    assert_eq!(mods.len(), 3);
    let bs = mods[0]["byte_start"].as_u64().unwrap();
    let be = mods[0]["byte_end"].as_u64().unwrap();

    let rewrite_body = json!({
        "path": "Sources/DemoApp/HeroCard.swift",
        "byte_start": bs,
        "byte_end": be,
        "numeric_value": 28.0,
        "auto_compile": false
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/modifiers")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&rewrite_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let rw_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert!(rw_json["content"]
        .as_str()
        .unwrap()
        .contains(".padding(.horizontal, 28)"));

    // 2. POST `/act` with `capture_motion: true`: refused without a live host (no synthetic
    // burst), then captured from a real loopback host; host rejections are passed through.
    let act_req = |body: &'static str| {
        Request::builder()
            .method("POST")
            .header(SESSION_TOKEN_HEADER, tok.as_str())
            .uri("/api/canvas/nodes/root/act")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let res = app
        .clone()
        .oneshot(act_req(
            r#"{"target":"@e3","op":"tap","capture_motion":true,"motion_frames":4}"#,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let (host_port, host_thread) = spawn_mock_preview_host();
    {
        let mut ws = state.workspace.lock().await;
        ws.get_node_mut("root").unwrap().control_port = Some(host_port);
        ws.save().unwrap();
    }
    let res = app
        .clone()
        .oneshot(act_req(r#"{"target":"@missing","op":"tap"}"#))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let rejected: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(rejected["ok"], json!(false));
    assert!(rejected["error"]
        .as_str()
        .unwrap()
        .contains("target not found"));

    let res = app
        .clone()
        .oneshot(act_req(
            r#"{"target":"@e1","op":"tap","capture_motion":true,"motion_frames":4}"#,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let act_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(act_json["live_dispatched"], json!(true));
    assert_eq!(act_json["agent_response"]["tapped"], json!("@e1"));
    let motion = act_json["motion"].as_array().unwrap();
    assert_eq!(motion.len(), 4);
    assert!(motion[0].get("capture_interval_ms").is_some());
    assert!(motion[0].get("is_hitch").is_none());

    // Live audit reads the host's real tree.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let live_audit: LayoutAuditReport =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(live_audit.evidence, "live_tree");
    assert_eq!(live_audit.source, "uikit_view_hierarchy");
    stop_mock_preview_host(host_port, host_thread);
    {
        let mut ws = state.workspace.lock().await;
        ws.get_node_mut("root").unwrap().control_port = None;
        ws.save().unwrap();
    }

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/motion")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let motion_list: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(motion_list["frames"].as_array().unwrap().len(), 4);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/motion/0/frame.png")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let m_png = to_bytes(res.into_body(), 2 * 1024 * 1024).await.unwrap();
    assert!(m_png.starts_with(PNG_SIGNATURE));

    // 3. GET `/api/canvas/nodes/root/audit` + Stored-property `requires_full_rebuild` on `/patch`
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let audit: LayoutAuditReport =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    // Host gone: the tree captured above is audited as a snapshot, labeled as such.
    assert_eq!(audit.evidence, "snapshot");
    assert!(audit.passed, "{audit:#?}");

    // A node that never had a host reports "no evidence" instead of a perfect score.
    let fresh = {
        let mut ws = state.workspace.lock().await;
        ws.fork_node(
            "root",
            Some("Never Booted"),
            BranchAxis::Variant,
            None,
            None,
        )
        .unwrap()
    };
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/canvas/nodes/{}/audit", fresh.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let none: LayoutAuditReport =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(none.evidence, "none");
    assert!(!none.passed);
    assert_eq!(none.score, 0);

    let stored_change_patch = json!({
        "path": "Sources/DemoApp/HeroCard.swift",
        "content": "struct HeroCard: View {\n    let title: String\n    let newSubtitle: String\n    var body: some View { Text(title) }\n}\n",
        "auto_compile": false
    });
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/patch")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&stored_change_patch).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let p_resp: NodePatchResponse =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert!(p_resp.layout_check.unwrap().requires_full_rebuild);
    assert_eq!(p_resp.node.status, "full_rebuild_required");
}

#[tokio::test]
async fn host_pool_server_wiring_synthesizes_preview_harness_tracks_lru_and_evicts_cleanly() {
    use std::process::Stdio;

    let dir = make_plain_fixture_repo();
    fs::write(
        dir.path().join("Sources/DemoApp/CardPreview.swift"),
        "import SwiftUI\nstruct CardPreview: View {\n    var body: some View { Text(\"Preview\") }\n}\n#Preview(\"Card Dark\") {\n    CardPreview()\n}\n",
    )
    .unwrap();

    let state = CanvasServerState::from_repo(dir.path(), Some("Root"))
        .unwrap()
        .with_max_warm_hosts(2);
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());

    // Fork 2 variant nodes so we have `root`, `n1`, `n2` against `max_warm_hosts == 2`.
    let (n1_id, n2_id) = {
        let mut ws = state.workspace.lock().await;
        let n1 = ws
            .fork_node("root", Some("CardPreview"), BranchAxis::Variant, None, None)
            .unwrap();
        let n2 = ws
            .fork_node("root", Some("Variant 2"), BranchAxis::Variant, None, None)
            .unwrap();
        (n1.id, n2.id)
    };

    // 1. Boot isolated `#Preview` harness synthesis (`spawn: false`) via HTTP endpoint!
    let boot_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{n1_id}/host/boot"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"screen_name":"CardPreview","spawn":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot_res.status(), StatusCode::OK);
    let boot_json: Value =
        serde_json::from_slice(&to_bytes(boot_res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(boot_json["ok"], true);
    assert!(boot_json["harness_swift"]
        .as_str()
        .unwrap()
        .contains("CardPreview()"));
    let harness_path = PathBuf::from(boot_json["harness_path"].as_str().unwrap());
    assert!(harness_path.is_file());

    // 2. Register 2 real zero-CPU child processes (`cat` blocked on piped stdin, zero `sleep`!)
    let child_root = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid_root = child_root.id();
    assert!(state
        .register_child_host("root", child_root, 19001)
        .await
        .unwrap()
        .is_empty());

    let child_n1 = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid_n1 = child_n1.id();
    assert!(state
        .register_child_host(&n1_id, child_n1, 19002)
        .await
        .unwrap()
        .is_empty());

    // Touch `root` via `GET /api/canvas/nodes/root/frame.png` so `n1` becomes the LRU victim!
    let touch_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/frame.png")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // The `cat` stand-in serves no frames: the touch still counts, but no picture is invented.
    assert_eq!(touch_res.status(), StatusCode::NOT_FOUND);

    let hosts_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/hosts")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let hosts_json: Value =
        serde_json::from_slice(&to_bytes(hosts_res.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(hosts_json["active_count"], 2);
    assert_eq!(hosts_json["lru_node_id"], n1_id);

    // 3. Registering a 3rd host (`n2`) MUST evict `n1` (not `root`, because `root` was touched!),
    // kill & reap `pid_n1`, and freeze `n1` in `CanvasGraph` (`control_port == None`)!
    let child_n2 = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let evicted = state
        .register_child_host(&n2_id, child_n2, 19003)
        .await
        .unwrap();
    assert_eq!(evicted.len(), 1);
    assert_eq!(evicted[0].node_id, n1_id);
    assert_eq!(evicted[0].pid, pid_n1);

    {
        let ws = state.workspace.lock().await;
        let n1_after = ws.get_node(&n1_id).unwrap();
        assert_eq!(n1_after.control_port, None);
        assert_eq!(n1_after.pid, None);
        assert_eq!(n1_after.status, "frozen");
        assert_eq!(ws.get_node("root").unwrap().control_port, Some(19001));
    }

    // 4. `POST /api/canvas/hosts/shutdown` stops & reaps remaining warm hosts (`root`, `n2`)!
    let shut_res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/hosts/shutdown")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shut_res.status(), StatusCode::OK);
    let shut_json: Value =
        serde_json::from_slice(&to_bytes(shut_res.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(shut_json["evicted"].as_array().unwrap().len(), 2);
    assert_eq!(state.host_pool.lock().await.active_count(), 0);
    let _ = pid_root;
}

#[tokio::test]
async fn axum_iphone_duo_pair_fold_toggle_fork_patch_and_host_env_routes_e2e() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("AuroraPay")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());
    let mut sse_rx = state.subscribe_events();

    // 1. POST /api/canvas/nodes/root/duo-pair -> spawns Cover (466x678) + Unfolded (951x669) + emits graph_reset
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/duo-pair")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let pair_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    let nodes = pair_json["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    let cover_id = nodes[0]["id"].as_str().unwrap().to_string();
    let unfolded_id = nodes[1]["id"].as_str().unwrap().to_string();
    assert_eq!(nodes[0]["env"]["device_model"], "iphone-duo");
    assert_eq!(nodes[0]["env"]["duo_posture"], "folded");
    assert_eq!(nodes[0]["env"]["width_pt"], 466);
    assert_eq!(nodes[0]["env"]["height_pt"], 678);
    assert_eq!(nodes[1]["env"]["duo_posture"], "unfolded");
    assert_eq!(nodes[1]["env"]["width_pt"], 951);
    assert_eq!(nodes[1]["env"]["height_pt"], 669);

    // Verify SSE emitted `node_added` (x2) + `graph_reset`
    let mut saw_reset = false;
    while let Ok(ev) = sse_rx.try_recv() {
        if matches!(ev, CanvasEvent::GraphReset { .. }) {
            saw_reset = true;
        }
    }
    assert!(saw_reset, "expected graph_reset SSE event after /duo-pair");

    // 2. POST /api/canvas/nodes/{cover_id}/fold-toggle -> unfolds to 951x669 + emits node_updated
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{cover_id}/fold-toggle"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let toggle_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(toggle_json["node"]["env"]["duo_posture"], "unfolded");
    assert_eq!(toggle_json["node"]["env"]["width_pt"], 951);
    assert!(matches!(
        sse_rx.try_recv().unwrap(),
        CanvasEvent::NodeUpdated { .. }
    ));

    // 3. Top-level `device_model` & `duo_posture` on POST /fork and PATCH /nodes/:id
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/fork")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"label":"Duo Tent","device_model":"iphone-duo","duo_posture":"tent"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let tent_node: FrameNode =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(tent_node.env.device_model.as_deref(), Some("iphone-duo"));
    assert_eq!(tent_node.env.duo_posture.as_deref(), Some("tent"));
    assert_eq!(
        (tent_node.env.width_pt, tent_node.env.height_pt),
        (669, 951)
    );

    // Unknown duo_posture string MUST fail closed with 400 BAD_REQUEST!
    let bad_posture_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/fork")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"label":"Bad Posture","device_model":"iphone-duo","duo_posture":"origami"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_posture_res.status(), StatusCode::BAD_REQUEST);

    // Non-Duo device_model MUST NOT be coerced to Duo dimensions even if duo_posture is supplied!
    let non_duo_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/fork")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"label":"iPhone 18 Pro","device_model":"iphone-18-pro","duo_posture":"unfolded"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(non_duo_res.status(), StatusCode::CREATED);
    let non_duo_node: FrameNode =
        serde_json::from_slice(&to_bytes(non_duo_res.into_body(), 512 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(
        non_duo_node.env.device_model.as_deref(),
        Some("iphone-18-pro")
    );
    assert_eq!(non_duo_node.env.duo_posture, None);
    assert_eq!(
        (non_duo_node.env.width_pt, non_duo_node.env.height_pt),
        (393, 852)
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{}", tent_node.id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"duo_posture":"unfolded_portrait"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let patched_portrait: FrameNode =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(
        (
            patched_portrait.env.width_pt,
            patched_portrait.env.height_pt
        ),
        (669, 951)
    );

    // 4. POST /host/boot on unfolded Duo node reports XCLOOM_DEVICE_MODEL=iphone-duo, XCLOOM_DUO_POSTURE=unfolded, XCLOOM_HORIZONTAL_SIZE_CLASS=regular
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri(format!("/api/canvas/nodes/{unfolded_id}/host/boot"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"spawn":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let host_json: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512 * 1024).await.unwrap()).unwrap();
    assert_eq!(host_json["host_env"]["XCLOOM_DEVICE_MODEL"], "iphone-duo");
    assert_eq!(host_json["host_env"]["XCLOOM_DUO_POSTURE"], "unfolded");
    assert_eq!(
        host_json["host_env"]["XCLOOM_HORIZONTAL_SIZE_CLASS"],
        "regular"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn hot_agent_ready_handshake_parses_ephemeral_port_and_rejects_crashed_host() {
    use std::process::{Command, Stdio};
    use tokio::io::AsyncWriteExt;

    // 1. Valid `READY <bound_port>\n` handshake resolves exact port while child is alive.
    let ready_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ready_port = ready_listener.local_addr().unwrap().port();
    let live_child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut guard = ChildBootGuard(Some(live_child));

    let writer = tokio::spawn(async move {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", ready_port))
            .await
            .unwrap();
        conn.write_all(b"READY 54321\n").await.unwrap();
    });
    let parsed = await_hot_agent_ready_port(
        ready_listener,
        guard.0.as_mut().unwrap(),
        Duration::from_secs(2),
    )
    .await
    .expect("expected READY 54321 handshake to succeed");
    writer.await.unwrap();
    assert_eq!(parsed, 54321);
    drop(guard);

    // 2. Child exiting before sending READY fails fast with 422 UNPROCESSABLE_ENTITY (never registered).
    let crash_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_child = Command::new("/usr/bin/false").spawn().unwrap();
    let mut dead_guard = ChildBootGuard(Some(dead_child));
    let err = await_hot_agent_ready_port(
        crash_listener,
        dead_guard.0.as_mut().unwrap(),
        Duration::from_secs(2),
    )
    .await
    .expect_err("crashed child must fail ready handshake");
    assert_eq!(err.0, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn session_token_guards_mutations_and_all_reads_when_bound_beyond_loopback() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("Tokens")).unwrap();
    let tok = state.session_token().to_string();
    assert_eq!(tok.len(), 64);
    let app = build_canvas_router(state.clone());

    let fork = |token: Option<&str>| {
        let mut b = Request::builder()
            .method("POST")
            .uri("/api/canvas/nodes/root/fork")
            .header("content-type", "application/json");
        if let Some(t) = token {
            b = b.header(SESSION_TOKEN_HEADER, t);
        }
        b.body(Body::from(r#"{"label":"Guarded"}"#)).unwrap()
    };
    assert_eq!(
        app.clone().oneshot(fork(None)).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.clone()
            .oneshot(fork(Some("not-the-token")))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.clone()
            .oneshot(fork(Some(&tok)))
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    // Loopback reads stay open; the Studio page itself never embeds the token.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/graph")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = to_bytes(
        app.clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap()
            .into_body(),
        8 * 1024 * 1024,
    )
    .await
    .unwrap();
    assert!(!String::from_utf8_lossy(&html).contains(&tok));

    // Bound to 0.0.0.0: every API and share-page read requires the token too.
    let lan = state
        .clone()
        .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 7878)));
    assert!(lan.reads_require_token());
    let lan_app = build_canvas_router(lan);
    for uri in ["/api/canvas/graph", "/preview/root", "/api/canvas/events"] {
        let res = lan_app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
    let res = lan_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/canvas/graph?token={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = lan_app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn graph_and_populate_report_unreadable_graph_file_instead_of_stale_view() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("Corrupt")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());
    let graph_path = CanvasWorkspace::init_or_load(repo.path(), None)
        .unwrap()
        .canvas_dir()
        .join("canvas_graph.json");
    fs::write(&graph_path, b"{ this is not a canvas graph").unwrap();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/graph")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        !res.status().is_success(),
        "corrupt graph file must not be served as OK"
    );
    let body = String::from_utf8(
        to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        body.contains("canvas_graph.json"),
        "error must name the unreadable file: {body}"
    );

    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/populate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        !res.status().is_success(),
        "populate must not plan from a stale graph"
    );
}

#[tokio::test]
async fn serve_view_merges_nodes_created_by_cli_and_broadcasts_graph_reset() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("Served")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());
    let mut events = state.subscribe_events();

    // A separate CLI process view forks while `serve` is running.
    let mut cli = CanvasWorkspace::init_or_load(repo.path(), None).unwrap();
    let external = cli
        .fork_node("root", Some("From CLI"), BranchAxis::Variant, None, None)
        .unwrap();

    assert!(state.sync_external_changes().await.unwrap());
    let mut saw = false;
    while let Ok(ev) = events.try_recv() {
        if let CanvasEvent::GraphReset { graph } = ev {
            saw |= graph.nodes.iter().any(|n| n.id == external.id);
        }
    }
    assert!(saw, "graph_reset must carry the externally created node");

    // A later Studio mutation must not erase it from disk.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"pos":[5.0,6.0]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let on_disk = CanvasWorkspace::init_or_load(repo.path(), None).unwrap();
    assert!(on_disk.get_node(&external.id).is_some());
    assert_eq!(on_disk.get_node("root").unwrap().pos, (5.0, 6.0));

    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/canvas/graph")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let graph: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert!(graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["id"] == json!(external.id)));
    assert_eq!(graph["previews"][&external.id]["live"], json!(false));
    assert!(graph["project"]["swift_file_count"].as_u64().unwrap() >= 2);
}

#[cfg(unix)]
#[tokio::test]
async fn variant_agents_run_in_background_while_graph_stays_readable() {
    let repo = make_plain_fixture_repo();
    let gate_dir = TempDir::new().unwrap();
    let fifo = gate_dir.path().join("agent_gate.fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    // The agent blocks on the FIFO until the test releases it (no sleeps).
    let cmd = format!(
        "cat {} > /dev/null && printf '// edited\\n' >> Sources/DemoApp/ContentView.swift",
        fifo.display()
    );
    let state = CanvasServerState::from_repo(repo.path(), Some("Agents"))
        .unwrap()
        .with_agent_cmd(cmd);
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());
    let mut events = state.subscribe_events();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/variants")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"prompt":"Bolder CTA","count":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(created["agent_configured"], json!(true));
    let vid = created["nodes"][0]["id"].as_str().unwrap().to_string();

    // The agent is still blocked, yet the graph is readable right away.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/canvas/graph")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let fifo_w = fifo.clone();
    tokio::task::spawn_blocking(move || fs::write(fifo_w, b"go\n").unwrap())
        .await
        .unwrap();
    let final_status = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(CanvasEvent::NodeUpdated { node }) = events.recv().await
                && node.id == vid
                && matches!(
                    node.agent_status.as_deref(),
                    Some("edited" | "no_changes" | "failed")
                )
            {
                return node.agent_status.unwrap();
            }
        }
    })
    .await
    .expect("agent outcome event");
    assert_eq!(final_status, "edited");
}

#[tokio::test]
async fn variants_without_agent_report_needs_agent_with_a_hint() {
    let repo = make_plain_fixture_repo();
    let mut state = CanvasServerState::from_repo(repo.path(), Some("NoAgent")).unwrap();
    state.default_agent_cmd = None;
    let tok = state.session_token().to_string();
    let res = build_canvas_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/variants")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"prompt":"Try","count":2}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let body: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["agent_configured"], json!(false));
    assert!(body["hint"]
        .as_str()
        .unwrap()
        .contains("XCLOOM_CANVAS_AGENT_CMD"));
    for n in body["nodes"].as_array().unwrap() {
        assert_eq!(n["agent_status"], json!("needs_agent"));
    }
}

#[tokio::test]
async fn boot_harness_mounts_named_preview_body_not_its_title_and_labels_macos_host() {
    let repo = make_plain_fixture_repo();
    fs::write(
        repo.path().join("Sources/DemoApp/HomeView.swift"),
        "import SwiftUI\nstruct HomeView: View {\n    var body: some View { Text(\"Home\") }\n}\n#Preview(\"Home\") {\n    HomeView()\n        .padding(8)\n}\n",
    )
    .unwrap();
    let state = CanvasServerState::from_repo(repo.path(), Some("Boot")).unwrap();
    let tok = state.session_token().to_string();
    let res = build_canvas_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/host/boot")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"screen_name":"Home","spawn":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let boot: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    let harness = boot["harness_swift"].as_str().unwrap();
    assert!(
        harness.contains("AnyView(XCLoomPreviewBody())"),
        "{harness}"
    );
    assert!(
        harness.contains("HomeView()\n        .padding(8)"),
        "{harness}"
    );
    assert!(!harness.contains("AnyView(Home())"), "{harness}");
    assert_eq!(boot["host_kind"], json!(MACOS_PREVIEW_HOST_KIND));
    assert!(boot["note"]
        .as_str()
        .unwrap()
        .contains("not an iOS Simulator"));
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_stops_serve_and_reaps_preview_host_children_by_pid() {
    use std::process::Stdio;
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("Signals")).unwrap();
    let child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    state.register_child_host("root", child, 0).await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // Handlers are installed before the signal is sent, so the default action never runs.
    let shutdown = os_shutdown_signal().unwrap();
    let server = tokio::spawn(serve_canvas_on_listener(state.clone(), listener, shutdown));
    assert!(Command::new("kill")
        .args(["-HUP", &std::process::id().to_string()])
        .status()
        .unwrap()
        .success());
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("serve must stop on SIGHUP")
        .unwrap()
        .unwrap();

    assert_eq!(state.host_pool.lock().await.active_count(), 0);
    let alive = Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(!alive, "preview host child {pid} must be reaped");
    let ws = state.workspace.lock().await;
    assert_eq!(ws.get_node("root").unwrap().pid, None);
}

#[tokio::test]
async fn motion_video_routes_enforce_auth_mp4_validation_range_206_416_413_and_delete() {
    use crate::motion_video::test_helpers::build_minimal_valid_mp4;
    use crate::motion_video::{MAX_MOTION_VIDEO_BYTES, MAX_MOTION_VIDEO_HTTP_BODY_BYTES};

    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("MotionVideo")).unwrap();
    let token = state.session_token().to_string();
    let mut events = state.subscribe_events();
    let app = build_canvas_router(state.clone());

    // 1. Absent clip returns 404 (never placeholder video).
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/nodes/root/motion.mp4")
                .header("host", "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let valid_mp4 = build_minimal_valid_mp4(1000, 2400, 1179, 2556);

    // 2. Missing session token on POST returns 401.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/nodes/root/motion-video")
                .header("host", "127.0.0.1:7878")
                .body(Body::from(valid_mp4.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 3. Garbage / PNG / truncated MP4 returns 400 Bad Request.
    for bad in [
        b"\x89PNG\r\n\x1a\nnot-an-mp4".to_vec(),
        b"plain text".to_vec(),
        valid_mp4[..valid_mp4.len() - 4].to_vec(),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/canvas/nodes/root/motion-video")
                    .header("host", "127.0.0.1:7878")
                    .header(SESSION_TOKEN_HEADER, &token)
                    .body(Body::from(bad))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    // 4. Oversized (> 16 MiB and > 16 MiB + 64 KiB) returns 413 Payload Too Large.
    for oversize_len in [
        (MAX_MOTION_VIDEO_BYTES as usize) + 1,
        MAX_MOTION_VIDEO_HTTP_BODY_BYTES + 1,
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/canvas/nodes/root/motion-video")
                    .header("host", "127.0.0.1:7878")
                    .header(SESSION_TOKEN_HEADER, &token)
                    .body(Body::from(vec![0u8; oversize_len]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "expected 413 for body size {oversize_len}"
        );
    }

    // 5. Valid MP4 POST succeeds, stores clip, updates node, emits SSE NodeUpdated.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/nodes/root/motion-video?source=test_upload")
                .header("host", "127.0.0.1:7878")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::from(valid_mp4.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["ok"], json!(true));
    assert_eq!(body["motion_video"]["bytes"], json!(valid_mp4.len() as u64));
    assert_eq!(body["motion_video"]["duration_ms"], json!(2400));
    assert_eq!(body["motion_video"]["width"], json!(1179));
    assert_eq!(body["motion_video"]["height"], json!(2556));
    assert_eq!(body["motion_video"]["codec"], json!("h264"));
    assert_eq!(body["motion_video"]["source"], json!("test_upload"));
    assert_eq!(
        body["motion_video"]["path_rel"],
        json!("nodes/root/motion.mp4")
    );

    let ev = events.try_recv().expect("NodeUpdated SSE event emitted");
    match ev {
        CanvasEvent::NodeUpdated { node } => {
            assert_eq!(node.id, "root");
            assert!(node.motion_video.is_some());
        }
        other => panic!("expected NodeUpdated event, got {other:?}"),
    }

    // 6. Full GET returns 200 OK with video/mp4 and Accept-Ranges: bytes.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/nodes/root/motion.mp4")
                .header("host", "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("video/mp4")
    );
    assert_eq!(
        res.headers()
            .get(header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    let full_bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(&full_bytes[..], &valid_mp4[..]);

    // 7. Range GET returns 206 Partial Content with exact Content-Range & Content-Length.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/nodes/root/motion.mp4")
                .header("host", "127.0.0.1:7878")
                .header(header::RANGE, "bytes=0-15")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        res.headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes 0-15/{}", valid_mp4.len()).as_str())
    );
    assert_eq!(
        res.headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("16")
    );
    let partial_bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(&partial_bytes[..], &valid_mp4[..16]);

    // 8. Unsatisfiable Range returns 416 Range Not Satisfiable.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/nodes/root/motion.mp4")
                .header("host", "127.0.0.1:7878")
                .header(header::RANGE, "bytes=999999-")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        res.headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes */{}", valid_mp4.len()).as_str())
    );

    // 8b. RFC 9110 §14.2: unknown unit (`items=0-5`), multi-range (`bytes=0-5, 10-15`), and
    //     `HEAD` with `Range` all ignore Range and return 200 OK.
    for range_val in ["items=0-5", "bytes=0-5, 10-15"] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/canvas/nodes/root/motion.mp4")
                    .header("host", "127.0.0.1:7878")
                    .header(header::RANGE, range_val)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "Range '{range_val}' must return 200 OK"
        );
        let b = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(&b[..], &valid_mp4[..]);
    }

    let head_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("HEAD")
                .uri("/api/canvas/nodes/root/motion.mp4")
                .header("host", "127.0.0.1:7878")
                .header(header::RANGE, "bytes=0-15")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_res.status(), StatusCode::OK);
    assert_eq!(
        head_res
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(valid_mp4.len().to_string().as_str())
    );
    let head_body = to_bytes(head_res.into_body(), 1024 * 1024).await.unwrap();
    assert!(head_body.is_empty());

    // 8c. Valid MP4 larger than Axum's default 2 MiB limit (2.5 MiB) succeeds via DefaultBodyLimit.
    let large_mp4 = crate::motion_video::test_helpers::build_valid_mp4_with_track(
        1000,
        3000,
        Some((1000, 3000)),
        Some(90),
        1170,
        2532,
        2_500_000,
    );
    assert!(large_mp4.len() > 2 * 1024 * 1024);
    let large_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/nodes/root/motion-video")
                .header("host", "127.0.0.1:7878")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::from(large_mp4.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        large_res.status(),
        StatusCode::OK,
        "> 2 MiB valid MP4 upload must succeed (guards DefaultBodyLimit)"
    );
    let large_body: Value =
        serde_json::from_slice(&to_bytes(large_res.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(
        large_body["motion_video"]["bytes"],
        json!(large_mp4.len() as u64)
    );
    assert_eq!(large_body["motion_video"]["frame_count"], json!(90));
    assert_eq!(large_body["motion_video"]["is_static_frame"], json!(false));

    // 9. Non-loopback bind requires session token on GET /motion.mp4 (same as /frame.png).
    let lan_state = state
        .clone()
        .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 7878)));
    let lan_app = build_canvas_router(lan_state);
    let res = lan_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/nodes/root/motion.mp4")
                .header("host", "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 10. DELETE removes clip and updates node, then GET returns 404.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/canvas/nodes/root/motion-video")
                .header("host", "127.0.0.1:7878")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let del_body: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(del_body["ok"], json!(true));
    assert_eq!(del_body["deleted"], json!(true));
    assert!(del_body["node"]["motion_video"].is_null());

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/nodes/root/motion.mp4")
                .header("host", "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tier3_single_focused_stream_preemption_gesture_forwarding_and_multi_surface() {
    use axum::routing::{get as axum_get, post as axum_post};
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine as _;
    use std::sync::Mutex as StdMutex;
    use xcloom_sandbox::{encode_rgba_to_png, RgbaFrame as SandboxRgbaFrame};

    // 1. Stand up a real local loopback preview host serving `/frame` and `/act`.
    let solid_png_a = encode_rgba_to_png(
        &SandboxRgbaFrame::new(16, 24, [40, 120, 240, 255].repeat(16 * 24)).unwrap(),
    )
    .unwrap();
    let solid_png_b = encode_rgba_to_png(
        &SandboxRgbaFrame::new(16, 16, [220, 90, 60, 255].repeat(16 * 16)).unwrap(),
    )
    .unwrap();
    let recorded_acts: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));

    let png_for_host = solid_png_a.clone();
    let acts_for_host = recorded_acts.clone();
    let host_router = Router::new()
        .route(
            "/frame",
            axum_get(move || {
                let bytes = png_for_host.clone();
                async move { ([(header::CONTENT_TYPE, "image/png")], bytes) }
            }),
        )
        .route(
            "/act",
            axum_post(move |Json(payload): Json<Value>| {
                let acts = acts_for_host.clone();
                async move {
                    acts.lock().unwrap().push(payload.clone());
                    Json(json!({ "ok": true, "received": payload }))
                }
            }),
        );
    let host_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_port = host_listener.local_addr().unwrap().port();
    let host_task = tokio::spawn(async move {
        let _ = axum::serve(host_listener, host_router).await;
    });

    // 2. Initialize canvas server with root + child node (`node-b`).
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("ContentView.swift"),
        "import SwiftUI\nstruct ContentView: View { var body: some View { Text(\"Hi\") } }\n",
    )
    .unwrap();
    let state = CanvasServerState::from_repo(tmp.path(), Some("Tier3Test")).unwrap();
    let child_id = {
        let mut ws = state.workspace.lock().await;
        if let Some(root) = ws.get_node_mut("root") {
            root.control_port = Some(host_port);
        }
        ws.save().unwrap();
        let child = ws
            .fork_node("root", Some("Variant B"), BranchAxis::Variant, None, None)
            .unwrap();
        if let Some(c_mut) = ws.get_node_mut(&child.id) {
            c_mut.control_port = Some(host_port);
        }
        ws.save().unwrap();
        child.id
    };

    let token = state.session_token().to_string();
    let canvas_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let canvas_addr = canvas_listener.local_addr().unwrap();
    let canvas_state = state.clone().with_bind_addr(canvas_addr);
    let canvas_task = tokio::spawn(async move {
        let _ = axum::serve(canvas_listener, build_canvas_router(canvas_state)).await;
    });

    let client = xcloom_core::http_client::loopback_client();
    let base = format!("http://{canvas_addr}");

    // 3. Stream `/api/nodes/root/stream?format=mjpeg&fps=60&max_frames=2` and verify valid MJPEG parts.
    let mjpeg_resp = client
        .get(format!(
            "{base}/api/nodes/root/stream?format=mjpeg&fps=60&max_frames=2"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(mjpeg_resp.status(), StatusCode::OK);
    assert!(mjpeg_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("multipart/x-mixed-replace") && ct.contains("xcloomframe")));
    let mjpeg_bytes = mjpeg_resp.bytes().await.unwrap();
    let boundary_hits = mjpeg_bytes
        .windows(b"--xcloomframe".len())
        .filter(|w| *w == b"--xcloomframe")
        .count();
    assert_eq!(boundary_hits, 2, "expected 2 MJPEG multipart frames");

    // 4. Stream `/api/canvas/nodes/root/stream?format=chunked&fps=60&max_frames=2` and verify XCLF header.
    let bin_resp = client
        .get(format!(
            "{base}/api/canvas/nodes/root/stream?format=chunked&fps=60&max_frames=2"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bin_resp.status(), StatusCode::OK);
    let bin_bytes = bin_resp.bytes().await.unwrap();
    assert!(bin_bytes.starts_with(b"XCLF"));
    assert_eq!(bin_bytes[4], 1);
    assert_eq!(bin_bytes[5], MEDIA_KIND_PNG);

    // 5. Verify single-focused-node preemption: open unbounded stream on `root`, then focus `child_id`.
    let mut live_a = client
        .get(format!("{base}/api/nodes/root/stream?format=mjpeg&fps=30"))
        .send()
        .await
        .unwrap();
    assert_eq!(live_a.status(), StatusCode::OK);
    let first_chunk = live_a
        .chunk()
        .await
        .unwrap()
        .expect("first frame from root");
    assert!(!first_chunk.is_empty());

    let focus_resp = client
        .post(format!("{base}/api/nodes/{child_id}/focus"))
        .header(SESSION_TOKEN_HEADER, &token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(focus_resp.status(), StatusCode::OK);
    let focus_body: Value = focus_resp.json().await.unwrap();
    assert_eq!(focus_body["focused_node_id"], json!(child_id));
    assert_eq!(focus_body["preempted_node_id"], json!("root"));

    // Draining `live_a` must terminate promptly after preemption (no infinite hang!).
    let drain_res = tokio::time::timeout(Duration::from_secs(3), async move {
        while let Some(_chunk) = live_a.chunk().await.unwrap() {}
    })
    .await;
    assert!(
        drain_res.is_ok(),
        "preempted stream for 'root' must close promptly when another node focuses"
    );

    // 6. Verify continuous gesture forwarding on `/api/nodes/root/gesture` (tap, drag, scroll, pinch).
    for payload in [
        json!({ "kind": "tap", "x": 0.5, "y": 0.25 }),
        json!({ "kind": "drag", "x": 0.5, "y": 0.7, "end_x": 0.5, "end_y": 0.2, "duration_ms": 200 }),
        json!({ "kind": "scroll", "x": 0.5, "y": 0.5, "delta_y": 140.0 }),
        json!({ "kind": "pinch", "x": 0.5, "y": 0.5, "scale": 1.6, "spread_pt": 70.0 }),
    ] {
        let g_resp = client
            .post(format!("{base}/api/nodes/root/gesture"))
            .header(SESSION_TOKEN_HEADER, &token)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(g_resp.status(), StatusCode::OK, "gesture {payload} failed");
        let g_json: Value = g_resp.json().await.unwrap();
        assert_eq!(g_json["ok"], json!(true));
        assert_eq!(g_json["dispatched"], json!(true));
        assert_eq!(g_json["driver"], json!("live_preview_host"));
    }
    assert_eq!(recorded_acts.lock().unwrap().len(), 4);

    // 7. Verify multi-surface capture + GET manifest + GET surface PNGs + composite board PNG.
    let cap_resp = client
        .post(format!("{base}/api/canvas/nodes/root/surfaces/capture"))
        .header(SESSION_TOKEN_HEADER, &token)
        .json(&json!({
            "main_app_png_base64": BASE64_STANDARD.encode(&solid_png_a),
            "home_widget_png_base64": BASE64_STANDARD.encode(&solid_png_b),
            "padding": 8,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cap_resp.status(), StatusCode::OK);
    let cap_json: Value = cap_resp.json().await.unwrap();
    assert_eq!(cap_json["ok"], json!(true));
    assert_eq!(cap_json["manifest"]["captured_count"], json!(2));
    assert_eq!(cap_json["manifest"]["board_file_name"], json!("board.png"));

    for surface_slug in ["main_app", "home_widget", "board"] {
        let img_resp = client
            .get(format!(
                "{base}/api/canvas/nodes/root/surfaces/{surface_slug}/frame.png"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(img_resp.status(), StatusCode::OK);
        let png = img_resp.bytes().await.unwrap();
        assert!(png.starts_with(PNG_SIGNATURE));
    }

    // Uncaptured companion surface must return 404 (never fabricated).
    let uncaptured = client
        .get(format!(
            "{base}/api/canvas/nodes/root/surfaces/lock_screen_live_activity/frame.png"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(uncaptured.status(), StatusCode::NOT_FOUND);

    canvas_task.abort();
    host_task.abort();
}

// =========================================================================
// Regression tests for Canvas streaming bugs A, B, and C
// =========================================================================

#[test]
fn bug_a_auto_stream_backend_selects_axe_across_1_to_60_hz_and_shares_args() {
    let udid = "550E8400-E29B-41D4-A716-446655440000";
    // Bug A: requesting 31..=60 fps in auto mode MUST keep `SimulatorAxe` when `axe` is
    // available — never inverting to per-frame `simctl io screenshot` subprocess spawning!
    for hz in [1u8, 15, 30, 31, 45, MAX_STREAM_TARGET_HZ] {
        let backend = select_auto_stream_backend(udid.to_string(), 75, hz, true);
        assert_eq!(
            backend,
            StreamBackend::SimulatorAxe {
                udid: udid.to_string(),
                quality: 75,
            },
            "auto mode at {hz} Hz must select SimulatorAxe when axe is available"
        );
    }
    // Falls back to SimulatorSimctl ONLY when `axe` is unavailable.
    assert_eq!(
        select_auto_stream_backend(udid.to_string(), 75, 30, false),
        StreamBackend::SimulatorSimctl {
            udid: udid.to_string()
        }
    );

    // Shared axe argument builder clamps to AXE_MAX_STREAM_FPS (30) cleanly without duplicating args.
    let args = axe_mjpeg_stream_args(udid, 60, 80);
    assert_eq!(
        args,
        vec![
            "stream-video",
            "--udid",
            udid,
            "--format",
            "mjpeg",
            "--fps",
            &AXE_MAX_STREAM_FPS.to_string(),
            "--quality",
            "80",
        ]
    );
}

#[tokio::test]
async fn bug_a_latest_frame_channel_drops_stale_frames_and_preemption_cancels_blocked_pump() {
    // 1. Drop-oldest semantics: pushing 5 frames before the slow consumer reads delivers ONLY the
    //    latest frame (frame #5) and records 4 dropped frames — zero lag accumulation!
    let (tx, mut rx) = latest_frame_channel();
    for i in 1u8..=5 {
        assert!(tx.push_latest(axum::body::Bytes::from(vec![i; 4])));
    }
    assert_eq!(tx.dropped_frames(), 4);
    let latest = rx.recv_latest().await.expect("latest frame");
    assert_eq!(latest.as_ref(), &[5u8; 4]);
    drop(tx);
    assert!(rx.recv_latest().await.is_none());

    // 2. Preemption cancels a bounded frame pump even when the consumer stops draining (channel full),
    //    and immediately drops the FrameSource (which drops any Child with kill_on_drop(true))!
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saturated_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let dropped_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    struct FastDropTrackingSource {
        dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
        saturated_notify: std::sync::Arc<tokio::sync::Notify>,
        dropped_notify: std::sync::Arc<tokio::sync::Notify>,
        seq: u8,
    }
    impl Drop for FastDropTrackingSource {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.dropped_notify.notify_one();
        }
    }
    impl FrameSource for FastDropTrackingSource {
        fn next_frame<'a>(
            &'a mut self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<RawStreamFrame>> + Send + 'a>>
        {
            self.seq = self.seq.wrapping_add(1);
            let b = self.seq;
            if b == 5 {
                self.saturated_notify.notify_one();
            }
            Box::pin(async move {
                Some(RawStreamFrame {
                    content_type: "image/png",
                    media_kind: MEDIA_KIND_PNG,
                    bytes: vec![b; 16],
                })
            })
        }
    }

    let coord = LiveStreamCoordinator::new();
    let (lease, _) = coord.acquire_stream("node-a", "test_source", 60);
    let saturated_wait = saturated_notify.notified();
    let dropped_wait = dropped_notify.notified();
    // Keep `_body` alive without reading so bounded mpsc channel fills and blocks on `tx.send(...)`.
    let _body = spawn_frame_pump(
        FastDropTrackingSource {
            dropped: std::sync::Arc::clone(&dropped),
            saturated_notify: std::sync::Arc::clone(&saturated_notify),
            dropped_notify: std::sync::Arc::clone(&dropped_notify),
            seq: 0,
        },
        lease,
        false,
        Some(100),
    );
    // Wait until producer has emitted enough frames to fill the 4-slot channel and park on `tx.send(...)`.
    tokio::time::timeout(Duration::from_secs(2), saturated_wait)
        .await
        .expect("producer should fill bounded channel");
    tokio::task::yield_now().await;
    assert!(
        !dropped.load(std::sync::atomic::Ordering::SeqCst),
        "source should still be active before preemption"
    );

    // Preempt by focusing another node: `tokio::select!` around `send` MUST abort immediately!
    let change = coord.focus_node(Some("node-b".to_string()));
    assert_eq!(change.preempted_node_id.as_deref(), Some("node-a"));

    tokio::time::timeout(Duration::from_secs(2), dropped_wait)
        .await
        .expect("preempted frame pump leaked source while blocked on slow consumer send");
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn bug_a_stream_startup_failure_returns_502_not_silent_empty_200() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("BugAStartupFail")).unwrap();

    // Allocate an unused closed loopback port so LiveHost startup probe fails immediately.
    let dead_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    {
        let mut ws = state.workspace.lock().await;
        ws.get_node_mut("root").unwrap().control_port = Some(dead_port);
        ws.save().unwrap();
    }

    let app = build_canvas_router(state.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/stream?source=host&fps=30")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_GATEWAY,
        "unreachable stream backend must fail before 200 OK instead of returning a silent empty 200 stream"
    );
    let body: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("stream startup"),
        "unexpected error body: {body}"
    );
}

#[tokio::test]
async fn bug_b_get_frame_png_is_read_only_no_disk_write_and_no_preview_updated_event() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("BugBReadOnlyGet")).unwrap();
    let (host_port, host_thread) = spawn_mock_preview_host();

    let (frame_png_path, frame_meta_path) = {
        let mut ws = state.workspace.lock().await;
        let root = ws.get_node_mut("root").unwrap();
        root.control_port = Some(host_port);
        let png_path = root.frame_png_path.clone();
        let meta_path = png_path.parent().unwrap().join("frame.json");
        ws.save().unwrap();
        let _ = fs::remove_file(&png_path);
        let _ = fs::remove_file(&meta_path);
        (png_path, meta_path)
    };
    assert!(!frame_png_path.exists());
    assert!(!frame_meta_path.exists());

    let mut events_rx = state.subscribe_events();
    let app = build_canvas_router(state.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/canvas/nodes/root/frame.png")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    stop_mock_preview_host(host_port, host_thread);

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(bytes.starts_with(PNG_SIGNATURE));

    // Must NOT write frame.png or frame.json on read-only GET!
    assert!(
        !frame_png_path.exists(),
        "GET /frame.png must not write frame.png to disk"
    );
    assert!(
        !frame_meta_path.exists(),
        "GET /frame.png must not write frame.json to disk"
    );
    // Must NOT broadcast PreviewUpdated (which would self-trigger SSE -> GET polling loops)!
    assert!(
        events_rx.try_recv().is_err(),
        "GET /frame.png must not broadcast CanvasEvent::PreviewUpdated"
    );
}

#[tokio::test]
async fn bug_c_post_act_without_preview_host_or_with_simulator_udid_returns_409_not_fake_200() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("BugCActNoHost")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());

    // 1. Node with neither preview host nor simulator_udid -> 409 Conflict (NOT 200 ok:true "nothing was tapped").
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/act")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target":"@e1","op":"tap"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["ok"], json!(false));
    assert_eq!(body["code"], json!("no_active_preview_host"));

    // 2. Node bound to simulator_udid without a preview host -> 409 Conflict directing caller to /gesture!
    {
        let mut ws = state.workspace.lock().await;
        ws.get_node_mut("root").unwrap().simulator_udid =
            Some("550E8400-E29B-41D4-A716-446655440000".to_string());
        ws.save().unwrap();
    }
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/act")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target":"@e1","op":"tap"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["ok"], json!(false));
    assert_eq!(body["code"], json!("simulator_requires_gesture_route"));
    assert!(
        body["error"].as_str().unwrap_or("").contains("/gesture"),
        "expected /gesture guidance in error: {body}"
    );
}

#[tokio::test]
async fn post_node_focus_clear_true_pauses_and_unfocuses_active_live_stream() {
    let repo = make_plain_fixture_repo();
    let state = CanvasServerState::from_repo(repo.path(), Some("FocusClearTest")).unwrap();
    let tok = state.session_token().to_string();
    let app = build_canvas_router(state.clone());

    // Focus root first and verify live_stream records it.
    let focus_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/focus")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"user_focus"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(focus_resp.status(), StatusCode::OK);
    let focus_body: Value =
        serde_json::from_slice(&to_bytes(focus_resp.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(focus_body["focused_node_id"], json!("root"));

    // Acquire an active live stream lease on `root`, then POST {"clear": true} to pause it.
    let (lease, _) = state.live_stream.acquire_stream("root", "live_host", 30);
    let mut cancel_rx = lease.cancel_receiver();
    assert!(!*cancel_rx.borrow());

    let clear_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .header(SESSION_TOKEN_HEADER, tok.as_str())
                .uri("/api/canvas/nodes/root/focus")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"clear":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clear_resp.status(), StatusCode::OK);
    let clear_body: Value =
        serde_json::from_slice(&to_bytes(clear_resp.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(clear_body["ok"], json!(true));
    assert!(
        clear_body["focused_node_id"].is_null(),
        "clear:true must return focused_node_id: null, got {clear_body}"
    );
    assert_eq!(clear_body["preempted_node_id"], json!("root"));
    assert!(clear_body["stream"]["focused_node_id"].is_null());
    assert!(
        *cancel_rx.borrow() || cancel_rx.changed().await.is_ok(),
        "clear:true must cancel the active stream lease"
    );
    assert!(*cancel_rx.borrow());
}
