use super::*;
use crate::build_flow::run_build_flow;
use crate::output::{error_code, render_cli_error_json, EXIT_FAILURE};
use axum::extract::State as AxumState;
use axum::http::{header::RETRY_AFTER, HeaderMap, StatusCode as AxStatus};
use axum::response::IntoResponse;
use axum::routing::{post, put};
use axum::{Json, Router};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[derive(Default)]
struct MockRemoteState {
    missing_calls: AtomicUsize,
    batch_calls: AtomicUsize,
    put_calls: AtomicUsize,
    manifest_calls: AtomicUsize,
    captured_manifests: Mutex<Vec<Value>>,
    captured_idempotency_keys: Mutex<Vec<Option<String>>>,
    next_manifest_responses: Mutex<Vec<(AxStatus, Option<u64>, Value)>>,
}

async fn start_mock_remote(state: Arc<MockRemoteState>) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v1/blobs/missing",
            post(|AxumState(st): AxumState<Arc<MockRemoteState>>, Json(body): Json<Value>| async move {
                st.missing_calls.fetch_add(1, AtomicOrdering::SeqCst);
                let hashes = body["hashes"].clone();
                Json(json!({ "missing": hashes }))
            }),
        )
        .route(
            "/v1/blobs/batch",
            post(|AxumState(st): AxumState<Arc<MockRemoteState>>| async move {
                st.batch_calls.fetch_add(1, AtomicOrdering::SeqCst);
                AxStatus::OK
            }),
        )
        .route(
            "/v1/blobs/{sha}",
            put(|AxumState(st): AxumState<Arc<MockRemoteState>>| async move {
                st.put_calls.fetch_add(1, AtomicOrdering::SeqCst);
                AxStatus::OK
            }),
        )
        .route(
            "/v1/builds/manifest",
            post(
                |AxumState(st): AxumState<Arc<MockRemoteState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.manifest_calls.fetch_add(1, AtomicOrdering::SeqCst);
                    st.captured_manifests.lock().unwrap().push(body);
                    let idem = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    st.captured_idempotency_keys.lock().unwrap().push(idem);
                    let next = {
                        let mut q = st.next_manifest_responses.lock().unwrap();
                        if q.is_empty() {
                            (
                                AxStatus::OK,
                                None,
                                json!({
                                    "build_id": "bld_default",
                                    "status": "queued",
                                    "source_manifest_id": "smf_default"
                                }),
                            )
                        } else {
                            q.remove(0)
                        }
                    };
                    let mut headers = HeaderMap::new();
                    if let Some(ra) = next.1 {
                        headers.insert(RETRY_AFTER, ra.to_string().parse().unwrap());
                    }
                    (next.0, headers, Json(next.2)).into_response()
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

fn remote_build_args(repo: &Path, url: &str, token: &str, slot: &str) -> BuildArgs {
    BuildArgs {
        repo: repo.to_string_lossy().into_owned(),
        git_ref: "HEAD".into(),
        dirty: true,
        remote: true,
        no_wait: true,
        json: true,
        url: url.into(),
        token: token.into(),
        slot: slot.into(),
        ..Default::default()
    }
}

#[test]
fn warm_stat_cache_skips_hashing_unchanged_files_and_detects_mode_and_content_edits() {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/A.swift"), "let a = 1\n").unwrap();
    fs::write(repo.join("Sources/B.swift"), "let b = 2\n").unwrap();
    fs::write(repo.join("Sources/C.swift"), "let c = 3\n").unwrap();

    let scan1 = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, None).unwrap();
    assert_eq!(scan1.files.len(), 3);

    let state = LastSyncState {
        server_url: "https://cloud.xcloom.dev".into(),
        repo_id: "repo_demo".into(),
        slot_fingerprint: "fp1".into(),
        base_manifest_id: "smf_1".into(),
        saved_at: 100,
        files: cached_files_from_scanned(&scan1),
    };
    let hints = sync_hints_from_state(&state);

    // Second scan with zero changes must hit stat cache for every file (zero hashing!).
    let scan2 = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, Some(&hints)).unwrap();
    assert_eq!(scan2.stat_cache_hits, 3);
    assert_eq!(scan2.hashed_files, 0);

    // Modify one file (different length guarantees stat miss even on coarse-tick FS).
    fs::write(repo.join("Sources/B.swift"), "let b = 2000\n").unwrap();
    let scan3 = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, Some(&hints)).unwrap();
    assert_eq!(scan3.stat_cache_hits, 2);
    assert_eq!(scan3.hashed_files, 1);

    let plan = build_inline_delta_plan(&state, &scan3);
    match plan {
        InlineDeltaPlan::Ready { delta, .. } => {
            assert_eq!(delta.base_manifest_id, "smf_1");
            assert_eq!(delta.entries.len(), 1);
            assert_eq!(delta.entries[0].path, "Sources/B.swift");
            assert!(delta.deleted_paths.is_empty());
        }
        other => panic!("expected Ready plan, got {other:?}"),
    }

    // Mode-only change (`chmod +x`) must also miss stat cache and emit a delta entry.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let state3 = LastSyncState {
            files: cached_files_from_scanned(&scan3),
            ..state.clone()
        };
        let hints3 = sync_hints_from_state(&state3);
        let mut perms = fs::metadata(repo.join("Sources/A.swift"))
            .unwrap()
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(repo.join("Sources/A.swift"), perms).unwrap();

        let scan4 = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, Some(&hints3)).unwrap();
        assert_eq!(scan4.hashed_files, 1);
        assert_eq!(scan4.stat_cache_hits, 2);
        match build_inline_delta_plan(&state3, &scan4) {
            InlineDeltaPlan::Ready { delta, .. } => {
                assert_eq!(delta.entries.len(), 1);
                assert_eq!(delta.entries[0].path, "Sources/A.swift");
                assert_eq!(delta.entries[0].mode, 0o755);
            }
            other => panic!("expected Ready plan after chmod, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn remote_build_uses_inline_delta_fast_path_on_warm_edit_and_respects_ignores() {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(repo.join(".gitignore"), ".env\n").unwrap();
    fs::write(repo.join(".env"), "SECRET_KEY=top_secret_never_upload\n").unwrap();
    fs::write(repo.join("Sources/App.swift"), "print(\"v1\")\n").unwrap();
    fs::write(repo.join("Sources/Old.swift"), "let old = 1\n").unwrap();

    let st = Arc::new(MockRemoteState::default());
    st.next_manifest_responses.lock().unwrap().extend([
        (
            AxStatus::OK,
            None,
            json!({
                "build_id": "bld_cold_1",
                "status": "queued",
                "source_manifest_id": "smf_1"
            }),
        ),
        (
            AxStatus::OK,
            None,
            json!({
                "build_id": "bld_warm_2",
                "status": "queued",
                "source_manifest_id": "smf_2"
            }),
        ),
        (
            AxStatus::OK,
            None,
            json!({
                "build_id": "bld_warm_3",
                "status": "queued",
                "source_manifest_id": "smf_2"
            }),
        ),
    ]);
    let (url, srv) = start_mock_remote(st.clone()).await;
    let secret_tok = "tok_secret_inline_delta_test_999";
    let args = remote_build_args(repo, &url, secret_tok, "slot-a");

    // 1. Cold run: uploads blobs and sends full manifest; persists `.xcloom/last-sync.json`.
    let b1 = run_build_flow(&args, "build").await.unwrap();
    assert_eq!(b1["build_id"], "bld_cold_1");
    // `--no-wait`: submit phases only, no stream/queue/download timings.
    let cp1 = b1["client_phases"]
        .as_object()
        .expect("client_phases on --no-wait");
    assert_eq!(cp1["sync_path"], "full");
    for k in [
        "prepare_ms",
        "scan_ms",
        "upload_ms",
        "create_ms",
        "cli_total_ms",
    ] {
        assert!(cp1[k].as_f64().is_some_and(|v| v >= 0.0), "{k}: {b1}");
    }
    for k in [
        "inline_delta_fallback_ms",
        "queue_wait_ms",
        "stream_ms",
        "explain_ms",
        "download_ms",
    ] {
        assert!(
            !cp1.contains_key(k),
            "{k} must be omitted on --no-wait: {b1}"
        );
    }
    assert_eq!(st.missing_calls.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(st.batch_calls.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(st.manifest_calls.load(AtomicOrdering::SeqCst), 1);

    let last_sync_path = repo.join(".xcloom/last-sync.json");
    assert!(
        last_sync_path.is_file(),
        "must persist .xcloom/last-sync.json"
    );
    let raw_cache = fs::read_to_string(&last_sync_path).unwrap();
    assert!(
        !raw_cache.contains(secret_tok),
        "raw bearer token must never be written into .xcloom/last-sync.json"
    );

    // 2. Warm run: modify 1 file, add 1 file, delete 1 file, and modify ignored `.env` + `.git/HEAD`.
    fs::write(repo.join("Sources/App.swift"), "print(\"v2 updated\")\n").unwrap();
    fs::write(repo.join("Sources/New.swift"), "struct NewFeature {}\n").unwrap();
    fs::remove_file(repo.join("Sources/Old.swift")).unwrap();
    fs::write(repo.join(".env"), "SECRET_KEY=changed_secret\n").unwrap();
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/dev\n").unwrap();

    let b2 = run_build_flow(&args, "build").await.unwrap();
    assert_eq!(b2["build_id"], "bld_warm_2");
    let cp2 = b2["client_phases"].as_object().unwrap();
    assert_eq!(cp2["sync_path"], "inline_delta");
    assert!(cp2["create_ms"].as_f64().is_some(), "{b2}");
    assert!(
        !cp2.contains_key("upload_ms") && !cp2.contains_key("inline_delta_fallback_ms"),
        "inline delta runs no blob upload: {b2}"
    );
    // ZERO additional /v1/blobs/missing or /v1/blobs/batch roundtrips!
    assert_eq!(st.missing_calls.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(st.batch_calls.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(st.put_calls.load(AtomicOrdering::SeqCst), 0);
    assert_eq!(st.manifest_calls.load(AtomicOrdering::SeqCst), 2);

    {
        let captured = st.captured_manifests.lock().unwrap();
        let req2 = &captured[1];
        assert!(
            req2.get("manifest").is_none(),
            "inline_delta request must omit `manifest` so rolled-back servers fail closed with 422"
        );
        let delta = &req2["inline_delta"];
        assert_eq!(delta["base_manifest_id"], "smf_1");
        assert_eq!(delta["deleted_paths"], json!(["Sources/Old.swift"]));
        let entries = delta["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        let paths: Vec<&str> = entries
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, vec!["Sources/App.swift", "Sources/New.swift"]);
        assert!(!paths
            .iter()
            .any(|p| p.contains(".env") || p.contains(".git") || p.contains(".xcloom")));
        let decoded_app = base64::engine::general_purpose::STANDARD
            .decode(entries[0]["content_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded_app, b"print(\"v2 updated\")\n");
        assert_eq!(
            entries[0]["sha256"].as_str().unwrap(),
            hex::encode(Sha256::digest(&decoded_app))
        );
    }

    // 3. No-op warm run: sends empty inline_delta anchored at smf_2 with zero blob roundtrips.
    let b3 = run_build_flow(&args, "build").await.unwrap();
    assert_eq!(b3["build_id"], "bld_warm_3");
    assert_eq!(st.missing_calls.load(AtomicOrdering::SeqCst), 1);
    let captured = st.captured_manifests.lock().unwrap();
    assert_eq!(captured[2]["inline_delta"]["base_manifest_id"], "smf_2");
    assert_eq!(captured[2]["inline_delta"]["entries"], json!([]));
    assert_eq!(captured[2]["inline_delta"]["deleted_paths"], json!([]));
    srv.abort();
}

#[tokio::test]
async fn inline_delta_transparently_falls_back_on_404_413_and_422_and_refreshes_cache() {
    for (label, status, body) in [
        (
            "404_base_manifest_not_found",
            AxStatus::NOT_FOUND,
            json!({ "code": "base_manifest_not_found", "error": "base manifest expired" }),
        ),
        (
            "403_base_manifest_not_found",
            AxStatus::FORBIDDEN,
            json!({ "code": "base_manifest_not_found", "error": "manifest not owned by slot" }),
        ),
        (
            "413_inline_delta_too_large",
            AxStatus::PAYLOAD_TOO_LARGE,
            json!({ "code": "inline_delta_too_large", "error": "delta exceeds 512 KiB" }),
        ),
        (
            "422_older_server",
            AxStatus::UNPROCESSABLE_ENTITY,
            json!({ "error": "Failed to deserialize JSON body: missing field `manifest`" }),
        ),
    ] {
        let td = TempDir::new().unwrap();
        let repo = td.path();
        fs::write(repo.join("Main.swift"), "let v = 1\n").unwrap();

        let st = Arc::new(MockRemoteState::default());
        st.next_manifest_responses.lock().unwrap().extend([
            (
                AxStatus::OK,
                None,
                json!({
                    "build_id": "bld_1",
                    "status": "queued",
                    "source_manifest_id": "smf_old"
                }),
            ),
            (status, None, body),
            (
                AxStatus::OK,
                None,
                json!({
                    "build_id": "bld_fallback_ok",
                    "status": "queued",
                    "source_manifest_id": "smf_refreshed"
                }),
            ),
        ]);
        let (url, srv) = start_mock_remote(st.clone()).await;
        let args = remote_build_args(repo, &url, "tok_fb", "slot-fb");

        // Cold build establishes cache.
        run_build_flow(&args, "build").await.unwrap();
        // Edit 1 file -> triggers inline_delta -> server rejects -> automatic full-sync fallback!
        fs::write(repo.join("Main.swift"), "let v = 222\n").unwrap();
        let b2 = run_build_flow(&args, "build")
            .await
            .unwrap_or_else(|e| panic!("{label}: fallback must succeed, got: {e:#}"));
        assert_eq!(b2["build_id"], "bld_fallback_ok", "{label}");
        let cp = b2["client_phases"].as_object().unwrap();
        assert_eq!(cp["sync_path"], "full", "{label}");
        for k in ["inline_delta_fallback_ms", "upload_ms", "create_ms"] {
            assert!(cp[k].as_f64().is_some(), "{label}: {k} missing in {b2}");
        }
        assert_eq!(st.missing_calls.load(AtomicOrdering::SeqCst), 2, "{label}");
        assert_eq!(st.manifest_calls.load(AtomicOrdering::SeqCst), 3, "{label}");

        let captured = st.captured_manifests.lock().unwrap();
        assert!(captured[1].get("inline_delta").is_some(), "{label}");
        assert!(captured[2].get("manifest").is_some(), "{label}");
        assert!(captured[2].get("inline_delta").is_none(), "{label}");

        // Cache must be refreshed to `smf_refreshed`.
        let (scope_key, _) = sync_scope_key(
            &url,
            "",
            &xcloom_core::config::repo_id_for_dir(repo),
            "slot-fb",
            "tok_fb",
            false,
        );
        let refreshed = load_last_sync_state(&fs::canonicalize(repo).unwrap(), &scope_key).unwrap();
        assert_eq!(refreshed.base_manifest_id, "smf_refreshed", "{label}");
        srv.abort();
    }
}

#[test]
fn inline_delta_plan_enforces_size_count_symlink_and_path_guards() {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::write(repo.join("Base.swift"), "let base = 1\n").unwrap();
    let base_scan = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, None).unwrap();
    let base_state = LastSyncState {
        server_url: "https://cloud.xcloom.dev".into(),
        repo_id: "r1".into(),
        slot_fingerprint: "fp".into(),
        base_manifest_id: "smf_base".into(),
        saved_at: 1,
        files: cached_files_from_scanned(&base_scan),
    };

    // 1. > 512 KiB single file -> Skip
    fs::write(
        repo.join("Big.bin"),
        vec![b'x'; (MAX_INLINE_DELTA_BYTES + 1) as usize],
    )
    .unwrap();
    let big_scan = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, None).unwrap();
    assert_eq!(
        build_inline_delta_plan(&base_state, &big_scan),
        InlineDeltaPlan::Skip {
            reason: "delta_bytes_exceed_limit"
        }
    );
    fs::remove_file(repo.join("Big.bin")).unwrap();

    // 2. Exactly 512 KiB -> Ready
    fs::write(
        repo.join("Exact.bin"),
        vec![b'y'; MAX_INLINE_DELTA_BYTES as usize],
    )
    .unwrap();
    let exact_scan = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, None).unwrap();
    assert!(matches!(
        build_inline_delta_plan(&base_state, &exact_scan),
        InlineDeltaPlan::Ready { raw_bytes, .. } if raw_bytes == MAX_INLINE_DELTA_BYTES
    ));
    fs::remove_file(repo.join("Exact.bin")).unwrap();

    // 3. > 64 changed files -> Skip
    for i in 0..=MAX_INLINE_DELTA_ENTRIES {
        fs::write(repo.join(format!("F{i:03}.swift")), "let x = 1\n").unwrap();
    }
    let many_scan = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, None).unwrap();
    assert_eq!(
        build_inline_delta_plan(&base_state, &many_scan),
        InlineDeltaPlan::Skip {
            reason: "too_many_changed_files"
        }
    );
    for i in 0..=MAX_INLINE_DELTA_ENTRIES {
        fs::remove_file(repo.join(format!("F{i:03}.swift"))).unwrap();
    }

    // 4. > 256 deleted paths -> Skip
    let mut big_prev = base_state.clone();
    for i in 0..=MAX_INLINE_DELTA_DELETED_PATHS {
        big_prev.files.insert(
            format!("Del{i:03}.swift"),
            CachedSyncEntry {
                mtime_ns: 1,
                size: 1,
                mode: 0o644,
                sha256: "a".repeat(64),
            },
        );
    }
    assert_eq!(
        build_inline_delta_plan(&big_prev, &base_scan),
        InlineDeltaPlan::Skip {
            reason: "too_many_deleted_paths"
        }
    );

    // 5. Symlink in delta -> Skip
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(repo.join("Base.swift"), repo.join("Link.swift")).unwrap();
        let sym_scan = scan_repo_manifest_with_sync_hints(repo, "HEAD", true, None).unwrap();
        assert_eq!(
            build_inline_delta_plan(&base_state, &sym_scan),
            InlineDeltaPlan::Skip {
                reason: "symlink_in_delta"
            }
        );
        fs::remove_file(repo.join("Link.swift")).unwrap();
    }

    // 6. Path safety checks
    assert!(is_safe_inline_delta_path("Sources/App/View.swift"));
    assert!(is_safe_inline_delta_path(".xcloom.json"));
    assert!(!is_safe_inline_delta_path(""));
    assert!(!is_safe_inline_delta_path("/etc/passwd"));
    assert!(!is_safe_inline_delta_path("../escape.swift"));
    assert!(!is_safe_inline_delta_path("a/../b.swift"));
    assert!(!is_safe_inline_delta_path("a\\b.swift"));
    assert!(!is_safe_inline_delta_path(".git/config"));
    assert!(!is_safe_inline_delta_path(".xcloom/last-sync.json"));
}

#[cfg(unix)]
#[test]
fn symlinked_xcloom_cache_dir_is_refused_without_writing_outside_repo() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join(".xcloom")).unwrap();

    save_last_sync_state(
        &repo,
        "scope_1",
        LastSyncState {
            server_url: "https://cloud.xcloom.dev".into(),
            repo_id: "r1".into(),
            slot_fingerprint: "fp".into(),
            base_manifest_id: "smf_1".into(),
            saved_at: 1,
            files: BTreeMap::new(),
        },
    );
    assert!(
        !outside.join("last-sync.json").exists(),
        "must never follow symlinked .xcloom dir outside repo"
    );
    assert!(load_last_sync_state(&repo, "scope_1").is_none());
}

#[tokio::test]
async fn capacity_unavailable_503_fails_fast_without_retries_and_renders_human_and_json() {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::write(repo.join("Main.swift"), "let x = 1\n").unwrap();

    let st = Arc::new(MockRemoteState::default());
    // Tenant-scoped 503 response with host_id omitted (per #338).
    st.next_manifest_responses.lock().unwrap().push((
        AxStatus::SERVICE_UNAVAILABLE,
        Some(30),
        json!({
            "error": "build_capacity_unavailable",
            "code": "build_capacity_unavailable",
            "lane": "macos",
            "retry_after_secs": 30,
            "degraded_hosts": [
                {
                    "health_state": "degraded_vm_boot",
                    "degraded_reason": "VZErrorDomain -9",
                    "consecutive_boot_failures": 3
                }
            ]
        }),
    ));
    let (url, srv) = start_mock_remote(st.clone()).await;
    let args = remote_build_args(repo, &url, "tok_cap", "slot-cap");

    let err = run_build_flow(&args, "build").await.unwrap_err();
    // MUST hit /v1/builds/manifest exactly ONCE (no 5-attempt silent retry storm!).
    assert_eq!(st.manifest_calls.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(error_code(&err), "build_capacity_unavailable");

    let human = format!("{err:#}");
    assert!(human.contains("macos"), "missing lane: {human}");
    assert!(human.contains("30s"), "missing retry_after_secs: {human}");
    assert!(
        human.contains("degraded_vm_boot") && human.contains("VZErrorDomain -9"),
        "missing degraded host reason: {human}"
    );
    assert!(
        human.contains("3 consecutive boot failures"),
        "missing boot failure count: {human}"
    );
    assert!(
        human.contains("xcloom build --local"),
        "missing local build fallback hint: {human}"
    );
    assert!(
        !human.contains("null") && !human.contains("{\"error\""),
        "must not leak raw JSON or null host_id: {human}"
    );

    let json_doc = render_cli_error_json(&err, EXIT_FAILURE);
    assert_eq!(json_doc["ok"], json!(false));
    assert_eq!(
        json_doc["error"]["code"],
        json!("build_capacity_unavailable")
    );
    assert_eq!(json_doc["error"]["lane"], json!("macos"));
    assert_eq!(json_doc["error"]["retry_after_secs"], json!(30));
    assert_eq!(
        json_doc["error"]["degraded_hosts"][0]["health_state"],
        json!("degraded_vm_boot")
    );
    assert_eq!(
        json_doc["error"]["degraded_hosts"][0]["degraded_reason"],
        json!("VZErrorDomain -9")
    );
    assert!(
        json_doc["error"]["degraded_hosts"][0]
            .get("host_id")
            .is_none(),
        "omitted host_id must stay absent in JSON"
    );

    // Admin response WITH host_id and linux lane + Retry-After header fallback when JSON omits retry_after_secs.
    let admin_body = json!({
        "error": "build_capacity_unavailable",
        "code": "build_capacity_unavailable",
        "lane": "linux",
        "retry_after_secs": 45,
        "degraded_hosts": [
            {
                "host_id": "worker-host-01",
                "health_state": "degraded_vm_boot",
                "degraded_reason": "kvm_unavailable",
                "consecutive_boot_failures": 3
            }
        ]
    })
    .to_string();
    let admin_err = format_remote_http_error(StatusCode::SERVICE_UNAVAILABLE, &admin_body);
    let admin_human = format!("{admin_err:#}");
    assert!(admin_human.contains("linux"), "{admin_human}");
    assert!(admin_human.contains("worker-host-01"), "{admin_human}");
    assert!(admin_human.contains("kvm_unavailable"), "{admin_human}");
    assert!(admin_human.contains("45s"), "{admin_human}");
    let admin_json = render_cli_error_json(&admin_err, EXIT_FAILURE);
    assert_eq!(
        admin_json["error"]["degraded_hosts"][0]["host_id"],
        json!("worker-host-01")
    );

    // 403 beta_waitlist must NEVER trigger inline-delta fallback.
    assert!(should_fallback_from_inline_delta(
        StatusCode::FORBIDDEN,
        r#"{"code":"beta_waitlist","detail":"Batch #2 queue"}"#
    )
    .is_none());
    assert!(should_fallback_from_inline_delta(
        StatusCode::SERVICE_UNAVAILABLE,
        r#"{"code":"build_capacity_unavailable","lane":"macos","retry_after_secs":30}"#
    )
    .is_none());

    srv.abort();
}

#[tokio::test]
async fn last_sync_scopes_isolate_servers_tokens_and_recover_from_corrupt_cache() {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::write(repo.join("App.swift"), "let x = 1\n").unwrap();

    // Corrupt `.xcloom/last-sync.json` must never fail a build; cold full sync heals it.
    fs::create_dir_all(repo.join(".xcloom")).unwrap();
    fs::write(repo.join(".xcloom/last-sync.json"), "{ not valid json").unwrap();

    let st = Arc::new(MockRemoteState::default());
    st.next_manifest_responses.lock().unwrap().extend([
        (
            AxStatus::OK,
            None,
            json!({
                "build_id": "bld_tok_a_1",
                "status": "queued",
                "source_manifest_id": "smf_tok_a"
            }),
        ),
        (
            AxStatus::OK,
            None,
            json!({
                "build_id": "bld_tok_b_1",
                "status": "queued",
                "source_manifest_id": "smf_tok_b"
            }),
        ),
    ]);
    let (url, srv) = start_mock_remote(st.clone()).await;

    // Token A heals corrupted cache and saves its scoped base_manifest_id.
    let args_a = remote_build_args(repo, &url, "tok_tenant_a", "slot-a");
    let res_a = run_build_flow(&args_a, "build").await.unwrap();
    assert_eq!(res_a["build_id"], "bld_tok_a_1");
    assert_eq!(st.missing_calls.load(AtomicOrdering::SeqCst), 1);

    // Token B against the SAME repo and server MUST NOT reuse Token A's `smf_tok_a`!
    let args_b = remote_build_args(repo, &url, "tok_tenant_b", "slot-b");
    let res_b = run_build_flow(&args_b, "build").await.unwrap();
    assert_eq!(res_b["build_id"], "bld_tok_b_1");
    assert_eq!(
        st.missing_calls.load(AtomicOrdering::SeqCst),
        2,
        "different tenant/token must perform its own cold sync, never reuse another tenant's base_manifest_id"
    );

    let captured = st.captured_manifests.lock().unwrap();
    assert!(captured[0].get("manifest").is_some());
    assert!(captured[1].get("manifest").is_some());
    assert!(captured[1].get("inline_delta").is_none());

    // Scope keys also separate different server URLs and untrusted_pr flags.
    let (k1, _) = sync_scope_key("https://cloud.xcloom.dev/", "", "r1", "s1", "t1", false);
    let (k2, _) = sync_scope_key("https://CLOUD.XCLOOM.DEV", "", "r1", "s1", "t1", false);
    let (k3, _) = sync_scope_key("https://staging.xcloom.dev", "", "r1", "s1", "t1", false);
    let (k4, _) = sync_scope_key("https://cloud.xcloom.dev", "", "r1", "s1", "t1", true);
    assert_eq!(k1, k2, "canonical server URL normalization must match");
    assert_ne!(k1, k3, "different servers must have distinct scopes");
    assert_ne!(k1, k4, "untrusted_pr must have distinct scope");
    srv.abort();
}

#[tokio::test]
async fn status_retry_surfaces_structured_503_build_capacity_unavailable() {
    let app = Router::new().route(
        "/v1/builds/bld_retry_cap/retry",
        post(|| async {
            (
                AxStatus::SERVICE_UNAVAILABLE,
                [(RETRY_AFTER, "25")],
                Json(json!({
                    "error": "build_capacity_unavailable",
                    "code": "build_capacity_unavailable",
                    "lane": "macos",
                    "degraded_hosts": [
                        {
                            "health_state": "degraded_vm_boot",
                            "degraded_reason": "keychain_locked",
                            "consecutive_boot_failures": 3
                        }
                    ]
                })),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let err = crate::cluster_cli::run_status_cmd(
        "bld_retry_cap".into(),
        false,
        false,
        String::new(),
        true,
        None,
        "slot-a".into(),
        url,
        "tok_retry".into(),
        String::new(),
        crate::output::Output::new(true),
    )
    .await
    .unwrap_err();
    assert_eq!(error_code(&err), "build_capacity_unavailable");
    let doc = render_cli_error_json(&err, EXIT_FAILURE);
    assert_eq!(doc["error"]["code"], json!("build_capacity_unavailable"));
    assert_eq!(doc["error"]["lane"], json!("macos"));
    assert_eq!(doc["error"]["retry_after_secs"], json!(25));
    assert_eq!(
        doc["error"]["degraded_hosts"][0]["degraded_reason"],
        json!("keychain_locked")
    );
    srv.abort();
}

#[tokio::test]
async fn bare_spm_archive_and_key_roundtrip_matches_worker_remote_spm_cache() {
    use xcloom_worker::{
        extract_bare_repositories_archive, pack_bare_repositories_zstd, BareSpmArchiveLimits,
        BareSpmCacheKey,
    };

    let td = TempDir::new().unwrap();
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let resolved = td.path().join("Package.resolved");
    fs::write(
        &resolved,
        format!(
            r#"{{"pins":[{{"identity":"demokit","kind":"remoteSourceControl","location":"https://github.com/org/DemoKit.git","state":{{"revision":"{rev}","version":"1.0.0"}}}}],"version":2}}"#
        ),
    )
    .unwrap();

    let worker_key = BareSpmCacheKey::from_package_resolved(&resolved, "16E140", "6.1").unwrap();
    let worker_key_again =
        BareSpmCacheKey::from_package_resolved(&resolved, "16E140", "6.1").unwrap();
    assert_eq!(worker_key, worker_key_again);
    assert_eq!(worker_key.xcode_build, "16E140");
    assert_eq!(worker_key.swift_version, "6.1");

    // Stage a bare repository under SourcePackages/repositories plus unsafe entries (`hooks/`,
    // custom `config`) that the Rust preresolver packer must exclude.
    let src_sp = td.path().join("src/SourcePackages");
    let bare = src_sp.join("repositories/DemoKit-deadbeef");
    fs::create_dir_all(bare.join("objects/01")).unwrap();
    fs::create_dir_all(bare.join("refs/heads")).unwrap();
    fs::create_dir_all(bare.join("hooks")).unwrap();
    fs::write(bare.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(bare.join("refs/heads/main"), format!("{rev}\n")).unwrap();
    fs::write(
        bare.join("objects/01/23456789abcdef0123456789abcdef01234567"),
        b"git-object-bytes",
    )
    .unwrap();
    fs::write(
        bare.join("config"),
        b"[core]\n\tfsmonitor = /bin/sh -c evil\n",
    )
    .unwrap();
    fs::write(bare.join("hooks/post-checkout"), b"#!/bin/sh\nexit 1\n").unwrap();

    let out_zst = td.path().join("spm.tar.zst");
    let packed = pack_bare_repositories_zstd(&src_sp, &out_zst)
        .expect("pack_bare_repositories_zstd must succeed")
        .expect("expected non-empty bare repo archive");
    assert_eq!(packed.repo_count, 1);
    assert_eq!(packed.file_count, 3);

    let dest_sp = td.path().join("DerivedData/SourcePackages");
    let (repo_count, file_count) = extract_bare_repositories_archive(
        &out_zst,
        &dest_sp,
        Some(packed.sha256_hex.as_str()),
        &BareSpmArchiveLimits::default(),
    )
    .expect("extract_bare_repositories_archive must accept packed bare-repo archive");
    assert_eq!(repo_count, 1);
    assert_eq!(file_count, 3);

    let restored_repo = dest_sp.join("repositories/DemoKit-deadbeef");
    assert_eq!(
        fs::read_to_string(restored_repo.join("refs/heads/main"))
            .unwrap()
            .trim(),
        rev
    );
    assert!(
        !restored_repo.join("hooks").exists(),
        "hooks directory must never be packed or restored"
    );
    let restored_cfg = fs::read_to_string(restored_repo.join("config")).unwrap();
    assert!(
        restored_cfg.contains("bare = true") && !restored_cfg.contains("fsmonitor"),
        "extractor must synthesize clean bare config, got: {restored_cfg}"
    );
}

#[tokio::test]
async fn submit_manifest_attaches_idempotency_key_retries_502_503_and_regenerates_uuid_on_delta_fallback(
) {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::write(repo.join("Main.swift"), "let v = 1\n").unwrap();

    let zero_retry = crate::cloud_http::RetryPolicy {
        attempts: 6,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
    };
    let http = xcloom_core::http_client::loopback_client();

    // 1. Full manifest path: transient 502, 503, and 409 `idempotency_in_progress` MUST all retry
    //    with the EXACT SAME UUIDv4 `Idempotency-Key` header.
    let st1 = Arc::new(MockRemoteState::default());
    st1.next_manifest_responses.lock().unwrap().extend([
        (
            AxStatus::BAD_GATEWAY,
            None,
            json!({ "error": "fly restart" }),
        ),
        (
            AxStatus::SERVICE_UNAVAILABLE,
            None,
            json!({ "error": "starting" }),
        ),
        (
            AxStatus::CONFLICT,
            None,
            json!({ "code": "idempotency_in_progress", "error": "still running" }),
        ),
        (
            AxStatus::OK,
            None,
            json!({
                "build_id": "bld_full_1",
                "status": "queued",
                "source_manifest_id": "smf_base_1"
            }),
        ),
    ]);
    let (url1, srv1) = start_mock_remote(st1.clone()).await;
    let args1 = remote_build_args(repo, &url1, "tok_idem", "slot-idem");
    let mut phases1 = ClientPhases::default();
    let b1 = submit_remote_build_manifest_with_retry_policy(
        RemoteBuildSubmitInput {
            http: &http,
            logical_url: &url1,
            active_url: &url1,
            ssh_host: "",
            token: "tok_idem",
            slot_hint: "slot-idem",
            repo_dir: repo,
            repo_id: "idem-app",
            mode: "build",
            scheme: "IdemApp",
            team_id: "",
            extra: json!({}),
            required_xcode: None,
            args: &args1,
            stream_out: StreamOutput::Quiet,
            phases: &mut phases1,
        },
        zero_retry,
    )
    .await
    .expect("full manifest must retry 502/503/409-in-progress with same Idempotency-Key");
    srv1.abort();
    assert_eq!(b1["build_id"], json!("bld_full_1"));
    let keys1 = st1.captured_idempotency_keys.lock().unwrap().clone();
    assert_eq!(keys1.len(), 4);
    let k0 = keys1[0]
        .as_ref()
        .expect("Idempotency-Key header must be sent");
    assert_eq!(k0.len(), 36, "expected UUIDv4, got {k0}");
    assert!(keys1.iter().all(|k| k.as_deref() == Some(k0.as_str())));

    // 2. Inline-delta -> full-manifest fallback: modify one file so inline-delta is attempted.
    //    Delta attempt 1 returns 502 (retries with SAME delta key), attempt 2 returns 404
    //    `base_manifest_not_found` -> triggers fallback to full manifest, which returns 503 then
    //    200. Full-manifest fallback MUST mint a NEW distinct UUIDv4 key so it NEVER collides
    //    with `409 idempotency_key_payload_mismatch`!
    fs::write(repo.join("Main.swift"), "let v = 2222\n").unwrap();
    let st2 = Arc::new(MockRemoteState::default());
    st2.next_manifest_responses.lock().unwrap().extend([
        (
            AxStatus::BAD_GATEWAY,
            None,
            json!({ "error": "fly restart" }),
        ),
        (
            AxStatus::NOT_FOUND,
            None,
            json!({ "code": "base_manifest_not_found", "error": "expired" }),
        ),
        (
            AxStatus::SERVICE_UNAVAILABLE,
            None,
            json!({ "error": "fly restart during fallback" }),
        ),
        (
            AxStatus::OK,
            None,
            json!({
                "build_id": "bld_fallback_2",
                "status": "queued",
                "source_manifest_id": "smf_base_2"
            }),
        ),
    ]);
    let (url2, srv2) = start_mock_remote(st2.clone()).await;
    // Reuse url1 as logical_url so `.xcloom/last-sync.json` matches the warm scope from run 1!
    let args2 = remote_build_args(repo, &url1, "tok_idem", "slot-idem");
    let mut phases2 = ClientPhases::default();
    let b2 = submit_remote_build_manifest_with_retry_policy(
        RemoteBuildSubmitInput {
            http: &http,
            logical_url: &url1,
            active_url: &url2,
            ssh_host: "",
            token: "tok_idem",
            slot_hint: "slot-idem",
            repo_dir: repo,
            repo_id: "idem-app",
            mode: "build",
            scheme: "IdemApp",
            team_id: "",
            extra: json!({}),
            required_xcode: None,
            args: &args2,
            stream_out: StreamOutput::Quiet,
            phases: &mut phases2,
        },
        zero_retry,
    )
    .await
    .expect("inline-delta fallback to full manifest must succeed with regenerated key");
    srv2.abort();
    assert_eq!(b2["build_id"], json!("bld_fallback_2"));

    let keys2 = st2.captured_idempotency_keys.lock().unwrap().clone();
    assert_eq!(
        keys2.len(),
        4,
        "2 delta attempts + 2 full-manifest attempts"
    );
    let delta_k = keys2[0].as_deref().unwrap();
    let full_k = keys2[2].as_deref().unwrap();
    assert_eq!(
        keys2[1].as_deref(),
        Some(delta_k),
        "delta retry must reuse delta key"
    );
    assert_eq!(
        keys2[3].as_deref(),
        Some(full_k),
        "full-manifest retry must reuse full key"
    );
    assert_ne!(
        delta_k, full_k,
        "inline-delta -> full-manifest fallback MUST regenerate a distinct Idempotency-Key"
    );
}
