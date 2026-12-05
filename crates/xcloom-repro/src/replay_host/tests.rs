use super::*;
use crate::capsule::SseFrame;
use crate::scrubber::{KeychainShadowManifest, RawKeychainItem};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn raw_http_get(
    addr: SocketAddr,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, BTreeMap<String, String>, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req =
        format!("GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8(buf).unwrap();
    let (head, body_raw) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_string()
    };

    (status, headers, body)
}

fn decode_chunked_body(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((size_hex, after_size)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size_hex.trim(), 16).unwrap();
        if size == 0 {
            break;
        }
        let chunk = &after_size[..size];
        out.push_str(chunk);
        rest = &after_size[size + 2..];
    }
    out
}

#[tokio::test]
async fn replay_server_ignores_auth_headers_streams_sse_and_returns_honest_504_on_miss() {
    let exchanges = vec![
        NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/account?expand=1".to_string(),
            request_headers: BTreeMap::from([(
                "Authorization".to_string(),
                "Bearer XCLOOM_REDACTED_11223344".to_string(),
            )]),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            body: ExchangeBody::Bytes {
                data: br#"{"plan":"pro","ok":true}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_798_761_595_000,
        },
        NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/stream".to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::new(),
            body: ExchangeBody::Sse {
                frames: vec![
                    SseFrame {
                        event: Some("delta".to_string()),
                        id: Some("1".to_string()),
                        data: r#"{"text":"one"}"#.to_string(),
                        delay_ms: 0,
                    },
                    SseFrame {
                        event: Some("delta".to_string()),
                        id: Some("2".to_string()),
                        data: r#"{"text":"two"}"#.to_string(),
                        delay_ms: 0,
                    },
                    SseFrame {
                        event: Some("done".to_string()),
                        id: Some("3".to_string()),
                        data: r#"{"done":true}"#.to_string(),
                        delay_ms: 0,
                    },
                ],
            },
            recorded_at_unix_ms: 1_798_761_596_000,
        },
    ];

    let server = ReplayServer::start(exchanges).await.unwrap();

    // Request with a completely different Keychain shadow token and Cookie still matches cleanly.
    let (status, headers, body) = raw_http_get(
        server.local_addr(),
        "/v1/account?expand=1",
        &[
            ("Authorization", "Bearer XCLOOM_KC_SHADOW_deadbeef"),
            ("Cookie", "sid=completely_different_cookie"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(body, r#"{"plan":"pro","ok":true}"#);

    // SSE endpoint returns chunked text/event-stream with all 3 frames in order.
    let (sse_status, sse_headers, sse_body) = raw_http_get(
        server.local_addr(),
        "/v1/stream",
        &[("Authorization", "Bearer XCLOOM_KC_SHADOW_deadbeef")],
    )
    .await;
    assert_eq!(sse_status, 200);
    assert!(sse_headers
        .get("content-type")
        .unwrap()
        .starts_with("text/event-stream"));
    assert_eq!(
        sse_headers.get("transfer-encoding").map(String::as_str),
        Some("chunked")
    );
    assert!(sse_body.contains("event: delta\nid: 1\ndata: {\"text\":\"one\"}\n\n"));
    assert!(sse_body.contains("event: delta\nid: 2\ndata: {\"text\":\"two\"}\n\n"));
    assert!(sse_body.contains("event: done\nid: 3\ndata: {\"done\":true}\n\n"));

    // Any unrecorded endpoint MUST return 504 with x-xcloom-repro-miss: 1.
    let (miss_status, miss_headers, miss_body) = raw_http_get(
        server.local_addr(),
        "/v1/not-recorded?foo=bar",
        &[("Authorization", "Bearer XCLOOM_KC_SHADOW_deadbeef")],
    )
    .await;
    assert_eq!(miss_status, 504);
    assert_eq!(
        miss_headers.get(REPRO_MISS_HEADER).map(String::as_str),
        Some("1")
    );
    assert!(miss_body.contains("xcloom_repro_miss"));

    assert_eq!(server.hit_count(), 2);
    assert_eq!(server.miss_count(), 1);
    server.shutdown().await;
}

#[test]
fn materialize_sandbox_rejects_path_traversal_and_removes_stale_wal() {
    let td = tempfile::tempdir().unwrap();
    let base = td.path().join("base_container");
    fs::create_dir_all(base.join("sqlite")).unwrap();
    fs::write(base.join("sqlite").join("app.sqlite"), b"old-multi-gb-db").unwrap();
    fs::write(
        base.join("sqlite").join("app.sqlite-wal"),
        b"stale-wal-pages",
    )
    .unwrap();
    fs::write(base.join("asset.txt"), b"static-asset").unwrap();

    let bad_payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::default(),
        user_defaults_json: serde_json::json!({}),
        sqlite_slices: BTreeMap::from([("../escape.sqlite".to_string(), b"bad".to_vec())]),
        network_exchanges: vec![],
        ui_breadcrumbs: vec![],
    };
    let dst_bad = td.path().join("sandbox_bad");
    assert!(materialize_repro_sandbox(&bad_payload, Some(&base), &dst_bad).is_err());

    let good_payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
            service: "com.example.app".to_string(),
            account: "alice".to_string(),
            access_group: None,
            secret_bytes: b"secret-token".to_vec(),
        }]),
        user_defaults_json: serde_json::json!({"onboarding_done": true}),
        sqlite_slices: BTreeMap::from([("app.sqlite".to_string(), b"sliced-db".to_vec())]),
        network_exchanges: vec![],
        ui_breadcrumbs: vec![],
    };
    let dst_good = td.path().join("sandbox_good");
    let sandbox = materialize_repro_sandbox(&good_payload, Some(&base), &dst_good).unwrap();
    assert_eq!(
        fs::read(dst_good.join("asset.txt")).unwrap(),
        b"static-asset"
    );
    assert_eq!(
        fs::read(&sandbox.sqlite_paths["app.sqlite"]).unwrap(),
        b"sliced-db"
    );
    assert!(
        !dst_good.join("sqlite").join("app.sqlite-wal").exists(),
        "stale WAL sidecar from cloned base container must be removed"
    );
    assert!(sandbox.keychain_shadow_tsv_path.is_file());
}

#[test]
fn regression_05_10_refuses_non_empty_out_dir_and_symlinks_in_sandbox() {
    let td = tempfile::tempdir().unwrap();
    let base = td.path().join("base");
    fs::create_dir_all(&base).unwrap();
    fs::write(base.join("marker.txt"), b"base").unwrap();

    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::default(),
        user_defaults_json: serde_json::json!({"ok": true}),
        sqlite_slices: BTreeMap::from([("app.sqlite".to_string(), b"slice-bytes".to_vec())]),
        network_exchanges: vec![],
        ui_breadcrumbs: vec![],
    };

    // 1. Existing non-empty --out-dir must be refused and left completely intact.
    let existing_out = td.path().join("existing_user_dir");
    fs::create_dir_all(&existing_out).unwrap();
    let precious = existing_out.join("precious.txt");
    fs::write(&precious, b"do-not-delete").unwrap();

    let err = materialize_repro_sandbox(&payload, Some(&base), &existing_out).unwrap_err();
    assert!(
        err.to_string().contains("non-empty"),
        "expected non-empty refusal, got: {err}"
    );
    assert_eq!(
        fs::read(&precious).unwrap(),
        b"do-not-delete",
        "existing files in non-empty out_dir must never be deleted"
    );

    // Also refused without --base-container.
    assert!(materialize_repro_sandbox(&payload, None, &existing_out).is_err());
    assert_eq!(fs::read(&precious).unwrap(), b"do-not-delete");

    // Empty existing directory IS permitted.
    let empty_out = td.path().join("empty_out");
    fs::create_dir_all(&empty_out).unwrap();
    materialize_repro_sandbox(&payload, Some(&base), &empty_out).unwrap();
    assert!(empty_out.join("repro/user_defaults.json").is_file());

    // 2. Dangling symlinks inside cloned base container must never be followed outside sandbox.
    #[cfg(unix)]
    {
        let outside_dir = td.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_db = outside_dir.join("escaped.sqlite");
        let outside_json = outside_dir.join("escaped.json");

        let evil_base_sqlite = td.path().join("evil_base_sqlite");
        fs::create_dir_all(evil_base_sqlite.join("sqlite")).unwrap();
        std::os::unix::fs::symlink(
            &outside_db,
            evil_base_sqlite.join("sqlite").join("app.sqlite"),
        )
        .unwrap();

        let out_sym1 = td.path().join("out_sym1");
        let sym_err1 =
            materialize_repro_sandbox(&payload, Some(&evil_base_sqlite), &out_sym1).unwrap_err();
        assert!(
            sym_err1.to_string().contains("symlink"),
            "expected symlink refusal, got: {sym_err1}"
        );
        assert!(
            !outside_db.exists(),
            "dangling sqlite symlink must not create target outside sandbox"
        );

        let evil_base_meta = td.path().join("evil_base_meta");
        fs::create_dir_all(evil_base_meta.join("repro")).unwrap();
        std::os::unix::fs::symlink(
            &outside_json,
            evil_base_meta.join("repro").join("user_defaults.json"),
        )
        .unwrap();

        let out_sym2 = td.path().join("out_sym2");
        let sym_err2 =
            materialize_repro_sandbox(&payload, Some(&evil_base_meta), &out_sym2).unwrap_err();
        assert!(
            sym_err2.to_string().contains("symlink"),
            "expected symlink refusal, got: {sym_err2}"
        );
        assert!(
            !outside_json.exists(),
            "dangling repro metadata symlink must not create target outside sandbox"
        );

        // Directory symlink `repro -> outside_dir` must also be refused.
        let evil_base_dir = td.path().join("evil_base_dir");
        fs::create_dir_all(&evil_base_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, evil_base_dir.join("repro")).unwrap();

        let out_sym3 = td.path().join("out_sym3");
        assert!(materialize_repro_sandbox(&payload, Some(&evil_base_dir), &out_sym3).is_err());
        assert!(!outside_dir.join("user_defaults.json").exists());
    }
}

#[tokio::test]
async fn replay_server_matches_scrubbed_query_wildcards_separates_shim_probes_and_reports_closest_on_miss(
) {
    let recorded_path = "/api/orders?api_key=XCLOOM_REDACTED_0123456789abcdef&page=2";
    let exchanges = vec![
        NetworkExchange {
            method: "GET".to_string(),
            path_and_query: recorded_path.to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            body: ExchangeBody::Bytes {
                data: br#"{"turn":1,"page":2}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_700_000_000_000,
        },
        NetworkExchange {
            method: "GET".to_string(),
            path_and_query: recorded_path.to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            body: ExchangeBody::Bytes {
                data: br#"{"turn":2,"page":2}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_700_000_000_001,
        },
        NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/api/profile?token=<REDACTED>&view=compact".to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            body: ExchangeBody::Bytes {
                data: br#"{"profile":"compact"}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_700_000_000_002,
        },
    ];

    let server = ReplayServer::start(exchanges).await.unwrap();
    let addr = server.local_addr();

    // 1. Shim self-probe (X-XCLoom-Shim-Probe: 1) must NOT inflate app hits or advance turn cursor.
    let (st_probe, _, body_probe) =
        raw_http_get(addr, recorded_path, &[(REPRO_SHIM_PROBE_HEADER, "1")]).await;
    assert_eq!(st_probe, 200);
    assert_eq!(body_probe, r#"{"turn":1,"page":2}"#);
    assert_eq!(server.shim_probe_hit_count(), 1);
    assert_eq!(server.app_hit_count(), 0);
    assert_eq!(server.hit_count(), 0);

    // 2. Real app request with live api_key matches scrubbed placeholder wildcard and gets turn 1.
    let (st1, _, body1) = raw_http_get(addr, "/api/orders?api_key=real_live_key&page=2", &[]).await;
    assert_eq!(st1, 200);
    assert_eq!(body1, r#"{"turn":1,"page":2}"#);
    assert_eq!(server.app_hit_count(), 1);

    // 3. Reordered query params with a different live secret still match and advance to turn 2.
    let (st2, _, body2) =
        raw_http_get(addr, "/api/orders?page=2&api_key=another_live_token", &[]).await;
    assert_eq!(st2, 200);
    assert_eq!(body2, r#"{"turn":2,"page":2}"#);
    assert_eq!(server.app_hit_count(), 2);

    // 4. <REDACTED> placeholder wildcard matches live token too.
    let (st3, _, body3) =
        raw_http_get(addr, "/api/profile?token=live_jwt_abc&view=compact", &[]).await;
    assert_eq!(st3, 200);
    assert_eq!(body3, r#"{"profile":"compact"}"#);
    assert_eq!(server.app_hit_count(), 3);

    // 5. Mismatched non-scrubbed param (`page=3`) misses with 504 and reports closest_recorded.
    let (st_miss, hdrs_miss, body_miss) =
        raw_http_get(addr, "/api/orders?api_key=real_live_key&page=3", &[]).await;
    assert_eq!(st_miss, 504);
    assert_eq!(
        hdrs_miss.get(REPRO_MISS_HEADER).map(String::as_str),
        Some("1")
    );
    let miss_json: serde_json::Value = serde_json::from_str(&body_miss).unwrap();
    assert_eq!(miss_json["error"], "xcloom_repro_miss");
    assert_eq!(miss_json["closest_recorded"]["method"], "GET");
    assert_eq!(
        miss_json["closest_recorded"]["path_and_query"],
        recorded_path
    );
    assert_eq!(server.app_miss_count(), 1);
    assert_eq!(server.shim_probe_hit_count(), 1);

    server.shutdown().await;
}

#[test]
fn sandbox_emits_simctl_child_env_and_apple_locale_launch_args() {
    let td = tempfile::tempdir().unwrap();
    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "Asia/Tokyo".to_string(),
            locale_id: "ja_JP.UTF-8".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::default(),
        user_defaults_json: serde_json::json!({}),
        sqlite_slices: BTreeMap::new(),
        network_exchanges: vec![],
        ui_breadcrumbs: vec![],
    };
    let sandbox = materialize_repro_sandbox(&payload, None, &td.path().join("sb")).unwrap();
    let shim_path = Path::new("/tmp/libXCLoomReproShim.dylib");
    let sim_env: BTreeMap<String, String> = sandbox
        .simctl_child_env(Some(shim_path), Some("http://127.0.0.1:51234"))
        .into_iter()
        .collect();
    assert_eq!(
        sim_env
            .get("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES")
            .map(String::as_str),
        Some("/tmp/libXCLoomReproShim.dylib")
    );
    assert_eq!(
        sim_env
            .get("SIMCTL_CHILD_XCLOOM_VIRTUAL_EPOCH_MS")
            .map(String::as_str),
        Some("1798761598000")
    );
    assert_eq!(
        sim_env
            .get("SIMCTL_CHILD_XCLOOM_REPRO_BASE_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:51234")
    );
    assert!(sim_env.contains_key("SIMCTL_CHILD_XCLOOM_KEYCHAIN_SHADOW_PATH"));
    assert_eq!(
        sandbox.launch_args(),
        vec!["-AppleLocale", "ja_JP", "-AppleLanguages", "(ja-JP)"]
    );
}

#[test]
fn repro_shim_apple_link_args_include_required_frameworks_and_objc() {
    assert!(REPRO_SHIM_APPLE_FRAMEWORKS.contains(&"CoreFoundation"));
    assert!(REPRO_SHIM_APPLE_FRAMEWORKS.contains(&"Foundation"));
    assert!(REPRO_SHIM_APPLE_FRAMEWORKS.contains(&"Security"));

    let args = REPRO_SHIM_APPLE_LINK_ARGS;
    for fw in ["CoreFoundation", "Foundation", "Security"] {
        assert!(
            args.windows(2).any(|w| w == ["-framework", fw]),
            "REPRO_SHIM_APPLE_LINK_ARGS must link -framework {fw}: {args:?}"
        );
    }
    assert!(
        args.contains(&"-lobjc"),
        "REPRO_SHIM_APPLE_LINK_ARGS must include -lobjc for objc_msgSend: {args:?}"
    );
    // The link args are exactly the framework list followed by the `-l` library list, so callers
    // that pass the lists separately (`compile_ios_simulator_dylib_with_libraries`) stay in sync.
    let mut expected: Vec<String> = Vec::new();
    for fw in REPRO_SHIM_APPLE_FRAMEWORKS {
        expected.push("-framework".to_string());
        expected.push((*fw).to_string());
    }
    for lib in REPRO_SHIM_APPLE_LIBRARIES {
        expected.push(format!("-l{lib}"));
    }
    assert_eq!(args, expected.as_slice());
}

#[test]
fn route_pattern_treats_redacted_path_segments_as_wildcards() {
    let ctx = crate::scrubber::ScrubContext::from_salt([0x31u8; 32]);
    let live = "/v1/users/alice@example.com/cards/4242424242424242/orders/5012345678901236";
    let recorded = ctx.scrub_path_and_query(live);
    assert!(
        recorded.starts_with("/v1/users/XCLOOM_REDACTED_")
            && recorded.contains("/cards/XCLOOM_REDACTED_")
            && recorded.ends_with("/orders/5012345678901236"),
        "email and PAN segments scrubbed, order ID kept: {recorded}"
    );

    let pattern = RoutePattern::from_recorded("GET", &recorded);
    assert!(pattern.matches("GET", live, &[]));
    assert!(pattern.matches(
        "GET",
        "/v1/users/bob%40example.org/cards/5555555555554444/orders/5012345678901236",
        &[]
    ));
    // Literal segments, segment count and non-empty placeholders still have to line up.
    assert!(!pattern.matches(
        "GET",
        "/v1/users/alice@example.com/cards/4242424242424242/orders/1",
        &[]
    ));
    assert!(!pattern.matches(
        "GET",
        "/v1/users//cards/4242424242424242/orders/5012345678901236",
        &[]
    ));
    assert!(!pattern.matches(
        "GET",
        "/v1/users/a/b/cards/4242424242424242/orders/5012345678901236",
        &[]
    ));
    assert!(!pattern.matches("POST", live, &[]));

    // Placeholders embedded inside a segment keep the surrounding literal text.
    let embedded =
        RoutePattern::from_recorded("GET", "/receipts/card-XCLOOM_REDACTED_0123456789abcdef.pdf");
    assert!(embedded.matches("GET", "/receipts/card-4242424242424242.pdf", &[]));
    assert!(!embedded.matches("GET", "/receipts/card-.pdf", &[]));
    assert!(!embedded.matches("GET", "/receipts/card-4242424242424242.json", &[]));
    assert!(!embedded.matches("GET", "/receipts/visa-4242424242424242.pdf", &[]));

    // A prefix without a valid hex tail is plain literal text.
    let literal = RoutePattern::from_recorded("GET", "/docs/XCLOOM_REDACTED_xyz");
    assert!(literal.matches("GET", "/docs/XCLOOM_REDACTED_xyz", &[]));
    assert!(!literal.matches("GET", "/docs/anything", &[]));
}

#[tokio::test]
async fn replay_server_matches_redacted_path_segments_and_prefers_exact_routes() {
    let json_exchange = |path: &str, body: &[u8]| NetworkExchange {
        method: "GET".to_string(),
        path_and_query: path.to_string(),
        request_headers: BTreeMap::new(),
        request_body: None,
        status: 200,
        response_headers: BTreeMap::from([(
            "content-type".to_string(),
            "application/json".to_string(),
        )]),
        body: ExchangeBody::Bytes {
            data: body.to_vec(),
        },
        recorded_at_unix_ms: 1_700_000_000_000,
    };
    let server = ReplayServer::start(vec![
        json_exchange(
            "/v1/users/XCLOOM_REDACTED_0123456789abcdef/profile",
            br#"{"route":"redacted"}"#,
        ),
        json_exchange("/v1/users/me/profile", br#"{"route":"me"}"#),
    ])
    .await
    .unwrap();
    let addr = server.local_addr();

    let (st, _, body) = raw_http_get(addr, "/v1/users/alice%40example.com/profile", &[]).await;
    assert_eq!(st, 200);
    assert_eq!(body, r#"{"route":"redacted"}"#);

    let (st_me, _, body_me) = raw_http_get(addr, "/v1/users/me/profile", &[]).await;
    assert_eq!(st_me, 200);
    assert_eq!(
        body_me, r#"{"route":"me"}"#,
        "exact path wins over placeholder"
    );

    let (st_miss, _, _) = raw_http_get(addr, "/v1/users/alice/settings", &[]).await;
    assert_eq!(st_miss, 504);
    assert_eq!(server.app_hit_count(), 2);
}

// T1: compiles the shim with clang and checks it with /usr/bin/codesign.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn repro_shim_build_replaces_output_atomically_with_a_signed_dylib() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("libXCLoomReproShim.dylib");
    std::fs::write(&out, b"stale unsigned bytes").unwrap();

    let built = compile_repro_shim_dylib(&out).expect("compile macOS repro shim");
    assert_eq!(built, out);

    let verify = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "renamed shim must carry its signature: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["libXCLoomReproShim.dylib".to_string()]);

    // Unsupported platforms fail before touching the existing output.
    assert!(compile_repro_shim_dylib_for_platform(&out, "ios-device").is_err());
    assert!(out.is_file());
}

#[test]
fn repro_shim_build_for_an_unsupported_platform_fails_without_touching_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("libXCLoomReproShim.dylib");
    std::fs::write(&out, b"previous shim bytes").unwrap();
    for platform in ["ios-device", "watchos", ""] {
        assert!(
            compile_repro_shim_dylib_for_platform(&out, platform).is_err(),
            "platform {platform:?} must be refused"
        );
    }
    assert_eq!(std::fs::read(&out).unwrap(), b"previous shim bytes");
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["libXCLoomReproShim.dylib".to_string()]);
}
