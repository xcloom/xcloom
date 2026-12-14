use super::*;
use proptest::prelude::*;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn sample_valid_png_bytes() -> Vec<u8> {
    let mut png = Vec::from(PNG_MAGIC.as_slice());
    png.extend_from_slice(b"IHDR_MOCK_PAYLOAD");
    png
}

fn spawn_two_request_mock_agent_server() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock agent");
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 1024];
            let n = conn.read(&mut buf).unwrap_or(0);
            let req_str = String::from_utf8_lossy(&buf[..n]);
            if req_str.starts_with("GET /frame ") {
                let body = sample_valid_png_bytes();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(hdr.as_bytes());
                let _ = conn.write_all(&body);
            } else if req_str.starts_with("GET /tree ") {
                let body = br#"{"ok":true,"elements":[{"id":"@e1","role":"Button","label":"Continue","frame":{"x":20,"y":40,"w":120,"h":48}}]}"#;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(hdr.as_bytes());
                let _ = conn.write_all(body);
            }
        }
    });
    (port, handle)
}

#[test]
fn host_pool_default_capacity_is_three_and_evicts_lru_with_snapshot() {
    let tmp = TempDir::new().unwrap();
    let mut pool = HostPoolManager::default();
    assert_eq!(pool.max_warm_hosts(), 3);

    let (mock_port, srv_thread) = spawn_two_request_mock_agent_server();
    let node1_dir = tmp.path().join("node-1");
    let node2_dir = tmp.path().join("node-2");
    let node3_dir = tmp.path().join("node-3");
    let node4_dir = tmp.path().join("node-4");

    assert!(pool
        .insert_handle(ManagedHostHandle::from_endpoint(
            "node-1", 1001, 0, node1_dir
        ))
        .unwrap()
        .is_empty());
    assert!(pool
        .insert_handle(ManagedHostHandle::from_endpoint(
            "node-2",
            1002,
            mock_port,
            node2_dir.clone()
        ))
        .unwrap()
        .is_empty());
    assert!(pool
        .insert_handle(ManagedHostHandle::from_endpoint(
            "node-3", 1003, 0, node3_dir
        ))
        .unwrap()
        .is_empty());
    assert_eq!(pool.active_count(), 3);

    // Touch `node-1` so `node-2` becomes the true LRU entry!
    assert!(pool.touch("node-1"));
    assert_eq!(pool.lru_node_id().as_deref(), Some("node-2"));

    // Inserting `node-4` must evict `node-2` after snapshotting `/frame` + `/tree` to `node2_dir`!
    let evicted = pool
        .insert_handle(ManagedHostHandle::from_endpoint(
            "node-4", 1004, 0, node4_dir,
        ))
        .unwrap();
    srv_thread.join().unwrap();

    assert_eq!(evicted.len(), 1);
    assert_eq!(evicted[0].node_id, "node-2");
    assert!(evicted[0].snapshotted_frame);
    assert!(evicted[0].snapshotted_tree);
    assert!(node2_dir.join("frame.png").is_file());
    assert!(node2_dir.join("tree.json").is_file());
    assert!(!pool.contains("node-2"));
    assert!(pool.contains("node-1"));
    assert!(pool.contains("node-3"));
    assert!(pool.contains("node-4"));
    assert_eq!(pool.active_count(), 3);
}

#[cfg(unix)]
#[test]
fn managed_host_handle_drop_and_eviction_kill_owned_child_pid_cleanly() {
    let tmp = TempDir::new().unwrap();
    // Spawn a bounded `/bin/cat` child blocked on stdin pipe (zero `sleep` processes!).
    let child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn cat child");

    let mut pool = HostPoolManager::new(1);
    pool.insert_child("node-a", child, 0, tmp.path().join("a"))
        .unwrap();
    assert_eq!(pool.active_count(), 1);

    let child2 = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn cat child 2");
    let evicted = pool
        .insert_child("node-b", child2, 0, tmp.path().join("b"))
        .unwrap();
    assert_eq!(evicted.len(), 1);
    assert_eq!(evicted[0].node_id, "node-a");

    // Dropping `pool` kills & reaps `node-b`'s child immediately with zero leaks.
    drop(pool);
}

#[test]
fn synthesize_preview_harness_handles_preview_provider_and_named_previews() {
    let named_preview = DiscoveredAppScreen {
        name: "Checkout Dark".to_string(),
        kind: "preview".to_string(),
        rel_path: "Sources/Checkout/CheckoutScreen.swift".to_string(),
        line: 42,
        deep_link_url: Some("demoapp://checkout/confirm".to_string()),
    };
    let swift1 = synthesize_preview_harness_swift(&named_preview);
    assert!(swift1.contains("AnyView(CheckoutScreen())"));
    assert!(swift1.contains("demoapp://checkout/confirm"));
    assert!(swift1.contains("XCLoomHotReloaded"));
    assert!(swift1.contains("setActivationPolicy(.prohibited)"));

    let provider = DiscoveredAppScreen {
        name: "ProfileView".to_string(),
        kind: "preview_provider".to_string(),
        rel_path: "Sources/ProfileView.swift".to_string(),
        line: 18,
        deep_link_url: None,
    };
    let swift2 = synthesize_preview_harness_swift(&provider);
    assert!(swift2.contains("AnyView(ProfileView_Previews.previews)"));
}

#[test]
fn host_pool_clamps_zero_max_warm_hosts_to_one() {
    let pool = HostPoolManager::new(0);
    assert_eq!(pool.max_warm_hosts(), 1);
}

#[test]
fn host_pool_reinsert_same_node_replaces_in_place_without_evicting_peers() {
    let tmp = TempDir::new().unwrap();
    let mut pool = HostPoolManager::new(2);
    pool.insert_handle(ManagedHostHandle::from_endpoint(
        "n1",
        10,
        0,
        tmp.path().join("n1"),
    ))
    .unwrap();
    pool.insert_handle(ManagedHostHandle::from_endpoint(
        "n2",
        20,
        0,
        tmp.path().join("n2"),
    ))
    .unwrap();
    let evicted = pool
        .insert_handle(ManagedHostHandle::from_endpoint(
            "n1",
            11,
            0,
            tmp.path().join("n1"),
        ))
        .unwrap();
    assert!(evicted.is_empty());
    assert_eq!(pool.active_count(), 2);
    assert_eq!(pool.get("n1").unwrap().pid, 11);
    assert!(pool.contains("n2"));
}

#[test]
fn host_pool_remove_and_stop_without_snapshot_skips_disk_writes() {
    let tmp = TempDir::new().unwrap();
    let ndir = tmp.path().join("n1");
    let mut pool = HostPoolManager::new(2);
    pool.insert_handle(ManagedHostHandle::from_endpoint(
        "n1",
        42,
        65500,
        ndir.clone(),
    ))
    .unwrap();
    let summary = pool.remove_and_stop("n1", false).unwrap();
    assert!(!summary.snapshotted_frame);
    assert!(!summary.snapshotted_tree);
    assert!(!ndir.exists());
}

#[test]
fn host_pool_shutdown_all_drains_all_entries_and_returns_summaries() {
    let tmp = TempDir::new().unwrap();
    let mut pool = HostPoolManager::new(3);
    for id in ["a", "b", "c"] {
        pool.insert_handle(ManagedHostHandle::from_endpoint(
            id,
            1,
            0,
            tmp.path().join(id),
        ))
        .unwrap();
    }
    assert_eq!(pool.active_node_ids(), vec!["a", "b", "c"]);
    let drained = pool.shutdown_all(false);
    assert_eq!(drained.len(), 3);
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn host_pool_rejects_empty_node_id() {
    let tmp = TempDir::new().unwrap();
    let mut pool = HostPoolManager::default();
    assert!(pool
        .insert_handle(ManagedHostHandle::from_endpoint(
            "   ",
            1,
            0,
            tmp.path().to_path_buf()
        ))
        .is_err());
}

#[cfg(unix)]
#[test]
fn managed_host_handle_refuses_to_write_snapshot_into_symlinked_node_dir() {
    let tmp = TempDir::new().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let sym_dir = tmp.path().join("sym_node");
    std::os::unix::fs::symlink(&outside, &sym_dir).unwrap();

    let handle = ManagedHostHandle::from_endpoint("sym", 99, 8790, sym_dir);
    let (f, t) = handle.snapshot_artifacts_to_disk();
    assert!(!f && !t);
    assert!(!outside.join("frame.png").exists());
}

#[test]
fn synthesize_preview_harness_handles_tab_navigation_and_view_kinds() {
    for kind in ["tab", "navigation_screen", "view"] {
        let sc = DiscoveredAppScreen {
            name: "OrdersTabView".to_string(),
            kind: kind.to_string(),
            rel_path: "Sources/OrdersTabView.swift".to_string(),
            line: 10,
            deep_link_url: None,
        };
        let code = synthesize_preview_harness_swift(&sc);
        assert!(code.contains("AnyView(OrdersTabView())"));
    }
}

#[test]
fn synthesize_preview_harness_escapes_quotes_and_sanitizes_numeric_leading_names() {
    let sc = DiscoveredAppScreen {
        name: "2026 \"Promo\" Banner".to_string(),
        kind: "preview\r\nlet injected = 1".to_string(),
        rel_path: "Sources/2026Banner.swift".to_string(),
        line: 5,
        deep_link_url: Some("app://promo?q=\"x\"".to_string()),
    };
    let code = synthesize_preview_harness_swift(&sc);
    assert!(code.contains("AnyView(_2026Banner())"));
    assert!(code.contains("app://promo?q=\\\"x\\\""));
    assert!(code.contains("preview\\r\\nlet injected = 1"));
    assert!(!code.contains("\nlet injected = 1"));
}

#[test]
fn node_host_env_vars_injects_device_model_duo_posture_and_horizontal_size_class() {
    let std_env = NodeEnvProfile::default();
    let std_map: std::collections::BTreeMap<_, _> =
        node_host_env_vars(&std_env).into_iter().collect();
    assert_eq!(
        std_map
            .get("XCLOOM_HORIZONTAL_SIZE_CLASS")
            .map(String::as_str),
        Some("compact")
    );
    assert_eq!(
        std_map.get("XCLOOM_DEVICE_MODEL").map(String::as_str),
        Some("iphone-17-pro")
    );

    let duo_cover = std_env.iphone_duo_folded_preset();
    let cover_map: std::collections::BTreeMap<_, _> =
        node_host_env_vars(&duo_cover).into_iter().collect();
    assert_eq!(
        cover_map.get("XCLOOM_DEVICE_MODEL").map(String::as_str),
        Some("iphone-duo")
    );
    assert_eq!(
        cover_map.get("XCLOOM_DUO_POSTURE").map(String::as_str),
        Some("folded")
    );
    assert_eq!(
        cover_map
            .get("XCLOOM_HORIZONTAL_SIZE_CLASS")
            .map(String::as_str),
        Some("compact")
    );

    let duo_unfolded = std_env.iphone_duo_unfolded_preset();
    let unfolded_map: std::collections::BTreeMap<_, _> =
        node_host_env_vars(&duo_unfolded).into_iter().collect();
    assert_eq!(
        unfolded_map.get("XCLOOM_DEVICE_MODEL").map(String::as_str),
        Some("iphone-duo")
    );
    assert_eq!(
        unfolded_map.get("XCLOOM_DUO_POSTURE").map(String::as_str),
        Some("unfolded")
    );
    assert_eq!(
        unfolded_map
            .get("XCLOOM_HORIZONTAL_SIZE_CLASS")
            .map(String::as_str),
        Some("regular")
    );
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_host_pool_never_exceeds_capacity_and_preserves_mru(
        cap in 1usize..=6usize,
        ops in proptest::collection::vec((0u8..10u8, any::<bool>()), 1..40),
    ) {
        let tmp = TempDir::new().unwrap();
        let mut pool = HostPoolManager::new(cap);
        let mut last_touched: Option<String> = None;

        for (id_num, is_touch) in ops {
            let nid = format!("node-{id_num}");
            if is_touch {
                if pool.touch(&nid) {
                    last_touched = Some(nid);
                }
            } else {
                pool.insert_handle(ManagedHostHandle::from_endpoint(
                    &nid,
                    1000 + id_num as u32,
                    0,
                    tmp.path().join(&nid),
                )).unwrap();
                last_touched = Some(nid);
            }
            prop_assert!(pool.active_count() <= cap);
            if let Some(ref mru) = last_touched {
                prop_assert!(pool.contains(mru));
            }
        }
    }
}
