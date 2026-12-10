use super::*;
use serde_json::json;
use xcloom_pack::live_preview::ChangedFileEntry;

fn entry(rel: &str, kind: FileChangeKind) -> ChangedFileEntry {
    ChangedFileEntry {
        rel_path: rel.to_string(),
        abs_path: PathBuf::from("/repo").join(rel),
        kind,
    }
}

#[test]
fn classify_live_reload_batch_handles_deleted_modified_and_manifest_entries() {
    let batch = |files| ChangedFilesBatch {
        flushed_at_ms: 1,
        files,
    };
    // Entries a hot patch cannot carry never select a compile target.
    for other in ["App/Legacy.m", "Package.swift"] {
        assert_eq!(
            classify_live_reload_batch(&batch(vec![entry(other, FileChangeKind::Modified)])),
            LiveReloadBatchPlan::CompileSwift {
                target_file: PathBuf::new()
            },
            "{other}"
        );
    }
    assert_eq!(
        classify_live_reload_batch(&batch(vec![entry(
            "App/Old.swift",
            FileChangeKind::Deleted
        )])),
        LiveReloadBatchPlan::DeletedSwift {
            primary_abs_path: PathBuf::from("/repo/App/Old.swift"),
            rel_paths: vec!["App/Old.swift".to_string()],
            resource_files: Vec::new(),
        }
    );
    assert_eq!(
        classify_live_reload_batch(&batch(vec![
            entry("App/Old.swift", FileChangeKind::Deleted),
            entry("App/Localizable.xcstrings", FileChangeKind::Modified),
        ])),
        LiveReloadBatchPlan::DeletedSwift {
            primary_abs_path: PathBuf::from("/repo/App/Old.swift"),
            rel_paths: vec!["App/Old.swift".to_string()],
            resource_files: vec![DirectResourceChangeFile {
                path: PathBuf::from("/repo/App/Localizable.xcstrings"),
                is_deletion: false,
                previous_xcstrings_json: None,
            }],
        }
    );
    assert_eq!(
        classify_live_reload_batch(&batch(vec![entry(
            "App/Home.swift",
            FileChangeKind::Modified
        )])),
        LiveReloadBatchPlan::CompileSwift {
            target_file: PathBuf::from("/repo/App/Home.swift"),
        }
    );
    // Several files: the compiler finds every file changed since the build.
    assert_eq!(
        classify_live_reload_batch(&batch(vec![
            entry("App/A.swift", FileChangeKind::Modified),
            entry("App/B.swift", FileChangeKind::Created),
        ])),
        LiveReloadBatchPlan::CompileSwift {
            target_file: PathBuf::new()
        }
    );
}

#[test]
fn classify_live_reload_batch_routes_resource_and_mixed_batches() {
    let batch = |files| ChangedFilesBatch {
        flushed_at_ms: 1,
        files,
    };
    assert_eq!(
        classify_live_reload_batch(&batch(vec![
            entry(
                "App/Assets.xcassets/Hero.imageset/hero.png",
                FileChangeKind::Modified
            ),
            entry("App/en.lproj/Localizable.strings", FileChangeKind::Deleted),
            entry("App/Localizable.xcstrings", FileChangeKind::Modified),
        ])),
        LiveReloadBatchPlan::ResourcePatch {
            resource_files: vec![
                DirectResourceChangeFile {
                    path: PathBuf::from("/repo/App/Assets.xcassets/Hero.imageset/hero.png"),
                    is_deletion: false,
                    previous_xcstrings_json: None,
                },
                DirectResourceChangeFile {
                    path: PathBuf::from("/repo/App/en.lproj/Localizable.strings"),
                    is_deletion: true,
                    previous_xcstrings_json: None,
                },
                DirectResourceChangeFile {
                    path: PathBuf::from("/repo/App/Localizable.xcstrings"),
                    is_deletion: false,
                    previous_xcstrings_json: None,
                },
            ],
        }
    );
    assert_eq!(
        classify_live_reload_batch(&batch(vec![
            entry("App/Home.swift", FileChangeKind::Modified),
            entry(
                "App/Assets.xcassets/Accent.colorset/Contents.json",
                FileChangeKind::Modified
            ),
        ])),
        LiveReloadBatchPlan::MixedSwiftAndResources {
            target_file: PathBuf::from("/repo/App/Home.swift"),
            resource_files: vec![DirectResourceChangeFile {
                path: PathBuf::from("/repo/App/Assets.xcassets/Accent.colorset/Contents.json"),
                is_deletion: false,
                previous_xcstrings_json: None,
            }],
        }
    );
}

fn state_json(applied: u64) -> serde_json::Value {
    json!({
        "schema_version": 1,
        "install_id": "I",
        "process_epoch": "P",
        "baseline_uuid": "1A2B3C4D-0000-1111-2222-333344445555",
        "applied_gen": applied,
        "foreground": true,
        "foreign_patches": false
    })
}

/// Recorded shapes of the device runtime's receipts (hot_agent_core.swift, `dylib_reloaded`):
/// a load, a refusal with its stage, and a receipt from a runtime older than the patch chain.
#[test]
fn device_answers_are_read_with_their_state_and_refusal_stage() {
    let loaded = json!({
        "ok": true, "ack_seq": 12, "kind": "dylib_reloaded", "rebound_swift": 4,
        "rebound_objc": 1, "device_state": state_json(7)
    });
    let a = parse_device_answer(loaded.to_string().as_bytes()).unwrap();
    assert!(a.ack.ok);
    assert_eq!(a.ack.rebound_swift, 4);
    assert_eq!(a.device.unwrap().applied_gen, 7);
    assert_eq!(a.phase, None);

    for (phase, want) in [
        (Some("rebind"), ErrorPhase::Rebind),
        (Some("dlopen"), ErrorPhase::Dlopen),
        (None, ErrorPhase::Dlopen),
    ] {
        let mut refused = json!({
            "ok": false, "ack_seq": 13, "kind": "dylib_reloaded",
            "error": "code signature invalid", "device_state": state_json(7)
        });
        if let Some(p) = phase {
            refused["phase"] = json!(p);
        }
        let a = parse_device_answer(refused.to_string().as_bytes()).unwrap();
        assert_eq!(a.phase, Some(want), "{phase:?}");
    }

    let legacy = json!({"ok": true, "ack_seq": 14, "kind": "dylib_reloaded", "rebound_swift": 1});
    assert_eq!(
        parse_device_answer(legacy.to_string().as_bytes())
            .unwrap()
            .device,
        None
    );
    assert_eq!(a.ack.device_fetch_ms, None);

    // A runtime that measures its own segments: fetch and rebind are read and rounded, and a
    // broken device clock counts as 0 instead of wrapping.
    let timed = json!({
        "ok": true, "ack_seq": 15, "kind": "dylib_reloaded", "rebound_swift": 2,
        "dlopen_ms": 11.6, "rebind_ms": 11.6, "device_fetch_ms": 412.4,
        "device_state": state_json(8)
    });
    let t = parse_device_answer(timed.to_string().as_bytes()).unwrap();
    assert_eq!(t.ack.device_fetch_ms.map(device_ms), Some(412));
    assert_eq!(t.ack.rebind_ms.map(device_ms), Some(12));
    assert_eq!(device_ms(-3.0), 0);
    assert_eq!(device_ms(f64::NAN), 0);

    // A malformed state fails the answer instead of being ignored.
    let mut bad = loaded;
    bad["device_state"]["schema_version"] = json!(9);
    assert!(parse_device_answer(bad.to_string().as_bytes()).is_err());
}

#[test]
fn unsolicited_state_reports_are_told_apart_from_receipts_and_artifacts() {
    for kind in ["hello", "heartbeat", "state_sync", "custom_status"] {
        let msg = json!({"ok": true, "ack_seq": 0, "kind": kind, "device_state": state_json(3)});
        let parsed = parse_device_state_payload(msg.to_string().as_bytes());
        assert_eq!(parsed.unwrap().unwrap().applied_gen, 3, "{kind}");
    }
    // Without ack_seq too.
    let bare = json!({"kind": "hello", "device_state": state_json(0)});
    assert!(parse_device_state_payload(bare.to_string().as_bytes()).is_some());
    // A receipt for a payload is not a state report, nor is an artifact or junk.
    let receipt = json!({"ok": true, "ack_seq": 5, "device_state": state_json(3)});
    assert!(parse_device_state_payload(receipt.to_string().as_bytes()).is_none());
    assert!(parse_device_state_payload(br#"{"kind":"voice_pin"}"#).is_none());
    assert!(parse_device_state_payload(b"not json").is_none());
    let broken = json!({"kind": "hello", "ack_seq": 0, "device_state": {"schema_version": 1}});
    assert!(parse_device_state_payload(broken.to_string().as_bytes())
        .unwrap()
        .is_err());
}

/// A work dir whose `hot-index.json` names an iOS app whose executable is a minimal thin arm64
/// Mach-O carrying `LC_UUID` `uuid`: what a direct build leaves behind, for sessions in tests.
pub(crate) fn fake_hot_work_dir(dir: &Path, uuid: [u8; 16]) -> PathBuf {
    let work = dir.join("direct-build");
    let app = work.join("Build/Demo.app");
    fs::create_dir_all(&app).unwrap();
    let mut macho = Vec::new();
    for word in [
        0xfeed_facf_u32, // MH_MAGIC_64
        0x0100_000c,     // CPU_TYPE_ARM64
        0,               // CPU_SUBTYPE_ARM64_ALL
        2,               // MH_EXECUTE
        1,               // ncmds
        24,              // sizeofcmds
        0,               // flags
        0,               // reserved
        0x1b,            // LC_UUID
        24,              // cmdsize
    ] {
        macho.extend_from_slice(&word.to_le_bytes());
    }
    macho.extend_from_slice(&uuid);
    let exe = app.join("Demo");
    fs::write(&exe, &macho).unwrap();
    let index = json!({
        "version": 1,
        "source_root": dir,
        "developer_dir": "/Applications/Xcode.app/Contents/Developer",
        "sdk_path": "/sdk",
        "shared_module_cache": "/cache",
        "targets": [{
            "target_name": "Demo", "module_name": "Demo", "triple": "arm64-apple-ios17.0",
            "platform": "ios", "min_os": "17.0", "is_appex": false,
            "swift_files_rel": [], "extra_generated_swift": [], "base_flags": [],
            "header_dirs": [], "bridging_header": null, "dep_swiftmodule_dirs": [],
            "dep_modulemaps": [], "app_bundle_path": app, "executable_path": exe
        }]
    });
    fs::write(work.join("hot-index.json"), index.to_string()).unwrap();
    work
}

#[test]
fn the_baseline_is_the_lc_uuid_of_the_indexed_app_executable() {
    let tmp = tempfile::tempdir().unwrap();
    let work = fake_hot_work_dir(tmp.path(), [0x5a; 16]);
    assert_eq!(
        hot_index_baseline_uuid(&work).unwrap().as_str(),
        "5A5A5A5A-5A5A-5A5A-5A5A-5A5A5A5A5A5A"
    );
    // No index: a clear error, never a made-up baseline.
    let err = hot_index_baseline_uuid(tmp.path()).unwrap_err();
    assert!(format!("{err:#}").contains("hot-index.json"), "{err:#}");
}

#[test]
fn hot_index_baseline_uuid_follows_two_layer_code_dylib_when_declared() {
    let tmp = tempfile::tempdir().unwrap();
    let work = fake_hot_work_dir(tmp.path(), [0x5a; 16]);
    let app = work.join("Build/Demo.app");
    fs::create_dir_all(app.join("Frameworks")).unwrap();
    let plist_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>CFBundleExecutable</key><string>Demo</string>\n\
         <key>XCLoomCodeDylibRelPath</key><string>Frameworks/libXCLoomAppCode.dylib</string>\n\
         </dict></plist>\n";
    fs::write(app.join("Info.plist"), plist_xml).unwrap();
    let mut code_dylib = Vec::new();
    for word in [
        0xfeed_facf_u32,
        0x0100_000c,
        0,
        6, // MH_DYLIB
        1,
        24,
        0,
        0,
        0x1b,
        24,
    ] {
        code_dylib.extend_from_slice(&word.to_le_bytes());
    }
    code_dylib.extend_from_slice(&[0x7c; 16]);
    fs::write(app.join("Frameworks/libXCLoomAppCode.dylib"), &code_dylib).unwrap();

    assert_eq!(
        hot_index_baseline_uuid(&work).unwrap().as_str(),
        "7C7C7C7C-7C7C-7C7C-7C7C-7C7C7C7C7C7C"
    );
    let bins = hot_index_app_binaries(&work).unwrap();
    assert_eq!(bins.len(), 2);
    assert!(bins.contains(&app.join("Demo")));
    assert!(bins.contains(&app.join("Frameworks/libXCLoomAppCode.dylib")));
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// v8 §4.1: without an explicit artifacts directory a live session keeps device artifacts under
/// `<cache_root>/preview-artifacts/repos/<repo_id>`, so a clean repository stays clean, and the
/// hook discovery path finds them there (and only there).
#[test]
fn default_artifacts_dir_keeps_a_clean_repository_clean() {
    let td = tempfile::tempdir().unwrap();
    let host_cache = td.path().join("host-cache");
    fs::create_dir_all(&host_cache).unwrap();
    let mut _env = xcloom_test_support::EnvGuard::new();
    _env.set("XCLOOM_LOCAL_CACHE_DIR", &host_cache)
        .set("XCLOOM_CACHE_DIR", &host_cache);
    let repo = td.path().join("App");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    fs::write(repo.join("ContentView.swift"), "struct ContentView {}\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    let repo_real = fs::canonicalize(&repo).unwrap();

    let default = default_artifacts_dir(&repo).unwrap();
    assert!(!default.starts_with(&repo_real), "{}", default.display());
    assert_eq!(default, preview_artifacts_dir_for_repo(&repo_real));

    // Everything a session writes into its artifacts directory, under a test cache root.
    let cache = td.path().join("cache");
    let dir = preview_artifacts_dir_in(&cache, &repo_real);
    assert_eq!(
        dir.parent(),
        Some(cache.join("preview-artifacts/repos").as_path())
    );
    fs::create_dir_all(dir.join("voice-pins")).unwrap();
    fs::write(dir.join("events.jsonl"), "{}\n").unwrap();
    fs::write(dir.join("voice-pins/pin_1.json"), "{}").unwrap();
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");

    assert_eq!(
        feedback_inbox::project_artifacts_dirs_in(&cache, &repo_real),
        vec![dir.clone()]
    );
    // A directory an older version left inside the repository is not a discovery path.
    fs::remove_dir_all(&dir).unwrap();
    fs::create_dir_all(repo_real.join(".xcloom/preview-artifacts")).unwrap();
    assert!(feedback_inbox::project_artifacts_dirs_in(&cache, &repo_real).is_empty());
}

/// A project's artifacts directory and a room's live in separate namespaces under the same
/// root, so a room whose id equals a project's id (or the name of a namespace) never shares a
/// directory or a parent with it.
#[test]
fn project_and_room_artifact_dirs_never_share_a_parent() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("rm_demo");
    fs::create_dir_all(&repo).unwrap();
    let repo_real = fs::canonicalize(&repo).unwrap();
    let repo_id = xcloom_core::config::repo_id_for_dir(&repo_real);
    assert_eq!(
        crate::tunnel_cli::sanitize_room_file_stem(&repo_id),
        repo_id
    );

    // The default tunnel state keeps room directories under the cache root, beside every
    // project's. A custom state folder that is also the cache root gives the same layout
    // without touching the real cache root.
    let root = td.path();
    let state = crate::tunnel_cli::TunnelStatePaths::under(root);
    let repo_dir = preview_artifacts_dir_in(root, &repo_real);
    let room_dir = artifacts::default_room_preview_artifacts_dir_at(
        &state.rooms_dir,
        &state.active_file,
        &repo_id,
    );
    assert_eq!(
        repo_dir,
        root.join("preview-artifacts/repos").join(&repo_id)
    );
    assert_eq!(
        room_dir,
        root.join("preview-artifacts/rooms").join(&repo_id)
    );

    for id in [repo_id.as_str(), "repos", "rooms", "default", "rm_demo"] {
        let as_repo = artifacts_dir_under(root, ArtifactsOwner::Repo(id));
        for other in [repo_id.as_str(), "repos", "rooms", "default", "rm_demo"] {
            let as_room = artifacts_dir_under(root, ArtifactsOwner::Room(other));
            assert_ne!(as_repo.parent(), as_room.parent(), "{id} / {other}");
            assert!(
                !as_repo.starts_with(&as_room) && !as_room.starts_with(&as_repo),
                "{id} / {other}"
            );
        }
    }
}

#[test]
fn pending_mixed_resource_merges_into_next_resource_batch_and_filters_permanent_errors() {
    let td = tempfile::tempdir().unwrap();
    let f1 = td.path().join("en.lproj/Localizable.strings");
    let f2 = td.path().join("zh-Hans.lproj/Localizable.strings");
    fs::create_dir_all(f1.parent().unwrap()).unwrap();
    fs::create_dir_all(f2.parent().unwrap()).unwrap();
    fs::write(&f1, "\"a\" = \"1\";\n").unwrap();
    fs::write(&f2, "\"a\" = \"2\";\n").unwrap();

    // Simulate failed G1 mixed pending resource carrying `f1` (earlier marked deleted, now present
    // on disk) followed by G2 pure-resource edit to `f2`: both must merge with live disk truth.
    let pending = PendingMixedResource {
        generation: 1,
        bytes: b"XCLRP1\0\0stale-g1".to_vec(),
        files: vec![xcloom_direct::DirectResourceChangeFile {
            path: f1.clone(),
            is_deletion: true,
            previous_xcstrings_json: None,
        }],
        retries: 1,
    };
    let unapplied = BTreeMap::new();
    let merged = resources::merge_pending_resource_files(
        &unapplied,
        Some(&pending),
        vec![xcloom_direct::DirectResourceChangeFile {
            path: f2.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
    );
    assert_eq!(merged.len(), 2);
    let m1 = merged.iter().find(|c| c.path == f1).unwrap();
    let m2 = merged.iter().find(|c| c.path == f2).unwrap();
    assert!(
        !m1.is_deletion,
        "re-existing pending file must not be tombstoned"
    );
    assert!(!m2.is_deletion);
    // Non-consuming merge leaves `pending` intact if G2 compile fails, cancels, or times out!
    assert_eq!(
        pending.files.len(),
        1,
        "non-consuming merge must retain pending G1 file until delivery succeeds"
    );

    // G1 timeout stores `f1` in `unapplied`; G2 merges [f1, f2] and fails/times out without
    // losing `f1`; only `mark_resource_files_delivered` removes delivered paths!
    let mut unapplied_live = BTreeMap::new();
    unapplied_live.insert(
        f1.clone(),
        xcloom_direct::DirectResourceChangeFile {
            path: f1.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        },
    );
    let g2_merged = resources::merge_pending_resource_files(
        &unapplied_live,
        Some(&pending),
        vec![xcloom_direct::DirectResourceChangeFile {
            path: f2.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
    );
    assert_eq!(g2_merged.len(), 2);
    assert!(
        unapplied_live.contains_key(&f1),
        "f1 must stay retained across non-success G2 compile/cancel/timeout"
    );

    // Permanent errors must never be classified as transient retries.
    assert!(
        xcloom_pack::live_preview::is_transient_resource_delivery_error(
            ErrorPhase::Timeout,
            "timed out waiting for device ack",
            false
        )
    );
    assert!(
        !xcloom_pack::live_preview::is_transient_resource_delivery_error(
            ErrorPhase::Delivery,
            "unexpected device receipt kind 'dylib_reloaded' for resource patch",
            false
        )
    );
    assert!(
        !xcloom_pack::live_preview::is_transient_resource_delivery_error(
            ErrorPhase::Delivery,
            "invalid_baseline_code_uuid",
            false
        )
    );
    assert!(
        !xcloom_pack::live_preview::is_transient_resource_delivery_error(
            ErrorPhase::Delivery,
            "relay error",
            true
        )
    );
}

#[tokio::test]
async fn pending_mixed_resource_g1_never_replays_on_later_g4_swift_ack() {
    use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, PatchChainMeta};
    use xcloom_core::edge_tunnel::{
        compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint,
        PairEdgeRoomRequest, TunnelKeyPair, TunnelRole,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let work = super::tests::fake_hot_work_dir(
        &td.path().join("hot-work"),
        [
            0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
            0x55,
        ],
    );
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel"));

    let (router, create_tok) = xcloom_edge_relay::build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay_base = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let host_scalar = [0x44u8; 32];
    let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let host_pub_bytes = host_kp.public_key_x963();
    let mut host_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok.clone()))
        .with_auto_rotate(false);
    let (room_id, room_token, _, pair) = host_client
        .create_room_with_keypair(&relay_base, None, host_kp)
        .await
        .unwrap();
    let pair_secret = pair.pair_secret.clone().unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let dev_pub_b64 = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub_b64).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    let pair_resp = http
        .post(format!("{relay_base}/v1/edge/rooms/{room_id}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub_b64,
            pair_hmac: compute_pair_hmac_hex(
                &room_token,
                &room_id,
                &host_pub_bytes,
                &dev_kp.public_key_x963(),
            )
            .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(
                    &pair_secret,
                    &room_id,
                    &host_pub_bytes,
                    &dev_kp.public_key_x963(),
                )
                .unwrap(),
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap();
    assert!(pair_resp.status().is_success());

    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &state_paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: &relay_base,
            host_relay_url: Some(&relay_base),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &host_scalar,
            pair_secret: &pair_secret,
            local_hub: true,
            create_room_token: Some(&create_tok),
        },
    )
    .unwrap();
    let mut dev_sess = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_bytes,
            &room_id,
            Some(&pair_secret),
        )
        .unwrap();

    let saw_resource_patch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_res_clone = saw_resource_patch.clone();
    let relay_dev = relay_base.clone();
    let rid_dev = room_id.clone();
    let tok_dev = room_token.clone();
    let dev_task = tokio::spawn(async move {
        let client = xcloom_core::http_client::loopback_client();
        for _ in 0..4 {
            let resp = client
                .get(format!(
                    "{relay_dev}/v1/edge/rooms/{rid_dev}/device-poll?after_seq=0&wait_ms=2000"
                ))
                .header("x-xcloom-room-token", &tok_dev)
                .send()
                .await
                .unwrap();
            let poll: xcloom_core::edge_tunnel::EdgePollResponse = resp.json().await.unwrap();
            if let Some(item) = poll.items.into_iter().next() {
                let env: xcloom_core::edge_tunnel::TunnelEnvelope =
                    serde_json::from_value(item.envelope).unwrap();
                let opened = dev_sess.open_payload(&env, |_| unreachable!()).unwrap();
                if xcloom_core::edge_tunnel::is_resource_patch_bytes(&opened) {
                    saw_res_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let ack = serde_json::json!({
                    "ok": true,
                    "ack_seq": env.seq,
                    "kind": "dylib_reloaded",
                    "generation": 4,
                    "rebound_swift": 1,
                    "rebound_objc": 0,
                    "device_state": {
                        "schema_version": 1,
                        "install_id": "inst-1",
                        "process_epoch": "epoch-1",
                        "baseline_uuid": "1A2B3C4D-0000-1111-2222-333344445555",
                        "applied_gen": 4,
                        "foreground": true
                    }
                });
                let sealed = dev_sess
                    .seal_payload(&serde_json::to_vec(&ack).unwrap())
                    .unwrap();
                let _ = client
                    .post(format!(
                        "{relay_dev}/v1/edge/rooms/{rid_dev}/device-to-host"
                    ))
                    .header("x-xcloom-room-token", &tok_dev)
                    .json(&sealed.envelope)
                    .send()
                    .await;
                return;
            }
        }
    });

    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut backend = PreviewHotTunnelBackend::new(
        &repo,
        None,
        "TEAM1".into(),
        SigningMaterial::AdHoc,
        None,
        host_client,
        LiveDeviceGate {
            state_paths,
            room_id: room_id.clone(),
            accept_device: Some(dev_fp),
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_work_dir(work);

    // Stale G1 mixed resource left over from an earlier transient failure.
    backend.pending_mixed_resource = Some(PendingMixedResource {
        generation: 1,
        bytes: b"XCLRP1\0\0stale-g1-must-not-replay".to_vec(),
        files: Vec::new(),
        retries: 1,
    });

    // Deliver Swift link for generation 4: `a.generation == p.generation` MUST NOT match G1!
    let meta_g4 = PatchChainMeta {
        generation: 4,
        parent_gen: 0,
        baseline_uuid: BaselineUuid::parse("1A2B3C4D-0000-1111-2222-333344445555").unwrap(),
        patch_sha256: "0".repeat(64),
    };
    let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe];
    macho.extend(std::iter::repeat_n(0u8, 60));
    let rep = backend.deliver_links(&[(meta_g4, macho)]).await;
    assert_eq!(rep.acks.len(), 1, "unexpected delivery report: {rep:?}");
    assert_eq!(rep.acks[0].generation, 4);
    assert!(rep.resource_failure.is_none());
    let _ = dev_task.await;
    assert!(
        !saw_resource_patch.load(std::sync::atomic::Ordering::SeqCst),
        "stale G1 pending_mixed_resource MUST NOT replay when G4 Swift link is acked"
    );

    srv.abort();
}

#[tokio::test]
async fn preview_backend_preserves_pending_resources_on_compile_clear_g1_rejection_and_partial_delivery(
) {
    use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, PatchChainMeta};
    use xcloom_core::edge_tunnel::{
        compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint,
        PairEdgeRoomRequest, TunnelKeyPair, TunnelRole,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("App/Assets.xcassets/Icon.imageset")).unwrap();
    let a_png = repo.join("App/Assets.xcassets/Icon.imageset/a.png");
    let b_png = repo.join("App/Assets.xcassets/Icon.imageset/b.png");
    fs::write(&a_png, b"a").unwrap();
    fs::write(&b_png, b"b").unwrap();

    let work = super::tests::fake_hot_work_dir(
        &td.path().join("hot-work"),
        [
            0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
            0x55,
        ],
    );
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel"));

    let (router, create_tok) = xcloom_edge_relay::build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay_base = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let host_scalar = [0x45u8; 32];
    let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let host_pub_bytes = host_kp.public_key_x963();
    let mut host_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok.clone()))
        .with_auto_rotate(false);
    let (room_id, room_token, _, pair) = host_client
        .create_room_with_keypair(&relay_base, None, host_kp)
        .await
        .unwrap();
    let pair_secret = pair.pair_secret.clone().unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let dev_pub_b64 = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub_b64).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    let pair_resp = http
        .post(format!("{relay_base}/v1/edge/rooms/{room_id}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub_b64,
            pair_hmac: compute_pair_hmac_hex(
                &room_token,
                &room_id,
                &host_pub_bytes,
                &dev_kp.public_key_x963(),
            )
            .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(
                    &pair_secret,
                    &room_id,
                    &host_pub_bytes,
                    &dev_kp.public_key_x963(),
                )
                .unwrap(),
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap();
    assert!(pair_resp.status().is_success());

    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &state_paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: &relay_base,
            host_relay_url: Some(&relay_base),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &host_scalar,
            pair_secret: &pair_secret,
            local_hub: true,
            create_room_token: Some(&create_tok),
        },
    )
    .unwrap();
    let mut dev_sess = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_bytes,
            &room_id,
            Some(&pair_secret),
        )
        .unwrap();

    // Device refuses Swift G1 with a non-timeout dlopen rejection.
    let relay_dev = relay_base.clone();
    let rid_dev = room_id.clone();
    let tok_dev = room_token.clone();
    let dev_task = tokio::spawn(async move {
        let client = xcloom_core::http_client::loopback_client();
        for _ in 0..4 {
            let resp = client
                .get(format!(
                    "{relay_dev}/v1/edge/rooms/{rid_dev}/device-poll?after_seq=0&wait_ms=2000"
                ))
                .header("x-xcloom-room-token", &tok_dev)
                .send()
                .await
                .unwrap();
            let poll: xcloom_core::edge_tunnel::EdgePollResponse = resp.json().await.unwrap();
            if let Some(item) = poll.items.into_iter().next() {
                let env: xcloom_core::edge_tunnel::TunnelEnvelope =
                    serde_json::from_value(item.envelope).unwrap();
                let _opened = dev_sess.open_payload(&env, |_| unreachable!()).unwrap();
                let ack = serde_json::json!({
                    "ok": false,
                    "ack_seq": env.seq,
                    "kind": "dylib_reloaded",
                    "generation": 1,
                    "phase": "dlopen",
                    "error": "dlopen symbol not found",
                    "device_state": {
                        "schema_version": 1,
                        "install_id": "inst-1",
                        "process_epoch": "epoch-1",
                        "baseline_uuid": "1A2B3C4D-0000-1111-2222-333344445555",
                        "applied_gen": 0,
                        "foreground": true
                    }
                });
                let sealed = dev_sess
                    .seal_payload(&serde_json::to_vec(&ack).unwrap())
                    .unwrap();
                let _ = client
                    .post(format!(
                        "{relay_dev}/v1/edge/rooms/{rid_dev}/device-to-host"
                    ))
                    .header("x-xcloom-room-token", &tok_dev)
                    .json(&sealed.envelope)
                    .send()
                    .await;
                return;
            }
        }
    });

    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut backend = PreviewHotTunnelBackend::new(
        &repo,
        None,
        "TEAM1".into(),
        SigningMaterial::AdHoc,
        None,
        host_client,
        LiveDeviceGate {
            state_paths,
            room_id: room_id.clone(),
            accept_device: Some(dev_fp),
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_work_dir(work);

    // 1. I-1: Clearing pending mixed resource on compile failure/cancel merges merged files into
    //    `unapplied_resource_files` instead of losing earlier pending `a_png`.
    backend.pending_mixed_resource = Some(PendingMixedResource {
        generation: 2,
        bytes: b"XCLRP1\0\0g2".to_vec(),
        files: vec![
            xcloom_direct::DirectResourceChangeFile {
                path: a_png.clone(),
                is_deletion: false,
                previous_xcstrings_json: None,
            },
            xcloom_direct::DirectResourceChangeFile {
                path: b_png.clone(),
                is_deletion: false,
                previous_xcstrings_json: None,
            },
        ],
        retries: 0,
    });
    backend.clear_pending_mixed_resource_for_gen(2);
    assert!(backend.pending_mixed_resource.is_none());
    assert!(backend.unapplied_resource_files.contains_key(&a_png));
    assert!(backend.unapplied_resource_files.contains_key(&b_png));

    // 2. I-3 cumulative guard: partial delivery when `needs_cumulative_repush == true` does NOT
    //    clear `needs_cumulative_repush`; delivering all session paths (or cumulative) clears it.
    backend
        .session_modified_resources
        .insert(a_png.clone(), false);
    backend
        .session_modified_resources
        .insert(b_png.clone(), false);
    backend.needs_cumulative_repush = true;
    backend.mark_resource_files_delivered(
        &[xcloom_direct::DirectResourceChangeFile {
            path: a_png.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
        false,
    );
    assert!(
        backend.needs_cumulative_repush,
        "partial delivery must NOT clear needs_cumulative_repush"
    );
    backend.mark_resource_files_delivered(
        &[xcloom_direct::DirectResourceChangeFile {
            path: b_png.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
        true,
    );
    assert!(
        !backend.needs_cumulative_repush,
        "cumulative delivery must clear needs_cumulative_repush"
    );
    assert!(backend.unapplied_resource_files.is_empty());

    // 3. I-2: Non-timeout rejection of G1 must also capture pending mixed resource staged at G2
    //    (`p.generation >= rej.generation`), move files into `unapplied_resource_files`, and
    //    populate both `retry_mixed_resources` and `retry_resource_files`.
    backend.pending_mixed_resource = Some(PendingMixedResource {
        generation: 2,
        bytes: b"XCLRP1\0\0g2-res".to_vec(),
        files: vec![xcloom_direct::DirectResourceChangeFile {
            path: a_png.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
        retries: 0,
    });
    let meta_g1 = PatchChainMeta {
        generation: 1,
        parent_gen: 0,
        baseline_uuid: BaselineUuid::parse("1A2B3C4D-0000-1111-2222-333344445555").unwrap(),
        patch_sha256: "0".repeat(64),
    };
    let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe];
    macho.extend(std::iter::repeat_n(0u8, 60));
    let rep = backend.deliver_links(&[(meta_g1, macho)]).await;
    let _ = dev_task.await;
    assert_eq!(rep.rejected.as_ref().map(|r| r.generation), Some(1));
    assert!(
        backend.pending_mixed_resource.is_none(),
        "G2 pending must be taken when G1 is rejected"
    );
    assert!(
        backend.unapplied_resource_files.contains_key(&a_png),
        "G2 pending resource must move into unapplied_resource_files"
    );
    assert!(rep.retry_mixed_resources);
    assert_eq!(rep.retry_resource_files, vec![a_png]);

    srv.abort();
}
