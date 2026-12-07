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
