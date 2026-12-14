use super::*;
use std::sync::{Arc, Mutex};

#[test]
fn cumulative_session_resource_changes_uses_disk_truth_for_recreated_and_deleted_files() {
    let td = tempfile::tempdir().unwrap();
    let recreated = td.path().join("Logo.png");
    std::fs::write(&recreated, b"png").unwrap();
    let deleted_now = td.path().join("Gone.strings");

    // Earlier in the session: `recreated` was marked deleted (`true`), and `deleted_now` was
    // marked modified (`false`). Disk state has since flipped for both.
    let mut session = BTreeMap::new();
    session.insert(recreated.clone(), true);
    session.insert(deleted_now.clone(), false);

    let cumulative = cumulative_session_resource_changes(&session, &[]);
    let by_path: BTreeMap<PathBuf, bool> = cumulative
        .into_iter()
        .map(|c| (c.path, c.is_deletion))
        .collect();
    assert_eq!(
        by_path.get(&recreated),
        Some(&false),
        "re-created file must be packaged as an update, not tombstoned"
    );
    assert_eq!(
        by_path.get(&deleted_now),
        Some(&true),
        "missing file must be tombstoned"
    );
}

#[test]
fn verify_reset_resources_receipt_requires_both_ok_and_persisted_clear() {
    assert!(verify_reset_resources_receipt(&serde_json::json!({
        "ok": true,
        "persisted_clear": true
    }))
    .is_ok());
    assert!(verify_reset_resources_receipt(&serde_json::json!({
        "ok": true,
        "device_ack": { "ok": true, "persisted_clear": true }
    }))
    .is_ok());
    assert!(verify_reset_resources_receipt(&serde_json::json!({
        "ok": true,
        "persisted_clear": false
    }))
    .is_err());
    assert!(verify_reset_resources_receipt(&serde_json::json!({
        "ok": true
    }))
    .is_err());
    assert!(verify_reset_resources_receipt(&serde_json::json!({
        "ok": false,
        "persisted_clear": true
    }))
    .is_err());
}

struct MockRecoveryTransport {
    order: Arc<Mutex<Vec<&'static str>>>,
    reset_calls: Arc<Mutex<usize>>,
    push_result: Option<Result<StackFullPushResult<&'static str>>>,
}

impl ResourceStackRecoveryTransport for MockRecoveryTransport {
    type Applied = &'static str;

    async fn reset_resources(&mut self) -> Result<()> {
        *self.reset_calls.lock().unwrap() += 1;
        self.order.lock().unwrap().push("reset");
        Ok(())
    }

    async fn push_cumulative(
        &mut self,
        _wire_bundle_bytes: &[u8],
    ) -> Result<StackFullPushResult<&'static str>> {
        self.order.lock().unwrap().push("push");
        self.push_result
            .take()
            .expect("unexpected push_cumulative call")
    }
}

#[tokio::test]
async fn stack_full_recovery_skips_reset_when_session_untracked_or_empty() {
    let td = tempfile::tempdir().unwrap();
    let f = td.path().join("Localizable.strings");
    std::fs::write(&f, "\"a\" = \"b\";\n").unwrap();
    let current = vec![DirectResourceChangeFile {
        path: f.clone(),
        is_deletion: false,
        previous_xcstrings_json: None,
    }];

    let mut session = BTreeMap::new();
    session.insert(f.clone(), false);
    let reset_calls = Arc::new(Mutex::new(0usize));
    let mut tr = MockRecoveryTransport {
        order: Arc::new(Mutex::new(Vec::new())),
        reset_calls: reset_calls.clone(),
        push_result: None,
    };
    let out = recover_from_resource_stack_full(&mut tr, false, &session, &current, |_| async {
        unreachable!("must not build when session_tracked=false")
    })
    .await;
    assert_eq!(*reset_calls.lock().unwrap(), 0);
    assert!(matches!(
        out,
        StackFullRecoveryOutcome::EscalateFullRebuild {
            reset_sent: false,
            ..
        }
    ));

    let empty_session = BTreeMap::new();
    let out2 =
        recover_from_resource_stack_full(&mut tr, true, &empty_session, &current, |_| async {
            unreachable!("must not build when prior session history is empty")
        })
        .await;
    assert_eq!(*reset_calls.lock().unwrap(), 0);
    assert!(matches!(
        out2,
        StackFullRecoveryOutcome::EscalateFullRebuild {
            reset_sent: false,
            ..
        }
    ));
}

fn dummy_patch_ready(wire_bundle_bytes: Vec<u8>) -> DirectResourceHotOutcome {
    DirectResourceHotOutcome::PatchReady {
        output: Box::new(xcloom_pack::resource_patch::ResourcePatchBuildOutput {
            patch_dir: PathBuf::new(),
            manifest_path: PathBuf::new(),
            manifest: xcloom_pack::resource_patch::ResourcePatchManifest {
                schema_version: xcloom_pack::resource_patch::RESOURCE_PATCH_SCHEMA_VERSION,
                generation: 2,
                baseline_code_uuid: xcloom_pack::resource_patch::GOLDEN_BASELINE_CODE_UUID
                    .to_string(),
                updated: Vec::new(),
                deleted: Vec::new(),
                patch_car_rel_path: None,
                bundle_patch_car_rel_paths: BTreeMap::new(),
                lproj_rel_paths: Vec::new(),
                bundle_info_plist_rel_paths: Vec::new(),
                file_sha256: BTreeMap::new(),
                file_sizes: BTreeMap::new(),
            },
        }),
        wire_bundle_bytes,
        updated_count: 2,
        deleted_count: 0,
    }
}

#[tokio::test]
async fn stack_full_recovery_builds_before_reset_and_escalates_on_post_reset_failure() {
    let td = tempfile::tempdir().unwrap();
    let f1 = td.path().join("a.strings");
    let f2 = td.path().join("b.strings");
    std::fs::write(&f1, "\"a\" = \"1\";\n").unwrap();
    std::fs::write(&f2, "\"b\" = \"2\";\n").unwrap();
    let mut session = BTreeMap::new();
    session.insert(f1.clone(), false);
    let current = vec![DirectResourceChangeFile {
        path: f2.clone(),
        is_deletion: false,
        previous_xcstrings_json: None,
    }];

    // 1. Pre-reset build failure MUST NOT touch the device (`reset` never called).
    let reset_calls = Arc::new(Mutex::new(0usize));
    let mut tr1 = MockRecoveryTransport {
        order: Arc::new(Mutex::new(Vec::new())),
        reset_calls: reset_calls.clone(),
        push_result: None,
    };
    let build_fail =
        recover_from_resource_stack_full(&mut tr1, true, &session, &current, |_| async {
            anyhow::bail!("actool boom")
        })
        .await;
    assert_eq!(*reset_calls.lock().unwrap(), 0);
    assert!(matches!(
        build_fail,
        StackFullRecoveryOutcome::EscalateFullRebuild {
            reset_sent: false,
            ..
        }
    ));

    // 2. Post-reset push failure MUST escalate directly to full rebuild (`reset_sent: true`).
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let o1 = order.clone();
    let mut tr2 = MockRecoveryTransport {
        order: order.clone(),
        reset_calls: Arc::new(Mutex::new(0)),
        push_result: Some(Err(anyhow::anyhow!("connection reset after clear"))),
    };
    let post_reset_fail =
        recover_from_resource_stack_full(&mut tr2, true, &session, &current, |cum| async move {
            assert_eq!(
                cum.len(),
                2,
                "cumulative must include both session and current files"
            );
            o1.lock().unwrap().push("build");
            Ok(dummy_patch_ready(b"XCLRP1\0\0cum".to_vec()))
        })
        .await;
    assert_eq!(*order.lock().unwrap(), vec!["build", "reset", "push"]);
    assert!(matches!(
        post_reset_fail,
        StackFullRecoveryOutcome::EscalateFullRebuild {
            reset_sent: true,
            ..
        }
    ));

    // 3. Happy path: strict build -> reset -> push order returns `Recovered`.
    let happy_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let h1 = happy_order.clone();
    let mut tr3 = MockRecoveryTransport {
        order: happy_order.clone(),
        reset_calls: Arc::new(Mutex::new(0)),
        push_result: Some(Ok(StackFullPushResult::Applied("applied"))),
    };
    let ok = recover_from_resource_stack_full(&mut tr3, true, &session, &current, |_| async move {
        h1.lock().unwrap().push("build");
        Ok(dummy_patch_ready(b"XCLRP1\0\0ok".to_vec()))
    })
    .await;
    assert_eq!(*happy_order.lock().unwrap(), vec!["build", "reset", "push"]);
    assert!(matches!(
        ok,
        StackFullRecoveryOutcome::Recovered {
            applied: "applied",
            updated_count: 2,
            deleted_count: 0,
            ..
        }
    ));
}

#[tokio::test]
async fn stack_full_recovery_marks_reset_sent_even_when_reset_call_times_out_and_preserves_cumulative_repush(
) {
    struct FailingResetTransport;
    impl ResourceStackRecoveryTransport for FailingResetTransport {
        type Applied = ();
        async fn reset_resources(&mut self) -> Result<()> {
            anyhow::bail!("reset ack timed out after transmit")
        }
        async fn push_cumulative(&mut self, _: &[u8]) -> Result<StackFullPushResult<()>> {
            unreachable!("must not push when reset returned error")
        }
    }

    let td = tempfile::tempdir().unwrap();
    let f1 = td.path().join("a.strings");
    let f2 = td.path().join("b.strings");
    std::fs::write(&f1, "\"a\" = \"1\";\n").unwrap();
    std::fs::write(&f2, "\"b\" = \"2\";\n").unwrap();
    let mut session_map = BTreeMap::new();
    session_map.insert(f1.clone(), false);
    let current = vec![DirectResourceChangeFile {
        path: f2.clone(),
        is_deletion: false,
        previous_xcstrings_json: None,
    }];
    let mut tr = FailingResetTransport;
    let out = recover_from_resource_stack_full(&mut tr, true, &session_map, &current, |_| async {
        Ok(dummy_patch_ready(b"XCLRP1\0\0cum".to_vec()))
    })
    .await;
    assert!(
        matches!(
            out,
            StackFullRecoveryOutcome::EscalateFullRebuild {
                reset_sent: true,
                ..
            }
        ),
        "attempted reset timeout MUST set reset_sent=true so callers force cumulative repush"
    );

    // Verify `DevResourceWatchState` persists `needs_cumulative_repush` across failed rebuild
    // and merges session edits so the next attempt includes BOTH `f1` and `f2` (never `f2` alone).
    let mut watch = crate::devux::DevResourceWatchState::new(BTreeMap::new());
    watch.session_modified_resources.insert(f1.clone(), false);
    watch.mark_needs_cumulative_repush(&current);
    assert!(watch.needs_cumulative_repush);
    let cum = cumulative_session_resource_changes(&watch.session_modified_resources, &current);
    assert_eq!(
        cum.len(),
        2,
        "cumulative repush must keep earlier f1 plus f2"
    );

    // Verify concurrent locked updates to `.xcloom/hot-session.json` never clobber keys.
    let repo = td.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    crate::hot_reload_cli::save_hot_session_state(&repo, &HotSessionState::default());
    let mut handles = Vec::new();
    for idx in 0..8usize {
        let repo_c = repo.clone();
        let p = td.path().join(format!("f_{idx}.strings"));
        handles.push(std::thread::spawn(move || {
            update_hot_session_state_locked(&repo_c, |s| {
                s.session_modified_resources.insert(p, false);
                s.needs_cumulative_repush = true;
            });
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let loaded = crate::hot_reload_cli::load_hot_session_state(&repo).unwrap();
    assert!(loaded.needs_cumulative_repush);
    assert_eq!(
        loaded.session_modified_resources.len(),
        8,
        "LockedFile read-modify-write must preserve all 8 concurrent updates"
    );
}

#[test]
fn both_swift_agents_reset_reply_contracts_pass_verify_reset_resources_receipt() {
    // Verify BOTH embedded Swift agents (`libXCLoomHotAgent.dylib` loopback &
    // `libXCLoomHotKernel.dylib` device kernel) emit `persisted_clear: true` in their reset
    // reply and respect standalone sweep / clear-before-reset ordering.
    let canvas_src = xcloom_canvas::hot_reload::XCLOOM_HOT_AGENT_SWIFT;
    let reset_idx = canvas_src
        .find("if doReset {")
        .expect("canvas agent must handle doReset");
    let canvas_reset_block = &canvas_src[reset_idx..reset_idx + 520];
    assert!(
        canvas_reset_block.contains("sweepStandaloneLayers: true"),
        "canvas agent reset must sweep standalone layers: {canvas_reset_block}"
    );
    assert!(
        canvas_reset_block.contains("\"persisted_clear\": true"),
        "canvas agent reset must emit persisted_clear: true: {canvas_reset_block}"
    );

    let kernel_src = xcloom_sim::device_agent_sources::XCLOOM_HOT_KERNEL_SWIFT;
    let k_idx = kernel_src
        .find("if (json[\"reset\"] as? Bool) == true {")
        .expect("hot kernel must handle reset");
    let kernel_reset_block = &kernel_src[k_idx..k_idx + 850];
    let clear_pos = kernel_reset_block
        .find("store.clearResourceOverlay")
        .expect("kernel reset must clear A2 store");
    let reset_pos = kernel_reset_block
        .find("resetToBaseline(triggerRedraw: true)")
        .expect("kernel reset must reset router");
    assert!(
        clear_pos < reset_pos,
        "kernel must clear persisted A2 overlay BEFORE wiping in-memory router state"
    );
    assert!(
        kernel_reset_block.contains("\"error_kind\": \"storage_error\""),
        "kernel reset failure must report error_kind=storage_error"
    );
    assert!(
        kernel_reset_block.contains("\"persisted_clear\": true"),
        "kernel reset success must emit persisted_clear: true"
    );

    // Both agents' actual serialized reset JSON replies must pass `verify_reset_resources_receipt`.
    let canvas_reply = serde_json::json!({
        "ok": true,
        "reset": true,
        "persisted_clear": true,
        "generation": 0,
        "pid": 1234
    });
    let kernel_reply = serde_json::json!({
        "ok": true,
        "reset": true,
        "generation": 0,
        "persisted_clear": true,
        "pid": 1234
    });
    let kernel_fail_reply = serde_json::json!({
        "ok": false,
        "reset": false,
        "persisted_clear": false,
        "error_kind": "storage_error",
        "error": "failed to clear persisted resource overlay in A2 generation store",
        "pid": 1234
    });
    assert!(verify_reset_resources_receipt(&canvas_reply).is_ok());
    assert!(verify_reset_resources_receipt(&kernel_reply).is_ok());
    assert!(verify_reset_resources_receipt(&kernel_fail_reply).is_err());
}
