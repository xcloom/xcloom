use super::*;
use std::fs;
use std::path::Path;
use tempfile::TempDir;
use xcloom_cas::{DirectCasPushRequest, DirectRemoteCasClient, DirectRemoteCasConfig};

const KEY: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn cas_with_one_entry(root: &Path) -> std::path::PathBuf {
    let cas = root.join("direct-cas");
    let entry = cas.join("spm-mod").join(KEY);
    fs::create_dir_all(&entry).unwrap();
    fs::write(entry.join("spm-meta.json"), b"{}").unwrap();
    cas
}

fn push_request(cas_dir: std::path::PathBuf) -> DirectCasPushRequest {
    DirectCasPushRequest {
        cas_dir,
        global_cas_dir: None,
        global_modified_since: None,
        project_scope_key: None,
        package_resolved_scope_key: None,
        prior_manifest_entries: Default::default(),
        used_global_entries: Vec::new(),
        spm_attribution: None,
    }
}

fn start(base_url: String, cas_dir: std::path::PathBuf) -> PendingCasPush {
    let client = DirectRemoteCasClient::new(DirectRemoteCasConfig {
        base_url: base_url.clone(),
        ..DirectRemoteCasConfig::default()
    })
    .unwrap();
    PendingCasPush::new(
        base_url,
        client.start_background_push(push_request(cas_dir)),
        None,
    )
}

#[tokio::test]
async fn push_left_in_the_slot_keeps_uploading_and_reports_its_blobs_when_settled() {
    let td = TempDir::new().unwrap();
    let cas = cas_with_one_entry(td.path());
    let remote_root = td.path().join("remote");
    let slot = DeferredCasPush::default();
    slot.put(start(format!("file://{}", remote_root.display()), cas));

    let settled = slot
        .take()
        .expect("pipeline left the push in the slot")
        .settle()
        .await;
    assert!(slot.take().is_none(), "the slot hands the push out once");

    assert_eq!(settled.warning, None);
    assert_eq!(settled.stats.remote_cas_pushed, 1);
    assert!(!settled.stats.background_push_timed_out);
    let extras = settled.finish_extras();
    assert_eq!(extras["remote_cas_pushed"], json!(1));
    assert_eq!(extras["cas_push_wait_ms"], json!(settled.wait_ms));
    assert!(!extras.contains_key("cas_push_timed_out"));
    let phases = &extras["cas_push_phases_ms"];
    for k in ["missing", "upload", "manifest"] {
        assert!(phases[k].is_u64(), "{k}: {phases}");
    }
}

#[tokio::test]
async fn failed_push_becomes_a_warning_and_reports_no_upload_count() {
    let td = TempDir::new().unwrap();
    let cas = cas_with_one_entry(td.path());
    // A regular file where the remote root directory should be: every blob write fails.
    let blocked_root = td.path().join("not-a-dir");
    fs::write(&blocked_root, b"x").unwrap();
    let url = format!("file://{}", blocked_root.display());

    let settled = start(url.clone(), cas).settle().await;

    let warning = settled.warning.as_deref().expect("push error surfaces");
    assert!(
        warning.starts_with("XCLOOM-DIRECT-CAS-PUSH-WARN"),
        "{warning}"
    );
    assert!(warning.contains(&url), "{warning}");
    let extras = settled.finish_extras();
    assert!(extras.contains_key("cas_push_wait_ms"));
    assert!(!extras.contains_key("remote_cas_pushed"));
}

#[test]
fn timed_out_push_is_flagged_and_its_partial_count_is_not_reported() {
    let settled = SettledCasPush {
        stats: DirectCasSyncStats {
            remote_cas_push_ms: 8_000,
            background_push_timed_out: true,
            ..Default::default()
        },
        wait_ms: 7_400,
        warning: None,
    };
    let extras = settled.finish_extras();
    assert_eq!(extras["cas_push_timed_out"], json!(true));
    assert_eq!(extras["cas_push_wait_ms"], json!(7_400));
    assert!(!extras.contains_key("remote_cas_pushed"));
}

#[test]
fn the_post_finish_window_comes_from_the_claim_and_is_bounded() {
    let w = |v: serde_json::Value| {
        post_finish_push_window(&json!({ "direct_cas_post_finish_push_sec": v }))
    };
    assert_eq!(w(json!(180)), Some(Duration::from_secs(180)));
    assert_eq!(w(json!(100_000)), Some(MAX_POST_FINISH_WINDOW));
    // No longer than the margin, malformed, or absent (older control plane, read-only build).
    assert_eq!(w(json!(POST_FINISH_PUSH_MARGIN.as_secs())), None);
    assert_eq!(w(json!("180")), None);
    assert_eq!(w(json!(-5)), None);
    assert_eq!(post_finish_push_window(&json!({ "build_id": "b" })), None);
}

#[test]
fn only_a_successful_build_on_a_server_with_a_window_finishes_first() {
    let win = Some(Duration::from_secs(180));
    let first = CasPushPlan::FinishFirst {
        bound: Duration::from_secs(180) - POST_FINISH_PUSH_MARGIN,
    };
    // (canceled, ok, window) -> plan
    for (canceled, ok, window, want) in [
        (false, true, win, first),
        (false, false, win, CasPushPlan::WaitBeforeFinish),
        (false, true, None, CasPushPlan::WaitBeforeFinish),
        (false, false, None, CasPushPlan::WaitBeforeFinish),
        (true, true, win, CasPushPlan::Abort),
        (true, false, None, CasPushPlan::Abort),
    ] {
        assert_eq!(
            plan_cas_push(canceled, ok, window),
            want,
            "{canceled} {ok} {window:?}"
        );
    }
}

#[tokio::test]
async fn bounding_a_push_only_ever_lowers_its_flush_bound() {
    let td = TempDir::new().unwrap();
    let cas = cas_with_one_entry(td.path());
    let url = format!("file://{}", td.path().join("remote").display());
    let (s, l) = (Duration::from_secs(5), Duration::from_secs(500));
    assert_eq!(
        start(url.clone(), cas.clone())
            .bounded_by(s)
            .flush_timeout(),
        Some(s)
    );
    let client = DirectRemoteCasClient::new(DirectRemoteCasConfig {
        base_url: url.clone(),
        ..DirectRemoteCasConfig::default()
    })
    .unwrap();
    let configured = PendingCasPush::new(
        url,
        client.start_background_push(push_request(cas)),
        Some(s),
    );
    let bounded = configured.bounded_by(l);
    assert_eq!(bounded.flush_timeout(), Some(s));
    assert_eq!(bounded.settle().await.stats.remote_cas_pushed, 1);
}

#[test]
fn the_after_finish_log_line_has_counts_and_never_error_text_or_urls() {
    let ok = SettledCasPush {
        stats: DirectCasSyncStats {
            remote_cas_pushed: 267,
            remote_cas_push_ms: 6_402,
            push_missing_ms: 310,
            push_upload_ms: 5_800,
            push_manifest_ms: 290,
            ..Default::default()
        },
        wait_ms: 5_100,
        warning: None,
    };
    assert_eq!(
        ok.after_finish_log_line("bld_1"),
        "xcloom-worker: cas_push mode=after_finish build=bld_1 outcome=ok waited_after_finish_ms=5100 pushed=267 push_ms=6402 missing_ms=310 upload_ms=5800 manifest_ms=290"
    );
    let failed = SettledCasPush {
        warning: Some(
            "XCLOOM-DIRECT-CAS-PUSH-WARN: https://r2.example/b/k?X-Amz-Signature=deadbeef".into(),
        ),
        wait_ms: 40,
        ..SettledCasPush::default()
    };
    let line = failed.after_finish_log_line("bld_2");
    assert!(line.contains("outcome=failed"), "{line}");
    assert!(
        !line.contains("https://") && !line.contains("Signature"),
        "{line}"
    );
    let timed_out = SettledCasPush {
        stats: DirectCasSyncStats {
            remote_cas_pushed: 3,
            background_push_timed_out: true,
            ..Default::default()
        },
        ..SettledCasPush::default()
    };
    let line = timed_out.after_finish_log_line("bld_3");
    assert!(
        line.contains("outcome=timed_out") && !line.contains("pushed="),
        "{line}"
    );
}
