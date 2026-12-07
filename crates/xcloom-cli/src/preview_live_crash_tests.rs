use super::super::events::{read_artifact_events, ArtifactEventKind};
use super::super::{classify_d2h_payload, ingest_device_payload};
use super::*;
use serde_json::json;

const PREV: &str = "4B1D3D1A-1F57-4C3B-9D6B-111111111111";
const CURR: &str = "4B1D3D1A-1F57-4C3B-9D6B-222222222222";
const APP_UUID: [u8; 16] = [0x1a; 16];
const GEN3_UUID: [u8; 16] = [0x33; 16];
const GEN4_UUID: [u8; 16] = [0x44; 16];
const APP_LOAD: u64 = 0x1_0000_0000;
const GEN3_LOAD: u64 = 0x1_0400_0000;
const GEN4_LOAD: u64 = 0x1_0500_0000;

/// A change to a report fixture, for table-driven cases.
type Edit = Box<dyn Fn(&mut Value)>;
/// Unix ms, both ends inclusive.
type Window = (u64, u64);

fn uuid_str(b: [u8; 16]) -> String {
    BaselineUuid::from_bytes(b).as_str().to_string()
}

/// A thin arm64 `MH_DYLIB` whose only load command is `LC_UUID`.
fn fake_dylib(path: &Path, uuid: [u8; 16]) {
    let mut macho = Vec::new();
    for word in [
        0xfeed_facf_u32, // MH_MAGIC_64
        0x0100_000c,     // CPU_TYPE_ARM64
        0,
        6, // MH_DYLIB
        1,
        24,
        0,
        0,
        0x1b, // LC_UUID
        24,
    ] {
        macho.extend_from_slice(&word.to_le_bytes());
    }
    macho.extend_from_slice(&uuid);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, macho).unwrap();
}

/// A work dir with an app executable and a chain holding patches 3 and 4.
struct Fixture {
    _tmp: tempfile::TempDir,
    artifacts: PathBuf,
    ctx: CrashContext,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let work = crate::preview_live::tests::fake_hot_work_dir(tmp.path(), APP_UUID);
    let chain = LiveSessionPaths::for_work_dir(&work).chain_dir;
    fake_dylib(&chain.join("3.dylib"), GEN3_UUID);
    fake_dylib(&chain.join("4.dylib"), GEN4_UUID);
    // A sidecar is not a patch.
    fs::write(chain.join("4.json"), "{}").unwrap();
    Fixture {
        artifacts: tmp.path().join("artifacts"),
        ctx: CrashContext {
            work_dir: Some(work),
            ..CrashContext::default()
        },
        _tmp: tmp,
    }
}

fn facts(epoch: &str) -> Value {
    json!({
        "process_epoch": epoch,
        "lifecycle": "active",
        "clean_exit": false,
        "debugger_attached": false,
        "baseline_uuid": uuid_str(APP_UUID),
        "bundle_container": "/var/containers/Bundle/Application/0A0A0A0A-0000-0000-0000-000000000000",
        "os_version": "27.1 (25B5)",
        "boottime_sec": 1_796_000_000u64,
        "launched_at_ms": 1_796_560_000_000u64,
        "applied_gen": 4
    })
}

/// A `SIGSEGV` in patch 4, called from patch 3, called from the app.
fn report() -> Value {
    json!({
        "kind": "crash_report",
        "schema_version": 1,
        "crash_id": format!("{PREV}-1"),
        "install_id": "install-1",
        "previous_session": facts(PREV),
        "current_session": facts(CURR),
        "replay_in_progress": false,
        "consecutive_launch_crashes": 0,
        "rolled_back": false,
        "termination": {"type": "signal", "signal": 11, "code": 1, "addr": 0},
        "crash_info_messages": [],
        "registers": {"pc": GEN4_LOAD + 0x120, "lr": GEN3_LOAD + 0x84, "fp": 0x16f0_0000u64, "sp": 0x16ef_fff0u64},
        "frames": [GEN4_LOAD + 0x120, GEN3_LOAD + 0x84, APP_LOAD + 0x4000, 0x1_9000_0000u64],
        "images": [
            {"uuid": uuid_str(APP_UUID), "load_addr": APP_LOAD, "vm_size": 0x10_0000u64},
            {"uuid": uuid_str(GEN3_UUID), "load_addr": GEN3_LOAD, "vm_size": 0x8000u64},
            {"uuid": uuid_str(GEN4_UUID), "load_addr": GEN4_LOAD, "vm_size": 0x8000u64}
        ],
        "ring": {"head": 3, "dropped": 0, "records": [
            {"t_ms": 1_796_560_009_000u64, "tid": 259, "src": "kernel", "text": "patch 4 applied"}
        ]},
        "truncated": false
    })
}

fn ingest(f: &Fixture, seq: u64, v: &Value) -> DevicePayloadDisposition {
    ingest_device_payload(&f.artifacts, seq, &serde_json::to_vec(v).unwrap(), &f.ctx)
}

fn crash_event(d: &DevicePayloadDisposition) -> &ReceivedDeviceArtifactEvent {
    match d {
        DevicePayloadDisposition::Persisted(ev) => ev,
        other => panic!("expected a saved crash, got {other:?}"),
    }
}

fn saved_json(f: &Fixture, id: &str) -> Value {
    let raw = fs::read(f.artifacts.join(CRASHES_DIR).join(format!("{id}.json"))).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn a_crash_report_payload_is_routed_as_an_artifact() {
    assert_eq!(
        classify_d2h_payload(&serde_json::to_vec(&report()).unwrap()),
        ("artifact", None)
    );
}

#[test]
fn a_recorder_crash_in_a_patch_is_attributed_to_its_generation() {
    let f = fixture();
    let disp = ingest(&f, 7, &report());
    let ReceivedDeviceArtifactEvent::Crash {
        seq,
        crash_id,
        verdict,
        source,
        json_path,
        txt_path,
        top_frame,
        top_frame_patch_gen,
        patch_gens_in_stack,
        applied_gen,
        summary,
    } = crash_event(&disp)
    else {
        panic!("not a crash event: {disp:?}");
    };
    assert_eq!(*seq, 7);
    assert_eq!(crash_id, &format!("{PREV}-1"));
    assert_eq!(*verdict, PreviousSession::Crashed);
    assert_eq!(*source, CrashSource::Recorder);
    assert_eq!(*top_frame_patch_gen, Some(4));
    assert_eq!(patch_gens_in_stack, &[3, 4]);
    assert_eq!(*applied_gen, 4);
    // The fake binaries have no symbols: nothing is named, nothing is invented.
    assert_eq!(*top_frame, None);
    assert_eq!(summary, "crash (SIGSEGV) in patch 4");

    let doc = saved_json(&f, crash_id);
    assert_eq!(doc["verdict"], json!({"verdict": "crashed"}));
    assert_eq!(doc["line_info"], "unavailable");
    let frames = doc["frames"].as_array().unwrap();
    // `pc` equals the first frame, so it is listed once.
    assert_eq!(frames.len(), 4);
    let table = [
        (0, Some(uuid_str(GEN4_UUID)), Some(4), Some(0x120)),
        (1, Some(uuid_str(GEN3_UUID)), Some(3), Some(0x84)),
        (2, Some(uuid_str(APP_UUID)), None, Some(0x4000)),
        (3, None, None, None),
    ];
    for (i, uuid, generation, offset) in table {
        let fr = &frames[i];
        assert_eq!(fr["image_uuid"].as_str().map(str::to_string), uuid, "{fr}");
        assert_eq!(fr["patch_gen"].as_u64(), generation, "{fr}");
        assert_eq!(fr["image_offset"].as_u64(), offset, "{fr}");
        assert!(fr.get("function").is_none(), "{fr}");
    }
    assert_eq!(doc["report"]["crash_id"], json!(format!("{PREV}-1")));

    let txt = fs::read_to_string(txt_path).unwrap();
    assert!(txt.contains("verdict     : crashed"), "{txt}");
    assert!(txt.contains("[patch 4]"), "{txt}");
    assert!(
        txt.contains(&format!(
            "0x{:x} ({} + 0x120)",
            GEN4_LOAD + 0x120,
            uuid_str(GEN4_UUID)
        )),
        "{txt}"
    );
    assert!(txt.contains("patch 4 applied"), "{txt}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(json_path), 0o600);
        assert_eq!(mode(txt_path), 0o600);
        assert_eq!(mode(json_path.parent().unwrap()), 0o700);
    }
    // Indexed for `tunnel wait`.
    let events = read_artifact_events(&f.artifacts).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, ArtifactEventKind::Crash);
    assert_eq!(events[0].artifact_kind, "crash_report");
    assert_eq!(events[0].txt_path.as_deref(), Some(txt_path.as_path()));
}

#[test]
fn without_a_work_dir_the_report_is_saved_but_not_attributed() {
    let mut f = fixture();
    f.ctx = CrashContext::default();
    let disp = ingest(&f, 1, &report());
    let ReceivedDeviceArtifactEvent::Crash {
        top_frame_patch_gen,
        patch_gens_in_stack,
        ..
    } = crash_event(&disp)
    else {
        panic!("{disp:?}");
    };
    assert_eq!(*top_frame_patch_gen, None);
    assert!(patch_gens_in_stack.is_empty());
}

#[test]
fn a_resent_crash_id_is_ignored() {
    let f = fixture();
    crash_event(&ingest(&f, 1, &report()));
    let json_before = fs::read(f.artifacts.join(CRASHES_DIR).join(format!("{PREV}-1.json")));
    assert_eq!(
        ingest(&f, 2, &report()),
        DevicePayloadDisposition::IgnoredAck
    );
    assert_eq!(
        fs::read(f.artifacts.join(CRASHES_DIR).join(format!("{PREV}-1.json"))).unwrap(),
        json_before.unwrap()
    );
    assert_eq!(read_artifact_events(&f.artifacts).unwrap().len(), 1);
}

#[test]
fn a_vanished_process_is_saved_only_when_nothing_explains_its_end() {
    let vanished = |edit: &dyn Fn(&mut Value)| {
        let mut v = report();
        let obj = v.as_object_mut().unwrap();
        obj.remove("termination");
        obj.remove("registers");
        obj.insert("frames".into(), json!([]));
        edit(&mut v);
        v
    };
    let not_reported: [(&str, Edit); 4] = [
        (
            "clean exit",
            Box::new(|v| v["previous_session"]["clean_exit"] = json!(true)),
        ),
        (
            "background",
            Box::new(|v| v["previous_session"]["lifecycle"] = json!("background")),
        ),
        (
            "reinstalled",
            Box::new(|v| v["current_session"]["bundle_container"] = json!("/var/other")),
        ),
        (
            "debugger",
            Box::new(|v| v["previous_session"]["debugger_attached"] = json!(true)),
        ),
    ];
    for (name, edit) in not_reported {
        let f = fixture();
        assert_eq!(
            ingest(&f, 1, &vanished(&*edit)),
            DevicePayloadDisposition::IgnoredAck,
            "{name}"
        );
        assert!(!f.artifacts.exists(), "{name}: nothing may be written");
    }

    // Active in the foreground with a stalled main thread: reported, as a suspected hang.
    let f = fixture();
    let hang = vanished(&|v| {
        v["previous_session"]["last_main_heartbeat_ms"] = json!(1_796_560_001_000u64);
        v["previous_session"]["last_alive_ms"] = json!(1_796_560_009_000u64);
    });
    let disp = ingest(&f, 1, &hang);
    let ReceivedDeviceArtifactEvent::Crash {
        verdict, summary, ..
    } = crash_event(&disp)
    else {
        panic!("{disp:?}");
    };
    assert_eq!(verdict_name(verdict), "foreground_termination");
    assert_eq!(summary, "foreground termination (suspected hang)");
}

#[test]
fn secrets_are_scrubbed_before_anything_is_written() {
    let f = fixture();
    let sample = format!("{}{}{}{}", "9f8e7d6c", "5b4a3928", "1706f5e4", "d3c2b1a0");
    let mut v = report();
    v["ring"]["records"][0]["text"] = json!(format!("GET /orders Authorization: Bearer {sample}"));
    v["crash_info_messages"] = json!([format!("Fatal error: bad header Bearer {sample}")]);
    v["stdio_tail"] = json!(format!(
        "fetch https://api.example.com/x?access_token={sample}"
    ));
    let disp = ingest(&f, 3, &v);
    let ReceivedDeviceArtifactEvent::Crash {
        json_path,
        txt_path,
        ..
    } = crash_event(&disp)
    else {
        panic!("{disp:?}");
    };
    let json_raw = fs::read_to_string(json_path).unwrap();
    let txt_raw = fs::read_to_string(txt_path).unwrap();
    for (name, raw) in [("json", &json_raw), ("txt", &txt_raw)] {
        assert!(
            !raw.contains(&sample),
            "{name} still holds the sample:\n{raw}"
        );
    }
    assert!(txt_raw.contains("Bearer XCLOOM_REDACTED_"), "{txt_raw}");
    let doc: Value = serde_json::from_str(&json_raw).unwrap();
    assert_eq!(doc["redacted_count"], json!(3));
    let events = fs::read_to_string(f.artifacts.join("events.jsonl")).unwrap();
    assert!(!events.contains(&sample));
}

#[test]
fn an_exception_reason_is_scrubbed_and_named_in_the_summary() {
    let mut v = report();
    let fake_pat = format!("{}{}", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyzAB");
    v["termination"] = json!({
        "type": "exception",
        "name": "NSInternalInconsistencyException",
        "reason": format!("token {fake_pat} rejected"),
        "signal": 6
    });
    let mut r = CrashReport::from_slice(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(scrub_report(&mut r), 1);
    let Some(Termination::Exception { reason, .. }) = &r.termination else {
        panic!("{:?}", r.termination);
    };
    assert!(!reason.contains(&fake_pat), "{reason}");
    let summary = crash_summary(&r, &PreviousSession::Crashed, None, Some(4));
    assert!(
        summary.starts_with(
            "crash (uncaught NSInternalInconsistencyException: token XCLOOM_REDACTED_"
        ),
        "{summary}"
    );
    assert!(summary.ends_with(" in patch 4"), "{summary}");
}

#[test]
fn metrickit_termination_reason_and_exception_name_are_scrubbed() {
    let fake_pat = format!("{}{}", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyzAB");
    let mut v = report();
    v["source"] = json!("metrickit");
    v["crash_id"] = json!(format!("{CURR}-1"));
    v["termination"] = json!({
        "type": "metrickit",
        "signal": 6,
        "termination_reason": format!("failed auth Bearer {fake_pat}")
    });
    let mut r = CrashReport::from_slice(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(scrub_report(&mut r), 1);
    let Some(Termination::Metrickit {
        termination_reason: Some(reason),
        ..
    }) = &r.termination
    else {
        panic!("{:?}", r.termination);
    };
    assert!(!reason.contains(&fake_pat), "{reason}");
    assert!(reason.contains(REDACTED_PREFIX), "{reason}");

    let mut exc = report();
    exc["termination"] = json!({
        "type": "exception",
        "name": format!("Bearer {fake_pat}"),
        "reason": "boom"
    });
    let mut r2 = CrashReport::from_slice(&serde_json::to_vec(&exc).unwrap()).unwrap();
    assert_eq!(scrub_report(&mut r2), 1);
    let Some(Termination::Exception { name, .. }) = &r2.termination else {
        panic!("{:?}", r2.termination);
    };
    assert!(!name.contains(&fake_pat), "{name}");
    assert!(name.contains(REDACTED_PREFIX), "{name}");
}

/// P0-3 regression: `ingest_buffered_artifacts_for_room` must leave `crash_report` payloads for
/// the live session's `drain_inbox()` (full `CrashContext`) instead of eagerly saving them with
/// `CrashContext::default()` (which would permanently lock out attribution & symbolication).
#[test]
fn buffered_crash_reports_are_not_eagerly_ingested_with_default_context() {
    let td = tempfile::tempdir().unwrap();
    let rooms_dir = td.path().join("rooms");
    let active_file = td.path().join("active.json");
    fs::create_dir_all(&rooms_dir).unwrap();
    let raw = serde_json::to_vec(&report()).unwrap();
    super::super::ingest_buffered_artifacts_for_room(
        &rooms_dir,
        &active_file,
        "rm_crash_defer_01",
        vec![(7, raw)],
    );
    let default_dir = super::super::default_room_preview_artifacts_dir_at(
        &rooms_dir,
        &active_file,
        "rm_crash_defer_01",
    );
    assert!(
        !default_dir.join(CRASHES_DIR).exists(),
        "crash_report must NOT be ingested with CrashContext::default() during buffer flush"
    );
}

#[test]
fn an_invalid_report_is_rejected_and_writes_nothing() {
    let cases: [(&str, Edit); 4] = [
        (
            "future schema",
            Box::new(|v| v["schema_version"] = json!(2)),
        ),
        (
            "crash_id of another process",
            Box::new(|v| v["crash_id"] = json!(format!("{CURR}-1"))),
        ),
        (
            "missing previous_session",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("previous_session");
            }),
        ),
        (
            "path in crash_id",
            Box::new(|v| v["crash_id"] = json!("../../x-1")),
        ),
    ];
    for (name, edit) in cases {
        let f = fixture();
        let mut v = report();
        edit(&mut v);
        match ingest(&f, 4, &v) {
            DevicePayloadDisposition::Rejected { seq, kind, error } => {
                assert_eq!((seq, kind.as_str()), (4, "crash_report"), "{name}");
                assert!(!error.is_empty(), "{name}");
            }
            other => panic!("{name}: expected a rejection, got {other:?}"),
        }
        assert!(!f.artifacts.exists(), "{name}: nothing may be written");
    }
}

#[tokio::test]
async fn a_saved_crash_wakes_tunnel_wait_for_crash_but_not_feedback() {
    use crate::tunnel_cli::status_wait::{
        execute_tunnel_wait, StatusWaitPolling, TunnelWaitOptions, WaitFor,
    };
    let f = fixture();
    crash_event(&ingest(&f, 5, &report()));
    let paths = crate::tunnel_cli::TunnelStatePaths::under(&f.artifacts.join("state"));
    let opts = |for_events: Vec<WaitFor>, timeout_ms: u64| TunnelWaitOptions {
        for_events,
        since_seq: Some(0),
        artifacts_dir: Some(f.artifacts.clone()),
        poll: StatusWaitPolling {
            initial: Duration::from_millis(5),
            max: Duration::from_millis(20),
            timeout_override: Some(Duration::from_millis(timeout_ms)),
        },
        ..TunnelWaitOptions::default()
    };
    let v = execute_tunnel_wait(
        &opts(vec![WaitFor::Crash], 5_000),
        &paths,
        std::future::pending(),
    )
    .await
    .unwrap();
    assert_eq!(v["event"], json!("crash"));
    assert_eq!(v["id"], json!(format!("{PREV}-1")));
    assert_eq!(v["summary"], json!("crash (SIGSEGV) in patch 4"));
    assert!(v["txt_path"].as_str().unwrap().ends_with(".txt"), "{v}");
    let line = crate::tunnel_cli::status_wait::render_wait_event_line(&v);
    assert!(line.contains("--for crash --since-seq 1"), "{line}");

    let err = execute_tunnel_wait(
        &opts(vec![WaitFor::Feedback], 60),
        &paths,
        std::future::pending(),
    )
    .await
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "timeout", "{err:#}");
}

fn header(bundle: Option<&str>, timestamp: Option<&str>) -> CrashReportHeader {
    CrashReportHeader {
        app_name: "Demo".into(),
        bundle_id: bundle.map(str::to_string),
        timestamp: timestamp.map(str::to_string),
        modified_unix: 1_796_560_100,
        exception_type: Some("EXC_BAD_ACCESS".into()),
        exception_signal: Some("SIGSEGV".into()),
        exception_subtype: None,
        termination_reason: None,
        os_version: None,
        pid: None,
        simulator_udid: None,
        file_path: PathBuf::from("x.ips"),
        size_bytes: 1,
    }
}

#[test]
fn the_system_report_is_the_newest_for_the_app_inside_the_window() {
    // 2026-12-01 08:00:00Z = 1_796_112_000.
    let window = (1_796_112_000_000, 1_796_112_060_000);
    let headers = [
        header(Some("com.acme.app.dev"), Some("2026-12-01 07:59:58Z")), // before
        header(Some("com.acme.app.dev"), Some("2026-12-01 08:00:10Z")), // in
        header(Some("com.other.app"), Some("2026-12-01 08:00:20Z")),    // other app
        header(Some("com.acme.app.dev"), Some("2026-12-01 08:00:30Z")), // in, newest
        header(Some("com.acme.app.dev"), Some("2026-12-01 08:01:01Z")), // after
        header(Some("com.acme.app.dev"), None),                         // no capture time
        header(None, Some("2026-12-01 08:00:40Z")),                     // no bundle
    ];
    let table: [(Option<&str>, Window, Option<usize>); 5] = [
        (Some("com.acme.app.dev"), window, Some(3)),
        // Without a bundle id, any app in the window.
        (None, window, Some(6)),
        (Some("com.missing"), window, None),
        // The second the window starts in counts.
        (
            Some("com.acme.app.dev"),
            (1_796_111_998_500, 1_796_111_999_000),
            Some(0),
        ),
        (Some("com.acme.app.dev"), (0, 1), None),
    ];
    for (bundle, win, want) in table {
        assert_eq!(
            pick_system_report(&headers, bundle, win),
            want,
            "{bundle:?} {win:?}"
        );
    }
    assert_eq!(pick_system_report(&[], None, window), None);
}

#[test]
fn line_info_says_what_resolved() {
    let frame = |function: Option<&str>, line: Option<u32>| CrashFrame {
        index: 0,
        address: "0x1".into(),
        image_uuid: None,
        image_offset: None,
        patch_gen: None,
        function: function.map(str::to_string),
        file: line.map(|_| "/src/Card.swift".to_string()),
        line,
    };
    let table: [(Vec<CrashFrame>, &str); 4] = [
        (vec![], "unavailable"),
        (vec![frame(None, None)], "unavailable"),
        (
            vec![frame(None, None), frame(Some("f"), None)],
            "function_only",
        ),
        (
            vec![frame(Some("f"), None), frame(Some("g"), Some(42))],
            "available",
        ),
    ];
    for (frames, want) in table {
        assert_eq!(line_info(&frames), want);
    }
    assert_eq!(frame(Some("g"), Some(42)).display(), "g (Card.swift:42)");
    assert_eq!(frame(Some("f"), None).display(), "f");
    assert_eq!(frame(None, None).display(), "0x1 (no listed image)");
}

fn saved(save: CrashSave) -> (ReceivedDeviceArtifactEvent, Vec<CrashFollowUp>) {
    match save {
        CrashSave::Saved(event, jobs) => (*event, jobs),
        CrashSave::Ignored => panic!("ignored"),
        CrashSave::Rejected(e) => panic!("rejected: {e}"),
    }
}

/// Saving never waits for `dsymutil`: images without a dSYM become a background job, and a
/// dSYM made earlier is used at once. A device UDID adds the system report job.
#[test]
fn missing_dsyms_become_a_follow_up_and_cached_ones_are_used_at_once() {
    let f = fixture();
    let work = f.ctx.work_dir.clone().unwrap();
    // A dSYM made earlier for patch 3.
    let cached = work
        .join(DSYM_DIR)
        .join(format!("{}.dSYM", uuid_str(GEN3_UUID)))
        .join("Contents/Resources/DWARF/3.dylib");
    fake_dylib(&cached, GEN3_UUID);
    let raw = serde_json::to_vec(&report()).unwrap();

    let ctx = CrashContext {
        make_dsyms: true,
        device_udid: Some("00008140-000000000000001E".into()),
        ..f.ctx.clone()
    };
    let (event, jobs) = saved(save_crash_report(&f.artifacts, 1, &raw, &ctx));
    let ReceivedDeviceArtifactEvent::Crash { json_path, .. } = &event else {
        panic!("{event:?}");
    };
    assert_eq!(
        saved_json(&f, &format!("{PREV}-1"))["line_info"],
        "unavailable"
    );
    assert_eq!(jobs.len(), 2);
    let CrashFollowUp::Dsyms(job) = &jobs[0] else {
        panic!("the dSYM job comes first");
    };
    // Patch 4 and the app have no dSYM; patch 3 reads its cached one.
    let missing: Vec<String> = job.missing.iter().map(|(u, _)| u.clone()).collect();
    assert_eq!(missing, [uuid_str(APP_UUID), uuid_str(GEN4_UUID)]);
    let files: BTreeMap<String, PathBuf> = job.symbolizer.symbol_files().into_iter().collect();
    assert_eq!(files.get(&uuid_str(GEN3_UUID)), Some(&cached));
    assert_eq!(
        files.get(&uuid_str(GEN4_UUID)),
        job.symbolizer.binaries.get(&uuid_str(GEN4_UUID))
    );
    assert_eq!(job.json_path, *json_path);
    assert!(matches!(jobs[1], CrashFollowUp::SystemReport(_)));

    // Without `make_dsyms` or a UDID there is nothing to follow up.
    let f = fixture();
    let (_, jobs) = saved(save_crash_report(&f.artifacts, 1, &raw, &f.ctx));
    assert!(jobs.is_empty());
}

fn saved_report(f: &Fixture) -> PathBuf {
    let (event, _) = saved(save_crash_report(
        &f.artifacts,
        1,
        &serde_json::to_vec(&report()).unwrap(),
        &f.ctx,
    ));
    let ReceivedDeviceArtifactEvent::Crash { json_path, .. } = event else {
        panic!("{event:?}");
    };
    json_path
}

fn fields(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

/// The dSYM job and the system report job each add their own keys; whichever finishes last,
/// both survive, and the rest of the report is untouched.
#[test]
fn two_writers_merging_into_one_report_keep_each_others_keys() {
    let dsym = fields(&[
        ("line_info", json!("available")),
        ("symbolication_upgraded_at_ms", json!(5)),
    ]);
    let system = fields(&[("system_report", json!({"path": "x.system.ips"}))]);
    for dsym_first in [true, false] {
        let f = fixture();
        let path = saved_report(&f);
        let txt = path.with_extension("txt");
        let order = if dsym_first {
            [(dsym.clone(), true), (system.clone(), false)]
        } else {
            [(system.clone(), false), (dsym.clone(), true)]
        };
        for (fields, with_txt) in order {
            let text = with_txt.then_some((txt.as_path(), "upgraded\n"));
            merge_crash_json(&path, fields, text).unwrap();
        }
        let doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(doc["line_info"], "available", "dsym_first={dsym_first}");
        assert_eq!(doc["symbolication_upgraded_at_ms"], 5);
        assert_eq!(doc["system_report"]["path"], "x.system.ips");
        assert_eq!(doc["crash_id"], json!(format!("{PREV}-1")));
        assert_eq!(fs::read_to_string(&txt).unwrap(), "upgraded\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    // Two threads released together: the lock serializes them, and neither key is lost.
    let f = fixture();
    let path = saved_report(&f);
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        for (k, v) in [("a_key", json!(1)), ("b_key", json!(2))] {
            let (barrier, path) = (&barrier, &path);
            s.spawn(move || {
                barrier.wait();
                merge_crash_json(path, fields(&[(k, v)]), None).unwrap();
            });
        }
    });
    let doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        (doc["a_key"].clone(), doc["b_key"].clone()),
        (json!(1), json!(2))
    );
}

/// A real dylib built with debug info: the report is saved at once with names from its symbol
/// table, and the background job makes its dSYM and rewrites the report with the source line.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn a_frame_in_a_real_patch_gets_its_source_line_once_its_dsym_is_made() {
    let f = fixture();
    let src_dir = f.artifacts.parent().unwrap().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let src = src_dir.join("patch.c");
    fs::write(
        &src,
        "int patch_value(int x) {\n    volatile int *p = 0;\n    return *p + x;\n}\n",
    )
    .unwrap();
    let chain = LiveSessionPaths::for_work_dir(f.ctx.work_dir.as_ref().unwrap()).chain_dir;
    let dylib = chain.join("5.dylib");
    let obj = src_dir.join("patch.o");
    let run = |args: &[&std::ffi::OsStr]| {
        let out = std::process::Command::new("xcrun")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&[
        "clang".as_ref(),
        "-g".as_ref(),
        "-O0".as_ref(),
        "-c".as_ref(),
        src.as_os_str(),
        "-o".as_ref(),
        obj.as_os_str(),
    ]);
    run(&[
        "clang".as_ref(),
        "-dynamiclib".as_ref(),
        obj.as_os_str(),
        "-o".as_ref(),
        dylib.as_os_str(),
    ]);
    let nm = run(&["nm".as_ref(), dylib.as_os_str()]);
    let fn_vmaddr = nm
        .lines()
        .find(|l| l.ends_with(" _patch_value"))
        .and_then(|l| u64::from_str_radix(l.split_whitespace().next()?, 16).ok())
        .expect("nm lists _patch_value");
    let uuid = macho_uuids(&dylib).into_iter().next().unwrap();
    let load = 0x1_0600_0000u64;

    let mut v = report();
    v["registers"]["pc"] = json!(load + fn_vmaddr + 8);
    v["frames"] = json!([load + fn_vmaddr + 8]);
    v["images"]
        .as_array_mut()
        .unwrap()
        .push(json!({"uuid": uuid, "load_addr": load, "vm_size": 0x8000u64}));
    let ctx = CrashContext {
        make_dsyms: true,
        ..f.ctx.clone()
    };
    let (event, jobs) = saved(save_crash_report(
        &f.artifacts,
        9,
        &serde_json::to_vec(&v).unwrap(),
        &ctx,
    ));
    let ReceivedDeviceArtifactEvent::Crash {
        top_frame,
        top_frame_patch_gen,
        crash_id,
        txt_path,
        ..
    } = &event
    else {
        panic!("{event:?}");
    };
    // At once: the function name from the dylib's symbol table, no line yet.
    assert_eq!(*top_frame_patch_gen, Some(5));
    assert_eq!(top_frame.as_deref(), Some("patch_value"));
    assert_eq!(saved_json(&f, crash_id)["line_info"], "function_only");

    for job in jobs {
        job.run();
    }
    let doc = saved_json(&f, crash_id);
    assert_eq!(doc["line_info"], "available", "{doc:#}");
    assert!(doc["symbolication_upgraded_at_ms"].as_u64().is_some());
    let top = doc["top_frame"].as_str().unwrap();
    assert!(top.starts_with("patch_value (patch.c:"), "{top}");
    assert!(fs::read_to_string(txt_path).unwrap().contains("(patch.c:"));
    let dsyms = f.ctx.work_dir.as_ref().unwrap().join(DSYM_DIR);
    assert!(dsyms.join(format!("{uuid}.dSYM")).is_dir());
}

/// Signal reports: the first frame is the fault (+0), the rest are return addresses (-1).
/// Exception and MetricKit reports carry no registers: every frame is a return address.
#[test]
fn only_a_signal_fault_frame_is_looked_up_as_is() {
    for (frame, has_registers, want) in [
        (0, true, 0x40),
        (1, true, 0x3f),
        (0, false, 0x3f),
        (5, false, 0x3f),
    ] {
        assert_eq!(
            lookup_offset(frame, has_registers, 0x40),
            want,
            "frame {frame} registers {has_registers}"
        );
    }
    assert_eq!(lookup_offset(0, false, 0), 0);
}

/// Cross-lane end-to-end oracle: real Swift + C on-device crash recorder (`xcloom_crash_recorder.c`
/// + `XCLOOM_HOT_KERNEL_SWIFT`) produces real `crash_report` JSON bytes on `fatalError` and
/// `SIGKILL`, which flow through host `save_crash_report` / `ingest_device_payload`, `xcloom-repro`
/// scrubbing, `dsymutil` DWARF line upgrade, `events.jsonl`, `LivePreviewSession::record_crash`
/// (`DeviceCrash` + `state.json` `last_crash`), and `xcloom tunnel wait --for crash`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[tokio::test]
async fn real_swift_c_crash_report_flows_through_host_persist_symbolication_events_session_and_tunnel_wait(
) {
    use crate::tunnel_cli::status_wait::{
        execute_tunnel_wait, StatusWaitPolling, TunnelWaitOptions, WaitFor,
    };
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use xcloom_core::edge_tunnel::patch_chain::PatchChainMeta;
    use xcloom_core::process_guard::CancelToken;
    use xcloom_pack::live_preview::events::LiveEventKind;
    use xcloom_pack::live_preview::session_ipc::{read_events_from, read_state, LastCrash};
    use xcloom_pack::live_preview::{
        ChainPatch, ChangedFilesBatch, DeliveryReport, LiveCompileOutcome, LivePreviewConfig,
        LivePreviewSession, LiveReloadBackend,
    };
    use xcloom_sim::device_agent_sources::{XCLOOM_CRASH_RECORDER_C, XCLOOM_HOT_KERNEL_SWIFT};

    struct NoopPatch;
    impl ChainPatch for NoopPatch {
        fn bytes(&self) -> &[u8] {
            &[]
        }
    }

    struct NoopBackend(BaselineUuid);
    impl LiveReloadBackend for NoopBackend {
        type Patch = NoopPatch;
        fn baseline(&mut self) -> anyhow::Result<BaselineUuid> {
            Ok(self.0.clone())
        }
        fn compile(
            &mut self,
            _generation: u64,
            _batch: &ChangedFilesBatch,
            _cancel: &CancelToken,
        ) -> LiveCompileOutcome<Self::Patch> {
            unreachable!("not used in crash E2E test")
        }
        fn deliver(&mut self, _links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport {
            unreachable!("not used in crash E2E test")
        }
    }

    let td = tempfile::tempdir().unwrap();
    let build_dir = td.path().join("driver_build");
    fs::create_dir_all(&build_dir).unwrap();
    let crash_c = build_dir.join("xcloom_crash_recorder.c");
    let crash_o = build_dir.join("xcloom_crash_recorder.o");
    let helper_c = build_dir.join("helper.c");
    let helper_o = build_dir.join("helper.o");
    let main_swift = build_dir.join("main.swift");
    let main_o = build_dir.join("main.o");
    let work = td.path().join("direct-build");
    let app_dir = work.join("Build/E2ECrashApp.app");
    fs::create_dir_all(&app_dir).unwrap();
    let bin = app_dir.join("E2ECrashApp");

    fs::write(&crash_c, XCLOOM_CRASH_RECORDER_C).unwrap();
    fs::write(
        &helper_c,
        r#"
#include <stdint.h>
extern void xcloom_crash_set_lifecycle(uint32_t lifecycle);
extern void xcloom_crash_heartbeat_tick(void);
extern void xcloom_crash_alive_tick(void);
void xcloom_e2e_mark_active(void) {
    xcloom_crash_set_lifecycle(1u);
    xcloom_crash_heartbeat_tick();
    xcloom_crash_alive_tick();
}
"#,
    )
    .unwrap();

    for (src, obj) in [(&crash_c, &crash_o), (&helper_c, &helper_o)] {
        let out = Command::new("/usr/bin/xcrun")
            .args(["clang", "-c", "-O0", "-g", "-Wall", "-Wextra", "-Werror"])
            .arg(src)
            .arg("-o")
            .arg(obj)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang failed for {}:\n{}",
            src.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let swift_src = format!(
        r#"{kernel}
#if DEBUG
@_silgen_name("xcloom_e2e_mark_active")
func xcloom_e2e_mark_active()

@inline(never)
func crashInSwiftFatalError() -> Never {{
    let allowRealCrash = ProcessInfo.processInfo.environment["XCLOOM_ORACLE_ALLOW_REAL_CRASH"] == "1"
    if !allowRealCrash {{
        _exit(73)
    }}
    fatalError("xcloom_e2e_crash_boom_99")
}}

@main
struct E2ECrashDriver {{
    static func main() {{
        let mode = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "harvest"
        let env = ProcessInfo.processInfo.environment
        let epoch = env["XCLOOM_TEST_EPOCH"] ?? "EPOCH-DEFAULT"
        let baseline = env["XCLOOM_TEST_BASELINE"] ?? "11111111-2222-3333-4444-555555555555"
        XCLoomCrashRecorder.shared.installAndHarvestPreviousSession(
            processEpoch: epoch,
            installId: "INST-E2E-001",
            baselineUuid: baseline,
            bundleBuildId: "e2ebuild01"
        )
        switch mode {{
        case "fatal_error":
            xcloom_e2e_mark_active()
            XCLoomCrashRecorder.shared.appendBreadcrumb(
                "tap checkout Authorization: Bearer sk_live_e2e_secret_987654"
            )
            XCLoomCrashRecorder.shared.appendKernelLog("before_e2e_fatal")
            crashInSwiftFatalError()
        case "sigkill_active":
            xcloom_e2e_mark_active()
            XCLoomCrashRecorder.shared.appendKernelLog("before_sigkill_e2e_marker")
            print("READY")
            fflush(stdout)
            while true {{ pause() }}
        case "harvest":
            let queued = XCLoomCrashRecorder.shared.finalizeAndQueuePendingCrashIfNeeded(
                consecutiveLaunchCrashes: 1,
                rolledBack: false
            )
            print("OUTBOX=\(queued ?? "NONE")")
        default:
            exit(2)
        }}
    }}
}}
#endif
"#,
        kernel = XCLOOM_HOT_KERNEL_SWIFT
    );
    fs::write(&main_swift, swift_src).unwrap();

    // Compile Swift to `.o` and link separately so `.o` files stay on disk for `dsymutil`!
    let sw_obj = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-c",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-g",
            "-Onone",
            "-parse-as-library",
        ])
        .arg(&main_swift)
        .arg("-o")
        .arg(&main_o)
        .output()
        .unwrap();
    assert!(
        sw_obj.status.success(),
        "swiftc -c failed:\n{}",
        String::from_utf8_lossy(&sw_obj.stderr)
    );

    let link = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-g",
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "-framework",
            "Network",
            "-framework",
            "CryptoKit",
            "-framework",
            "QuartzCore",
            "-lcompression",
            "-lobjc",
        ])
        .arg(&main_o)
        .arg(&crash_o)
        .arg(&helper_o)
        .arg("-o")
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "swiftc link failed:\n{}",
        String::from_utf8_lossy(&link.stderr)
    );

    let exe_uuid = macho_uuids(&bin)
        .into_iter()
        .next()
        .expect("compiled E2ECrashApp must have LC_UUID");
    let hot_index = json!({
        "version": 1,
        "source_root": td.path(),
        "developer_dir": "/Applications/Xcode.app/Contents/Developer",
        "sdk_path": "/sdk",
        "shared_module_cache": "/cache",
        "targets": [{
            "target_name": "E2ECrashApp", "module_name": "E2ECrashApp",
            "triple": "arm64-apple-ios17.0", "platform": "ios", "min_os": "17.0",
            "is_appex": false, "swift_files_rel": [], "extra_generated_swift": [],
            "base_flags": [], "header_dirs": [], "bridging_header": null,
            "dep_swiftmodule_dirs": [], "dep_modulemaps": [],
            "app_bundle_path": app_dir, "executable_path": bin
        }]
    });
    fs::write(work.join("hot-index.json"), hot_index.to_string()).unwrap();

    let harvest_outbox = |home: &Path, state: &Path, epoch: &str| -> Vec<u8> {
        let out = Command::new(&bin)
            .arg("harvest")
            .env("HOME", home)
            .env("XCLOOM_CRASH_STATE_DIR", state)
            .env("XCLOOM_CRASH_TEST_EXIT", "1")
            .env("XCLOOM_TEST_EPOCH", epoch)
            .env("XCLOOM_TEST_BASELINE", &exe_uuid)
            .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/E2E-Container")
            .env("XCLOOM_TEST_OS_VERSION", "macOS 26.6.2")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "harvest failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let path = String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("OUTBOX="))
            .filter(|s| *s != "NONE")
            .expect("expected outbox path from Swift recorder")
            .to_string();
        fs::read(&path).unwrap()
    };

    // --- Sub-scenario A: Real Swift fatalError -> host persist + scrub + dsymutil + session + wait ---
    let home_a = td.path().join("home_a");
    let state_a = td.path().join("state_a");
    fs::create_dir_all(&home_a).unwrap();
    let fatal_status = Command::new(&bin)
        .arg("fatal_error")
        .env("HOME", &home_a)
        .env("XCLOOM_CRASH_STATE_DIR", &state_a)
        .env("XCLOOM_CRASH_TEST_EXIT", "1")
        .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
        .env("XCLOOM_TEST_EPOCH", "EPOCH-E2E-FATAL")
        .env("XCLOOM_TEST_BASELINE", &exe_uuid)
        .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/E2E-Container")
        .env("XCLOOM_TEST_OS_VERSION", "macOS 26.6.2")
        .status()
        .unwrap();
    assert_eq!(fatal_status.code(), Some(70));
    let fatal_raw = harvest_outbox(&home_a, &state_a, "EPOCH-E2E-FATAL-H");

    let artifacts = td.path().join("artifacts");
    let ctx = CrashContext {
        work_dir: Some(work.clone()),
        make_dsyms: true,
        ..CrashContext::default()
    };
    let (ev_a, jobs_a) = saved(save_crash_report(&artifacts, 10, &fatal_raw, &ctx));
    let ReceivedDeviceArtifactEvent::Crash {
        crash_id,
        verdict,
        json_path,
        txt_path,
        top_frame,
        top_frame_patch_gen,
        applied_gen,
        summary,
        ..
    } = ev_a
    else {
        panic!("expected Crash event, got {ev_a:?}");
    };
    assert_eq!(crash_id, "EPOCH-E2E-FATAL-1");
    assert_eq!(verdict, PreviousSession::Crashed);

    // Run background dsymutil upgrade synchronously so DWARF line info is guaranteed present.
    assert!(
        !jobs_a.is_empty(),
        "expected background dsymutil job for compiled E2ECrashApp"
    );
    for job in jobs_a {
        job.run();
    }

    let doc_raw = fs::read_to_string(&json_path).unwrap();
    assert!(
        !doc_raw.contains("sk_live_e2e_secret_987654"),
        "bearer secret MUST be scrubbed before saving crash JSON"
    );
    assert!(
        doc_raw.contains(REDACTED_PREFIX),
        "scrubbed breadcrumb must contain REDACTED marker"
    );
    let doc: Value = serde_json::from_str(&doc_raw).unwrap();
    assert_eq!(doc["verdict"], json!({"verdict": "crashed"}));
    assert_eq!(doc["line_info"], "available", "{doc:#}");
    assert!(doc["symbolication_upgraded_at_ms"].as_u64().is_some());
    assert!(
        doc["report"]["crash_info_messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                .as_str()
                .unwrap_or("")
                .contains("xcloom_e2e_crash_boom_99")),
        "expected Swift fatalError message in saved report: {doc:#}"
    );
    let frames = doc["frames"].as_array().unwrap();
    assert!(
        frames.iter().any(|fr| {
            fr["function"]
                .as_str()
                .unwrap_or("")
                .contains("crashInSwiftFatalError")
                && fr["file"].as_str().unwrap_or("").ends_with("main.swift")
                && fr["line"].as_u64().is_some()
        }),
        "expected symbolized crashInSwiftFatalError with main.swift:<line>, got: {frames:#?}"
    );
    assert!(fs::read_to_string(&txt_path)
        .unwrap()
        .contains("crashInSwiftFatalError"));

    // Wire into LivePreviewSession::record_crash -> DeviceCrash event + state.json `last_crash`!
    let cfg = LivePreviewConfig::new(
        td.path(),
        "E2ECrashApp",
        "https://relay.example.test/room_e2e",
        "com.xcloom.e2e.crash",
    );
    let session_paths = LiveSessionPaths::for_work_dir(&work);
    let baseline_uuid = BaselineUuid::parse(&exe_uuid).unwrap();
    let mut session =
        LivePreviewSession::new(cfg, NoopBackend(baseline_uuid), session_paths.clone()).unwrap();
    let last_crash_rec = LastCrash {
        crash_id: crash_id.clone(),
        verdict: verdict_name(&verdict).to_string(),
        top_frame: top_frame.clone(),
        top_frame_patch_gen,
        applied_gen,
        json_path: json_path.display().to_string(),
        summary: summary.clone(),
        at_ms: 1_796_560_100_000,
    };
    let live_ev = session.record_crash(last_crash_rec.clone()).unwrap();
    assert!(
        matches!(
            live_ev.kind,
            LiveEventKind::DeviceCrash {
                ref crash_id,
                ref verdict,
                ..
            } if crash_id == "EPOCH-E2E-FATAL-1" && verdict == "crashed"
        ),
        "unexpected LiveEventKind: {:?}",
        live_ev.kind
    );
    let (logged_events, _) = read_events_from(&session_paths.events, 0).unwrap();
    assert_eq!(logged_events.last(), Some(&live_ev));
    let state_snapshot = read_state(&session_paths).unwrap();
    assert_eq!(state_snapshot.last_crash, Some(last_crash_rec));

    // Also route via ingest_device_payload into a fresh artifacts dir so events.jsonl + tunnel wait fire!
    let wait_artifacts = td.path().join("wait_artifacts");
    let wait_ctx = CrashContext {
        work_dir: Some(work.clone()),
        make_dsyms: false,
        ..CrashContext::default()
    };
    let _ = crash_event(&ingest_device_payload(
        &wait_artifacts,
        10,
        &fatal_raw,
        &wait_ctx,
    ));
    let events = read_artifact_events(&wait_artifacts).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, ArtifactEventKind::Crash);
    assert_eq!(events[0].id, "EPOCH-E2E-FATAL-1");

    let paths = crate::tunnel_cli::TunnelStatePaths::under(&wait_artifacts.join("state"));
    let wait_opts = |since_seq: u64| TunnelWaitOptions {
        for_events: vec![WaitFor::Crash],
        since_seq: Some(since_seq),
        artifacts_dir: Some(wait_artifacts.clone()),
        poll: StatusWaitPolling {
            initial: Duration::from_millis(5),
            max: Duration::from_millis(20),
            timeout_override: Some(Duration::from_secs(5)),
        },
        ..TunnelWaitOptions::default()
    };
    let waited_a = execute_tunnel_wait(&wait_opts(0), &paths, std::future::pending())
        .await
        .unwrap();
    assert_eq!(waited_a["event"], json!("crash"));
    assert_eq!(waited_a["id"], json!("EPOCH-E2E-FATAL-1"));

    // --- Sub-scenario B: Real SIGKILL while active -> foreground_termination + ring + tunnel wait ---
    let home_b = td.path().join("home_b");
    let state_b = td.path().join("state_b");
    fs::create_dir_all(&home_b).unwrap();
    let mut child = Command::new(&bin)
        .arg("sigkill_active")
        .env("HOME", &home_b)
        .env("XCLOOM_CRASH_STATE_DIR", &state_b)
        .env("XCLOOM_CRASH_TEST_EXIT", "1")
        .env("XCLOOM_TEST_EPOCH", "EPOCH-E2E-KILL")
        .env("XCLOOM_TEST_BASELINE", &exe_uuid)
        .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/E2E-Container")
        .env("XCLOOM_TEST_OS_VERSION", "macOS 26.6.2")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    assert_eq!(ready_line.trim(), "READY");
    child.kill().unwrap();
    let _ = child.wait();

    let kill_raw = harvest_outbox(&home_b, &state_b, "EPOCH-E2E-KILL-H");
    let kill_disp = ingest_device_payload(&wait_artifacts, 11, &kill_raw, &wait_ctx);
    let ev_b = crash_event(&kill_disp);
    let ReceivedDeviceArtifactEvent::Crash {
        crash_id: kill_id,
        verdict: kill_verdict,
        json_path: kill_json,
        ..
    } = ev_b
    else {
        panic!("expected SIGKILL Crash event, got {ev_b:?}");
    };
    assert_eq!(kill_id, "EPOCH-E2E-KILL-1");
    assert!(
        matches!(
            *kill_verdict,
            PreviousSession::ForegroundTermination {
                suspected: Suspected::Unknown,
                during_launch: false,
                ..
            }
        ),
        "unexpected SIGKILL verdict: {kill_verdict:?}"
    );
    let kill_doc: Value = serde_json::from_slice(&fs::read(kill_json).unwrap()).unwrap();
    assert!(
        kill_doc["report"]["ring"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["text"] == "before_sigkill_e2e_marker"),
        "expected surviving MAP_SHARED ring log in saved host crash JSON: {kill_doc:#}"
    );
    let waited_b = execute_tunnel_wait(&wait_opts(1), &paths, std::future::pending())
        .await
        .unwrap();
    assert_eq!(waited_b["event"], json!("crash"));
    assert_eq!(waited_b["id"], json!("EPOCH-E2E-KILL-1"));
}

/// A process that vanished in the foreground at the fixture's launch time, reported by a
/// process launched 20 s later.
fn vanished_report() -> Value {
    let mut v = report();
    let obj = v.as_object_mut().unwrap();
    obj.remove("termination");
    obj.remove("registers");
    obj.insert("frames".into(), json!([]));
    v["current_session"]["launched_at_ms"] = json!(1_796_560_020_000u64);
    v
}

#[test]
fn a_process_the_host_killed_is_not_reported() {
    const HW: &str = "00008110-001A2B3C4D5E801E";
    const HW_OTHER: &str = "00008120-000C11D22E33F401";
    const CORE: &str = "4B1D3D1A-1F57-4C3B-9D6B-333333333333";
    let kill = |udid: &str, bundle_id: &str, at_ms: u64| device_kill_ledger::KillEntry {
        udid: udid.to_string(),
        bundle_id: bundle_id.to_string(),
        at_ms,
    };
    let inside = 1_796_560_010_000u64;
    // (case, ledger entry, whether the report is suppressed)
    let cases = [
        (
            "killed by the host",
            Some(kill(HW, "com.acme.App", inside)),
            true,
        ),
        (
            "the device named in another form",
            Some(kill(CORE, "com.acme.App", inside)),
            true,
        ),
        (
            "another bundle",
            Some(kill(HW, "com.acme.Other", inside)),
            false,
        ),
        (
            "another device",
            Some(kill(HW_OTHER, "com.acme.App", inside)),
            false,
        ),
        (
            "before the process launched",
            Some(kill(HW, "com.acme.App", 1_796_559_990_000)),
            false,
        ),
        (
            "after the next launch",
            Some(kill(HW, "com.acme.App", 1_796_560_030_000)),
            false,
        ),
        ("no ledger", None, false),
    ];
    let raw = serde_json::to_vec(&vanished_report()).unwrap();
    for (name, entry, suppressed) in cases {
        let mut f = fixture();
        let ledger = f._tmp.path().join("device-kills.jsonl");
        f.ctx.bundle_id = Some("com.acme.App".into());
        f.ctx.device_udid = Some(HW.into());
        f.ctx.kill_ledger = Some(ledger.clone());
        if let Some(e) = entry {
            device_kill_ledger::record_at(&ledger, &e, inside).unwrap();
        }
        // `save_crash_report` starts no follow-up, so the device UDID reaches no devicectl.
        match save_crash_report(&f.artifacts, 1, &raw, &f.ctx) {
            CrashSave::Ignored => {
                assert!(suppressed, "{name}: reported nothing");
                assert!(!f.artifacts.exists(), "{name}: nothing may be written");
            }
            CrashSave::Saved(event, _) => {
                assert!(!suppressed, "{name}: was reported");
                let ReceivedDeviceArtifactEvent::Crash { verdict, .. } = *event else {
                    panic!("{name}: not a crash event");
                };
                assert_eq!(verdict_name(&verdict), "foreground_termination", "{name}");
            }
            CrashSave::Rejected(e) => panic!("{name}: rejected: {e}"),
        }
    }

    // Without a bundle id the ledger cannot be matched, and nothing is suppressed.
    let mut f = fixture();
    let ledger = f._tmp.path().join("device-kills.jsonl");
    device_kill_ledger::record_at(&ledger, &kill(HW, "com.acme.App", inside), inside).unwrap();
    f.ctx.kill_ledger = Some(ledger);
    assert!(matches!(
        save_crash_report(&f.artifacts, 1, &raw, &f.ctx),
        CrashSave::Saved(..)
    ));
}

#[test]
fn a_host_kill_does_not_hide_a_recorded_signal() {
    let mut f = fixture();
    let ledger = f._tmp.path().join("device-kills.jsonl");
    let at = 1_796_560_010_000u64;
    device_kill_ledger::record_at(
        &ledger,
        &device_kill_ledger::KillEntry {
            udid: String::new(),
            bundle_id: "com.acme.App".into(),
            at_ms: at,
        },
        at,
    )
    .unwrap();
    f.ctx.bundle_id = Some("com.acme.App".into());
    f.ctx.kill_ledger = Some(ledger);
    let mut v = report();
    v["current_session"]["launched_at_ms"] = json!(1_796_560_020_000u64);
    let disp = ingest(&f, 1, &v);
    let ReceivedDeviceArtifactEvent::Crash { verdict, .. } = crash_event(&disp) else {
        panic!("{disp:?}");
    };
    assert_eq!(verdict_name(verdict), "crashed");
}

#[test]
fn a_host_kill_matches_active_heartbeats_and_clock_skew_boundaries() {
    const HW: &str = "00008110-001A2B3C4D5E801E";
    const LAUNCH: u64 = 1_796_560_000_000;
    const SEEN: u64 = LAUNCH + 10_000;

    let mut active_report = vanished_report();
    active_report["previous_session"]["last_main_heartbeat_ms"] = json!(SEEN - 500);
    active_report["previous_session"]["last_alive_ms"] = json!(SEEN);
    active_report["current_session"]["launched_at_ms"] = json!(LAUNCH + 60_000);
    let active_raw = serde_json::to_vec(&active_report).unwrap();

    // Active process with heartbeats: window is [seen - 5_000, seen + 6_000].
    let active_cases = [
        ("lower bound inclusive", SEEN - 5_000, true),
        ("1 ms before lower bound", SEEN - 5_001, false),
        ("upper bound inclusive", SEEN + 6_000, true),
        ("1 ms after upper bound", SEEN + 6_001, false),
    ];
    for (name, at_ms, suppressed) in active_cases {
        let mut f = fixture();
        let ledger = f._tmp.path().join("device-kills.jsonl");
        f.ctx.bundle_id = Some("com.acme.App".into());
        f.ctx.device_udid = Some(HW.into());
        f.ctx.kill_ledger = Some(ledger.clone());
        device_kill_ledger::record_at(
            &ledger,
            &device_kill_ledger::KillEntry {
                udid: HW.into(),
                bundle_id: "com.acme.App".into(),
                at_ms,
            },
            at_ms,
        )
        .unwrap();
        let saved = save_crash_report(&f.artifacts, 1, &active_raw, &f.ctx);
        assert_eq!(
            matches!(saved, CrashSave::Ignored),
            suppressed,
            "{name} (at_ms={at_ms})"
        );
    }

    // Host clock 3 s behind device during the first second of app life: kill timestamp is earlier
    // than `prev.launched_at_ms` yet still within `KILL_SKEW_MS` of `last_alive_ms`.
    let mut early_report = vanished_report();
    early_report["previous_session"]["last_main_heartbeat_ms"] = json!(LAUNCH + 500);
    early_report["previous_session"]["last_alive_ms"] = json!(LAUNCH + 1_000);
    early_report["current_session"]["launched_at_ms"] = json!(LAUNCH + 20_000);
    let early_raw = serde_json::to_vec(&early_report).unwrap();
    let mut f = fixture();
    let ledger = f._tmp.path().join("device-kills.jsonl");
    f.ctx.bundle_id = Some("com.acme.App".into());
    f.ctx.device_udid = Some(HW.into());
    f.ctx.kill_ledger = Some(ledger.clone());
    device_kill_ledger::record_at(
        &ledger,
        &device_kill_ledger::KillEntry {
            udid: HW.into(),
            bundle_id: "com.acme.App".into(),
            at_ms: LAUNCH - 2_000,
        },
        LAUNCH,
    )
    .unwrap();
    assert!(
        matches!(
            save_crash_report(&f.artifacts, 1, &early_raw, &f.ctx),
            CrashSave::Ignored
        ),
        "kill with host clock behind device must not be filtered out before classify"
    );
}
