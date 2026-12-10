use super::*;
use crate::live_preview::events::LiveEventKind;

fn paths() -> (tempfile::TempDir, LiveSessionPaths) {
    let tmp = tempfile::tempdir().unwrap();
    let p = LiveSessionPaths::for_work_dir(tmp.path());
    p.create().unwrap();
    (tmp, p)
}

fn ev(files: &[&str]) -> LiveEvent {
    LiveEvent::new(
        1,
        LiveEventKind::ChangeDetected {
            files: files.iter().map(|f| f.to_string()).collect(),
        },
    )
}

#[test]
fn readers_get_whole_lines_from_an_offset_and_leave_a_partial_line() {
    let (_t, p) = paths();
    let mut log = EventLog::open(&p).unwrap();
    log.append(&ev(&["a.swift"])).unwrap();
    let mid = log.len();
    log.append(&ev(&["b.swift"])).unwrap();
    let (all, end) = read_events_from(&p.events, 0).unwrap();
    assert_eq!(all, vec![ev(&["a.swift"]), ev(&["b.swift"])]);
    assert_eq!(end, log.len());
    let (tail, _) = read_events_from(&p.events, mid).unwrap();
    assert_eq!(tail, vec![ev(&["b.swift"])]);

    // A writer half way through a line: the reader stops before it and resumes later.
    let mut raw = OpenOptions::new().append(true).open(&p.events).unwrap();
    let line = ev(&["c.swift"]).to_line().unwrap();
    raw.write_all(&line.as_bytes()[..10]).unwrap();
    let (none, at) = read_events_from(&p.events, end).unwrap();
    assert!(none.is_empty());
    assert_eq!(at, end);
    raw.write_all(&line.as_bytes()[10..]).unwrap();
    raw.write_all(b"\n").unwrap();
    assert_eq!(
        read_events_from(&p.events, at).unwrap().0,
        vec![ev(&["c.swift"])]
    );
    // Reopening continues the length count.
    assert_eq!(
        EventLog::open(&p).unwrap().len(),
        at + line.len() as u64 + 1
    );
    // No file yet: nothing, same offset.
    assert_eq!(
        read_events_from(&p.dir.join("nope"), 7).unwrap(),
        (vec![], 7)
    );
}

#[test]
fn apply_requests_queue_without_clobbering_and_are_taken_once() {
    let (_t, p) = paths();
    assert_eq!(
        take_apply_requests(&p).unwrap(),
        Vec::<ApplyRequestFile>::new()
    );
    let r1 = ApplyRequestFile {
        request_id: "r1".into(),
        requested_at_ms: 1,
    };
    let r2 = ApplyRequestFile {
        request_id: "r2".into(),
        requested_at_ms: 2,
    };
    request_apply(&p, &r1).unwrap();
    request_apply(&p, &r2).unwrap();
    assert_eq!(take_apply_requests(&p).unwrap(), vec![r1, r2]);
    assert_eq!(
        take_apply_requests(&p).unwrap(),
        Vec::<ApplyRequestFile>::new()
    );
    fs::write(&p.apply_trigger, b"{not json").unwrap();
    assert!(take_apply_request(&p).is_err());
    assert!(
        !p.apply_trigger.exists(),
        "a broken request is not retried forever"
    );
}

#[test]
fn state_round_trips_and_one_session_holds_the_directory() {
    let (_t, p) = paths();
    let st = LiveSessionState {
        schema_version: LIVE_SESSION_STATE_SCHEMA_VERSION,
        session_id: "s".into(),
        pid: 1,
        baseline_uuid: Some(BaselineUuid::from_bytes([1; 16])),
        latest_gen: 3,
        settled_gen: 2,
        reported_device_state: None,
        ota_state: None,
        manual_apply: true,
        session_start_offset: 0,
        events_offset: 0,
        updated_at_ms: 5,
        last_crash: None,
    };
    write_state(&p, &st).unwrap();
    assert_eq!(read_state(&p).unwrap(), st);
    // A crash round-trips; a state file from before crashes were recorded still reads.
    let crashed = LiveSessionState {
        last_crash: Some(LastCrash {
            crash_id: "E-1".into(),
            verdict: "crashed".into(),
            top_frame: None,
            top_frame_patch_gen: Some(2),
            applied_gen: 2,
            json_path: "/a/crashes/E-1.json".into(),
            summary: "crash".into(),
            at_ms: 9,
        }),
        ..st.clone()
    };
    write_state(&p, &crashed).unwrap();
    assert_eq!(read_state(&p).unwrap(), crashed);
    let raw = serde_json::to_value(&st).unwrap();
    assert!(raw.get("last_crash").is_none());
    write_state(&p, &st).unwrap();

    assert!(!is_session_running(&p));
    let held = SessionLock::acquire(&p).unwrap();
    assert!(is_session_running(&p));
    let err = SessionLock::acquire(&p).unwrap_err().to_string();
    assert!(
        err.contains(&format!("pid {}", std::process::id())),
        "{err}"
    );
    drop(held);
    assert!(!is_session_running(&p));
    let held2 = SessionLock::acquire(&p).unwrap();
    assert!(is_session_running(&p));
    drop(held2);
}

#[cfg(unix)]
#[test]
fn dropping_session_lock_unlocks_immediately_even_while_duplicated_fd_remains_open() {
    let (_t, p) = paths();
    let held = SessionLock::acquire(&p).unwrap();
    // Simulate a sibling thread mid-`fork()` before `execve()` holding a duplicate fd to the
    // same kernel open file description (`O_CLOEXEC` only closes at `execve`, not at `fork`).
    let inherited_fd = held._file.file().try_clone().unwrap();
    drop(held);
    assert!(
        !is_session_running(&p),
        "explicit LOCK_UN on Drop must release flock even if a duplicated fd is still open"
    );
    let reacquired = SessionLock::acquire(&p)
        .expect("re-acquiring SessionLock after Drop must succeed despite duplicated fd");
    drop(reacquired);
    drop(inherited_fd);
}
