use super::*;
use crate::preview_live::artifacts::events::{ArtifactEventKind, ARTIFACT_EVENTS_FILE};

fn ev(seq: u64, summary: &str, note: Option<&str>, shot: Option<&str>) -> ArtifactEventLine {
    ArtifactEventLine {
        seq,
        kind: ArtifactEventKind::Pin,
        artifact_kind: "voice_pin".into(),
        tunnel_seq: seq * 10,
        id: format!("pin_{seq}"),
        artifact_path: PathBuf::from(format!("voice-pins/pin_{seq}.json")),
        item_count: None,
        screenshot_path: shot.map(PathBuf::from),
        screenshot_paths: Vec::new(),
        hit_label: None,
        voice_path: None,
        meta_path: None,
        txt_path: None,
        key_file: None,
        source_tag: Some("Views/Cart.swift:42".into()),
        view_type: None,
        note: note.map(str::to_string),
        summary: summary.into(),
        persisted_at_ms: 1,
    }
}

fn write_log(dir: &Path, events: &[ArtifactEventLine]) {
    let mut raw = String::new();
    for e in events {
        raw.push_str(&serde_json::to_string(e).unwrap());
        raw.push('\n');
    }
    fs::write(dir.join(ARTIFACT_EVENTS_FILE), raw).unwrap();
}

#[test]
fn each_event_reaches_the_agent_once() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let cache = td.path().join("cache");
    assert!(
        take_unread_in_dirs(&project_artifacts_dirs_in(&cache, root)).is_empty(),
        "no artifacts dir yet"
    );
    let dir = crate::preview_live::preview_artifacts_dir_in(&cache, root);
    fs::create_dir_all(&dir).unwrap();
    assert!(
        take_unread_in_dirs(&project_artifacts_dirs_in(&cache, root)).is_empty(),
        "no log yet"
    );

    write_log(
        &dir,
        &[ev(
            1,
            "pin at Views/Cart.swift:42: bigger",
            Some("bigger"),
            Some("voice-pins/pin_1.jpg"),
        )],
    );
    let first = take_unread_in_dirs(&project_artifacts_dirs_in(&cache, root));
    assert_eq!(first.len(), 1);
    assert_eq!(
        first[0].events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(read_seen(&dir), 1);
    assert!(
        take_unread_in_dirs(&project_artifacts_dirs_in(&cache, root)).is_empty(),
        "already shown"
    );

    write_log(
        &dir,
        &[
            ev(1, "old", None, None),
            ev(2, "pin two", Some("make it red"), None),
            ev(3, "pin three", None, None),
        ],
    );
    let next = take_unread_in_dirs(&project_artifacts_dirs_in(&cache, root));
    assert_eq!(
        next[0].events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [2, 3]
    );
    assert_eq!(read_seen(&dir), 3);
    assert!(!dir
        .join(format!("{SEEN_CURSOR_FILE}.{}.tmp", std::process::id()))
        .exists());
}

#[test]
fn each_page_advances_only_through_displayed_feedback() {
    let dir = Path::new("/art");
    let events: Vec<_> = (1..=8)
        .map(|n| ev(n, &format!("pin {n}"), None, None))
        .collect();
    let u = unread_after(dir, events.clone(), 1).unwrap();
    assert_eq!(
        u.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [2, 3, 4, 5, 6]
    );
    assert_eq!(u.not_shown, 2);
    assert_eq!(u.seen_through, 6);
    let rest = unread_after(dir, events.clone(), u.seen_through).unwrap();
    assert_eq!(rest.events, events[6..]);
    assert_eq!(rest.not_shown, 0);
    assert!(unread_after(dir, events, rest.seen_through).is_none());
}

#[test]
fn the_context_names_the_note_the_screenshot_and_the_next_command() {
    let dir = Path::new("/cache/preview-artifacts/repos/proj-1a2b3c4d");
    let u = UnreadFeedback {
        artifacts_dir: dir.to_path_buf(),
        events: vec![
            ev(
                4,
                "pin at Views/Cart.swift:42",
                Some("Make the  pay\nbutton bigger"),
                Some("voice-pins/pin_4.jpg"),
            ),
            ev(5, "pin at Views/Cart.swift:42: same", Some("same"), None),
        ],
        not_shown: 1,
        seen_through: 9,
    };
    let text = render_context(std::slice::from_ref(&u)).unwrap();
    assert!(
        text.starts_with("xcloom: new feedback from the .dev app on the iPhone (3)."),
        "{text}"
    );
    assert!(
        text.contains("#4 pin at Views/Cart.swift:42 note: \"Make the pay button bigger\""),
        "{text}"
    );
    assert!(
        text.contains(
            "screenshot: /cache/preview-artifacts/repos/proj-1a2b3c4d/voice-pins/pin_4.jpg"
        ),
        "{text}"
    );
    assert!(
        text.contains("#5 pin at Views/Cart.swift:42: same\n")
            || text.contains("#5 pin at Views/Cart.swift:42: same"),
        "{text}"
    );
    assert!(
        !text.contains("note: \"same\""),
        "a note already in the summary is not repeated: {text}"
    );
    assert!(text.contains("(1 more queued for the next read)"));
    assert!(text.contains(
        "xcloom tunnel wait --artifacts-dir /cache/preview-artifacts/repos/proj-1a2b3c4d --for feedback --since-seq 5 --json"
    ));
    assert_eq!(render_context(&[]), None);
    let j = summary_json(std::slice::from_ref(&u));
    assert_eq!(j[0]["events"].as_array().unwrap().len(), 2);
    assert_eq!(j[0]["not_shown"], 1);
    assert!(j[0]["wait_command"]
        .as_str()
        .unwrap()
        .ends_with("--since-seq 5 --json"));
    // A path with a space is quoted in the command.
    assert!(feedback_wait_command(Path::new("/a b"), 1).contains("--artifacts-dir '/a b'"));
}

/// Many takers at once (threads of one MCP server): every event is handed out exactly once and
/// the cursor ends at the newest, never back.
#[test]
fn concurrent_takers_each_get_distinct_events_and_the_cursor_never_goes_back() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().to_path_buf();
    write_log(
        &dir,
        &(1..=6)
            .map(|n| ev(n, "pin", None, None))
            .collect::<Vec<_>>(),
    );
    let start = std::sync::Arc::new(std::sync::Barrier::new(8));
    let takers: Vec<_> = (0..8)
        .map(|_| {
            let (dir, start) = (dir.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                read_page(&dir, true)
                    .map(|u| u.events.into_iter().map(|e| e.seq).collect::<Vec<_>>())
                    .unwrap_or_default()
            })
        })
        .collect();
    let mut got: Vec<u64> = takers.into_iter().flat_map(|t| t.join().unwrap()).collect();
    got.sort_unstable();
    assert_eq!(
        got,
        [1, 2, 3, 4, 5, 6],
        "all events across both pages exactly once"
    );
    assert_eq!(read_seen(&dir), 6);
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // `mark_seen` never moves the cursor back.
    mark_seen(&dir, 3).unwrap();
    assert_eq!(read_seen(&dir), 6);
}

/// An MCP reply peeks; the cursor moves only for the feedback its final text carries.
#[test]
fn peek_leaves_the_cursor_and_delivery_moves_it() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let cache = td.path().join("cache");
    let dir = crate::preview_live::preview_artifacts_dir_in(&cache, root);
    fs::create_dir_all(&dir).unwrap();
    write_log(&dir, &[ev(1, "a", None, None), ev(2, "b", None, None)]);
    let peeked = peek_unread_in_dirs(&project_artifacts_dirs_in(&cache, root));
    assert_eq!(peeked[0].seen_through, 2);
    assert_eq!(read_seen(&dir), 0, "peeking moves nothing");
    assert_eq!(
        peek_unread_in_dirs(&project_artifacts_dirs_in(&cache, root)).len(),
        1,
        "still unread"
    );

    // The reply lost its feedback (compacted or capped): nothing moves.
    assert_eq!(mark_delivered(r#"{"ok":false}"#), 0);
    assert_eq!(mark_delivered("not json"), 0);
    assert_eq!(read_seen(&dir), 0);
    // The reply carries it: the cursor moves to what was read.
    let final_text =
        serde_json::to_string(&json!({"ok": true, "device_feedback": summary_json(&peeked)}))
            .unwrap();
    assert_eq!(mark_delivered(&final_text), 1);
    assert_eq!(read_seen(&dir), 2);
    assert!(peek_unread_in_dirs(&project_artifacts_dirs_in(&cache, root)).is_empty());
}

/// A reply whose arrays were capped keeps the oldest events; the cursor moves only past those,
/// so the newer events it dropped are shown again.
#[test]
fn a_capped_reply_moves_the_cursor_only_past_what_it_kept() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let cache = td.path().join("cache");
    let dir = crate::preview_live::preview_artifacts_dir_in(&cache, root);
    fs::create_dir_all(&dir).unwrap();
    write_log(
        &dir,
        &(1..=4)
            .map(|n| ev(n, "pin", None, None))
            .collect::<Vec<_>>(),
    );
    let mut reply = json!({"ok": true, "device_feedback": summary_json(&peek_unread_in_dirs(&project_artifacts_dirs_in(&cache, root)))});
    reply["device_feedback"][0]["events"]
        .as_array_mut()
        .unwrap()
        .truncate(2);
    assert_eq!(mark_delivered(&reply.to_string()), 1);
    assert_eq!(read_seen(&dir), 2);
    let again = peek_unread_in_dirs(&project_artifacts_dirs_in(&cache, root));
    assert_eq!(
        again[0].events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [3, 4]
    );
    // An entry that lost all its events moves nothing.
    reply["device_feedback"][0]["events"] = json!([]);
    assert_eq!(delivered_through(&reply["device_feedback"][0]), None);
}

#[test]
fn crash_events_render_with_crash_wording_report_path_and_crash_wait_command() {
    let dir = PathBuf::from("/art");
    let mut crash = ev(4, "crash (SIGSEGV) in patch 2", None, None);
    crash.kind = ArtifactEventKind::Crash;
    crash.artifact_kind = "crash_report".into();
    crash.artifact_path = PathBuf::from("crashes/E-1.json");
    crash.txt_path = Some(PathBuf::from("crashes/E-1.txt"));
    let text = render_context(&[UnreadFeedback {
        artifacts_dir: dir,
        events: vec![crash],
        not_shown: 0,
        seen_through: 4,
    }])
    .unwrap();
    assert!(text.contains("new crash report(s)"), "{text}");
    assert!(!text.contains("circled these"), "{text}");
    assert!(
        text.contains("crash report: /art/crashes/E-1.txt"),
        "{text}"
    );
    assert!(text.contains("--for crash --since-seq 4"), "{text}");
}
