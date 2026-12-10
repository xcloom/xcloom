use super::*;
use std::fs;
use std::io::Write;

fn pin(seq: u64, id: &str, dir: &Path) -> ReceivedDeviceArtifactEvent {
    ReceivedDeviceArtifactEvent::VoicePin {
        seq,
        pin_id: id.to_string(),
        json_path: dir.join(format!("voice-pins/{id}.json")),
        audio_path: Some(dir.join(format!("voice-pins/{id}.m4a"))),
        audio_bytes: 24,
        transcript: "  make the title blue ".into(),
        branch_commit: "abc".into(),
        hit_element_id: "xcloom.src:App/ContentView.swift:12:ContentView".into(),
        matched_source_file: None,
        matched_source_line: None,
        matched_view_type: Some("ContentView".into()),
        agent_session_id: None,
        screenshot_path: None,
        hit_label: None,
    }
}

fn trace(seq: u64, id: &str, dir: &Path) -> ReceivedDeviceArtifactEvent {
    ReceivedDeviceArtifactEvent::ReproBlackboxXclr {
        seq,
        capsule_id: id.to_string(),
        capsule_path: dir.join(format!("repro-capsules/{id}.xclr")),
        meta_path: dir.join(format!("repro-capsules/{id}.meta.json")),
        key_file: Some(dir.join(".repro-session.key")),
        sealed_on_host: true,
        capsule_bytes: 900,
        branch_id: "feat/checkout".into(),
        breadcrumb_count: 3,
        network_exchange_count: 1,
        redacted_count: 2,
        agent_session_id: None,
    }
}

fn batch(seq: u64, id: &str, dir: &Path) -> ReceivedDeviceArtifactEvent {
    ReceivedDeviceArtifactEvent::VoicePinBatch {
        seq,
        batch_id: id.to_string(),
        json_path: dir.join(format!("voice-pins/{id}.json")),
        count: 3,
        pin_ids: vec!["a".into(), "b".into(), "c".into()],
        audio_paths: vec![dir.join("voice-pins/a.m4a"), dir.join("voice-pins/b.m4a")],
        branch_commit: "abc".into(),
        agent_session_id: None,
        source_tag: Some("App/CartView.swift:7".into()),
        view_type: Some("CartView".into()),
        first_note: Some("price wraps".into()),
        screenshot_paths: vec![],
        hit_label: None,
    }
}

fn line(seq: u64, kind: ArtifactEventKind) -> ArtifactEventLine {
    let mut l = artifact_event_line(&pin(seq, &format!("p{seq}"), Path::new("/a")));
    l.seq = seq;
    l.kind = kind;
    l
}

#[test]
fn source_tags_come_from_the_match_or_the_element_id() {
    assert_eq!(
        pin_source_tag(Some("A.swift"), Some(4), "xcloom.src:B.swift:9:V"),
        Some("A.swift:4".into())
    );
    assert_eq!(
        pin_source_tag(None, None, "xcloom.src:App/B.swift:9:V"),
        Some("App/B.swift:9".into())
    );
    for none in [
        "",
        "button-1",
        "xcloom.src:",
        "xcloom.src:B.swift:x:V",
        "xcloom.src::9",
    ] {
        assert_eq!(pin_source_tag(None, None, none), None, "{none}");
    }
    assert_eq!(pin_source_tag(Some("  "), Some(3), "x"), None);
}

#[test]
fn lines_say_what_the_agent_needs_and_nothing_secret() {
    let dir = Path::new("/art");
    let p = artifact_event_line(&pin(7, "pin_1", dir));
    assert_eq!(p.kind, ArtifactEventKind::Pin);
    assert_eq!((p.tunnel_seq, p.id.as_str()), (7, "pin_1"));
    assert_eq!(p.source_tag.as_deref(), Some("App/ContentView.swift:12"));
    assert_eq!(p.note.as_deref(), Some("make the title blue"));
    assert_eq!(p.voice_path, Some(dir.join("voice-pins/pin_1.m4a")));
    assert_eq!(
        p.summary,
        "pin at App/ContentView.swift:12: make the title blue"
    );

    let t = artifact_event_line(&trace(8, "cap_1", dir));
    assert_eq!(t.kind, ArtifactEventKind::Trace);
    assert_eq!(t.artifact_path, dir.join("repro-capsules/cap_1.xclr"));
    assert_eq!(
        t.meta_path,
        Some(dir.join("repro-capsules/cap_1.meta.json"))
    );
    assert_eq!(
        t.summary,
        "trace on feat/checkout: 3 UI steps, 1 network exchange, 2 values redacted"
    );
    let raw = serde_json::to_string(&t).unwrap();
    assert!(!raw.contains("secret") && !raw.contains("token"), "{raw}");
}

#[test]
fn a_batch_is_one_pin_line_that_counts_its_comments() {
    let dir = Path::new("/art");
    let b = artifact_event_line(&batch(9, "pin-batch-1", dir));
    assert_eq!(
        b.kind,
        ArtifactEventKind::Pin,
        "--for pin and feedback wake on it"
    );
    assert_eq!(b.artifact_kind, "voice_pin_batch");
    assert_eq!((b.tunnel_seq, b.id.as_str()), (9, "pin-batch-1"));
    assert_eq!(b.artifact_path, dir.join("voice-pins/pin-batch-1.json"));
    assert_eq!(b.item_count, Some(3));
    assert_eq!(b.voice_path, None);
    assert_eq!(b.source_tag.as_deref(), Some("App/CartView.swift:7"));
    assert_eq!(b.view_type.as_deref(), Some("CartView"));
    assert_eq!(b.note.as_deref(), Some("price wraps"));
    assert_eq!(
        b.summary,
        "pin batch (3 comments, 2 voice notes), first at App/CartView.swift:7: price wraps"
    );
    let bare = artifact_event_line(&ReceivedDeviceArtifactEvent::VoicePinBatch {
        seq: 1,
        batch_id: "b".into(),
        json_path: dir.join("voice-pins/b.json"),
        count: 1,
        pin_ids: vec!["x".into()],
        audio_paths: vec![],
        branch_commit: "abc".into(),
        agent_session_id: None,
        source_tag: None,
        view_type: None,
        first_note: None,
        screenshot_paths: vec![],
        hit_label: None,
    });
    assert_eq!(bare.summary, "pin batch (1 comment)");

    // Single pins and traces keep their lines as before: no `item_count` key, and an older line
    // without it still parses.
    let single = serde_json::to_value(artifact_event_line(&pin(7, "pin_1", dir))).unwrap();
    assert!(single.get("item_count").is_none(), "{single}");
    let raw = format!("{}\n", serde_json::to_string(&b).unwrap());
    assert_eq!(
        parse_artifact_event_log(raw.as_bytes())[0].item_count,
        Some(3)
    );
    let old = format!("{single}\n");
    assert_eq!(parse_artifact_event_log(old.as_bytes())[0].item_count, None);
}

#[test]
fn a_batch_is_indexed_once_and_matched_as_a_pin() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    assert_eq!(append_artifact_event(dir, &trace(1, "c", dir)).unwrap(), 1);
    assert_eq!(
        append_artifact_event(dir, &batch(2, "pin-batch-1", dir)).unwrap(),
        2
    );
    assert_eq!(
        append_artifact_event(dir, &batch(2, "pin-batch-1", dir)).unwrap(),
        2,
        "the same delivery is indexed once"
    );
    let events = read_artifact_events(dir).unwrap();
    assert_eq!(events.len(), 2);
    let hit = match_next_artifact_event(&events, &[ArtifactEventKind::Pin], 0).unwrap();
    assert_eq!(
        (hit.seq, hit.artifact_kind.as_str(), hit.item_count),
        (2, "voice_pin_batch", Some(3))
    );
    assert_eq!(
        match_next_artifact_event(&events, &[ArtifactEventKind::Trace], 1),
        None
    );
}

#[test]
fn parser_skips_a_torn_last_line_and_lines_that_do_not_parse() {
    let a = serde_json::to_string(&line(1, ArtifactEventKind::Pin)).unwrap();
    let b = serde_json::to_string(&line(2, ArtifactEventKind::Trace)).unwrap();
    let raw = format!("{a}\n{{not json\n\n{b}\n{}", &a[..a.len() / 2]);
    let got = parse_artifact_event_log(raw.as_bytes());
    assert_eq!(got.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2]);
    assert!(
        parse_artifact_event_log(a.as_bytes()).is_empty(),
        "no newline yet"
    );
    assert!(parse_artifact_event_log(b"").is_empty());
}

#[test]
fn matcher_returns_the_first_wanted_event_after_the_baseline() {
    use ArtifactEventKind::{Crash, Pin, Trace};
    let events = vec![
        line(1, Pin),
        line(2, Trace),
        line(3, Pin),
        line(4, Trace),
        line(5, Crash),
    ];
    assert_eq!(artifact_event_baseline(&events), 5);
    assert_eq!(artifact_event_baseline(&[]), 0);
    let seq = |wanted: &[ArtifactEventKind], since| {
        match_next_artifact_event(&events, wanted, since).map(|e| e.seq)
    };
    let table: [(&[ArtifactEventKind], u64, Option<u64>); 8] = [
        (&[Pin, Trace], 0, Some(1)),
        (&[Pin, Trace], 1, Some(2)),
        (&[Pin], 1, Some(3)),
        (&[Trace], 2, Some(4)),
        (&[Pin, Trace], 4, None),
        (&[Crash], 0, Some(5)),
        (&[Pin, Trace, Crash], 4, Some(5)),
        (&[], 0, None),
    ];
    for (wanted, since, want) in table {
        assert_eq!(seq(wanted, since), want, "{wanted:?} after {since}");
    }
}

#[test]
fn append_numbers_lines_dedups_and_repairs_a_torn_tail() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    assert_eq!(append_artifact_event(dir, &pin(5, "a", dir)).unwrap(), 1);
    assert_eq!(append_artifact_event(dir, &trace(6, "c", dir)).unwrap(), 2);
    assert_eq!(
        append_artifact_event(dir, &pin(5, "a", dir)).unwrap(),
        1,
        "the same delivery is indexed once"
    );
    let path = dir.join(ARTIFACT_EVENTS_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // An interrupted writer left half a line.
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"{\"seq\":3,\"ki").unwrap();
    drop(f);
    assert_eq!(append_artifact_event(dir, &pin(7, "b", dir)).unwrap(), 3);
    let events = read_artifact_events(dir).unwrap();
    assert_eq!(
        events
            .iter()
            .map(|e| (e.seq, e.id.as_str()))
            .collect::<Vec<_>>(),
        [(1, "a"), (2, "c"), (3, "b")]
    );
    assert!(events.iter().all(|e| e.persisted_at_ms > 0));
}

#[test]
fn concurrent_appends_get_distinct_consecutive_seqs() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().to_path_buf();
    let handles: Vec<_> = (0..8u64)
        .map(|i| {
            let dir = dir.clone();
            std::thread::spawn(move || {
                append_artifact_event(&dir, &pin(i, &format!("p{i}"), &dir)).unwrap()
            })
        })
        .collect();
    let mut seqs: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=8).collect::<Vec<_>>());
    assert_eq!(read_artifact_events(&dir).unwrap().len(), 8);
}

#[cfg(unix)]
#[test]
fn append_refuses_a_symlinked_log() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("elsewhere");
    fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, td.path().join(ARTIFACT_EVENTS_FILE)).unwrap();
    assert!(append_artifact_event(td.path(), &pin(1, "a", td.path())).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"");
}
