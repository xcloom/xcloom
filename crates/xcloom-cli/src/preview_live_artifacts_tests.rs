use super::*;
use xcloom_repro::unseal_capsule;

/// The event of a persisted payload.
fn persisted(d: &DevicePayloadDisposition) -> Option<&ReceivedDeviceArtifactEvent> {
    match d {
        DevicePayloadDisposition::Persisted(ev) => Some(ev),
        _ => None,
    }
}

#[test]
fn voice_pin_canonical_swift_payload_roundtrips_and_persists_safely() {
    let td = tempfile::tempdir().unwrap();
    let m4a_bytes = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00audio-payload".to_vec();
    // Exact JSON structure produced by `hot_agent_edge_handle.swift` `submitVoicePin`.
    let wire = json!({
        "kind": "voice_pin",
        "schema_version": 1,
        "pin_id": "pin-1234-abcd",
        "branch_name": "feat-checkout",
        "branch_commit": "feat-checkout",
        "route": "/checkout",
        "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.4, "height": 0.25},
        "transcript": "CTA overlaps keyboard on iPhone SE",
        "hit_element_id": "xcloom.src:App/CheckoutView.swift:42:CheckoutView",
        "live_activity_status": {"state": "queued"},
        "created_at_unix_ms": 1_760_000_000_000i64,
        "audio_mime": "audio/mp4",
        "audio_opus_or_wav": BASE64_STD.encode(&m4a_bytes),
        "matched_source_file": "App/CheckoutView.swift",
        "matched_source_line": 42,
        "matched_view_type": "CheckoutView",
        "agent_session_id": "sess-99"
    });
    let raw = serde_json::to_vec(&wire).unwrap();
    let disp = ingest_device_payload(td.path(), 7, &raw, &CrashContext::default());
    let DevicePayloadDisposition::Persisted(ev) = disp else {
        panic!("expected Persisted, got {disp:?}");
    };
    let ReceivedDeviceArtifactEvent::VoicePin {
        seq,
        pin_id,
        json_path,
        audio_path,
        audio_bytes,
        transcript,
        matched_source_file,
        matched_source_line,
        matched_view_type,
        ..
    } = ev.as_ref()
    else {
        panic!("expected VoicePin event");
    };
    assert_eq!(*seq, 7);
    assert_eq!(pin_id, "pin-1234-abcd");
    assert_eq!(*audio_bytes, m4a_bytes.len());
    assert_eq!(transcript, "CTA overlaps keyboard on iPhone SE");
    assert_eq!(
        matched_source_file.as_deref(),
        Some("App/CheckoutView.swift")
    );
    assert_eq!(*matched_source_line, Some(42));
    assert_eq!(matched_view_type.as_deref(), Some("CheckoutView"));
    assert!(json_path.is_file());
    let ap = audio_path.as_ref().expect("m4a audio saved");
    assert!(ap.is_file());
    assert_eq!(ap.extension().and_then(|s| s.to_str()), Some("m4a"));
    assert_eq!(fs::read(ap).unwrap(), m4a_bytes);

    let saved_json = fs::read_to_string(json_path).unwrap();
    let parsed = VoicePinAnnotation::from_wire_json(&saved_json).unwrap();
    assert_eq!(parsed.matched_source_line, Some(42));
    assert_eq!(parsed.audio_opus_or_wav, m4a_bytes);

    let nd_val = serde_json::to_value(&ev).unwrap();
    assert_eq!(nd_val["kind"], "voice_pin");
}

fn batch_item(pin_id: &str, x: f64, note: &str, audio: Option<&[u8]>) -> Value {
    let mut item = json!({
        "pin_id": pin_id,
        "route": "/Checkout",
        "circle_norm_rect": {"x": x, "y": 0.2, "width": 0.3, "height": 0.1},
        "transcript": note,
        "note": note,
        "hit_element_id": "xcloom.src:App/CheckoutView.swift:42:CheckoutView",
        "created_at_unix_ms": 1_760_000_000_000i64,
    });
    if let Some(bytes) = audio {
        item["audio_mime"] = json!("audio/mp4");
        item["audio_opus_or_wav"] = json!(BASE64_STD.encode(bytes));
    }
    item
}

fn batch_wire(batch_id: &str, items: Vec<Value>) -> Value {
    let indexed: Vec<Value> = items
        .into_iter()
        .enumerate()
        .map(|(i, mut v)| {
            v["index"] = json!(i + 1);
            v
        })
        .collect();
    json!({
        "kind": "voice_pin_batch",
        "schema_version": 1,
        "batch_id": batch_id,
        "branch_name": "feat-checkout",
        "branch_commit": "feat-checkout",
        "created_at_unix_ms": 1_760_000_000_500i64,
        "count": indexed.len(),
        "agent_session_id": "sess-7",
        "items": indexed,
    })
}

fn voice_pin_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir.join("voice-pins"))
        .map(|rd| {
            rd.filter_map(|e| e.ok()?.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn voice_pin_batch_stores_every_comment_in_order() {
    let td = tempfile::tempdir().unwrap();
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00first-memo".to_vec();
    let wav = b"RIFF\x24\x00\x00\x00WAVEfmt second-memo".to_vec();
    let wire = batch_wire(
        "pin-batch-0f1e2d",
        vec![
            batch_item("pin-a", 0.1, "Button is too low", Some(&m4a)),
            batch_item("pin-b", 0.4, "Price wraps", Some(&wav)),
            batch_item("pin-c", 0.6, "", None),
        ],
    );
    assert_eq!(
        classify_d2h_payload(&serde_json::to_vec(&wire).unwrap()).0,
        "artifact",
        "batches go through the shared inbox like single pins"
    );
    let disp = ingest_device_payload(
        td.path(),
        11,
        &serde_json::to_vec(&wire).unwrap(),
        &CrashContext::default(),
    );
    let DevicePayloadDisposition::Persisted(ev) = disp else {
        panic!("expected Persisted, got {disp:?}");
    };
    let ReceivedDeviceArtifactEvent::VoicePinBatch {
        seq,
        batch_id,
        json_path,
        count,
        pin_ids,
        audio_paths,
        branch_commit,
        agent_session_id,
        source_tag,
        view_type,
        first_note,
        screenshot_paths,
        hit_label,
    } = ev.as_ref()
    else {
        panic!("expected VoicePinBatch, got {ev:?}");
    };
    // For the events.jsonl line: the first comment's source location and the first note.
    assert_eq!(source_tag.as_deref(), Some("App/CheckoutView.swift:42"));
    assert_eq!(*view_type, None, "the items carry no matched_view_type");
    assert_eq!(first_note.as_deref(), Some("Button is too low"));
    assert!(
        screenshot_paths.is_empty() && hit_label.is_none(),
        "this batch sends neither"
    );
    assert_eq!(
        (*seq, batch_id.as_str(), *count),
        (11, "pin-batch-0f1e2d", 3)
    );
    assert_eq!(pin_ids, &["pin-a", "pin-b", "pin-c"]);
    assert_eq!(branch_commit, "feat-checkout");
    assert_eq!(agent_session_id.as_deref(), Some("sess-7"));
    assert_eq!(audio_paths.len(), 2);
    assert_eq!(fs::read(&audio_paths[0]).unwrap(), m4a);
    assert_eq!(fs::read(&audio_paths[1]).unwrap(), wav);
    assert_eq!(
        voice_pin_files(td.path()),
        ["pin-a.m4a", "pin-b.wav", "pin-batch-0f1e2d.json"]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(json_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let saved: Value = serde_json::from_slice(&fs::read(json_path).unwrap()).unwrap();
    assert_eq!(saved["kind"], "voice_pin_batch");
    assert_eq!(saved["count"], 3);
    assert_eq!(saved["tunnel_seq"], 11);
    let items = saved["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    for (i, (item, (pin, note))) in items
        .iter()
        .zip([
            ("pin-a", "Button is too low"),
            ("pin-b", "Price wraps"),
            ("pin-c", ""),
        ])
        .enumerate()
    {
        assert_eq!(item["index"], i + 1);
        assert_eq!(item["pin_id"], pin);
        assert_eq!(item["transcript"], note);
        assert_eq!(item["route"], "/Checkout");
        assert_eq!(item["branch_commit"], "feat-checkout");
        // Each item is a complete voice pin on its own.
        let one = VoicePinAnnotation::from_wire_json(&item.to_string()).unwrap();
        assert_eq!(one.circle_norm_rect.x, [0.1, 0.4, 0.6][i]);
    }
    assert!(items[2].get("audio_path").is_none());

    assert_eq!(
        render_device_artifact_status_line(&ev),
        format!(
            "[device] voice_pin_batch pin-batch-0f1e2d (3 comments) -> {}",
            json_path.display()
        )
    );
    let nd = serde_json::to_value(&ev).unwrap();
    assert_eq!(nd["kind"], "voice_pin_batch");
    assert_eq!(nd["count"], 3);
}

#[test]
fn voice_pin_batch_refuses_bad_batches_and_writes_nothing() {
    let ok = |id: &str, x: f64| batch_item(id, x, "note", None);
    let mut big = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00".to_vec();
    big.resize(MAX_VOICE_PIN_BATCH_AUDIO_BYTES / 2 + 1024, 0);
    let mut cases: Vec<(&str, Value, &str)> = vec![
        (
            "no items",
            json!({"kind": "voice_pin_batch", "batch_id": "pin-batch-x", "branch_commit": "b"}),
            "no `items`",
        ),
        ("empty items", batch_wire("pin-batch-x", vec![]), "is empty"),
        (
            "13 items",
            batch_wire(
                "pin-batch-x",
                (0..13)
                    .map(|i| ok(&format!("p{i}"), 0.01 * i as f64))
                    .collect(),
            ),
            "at most 12",
        ),
        (
            "rect off screen",
            batch_wire(
                "pin-batch-x",
                vec![ok("p1", 0.1), batch_item("p2", 0.9, "n", None)],
            ),
            "item 2",
        ),
        (
            "duplicate pin id",
            batch_wire("pin-batch-x", vec![ok("p1", 0.1), ok("p1", 0.2)]),
            "repeats pin_id",
        ),
        (
            "traversal pin id",
            batch_wire("pin-batch-x", vec![ok("../p1", 0.1), ok("p2", 0.2)]),
            "item 1",
        ),
        (
            "traversal batch id",
            batch_wire("../../etc", vec![ok("p1", 0.1), ok("p2", 0.2)]),
            "path traversal",
        ),
        (
            "not audio",
            batch_wire(
                "pin-batch-x",
                vec![
                    ok("p1", 0.1),
                    batch_item("p2", 0.2, "n", Some(b"#!/bin/sh echo hi")),
                ],
            ),
            "item 2",
        ),
        (
            "too much audio",
            batch_wire(
                "pin-batch-x",
                vec![
                    batch_item("p1", 0.1, "n", Some(&big)),
                    batch_item("p2", 0.2, "n", Some(&big)),
                ],
            ),
            "exceeds limit",
        ),
    ];
    let mut wrong_count = batch_wire("pin-batch-x", vec![ok("p1", 0.1), ok("p2", 0.2)]);
    wrong_count["count"] = json!(3);
    cases.push(("count mismatch", wrong_count, "does not match"));
    let mut wrong_index = batch_wire("pin-batch-x", vec![ok("p1", 0.1), ok("p2", 0.2)]);
    wrong_index["items"][1]["index"] = json!(5);
    cases.push(("index out of order", wrong_index, "carries index"));
    let mut not_object = batch_wire("pin-batch-x", vec![ok("p1", 0.1)]);
    not_object["items"] = json!([ok("p1", 0.1), "p2"]);
    not_object["count"] = json!(2);
    cases.push(("item not an object", not_object, "not an object"));

    for (name, wire, needle) in cases {
        let td = tempfile::tempdir().unwrap();
        let disp = ingest_device_payload(
            td.path(),
            3,
            &serde_json::to_vec(&wire).unwrap(),
            &CrashContext::default(),
        );
        let DevicePayloadDisposition::Rejected { kind, error, .. } = &disp else {
            panic!("{name}: expected Rejected, got {disp:?}");
        };
        assert_eq!(kind, "voice_pin_batch", "{name}");
        assert!(error.contains(needle), "{name}: {error}");
        assert!(
            voice_pin_files(td.path()).is_empty(),
            "{name}: wrote {:?}",
            voice_pin_files(td.path())
        );
    }
}

#[test]
fn clip_helpers_cut_on_character_boundaries() {
    assert_eq!(clip_utf8_bytes("abc", 512), "abc");
    // A CJK character is 3 bytes: 4 bytes keep one, never half of the second.
    assert_eq!(clip_utf8_bytes("\u{7ed3}\u{7ed3}", 4), "\u{7ed3}");
    assert_eq!(clip_utf8_bytes("a\u{1F600}", 4), "a");
    assert_eq!(clip_utf8_bytes("a\u{1F600}", 5), "a\u{1F600}");
    assert_eq!(clip_chars("\u{4e2d}\u{6587}ab", 3), "\u{4e2d}\u{6587}a");
    assert_eq!(clip_chars("\u{4e2d}\u{6587}", 9), "\u{4e2d}\u{6587}");
    assert_eq!(clip_chars("", 0), "");
}

/// SwiftUI routes are `UIHostingController<ModifiedContent<…>>` type names: a few levels pass
/// 512 bytes. Long routes and notes are cut and every comment is stored, never the whole
/// batch refused (it used to be, and the phone had already cleared its queue).
#[test]
fn voice_pin_batch_cuts_long_routes_and_notes_and_keeps_every_comment() {
    let td = tempfile::tempdir().unwrap();
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00memo".to_vec();
    let level = "UIHostingController<ModifiedContent<\u{7ed3}\u{8d26}\u{89c6}\u{56fe}, _EnvironmentKeyWritingModifier<Optional<Store>>>>";
    let route = format!("/{}", [level; 7].join("/"));
    assert!(route.len() > 600);
    // Chinese, English and emoji (a skin-tone thumb is two chars), 4,500 chars in all.
    let unit = "\u{6309}\u{94ae}\u{592a}\u{4f4e} too low 👍🏽 ";
    let note: String = unit.chars().cycle().take(4500).collect();
    let mut long = batch_item("pin-long", 0.1, &note, Some(&m4a));
    long["route"] = json!(format!("{route}\u{7}\n"));
    let wire = batch_wire(
        "pin-batch-long",
        vec![long, batch_item("pin-short", 0.4, "Price wraps", None)],
    );
    let disp = ingest_device_payload(
        td.path(),
        21,
        &serde_json::to_vec(&wire).unwrap(),
        &CrashContext::default(),
    );
    let Some(ReceivedDeviceArtifactEvent::VoicePinBatch {
        json_path,
        count,
        audio_paths,
        ..
    }) = persisted(&disp)
    else {
        panic!("expected the batch stored, got {disp:?}");
    };
    assert_eq!(*count, 2);
    assert_eq!(fs::read(&audio_paths[0]).unwrap(), m4a);
    let saved: Value = serde_json::from_slice(&fs::read(json_path).unwrap()).unwrap();
    let items = saved["items"].as_array().unwrap();
    let kept_route = items[0]["route"].as_str().unwrap();
    assert!(
        kept_route.len() <= 512 && kept_route.len() > 500,
        "{}",
        kept_route.len()
    );
    assert!(
        route.starts_with(kept_route),
        "route is a prefix, control chars dropped"
    );
    let kept_note = items[0]["transcript"].as_str().unwrap();
    assert_eq!(kept_note.chars().count(), 4000);
    assert!(note.starts_with(kept_note));
    assert_eq!(items[0]["truncated_fields"], json!(["route", "transcript"]));
    assert_eq!(items[1]["route"], "/Checkout");
    assert_eq!(items[1]["transcript"], "Price wraps");
    assert!(items[1].get("truncated_fields").is_none());

    // A single voice_pin is cut the same way.
    let mut single = batch_item("pin-single", 0.2, &note, None);
    single["kind"] = json!("voice_pin");
    single["branch_commit"] = json!("main");
    single["route"] = json!(route);
    let disp = ingest_device_payload(
        td.path(),
        22,
        &serde_json::to_vec(&single).unwrap(),
        &CrashContext::default(),
    );
    let Some(ReceivedDeviceArtifactEvent::VoicePin {
        json_path,
        transcript,
        ..
    }) = persisted(&disp)
    else {
        panic!("expected the pin stored, got {disp:?}");
    };
    assert_eq!(transcript.chars().count(), 4000);
    let saved: Value = serde_json::from_slice(&fs::read(json_path).unwrap()).unwrap();
    assert_eq!(saved["route"].as_str(), Some(kept_route));
    assert_eq!(saved["truncated_fields"], json!(["route", "transcript"]));
}

/// A batch that reuses a stored memo's pin id is refused; the stored memo keeps its bytes, and
/// the memo this batch created before the clash is removed.
#[test]
fn voice_pin_batch_never_overwrites_or_removes_an_existing_memo() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("voice-pins");
    create_private_dir_0700(td.path()).unwrap();
    create_private_dir_0700(&dir).unwrap();
    let sentinel = b"earlier memo, must survive".to_vec();
    fs::write(dir.join("pin-old.m4a"), &sentinel).unwrap();
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00new-memo".to_vec();
    let wire = batch_wire(
        "pin-batch-clash",
        vec![
            batch_item("pin-new", 0.1, "first", Some(&m4a)),
            batch_item("pin-old", 0.4, "reuses an id", Some(&m4a)),
        ],
    );
    let disp = ingest_device_payload(
        td.path(),
        31,
        &serde_json::to_vec(&wire).unwrap(),
        &CrashContext::default(),
    );
    let DevicePayloadDisposition::Rejected { kind, error, .. } = &disp else {
        panic!("expected Rejected, got {disp:?}");
    };
    assert_eq!(kind, "voice_pin_batch");
    assert!(error.contains("refusing to overwrite"), "{error}");
    assert_eq!(fs::read(dir.join("pin-old.m4a")).unwrap(), sentinel);
    assert_eq!(voice_pin_files(td.path()), ["pin-old.m4a"]);

    // The same batch id twice: the second is refused and the first record stays.
    let first = batch_wire(
        "pin-batch-once",
        vec![batch_item("pin-1", 0.1, "one", None)],
    );
    assert!(matches!(
        ingest_device_payload(
            td.path(),
            32,
            &serde_json::to_vec(&first).unwrap(),
            &CrashContext::default()
        ),
        DevicePayloadDisposition::Persisted(_)
    ));
    let stored = fs::read(dir.join("pin-batch-once.json")).unwrap();
    let again = batch_wire(
        "pin-batch-once",
        vec![batch_item("pin-2", 0.2, "two", None)],
    );
    let disp = ingest_device_payload(
        td.path(),
        33,
        &serde_json::to_vec(&again).unwrap(),
        &CrashContext::default(),
    );
    assert!(
        matches!(&disp, DevicePayloadDisposition::Rejected { error, .. } if error.contains("already stored")),
        "{disp:?}"
    );
    assert_eq!(fs::read(dir.join("pin-batch-once.json")).unwrap(), stored);
}

/// A single pin whose id is already stored is refused like a batch: the stored memo and record
/// keep their bytes, and the memo of the refused pin is removed again.
#[test]
fn voice_pin_never_overwrites_a_stored_pin() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("voice-pins");
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00memo".to_vec();
    let pin = |note: &str, audio: bool| {
        let mut v = batch_item("pin-once", 0.1, note, audio.then_some(m4a.as_slice()));
        v["kind"] = json!("voice_pin");
        v["branch_commit"] = json!("main");
        serde_json::to_vec(&v).unwrap()
    };
    assert!(matches!(
        ingest_device_payload(td.path(), 1, &pin("first", false), &CrashContext::default()),
        DevicePayloadDisposition::Persisted(_)
    ));
    let record = fs::read(dir.join("pin-once.json")).unwrap();
    let disp = ingest_device_payload(td.path(), 2, &pin("second", true), &CrashContext::default());
    let DevicePayloadDisposition::Rejected { kind, error, .. } = &disp else {
        panic!("expected Rejected, got {disp:?}");
    };
    assert_eq!(kind, "voice_pin");
    assert!(error.contains("refusing to overwrite"), "{error}");
    assert_eq!(fs::read(dir.join("pin-once.json")).unwrap(), record);
    assert_eq!(
        voice_pin_files(td.path()),
        ["pin-once.json"],
        "the new memo was removed"
    );

    // A memo already on disk under the id: refused before any record is written.
    let sentinel = b"earlier memo".to_vec();
    fs::write(dir.join("pin-memo.m4a"), &sentinel).unwrap();
    let mut v = batch_item("pin-memo", 0.1, "n", Some(&m4a));
    v["kind"] = json!("voice_pin");
    v["branch_commit"] = json!("main");
    let disp = ingest_device_payload(
        td.path(),
        3,
        &serde_json::to_vec(&v).unwrap(),
        &CrashContext::default(),
    );
    assert!(
        matches!(disp, DevicePayloadDisposition::Rejected { .. }),
        "{disp:?}"
    );
    assert_eq!(fs::read(dir.join("pin-memo.m4a")).unwrap(), sentinel);
    assert!(!dir.join("pin-memo.json").exists());
}

fn test_jpeg(tag: u8, len: usize) -> Vec<u8> {
    let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0, tag];
    b.resize(len.max(5), tag);
    b
}

fn hit_elements_wire() -> Value {
    json!([
        {"label": "New Orders", "value": "3", "traits": ["button", "bogus"],
         "frame": {"x": 0.05, "y": 0.29, "width": 0.9, "height": 0.08}},
        {"label": "Orders\u{7}", "identifier": "orders.list", "traits": [],
         "frame": {"x": 0.0, "y": 0.1, "width": 1.0, "height": 0.8}}
    ])
}

/// A single pin with a screenshot and its elements: the JPEG is a new 0600 file, the record and
/// the event point at it, and the elements are stored cleaned.
#[test]
fn voice_pin_stores_its_screenshot_and_hit_elements() {
    let td = tempfile::tempdir().unwrap();
    let shot = test_jpeg(1, 4096);
    let mut v = batch_item("pin-shot", 0.1, "too low", None);
    v["kind"] = json!("voice_pin");
    v["branch_commit"] = json!("main");
    v["hit_element_id"] = json!("label:New Orders");
    v["hit_elements"] = hit_elements_wire();
    v["screenshot_jpeg_b64"] = json!(BASE64_STD.encode(&shot));
    let disp = ingest_device_payload(
        td.path(),
        4,
        &serde_json::to_vec(&v).unwrap(),
        &CrashContext::default(),
    );
    let DevicePayloadDisposition::Persisted(ev) = &disp else {
        panic!("expected Persisted, got {disp:?}");
    };
    let ReceivedDeviceArtifactEvent::VoicePin {
        json_path,
        screenshot_path,
        hit_label,
        ..
    } = ev.as_ref()
    else {
        panic!("expected VoicePin, got {ev:?}");
    };
    let sp = screenshot_path.as_ref().expect("screenshot stored");
    assert_eq!(sp.file_name().unwrap(), "pin-shot.jpg");
    assert_eq!(fs::read(sp).unwrap(), shot);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(sp).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(hit_label.as_deref(), Some("New Orders"));
    let saved: Value = serde_json::from_slice(&fs::read(json_path).unwrap()).unwrap();
    assert_eq!(saved["screenshot_path"], json!(sp));
    assert_eq!(saved["hit_element_id"], "label:New Orders");
    let elems = saved["hit_elements"].as_array().unwrap();
    assert_eq!(elems.len(), 2);
    assert_eq!(elems[0]["traits"], json!(["button"]));
    assert_eq!(elems[1]["label"], "Orders", "control characters dropped");
    assert!(
        saved.get("screenshot_jpeg_b64").is_none(),
        "the image is a file, not JSON"
    );

    let line = events::artifact_event_line(ev);
    assert_eq!(line.screenshot_path.as_ref(), Some(sp));
    assert_eq!(line.hit_label.as_deref(), Some("New Orders"));
    assert_eq!(line.summary, "pin on \"New Orders\": too low");
}

/// A batch's screenshots are stored once per page; each comment points at the page it was
/// circled on.
#[test]
fn voice_pin_batch_stores_one_screenshot_per_page() {
    let td = tempfile::tempdir().unwrap();
    let mut items = vec![
        batch_item("pin-a", 0.1, "one", None),
        batch_item("pin-b", 0.4, "two", None),
        batch_item("pin-c", 0.6, "three", None),
    ];
    items[1]["hit_elements"] = hit_elements_wire();
    let mut wire = batch_wire("pin-batch-shots", items);
    wire["screenshots"] = json!([
        {"route": "/Checkout", "indices": [1, 3], "jpeg_b64": BASE64_STD.encode(test_jpeg(1, 900))},
        {"route": "/Cart", "indices": [2], "jpeg_b64": BASE64_STD.encode(test_jpeg(2, 700))}
    ]);
    let disp = ingest_device_payload(
        td.path(),
        5,
        &serde_json::to_vec(&wire).unwrap(),
        &CrashContext::default(),
    );
    let Some(ReceivedDeviceArtifactEvent::VoicePinBatch {
        json_path,
        screenshot_paths,
        hit_label,
        audio_paths,
        ..
    }) = persisted(&disp)
    else {
        panic!("expected the batch stored, got {disp:?}");
    };
    assert!(audio_paths.is_empty(), "screenshots are not memos");
    let names: Vec<_> = screenshot_paths
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["pin-batch-shots-p1.jpg", "pin-batch-shots-p2.jpg"]);
    assert_eq!(fs::read(&screenshot_paths[0]).unwrap(), test_jpeg(1, 900));
    assert_eq!(fs::read(&screenshot_paths[1]).unwrap(), test_jpeg(2, 700));
    assert_eq!(hit_label.as_deref(), Some("New Orders"));
    let saved: Value = serde_json::from_slice(&fs::read(json_path).unwrap()).unwrap();
    assert_eq!(saved["screenshot_paths"], json!(screenshot_paths));
    let items = saved["items"].as_array().unwrap();
    let shot_of: Vec<_> = items.iter().map(|i| i["screenshot_path"].clone()).collect();
    assert_eq!(
        shot_of,
        [
            json!(screenshot_paths[0]),
            json!(screenshot_paths[1]),
            json!(screenshot_paths[0])
        ]
    );
    assert!(items[0].get("hit_elements").is_none());
    assert_eq!(items[1]["hit_elements"][0]["label"], "New Orders");
    assert!(saved.get("screenshots").is_none(), "no base64 kept");
}

/// Bad or oversized screenshots refuse the pin or batch and leave no file; a screenshot name that
/// is taken refuses the batch, keeps the earlier file and removes the memo and image this batch
/// wrote first.
#[test]
fn pin_screenshots_are_refused_whole_and_rolled_back() {
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00memo".to_vec();
    let single = |b64: String| {
        let mut v = batch_item("pin-bad", 0.1, "n", Some(&m4a));
        v["kind"] = json!("voice_pin");
        v["branch_commit"] = json!("main");
        v["screenshot_jpeg_b64"] = json!(b64);
        v
    };
    let batch = |shots: Value| {
        let mut w = batch_wire(
            "pin-batch-bad",
            vec![
                batch_item("p1", 0.1, "n", Some(&m4a)),
                batch_item("p2", 0.2, "n", None),
            ],
        );
        w["screenshots"] = shots;
        w
    };
    let big = BASE64_STD.encode(test_jpeg(3, pin_context::MAX_PIN_SCREENSHOT_BYTES + 1));
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "single png",
            single(BASE64_STD.encode(b"\x89PNG\r\n\x1a\nxxxx")),
            "not a JPEG",
        ),
        ("single too big", single(big.clone()), "exceeds"),
        (
            "batch bad magic",
            batch(json!([{"indices": [1], "jpeg_b64": BASE64_STD.encode(b"GIF89a....")}])),
            "not a JPEG",
        ),
        (
            "batch too big",
            batch(json!([{"indices": [1], "jpeg_b64": big}])),
            "exceeds",
        ),
        (
            "batch index twice",
            batch(json!([
                {"indices": [1], "jpeg_b64": BASE64_STD.encode(test_jpeg(1, 10))},
                {"indices": [1], "jpeg_b64": BASE64_STD.encode(test_jpeg(2, 10))}
            ])),
            "twice",
        ),
    ];
    for (name, wire, needle) in cases {
        let td = tempfile::tempdir().unwrap();
        let disp = ingest_device_payload(
            td.path(),
            6,
            &serde_json::to_vec(&wire).unwrap(),
            &CrashContext::default(),
        );
        let DevicePayloadDisposition::Rejected { error, .. } = &disp else {
            panic!("{name}: expected Rejected, got {disp:?}");
        };
        assert!(error.contains(needle), "{name}: {error}");
        assert!(
            voice_pin_files(td.path()).is_empty(),
            "{name}: wrote {:?}",
            voice_pin_files(td.path())
        );
    }

    // The second page's image name is taken: the batch's first image and memo are removed, the
    // earlier file is untouched.
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("voice-pins");
    create_private_dir_0700(td.path()).unwrap();
    create_private_dir_0700(&dir).unwrap();
    let sentinel = b"earlier screenshot".to_vec();
    fs::write(dir.join("pin-batch-bad-p2.jpg"), &sentinel).unwrap();
    let wire = batch(json!([
        {"indices": [1], "jpeg_b64": BASE64_STD.encode(test_jpeg(1, 50))},
        {"indices": [2], "jpeg_b64": BASE64_STD.encode(test_jpeg(2, 50))}
    ]));
    let disp = ingest_device_payload(
        td.path(),
        7,
        &serde_json::to_vec(&wire).unwrap(),
        &CrashContext::default(),
    );
    let DevicePayloadDisposition::Rejected { error, .. } = &disp else {
        panic!("expected Rejected, got {disp:?}");
    };
    assert!(error.contains("refusing to overwrite"), "{error}");
    assert_eq!(
        fs::read(dir.join("pin-batch-bad-p2.jpg")).unwrap(),
        sentinel
    );
    assert_eq!(voice_pin_files(td.path()), ["pin-batch-bad-p2.jpg"]);

    // A single pin whose record name is taken removes the memo and image it wrote first.
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("voice-pins");
    create_private_dir_0700(td.path()).unwrap();
    create_private_dir_0700(&dir).unwrap();
    fs::write(dir.join("pin-bad.json"), b"{}").unwrap();
    let wire = single(BASE64_STD.encode(test_jpeg(1, 50)));
    let disp = ingest_device_payload(
        td.path(),
        8,
        &serde_json::to_vec(&wire).unwrap(),
        &CrashContext::default(),
    );
    assert!(
        matches!(disp, DevicePayloadDisposition::Rejected { .. }),
        "{disp:?}"
    );
    assert_eq!(voice_pin_files(td.path()), ["pin-bad.json"]);
    assert_eq!(fs::read(dir.join("pin-bad.json")).unwrap(), b"{}");
}

#[test]
fn voice_pin_legacy_and_audioless_payloads_decode_and_reject_traversal() {
    let td = tempfile::tempdir().unwrap();
    // Legacy audio-less payload with `normalized_rect` and `note`.
    let legacy = json!({
        "kind": "voice_pin",
        "pin_id": "pin-note-only",
        "branch_name": "main",
        "normalized_rect": {"x": 0.2, "y": 0.3, "width": 0.2, "height": 0.2},
        "note": "Make button larger"
    });
    let disp = ingest_device_payload(
        td.path(),
        2,
        &serde_json::to_vec(&legacy).unwrap(),
        &CrashContext::default(),
    );
    assert!(matches!(
        persisted(&disp),
        Some(ReceivedDeviceArtifactEvent::VoicePin {
            audio_path: None,
            audio_bytes: 0,
            ..
        })
    ));

    // Path traversal in pin_id must be rejected cleanly.
    let evil = json!({
        "kind": "voice_pin",
        "pin_id": "../../etc/passwd",
        "branch_commit": "main",
        "circle_norm_rect": {"x": 0.1, "y": 0.1, "width": 0.2, "height": 0.2},
        "hit_element_id": "btn"
    });
    let rej = ingest_device_payload(
        td.path(),
        3,
        &serde_json::to_vec(&evil).unwrap(),
        &CrashContext::default(),
    );
    assert!(
        matches!(rej, DevicePayloadDisposition::Rejected { ref error, .. } if error.contains("traversal")),
        "expected traversal rejection, got {rej:?}"
    );
}

#[test]
fn repro_blackbox_xclr_canonical_swift_payload_seals_into_valid_unsealable_xclr_file() {
    let td = tempfile::tempdir().unwrap();
    // Exact JSON produced by `hot_agent_edge_handle.swift` `freezeBlackbox` + `confirmAndPushBlackbox`.
    let inner_capsule = json!({
        "virtual_clock": {
            "anchor_unix_ms": 1_760_000_012_345i64,
            "timezone_iana": "America/Los_Angeles",
            "locale_id": "en_US"
        },
        "keychain_shadow": {"entries": []},
        "user_defaults_json": {},
        "sqlite_slices": {},
        "network_exchanges": [
            {
                "method": "POST",
                "path_and_query": "/v1/orders?token=secret-query-tok",
                "request_headers": {"authorization": "Bearer live-secret-123"},
                "status": 500,
                "response_headers": {"content-type": "application/json"},
                "body": {
                    "kind": "bytes",
                    "data": BASE64_STD.encode(br#"{"error":"boom","access_token":"raw-tok"}"#)
                },
                "recorded_at_unix_ms": 1_760_000_011_000i64
            }
        ],
        "ui_breadcrumbs": [
            {
                "timestamp_unix_ms": 1_760_000_010_500i64,
                "kind": "tap",
                "target": "checkout.submit",
                "metadata": {"screen": "Checkout"}
            }
        ]
    });
    let envelope = json!({
        "kind": "repro_blackbox_xclr",
        "schema_version": 1,
        "payload_format": "repro_capsule_json",
        "capsule_id": "cap-abc-001",
        "branch_id": "feat-checkout",
        "agent_session_id": "sess-7",
        "snapshot_at_unix_ms": 1_760_000_012_345i64,
        "breadcrumb_count": 1,
        "network_exchange_count": 1,
        "redacted_count": 2,
        "capsule_payload_b64": BASE64_STD.encode(serde_json::to_vec(&inner_capsule).unwrap())
    });

    let disp = ingest_device_payload(
        td.path(),
        11,
        &serde_json::to_vec(&envelope).unwrap(),
        &CrashContext::default(),
    );
    let Some(ReceivedDeviceArtifactEvent::ReproBlackboxXclr {
        capsule_id,
        capsule_path,
        meta_path,
        key_file,
        sealed_on_host,
        breadcrumb_count,
        network_exchange_count,
        ..
    }) = persisted(&disp)
    else {
        panic!("expected Persisted ReproBlackboxXclr, got {disp:?}");
    };
    assert_eq!(capsule_id, "cap-abc-001");
    assert!(*sealed_on_host);
    assert_eq!(*breadcrumb_count, 1);
    assert_eq!(*network_exchange_count, 1);
    assert!(capsule_path.is_file());
    assert!(meta_path.is_file());

    // Verify the persisted `.xclr` file is a genuine AES-256-GCM binary XCLR capsule that
    // unseals cleanly via `xcloom_repro::unseal_capsule` with zero raw secrets!
    let xclr_bytes = fs::read(capsule_path).unwrap();
    assert!(xclr_bytes.starts_with(XCLR_MAGIC));
    let key_hex = match key_file {
        Some(p) => fs::read_to_string(p).unwrap(),
        None => std::env::var(REPRO_KEY_ENV).unwrap(),
    };
    let key: [u8; 32] = hex::decode(key_hex.trim()).unwrap().try_into().unwrap();
    let opened = unseal_capsule(&xclr_bytes, &key).expect("unseal persisted .xclr");
    assert_eq!(opened.ui_breadcrumbs.len(), 1);
    assert_eq!(opened.network_exchanges.len(), 1);
    let opened_json = serde_json::to_string(&opened).unwrap();
    assert!(!opened_json.contains("live-secret-123"));
    assert!(!opened_json.contains("secret-query-tok"));
    assert!(!opened_json.contains("raw-tok"));
}

#[test]
fn repro_blackbox_rejects_traversal_and_oversized_payloads() {
    let td = tempfile::tempdir().unwrap();
    let evil = json!({
        "kind": "repro_blackbox_xclr",
        "capsule_id": "../escape",
        "capsule_payload_b64": BASE64_STD.encode(b"{}")
    });
    let rej = ingest_device_payload(
        td.path(),
        4,
        &serde_json::to_vec(&evil).unwrap(),
        &CrashContext::default(),
    );
    assert!(matches!(rej, DevicePayloadDisposition::Rejected { .. }));

    let huge = vec![b'a'; MAX_DEVICE_ARTIFACT_ENVELOPE_BYTES + 1];
    let rej2 = ingest_device_payload(td.path(), 5, &huge, &CrashContext::default());
    assert!(matches!(
        rej2,
        DevicePayloadDisposition::Rejected { ref kind, .. } if kind == "oversized"
    ));
}
