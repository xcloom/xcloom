//! Device payloads for the `xcloom tunnel wait` end-to-end tests, and the `events.jsonl` summary
//! the real producer (`preview_live::artifacts::events::artifact_event_line`) writes for each.
//!
//! Shared by `src/preview_live_wait_e2e_tests.rs`, which runs the real `preview --live` receive
//! path and checks its summaries against the ones here, and `tests/tunnel_wait_binary.rs`, whose
//! fixture event log cannot call that producer (it lives in the `xcloom` binary) and writes these
//! summaries instead. A change to the producer's wording fails the in-process tests until this
//! file follows it, so the binary test's log cannot drift from it unnoticed.

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde_json::{json, Value};

/// Summary of the [`voice_pin_batch`] line.
pub const VOICE_PIN_BATCH_SUMMARY: &str =
    "pin batch (3 comments, 2 voice notes), first at App/ContentView.swift:11: title too small";

/// Summary of the [`trace`] line: one breadcrumb, no network exchange, nothing to redact.
pub const TRACE_SUMMARY: &str =
    "trace on feat/title: 1 UI step, 0 network exchanges, 0 values redacted";

/// A small JPEG (the `FF D8 FF` start the Mac checks) standing in for a marked screenshot.
fn test_jpeg(tag: u8) -> String {
    let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0, tag];
    b.resize(600, tag);
    BASE64_STD.encode(b)
}

pub fn voice_pin(pin_id: &str, note: &str) -> Value {
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom";
    json!({
        "kind": "voice_pin",
        "pin_id": pin_id,
        "branch_name": "feat/title",
        "route": "ContentView",
        "created_at_unix_ms": 1_760_000_000_000u64,
        "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
        "audio_opus_or_wav": BASE64_STD.encode(m4a),
        "transcript": note,
        "hit_element_id": "xcloom.src:App/ContentView.swift:12:ContentView",
        "hit_elements": [{"label": "Title", "traits": ["header"], "source_tag": "App/ContentView.swift:12",
                          "frame": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.1}}],
        "screenshot_jpeg_b64": test_jpeg(1),
        "branch_commit": "abc123",
        "live_activity_status": {"state": "queued"}
    })
}

/// Summary of the line for `voice_pin(_, note)` with a non-empty `note`.
pub fn voice_pin_summary(note: &str) -> String {
    format!("pin at App/ContentView.swift:12: {note}")
}

/// Three comments sent together, the first two with a voice memo, as `sendPinQueue` sends them.
pub fn voice_pin_batch(batch_id: &str) -> Value {
    let m4a = BASE64_STD.encode(b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom");
    let item = |i: usize, note: &str, audio: bool| {
        let mut v = json!({
            "index": i,
            "pin_id": format!("{batch_id}-pin-{i}"),
            "route": "/ContentView",
            "circle_norm_rect": {"x": 0.1 * i as f64, "y": 0.2, "width": 0.2, "height": 0.2},
            "transcript": note,
            "hit_element_id": format!("xcloom.src:App/ContentView.swift:{}:ContentView", 10 + i),
            "created_at_unix_ms": 1_760_000_000_000u64,
            "hit_elements": [{"label": format!("Row {i}"), "traits": ["button"],
                              "frame": {"x": 0.1 * i as f64, "y": 0.2, "width": 0.2, "height": 0.1}}]
        });
        if audio {
            v["audio_mime"] = json!("audio/mp4");
            v["audio_opus_or_wav"] = json!(m4a);
        }
        v
    };
    json!({
        "kind": "voice_pin_batch",
        "schema_version": 1,
        "batch_id": batch_id,
        "branch_name": "feat/title",
        "branch_commit": "abc123",
        "created_at_unix_ms": 1_760_000_000_500u64,
        "count": 3,
        "items": [item(1, "", true), item(2, "title too small", true), item(3, "align left", false)],
        "screenshots": [
            {"route": "/ContentView", "indices": [1, 3], "jpeg_b64": test_jpeg(2)},
            {"route": "/ContentView", "indices": [2], "jpeg_b64": test_jpeg(3)}
        ]
    })
}

pub fn trace(capsule_id: &str) -> Value {
    let capsule = json!({
        "virtual_clock": {"anchor_unix_ms": 1_760_000_000_000i64, "timezone_iana": "UTC", "locale_id": "en_US"},
        "keychain_shadow": {"entries": []},
        "user_defaults_json": {"theme": "dark"},
        "sqlite_slices": {},
        "network_exchanges": [],
        "ui_breadcrumbs": [
            {"timestamp_unix_ms": 1_760_000_000_000i64, "kind": "tap", "target": "SaveButton", "metadata": {}}
        ]
    });
    json!({
        "kind": "repro_blackbox_xclr",
        "capsule_id": capsule_id,
        "payload_format": "repro_capsule_json",
        "capsule_payload_b64": BASE64_STD.encode(serde_json::to_vec(&capsule).unwrap()),
        "branch_id": "feat/title"
    })
}
