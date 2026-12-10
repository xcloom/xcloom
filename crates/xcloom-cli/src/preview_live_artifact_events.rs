//! `events.jsonl`: an append-only index of the device artifacts persisted in one artifacts
//! directory, so `xcloom tunnel wait --for pin|trace|crash|feedback` can wait for the next one
//! without touching the relay or the E2EE session.
//!
//! - One JSON line per persisted `voice_pin` or `voice_pin_batch` (`kind: "pin"`; a batch's line
//!   carries `item_count`), `repro_blackbox_xclr` (`kind: "trace"`) or `crash_report`
//!   (`kind: "crash"`), appended by [`append_artifact_event`] only after the artifact files are
//!   on disk. Lines hold paths, ids, the source tag, the note text and a summary; never key
//!   material, room tokens or pair secrets.
//! - `seq` is the line's position in this log (1, 2, ...), assigned under an exclusive `flock`
//!   on the log, so it grows even when several rooms or host tools write the same directory.
//!   `tunnel_seq` is the relay sequence the payload arrived with.
//! - The same artifact delivered twice (relay retry, shared inbox replay) is indexed once.
//! - Readers ([`parse_artifact_event_log`]) skip a last line that has no newline yet (a write in
//!   progress) and any line that does not parse.

use super::ReceivedDeviceArtifactEvent;
use anyhow::Result;
use std::path::Path;
#[cfg(test)]
pub(crate) use xcloom_sim::tunnel_room::artifact_events::match_next_artifact_event;
#[cfg(test)]
pub(crate) use xcloom_sim::tunnel_room::artifact_events::{
    artifact_event_baseline, parse_artifact_event_log,
};
pub(crate) use xcloom_sim::tunnel_room::artifact_events::{
    lock_exclusive, pin_source_tag, read_artifact_events, ArtifactEventKind, ArtifactEventLine,
    ARTIFACT_EVENTS_FILE,
};

/// Longest note text copied into a line; the artifact's JSON file keeps the full text.
const MAX_NOTE_CHARS: usize = 2_000;

fn count_of(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The index line for a persisted artifact, before `seq` and the timestamp are assigned.
pub(crate) fn artifact_event_line(ev: &ReceivedDeviceArtifactEvent) -> ArtifactEventLine {
    match ev {
        ReceivedDeviceArtifactEvent::VoicePin {
            seq,
            pin_id,
            json_path,
            audio_path,
            transcript,
            hit_element_id,
            matched_source_file,
            matched_source_line,
            matched_view_type,
            screenshot_path,
            hit_label,
            ..
        } => {
            let source_tag = pin_source_tag(
                matched_source_file.as_deref(),
                *matched_source_line,
                hit_element_id,
            );
            let note = Some(transcript.trim())
                .filter(|t| !t.is_empty())
                .map(|t| t.chars().take(MAX_NOTE_CHARS).collect::<String>());
            // Where: the source line, else what the element says.
            let place = source_tag
                .as_ref()
                .map(|tag| format!(" at {tag}"))
                .or_else(|| hit_label.as_ref().map(|l| format!(" on \"{l}\"")))
                .unwrap_or_default();
            let summary = match (&note, audio_path) {
                (Some(n), _) => format!("pin{place}: {n}"),
                (None, Some(_)) => format!("pin{place} with a voice note"),
                (None, None) => format!("pin{place}"),
            };
            ArtifactEventLine {
                seq: 0,
                kind: ArtifactEventKind::Pin,
                artifact_kind: "voice_pin".to_string(),
                tunnel_seq: *seq,
                id: pin_id.clone(),
                artifact_path: json_path.clone(),
                item_count: None,
                screenshot_path: screenshot_path.clone(),
                screenshot_paths: Vec::new(),
                hit_label: hit_label.clone(),
                voice_path: audio_path.clone(),
                meta_path: None,
                txt_path: None,
                key_file: None,
                source_tag,
                view_type: matched_view_type.clone(),
                note,
                summary: summary.chars().take(MAX_NOTE_CHARS).collect(),
                persisted_at_ms: 0,
            }
        }
        ReceivedDeviceArtifactEvent::VoicePinBatch {
            seq,
            batch_id,
            json_path,
            count,
            audio_paths,
            source_tag,
            view_type,
            first_note,
            screenshot_paths,
            hit_label,
            ..
        } => {
            let note = first_note
                .as_deref()
                .map(|t| t.chars().take(MAX_NOTE_CHARS).collect::<String>());
            let mut summary = format!("pin batch ({}", count_of(*count, "comment", "comments"));
            if !audio_paths.is_empty() {
                summary += &format!(
                    ", {}",
                    count_of(audio_paths.len(), "voice note", "voice notes")
                );
            }
            summary.push(')');
            if let Some(tag) = source_tag {
                summary += &format!(", first at {tag}");
            } else if let Some(label) = hit_label {
                summary += &format!(", first on \"{label}\"");
            }
            if let Some(n) = &note {
                summary += &format!(": {n}");
            }
            ArtifactEventLine {
                seq: 0,
                kind: ArtifactEventKind::Pin,
                artifact_kind: "voice_pin_batch".to_string(),
                tunnel_seq: *seq,
                id: batch_id.clone(),
                artifact_path: json_path.clone(),
                item_count: Some(*count),
                screenshot_path: screenshot_paths.first().cloned(),
                screenshot_paths: screenshot_paths.clone(),
                hit_label: hit_label.clone(),
                // The memos are listed per comment in the batch file.
                voice_path: None,
                meta_path: None,
                txt_path: None,
                key_file: None,
                source_tag: source_tag.clone(),
                view_type: view_type.clone(),
                note,
                summary: summary.chars().take(MAX_NOTE_CHARS).collect(),
                persisted_at_ms: 0,
            }
        }
        ReceivedDeviceArtifactEvent::ReproBlackboxXclr {
            seq,
            capsule_id,
            capsule_path,
            meta_path,
            key_file,
            branch_id,
            breadcrumb_count,
            network_exchange_count,
            redacted_count,
            ..
        } => ArtifactEventLine {
            seq: 0,
            kind: ArtifactEventKind::Trace,
            artifact_kind: "repro_blackbox_xclr".to_string(),
            tunnel_seq: *seq,
            id: capsule_id.clone(),
            artifact_path: capsule_path.clone(),
            item_count: None,
            screenshot_path: None,
            screenshot_paths: Vec::new(),
            hit_label: None,
            voice_path: None,
            meta_path: Some(meta_path.clone()),
            txt_path: None,
            key_file: key_file.clone(),
            source_tag: None,
            view_type: None,
            note: None,
            summary: format!(
                "trace on {branch_id}: {}, {}, {}",
                count_of(*breadcrumb_count, "UI step", "UI steps"),
                count_of(
                    *network_exchange_count,
                    "network exchange",
                    "network exchanges"
                ),
                count_of(*redacted_count, "value redacted", "values redacted"),
            ),
            persisted_at_ms: 0,
        },
        ReceivedDeviceArtifactEvent::Crash {
            seq,
            crash_id,
            json_path,
            txt_path,
            summary,
            ..
        } => ArtifactEventLine {
            seq: 0,
            kind: ArtifactEventKind::Crash,
            artifact_kind: "crash_report".to_string(),
            tunnel_seq: *seq,
            id: crash_id.clone(),
            artifact_path: json_path.clone(),
            item_count: None,
            screenshot_path: None,
            screenshot_paths: Vec::new(),
            hit_label: None,
            voice_path: None,
            meta_path: None,
            txt_path: Some(txt_path.clone()),
            key_file: None,
            source_tag: None,
            view_type: None,
            note: None,
            summary: summary.chars().take(MAX_NOTE_CHARS).collect(),
            persisted_at_ms: 0,
        },
    }
}

/// Append the index line for a persisted artifact to `<artifacts_dir>/events.jsonl` and return
/// its `seq` (the existing one when this artifact was indexed before). Call only after the
/// artifact files are written.
pub(crate) fn append_artifact_event(
    artifacts_dir: &Path,
    ev: &ReceivedDeviceArtifactEvent,
) -> Result<u64> {
    xcloom_sim::tunnel_room::artifact_events::append_artifact_event_line(
        artifacts_dir,
        artifact_event_line(ev),
    )
}

#[cfg(test)]
#[path = "preview_live_artifact_events_tests.rs"]
mod tests;
