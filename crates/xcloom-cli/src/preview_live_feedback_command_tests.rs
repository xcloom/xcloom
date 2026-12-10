use super::*;
use crate::preview_live::artifacts::events::{ArtifactEventKind, ARTIFACT_EVENTS_FILE};
use std::fs;
use std::path::PathBuf;

fn ev(seq: u64) -> ArtifactEventLine {
    ArtifactEventLine {
        seq,
        kind: ArtifactEventKind::Pin,
        artifact_kind: "voice_pin".into(),
        tunnel_seq: seq,
        id: format!("pin_{seq}"),
        artifact_path: PathBuf::from(format!("voice-pins/pin_{seq}.json")),
        item_count: None,
        screenshot_path: None,
        screenshot_paths: Vec::new(),
        hit_label: None,
        voice_path: None,
        meta_path: None,
        txt_path: None,
        key_file: None,
        source_tag: None,
        view_type: None,
        note: Some(format!("note {seq}")),
        summary: format!("pin {seq}"),
        persisted_at_ms: 1,
    }
}

fn write_log(dir: &Path, seqs: &[u64]) {
    let raw: String = seqs
        .iter()
        .map(|s| serde_json::to_string(&ev(*s)).unwrap() + "\n")
        .collect();
    fs::write(dir.join(ARTIFACT_EVENTS_FILE), raw).unwrap();
}

#[test]
fn only_lines_after_the_cursor_are_given_in_order() {
    let (new, cursor) = lines_after(vec![ev(3), ev(1), ev(2), ev(5)], 2);
    assert_eq!(new.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 5]);
    assert_eq!(cursor, 5);
    let (none, same) = lines_after(vec![ev(1)], 4);
    assert!(none.is_empty());
    assert_eq!(same, 4);
}

fn received(dir: &Path) -> Vec<u64> {
    fs::read_to_string(dir.join("received.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str::<ArtifactEventLine>(l).unwrap().seq)
        .collect()
}

/// The real `sh`: a line written before the session is not replayed; each new line reaches the
/// command once, in `seq` order, as one JSON object on stdin.
#[test]
fn each_new_line_runs_the_command_once_in_order_with_the_line_on_stdin() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    write_log(dir, &[1]);
    let mut bridge = FeedbackCommand::new("cat >> received.jsonl".into(), dir);
    assert_eq!(bridge.deliver_new(dir), 0, "the old line is not replayed");

    write_log(dir, &[1, 3, 2, 4]);
    assert_eq!(bridge.deliver_new(dir), 3);
    assert_eq!(bridge.deliver_new(dir), 0, "nothing new");
    bridge.finish();
    assert_eq!(received(dir), [2, 3, 4], "one at a time, in order");
    let notes: Vec<String> = fs::read_to_string(dir.join("received.jsonl"))
        .unwrap()
        .lines()
        .map(|l| {
            serde_json::from_str::<ArtifactEventLine>(l)
                .unwrap()
                .note
                .unwrap()
        })
        .collect();
    assert_eq!(notes, ["note 2", "note 3", "note 4"]);

    // A command that fails or never reads stdin does not stop delivery.
    let mut failing = FeedbackCommand::new("exit 3".into(), dir);
    write_log(dir, &[1, 2, 3, 4, 5]);
    assert_eq!(failing.deliver_new(dir), 1);
    assert_eq!(failing.delivered_seq, 5);
    failing.finish();
}

/// A command that runs past its limit is killed with its process group and the next one runs.
/// `finish` waits for every queued command, so line 2 would be in `received.jsonl` (after its
/// 30 s sleep) had the limit not killed it.
#[test]
fn a_hung_command_is_killed_at_its_limit_and_the_next_one_runs() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    let cmd = r#"read -r l; case "$l" in *'"seq":2,'*) sleep 30 & wait;; esac; printf '%s\n' "$l" >> received.jsonl"#;
    let mut bridge =
        FeedbackCommand::with_timeout(cmd.into(), dir, std::time::Duration::from_millis(300));
    write_log(dir, &[2, 3]);
    assert_eq!(bridge.deliver_new(dir), 2);
    bridge.finish();
    assert_eq!(received(dir), [3]);
}

/// Stopping the session kills the running command and drops what is queued.
#[test]
fn stopping_kills_the_running_command_and_drops_the_queue() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    // Dropping the bridge joins its worker: had it waited for the command instead of killing
    // it, the command would have written `finished` after its 30 s sleep.
    let mut bridge = FeedbackCommand::new(
        "cat >> received.jsonl; sleep 30 & wait; : > finished".into(),
        dir,
    );
    write_log(dir, &[1, 2, 3]);
    assert_eq!(bridge.deliver_new(dir), 3);
    // Wait until the first command has its line, then stop. The limit only bounds a hang.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while received(dir).is_empty() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    drop(bridge);
    assert!(
        !dir.join("finished").exists(),
        "the running command ran to its end instead of being killed"
    );
    assert_eq!(received(dir), [1], "the queued lines were dropped");
}
