//! T1 oracle for the circle pin's voice memo lifecycle: the real `XCLoomVoiceNoteLifecycle` from the
//! in-app agent, compiled with `swiftc` for macOS and driven with a file-writing recorder and a
//! counting audio backend (no microphone is opened).
#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use xcloom_sim::XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT;

const DRIVER: &str = include_str!("voice_note_lifecycle_driver.swift");

/// The agent + driver compiled once per test binary (cached by source hash under the target dir).
fn driver_binary() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        assert!(
            Path::new("/usr/bin/xcrun").is_file(),
            "oracle run requires /usr/bin/xcrun (Xcode command line tools)"
        );
        let mut h = Sha256::new();
        h.update(XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT.as_bytes());
        h.update(b"|");
        h.update(DRIVER.as_bytes());
        let key = &hex::encode(h.finalize())[..16];
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("voice-note-lifecycle-oracle");
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join(format!("driver_{key}"));
        if bin.is_file() {
            return bin;
        }
        let agent = dir.join(format!("agent_{key}.swift"));
        let driver = dir.join(format!("driver_{key}.swift"));
        std::fs::write(&agent, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT).unwrap();
        std::fs::write(&driver, DRIVER).unwrap();
        let tmp_bin = dir.join(format!(".driver_{key}.{}", std::process::id()));
        let out = Command::new("/usr/bin/xcrun")
            .args([
                "--sdk",
                "macosx",
                "swiftc",
                "-Onone",
                "-DDEBUG",
                "-parse-as-library",
            ])
            .arg(&agent)
            .arg(&driver)
            .arg("-o")
            .arg(&tmp_bin)
            .output()
            .expect("invoke swiftc");
        assert!(
            out.status.success(),
            "compiling the voice note lifecycle driver failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::rename(&tmp_bin, &bin).unwrap();
        bin
    })
}

#[test]
fn voice_note_lifecycle_keeps_one_file_deletes_unsent_audio_and_restores_the_session() {
    let scratch = TempDir::new().unwrap();
    let out = Command::new(driver_binary())
        .arg(scratch.path())
        .output()
        .expect("run voice note lifecycle driver");
    assert!(
        out.status.success(),
        "driver failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("driver prints JSON");
    let int = |k: &str| {
        report[k]
            .as_i64()
            .unwrap_or_else(|| panic!("missing {k}: {report}"))
    };
    let yes = |k: &str| {
        assert_eq!(report[k], Value::Bool(true), "{k} must be true: {report}");
    };

    // Starting twice leaves one file and one open session; the first recorder was stopped.
    assert_eq!(int("start_twice_files"), 1, "{report}");
    assert_eq!(int("start_twice_open_sessions"), 1, "{report}");
    yes("start_twice_first_stopped");
    assert_eq!(int("start_twice_files_after_discard"), 0, "{report}");
    yes("start_twice_session_balanced");

    // Cancel deletes the file whether it was recording or finished; the session is restored.
    assert_eq!(int("cancel_recording_files"), 0, "{report}");
    assert_eq!(int("recorded_keeps_file"), 1, "{report}");
    yes("recorded_session_balanced");
    assert_eq!(int("cancel_recorded_files"), 0, "{report}");
    yes("cancel_session_balanced");
    yes("cancel_phase_idle");

    // Sending hands over the bytes and deletes the file.
    assert!(int("send_bytes") > 0, "{report}");
    assert_eq!(int("send_files"), 0, "{report}");
    yes("send_session_balanced");
    yes("send_again_is_nil");

    // A failed start leaves no file and no open session.
    yes("activation_failure_threw");
    yes("record_failure_threw");
    assert_eq!(int("failed_start_files"), 0, "{report}");
    yes("failed_start_session_balanced");
    yes("failed_start_phase_idle");

    // Dropping the lifecycle mid-recording cleans up too.
    assert_eq!(int("released_files"), 0, "{report}");
    yes("released_session_balanced");
}
