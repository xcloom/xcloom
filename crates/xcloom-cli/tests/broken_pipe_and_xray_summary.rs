//! Real binary integration tests for global stdout `BrokenPipe` handling and `xcloom xray --summary`.

use serde_json::Value;
use std::io::Read;
use std::process::{Command, Stdio};

#[test]
fn broken_pipe_on_stdout_exits_cleanly_without_panic_backtrace() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("PipeFixture.app");
    std::fs::create_dir_all(&app_dir).unwrap();
    let mut info = plist::Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("dev.xcloom.pipe-fixture".into()),
    );
    info.insert(
        "CFBundleName".into(),
        plist::Value::String("PipeFixture".into()),
    );
    plist::Value::Dictionary(info)
        .to_file_xml(app_dir.join("Info.plist"))
        .unwrap();
    // Create enough entries so `xray --json` produces > 64 KiB (exceeding OS pipe buffer).
    for idx in 0..400 {
        std::fs::write(
            app_dir.join(format!("asset_payload_{idx:04}.txt")),
            format!("fixture-content-{idx:04}-padding-to-grow-json-report-payload"),
        )
        .unwrap();
    }

    let cases: Vec<Vec<String>> = vec![
        vec!["--help".into()],
        vec![
            "xray".into(),
            app_dir.to_string_lossy().into_owned(),
            "--json".into(),
        ],
    ];

    for argv in cases {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xcloom"))
            .args(&argv)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed spawning xcloom {argv:?}: {e}"));

        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut head = [0u8; 32];
        let _ = stdout.read(&mut head);
        // Close the read end early to force EPIPE on child stdout writes.
        drop(stdout);

        let out = child.wait_with_output().unwrap();
        let err_txt = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err_txt.contains("panicked at")
                && !err_txt.contains("Broken pipe")
                && !err_txt.contains("RUST_BACKTRACE"),
            "xcloom {argv:?} panicked on BrokenPipe! status={:?}, stderr={err_txt}",
            out.status
        );
        assert!(
            out.status.success(),
            "xcloom {argv:?} should exit cleanly on BrokenPipe, got {:?}, stderr={err_txt}",
            out.status
        );
    }

    // Verify `xray --json` and `xray --summary --json` emit `ok: true` and `total_bytes`.
    let full_out = Command::new(env!("CARGO_BIN_EXE_xcloom"))
        .args(["xray", app_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        full_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&full_out.stderr)
    );
    let full_text = String::from_utf8_lossy(&full_out.stdout).into_owned();
    let full_json: Value = serde_json::from_str(&full_text).unwrap();
    assert_eq!(full_json["ok"], true);
    assert_eq!(
        full_json["report"]["total_bytes"],
        full_json["report"]["uncompressed_bytes"]
    );

    let sum_out = Command::new(env!("CARGO_BIN_EXE_xcloom"))
        .args(["xray", app_dir.to_str().unwrap(), "--summary", "--json"])
        .output()
        .unwrap();
    assert!(
        sum_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&sum_out.stderr)
    );
    let sum_text = String::from_utf8_lossy(&sum_out.stdout).into_owned();
    let sum_json: Value = serde_json::from_str(&sum_text).unwrap();
    assert_eq!(sum_json["ok"], true);
    assert_eq!(sum_json["summary"], true);
    assert_eq!(
        sum_json["total_bytes"],
        full_json["report"]["uncompressed_bytes"]
    );
    assert_eq!(
        sum_json["report"]["total_bytes"],
        full_json["report"]["uncompressed_bytes"]
    );
    assert!(
        sum_text.len() < full_text.len() / 2,
        "expected --summary --json ({} B) to be much smaller than full --json ({} B)",
        sum_text.len(),
        full_text.len()
    );
}
