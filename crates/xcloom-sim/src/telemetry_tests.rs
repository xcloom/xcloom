use super::*;
use crate::tree::parse_ax_json_to_snapshot;
use tempfile::TempDir;

#[test]
fn error_log_predicate_matches_a_bundle_id_by_its_executable() {
    // `com.example.sample.ios` runs as `Sample`, not `ios`.
    let mut by_bundle = error_log_filter(Some("com.example.sample.ios"));
    by_bundle.bundle_executable = Some("Sample".into());
    let p = recent_error_log_predicate(&by_bundle).unwrap();
    assert!(
        p.starts_with("(messageType == error OR messageType == fault"),
        "{p}"
    );
    assert!(
        p.contains("subsystem BEGINSWITH \"com.example.sample.ios\""),
        "{p}"
    );
    assert!(p.contains("process == \"Sample\""), "{p}");
    assert!(!p.contains("process == \"ios\""), "{p}");

    let by_name = recent_error_log_predicate(&error_log_filter(Some("Sample"))).unwrap();
    assert!(by_name.ends_with("AND process == \"Sample\""), "{by_name}");
    let all = recent_error_log_predicate(&error_log_filter(None)).unwrap();
    assert!(!all.contains(" AND "), "{all}");
}

#[test]
fn failed_settle_measurement_is_unknown_not_a_hitch_free_zero() {
    let failed = classify_settle(&Err(anyhow::anyhow!("screenshot capture failed")));
    assert_eq!(failed.settled_ms, None);
    assert_eq!(failed.ui_hitch_warning, None);
    assert!(failed
        .settle_error
        .unwrap()
        .contains("screenshot capture failed"));

    let fast = classify_settle(&Ok(12));
    assert_eq!(
        (fast.settled_ms, fast.ui_hitch_warning),
        (Some(12), Some(false))
    );
    let slow = classify_settle(&Ok(UI_HITCH_THRESHOLD_MS + 1));
    assert_eq!(slow.ui_hitch_warning, Some(true));
    assert!(slow.hitch_reason.is_some());

    let json = serde_json::to_value(ActionTelemetry {
        settled_ms: failed.settled_ms,
        ui_hitch_warning: failed.ui_hitch_warning,
        ..Default::default()
    })
    .unwrap();
    assert!(
        json["settled_ms"].is_null() && json["ui_hitch_warning"].is_null(),
        "{json}"
    );
}

#[test]
fn computes_semantic_tree_diff_and_focus_transitions() {
    let pre = parse_ax_json_to_snapshot(
            "SIM-1",
            r#"[{"type":"Button","AXLabel":"Play","focused":true,"frame":{"x":10,"y":10,"width":80,"height":40}},
                {"type":"Button","AXLabel":"Sign In","frame":{"x":10,"y":70,"width":80,"height":40}}]"#,
        )
        .unwrap();
    let post = parse_ax_json_to_snapshot(
            "SIM-1",
            r#"[{"type":"Button","AXLabel":"Play","focused":false,"frame":{"x":10,"y":10,"width":80,"height":40}},
                {"type":"Button","AXLabel":"Settings","focused":true,"frame":{"x":10,"y":130,"width":90,"height":40}}]"#,
        )
        .unwrap();

    let diff = diff_ui_trees(Some(&pre), Some(&post));
    assert_eq!(diff.added_elements.len(), 1);
    assert!(diff.added_elements[0].contains("Settings"));
    assert_eq!(diff.removed_elements.len(), 1);
    assert!(diff.removed_elements[0].contains("Sign In"));
    assert!(diff
        .focus_changed_to
        .as_deref()
        .unwrap_or("")
        .contains("Settings"));
}

#[test]
fn extracts_foreground_app_pid_from_sim_launchctl_list() {
    let sample = "\
PID\tStatus\tLabel
-\t0\tcom.apple.trustd
9120\t0\tUIKitApplication:com.apple.springboard[0x12][rb-legacy]
49281\t0\tUIKitApplication:dev.xcloom.DemoShop[8a3f][rb-legacy]
";
    let (pid, bid) = parse_sim_launchctl_foreground_app(sample, None).unwrap();
    assert_eq!(pid, 49281);
    assert_eq!(bid, "dev.xcloom.DemoShop");
}

#[test]
fn scans_and_demangles_ips_crash_report_automatically() {
    let tmp = TempDir::new().unwrap();
    let t0 = SystemTime::now();
    let ips_content = r#"{"app_name":"DemoShop","timestamp":"2026-11-18 01:00:00.00 +0000","bug_type":"309"}
{
  "procName": "DemoShop",
  "faultingThread": 0,
  "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP", "subtype": "Swift runtime failure"},
  "termination": {"indicator": "Trace/BPT trap: 5"},
  "usedImages": [
    {"base": 4294967296, "name": "DemoShop", "uuid": "11223344-5566-7788-99AA-BBCCDDEEFF00"}
  ],
  "threads": [
    {
      "triggered": true,
      "frames": [
        {
          "imageIndex": 0,
          "imageOffset": 16384,
          "symbol": "_$s8DemoShop12CheckoutViewV6payNowyyF",
          "symbolLocation": 48
        }
      ]
    }
  ]
}"#;
    let ips_path = tmp.path().join("DemoShop-2026-11-18.ips");
    fs::write(&ips_path, ips_content).unwrap();

    let hits =
        scan_and_parse_ips_crashes_in_dir(tmp.path(), Some("dev.xcloom.DemoShop"), None, t0, None)
            .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].app_name, "DemoShop");
    assert!(hits[0].exception_summary.contains("EXC_BREAKPOINT"));
    assert!(
        hits[0].top_frames[0].contains("DemoShop.CheckoutView.payNow"),
        "expected Swift symbol demangling, got: {:?}",
        hits[0].top_frames
    );
}

#[test]
fn symbolicates_stripped_ips_crash_in_process_with_macho_dsym() {
    // Construct a minimal valid 64-bit arm64 Mach-O dSYM binary with LC_UUID + LC_SEGMENT_64(__TEXT) + LC_SYMTAB
    let mut macho = vec![0u8; 512];
    // mach_header_64: magic=0xfeedfacf (LE -> cffaedfe BE), cputype=ARM64 (0x0100000c), ncmds=3, sizeofcmds=120
    macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    macho[12..16].copy_from_slice(&0x0au32.to_le_bytes()); // MH_DSYM
    macho[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3
    macho[20..24].copy_from_slice(&120u32.to_le_bytes()); // sizeofcmds = 24 + 72 + 24

    // Cmd 0 (offset 32): LC_UUID (0x1b, size 24) -> AABBCCDD-1122-3344-5566-77889900AABB
    let mut off = 32usize;
    macho[off..off + 4].copy_from_slice(&0x1bu32.to_le_bytes());
    macho[off + 4..off + 8].copy_from_slice(&24u32.to_le_bytes());
    let uuid_bytes: [u8; 16] = [
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xAA,
        0xBB,
    ];
    macho[off + 8..off + 24].copy_from_slice(&uuid_bytes);
    off += 24;

    // Cmd 1 (offset 56): LC_SEGMENT_64 (0x19, size 72) segname="__TEXT", vmaddr=0x100000000
    macho[off..off + 4].copy_from_slice(&0x19u32.to_le_bytes());
    macho[off + 4..off + 8].copy_from_slice(&72u32.to_le_bytes());
    macho[off + 8..off + 14].copy_from_slice(b"__TEXT");
    macho[off + 24..off + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    macho[off + 32..off + 40].copy_from_slice(&0x10000u64.to_le_bytes());
    off += 72;

    // Strtab at offset 320, Symtab (1 nlist_64 = 16 bytes) at offset 256
    let sym_str = b"\0_$s8DemoShop11CartManagerC8checkoutyyF\0";
    macho[320..320 + sym_str.len()].copy_from_slice(sym_str);

    // nlist_64 at offset 256: n_strx=1, n_type=0x0f (N_SECT|N_EXT), n_sect=1, n_desc=0, n_value=0x100004000
    macho[256..260].copy_from_slice(&1u32.to_le_bytes());
    macho[260] = 0x0f;
    macho[261] = 1;
    macho[264..272].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());

    // Cmd 2 (offset 128): LC_SYMTAB (0x02, size 24)
    macho[off..off + 4].copy_from_slice(&0x02u32.to_le_bytes());
    macho[off + 4..off + 8].copy_from_slice(&24u32.to_le_bytes());
    macho[off + 8..off + 12].copy_from_slice(&256u32.to_le_bytes()); // symoff
    macho[off + 12..off + 16].copy_from_slice(&1u32.to_le_bytes()); // nsyms
    macho[off + 16..off + 20].copy_from_slice(&320u32.to_le_bytes()); // stroff
    macho[off + 20..off + 24].copy_from_slice(&(sym_str.len() as u32).to_le_bytes()); // strsize

    let tmp = TempDir::new().unwrap();
    let dsym_dwarf = tmp
        .path()
        .join("DemoShop.app.dSYM")
        .join("Contents")
        .join("Resources")
        .join("DWARF");
    fs::create_dir_all(&dsym_dwarf).unwrap();
    fs::write(dsym_dwarf.join("DemoShop"), &macho).unwrap();

    let crashes_dir = tmp.path().join("crashes");
    fs::create_dir_all(&crashes_dir).unwrap();
    let t0 = SystemTime::now();
    // Stripped .ips (NO `"symbol"` field in frames!) — must resolve via DsymIndex UUID!
    let ips = r#"{"app_name":"DemoShop","bug_type":"309"}
{
  "procName": "DemoShop",
  "faultingThread": 0,
  "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
  "usedImages": [
    {"base": 4300000000, "name": "DemoShop", "uuid": "AABBCCDD-1122-3344-5566-77889900AABB"}
  ],
  "threads": [
    {
      "triggered": true,
      "frames": [
        {"imageIndex": 0, "imageOffset": 16404}
      ]
    }
  ]
}"#;
    fs::write(crashes_dir.join("DemoShop-crash.ips"), ips).unwrap();

    let res = scan_and_parse_ips_crashes_in_dir(
        &crashes_dir,
        Some("DemoShop"),
        Some(&tmp.path().join("DemoShop.app.dSYM")),
        t0,
        None,
    )
    .unwrap();
    assert_eq!(res.len(), 1);
    assert!(res[0].symbolicated_with_dsym);
    assert!(
        res[0].top_frames[0].contains("DemoShop.CartManager.checkout"),
        "expected DsymIndex UUID symbolication + Swift demangle, got {:?}",
        res[0].top_frames
    );
}

#[test]
fn parses_ips_v1_plaintext_crash_without_dsym_via_unified_sym_engine() {
    let ips_v1 = "\
Process:             LegacyShop [404]
OS Version:          iPhone OS 16.4 (20E247)
Exception Type:      EXC_BAD_ACCESS (SIGSEGV)
Triggered by Thread: 0

Thread 0 Crashed:
0   LegacyShop                    \t0x0000000102004010 _$s10LegacyShop9OrderCartC5clearyyF + 16

Binary Images:
       0x102000000 -        0x1020fffff LegacyShop arm64  <11111111-2222-3333-4444-555555555555> /Applications/LegacyShop.app/LegacyShop
";
    let sum = parse_or_symbolicate_ips_file(Path::new("LegacyShop.ips"), ips_v1, None).unwrap();
    assert_eq!(sum.app_name, "LegacyShop");
    assert!(!sum.symbolicated_with_dsym);
    assert!(sum.exception_summary.contains("EXC_BAD_ACCESS"));
    assert!(sum.top_frames[0].contains("LegacyShop.OrderCart.clear"));
}

#[cfg(unix)]
#[test]
fn recent_logs_runner_fails_closed_on_nonzero_exit_and_timeout() {
    // Non-zero exit must return Err with exit code + stderr (never Ok(vec![])).
    let mut bad_cmd = Command::new("/bin/sh");
    bad_cmd
        .args(["-c", "echo 'invalid predicate syntax' >&2; exit 2"])
        .stdin(Stdio::null());
    // Each limit below is far above what a loaded host needs: only the hung command must
    // reach its own.
    let err = run_log_show_command_with_timeout(&mut bad_cmd, Duration::from_secs(60), "SIM-1")
        .expect_err("non-zero exit from log show must fail closed");
    let msg = format!("{err:#}");
    assert!(msg.contains("Some(2)"), "{msg}");
    assert!(msg.contains("invalid predicate syntax"), "{msg}");

    // Hung command (blocks reading piped stdin, zero sleep()) must hit bounded timeout and die.
    // Without the timeout `cat` waits forever, so the guard turns that hang into a failure.
    let timeout_msg = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "log show past its 25 ms timeout",
        || {
            let mut hang_cmd = Command::new("/bin/cat");
            hang_cmd.stdin(Stdio::piped());
            let err = run_log_show_command_with_timeout(
                &mut hang_cmd,
                Duration::from_millis(25),
                "SIM-TIMEOUT",
            )
            .expect_err("hung log show must time out");
            format!("{err:#}")
        },
    );
    assert!(timeout_msg.contains("timed out"), "{timeout_msg}");

    // Successful exit returns stdout ready for compact line parsing.
    let mut ok_cmd = Command::new("/bin/sh");
    ok_cmd
            .args([
                "-c",
                "printf 'Timestamp Thread\nFiltering the log data using...\nSkipping info\n2026-11-24 E Demo: Fatal error\n'",
            ])
            .stdin(Stdio::null());
    let stdout =
        run_log_show_command_with_timeout(&mut ok_cmd, Duration::from_secs(60), "SIM-OK").unwrap();
    assert_eq!(
        parse_recent_log_lines(&stdout),
        vec!["2026-11-24 E Demo: Fatal error".to_string()]
    );
}

#[test]
fn recent_log_line_parser_truncates_utf8_safely_and_caps_to_last_50() {
    let long_cjk = "错".repeat(300);
    let mut raw = String::new();
    for i in 0..60 {
        raw.push_str(&format!("line-{i:02}: {long_cjk}\n"));
    }
    let parsed = parse_recent_log_lines(&raw);
    assert_eq!(parsed.len(), 50);
    assert!(parsed[0].starts_with("line-10:"));
    assert!(parsed[49].starts_with("line-59:"));
    assert!(parsed[0].ends_with("..."));
    assert_eq!(parsed[0].chars().count(), 283);
}

#[test]
fn failed_oslog_query_populates_oslog_error_instead_of_silent_empty() {
    let (lines, err) = classify_oslog_query(Err(anyhow::anyhow!("log show timed out")));
    assert!(lines.is_empty());
    let err_msg = err.expect("failed oslog query must set oslog_error");
    assert!(err_msg.contains("log show timed out"), "{err_msg}");

    let json = serde_json::to_value(ActionTelemetry {
        oslog_errors: lines,
        oslog_error: Some(err_msg),
        ..Default::default()
    })
    .unwrap();
    assert!(json["oslog_error"]
        .as_str()
        .unwrap()
        .contains("log show timed out"));

    let many: Vec<String> = (0..15).map(|i| format!("err-{i}")).collect();
    let (capped, ok_err) = classify_oslog_query(Ok(many));
    assert!(ok_err.is_none());
    assert_eq!(capped.len(), 10);
    assert_eq!(capped[0], "err-5");
    assert_eq!(capped[9], "err-14");
}
