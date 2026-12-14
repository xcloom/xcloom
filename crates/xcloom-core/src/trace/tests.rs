use super::spans::extract_span_file;
use super::{
    build_chrome_trace_value, diff_build_traces, extract_typecheck_duration_ms,
    extract_xcactivitylog_driver_lines_bytes, finalize_build_trace_report,
    find_latest_xcactivitylog, parse_slow_typecheck_warnings, parse_xcactivitylog_bytes,
    parse_xcactivitylog_bytes_with_limit, parse_xcactivitylog_file, render_build_trace_diff_human,
    render_build_trace_human, render_chrome_trace_json, BuildTraceSpan, BUILD_TRACE_SCHEMA_VERSION,
};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;

fn slf_str(s: &str) -> String {
    format!("{}\"{s}", s.len())
}

fn slf_class(name: &str) -> String {
    format!("{}%{name}", name.len())
}

fn slf_double(v: f64) -> String {
    format!("{:016x}^", v.to_bits().swap_bytes())
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

#[derive(Default)]
struct TestSection<'a> {
    declare_class: bool,
    section_type: u64,
    domain_type: &'a str,
    title: &'a str,
    signature: &'a str,
    start_cf: f64,
    stop_cf: f64,
    sub_sections_encoded: Option<(usize, &'a str)>,
    text: Option<&'a str>,
    messages_encoded: Option<(usize, &'a str)>,
    cached: bool,
    command_detail: Option<&'a str>,
}

fn encode_section(sec: &TestSection<'_>) -> String {
    let mut s = String::new();
    if sec.declare_class {
        s.push_str(&slf_class("IDEActivityLogSection"));
    }
    s.push_str("1@");
    s.push_str(&format!("{}#", sec.section_type));
    s.push_str(&slf_str(sec.domain_type));
    s.push_str(&slf_str(sec.title));
    s.push_str(&slf_str(sec.signature));
    s.push_str(&slf_double(sec.start_cf));
    s.push_str(&slf_double(sec.stop_cf));
    match sec.sub_sections_encoded {
        None => s.push('-'),
        Some((n, body)) => {
            s.push_str(&format!("{n}("));
            s.push_str(body);
        }
    }
    match sec.text {
        None => s.push('-'),
        Some(t) => s.push_str(&slf_str(t)),
    }
    match sec.messages_encoded {
        None => s.push('-'),
        Some((n, body)) => {
            s.push_str(&format!("{n}("));
            s.push_str(body);
        }
    }
    // wasCancelled, isQuiet, wasFetchedFromCache
    s.push_str("0#0#");
    s.push_str(if sec.cached { "1#" } else { "0#" });
    // subtitle, location
    s.push_str("--");
    match sec.command_detail {
        None => s.push('-'),
        Some(cd) => s.push_str(&slf_str(cd)),
    }
    // uniqueIdentifier, localizedResultString, xcbuildSignature
    s.push_str("---");
    s
}

#[test]
fn parses_real_gzipped_slf0_xcactivitylog_with_critical_path_and_slow_typechecks() {
    let base_cf = 750_000_000.0_f64;

    // Child 1: Compile MenuBuilder.swift (0.0s .. 1.42s) with slow type-check warnings using `\r`
    let swift_text = concat!(
            "/work/Sources/FoodTruckKit/MenuBuilder.swift:42:10: warning: instance method 'body' took 312ms to type-check (limit: 100ms)\r",
            "/work/Sources/FoodTruckKit/MenuBuilder.swift:88:21: warning: expression took 184.5ms to type-check; consider breaking up the expression into distinct sub-expressions\r"
        );
    let child1 = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile MenuBuilder.swift (arm64)",
        signature: "CompileSwift normal arm64 /work/Sources/FoodTruckKit/MenuBuilder.swift (in target 'FoodTruckKit' from project 'FoodTruck')",
        start_cf: base_cf,
        stop_cf: base_cf + 1.42,
        text: Some(swift_text),
        command_detail: Some("/usr/bin/swift-frontend -c /work/Sources/FoodTruckKit/MenuBuilder.swift"),
        ..Default::default()
    });

    // Child 2: Parallel compile OrderModel.swift (0.10s .. 0.65s), cached
    let child2 = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile OrderModel.swift (arm64)",
        signature: "CompileSwift normal arm64 /work/Sources/FoodTruckKit/OrderModel.swift (in target 'FoodTruckKit' from project 'FoodTruck')",
        start_cf: base_cf + 0.10,
        stop_cf: base_cf + 0.65,
        cached: true,
        ..Default::default()
    });

    // Child 3: Link FoodTruckKit (1.42s .. 1.82s) sequentially after MenuBuilder.swift
    let child3 = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Link FoodTruckKit",
        signature: "Ld /DerivedData/FoodTruckKit normal (in target 'FoodTruckKit' from project 'FoodTruck')",
        start_cf: base_cf + 1.42,
        stop_cf: base_cf + 1.82,
        ..Default::default()
    });

    let kit_children = format!("{child1}{child2}{child3}");
    let kit_target = encode_section(&TestSection {
        domain_type: "Xcode.IDEActivityLogDomainType.target.product-type.framework",
        title: "Build target FoodTruckKit",
        signature: "Build target FoodTruckKit of project FoodTruck",
        start_cf: base_cf,
        stop_cf: base_cf + 1.82,
        sub_sections_encoded: Some((3, &kit_children)),
        ..Default::default()
    });

    // App target step: CodeSign (1.82s .. 2.32s)
    let app_sign = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "CodeSign FoodTruck.app",
        signature: "CodeSign /DerivedData/FoodTruck.app (in target 'FoodTruckApp' from project 'FoodTruck')",
        start_cf: base_cf + 1.82,
        stop_cf: base_cf + 2.32,
        ..Default::default()
    });
    let app_target = encode_section(&TestSection {
        domain_type: "Xcode.IDEActivityLogDomainType.target.product-type.application",
        title: "Build target FoodTruckApp",
        signature: "Build target FoodTruckApp of project FoodTruck",
        start_cf: base_cf + 1.82,
        stop_cf: base_cf + 2.32,
        sub_sections_encoded: Some((1, &app_sign)),
        ..Default::default()
    });

    let root_children = format!("{kit_target}{app_target}");
    let root = encode_section(&TestSection {
        declare_class: true,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
        title: "Build FoodTruck",
        signature: "Build FoodTruck",
        start_cf: base_cf,
        stop_cf: base_cf + 2.32,
        sub_sections_encoded: Some((2, &root_children)),
        ..Default::default()
    });

    let slf = format!("SLF011#{root}");
    let gz = gzip_bytes(slf.as_bytes());
    let report = parse_xcactivitylog_bytes(&gz).expect("valid gzipped SLF0 should parse");

    assert_eq!(report.schema_version, BUILD_TRACE_SCHEMA_VERSION);
    assert_eq!(report.engine, "xcactivitylog");
    assert_eq!(report.scheme.as_deref(), Some("FoodTruck"));
    assert!((report.total_wall_ms - 2320.0).abs() < 1.0);
    // Critical path: MenuBuilder (1420ms) -> Link (400ms) -> CodeSign (500ms) = 2320ms
    assert!((report.critical_path_ms - 2320.0).abs() < 1.0);
    assert_eq!(report.critical_path_spans.len(), 3);
    assert_eq!(report.spans.len(), 4);

    // Concurrent spans (MenuBuilder & OrderModel) must occupy distinct concurrency lanes.
    assert_ne!(report.spans[0].lane, report.spans[1].lane);
    assert!(report.spans[1].cached);

    // Target breakdown
    assert_eq!(report.target_breakdown.len(), 2);
    assert_eq!(report.target_breakdown[0].target, "FoodTruckKit");
    assert_eq!(report.target_breakdown[0].span_count, 3);
    assert_eq!(report.target_breakdown[0].cached_count, 1);
    assert_eq!(report.target_breakdown[1].target, "FoodTruckApp");

    // Slowest files leaderboard
    assert_eq!(report.slowest_files.len(), 2);
    assert!(report.slowest_files[0].file.ends_with("MenuBuilder.swift"));
    assert!((report.slowest_files[0].duration_ms - 1420.0).abs() < 1.0);

    // Slow typecheck leaderboard
    assert_eq!(report.slow_typechecks.len(), 2);
    assert_eq!(report.slow_typechecks[0].line, 42);
    assert_eq!(report.slow_typechecks[0].column, Some(10));
    assert!((report.slow_typechecks[0].duration_ms - 312.0).abs() < 0.1);
    assert_eq!(report.slow_typechecks[1].line, 88);
    assert!((report.slow_typechecks[1].duration_ms - 184.5).abs() < 0.1);

    // Chrome Trace JSON schema check
    let chrome_str = render_chrome_trace_json(&report).unwrap();
    let chrome: Value = serde_json::from_str(&chrome_str).unwrap();
    assert_eq!(chrome["displayTimeUnit"], "ms");
    let events = chrome["traceEvents"].as_array().unwrap();
    assert_eq!(events.len(), 4);
    assert_eq!(events[0]["ph"], "X");
    assert_eq!(events[0]["pid"], 1);
    assert_eq!(events[0]["cat"], "compile-swift");
    assert!((events[0]["dur"].as_f64().unwrap() - 1_420_000.0).abs() < 10.0);
    assert_eq!(events[0]["args"]["critical_path"], true);
    assert_eq!(events[1]["args"]["critical_path"], false);

    // Human waterfall check
    let human = render_build_trace_human(&report);
    assert!(human.contains("xcloom trace | engine: xcactivitylog"));
    assert!(human.contains("FoodTruckKit"));
    assert!(human.contains("Slowest files:"));
    assert!(human.contains("Slow Swift type-checks:"));
    assert!(human.contains("Bottleneck:"));
    assert!(human.contains("Typecheck hotspot:"));
}

#[test]
fn parses_ide_activity_log_messages_with_dvt_text_document_location() {
    let base_cf = 750_000_000.0_f64;
    // Message class (id=2) and DVTTextDocumentLocation (id=3)
    let mut msg = String::new();
    msg.push_str(&slf_class("IDEActivityLogMessage"));
    msg.push_str("2@");
    msg.push_str(&slf_str(
        "instance method 'compute()' took 450ms to type-check (limit: 100ms)",
    ));
    msg.push('-'); // shortTitle
    msg.push_str("100#0#0#-1#"); // timeEmitted, rangeEnd, rangeLoc, submessages=nil, severity=1
    msg.push_str(&slf_str("com.apple.dt.IDE.diagnostic"));
    msg.push_str(&slf_class("DVTTextDocumentLocation"));
    msg.push_str("3@");
    msg.push_str(&slf_str("file:///Sources/Engine/Solver.swift"));
    msg.push_str(&slf_double(base_cf));
    // 0-based line 59 -> 1-based line 60, col 7 -> 1-based col 8
    msg.push_str("59#7#59#15#0#0#0#");
    msg.push_str("---"); // categoryIdent, secondaryLocations, additionalDescription

    let root = encode_section(&TestSection {
        declare_class: true,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
        title: "Build Solver",
        signature: "Build Solver",
        start_cf: base_cf,
        stop_cf: base_cf + 0.8,
        messages_encoded: Some((1, &msg)),
        ..Default::default()
    });
    let slf = format!("SLF012#{root}");
    let report = parse_xcactivitylog_bytes(slf.as_bytes()).unwrap();
    assert_eq!(report.slow_typechecks.len(), 1);
    assert_eq!(
        report.slow_typechecks[0].file,
        "/Sources/Engine/Solver.swift"
    );
    assert_eq!(report.slow_typechecks[0].line, 60);
    assert_eq!(report.slow_typechecks[0].column, Some(8));
    assert!((report.slow_typechecks[0].duration_ms - 450.0).abs() < 0.1);
}

#[test]
fn gzip_bomb_and_corrupt_slf0_inputs_fail_safely_without_panicking() {
    // 1. Gzip bomb exceeding custom 2 KiB cap
    let big = vec![b'A'; 16 * 1024];
    let gz_big = gzip_bytes(&big);
    let err = parse_xcactivitylog_bytes_with_limit(&gz_big, 2048).unwrap_err();
    assert!(err.to_string().contains("exceeds safety limit"));

    // 2. Truncated string length claims 999999 bytes
    let trunc = b"SLF010#999999\"abc";
    assert!(parse_xcactivitylog_bytes(trunc).is_err());

    // 3. Unknown delimiter
    let bad_delim = b"SLF010#123!";
    assert!(parse_xcactivitylog_bytes(bad_delim).is_err());

    // 4. Empty input & garbage bytes
    assert!(parse_xcactivitylog_bytes(b"").is_err());
    assert!(parse_xcactivitylog_bytes(b"NOT_SLF_DATA").is_err());

    // 5. Corrupt gzip header with invalid deflate body
    let bad_gz = [0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0xff];
    assert!(parse_xcactivitylog_bytes(&bad_gz).is_err());

    // 6. Huge prefix digits (>32 chars)
    let huge_num = format!("SLF0{}#", "9".repeat(40));
    assert!(parse_xcactivitylog_bytes(huge_num.as_bytes()).is_err());
}

#[test]
fn find_latest_xcactivitylog_picks_newest_and_ignores_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let dd_root = td.path().join("DerivedData");
    let proj_logs = dd_root.join("MyApp-abc123/Logs/Build");
    fs::create_dir_all(&proj_logs).unwrap();

    let older = proj_logs.join("AAA.xcactivitylog");
    let newer = proj_logs.join("ZZZ.xcactivitylog");
    fs::write(&older, b"SLF010#").unwrap();
    fs::write(&newer, b"SLF010#").unwrap();

    #[cfg(unix)]
    {
        let outside_dir = td.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let target = outside_dir.join("outside.xcactivitylog");
        fs::write(&target, b"SLF010#").unwrap();
        let link = proj_logs.join("ZZZZ_link.xcactivitylog");
        std::os::unix::fs::symlink(&target, &link).unwrap();
    }

    let found = find_latest_xcactivitylog(&[dd_root], None)
        .expect("should find newest regular xcactivitylog");
    assert_eq!(found, newer);
}

#[test]
fn find_latest_xcactivitylog_keeps_to_the_requested_workspace() {
    use crate::plist_ext::{write_plist_with_format, PlistFormat};
    let td = tempfile::tempdir().unwrap();
    let dd_root = td.path().join("DerivedData");
    let repo_a = td.path().join("a");
    let repo_b = td.path().join("b");
    let mut logs = Vec::new();
    // `b` built last, so its log is the newest in the shared DerivedData folder.
    for (dir, repo) in [("A-111", &repo_a), ("B-222", &repo_b)] {
        fs::create_dir_all(repo).unwrap();
        let project = dd_root.join(dir);
        fs::create_dir_all(project.join("Logs/Build")).unwrap();
        let mut info = plist::Dictionary::new();
        info.insert(
            "WorkspacePath".into(),
            plist::Value::String(repo.join("App.xcodeproj").to_string_lossy().into()),
        );
        write_plist_with_format(&project.join("info.plist"), &info, PlistFormat::Xml).unwrap();
        let log = project.join("Logs/Build/build.xcactivitylog");
        fs::write(&log, b"SLF010#").unwrap();
        logs.push(log);
    }
    let no_plist = dd_root.join("C-333/Logs/Build");
    fs::create_dir_all(&no_plist).unwrap();
    fs::write(no_plist.join("z.xcactivitylog"), b"SLF010#").unwrap();

    let roots = [dd_root];
    assert_eq!(
        find_latest_xcactivitylog(&roots, Some(&repo_a)),
        Some(logs[0].clone())
    );
    assert_eq!(
        find_latest_xcactivitylog(&roots, Some(&repo_b)),
        Some(logs[1].clone())
    );
    assert_eq!(
        find_latest_xcactivitylog(&roots, Some(&td.path().join("c"))),
        None
    );
}

#[test]
fn parse_slow_typecheck_warnings_handles_cr_lf_and_repo_prefix() {
    let log = concat!(
            "/^repo/Sources/UI/CardView.swift:120:14: warning: instance method 'body' took 512ms to type-check (limit: 100ms)\r",
            "/^repo/Sources/UI/CardView.swift:120:14: warning: instance method 'body' took 512ms to type-check (limit: 100ms)\n",
            "Sources/Core/Math.swift:44: warning: expression took 125.5ms to type-check; consider breaking up the expression\n",
            "Sources/Core/Other.swift:10:5: warning: unused variable 'x'\n"
        );
    let parsed = parse_slow_typecheck_warnings(log);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].file, "Sources/UI/CardView.swift");
    assert_eq!(parsed[0].line, 120);
    assert_eq!(parsed[0].column, Some(14));
    assert!((parsed[0].duration_ms - 512.0).abs() < 0.1);
    assert_eq!(parsed[1].file, "Sources/Core/Math.swift");
    assert_eq!(parsed[1].line, 44);
    assert_eq!(parsed[1].column, None);
    assert!((parsed[1].duration_ms - 125.5).abs() < 0.1);
}

#[test]
fn critical_path_selects_longest_non_overlapping_chain_and_handles_extra_slf_fields() {
    let spans = vec![
        BuildTraceSpan {
            id: "a1".into(),
            name: "Compile A1.swift".into(),
            category: "compile-swift".into(),
            target: "CoreKit".into(),
            file: Some("Sources/CoreKit/A1.swift".into()),
            start_ms: 0.0,
            duration_ms: 1000.0,
            cached: false,
            lane: 0,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
        BuildTraceSpan {
            id: "a2".into(),
            name: "Link CoreKit".into(),
            category: "link".into(),
            target: "CoreKit".into(),
            file: None,
            start_ms: 1000.0,
            duration_ms: 400.0,
            cached: false,
            lane: 0,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
        BuildTraceSpan {
            id: "b1".into(),
            name: "Compile B1.swift".into(),
            category: "compile-swift".into(),
            target: "UIKitExt".into(),
            file: Some("Sources/UIKitExt/B1.swift".into()),
            start_ms: 0.0,
            duration_ms: 1200.0,
            cached: false,
            lane: 0,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
        BuildTraceSpan {
            id: "b2".into(),
            name: "Link UIKitExt".into(),
            category: "link".into(),
            target: "UIKitExt".into(),
            file: None,
            start_ms: 1200.0,
            duration_ms: 900.0,
            cached: false,
            lane: 0,
            max_rss_bytes: None,
            cpu_time_ms: None,
        },
    ];
    let report = finalize_build_trace_report(
        "direct",
        1_750_000_000,
        None,
        Some("App".into()),
        None,
        spans,
        Vec::new(),
        Vec::new(),
    );
    assert!((report.total_wall_ms - 2100.0).abs() < 0.1);
    assert!((report.critical_path_ms - 2100.0).abs() < 0.1);
    assert_eq!(report.critical_path_spans, vec!["b1", "b2"]);

    // Test SLF0 sibling resync when Xcode 15/26 appends extra unknown int + nil attachment tokens
    let base_cf = 760_000_000.0_f64;
    let mut s1 = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile One.swift",
        signature: "CompileSwift normal arm64 One.swift (in target 'App' from project 'App')",
        start_cf: base_cf,
        stop_cf: base_cf + 0.5,
        ..Default::default()
    });
    // Simulate extra version-specific trailing fields (unknown int + nil attachment)
    s1.push_str("42#-");
    let s2 = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile Two.swift",
        signature: "CompileSwift normal arm64 Two.swift (in target 'App' from project 'App')",
        start_cf: base_cf + 0.5,
        stop_cf: base_cf + 1.2,
        ..Default::default()
    });
    let children = format!("{s1}{s2}");
    let root = encode_section(&TestSection {
        declare_class: true,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
        title: "Build App",
        signature: "Build App",
        start_cf: base_cf,
        stop_cf: base_cf + 1.2,
        sub_sections_encoded: Some((2, &children)),
        ..Default::default()
    });
    let td = tempfile::tempdir().unwrap();
    let log_file = td.path().join("Build.xcactivitylog");
    fs::write(&log_file, gzip_bytes(format!("SLF013#{root}").as_bytes())).unwrap();
    let parsed = parse_xcactivitylog_file(&log_file).unwrap();
    assert_eq!(parsed.spans.len(), 2);
    assert_eq!(parsed.spans[0].name, "Compile One.swift");
    assert_eq!(parsed.spans[1].name, "Compile Two.swift");

    #[cfg(unix)]
    {
        let link = td.path().join("Link.xcactivitylog");
        std::os::unix::fs::symlink(&log_file, &link).unwrap();
        assert!(parse_xcactivitylog_file(&link).is_err());
    }
}

#[test]
fn typecheck_trailing_seconds_and_space_paths_parsed_cleanly() {
    assert_eq!(
        extract_typecheck_duration_ms("failed to type-check expression: took 1.5s"),
        Some(1500.0)
    );
    assert_eq!(
        extract_typecheck_duration_ms("expression took 250ms to type-check"),
        Some(250.0)
    );
    assert_eq!(
        extract_typecheck_duration_ms("expression took 2.25s to type-check"),
        Some(2250.0)
    );
    assert_eq!(
        extract_typecheck_duration_ms("expression took 2steps to type-check"),
        None
    );

    assert_eq!(
            extract_span_file(
                "Compile My View.swift",
                "CompileSwift normal arm64 /Users/dev/My App/Sources/My View.swift (in target 'App' from project 'App')",
                None,
            ),
            Some("/Users/dev/My App/Sources/My View.swift".to_string())
        );
    assert_eq!(
        extract_span_file(
            "CompileC",
            "CompileC /Derived/Foo.o /Users/dev/My App/Sources/My File.m normal arm64",
            None,
        ),
        Some("/Users/dev/My App/Sources/My File.m".to_string())
    );
    assert_eq!(
        extract_span_file(
            "Compile",
            "",
            Some("swiftc -I \"/Users/dev/Inc Dir\" -c \"/Users/dev/My App/Quoted View.swift\""),
        ),
        Some("/Users/dev/My App/Quoted View.swift".to_string())
    );
    assert_eq!(
        extract_span_file(
            "Compile",
            "",
            Some(r"clang -c /Users/dev/My\ App/Escaped\ File.m -o /tmp/a.o"),
        ),
        Some("/Users/dev/My App/Escaped File.m".to_string())
    );
    // Must not merge preceding `-I /opt/inc` into a relative filename `Foo.m`.
    assert_eq!(
        extract_span_file("Compile", "", Some("clang -I /opt/inc Foo.m")),
        Some("Foo.m".to_string())
    );
}

#[test]
fn parses_slf0_v13_data_attachments_task_metrics_and_diffs_traces() {
    let tm_json = r#"{"stime":1186844,"utime":1517073,"maxRSS":553385984,"wcStartTime":817049164393304,"wcDuration":3497428}"#;
    let slf_data = |s: &str| format!("{}*{s}", s.len());
    let build_stream = |compile_end: f64, rss_json: &str| {
        format!(
                "SLF013#{c_log}1@0#{dom_root}{t_root}{s_root}{t0}{t2}1(\
{c_sec}2@0#{dom_cmd}{t_c1}{s_c1}{t0}{t1}---0#0#0#--{cmd1}{uid}{res}{sig}\
1({c_att}3@{att_id}1#0#{tm}0#\
---0#0#0#-----",
                c_log = slf_class("IDECommandLineBuildLog"),
                dom_root = slf_str("Xcode.IDEActivityLogDomainType.BuildLog"),
                t_root = slf_str("Build Food Truck"),
                s_root = slf_str("Build Food Truck"),
                t0 = slf_double(817_049_160.0),
                t1 = slf_double(817_049_160.0 + compile_end),
                t2 = slf_double(817_049_160.0 + compile_end + 0.5),
                c_sec = slf_class("IDEActivityLogCommandInvocationSection"),
                dom_cmd = slf_str("com.apple.dt.IDE.BuildLogSection"),
                t_c1 = slf_str("Compile OrderRow.swift"),
                s_c1 = slf_str("CompileSwift normal arm64 App/OrderRow.swift (in target 'Food Truck' from project 'Food Truck')"),
                cmd1 = slf_str("swift-frontend -c App/OrderRow.swift"),
                uid = slf_str("u1"),
                res = slf_str("Succeeded"),
                sig = slf_str("sig1"),
                c_att = slf_class("IDEFoundation.IDEActivityLogSectionAttachment"),
                att_id = slf_str("com.apple.dt.ActivityLogSectionAttachment.TaskMetrics"),
                tm = slf_data(rss_json),
            )
    };

    let base_gz = gzip_bytes(build_stream(3.5, tm_json).as_bytes());
    let base =
        parse_xcactivitylog_bytes(&base_gz).expect("SLF0 v13 with b'*' TaskMetrics must parse");
    assert_eq!(base.peak_rss_bytes, Some(553_385_984));
    assert_eq!(base.top_memory_spans.len(), 1);
    assert!((base.top_memory_spans[0].cpu_time_ms.unwrap() - 2703.92).abs() < 0.1);
    let human = render_build_trace_human(&base);
    assert!(
        human.contains(
            "memory: largest single-task RSS 527.8 MiB (1 of 1 tasks report RSS; tasks run in parallel, so this is not the build's peak)"
        ),
        "human={human}"
    );
    assert!(!human.contains("peak RSS"), "human={human}");
    assert!(human.contains("Largest-RSS tasks:"), "human={human}");
    assert_eq!(base.rss_reported_spans, 1);
    // The root section of this fixture records no result string.
    assert_eq!(base.build_result, None);
    assert!(
        human.contains("| result: not in the log |"),
        "human={human}"
    );

    // xcodebuild closes the log with a record after the root section that carries the log's
    // UUID and its `localizedResultString` (as in Xcode 27 logs:
    // `0#--0#0#0#0#---36"<UUID>15"Build succeeded-1(...`).
    let root_tail = "---0#0#0#-----";
    let base_text = build_stream(3.5, tm_json);
    assert!(base_text.ends_with(root_tail));
    let with_result = |res: &str| {
        let (head, _) = base_text.split_at(base_text.len() - root_tail.len());
        let text = format!(
            "{head}{root_tail}0#--0#0#0#0#---{}{}-0(",
            slf_str("0A1B2C3D-4E5F-4061-8273-94A5B6C7D8E9"),
            slf_str(res)
        );
        parse_xcactivitylog_bytes(&gzip_bytes(text.as_bytes())).unwrap()
    };
    let failed = with_result("Build failed");
    assert_eq!(failed.build_result.as_deref(), Some("failed"));
    let failed_txt = render_build_trace_human(&failed);
    assert!(
        failed_txt.contains("| result: FAILED |")
            && failed_txt.contains("the build failed: times cover only the tasks that ran"),
        "{failed_txt}"
    );
    assert_eq!(
        with_result("Build succeeded").build_result.as_deref(),
        Some("succeeded")
    );
    assert_eq!(
        with_result("Build cancelled").build_result.as_deref(),
        Some("cancelled")
    );
    let ct = build_chrome_trace_value(&base);
    assert_eq!(ct["metadata"]["peak_rss_bytes"], json!(553_385_984u64));
    assert_eq!(
        ct["traceEvents"][0]["args"]["max_rss_bytes"],
        json!(553_385_984u64)
    );

    // Truncated b'*' data payload must fail closed.
    assert!(parse_xcactivitylog_bytes(b"SLF013#99*abc").is_err());

    let head_tm = r#"{"stime":500000,"utime":1000000,"maxRSS":419430400,"wcDuration":2000000}"#;
    let head_gz = gzip_bytes(build_stream(2.0, head_tm).as_bytes());
    let head = parse_xcactivitylog_bytes(&head_gz).unwrap();
    let diff = diff_build_traces(&base, &head);
    assert!(diff.wall_delta_ms < -1000.0);
    assert_eq!(
        diff.peak_rss_delta_bytes,
        Some(419_430_400i64 - 553_385_984i64)
    );
    let diff_txt = render_build_trace_diff_human(&diff, 5);
    assert!(
        diff_txt.contains("xcloom trace --diff"),
        "diff_txt={diff_txt}"
    );
    assert!(
        diff_txt.contains("largest task RSS:"),
        "diff_txt={diff_txt}"
    );
    assert!(diff_txt.contains("Food Truck"), "diff_txt={diff_txt}");
}

/// Xcode 26/27 log each Swift compile as a `SwiftCompile` task section holding one
/// sub-millisecond `Compile <file>` child, directly under the root (no target wrappers).
#[test]
fn swift_compile_task_with_bookkeeping_child_keeps_its_own_duration() {
    let base_cf = 800_000_000.0_f64;
    let step = "com.apple.dt.IDE.BuildLogSection";
    let bookkeeping = encode_section(&TestSection {
        section_type: 2,
        domain_type: step,
        title: "Compile Big View.swift",
        signature: "SwiftCompile normal arm64 /work/App/Big\\ View.swift (in target 'App' from project 'App')",
        start_cf: base_cf + 4.0,
        stop_cf: base_cf + 4.0003,
        text: Some("/work/App/Big View.swift:3:5: warning: expression took 250ms to type-check"),
        ..Default::default()
    });
    let compile = encode_section(&TestSection {
        section_type: 2,
        domain_type: step,
        title: "Compiling Big View.swift",
        signature: "SwiftCompile normal arm64 Compiling\\ Big\\ View.swift /work/App/Big\\ View.swift (in target 'App' from project 'App')",
        start_cf: base_cf,
        stop_cf: base_cf + 4.0,
        sub_sections_encoded: Some((1, &bookkeeping)),
        ..Default::default()
    });
    // Nothing runs between 4.0s and 6.0s; linking takes the last 0.5s.
    let link = encode_section(&TestSection {
        section_type: 2,
        domain_type: step,
        title: "Link App (arm64)",
        signature: "Ld /DD/App.app/App normal arm64 (in target 'App' from project 'App')",
        start_cf: base_cf + 6.0,
        stop_cf: base_cf + 6.5,
        ..Default::default()
    });
    let children = format!("{compile}{link}");
    let root = encode_section(&TestSection {
        declare_class: true,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
        title: "Building project App with scheme App",
        signature: "Building project App with scheme App",
        start_cf: base_cf,
        stop_cf: base_cf + 6.5,
        sub_sections_encoded: Some((2, &children)),
        ..Default::default()
    });
    let gz = gzip_bytes(format!("SLF011#{root}").as_bytes());
    let report = parse_xcactivitylog_bytes(&gz).unwrap();

    assert_eq!(report.spans.len(), 2, "{:?}", report.spans);
    let compile = &report.spans[0];
    assert_eq!(compile.name, "Compiling Big View.swift");
    assert!((compile.duration_ms - 4000.0).abs() < 1.0);
    assert_eq!(compile.target, "App");
    assert_eq!(compile.file.as_deref(), Some("/work/App/Big View.swift"));
    // The child's type-check warning still counts.
    assert_eq!(report.slow_typechecks.len(), 1);
    assert!((report.critical_path_ms - 4500.0).abs() < 1.0);
    assert!((report.total_wall_ms - 6500.0).abs() < 1.0);
    assert_eq!(report.uncovered_wall_ms, Some(2000.0));
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("2.00s has no task")));
    let human = render_build_trace_human(&report);
    assert!(human.contains("uncovered: 2.00s"), "{human}");
}

/// A whole-module or batch `SwiftCompile` task lists several files in its title. Its time goes
/// to the batch, never to the first file its signature names.
#[test]
fn batch_compile_task_is_attributed_to_the_batch_not_its_first_file() {
    let base_cf = 800_000_000.0_f64;
    let step = "com.apple.dt.IDE.BuildLogSection";
    let single = encode_section(&TestSection {
        section_type: 2,
        domain_type: step,
        title: "Compiling Big View.swift",
        signature: "SwiftCompile normal arm64 Compiling\\ Big\\ View.swift /work/App/Big\\ View.swift (in target 'App' from project 'App')",
        start_cf: base_cf,
        stop_cf: base_cf + 1.0,
        ..Default::default()
    });
    let report_for = |secs: f64| {
        let batch = encode_section(&TestSection {
            section_type: 2,
            domain_type: step,
            title: "Compiling Tokens.swift, HomeView.swift, Store.swift",
            signature: "SwiftCompile normal arm64 Compiling\\ Tokens.swift,\\ HomeView.swift,\\ Store.swift /work/App/Tokens.swift /work/App/HomeView.swift /work/App/Store.swift (in target 'App' from project 'App')",
            start_cf: base_cf,
            stop_cf: base_cf + secs,
            ..Default::default()
        });
        let children = format!("{batch}{single}");
        let root = encode_section(&TestSection {
            declare_class: true,
            domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
            title: "Building project App with scheme App",
            signature: "Building project App with scheme App",
            start_cf: base_cf,
            stop_cf: base_cf + secs,
            sub_sections_encoded: Some((2, &children)),
            ..Default::default()
        });
        parse_xcactivitylog_bytes(&gzip_bytes(format!("SLF011#{root}").as_bytes())).unwrap()
    };
    let report = report_for(3.0);
    let batch_span = report
        .spans
        .iter()
        .find(|s| s.name.starts_with("Compiling Tokens"))
        .unwrap();
    assert_eq!(batch_span.file, None);
    assert_eq!(batch_span.category, "compile-swift");
    let top = &report.slowest_files[0];
    assert_eq!(top.file, "App batch (3 files)");
    assert_eq!(
        top.batch_files,
        ["Tokens.swift", "HomeView.swift", "Store.swift"]
    );
    assert!((top.duration_ms - 3000.0).abs() < 1.0);
    // A single-file task keeps its file.
    assert_eq!(report.slowest_files[1].file, "/work/App/Big View.swift");
    assert!(report.slowest_files[1].batch_files.is_empty());
    let human = render_build_trace_human(&report);
    assert!(human.contains("| App batch (3 files)"), "{human}");
    assert!(!human.contains("/work/App/Tokens.swift"), "{human}");
    // Diffs compare the batch with the batch.
    let diff = diff_build_traces(&report, &report_for(5.0));
    assert_eq!(diff.file_deltas[0].file, "App batch (3 files)");
    assert!((diff.file_deltas[0].delta_ms - 2000.0).abs() < 1.0);
}

#[test]
fn extracts_driver_lines_and_reports_honest_per_target_coverage() {
    let base_cf = 750_000_000.0_f64;
    let swift_step = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile App.swift (arm64)",
        signature: "CompileSwift normal arm64 /work/App/App.swift (in target 'App' from project 'Demo')",
        start_cf: base_cf,
        stop_cf: base_cf + 0.5,
        command_detail: Some(concat!(
            "cd /work\r",
            "export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer\r",
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-frontend -frontend -c /work/App/App.swift -O -whole-module-optimization -swift-version 6 -target arm64-apple-ios17.0\r"
        )),
        ..Default::default()
    });
    let ld_step = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Link App (arm64)",
        signature: "Ld /work/Build/App.app/App normal (in target 'App' from project 'Demo')",
        start_cf: base_cf + 0.5,
        stop_cf: base_cf + 0.8,
        command_detail: Some("/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang -target arm64-apple-ios17.0 -Xlinker -dead_strip -o /work/Build/App.app/App"),
        ..Default::default()
    });
    // Target with no driver command_detail (e.g. cached/skipped) must appear in targets_seen
    // but NOT in targets_with_driver_lines.
    let cached_target = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.target.product-type.framework",
        title: "Build target CoreKit of project Demo",
        signature: "Build target CoreKit",
        start_cf: base_cf,
        stop_cf: base_cf + 0.1,
        cached: true,
        ..Default::default()
    });
    let children = format!("{swift_step}{ld_step}{cached_target}");
    let root = encode_section(&TestSection {
        declare_class: true,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
        title: "Building project Demo with scheme App",
        signature: "Building project Demo with scheme App",
        start_cf: base_cf,
        stop_cf: base_cf + 1.0,
        sub_sections_encoded: Some((3, &children)),
        ..Default::default()
    });
    let gz = gzip_bytes(format!("SLF011#{root}").as_bytes());
    let summary = extract_xcactivitylog_driver_lines_bytes(&gz).unwrap();
    assert_eq!(summary.scheme.as_deref(), Some("App"));
    assert_eq!(summary.targets_seen, vec!["App", "CoreKit"]);
    assert_eq!(summary.targets_with_driver_lines, vec!["App"]);
    assert_eq!(summary.driver_line_counts_by_target.get("App"), Some(&2));
    assert!(!summary.driver_line_counts_by_target.contains_key("CoreKit"));
    assert_eq!(summary.driver_lines.len(), 2);
    assert_eq!(summary.driver_lines[0].tool, "swift-frontend");
    assert!(summary.driver_lines[0].flags.iter().any(|f| f == "-O"));
    assert!(summary.driver_lines[0]
        .flags
        .iter()
        .any(|f| f == "-swift-version 6"));
    assert_eq!(summary.driver_lines[1].tool, "clang");
    assert!(summary.driver_lines[1]
        .flags
        .iter()
        .any(|f| f == "-Xlinker -dead_strip"));
}

#[test]
fn recognizes_driver_lines_under_xcode_paths_with_spaces() {
    let base_cf = 750_000_100.0_f64;
    let step_unquoted = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile Unquoted.swift (arm64)",
        signature: "CompileSwift normal arm64 /work/App/Unquoted.swift (in target 'App' from project 'Demo')",
        start_cf: base_cf,
        stop_cf: base_cf + 0.2,
        command_detail: Some("/Applications/Xcode 27.2.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-frontend -frontend -c /work/App/Unquoted.swift -O -swift-version 6"),
        ..Default::default()
    });
    let step_escaped = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile Escaped.m (arm64)",
        signature: "CompileC /work/App/Escaped.m normal arm64 (in target 'App' from project 'Demo')",
        start_cf: base_cf + 0.2,
        stop_cf: base_cf + 0.4,
        command_detail: Some("/Applications/Xcode\\ 27.2.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang -target arm64-apple-ios17.0 -fobjc-arc -c /work/App/Escaped.m"),
        ..Default::default()
    });
    let step_quoted = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Link Quoted (arm64)",
        signature: "Ld /work/Build/App normal (in target 'App' from project 'Demo')",
        start_cf: base_cf + 0.4,
        stop_cf: base_cf + 0.6,
        command_detail: Some("\"/Applications/Xcode 27.2 Beta.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/ld\" -arch arm64 -dead_strip"),
        ..Default::default()
    });
    let children = format!("{step_unquoted}{step_escaped}{step_quoted}");
    let root = encode_section(&TestSection {
        declare_class: true,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
        title: "Building project Demo with scheme App",
        signature: "Building project Demo with scheme App",
        start_cf: base_cf,
        stop_cf: base_cf + 0.6,
        sub_sections_encoded: Some((3, &children)),
        ..Default::default()
    });
    let gz = gzip_bytes(format!("SLF011#{root}").as_bytes());
    let summary = extract_xcactivitylog_driver_lines_bytes(&gz).unwrap();
    assert_eq!(summary.targets_with_driver_lines, vec!["App"]);
    assert_eq!(summary.driver_lines.len(), 3);
    assert_eq!(summary.driver_lines[0].tool, "swift-frontend");
    assert!(summary.driver_lines[0].flags.iter().any(|f| f == "-O"));
    assert_eq!(summary.driver_lines[1].tool, "clang");
    assert!(summary.driver_lines[1]
        .flags
        .iter()
        .any(|f| f == "-fobjc-arc"));
    assert_eq!(summary.driver_lines[2].tool, "ld");
    assert!(summary.driver_lines[2]
        .flags
        .iter()
        .any(|f| f == "-dead_strip"));
}

#[test]
fn driver_tool_parser_never_swallows_dot_app_output_arguments_and_handles_utf8() {
    let base_cf = 750_000_200.0_f64;
    let step_ld = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Ld App (arm64)",
        signature: "Ld /work/Build/App.app/App normal (in target 'App' from project 'Demo')",
        start_cf: base_cf,
        stop_cf: base_cf + 0.1,
        command_detail: Some("/usr/bin/ld -o /work/Build/App.app/App -dead_strip"),
        ..Default::default()
    });
    let step_ibtool = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "CompileXIB Main.xib",
        signature: "CompileXIB Main.xib (in target 'App' from project 'Demo')",
        start_cf: base_cf + 0.1,
        stop_cf: base_cf + 0.2,
        command_detail: Some("/usr/bin/ibtool --compile /work/Build/App.app/Main.nib Main.xib"),
        ..Default::default()
    });
    let step_swiftc = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile a.swift",
        signature: "CompileSwift normal arm64 a.swift (in target 'App' from project 'Demo')",
        start_cf: base_cf + 0.2,
        stop_cf: base_cf + 0.3,
        command_detail: Some(
            "/Library/Developer/Toolchains/x.xctoolchain/usr/bin/swiftc -c a.swift -o /b/App.app/App",
        ),
        ..Default::default()
    });
    let step_utf8 = encode_section(&TestSection {
        section_type: 1,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildStep",
        title: "Compile utf8.m",
        signature: "CompileC utf8.m normal arm64 (in target 'App' from project 'Demo')",
        start_cf: base_cf + 0.3,
        stop_cf: base_cf + 0.4,
        command_detail: Some(
            "\"/Applications/Xcode 日本語.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang\" -fobjc-arc -c utf8.m",
        ),
        ..Default::default()
    });
    let children = format!("{step_ld}{step_ibtool}{step_swiftc}{step_utf8}");
    let root = encode_section(&TestSection {
        declare_class: true,
        domain_type: "Xcode.IDEActivityLogDomainType.BuildLog",
        title: "Building project Demo with scheme App",
        signature: "Building project Demo with scheme App",
        start_cf: base_cf,
        stop_cf: base_cf + 0.4,
        sub_sections_encoded: Some((4, &children)),
        ..Default::default()
    });
    let gz = gzip_bytes(format!("SLF011#{root}").as_bytes());
    let summary = extract_xcactivitylog_driver_lines_bytes(&gz).unwrap();
    assert_eq!(summary.driver_lines.len(), 4);

    assert_eq!(summary.driver_lines[0].tool, "ld");
    assert!(summary.driver_lines[0]
        .flags
        .iter()
        .any(|f| f == "-dead_strip"));
    assert!(summary.driver_lines[0].flags.iter().any(|f| f == "-o"));

    assert_eq!(summary.driver_lines[1].tool, "ibtool");
    assert!(summary.driver_lines[1]
        .flags
        .iter()
        .any(|f| f == "--compile"));

    assert_eq!(summary.driver_lines[2].tool, "swiftc");
    assert!(summary.driver_lines[2].flags.iter().any(|f| f == "-c"));
    assert!(summary.driver_lines[2].flags.iter().any(|f| f == "-o"));

    assert_eq!(summary.driver_lines[3].tool, "clang");
    assert!(summary.driver_lines[3]
        .flags
        .iter()
        .any(|f| f == "-fobjc-arc"));
}
