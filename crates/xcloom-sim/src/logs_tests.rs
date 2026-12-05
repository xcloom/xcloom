use super::*;
use serde_json::json;

fn make_ndjson_fixture() -> String {
    let lines = [
        "Filtering the log data using \"process == \\\"ShopCart\\\"\"".to_string(),
        json!({
            "eventType": "activityCreateEvent",
            "timestamp": "2026-11-22 10:14:00.001000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "eventMessage": "Activity created"
        })
        .to_string(),
        // App subsystem Default log
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:01.102345+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.acme.shopcart",
            "category": "net",
            "messageType": "Default",
            "eventMessage": "GET /v1/orders -> 200 (42ms)"
        })
        .to_string(),
        // Apple UIKit Info noise -> should be folded
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:01.150000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.apple.UIKit",
            "category": "Layout",
            "messageType": "Info",
            "eventMessage": "Updating layout pass for window 0x1023"
        })
        .to_string(),
        // Apple CoreAnalytics Default noise -> should be folded
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:01.200000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.apple.CoreAnalytics",
            "category": "client",
            "messageType": "Default",
            "eventMessage": "Dropping event com.apple.uikit.scroll"
        })
        .to_string(),
        // Apple CFNetwork Error -> MUST be preserved even when hide_apple_noise=true!
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:01.350000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.apple.CFNetwork",
            "category": "Connection",
            "messageType": "Error",
            "eventMessage": "Task <4> finished with error [-1009] The Internet connection appears to be offline."
        })
        .to_string(),
        // Repeated app error (3x consecutively) -> collapsed into repeat_count=3
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:02.005000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.acme.shopcart",
            "category": "cart",
            "messageType": "Error",
            "eventMessage": "Missing item price for sku=SKU-99"
        })
        .to_string(),
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:02.006000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.acme.shopcart",
            "category": "cart",
            "messageType": "Error",
            "eventMessage": "Missing item price for sku=SKU-99"
        })
        .to_string(),
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:02.007000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.acme.shopcart",
            "category": "cart",
            "messageType": "Error",
            "eventMessage": "Missing item price for sku=SKU-99"
        })
        .to_string(),
        // Plain Swift print() / NSLog() with empty subsystem -> ALWAYS preserved!
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:02.310000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "",
            "category": "",
            "messageType": "Fault",
            "eventMessage": "Fatal error: Unexpectedly found nil while unwrapping an Optional value"
        })
        .to_string(),
        // Apple runningboard sub-subsystem noise
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:02.400000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 4821,
            "subsystem": "com.apple.runningboard.assertions",
            "category": "process",
            "messageType": "Default",
            "eventMessage": "Acquiring assertion for ShopCart"
        })
        .to_string(),
    ];
    lines.join("\n")
}

#[test]
fn folds_apple_noise_preserves_errors_and_collapses_repeats() {
    let fixture = make_ndjson_fixture();
    let opts = LogFilterOptions {
        process_name: Some("ShopCart".to_string()),
        min_level: LogLevel::Info,
        hide_apple_noise: true,
        raw: false,
        dedupe_repeats: true,
        ..Default::default()
    };

    let res = parse_and_filter_unified_logs(&fixture, &opts);
    assert_eq!(res.total_parsed, 9);
    assert_eq!(res.malformed_lines, 0);
    assert_eq!(
        res.suppressed_noise_count, 3,
        "UIKit Info + CoreAnalytics Default + runningboard Default should be folded"
    );
    assert_eq!(res.collapsed_repeat_count, 2);
    assert_eq!(res.entries.len(), 4);

    assert_eq!(res.entries[0].entry.level, LogLevel::Default);
    assert_eq!(res.entries[0].entry.message, "GET /v1/orders -> 200 (42ms)");

    // CFNetwork Error was preserved despite Apple subsystem!
    assert_eq!(res.entries[1].entry.level, LogLevel::Error);
    assert_eq!(res.entries[1].entry.subsystem, "com.apple.CFNetwork");

    // Consecutive duplicates collapsed to repeat_count=3
    assert_eq!(
        res.entries[2].entry.message,
        "Missing item price for sku=SKU-99"
    );
    assert_eq!(res.entries[2].repeat_count, 3);

    // Empty-subsystem Fault preserved
    assert_eq!(res.entries[3].entry.level, LogLevel::Fault);
    assert!(res.entries[3].entry.subsystem.is_empty());

    let rendered = render_logs_human(
        &res,
        Some("CRASH: ShopCart [EXC_BREAKPOINT/SIGTRAP] Swift force-unwrap or fatalError at OrderRow.swift:42 (closure #1 in OrderRow.body.getter)"),
    );
    let expected_rendered = "\
10:14:01.102 [LOG] ShopCart (com.acme.shopcart/net)           GET /v1/orders -> 200 (42ms)
10:14:01.350 [ERR] ShopCart (com.apple.CFNetwork/Connection)  Task <4> finished with error [-1009] The Internet connection appears to be offline.
10:14:02.005 [ERR] ShopCart (com.acme.shopcart/cart)          Missing item price for sku=SKU-99 (repeated 3x)
10:14:02.310 [FLT] ShopCart                                   Fatal error: Unexpectedly found nil while unwrapping an Optional value

CRASH: ShopCart [EXC_BREAKPOINT/SIGTRAP] Swift force-unwrap or fatalError at OrderRow.swift:42 (closure #1 in OrderRow.body.getter)
[filtered 3 Apple framework lines; collapsed 2 duplicate lines; pass --raw to show all]
";
    assert_eq!(rendered, expected_rendered);
}

#[test]
fn raw_mode_disables_noise_folding_and_repeat_collapsing() {
    let fixture = make_ndjson_fixture();
    let opts = LogFilterOptions {
        process_name: Some("ShopCart".to_string()),
        min_level: LogLevel::Debug,
        hide_apple_noise: true,
        raw: true,
        dedupe_repeats: true,
        ..Default::default()
    };

    let res = parse_and_filter_unified_logs(&fixture, &opts);
    assert_eq!(res.suppressed_noise_count, 0);
    assert_eq!(res.collapsed_repeat_count, 0);
    assert_eq!(res.entries.len(), 9);
}

#[test]
fn explicit_subsystem_filter_keeps_requested_apple_subsystem() {
    let fixture = make_ndjson_fixture();
    let opts = LogFilterOptions {
        min_level: LogLevel::Debug,
        subsystems: vec!["com.apple.UIKit".to_string()],
        hide_apple_noise: true,
        ..Default::default()
    };

    let res = parse_and_filter_unified_logs(&fixture, &opts);
    assert_eq!(res.entries.len(), 1);
    assert_eq!(res.entries[0].entry.subsystem, "com.apple.UIKit");
    assert_eq!(res.suppressed_noise_count, 0);
}

#[test]
fn validates_udid_since_spec_and_escapes_predicates() {
    let valid_udid = "dead0000-1111-4000-8000-000000000001";
    let opts = LogFilterOptions {
        bundle_id: Some("com.acme.shopcart".to_string()),
        process_name: Some("Shop\"Cart\\App".to_string()),
        since_spec: "30s".to_string(),
        min_level: LogLevel::Debug,
        subsystems: vec!["com.acme.shopcart.net".to_string()],
        ..Default::default()
    };

    let args = build_sim_log_args(valid_udid, &opts).unwrap();
    assert_eq!(args[0], "simctl");
    assert_eq!(args[1], "spawn");
    assert_eq!(args[2], "DEAD0000-1111-4000-8000-000000000001");
    assert!(args.contains(&"--info".to_string()));
    assert!(args.contains(&"--debug".to_string()));
    assert!(args.contains(&"--last".to_string()));
    assert!(args.contains(&"30s".to_string()));
    let pred_idx = args.iter().position(|a| a == "--predicate").unwrap();
    let pred = &args[pred_idx + 1];
    assert!(
        pred.contains(r#"process == "Shop\"Cart\\App""#),
        "predicate quotes/backslashes must be escaped: {pred}"
    );
    assert!(pred.contains(r#"subsystem BEGINSWITH "com.acme.shopcart.net""#));

    // Stream args work too
    let stream_args = build_sim_log_stream_args(valid_udid, &opts).unwrap();
    assert!(stream_args.contains(&"stream".to_string()));
    assert!(stream_args.contains(&"--level".to_string()));
    assert!(stream_args.contains(&"debug".to_string()));

    // Reject bad UDIDs (leading '-', 'booted', empty)
    for bad_udid in ["", "booted", "-malicious", "--help", "iPhone 16"] {
        assert!(build_sim_log_args(bad_udid, &opts).is_err());
    }

    // Reject bad since specs
    for bad_since in ["", "0s", "-5m", "5x", "abc", "400d"] {
        assert!(
            validate_since_spec(bad_since).is_err(),
            "expected err for {bad_since}"
        );
    }
    for good_since in ["1s", "30s", "5m", "2h", "7d", " 15M "] {
        assert!(
            validate_since_spec(good_since).is_ok(),
            "expected ok for {good_since}"
        );
    }

    // Reject control chars in predicate
    assert!(escape_predicate_string("ShopCart\nOR true").is_err());
}

#[test]
fn log_level_ordering_and_cli_parsing() {
    assert!(LogLevel::Debug < LogLevel::Info);
    assert!(LogLevel::Info < LogLevel::Default);
    assert!(LogLevel::Default < LogLevel::Error);
    assert!(LogLevel::Error < LogLevel::Fault);

    assert_eq!(LogLevel::parse("DEBUG").unwrap(), LogLevel::Debug);
    assert_eq!(LogLevel::parse("inf").unwrap(), LogLevel::Info);
    assert_eq!(LogLevel::parse("default").unwrap(), LogLevel::Default);
    assert_eq!(LogLevel::parse("err").unwrap(), LogLevel::Error);
    assert_eq!(LogLevel::parse("Fault").unwrap(), LogLevel::Fault);
    assert!(LogLevel::parse("verbose").is_err());
}

#[test]
fn handles_malformed_lines_max_lines_truncation_bundle_filter_and_udid_guard() {
    let ndjson = [
        "{not valid json",
        &json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:15:00.001000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 100,
            "subsystem": "com.acme.shopcart.auth",
            "category": "login",
            "messageType": "Default",
            "eventMessage": "line-1"
        })
        .to_string(),
        &json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:15:00.002000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 100,
            "subsystem": "com.acme.shopcart.auth",
            "category": "login",
            "messageType": "Default",
            "eventMessage": "line-2"
        })
        .to_string(),
        &json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:15:00.003000+0000",
            "processImagePath": "/App/ShopCart.app/ShopCart",
            "processID": 100,
            "subsystem": "com.acme.shopcart.auth",
            "category": "login",
            "messageType": "Default",
            "eventMessage": "line-3"
        })
        .to_string(),
        &json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:15:00.004000+0000",
            "processImagePath": "/App/OtherApp.app/OtherApp",
            "processID": 200,
            "subsystem": "com.other.app",
            "category": "ui",
            "messageType": "Error",
            "eventMessage": "unrelated app error"
        })
        .to_string(),
    ]
    .join("\n");

    let opts = LogFilterOptions {
        bundle_id: Some("com.acme.shopcart".to_string()),
        max_lines: 2,
        ..Default::default()
    };
    let res = parse_and_filter_unified_logs(&ndjson, &opts);
    assert_eq!(res.malformed_lines, 1);
    assert_eq!(res.suppressed_filter_count, 1);
    assert_eq!(res.truncated_count, 1);
    assert_eq!(res.entries.len(), 2);
    assert_eq!(res.entries[0].entry.message, "line-2");
    assert_eq!(res.entries[1].entry.message, "line-3");

    let rendered = render_logs_human(&res, None);
    assert!(rendered.contains("showing last 2 lines (1 older omitted)"));
    assert!(rendered.contains("1 malformed lines skipped"));

    // Snapshot runner rejects implicit/invalid UDIDs before invoking xcrun
    let err = fetch_sim_logs_snapshot("booted", &opts, None).unwrap_err();
    assert!(format!("{err:#}").contains("explicit simulator UUID"));
}

#[test]
fn format_compact_timestamp_handles_space_utc_pst_and_iso8601_formats() {
    assert_eq!(
        format_compact_timestamp("2026-11-22 10:14:01.102345+0000"),
        "10:14:01.102"
    );
    assert_eq!(
        format_compact_timestamp("2026-11-22 10:14:01.102345 UTC"),
        "10:14:01.102"
    );
    assert_eq!(
        format_compact_timestamp("2026-11-22 09:05:07.8 PST"),
        "09:05:07.800"
    );
    assert_eq!(
        format_compact_timestamp("2026-11-22T10:14:01.102345Z"),
        "10:14:01.102"
    );
    assert_eq!(
        format_compact_timestamp("2026-11-22T10:14:01.102345 UTC"),
        "10:14:01.102"
    );
    assert_eq!(format_compact_timestamp(""), "--:--:--.---");
}

#[test]
fn bundle_filter_uses_the_resolved_executable_when_the_bundle_id_does_not_end_in_it() {
    let line = |exe: &str, msg: &str| {
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:15:00.004000+0000",
            "processImagePath": format!("/App/{exe}.app/{exe}"),
            "processID": 300,
            "messageType": "Default",
            "eventMessage": msg
        })
        .to_string()
    };
    let ndjson = [line("Sample", "from-sample"), line("ios", "from-ios")].join("\n");

    let guessed = LogFilterOptions {
        bundle_id: Some("com.example.sample.ios".to_string()),
        ..Default::default()
    };
    assert_eq!(guessed.bundle_process_name(), Some("ios"));
    let res = parse_and_filter_unified_logs(&ndjson, &guessed);
    assert_eq!(res.entries.len(), 1);
    assert_eq!(res.entries[0].entry.message, "from-ios");

    let resolved = LogFilterOptions {
        bundle_executable: Some("Sample".to_string()),
        ..guessed
    };
    assert_eq!(resolved.bundle_process_name(), Some("Sample"));
    let res = parse_and_filter_unified_logs(&ndjson, &resolved);
    assert_eq!(res.entries.len(), 1);
    assert_eq!(res.entries[0].entry.message, "from-sample");
    let pred = build_sim_log_predicate(&resolved).unwrap().unwrap();
    assert_eq!(
        pred,
        r#"(subsystem BEGINSWITH "com.example.sample.ios" OR process == "Sample")"#
    );
}

#[test]
fn bundle_scope_folds_apple_frameworks_in_app_process_but_keeps_errors_and_app_lines() {
    let line = |subsystem: &str, level: &str, msg: &str| {
        json!({
            "eventType": "logEvent",
            "timestamp": "2026-11-22 10:14:01.102345+0000",
            "process": "Sample",
            "processID": 77,
            "subsystem": subsystem,
            "category": "c",
            "messageType": level,
            "eventMessage": msg,
        })
        .to_string()
    };
    let fixture = [
        line("com.apple.coreaudio", "Default", "audio route chatter"),
        line("com.apple.PlugInKit", "Default", "plugin discovery chatter"),
        line("com.apple.KeyboardArbiter", "Default", "keyboard chatter"),
        line("com.apple.coreaudio", "Error", "audio unit failed to start"),
        line("com.example.sample", "Default", "app own subsystem line"),
        line("com.thirdparty.sdk", "Default", "third-party sdk line"),
        line("", "Default", "print output"),
    ]
    .join("\n");
    let scoped = LogFilterOptions {
        bundle_id: Some("com.example.sample".to_string()),
        bundle_executable: Some("Sample".to_string()),
        ..Default::default()
    };
    let res = parse_and_filter_unified_logs(&fixture, &scoped);
    let kept: Vec<&str> = res
        .entries
        .iter()
        .map(|e| e.entry.message.as_str())
        .collect();
    assert_eq!(
        kept,
        vec![
            "audio unit failed to start",
            "app own subsystem line",
            "third-party sdk line",
            "print output",
        ]
    );
    assert_eq!(res.suppressed_noise_count, 3);

    // An explicitly requested Apple subsystem and --raw still show its lines.
    let requested = LogFilterOptions {
        subsystems: vec!["com.apple.coreaudio".to_string()],
        ..scoped.clone()
    };
    let res = parse_and_filter_unified_logs(&fixture, &requested);
    assert_eq!(res.entries.len(), 2, "{:?}", res.entries);
    let raw = LogFilterOptions {
        raw: true,
        dedupe_repeats: false,
        ..scoped.clone()
    };
    assert_eq!(
        parse_and_filter_unified_logs(&fixture, &raw).entries.len(),
        7
    );

    // An Apple app's own com.apple subsystem is its output, not framework chatter.
    let apple_app = LogFilterOptions {
        bundle_id: Some("com.apple.coreaudio".to_string()),
        ..scoped.clone()
    };
    let res = parse_and_filter_unified_logs(&fixture, &apple_app);
    assert!(res
        .entries
        .iter()
        .any(|e| e.entry.message == "audio route chatter"));

    // Without an app scope the whole-simulator view folds only the fixed noise list.
    let res = parse_and_filter_unified_logs(&fixture, &LogFilterOptions::default());
    assert_eq!(res.suppressed_noise_count, 0);
}

#[test]
fn read_cap_keeps_newest_lines_and_counts_dropped() {
    let input: String = (0..100).map(|i| format!("line-{i:03}\n")).collect();
    // Each line is 9 bytes; a 50-byte cap cuts mid-line, so 5 whole lines remain.
    let (kept, dropped) = read_newest_lines_bounded(input.as_bytes(), 50);
    let kept = String::from_utf8(kept).unwrap();
    assert_eq!(kept, "line-095\nline-096\nline-097\nline-098\nline-099\n");
    assert_eq!(dropped, 95);
    // A cut on a line boundary keeps that line; input under the cap is untouched.
    let (kept, dropped) = read_newest_lines_bounded(input.as_bytes(), 45);
    assert_eq!((kept.len(), dropped), (45, 95));
    let (kept, dropped) = read_newest_lines_bounded(input.as_bytes(), 4096);
    assert_eq!((kept.len(), dropped), (900, 0));

    // The summary record `log show` prints last is not a log entry.
    assert!(parse_unified_log_ndjson_line(r#"{"count":341548,"finished":1}"#).is_none());

    let mut res = parse_and_filter_unified_logs("", &LogFilterOptions::default());
    res.read_cap_dropped_lines = 95;
    assert!(render_logs_human(&res, None).contains("95 older lines dropped before filtering"));
}
