use super::*;
use crate::term_style::TermEnv;
use serde_json::json;
use std::path::Path;

const PIPE: TermEnv = TermEnv {
    is_tty: false,
    no_color: false,
    dumb: false,
    ci: false,
};
const TTY: TermEnv = TermEnv {
    is_tty: true,
    ..PIPE
};

/// Shape of a real `build --local --json` result from the Direct Engine (fields the summary
/// reads, values from a bench-showcase run).
fn direct_ok() -> Value {
    json!({
        "build_id": "local_direct",
        "execution": "local",
        "status": "succeeded",
        "engine": "direct",
        "mode": "build",
        "scheme": "BenchShowcase",
        "configuration": "Debug",
        "platform": "ios-simulator",
        "total_seconds": 1.62,
        "cache_hits": 2,
        "cache_misses": 3,
        "cas_entries_reused": 4,
        "cas_hits_with_cost": 4,
        "cas_saved_recompute_ms": 7_840,
        "app_path": "/Users/dev/.cache/xcloom/derived-data/showcase-7bea7145/direct-build/Products/Debug-iphonesimulator/BenchShowcase.app",
    })
}

#[test]
fn local_success_summary_names_scheme_config_engine_cache_saving_app_and_next_step() {
    let out = format_local_build_summary(
        &direct_ok(),
        PIPE,
        Some(Path::new("/Users/dev")),
        Some("xcloom run"),
    );
    assert_eq!(
        out,
        "✓ Built BenchShowcase (Debug) in 1.6s · direct · 2 of 5 compile steps from cache · saved 7.8s\n  app   ~/.cache/xcloom/derived-data/showcase-7bea7145/direct-build/Products/Debug-iphonesimulator/BenchShowcase.app\n  next  xcloom run"
    );
    assert!(
        !out.contains("local_direct"),
        "internal build id stays in --json"
    );
    assert!(!out.contains('\x1b'), "no escape codes in a pipe");
}

#[test]
fn saving_is_shown_only_when_measured_and_at_least_half_a_second() {
    for (saved, shown) in [
        (json!(499), false),
        (json!(500), true),
        (json!(0), false),
        (Value::Null, false),
    ] {
        let mut b = direct_ok();
        b["cas_saved_recompute_ms"] = saved.clone();
        let head = format_local_build_summary(&b, PIPE, None, None);
        assert_eq!(head.contains("saved"), shown, "{saved}: {head}");
    }
    let mut b = direct_ok();
    b["cas_saved_recompute_ms"] = json!(500);
    assert!(format_local_build_summary(&b, PIPE, None, None).contains(" · saved 0.5s"));
}

/// When some reused entries carry no recorded cost (pulled from a remote cache, written by an
/// older version), the sum covers only part of the reuse and reads as a lower bound.
#[test]
fn saving_reads_as_a_lower_bound_unless_every_reused_entry_was_measured() {
    let head = |reused: Value, with_cost: Value| {
        let mut b = direct_ok();
        b["cas_entries_reused"] = reused;
        b["cas_hits_with_cost"] = with_cost;
        format_local_build_summary(&b, PIPE, None, None)
    };
    assert!(head(json!(4), json!(4)).contains(" · saved 7.8s"));
    assert!(head(json!(5), json!(2)).contains(" · saved ≥7.8s"));
    assert!(head(Value::Null, json!(2)).contains(" · saved ≥7.8s"));
    assert!(head(json!(5), Value::Null).contains(" · saved ≥7.8s"));
}

#[test]
fn xcodebuild_engine_summary_and_fallback_reason() {
    let b = json!({
        "build_id": "local_202612030341Z",
        "execution": "local",
        "status": "succeeded",
        "engine": "xcodebuild",
        "engine_fallback_reason": "target uses a Run Script phase",
        "mode": "build",
        "scheme": "BenchShowcase",
        "configuration": "Debug",
        "total_seconds": 13.05,
        "cache_hits": 0,
        "cache_misses": 142,
        "app_path": "/dd/Build/Products/Debug-iphonesimulator/BenchShowcase.app",
    });
    let out = format_local_build_summary(&b, PIPE, Some(Path::new("/Users/dev")), None);
    assert_eq!(
        out,
        "✓ Built BenchShowcase (Debug) in 13.1s · xcodebuild · 0 of 142 compile steps from cache\n  fell back to xcodebuild: target uses a Run Script phase\n  app   /dd/Build/Products/Debug-iphonesimulator/BenchShowcase.app"
    );
    assert!(!out.contains("local_2026"));
}

#[test]
fn failure_summary_uses_the_same_style_without_app_or_next_step() {
    let b = json!({
        "build_id": "local_direct",
        "execution": "local",
        "status": "failed",
        "engine": "direct",
        "scheme": "BenchShowcase",
        "configuration": "Debug",
        "total_seconds": 1.76,
        "cache_hits": 4,
        "cache_misses": 1,
        "cas_saved_recompute_ms": 3_000,
        "app_path": "/x/BenchShowcase.app",
    });
    let out = format_local_build_summary(&b, PIPE, None, Some("xcloom run"));
    assert_eq!(
        out,
        "✗ Build failed: BenchShowcase (Debug) after 1.8s · direct"
    );
}

#[test]
fn summary_mark_is_colored_only_on_a_color_terminal() {
    let colored = format_local_build_summary(&direct_ok(), TTY, None, None);
    assert!(
        colored.starts_with("\x1b[32m✓\x1b[0m Built BenchShowcase"),
        "{colored}"
    );
    for env in [
        PIPE,
        TermEnv {
            no_color: true,
            ..TTY
        },
        TermEnv { dumb: true, ..TTY },
    ] {
        let plain = format_local_build_summary(&direct_ok(), env, None, None);
        assert!(!plain.contains('\x1b'), "{env:?}: {plain}");
        assert!(plain.starts_with("✓ Built"), "{env:?}: {plain}");
    }
}

#[test]
fn next_step_matches_the_platform_built_for() {
    assert_eq!(
        local_build_next_step("ios-simulator", "").as_deref(),
        Some("xcloom run")
    );
    assert_eq!(
        local_build_next_step("macos", " --repo apps/Mac").as_deref(),
        Some("xcloom run --device macos --repo apps/Mac")
    );
    assert_eq!(
        local_build_next_step("ios", "").as_deref(),
        Some("xcloom run --device physical")
    );
    assert_eq!(local_build_next_step("watchos-simulator", ""), None);
}

#[test]
fn summary_names_the_cache_unit_instead_of_a_bare_fraction() {
    let out = format_local_build_summary(&direct_ok(), PIPE, None, None);
    assert!(out.contains(" · 2 of 5 compile steps from cache"), "{out}");
    assert!(!out.contains("cache 2/5"), "{out}");
    let mut none = direct_ok();
    none["cache_hits"] = json!(0);
    none["cache_misses"] = json!(0);
    assert!(!format_local_build_summary(&none, PIPE, None, None).contains("from cache"));
}

#[test]
fn swiftpm_executable_product_is_labelled_bin_not_app() {
    // Real `build --local --json` fields for `swift package init --type executable` (Hello).
    let b = json!({
        "status": "succeeded",
        "engine": "direct",
        "scheme": "Hello",
        "configuration": "Debug",
        "platform": "macos",
        "total_seconds": 0.21,
        "cache_hits": 0,
        "cache_misses": 2,
        "app_path": "/Users/dev/.cache/xcloom/derived-data/spm-268241ee/direct-build/Products/Debug/Hello",
    });
    assert_eq!(
        format_local_build_summary(&b, PIPE, Some(Path::new("/Users/dev")), Some("xcloom run --device macos")),
        "✓ Built Hello (Debug) in 0.2s · direct · 0 of 2 compile steps from cache\n  bin   ~/.cache/xcloom/derived-data/spm-268241ee/direct-build/Products/Debug/Hello\n  next  xcloom run --device macos"
    );
}

#[test]
fn product_label_is_app_only_for_app_bundles() {
    for (path, label) in [
        ("/p/Debug-iphonesimulator/BenchShowcase.app", "app"),
        ("/p/Debug/Mac.app/", "app"),
        ("/p/Debug/Weird.APP", "app"),
        ("/p/Debug/Hello", "bin"),
        ("/p/Debug/hello-tool", "bin"),
        ("/p/Debug/app", "bin"),
    ] {
        assert_eq!(product_label(path), label, "{path}");
    }
}

/// A-2: each Direct fallback is one line naming its category, target and reason (first line,
/// capped); a report without `fallbacks` still names its delegated targets.
#[test]
fn local_summary_lists_direct_fallbacks() {
    let mut b = direct_ok();
    b["delegated_targets"] = json!(["LegacyKit"]);
    b["fallbacks"] = json!([
        {"target": "LegacyKit", "category": "delegated_target", "reason": "built with xcodebuild: [build-rule] Sources/x.y"},
        {"target": "AppMacros", "category": "host_macro", "reason": format!("built with `swift build`: direct host compilation failed: {}\nsecond line", "e".repeat(300))},
    ]);
    let out = format_local_build_summary(&b, PIPE, None, None);
    assert!(
        out.contains("\n  fallback (delegated target) LegacyKit: built with xcodebuild: [build-rule] Sources/x.y\n"),
        "{out}"
    );
    let macro_line = out
        .lines()
        .find(|l| l.contains("(host macro) AppMacros"))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(
        macro_line.ends_with('…') && !out.contains("second line"),
        "{out}"
    );
    assert_eq!(
        macro_line.chars().count(),
        "  fallback (host macro) AppMacros: ".chars().count() + 161
    );
    assert!(!out.contains("built by xcodebuild"), "{out}");

    b["fallbacks"] = json!([]);
    let out = format_local_build_summary(&b, PIPE, None, None);
    assert!(out.contains("\n  built by xcodebuild: LegacyKit"), "{out}");
    assert!(!out.contains("fallback ("), "{out}");
}

#[test]
fn local_summary_renders_always_run_scripts_and_receipt_skip_reason() {
    let hit = json!({"status":"succeeded", "engine":"direct", "receipt_hit":true,
        "cache_hits":0, "cache_misses":0, "cache_hit_rate":null});
    let summary = format_local_build_summary(&hit, PIPE, None, None);
    assert!(
        summary.contains("receipt  reused existing product"),
        "{summary}"
    );
    assert!(!summary.contains("cache"), "{summary}");

    let mut b = direct_ok();
    b["always_run_scripts"] = json!({
        "count": 2,
        "total_ms": 1240,
        "names": ["Generate Strings", "Write Git Branch"],
        "phases": []
    });
    b["receipt_skip_reason"] = json!("input_mtime_after_build_start");
    b["receipt_skip_path"] = json!("Sources/Marker.swift");
    let out = format_local_build_summary(&b, PIPE, None, None);
    assert!(
        out.contains("\n  scripts  2 always-run (1.2s): Generate Strings, Write Git Branch\n"),
        "{out}"
    );
    assert!(
        out.contains(
            "\n  receipt  skipped (input_mtime_after_build_start: Sources/Marker.swift)\n"
        ),
        "{out}"
    );

    b.as_object_mut().unwrap().remove("receipt_skip_path");
    b["receipt_skip_reason"] = json!("scripts_not_memoizable");
    b["always_run_scripts"]["total_ms"] = json!(380);
    let out2 = format_local_build_summary(&b, PIPE, None, None);
    assert!(
        out2.contains("\n  scripts  2 always-run (380ms): Generate Strings, Write Git Branch\n"),
        "{out2}"
    );
    assert!(
        out2.contains("\n  receipt  skipped (scripts_not_memoizable)\n"),
        "{out2}"
    );
}
