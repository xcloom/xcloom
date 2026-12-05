use super::*;
use std::collections::BTreeMap;

/// Recorded with Xcode 27.2 (27B52); see the header of the file.
const XCODE_27_2_LOG: &str =
    include_str!("../../tests/fixtures/xcodebuild-27.2-bench-showcase.log");

fn fixture_lines() -> impl Iterator<Item = &'static str> {
    XCODE_27_2_LOG
        .lines()
        .filter(|l| !l.starts_with("# ") && !l.trim().is_empty())
}

fn assert_clean(rendered: &str, raw: &str) {
    assert!(!rendered.contains("(in"), "{rendered:?} <- {raw}");
    assert!(!rendered.contains('|'), "{rendered:?} <- {raw}");
    assert!(!rendered.ends_with('\\'), "{rendered:?} <- {raw}");
    assert!(!rendered.contains("\\ "), "{rendered:?} <- {raw}");
    assert!(
        !rendered.contains("/tmp/"),
        "full path left in {rendered:?} <- {raw}"
    );
}

#[test]
fn every_task_line_in_recorded_xcode_27_log_renders_cleanly() {
    let mut per_kind: BTreeMap<String, usize> = BTreeMap::new();
    for raw in fixture_lines() {
        // Every line that names its target is a task and must parse, except compiler notes.
        let task = parse_xcodebuild_task_line(raw);
        let is_note = ["note:", "warning:", "error:"]
            .iter()
            .any(|p| raw.starts_with(p));
        assert!(!(is_note && task.is_some()), "{raw}");
        if raw.contains(" (in target '") && !is_note {
            let task = task
                .as_ref()
                .unwrap_or_else(|| panic!("unparsed task: {raw}"));
            assert!(task.target.is_some(), "{raw}");
        }
        if let Some(task) = task {
            assert_clean(&task.render(), raw);
            *per_kind.entry(task.name.clone()).or_default() += 1;
        }
    }
    // The recording covers the kinds the progress output counts and the ones the old
    // positional parser garbled.
    for kind in [
        "SwiftCompile",
        "Ld",
        "SwiftDriver",
        "SwiftEmitModule",
        "CompileMetalFile",
    ] {
        assert!(
            per_kind.contains_key(kind),
            "{kind} missing from {per_kind:?}"
        );
    }
    assert!(per_kind.len() >= 25, "{per_kind:?}");
}

#[test]
fn recorded_log_yields_one_step_per_source_file_and_link() {
    let steps: Vec<String> = fixture_lines()
        .filter_map(parse_xcodebuild_task_line)
        .filter(XcodeTaskLine::is_step)
        .map(|t| t.render())
        .collect();
    assert_eq!(
        steps,
        [
            "Compiling ShowcaseShaders.swift (ShowcaseShaders)",
            "Compiling resource_bundle_accessor.swift (ShowcaseShaders)",
            "Linking ShowcaseShaders.o",
            "Linking BenchShowcase.app/__preview.dylib",
            "Compiling StaticFormView.swift (BenchShowcase)",
            "Compiling ShowcaseIntent.swift (BenchShowcase)",
            "Compiling BenchShowcaseApp.swift (BenchShowcase)",
            "Compiling AnimatedShaderView.swift (BenchShowcase)",
            "Compiling GeneratedAssetSymbols.swift (BenchShowcase)",
            "Linking BenchShowcase.app/BenchShowcase.debug.dylib",
            "Linking BenchShowcase.app/BenchShowcase",
        ]
    );
}

#[test]
fn line_shapes_that_the_positional_parser_garbled() {
    // Each row: a line shape from the Xcode 27.2 recording (paths shortened), the old output
    // in the comment, and the rendering now.
    let rows = [
        // old: "SwiftCompile arm64 Compiling\"
        (
            r"SwiftCompile normal arm64 Compiling\ App.swift /s/App.swift (in target 'App' from project 'App')",
            Some(XcodeTaskKind::CompileNote),
            "Compiling App.swift (App)",
        ),
        // old: "SwiftCompile arm64 (in"
        (
            "SwiftCompile normal arm64 (in target 'Kit' from project 'Kit')",
            Some(XcodeTaskKind::CompileNote),
            "Compiling Kit",
        ),
        (
            "SwiftCompile normal arm64 /s/My\\ Dir/App.swift (in target 'App' from project 'App')",
            Some(XcodeTaskKind::Compile),
            "Compiling App.swift (App)",
        ),
        // old: "Ld (in ShowcaseShaders.o"
        (
            "Ld /dd/Products/Debug-iphonesimulator/Kit.o normal (in target 'Kit' from project 'Kit')",
            Some(XcodeTaskKind::Link),
            "Linking Kit.o",
        ),
        (
            "Ld /dd/Products/Debug-iphonesimulator/App.app/App normal arm64 (in target 'App' from project 'App')",
            Some(XcodeTaskKind::Link),
            "Linking App.app/App",
        ),
        (
            "SwiftDriver App normal arm64 com.apple.xcode.tools.swift.compiler (in target 'App' from project 'App')",
            Some(XcodeTaskKind::Other),
            "SwiftDriver App",
        ),
        // Hand-written from the documented CompileC shape (the recording has no C sources).
        (
            "CompileC /dd/Objects/Bridge.o /s/Bridge.m normal arm64 objective-c com.apple.compilers.llvm.clang.1_0.compiler (in target 'App' from project 'App')",
            Some(XcodeTaskKind::Compile),
            "Compiling Bridge.m (App)",
        ),
        // Xcode 15 order: `CompileSwift normal arm64 <file>`.
        (
            "CompileSwift normal arm64 /workspace/Projekt-Ünïcode/Sources/VeryLongFeatureView.swift (in target 'Demo' from project 'Demo')",
            Some(XcodeTaskKind::Compile),
            "Compiling VeryLongFeatureView.swift (Demo)",
        ),
    ];
    for (raw, kind, want) in rows {
        let task = parse_xcodebuild_task_line(raw);
        assert_eq!(task.as_ref().map(|t| t.kind), kind, "{raw}");
        assert_eq!(format_xcodebuild_progress_line(raw), want, "{raw}");
    }
}

#[test]
fn prose_lines_are_not_tasks() {
    for raw in [
        "Command line invocation:",
        "Resolved source packages:",
        "Resolve Package Graph",
        "Prepare packages",
        "Build description signature: bd20e3bb46a15a3b01bc7c43252ecc3d",
        "note: Building targets in dependency order",
        "** BUILD SUCCEEDED **",
        "CreateBuildRequest",
        "",
    ] {
        assert_eq!(parse_xcodebuild_task_line(raw), None, "{raw}");
    }
    // The Build Timing Summary rows in the recording (the old parser printed `Ld | (4`).
    let summary_rows: Vec<&str> = fixture_lines()
        .filter(|l| l.contains(" tasks) | ") || l.contains(" task) | "))
        .collect();
    assert!(summary_rows.len() >= 10, "{summary_rows:?}");
    assert!(summary_rows.contains(&"Ld (4 tasks) | 0.473 seconds"));
    for raw in summary_rows {
        assert_eq!(parse_xcodebuild_task_line(raw), None, "{raw}");
        assert_eq!(XcodebuildProgress::new(None).observe(raw), None, "{raw}");
    }
}

#[test]
fn without_a_sink_the_recorded_run_prints_first_tenth_and_link_steps() {
    let mut progress = XcodebuildProgress::new(None);
    let printed: Vec<String> = fixture_lines()
        .filter_map(|l| progress.observe(l))
        .collect();
    assert_eq!(
        printed,
        [
            "  [1] Compiling ShowcaseShaders.swift (ShowcaseShaders)",
            "  [3] Linking ShowcaseShaders.o",
            "  [4] Linking BenchShowcase.app/__preview.dylib",
            "  [10] Linking BenchShowcase.app/BenchShowcase.debug.dylib",
            "  [11] Linking BenchShowcase.app/BenchShowcase",
        ]
    );
    for line in &printed {
        assert_clean(line, line);
    }
    assert_eq!(
        XcodebuildProgress::new(None).observe("Fetching from https://github.com/a/b.git"),
        Some("  Fetching from https://github.com/a/b.git".to_string())
    );
}

#[test]
fn with_a_sink_the_recorded_run_counts_steps_into_it_and_prints_nothing() {
    let sink = Arc::new(xcloom_direct::DirectProgressCounters::default());
    let mut progress = XcodebuildProgress::new(Some(Arc::clone(&sink)));
    let mut seen_targets = Vec::new();
    for line in fixture_lines() {
        assert_eq!(progress.observe(line), None, "{line}");
        if let Some(t) = sink.snapshot().active_target
            && seen_targets.last() != Some(&t)
        {
            seen_targets.push(t);
        }
    }
    assert_eq!(sink.tasks_done(), 11);
    assert!(
        seen_targets.contains(&"ShowcaseShaders".to_string()),
        "{seen_targets:?}"
    );
    assert_eq!(
        seen_targets.last().map(String::as_str),
        Some("BenchShowcase")
    );
    // Targets are a Direct Engine count; xcodebuild leaves them alone.
    assert_eq!(sink.snapshot().targets_total, 0);
    assert_eq!(
        progress.observe("Fetching from https://github.com/a/b.git"),
        None
    );
}
