use super::*;

#[test]
fn swiftpm_colored_diagnostics_preserve_the_location_and_source() {
    // Xcode 27.2 SwiftCompile emits these color codes even when swift test is piped.
    let raw = "\
error: SwiftCompile normal arm64 String+Core.swift failed with a nonzero exit code.
/work/String+Core.swift:295:13: \x1b[1;31merror: \x1b[1;39mvalue of type 'String' has no member 'apend'\x1b[0;0m
\x1b[0;36m295 |\x1b[0;0m   \x1b[4;39mescaped\x1b[0;0m.apend(text)
/work/String+Core.swift:295:13: error: value of type 'String' has no member 'apend'
\x1b]unfinished
/work/UX\u{200d}Kit.swift:7: \x1b[33mwarning:\x1b[0m unused value
";
    let diags = parse_xcode_diagnostics(raw, Some(Path::new("/work")), 20);
    assert_eq!(diags.len(), 3);
    let source = &diags[1];
    assert_eq!(source.file.as_deref(), Some("String+Core.swift"));
    assert_eq!((source.line, source.column), (Some(295), Some(13)));
    assert_eq!(
        source.message,
        "value of type 'String' has no member 'apend'"
    );
    assert_eq!(
        source.snippet.as_deref(),
        Some("295 |   escaped.apend(text)")
    );
    assert_eq!(diags[2].file.as_deref(), Some("UX\u{200d}Kit.swift"));
    assert_eq!(diags[2].message, "unused value");
}

#[test]
fn parses_swift_and_build_system_errors_with_snippets() {
    let raw = "\
CompileSwift normal arm64 /work/App/HomeView.swift
/work/App/HomeView.swift:42:17: error: cannot convert value of type 'Int' to specified type 'String'
    let title: String = 123
                        ^~~
/work/App/HomeView.swift:42:17: error: cannot convert value of type 'Int' to specified type 'String'
error: Multiple commands produce '/work/App/Linkmap.txt'
** BUILD FAILED **
";
    let diags = parse_xcode_diagnostics(raw, Some(Path::new("/work")), 20);
    assert_eq!(diags.len(), 2);
    assert_eq!(diags[0].file.as_deref(), Some("App/HomeView.swift"));
    assert_eq!(diags[0].line, Some(42));
    assert_eq!(diags[0].column, Some(17));
    assert!(diags[0].snippet.as_deref().unwrap_or("").contains("^~~"));
    assert_eq!(diags[1].file, None);
    assert!(diags[1].message.contains("Multiple commands produce"));
}

#[test]
fn deduplicates_errors_prioritizes_over_warnings_and_strips_cas_repo_prefix() {
    let raw = "\
/^repo/Sources/Main.swift:10:5: warning: initialization of immutable value 'unused' was never used
/^repo/Sources/Main.swift:18:9: error: cannot find 'missingSymbol' in scope
/^repo/Sources/Main.swift:18:9: error: cannot find 'missingSymbol' in scope
ld: error: undefined symbol: _SecItemCopyMatching
";
    let diags = parse_xcode_diagnostics(raw, None, 20);
    assert_eq!(diags.len(), 3);
    assert_eq!(diags[0].severity, "error");
    assert_eq!(diags[0].file.as_deref(), Some("Sources/Main.swift"));
    assert_eq!(diags[1].severity, "error");
    assert!(diags[1].message.contains("undefined symbol"));
    assert_eq!(diags[2].severity, "warning");
}

#[test]
fn format_diagnostics_human_caps_error_count_and_renders_snippets() {
    let diags = vec![
        CompilerDiagnostic {
            severity: "error".into(),
            file: Some("A.swift".into()),
            line: Some(4),
            column: Some(2),
            message: "first failure".into(),
            snippet: Some("  let x = !\n          ^".into()),
        },
        CompilerDiagnostic {
            severity: "error".into(),
            file: None,
            line: None,
            column: None,
            message: "second failure".into(),
            snippet: None,
        },
    ];
    let txt = format_diagnostics_human(&diags, 1);
    assert!(txt.contains("[ERROR] A.swift:4:2: first failure"));
    assert!(txt.contains("let x = !"));
    assert!(!txt.contains("second failure"));
    let both = format_diagnostics_human(&diags, 2);
    assert!(both.contains("\n  [ERROR] second failure"), "{both}");
    assert!(!both.contains("xcodebuild"), "{both}");
}

#[test]
fn sixty_warnings_before_errors_never_truncate_or_hide_errors() {
    let mut lines = Vec::new();
    for idx in 1..=60 {
        lines.push(format!(
            "/work/KsApi/Colors.swift:{idx}:12: warning: 'LegacyColors' is deprecated"
        ));
    }
    lines.push(
        "/work/KsApi/AppEnvironment.swift:120:9: error: cannot find 'Secrets' in scope".into(),
    );
    lines.push("    let key = Secrets.Api.Endpoint.production".into());
    lines.push("              ^~~~~~~".into());
    lines.push(
        "/work/KsApi/AppEnvironment.swift:145:13: error: cannot find 'Secrets' in scope".into(),
    );
    let raw = lines.join("\n");

    let diags = parse_xcode_diagnostics(&raw, Some(Path::new("/work")), 50);
    assert_eq!(diags.len(), 50);
    assert_eq!(diags[0].severity, "error");
    assert_eq!(diags[0].file.as_deref(), Some("KsApi/AppEnvironment.swift"));
    assert_eq!(diags[0].line, Some(120));
    assert!(diags[0].message.contains("cannot find 'Secrets' in scope"));
    assert!(diags[0]
        .snippet
        .as_deref()
        .unwrap_or("")
        .contains("^~~~~~~"));
    assert_eq!(diags[1].severity, "error");
    assert_eq!(diags[1].line, Some(145));
    assert!(diags[2..].iter().all(|d| d.severity == "warning"));
    assert_eq!(diags.iter().filter(|d| d.severity == "warning").count(), 48);
}

#[test]
fn parses_phase_script_execution_and_command_failures_with_preceding_shell_error() {
    let raw = "\
/work/Client/View.swift:10:5: warning: unused variable 'x'
PhaseScriptExecution Nimbus\\ FML /DerivedData/Script-1234.sh (in target 'Client' from project 'Client')
    cd /work/firefox-ios
    export CONFIGURATION=Debug
    /bin/sh -c /DerivedData/Script-1234.sh
bash: /work/firefox-ios/bin/nimbus-fml.sh: No such file or directory
Command PhaseScriptExecution failed with a nonzero exit code
Command CompileAssetCatalog failed with a nonzero exit code
** BUILD FAILED **
";
    let diags = parse_xcode_diagnostics(raw, Some(Path::new("/work")), 50);
    assert_eq!(diags.len(), 3);
    assert_eq!(diags[0].severity, "error");
    assert!(diags[0]
        .message
        .contains("Command PhaseScriptExecution failed with a nonzero exit code"));
    assert!(diags[0]
        .message
        .contains("bash: /work/firefox-ios/bin/nimbus-fml.sh: No such file or directory"));
    assert_eq!(diags[1].severity, "error");
    assert_eq!(
        diags[1].message,
        "Command CompileAssetCatalog failed with a nonzero exit code"
    );
    assert_eq!(diags[2].severity, "warning");
}

#[test]
fn enriches_diagnostics_with_confined_source_context_and_swift_fix_its() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside.swift");
    std::fs::create_dir_all(repo.join("Sources")).unwrap();
    let src = repo.join("Sources/Order.swift");
    std::fs::write(
        &src,
        "line1\nline2\nlet count = 1\nlet bad = cont + 2\nline5\nline6\nline7\n",
    )
    .unwrap();
    std::fs::write(&outside, "secret outside repo\n").unwrap();

    let log = format!(
        "{}:4:11: error: cannot find 'cont' in scope\n\
             let bad = cont + 2\n\
                       ^~~~\n\
             {}:3:5: note: did you mean 'count'?\n",
        src.display(),
        src.display()
    );
    let parsed = parse_xcode_diagnostics(&log, Some(&repo), 10);
    let enriched = enrich_diagnostics_with_context_and_fix_its(&parsed, Some(&log), Some(&repo), 3);
    assert_eq!(enriched.len(), 1);
    let ctx = enriched[0].source_context.as_deref().unwrap();
    assert!(ctx.contains("1 | line1"));
    assert!(ctx.contains(">    4 | let bad = cont + 2"));
    assert!(ctx.contains("7 | line7"));
    assert_eq!(enriched[0].fix_its, vec!["did you mean 'count'?"]);

    // Path traversal outside `repo` must never read external files.
    let escape_diag = CompilerDiagnostic {
        severity: "error".into(),
        file: Some("../outside.swift".into()),
        line: Some(1),
        column: Some(1),
        message: "bad".into(),
        snippet: None,
    };
    let escaped = enrich_diagnostics_with_context_and_fix_its(&[escape_diag], None, Some(&repo), 3);
    assert!(escaped[0].source_context.is_none());
}
