use super::*;

#[test]
fn message_ending_in_colon_takes_its_indented_continuation() {
    let log = "\
Resolve Package Graph
xcodebuild: error: Could not resolve package dependencies:
  the package at '/work/packages/Widgets' cannot be accessed (/work/packages/Widgets doesn't exist in file system)

** BUILD FAILED **
";
    let diags = parse_xcode_diagnostics(log, None, 8);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert_eq!(
        diags[0].message,
        "Could not resolve package dependencies: the package at '/work/packages/Widgets' cannot be accessed (/work/packages/Widgets doesn't exist in file system)"
    );
    let human = format_diagnostics_human(&diags, 10);
    assert!(human.contains("doesn't exist in file system"), "{human}");
}

#[test]
fn message_with_detail_or_unindented_next_line_is_unchanged() {
    let log = "error: Could not resolve package dependencies:\nnext tool output\nerror: Build input file cannot be found: '/w/a.swift'\n  indented trailing line\n";
    let diags = parse_xcode_diagnostics(log, None, 8);
    let msgs: Vec<&str> = diags.iter().map(|d| d.message.as_str()).collect();
    assert_eq!(
        msgs,
        [
            "Could not resolve package dependencies:",
            "Build input file cannot be found: '/w/a.swift'"
        ]
    );
}

// Output of `swiftc -diagnostic-style=swift` (what Xcode passes) and `=llvm` for a warning
// raised inside `#expect`.
#[test]
fn macro_expansion_diagnostics_point_at_the_macro_use_site() {
    let swift_style = "\
/w/Tests/GateTests.swift:9:9: warning: unrelated warning before
macro expansion #expect:1:37: warning: call to main actor-isolated static method 'isOpen' in a synchronous nonisolated context [#ActorIsolatedCall]
`- /w/Tests/GateTests.swift:9:43: note: expanded code originates here
 8 |     @Test func gateOpens() {
 9 |         #expect(Gate.isOpen(true) == true)
   |         `- note: in expansion of macro 'expect' here
";
    let diags = parse_xcode_diagnostics(swift_style, Some(Path::new("/w")), 8);
    let d = diags
        .iter()
        .find(|d| d.message.starts_with("call to main actor"))
        .unwrap();
    assert_eq!(d.file.as_deref(), Some("Tests/GateTests.swift"));
    assert_eq!((d.line, d.column), (Some(9), Some(43)));

    let llvm_style = "\
/tmp/swift-generated-sources/@__swiftmacro_4Gate0012Gateswift_IfFDefMX8_8_6expectfMf_.swift:1:37: warning: call to main actor-isolated static method 'isOpen'
Testing.__checkBinaryOperation(Gate.isOpen(true),{ $0 == $1() },true)
                                    ^
/w/Tests/GateTests.swift:9:9: note: in expansion of macro 'expect' here
";
    let diags = parse_xcode_diagnostics(llvm_style, Some(Path::new("/w")), 8);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert_eq!(diags[0].file.as_deref(), Some("Tests/GateTests.swift"));
    assert_eq!((diags[0].line, diags[0].column), (Some(9), Some(9)));

    // Without a use-site note the expansion buffer stays as reported.
    let bare = "macro expansion #expect:1:37: warning: lone\n";
    let diags = parse_xcode_diagnostics(bare, None, 8);
    assert_eq!(diags[0].file.as_deref(), Some("macro expansion #expect"));
}
