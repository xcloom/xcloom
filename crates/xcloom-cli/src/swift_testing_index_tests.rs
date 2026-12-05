use super::*;

const SOURCE: &str = r##"
import Testing
@testable import Sample

// @Test("commented out") func ignored() {}
@Suite("Sample Core, Data & Runtime")
@MainActor
struct SampleCoreTests {
    @Test("Routes sample://item/<id> into Detail -> Item")
    func deepLinkRouting() async throws {
        let closure: (Int) -> Bool = { $0 > 1 }
        #expect(closure(2))
    }

    @Test("day 1 / day 2 parity", .tags(.data))
    @MainActor
    func parity() {}

    @Test(arguments: [1, 2])
    static func parameterized(value: Int, _ other: [String: Int] = [:]) {}

    struct Nested {
        @Test func inner() {
            let s = "a { not a scope"
            _ = s
        }
    }
}

extension SampleCoreTests {
    @Test(#"Raw "quoted" name"#) func rawName() {}
}

struct PlainTests {
    @Test("Shared display") func first() {}
    class func helper() {}
}

@Suite struct OtherTests {
    @Test("Shared display") func second() {}
}

@Test func freeFunction() {}
"##;

fn index() -> SwiftTestingIndex {
    let mut idx = SwiftTestingIndex::default();
    idx.add_source(SOURCE, "AppTests/AppTests.swift");
    idx
}

#[test]
fn reads_suites_functions_labels_and_display_names() {
    let idx = index();
    let functions: Vec<(String, String)> = idx
        .tests
        .iter()
        .map(|t| (t.suite_path.join("/"), t.function.clone()))
        .collect();
    assert_eq!(
        functions,
        vec![
            ("SampleCoreTests".into(), "deepLinkRouting()".into()),
            ("SampleCoreTests".into(), "parity()".into()),
            ("SampleCoreTests".into(), "parameterized(value:_:)".into()),
            ("SampleCoreTests/Nested".into(), "inner()".into()),
            ("SampleCoreTests".into(), "rawName()".into()),
            ("PlainTests".into(), "first()".into()),
            ("OtherTests".into(), "second()".into()),
            (String::new(), "freeFunction()".into()),
        ]
    );
    assert_eq!(
        idx.suites,
        vec![SwiftSuiteDecl {
            path: vec!["SampleCoreTests".into()],
            display: "Sample Core, Data & Runtime".into(),
        }]
    );
    assert_eq!(
        idx.tests[4].display.as_deref(),
        Some(r#"Raw "quoted" name"#)
    );
}

#[test]
fn maps_printed_names_to_symbolic_ids() {
    let idx = index();
    let suite = vec!["Sample Core, Data & Runtime".to_string()];
    assert_eq!(
        idx.symbolic_id(
            None,
            None,
            &suite,
            "Routes sample://item/<id> into Detail -> Item"
        )
        .as_deref(),
        Some("SampleCoreTests/deepLinkRouting()")
    );
    assert_eq!(
        idx.symbolic_id(None, None, &suite, "day 1 / day 2 parity")
            .as_deref(),
        Some("SampleCoreTests/parity()")
    );
    let nested = vec![suite[0].clone(), "Nested".to_string()];
    assert_eq!(
        idx.symbolic_id(None, None, &nested, "inner()").as_deref(),
        Some("SampleCoreTests/Nested/inner()")
    );
    // The same display name in two suites is told apart by the printed suite.
    assert_eq!(
        idx.symbolic_id(None, None, &["OtherTests".to_string()], "Shared display")
            .as_deref(),
        Some("OtherTests/second()")
    );
    assert_eq!(idx.symbolic_id(None, None, &[], "Shared display"), None);
    assert_eq!(
        idx.symbolic_id(None, None, &[], "freeFunction()")
            .as_deref(),
        Some("freeFunction()")
    );
    assert_eq!(idx.symbolic_id(None, None, &suite, "Unknown test"), None);

    // The target comes from the log's bundle block, else the file's target, else the fallback.
    assert_eq!(
        idx.symbolic_id(None, Some("LastBundle"), &[], "freeFunction()")
            .as_deref(),
        Some("LastBundle/freeFunction()")
    );
    let mut idx = idx;
    idx.set_file_targets(&[("AppTests/AppTests.swift".into(), "AppTests".into())]);
    assert_eq!(
        idx.symbolic_id(None, Some("LastBundle"), &[], "freeFunction()")
            .as_deref(),
        Some("AppTests/freeFunction()")
    );
    assert_eq!(
        idx.symbolic_id(Some("OtherTests"), None, &[], "freeFunction()"),
        None
    );
}

#[test]
fn scan_repo_reads_test_sources_and_skips_build_output() {
    let td = tempfile::tempdir().unwrap();
    let tests_dir = td.path().join("AppTests");
    let dd = td.path().join("DerivedData/AppTests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::create_dir_all(&dd).unwrap();
    fs::write(tests_dir.join("AppTests.swift"), SOURCE).unwrap();
    fs::write(
        dd.join("Copy.swift"),
        "struct Copy { @Test func copied() {} }",
    )
    .unwrap();
    fs::write(tests_dir.join("Helper.swift"), "struct Helper {}").unwrap();
    let idx = SwiftTestingIndex::scan_repo(td.path());
    assert_eq!(idx.tests.len(), 8);
    assert!(idx.tests.iter().all(|t| t.function != "copied()"));
}
