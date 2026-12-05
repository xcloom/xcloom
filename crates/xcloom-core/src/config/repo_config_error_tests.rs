use super::*;
use crate::config::XCLoomRepoConfig;

fn load_err(raw: &str) -> (tempfile::TempDir, InvalidRepoConfig) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".xcloom.json"), raw).unwrap();
    let err = XCLoomRepoConfig::load_optional_with_policy(dir.path(), true).unwrap_err();
    let typed = InvalidRepoConfig::find(&err)
        .unwrap_or_else(|| panic!("not an InvalidRepoConfig: {err:#}"))
        .clone();
    (dir, typed)
}

#[test]
fn unknown_platform_names_file_field_value_and_valid_values() {
    let (dir, e) = load_err(r#"{"scheme": "App", "platform": "iphone"}"#);
    let path = dir.path().join(".xcloom.json");
    assert_eq!(e.path, path);
    let RepoConfigProblem::Field {
        field, suggestion, ..
    } = &e.problem
    else {
        panic!("{e:?}");
    };
    assert_eq!(field, "platform");
    assert_eq!(*suggestion, Some("ios"));
    let text = e.to_string();
    for part in [
        path.display().to_string().as_str(),
        "invalid `platform`",
        "'iphone'",
        "did you mean 'ios'",
        "ios, ios-simulator, macos, visionos, tvos, watchos",
        "(line 1, column 39)",
    ] {
        assert!(text.contains(part), "missing {part:?} in {text}");
    }
    assert!(!text.contains("at line"), "{text}");
    assert_eq!(
        e.fix(),
        format!("Set `platform` to \"ios\" in {}", path.display())
    );
    let cause = e.cause();
    assert!(
        cause.contains("'iphone'") && cause.contains("line 1, column 39"),
        "{cause}"
    );
}

/// `export.method` goes through the same strict parser as `--method`: a typo is an
/// `invalid_config` error naming the closest method, never a silent `app-store`.
#[test]
fn unknown_export_method_names_the_closest_method() {
    let (dir, e) = load_err(r#"{"scheme": "App", "export": {"method": "adhok"}}"#);
    let RepoConfigProblem::Field {
        field,
        suggestion,
        valid,
        ..
    } = &e.problem
    else {
        panic!("{e:?}");
    };
    assert_eq!(field, "export.method");
    assert_eq!(*suggestion, Some("ad-hoc"));
    assert_eq!(valid, &["app-store", "ad-hoc", "development", "enterprise"]);
    assert!(
        e.to_string()
            .contains("unknown distribution method 'adhok'"),
        "{e}"
    );
    assert_eq!(
        e.fix(),
        format!(
            "Set `export.method` to \"ad-hoc\" in {}",
            dir.path().join(".xcloom.json").display()
        )
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".xcloom.json"),
        r#"{"scheme": "App", "export": {"method": "Release-Testing"}}"#,
    )
    .unwrap();
    let cfg = XCLoomRepoConfig::load_optional_with_policy(dir.path(), true)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.export.method, "ad-hoc", "aliases are stored canonical");
}

#[test]
fn field_without_close_value_lists_valid_ones_and_other_fields_point_at_position() {
    let (_dir, e) = load_err(r#"{"platform": 7}"#);
    assert!(
        e.fix().contains("to one of: ios, ios-simulator"),
        "{}",
        e.fix()
    );

    let (_dir, e) = load_err("{\n  \"scheme\": [1]\n}");
    assert!(
        matches!(&e.problem, RepoConfigProblem::Field { field, .. } if field == "scheme"),
        "{e:?}"
    );
    assert_eq!(e.line, 2);
    assert!(e.fix().starts_with("Fix `scheme` at line 2"), "{}", e.fix());
}

#[test]
fn broken_json_is_a_syntax_problem() {
    for raw in [r#"{"scheme": "App",}"#, r#"{"scheme": "#] {
        let (_dir, e) = load_err(raw);
        assert!(
            matches!(e.problem, RepoConfigProblem::Syntax { .. }),
            "{raw}: {e:?}"
        );
        assert!(e.to_string().contains("is not valid JSON"), "{e}");
        // A command to run as-is, with the prose in `cause()`.
        let dir = e.path.parent().unwrap().display().to_string();
        let fix = e.fix();
        assert!(fix.starts_with("xcloom init --force --repo "), "{fix}");
        assert_eq!(shlex::split(&fix).unwrap().last().unwrap(), &dir, "{fix}");
        assert!(
            e.cause().contains("is not valid JSON at line 1"),
            "{}",
            e.cause()
        );
    }
}

#[test]
fn init_fix_quotes_a_directory_with_spaces_and_quotes() {
    let e = InvalidRepoConfig {
        path: std::path::PathBuf::from("/work/My App's/.xcloom.json"),
        problem: RepoConfigProblem::NotAnObject {
            detail: "invalid type".into(),
        },
        line: 1,
        column: 1,
    };
    let fix = e.fix();
    assert_eq!(
        shlex::split(&fix).unwrap(),
        ["xcloom", "init", "--force", "--repo", "/work/My App's"],
        "{fix}"
    );
}

#[test]
fn json_that_is_not_an_object_says_so() {
    let (_dir, e) = load_err("\"App\"");
    assert!(
        matches!(e.problem, RepoConfigProblem::NotAnObject { .. }),
        "{e:?}"
    );
    assert!(e.to_string().contains("is not a JSON object"), "{e}");
}

#[test]
fn text_after_the_object_is_a_syntax_error() {
    let (_dir, e) = load_err(r#"{"scheme": "App", "platform": "ios"} xyz"#);
    assert!(
        matches!(e.problem, RepoConfigProblem::Syntax { .. }),
        "{e:?}"
    );
    assert!(e.to_string().contains("is not valid JSON"), "{e}");
}
