use super::*;
use std::collections::BTreeMap;
use xcloom_direct::AffectedTestsMode;

fn report(affected: &[&str], skipped: &[&str]) -> AffectedTestsReport {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut all = s(affected);
    all.extend(s(skipped));
    all.sort();
    let reasons: BTreeMap<String, Vec<String>> = affected
        .iter()
        .map(|t| (t.to_string(), vec![format!("Lib/A.swift -> Lib -> {t}")]))
        .collect();
    AffectedTestsReport {
        mode: AffectedTestsMode::Selected,
        fallback_reason: None,
        affected_targets: s(affected),
        skipped_targets: s(skipped),
        all_test_targets: all,
        excluded_affected_targets: Vec::new(),
        reasons,
        changed_files_analyzed: 1,
    }
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn restrict_keeps_scheme_testables_and_returns_dropped() {
    let mut r = report(&["AppTests", "LibTests"], &["OtherLibTests"]);
    let dropped = restrict_to_scheme(&mut r, &names(&["AppTests"]));
    assert_eq!(dropped, names(&["LibTests"]));
    assert_eq!(r.affected_targets, names(&["AppTests"]));
    assert_eq!(r.all_test_targets, names(&["AppTests"]));
    assert!(r.skipped_targets.is_empty());
    assert_eq!(r.reasons.keys().collect::<Vec<_>>(), vec!["AppTests"]);
}

#[test]
fn restrict_leaves_report_when_scheme_unknown_or_disjoint() {
    let orig = report(&["AppTests", "LibTests"], &[]);
    let mut r = orig.clone();
    assert!(restrict_to_scheme(&mut r, &[]).is_empty());
    assert_eq!(r, orig);
    assert!(restrict_to_scheme(&mut r, &names(&["UnrelatedTests"])).is_empty());
    assert_eq!(r, orig);
}

#[test]
fn restrict_can_leave_nothing_runnable() {
    let mut r = report(&["LibTests"], &["AppTests"]);
    let dropped = restrict_to_scheme(&mut r, &names(&["AppTests"]));
    let sel = AffectedSelection {
        report: r,
        scheme: Some("App".into()),
        not_in_scheme: describe_not_in_scheme(
            Path::new("/nonexistent-root"),
            &TestPackageDirs::new(),
            &dropped,
        ),
        ignored_changed_files: Vec::new(),
        git_range: None,
        worktree: false,
    };
    assert!(sel.nothing_runnable());
    assert_eq!(sel.not_in_scheme[0].run_with, None);
    assert!(sel
        .render_human()
        .contains("LibTests: no unambiguous local package found"));
}

fn packages_for(root: &Path, package: &str) -> TestPackageDirs {
    let app = root.join("App");
    fs::create_dir(&app).unwrap();
    fs::write(
        app.join("Package.swift"),
        format!(
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "App", dependencies: [.package(path: "../packages/{package}")],
    targets: [.target(name: "App")])
"#
        ),
    )
    .unwrap();
    let req = xcloom_direct::AffectedTestsRequest::new(
        root,
        app,
        None,
        xcloom_core::config::ApplePlatform::MacOs,
        vec!["App/Package.swift".into()],
    );
    xcloom_direct::affected::compute_affected_test_targets_with_packages(&req, false)
        .unwrap()
        .1
}

#[test]
fn describe_names_the_package_and_a_command() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("packages/Lib Kit");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "LibKit",
    targets: [
        .target(name: "LibKit"),
        .testTarget(name: "LibKitTests", dependencies: ["LibKit"]),
    ]
)
"#,
    )
    .unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let packages = packages_for(&root, "Lib Kit");
    let out = describe_not_in_scheme(&root, &packages, &names(&["LibKitTests"]));
    assert_eq!(out.len(), 1);
    let dir = pkg.canonicalize().unwrap().display().to_string();
    assert_eq!(out[0].package_dir.as_deref(), Some(dir.as_str()));
    assert_eq!(
        out[0].run_with.as_deref(),
        Some(format!("swift test --package-path '{dir}' --filter LibKitTests").as_str())
    );

    let sel = AffectedSelection {
        report: report(&["AppTests"], &[]),
        scheme: Some("App".into()),
        not_in_scheme: out,
        ignored_changed_files: Vec::new(),
        git_range: None,
        worktree: false,
    };
    let json = serde_json::to_value(&sel).unwrap();
    assert_eq!(json["mode"], "selected");
    assert_eq!(json["scheme"], "App");
    assert_eq!(json["not_in_scheme"][0]["target"], "LibKitTests");
    assert!(sel.warnings()[0].contains("not in scheme 'App' were not run: LibKitTests"));
    assert!(sel
        .render_human()
        .contains("LibKitTests: run with `swift test"));
}

#[test]
fn other_app_project_files_are_ignored_unless_referenced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let app = root.join("apps/one/ios");
    fs::create_dir_all(app.join("One.xcodeproj")).unwrap();
    fs::write(app.join("project.yml"), "name: One\n").unwrap();
    let changed = names(&[
        "apps/two/ios/project.yml",
        "apps/two/ios/Two.xcodeproj/project.pbxproj",
        "apps/one/ios/project.yml",
        ".xcloom.json",
        "apps/two/ios/Two/Source.swift",
        "packages/Lib/Package.swift",
    ]);
    let (kept, ignored) = split_other_project_changes(root, &app, changed);
    assert_eq!(
        kept,
        names(&[
            "apps/one/ios/project.yml",
            ".xcloom.json",
            "apps/two/ios/Two/Source.swift",
            "packages/Lib/Package.swift",
        ])
    );
    let ignored_paths: Vec<&str> = ignored.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
        ignored_paths,
        vec![
            "apps/two/ios/project.yml",
            "apps/two/ios/Two.xcodeproj/project.pbxproj"
        ]
    );
    assert!(ignored[0].reason.contains("apps/two/ios"));

    // Sources of another app on disk are ignored too; package sources, this app's own files,
    // and files of no project stay.
    let two = root.join("apps/two/ios");
    fs::create_dir_all(two.join("Two.xcodeproj")).unwrap();
    fs::create_dir_all(two.join("Two")).unwrap();
    fs::create_dir_all(root.join("packages/Lib/Sources/Lib")).unwrap();
    fs::write(
        root.join("packages/Lib/Package.swift"),
        "// swift-tools-version:5.9\n",
    )
    .unwrap();
    fs::create_dir_all(app.join("One")).unwrap();
    let (kept, ignored) = split_other_project_changes(
        root,
        &app,
        names(&[
            "apps/two/ios/Two/Source.swift",
            "packages/Lib/Sources/Lib/Lib.swift",
            "apps/one/ios/One/Unmapped.txt",
            "docs/notes.md",
        ]),
    );
    assert_eq!(
        kept,
        names(&[
            "packages/Lib/Sources/Lib/Lib.swift",
            "apps/one/ios/One/Unmapped.txt",
            "docs/notes.md",
        ])
    );
    assert_eq!(ignored.len(), 1);
    assert_eq!(ignored[0].path, "apps/two/ios/Two/Source.swift");
    assert!(
        ignored[0]
            .reason
            .contains("belongs to the app project in apps/two/ios"),
        "{}",
        ignored[0].reason
    );

    // The app's spec includes the other project's directory: keep failing closed.
    fs::write(
        app.join("project.yml"),
        "include:\n  - ../../two/ios/project.yml\n",
    )
    .unwrap();
    let (kept, ignored) = split_other_project_changes(
        root,
        &app,
        names(&["apps/two/ios/project.yml", "apps/two/ios/Two/Source.swift"]),
    );
    assert_eq!(
        kept,
        names(&["apps/two/ios/project.yml", "apps/two/ios/Two/Source.swift"])
    );
    assert!(ignored.is_empty());
}

#[test]
fn relative_path_walks_up_and_down() {
    assert_eq!(
        relative_path(Path::new("/r/apps/one/ios"), Path::new("/r/apps/two/ios")),
        "../../two/ios"
    );
    assert_eq!(
        project_definition_dir("a/B.xcworkspace/x"),
        Some("a".into())
    );
    assert_eq!(project_definition_dir("project.yml"), Some(String::new()));
    assert_eq!(project_definition_dir("a/b.swift"), None);
}

#[test]
fn restrict_surfaces_early_scheme_excluded_affected_targets_into_not_in_scheme() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("packages/CorePkg");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    targets: [
        .target(name: "CorePkg"),
        .testTarget(name: "CorePkgTests", dependencies: ["CorePkg"]),
    ]
)
"#,
    )
    .unwrap();

    // Simulates `compute_affected_test_targets` when an explicit `--scheme App` already filtered
    // `all_test_targets` down to `AppTests` and placed affected non-scheme `CorePkgTests` in
    // `excluded_affected_targets`.
    let mut r = report(&[], &["AppTests"]);
    r.excluded_affected_targets = names(&["CorePkgTests"]);

    let dropped = restrict_to_scheme(&mut r, &names(&["AppTests"]));
    assert_eq!(dropped, names(&["CorePkgTests"]));
    assert!(
        r.excluded_affected_targets.is_empty(),
        "restrict_to_scheme must drain excluded_affected_targets so JSON does not duplicate it"
    );

    let sel = AffectedSelection {
        report: r,
        scheme: Some("App".into()),
        not_in_scheme: describe_not_in_scheme(
            &tmp.path().canonicalize().unwrap(),
            &packages_for(tmp.path(), "CorePkg"),
            &dropped,
        ),
        ignored_changed_files: Vec::new(),
        git_range: None,
        worktree: false,
    };
    assert!(sel.nothing_runnable());
    assert_eq!(sel.not_in_scheme.len(), 1);
    assert_eq!(sel.not_in_scheme[0].target, "CorePkgTests");
    assert!(sel.not_in_scheme[0]
        .run_with
        .as_deref()
        .unwrap_or("")
        .contains("--filter CorePkgTests"));
    assert!(sel
        .render_human()
        .contains("CorePkgTests: run with `swift test"));
}

#[test]
fn package_scope_never_guesses_a_command_for_ambiguous_or_external_owners() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let owners = TestPackageDirs::from([
        (
            "SharedTests".to_string(),
            vec![root.join("A"), root.join("B")],
        ),
        ("ExternalTests".to_string(), vec![root.join("..")]),
    ]);
    let mut sel = AffectedSelection::unscoped(report(&[], &[]));
    sel.not_in_scheme =
        describe_not_in_scheme(&root, &owners, &names(&["SharedTests", "ExternalTests"]));
    assert_eq!(sel.not_in_scheme.len(), 2);
    assert!(sel
        .not_in_scheme
        .iter()
        .all(|item| item.package_dir.is_none() && item.run_with.is_none()));
    assert!(sel.warnings()[0].contains("not in this package"));
    assert!(sel.render_human().contains("not in this package"));
}
