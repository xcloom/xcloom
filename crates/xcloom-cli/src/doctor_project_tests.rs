use super::*;

#[test]
fn doctor_repo_without_a_project_fails_like_build() {
    let err = collect_doctor_project(Path::new("/does/not/exist")).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "project_not_found");
    let empty = tempfile::tempdir().unwrap();
    let err = collect_doctor_project(empty.path()).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "project_not_found");
}

#[test]
fn doctor_project_section_reports_container_scheme_and_behaviour_keys() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("app");
    fs::create_dir_all(repo.join("Demo.xcodeproj")).unwrap();
    fs::write(
        repo.join("Demo.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"scheme": "Demo", "slot": "lane-a", "workspace_root": "../..", "name": "", "team_id": ""}"#,
    )
    .unwrap();

    let project = collect_doctor_project(&repo).unwrap();
    assert_eq!(project["container"], "Demo.xcodeproj");
    assert_eq!(project["container_kind"], "project");
    assert_eq!(project["scheme"], "Demo");
    assert_eq!(project["scheme_source"], ".xcloom.json");
    let config = project["config"].as_object().unwrap();
    let keys: Vec<&str> = config.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["scheme", "slot", "workspace_root"],
        "empty keys are left out"
    );

    let report = json!({"os": "macos", "project": project});
    let checks = crate::doctor_render::doctor_checks(&report, &[]);
    let project_line = checks.iter().find(|c| c.name == "Project").unwrap();
    assert_eq!(project_line.summary, "Demo.xcodeproj, scheme Demo");
    assert_eq!(project_line.details[0], "scheme from .xcloom.json");
    let config_line = checks.iter().find(|c| c.name == "Config").unwrap();
    assert_eq!(
        config_line.summary,
        ".xcloom.json: scheme=Demo, slot=lane-a, workspace_root=../.."
    );
}

#[test]
fn doctor_accepts_a_pure_swiftpm_executable_package_without_a_warning() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("HelloPkg");
    fs::create_dir_all(pkg.join("Sources/HelloPkg")).unwrap();
    // What `swift package init --type executable` writes (swift-tools-version 6.4).
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "HelloPkg",
    targets: [
        .executableTarget(
            name: "HelloPkg",
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ],
        ),
        .testTarget(
            name: "HelloPkgTests",
            dependencies: ["HelloPkg"]
        ),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/HelloPkg/HelloPkg.swift"),
        "print(\"hi\")\n",
    )
    .unwrap();

    let project = collect_doctor_project(&pkg).unwrap();
    assert_eq!(project["swift_package"], true);
    assert!(project["container"].is_null());
    assert_eq!(project["scheme"], "HelloPkg", "{project}");
    assert_eq!(project["scheme_source"], "swiftpm_executable_product");

    let report = json!({"os": "macos", "project": project});
    let health = evaluate_doctor_health(&report, true);
    assert!(
        !health.warnings.iter().any(|w| w.check == "project_scheme"),
        "{:?}",
        health.warnings
    );
    let checks = crate::doctor_render::doctor_checks(&report, &[]);
    let line = checks.iter().find(|c| c.name == "Project").unwrap();
    assert_eq!(line.mark, crate::doctor_render::Mark::Ok);
    assert_eq!(line.summary, "Package.swift, product HelloPkg");
}

#[test]
fn embedded_cas_status_checks_the_l1_directory_without_creating_it() {
    let td = tempfile::tempdir().unwrap();
    let l1 = td.path().join("cache").join("cas-l1");
    let fresh = embedded_cas_status(&l1);
    assert_eq!(fresh["ready"], true, "{fresh}");
    assert!(!l1.exists(), "the check does not create the directory");

    let file = td.path().join("not-a-dir");
    fs::write(&file, "x").unwrap();
    let blocked = embedded_cas_status(&file.join("cas-l1"));
    assert_eq!(blocked["ready"], false);
    assert!(
        blocked["detail"]
            .as_str()
            .is_some_and(|d| d.contains("is not a directory")),
        "{blocked}"
    );
}

#[test]
fn signing_store_repairs_are_warnings_with_one_fix_each() {
    let report = json!({
        "os": "macos",
        "signing_store_summary": {
            "legacy_store_migration_needed": true,
            "corrupt_team_manifests": ["/store/TEAMA00001/manifest.json"],
        },
    });
    let causes = crate::doctor_render::root_causes(&evaluate_doctor_health(&report, false));
    assert!(
        causes.iter().any(|c| c.id == "signing_store_layout"
            && c.message.contains("legacy flat layout")
            && c.fix
                .as_deref()
                .is_some_and(|f| f.contains("xcloom provision"))),
        "{causes:?}"
    );
    assert!(causes.iter().any(|c| c
        .message
        .contains("/store/TEAMA00001/manifest.json is not valid JSON")));
    let clean = json!({
        "os": "macos",
        "signing_store_summary": {"legacy_store_migration_needed": false, "corrupt_team_manifests": []},
    });
    assert!(
        !crate::doctor_render::root_causes(&evaluate_doctor_health(&clean, false))
            .iter()
            .any(|c| c.id.starts_with("signing_store")),
        "a clean store reports nothing"
    );
}

/// A valid JSON `.xcloom.json` with a bad `platform` is a field to edit, not a syntax error to
/// fix or a file to regenerate with `init --force`.
#[test]
fn doctor_names_the_bad_config_field_and_how_to_fix_it() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("App.xcodeproj")).unwrap();
    fs::write(repo.path().join("App.xcodeproj/project.pbxproj"), "{}").unwrap();
    fs::write(
        repo.path().join(".xcloom.json"),
        r#"{"platform": "iphone"}"#,
    )
    .unwrap();
    let project = collect_doctor_project(repo.path()).unwrap();
    let report = json!({ "config_valid": true, "project": project });
    let health = evaluate_doctor_health(&report, false);
    let finding = health
        .failures
        .iter()
        .find(|f| f.check == "repo_config")
        .expect("repo_config failure");
    assert!(
        finding.message.contains("invalid `platform`"),
        "{}",
        finding.message
    );
    assert!(finding.message.contains("'iphone'"), "{}", finding.message);
    let fix = finding.remediation.as_deref().unwrap();
    assert!(fix.starts_with("Set `platform` to \"ios\" in "), "{fix}");
    assert!(fix.contains("\"ios\""), "{fix}");
    assert!(
        !fix.contains("syntax") && !fix.contains("init --force"),
        "{fix}"
    );
}
