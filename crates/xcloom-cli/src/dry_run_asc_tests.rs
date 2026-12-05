use super::*;

fn strings(plan: &Value, key: &str) -> Vec<String> {
    plan[key]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

#[test]
fn archive_dry_run_lists_app_store_connect_only_when_writes_are_allowed() {
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    std::fs::create_dir_all(&xp).unwrap();
    std::fs::write(xp.join("project.pbxproj"), "SDKROOT = iphoneos;\n").unwrap();

    let read_only = BuildArgs {
        local: true,
        ..Default::default()
    };
    let plan = build_plan(&read_only, "archive", td.path(), None, &Execution::LocalMac).unwrap();
    assert!(strings(&plan, "external_changes").is_empty(), "{plan}");
    let steps = strings(&plan, "steps");
    let sign = steps
        .iter()
        .find(|s| s.starts_with("sign using"))
        .expect("sign step");
    assert!(
        sign.contains("App Store Connect is not contacted for signing"),
        "{sign}"
    );
    assert!(sign.contains("--allow-asc-writes"), "{sign}");
    assert!(!sign.contains("automatic provisioning"), "{sign}");

    let writes = BuildArgs {
        allow_asc_writes: true,
        ..read_only.clone()
    };
    let plan = build_plan(&writes, "archive", td.path(), None, &Execution::LocalMac).unwrap();
    let external = strings(&plan, "external_changes");
    assert_eq!(external.len(), 1, "{external:?}");
    assert!(external[0].contains("App Store Connect"), "{external:?}");
    assert!(
        external[0].contains("provisioning profiles"),
        "{external:?}"
    );

    // TestFlight without the flag: the real run stops before building. The plan lists every
    // step, with the stop marked first and the rest flagged as not run; nothing reaches ASC.
    let plan = build_plan(
        &read_only,
        "testflight",
        td.path(),
        None,
        &Execution::LocalMac,
    )
    .unwrap();
    assert_eq!(plan["ok"], true);
    assert_eq!(plan["stops_at_step"], 0);
    let steps = strings(&plan, "steps");
    assert!(
        steps[0].starts_with("STOP: stop before building"),
        "{steps:?}"
    );
    assert!(steps.len() > 4, "{steps:?}");
    assert!(
        steps[1..]
            .iter()
            .all(|s| s.starts_with("(not run without --allow-asc-writes) ")),
        "{steps:?}"
    );
    assert!(
        steps
            .last()
            .unwrap()
            .ends_with("upload the .ipa to App Store Connect"),
        "{steps:?}"
    );
    assert!(
        steps.iter().any(|s| s.contains("Guideline 2.5.2")),
        "{steps:?}"
    );
    assert!(strings(&plan, "external_changes").is_empty(), "{plan}");
    // Without --out the signing step says where the .ipa goes.
    let sign = steps.iter().find(|s| s.contains("sign using")).unwrap();
    assert!(
        sign.contains("local-work") && sign.contains(".ipa (deleted after the upload"),
        "{sign}"
    );
    let plan = build_plan(&writes, "testflight", td.path(), None, &Execution::LocalMac).unwrap();
    assert!(plan["stops_at_step"].is_null(), "{plan}");
    assert!(strings(&plan, "steps")
        .iter()
        .any(|s| s == "upload the .ipa to App Store Connect"));
    assert!(strings(&plan, "external_changes")
        .iter()
        .any(|s| s.starts_with("upload a new build")));
    assert!(!strings(&plan, "notes")
        .iter()
        .any(|n| n.contains("--allow-asc-writes")));
}

#[test]
fn archive_dry_run_describes_the_selected_archive_and_signing_path() {
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    std::fs::create_dir_all(&xp).unwrap();
    std::fs::write(xp.join("project.pbxproj"), "SDKROOT = iphoneos;\n").unwrap();
    let base = BuildArgs {
        local: true,
        engine: Some("xcodebuild".into()),
        ..Default::default()
    };
    let steps = strings(
        &build_plan(&base, "archive", td.path(), None, &Execution::LocalMac).unwrap(),
        "steps",
    );
    assert!(steps[0].starts_with("xcodebuild build "), "{steps:?}");
    assert!(steps[1].starts_with("assemble the .xcarchive"), "{steps:?}");

    let xc = BuildArgs {
        xcode_archive: true,
        ..base.clone()
    };
    let steps = strings(
        &build_plan(&xc, "archive", td.path(), None, &Execution::LocalMac).unwrap(),
        "steps",
    );
    assert!(steps[0].starts_with("xcodebuild archive "), "{steps:?}");
    assert!(
        !steps.iter().any(|s| s.starts_with("assemble")),
        "{steps:?}"
    );

    let adhoc = BuildArgs {
        engine: Some("direct".into()),
        adhoc_inspect: true,
        ..base
    };
    let plan = build_plan(&adhoc, "archive", td.path(), None, &Execution::LocalMac).unwrap();
    let steps = strings(&plan, "steps");
    assert!(steps[0].contains("Direct Engine"), "{steps:?}");
    // Without --out a Direct Engine archive writes no .ipa, and the step says so.
    let sign = steps.iter().find(|s| s.starts_with("sign ad-hoc")).unwrap();
    assert!(sign.contains("writes no .ipa without --out"), "{sign}");
    assert!(!plan.to_string().contains("Keychain"), "{plan}");
}

#[test]
fn dry_run_says_why_a_build_is_remote_or_local() {
    let td = tempfile::tempdir().unwrap();
    let cfg = XCLoomRepoConfig {
        slot: "default".into(),
        ..Default::default()
    };
    let remote = Execution::Remote {
        url: "http://127.0.0.1:1924".into(),
        slot: "default".into(),
    };
    let plan = build_plan(
        &BuildArgs::default(),
        "build",
        td.path(),
        Some(&cfg),
        &remote,
    )
    .unwrap();
    let why = plan["execution_reason"].as_str().unwrap();
    assert!(
        why.contains("\"slot\": \"default\" in .xcloom.json"),
        "{why}"
    );
    assert!(why.contains("--local"), "{why}");
    let steps = strings(&plan, "steps");
    assert!(
        steps
            .iter()
            .any(|s| s.starts_with("create a build of scheme")),
        "{steps:?}"
    );
    assert!(
        !steps.iter().any(|s| s.contains("build build")),
        "{steps:?}"
    );

    let local = BuildArgs {
        local: true,
        ..Default::default()
    };
    let plan = build_plan(&local, "build", td.path(), Some(&cfg), &Execution::LocalMac).unwrap();
    assert_eq!(plan["execution_reason"], "local because of --local");
    let plan = build_plan(
        &BuildArgs::default(),
        "build",
        td.path(),
        None,
        &Execution::LocalMac,
    )
    .unwrap();
    assert!(plan["execution_reason"]
        .as_str()
        .unwrap()
        .starts_with("local: no --remote"));
}
