use super::*;

#[test]
fn half_a_certificate_pair_is_a_usage_error_and_nothing_is_ad_hoc() {
    let p = Path::new("/tmp/does-not-matter.pem");
    for (cert, key, missing) in [(Some(p), None, "certificate"), (None, Some(p), "key")] {
        let err = signing_material_from_inputs(None, cert, key, "XCLOOM_P12_PASSWORD", None)
            .err()
            .expect("half a pair must fail");
        assert_eq!(crate::output::error_code(&err), "usage_error");
        assert!(
            format!("{err:#}").contains(&format!("only the {missing} was given")),
            "{err:#}"
        );
    }
    assert!(matches!(
        signing_material_from_inputs(None, None, None, "XCLOOM_P12_PASSWORD", None).unwrap(),
        SigningMaterial::AdHoc
    ));
}

fn report(issues: Vec<devux::PreflightIssue>) -> devux::PreflightReport {
    devux::PreflightReport {
        ok: !issues.iter().any(|i| i.severity == "error"),
        target: "/tmp/App.ipa".into(),
        method: "app-store".into(),
        bundle_id: "com.example.app".into(),
        short_version: "1.0.0".into(),
        build_version: "202611241535".into(),
        checks_passed: 20,
        summary: Default::default(),
        issues,
        elapsed_ms: 1.0,
        simulator_precheck: false,
        simulator_precheck_auto: false,
        simulator_build: false,
        scope: devux::PREFLIGHT_SCOPE_NOTE.into(),
        unchecked_boundaries: Vec::new(),
    }
}

fn issue(code: &str, severity: &str) -> devux::PreflightIssue {
    devux::PreflightIssue {
        code: code.into(),
        severity: severity.into(),
        message: format!("{code} finding"),
    }
}

#[test]
fn upload_identity_defaults_to_the_ipa_and_rejects_contradicting_flags() {
    let pre = report(vec![]);
    let id = UploadIdentity::resolve(&pre, None, None, None).unwrap();
    assert_eq!(
        id,
        UploadIdentity {
            bundle_id: "com.example.app".into(),
            short_version: "1.0.0".into(),
            build_number: "202611241535".into(),
        }
    );
    // Flags that agree with the .ipa are accepted.
    assert!(UploadIdentity::resolve(
        &pre,
        Some("com.example.app".into()),
        Some("1.0.0".into()),
        Some("202611241535".into())
    )
    .is_ok());

    for (flags, needle) in [
        (
            (Some("com.example.other"), None, None),
            "--bundle-id com.example.other does not match the .ipa (CFBundleIdentifier = com.example.app)",
        ),
        (
            (None, Some("1.0"), None),
            "--short-version 1.0 does not match the .ipa (CFBundleShortVersionString = 1.0.0)",
        ),
        (
            (None, None, Some("999")),
            "--build-number 999 does not match the .ipa (CFBundleVersion = 202611241535)",
        ),
    ] {
        let err = UploadIdentity::resolve(
            &pre,
            flags.0.map(String::from),
            flags.1.map(String::from),
            flags.2.map(String::from),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains(needle), "{err:#}");
        assert_eq!(crate::output::error_code(&err), "usage_error");
    }

    // Without a value in the .ipa the flag is required.
    let mut blank = report(vec![]);
    blank.build_version.clear();
    let err = UploadIdentity::resolve(&blank, None, None, None).unwrap_err();
    assert!(
        format!("{err:#}").contains("pass --build-number"),
        "{err:#}"
    );
}

#[test]
fn upload_dry_run_plan_says_checks_were_skipped_and_lists_what_they_found() {
    let pre = report(vec![
        issue("ITMS-90046", "error"),
        issue("ITMS-90047", "error"),
        issue("XCLOOM-PRIVACY-SDK-ONLY", "warning"),
    ]);
    let id = UploadIdentity::resolve(&pre, None, None, None).unwrap();
    let ipa = Path::new("/tmp/App.ipa");
    let plan = upload_asc_dry_run_plan(ipa, &id, "IOS", &pre, true, false, "", &[]);
    assert_eq!(plan["ok"], true);
    assert_eq!(plan["checks"]["itms_preflight"], "skipped");
    assert_eq!(
        plan["skipped_preflight_errors"].as_array().unwrap().len(),
        2
    );
    assert_eq!(plan["preflight_warnings"].as_array().unwrap().len(), 1);
    assert_eq!(
        plan["external_changes"][0],
        "upload /tmp/App.ipa to App Store Connect as com.example.app 1.0.0 (202611241535) for IOS"
    );

    let clean = report(vec![]);
    let plan = upload_asc_dry_run_plan(ipa, &id, "IOS", &clean, false, false, "", &[]);
    assert_eq!(plan["checks"]["itms_preflight"], "passed");
    assert!(plan.get("skipped_preflight_errors").is_none());

    // The gate the real upload applies blocks the same report.
    assert!(devux::require_appstore_preflight_ok(&pre).is_err());
    assert!(devux::require_appstore_preflight_ok(&clean).is_ok());
}

#[test]
fn upload_dry_run_plan_lists_blocking_findings_as_data_and_fails() {
    let mut pre = report(vec![
        issue("ITMS-90046", "error"),
        issue("ITMS-90047", "error"),
        issue("XCLOOM-PRIVACY-SDK-ONLY", "warning"),
    ]);
    pre.ok = false;
    let id = UploadIdentity::resolve(&pre, None, None, None).unwrap();
    let ipa = Path::new("/tmp/App.ipa");
    let plan = upload_asc_dry_run_plan(ipa, &id, "IOS", &pre, false, false, "", &[]);
    assert_eq!(plan["status"], "dry_run");
    assert_eq!(plan["ok"], false);
    assert_eq!(plan["would_upload"], false);
    assert_eq!(plan["checks"]["itms_preflight"], "failed");
    assert_eq!(plan["checks"]["guideline_2_5_2"], "passed");
    let errors = plan["preflight_errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2);
    assert_eq!(errors[0]["code"], "ITMS-90046");
    assert_eq!(plan["error"]["code"], "upload_blocked");
    let msg = plan["error"]["message"].as_str().unwrap();
    assert!(msg.contains("2 ITMS preflight error(s)"), "{msg}");
    assert!(!msg.contains('{'), "no JSON inside the message: {msg}");

    // 2.5.2 findings block even with --skip-preflight.
    let mut with_252 = pre.clone();
    with_252.issues.push(issue("XCLOOM-252-DYLIB", "error"));
    let plan = upload_asc_dry_run_plan(ipa, &id, "IOS", &with_252, true, false, "", &[]);
    assert_eq!(plan["ok"], false);
    assert_eq!(plan["checks"]["guideline_2_5_2"], "failed");
    assert_eq!(
        plan["guideline_2_5_2_findings"][0]["code"],
        "XCLOOM-252-DYLIB"
    );
    assert_eq!(
        plan["skipped_preflight_errors"].as_array().unwrap().len(),
        2
    );
    let msg = plan["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("1 Guideline 2.5.2 finding(s)") && !msg.contains("ITMS"),
        "{msg}"
    );

    // The real-upload gate names the codes in prose, not as embedded JSON.
    let err = format!(
        "{:#}",
        devux::require_appstore_preflight_ok(&pre).unwrap_err()
    );
    assert!(err.contains("ITMS-90046: ") && !err.contains("[{"), "{err}");
}

#[test]
fn skip_preflight_never_skips_signing_facts_that_make_an_upload_impossible() {
    let blocker = |code: &str, message: &str| devux::PreflightIssue {
        code: code.into(),
        severity: "error".into(),
        message: message.into(),
    };
    let pre = report(vec![
        blocker(
            "ITMS-90035",
            "ad-hoc signature (no signing certificate): devices and App Store Connect accept only code signed with an Apple Development or Apple Distribution certificate",
        ),
        blocker("ITMS-90174", "no embedded.mobileprovision"),
        blocker(
            "ITMS-90161",
            "embedded provisioning profile is a development profile, not an App Store distribution profile",
        ),
        issue("ITMS-90047", "error"),
    ]);
    let id = UploadIdentity::resolve(&pre, None, None, None).unwrap();
    let ipa = Path::new("/tmp/App.ipa");
    let plan = upload_asc_dry_run_plan(ipa, &id, "IOS", &pre, true, false, "", &[]);
    assert_eq!(plan["ok"], false);
    assert_eq!(plan["would_upload"], false);
    assert_eq!(plan["error"]["code"], "upload_blocked");
    assert_eq!(plan["checks"]["signing"], "failed");
    assert_eq!(plan["checks"]["itms_preflight"], "skipped");
    let codes: Vec<&str> = plan["upload_blockers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["code"].as_str().unwrap())
        .collect();
    assert_eq!(codes, ["ITMS-90035", "ITMS-90174", "ITMS-90161"]);
    // Only the skippable finding is listed as skipped.
    assert_eq!(plan["skipped_preflight_errors"][0]["code"], "ITMS-90047");
    let msg = plan["error"]["message"].as_str().unwrap();
    assert!(msg.contains("3 signing finding(s)"), "{msg}");

    // The real upload applies the same gate under --skip-preflight.
    let err = format!("{:#}", devux::require_upload_possible(&pre).unwrap_err());
    assert!(err.contains("ITMS-90174: "), "{err}");
    let skippable_only = report(vec![issue("ITMS-90047", "error")]);
    assert!(devux::require_upload_possible(&skippable_only).is_ok());
    let plan = upload_asc_dry_run_plan(ipa, &id, "IOS", &skippable_only, true, false, "", &[]);
    assert_eq!(plan["ok"], true);
    assert_eq!(plan["checks"]["signing"], "passed");
}

#[test]
fn sign_messages_name_the_target_instead_of_a_dot() {
    let target = Path::new("/tmp/out/Sample.app");
    assert_eq!(signed_item_label(target, target), "Sample.app");
    assert_eq!(
        signed_item_label(target, &target.join("PlugIns/Widget.appex")),
        "PlugIns/Widget.appex"
    );
}
