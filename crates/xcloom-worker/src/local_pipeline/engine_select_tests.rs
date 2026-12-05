use super::*;

#[test]
fn options_only_xcodebuild_honors_keep_auto_off_the_direct_engine() {
    let base = |mode: &str| XcodebuildOnlySwitches {
        mode: mode.to_string(),
        ..XcodebuildOnlySwitches::default()
    };
    assert_eq!(xcodebuild_only_reason(&base("archive")), None);
    assert_eq!(xcodebuild_only_reason(&base("build")), None);

    type Set = fn(&mut XcodebuildOnlySwitches);
    let cases: [(&str, Set, &str); 7] = [
        ("build", |s| s.prebuilt_ipa = true, "--prebuilt-ipa"),
        ("build", |s| s.archive_path = true, "--archive"),
        ("build", |s| s.xcode_archive = true, "--xcode-archive"),
        (
            "archive",
            |s| s.config_xcode_archive = true,
            "archive_strategy",
        ),
        ("archive", |s| s.xcode_export = true, "--xcode-export"),
        (
            "testflight",
            |s| s.config_xcode_export = true,
            "export.strategy",
        ),
        (
            "archive",
            |s| s.allow_asc_writes = true,
            "--allow-asc-writes",
        ),
    ];
    for (mode, set, want) in cases {
        let mut s = base(mode);
        set(&mut s);
        let got = xcodebuild_only_reason(&s);
        assert!(
            got.as_deref().is_some_and(|r| r.contains(want)),
            "{mode} {want}: {got:?}"
        );
    }
    // The signing and export switches only matter when the run signs.
    for set in [
        (|s: &mut XcodebuildOnlySwitches| s.config_xcode_archive = true) as Set,
        |s| s.xcode_export = true,
        |s| s.config_xcode_export = true,
        |s| s.allow_asc_writes = true,
    ] {
        let mut s = base("build");
        set(&mut s);
        assert_eq!(xcodebuild_only_reason(&s), None, "{s:?}");
    }
}
