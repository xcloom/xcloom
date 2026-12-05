use crate::*;
use std::fs;

#[test]
fn cli_parses_engine_flag_for_build_command() {
    let cli = Cli::try_parse_from([
        "xcloom",
        "build",
        "--local",
        "--engine",
        "direct",
        "--scheme",
        "Food Truck",
    ])
    .unwrap();
    let Commands::Build(b) = cli.cmd else {
        panic!("expected Commands::Build");
    };
    assert_eq!(b.engine.as_deref(), Some("direct"));
    assert_eq!(b.to_build_args(true).engine.as_deref(), Some("direct"));
}

#[test]
fn cli_parses_hot_command_for_direct_engine() {
    let cli = Cli::try_parse_from([
        "xcloom",
        "hot",
        "--local",
        "--engine",
        "direct",
        "--platform",
        "ios",
        "--p12",
        "./dev.p12",
        "--repo",
        ".",
        "--file",
        "App/Main.swift",
        "--json",
    ])
    .unwrap();
    assert!(cli.json);
    let Commands::Hot(h) = cli.cmd else {
        panic!("expected Commands::Hot");
    };
    assert!(h.local);
    assert_eq!(h.engine.as_deref(), Some("direct"));
    assert_eq!(h.platform, "ios");
    assert_eq!(h.signing.p12, Some(PathBuf::from("./dev.p12")));
    assert_eq!(h.file, Some(PathBuf::from("App/Main.swift")));
}

#[test]
fn cli_parses_auto_engine_locked_packages_device_signing_and_branch_classify_ota_fallback() {
    // `build --engine auto --locked-packages --platform ios` + signing/profile flags
    let bcli = Cli::try_parse_from([
        "xcloom",
        "build",
        "--local",
        "--engine",
        "auto",
        "--locked-packages",
        "--platform",
        "ios",
        "--p12",
        "./dev.p12",
        "--profile",
        "./App.mobileprovision",
        "--extension-profile",
        "./Widget.mobileprovision",
    ])
    .unwrap();
    let Commands::Build(b) = bcli.cmd else {
        panic!("expected Commands::Build");
    };
    let ba = b.to_build_args(true);
    assert_eq!(ba.engine.as_deref(), Some("auto"));
    assert!(ba.locked_packages);
    assert_eq!(ba.platform, "ios");
    assert_eq!(ba.p12, Some(PathBuf::from("./dev.p12")));
    assert_eq!(ba.profile, Some(PathBuf::from("./App.mobileprovision")));
    assert_eq!(
        ba.extension_profile,
        vec![PathBuf::from("./Widget.mobileprovision")]
    );

    // `archive --locked-packages` and `testflight --locked-packages`
    let acli = Cli::try_parse_from(["xcloom", "archive", "--local", "--locked-packages"]).unwrap();
    let Commands::Archive(a) = acli.cmd else {
        panic!("expected Commands::Archive");
    };
    assert!(a.to_build_args(false).locked_packages);

    let tfcli =
        Cli::try_parse_from(["xcloom", "testflight", "--local", "--locked-packages"]).unwrap();
    let Commands::Testflight(tf) = tfcli.cmd else {
        panic!("expected Commands::Testflight");
    };
    assert!(tf.to_build_args(false).locked_packages);

    // `run --engine auto|direct|xcodebuild`
    let rcli = Cli::try_parse_from(["xcloom", "run", "--engine", "auto"]).unwrap();
    let Commands::Run(r) = rcli.cmd else {
        panic!("expected Commands::Run");
    };
    assert_eq!(r.engine.as_deref(), Some("auto"));

    // `branch classify` exposes `needs_full_ota`, `needs_cold_relaunch`, `in_process_safe`.
    let td = tempfile::tempdir().unwrap();
    let base_f = td.path().join("Base.swift");
    let target_f = td.path().join("Target.swift");
    fs::write(&base_f, "struct Card { let title: String }\n").unwrap();
    fs::write(
        &target_f,
        "struct Card { let title: String\n var count: Int = 0 }\n",
    )
    .unwrap();
    let rep = branches_cli::execute_classify(&base_f, &target_f).unwrap();
    assert_eq!(rep["in_process_safe"], false);
    assert_eq!(rep["needs_cold_relaunch"], true);
    assert_eq!(rep["needs_full_ota"], true);
    assert!(!rep["changed_layout_types"].as_array().unwrap().is_empty());
}

#[test]
fn cli_parses_direct_archive_and_test_flags() {
    let acli = Cli::try_parse_from([
        "xcloom",
        "archive",
        "--local",
        "--engine",
        "direct",
        "--platform",
        "ios",
        "--cert",
        "./dist.pem",
        "--key",
        "./dist.key",
        "--profile",
        "./AppStore.mobileprovision",
        "--extension-profile",
        "./Widget.mobileprovision",
        "--archive-out",
        "./App.xcarchive",
        "--out",
        "./App.ipa",
        "--json",
    ])
    .unwrap();
    let Commands::Archive(a) = acli.cmd else {
        panic!("expected Commands::Archive");
    };
    let ba = a.to_build_args(acli.json);
    assert_eq!(ba.engine.as_deref(), Some("direct"));
    assert_eq!(ba.platform, "ios");
    assert_eq!(ba.cert, Some(PathBuf::from("./dist.pem")));
    assert_eq!(ba.key, Some(PathBuf::from("./dist.key")));
    assert_eq!(
        ba.profile,
        Some(PathBuf::from("./AppStore.mobileprovision"))
    );
    assert_eq!(
        ba.extension_profile,
        vec![PathBuf::from("./Widget.mobileprovision")]
    );
    assert_eq!(ba.archive_out, Some(PathBuf::from("./App.xcarchive")));
    assert_eq!(ba.out, "./App.ipa");

    let tcli = Cli::try_parse_from([
        "xcloom",
        "test",
        "--local",
        "--engine",
        "direct",
        "--platform",
        "ios-simulator",
        "--scheme",
        "DemoTests",
        "--filter",
        "ClassicTests/testAdd",
        "--json",
    ])
    .unwrap();
    let Commands::Test(t) = tcli.cmd else {
        panic!("expected Commands::Test");
    };
    assert!(t.local);
    assert_eq!(t.engine.as_deref(), Some("direct"));
    assert_eq!(t.platform, "ios-simulator");
    assert_eq!(t.scheme, "DemoTests");
    assert_eq!(t.filter, vec!["ClassicTests/testAdd"]);
}
