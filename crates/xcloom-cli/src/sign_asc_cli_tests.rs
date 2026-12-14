use super::{keychain_import_is_interactive, run_bundle_spm_cmd};
use crate::args::BundleSpmArgs;
use crate::output::Output;
use std::fs;
use xcloom_core::plist_ext::read_plist_preserving_format;

fn minimal_arm64_macho_for_cli_test() -> Vec<u8> {
    let mut buf = vec![0u8; 0x8000];
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&144u32.to_le_bytes());
    buf[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    buf[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c0 + 4..c0 + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    buf[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    buf[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());

    let c1 = 104usize;
    buf[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    buf[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    buf[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    buf[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    buf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    buf
}

#[test]
fn import_keychain_tty_guard_checks_stdin_only_allowing_piped_stdout() {
    assert!(keychain_import_is_interactive(true, true));
    assert!(
        keychain_import_is_interactive(true, false),
        "piping stdout (e.g. `--json | jq`) from an interactive terminal must be allowed"
    );
    assert!(!keychain_import_is_interactive(false, true));
    assert!(!keychain_import_is_interactive(false, false));
}

#[test]
fn bundle_spm_cli_wires_sdk_flag_into_info_plist_metadata() {
    let td = tempfile::tempdir().unwrap();
    let bin_path = td.path().join("CliSdkDemo");
    fs::write(&bin_path, minimal_arm64_macho_for_cli_test()).unwrap();

    let sdk_dir = td.path().join("iPhoneOS18.2.sdk");
    fs::create_dir_all(&sdk_dir).unwrap();
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        r#"{"CanonicalName":"iphoneos18.2","Version":"18.2","DefaultDeploymentTarget":"17.4","BuildVersion":"22C150"}"#,
    )
    .unwrap();

    let app_dir = td.path().join("CliSdkDemo.app");
    run_bundle_spm_cmd(
        BundleSpmArgs {
            binary: bin_path.clone(),
            out_app: app_dir.clone(),
            out_ipa: None,
            product_name: "CliSdkDemo".to_string(),
            bundle_id: "io.xcloom.fixture.clisdk".to_string(),
            short_version: "1.0.0".to_string(),
            build_number: "1".to_string(),
            min_os: "17.4".to_string(),
            resources: Vec::new(),
            entitlements: None,
            profile: None,
            team_id: String::new(),
            cert: None,
            key: None,
            p12: None,
            p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
            chain: None,
            sdk: Some(sdk_dir),
            json: false,
        },
        Output::new(false),
    )
    .expect("bundle-spm --sdk must probe SDKSettings.json and sign cleanly");

    let (pl, _) = read_plist_preserving_format(&app_dir.join("Info.plist")).unwrap();
    assert_eq!(
        pl.get("DTSDKName").and_then(|v| v.as_string()),
        Some("iphoneos18.2")
    );
    assert_eq!(
        pl.get("DTSDKBuild").and_then(|v| v.as_string()),
        Some("22C150")
    );

    let missing_err = run_bundle_spm_cmd(
        BundleSpmArgs {
            binary: bin_path,
            out_app: td.path().join("MissingSdk.app"),
            out_ipa: None,
            product_name: "CliSdkDemo".to_string(),
            bundle_id: "io.xcloom.fixture.clisdk".to_string(),
            short_version: "1.0.0".to_string(),
            build_number: "1".to_string(),
            min_os: "17.4".to_string(),
            resources: Vec::new(),
            entitlements: None,
            profile: None,
            team_id: String::new(),
            cert: None,
            key: None,
            p12: None,
            p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
            chain: None,
            sdk: Some(td.path().join("DoesNotExist.sdk")),
            json: false,
        },
        Output::new(false),
    )
    .expect_err("bundle-spm --sdk with nonexistent dir must fail");
    assert!(
        format!("{missing_err:#}").contains("SDK directory does not exist"),
        "unexpected error: {missing_err:#}"
    );
}

#[test]
fn pack_ipa_cli_omitting_signing_identity_defers_to_method_default() {
    use clap::Parser;
    let parsed = crate::Cli::try_parse_from([
        "xcloom",
        "pack-ipa",
        "Sample.xcarchive",
        "Sample.ipa",
        "--rust-sign",
        "--method",
        "development",
        "--no-fallback",
    ])
    .expect("pack-ipa CLI flags must parse");
    let crate::Commands::PackIpa(args) = parsed.cmd else {
        panic!("expected PackIpa command");
    };
    assert!(
        args.signing_identity.is_empty(),
        "omitting --signing-identity must stay empty so plan_ipa_signing selects the method/platform default (got {:?})",
        args.signing_identity
    );
}
