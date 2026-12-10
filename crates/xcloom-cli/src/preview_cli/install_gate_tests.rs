use super::*;
use crate::preview_cli::tests::{make_dev_profile, make_device_profile, synth_test_macho_arm64};
use clap::Parser;
use plist::{Dictionary, Value as PlistValue};
use std::fs;
use xcloom_test_support::PlistWriteNoSyncExt;

const TEAM: &str = "TEAM556677";

fn opts(repo: &Path) -> PreviewOptions {
    PreviewOptions {
        repo: repo.to_path_buf(),
        ..PreviewOptions::default()
    }
}

/// `Gate.app` (com.acme.gate, unsigned) with a production `GoogleService-Info.plist`.
fn gate_app(dir: &Path) -> PathBuf {
    let app = dir.join("Gate.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Gate"), synth_test_macho_arm64()).unwrap();
    let mut info = Dictionary::new();
    for (k, v) in [
        ("CFBundleExecutable", "Gate"),
        ("CFBundleIdentifier", "com.acme.gate"),
        ("CFBundlePackageType", "APPL"),
    ] {
        info.insert(k.into(), PlistValue::String(v.into()));
    }
    PlistValue::Dictionary(info)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    fs::write(
        app.join("GoogleService-Info.plist"),
        google("com.acme.gate"),
    )
    .unwrap();
    app
}

fn google(bundle_id: &str) -> Vec<u8> {
    let mut d = Dictionary::new();
    d.insert("BUNDLE_ID".into(), PlistValue::String(bundle_id.into()));
    let mut out = Vec::new();
    PlistValue::Dictionary(d).to_writer_xml(&mut out).unwrap();
    out
}

fn profile(dir: &Path, app_id: &str, development: bool) -> ProvisioningProfileMeta {
    let path = dir.join(format!("{app_id}-{development}.mobileprovision"));
    let bytes = if development {
        make_dev_profile(
            TEAM,
            &format!("{TEAM}.{app_id}"),
            &["00008140-000A1B2C3D4E5F62"],
            &[],
        )
    } else {
        make_device_profile(
            TEAM,
            &format!("{TEAM}.{app_id}"),
            &["00008140-000A1B2C3D4E5F62"],
            &[],
            false,
        )
    };
    fs::write(&path, bytes).unwrap();
    ProvisioningProfileMeta::from_file(&path).unwrap()
}

fn resolve(o: &PreviewOptions) -> Result<InstallChoice> {
    resolve_install_mode(o, PreviewCaller::Cli)
}

fn check(o: &PreviewOptions, app: &Path, prof: &ProvisioningProfileMeta) -> Result<GateOutcome> {
    let choice = resolve(o)?;
    check_preview_install(&GateRequest {
        opts: o,
        choice: &choice,
        src_app: app,
        team_id: TEAM,
        main_profile: prof,
        extension_profiles: &[],
        interactive: false,
    })
}

#[test]
fn install_mode_resolves_its_entitlements_default_and_suffix() {
    let td = tempfile::tempdir().unwrap();
    let mut o = opts(td.path());
    let side = resolve(&o).unwrap();
    assert_eq!(
        (side.mode, side.policy, side.suffix.as_str()),
        (InstallMode::SideBySide, EntitlementsPolicy::Auto, ".dev")
    );
    assert_eq!(side.dev_bundle_id("com.acme.gate"), "com.acme.gate.dev");
    assert_eq!(side.dev_bundle_id("com.acme.gate.dev"), "com.acme.gate.dev");

    o.install_mode = "in-place".into();
    let in_place = resolve(&o).unwrap();
    assert_eq!(
        (in_place.mode, in_place.policy, in_place.suffix.as_str()),
        (InstallMode::InPlace, EntitlementsPolicy::Verify, "")
    );
    assert_eq!(in_place.dev_bundle_id("com.acme.gate"), "com.acme.gate");
    o.entitlements = "strip".into();
    assert_eq!(resolve(&o).unwrap().policy, EntitlementsPolicy::Strip);
    o.install_mode = "over".into();
    assert!(resolve(&o).is_err());
}

/// Flags that contradict the install mode are refused instead of ignored, and MCP cannot install
/// in place unless the person running the server allowed it.
#[test]
fn contradicting_flags_and_unapproved_mcp_in_place_are_refused() {
    let td = tempfile::tempdir().unwrap();
    let refused =
        |o: &PreviewOptions, caller| format!("{:#}", resolve_install_mode(o, caller).unwrap_err());
    let mut o = opts(td.path());
    o.yes_share_container = true;
    assert!(
        refused(&o, PreviewCaller::Cli).starts_with(CODE_INSTALL_FLAGS),
        "--yes-share-container without in-place"
    );
    for bad in ["", "  ", "dev", ".dev/../x", ".."] {
        let o = PreviewOptions {
            bundle_id_suffix: Some(bad.into()),
            ..opts(td.path())
        };
        assert!(
            refused(&o, PreviewCaller::Cli).starts_with(CODE_INSTALL_FLAGS),
            "suffix {bad:?}"
        );
    }

    let mut o = opts(td.path());
    o.install_mode = "in-place".into();
    o.bundle_id_suffix = Some(".dev".into());
    assert!(refused(&o, PreviewCaller::Cli).starts_with(CODE_INSTALL_FLAGS));

    o.bundle_id_suffix = None;
    o.yes_share_container = true;
    let err = refused(
        &o,
        PreviewCaller::Mcp {
            in_place_allowed: false,
        },
    );
    assert!(err.starts_with(CODE_IN_PLACE_MCP), "{err}");
    assert!(err.contains(ENV_ALLOW_MCP_IN_PLACE), "{err}");
    let allowed = resolve_install_mode(
        &o,
        PreviewCaller::Mcp {
            in_place_allowed: true,
        },
    )
    .unwrap();
    assert_eq!(allowed.mode, InstallMode::InPlace);
    // Side by side over MCP needs no opt-in.
    assert!(resolve_install_mode(
        &opts(td.path()),
        PreviewCaller::Mcp {
            in_place_allowed: false
        }
    )
    .is_ok());
}

/// `in-place` never installs over the app silently: without `--yes-share-container` (and no
/// terminal to ask) it stops with the shared-container warning; an Ad Hoc profile or another
/// `--entitlements` stops it too.
#[test]
fn in_place_needs_a_development_profile_and_an_explicit_confirmation() {
    let td = tempfile::tempdir().unwrap();
    let app = gate_app(td.path());
    let dev = profile(td.path(), "com.acme.gate", true);
    let mut o = opts(td.path());
    o.install_mode = "in-place".into();

    let err = format!("{:#}", check(&o, &app, &dev).err().unwrap());
    assert!(
        err.starts_with("XCLOOM-PREVIEW-IN-PLACE-UNCONFIRMED"),
        "{err}"
    );
    assert!(
        err.contains("--yes-share-container") && err.contains("same data container"),
        "{err}"
    );

    o.yes_share_container = true;
    let ok = check(&o, &app, &dev).unwrap();
    assert_eq!(ok.packaging.install_mode, InstallMode::InPlace);
    assert_eq!(ok.report["install_mode"], "in-place");
    assert!(
        ok.notes.iter().any(|n| n.contains("App Store Connect")),
        "{:?}",
        ok.notes
    );

    let ad_hoc = profile(td.path(), "com.acme.gate", false);
    let err = format!("{:#}", check(&o, &app, &ad_hoc).err().unwrap());
    assert!(err.starts_with("XCLOOM-PREVIEW-IN-PLACE-PROFILE"), "{err}");

    o.entitlements = "auto".into();
    let err = format!("{:#}", check(&o, &app, &dev).err().unwrap());
    assert!(
        err.starts_with("XCLOOM-PREVIEW-IN-PLACE-ENTITLEMENTS"),
        "{err}"
    );
}

/// Side by side with `auto`: a production `GoogleService-Info.plist` blocks with the impact
/// table and three commands; a `.xcloom.json` `preview.overlay_files` replacement registered for
/// the `.dev` ID lets it through and is handed to packaging.
#[test]
fn side_by_side_blocks_on_the_google_plist_until_an_overlay_replaces_it() {
    let td = tempfile::tempdir().unwrap();
    let app = gate_app(td.path());
    let dev = profile(td.path(), "com.acme.gate.dev", true);
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("config/dev")).unwrap();
    let mut o = opts(&repo);
    o.target = Some(app.clone());

    let err = format!("{:#}", check(&o, &app, &dev).err().unwrap());
    assert!(err.starts_with("XCLOOM-PREVIEW-ENTITLEMENT-LOSS"), "{err}");
    assert!(err.contains("BLOCK  main app"), "{err}");
    let target = shell_word(&app.display().to_string());
    assert!(
        err.contains(&format!(
            "xcloom provision --dev-for {target} --team-id TEAM556677"
        )),
        "{err}"
    );
    assert!(
        err.contains(&format!(
            "xcloom preview --target {target} --entitlements strip"
        )),
        "{err}"
    );
    assert!(
        err.contains("--install-mode in-place --yes-share-container"),
        "{err}"
    );

    // .ipa and .xcarchive targets cannot use --dev-for and must fall back to explicit --bundle-id.
    for (name, is_dir) in [("Build.ipa", false), ("Build.xcarchive", true)] {
        let p = td.path().join(name);
        if is_dir {
            fs::create_dir_all(&p).unwrap();
        } else {
            fs::write(&p, b"PK").unwrap();
        }
        let mut o_art = opts(&repo);
        o_art.target = Some(p);
        let art_err = format!("{:#}", check(&o_art, &app, &dev).err().unwrap());
        assert!(
            art_err.contains("xcloom provision --bundle-id com.acme.gate.dev")
                && !art_err.contains("--dev-for"),
            "expected explicit --bundle-id fallback for {name}:\n{art_err}"
        );
    }

    fs::write(
        repo.join("config/dev/GoogleService-Info.plist"),
        google("com.acme.gate.dev"),
    )
    .unwrap();
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"preview": {"overlay_files": {"GoogleService-Info.plist": "config/dev/GoogleService-Info.plist"}}}"#,
    )
    .unwrap();
    let ok = check(&o, &app, &dev).unwrap();
    assert_eq!(ok.packaging.overlay_files.len(), 1);
    assert_eq!(
        ok.packaging.overlay_files[0].dest,
        "GoogleService-Info.plist"
    );
    assert_eq!(ok.report["install_mode"], "side-by-side");
}

/// The side-by-side command keeps a custom `--bundle-id-suffix` with the profiles made for it;
/// the in-place one (without profiles) leaves it out, since in place refuses it.
#[test]
fn the_rebuilt_preview_command_keeps_the_inputs_and_quotes_paths() {
    let mut o = opts(Path::new("/work/My App"));
    o.scheme = Some("Sky".into());
    o.team_id = "TEAM556677".into();
    o.live = true;
    o.no_overlay = true;
    o.install_mode = "in-place".into();
    o.entitlements = "strip".into();
    o.p12 = Some(PathBuf::from("id.p12"));
    o.profile = Some(PathBuf::from("dev.mobileprovision"));
    o.prepare_only = Some(PathBuf::from("out"));
    o.bundle_id_suffix = Some(".preview".into());
    assert_eq!(
        preview_command_line(&o, true),
        "xcloom preview --repo '/work/My App' --scheme Sky --team-id TEAM556677 --p12 id.p12 --bundle-id-suffix .preview --profile dev.mobileprovision --prepare-only out --live --no-overlay"
    );
    assert_eq!(
        preview_command_line(&o, false),
        "xcloom preview --repo '/work/My App' --scheme Sky --team-id TEAM556677 --p12 id.p12 --prepare-only out --live --no-overlay"
    );
    // Both parse as a real preview command (`--live` and `--prepare-only` exclude each other).
    o.live = false;
    for keep in [true, false] {
        let words = shlex::split(&preview_command_line(&o, keep)).unwrap();
        crate::Cli::try_parse_from(&words).unwrap();
    }
}

/// Producer and consumer of the stripped-entitlements list agree on the `Info.plist` key: the
/// packager writes it, the `.dev` overlay hub reads it.
#[test]
fn the_overlay_reads_the_stripped_entitlements_key_the_packager_writes() {
    let key = xcloom_pack::ota::install_mode::PLIST_KEY_STRIPPED_ENTITLEMENTS;
    assert!(
        xcloom_sim::XCLOOM_DEV_OVERLAY_SWIFT.contains(&format!("info?[\"{key}\"]")),
        "the overlay must read {key}"
    );
    assert!(xcloom_sim::XCLOOM_DEV_OVERLAY_SWIFT
        .contains("xcloomStrippedEntitlements(in: Bundle.main.infoDictionary)"));
}

/// `Gate.app` signed with an App Group, the way a real build carries its entitlements.
fn gate_app_with_group(dir: &Path) -> PathBuf {
    let app = gate_app(dir);
    let mut ent = Dictionary::new();
    ent.insert(
        "com.apple.security.application-groups".into(),
        PlistValue::Array(vec![PlistValue::String("group.com.acme.gate".into())]),
    );
    xcloom_sign::sign_app_tree_pure(
        &app,
        TEAM,
        &std::collections::BTreeMap::from([(app.clone(), ent)]),
        &xcloom_sign::SigningMaterial::AdHoc,
    )
    .unwrap();
    app
}

fn root_entry(signed_bundle_id: &str) -> xcloom_pack::ota::compat_audit::BundleCompat {
    xcloom_pack::ota::compat_audit::BundleCompat {
        path: String::new(),
        kind: BundleKind::Root,
        bundle_id: "com.acme.gate".into(),
        signed_bundle_id: signed_bundle_id.into(),
        profile: None,
        profile_channel: None,
        rewrites: Vec::new(),
        stripped: Vec::new(),
        findings: Vec::new(),
    }
}

/// The `.entitlements` files for `xcloom provision` carry the `.dev` containers (`rewrite`
/// applied), are never written through a symlink, and a bundle ID that is not a plain file name
/// gets no file.
#[test]
fn entitlements_files_name_dev_containers_and_never_follow_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let app = gate_app_with_group(td.path());
    let dir = td.path().join("preview-compat");
    fs::create_dir_all(&dir).unwrap();
    let outside = td.path().join("outside.txt");
    fs::write(&outside, b"keep").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("com.acme.gate.dev.entitlements")).unwrap();

    let audit = CompatAudit {
        bundles: vec![root_entry("com.acme.gate.dev")],
    };
    let files = write_entitlements_files(&dir, &app, &audit, ".dev");
    let path = dir.join("com.acme.gate.dev.entitlements");
    assert_eq!(files, [("com.acme.gate.dev".to_string(), path.clone())]);
    assert_eq!(fs::read(&outside).unwrap(), b"keep");
    assert!(fs::symlink_metadata(&path).unwrap().is_file());
    let written = PlistValue::from_file(&path).unwrap();
    assert_eq!(
        written.as_dictionary().unwrap()["com.apple.security.application-groups"],
        PlistValue::Array(vec![PlistValue::String("group.com.acme.gate.dev".into())])
    );

    for bad in [
        "../com.acme.gate.dev",
        "com.acme/gate",
        "com..acme",
        ".hidden",
    ] {
        let audit = CompatAudit {
            bundles: vec![root_entry(bad)],
        };
        assert!(
            write_entitlements_files(&dir, &app, &audit, ".dev").is_empty(),
            "{bad}"
        );
    }
    assert!(!td.path().join("com.acme.gate.dev.entitlements").exists());
}

fn resign_context(td: &Path, policy: EntitlementsPolicy, profile: PathBuf) -> PreviewResignContext {
    PreviewResignContext {
        stage_dir: td.join("stage"),
        team_id: TEAM.into(),
        bundle_id_suffix: ".dev".into(),
        packaging: PreviewPackaging::default(),
        entitlements_policy: policy,
        profile_path: profile,
        extra_profile_paths: Vec::new(),
        runtime_dylibs: Vec::new(),
        verified_runtime_dylibs: Vec::new(),
        tunnel_pairing_plist: Default::default(),
        signing_material: xcloom_sign::SigningMaterial::AdHoc,
        keychain_plan: None,
        device_udid: None,
        allowed_targets: Default::default(),
    }
}

/// A mid-session full-OTA rebuild runs the gate again: an App Group the branch added and the
/// `.dev` profile lacks stops `auto` instead of being dropped silently, and `strip` lists it.
#[test]
fn a_full_ota_rebuild_runs_the_entitlement_gate_again() {
    let td = tempfile::tempdir().unwrap();
    let app = gate_app_with_group(td.path());
    fs::write(
        app.join("GoogleService-Info.plist"),
        google("com.acme.gate.dev"),
    )
    .unwrap();
    let path = td.path().join("dev.mobileprovision");
    fs::write(
        &path,
        make_dev_profile(
            TEAM,
            &format!("{TEAM}.com.acme.gate.dev"),
            &["00008140-000A1B2C3D4E5F62"],
            &[],
        ),
    )
    .unwrap();

    let err = format!(
        "{:#}",
        recheck_for_repackage(
            &resign_context(td.path(), EntitlementsPolicy::Auto, path.clone()),
            &app
        )
        .unwrap()
        .unwrap_err()
    );
    assert!(err.starts_with(CODE_ENTITLEMENT_LOSS), "{err}");
    assert!(
        err.contains("com.apple.security.application-groups"),
        "{err}"
    );

    let packaging = recheck_for_repackage(
        &resign_context(td.path(), EntitlementsPolicy::Strip, path),
        &app,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        packaging.stripped_entitlements,
        ["main app: com.apple.security.application-groups"]
    );
}

/// The install flags are checked first: a contradicting flag, or an MCP in-place call the host
/// did not allow, stops before the `--live` session lock is taken and before the app is read or
/// built (the target here does not exist, which would otherwise be the error).
#[tokio::test]
async fn install_flags_are_refused_before_the_session_lock_and_the_build() {
    use super::super::session::execute_preview_internal;
    assert!(
        std::env::var(ENV_ALLOW_MCP_IN_PLACE).is_err(),
        "run without {ENV_ALLOW_MCP_IN_PLACE} in the environment"
    );
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let lock_dir =
        crate::preview_live::live_session_paths_for_repo(&fs::canonicalize(&repo).unwrap()).dir;
    let in_place = || PreviewOptions {
        install_mode: "in-place".into(),
        ..opts(&repo)
    };
    let cases = [
        (
            PreviewOptions {
                bundle_id_suffix: Some(".dev".into()),
                ..in_place()
            },
            false,
            CODE_INSTALL_FLAGS,
        ),
        (
            PreviewOptions {
                yes_share_container: true,
                ..opts(&repo)
            },
            false,
            CODE_INSTALL_FLAGS,
        ),
        (
            PreviewOptions {
                yes_share_container: true,
                ..in_place()
            },
            true,
            CODE_IN_PLACE_MCP,
        ),
    ];
    for (o, over_mcp, code) in cases {
        let o = PreviewOptions {
            target: Some(td.path().join("Missing.app")),
            live: true,
            ..o
        };
        let err = format!(
            "{:#}",
            execute_preview_internal(&o, over_mcp, None)
                .await
                .unwrap_err()
        );
        assert!(err.starts_with(code), "{err}");
        assert!(!lock_dir.exists(), "{err}: {}", lock_dir.display());
    }
}
