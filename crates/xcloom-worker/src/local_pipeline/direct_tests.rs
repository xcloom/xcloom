use super::*;

#[test]
fn infer_default_direct_scheme_prefers_sole_shared_xcscheme_over_xcodeproj_name() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Duet.xcodeproj");
    let schemes_dir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_dir).unwrap();
    fs::write(proj.join("project.pbxproj"), "// minimal").unwrap();
    fs::write(
        schemes_dir.join("DuetApp.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES">
    <BuildableReference BuildableName="Duet.app" BlueprintName="Duet" ReferencedContainer="container:Duet.xcodeproj"/>
  </BuildActionEntry></BuildActionEntries></BuildAction>
</Scheme>"#,
    )
    .unwrap();

    assert_eq!(
        infer_default_direct_scheme(td.path(), &proj, &[]).as_deref(),
        Some("DuetApp")
    );
    assert_eq!(
        infer_default_direct_scheme(
            td.path(),
            &proj,
            &["-project".to_string(), "Duet.xcodeproj".to_string()]
        )
        .as_deref(),
        Some("DuetApp")
    );

    // A sole non-app (`*Tests` / `.appex`) shared scheme must NOT be blindly auto-selected,
    // so omitting `--scheme` falls back cleanly to `select_application_target(None)`.
    let td_non_app = tempfile::tempdir().unwrap();
    let proj_non_app = td_non_app.path().join("Solo.xcodeproj");
    let schemes_non_app = proj_non_app.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_non_app).unwrap();
    fs::write(proj_non_app.join("project.pbxproj"), "// minimal").unwrap();
    fs::write(
        schemes_non_app.join("SoloTests.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries><BuildActionEntry buildForTesting="YES">
    <BuildableReference BuildableName="SoloTests.xctest" BlueprintName="SoloTests" ReferencedContainer="container:Solo.xcodeproj"/>
  </BuildActionEntry></BuildActionEntries></BuildAction>
</Scheme>"#,
    )
    .unwrap();
    assert_eq!(
        infer_default_direct_scheme(td_non_app.path(), &proj_non_app, &[]),
        None
    );
}

#[test]
fn resolve_direct_remote_cas_config_reads_namespace_only_from_trusted_config() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"remote_cas":"http://127.0.0.1:1925","remote_cas_namespace":"team-ios"}"#,
    )
    .unwrap();
    let fb = td.path().join("trusted-fb.json");
    fs::write(
        &fb,
        r#"{"remote_cas":"http://127.0.0.1:1925","remote_cas_namespace":"trusted-ci"}"#,
    )
    .unwrap();

    let trusted =
        resolve_direct_remote_cas_config(None, Some("tok"), false, false, &repo, Some(&fb))
            .expect("trusted repo resolves remote cas");
    assert_eq!(trusted.namespace.as_deref(), Some("team-ios"));
    assert!(!trusted.read_only);

    let untrusted =
        resolve_direct_remote_cas_config(None, Some("tok"), false, true, &repo, Some(&fb))
            .expect("untrusted pr uses fallback config");
    assert_eq!(
        untrusted.namespace.as_deref(),
        Some("trusted-ci"),
        "untrusted-pr must never read namespace from untrusted repo .xcloom.json"
    );
    assert!(untrusted.read_only);
}

#[test]
fn remote_cas_override_preserves_server_rw_while_local_untrusted_pr_stays_read_only() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    // 1. Hosted Beta worker override with `read_only = false` and hooks locked (the worker
    //    sets explicit capabilities) preserves R/W and permits Direct-CAS push.
    let mut server_rw_cfg = xcloom_cas::DirectRemoteCasConfig::new("https://api.xcloom.dev");
    server_rw_cfg.read_only = false;
    let hosted_own_repo = LocalBuildOptions {
        untrusted_pr: true,
        capabilities: Some(crate::job_capabilities::JobSecurityCapabilities {
            read_only_cache: false,
            lock_hooks_and_plugins: true,
            ..Default::default()
        }),
        remote_cas_read_only: false,
        remote_cas_config_override: Some(server_rw_cfg.clone()),
        ..Default::default()
    };
    let eff_rw = resolve_effective_direct_remote_cas_config(&hosted_own_repo, &repo)
        .expect("override config present");
    assert!(!eff_rw.read_only);
    assert!(should_push_direct_remote_cas(
        &hosted_own_repo,
        eff_rw.read_only
    ));
    // Without explicit capabilities `untrusted_pr` means a read-only cache: no push even
    // through a writable override.
    let legacy = LocalBuildOptions {
        capabilities: None,
        ..hosted_own_repo.clone()
    };
    assert!(!should_push_direct_remote_cas(&legacy, false));

    // 2. Explicit `opts.remote_cas_read_only = true` overrides even an R/W override config.
    let hosted_ro_opt = LocalBuildOptions {
        untrusted_pr: true,
        remote_cas_read_only: true,
        remote_cas_config_override: Some(server_rw_cfg),
        ..Default::default()
    };
    let eff_ro_opt = resolve_effective_direct_remote_cas_config(&hosted_ro_opt, &repo).unwrap();
    assert!(eff_ro_opt.read_only);
    assert!(!should_push_direct_remote_cas(
        &hosted_ro_opt,
        eff_ro_opt.read_only
    ));

    // 3. Hosted Beta fork PR (`override.read_only = true`) stays read-only and never pushes.
    let mut server_ro_cfg = xcloom_cas::DirectRemoteCasConfig::new("https://api.xcloom.dev");
    server_ro_cfg.read_only = true;
    let hosted_fork_pr = LocalBuildOptions {
        untrusted_pr: true,
        remote_cas_config_override: Some(server_ro_cfg),
        ..Default::default()
    };
    let eff_fork = resolve_effective_direct_remote_cas_config(&hosted_fork_pr, &repo).unwrap();
    assert!(eff_fork.read_only);
    assert!(!should_push_direct_remote_cas(
        &hosted_fork_pr,
        eff_fork.read_only
    ));

    // 4. Local CLI `--untrusted-pr` (no override) ALWAYS forces `read_only = true` and never pushes.
    let local_untrusted = LocalBuildOptions {
        untrusted_pr: true,
        remote_cas_url: Some("https://api.xcloom.dev".into()),
        remote_cas_token: Some("tok".into()),
        remote_cas_read_only: false,
        remote_cas_config_override: None,
        ..Default::default()
    };
    let eff_local = resolve_effective_direct_remote_cas_config(&local_untrusted, &repo).unwrap();
    assert!(eff_local.read_only);
    assert!(!should_push_direct_remote_cas(&local_untrusted, false));
    assert!(!should_push_direct_remote_cas(
        &local_untrusted,
        eff_local.read_only
    ));
}

#[test]
fn resolve_local_upload_symbols_defaults_true_for_archive_testflight_and_honors_explicit_false() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    // No config file: defaults true for archive/testflight, false for build.
    assert!(resolve_local_upload_symbols(
        None, &repo, None, false, None, "archive"
    ));
    assert!(resolve_local_upload_symbols(
        None,
        &repo,
        None,
        false,
        None,
        "testflight"
    ));
    assert!(!resolve_local_upload_symbols(
        None, &repo, None, false, None, "build"
    ));

    // Config file omitting export.upload_symbols: still defaults true for archive/testflight.
    fs::write(repo.join(".xcloom.json"), r#"{"scheme":"Demo"}"#).unwrap();
    let vcfg_default = XCLoomRepoConfig::default();
    assert!(resolve_local_upload_symbols(
        None,
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "archive"
    ));
    // Explicit CLI `--no-upload-symbols` (`Some(false)`) overrides default and `.xcloom.json`.
    assert!(!resolve_local_upload_symbols(
        Some(false),
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "archive"
    ));
    assert!(!resolve_local_upload_symbols(
        Some(false),
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "testflight"
    ));

    // Explicit `"export": { "upload_symbols": false }` disables symbols unless overridden `Some(true)`.
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"scheme":"Demo","export":{"upload_symbols":false}}"#,
    )
    .unwrap();
    assert!(!resolve_local_upload_symbols(
        None,
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "archive"
    ));
    assert!(!resolve_local_upload_symbols(
        None,
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "testflight"
    ));
    assert!(resolve_local_upload_symbols(
        Some(true),
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "archive"
    ));

    // Explicit `"export": { "upload_symbols": true }` enables symbols even for build,
    // and explicit CLI `--no-upload-symbols` (`Some(false)`) STILL overrides it!
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"scheme":"Demo","export":{"upload_symbols":true}}"#,
    )
    .unwrap();
    assert!(resolve_local_upload_symbols(
        None,
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "build"
    ));
    assert!(!resolve_local_upload_symbols(
        Some(false),
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "archive"
    ));
    assert!(!resolve_local_upload_symbols(
        Some(false),
        &repo,
        Some(&vcfg_default),
        false,
        None,
        "testflight"
    ));
}

#[test]
fn direct_signing_channel_probe_order_matches_requested_mode_and_export_method() {
    use xcloom_sign::profile::ProfileChannel;
    assert_eq!(
        direct_signing_channel_probe_order("build", ExportMethod::AppStore, false),
        vec![ProfileChannel::Development]
    );
    assert_eq!(
        direct_signing_channel_probe_order("testflight", ExportMethod::AdHoc, true),
        vec![ProfileChannel::AppStore]
    );
    assert_eq!(
        direct_signing_channel_probe_order("archive", ExportMethod::AdHoc, true),
        vec![ProfileChannel::AdHoc]
    );
    assert_eq!(
        direct_signing_channel_probe_order("archive", ExportMethod::Development, true),
        vec![ProfileChannel::Development]
    );
    assert_eq!(
        direct_signing_channel_probe_order("archive", ExportMethod::Enterprise, true),
        vec![ProfileChannel::Enterprise]
    );
    assert_eq!(
        direct_signing_channel_probe_order("archive", ExportMethod::AppStore, true),
        vec![ProfileChannel::AppStore]
    );
    assert_eq!(
        direct_signing_channel_probe_order("archive", ExportMethod::AdHoc, false),
        vec![ProfileChannel::AdHoc, ProfileChannel::Development]
    );
}
