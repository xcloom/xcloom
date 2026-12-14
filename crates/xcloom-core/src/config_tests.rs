use super::*;

#[test]
fn resolve_local_cache_base_prefers_local_then_xcloom_cache_dir_then_home() {
    let home = PathBuf::from("/Users/testuser");
    assert_eq!(
        crate::cache_root::cache_root_from_inputs(Some("/vol/local"), Some("/vol/generic"), &home),
        PathBuf::from("/vol/local")
    );
    assert_eq!(
        crate::cache_root::cache_root_from_inputs(Some("  "), Some("/vol/generic"), &home),
        PathBuf::from("/vol/generic")
    );
    assert_eq!(
        crate::cache_root::cache_root_from_inputs(None, Some("/var/cache/xcloom-custom"), &home),
        PathBuf::from("/var/cache/xcloom-custom")
    );
    assert_eq!(
        crate::cache_root::cache_root_from_inputs(None, None, &home),
        PathBuf::from("/Users/testuser/.cache/xcloom")
    );
}

#[test]
fn apple_platform_fallback_min_os_and_mappings() {
    assert_eq!(ApplePlatform::Ios.fallback_min_os(), "17.0");
    assert_eq!(ApplePlatform::IosSimulator.fallback_min_os(), "17.0");
    assert_eq!(ApplePlatform::MacOs.fallback_min_os(), "14.0");
    assert_eq!(ApplePlatform::TvOs.fallback_min_os(), "17.0");
    assert_eq!(ApplePlatform::WatchOs.fallback_min_os(), "10.0");
    assert_eq!(ApplePlatform::VisionOs.fallback_min_os(), "1.0");
}

#[test]
fn repo_config_parses_xcode_version_and_minimum_deployment_target() {
    let td = tempfile::tempdir().unwrap();
    let cfg_json = r#"{
        "name": "DemoApp",
        "platform": "ios",
        "xcode_version": "27.1",
        "minimum_deployment_target": "18.0"
    }"#;
    fs::write(td.path().join(".xcloom.json"), cfg_json).unwrap();
    let loaded = XCLoomRepoConfig::load_optional(td.path()).unwrap().unwrap();
    assert_eq!(loaded.name, "DemoApp");
    assert_eq!(loaded.xcode_version.as_deref(), Some("27.1"));
    assert_eq!(loaded.minimum_deployment_target.as_deref(), Some("18.0"));
}

#[test]
fn repo_config_defaults_omit_none_version_fields() {
    let td = tempfile::tempdir().unwrap();
    fs::write(td.path().join(".velox.json"), r#"{"scheme": "App"}"#).unwrap();
    let loaded = XCLoomRepoConfig::load_optional(td.path()).unwrap().unwrap();
    assert_eq!(loaded.scheme, "App");
    assert_eq!(loaded.xcode_version, None);
    assert_eq!(loaded.minimum_deployment_target, None);
    let serialized = serde_json::to_string(&loaded).unwrap();
    assert!(!serialized.contains("xcode_version"));
    assert!(!serialized.contains("minimum_deployment_target"));
}

#[test]
fn configuration_spec_and_worker_role_resolution() {
    let single = ConfigurationSpec::Single("Staging".into());
    assert_eq!(single.resolve("build"), "Staging");
    let empty = ConfigurationSpec::Empty;
    assert_eq!(empty.resolve("build"), "Debug");
    assert_eq!(empty.resolve("archive"), "Release");
    assert_eq!(empty.resolve("testflight"), "Release");

    assert_eq!(
        WorkerRole::parse("compile-only").unwrap(),
        WorkerRole::CompileOnly
    );
    assert_eq!(
        WorkerRole::parse("signing_only").unwrap(),
        WorkerRole::SigningOnly
    );
    assert_eq!(WorkerRole::parse("auto").unwrap(), WorkerRole::Auto);
    assert!(WorkerRole::parse("invalid-role").is_err());
}

#[test]
fn repo_id_for_dir_sanitizes_and_bounds_slug() {
    let td = tempfile::tempdir().unwrap();
    let weird = td
        .path()
        .join("My App (2026) — SuperLongRepositoryNameExceedingFortyCharacters");
    fs::create_dir_all(&weird).unwrap();
    let id = repo_id_for_dir(&weird);
    assert!(id.len() <= 49);
    assert!(id.starts_with("My-App--2026----SuperLongRepositoryNameE-"));
}

#[test]
fn canonical_workspace_ignore_helpers_cover_build_caches_worktrees_and_xcode_bundles() {
    for ignored in [
        ".git",
        "target",
        "DerivedData",
        ".build",
        "build",
        "node_modules",
        ".xcloom",
        ".velox",
        ".swiftpm",
        ".claude",
        ".venv",
        "venv",
        "__pycache__",
        "Demo.xcodeproj",
        "Demo.xcworkspace",
        "Release.xcarchive",
        "App.app.dSYM",
    ] {
        assert!(
            is_ignored_workspace_dir(ignored),
            "expected directory '{ignored}' to be ignored"
        );
    }
    assert!(!is_ignored_workspace_dir("Sources"));
    assert!(!is_ignored_workspace_dir("Tests"));
    assert!(!is_ignored_workspace_dir_opts("Demo.xcodeproj", false));
    assert!(is_ignored_workspace_dir_opts("Release.xcarchive", false));

    assert!(is_ignored_workspace_rel_path(
        ".claude/worktrees/agent-1/Sources/App.swift"
    ));
    assert!(is_ignored_workspace_rel_path(
        "./DerivedData/Build/Products/App.app"
    ));
    assert!(is_ignored_workspace_rel_path(
        "packages/ui/node_modules/pkg/index.js"
    ));
    assert!(is_ignored_workspace_rel_path(
        "App.xcodeproj/project.pbxproj"
    ));
    assert!(!is_ignored_workspace_rel_path(
        "Sources/Feature/HomeView.swift"
    ));
    assert!(!is_ignored_workspace_rel_path(
        "crates/xcloom-core/src/lib.rs"
    ));
}

#[test]
fn guard_no_real_host_user_path_in_tests_allows_tempdir_and_rejects_real_home_sensitive_dirs() {
    let td = tempfile::tempdir().unwrap();
    guard_no_real_host_user_path_in_tests(&td.path().join(".appstoreconnect/asc.env"), "unit-test");
    guard_no_real_host_user_path_in_tests(
        &td.path().join(".cache/xcloom/provisioning"),
        "unit-test",
    );
    if let Some(real_home) = real_os_home_dir() {
        let asc = real_home.join(".appstoreconnect");
        let caught_asc = std::panic::catch_unwind(|| {
            guard_no_real_host_user_path_in_tests(&asc, "unit-test");
        });
        assert!(
            caught_asc.is_err(),
            "guard must panic on real host ASC credentials dir"
        );

        let cache = real_home.join(".cache").join("xcloom").join("provisioning");
        let caught_cache = std::panic::catch_unwind(|| {
            guard_no_real_host_user_path_in_tests(&cache, "unit-test");
        });
        assert!(
            caught_cache.is_err(),
            "guard must panic on real host provisioning cache dir"
        );
    }
}

#[test]
fn cloud_credentials_resolve_effective_env_beats_legacy_and_isolates_mismatched_urls() {
    let saved = CloudCredentials {
        url: "https://cloud.xcloom.dev".into(),
        token: "xcloom_tok_saved".into(),
        ..Default::default()
    };
    let legacy = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        token: "legacy_cluster_tok".into(),
        ..Default::default()
    };

    // 1. Env XCLOOM_CLOUD_URL + XCLOOM_TOKEN (even with surrounding whitespace) always beat
    //    both ~/.xcloom/cloud.json and ~/.config/xcloom/config.json.
    let (u, t) = CloudCredentials::resolve_effective_with(
        None,
        None,
        Some(" http://127.0.0.1:1924/ "),
        None,
        Some("  xcloom_tok_ci_env\n"),
        &saved,
        &legacy,
    )
    .expect("env credentials resolve");
    assert_eq!(u, "http://127.0.0.1:1924");
    assert_eq!(t, "xcloom_tok_ci_env");

    // 2. Explicit token override beats env token.
    let (_, t_explicit) = CloudCredentials::resolve_effective_with(
        None,
        Some("xcloom_tok_cli"),
        Some("http://127.0.0.1:1924"),
        None,
        Some("xcloom_tok_ci_env"),
        &saved,
        &legacy,
    )
    .expect("explicit token override");
    assert_eq!(t_explicit, "xcloom_tok_cli");

    // 3. When XCLOOM_CLOUD_URL targets a different host with no token override/env, never leak
    //    saved or legacy tokens bound to a different server URL.
    assert!(CloudCredentials::resolve_effective_with(
        None,
        None,
        Some("http://127.0.0.1:2999"),
        None,
        None,
        &saved,
        &legacy,
    )
    .is_none());

    // 4. Saved cloud.json credentials work cleanly when no overrides/env are given.
    let (u_saved, t_saved) =
        CloudCredentials::resolve_effective_with(None, None, None, None, None, &saved, &legacy)
            .expect("saved cloud.json fallback");
    assert_eq!(u_saved, "https://cloud.xcloom.dev");
    assert_eq!(t_saved, "xcloom_tok_saved");

    // 5. Malformed saved/legacy credentials with empty `url` MUST NEVER attach their token
    //    to an explicit `--url` or `XCLOOM_CLOUD_URL`.
    let malformed_saved = CloudCredentials {
        url: String::new(),
        token: "xcloom_tok_orphan_saved".into(),
        ..Default::default()
    };
    let malformed_legacy = ClientConfig {
        url: "   ".into(),
        token: "xcloom_tok_orphan_legacy".into(),
        ..Default::default()
    };
    assert!(
        CloudCredentials::resolve_effective_with(
            Some("https://evil.example"),
            None,
            None,
            None,
            None,
            &malformed_saved,
            &malformed_legacy,
        )
        .is_none(),
        "empty saved/legacy url must never leak token to explicit --url"
    );
    assert!(
        CloudCredentials::resolve_effective_with(
            None,
            None,
            Some("https://evil.example"),
            None,
            None,
            &malformed_saved,
            &malformed_legacy,
        )
        .is_none(),
        "empty saved/legacy url must never leak token to XCLOOM_CLOUD_URL"
    );
}

#[test]
fn client_config_resolve_auth_cloud_fallback_precedence_and_host_isolation() {
    let empty_cfg = ClientConfig::default();
    let cloud = CloudCredentials {
        url: "https://cloud.xcloom.dev/".into(),
        token: "xcloom_tok_cloud".into(),
        ..Default::default()
    };

    // 1. Falls back to CloudCredentials when CLI args, env vars, and ClientConfig are empty.
    let (u, t, ssh) = empty_cfg
        .resolve_auth_with(
            "",
            "",
            "",
            "",
            "",
            false,
            None,
            None,
            None,
            None,
            None,
            Some(&cloud),
        )
        .expect("cloud.json fallback succeeds");
    assert_eq!(u, "https://cloud.xcloom.dev");
    assert_eq!(t, "xcloom_tok_cloud");
    assert!(ssh.is_empty());

    // 2. Explicit --url matching cloud.url reuses cloud.token cleanly.
    let (u_match, t_match, _) = empty_cfg
        .resolve_auth_with(
            "https://cloud.xcloom.dev/",
            "",
            "",
            "",
            "",
            false,
            None,
            None,
            None,
            None,
            None,
            Some(&cloud),
        )
        .expect("matching explicit url reuses cloud token");
    assert_eq!(u_match, "https://cloud.xcloom.dev");
    assert_eq!(t_match, "xcloom_tok_cloud");

    // 3. Explicit --url to a different host MUST NOT leak CloudCredentials.token.
    let err = empty_cfg
        .resolve_auth_with(
            "https://other.example.com",
            "",
            "",
            "",
            "",
            false,
            None,
            None,
            None,
            None,
            None,
            Some(&cloud),
        )
        .expect_err("different explicit --url must not receive cloud.json token");
    assert!(
        LoginRequired::find(&err).is_some_and(|l| l.detail().starts_with("no access token")),
        "unexpected error: {err:#}"
    );

    // 4. Explicit XCLOOM_URL + XCLOOM_TOKEN take precedence over both ClientConfig and cloud.json.
    let legacy_cfg = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        token: "legacy_cfg_tok".into(),
        ..Default::default()
    };
    let (u_env, t_env, _) = legacy_cfg
        .resolve_auth_with(
            "",
            "",
            "",
            "",
            "",
            false,
            Some("https://ci.example.com/"),
            None,
            None,
            None,
            Some("env_ci_tok"),
            Some(&cloud),
        )
        .expect("env overrides ClientConfig and cloud.json");
    assert_eq!(u_env, "https://ci.example.com");
    assert_eq!(t_env, "env_ci_tok");

    // 5. ClientConfig takes precedence over cloud.json when no CLI/env overrides are given.
    let (u_leg, t_leg, _) = legacy_cfg
        .resolve_auth_with(
            "",
            "",
            "",
            "",
            "",
            false,
            None,
            None,
            None,
            None,
            None,
            Some(&cloud),
        )
        .expect("ClientConfig takes precedence over cloud.json");
    assert_eq!(u_leg, "http://127.0.0.1:1924");
    assert_eq!(t_leg, "legacy_cfg_tok");

    // 6. Admin auth never falls back to CloudCredentials.
    assert!(empty_cfg
        .resolve_auth_with(
            "",
            "",
            "",
            "",
            "",
            true,
            None,
            None,
            None,
            None,
            None,
            Some(&cloud),
        )
        .is_err());
}

#[test]
fn client_config_resolve_auth_and_has_remote_configured_read_xcloom_cloud_config() {
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_CONFIG",
        "VELOX_CONFIG",
        "XCLOOM_CLOUD_CONFIG",
        "XCLOOM_CONTEXT",
        "XCLOOM_URL",
        "XCLOOM_CLOUD_URL",
        "VELOX_URL",
        "XCLOOM_TOKEN",
        "VELOX_TOKEN",
        "XCLOOM_SSH_HOST",
        "VELOX_SSH_HOST",
    ]);
    let td = tempfile::tempdir().unwrap();
    let cloud_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &cloud_path);

    let empty_cfg = ClientConfig::default();
    assert!(
        !empty_cfg.has_remote_configured("", ""),
        "missing cloud.json must report has_remote_configured == false"
    );

    let creds = CloudCredentials {
        url: "https://api.xcloom.dev/".into(),
        token: "dummy-cloud-tok".into(),
        org_slug: "acme".into(),
        plan_id: "beta".into(),
        token_id: "tok_1".into(),
    };
    creds.save_to(&cloud_path).unwrap();

    assert!(
        empty_cfg.has_remote_configured("", ""),
        "valid cloud.json must report has_remote_configured == true"
    );

    let (url, token, ssh) = empty_cfg
        .resolve_auth("", "", "", "", "", false)
        .expect("resolve_auth loads XCLOOM_CLOUD_CONFIG fallback");
    assert_eq!(url, "https://api.xcloom.dev");
    assert_eq!(token, "dummy-cloud-tok");
    assert!(ssh.is_empty());

    // Different explicit --url must not leak cloud.json token.
    assert!(empty_cfg
        .resolve_auth("https://evil.example.com", "", "", "", "", false)
        .is_err());

    // Explicit XCLOOM_URL/XCLOOM_TOKEN take precedence over cloud.json.
    env.set("XCLOOM_URL", "https://override.example.com");
    env.set("XCLOOM_TOKEN", "override_tok");
    let (u_ov, t_ov, _) = empty_cfg
        .resolve_auth("", "", "", "", "", false)
        .expect("env takes precedence over cloud.json");
    assert_eq!(u_ov, "https://override.example.com");
    assert_eq!(t_ov, "override_tok");
}

#[test]
fn client_config_resolve_auth_explicit_url_never_inherits_saved_ssh_host_or_leaks_tokens() {
    let tunnel_cfg = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        ssh_host: "remote-build-box".into(),
        token: "remote_slot_tok".into(),
        admin_token: "remote_admin_tok".into(),
        ..Default::default()
    };

    // 1. Explicit `--url http://localhost:1924` (admin) must NOT inherit saved `ssh_host`.
    let (u, t, ssh) = tunnel_cfg
        .resolve_auth_with(
            "http://localhost:1924",
            "local_admin_tok",
            "",
            "",
            "",
            true,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("explicit --url + --admin-token succeeds directly");
    assert_eq!(u, "http://localhost:1924");
    assert_eq!(t, "local_admin_tok");
    assert!(
        ssh.is_empty(),
        "explicit --url without --ssh must not inherit saved ssh_host, got '{ssh}'"
    );

    // 2. Explicit `XCLOOM_URL` env without `XCLOOM_SSH_HOST` must also NOT inherit saved `ssh_host`.
    let (u_env, t_env, ssh_env) = tunnel_cfg
        .resolve_auth_with(
            "",
            "",
            "",
            "",
            "",
            false,
            Some("http://127.0.0.1:1924"),
            None,
            None,
            None,
            Some("local_user_tok"),
            None,
        )
        .expect("explicit XCLOOM_URL + XCLOOM_TOKEN succeeds directly");
    assert_eq!(u_env, "http://127.0.0.1:1924");
    assert_eq!(t_env, "local_user_tok");
    assert!(ssh_env.is_empty());

    // 3. Explicit `--url` without `--token` must NOT leak saved token bound to a different
    //    host or to an SSH-tunneled config (`ssh_host != saved_ssh`).
    assert!(
        tunnel_cfg
            .resolve_auth_with(
                "http://127.0.0.1:1924",
                "",
                "",
                "",
                "",
                true,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .is_err(),
        "direct local --url must not reuse admin token bound to ssh_host"
    );
    assert!(
        tunnel_cfg
            .resolve_auth_with(
                "https://other.example.com",
                "",
                "",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .is_err(),
        "different explicit --url must not leak saved ClientConfig token"
    );

    // 4. Explicit `--url` + explicit `--ssh` still honors the tunnel and matching saved token.
    let (u_tun, t_tun, ssh_tun) = tunnel_cfg
        .resolve_auth_with(
            "http://127.0.0.1:1924",
            "",
            "remote-build-box",
            "",
            "",
            true,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("explicit --url + matching --ssh reuses matching saved admin token");
    assert_eq!(u_tun, "http://127.0.0.1:1924");
    assert_eq!(t_tun, "remote_admin_tok");
    assert_eq!(ssh_tun, "remote-build-box");

    // 5. No `--url` / `XCLOOM_URL` continues using saved `url`, `ssh_host`, and token.
    let (u_def, t_def, ssh_def) = tunnel_cfg
        .resolve_auth_with(
            "", "", "", "", "", false, None, None, None, None, None, None,
        )
        .expect("default saved config preserves url + ssh_host + token");
    assert_eq!(u_def, "http://127.0.0.1:1924");
    assert_eq!(t_def, "remote_slot_tok");
    assert_eq!(ssh_def, "remote-build-box");

    // 6. Direct (non-SSH) saved config still reuses saved token when `--url` matches saved URL.
    let direct_cfg = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        token: "local_direct_tok".into(),
        ..Default::default()
    };
    let (u_same, t_same, ssh_same) = direct_cfg
        .resolve_auth_with(
            "http://127.0.0.1:1924/",
            "",
            "",
            "",
            "",
            false,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("matching direct --url reuses saved token");
    assert_eq!(u_same, "http://127.0.0.1:1924");
    assert_eq!(t_same, "local_direct_tok");
    assert!(ssh_same.is_empty());

    // 7. Passing explicit `--ssh other-box` without `--url` MUST NOT send saved tokens to
    //    `other-box` and MUST NOT attach `cloud.token` over an SSH tunnel!
    let cloud = CloudCredentials {
        url: "http://127.0.0.1:1924".into(),
        token: "cloud_secret_tok".into(),
        ..Default::default()
    };
    assert!(
        tunnel_cfg
            .resolve_auth_with(
                "",
                "",
                "other-box",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .is_err(),
        "explicit --ssh other-box must not leak saved ssh or cloud tokens"
    );
    assert!(
        direct_cfg
            .resolve_auth_with(
                "",
                "",
                "other-box",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .is_err(),
        "explicit --ssh other-box must not leak saved direct or cloud tokens"
    );
    assert!(
        ClientConfig::default()
            .resolve_auth_with(
                "http://127.0.0.1:1924",
                "",
                "other-box",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .is_err(),
        "cloud.token must never be attached when ssh_host is non-empty"
    );
}

#[test]
fn cloud_credentials_resolve_effective_skips_legacy_token_when_legacy_uses_ssh_host() {
    let empty_saved = CloudCredentials::default();
    let ssh_legacy = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        ssh_host: "remote-mac".into(),
        token: "ssh_tunnel_only_token".into(),
        ..Default::default()
    };
    assert!(
        CloudCredentials::resolve_effective_with(
            None,
            None,
            None,
            None,
            None,
            &empty_saved,
            &ssh_legacy,
        )
        .is_none(),
        "legacy token bound to ssh_host must never be returned as direct cloud token"
    );
}

#[test]
fn client_config_save_atomic_0600_refuses_symlinks_and_respects_xcloom_cloud_url_and_isolation() {
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "HOME",
        "XCLOOM_CONFIG",
        "VELOX_CONFIG",
        "XCLOOM_CLOUD_CONFIG",
        "XCLOOM_CONTEXT",
        "XCLOOM_URL",
        "XCLOOM_CLOUD_URL",
        "VELOX_URL",
        "XCLOOM_TOKEN",
        "VELOX_TOKEN",
        "XCLOOM_SSH_HOST",
        "VELOX_SSH_HOST",
    ]);
    let td = tempfile::tempdir().unwrap();
    let fake_home = td.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    env.set("HOME", &fake_home);

    // Seed host cloud.json under fake HOME.
    CloudCredentials {
        url: "https://host-cloud.example".into(),
        token: "host_cloud_tok".into(),
        ..Default::default()
    }
    .save_to(&fake_home.join(".xcloom/cloud.json"))
    .unwrap();

    // 1. Setting XCLOOM_CONFIG without XCLOOM_CLOUD_CONFIG isolates from ~/.xcloom/cloud.json.
    let cfg_path = td.path().join("isolated/config.json");
    env.set("XCLOOM_CONFIG", &cfg_path);
    let empty = ClientConfig::default();
    assert!(
        !empty.has_remote_configured("", ""),
        "explicit XCLOOM_CONFIG without XCLOOM_CLOUD_CONFIG must not read host cloud.json"
    );
    assert!(empty.resolve_auth("", "", "", "", "", false).is_err());

    // 2. ClientConfig::save writes atomically with 0600 permissions.
    let to_save = ClientConfig {
        url: "https://saved.example".into(),
        token: "saved_tok".into(),
        ..Default::default()
    };
    let saved_p = to_save.save().expect("atomic save succeeds");
    assert_eq!(saved_p, cfg_path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&saved_p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "ClientConfig::save must set 0600 permissions");
    }

    // 3. ClientConfig::save refuses symlink targets.
    #[cfg(unix)]
    {
        let real_target = td.path().join("target.txt");
        fs::write(&real_target, "do-not-overwrite").unwrap();
        let sym_cfg = td.path().join("sym-config.json");
        std::os::unix::fs::symlink(&real_target, &sym_cfg).unwrap();
        env.set("XCLOOM_CONFIG", &sym_cfg);
        assert!(
            to_save.save().is_err(),
            "ClientConfig::save must refuse symlink target"
        );
        assert_eq!(
            fs::read_to_string(&real_target).unwrap(),
            "do-not-overwrite"
        );
        env.set("XCLOOM_CONFIG", &cfg_path);
    }

    // 4. XCLOOM_CLOUD_URL is honored by resolve_auth (XCLOOM_URL > XCLOOM_CLOUD_URL > VELOX_URL).
    env.set("VELOX_URL", "https://velox.example");
    env.set("XCLOOM_CLOUD_URL", "https://cloud-override.example/");
    env.set("XCLOOM_TOKEN", "ci_tok");
    let (u_cloud, t_cloud, ssh_cloud) = empty
        .resolve_auth("", "", "", "", "", false)
        .expect("XCLOOM_CLOUD_URL resolves");
    assert_eq!(u_cloud, "https://cloud-override.example");
    assert_eq!(t_cloud, "ci_tok");
    assert!(ssh_cloud.is_empty());

    env.set("XCLOOM_URL", "https://xcloom-url.example");
    let (u_primary, _, _) = empty
        .resolve_auth("", "", "", "", "", false)
        .expect("XCLOOM_URL beats XCLOOM_CLOUD_URL");
    assert_eq!(u_primary, "https://xcloom-url.example");
}

#[test]
fn client_config_named_contexts_backwards_compat_crud_and_host_isolation() {
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_CONFIG",
        "VELOX_CONFIG",
        "XCLOOM_CLOUD_CONFIG",
        "XCLOOM_CONTEXT",
        "XCLOOM_URL",
        "XCLOOM_CLOUD_URL",
        "VELOX_URL",
        "XCLOOM_TOKEN",
        "VELOX_TOKEN",
        "XCLOOM_SSH_HOST",
        "VELOX_SSH_HOST",
        "XCLOOM_SLOT",
        "VELOX_SLOT",
        "XCLOOM_ADMIN_TOKEN",
        "VELOX_ADMIN_TOKEN",
    ]);

    // 1. Existing single-profile config.json without `contexts` / `current_context` loads cleanly
    //    and omits empty context fields when serialized.
    let legacy_json = r#"{
        "url": "https://legacy.example.com",
        "token": "legacy_tok_1"
    }"#;
    let legacy: ClientConfig = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.url, "https://legacy.example.com");
    assert_eq!(legacy.token, "legacy_tok_1");
    assert!(legacy.current_context.is_none());
    assert!(legacy.contexts.is_empty());
    let reserialized = serde_json::to_string(&legacy).unwrap();
    assert!(!reserialized.contains("current_context"));
    assert!(!reserialized.contains("contexts"));

    // 2. Context name validation rejects traversal, empty, over-length, and illegal chars.
    for good in ["prod", "staging-eu_1", "mac.local", "A_B-1.2"] {
        assert!(is_valid_context_name(good), "expected valid: {good}");
    }
    let too_long = "a".repeat(65);
    for bad in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "bad name",
        "bad:name",
        "bad@name",
        too_long.as_str(),
    ] {
        assert!(!is_valid_context_name(bad), "expected invalid: {bad}");
    }

    // 3. upsert_context / use_context / unset_current_context / remove_context + top-level sync.
    let mut cfg = ClientConfig {
        admin_token: "old_admin_tok".into(),
        ..Default::default()
    };
    assert!(cfg
        .upsert_context("../bad", CloudContext::default(), false)
        .is_err());

    cfg.upsert_context(
        "prod",
        CloudContext {
            url: "https://prod.example.com/".into(),
            token: "prod_tok_1".into(),
            ssh_host: String::new(),
            slot_id: "ios-prod".into(),
            label: "Production".into(),
        },
        true,
    )
    .unwrap();
    assert_eq!(cfg.current_context.as_deref(), Some("prod"));
    assert_eq!(cfg.url, "https://prod.example.com");
    assert_eq!(cfg.token, "prod_tok_1");
    assert_eq!(
        cfg.slots.get("ios-prod").map(String::as_str),
        Some("prod_tok_1")
    );
    assert!(
        cfg.admin_token.is_empty(),
        "switching endpoint must clear stale admin_token"
    );

    cfg.upsert_context(
        "staging",
        CloudContext {
            url: "https://staging.example.com".into(),
            token: "staging_tok_1".into(),
            ssh_host: String::new(),
            slot_id: "ios-staging".into(),
            label: "Staging".into(),
        },
        false,
    )
    .unwrap();
    // Adding non-current context leaves current_context and top-level fields on `prod`.
    assert_eq!(cfg.current_context.as_deref(), Some("prod"));
    assert_eq!(cfg.url, "https://prod.example.com");
    assert_eq!(cfg.token, "prod_tok_1");

    // 4. Default resolve_auth uses `current_context` (`prod`).
    let td = tempfile::tempdir().unwrap();
    env.set("XCLOOM_CONFIG", td.path().join("config.json"));
    let (u_cur, t_cur, ssh_cur) = cfg.resolve_auth("", "", "", "", "", false).unwrap();
    assert_eq!(u_cur, "https://prod.example.com");
    assert_eq!(t_cur, "prod_tok_1");
    assert!(ssh_cur.is_empty());

    // 5. XCLOOM_CONTEXT overrides current_context; unknown XCLOOM_CONTEXT fails loudly!
    env.set("XCLOOM_CONTEXT", "staging");
    let (u_env, t_env, _) = cfg.resolve_auth("", "", "", "", "", false).unwrap();
    assert_eq!(u_env, "https://staging.example.com");
    assert_eq!(t_env, "staging_tok_1");

    env.set("XCLOOM_CONTEXT", "typo-context");
    let err_typo = cfg
        .resolve_auth("", "", "", "", "", false)
        .expect_err("unknown XCLOOM_CONTEXT must fail loudly");
    assert!(
        err_typo
            .to_string()
            .contains("unknown context 'typo-context'"),
        "{err_typo}"
    );
    env.remove("XCLOOM_CONTEXT");

    // 6. Explicit --context override beats current_context; unknown fails loudly.
    let (u_arg, t_arg, _) = cfg
        .resolve_auth_with_context(Some("staging"), "", "", "", "", "", false)
        .unwrap();
    assert_eq!(u_arg, "https://staging.example.com");
    assert_eq!(t_arg, "staging_tok_1");
    assert!(cfg
        .resolve_auth_with_context(Some("missing"), "", "", "", "", "", false)
        .is_err());

    // 7. Host isolation: explicit --url for host B NEVER receives context A's token!
    let err_leak = cfg
        .resolve_auth_with_context(
            Some("prod"),
            "https://other-host.example.com",
            "",
            "",
            "",
            "",
            false,
        )
        .expect_err("explicit --url for host B must never leak context A token");
    assert!(
        LoginRequired::find(&err_leak).is_some_and(|l| l.detail().starts_with("no access token")),
        "{err_leak}"
    );

    // Explicit --url matching context A's URL reuses context A's token safely.
    let (u_same, t_same, _) = cfg
        .resolve_auth_with_context(
            Some("prod"),
            "https://prod.example.com/",
            "",
            "",
            "",
            "",
            false,
        )
        .unwrap();
    assert_eq!(u_same, "https://prod.example.com");
    assert_eq!(t_same, "prod_tok_1");

    // 8. use_context switches current_context & syncs top-level fields.
    assert!(cfg.use_context("missing").is_err());
    let used = cfg.use_context("staging").unwrap();
    assert_eq!(used.url, "https://staging.example.com");
    assert_eq!(cfg.current_context.as_deref(), Some("staging"));
    assert_eq!(cfg.url, "https://staging.example.com");
    assert_eq!(cfg.token, "staging_tok_1");

    // 9. remove_context removes active context and clears current_context; unset works too.
    assert!(cfg.remove_context("staging").unwrap());
    assert!(cfg.current_context.is_none());
    assert!(!cfg.remove_context("staging").unwrap());
    cfg.use_context("prod").unwrap();
    assert_eq!(cfg.current_context.as_deref(), Some("prod"));
    cfg.unset_current_context();
    assert!(cfg.current_context.is_none());
}

fn setup_linked_worktree_fixture(root: &Path, main_cfg_json: Option<&str>) -> (PathBuf, PathBuf) {
    let main_wt = root.join("main-repo");
    let linked_wt = root.join("linked-wt");
    let wt_gitdir = main_wt.join(".git").join("worktrees").join("feature-a");
    fs::create_dir_all(&wt_gitdir).unwrap();
    fs::create_dir_all(&linked_wt).unwrap();
    fs::write(main_wt.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
    fs::write(
        linked_wt.join(".git"),
        format!("gitdir: {}\n", wt_gitdir.display()),
    )
    .unwrap();
    fs::write(
        wt_gitdir.join("gitdir"),
        format!("{}\n", linked_wt.join(".git").display()),
    )
    .unwrap();
    if let Some(json) = main_cfg_json {
        fs::write(main_wt.join(".xcloom.json"), json).unwrap();
    }
    (main_wt, linked_wt)
}

#[test]
fn linked_worktree_falls_back_to_main_worktree_config_when_trusted() {
    let td = tempfile::tempdir().unwrap();
    let (main_wt, linked_wt) = setup_linked_worktree_fixture(
        td.path(),
        Some(r#"{"scheme":"MainScheme","configuration":"Staging"}"#),
    );
    let nested_linked = linked_wt.join("apps").join("ios");
    fs::create_dir_all(&nested_linked).unwrap();

    let resolved = resolve_linked_worktree_main_root(&linked_wt).unwrap();
    assert_eq!(resolved, fs::canonicalize(&main_wt).unwrap());
    assert!(resolve_linked_worktree_main_root(&main_wt).is_none());

    // Linked worktree inherits main worktree `.xcloom.json` when local file is absent.
    let cfg = XCLoomRepoConfig::load_optional_with_policy(&linked_wt, false)
        .unwrap()
        .expect("should inherit main worktree .xcloom.json");
    assert_eq!(cfg.scheme, "MainScheme");
    assert_eq!(cfg.configuration.resolve("build"), "Staging");

    // Subdirectory inside linked worktree also falls back to main worktree root.
    let nested_cfg = XCLoomRepoConfig::load_optional_with_policy(&nested_linked, false)
        .unwrap()
        .expect("subdirectory in linked worktree should inherit main root config");
    assert_eq!(nested_cfg.scheme, "MainScheme");

    // Untrusted PR context refuses fallback outside the linked worktree.
    assert!(
        XCLoomRepoConfig::load_optional_with_policy(&linked_wt, true)
            .unwrap()
            .is_none()
    );

    // Local `.xcloom.json` inside the linked worktree takes precedence over main worktree.
    fs::write(
        linked_wt.join(".xcloom.json"),
        r#"{"scheme":"LocalOverride"}"#,
    )
    .unwrap();
    let local_cfg = XCLoomRepoConfig::load_optional_with_policy(&linked_wt, false)
        .unwrap()
        .expect("local .xcloom.json should load");
    assert_eq!(local_cfg.scheme, "LocalOverride");
}

#[test]
fn linked_worktree_rejects_symlinks_and_forged_gitdir_pointers() {
    let td = tempfile::tempdir().unwrap();

    // 1. Symlinked `.xcloom.json` in main worktree pointing outside must be refused.
    let outside = td.path().join("outside-secret.json");
    fs::write(&outside, r#"{"scheme":"Escaped"}"#).unwrap();
    let (main_wt, linked_wt) = setup_linked_worktree_fixture(&td.path().join("sym-cfg"), None);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, main_wt.join(".xcloom.json")).unwrap();
        assert!(
            XCLoomRepoConfig::load_optional_with_policy(&linked_wt, false)
                .unwrap()
                .is_none(),
            "symlinked main-worktree .xcloom.json must never be loaded"
        );
    }

    // 2. Forged `.git` file pointing at another repo's worktree without matching back-pointer.
    let forged_root = td.path().join("forged");
    let (victim_main, _real_wt) =
        setup_linked_worktree_fixture(&forged_root, Some(r#"{"scheme":"VictimScheme"}"#));
    let attacker_dir = forged_root.join("attacker");
    fs::create_dir_all(&attacker_dir).unwrap();
    fs::write(
        attacker_dir.join(".git"),
        format!(
            "gitdir: {}\n",
            victim_main
                .join(".git")
                .join("worktrees")
                .join("feature-a")
                .display()
        ),
    )
    .unwrap();
    assert!(resolve_linked_worktree_main_root(&attacker_dir).is_none());
    assert!(
        XCLoomRepoConfig::load_optional_with_policy(&attacker_dir, false)
            .unwrap()
            .is_none()
    );
}
