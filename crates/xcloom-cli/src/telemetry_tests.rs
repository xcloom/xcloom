use super::*;
use axum::routing::post;
use axum::{Json, Router};
use std::sync::{Arc, Mutex as StdMutex};

#[test]
fn status_and_toggle_outputs_report_opt_in_and_parity_report_hint() {
    let mut env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let path = td.path().join(".config/xcloom/telemetry.json");
    env.apply(ALL_CI_VARS_CLEARED);
    env.apply(&[
        ("DO_NOT_TRACK", None),
        ("XCLOOM_NO_TELEMETRY", None),
        ("XCLOOM_TELEMETRY", None),
    ]);

    // Default (unset): disabled, opt-in, points to `xcloom verify parity --redact-report <file>`.
    let (status_json, status_lines) = build_status_output(&ConfigLoad::Missing, &path);
    assert_eq!(status_json["mode"], json!("opt-in"));
    assert_eq!(status_json["enabled"], json!(false));
    assert_eq!(status_json["persisted_enabled"], json!(false));
    assert_eq!(status_json["explicit_opt_in"], json!(false));
    assert_eq!(status_json["config_state"], json!("missing"));
    assert!(status_json["install_id"].is_null());
    assert!(status_json["effective_install_id"].is_null());
    assert_eq!(
        status_json["fallback_report_hint"],
        json!(FALLBACK_PARITY_REPORT_CMD)
    );
    let status_text = status_lines.join("\n");
    assert!(
        status_text.contains("disabled (opt-in; off by default)"),
        "{status_text}"
    );
    assert!(status_text.contains("xcloom telemetry on"), "{status_text}");
    assert!(status_text.contains("XCLOOM_TELEMETRY=1"), "{status_text}");
    assert!(
        status_text.contains(FALLBACK_PARITY_REPORT_CMD),
        "{status_text}"
    );
    for line in &status_lines {
        assert!(
            line.is_ascii(),
            "non-ASCII in telemetry status line: {line:?}"
        );
    }

    // Env-only opt-in with missing config keeps `install_id: null` for config compatibility while
    // surfacing the sentinel honestly via `effective_install_id` and human output.
    env.set("XCLOOM_TELEMETRY", "1");
    let (env_json, env_lines) = build_status_output(&ConfigLoad::Missing, &path);
    assert_eq!(env_json["enabled"], json!(true));
    assert!(env_json["install_id"].is_null());
    assert_eq!(
        env_json["effective_install_id"],
        json!(EPHEMERAL_ENV_INSTALL_ID)
    );
    let env_text = env_lines.join("\n");
    assert!(env_text.contains(EPHEMERAL_ENV_INSTALL_ID), "{env_text}");
    for line in &env_lines {
        assert!(
            line.is_ascii(),
            "non-ASCII in env-enabled status line: {line:?}"
        );
    }
    env.remove("XCLOOM_TELEMETRY");

    // Invalid config surfaces honestly as invalid (never pretended missing).
    let (inv_json, inv_lines) = build_status_output(
        &ConfigLoad::Invalid("invalid telemetry config JSON (EOF)".to_string()),
        &path,
    );
    assert_eq!(inv_json["enabled"], json!(false));
    assert_eq!(inv_json["config_state"], json!("invalid"));
    assert_eq!(inv_json["config_exists"], json!(true));
    assert!(inv_json["config_error"].as_str().is_some());
    assert!(inv_lines.join("\n").contains("invalid:"));

    // Explicit toggle on/off both include the opt-in mode and parity report hint.
    let cfg_on = TelemetryConfig {
        enabled: true,
        install_id: generate_uuid_v4(),
        notice_shown: true,
        consent_version: Some(OPT_IN_CONSENT_VERSION),
    };
    let (on_json, on_lines) = build_toggle_output(true, &cfg_on, &path);
    assert_eq!(on_json["mode"], json!("opt-in"));
    assert_eq!(on_json["enabled"], json!(true));
    assert_eq!(on_json["explicit_opt_in"], json!(true));
    assert_eq!(
        on_json["fallback_report_hint"],
        json!(FALLBACK_PARITY_REPORT_CMD)
    );
    assert!(on_lines.join("\n").contains(FALLBACK_PARITY_REPORT_CMD));

    let cfg_off = TelemetryConfig {
        enabled: false,
        consent_version: None,
        ..cfg_on
    };
    let (off_json, off_lines) = build_toggle_output(false, &cfg_off, &path);
    assert_eq!(off_json["mode"], json!("opt-in"));
    assert_eq!(off_json["enabled"], json!(false));
    assert_eq!(off_json["explicit_opt_in"], json!(false));
    assert_eq!(
        off_json["fallback_report_hint"],
        json!(FALLBACK_PARITY_REPORT_CMD)
    );
    assert!(off_lines.join("\n").contains(FALLBACK_PARITY_REPORT_CMD));
}

#[test]
fn uuid_v4_generation_and_validation() {
    let a = generate_uuid_v4();
    let b = generate_uuid_v4();
    assert_ne!(a, b);
    assert!(is_valid_uuid_v4(&a), "invalid uuid v4: {a}");
    assert!(is_valid_uuid_v4(&b), "invalid uuid v4: {b}");
    assert!(
        is_valid_uuid_v4(EPHEMERAL_ENV_INSTALL_ID),
        "ephemeral sentinel must satisfy the strict lowercase UUID v4 wire schema: {EPHEMERAL_ENV_INSTALL_ID}"
    );
    assert!(!is_valid_uuid_v4("not-a-uuid"));
    assert!(!is_valid_uuid_v4("00000000-0000-1000-8000-000000000000"));
    assert!(!is_valid_uuid_v4("00000000-0000-4000-c000-000000000000"));
}

#[test]
fn env_controls_respect_opt_in_and_disable_vars() {
    let mut env = xcloom_test_support::EnvGuard::new();
    {
        env.apply(&[
            ("DO_NOT_TRACK", None),
            ("XCLOOM_NO_TELEMETRY", None),
            ("XCLOOM_TELEMETRY", None),
        ]);
        let flags = TelemetryEnvFlags::from_process_env();
        assert_eq!(flags.disable_source, None);
        assert_eq!(flags.enable_source, None);
    }
    {
        env.apply(&[
            ("DO_NOT_TRACK", Some("0")),
            ("XCLOOM_NO_TELEMETRY", Some("0")),
            ("XCLOOM_TELEMETRY", None),
        ]);
        let flags = TelemetryEnvFlags::from_process_env();
        assert_eq!(flags.disable_source, None);
        assert_eq!(flags.enable_source, None);
    }
    for truthy in ["1", "true", "TRUE", "yes", "on"] {
        env.set("XCLOOM_TELEMETRY", truthy);
        let flags = TelemetryEnvFlags::from_process_env();
        assert_eq!(
            flags.enable_source,
            Some("XCLOOM_TELEMETRY"),
            "expected XCLOOM_TELEMETRY={truthy} to enable"
        );
        assert_eq!(flags.disable_source, None);
    }
    for explicit_disable in ["0", "false", "FALSE", "no", "off", "OFF"] {
        env.set("XCLOOM_TELEMETRY", explicit_disable);
        let flags = TelemetryEnvFlags::from_process_env();
        assert_eq!(
            flags.enable_source, None,
            "expected XCLOOM_TELEMETRY={explicit_disable:?} not to enable"
        );
        assert_eq!(
            flags.disable_source,
            Some("XCLOOM_TELEMETRY"),
            "expected XCLOOM_TELEMETRY={explicit_disable:?} to actively disable"
        );
    }
    for neutral in ["", "   ", "maybe"] {
        env.set("XCLOOM_TELEMETRY", neutral);
        let flags = TelemetryEnvFlags::from_process_env();
        assert_eq!(flags.enable_source, None);
        assert_eq!(flags.disable_source, None);
    }
    env.remove("XCLOOM_TELEMETRY");
    {
        env.apply(&[("DO_NOT_TRACK", Some("1")), ("XCLOOM_NO_TELEMETRY", None)]);
        assert_eq!(
            TelemetryEnvFlags::from_process_env().disable_source,
            Some("DO_NOT_TRACK")
        );
    }
    {
        env.apply(&[("DO_NOT_TRACK", Some("yes")), ("XCLOOM_NO_TELEMETRY", None)]);
        assert_eq!(
            TelemetryEnvFlags::from_process_env().disable_source,
            Some("DO_NOT_TRACK")
        );
    }
    {
        env.apply(&[("DO_NOT_TRACK", None), ("XCLOOM_NO_TELEMETRY", Some("1"))]);
        assert_eq!(
            TelemetryEnvFlags::from_process_env().disable_source,
            Some("XCLOOM_NO_TELEMETRY")
        );
    }
}

#[test]
fn config_persistence_roundtrip_and_off_on_transitions() {
    let td = tempfile::tempdir().unwrap();
    let path = td.path().join(".config/xcloom/telemetry.json");
    assert_eq!(load_config_readonly(&path), ConfigLoad::Missing);
    assert!(!path.exists());

    let cfg = TelemetryConfig {
        enabled: true,
        install_id: generate_uuid_v4(),
        notice_shown: true,
        consent_version: Some(OPT_IN_CONSENT_VERSION),
    };
    save_config(&path, &cfg).unwrap();
    assert!(path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "telemetry.json must have 0600 permissions");
    }

    let ConfigLoad::Loaded(reloaded_on) = load_config_readonly(&path) else {
        panic!("expected loaded enabled config");
    };
    assert!(reloaded_on.enabled);
    assert!(reloaded_on.has_explicit_opt_in());
    assert!(reloaded_on.notice_shown);
    assert_eq!(reloaded_on.install_id, cfg.install_id);

    let mut opted_off = reloaded_on.clone();
    opted_off.enabled = false;
    opted_off.consent_version = None;
    save_config(&path, &opted_off).unwrap();

    let ConfigLoad::Loaded(reloaded_off) = load_config_readonly(&path) else {
        panic!("expected loaded disabled config");
    };
    assert!(!reloaded_off.enabled);
    assert!(!reloaded_off.has_explicit_opt_in());
    assert!(reloaded_off.notice_shown);
    assert_eq!(reloaded_off.install_id, cfg.install_id);

    // `save_config` refuses both the ephemeral sentinel and malformed UUIDs.
    for bad_id in [
        EPHEMERAL_ENV_INSTALL_ID,
        "not-a-uuid",
        "00000000-0000-1000-8000-000000000000",
    ] {
        let bad_path = td.path().join(".config/xcloom/telemetry-bad-id.json");
        assert!(
            save_config(
                &bad_path,
                &TelemetryConfig {
                    enabled: true,
                    install_id: bad_id.to_string(),
                    notice_shown: true,
                    consent_version: Some(OPT_IN_CONSENT_VERSION),
                },
            )
            .is_err(),
            "save_config must refuse invalid/sentinel install_id {bad_id:?}"
        );
        assert!(!bad_path.exists());
    }

    // Non-regular targets (symlink, directory, FIFO) are refused on both read and write.
    let dir_target = td.path().join(".config/xcloom/telemetry-dir.json");
    fs::create_dir_all(&dir_target).unwrap();
    assert!(
        matches!(load_config_readonly(&dir_target), ConfigLoad::Invalid(_)),
        "load_config_readonly must classify directory as Invalid"
    );
    assert!(
        save_config(&dir_target, &cfg).is_err(),
        "save_config must refuse writing over a directory"
    );

    #[cfg(unix)]
    {
        let link_path = td.path().join(".config/xcloom/telemetry-link.json");
        std::os::unix::fs::symlink(&path, &link_path).unwrap();
        assert!(
            matches!(load_config_readonly(&link_path), ConfigLoad::Invalid(_)),
            "load_config_readonly must classify symlink as Invalid"
        );
        assert!(
            save_config(&link_path, &cfg).is_err(),
            "save_config must refuse writing over a symlink"
        );

        let fifo_path = td.path().join(".config/xcloom/telemetry-fifo.json");
        xcloom_test_support::mkfifo(&fifo_path);
        assert!(
            matches!(load_config_readonly(&fifo_path), ConfigLoad::Invalid(_)),
            "load_config_readonly must classify FIFO as Invalid without blocking"
        );
        assert!(
            save_config(&fifo_path, &cfg).is_err(),
            "save_config must refuse writing over a FIFO"
        );
    }
}

#[test]
fn invalid_or_unreadable_config_fails_closed_even_under_xcloom_telemetry_env() {
    let mut env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let cfg_dir = td.path().join(".config/xcloom");
    fs::create_dir_all(&cfg_dir).unwrap();
    env.apply(ALL_CI_VARS_CLEARED);
    env.apply(&[
        ("HOME", Some(td.path().to_str().unwrap())),
        (
            "XCLOOM_TELEMETRY_URL",
            Some("http://127.0.0.1:9/v1/telemetry"),
        ),
        ("DO_NOT_TRACK", None),
        ("XCLOOM_NO_TELEMETRY", None),
        ("XCLOOM_TELEMETRY", Some("1")),
    ]);

    let assert_fails_closed = |label: &str, path: &Path| {
        let load = load_config_readonly(path);
        assert!(
            matches!(load, ConfigLoad::Invalid(_)),
            "{label}: expected ConfigLoad::Invalid, got {load:?}"
        );
        let (eff, reason) =
            effective_status_for_load_with_env(&load, TelemetryEnvFlags::from_process_env());
        assert!(
            !eff,
            "{label}: invalid config must fail closed even under XCLOOM_TELEMETRY=1"
        );
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.contains("could not be read")),
            "{label}: unexpected reason {reason:?}"
        );
        assert_eq!(
            resolve_active_install_id(path),
            None,
            "{label}: resolve_active_install_id must return None on invalid config"
        );
        let (status_json, status_lines) = build_status_output(&load, path);
        assert_eq!(status_json["enabled"], json!(false), "{label}");
        assert_eq!(status_json["config_state"], json!("invalid"), "{label}");
        assert!(status_json["install_id"].is_null(), "{label}");
        assert!(status_json["effective_install_id"].is_null(), "{label}");
        assert!(
            status_lines.join("\n").contains("invalid:"),
            "{label}: status text must surface invalid config"
        );
    };

    // 1. Corrupt JSON.
    let corrupt = cfg_dir.join("corrupt.json");
    fs::write(&corrupt, b"{not valid json").unwrap();
    assert_fails_closed("corrupt JSON", &corrupt);

    // 1b. Hand-edited sentinel or malformed `install_id` fails closed deterministically, and
    //     `xcloom telemetry on` recovers by generating and persisting a fresh valid UUID v4.
    let sentinel_cfg = cfg_dir.join("telemetry.json");
    fs::write(
        &sentinel_cfg,
        format!(
            r#"{{"enabled":true,"install_id":"{EPHEMERAL_ENV_INSTALL_ID}","notice_shown":true,"consent_version":{OPT_IN_CONSENT_VERSION}}}"#
        ),
    )
    .unwrap();
    assert_fails_closed("hand-edited sentinel install_id", &sentinel_cfg);
    let (status_a, _) = build_status_output(&load_config_readonly(&sentinel_cfg), &sentinel_cfg);
    let (status_b, _) = build_status_output(&load_config_readonly(&sentinel_cfg), &sentinel_cfg);
    assert_eq!(
        status_a, status_b,
        "status on invalid sentinel config must be deterministic across invocations"
    );

    let bad_uuid_cfg = cfg_dir.join("bad-uuid.json");
    fs::write(
        &bad_uuid_cfg,
        format!(
            r#"{{"enabled":true,"install_id":"not-a-uuid","notice_shown":true,"consent_version":{OPT_IN_CONSENT_VERSION}}}"#
        ),
    )
    .unwrap();
    assert_fails_closed("hand-edited malformed install_id", &bad_uuid_cfg);

    run_telemetry_sub(TelemetrySub::On { json: true }, Output::new(true)).unwrap();
    let ConfigLoad::Loaded(recovered) = load_config_readonly(&sentinel_cfg) else {
        panic!("xcloom telemetry on must recover from ConfigLoad::Invalid");
    };
    assert!(recovered.has_explicit_opt_in());
    assert!(is_valid_uuid_v4(&recovered.install_id));
    assert_ne!(recovered.install_id, EPHEMERAL_ENV_INSTALL_ID);

    // 2. Oversized (> 64 KiB) file.
    let oversized = cfg_dir.join("oversized.json");
    fs::write(
        &oversized,
        vec![b' '; (MAX_CONFIG_FILE_BYTES + 64) as usize],
    )
    .unwrap();
    assert_fails_closed("oversized >64 KiB", &oversized);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // 3. Unreadable (`chmod 000`) file.
        let unreadable = cfg_dir.join("unreadable.json");
        fs::write(
            &unreadable,
            format!(
                r#"{{"enabled":false,"install_id":"{}","notice_shown":true}}"#,
                generate_uuid_v4()
            ),
        )
        .unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        // When running as non-root, chmod 000 triggers EACCES and must fail closed.
        let readable_as_root = fs::OpenOptions::new().read(true).open(&unreadable).is_ok();
        if !readable_as_root {
            assert_fails_closed("chmod 000 unreadable", &unreadable);
        }
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();

        // 4. Symlinks pointing to enabled=false AND enabled=true configs both fail closed.
        let disabled_target = cfg_dir.join("target-off.json");
        save_config(
            &disabled_target,
            &TelemetryConfig {
                enabled: false,
                install_id: generate_uuid_v4(),
                notice_shown: true,
                consent_version: None,
            },
        )
        .unwrap();
        let sym_off = cfg_dir.join("sym-off.json");
        std::os::unix::fs::symlink(&disabled_target, &sym_off).unwrap();
        assert_fails_closed("symlink to disabled config", &sym_off);

        let enabled_target = cfg_dir.join("target-on.json");
        save_config(
            &enabled_target,
            &TelemetryConfig {
                enabled: true,
                install_id: generate_uuid_v4(),
                notice_shown: true,
                consent_version: Some(OPT_IN_CONSENT_VERSION),
            },
        )
        .unwrap();
        let sym_on = cfg_dir.join("sym-on.json");
        std::os::unix::fs::symlink(&enabled_target, &sym_on).unwrap();
        assert_fails_closed("symlink to enabled config", &sym_on);
    }
}

const ALL_CI_VARS_CLEARED: &[(&str, Option<&str>)] = &[
    ("CI", None),
    ("GITHUB_ACTIONS", None),
    ("GITLAB_CI", None),
    ("BUILDKITE", None),
    ("CIRCLECI", None),
    ("BITRISE_IO", None),
    ("TRAVIS", None),
    ("JENKINS_URL", None),
    ("TEAMCITY_VERSION", None),
    ("TF_BUILD", None),
    ("XCODE_CLOUD", None),
    ("CI_XCODE_CLOUD", None),
];

#[test]
fn telemetry_status_is_strictly_readonly_on_fresh_config_dir() {
    let mut env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let home_str = td.path().to_str().unwrap();
    env.apply(ALL_CI_VARS_CLEARED);
    env.apply(&[
        ("HOME", Some(home_str)),
        ("DO_NOT_TRACK", None),
        ("XCLOOM_NO_TELEMETRY", None),
        ("XCLOOM_TELEMETRY", None),
    ]);

    let cfg_path = telemetry_config_path();
    let cfg_dir = cfg_path.parent().unwrap().to_path_buf();
    assert!(!cfg_path.exists());
    assert!(!cfg_dir.exists());

    let (eff, reason) = effective_status_for_load_with_env(
        &load_config_readonly(&cfg_path),
        TelemetryEnvFlags::from_process_env(),
    );
    assert!(
        !eff,
        "fresh non-CI install must default to disabled (opt-in)"
    );
    assert!(
        reason.as_deref().is_some_and(|r| r.contains("opt-in")),
        "expected opt-in disabled reason, got: {reason:?}"
    );

    run_telemetry_sub(TelemetrySub::Status { json: true }, Output::new(true)).unwrap();
    run_telemetry_sub(TelemetrySub::Status { json: false }, Output::new(false)).unwrap();
    assert!(
        !cfg_path.exists(),
        "telemetry status must never create telemetry.json on disk"
    );
    assert!(
        !cfg_dir.exists(),
        "telemetry status must never create ~/.config/xcloom on disk"
    );

    // Explicit XCLOOM_TELEMETRY=1 enables status read-only without creating config files.
    env.set("XCLOOM_TELEMETRY", "1");
    let (env_eff, env_reason) = effective_status_for_load_with_env(
        &load_config_readonly(&cfg_path),
        TelemetryEnvFlags::from_process_env(),
    );
    assert!(env_eff, "XCLOOM_TELEMETRY=1 must opt in on fresh install");
    assert!(env_reason.is_none());
    assert!(!cfg_path.exists());

    // Under CI=true, effective status is disabled even when XCLOOM_TELEMETRY=1 is set.
    env.set("CI", "true");
    let (ci_eff, ci_reason) = effective_status_for_load_with_env(
        &load_config_readonly(&cfg_path),
        TelemetryEnvFlags::from_process_env(),
    );
    assert!(!ci_eff, "CI=true must unconditionally disable telemetry");
    assert!(
        ci_reason.as_deref().is_some_and(|r| r.contains("CI")),
        "expected CI disabled reason, got: {ci_reason:?}"
    );
}

#[test]
fn opt_in_default_sends_zero_events_and_explicit_opt_in_respects_disable_controls() {
    let mut env = xcloom_test_support::EnvGuard::new();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let received: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let recv_clone = received.clone();
        let app = Router::new().route(
            "/v1/telemetry",
            post(move |Json(body): Json<Value>| {
                let recv = recv_clone.clone();
                async move {
                    recv.lock().unwrap().push(body);
                    axum::http::StatusCode::ACCEPTED
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let td = tempfile::tempdir().unwrap();
        let home_str = td.path().to_str().unwrap();
        let url = format!("http://{addr}/v1/telemetry");
        env.apply(ALL_CI_VARS_CLEARED);
        let cache_dir = td.path().join("cache");
        env.apply(&[
            ("HOME", Some(home_str)),
            ("XCLOOM_TELEMETRY_URL", Some(&url)),
            ("DO_NOT_TRACK", None),
            ("XCLOOM_NO_TELEMETRY", None),
            ("XCLOOM_TELEMETRY", None),
            ("XCLOOM_LOCAL_CACHE_DIR", cache_dir.to_str()),
        ]);

        let doctor_cmd = Commands::Analysis(crate::AnalysisCommands::Doctor(Box::new(
            crate::DoctorCmdArgs {
                repo: None,
                strict: false,
                offline: false,
                verbose: false,
                json: false,
            },
        )));
        let cfg_path = telemetry_config_path();

        // 1. Fresh config dir with no env vars sends ZERO events and creates NO config or log file.
        for _ in 0..3 {
            begin_cli_invocation(&doctor_cmd);
            finish_cli_invocation(0, None).await;
            spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(7), false, None);
            flush_pending_mcp_telemetry().await;
        }
        assert!(
            received.lock().unwrap().is_empty(),
            "fresh install with no opt-in must send 0 telemetry requests"
        );
        assert!(
            !cfg_path.exists(),
            "fresh install must not create telemetry.json on disk"
        );
        assert!(
            !local_log_path().exists(),
            "fresh install must not create local telemetry event log"
        );

        // 2. Transient env opt-in (`XCLOOM_TELEMETRY=1`) delivers events without creating
        //    telemetry.json, and is unconditionally overridden by CI/DO_NOT_TRACK/XCLOOM_NO_TELEMETRY.
        env.set("XCLOOM_TELEMETRY", "1");
        for (block_key, block_val) in [
            ("CI", "1"),
            ("DO_NOT_TRACK", "1"),
            ("XCLOOM_NO_TELEMETRY", "1"),
        ] {
            env.set(block_key, block_val);
            begin_cli_invocation(&doctor_cmd);
            finish_cli_invocation(0, None).await;
            spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(8), false, None);
            flush_pending_mcp_telemetry().await;
            env.remove(block_key);
        }
        assert!(
            received.lock().unwrap().is_empty(),
            "CI, DO_NOT_TRACK, and XCLOOM_NO_TELEMETRY must override XCLOOM_TELEMETRY=1"
        );

        begin_cli_invocation(&doctor_cmd);
        finish_cli_invocation(0, None).await;
        spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(8), false, None);
        flush_pending_mcp_telemetry().await;
        {
            let items = received.lock().unwrap();
            assert_eq!(
                items.len(),
                2,
                "XCLOOM_TELEMETRY=1 must deliver CLI + MCP events when unblocked"
            );
            for (idx, item) in items.iter().enumerate() {
                let id = item["install_id"].as_str().unwrap();
                assert!(
                    is_valid_uuid_v4(id),
                    "ephemeral event {idx} must emit a valid UUID v4 install_id: {id}"
                );
                assert_eq!(
                    id, EPHEMERAL_ENV_INSTALL_ID,
                    "ephemeral env-only opt-in event {idx} must reuse the deterministic sentinel instead of generating a random UUID"
                );
            }
        }
        assert!(
            !cfg_path.exists(),
            "XCLOOM_TELEMETRY=1 must not persist telemetry.json on disk"
        );
        env.remove("XCLOOM_TELEMETRY");

        // 3. `xcloom telemetry on` persists enabled=true with consent_version=2 (0600) and enables
        //    CLI + MCP delivery.
        run_telemetry_sub(TelemetrySub::On { json: false }, Output::new(false)).unwrap();
        let ConfigLoad::Loaded(persisted) = load_config_readonly(&cfg_path) else {
            panic!("telemetry on must save valid config");
        };
        assert!(persisted.enabled);
        assert!(persisted.has_explicit_opt_in());
        assert_eq!(persisted.consent_version, Some(OPT_IN_CONSENT_VERSION));
        assert!(is_valid_uuid_v4(&persisted.install_id));
        assert_ne!(
            persisted.install_id, EPHEMERAL_ENV_INSTALL_ID,
            "persisted opt-in must generate a dedicated random UUID v4 distinct from the ephemeral sentinel"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        begin_cli_invocation(&doctor_cmd);
        finish_cli_invocation(0, None).await;
        spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(12), false, None);
        flush_pending_mcp_telemetry().await;
        {
            let items = received.lock().unwrap();
            assert_eq!(
                items.len(),
                4,
                "`xcloom telemetry on` must deliver CLI + MCP events"
            );
            assert_eq!(items[2]["install_id"], json!(persisted.install_id));
            assert_eq!(items[3]["install_id"], json!(persisted.install_id));
        }

        // 4. DO_NOT_TRACK=1, XCLOOM_NO_TELEMETRY=1, XCLOOM_TELEMETRY=0/false, and CI=1 block
        //    even persisted explicit opt-in (`enabled: true, consent_version: 2`).
        for (block_key, block_val) in [
            ("DO_NOT_TRACK", "1"),
            ("XCLOOM_NO_TELEMETRY", "1"),
            ("XCLOOM_TELEMETRY", "0"),
            ("XCLOOM_TELEMETRY", "false"),
            ("CI", "1"),
        ] {
            env.set(block_key, block_val);
            begin_cli_invocation(&doctor_cmd);
            finish_cli_invocation(0, None).await;
            spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(9), false, None);
            flush_pending_mcp_telemetry().await;
            env.remove(block_key);
        }
        assert_eq!(
            received.lock().unwrap().len(),
            4,
            "disable env vars and CI=1 must override persisted enabled=true"
        );

        // 5. `xcloom telemetry off` persists enabled=false and blocks EVEN WITH XCLOOM_TELEMETRY=1.
        run_telemetry_sub(TelemetrySub::Off { json: false }, Output::new(false)).unwrap();
        env.set("XCLOOM_TELEMETRY", "1");
        begin_cli_invocation(&doctor_cmd);
        finish_cli_invocation(0, None).await;
        spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(9), false, None);
        flush_pending_mcp_telemetry().await;
        env.remove("XCLOOM_TELEMETRY");
        assert_eq!(
            received.lock().unwrap().len(),
            4,
            "persisted `xcloom telemetry off` must block events even with XCLOOM_TELEMETRY=1"
        );

        // 6. The local log holds only the 4 sent events, with 0600 permissions.
        let log = fs::read_to_string(local_log_path()).unwrap();
        let logged: Vec<Value> = log
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(logged.len(), 4);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(local_log_path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        srv.abort();
    });
}

#[test]
fn strict_sanitizers_reject_paths_and_free_text() {
    assert_eq!(
        sanitize_error_code(Some("XCLOOM-CAR-UNSUPPORTED")).as_deref(),
        Some("XCLOOM-CAR-UNSUPPORTED")
    );
    assert_eq!(
        sanitize_error_code(Some("project_not_found")).as_deref(),
        Some("project_not_found")
    );
    assert_eq!(
        sanitize_error_code(Some("error: /Users/alice/SecretApp/App.swift failed")),
        None
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "target MySecretWidget in /Users/alice/Proj uses unsupported Run Script phase"
        )),
        Some("script_or_plugin_phase")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some("untrusted_pr mode disables direct scripts")),
        Some("untrusted_pr")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "unsupported direct-engine build rule [unmodeled-setting]: CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT = NO (ArchiveKit, ProfileWidget); [unmodeled-setting]: GCC_STRICT_ALIASING = NO (MacroApp, UntrustedKit)"
        )),
        Some("unsupported_direct_feature")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "unsupported direct-engine build rule [cocoapods]: Podfile (App); [unmodeled-setting]: GCC_STRICT_ALIASING = NO (App)"
        )),
        Some("script_or_plugin_phase")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "unsupported direct-engine build rule [run-script]: Run Script (App); [unmodeled-setting]: GCC_STRICT_ALIASING = NO (App)"
        )),
        Some("script_or_plugin_phase")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "unsupported direct-engine build rule [run-script]: Run Script (disallowed under --untrusted-pr)"
        )),
        Some("untrusted_pr")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "target 'ReleaseScriptApp' links .xcframework incompatible with direct engine: no compatible slice in '/tmp/release/script/Sparkle.xcframework' for platform='ios-simulator' arch='arm64'"
        )),
        Some("xcframework_slice_unavailable")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "SwiftPM binary target 'Sparkle' in package 'release-script-updater' has .xcframework incompatible with direct engine: no compatible slice in '/tmp/SourcePackages/artifacts/sparkle/Sparkle/Sparkle.xcframework' for platform='ios-simulator' arch='arm64'"
        )),
        Some("xcframework_slice_unavailable")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "unsupported direct-engine build rule [on-demand-resources]: resource 'ProfilePack.json' has On-Demand Resources ASSET_TAGS (level1)"
        )),
        Some("unsupported_direct_feature")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "unsupported direct-engine build rule [xcodegen-spec]: project.yml scheme 'Demo' defines profile.postActions"
        )),
        Some("unsupported_direct_feature")
    );
    assert_eq!(
        normalize_fallback_reason_code(Some(
            "unsupported direct-engine build rule [interface-builder]: SwiftPM package 'ProfileKit' target 'ReleaseUI' contains Interface Builder file(s) (.xib/.storyboard) not compiled by the direct engine: Sources/ReleaseUI/ArchiveSheet.storyboard, Sources/ReleaseUI/ProfileView.xib"
        )),
        Some("unsupported_direct_feature")
    );
    assert_eq!(normalize_engine(Some("direct")), Some("direct"));
    assert_eq!(normalize_engine(Some("xcodebuild")), Some("xcodebuild"));
    assert_eq!(normalize_engine(Some("/usr/bin/xcodebuild")), None);
    assert_eq!(sanitize_version_major_minor("26.6.2"), "26.6");
}

#[test]
fn serialized_event_contains_only_whitelisted_keys() {
    let ev = build_event(
        generate_uuid_v4(),
        "cli",
        "build",
        1250,
        0,
        Some("XCLOOM-CAR-UNSUPPORTED"),
        TelemetryExtra {
            engine: Some("direct"),
            fallback_reason_code: None,
            slim_mode: None,
            remote_cas: Some("cloud"),
            cas_hits: Some(42),
            cas_misses: Some(3),
            perf: BuildPerf {
                compile_ms: Some(1),
                link_ms: Some(2),
                assets_ms: Some(3),
                cas_pull_ms: Some(4),
                cas_push_ms: Some(5),
                cas_saved_recompute_ms: Some(6),
                pcm_outcome: Some("warm".into()),
                primary_buckets_built: Some(7),
                aux_dep_buckets_built: Some(8),
                swift_target_count_bucket: Some("2-5".into()),
                bundle_sign_ms: Some(9),
                cas_hits_with_cost: Some(10),
            },
        },
    );
    let val = serde_json::to_value(&ev).unwrap();
    let obj = val.as_object().unwrap();
    for key in obj.keys() {
        assert!(
            COLLECTED_FIELDS.contains(&key.as_str()),
            "non-whitelisted telemetry field found: {key}"
        );
    }
    assert_eq!(obj["schema_version"], json!(1));
    assert_eq!(obj["command"], json!("build"));
    assert_eq!(obj["engine"], json!("direct"));
    assert_eq!(obj["remote_cas"], json!("cloud"));
}

#[tokio::test]
async fn send_event_bounded_delivers_to_loopback_and_silently_drops_on_unreachable() {
    let received: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
    let recv_clone = received.clone();
    let app = Router::new().route(
        "/v1/telemetry",
        post(move |Json(body): Json<Value>| {
            let recv = recv_clone.clone();
            async move {
                recv.lock().unwrap().push(body);
                axum::http::StatusCode::ACCEPTED
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ev = build_event(
        generate_uuid_v4(),
        "cli",
        "doctor",
        17,
        0,
        None,
        TelemetryExtra::default(),
    );
    send_event_bounded(&format!("http://{addr}/v1/telemetry"), &ev).await;
    srv.abort();

    {
        let items = received.lock().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["command"], json!("doctor"));
        assert_eq!(items[0]["install_id"], json!(ev.install_id));
    }

    // A closed loopback port is dropped silently, within the total timeout. Measured on the
    // paused Tokio clock the timeouts run on: whether the refusal or the timeout ends the
    // send first, virtual time cannot pass the bound unless the send outlives it.
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    tokio::time::pause();
    let t0 = tokio::time::Instant::now();
    send_event_bounded(&format!("http://{closed_addr}/v1/telemetry"), &ev).await;
    assert!(
        t0.elapsed() <= Duration::from_millis(TELEMETRY_TOTAL_TIMEOUT_MS),
        "closed-port drop outlived the total timeout: {:?}",
        t0.elapsed()
    );
}

#[test]
fn legacy_opt_out_config_sends_zero_events_until_explicit_telemetry_on() {
    let mut env = xcloom_test_support::EnvGuard::new();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let received: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let recv_clone = received.clone();
        let app = Router::new().route(
            "/v1/telemetry",
            post(move |Json(body): Json<Value>| {
                let recv = recv_clone.clone();
                async move {
                    recv.lock().unwrap().push(body);
                    axum::http::StatusCode::ACCEPTED
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let td = tempfile::tempdir().unwrap();
        let home_str = td.path().to_str().unwrap();
        let url = format!("http://{addr}/v1/telemetry");
        env.apply(ALL_CI_VARS_CLEARED);
        let cache_dir = td.path().join("cache");
        env.apply(&[
            ("HOME", Some(home_str)),
            ("XCLOOM_TELEMETRY_URL", Some(&url)),
            ("DO_NOT_TRACK", None),
            ("XCLOOM_NO_TELEMETRY", None),
            ("XCLOOM_TELEMETRY", None),
            ("XCLOOM_LOCAL_CACHE_DIR", cache_dir.to_str()),
        ]);
        let doctor_cmd = Commands::Analysis(crate::AnalysisCommands::Doctor(Box::new(
            crate::DoctorCmdArgs {
                repo: None,
                strict: false,
                offline: false,
                verbose: false,
                json: true,
            },
        )));
        let cfg_path = telemetry_config_path();
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        let legacy_id = generate_uuid_v4();

        // Exact legacy auto-created payloads written by earlier opt-out releases (both
        // notice_shown=false from JSON/MCP runs and notice_shown=true from human runs) lack
        // `consent_version: 2` and MUST NOT transmit on upgrade.
        for notice_shown in [false, true] {
            let legacy_json = format!(
                "{{\"enabled\":true,\"install_id\":\"{legacy_id}\",\"notice_shown\":{notice_shown}}}\n"
            );
            fs::write(&cfg_path, legacy_json).unwrap();

            let load = load_config_readonly(&cfg_path);
            let (status_json, status_lines) = build_status_output(&load, &cfg_path);
            assert_eq!(status_json["enabled"], json!(false));
            assert_eq!(status_json["explicit_opt_in"], json!(false));
            assert_eq!(status_json["legacy_unconsented"], json!(true));
            assert!(
                status_lines.join("\n").contains("legacy"),
                "{}",
                status_lines.join("\n")
            );

            begin_cli_invocation(&doctor_cmd);
            finish_cli_invocation(0, None).await;
            spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(5), false, None);
            flush_pending_mcp_telemetry().await;
            assert!(
                received.lock().unwrap().is_empty(),
                "legacy opt-out config (notice_shown={notice_shown}) must send 0 events on upgrade"
            );
        }

        // Running `xcloom telemetry on` affirmatively records `consent_version: 2`, preserves
        // the existing `install_id`, and enables CLI + MCP delivery.
        run_telemetry_sub(TelemetrySub::On { json: false }, Output::new(false)).unwrap();
        let ConfigLoad::Loaded(upgraded) = load_config_readonly(&cfg_path) else {
            panic!("expected upgraded config");
        };
        assert!(upgraded.has_explicit_opt_in());
        assert_eq!(upgraded.install_id, legacy_id);

        begin_cli_invocation(&doctor_cmd);
        finish_cli_invocation(0, None).await;
        spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(5), false, None);
        flush_pending_mcp_telemetry().await;
        {
            let items = received.lock().unwrap();
            assert_eq!(items.len(), 2);
            assert_eq!(items[0]["install_id"], json!(legacy_id));
            assert_eq!(items[1]["install_id"], json!(legacy_id));
        }
        let log = fs::read_to_string(local_log_path()).unwrap();
        assert_eq!(
            log.lines().count(),
            2,
            "only sent events are logged locally"
        );
        srv.abort();
    });
}

/// Every `worker` subcommand that the worker command marks as unattended plumbing sends no
/// telemetry; every other one reports `worker`.
#[cfg(feature = "cluster-worker")]
#[test]
fn unattended_worker_subcommands_send_no_telemetry() {
    use clap::{CommandFactory, Parser};
    let cmd = crate::Cli::command();
    let worker = cmd.find_subcommand("worker").expect("worker subcommand");
    let mut argvs: Vec<Vec<String>> = vec![vec!["xcloom".into(), "worker".into(), "--once".into()]];
    for sub in worker.get_subcommands() {
        argvs.push(vec![
            "xcloom".into(),
            "worker".into(),
            sub.get_name().to_string(),
        ]);
    }
    let (mut silent, mut reported) = (0, 0);
    for argv in &argvs {
        // Subcommands with required flags do not parse bare; only parsed ones are judged.
        let Ok(cli) = crate::Cli::try_parse_from(argv) else {
            continue;
        };
        let crate::Commands::Worker(ref w) = cli.cmd else {
            panic!("{argv:?} must parse as the worker command");
        };
        let expected = w.sends_telemetry().then_some("worker");
        assert_eq!(command_name_for_cli(&cli.cmd), expected, "{argv:?}");
        if expected.is_some() {
            reported += 1;
        } else {
            silent += 1;
        }
    }
    assert!(silent >= 1, "no unattended worker subcommand was inspected");
    assert!(reported >= 1, "the polling worker must report `worker`");
}
