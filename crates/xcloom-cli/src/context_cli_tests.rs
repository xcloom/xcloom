use super::*;
use clap::Parser;

#[test]
fn context_cli_add_list_use_current_rm_never_exposes_raw_tokens() {
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_CONFIG",
        "VELOX_CONFIG",
        "XCLOOM_CONTEXT",
    ]);
    let td = tempfile::tempdir().unwrap();
    let cfg_path = td.path().join("config.json");
    env.set("XCLOOM_CONFIG", &cfg_path);

    let secret_prod = "mock_prod_token_1234";
    let secret_staging = "mock_staging_token_5678";

    // 1. Add prod with --use via clap parser round-trip.
    let cli_add = crate::Cli::try_parse_from([
        "xcloom",
        "context",
        "add",
        "prod",
        "--url",
        "https://prod.example.com/",
        "--token",
        secret_prod,
        "--slot",
        "ios-prod",
        "--label",
        "Production",
        "--use",
        "--json",
    ])
    .expect("parse context add");
    let crate::Commands::Context(ctx_args) = cli_add.cmd else {
        panic!("expected Commands::Context");
    };
    let (add_json, add_lines) = execute_context_sub(ctx_args.sub, None).unwrap();
    assert_eq!(add_json["ok"], json!(true));
    assert_eq!(add_json["name"], json!("prod"));
    assert_eq!(add_json["current"], json!(true));
    assert_eq!(add_json["has_token"], json!(true));
    assert!(!add_json.to_string().contains(secret_prod));
    assert!(!add_lines.join("\n").contains(secret_prod));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "context config must be written with mode 0600");
    }

    // 2. Add staging without --use.
    let (add_stg, _) = execute_context_sub(
        ContextSub::Add {
            name: "staging".into(),
            url: "https://staging.example.com".into(),
            token: secret_staging.into(),
            ssh: String::new(),
            slot: "ios-staging".into(),
            label: "Staging".into(),
            set_current: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(add_stg["current"], json!(false));
    assert_eq!(add_stg["has_token"], json!(true));

    // 3. `context list --json` MUST NEVER expose plaintext tokens.
    let (list_json, list_lines) = execute_context_sub(ContextSub::List, None).unwrap();
    let list_raw = list_json.to_string();
    assert_eq!(list_json["ok"], json!(true));
    assert_eq!(list_json["current_context"], json!("prod"));
    assert_eq!(list_json["contexts"].as_array().unwrap().len(), 2);
    assert!(
        !list_raw.contains(secret_prod) && !list_raw.contains(secret_staging),
        "context list JSON leaked raw token: {list_raw}"
    );
    assert!(
        !list_lines.join("\n").contains(secret_prod)
            && !list_lines.join("\n").contains(secret_staging),
        "context list human output leaked raw token"
    );
    for item in list_json["contexts"].as_array().unwrap() {
        assert!(
            item.get("token").is_none(),
            "must not include raw token key"
        );
        assert_eq!(item["has_token"], json!(true));
    }

    // 4. `context current` shows prod, and respects env override cleanly.
    let (cur_json, _) = execute_context_sub(ContextSub::Current, None).unwrap();
    assert_eq!(cur_json["current_context"], json!("prod"));
    assert_eq!(cur_json["source"], json!("config"));
    assert!(!cur_json.to_string().contains(secret_prod));

    let (cur_env_json, cur_env_lines) =
        execute_context_sub(ContextSub::Current, Some("staging")).unwrap();
    assert_eq!(cur_env_json["current_context"], json!("staging"));
    assert_eq!(cur_env_json["source"], json!("env"));
    assert!(cur_env_lines[0].contains("[XCLOOM_CONTEXT]"));
    assert!(!cur_env_json.to_string().contains(secret_staging));

    assert!(execute_context_sub(ContextSub::Current, Some("unknown-ctx")).is_err());

    // 5. `context use staging` switches active context and syncs top-level config.
    let (use_json, _) = execute_context_sub(
        ContextSub::Use {
            name: Some("staging".into()),
            unset: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(use_json["current_context"], json!("staging"));
    assert!(!use_json.to_string().contains(secret_staging));
    let loaded = ClientConfig::load();
    assert_eq!(loaded.current_context.as_deref(), Some("staging"));
    assert_eq!(loaded.url, "https://staging.example.com");
    assert_eq!(loaded.token, secret_staging);

    // 6. `context use --unset` clears active context.
    let (unset_json, _) = execute_context_sub(
        ContextSub::Use {
            name: None,
            unset: true,
        },
        None,
    )
    .unwrap();
    assert!(unset_json["current_context"].is_null());
    assert_eq!(ClientConfig::load().current_context, None);

    // 7. `context rm staging` deletes staging and fails on unknown name.
    let (rm_json, _) = execute_context_sub(
        ContextSub::Rm {
            name: "staging".into(),
        },
        None,
    )
    .unwrap();
    assert_eq!(rm_json["removed"], json!(true));
    assert!(execute_context_sub(
        ContextSub::Rm {
            name: "staging".into(),
        },
        None,
    )
    .is_err());

    // 8. Invalid names rejected before write.
    assert!(execute_context_sub(
        ContextSub::Add {
            name: "../escape".into(),
            url: "https://example.com".into(),
            token: String::new(),
            ssh: String::new(),
            slot: String::new(),
            label: String::new(),
            set_current: false,
        },
        None,
    )
    .is_err());
}
