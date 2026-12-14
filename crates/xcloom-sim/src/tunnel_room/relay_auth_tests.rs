use super::*;

#[test]
fn relay_token_sources_debug_redacts_all_secret_fields() {
    let src = RelayTokenSources {
        explicit: Some("tok_explicit_secret"),
        env_primary: Some("tok_primary_secret"),
        env_legacy: Some("tok_legacy_secret"),
        env_xcloom_token: Some("tok_xcloom_secret"),
        cloud_token: Some("tok_cloud_secret"),
        cloud_url: Some("https://cloud.xcloom.dev"),
        env_cloud_url: None,
        env_xcloom_url: None,
        env_trusted_relay_url: None,
    };
    let dbg = format!("{src:?}");
    for secret in [
        "tok_explicit_secret",
        "tok_primary_secret",
        "tok_legacy_secret",
        "tok_xcloom_secret",
        "tok_cloud_secret",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
    }
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert!(dbg.contains("https://cloud.xcloom.dev"), "{dbg}");
}

#[test]
fn edge_create_token_falls_back_to_cloud_token_only_for_trusted_origins() {
    // Trusted official relay falls back to stored CloudCredentials token when no env override.
    assert_eq!(
        resolve_relay_token_from(
            "https://relay.xcloom.dev",
            &RelayTokenSources {
                cloud_token: Some("xcloom_tok_stored_login"),
                cloud_url: Some("https://cloud.xcloom.dev"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("xcloom_tok_stored_login")
    );

    // XCLOOM_TOKEN beats stored CloudCredentials on trusted origins.
    assert_eq!(
        resolve_relay_token_from(
            "https://relay.xcloom.dev",
            &RelayTokenSources {
                env_xcloom_token: Some("xcloom_tok_env"),
                cloud_token: Some("xcloom_tok_stored_login"),
                cloud_url: Some("https://cloud.xcloom.dev"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("xcloom_tok_env")
    );

    // Explicit local-hub or --relay-token beats XCLOOM_EDGE_CREATE_TOKEN and Cloud token.
    assert_eq!(
        resolve_relay_token_from(
            "https://relay.xcloom.dev",
            &RelayTokenSources {
                explicit: Some("local_hub_secret"),
                env_primary: Some("edge_env_tok"),
                env_legacy: Some("legacy_edge_tok"),
                env_xcloom_token: Some("xcloom_tok_env"),
                cloud_token: Some("xcloom_tok_stored_login"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("local_hub_secret")
    );

    // XCLOOM_EDGE_CREATE_TOKEN works on self-hosted/untrusted origins without leaking Cloud token.
    assert_eq!(
        resolve_relay_token_from(
            "https://self-hosted.example.com",
            &RelayTokenSources {
                env_primary: Some("edge_env_tok"),
                env_xcloom_token: Some("xcloom_tok_env"),
                cloud_token: Some("xcloom_tok_stored_login"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("edge_env_tok")
    );

    // Untrusted third-party origin NEVER receives XCLOOM_TOKEN or stored CloudCredentials.
    assert_eq!(
        resolve_relay_token_from(
            "https://evil-relay.example.com",
            &RelayTokenSources {
                env_xcloom_token: Some("xcloom_tok_env"),
                cloud_token: Some("xcloom_tok_stored_login"),
                cloud_url: Some("https://cloud.xcloom.dev"),
                ..Default::default()
            },
        ),
        None
    );

    // Explicit XCLOOM_TRUSTED_RELAY_URL allows staging/local loopback test relays cleanly.
    assert_eq!(
        resolve_relay_token_from(
            "http://127.0.0.1:8787",
            &RelayTokenSources {
                cloud_token: Some("xcloom_tok_staging"),
                env_trusted_relay_url: Some("http://127.0.0.1:8787"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("xcloom_tok_staging")
    );
}
