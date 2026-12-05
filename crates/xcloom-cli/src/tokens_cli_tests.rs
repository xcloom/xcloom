use super::*;
use crate::output::error_code;
use reqwest::StatusCode;

/// The body the server sends when a device-login token calls `POST /v1/tokens`:
/// `routes/principal.rs` `insufficient()` through `routes/responses.rs` `json_err_coded`, with the
/// capability name from `authz/kernel.rs` (`Capability::as_str` is `stringify!`, so `TokenMint`).
const SERVER_TOKEN_MINT_403: &str = r#"{"code":"insufficient_scope","detail":"credential lacks the capability this endpoint needs (TokenMint)"}"#;

#[test]
fn token_mint_refusal_points_to_the_console_token_page() {
    assert!(is_token_mint_refusal(
        StatusCode::FORBIDDEN,
        SERVER_TOKEN_MINT_403
    ));
    let err = create_refusal(
        StatusCode::FORBIDDEN,
        SERVER_TOKEN_MINT_403,
        "https://cloud.xcloom.dev/",
        false,
    )
    .unwrap();
    assert_eq!(error_code(&err), BROWSER_SESSION_REQUIRED);
    let msg = err.to_string();
    assert!(
        msg.contains("https://cloud.xcloom.dev/settings/tokens"),
        "{msg}"
    );
    assert!(msg.contains("xcloom login"), "{msg}");
}

#[test]
fn token_mint_refusal_links_to_a_self_hosted_server() {
    let err = create_refusal(
        StatusCode::FORBIDDEN,
        SERVER_TOKEN_MINT_403,
        "https://xcloom.internal.example:8443",
        false,
    )
    .unwrap();
    assert!(err
        .to_string()
        .contains("https://xcloom.internal.example:8443/settings/tokens"));
}

#[test]
fn token_mint_refusal_accepts_the_snake_case_name_and_a_dedicated_code() {
    for body in [
        r#"{"code":"insufficient_scope","detail":"credential lacks the capability this endpoint needs (token_mint)"}"#,
        r#"{"code":"browser_session_required","detail":"create tokens in the Console"}"#,
        r#"{"error":{"code":"browser_session_required","message":"x"}}"#,
    ] {
        assert!(is_token_mint_refusal(StatusCode::FORBIDDEN, body), "{body}");
    }
}

#[test]
fn other_refusals_keep_the_shared_cloud_error_mapping() {
    let billing = r#"{"code":"insufficient_scope","detail":"credential lacks the capability this endpoint needs (BillingRead)"}"#;
    assert!(!is_token_mint_refusal(StatusCode::FORBIDDEN, billing));
    // Same body under another status, a non-JSON body, and a 401 are not token-mint refusals.
    assert!(!is_token_mint_refusal(
        StatusCode::UNAUTHORIZED,
        SERVER_TOKEN_MINT_403
    ));
    assert!(!is_token_mint_refusal(
        StatusCode::FORBIDDEN,
        "<html>403</html>"
    ));
    let err = create_refusal(
        StatusCode::UNAUTHORIZED,
        r#"{"detail":"invalid bearer token"}"#,
        "https://cloud.xcloom.dev",
        false,
    )
    .unwrap();
    assert_eq!(error_code(&err), "auth_failed");
    let err = create_refusal(
        StatusCode::FORBIDDEN,
        billing,
        "https://cloud.xcloom.dev",
        false,
    )
    .unwrap();
    assert_ne!(error_code(&err), BROWSER_SESSION_REQUIRED);
}

/// `tokens create --help` says where XCLoom Cloud tokens are made before the user runs into
/// `browser_session_required`.
#[test]
fn create_help_points_cloud_users_to_the_console() {
    let mut root = crate::help_groups::grouped_command(false);
    let create = root
        .find_subcommand_mut("tokens")
        .and_then(|t| t.find_subcommand_mut("create"))
        .unwrap();
    let long = create.render_long_help().to_string();
    let long = long.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "Console (Settings > Tokens",
        "https://cloud.xcloom.dev/settings/tokens",
        "`xcloom login` saves cannot create them",
    ] {
        assert!(long.contains(needle), "{needle}:\n{long}");
    }
    let short = create.get_about().unwrap().to_string();
    assert!(short.contains("Console"), "{short}");
}

#[test]
fn xcloom_cloud_is_the_default_and_matched_by_host() {
    for (server, cloud) in [
        (None, true),
        (Some(""), true),
        (Some("https://cloud.xcloom.dev"), true),
        (Some("https://CLOUD.xcloom.dev/"), true),
        (Some("https://cloud.xcloom.dev:443/v1"), true),
        (Some("https://xcloom.internal.example:8443"), false),
        (Some("http://127.0.0.1:1924"), false),
        (Some("https://cloud.xcloom.dev.example.com"), false),
        (Some("not a url"), false),
    ] {
        assert_eq!(is_xcloom_cloud(server), cloud, "{server:?}");
    }
}

fn create_args(url: &str) -> TokensCreateArgs {
    TokensCreateArgs {
        name: "ci".into(),
        scopes: Vec::new(),
        expires_days: None,
        conn: CloudConnArgs {
            url: url.into(),
            ..Default::default()
        },
        fmt: FormatArgs::default(),
    }
}

/// On XCLoom Cloud `tokens create` answers `browser_session_required` with the Console link
/// before it needs a login or sends a request (no token is given here, so reaching
/// `CloudApi::connect` would fail with the login error instead).
#[tokio::test]
async fn create_on_xcloom_cloud_points_to_the_console_before_any_request() {
    let err = run_tokens_sub(
        TokensSub::Create(create_args("https://cloud.xcloom.dev")),
        Output::new(false),
    )
    .await
    .unwrap_err();
    assert_eq!(error_code(&err), BROWSER_SESSION_REQUIRED, "{err:#}");
    assert!(
        err.to_string()
            .contains("https://cloud.xcloom.dev/settings/tokens"),
        "{err:#}"
    );

    // A self-hosted server keeps today's path (login, then the request).
    let conn = create_args("https://xcloom.internal.example:8443").conn;
    let server = configured_server_url(&conn).unwrap();
    assert_eq!(
        server.as_deref(),
        Some("https://xcloom.internal.example:8443")
    );
    assert!(!is_xcloom_cloud(server.as_deref()));
}
