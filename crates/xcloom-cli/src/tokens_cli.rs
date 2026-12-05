//! `xcloom tokens`: list, create and revoke XCLoom Cloud access tokens (`/v1/tokens`).

use crate::cloud_api::{
    cell, format_unix_utc, render_table, status_color, CloudApi, CloudConnArgs, FormatArgs,
};
use crate::output::CliError;
use crate::term_style::{paint, TermEnv};
use crate::Output;
use anyhow::Result;
use clap::{Args, Subcommand};
use reqwest::Method;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub(crate) enum TokensSub {
    /// List this workspace's tokens, including revoked and expired ones
    List(TokensListArgs),
    /// Create a token; its secret is printed once (on XCLoom Cloud, create tokens in the Console)
    ///
    /// On XCLoom Cloud, tokens are created in the Console (Settings > Tokens, at
    /// https://cloud.xcloom.dev/settings/tokens) from a signed-in browser session. The credential
    /// that `xcloom login` saves cannot create them.
    Create(TokensCreateArgs),
    /// Revoke a token by ID
    Revoke(TokensRevokeArgs),
}

#[derive(Args)]
pub(crate) struct TokensListArgs {
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct TokensCreateArgs {
    /// Name shown in the token list
    #[arg(long)]
    pub(crate) name: String,
    /// Scopes, comma-separated or repeated (e.g. ci,cas,preview); default: the server's default set
    #[arg(long, value_delimiter = ',')]
    pub(crate) scopes: Vec<String>,
    /// Days until the token expires (0: never)
    #[arg(long = "expires-days")]
    pub(crate) expires_days: Option<u64>,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct TokensRevokeArgs {
    /// Token ID, as shown by `xcloom tokens list`
    pub(crate) token_id: String,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

pub(crate) async fn run_tokens_sub(sub: TokensSub, out: Output) -> Result<()> {
    match sub {
        TokensSub::List(a) => {
            let api = CloudApi::connect(&a.conn)?;
            let doc = api.get("/v1/tokens").await?;
            emit(a.fmt.json(out), &doc, || {
                render_tokens(&doc, now_secs(), TermEnv::stdout())
            })
        }
        TokensSub::Create(a) => {
            let body = create_body(&a)?;
            // XCLoom Cloud never lets a CLI credential create tokens, so say where to create
            // one before asking for a login the request could not use anyway.
            let server = configured_server_url(&a.conn)?;
            if is_xcloom_cloud(server.as_deref()) {
                let base = server
                    .as_deref()
                    .unwrap_or(crate::cloud_auth::DEFAULT_CLOUD_API_URL);
                return Err(browser_session_required(base, a.fmt.json(out))?);
            }
            let api = CloudApi::connect(&a.conn)?;
            let (status, text) = api.send(Method::POST, "/v1/tokens", Some(&body)).await?;
            if !status.is_success() {
                return Err(create_refusal(
                    status,
                    &text,
                    api.logical_base(),
                    a.fmt.json(out),
                )?);
            }
            let doc = crate::cloud_http::json_body("POST /v1/tokens", &text)?;
            emit(a.fmt.json(out), &doc, || render_created(&doc))
        }
        TokensSub::Revoke(a) => {
            let id = crate::cluster_cli::validate_remote_path_id("token_id", a.token_id.trim())
                .map_err(|e| CliError::err("usage_error", e.to_string()))?;
            let api = CloudApi::connect(&a.conn)?;
            let doc = api
                .json(Method::DELETE, &format!("/v1/tokens/{id}"), None)
                .await?;
            emit(a.fmt.json(out), &doc, || format!("Revoked token {id}"))
        }
    }
}

/// `--json` error code for a token request the server refuses because only a signed-in browser
/// session may create tokens.
pub(crate) const BROWSER_SESSION_REQUIRED: &str = "browser_session_required";

/// The Console page where a signed-in user creates tokens, on the configured server.
pub(crate) fn token_settings_url(logical_base: &str) -> String {
    format!(
        "{}/settings/tokens",
        logical_base.trim().trim_end_matches('/')
    )
}

/// True when a refused `POST /v1/tokens` says the credential cannot mint tokens. The server
/// grants token minting only to browser sessions, so a device-login or API token gets
/// `403 {"code":"insufficient_scope","detail":"... (TokenMint)"}`; a server may also answer
/// `browser_session_required` directly.
pub(crate) fn is_token_mint_refusal(status: reqwest::StatusCode, body: &str) -> bool {
    if status != reqwest::StatusCode::FORBIDDEN {
        return false;
    }
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    let code = v["code"].as_str().or_else(|| v["error"]["code"].as_str());
    match code {
        Some(BROWSER_SESSION_REQUIRED) => true,
        Some("insufficient_scope") => {
            let detail = v["detail"]
                .as_str()
                .or_else(|| v["error"]["message"].as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            detail.contains("tokenmint") || detail.contains("token_mint")
        }
        _ => false,
    }
}

/// The server `tokens` commands talk to, resolved as `CloudApi::connect` does but without
/// needing a token: `None` when nothing is configured, which means XCLoom Cloud.
pub(crate) fn configured_server_url(conn: &CloudConnArgs) -> Result<Option<String>> {
    // The URL never depends on the token; a placeholder lets the shared resolver finish
    // without a login. It is not sent anywhere.
    const URL_ONLY: &str = "url-only";
    let resolved = xcloom_core::config::ClientConfig::load().resolve_auth_with_context(
        conn.context.as_deref(),
        &conn.url,
        URL_ONLY,
        &conn.ssh,
        &conn.slot,
        "",
        false,
    );
    match resolved {
        Ok((url, _, _)) => Ok(Some(url)),
        Err(e) if xcloom_core::config::LoginRequired::find(&e).is_some() => Ok(None),
        Err(e) => Err(e),
    }
}

/// True for XCLoom Cloud (`cloud.xcloom.dev`, also when nothing is configured); false for a
/// self-hosted server, which may let a CLI credential create tokens.
pub(crate) fn is_xcloom_cloud(server: Option<&str>) -> bool {
    let Some(url) = server.map(str::trim).filter(|u| !u.is_empty()) else {
        return true;
    };
    let default_host = reqwest::Url::parse(crate::cloud_auth::DEFAULT_CLOUD_API_URL)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| Some(host) == default_host)
}

/// The error for a refused `tokens create`. A token-mint refusal becomes
/// `browser_session_required` with the Console link (under `--json` the document also carries
/// `token_url`); any other refusal keeps the shared cloud error mapping.
fn create_refusal(
    status: reqwest::StatusCode,
    body: &str,
    logical_base: &str,
    json: bool,
) -> Result<anyhow::Error> {
    if !is_token_mint_refusal(status, body) {
        return Ok(crate::cloud_api::api_error("POST /v1/tokens", status, body));
    }
    browser_session_required(logical_base, json)
}

/// `browser_session_required` with the Console page of `logical_base`; under `--json` the
/// document is printed here, with `token_url`.
fn browser_session_required(logical_base: &str, json: bool) -> Result<anyhow::Error> {
    let url = token_settings_url(logical_base);
    let message = format!(
        "XCLoom Cloud creates access tokens only from a browser session; the credential from `xcloom login` cannot create them. Sign in at {url} with your personal account, create the token there, and copy it into XCLOOM_TOKEN or your agent's MCP config."
    );
    if json {
        crate::output::emit_json_report(
            &json!({ "token_url": url }),
            Some((BROWSER_SESSION_REQUIRED, &message)),
        )?;
    }
    Ok(CliError::err(BROWSER_SESSION_REQUIRED, message))
}

fn emit(json: bool, doc: &Value, human: impl FnOnce() -> String) -> Result<()> {
    if json {
        crate::emit_json_line(serde_json::to_string_pretty(doc)?);
    } else {
        crate::output::write_stdout_line_checked(&human());
    }
    Ok(())
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub(crate) fn create_body(a: &TokensCreateArgs) -> Result<Value> {
    let name = a.name.trim();
    if name.is_empty() {
        return Err(CliError::err("usage_error", "--name must not be empty"));
    }
    let mut body = json!({ "name": name });
    let scopes: Vec<&str> = a
        .scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !scopes.is_empty() {
        body["scopes"] = json!(scopes);
    }
    if let Some(days) = a.expires_days {
        body["expires_in_days"] = json!(days);
    }
    Ok(body)
}

/// `revoked`, `expired` or `active` at `now` (Unix seconds).
pub(crate) fn token_state(t: &Value, now: f64) -> &'static str {
    if t["revoked_at"].as_f64().is_some() {
        "revoked"
    } else if t["expires_at"].as_f64().is_some_and(|e| e <= now) {
        "expired"
    } else {
        "active"
    }
}

pub(crate) fn render_tokens(doc: &Value, now: f64, term: TermEnv) -> String {
    let tokens = doc["tokens"].as_array().cloned().unwrap_or_default();
    if tokens.is_empty() {
        return "No tokens. Create one with `xcloom tokens create --name <NAME>`.".to_string();
    }
    let rows: Vec<Vec<String>> = tokens
        .iter()
        .map(|t| {
            vec![
                cell(&t["token_id"]),
                cell(&t["name"]),
                format!("{}...", cell(&t["token_prefix"])),
                cell(&t["scopes"]),
                token_state(t, now).to_string(),
                format_unix_utc(&t["created_at"]),
                format_unix_utc(&t["expires_at"]),
                format_unix_utc(&t["last_used_at"]),
            ]
        })
        .collect();
    let color = term.color();
    render_table(
        &[
            "ID",
            "NAME",
            "PREFIX",
            "SCOPES",
            "STATE",
            "CREATED (UTC)",
            "EXPIRES",
            "LAST USED",
        ],
        &rows,
        |col, raw, padded| match (col, status_color(raw)) {
            (4, Some(code)) => paint(&padded, code, color),
            _ => padded,
        },
    )
}

fn render_created(doc: &Value) -> String {
    format!(
        "Created token {} ({})\n  scopes : {}\n  expires: {}\n\n{}\n\nThis is the only time the token is shown. Store it now (for CI: XCLOOM_TOKEN).",
        cell(&doc["token_id"]),
        cell(&doc["name"]),
        cell(&doc["scopes"]),
        match doc["expires_at"].is_null() {
            true => "never".to_string(),
            false => format_unix_utc(&doc["expires_at"]),
        },
        cell(&doc["token"])
    )
}

#[cfg(test)]
#[path = "tokens_cli_tests.rs"]
mod tests;
