//! XCLoom Cloud v1 authentication, workspace binding (`login --workspace`, `login --status`),
//! `logout`, `whoami`, and structured workspace/billing-hold error mapping.
//!
//! Pure HTTP client over `reqwest` + `xcloom_core::config::CloudCredentials` — never imports
//! closed-source `xcloom-server` so open-core `--no-default-features` builds remain cleanly isolated.

use crate::output::{CliError, Output};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::Client;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};
use xcloom_core::config::{cloud_credentials_path, ClientConfig, CloudCredentials};

pub(crate) const DEFAULT_CLOUD_API_URL: &str = "https://cloud.xcloom.dev";

/// Resolve the Cloud API base URL for `xcloom login` device-code authentication.
pub(crate) fn resolve_login_api_url(explicit_url: &str) -> String {
    let candidates = [
        explicit_url.trim().to_string(),
        std::env::var("XCLOOM_CLOUD_URL").unwrap_or_default(),
        std::env::var("XCLOOM_URL").unwrap_or_default(),
        CloudCredentials::load().url,
        ClientConfig::load().url,
    ];
    for c in candidates {
        let trimmed = c.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    DEFAULT_CLOUD_API_URL.to_string()
}

/// Resolve active `(url, token)` for Cloud v1 uploads (`preview --persist`, `matrix --upload`,
/// `diff-ui --upload`, `whoami`), failing cleanly with actionable guidance when unauthenticated.
pub(crate) fn require_cloud_credentials(
    url_override: Option<&str>,
    token_override: Option<&str>,
) -> Result<(String, String)> {
    CloudCredentials::resolve_effective(url_override, token_override).ok_or_else(|| {
        xcloom_core::config::LoginRequired::new(
            "not authenticated with XCLoom Cloud (run `xcloom login` or set XCLOOM_CLOUD_URL + XCLOOM_TOKEN)",
        )
        .into()
    })
}

pub(crate) fn cloud_http_client(timeout: Duration) -> Result<Client> {
    xcloom_core::http_client::builder()
        .timeout(timeout)
        .build()
        .context("building XCLoom Cloud HTTP client")
}

/// Validate a `--workspace <slug>` CLI value before sending it to the server or embedding it in
/// a verification URL.
pub(crate) fn validate_workspace_slug(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::err(
            "usage_error",
            "--workspace must not be empty",
        ));
    }
    crate::cluster_cli::validate_remote_path_id("workspace", trimmed)
        .map_err(|e| CliError::err("usage_error", e.to_string()))
}

/// Append `workspace=<slug>` to a Console `/device` verification URL unless a `workspace` query
/// parameter is already present. Preserves any URL fragment.
pub(crate) fn append_workspace_query_param(uri: &str, workspace: &str) -> String {
    let ws = workspace.trim();
    if ws.is_empty() {
        return uri.to_string();
    }
    let (base_and_query, fragment) = match uri.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (uri, None),
    };
    if let Some((_, query)) = base_and_query.split_once('?')
        && query
            .split('&')
            .any(|pair| pair.split('=').next() == Some("workspace"))
    {
        return uri.to_string();
    }
    let sep = if base_and_query.contains('?') {
        if base_and_query.ends_with('?') || base_and_query.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    let encoded = crate::cloud_api::query_escape(ws);
    match fragment {
        Some(frag) => format!("{base_and_query}{sep}workspace={encoded}#{frag}"),
        None => format!("{base_and_query}{sep}workspace={encoded}"),
    }
}

fn compact_error_snippet(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut clipped = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx >= 240 {
            clipped.push_str("...");
            break;
        }
        clipped.push(ch);
    }
    clipped
}

pub(crate) fn inactive_reason_explanation(reason: Option<&str>, detail: Option<&str>) -> String {
    match reason.map(str::trim).unwrap_or("") {
        "plan_without_teams" => {
            "the workspace payer is no longer on a Team, Scale, or Enterprise plan; upgrade the payer account to resume team execution".to_string()
        }
        "past_due_expired" => {
            "the workspace payer billing is past due beyond the 3-day grace period; update the payer payment method to lift the hold".to_string()
        }
        "suspended" => {
            "the workspace payer billing account is suspended; resolve billing on the payer account to lift the hold".to_string()
        }
        "no_payer" => {
            "the team workspace has no active billing payer; contact the workspace owner or support".to_string()
        }
        _ => detail
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                "the team workspace payer plan is inactive; resolve billing on the payer account to lift the hold".to_string()
            }),
    }
}

/// Hosted Beta queue refusal (`403 beta_waitlist`): the private beta waitlist, or the Batch #2
/// queue when the server hands out Batch #1 seats.
const BETA_WAITLIST_CODE: &str = "beta_waitlist";
/// Server billing and capacity refusals the CLI passes through under the server's own code, so
/// `--json` consumers can branch on them. The server's message already says what to do.
const SPEND_CAP_EXCEEDED_CODE: &str = "spend_cap_exceeded";
const QUOTA_EXCEEDED_CODE: &str = "quota_exceeded";
const ACCOUNT_SUSPENDED_CODE: &str = "account_suspended";
const CAS_QUOTA_EXCEEDED_CODE: &str = "cas_quota_exceeded";
const PREVIEW_QUOTA_EXCEEDED_CODE: &str = "preview_quota_exceeded";
const INSUFFICIENT_SCOPE_CODE: &str = "insufficient_scope";
const AUDIT_QUOTA_EXCEEDED_CODE: &str = "audit_quota_exceeded";
const GLOBAL_DAILY_BUDGET_EXHAUSTED_CODE: &str = "global_daily_budget_exhausted";
const PASSTHROUGH_REFUSAL_CODES: &[&str] = &[
    SPEND_CAP_EXCEEDED_CODE,
    QUOTA_EXCEEDED_CODE,
    ACCOUNT_SUSPENDED_CODE,
    CAS_QUOTA_EXCEEDED_CODE,
    AUDIT_QUOTA_EXCEEDED_CODE,
    GLOBAL_DAILY_BUDGET_EXHAUSTED_CODE,
];

/// Map known Cloud workspace, auth, billing-hold, Hosted Beta queue, and quota error codes into
/// typed [`CliError`] values with clear plain-prose remediation.
pub(crate) fn classify_cloud_coded_error(
    action: &str,
    status: Option<reqwest::StatusCode>,
    code: &str,
    detail: &str,
    reason: Option<&str>,
    upgrade_url: Option<&str>,
    workspace_hint: Option<&str>,
) -> Option<anyhow::Error> {
    let ws_label = workspace_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|w| format!("workspace '{w}'"))
        .unwrap_or_else(|| "workspace".to_string());
    let detail_clean = detail.trim();
    let status_note = status
        .map(|s| format!("HTTP {s}"))
        .unwrap_or_else(|| action.to_string());
    let billing_suffix = upgrade_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!(" Manage billing: {u}"))
        .unwrap_or_default();

    match code.trim().to_ascii_lowercase().as_str() {
        "workspace_required" => Some(CliError::err(
            "workspace_required",
            format!(
                "{action} requires a workspace ({status_note}): your account belongs to multiple workspaces; pass `--workspace <slug>` to `xcloom login` or select a workspace in the Console"
            ),
        )),
        "workspace_not_found" => Some(CliError::err(
            "workspace_not_found",
            format!(
                "{ws_label} was not found or your account is not a member ({action}, {status_note}); verify the workspace slug in the XCLoom Console and rerun `xcloom login --workspace <slug>`"
            ),
        )),
        "workspace_mismatch" => {
            let reason_txt = if detail_clean.is_empty() {
                "the token or approval belongs to a different workspace"
            } else {
                detail_clean
            };
            Some(CliError::err(
                "workspace_mismatch",
                format!(
                    "workspace mismatch ({action}, {status_note}): {reason_txt}; run `xcloom login --workspace <slug>` to bind credentials to the target workspace"
                ),
            ))
        }
        "payer_plan_inactive" => {
            let why = inactive_reason_explanation(reason, Some(detail_clean));
            Some(CliError::err(
                "payer_plan_inactive",
                format!(
                    "{ws_label} is on billing hold (payer_plan_inactive, {status_note}): {why}.{billing_suffix}"
                ),
            ))
        }
        "slot_paused" => Some(CliError::err(
            "slot_paused",
            format!(
                "{ws_label} is paused by an operator (slot_paused, {status_note}); new builds, token minting, and writes are blocked until an operator resumes the workspace"
            ),
        )),
        "token_owner_not_member" => Some(CliError::err(
            "auth_failed",
            format!(
                "authentication failed ({action}, {status_note}): your account is no longer a member of {ws_label}; run `xcloom login --workspace <slug>` to sign in to another workspace"
            ),
        )),
        "rate_limited" => Some(CliError::err(
            "rate_limited",
            format!(
                "{action} rate limited ({status_note}): {}",
                if detail_clean.is_empty() {
                    "too many requests; wait and retry"
                } else {
                    detail_clean
                }
            ),
        )),
        BETA_WAITLIST_CODE => Some(CliError::err(
            BETA_WAITLIST_CODE,
            if detail_clean.is_empty() {
                "Hosted builds are not available yet: this account is not admitted to the Hosted Beta. Run `xcloom whoami` for the next step. Local builds and the build cache keep working.".to_string()
            } else {
                detail_clean.to_string()
            },
        )),
        PREVIEW_QUOTA_EXCEEDED_CODE => {
            let why = if detail_clean.is_empty() {
                "monthly preview limit reached; drop `--persist` and run `xcloom preview --tunnel cloudflare` to serve OTA installs via a local cloudflared tunnel without using hosted preview quota"
            } else {
                detail_clean
            };
            Some(CliError::with_facts(
                PREVIEW_QUOTA_EXCEEDED_CODE,
                format!(
                    "{action} refused ({PREVIEW_QUOTA_EXCEEDED_CODE}, {status_note}): {why}{billing_suffix}"
                ),
                crate::error_guidance::ErrorFacts {
                    next_command: Some("xcloom preview --tunnel cloudflare".to_string()),
                    ..Default::default()
                },
            ))
        }
        INSUFFICIENT_SCOPE_CODE => {
            let why = if detail_clean.is_empty() {
                "credential lacks the capability this endpoint needs"
            } else {
                detail_clean
            };
            Some(CliError::with_facts(
                INSUFFICIENT_SCOPE_CODE,
                format!(
                    "{action} refused ({INSUFFICIENT_SCOPE_CODE}, {status_note}): {why}. Run `xcloom whoami` to inspect token scopes, or re-authenticate with `xcloom login` / a token that includes the required scope."
                ),
                crate::error_guidance::ErrorFacts {
                    next_command: Some("xcloom whoami".to_string()),
                    ..Default::default()
                },
            ))
        }
        other => PASSTHROUGH_REFUSAL_CODES
            .iter()
            .find(|c| **c == other)
            .map(|code| {
                let why = if detail_clean.is_empty() {
                    "the server refused the request"
                } else {
                    detail_clean
                };
                CliError::err(
                    code,
                    format!("{action} refused ({code}, {status_note}): {why}{billing_suffix}"),
                )
            }),
    }
}

/// Inspect a JSON error response body from XCLoom Cloud and return a typed [`CliError`] when it
/// matches a known workspace/auth/hold code.
pub(crate) fn classify_cloud_http_body(
    action: &str,
    status: reqwest::StatusCode,
    body: &str,
    workspace_hint: Option<&str>,
) -> Option<anyhow::Error> {
    let v = serde_json::from_str::<Value>(body).ok()?;
    let code = v["code"]
        .as_str()
        .or_else(|| v["error"]["code"].as_str())
        .unwrap_or("");
    let detail = v["detail"]
        .as_str()
        .or_else(|| v["error"]["message"].as_str())
        .unwrap_or("");
    let reason = v["reason"]
        .as_str()
        .or_else(|| v["error"]["reason"].as_str());
    let upgrade_url = v["manage_billing_url"]
        .as_str()
        .or_else(|| v["error"]["upgrade_url"].as_str());
    // A server that sends `console_url` separately still gets it into the message.
    let detail = match v["console_url"].as_str().map(str::trim) {
        Some(url) if !url.is_empty() && !detail.is_empty() && !detail.contains(url) => {
            format!("{} Details: {url}", detail.trim())
        }
        _ => detail.to_string(),
    };
    classify_cloud_coded_error(
        action,
        Some(status),
        code,
        &detail,
        reason,
        upgrade_url,
        workspace_hint,
    )
}

pub(crate) fn format_cloud_http_error_with_workspace(
    action: &str,
    status: reqwest::StatusCode,
    body: &str,
    workspace_hint: Option<&str>,
) -> anyhow::Error {
    if let Some(err) = classify_cloud_http_body(action, status, body, workspace_hint) {
        return err;
    }
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if status == reqwest::StatusCode::UNAUTHORIZED {
            let detail = v["detail"]
                .as_str()
                .or_else(|| v["error"]["message"].as_str())
                .unwrap_or("invalid or expired token");
            return CliError::err(
                "auth_failed",
                format!(
                    "{action} failed (HTTP {status}): {detail}; run `xcloom login` or check XCLOOM_TOKEN"
                ),
            );
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let detail = v["detail"]
                .as_str()
                .or_else(|| v["error"]["message"].as_str())
                .unwrap_or("too many requests");
            return CliError::err(
                "rate_limited",
                format!("{action} rate limited (HTTP {status}): {detail}"),
            );
        }
        if let Some(err) = v.get("error").filter(|e| e.is_object()) {
            let code = err["code"].as_str().unwrap_or("cloud_error");
            let msg = err["message"]
                .as_str()
                .or_else(|| v["detail"].as_str())
                .unwrap_or_else(|| body.trim());
            if let Some(upgrade) = err["upgrade_url"].as_str() {
                return anyhow!(
                    "XCLOOM-CLOUD-{}: {action} failed (HTTP {status}): {msg} (upgrade: {upgrade})",
                    code.to_ascii_uppercase()
                );
            }
            return anyhow!(
                "XCLOOM-CLOUD-{}: {action} failed (HTTP {status}): {msg}",
                code.to_ascii_uppercase()
            );
        }
        if let Some(detail) = v.get("detail").and_then(|d| d.as_str()) {
            return anyhow!("{action} failed (HTTP {status}): {detail}");
        }
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return CliError::err(
            "auth_failed",
            format!(
                "{action} failed (HTTP {status}): {}; run `xcloom login` or check XCLOOM_TOKEN",
                compact_error_snippet(body)
            ),
        );
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return CliError::err(
            "rate_limited",
            format!(
                "{action} rate limited (HTTP {status}): {}",
                compact_error_snippet(body)
            ),
        );
    }
    anyhow!(
        "{action} failed (HTTP {status}): {}",
        compact_error_snippet(body)
    )
}

pub(crate) fn format_cloud_http_error(
    action: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> anyhow::Error {
    format_cloud_http_error_with_workspace(action, status, body, None)
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = url;
    }
}

fn extract_workspace_slug(v: &Value) -> String {
    v["org_slug"]
        .as_str()
        .or_else(|| v["slot_id"].as_str())
        .or_else(|| v["workspace"].as_str())
        .or_else(|| v["workspace"]["slug"].as_str())
        .or_else(|| v["workspace"]["slot_id"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

fn workspace_matches_requested(requested: &str, v: &Value, resolved_slug: &str) -> bool {
    let candidates = [
        Some(resolved_slug),
        v["org_slug"].as_str(),
        v["slot_id"].as_str(),
        v["workspace_slug"].as_str(),
        v["workspace"].as_str(),
        v["workspace"]["slug"].as_str(),
        v["workspace"]["slot_id"].as_str(),
    ];
    candidates
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|c| c == requested)
}

fn extract_str_field<'a>(v: &'a Value, top: &str, nested: (&str, &str)) -> Option<&'a str> {
    v.get(top)
        .and_then(Value::as_str)
        .or_else(|| {
            v.get(nested.0)
                .and_then(|o| o.get(nested.1))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_f64_field(v: &Value, top: &str, nested: (&str, &str)) -> Option<f64> {
    v.get(top)
        .and_then(Value::as_f64)
        .or_else(|| {
            v.get(nested.0)
                .and_then(|o| o.get(nested.1))
                .and_then(Value::as_f64)
        })
        .filter(|x| x.is_finite() && *x > 0.0)
}

fn format_hold_summary(hold: &str, reason: Option<&str>) -> String {
    match hold.trim().to_ascii_lowercase().as_str() {
        "admin_paused" | "slot_paused" => {
            "slot_paused (workspace paused by an operator; execution and writes blocked)"
                .to_string()
        }
        "payer_plan_inactive" => format!(
            "payer_plan_inactive ({})",
            inactive_reason_explanation(reason, None)
        ),
        "both" => format!(
            "slot_paused + payer_plan_inactive (operator pause; {})",
            inactive_reason_explanation(reason, None)
        ),
        other => match reason.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => format!("{other} ({r})"),
            None => other.to_string(),
        },
    }
}

fn format_grace_summary(grace_until: f64) -> String {
    let utc = crate::cloud_api::format_unix_utc(&json!(grace_until));
    format!(
        "payer billing past_due, 3-day grace until {utc} UTC (existing runs continue; fix payer billing before deadline)"
    )
}

fn persist_cloud_and_legacy_credentials(creds: &CloudCredentials) -> Result<PathBuf> {
    let saved_path = creds.save()?;
    // Also keep legacy ClientConfig in sync when not running isolated env tests.
    if std::env::var_os("XCLOOM_CLOUD_CONFIG").is_none()
        || std::env::var_os("XCLOOM_CONFIG").is_some()
    {
        let mut ccfg = ClientConfig::load();
        sync_legacy_client_config_for_cloud_login(&mut ccfg, &creds.url, &creds.token);
        let _ = ccfg.save();
    }
    Ok(saved_path)
}

pub(crate) fn saved_credentials_match(
    saved: &CloudCredentials,
    api_base: &str,
    active_token: &str,
) -> bool {
    let saved_url = saved.url.trim().trim_end_matches('/');
    let saved_tok = saved.token.trim();
    let active_tok = active_token.trim();
    !saved_url.is_empty()
        && saved_url == api_base
        && !saved_tok.is_empty()
        && saved_tok == active_tok
}

pub(crate) fn saved_workspace_hint_for_credentials(
    saved: &CloudCredentials,
    api_base: &str,
    active_token: &str,
) -> Option<String> {
    let ws = saved.org_slug.trim();
    if saved_credentials_match(saved, api_base, active_token) && !ws.is_empty() {
        Some(ws.to_string())
    } else {
        None
    }
}

pub(crate) fn build_login_status_hold_report(
    saved: &CloudCredentials,
    creds_path: &std::path::Path,
    api_base: &str,
    active_token: &str,
    hold_label: &str,
    hold_reason: Option<&str>,
) -> Value {
    let creds_match = saved_credentials_match(saved, api_base, active_token);
    let ws_hint = saved_workspace_hint_for_credentials(saved, api_base, active_token);
    json!({
        "logged_in": true,
        "verified": false,
        "credentials_path": creds_path,
        "server_url": crate::sensitive_args::redact_url_arg(api_base),
        "workspace": ws_hint,
        "org_slug": ws_hint,
        "plan_id": creds_match
            .then_some(saved.plan_id.as_str())
            .filter(|s| !s.is_empty()),
        "token_id": creds_match
            .then_some(saved.token_id.as_str())
            .filter(|s| !s.is_empty()),
        "workspace_hold": hold_label,
        "workspace_hold_reason": hold_reason,
    })
}

/// Interactive Cloud v1 RFC 8628-style device-code login (`xcloom login [--workspace <slug>]`).
pub(crate) async fn run_cloud_device_login(
    url: &str,
    console_url: Option<&str>,
    workspace: Option<&str>,
    no_open: bool,
    timeout_secs: u64,
    out: Output,
) -> Result<()> {
    run_cloud_device_login_with_poll_interval(
        url,
        console_url,
        workspace,
        no_open,
        timeout_secs,
        None,
        out,
    )
    .await
}

pub(crate) async fn run_cloud_device_login_with_poll_interval(
    url: &str,
    console_url: Option<&str>,
    workspace: Option<&str>,
    no_open: bool,
    timeout_secs: u64,
    poll_interval_override: Option<Duration>,
    out: Output,
) -> Result<()> {
    let workspace = match workspace {
        Some(raw) => Some(validate_workspace_slug(raw)?),
        None => None,
    };
    let api_base = resolve_login_api_url(url);
    let http = cloud_http_client(Duration::from_secs(30))?;

    let mut start_body = json!({ "client_name": "xcloom-cli" });
    if let Some(cu) = console_url.map(str::trim).filter(|s| !s.is_empty()) {
        start_body["console_url"] = json!(cu);
    }
    if let Some(ws) = workspace {
        start_body["workspace"] = json!(ws);
    }

    let start_resp = http
        .post(format!("{api_base}/v1/auth/device/start"))
        .json(&start_body)
        .send()
        .await
        .with_context(|| format!("contacting XCLoom Cloud server at {api_base}"))?;
    let start_status = start_resp.status();
    let start_text = start_resp.text().await.unwrap_or_default();
    if !start_status.is_success() {
        return Err(format_cloud_http_error_with_workspace(
            "POST /v1/auth/device/start",
            start_status,
            &start_text,
            workspace,
        ));
    }
    let start_json: Value =
        serde_json::from_str(&start_text).context("parsing device/start response")?;
    let device_code = start_json["device_code"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("device/start response missing device_code"))?
        .to_string();
    let user_code = start_json["user_code"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("device/start response missing user_code"))?
        .to_string();
    let raw_verification_uri = start_json["verification_uri"].as_str().unwrap_or(&api_base);
    let verification_uri = match workspace {
        Some(ws) => append_workspace_query_param(raw_verification_uri, ws),
        None => raw_verification_uri.to_string(),
    };
    let expires_in = start_json["expires_in"].as_u64().unwrap_or(600);
    let poll_interval = poll_interval_override.unwrap_or_else(|| {
        Duration::from_secs(start_json["interval"].as_u64().unwrap_or(2).clamp(1, 15))
    });
    let effective_timeout = timeout_secs.clamp(5, expires_in.max(5));

    if !out.is_json() {
        eprintln!("XCLoom Cloud Login");
        eprintln!("  Code      : {user_code}");
        if let Some(ws) = workspace {
            eprintln!("  Workspace : {ws}");
        }
        eprintln!("  Open      : {verification_uri}");
        eprintln!("Waiting for approval (expires in {expires_in}s)...");
        if !no_open && !cfg!(test) && !xcloom_core::config::is_cargo_test_process() {
            try_open_browser(&verification_uri);
        }
    } else if let Some(ws) = workspace {
        eprintln!(
            "xcloom login: user_code={user_code} workspace={ws} verification_uri={verification_uri}"
        );
    } else {
        eprintln!("xcloom login: user_code={user_code} verification_uri={verification_uri}");
    }

    let deadline = Instant::now() + Duration::from_secs(effective_timeout);
    loop {
        if Instant::now() >= deadline {
            bail!(
                "XCLOOM-CLOUD-LOGIN-TIMEOUT: device login timed out waiting for approval of code {user_code}"
            );
        }
        let poll_body = json!({ "device_code": device_code });
        let (poll_status, poll_text) = crate::cloud_http::send_with_retry(
            "POST /v1/auth/device/poll",
            crate::cloud_http::Replay::Safe,
            crate::cloud_http::RetryPolicy::default(),
            || {
                http.post(format!("{api_base}/v1/auth/device/poll"))
                    .json(&poll_body)
            },
        )
        .await?;
        if !poll_status.is_success() {
            return Err(format_cloud_http_error_with_workspace(
                "POST /v1/auth/device/poll",
                poll_status,
                &poll_text,
                workspace,
            ));
        }
        let poll_json = crate::cloud_http::json_body("POST /v1/auth/device/poll", &poll_text)?;
        match poll_json["status"].as_str().unwrap_or("pending") {
            "approved" => {
                let token = poll_json["token"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow!("device/poll approved without token"))?
                    .to_string();
                let saved_url = poll_json["server_url"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&api_base)
                    .trim_end_matches('/')
                    .to_string();
                let org_slug = extract_workspace_slug(&poll_json);
                if let Some(req_ws) = workspace
                    && !workspace_matches_requested(req_ws, &poll_json, &org_slug)
                {
                    return Err(CliError::err(
                        "workspace_mismatch",
                        format!(
                            "device login was approved for workspace '{org_slug}', but --workspace '{req_ws}' was requested; rerun `xcloom login --workspace {req_ws}` and approve it under '{req_ws}'"
                        ),
                    ));
                }
                let plan_id = poll_json["plan_id"].as_str().unwrap_or("free").to_string();
                let token_id = poll_json["token_id"].as_str().unwrap_or("").to_string();

                let creds = CloudCredentials {
                    url: saved_url.clone(),
                    token,
                    token_id: token_id.clone(),
                    org_slug: org_slug.clone(),
                    plan_id: plan_id.clone(),
                };
                let saved_path = persist_cloud_and_legacy_credentials(&creds)?;
                let grace_until = extract_f64_field(
                    &poll_json,
                    "payer_grace_until",
                    ("billing", "payer_grace_until"),
                );

                let mut payload = json!({
                    "ok": true,
                    "status": "approved",
                    "credentials_path": saved_path,
                    "url": saved_url,
                    "workspace": org_slug,
                    "org_slug": org_slug,
                    "plan_id": plan_id,
                    "token_id": token_id,
                    "user_code": user_code,
                    "verification_uri": verification_uri,
                });
                if let Some(obj) = payload.as_object_mut() {
                    if let Some(ws) = workspace {
                        obj.insert("requested_workspace".into(), json!(ws));
                    }
                    if let Some(g) = grace_until {
                        obj.insert("payer_grace_until".into(), json!(g));
                    }
                    if poll_json["beta_queue"].is_object() {
                        obj.insert("beta_queue".into(), poll_json["beta_queue"].clone());
                    }
                }
                out.emit_or(false, &payload, || {
                    println!(
                        "Logged in to XCLoom Cloud ({saved_url}): workspace '{org_slug}', plan {plan_id}."
                    );
                    if let Some(g) = grace_until {
                        println!("Notice: {}", format_grace_summary(g));
                    }
                    if poll_json["beta_queue"].is_object() {
                        for line in beta_queue_lines(
                            &poll_json["beta_queue"],
                            None,
                            is_private_beta(&poll_json),
                        ) {
                            println!("{line}");
                        }
                    }
                    println!("Saved credentials (0600) to {}", saved_path.display());
                })?;
                return Ok(());
            }
            "pending" => {
                tokio::time::sleep(poll_interval).await;
            }
            other => {
                if let Some(code) = poll_json["code"]
                    .as_str()
                    .or_else(|| poll_json["error"]["code"].as_str())
                    && let Some(err) = classify_cloud_coded_error(
                        "POST /v1/auth/device/poll",
                        None,
                        code,
                        poll_json["detail"]
                            .as_str()
                            .or_else(|| poll_json["error"]["message"].as_str())
                            .unwrap_or(""),
                        poll_json["reason"].as_str(),
                        poll_json["manage_billing_url"].as_str(),
                        workspace,
                    )
                {
                    return Err(err);
                }
                if other == "expired" {
                    bail!(
                        "XCLOOM-CLOUD-LOGIN-TIMEOUT: device code {user_code} expired before approval; run `xcloom login` again"
                    );
                }
                bail!(
                    "XCLOOM-CLOUD-LOGIN-FAILED: device authorization ended with status '{other}'"
                );
            }
        }
    }
}

/// Validate a bearer token against `GET /v1/auth/whoami`, verify it belongs to `--workspace <slug>`,
/// and save credentials only after verification succeeds.
pub(crate) async fn run_cloud_token_login_for_workspace(
    url: &str,
    token: &str,
    workspace: &str,
    out: Output,
) -> Result<()> {
    let ws = validate_workspace_slug(workspace)?;
    let tok = token.trim();
    if tok.is_empty() {
        return Err(CliError::err("usage_error", "--token must not be empty"));
    }
    let api_base = resolve_login_api_url(url);
    let http = cloud_http_client(Duration::from_secs(15))?;
    let resp = http
        .get(format!("{api_base}/v1/auth/whoami"))
        .bearer_auth(tok)
        .send()
        .await
        .with_context(|| format!("contacting {api_base}/v1/auth/whoami"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format_cloud_http_error_with_workspace(
            "GET /v1/auth/whoami",
            status,
            &text,
            Some(ws),
        ));
    }
    let v: Value = serde_json::from_str(&text).context("parsing whoami response")?;
    let org_slug = extract_workspace_slug(&v);
    if !workspace_matches_requested(ws, &v, &org_slug) {
        return Err(CliError::err(
            "workspace_mismatch",
            format!(
                "token belongs to workspace '{org_slug}', not requested workspace '{ws}'; use a token for '{ws}' or run `xcloom login --workspace {ws}`"
            ),
        ));
    }
    let plan_id = v["plan_id"].as_str().unwrap_or("free").to_string();
    let token_id = v["token_id"].as_str().unwrap_or("").to_string();
    let creds = CloudCredentials {
        url: api_base.clone(),
        token: tok.to_string(),
        token_id: token_id.clone(),
        org_slug: org_slug.clone(),
        plan_id: plan_id.clone(),
    };
    let saved_path = persist_cloud_and_legacy_credentials(&creds)?;
    let grace_until = extract_f64_field(&v, "payer_grace_until", ("billing", "payer_grace_until"));
    let hold = extract_str_field(&v, "workspace_hold", ("billing", "workspace_hold"))
        .filter(|h| !h.eq_ignore_ascii_case("none"));
    let hold_reason = extract_str_field(
        &v,
        "workspace_hold_reason",
        ("billing", "workspace_hold_reason"),
    );

    let mut payload = json!({
        "ok": true,
        "url": api_base,
        "workspace": org_slug,
        "org_slug": org_slug,
        "requested_workspace": ws,
        "plan_id": plan_id,
        "token_id": token_id,
        "credentials_path": saved_path,
        "token_saved": true,
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(role) = v["role"].as_str().filter(|s| !s.is_empty()) {
            obj.insert("role".into(), json!(role));
        }
        if let Some(kind) = extract_str_field(&v, "workspace_kind", ("workspace", "kind"))
            .or_else(|| v["kind"].as_str().filter(|s| !s.is_empty()))
        {
            obj.insert("workspace_kind".into(), json!(kind));
        }
        if let Some(g) = grace_until {
            obj.insert("payer_grace_until".into(), json!(g));
        }
        if let Some(h) = hold {
            obj.insert("workspace_hold".into(), json!(h));
        }
        if let Some(r) = hold_reason {
            obj.insert("workspace_hold_reason".into(), json!(r));
        }
        if v["beta_queue"].is_object() {
            obj.insert("beta_queue".into(), v["beta_queue"].clone());
        }
    }
    out.emit_or(false, &payload, || {
        println!("Logged in to XCLoom Cloud ({api_base}): workspace '{org_slug}', plan {plan_id}.");
        if let Some(h) = hold {
            println!("Hold: {}", format_hold_summary(h, hold_reason));
        }
        if let Some(g) = grace_until {
            println!("Notice: {}", format_grace_summary(g));
        }
        if v["beta_queue"].is_object() {
            for line in beta_queue_lines(
                &v["beta_queue"],
                v["beta_waitlist_position"].as_u64(),
                is_private_beta(&v),
            ) {
                println!("{line}");
            }
        }
        println!("Saved credentials (0600) to {}", saved_path.display());
    })?;
    Ok(())
}

pub(crate) fn sync_legacy_client_config_for_cloud_login(
    ccfg: &mut ClientConfig,
    saved_url: &str,
    token: &str,
) {
    let normalized = saved_url.trim().trim_end_matches('/');
    let endpoint_changed =
        ccfg.url.trim().trim_end_matches('/') != normalized || !ccfg.ssh_host.trim().is_empty();
    if endpoint_changed {
        ccfg.ssh_host.clear();
        ccfg.admin_token.clear();
        ccfg.slots.clear();
    }
    ccfg.url = normalized.to_string();
    ccfg.token = token.to_string();
}

pub(crate) fn clear_legacy_client_credentials(ccfg: &mut ClientConfig) -> bool {
    let had_any = !ccfg.token.is_empty() || !ccfg.admin_token.is_empty() || !ccfg.slots.is_empty();
    if had_any {
        ccfg.token.clear();
        ccfg.admin_token.clear();
        ccfg.slots.clear();
    }
    had_any
}

/// How long `xcloom logout` waits for the server to revoke the saved token before it removes
/// the local credentials anyway.
const LOGOUT_REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Result of asking the server to revoke the saved token on logout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LogoutRevoke {
    /// No saved token (or server URL) to revoke.
    NothingSaved,
    Revoked,
    /// Not confirmed revoked; the warning says what happened and what to do.
    NotRevoked(String),
}

const REVOKE_IN_CONSOLE: &str =
    "revoke it in the Console under Settings > Tokens if it may still be in use";

/// Decide the revoke outcome from `POST /v1/auth/logout`: the HTTP status (`None` when the
/// request failed) and body. The server reports `token_revoked: true` only when it revoked the
/// presented token in this call; `401` means the token was already invalid.
pub(crate) fn logout_revoke_outcome(
    status: Option<u16>,
    body: &str,
    transport_error: &str,
) -> LogoutRevoke {
    let Some(status) = status else {
        return LogoutRevoke::NotRevoked(format!(
            "could not reach the server to revoke the saved token ({transport_error}); {REVOKE_IN_CONSOLE}"
        ));
    };
    if status == 401 {
        return LogoutRevoke::NotRevoked(
            "the server no longer accepts the saved token (already revoked or expired)".to_string(),
        );
    }
    if !(200..300).contains(&status) {
        return LogoutRevoke::NotRevoked(format!(
            "the server answered HTTP {status} when revoking the saved token; {REVOKE_IN_CONSOLE}"
        ));
    }
    let revoked = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["token_revoked"].as_bool())
        .unwrap_or(false);
    if revoked {
        LogoutRevoke::Revoked
    } else {
        LogoutRevoke::NotRevoked(format!(
            "the server did not confirm that it revoked the saved token; {REVOKE_IN_CONSOLE}"
        ))
    }
}

async fn revoke_saved_token(saved: &CloudCredentials) -> LogoutRevoke {
    let url = saved.url.trim().trim_end_matches('/');
    let token = saved.token.trim();
    if url.is_empty() || token.is_empty() {
        return LogoutRevoke::NothingSaved;
    }
    let http = match cloud_http_client(LOGOUT_REVOKE_TIMEOUT) {
        Ok(h) => h,
        Err(e) => return logout_revoke_outcome(None, "", &format!("{e:#}")),
    };
    match http
        .post(format!("{url}/v1/auth/logout"))
        .bearer_auth(token)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            logout_revoke_outcome(Some(status), &body, "")
        }
        Err(e) => logout_revoke_outcome(None, "", &e.to_string()),
    }
}

/// `xcloom logout`: ask the server to revoke the saved token (best effort, short timeout), then
/// remove the saved XCLoom Cloud credentials whatever the server answered.
pub(crate) async fn run_logout_cmd(out: Output) -> Result<()> {
    let revoke = revoke_saved_token(&CloudCredentials::load()).await;
    let removed_cloud = CloudCredentials::clear()?;
    let mut removed_legacy = false;
    if std::env::var_os("XCLOOM_CLOUD_CONFIG").is_none()
        || std::env::var_os("XCLOOM_CONFIG").is_some()
    {
        let mut ccfg = ClientConfig::load();
        if clear_legacy_client_credentials(&mut ccfg) {
            let _ = ccfg.save();
            removed_legacy = true;
        }
    }
    let warning = match &revoke {
        LogoutRevoke::NotRevoked(w) => Some(w.as_str()),
        _ => None,
    };
    let mut payload = json!({
        "ok": true,
        "logged_out": true,
        "revoked": revoke == LogoutRevoke::Revoked,
        "local_credentials_removed": removed_cloud || removed_legacy,
        "removed_cloud_credentials": removed_cloud,
        "cleared_legacy_token": removed_legacy,
    });
    if let Some(w) = warning {
        payload["warning"] = json!(w);
    }
    if let Some(w) = warning {
        eprintln!("xcloom: warning: {w}");
    }
    out.emit_or(false, &payload, || {
        if revoke == LogoutRevoke::Revoked {
            println!("xcloom: revoked the saved token on the server");
        }
        if removed_cloud || removed_legacy {
            println!("xcloom: logged out and cleared local Cloud credentials");
        } else {
            println!("xcloom: no saved Cloud credentials found");
        }
    })?;
    Ok(())
}

/// Whether the server runs the private beta (`beta_max_slots == 0`: no seat at sign-up; an
/// account gets in by operator promotion or an invite code) rather than Batch #1 seats with a
/// Batch #2 queue. `whoami` reports `beta_private_mode`; a queue object names the
/// `private_beta_waitlist` reason.
pub(crate) fn is_private_beta(v: &Value) -> bool {
    v["beta_private_mode"].as_bool() == Some(true)
        || v["beta_queue"]["beta_queue_reason"].as_str() == Some("private_beta_waitlist")
}

/// Human lines for an account waiting for Hosted Beta access (the private beta waitlist, or the
/// Batch #2 queue): the position, the next step (from the server's `beta_queue` object when
/// present), the Console page to act on, and what keeps working.
pub(crate) fn beta_queue_lines(
    queue: &Value,
    fallback_position: Option<u64>,
    private_beta: bool,
) -> Vec<String> {
    let position = queue["queue_position"]
        .as_u64()
        .or(fallback_position)
        .filter(|&n| n > 0);
    let place =
        if private_beta || queue["beta_queue_reason"].as_str() == Some("private_beta_waitlist") {
            "private beta waitlist"
        } else {
            "Batch #2 queue"
        };
    let mut lines = vec![match position {
        Some(pos) => {
            format!("  Hosted Beta : {place} (#{pos}); hosted builds are not available yet")
        }
        None => format!("  Hosted Beta : {place}; hosted builds are not available yet"),
    }];
    if let Some(step) = queue["next_step"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let who = if queue["queued_account"].as_str() == Some("workspace_owner") {
            "(workspace owner) "
        } else {
            ""
        };
        lines.push(format!("  Next step   : {who}{step}"));
    }
    if let Some(url) = queue["console_url"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("  Console     : {url}"));
    }
    lines.push("  Still works : local builds and the build cache".to_string());
    lines
}

/// Format `xcloom whoami` human output, rendering `Workspace` (with kind/name/role when provided),
/// billing hold / 3-day `past_due` grace state, and Hosted Beta access state in the server's
/// model: `active`, or waiting on the private beta waitlist or in the Batch #2 queue.
pub(crate) fn format_whoami_human(api_base: &str, v: &Value) -> String {
    let api_base = crate::sensitive_args::redact_url_arg(api_base);
    let slug = extract_workspace_slug(v);
    let ws_name = extract_str_field(v, "workspace_name", ("workspace", "name"))
        .filter(|n| !n.eq_ignore_ascii_case(&slug));
    let ws_kind = extract_str_field(v, "workspace_kind", ("workspace", "kind"))
        .or_else(|| v["kind"].as_str().map(str::trim).filter(|s| !s.is_empty()));
    let workspace_line = match (ws_name, ws_kind) {
        (Some(name), Some(kind)) => format!("{slug} ({name}, {kind})"),
        (Some(name), None) => format!("{slug} ({name})"),
        (None, Some(kind)) => format!("{slug} ({kind})"),
        (None, None) => slug,
    };

    let plan = v["plan_id"].as_str().unwrap_or("free");
    let billing_status = extract_str_field(v, "billing_status", ("billing", "status"))
        .filter(|s| !s.eq_ignore_ascii_case("active"));
    let plan_line = match billing_status {
        Some(st) => format!("{plan} ({st})"),
        None => plan.to_string(),
    };

    let mut lines = vec![
        "XCLoom Cloud Identity".to_string(),
        format!("  Server      : {api_base}"),
        format!("  Workspace   : {workspace_line}"),
    ];
    if let Some(role) = v["role"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("  Role        : {role}"));
    }
    lines.push(format!("  Plan        : {plan_line}"));

    if let Some(hold) = extract_str_field(v, "workspace_hold", ("billing", "workspace_hold"))
        .filter(|h| !h.eq_ignore_ascii_case("none"))
    {
        let reason = extract_str_field(
            v,
            "workspace_hold_reason",
            ("billing", "workspace_hold_reason"),
        );
        lines.push(format!(
            "  Hold        : {}",
            format_hold_summary(hold, reason)
        ));
    }
    if let Some(grace_until) =
        extract_f64_field(v, "payer_grace_until", ("billing", "payer_grace_until"))
    {
        lines.push(format!(
            "  Grace       : {}",
            format_grace_summary(grace_until)
        ));
    }

    if v["hosted_beta_mode"].as_bool() == Some(true) {
        let status = v["beta_status"].as_str().unwrap_or("");
        let active = status.eq_ignore_ascii_case("active")
            || status.eq_ignore_ascii_case("batch1")
            || status.eq_ignore_ascii_case("approved");
        let private_beta = is_private_beta(v);
        if active && !v["beta_queue"].is_object() {
            lines.push(if private_beta {
                "  Hosted Beta : active (private beta)".to_string()
            } else {
                "  Hosted Beta : active".to_string()
            });
        } else {
            lines.extend(beta_queue_lines(
                &v["beta_queue"],
                v["beta_waitlist_position"].as_u64(),
                private_beta,
            ));
        }
    }
    if let Some(tid) = v["token_id"].as_str().filter(|s| !s.is_empty()) {
        let tname = v["token_name"].as_str().unwrap_or("");
        lines.push(format!("  Token       : {tid} ({tname})"));
    }
    if let Some(scopes) = v["scopes"].as_array() {
        let joined: Vec<&str> = scopes.iter().filter_map(|s| s.as_str()).collect();
        lines.push(format!("  Scopes      : {}", joined.join(", ")));
    }
    if let Some(billing) = v["manage_billing_url"].as_str().filter(|s| !s.is_empty()) {
        lines.push(format!("  Billing     : {billing}"));
    }
    lines.join("\n")
}

/// Show the currently authenticated XCLoom Cloud workspace, plan, and token scopes (`xcloom whoami`).
pub(crate) async fn run_whoami_cmd(url: &str, token: &str, out: Output) -> Result<()> {
    let url_opt = (!url.trim().is_empty()).then_some(url.trim());
    let tok_opt = (!token.trim().is_empty()).then_some(token.trim());
    let (api_base, tok) = require_cloud_credentials(url_opt, tok_opt)?;
    let saved = CloudCredentials::load();
    let ws_hint = saved_workspace_hint_for_credentials(&saved, &api_base, &tok);
    let http = cloud_http_client(Duration::from_secs(15))?;
    let resp = http
        .get(format!("{api_base}/v1/auth/whoami"))
        .bearer_auth(&tok)
        .send()
        .await
        .with_context(|| format!("contacting {api_base}/v1/auth/whoami"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format_cloud_http_error_with_workspace(
            "GET /v1/auth/whoami",
            status,
            &text,
            ws_hint.as_deref(),
        ));
    }
    let mut v: Value = serde_json::from_str(&text).context("parsing whoami response")?;
    let ws = extract_workspace_slug(&v);
    if let Some(obj) = v.as_object_mut() {
        obj.insert(
            "server_url".to_string(),
            json!(crate::sensitive_args::redact_url_arg(&api_base)),
        );
        obj.entry("workspace".to_string())
            .or_insert_with(|| json!(ws));
    }
    out.emit_or(false, &v, || {
        println!("{}", format_whoami_human(&api_base, &v));
    })?;
    Ok(())
}

/// Inspect saved local Cloud credentials and live workspace/hold status (`xcloom login --status`).
pub(crate) async fn run_login_status_cmd(url: &str, token: &str, out: Output) -> Result<()> {
    let url_opt = (!url.trim().is_empty()).then_some(url.trim());
    let tok_opt = (!token.trim().is_empty()).then_some(token.trim());
    let creds_path = cloud_credentials_path();
    let Some((api_base, tok)) = CloudCredentials::resolve_effective(url_opt, tok_opt) else {
        let payload = json!({
            "ok": true,
            "logged_in": false,
            "credentials_path": creds_path,
            "server_url": Value::Null,
            "workspace": Value::Null,
            "org_slug": Value::Null,
            "plan_id": Value::Null,
            "token_id": Value::Null,
        });
        out.emit_or(false, &payload, || {
            println!("Not logged in to XCLoom Cloud.");
            println!("Run `xcloom login` (or `xcloom login --workspace <slug>`) to authenticate.");
        })?;
        return Ok(());
    };

    let saved = CloudCredentials::load();
    let creds_match = saved_credentials_match(&saved, &api_base, &tok);
    let ws_hint = saved_workspace_hint_for_credentials(&saved, &api_base, &tok);
    let http = cloud_http_client(Duration::from_secs(15))?;
    let resp = http
        .get(format!("{api_base}/v1/auth/whoami"))
        .bearer_auth(&tok)
        .send()
        .await
        .with_context(|| format!("contacting {api_base}/v1/auth/whoami"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let err = format_cloud_http_error_with_workspace(
            "GET /v1/auth/whoami",
            status,
            &text,
            ws_hint.as_deref(),
        );
        let code = crate::output::error_code(&err);
        if matches!(code, "payer_plan_inactive" | "slot_paused") {
            let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
            let hold_label = if code == "slot_paused" {
                "admin_paused"
            } else {
                "payer_plan_inactive"
            };
            let hold_reason = parsed["reason"].as_str().map(str::to_string);
            let report = build_login_status_hold_report(
                &saved,
                &creds_path,
                &api_base,
                &tok,
                hold_label,
                hold_reason.as_deref(),
            );
            let msg = crate::output::render_error_message(&err);
            if out.is_json() {
                crate::output::emit_json_report(&report, Some((code, &msg)))?;
            } else {
                println!("XCLoom Cloud Identity");
                println!(
                    "  Server      : {}",
                    crate::sensitive_args::redact_url_arg(&api_base)
                );
                if let Some(ws) = ws_hint.as_deref() {
                    println!("  Workspace   : {ws}");
                }
                println!(
                    "  Hold        : {}",
                    format_hold_summary(hold_label, hold_reason.as_deref())
                );
                if creds_match {
                    println!("  Credentials : {}", creds_path.display());
                } else {
                    println!("  Credentials : token override (--token or XCLOOM_TOKEN)");
                }
            }
        }
        return Err(err);
    }

    let mut v: Value = serde_json::from_str(&text).context("parsing whoami response")?;
    let ws = extract_workspace_slug(&v);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("logged_in".to_string(), json!(true));
        obj.insert("verified".to_string(), json!(true));
        obj.insert(
            "server_url".to_string(),
            json!(crate::sensitive_args::redact_url_arg(&api_base)),
        );
        obj.insert("credentials_path".to_string(), json!(creds_path));
        obj.entry("workspace".to_string())
            .or_insert_with(|| json!(ws));
    }
    out.emit_or(false, &v, || {
        println!("{}", format_whoami_human(&api_base, &v));
        if creds_match {
            println!("  Credentials : {}", creds_path.display());
        } else {
            println!("  Credentials : token override (--token or XCLOOM_TOKEN)");
        }
    })?;
    Ok(())
}
