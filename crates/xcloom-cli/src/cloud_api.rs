//! Connection, requests and table output shared by the cloud resource commands
//! (`builds`, `cache`, `usage`, `tokens`).
//!
//! Credentials resolve exactly as `xcloom status` does (flags, then `--context`, env, `xcloom
//! login`). A route the server does not have yet is reported as `unavailable` with a
//! non-zero exit; the commands never print an empty table in its place.

use crate::output::CliError;
use anyhow::Result;
use clap::Args;
use reqwest::{Client, Method, StatusCode};
use serde_json::Value;
use std::time::Duration;

/// Where to reach the control plane and with which token.
#[derive(Args, Clone, Debug, Default)]
pub(crate) struct CloudConnArgs {
    /// Named cloud context to use (overrides current context and XCLOOM_CONTEXT)
    #[arg(long, value_name = "NAME")]
    pub(crate) context: Option<String>,
    /// Server URL (overrides `xcloom login` / XCLOOM_URL)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) url: String,
    /// Access token (overrides `xcloom login` / XCLOOM_TOKEN)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) token: String,
    /// Use the token saved with `xcloom login --slot <NAME>`
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) slot: String,
    /// Reach a self-hosted server on localhost through an SSH tunnel to this host
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) ssh: String,
}

/// `--format`: a table for people, or the same JSON document `--json` prints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum OutputFormat {
    #[default]
    Table,
    Json,
}

#[derive(Args, Clone, Copy, Debug, Default)]
pub(crate) struct FormatArgs {
    /// Output format: table, or json (the same document as --json)
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub(crate) format: OutputFormat,
}

impl FormatArgs {
    /// JSON when `--format json` or the global `--json` asks for it.
    pub(crate) fn json(self, out: crate::Output) -> bool {
        out.is_json() || self.format == OutputFormat::Json
    }
}

/// An authenticated client for one control plane.
pub(crate) struct CloudApi {
    http: Client,
    /// URL requests go to (a local port when tunneled over SSH).
    base: String,
    /// URL the user configured; console links are built from this one.
    logical_base: String,
    token: String,
    _tunnel: Option<xcloom_core::tunnel::SshTunnel>,
}

impl CloudApi {
    pub(crate) fn connect(conn: &CloudConnArgs) -> Result<Self> {
        let ccfg = xcloom_core::config::ClientConfig::load();
        let (url, token, ssh) = ccfg.resolve_auth_with_context(
            conn.context.as_deref(),
            &conn.url,
            &conn.token,
            &conn.ssh,
            &conn.slot,
            "",
            false,
        )?;
        let (active, tunnel) = crate::build_flow::with_optional_tunnel(&url, &ssh)?;
        let mut api = Self::new(&active, &token)?;
        api.logical_base = url.trim_end_matches('/').to_string();
        api._tunnel = tunnel;
        Ok(api)
    }

    pub(crate) fn new(base: &str, token: &str) -> Result<Self> {
        let base = base.trim().trim_end_matches('/').to_string();
        Ok(Self {
            http: xcloom_core::http_client::builder()
                .timeout(Duration::from_secs(30))
                .build()?,
            logical_base: base.clone(),
            base,
            token: token.to_string(),
            _tunnel: None,
        })
    }

    pub(crate) fn http(&self) -> &Client {
        &self.http
    }

    pub(crate) fn base(&self) -> &str {
        &self.base
    }

    pub(crate) fn logical_base(&self) -> &str {
        &self.logical_base
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// Send one request and return the status and body text; transient failures are retried
    /// per `cloud_http` (a request that creates something only when the origin never saw it).
    pub(crate) async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, String)> {
        let replay = if method == Method::POST {
            crate::cloud_http::Replay::OnlyIfUnprocessed
        } else {
            crate::cloud_http::Replay::Safe
        };
        let label = format!("{method} {}", strip_query(path_and_query));
        let url = format!("{}{path_and_query}", self.base);
        crate::cloud_http::send_with_retry(
            &label,
            replay,
            crate::cloud_http::RetryPolicy::default(),
            || {
                let req = self
                    .http
                    .request(method.clone(), &url)
                    .bearer_auth(&self.token);
                match body {
                    Some(b) => req.json(b),
                    None => req,
                }
            },
        )
        .await
    }

    /// A JSON request whose non-2xx answer becomes a coded error.
    pub(crate) async fn json(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let (status, text) = self.send(method.clone(), path_and_query, body).await?;
        let label = format!("{method} {}", strip_query(path_and_query));
        if !status.is_success() {
            return Err(api_error(&label, status, &text));
        }
        crate::cloud_http::json_body(&label, &text)
    }

    pub(crate) async fn get(&self, path_and_query: &str) -> Result<Value> {
        self.json(Method::GET, path_and_query, None).await
    }
}

fn strip_query(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

/// The JSON 404 an XCLoom server returns for a route it does not have, or any non-JSON 404
/// (an older server or a proxy page).
pub(crate) fn is_missing_route(status: StatusCode, body: &str) -> bool {
    if status != StatusCode::NOT_FOUND {
        return false;
    }
    match serde_json::from_str::<Value>(body) {
        Ok(v) => v["detail"].as_str() == Some("no such API route"),
        Err(_) => true,
    }
}

fn error_detail(body: &str) -> String {
    let parsed = serde_json::from_str::<Value>(body).ok();
    let detail = parsed.as_ref().and_then(|v| {
        v["detail"]
            .as_str()
            .or_else(|| v["error"]["message"].as_str())
            .or_else(|| v["error"].as_str())
            .map(str::to_string)
            .or_else(|| {
                v.get("detail")
                    .filter(|d| !d.is_null())
                    .map(Value::to_string)
            })
    });
    detail.unwrap_or_else(|| body.trim().chars().take(200).collect())
}

/// A coded error for a failed call, using codes `xcloom explain` knows: `unavailable` (route
/// missing on this server), `auth_failed` (401), `build_not_found` (404 for a build), or
/// `runtime_error` with the server's detail.
pub(crate) fn api_error(label: &str, status: StatusCode, body: &str) -> anyhow::Error {
    if is_missing_route(status, body) {
        return CliError::err(
            "unavailable",
            format!(
                "{label}: this server does not provide that endpoint yet (HTTP 404); update the XCLoom server and retry"
            ),
        );
    }
    if let Some(cap) = crate::source_sync::parse_build_capacity_unavailable(status, body) {
        return anyhow::Error::new(cap).context(label.to_string());
    }
    if let Some(coded) = crate::cloud_cli::classify_cloud_http_body(label, status, body, None) {
        return coded;
    }
    let detail = error_detail(body);
    match status.as_u16() {
        401 => CliError::err(
            "auth_failed",
            format!("{label}: the server refused the credentials (HTTP 401: {detail}); if the token expired or was revoked, run `xcloom login`"),
        ),
        404 if label.contains("/v1/builds/") => {
            CliError::err("build_not_found", format!("{label}: {detail} (HTTP 404)"))
        }
        _ => CliError::err(
            "runtime_error",
            format!("{label} failed (HTTP {status}): {detail}"),
        ),
    }
}

/// Percent-encode a query value (RFC 3986 unreserved bytes pass through).
pub(crate) fn query_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `?k=v&...` for the pairs whose value is non-empty, or "".
pub(crate) fn query_string(pairs: &[(&str, &str)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(k, v)| format!("{k}={}", query_escape(v.trim())))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

/// The repository id a `--repo` value names: the directory's repo id (as remote builds record
/// it) when the value is an existing directory, else the value itself (`owner/name` or an id).
pub(crate) fn repo_filter_id(raw: &str) -> String {
    let p = std::path::Path::new(raw.trim());
    if p.is_dir() {
        xcloom_core::config::repo_id_for_dir(p)
    } else {
        raw.trim().to_string()
    }
}

/// Console page for a build: the server's `console_url` when it sent a usable one, else
/// `{console base}/builds/{id}` where the base is `XCLOOM_CONSOLE_URL` or, as the server itself
/// falls back, the API URL.
pub(crate) fn console_build_url(
    build: &Value,
    api_base: &str,
    env_console_base: Option<&str>,
) -> Option<String> {
    if let Some(url) = build["console_url"]
        .as_str()
        .and_then(crate::term_style::printable_url)
    {
        return Some(url.to_string());
    }
    let bid = build["build_id"].as_str().map(str::trim)?;
    crate::cluster_cli::validate_build_id(bid).ok()?;
    let base = env_console_base
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(api_base)
        .trim_end_matches('/');
    crate::term_style::printable_url(&format!("{base}/builds/{bid}")).map(str::to_string)
}

/// [`console_build_url`] with `XCLOOM_CONSOLE_URL` read from the environment.
pub(crate) fn console_build_url_from_env(build: &Value, api_base: &str) -> Option<String> {
    let env = std::env::var("XCLOOM_CONSOLE_URL").ok();
    console_build_url(build, api_base, env.as_deref())
}

/// `YYYY-MM-DD HH:MM` (UTC) for Unix seconds, or `-` for a missing or invalid value.
pub(crate) fn format_unix_utc(v: &Value) -> String {
    let Some(secs) = v.as_f64().filter(|s| s.is_finite() && *s > 0.0) else {
        return "-".to_string();
    };
    let secs = secs as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60
    )
}

/// Human byte size (`1.5 GiB`, see [`xcloom_core::units::format_bytes_binary`]), or `-` when the
/// value is missing.
pub(crate) fn format_bytes(v: &Value) -> String {
    match v.as_u64() {
        Some(b) => xcloom_core::units::format_bytes_binary(b),
        None => match v.as_f64().filter(|b| b.is_finite() && *b >= 0.0) {
            Some(b) => xcloom_core::units::format_bytes_binary(b.round() as u64),
            None => "-".to_string(),
        },
    }
}

/// A string field, or `-`.
pub(crate) fn cell(v: &Value) -> String {
    match v {
        Value::String(s) if !s.trim().is_empty() => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(|i| {
                i.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| i.to_string())
            })
            .collect::<Vec<_>>()
            .join(","),
        _ => "-".to_string(),
    }
}

/// Left-aligned columns separated by two spaces. `colorize` may wrap a cell after padding
/// (padding is computed on the plain text so ANSI codes never shift columns).
pub(crate) fn render_table(
    headers: &[&str],
    rows: &[Vec<String>],
    colorize: impl Fn(usize, &str, String) -> String,
) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, c) in row.iter().enumerate().take(widths.len()) {
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<String>| {
        let last = cells.len().saturating_sub(1);
        cells
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                if i == last {
                    c
                } else {
                    let pad = widths[i].saturating_sub(c.chars().count());
                    format!("{c}{}", " ".repeat(pad))
                }
            })
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    let mut out = vec![line(headers.iter().map(|h| h.to_string()).collect())];
    for row in rows {
        let cells = row
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let padded = if i + 1 == row.len() {
                    c.clone()
                } else {
                    let pad = widths[i].saturating_sub(c.chars().count());
                    format!("{c}{}", " ".repeat(pad))
                };
                colorize(i, c, padded)
            })
            .collect::<Vec<_>>();
        out.push(cells.join("  ").trim_end().to_string());
    }
    out.join("\n")
}

/// SGR color for a build status: green success, red failure, yellow in progress.
pub(crate) fn status_color(status: &str) -> Option<&'static str> {
    match status {
        "succeeded" | "active" | "ok" => Some("32"),
        "failed" | "error" | "timed_out" | "revoked" | "expired" => Some("31"),
        "running" | "queued" => Some("33"),
        _ => None,
    }
}
