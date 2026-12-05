//! Build/signing/simulator error explainer CLI (`xcloom explain`), 1-line stderr footer helper,
//! and MCP (`xcloom_explain`) handler.

use crate::cloud_http::{status_is_retryable, Replay, RetryPolicy};
use crate::output::{CliError, Output};
use anyhow::{bail, Context, Result};
use clap::Args;
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::fs;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_core::config::ClientConfig;
use xcloom_core::explain::{
    apply_safe_fix, explain_error_text, render_explain_footer, render_explain_human,
    ApplyFixReport, ExplainReport, SafeAutoFix,
};

const MAX_EXPLAIN_INPUT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REMOTE_LOG_STREAM_BYTES: u64 = 64 * 1024 * 1024;

/// CLI arguments for `xcloom explain`.
#[derive(Args, Debug, Clone)]
pub struct ExplainArgs {
    /// Raw build error text or path to an existing log file (reads stdin when omitted or `--stdin`)
    #[arg(value_name = "TEXT_OR_FILE")]
    pub input: Option<String>,
    /// Read build or tool error output from standard input
    #[arg(long)]
    pub stdin: bool,
    /// Fetch and explain the log of a remote XCLoom Cloud build (`GET /v1/builds/<BUILD_ID>/logs`)
    #[arg(long = "build", value_name = "BUILD_ID")]
    pub build: Option<String>,
    /// XCLoom Cloud server base URL for `--build` (defaults to XCLOOM_SERVER_URL, XCLOOM_CLOUD_URL, XCLOOM_URL, or `xcloom login`)
    #[arg(long = "server", alias = "url", value_name = "URL")]
    pub server: Option<String>,
    /// Bearer token for authenticating `--build` against the server (defaults to XCLOOM_TOKEN or `xcloom login`)
    #[arg(long = "token", value_name = "TOKEN")]
    pub token: Option<String>,
    /// Repository root inspected for safe auto-fix candidates (fixes stay inside it) (default: current directory)
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Show the safe auto-fix plan without modifying files
    #[arg(long)]
    pub fix: bool,
    /// Apply the top-ranked safe auto-fix (or the exact diagnosis named by `--fix-id`) with backups
    #[arg(long)]
    pub apply: bool,
    /// Target a specific diagnosis ID from `diagnoses[].id` when running `--fix` or `--apply`
    #[arg(long = "fix-id", value_name = "DIAGNOSIS_ID")]
    pub fix_id: Option<String>,
    /// Print the explanation report as JSON
    #[arg(long)]
    pub json: bool,
}

fn read_bounded_reader(reader: impl Read, source_label: &str, max_bytes: u64) -> Result<String> {
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {source_label}"))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "{source_label} exceeds maximum explain input size ({} bytes / {} MiB); pass the failing tail instead",
            max_bytes,
            max_bytes / (1024 * 1024)
        );
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn read_bounded_file(path: &Path) -> Result<String> {
    let file = fs::File::open(path)
        .with_context(|| format!("opening error log file {}", path.display()))?;
    read_bounded_reader(
        file,
        &format!("error log file {}", path.display()),
        MAX_EXPLAIN_INPUT_BYTES,
    )
}

fn read_stdin_text() -> Result<String> {
    read_bounded_reader(std::io::stdin(), "stdin", MAX_EXPLAIN_INPUT_BYTES)
}

fn looks_like_missing_file_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("error:") || lower.contains("warning:") {
        return false;
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
    {
        return true;
    }
    if trimmed.contains(':') {
        return false;
    }
    Path::new(trimmed)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "log" | "txt" | "out" | "err" | "xcactivitylog" | "json" | "ips"
            )
        })
}

/// The usage line for `xcloom explain` called with nothing to explain.
const EXPLAIN_USAGE: &str = "usage: xcloom explain <ERROR_TEXT | LOG_FILE>, xcloom explain --build <BUILD_ID>, or <command> 2>&1 | xcloom explain --stdin";

/// How long `xcloom explain` without arguments or `--stdin` waits for the first byte (or end of
/// input) on a stdin that is not a terminal. Agent shells keep an idle pipe open on stdin; without
/// this bound the command waited on it forever. `--stdin` waits as long as the producer needs.
const IMPLICIT_STDIN_WAIT_MS: i32 = 2_000;

/// What stdin offers when no argument was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdinState {
    /// A terminal: a person would have to type the text, so nothing is read.
    Tty,
    /// A pipe or file with data or end of input ready to read.
    Ready,
    /// A pipe that stayed open and silent for [`IMPLICIT_STDIN_WAIT_MS`].
    Idle,
}

/// [`StdinState`] of this process's stdin, waiting at most `wait_ms` for a pipe to become ready.
fn probe_stdin(wait_ms: i32) -> StdinState {
    if std::io::stdin().is_terminal() {
        return StdinState::Tty;
    }
    let mut fds = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid `pollfd` on the stack, count 1.
    let ready = unsafe { libc::poll(&mut fds, 1, wait_ms) };
    // A poll error (closed descriptor) is left to the read, which reports it.
    if ready == 0 {
        StdinState::Idle
    } else {
        StdinState::Ready
    }
}

fn load_explain_input_from(
    input: Option<&str>,
    force_stdin: bool,
    stdin: impl FnOnce() -> StdinState,
    read_stdin: impl FnOnce() -> Result<String>,
) -> Result<String> {
    if force_stdin {
        let text = read_stdin()?;
        if text.trim().is_empty() {
            return Err(CliError::err(
                "missing_input",
                "no build error text received on stdin; pass error text, a log file path (`xcloom explain ./xcodebuild.log`), or pipe compiler output (`xcodebuild ... 2>&1 | xcloom explain --stdin`)",
            ));
        }
        return Ok(text);
    }
    if let Some(raw) = input {
        if raw == "-" {
            let text = read_stdin()?;
            if text.trim().is_empty() {
                return Err(CliError::err(
                    "missing_input",
                    "no build error text received on stdin; pass error text, a log file path (`xcloom explain ./xcodebuild.log`), or pipe compiler output (`xcodebuild ... 2>&1 | xcloom explain --stdin`)",
                ));
            }
            return Ok(text);
        }
        if raw.trim().is_empty() {
            return Err(CliError::err(
                "missing_input",
                "error text is empty; pass build error text, a log file path (`xcloom explain ./xcodebuild.log`), or pipe stdin with `xcloom explain --stdin`",
            ));
        }
        if !raw.contains('\n') {
            let cand = Path::new(raw);
            if cand.is_file() {
                return read_bounded_file(cand);
            }
            if cand.is_dir() {
                return Err(CliError::err(
                    "invalid_input",
                    format!(
                        "'{}' is a directory, not a build log file; pass a log file path (`xcloom explain ./xcodebuild.log`), raw error text, or pipe stdin with `xcloom explain --stdin`",
                        raw
                    ),
                ));
            }
            if looks_like_missing_file_path(raw) {
                return Err(CliError::err(
                    "input_file_not_found",
                    format!(
                        "error log file '{}' does not exist; check the path, pass raw error text in quotes, or pipe stdin with `xcloom explain --stdin`",
                        raw
                    ),
                ));
            }
        }
        if raw.len() as u64 > MAX_EXPLAIN_INPUT_BYTES {
            bail!(
                "inline error text exceeds maximum explain input size ({} bytes / {} MiB)",
                MAX_EXPLAIN_INPUT_BYTES,
                MAX_EXPLAIN_INPUT_BYTES / (1024 * 1024)
            );
        }
        return Ok(raw.to_string());
    }
    match stdin() {
        StdinState::Ready => {
            let text = read_stdin()?;
            if text.trim().is_empty() {
                return Err(CliError::err(
                    "missing_input",
                    "no build error text received on stdin; pass error text, a log file path (`xcloom explain ./xcodebuild.log`), or pipe compiler output (`xcodebuild ... 2>&1 | xcloom explain --stdin`)",
                ));
            }
            Ok(text)
        }
        StdinState::Tty => Err(CliError::err(
            "usage_error",
            format!("no error text given; {EXPLAIN_USAGE}"),
        )),
        StdinState::Idle => Err(CliError::err(
            "usage_error",
            format!(
                "no error text given and nothing arrived on stdin within {} s; {EXPLAIN_USAGE}",
                IMPLICIT_STDIN_WAIT_MS / 1000
            ),
        )),
    }
}

pub(crate) fn load_explain_input(input: Option<&str>, force_stdin: bool) -> Result<String> {
    if force_stdin && std::io::stdin().is_terminal() {
        eprintln!("xcloom explain: reading error text from stdin (Ctrl-D to end)");
    }
    load_explain_input_from(
        input,
        force_stdin,
        || probe_stdin(IMPLICIT_STDIN_WAIT_MS),
        read_stdin_text,
    )
}

/// Verify `repo_root` contains a real Apple/Git/XCLoom project marker before allowing mutating
/// safe auto-fixes, preventing accidental execution against global directories such as
/// `~/Library/Developer/Xcode`.
pub(crate) fn validate_explain_project_root(repo_root: &Path) -> Result<()> {
    if !repo_root.is_dir() {
        return Err(CliError::err(
            "invalid_repo",
            format!(
                "cannot apply explain auto-fix: '{}' is not an existing directory; pass your repository root with `--repo <dir>`",
                repo_root.display()
            ),
        ));
    }
    if repo_root.join(".git").exists()
        || repo_root.join("Package.swift").is_file()
        || repo_root.join(".xcloom.json").is_file()
    {
        return Ok(());
    }
    if let Ok(rd) = fs::read_dir(repo_root) {
        for entry in rd.flatten() {
            if let Some(ext) = entry.path().extension().and_then(|e| e.to_str())
                && (ext.eq_ignore_ascii_case("xcodeproj")
                    || ext.eq_ignore_ascii_case("xcworkspace"))
            {
                return Ok(());
            }
        }
    }
    Err(CliError::err(
        "missing_project_marker",
        format!(
            "refusing to apply safe auto-fix in '{}': directory contains no project marker (.git, Package.swift, .xcloom.json, *.xcodeproj, or *.xcworkspace); pass your repository root with `--repo <dir>` or preview with `--fix`",
            repo_root.display()
        ),
    ))
}

fn select_diagnoses_for_fix<'a>(
    report: &'a ExplainReport,
    apply: bool,
    fix_id: Option<&str>,
) -> Result<Vec<&'a xcloom_core::explain::ExplainedDiagnosis>> {
    if let Some(raw_id) = fix_id.map(str::trim).filter(|s| !s.is_empty()) {
        let diag = report
            .diagnoses
            .iter()
            .find(|d| d.id == raw_id)
            .ok_or_else(|| {
                let available: Vec<&str> = report.diagnoses.iter().map(|d| d.id.as_str()).collect();
                anyhow::anyhow!(
                    "diagnosis id '{raw_id}' not found in matched diagnoses (matched: {})",
                    if available.is_empty() {
                        "<none>".to_string()
                    } else {
                        available.join(", ")
                    }
                )
            })?;
        if diag.auto_fix.is_none() {
            bail!("diagnosis '{raw_id}' has no registered safe auto-fix");
        }
        return Ok(vec![diag]);
    }

    if apply {
        // Never shotgun-apply secondary regex hits from a full build log: only apply the top
        // highest-priority diagnosis unless the caller explicitly selects one via `--fix-id`.
        let top = report
            .diagnoses
            .iter()
            .enumerate()
            .max_by(|(idx_a, a), (idx_b, b)| a.priority.cmp(&b.priority).then(idx_b.cmp(idx_a)))
            .map(|(_, d)| d);
        return Ok(top.into_iter().filter(|d| d.auto_fix.is_some()).collect());
    }

    Ok(report
        .diagnoses
        .iter()
        .filter(|d| d.auto_fix.is_some())
        .collect())
}

/// Preview (`apply == false`) or execute (`apply == true`) safe auto-fixes confined to the repository for selected
/// matched diagnoses in `report`.
pub(crate) fn run_explain_fixes(
    report: &ExplainReport,
    repo_root: &Path,
    apply: bool,
    fix_id: Option<&str>,
) -> Result<Vec<ApplyFixReport>> {
    let selected = select_diagnoses_for_fix(report, apply, fix_id)?;
    if apply && !selected.is_empty() {
        validate_explain_project_root(repo_root)?;
    }
    let mut results = Vec::new();
    for diag in selected {
        let Some(ref fix) = diag.auto_fix else {
            continue;
        };
        let fix_rep = if apply {
            let eff = match fix {
                SafeAutoFix::DisableUserScriptSandboxingCheck {
                    candidate_files, ..
                } => SafeAutoFix::DisableUserScriptSandboxingCheck {
                    candidate_files: candidate_files.clone(),
                    dry_run_only: false,
                },
                other => other.clone(),
            };
            apply_safe_fix(&eff, repo_root)?
        } else {
            match fix {
                SafeAutoFix::ClearStaleModuleCache { target_dirs } => ApplyFixReport {
                    fix_kind: fix.kind_name().to_string(),
                    applied: false,
                    detail: if target_dirs.is_empty() {
                        "Dry-run plan: no repo-local ModuleCache.noindex directories found; run `xcloom disk prune --safe --category derived_data` to inspect global DerivedData.".to_string()
                    } else {
                        format!(
                            "Dry-run plan: would clear {} confined ModuleCache.noindex director(ies); pass --apply to execute.",
                            target_dirs.len()
                        )
                    },
                    backup_path: None,
                    affected_paths: target_dirs.clone(),
                },
                SafeAutoFix::RunXcloomCleanDerivedData { target_dirs } => ApplyFixReport {
                    fix_kind: fix.kind_name().to_string(),
                    applied: false,
                    detail: if target_dirs.is_empty() {
                        "Dry-run plan: no repo-local DerivedData directories found; run `xcloom disk prune --safe --category derived_data` for global Xcode DerivedData.".to_string()
                    } else {
                        format!(
                            "Dry-run plan: would clean {} repo-local DerivedData director(ies); pass --apply to execute.",
                            target_dirs.len()
                        )
                    },
                    backup_path: None,
                    affected_paths: target_dirs.clone(),
                },
                SafeAutoFix::DisableUserScriptSandboxingCheck {
                    candidate_files, ..
                } => apply_safe_fix(
                    &SafeAutoFix::DisableUserScriptSandboxingCheck {
                        candidate_files: candidate_files.clone(),
                        dry_run_only: true,
                    },
                    repo_root,
                )?,
                SafeAutoFix::RunPodInstallGuidance { .. }
                | SafeAutoFix::VerifySwiftPmResolution { .. } => apply_safe_fix(fix, repo_root)?,
            }
        };
        results.push(fix_rep);
    }
    Ok(results)
}

/// Format a compact 1-line stderr hint footer (`Hint: <root_cause> -> <command>`) for failed
/// human-mode CLI commands. Never walks the filesystem and never emits output unless a known
/// error pattern matches.
pub(crate) fn format_error_footer(error_text: &str) -> Option<String> {
    footer_unless_repeated(&explain_error_text(error_text, None), error_text)
}

/// The footer for a failed xcloom command with error code `code`. None when the catalog entry
/// that matched is the one for `code` itself: XCLoom's own coded errors already say what to do,
/// and the entry would only repeat it.
pub(crate) fn format_cli_error_footer(message: &str, code: &str) -> Option<String> {
    let report = explain_error_text(message, None);
    if report.diagnoses.first().is_some_and(|d| d.id == code) {
        return None;
    }
    footer_unless_repeated(&report, message)
}

/// No footer when `text` already contains the command the footer would suggest.
fn footer_unless_repeated(report: &ExplainReport, text: &str) -> Option<String> {
    let squash = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let cmd = report.diagnoses.first()?.suggested_commands.first();
    if cmd.is_some_and(|c| squash(text).contains(&squash(c))) {
        return None;
    }
    render_explain_footer(report)
}

fn run_async_blocking<F, T>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(fut));
        }
        return std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("building helper runtime for remote build log fetch")?;
            rt.block_on(fut)
        })
        .join()
        .map_err(|_| anyhow::anyhow!("remote build log fetch thread panicked"))?;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building runtime for remote build log fetch")?;
    rt.block_on(fut)
}

fn resolve_explain_cloud_auth(
    server_override: Option<&str>,
    token_override: Option<&str>,
) -> Result<(String, String, String)> {
    let isolated_cloud_only = std::env::var_os("XCLOOM_CLOUD_CONFIG").is_some()
        && std::env::var_os("XCLOOM_CONFIG").is_none()
        && std::env::var_os("VELOX_CONFIG").is_none();
    let ccfg = if isolated_cloud_only {
        ClientConfig::default()
    } else {
        ClientConfig::load()
    };
    let explicit_server = server_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("XCLOOM_SERVER_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let token_arg = token_override.map(str::trim).unwrap_or("");
    ccfg.resolve_auth_with_context(None, &explicit_server, token_arg, "", "", "", false)
        .map_err(|err| match xcloom_core::config::LoginRequired::find(&err) {
            Some(login) => xcloom_core::config::LoginRequired::new(format!(
                "{} (run `xcloom login`, pass `--server <URL>` and `--token <TOKEN>`, or set `XCLOOM_SERVER_URL` and `XCLOOM_TOKEN`)",
                login.detail()
            ))
            .into(),
            None => err,
        })
}

fn extract_remote_error_detail(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v
            .get("error")
            .and_then(|e| {
                e.get("message")
                    .and_then(Value::as_str)
                    .or_else(|| e.as_str())
            })
            .or_else(|| v.get("detail").and_then(Value::as_str))
            .or_else(|| v.get("message").and_then(Value::as_str))
    {
        let trimmed = msg.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return "empty error response".to_string();
    }
    trimmed.chars().take(240).collect()
}

fn response_retry_after(resp: &reqwest::Response) -> Option<Duration> {
    let secs: u64 = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

fn retry_backoff(policy: &RetryPolicy, attempt: u32, hint: Option<Duration>) -> Duration {
    hint.unwrap_or_else(|| {
        policy
            .base_delay
            .saturating_mul(1u32 << attempt.saturating_sub(1).min(16))
    })
    .min(policy.max_delay)
}

async fn read_bounded_remote_tail(
    mut resp: reqwest::Response,
    label: &str,
    max_tail_bytes: usize,
) -> Result<(String, bool)> {
    let compact_threshold = max_tail_bytes.saturating_mul(2);
    let mut buf: Vec<u8> = Vec::new();
    let mut total_read: u64 = 0;
    let mut truncated = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("{label}: reading response body"))?
    {
        total_read = total_read.saturating_add(chunk.len() as u64);
        if total_read > MAX_REMOTE_LOG_STREAM_BYTES {
            truncated = true;
            buf.extend_from_slice(&chunk);
            if buf.len() > max_tail_bytes {
                let excess = buf.len() - max_tail_bytes;
                buf.drain(..excess);
            }
            break;
        }
        buf.extend_from_slice(&chunk);
        if buf.len() > compact_threshold {
            truncated = true;
            let excess = buf.len() - max_tail_bytes;
            buf.drain(..excess);
        }
    }
    if buf.len() > max_tail_bytes {
        truncated = true;
        let excess = buf.len() - max_tail_bytes;
        buf.drain(..excess);
    }
    let slice = if truncated {
        if let Some(nl) = buf
            .iter()
            .position(|&b| b == b'\n')
            .filter(|&idx| idx + 1 < buf.len())
        {
            &buf[nl + 1..]
        } else {
            let skip = buf
                .iter()
                .take(3)
                .take_while(|&&b| (b & 0b1100_0000) == 0b1000_0000)
                .count();
            &buf[skip..]
        }
    } else {
        &buf[..]
    };
    Ok((String::from_utf8_lossy(slice).into_owned(), truncated))
}

async fn fetch_remote_build_log_with_policy(
    build_id: &str,
    server_override: Option<&str>,
    token_override: Option<&str>,
    policy: RetryPolicy,
) -> Result<String> {
    let build_id = crate::cluster_cli::validate_build_id(build_id.trim())
        .map_err(|e| CliError::err("usage_error", e.to_string()))?;
    let (url, token, ssh_host) = resolve_explain_cloud_auth(server_override, token_override)?;
    let (active_url, _tun) = crate::build_flow::with_optional_tunnel(&url, &ssh_host)?;
    let endpoint = format!(
        "{}/v1/builds/{build_id}/logs",
        active_url.trim_end_matches('/')
    );
    let label = format!("GET /v1/builds/{build_id}/logs");
    let http = xcloom_core::http_client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("building XCLoom Cloud HTTP client")?;

    let mut attempt = 0u32;
    let resp = loop {
        attempt += 1;
        let last = attempt >= policy.attempts.max(1);
        match http.get(&endpoint).bearer_auth(&token).send().await {
            Ok(resp) => {
                let status = resp.status();
                if !last && status_is_retryable(status, Replay::Safe) {
                    let wait = retry_backoff(&policy, attempt, response_retry_after(&resp));
                    tokio::time::sleep(wait).await;
                    continue;
                }
                break resp;
            }
            Err(_) if !last => {
                tokio::time::sleep(retry_backoff(&policy, attempt, None)).await;
            }
            Err(err) => {
                return Err(anyhow::Error::new(err.without_url()))
                    .with_context(|| format!("{label} failed after {attempt} attempt(s)"));
            }
        }
    };

    let status = resp.status();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let (body_text, truncated) =
        read_bounded_remote_tail(resp, &label, MAX_EXPLAIN_INPUT_BYTES as usize).await?;

    if !status.is_success() {
        let detail = extract_remote_error_detail(&body_text);
        return match status {
            StatusCode::UNAUTHORIZED => Err(CliError::err(
                "auth_failed",
                format!(
                    "authentication failed (HTTP 401) fetching logs for build '{build_id}' from {active_url}: {detail}; run `xcloom login` or pass `--token` / set `XCLOOM_TOKEN`"
                ),
            )),
            StatusCode::FORBIDDEN => Err(CliError::err(
                "forbidden",
                format!(
                    "access denied (HTTP 403) fetching logs for build '{build_id}' from {active_url}: {detail}"
                ),
            )),
            StatusCode::NOT_FOUND => Err(CliError::err(
                "build_not_found",
                format!(
                    "build '{build_id}' not found (HTTP 404) at {active_url}: {detail}"
                ),
            )),
            StatusCode::TOO_MANY_REQUESTS => Err(CliError::err(
                "rate_limited",
                format!(
                    "rate limited (HTTP 429) fetching logs for build '{build_id}' from {active_url}: {detail}"
                ),
            )),
            _ => Err(CliError::err(
                "remote_log_fetch_failed",
                format!(
                    "fetching logs for build '{build_id}' from {active_url} failed (HTTP {status}): {detail}"
                ),
            )),
        };
    }

    let is_json_ct = content_type
        .as_deref()
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));
    let trimmed = body_text.trim();
    if !truncated
        && (is_json_ct || trimmed.starts_with('{'))
        && let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && let Some(obj) = v.as_object()
    {
        if obj.get("logs_purged").and_then(Value::as_bool) == Some(true) {
            return Err(CliError::err(
                        "logs_purged",
                        format!(
                            "build '{build_id}' logs were purged (zero_log_retention enabled) and are no longer available to explain"
                        ),
                    ));
        }
        if is_json_ct {
            if let Some(logs) = obj.get("logs").and_then(Value::as_str) {
                return Ok(logs.to_string());
            }
            if obj.get("ok") == Some(&Value::Bool(false))
                || obj.contains_key("error")
                || obj.contains_key("detail")
            {
                let detail = extract_remote_error_detail(trimmed);
                return Err(CliError::err(
                    "remote_log_fetch_failed",
                    format!(
                        "server returned an error payload for build '{build_id}' logs: {detail}"
                    ),
                ));
            }
        }
    }

    Ok(body_text)
}

async fn fetch_remote_build_log(
    build_id: &str,
    server_override: Option<&str>,
    token_override: Option<&str>,
) -> Result<String> {
    fetch_remote_build_log_with_policy(
        build_id,
        server_override,
        token_override,
        RetryPolicy::default(),
    )
    .await
}

struct ExplainExecution {
    report: ExplainReport,
    json_doc: Value,
    fix_reports: Option<Vec<ApplyFixReport>>,
}

fn execute_explain_args(args: &ExplainArgs) -> Result<ExplainExecution> {
    let build_id = match args.build.as_deref() {
        Some(raw) => {
            if args.stdin {
                return Err(CliError::err(
                    "usage_error",
                    "cannot combine `--build` with `--stdin`; pass either `--build <BUILD_ID>` or pipe stdin",
                ));
            }
            if args.input.is_some() {
                return Err(CliError::err(
                    "usage_error",
                    "cannot combine `--build` with a positional `<TEXT_OR_FILE>` argument; pass either `--build <BUILD_ID>` or `<TEXT_OR_FILE>`",
                ));
            }
            let valid = crate::cluster_cli::validate_build_id(raw.trim())
                .map_err(|e| CliError::err("usage_error", e.to_string()))?;
            Some(valid.to_string())
        }
        None => {
            if args.server.is_some() || args.token.is_some() {
                return Err(CliError::err(
                    "usage_error",
                    "`--server` and `--token` can only be used with `--build <BUILD_ID>`",
                ));
            }
            None
        }
    };

    let raw_text = if let Some(ref bid) = build_id {
        let bid_owned = bid.clone();
        let server_owned = args.server.clone();
        let token_owned = args.token.clone();
        run_async_blocking(async move {
            fetch_remote_build_log(&bid_owned, server_owned.as_deref(), token_owned.as_deref())
                .await
        })?
    } else {
        load_explain_input(args.input.as_deref(), args.stdin)?
    };
    let repo_opt = args
        .repo
        .is_dir()
        .then(|| fs::canonicalize(&args.repo).unwrap_or_else(|_| args.repo.clone()));
    let report = explain_error_text(&raw_text, repo_opt.as_deref());
    let footer = render_explain_footer(&report);

    let fix_reports = if args.fix || args.apply || args.fix_id.is_some() {
        let repo_root = repo_opt.as_deref().ok_or_else(|| {
            CliError::err(
                "invalid_repo",
                format!(
                    "--repo '{}' is not an existing directory",
                    args.repo.display()
                ),
            )
        })?;
        if args.apply {
            validate_explain_project_root(repo_root)?;
        }
        Some(run_explain_fixes(
            &report,
            repo_root,
            args.apply,
            args.fix_id.as_deref(),
        )?)
    } else {
        None
    };

    let mut json_doc = serde_json::to_value(&report)?;
    if let Some(obj) = json_doc.as_object_mut() {
        if let Some(ref bid) = build_id {
            obj.insert("build_id".to_string(), json!(bid));
        }
        obj.insert("footer".to_string(), json!(footer));
        if let Some(ref fixes) = fix_reports {
            obj.insert("fix_reports".to_string(), serde_json::to_value(fixes)?);
        }
    }
    Ok(ExplainExecution {
        report,
        json_doc,
        fix_reports,
    })
}

/// `--json` code, and exit 1, when no catalog entry matched the input.
pub(crate) const NO_CATALOG_MATCH: &str = "no_catalog_match";
pub(crate) const NO_CATALOG_MATCH_MESSAGE: &str = "no catalog entry matched the input";

pub(crate) fn run_explain_cmd(args: ExplainArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    let exec = execute_explain_args(&args)?;
    let no_match = || CliError::err(NO_CATALOG_MATCH, NO_CATALOG_MATCH_MESSAGE);

    if as_json {
        if exec.report.matched {
            crate::emit_json_line(serde_json::to_string_pretty(&exec.json_doc)?);
            return Ok(());
        }
        crate::output::emit_json_report(
            &exec.json_doc,
            Some((NO_CATALOG_MATCH, NO_CATALOG_MATCH_MESSAGE)),
        )?;
        return Err(no_match());
    }

    println!("{}", render_explain_human(&exec.report));
    if !exec.report.matched {
        return Err(no_match());
    }
    if let Some(ref fixes) = exec.fix_reports {
        if fixes.is_empty() {
            println!("\nNo safe auto-fix is registered for the matched diagnosis.");
        } else {
            println!(
                "\nSafe Auto-Fix {}:",
                if args.apply {
                    "Applied"
                } else {
                    "Plan (dry-run)"
                }
            );
            for f in fixes {
                println!("  - [{}] applied={}: {}", f.fix_kind, f.applied, f.detail);
                if let Some(ref backup) = f.backup_path {
                    println!("    backup: {}", backup.display());
                }
            }
        }
    }
    Ok(())
}

fn parse_opt_bool(args_obj: &Value, key: &str) -> Result<bool> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => bail!("xcloom_explain: argument `{key}` must be a boolean"),
    }
}

fn parse_opt_string(args_obj: &Value, key: &str) -> Result<Option<String>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("xcloom_explain: argument `{key}` must be a string"),
    }
}

fn resolve_aliased_opt_string(
    args_obj: &Value,
    primary: &str,
    alias: &str,
) -> Result<Option<String>> {
    let p = parse_opt_string(args_obj, primary)?;
    let a = parse_opt_string(args_obj, alias)?;
    match (p, a) {
        (Some(pv), Some(av)) if pv != av => bail!(
            "xcloom_explain: `{alias}` is an alias for `{primary}` and the two values differ; pass only `{primary}`"
        ),
        (Some(pv), _) => Ok(Some(pv)),
        (None, av) => Ok(av),
    }
}

/// Async dispatch for MCP `xcloom_explain` (supports `text`, `file`, or remote `build_id`).
pub(crate) async fn run_mcp_explain_async(args_obj: &Value) -> Result<String> {
    let text_arg = parse_opt_string(args_obj, "text")?;
    let file_arg = parse_opt_string(args_obj, "file")?;
    let build_id_arg = resolve_aliased_opt_string(args_obj, "build_id", "build")?;
    let server_arg = resolve_aliased_opt_string(args_obj, "server", "url")?;

    let has_text = text_arg.as_deref().is_some_and(|s| !s.is_empty());
    let has_file = file_arg.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_build = build_id_arg.is_some();

    if has_build && (has_text || has_file) {
        bail!(
            "xcloom_explain: `build_id` cannot be combined with `text` or `file`; pass only one input source"
        );
    }
    if !has_build && server_arg.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        bail!("xcloom_explain: `server` can only be used with `build_id`");
    }

    let (raw_text, resolved_build_id) = if let Some(ref raw_bid) = build_id_arg {
        let valid_bid = crate::cluster_cli::validate_build_id(raw_bid.trim())
            .map_err(|e| anyhow::anyhow!("xcloom_explain: {e}"))?
            .to_string();
        let fetched = fetch_remote_build_log(&valid_bid, server_arg.as_deref(), None).await?;
        (fetched, Some(valid_bid))
    } else if let Some(txt) = text_arg.filter(|s| !s.is_empty()) {
        if txt.len() as u64 > MAX_EXPLAIN_INPUT_BYTES {
            bail!(
                "xcloom_explain: `text` exceeds maximum explain input size ({} bytes / {} MiB)",
                MAX_EXPLAIN_INPUT_BYTES,
                MAX_EXPLAIN_INPUT_BYTES / (1024 * 1024)
            );
        }
        (txt, None)
    } else if let Some(fp) = file_arg.filter(|s| !s.trim().is_empty()) {
        let p = Path::new(fp.trim());
        (read_bounded_file(p)?, None)
    } else {
        bail!(
            "xcloom_explain requires `text` (raw error output), `file` (path to build log), or `build_id` (remote XCLoom Cloud build ID)"
        )
    };

    let repo_dir = match args_obj.get("repo_dir") {
        None | Some(Value::Null) => PathBuf::from("."),
        Some(Value::String(s)) if !s.trim().is_empty() => PathBuf::from(s.trim()),
        Some(Value::String(_)) => PathBuf::from("."),
        Some(_) => bail!("xcloom_explain: argument `repo_dir` must be a string"),
    };
    let repo_opt = repo_dir
        .is_dir()
        .then(|| fs::canonicalize(&repo_dir).unwrap_or_else(|_| repo_dir.clone()));

    let report = explain_error_text(&raw_text, repo_opt.as_deref());
    let footer = render_explain_footer(&report);
    let want_apply = parse_opt_bool(args_obj, "apply")?;
    let want_fix = parse_opt_bool(args_obj, "fix")?;
    let fix_id = match args_obj.get("fix_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Some(_) => bail!("xcloom_explain: argument `fix_id` must be a string"),
    };

    let fix_reports = if want_fix || want_apply || fix_id.is_some() {
        let repo_root = repo_opt.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "xcloom_explain: `repo_dir` '{}' does not exist",
                repo_dir.display()
            )
        })?;
        if want_apply {
            validate_explain_project_root(repo_root)?;
        }
        Some(run_explain_fixes(
            &report,
            repo_root,
            want_apply,
            fix_id.as_deref(),
        )?)
    } else {
        None
    };

    let mut doc = serde_json::to_value(&report)?;
    if let Some(obj) = doc.as_object_mut() {
        if let Some(ref bid) = resolved_build_id {
            obj.insert("build_id".to_string(), json!(bid));
        }
        obj.insert("footer".to_string(), json!(footer));
        if let Some(ref fixes) = fix_reports {
            obj.insert("fix_reports".to_string(), serde_json::to_value(fixes)?);
        }
    }
    // No match is a failure here as in `xcloom explain --json`: `ok: false` and the same
    // `no_catalog_match` error object.
    let failure = (!report.matched).then_some((NO_CATALOG_MATCH, NO_CATALOG_MATCH_MESSAGE));
    let doc = crate::output::json_status_document(doc, failure);
    Ok(serde_json::to_string_pretty(&doc)?)
}

/// Synchronous wrapper for MCP `xcloom_explain` (used by unit tests).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn run_mcp_explain(args_obj: &Value) -> Result<String> {
    let cloned = args_obj.clone();
    run_async_blocking(async move { run_mcp_explain_async(&cloned).await })
}

#[cfg(test)]
#[path = "explain_cli_build_tests.rs"]
mod build_tests;

#[cfg(test)]
#[path = "explain_cli_catalog_tests.rs"]
mod catalog_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explain_fix_is_dry_run_and_apply_patches_user_script_sandboxing_with_backup() {
        let td = tempfile::tempdir().unwrap();
        let proj = td.path().join("Demo.xcodeproj");
        fs::create_dir_all(&proj).unwrap();
        let pbx = proj.join("project.pbxproj");
        fs::write(
            &pbx,
            "buildSettings = {\n\tENABLE_USER_SCRIPT_SANDBOXING = YES;\n};\n",
        )
        .unwrap();

        let err_log = "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/out.txt\n";
        let plan_json: Value = serde_json::from_str(
            &run_mcp_explain(&json!({
                "text": err_log,
                "repo_dir": td.path().to_string_lossy(),
                "fix": true,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(plan_json["matched"], json!(true));
        assert!(plan_json["footer"]
            .as_str()
            .unwrap_or("")
            .starts_with("Hint:"));
        assert_eq!(plan_json["fix_reports"][0]["applied"], json!(false));
        assert!(fs::read_to_string(&pbx)
            .unwrap()
            .contains("ENABLE_USER_SCRIPT_SANDBOXING = YES"));

        // Apply mutates project.pbxproj with backup.
        let apply_json: Value = serde_json::from_str(
            &run_mcp_explain(&json!({
                "text": err_log,
                "repo_dir": td.path().to_string_lossy(),
                "apply": true,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(apply_json["fix_reports"][0]["applied"], json!(true));
        assert!(apply_json["fix_reports"][0]["backup_path"]
            .as_str()
            .is_some());
        assert!(fs::read_to_string(&pbx)
            .unwrap()
            .contains("ENABLE_USER_SCRIPT_SANDBOXING = NO"));
    }

    #[test]
    fn explain_fix_dry_run_never_deletes_module_cache_until_apply() {
        let td = tempfile::tempdir().unwrap();
        fs::write(
            td.path().join("Package.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        let mod_cache = td.path().join("DerivedData/ModuleCache.noindex");
        fs::create_dir_all(&mod_cache).unwrap();
        fs::write(mod_cache.join("A.pcm"), b"stale").unwrap();

        let err_log = "fatal error: module file 'Foo.pcm' is out of date and needs to be rebuilt\n";
        let plan_json: Value = serde_json::from_str(
            &run_mcp_explain(&json!({
                "text": err_log,
                "repo_dir": td.path().to_string_lossy(),
                "fix": true,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(plan_json["fix_reports"][0]["applied"], json!(false));
        assert!(
            mod_cache.exists(),
            "--fix dry-run must never delete directories"
        );

        let apply_json: Value = serde_json::from_str(
            &run_mcp_explain(&json!({
                "text": err_log,
                "repo_dir": td.path().to_string_lossy(),
                "apply": true,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(apply_json["fix_reports"][0]["applied"], json!(true));
        assert!(
            !mod_cache.exists(),
            "--apply must clear confined ModuleCache.noindex"
        );
    }

    #[test]
    fn explain_apply_refuses_directory_without_project_marker() {
        let td = tempfile::tempdir().unwrap();
        let fake_global_dd = td.path().join("DerivedData/App-123");
        fs::create_dir_all(&fake_global_dd).unwrap();
        fs::write(fake_global_dd.join("build.db"), b"keep").unwrap();

        let err_log =
            "error: module compiled with Swift 5.9 cannot be imported by the Swift 6.0 compiler\n";
        let err = run_mcp_explain(&json!({
            "text": err_log,
            "repo_dir": td.path().to_string_lossy(),
            "apply": true,
        }))
        .expect_err("must refuse apply when repo_dir lacks any project marker");
        assert!(
            format!("{err:#}").contains("project marker"),
            "unexpected error: {err:#}"
        );
        assert!(
            fake_global_dd.exists(),
            "DerivedData must remain untouched when project marker validation fails"
        );
    }

    #[test]
    fn explain_apply_defaults_to_top_diagnosis_only_and_supports_explicit_fix_id() {
        let td = tempfile::tempdir().unwrap();
        let proj = td.path().join("Demo.xcodeproj");
        fs::create_dir_all(&proj).unwrap();
        let pbx = proj.join("project.pbxproj");
        fs::write(
            &pbx,
            "buildSettings = {\n\tENABLE_USER_SCRIPT_SANDBOXING = YES;\n};\n",
        )
        .unwrap();
        let mod_cache = td.path().join("DerivedData/ModuleCache.noindex");
        fs::create_dir_all(&mod_cache).unwrap();
        fs::write(mod_cache.join("A.pcm"), b"stale").unwrap();

        // Two diagnoses in one log: higher-priority top diagnosis + lower-priority secondary diagnosis.
        let combined = concat!(
            "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/out.txt\n",
            "fatal error: module file 'Foo.pcm' is out of date and needs to be rebuilt\n",
        );
        let report = explain_error_text(combined, Some(td.path()));
        assert!(
            report.diagnoses.len() >= 2,
            "expected >=2 matched diagnoses: {:?}",
            report.diagnoses
        );
        let top_id = report.diagnoses[0].id.clone();
        let second_id = report.diagnoses[1].id.clone();

        // Default `--apply` without `--fix-id` must ONLY execute the single top diagnosis.
        let apply_top: Value = serde_json::from_str(
            &run_mcp_explain(&json!({
                "text": combined,
                "repo_dir": td.path().to_string_lossy(),
                "apply": true,
            }))
            .unwrap(),
        )
        .unwrap();
        let applied_list = apply_top["fix_reports"].as_array().unwrap();
        assert_eq!(
            applied_list.len(),
            1,
            "default --apply must apply at most 1 (top) diagnosis, got: {applied_list:?}"
        );

        // Explicit `fix_id` selects the secondary diagnosis cleanly.
        let apply_second: Value = serde_json::from_str(
            &run_mcp_explain(&json!({
                "text": combined,
                "repo_dir": td.path().to_string_lossy(),
                "apply": true,
                "fix_id": second_id,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(apply_second["fix_reports"].as_array().unwrap().len(), 1);
        assert_ne!(top_id, second_id);

        // Unknown `fix_id` fails cleanly.
        let bad = run_mcp_explain(&json!({
            "text": combined,
            "repo_dir": td.path().to_string_lossy(),
            "apply": true,
            "fix_id": "nonexistent_diag_id",
        }));
        assert!(bad.is_err());
    }

    #[test]
    fn explain_bounded_reader_rejects_oversized_inputs() {
        let oversized = vec![b'x'; (MAX_EXPLAIN_INPUT_BYTES as usize) + 16];
        let err = read_bounded_reader(oversized.as_slice(), "test-log", MAX_EXPLAIN_INPUT_BYTES)
            .expect_err("oversized log must be rejected");
        assert!(
            format!("{err:#}").contains("4 MiB"),
            "unexpected oversized error: {err:#}"
        );

        let td = tempfile::tempdir().unwrap();
        let big_file = td.path().join("giant.log");
        fs::write(&big_file, &oversized).unwrap();
        assert!(read_bounded_file(&big_file).is_err());
    }

    #[test]
    fn format_error_footer_returns_none_for_clean_or_unknown_text() {
        assert!(format_error_footer("ordinary unrelated message").is_none());
        let hint =
            format_error_footer("error: Sandbox: rsync(999) deny(1) file-read-data /work/file.txt");
        assert!(hint.as_deref().is_some_and(|s| s.starts_with("Hint:")));
    }

    #[test]
    fn explain_input_rejects_empty_stdin_missing_log_file_and_directory_with_typed_codes() {
        // Empty non-TTY stdin without args (CI/agent invocation) must fail cleanly, not exit 0.
        let empty_pipe = load_explain_input_from(
            None,
            false,
            || StdinState::Ready,
            || Ok("  \n\t ".to_string()),
        )
        .unwrap_err();
        assert_eq!(crate::output::error_code(&empty_pipe), "missing_input");
        assert!(empty_pipe.to_string().contains("xcloom explain"));

        // Explicit --stdin with empty payload also returns missing_input.
        let empty_forced =
            load_explain_input_from(None, true, || StdinState::Tty, || Ok(String::new()))
                .unwrap_err();
        assert_eq!(crate::output::error_code(&empty_forced), "missing_input");

        // Missing file path lookalikes must not silently match 0 diagnostic patterns.
        let td = tempfile::tempdir().unwrap();
        let missing_abs = td.path().join("definitely-missing-xcodebuild.log");
        let missing_err = load_explain_input_from(
            Some(missing_abs.to_str().unwrap()),
            false,
            || unreachable!(),
            || unreachable!(),
        )
        .unwrap_err();
        assert_eq!(
            crate::output::error_code(&missing_err),
            "input_file_not_found"
        );
        assert!(missing_err.to_string().contains("does not exist"));

        let missing_rel = load_explain_input_from(
            Some("nonexistent-build.log"),
            false,
            || unreachable!(),
            || unreachable!(),
        )
        .unwrap_err();
        assert_eq!(
            crate::output::error_code(&missing_rel),
            "input_file_not_found"
        );

        // Passing a directory reports invalid_input.
        let dir_err = load_explain_input_from(
            Some(td.path().to_str().unwrap()),
            false,
            || unreachable!(),
            || unreachable!(),
        )
        .unwrap_err();
        assert_eq!(crate::output::error_code(&dir_err), "invalid_input");

        // Inline compiler error containing a nonexistent file path still parses as raw text.
        let inline = "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/nope.txt";
        assert_eq!(
            load_explain_input_from(Some(inline), false, || unreachable!(), || unreachable!())
                .unwrap(),
            inline
        );

        // No argument on a terminal, or on a pipe that stays silent: a usage error (exit 2)
        // with the usage line, and stdin is never read.
        for state in [StdinState::Tty, StdinState::Idle] {
            let err =
                load_explain_input_from(None, false, || state, || unreachable!()).unwrap_err();
            assert_eq!(crate::output::error_code(&err), "usage_error", "{state:?}");
            assert_eq!(
                crate::output::error_exit_code(&err),
                crate::output::EXIT_USAGE
            );
            assert!(err.to_string().contains("usage: xcloom explain"), "{err}");
        }
        // A pipe with data is read as before; `--stdin` never probes, so a slow producer is fine.
        assert_eq!(
            load_explain_input_from(None, false, || StdinState::Ready, || Ok("error: x".into()))
                .unwrap(),
            "error: x"
        );
        assert_eq!(
            load_explain_input_from(None, true, || unreachable!(), || Ok("error: y".into()))
                .unwrap(),
            "error: y"
        );

        // `validate_explain_project_root` returns typed `missing_project_marker` with remediation.
        let marker_err = validate_explain_project_root(td.path()).unwrap_err();
        assert_eq!(
            crate::output::error_code(&marker_err),
            "missing_project_marker"
        );
        assert!(marker_err.to_string().contains("project marker"));
        assert!(marker_err.to_string().contains("--repo"));
    }
}
