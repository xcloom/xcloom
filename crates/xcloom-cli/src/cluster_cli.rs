//! Remote cluster, tenant slot, control-plane server, and CAS CLI handlers.

#[cfg(feature = "cloud-server")]
use crate::args::{AdminConnArgs, KeysSub, SlotsSub, TokensSub, UsersSub, WorkersSub};
use crate::args::{CasServeArgs, CasSub, DirectCasServeArgs, DirectCasSyncArgs, RecordArgs};
use crate::build_flow::cancel_remote_build;
use crate::build_flow::{format_summary, with_optional_tunnel};
use crate::output::Output;
use crate::scanner::git_metadata;
use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_cas::{start_unix_cas_server, HybridCasStore, S3Config};
#[cfg(feature = "cloud-server")]
use xcloom_core::config::WorkerRole;
use xcloom_core::config::{repo_id_for_dir, ClientConfig, XCLoomRepoConfig};

/// Strictly validate a single URL path segment (`build_id`, `slot_id`, or `worker_id`) before
/// interpolating it into an authenticated control-plane HTTP URL.
/// Allows only ASCII `[A-Za-z0-9._-]` (1..=128 chars), rejecting `.`, `..`, embedded `..`,
/// slashes, backslashes, `?`, `#`, `%`, and whitespace so path traversal is impossible.
pub(crate) fn validate_remote_path_id<'a>(label: &str, raw: &'a str) -> Result<&'a str> {
    if raw.is_empty()
        || raw.len() > 128
        || raw == "."
        || raw == ".."
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!(
            "invalid {label} '{raw}': expected 1..=128 ASCII [A-Za-z0-9._-] characters without '..'"
        );
    }
    Ok(raw)
}

/// Strictly validate a remote `build_id` before interpolating it into `/v1/builds/<build_id>`.
pub(crate) fn validate_build_id(raw: &str) -> Result<&str> {
    validate_remote_path_id("build_id", raw)
}

pub(crate) fn apply_login_config_update(
    cfg: &mut ClientConfig,
    url: &str,
    ssh: &str,
    slot: &str,
    token: &str,
    admin_token: &str,
) {
    let prior_endpoint = (
        cfg.url.trim().trim_end_matches('/').to_string(),
        cfg.ssh_host.trim().to_string(),
    );
    let url_clean = url.trim().trim_end_matches('/');
    let ssh_clean = ssh.trim();

    if !url_clean.is_empty() && ssh_clean.is_empty() {
        cfg.url = url_clean.to_string();
        cfg.ssh_host.clear();
    } else if url_clean.is_empty() && !ssh_clean.is_empty() {
        cfg.url = "http://127.0.0.1:1924".to_string();
        cfg.ssh_host = ssh_clean.to_string();
    } else if !url_clean.is_empty() && !ssh_clean.is_empty() {
        cfg.url = url_clean.to_string();
        cfg.ssh_host = ssh_clean.to_string();
    }

    let new_endpoint = (
        cfg.url.trim().trim_end_matches('/').to_string(),
        cfg.ssh_host.trim().to_string(),
    );
    let endpoint_changed = new_endpoint != prior_endpoint;
    if endpoint_changed {
        if admin_token.is_empty() {
            cfg.admin_token.clear();
        }
        cfg.slots.clear();
        if token.is_empty() || !slot.is_empty() {
            cfg.token.clear();
        }
    }

    if !token.is_empty() {
        if !slot.is_empty() {
            cfg.slots.insert(slot.to_string(), token.to_string());
        } else {
            cfg.token = token.to_string();
        }
    }
    if !admin_token.is_empty() {
        cfg.admin_token = admin_token.to_string();
    }
}

pub(crate) fn run_login_cmd(
    url: String,
    ssh: String,
    slot: String,
    token: String,
    admin_token: String,
    out: Output,
) -> Result<()> {
    let mut cfg = ClientConfig::load();
    let saved_default_slot = slot.is_empty();
    // `--token` without `--url` or `--ssh` and no saved endpoint uses the same URL chain as
    // device-code login, so the saved config always names a server.
    let no_endpoint = url.trim().is_empty()
        && ssh.trim().is_empty()
        && cfg.url.trim().is_empty()
        && cfg.ssh_host.trim().is_empty();
    let url = if no_endpoint {
        crate::cloud_cli::resolve_login_api_url("")
    } else {
        url
    };
    apply_login_config_update(&mut cfg, &url, &ssh, &slot, &token, &admin_token);
    let saved = cfg.save()?;
    if !cfg.url.is_empty() && !cfg.token.is_empty() && saved_default_slot {
        let cloud_creds = xcloom_core::config::CloudCredentials {
            url: cfg.url.clone(),
            token: cfg.token.clone(),
            ..Default::default()
        };
        let _ = cloud_creds.save();
    }
    let payload = json!({
        "ok": true,
        "config_path": saved,
        "url": cfg.url,
        "ssh_host": cfg.ssh_host,
        "slots": cfg.slots.keys().collect::<Vec<_>>(),
        "token_saved": !cfg.token.is_empty() || !cfg.slots.is_empty(),
        "admin_token_saved": !cfg.admin_token.is_empty(),
    });
    out.emit_or(false, &payload, || {
        println!("xcloom: saved config to {}", saved.display());
    })?;

    Ok(())
}

pub(crate) async fn run_record_cmd(r: RecordArgs, out: Output) -> Result<()> {
    let RecordArgs {
        repo,
        slot,
        mode,
        git_ref,
        scheme,
        worker_id,
        ok,
        archive_seconds,
        export_seconds,
        upload_seconds,
        total_seconds,
        cache_hits,
        cache_misses,
        cache_hit_rate,
        ipa_bytes,
        build_number,
        trigger,
        error,
        log_file,
        dry_run,
        ignore_errors,
        json: sub_json,
        url,
        token,
        ssh,
    } = r;
    let as_json = out.json_with(sub_json);
    let res: Result<()> = async {
        let repo_dir = fs::canonicalize(&repo).unwrap_or_else(|_| PathBuf::from(&repo));
        let vcfg = XCLoomRepoConfig::load_optional(&repo_dir).ok().flatten();
        let slot_hint = vcfg.as_ref().map(|c| c.slot.as_str()).unwrap_or("");
        let ccfg = ClientConfig::load();
        let mut extra = git_metadata(&repo_dir, &git_ref, vcfg.as_ref());
        if !trigger.is_empty() {
            extra["trigger"] = json!(trigger);
        }
        let excerpt = if !log_file.is_empty() && Path::new(&log_file).is_file() {
            let txt = fs::read_to_string(&log_file).unwrap_or_default();
            let lines: Vec<&str> = txt.lines().collect();
            lines[lines.len().saturating_sub(80)..].join("\n")
        } else {
            String::new()
        };
        let eff_scheme = if !scheme.is_empty() {
            scheme
        } else {
            vcfg.as_ref().map(|c| c.scheme.clone()).unwrap_or_default()
        };
        let payload = json!({
            "repo_id": repo_id_for_dir(&repo_dir),
            "mode": mode,
            "ref": git_ref,
            "scheme": eff_scheme,
            "worker_id": worker_id,
            "ok": ok != 0,
            "archive_seconds": archive_seconds,
            "export_seconds": export_seconds,
            "upload_seconds": upload_seconds,
            "total_seconds": total_seconds,
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "cache_hit_rate": cache_hit_rate,
            "ipa_bytes": ipa_bytes,
            "build_number": build_number,
            "error": error,
            "log_excerpt": excerpt,
            "extra": extra,
        });
        if dry_run {
            let dest = ccfg
                .resolve_auth(&url, &token, &ssh, &slot, slot_hint, false)
                .map(|(u, _, _)| u)
                .unwrap_or_else(|_| "<remote cluster not configured>".to_string());
            let plan = json!({
                "status": "dry_run",
                "payload": payload,
                "external_changes": [format!("record this run on {dest}")],
            });
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&plan)?);
            } else {
                println!("xcloom record --dry-run: would POST this run to {dest}/v1/builds/record (nothing was sent)");
                crate::emit_json_line(serde_json::to_string_pretty(&payload)?);
            }
            return Ok(());
        }
        let (u, tok, ssh_h) = ccfg.resolve_auth(&url, &token, &ssh, &slot, slot_hint, false)?;
        let (active, _tun) = with_optional_tunnel(&u, &ssh_h)?;
        let http = xcloom_core::http_client::builder().timeout(Duration::from_secs(6)).build()?;
        let r = http
            .post(format!("{active}/v1/builds/record"))
            .bearer_auth(tok)
            .json(&payload)
            .send()
            .await?;
        if !r.status().is_success() {
            bail!("HTTP {}", r.status());
        }
        let out_v: Value = r.json().await?;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&out_v)?);
        } else {
            println!("{}", format_summary(&out_v));
        }
        Ok(())
    }
    .await;
    if let Err(e) = res
        && !ignore_errors
    {
        return Err(e);
    }

    Ok(())
}

fn extract_http_error_detail(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("detail").cloned().or_else(|| v.get("error").cloned()))
        .map(|d| {
            d.as_str()
                .map(str::to_string)
                .unwrap_or_else(|| d.to_string())
        })
        .unwrap_or_else(|| body.trim().to_string())
}

async fn parse_checked_json_response(resp: reqwest::Response, label: &str) -> Result<Value> {
    let st = resp.status();
    let retry_after_hdr = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0);
    let text = resp.text().await.unwrap_or_default();
    if !st.is_success() {
        if let Some(mut cap_err) = crate::source_sync::parse_build_capacity_unavailable(st, &text) {
            if cap_err.retry_after_secs.is_none() {
                cap_err.retry_after_secs = retry_after_hdr;
            }
            return Err(anyhow::Error::new(cap_err));
        }
        bail!(
            "{label} failed (HTTP {st}): {}",
            extract_http_error_detail(&text)
        );
    }
    serde_json::from_str(&text).with_context(|| format!("parsing JSON response from {label}"))
}

fn format_status_phases_breakdown(v: &Value, has_mac_seconds: bool) -> Option<String> {
    let arr = v["phases"].as_array()?;
    struct Row {
        key: String,
        label: String,
        seconds: f64,
        metered: bool,
        status: String,
    }
    let mut rows = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(seconds) = obj
            .get("seconds")
            .and_then(Value::as_f64)
            .filter(|s| s.is_finite() && *s >= 0.0)
        else {
            continue;
        };
        let key = obj
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        let label = obj
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| (!key.is_empty()).then(|| crate::build_flow::default_phase_label(&key)));
        let Some(label) = label else {
            continue;
        };
        let metered = obj
            .get("metered")
            .and_then(Value::as_bool)
            .unwrap_or(has_mac_seconds && matches!(key.as_str(), "compile" | "build" | "archive"));
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        rows.push(Row {
            key,
            label,
            seconds,
            metered,
            status,
        });
    }
    let has_other = rows.iter().any(|r| r.key != "queue");
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if has_other && row.key == "queue" && row.seconds < 0.05 {
            continue;
        }
        let mut seg = format!("{} {:.2}s", row.label, row.seconds);
        if row.metered {
            seg.push_str(" (metered)");
        }
        match row.status.as_str() {
            "failed" => seg.push_str(" [failed]"),
            "running" => seg.push_str(" [running]"),
            _ => {}
        }
        out.push(seg);
    }
    (!out.is_empty()).then(|| out.join(" · "))
}

pub(crate) fn format_status_human(build_id: &str, v: &Value) -> String {
    if !build_id.is_empty() {
        let id = v["build_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(build_id);
        let status_raw = v["status"].as_str().map(str::trim).unwrap_or("unknown");
        let status_upper = status_raw.to_ascii_uppercase();
        let mut lines = vec![format!("Build {id} ({status_upper})")];

        let mut meta = Vec::new();
        if let Some(repo) = v["repo_id"]
            .as_str()
            .or_else(|| v["extra"]["repo_name"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta.push(format!("repo: {repo}"));
        }
        if let Some(scheme) = v["scheme"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta.push(format!("scheme: {scheme}"));
        }
        if let Some(mode) = v["mode"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
            meta.push(format!("mode: {mode}"));
        }
        if let Some(worker) = v["worker_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta.push(format!("worker: {worker}"));
        }
        if let Some(tot) = v["total_seconds"]
            .as_f64()
            .filter(|t| t.is_finite() && *t >= 0.0)
        {
            meta.push(format!("duration: {tot:.1}s"));
        }
        let mac_seconds = v["mac_seconds"]
            .as_f64()
            .or_else(|| v["extra"]["mac_seconds"].as_f64())
            .filter(|m| m.is_finite() && *m >= 0.0);
        if let Some(mac_s) = mac_seconds {
            meta.push(format!("mac: {mac_s:.2}s (metered)"));
        }
        if !meta.is_empty() {
            lines.push(format!("  {}", meta.join(" | ")));
        }

        if status_raw == "queued"
            && let Some(qi) = v["queue_info"].as_object()
        {
            let pos = qi
                .get("position")
                .and_then(Value::as_u64)
                .filter(|&p| p > 0);
            let total = qi
                .get("total_queued")
                .and_then(Value::as_u64)
                .filter(|&t| t > 0);
            let detail = qi
                .get("reason_detail")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    qi.get("reason")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            let eta = qi
                .get("estimated_wait_seconds")
                .and_then(Value::as_f64)
                .filter(|e| e.is_finite() && *e > 0.0);
            let mut q = String::from("  queue:");
            let mut has_q = false;
            match (pos, total) {
                (Some(p), Some(t)) => {
                    q.push_str(&format!(" #{p}/{t}"));
                    has_q = true;
                }
                (Some(p), None) => {
                    q.push_str(&format!(" #{p}"));
                    has_q = true;
                }
                _ => {}
            }
            if let Some(d) = detail {
                q.push_str(&format!(" - {d}"));
                has_q = true;
            }
            if let Some(s) = eta {
                let secs = s.round().max(1.0) as u64;
                q.push_str(&format!(" (ETA ~{secs}s)"));
                has_q = true;
            }
            if has_q {
                lines.push(q);
            }
        }

        if status_raw == "running"
            && let Some(phase_key) = v["current_phase"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let label = v["phases"]
                .as_array()
                .and_then(|arr| {
                    arr.iter().find_map(|item| {
                        let k = item.get("key")?.as_str()?.trim();
                        if k.eq_ignore_ascii_case(phase_key) {
                            item.get("label")?
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_else(|| crate::build_flow::default_phase_label(phase_key));
            lines.push(format!("  active phase: {label}"));
        }

        if let Some(phases_line) = format_status_phases_breakdown(v, mac_seconds.is_some()) {
            lines.push(format!("  phases: {phases_line}"));
        }

        let hits = v["cache_hits"].as_i64().unwrap_or(0);
        let misses = v["cache_misses"].as_i64().unwrap_or(0);
        let remote_pulled = v["remote_cas_pulled"].as_u64().unwrap_or(0);
        let remote_pushed = v["remote_cas_pushed"].as_u64().unwrap_or(0);
        if hits + misses > 0 {
            let total = hits + misses;
            let pct = (hits as f64 * 100.0) / total as f64;
            let mut cas = format!("  cache: {hits}/{total} ({pct:.1}% hit)");
            if remote_pulled > 0 || remote_pushed > 0 {
                cas.push_str(&format!(
                    " | remote-cas pull={remote_pulled} push={remote_pushed}"
                ));
            }
            lines.push(cas);
        } else if let Some(rate) = v["cache_hit_rate"]
            .as_f64()
            .filter(|r| r.is_finite() && *r >= 0.0)
        {
            lines.push(format!("  cache: {:.1}% hit", rate * 100.0));
        }

        if let Some(pr_url) = v["pr_url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("  PR: {pr_url}"));
        }
        if let Some(check_url) = v["check_run_url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("  Check Run: {check_url}"));
        }

        if let Some(err) = v["error"]
            .as_str()
            .or_else(|| v["error"]["message"].as_str())
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            lines.push(format!("  error: {err}"));
        }
        if let Some(diags) = v["diagnostics"].as_array().filter(|a| !a.is_empty()) {
            let mut ordered: Vec<&Value> = diags
                .iter()
                .filter(|d| {
                    d["severity"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("error"))
                })
                .collect();
            if ordered.is_empty() {
                ordered = diags.iter().collect();
            }
            lines.push("  diagnostics:".to_string());
            for d in ordered.into_iter().take(5) {
                let sev = d["severity"].as_str().unwrap_or("error");
                let file = d["file"].as_str().map(str::trim).unwrap_or("");
                let line_no = d["line"].as_u64();
                let msg = d["message"].as_str().map(str::trim).unwrap_or("");
                let loc = match (file.is_empty(), line_no) {
                    (false, Some(l)) => format!("{file}:{l}: "),
                    (false, None) => format!("{file}: "),
                    _ => String::new(),
                };
                lines.push(format!("    [{sev}] {loc}{msg}"));
            }
        }
        return lines.join("\n");
    }
    let tag = match v["ok"].as_bool() {
        Some(true) => "OK",
        Some(false) => "DEGRADED",
        None => "UNKNOWN",
    };
    // Servers since v1.3.1 keep worker counts off the public `/health`; print the field only
    // when the server sent it rather than a made-up zero.
    let workers = v["workers_online"]
        .as_u64()
        .or_else(|| v["workers"].as_array().map(|a| a.len() as u64));
    let queued = v["queued"].as_u64().unwrap_or(0);
    let running = v["running"].as_u64().unwrap_or(0);
    let mut line = match workers {
        Some(w) => {
            format!("[{tag}] cluster | workers_online={w} | queued={queued} | running={running}")
        }
        None => format!("[{tag}] cluster | queued={queued} | running={running}"),
    };
    if let Some(ver) = v["version"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        line.push_str(&format!(" | version={ver}"));
    }
    line
}

pub(crate) fn normalize_status_build_json(v: &mut Value) {
    if let Some(obj) = v.as_object_mut()
        && !obj.contains_key("ok")
    {
        obj.insert("ok".into(), json!(true));
    }
}

/// `POST /v1/builds/{id}/retry`: re-run a finished build; returns the new build.
pub(crate) async fn retry_remote_build(
    http: &Client,
    base_url: &str,
    token: &str,
    build_id: &str,
) -> Result<Value> {
    let r = http
        .post(format!("{base_url}/v1/builds/{build_id}/retry"))
        .bearer_auth(token)
        .send()
        .await?;
    parse_checked_json_response(r, "retry").await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_status_cmd(
    build_id: String,
    watch: bool,
    cancel: bool,
    reason: String,
    retry: bool,
    context: Option<String>,
    slot: String,
    url: String,
    token: String,
    ssh: String,
    out: Output,
) -> Result<()> {
    run_status_cmd_with_policy(
        build_id,
        watch,
        cancel,
        reason,
        retry,
        context,
        slot,
        url,
        token,
        ssh,
        out,
        Duration::from_millis(500),
        Duration::from_secs(2),
        5,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_status_cmd_with_policy(
    build_id: String,
    watch: bool,
    cancel: bool,
    reason: String,
    retry: bool,
    context: Option<String>,
    slot: String,
    url: String,
    token: String,
    ssh: String,
    out: Output,
    initial_backoff: Duration,
    max_backoff: Duration,
    max_consecutive_errors: usize,
    max_non_terminal_polls: Option<usize>,
) -> Result<()> {
    if watch && build_id.is_empty() {
        bail!("--watch requires a build id: `xcloom status <build_id> --watch`");
    }
    if watch && (cancel || retry) {
        bail!("--watch cannot be combined with --cancel or --retry");
    }
    if (cancel || retry) && build_id.is_empty() {
        bail!("--cancel / --retry need a build id: `xcloom status <build_id> --cancel`");
    }
    if !build_id.is_empty() {
        validate_build_id(&build_id)?;
    }
    let ccfg = ClientConfig::load();
    let (u, tok, ssh_h) =
        ccfg.resolve_auth_with_context(context.as_deref(), &url, &token, &ssh, &slot, "", false)?;
    let (active, _tun) = with_optional_tunnel(&u, &ssh_h)?;
    let http = xcloom_core::http_client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    if cancel {
        let v = cancel_remote_build(&http, &active, &tok, &build_id, &reason).await?;
        out.emit_or(false, &v, || {
            println!("{}", format_status_human(&build_id, &v));
        })?;
        return Ok(());
    }
    if retry {
        let v = retry_remote_build(&http, &active, &tok, &build_id).await?;
        out.emit_or(false, &v, || {
            println!("{}", format_status_human(&build_id, &v));
        })?;
        return Ok(());
    }
    if watch {
        let stream_http = xcloom_core::http_client::builder()
            .tcp_nodelay(true)
            .build()?;
        let mut done = crate::build_flow::stream_build_with_policy(
            &stream_http,
            &active,
            &tok,
            &build_id,
            out.is_json(),
            initial_backoff,
            max_backoff,
            max_consecutive_errors,
            max_non_terminal_polls,
            &mut crate::client_phases::QueueObserver::default(),
        )
        .await?;
        crate::build_flow::set_build_ok_field_for_wait(&mut done, false);
        let status = done["status"].as_str().unwrap_or("unknown");
        out.emit_or(false, &done, || {
            println!("{}", format_status_human(&build_id, &done));
        })?;
        if status == "succeeded" {
            return Ok(());
        }
        let err_detail = done["error"]
            .as_str()
            .or_else(|| done["error"]["message"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(detail) = err_detail {
            bail!("build {build_id} ended with status '{status}': {detail}");
        }
        bail!("build {build_id} ended with status '{status}'");
    }
    let ep = if build_id.is_empty() {
        format!("{active}/health")
    } else {
        format!("{active}/v1/builds/{build_id}")
    };
    let r = http.get(&ep).bearer_auth(&tok).send().await?;
    let mut v = parse_checked_json_response(r, "status").await?;
    if !build_id.is_empty() {
        normalize_status_build_json(&mut v);
    }
    out.emit_or(false, &v, || {
        println!("{}", format_status_human(&build_id, &v));
    })?;

    Ok(())
}

#[cfg(feature = "cloud-server")]
pub(crate) async fn run_slots_sub(sub: SlotsSub, _out: Output) -> Result<()> {
    let ccfg = ClientConfig::load();
    let http = xcloom_core::http_client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    match sub {
        SlotsSub::List {
            url,
            ssh,
            admin_token,
        } => {
            let (u, tok, ssh_h) = ccfg.resolve_auth(&url, &admin_token, &ssh, "", "", true)?;
            let (active, _t) = with_optional_tunnel(&u, &ssh_h)?;
            let r = http
                .get(format!("{active}/v1/admin/slots"))
                .bearer_auth(tok)
                .send()
                .await?;
            let v = parse_checked_json_response(r, "list slots").await?;
            crate::emit_json_line(serde_json::to_string_pretty(&v)?);
        }
        SlotsSub::Update {
            slot_id,
            untrusted,
            build_timeout_sec,
            max_concurrency,
            url,
            ssh,
            admin_token,
        } => {
            let slot_id = validate_remote_path_id("slot_id", &slot_id)?;
            let mut body = json!({});
            if let Some(u) = untrusted {
                body["untrusted"] = json!(u);
            }
            if let Some(t) = build_timeout_sec {
                body["build_timeout_sec"] = json!(t);
            }
            if let Some(c) = max_concurrency {
                body["max_concurrency"] = json!(c);
            }
            let conn = AdminConnArgs {
                url,
                ssh,
                admin_token,
            };
            let v = admin_request(
                reqwest::Method::PATCH,
                &conn,
                &format!("/v1/admin/slots/{slot_id}"),
                Some(body),
            )
            .await?;
            crate::emit_json_line(serde_json::to_string_pretty(&v)?);
        }
        SlotsSub::Create {
            slot_id,
            id_opt,
            name,
            concurrency,
            untrusted,
            build_timeout_sec,
            url,
            ssh,
            admin_token,
        } => {
            let eff_id = if !slot_id.trim().is_empty() {
                slot_id.trim().to_string()
            } else if !id_opt.trim().is_empty() {
                id_opt.trim().to_string()
            } else {
                bail!("pass slot ID as positional `<slot_id>` or `--id <slot_id>`");
            };
            validate_remote_path_id("slot_id", &eff_id)?;
            let (u, tok, ssh_h) = ccfg.resolve_auth(&url, &admin_token, &ssh, "", "", true)?;
            let (active, _t) = with_optional_tunnel(&u, &ssh_h)?;
            let r = http
                .post(format!("{active}/v1/admin/slots"))
                .bearer_auth(tok)
                .json(&json!({
                    "slot_id": eff_id,
                    "name": if name.is_empty() { eff_id.clone() } else { name },
                    "max_concurrency": concurrency,
                    "untrusted": untrusted,
                    "build_timeout_sec": build_timeout_sec,
                }))
                .send()
                .await?;
            let v = parse_checked_json_response(r, "create slot").await?;
            crate::emit_json_line(serde_json::to_string_pretty(&v)?);
        }
        SlotsSub::Pause {
            slot_id,
            url,
            ssh,
            admin_token,
        } => {
            let slot_id = validate_remote_path_id("slot_id", &slot_id)?;
            let (u, tok, ssh_h) = ccfg.resolve_auth(&url, &admin_token, &ssh, "", "", true)?;
            let (active, _t) = with_optional_tunnel(&u, &ssh_h)?;
            let r = http
                .patch(format!("{active}/v1/admin/slots/{slot_id}"))
                .bearer_auth(tok)
                .json(&json!({ "paused": true }))
                .send()
                .await?;
            let v = parse_checked_json_response(r, "pause slot").await?;
            crate::emit_json_line(serde_json::to_string_pretty(&v)?);
        }
        SlotsSub::Resume {
            slot_id,
            url,
            ssh,
            admin_token,
        } => {
            let slot_id = validate_remote_path_id("slot_id", &slot_id)?;
            let (u, tok, ssh_h) = ccfg.resolve_auth(&url, &admin_token, &ssh, "", "", true)?;
            let (active, _t) = with_optional_tunnel(&u, &ssh_h)?;
            let r = http
                .patch(format!("{active}/v1/admin/slots/{slot_id}"))
                .bearer_auth(tok)
                .json(&json!({ "paused": false }))
                .send()
                .await?;
            let v = parse_checked_json_response(r, "resume slot").await?;
            crate::emit_json_line(serde_json::to_string_pretty(&v)?);
        }
        SlotsSub::Revoke {
            slot_id,
            url,
            ssh,
            admin_token,
        } => {
            let slot_id = validate_remote_path_id("slot_id", &slot_id)?;
            let (u, tok, ssh_h) = ccfg.resolve_auth(&url, &admin_token, &ssh, "", "", true)?;
            let (active, _t) = with_optional_tunnel(&u, &ssh_h)?;
            let r = http
                .delete(format!("{active}/v1/admin/slots/{slot_id}"))
                .bearer_auth(tok)
                .send()
                .await?;
            let v = parse_checked_json_response(r, "revoke slot").await?;
            crate::emit_json_line(serde_json::to_string_pretty(&v)?);
        }
    }

    Ok(())
}

pub(crate) fn build_cas_serve_store_options(
    env_kv_ns: Option<&str>,
) -> xcloom_cas::CasStoreOptions {
    let kv_namespace = env_kv_ns
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_default();
    xcloom_cas::CasStoreOptions {
        kv_namespace,
        ..Default::default()
    }
}

pub(crate) async fn run_cas_serve_cmd(c: CasServeArgs) -> Result<()> {
    let CasServeArgs {
        socket_path,
        l1_dir,
        s3_endpoint,
        s3_bucket,
        s3_region,
        s3_access_key,
        s3_secret_key,
    } = c;
    let s3_cfg = if !s3_endpoint.is_empty() && !s3_bucket.is_empty() && !s3_secret_key.is_empty() {
        Some(S3Config {
            endpoint: s3_endpoint,
            region: s3_region,
            bucket: s3_bucket,
            access_key: s3_access_key,
            secret_key: s3_secret_key,
        })
    } else {
        None
    };
    let temp_out = l1_dir.join("materialized");
    let env_kv_ns = std::env::var("XCLOOM_CAS_KV_NAMESPACE").ok();
    let cas_opts = build_cas_serve_store_options(env_kv_ns.as_deref());
    let store = HybridCasStore::new_with_options(l1_dir, temp_out, s3_cfg, cas_opts)?;
    let mut srv = start_unix_cas_server(&socket_path, store)?;
    println!("{}", srv.socket_path.display());
    tokio::signal::ctrl_c().await?;
    srv.shutdown().await;

    Ok(())
}

pub(crate) struct CasGcRunResult {
    pub(crate) l1_root: PathBuf,
    pub(crate) budget: u64,
    pub(crate) l1_stats: xcloom_cas::store::CasGcStats,
    pub(crate) direct_stats: xcloom_worker::worktree_cache::DirectCasGcStats,
}

/// Error code of a collection that skipped a cache root because a build held its lock.
pub(crate) const CAS_GC_ROOTS_BUSY: &str = "cas_gc_roots_busy";

impl CasGcRunResult {
    pub(crate) fn to_json_value(&self) -> Result<Value> {
        let mut payload = serde_json::to_value(self.l1_stats)?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "direct_cas".to_string(),
                serde_json::to_value(&self.direct_stats)?,
            );
        }
        Ok(payload)
    }

    /// The document `cas-gc --json` and `xcloom_cas_gc` print: `ok: false` with
    /// [`CAS_GC_ROOTS_BUSY`] when a root was skipped.
    pub(crate) fn status_document(&self) -> Result<Value> {
        let failure = self.busy_failure();
        Ok(crate::output::json_status_document(
            self.to_json_value()?,
            failure.as_deref().map(|m| (CAS_GC_ROOTS_BUSY, m)),
        ))
    }

    /// Why the collection is incomplete: a build held the lock of some Direct-CAS roots, so
    /// nothing in them was collected.
    pub(crate) fn busy_failure(&self) -> Option<String> {
        let busy = self.direct_stats.roots_busy;
        (busy > 0).then(|| {
            format!(
                "{busy} Direct-CAS root(s) not collected: a build is using them; run cas-gc again when it finishes"
            )
        })
    }
}

pub(crate) fn resolve_cas_gc_l1_root_with(
    l1_dir: &str,
    env_local_cas_dir: Option<&str>,
) -> PathBuf {
    if !l1_dir.trim().is_empty() {
        PathBuf::from(l1_dir.trim())
    } else if let Some(env_p) = env_local_cas_dir.map(str::trim).filter(|s| !s.is_empty()) {
        PathBuf::from(env_p)
    } else {
        xcloom_core::cache_root::cache_root().join("cas-l1")
    }
}

pub(crate) fn resolve_cas_gc_l1_root(l1_dir: &str) -> PathBuf {
    let env_p = std::env::var("XCLOOM_LOCAL_CAS_DIR").ok();
    resolve_cas_gc_l1_root_with(l1_dir, env_p.as_deref())
}

pub(crate) fn resolve_cas_gc_direct_roots_with(
    l1_dir: &str,
    env_local_cas_dir: Option<&str>,
    l1_root: &Path,
) -> Vec<PathBuf> {
    let has_override = !l1_dir.trim().is_empty()
        || env_local_cas_dir
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
    if has_override {
        let base = l1_root.parent().unwrap_or(l1_root);
        xcloom_worker::worktree_cache::client_direct_cas_roots(base, None)
    } else {
        let base = xcloom_core::cache_root::cache_root();
        xcloom_worker::worktree_cache::client_direct_cas_roots(
            &base,
            xcloom_direct::default_global_direct_cas_dir().as_deref(),
        )
    }
}

pub(crate) fn execute_cas_gc_with(
    l1_dir: &str,
    env_local_cas_dir: Option<&str>,
    max_gb: f64,
    max_bytes: Option<u64>,
    max_age_days: u64,
    now: std::time::SystemTime,
) -> Result<CasGcRunResult> {
    let budget = max_bytes.unwrap_or_else(|| (max_gb.max(0.0) * 1024.0 * 1024.0 * 1024.0) as u64);
    let l1_root = resolve_cas_gc_l1_root_with(l1_dir, env_local_cas_dir);
    let direct_roots = resolve_cas_gc_direct_roots_with(l1_dir, env_local_cas_dir, &l1_root);
    let l1_stats = xcloom_cas::store::gc_l1_at(&l1_root, budget, max_age_days, now)?;
    let direct_stats =
        xcloom_worker::worktree_cache::gc_direct_cas_at(&direct_roots, budget, max_age_days, now)?;
    Ok(CasGcRunResult {
        l1_root,
        budget,
        l1_stats,
        direct_stats,
    })
}

pub(crate) fn execute_cas_gc(
    l1_dir: &str,
    max_gb: f64,
    max_bytes: Option<u64>,
    max_age_days: u64,
) -> Result<CasGcRunResult> {
    let env_p = std::env::var("XCLOOM_LOCAL_CAS_DIR").ok();
    execute_cas_gc_with(
        l1_dir,
        env_p.as_deref(),
        max_gb,
        max_bytes,
        max_age_days,
        std::time::SystemTime::now(),
    )
}

pub(crate) fn run_cas_gc_cmd(
    l1_dir: &str,
    max_gb: f64,
    max_bytes: Option<u64>,
    max_age_days: u64,
    json: bool,
    out: Output,
) -> Result<()> {
    let res = execute_cas_gc(l1_dir, max_gb, max_bytes, max_age_days)?;
    let failure = res.busy_failure();
    if out.json_with(json) {
        crate::output::emit_json_line(serde_json::to_string_pretty(&res.status_document()?)?);
    } else {
        println!(
            "xcloom cas-gc ({}): removed {} file(s), cleaned {} temp file(s), reclaimed {:.2} MB (now {:.2} MB / max {:.2} MB)",
            res.l1_root.display(),
            res.l1_stats.removed_files,
            res.l1_stats.temp_files_cleaned,
            res.l1_stats.reclaimed_bytes as f64 / 1e6,
            res.l1_stats.total_bytes_after as f64 / 1e6,
            res.budget as f64 / 1e6
        );
        println!(
            "xcloom cas-gc (direct-cas, {} root(s), {} busy): removed {} entry(ies), cleaned {} temp(s), reclaimed {:.2} MB (now {:.2} MB / max {:.2} MB)",
            res.direct_stats.roots_scanned,
            res.direct_stats.roots_busy,
            res.direct_stats.removed_entries,
            res.direct_stats.temp_entries_cleaned,
            res.direct_stats.reclaimed_bytes as f64 / 1e6,
            res.direct_stats.total_bytes_after as f64 / 1e6,
            res.budget as f64 / 1e6,
        );
    }

    if let Some(msg) = failure {
        return Err(crate::output::CliError::err(CAS_GC_ROOTS_BUSY, msg));
    }
    Ok(())
}

pub(crate) async fn run_cas_sub(sub: CasSub, out: Output) -> Result<()> {
    let as_json = out.is_json();
    match sub {
        CasSub::Serve(serve_args) => {
            let DirectCasServeArgs {
                listen,
                storage_dir,
                tokens,
                read_only_tokens,
                token_file,
                tokens_json,
                default_namespace,
                max_gb,
                max_bytes,
                max_age_days,
                allow_unauthenticated_loopback,
                metrics_require_auth,
                ready_file,
                json: sub_json,
            } = *serve_args;
            let emit_json = as_json || sub_json;
            let listen_addr: std::net::SocketAddr = listen.trim().parse().with_context(|| {
                format!("invalid --listen address '{listen}' (expected host:port)")
            })?;

            let mut auth_tokens: Vec<xcloom_cas::CasAuthToken> = Vec::new();
            for t in tokens {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    auth_tokens.push(xcloom_cas::CasAuthToken::read_write(trimmed));
                }
            }
            for t in read_only_tokens {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    auth_tokens.push(xcloom_cas::CasAuthToken::read_only_token(trimmed));
                }
            }
            if let Some(ref tf) = token_file {
                let raw = fs::read_to_string(tf)
                    .with_context(|| format!("reading --token-file {}", tf.display()))?;
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    auth_tokens.push(xcloom_cas::CasAuthToken::read_write(trimmed));
                }
            }
            if let Some(ref tj) = tokens_json {
                let raw = fs::read_to_string(tj)
                    .with_context(|| format!("reading --tokens-json {}", tj.display()))?;
                let parsed: Vec<xcloom_cas::CasAuthToken> = serde_json::from_str(&raw)
                    .with_context(|| format!("parsing --tokens-json {}", tj.display()))?;
                auth_tokens.extend(parsed);
            }
            if auth_tokens.is_empty()
                && !allow_unauthenticated_loopback
                && let Ok(env_tok) = std::env::var("XCLOOM_REMOTE_CAS_TOKEN")
            {
                let trimmed = env_tok.trim();
                if !trimmed.is_empty() {
                    auth_tokens.push(xcloom_cas::CasAuthToken::read_write(trimmed));
                }
            }

            let quota_bytes = max_bytes.unwrap_or(if max_gb <= 0.0 {
                0
            } else {
                (max_gb * 1024.0 * 1024.0 * 1024.0) as u64
            });
            let mut cfg =
                xcloom_cas::DirectCasHttpServerConfig::new(storage_dir.clone(), listen_addr);
            cfg.tokens = auth_tokens;
            cfg.default_namespace = default_namespace.clone();
            cfg.max_bytes = quota_bytes;
            cfg.max_age_secs = max_age_days.saturating_mul(86_400);
            cfg.allow_unauthenticated_loopback = allow_unauthenticated_loopback;
            cfg.metrics_require_auth = metrics_require_auth;

            let mut srv = xcloom_cas::start_direct_cas_http_server(cfg).await?;
            let startup_payload = json!({
                "ok": true,
                "service": "xcloom-cas",
                "base_url": srv.base_url,
                "listen_addr": srv.listen_addr.to_string(),
                "storage_dir": storage_dir,
                "default_namespace": default_namespace,
                "max_bytes": quota_bytes,
                "pid": std::process::id(),
            });
            if let Some(ref rf) = ready_file {
                if let Some(parent) = rf.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                let tmp = rf.with_extension(format!("tmp.{}", std::process::id()));
                fs::write(&tmp, serde_json::to_vec_pretty(&startup_payload)?)?;
                fs::rename(&tmp, rf)?;
            }
            if emit_json {
                out.emit_json(&startup_payload)?;
            } else {
                println!(
                    "xcloom cas serve: listening on {} (storage={}, quota_bytes={})",
                    srv.base_url,
                    storage_dir.display(),
                    quota_bytes
                );
            }
            let _ = std::io::Write::flush(&mut std::io::stdout());

            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            srv.shutdown().await;
        }
        CasSub::SyncDirect(sync_args) => {
            let DirectCasSyncArgs {
                cas_dir,
                remote_cas,
                push,
                pull,
                scope,
                token,
                namespace,
                read_only,
                json: sub_json,
            } = *sync_args;
            let emit_json = as_json || sub_json;
            let url = remote_cas
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                std::env::var("XCLOOM_REMOTE_CAS_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "`xcloom cas sync-direct` requires `--remote-cas <url>` or XCLOOM_REMOTE_CAS_URL"
                )
            })?;
            if push && read_only {
                bail!("`xcloom cas sync-direct`: refusing `--push` together with `--read-only`");
            }
            let do_pull = pull || (!push && scope.is_some());
            let do_push = push || (!pull && !read_only);
            if do_pull && scope.is_none() {
                bail!("`xcloom cas sync-direct --pull` requires `--scope <64-hex-sha256>`");
            }
            if let Some(ref sk) = scope
                && !xcloom_cas::is_valid_direct_cas_scope_key(sk)
            {
                bail!("invalid `--scope` key '{sk}': expected 64 lowercase hex characters");
            }
            let bearer = token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    std::env::var("XCLOOM_REMOTE_CAS_TOKEN")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| {
                    std::env::var("XCLOOM_TOKEN")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });
            let eff_namespace = namespace
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    std::env::var("XCLOOM_REMOTE_CAS_NAMESPACE")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });
            let mut cfg = xcloom_cas::DirectRemoteCasConfig::new(&url);
            cfg.bearer_token = bearer;
            cfg.namespace = eff_namespace.clone();
            cfg.read_only = read_only;
            let client = xcloom_cas::DirectRemoteCasClient::new(cfg)?;

            let mut pull_stats = xcloom_cas::DirectCasSyncStats::default();
            let mut prior = BTreeMap::new();
            if do_pull {
                let sk = scope.clone().unwrap_or_default();
                let (ps, entries) = client.prefetch_scopes(&[sk], &cas_dir, None).await?;
                pull_stats = ps;
                prior = entries;
            }
            let mut push_stats = xcloom_cas::DirectCasSyncStats::default();
            if do_push {
                push_stats = client
                    .push_after_build(&cas_dir, None, None, scope.as_deref(), None, &prior)
                    .await?;
            }
            let payload = json!({
                "ok": true,
                "cas_dir": cas_dir,
                "remote_cas": client.base_url(),
                "namespace": eff_namespace,
                "scope": scope,
                "read_only": read_only,
                "remote_cas_pulled": pull_stats.remote_cas_pulled,
                "remote_cas_pull_ms": pull_stats.remote_cas_pull_ms,
                "remote_cas_pushed": push_stats.remote_cas_pushed,
                "remote_cas_push_ms": push_stats.remote_cas_push_ms,
                "manifest_entries": push_stats.manifest_entries.max(pull_stats.manifest_entries),
                "skipped_local": pull_stats.skipped_local,
            });
            if emit_json {
                out.emit_json(&payload)?;
            } else {
                println!(
                    "xcloom cas sync-direct ({}): pulled {} ({} ms), pushed {} ({} ms)",
                    client.base_url(),
                    pull_stats.remote_cas_pulled,
                    pull_stats.remote_cas_pull_ms,
                    push_stats.remote_cas_pushed,
                    push_stats.remote_cas_push_ms
                );
            }
        }
    }
    Ok(())
}

/// Run the control plane in-process (`xcloom server` without a subcommand). Only CLI builds with
/// `embedded-server` link the server; the release `xcloom` binary points at `xcloom-server`.
#[cfg(feature = "embedded-server")]
pub(crate) async fn run_server_cmd(
    host: Option<String>,
    port: Option<u16>,
    static_dir: Option<PathBuf>,
) -> Result<()> {
    xcloom_server::entry::serve(host.as_deref(), port, static_dir).await
}

#[cfg(all(feature = "cloud-server", not(feature = "embedded-server")))]
pub(crate) async fn run_server_cmd(
    _host: Option<String>,
    _port: Option<u16>,
    _static_dir: Option<PathBuf>,
) -> Result<()> {
    bail!(
        "this xcloom binary does not include the control-plane server; run `xcloom-server` with the same flags and environment (build it with `cargo build --release -p xcloom-server --bin xcloom-server`), or build xcloom with `--features embedded-server`. `xcloom server workers|tokens|users|keys` work against a remote server without it"
    )
}

/// Send one admin request and return its JSON body, failing on non-2xx with the server detail.
#[cfg(feature = "cloud-server")]
pub(crate) async fn admin_request(
    method: reqwest::Method,
    conn: &AdminConnArgs,
    path: &str,
    body: Option<Value>,
) -> Result<Value> {
    let ccfg = ClientConfig::load();
    let (u, tok, ssh_h) =
        ccfg.resolve_auth(&conn.url, &conn.admin_token, &conn.ssh, "", "", true)?;
    let (active, _t) = with_optional_tunnel(&u, &ssh_h)?;
    let http = xcloom_core::http_client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut rb = http
        .request(method, format!("{active}{path}"))
        .bearer_auth(tok);
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    let r = rb.send().await?;
    let st = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    if !st.is_success() {
        bail!(
            "HTTP {st} {path}: {}",
            v.get("detail").cloned().unwrap_or(v.clone())
        );
    }
    Ok(v)
}

#[cfg(feature = "cloud-server")]
pub(crate) async fn run_workers_sub(sub: WorkersSub, out: Output) -> Result<()> {
    let v = match sub {
        WorkersSub::Add {
            worker_id,
            role,
            trusted_slots,
            can_sign,
            accept_untrusted,
            ephemeral_vm,
            mint_flavors,
            mint_tasks,
            conn,
        } => {
            validate_remote_path_id("worker_id", &worker_id)?;
            WorkerRole::parse(&role)?;
            let mut body = json!({
                "worker_id": worker_id,
                "role": role,
                "trusted_slots": trusted_slots,
                "can_sign": can_sign,
                "accept_untrusted": accept_untrusted,
                "ephemeral_vm": ephemeral_vm,
            });
            if !mint_flavors.is_empty() || !mint_tasks.is_empty() {
                body["mint_flavors"] = json!(mint_flavors);
                body["mint_tasks"] = json!(mint_tasks);
            }
            admin_request(
                reqwest::Method::POST,
                &conn,
                "/v1/admin/workers",
                Some(body),
            )
            .await?
        }
        WorkersSub::List { conn } => {
            admin_request(reqwest::Method::GET, &conn, "/v1/admin/workers", None).await?
        }
        WorkersSub::Update {
            worker_id,
            role,
            trusted_slots,
            can_sign,
            accept_untrusted,
            ephemeral_vm,
            mint_flavors,
            mint_tasks,
            conn,
        } => {
            let worker_id = validate_remote_path_id("worker_id", &worker_id)?;
            let mut body = json!({});
            if let Some(r) = role {
                WorkerRole::parse(&r)?;
                body["role"] = json!(r);
            }
            if let Some(s) = trusted_slots {
                body["trusted_slots"] = json!(s);
            }
            if let Some(c) = can_sign {
                body["can_sign"] = json!(c);
            }
            if let Some(a) = accept_untrusted {
                body["accept_untrusted"] = json!(a);
            }
            if let Some(e) = ephemeral_vm {
                body["ephemeral_vm"] = json!(e);
            }
            let clean = |v: Vec<String>| -> Vec<String> {
                v.into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            };
            if let Some(f) = mint_flavors {
                body["mint_flavors"] = json!(clean(f));
            }
            if let Some(t) = mint_tasks {
                body["mint_tasks"] = json!(clean(t));
            }
            admin_request(
                reqwest::Method::PATCH,
                &conn,
                &format!("/v1/admin/workers/{worker_id}"),
                Some(body),
            )
            .await?
        }
        WorkersSub::Rotate { worker_id, conn } => {
            let worker_id = validate_remote_path_id("worker_id", &worker_id)?;
            admin_request(
                reqwest::Method::POST,
                &conn,
                &format!("/v1/admin/workers/{worker_id}/rotate"),
                Some(json!({})),
            )
            .await?
        }
        WorkersSub::Revoke { worker_id, conn } => {
            let worker_id = validate_remote_path_id("worker_id", &worker_id)?;
            admin_request(
                reqwest::Method::DELETE,
                &conn,
                &format!("/v1/admin/workers/{worker_id}"),
                None,
            )
            .await?
        }
    };
    out.emit_json(&v)?;
    Ok(())
}

#[cfg(feature = "cloud-server")]
pub(crate) async fn run_tokens_sub(sub: TokensSub, out: Output) -> Result<()> {
    let v = match sub {
        TokensSub::Create {
            name,
            slot,
            scopes,
            expires_in_days,
            conn,
        } => {
            let slot_id = validate_remote_path_id("slot_id", slot.trim())?;
            let clean_name = name.trim();
            if clean_name.is_empty() {
                bail!("token name must not be empty");
            }
            let clean_scopes: Vec<String> = scopes
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut body = json!({
                "name": clean_name,
                "slot_id": slot_id,
            });
            if !clean_scopes.is_empty() {
                body["scopes"] = json!(clean_scopes);
            }
            if let Some(days) = expires_in_days {
                body["expires_in_days"] = json!(days);
            }
            admin_request(reqwest::Method::POST, &conn, "/v1/tokens", Some(body)).await?
        }
        TokensSub::List { slot, conn } => {
            let slot_id = validate_remote_path_id("slot_id", slot.trim())?;
            admin_request(
                reqwest::Method::GET,
                &conn,
                &format!("/v1/tokens?slot_id={slot_id}"),
                None,
            )
            .await?
        }
        TokensSub::Revoke { token_id, conn } => {
            let token_id = validate_remote_path_id("token_id", token_id.trim())?;
            admin_request(
                reqwest::Method::DELETE,
                &conn,
                &format!("/v1/tokens/{token_id}"),
                None,
            )
            .await?
        }
    };
    out.emit_json(&v)?;
    Ok(())
}

#[cfg(feature = "cloud-server")]
pub(crate) async fn run_users_sub(sub: UsersSub, out: Output) -> Result<()> {
    let v = match sub {
        UsersSub::ResetPasskeys { slot_id, conn } => {
            let slot_id = validate_remote_path_id("slot_id", slot_id.trim())?;
            admin_request(
                reqwest::Method::DELETE,
                &conn,
                &format!("/v1/admin/users/{slot_id}/passkeys"),
                None,
            )
            .await?
        }
    };
    out.emit_json(&v)?;
    Ok(())
}

/// `server keys rotate-reencrypt --state-dir`: rewrite the local database in-process.
#[cfg(feature = "embedded-server")]
fn rotate_reencrypt_offline(dir: PathBuf, out: Output) -> Result<()> {
    let report = xcloom_server::entry::rotate_reencrypt_offline(dir)?;
    if report.failed > 0 {
        let msg = format!(
            "key rotate-reencrypt finished with {} failed row(s) (rotated={}, already_current={})",
            report.failed, report.rotated, report.already_current
        );
        crate::output::emit_json_report(&report, Some(("runtime_error", &msg)))?;
        bail!("{msg}");
    }
    out.emit_json(&report)
}

#[cfg(all(feature = "cloud-server", not(feature = "embedded-server")))]
fn rotate_reencrypt_offline(dir: PathBuf, _out: Output) -> Result<()> {
    bail!(
        "offline --state-dir rotation needs the control-plane server, which this xcloom binary does not include; run `xcloom-server keys rotate-reencrypt --state-dir {}` on the server host, or drop --state-dir and pass --url/--admin-token to rotate through the running server",
        dir.display()
    )
}

/// `server doctor --db <copy>`: run read-only migration and auth preflight checks in-process.
#[cfg(feature = "embedded-server")]
pub(crate) fn run_doctor_sub(
    db: PathBuf,
    data_key_env: Option<String>,
    record_receipt: Option<PathBuf>,
    out: Output,
) -> Result<()> {
    let report =
        xcloom_server::entry::doctor_check(db, data_key_env.as_deref(), record_receipt.as_deref())?;
    if out.is_json() {
        out.emit_json(&report)?;
    } else {
        print!("{}", xcloom_server::doctor::render_text(&report));
    }
    if !report.ok {
        bail!("server doctor reported {} failure(s)", report.failures);
    }
    Ok(())
}

#[cfg(all(feature = "cloud-server", not(feature = "embedded-server")))]
pub(crate) fn run_doctor_sub(
    _db: PathBuf,
    _data_key_env: Option<String>,
    _record_receipt: Option<PathBuf>,
    _out: Output,
) -> Result<()> {
    bail!(
        "server doctor needs the control-plane server, which this xcloom binary does not include; run `xcloom-server doctor --db <copy>` (build it with `cargo build --release -p xcloom-server --bin xcloom-server`), or build xcloom with `--features embedded-server`"
    )
}

#[cfg(feature = "cloud-server")]
pub(crate) async fn run_keys_sub(sub: KeysSub, out: Output) -> Result<()> {
    match sub {
        KeysSub::RotateReencrypt { state_dir, conn } => {
            if let Some(dir) = state_dir {
                return rotate_reencrypt_offline(dir, out);
            }
            let v = admin_request(
                reqwest::Method::POST,
                &conn,
                "/v1/admin/keys/rotate-reencrypt",
                None,
            )
            .await?;
            let failed = v.get("failed").and_then(Value::as_u64).unwrap_or(0);
            if failed > 0 {
                let msg = format!("key rotate-reencrypt reported {failed} failed row(s)");
                crate::output::emit_json_report(&v, Some(("runtime_error", &msg)))?;
                bail!("{msg}");
            }
            out.emit_json(&v)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_remote_path_id_accepts_safe_ids_and_rejects_traversal() {
        for good in [
            "vx_20261121120000_a1b2c3d4",
            "prod-slot-1",
            "mac-studio.local_01",
            "a",
        ] {
            assert_eq!(validate_remote_path_id("build_id", good).unwrap(), good);
        }

        for bad in [
            "",
            ".",
            "..",
            "../admin/tokens",
            "..%2fadmin%2ftokens",
            "foo..bar",
            "a/b",
            "a\\b",
            "id?admin=1",
            "id#frag",
            "id%20space",
            "id with space",
            " id",
            "id\n",
        ] {
            let err = validate_remote_path_id("build_id", bad).unwrap_err();
            assert!(
                err.to_string().contains("invalid build_id"),
                "expected rejection for '{bad}', got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn status_cmd_rejects_path_traversal_and_propagates_http_errors_and_formats_human() {
        use axum::http::StatusCode;
        use axum::routing::get;
        use axum::{Json, Router};

        let err_status = run_status_cmd(
            "../admin/tokens".into(),
            false,
            false,
            String::new(),
            false,
            None,
            String::new(),
            "http://127.0.0.1:1".into(),
            "tok".into(),
            String::new(),
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_status.to_string().contains("invalid build_id"),
            "{err_status}"
        );

        let err_watch_no_id = run_status_cmd(
            String::new(),
            true,
            false,
            String::new(),
            false,
            None,
            String::new(),
            "http://127.0.0.1:1".into(),
            "tok".into(),
            String::new(),
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_watch_no_id
                .to_string()
                .contains("--watch requires a build id"),
            "{err_watch_no_id}"
        );

        let router = Router::new()
            .route(
                "/v1/builds/b_401",
                get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "detail": "invalid bearer token" })),
                    )
                }),
            )
            .route(
                "/v1/builds/b_404",
                get(|| async {
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "detail": "build not found" })),
                    )
                }),
            )
            .route(
                "/v1/builds/b_ok",
                get(|| async {
                    Json(json!({
                        "build_id": "b_ok",
                        "repo_id": "acme-ios",
                        "scheme": "AcmeApp",
                        "mode": "build",
                        "worker_id": "mac-studio-1",
                        "status": "succeeded",
                        "total_seconds": 4.5,
                        "mac_seconds": 2.1,
                        "cache_hits": 18,
                        "cache_misses": 2,
                        "pr_url": "https://github.com/acme/ios/pull/42",
                        "check_run_url": "https://github.com/acme/ios/runs/999"
                    }))
                }),
            )
            .route(
                "/health",
                get(|| async {
                    Json(json!({
                        "ok": true,
                        "workers_online": 3,
                        "queued": 1,
                        "running": 2,
                        "version": "1.2.3"
                    }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let err_401 = run_status_cmd(
            "b_401".into(),
            false,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base.clone(),
            "bad_tok".into(),
            String::new(),
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_401.to_string().contains("401")
                && err_401.to_string().contains("invalid bearer token"),
            "{err_401}"
        );

        let err_404 = run_status_cmd(
            "b_404".into(),
            false,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base.clone(),
            "tok".into(),
            String::new(),
            Output::new(false),
        )
        .await
        .unwrap_err();
        assert!(
            err_404.to_string().contains("404") && err_404.to_string().contains("build not found"),
            "{err_404}"
        );

        run_status_cmd(
            "b_ok".into(),
            false,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base.clone(),
            "tok".into(),
            String::new(),
            Output::new(true),
        )
        .await
        .unwrap();

        run_status_cmd(
            String::new(),
            false,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base,
            "tok".into(),
            String::new(),
            Output::new(false),
        )
        .await
        .unwrap();

        let health_human = format_status_human(
            "",
            &json!({ "ok": true, "workers_online": 3, "queued": 1, "running": 2, "version": "1.2.3" }),
        );
        assert!(health_human.contains("workers_online=3"));
        assert!(health_human.contains("queued=1"));
        assert!(health_human.contains("running=2"));
        // A current server sends no worker count on public `/health`: none is printed.
        let aggregate = format_status_human(
            "",
            &json!({ "ok": true, "queued": 4, "running": 1, "engine": "xcloom-rust-v3" }),
        );
        assert!(!aggregate.contains("workers_online"), "{aggregate}");
        assert!(aggregate.contains("queued=4") && aggregate.contains("running=1"));

        let build_human = format_status_human(
            "b_fail",
            &json!({
                "build_id": "b_fail",
                "repo_id": "demo-ios",
                "scheme": "DemoApp",
                "status": "failed",
                "mode": "build",
                "worker_id": "mac-1",
                "total_seconds": 3.4,
                "mac_seconds": 2.1,
                "cache_hits": 16,
                "cache_misses": 4,
                "pr_url": "https://github.com/acme/demo/pull/42",
                "check_run_url": "https://github.com/acme/demo/runs/777",
                "error": "swiftc exited 1",
                "diagnostics": [
                    { "severity": "error", "file": "App/Main.swift", "line": 42, "message": "cannot find 'foo' in scope" }
                ],
                "phases": [
                    { "key": "source_sync", "label": "Source sync", "seconds": 0.4, "status": "done" },
                    { "key": "compile", "label": "Compile & link", "seconds": 2.1, "status": "failed", "metered": true }
                ]
            }),
        );
        assert!(
            build_human.contains("Build b_fail (FAILED)"),
            "{build_human}"
        );
        assert!(build_human.contains("repo: demo-ios"), "{build_human}");
        assert!(build_human.contains("scheme: DemoApp"), "{build_human}");
        assert!(
            build_human.contains("mac: 2.10s (metered)"),
            "{build_human}"
        );
        assert!(
            build_human.contains("Compile & link 2.10s (metered) [failed]"),
            "{build_human}"
        );
        assert!(
            build_human.contains("cache: 16/20 (80.0% hit)"),
            "{build_human}"
        );
        assert!(
            build_human.contains("PR: https://github.com/acme/demo/pull/42"),
            "{build_human}"
        );
        assert!(
            build_human.contains("Check Run: https://github.com/acme/demo/runs/777"),
            "{build_human}"
        );
        assert!(
            build_human.contains("error: swiftc exited 1"),
            "{build_human}"
        );
        assert!(
            build_human.contains("[error] App/Main.swift:42: cannot find 'foo' in scope"),
            "{build_human}"
        );

        let queued_human = format_status_human(
            "b_q",
            &json!({
                "build_id": "b_q",
                "status": "queued",
                "mode": "build",
                "queue_info": {
                    "position": 2,
                    "total_queued": 5,
                    "reason_detail": "Waiting for worker",
                    "estimated_wait_seconds": 14.0
                }
            }),
        );
        assert!(
            queued_human.contains("Build b_q (QUEUED)"),
            "{queued_human}"
        );
        assert!(
            queued_human.contains("queue: #2/5 - Waiting for worker (ETA ~14s)"),
            "{queued_human}"
        );

        let running_human = format_status_human(
            "b_run",
            &json!({
                "build_id": "b_run",
                "status": "running",
                "current_phase": "compile",
                "phases": [
                    { "key": "compile", "label": "Compile & link", "seconds": 1.5, "status": "running", "metered": true }
                ]
            }),
        );
        assert!(
            running_human.contains("active phase: Compile & link"),
            "{running_human}"
        );

        let mut raw_build_json = json!({
            "build_id": "b_ok",
            "status": "succeeded",
            "pr_url": "https://github.com/acme/ios/pull/42",
            "check_run_url": "https://github.com/acme/ios/runs/999"
        });
        normalize_status_build_json(&mut raw_build_json);
        assert_eq!(raw_build_json["ok"], json!(true));
        assert_eq!(
            raw_build_json["pr_url"],
            json!("https://github.com/acme/ios/pull/42")
        );
        assert_eq!(
            raw_build_json["check_run_url"],
            json!("https://github.com/acme/ios/runs/999")
        );

        use clap::Parser;
        assert!(crate::Cli::try_parse_from(["xcloom", "status", "b_1", "--watch"]).is_ok());
        assert!(crate::Cli::try_parse_from([
            "xcloom",
            "status",
            "b_1",
            "--watch",
            "--context",
            "staging"
        ])
        .is_ok());
        assert!(
            crate::Cli::try_parse_from(["xcloom", "status", "b_1", "--watch", "--cancel"]).is_err()
        );
        assert!(
            crate::Cli::try_parse_from(["xcloom", "status", "b_1", "--watch", "--retry"]).is_err()
        );

        srv.abort();
    }

    #[tokio::test]
    async fn status_watch_streams_sse_resumes_with_last_event_id_and_sets_exit_status() {
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::sse::{Event, Sse};
        use axum::routing::get;
        use axum::{Json, Router};
        use std::convert::Infallible;
        use std::sync::{Arc, Mutex};

        let seen_ids: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_ids_route = seen_ids.clone();
        let router = Router::new()
            .route(
                "/v1/builds/b_watch_ok/stream",
                get(move |headers: HeaderMap| {
                    let seen_ids = seen_ids_route.clone();
                    async move {
                        let last_id = headers
                            .get("last-event-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let n = {
                            let mut g = seen_ids.lock().unwrap();
                            g.push(last_id.clone());
                            g.len()
                        };
                        if n == 1 {
                            let events: Vec<Result<Event, Infallible>> = vec![
                                Ok(Event::default().id("10").event("status").data(
                                    json!({ "status": "running", "current_phase": "compile" })
                                        .to_string(),
                                )),
                                Ok(Event::default()
                                    .id("28")
                                    .event("log")
                                    .data(json!({ "line": "compiling App.swift" }).to_string())),
                            ];
                            Sse::new(futures_util::stream::iter(events))
                        } else {
                            let events: Vec<Result<Event, Infallible>> = vec![
                                Ok(Event::default()
                                    .id("64")
                                    .event("log")
                                    .data(json!({ "line": "linking App" }).to_string())),
                                Ok(Event::default().id("64").event("done").data(
                                    json!({
                                        "build_id": "b_watch_ok",
                                        "status": "succeeded",
                                        "total_seconds": 3.1,
                                        "mac_seconds": 1.8
                                    })
                                    .to_string(),
                                )),
                            ];
                            Sse::new(futures_util::stream::iter(events))
                        }
                    }
                }),
            )
            .route(
                "/v1/builds/b_watch_ok",
                get(|| async { Json(json!({ "build_id": "b_watch_ok", "status": "running" })) }),
            )
            .route(
                "/v1/builds/b_watch_fail/stream",
                get(|| async {
                    let events: Vec<Result<Event, Infallible>> =
                        vec![Ok(Event::default().id("99").event("done").data(
                            json!({
                                "build_id": "b_watch_fail",
                                "status": "failed",
                                "error": "linker exited 1"
                            })
                            .to_string(),
                        ))];
                    Sse::new(futures_util::stream::iter(events))
                }),
            )
            .route(
                "/v1/builds/b_watch_cancel/stream",
                get(|| async {
                    let events: Vec<Result<Event, Infallible>> =
                        vec![Ok(Event::default().id("101").event("done").data(
                            json!({
                                "build_id": "b_watch_cancel",
                                "status": "canceled",
                                "error": "canceled by user"
                            })
                            .to_string(),
                        ))];
                    Sse::new(futures_util::stream::iter(events))
                }),
            )
            .route(
                "/v1/builds/b_watch_eof/stream",
                get(|| async {
                    let events: Vec<Result<Event, Infallible>> = vec![Ok(Event::default()
                        .id("5")
                        .event("log")
                        .data(json!({ "line": "partial log" }).to_string()))];
                    Sse::new(futures_util::stream::iter(events))
                }),
            )
            .route(
                "/v1/builds/b_watch_eof",
                get(|| async { (StatusCode::NOT_FOUND, Json(json!({ "detail": "gone" }))) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. Succeeded after mid-stream drop + Last-Event-ID reconnect returns Ok(()).
        run_status_cmd_with_policy(
            "b_watch_ok".into(),
            true,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base.clone(),
            "mock_tok_1".into(),
            String::new(),
            Output::new(true),
            Duration::from_millis(10),
            Duration::from_millis(20),
            3,
            Some(5),
        )
        .await
        .expect("status --watch must return Ok on succeeded build after SSE resume");
        assert_eq!(
            *seen_ids.lock().unwrap(),
            vec![None, Some("28".to_string())],
            "reconnect must send Last-Event-ID: 28"
        );

        // 2. Failed build returns Err(...) for non-zero exit.
        let fail_err = run_status_cmd_with_policy(
            "b_watch_fail".into(),
            true,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base.clone(),
            "mock_tok_1".into(),
            String::new(),
            Output::new(true),
            Duration::from_millis(10),
            Duration::from_millis(20),
            3,
            Some(5),
        )
        .await
        .expect_err("status --watch must fail non-zero on failed build");
        assert!(
            fail_err.to_string().contains("failed")
                && fail_err.to_string().contains("linker exited 1"),
            "{fail_err}"
        );

        // 2b. Canceled build also returns Err(...) for non-zero exit.
        let cancel_err = run_status_cmd_with_policy(
            "b_watch_cancel".into(),
            true,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base.clone(),
            "mock_tok_1".into(),
            String::new(),
            Output::new(true),
            Duration::from_millis(10),
            Duration::from_millis(20),
            3,
            Some(5),
        )
        .await
        .expect_err("status --watch must fail non-zero on canceled build");
        assert!(cancel_err.to_string().contains("canceled"), "{cancel_err}");

        // 3. Stream ending without `done` (and no terminal build available) returns Err(...).
        let eof_err = run_status_cmd_with_policy(
            "b_watch_eof".into(),
            true,
            false,
            String::new(),
            false,
            None,
            String::new(),
            base,
            "mock_tok_1".into(),
            String::new(),
            Output::new(true),
            Duration::from_millis(10),
            Duration::from_millis(20),
            2,
            Some(2),
        )
        .await
        .expect_err("status --watch must fail when stream ends without done");
        assert!(eof_err.to_string().contains("404"), "{eof_err}");

        srv.abort();
    }

    #[test]
    fn login_config_update_resets_stale_ssh_url_admin_token_and_slots() {
        // 1. --url without --ssh clears stale ssh_host, admin_token, and slots.
        let mut cfg = ClientConfig {
            url: "http://127.0.0.1:1924".into(),
            ssh_host: "mac-studio".into(),
            token: "old_tok".into(),
            admin_token: "old_adm".into(),
            slots: BTreeMap::from([("old_slot".into(), "old_slot_tok".into())]),
            ..Default::default()
        };
        apply_login_config_update(
            &mut cfg,
            "https://cloud.example.com/",
            "",
            "",
            "new_tok",
            "",
        );
        assert_eq!(cfg.url, "https://cloud.example.com");
        assert!(cfg.ssh_host.is_empty(), "ssh_host must be cleared");
        assert_eq!(cfg.token, "new_tok");
        assert!(
            cfg.admin_token.is_empty(),
            "stale admin_token must be cleared"
        );
        assert!(cfg.slots.is_empty(), "stale slots must be cleared");

        // 2. --ssh without --url resets URL to http://127.0.0.1:1924 even if HTTPS URL was saved,
        //    and keeps ONLY the newly supplied --slot.
        cfg.admin_token = "cloud_adm".into();
        cfg.slots.insert("cloud_slot".into(), "cloud_s_tok".into());
        apply_login_config_update(&mut cfg, "", "build-mac", "local_slot", "local_s_tok", "");
        assert_eq!(cfg.url, "http://127.0.0.1:1924");
        assert_eq!(cfg.ssh_host, "build-mac");
        assert!(cfg.admin_token.is_empty());
        assert!(cfg.token.is_empty());
        assert_eq!(
            cfg.slots,
            BTreeMap::from([("local_slot".into(), "local_s_tok".into())])
        );

        // 3. Re-authenticating against the SAME endpoint preserves other slots and admin_token.
        apply_login_config_update(&mut cfg, "", "build-mac", "", "", "new_adm");
        apply_login_config_update(&mut cfg, "", "build-mac", "second_slot", "second_tok", "");
        assert_eq!(cfg.admin_token, "new_adm");
        assert_eq!(cfg.slots.len(), 2);
        assert_eq!(cfg.slots["local_slot"], "local_s_tok");
        assert_eq!(cfg.slots["second_slot"], "second_tok");
    }

    #[test]
    fn token_login_without_url_uses_cloud_url_chain_and_writes_both_configs() {
        let mut env = xcloom_test_support::EnvGuard::cleared(&[
            "XCLOOM_CONFIG",
            "VELOX_CONFIG",
            "XCLOOM_CLOUD_CONFIG",
            "XCLOOM_CLOUD_URL",
            "XCLOOM_URL",
        ]);
        let td = tempfile::tempdir().unwrap();
        let cfg_path = td.path().join("config.json");
        let cloud_path = td.path().join("cloud.json");
        env.set("XCLOOM_CONFIG", &cfg_path)
            .set("XCLOOM_CLOUD_CONFIG", &cloud_path);

        let read = |p: &Path| -> Value { serde_json::from_slice(&fs::read(p).unwrap()).unwrap() };
        let login = |tok: &str| {
            run_login_cmd(
                String::new(),
                String::new(),
                String::new(),
                tok.into(),
                String::new(),
                Output::new(true),
            )
            .unwrap()
        };

        // 1. No flag, no env, no saved endpoint: the production Cloud URL.
        login("tok_default");
        let default_url = crate::cloud_cli::DEFAULT_CLOUD_API_URL;
        assert_eq!(read(&cfg_path)["url"], default_url);
        assert_eq!(read(&cfg_path)["token"], "tok_default");
        assert_eq!(read(&cloud_path)["url"], default_url);
        assert_eq!(read(&cloud_path)["token"], "tok_default");

        // 2. XCLOOM_CLOUD_URL wins over XCLOOM_URL when nothing is saved yet.
        fs::remove_file(&cfg_path).unwrap();
        fs::remove_file(&cloud_path).unwrap();
        env.set("XCLOOM_URL", "https://second.example.com")
            .set("XCLOOM_CLOUD_URL", "https://first.example.com/");
        login("tok_env");
        assert_eq!(read(&cfg_path)["url"], "https://first.example.com");
        assert_eq!(read(&cloud_path)["url"], "https://first.example.com");

        // 3. A saved endpoint is kept: `--token` alone only rotates the token.
        login("tok_rotated");
        assert_eq!(read(&cfg_path)["url"], "https://first.example.com");
        assert_eq!(read(&cfg_path)["token"], "tok_rotated");
    }

    #[cfg(feature = "cloud-server")]
    #[tokio::test]
    async fn cluster_cli_rejects_path_traversal_ids_before_http_calls() {
        let err_slot = run_slots_sub(
            SlotsSub::Revoke {
                slot_id: "../admin/tokens".into(),
                url: "http://127.0.0.1:1".into(),
                ssh: String::new(),
                admin_token: "adm".into(),
            },
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_slot.to_string().contains("invalid slot_id"),
            "{err_slot}"
        );

        let err_worker = run_workers_sub(
            WorkersSub::Rotate {
                worker_id: "../admin/tokens".into(),
                conn: AdminConnArgs {
                    url: "http://127.0.0.1:1".into(),
                    ssh: String::new(),
                    admin_token: "adm".into(),
                },
            },
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_worker.to_string().contains("invalid worker_id"),
            "{err_worker}"
        );

        let err_token_slot = run_tokens_sub(
            TokensSub::List {
                slot: "../admin/tokens".into(),
                conn: AdminConnArgs {
                    url: "http://127.0.0.1:1".into(),
                    ssh: String::new(),
                    admin_token: "adm".into(),
                },
            },
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_token_slot.to_string().contains("invalid slot_id"),
            "{err_token_slot}"
        );

        let err_token_id = run_tokens_sub(
            TokensSub::Revoke {
                token_id: "../admin/tokens".into(),
                conn: AdminConnArgs {
                    url: "http://127.0.0.1:1".into(),
                    ssh: String::new(),
                    admin_token: "adm".into(),
                },
            },
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_token_id.to_string().contains("invalid token_id"),
            "{err_token_id}"
        );

        let err_user_slot = run_users_sub(
            UsersSub::ResetPasskeys {
                slot_id: "../admin/tokens".into(),
                conn: AdminConnArgs {
                    url: "http://127.0.0.1:1".into(),
                    ssh: String::new(),
                    admin_token: "adm".into(),
                },
            },
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert!(
            err_user_slot.to_string().contains("invalid slot_id"),
            "{err_user_slot}"
        );
    }

    #[cfg(feature = "cloud-server")]
    #[test]
    fn server_users_reset_passkeys_subcommand_parses_cleanly() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "xcloom",
            "server",
            "users",
            "reset-passkeys",
            "alice-slot",
            "--url",
            "http://127.0.0.1:1924",
            "--admin-token",
            "adm_tok_test",
        ])
        .expect("parse server users reset-passkeys");
        let crate::Commands::Server(srv) = cli.cmd else {
            panic!("expected Commands::Server");
        };
        let Some(crate::args::ServerSub::Users {
            sub: UsersSub::ResetPasskeys { slot_id, conn },
        }) = srv.sub
        else {
            panic!("expected ServerSub::Users ResetPasskeys");
        };
        assert_eq!(slot_id, "alice-slot");
        assert_eq!(conn.url, "http://127.0.0.1:1924");
        assert_eq!(conn.admin_token, "adm_tok_test");
    }

    #[cfg(feature = "cloud-server")]
    #[test]
    fn server_keys_rotate_reencrypt_parses_remote_and_offline_flags() {
        use clap::Parser;
        let remote = crate::Cli::try_parse_from([
            "xcloom",
            "server",
            "keys",
            "rotate-reencrypt",
            "--url",
            "https://cloud.xcloom.test",
            "--admin-token",
            "adm_rot_tok",
        ])
        .expect("parse remote server keys rotate-reencrypt");
        let crate::Commands::Server(srv) = remote.cmd else {
            panic!("expected Commands::Server");
        };
        let Some(crate::args::ServerSub::Keys {
            sub: KeysSub::RotateReencrypt { state_dir, conn },
        }) = srv.sub
        else {
            panic!("expected ServerSub::Keys RotateReencrypt");
        };
        assert!(state_dir.is_none());
        assert_eq!(conn.url, "https://cloud.xcloom.test");
        assert_eq!(conn.admin_token, "adm_rot_tok");

        let offline = crate::Cli::try_parse_from([
            "xcloom",
            "server",
            "keys",
            "rotate-reencrypt",
            "--state-dir",
            "/var/lib/xcloom/state",
        ])
        .expect("parse offline server keys rotate-reencrypt");
        let crate::Commands::Server(srv2) = offline.cmd else {
            panic!("expected Commands::Server");
        };
        let Some(crate::args::ServerSub::Keys {
            sub: KeysSub::RotateReencrypt { state_dir, .. },
        }) = srv2.sub
        else {
            panic!("expected ServerSub::Keys RotateReencrypt");
        };
        assert_eq!(state_dir, Some(PathBuf::from("/var/lib/xcloom/state")));
    }

    #[cfg(feature = "cloud-server")]
    #[test]
    fn server_doctor_subcommand_parses_cleanly() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "xcloom",
            "server",
            "doctor",
            "--db",
            "/tmp/xcloom-copy.db",
            "--data-key-env",
            "STAGING_DATA_KEYS",
            "--record-receipt",
            "/tmp/doctor-receipt.json",
            "--json",
        ])
        .expect("parse server doctor");
        assert!(cli.json);
        let crate::Commands::Server(srv) = cli.cmd else {
            panic!("expected Commands::Server");
        };
        let Some(crate::args::ServerSub::Doctor {
            db,
            data_key_env,
            record_receipt,
        }) = srv.sub
        else {
            panic!("expected ServerSub::Doctor");
        };
        assert_eq!(db, PathBuf::from("/tmp/xcloom-copy.db"));
        assert_eq!(data_key_env.as_deref(), Some("STAGING_DATA_KEYS"));
        assert_eq!(
            record_receipt,
            Some(PathBuf::from("/tmp/doctor-receipt.json"))
        );
        assert!(crate::Cli::try_parse_from(["xcloom", "server", "doctor"]).is_err());
    }

    #[cfg(feature = "cloud-server")]
    #[test]
    fn server_tokens_subcommands_parse_cleanly() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "xcloom",
            "server",
            "tokens",
            "create",
            "alice-laptop",
            "--slot",
            "team-ios",
            "--scopes",
            "cas,ci,preview",
            "--expires-in-days",
            "90",
            "--url",
            "http://127.0.0.1:1924",
        ])
        .expect("parse server tokens create");
        let crate::Commands::Server(srv) = cli.cmd else {
            panic!("expected Commands::Server");
        };
        let Some(crate::args::ServerSub::Tokens {
            sub:
                TokensSub::Create {
                    name,
                    slot,
                    scopes,
                    expires_in_days,
                    conn,
                },
        }) = srv.sub
        else {
            panic!("expected ServerSub::Tokens Create");
        };
        assert_eq!(name, "alice-laptop");
        assert_eq!(slot, "team-ios");
        assert_eq!(scopes, vec!["cas", "ci", "preview"]);
        assert_eq!(expires_in_days, Some(90));
        assert_eq!(conn.url, "http://127.0.0.1:1924");
    }

    #[test]
    fn cas_serve_and_sync_direct_namespace_flags_parse_cleanly() {
        use clap::Parser;
        let serve_cli = crate::Cli::try_parse_from([
            "xcloom",
            "cas",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--storage-dir",
            "/tmp/xcloom-cas-store",
            "--token",
            "tok-1",
            "--read-only-token",
            "tok-ro",
            "--max-gb",
            "12.5",
            "--default-namespace",
            "team-ios",
            "--ready-file",
            "/tmp/ready.json",
            "--json",
        ])
        .expect("parse cas serve");
        let crate::Commands::Cas {
            sub: CasSub::Serve(args),
        } = serve_cli.cmd
        else {
            panic!("expected Commands::Cas Serve");
        };
        assert_eq!(args.listen, "127.0.0.1:0");
        assert_eq!(args.tokens, vec!["tok-1"]);
        assert_eq!(args.read_only_tokens, vec!["tok-ro"]);
        assert_eq!(args.default_namespace, "team-ios");
        assert!(args.json);

        let sync_cli = crate::Cli::try_parse_from([
            "xcloom",
            "cas",
            "sync-direct",
            "--cas-dir",
            "/tmp/direct-cas",
            "--remote-cas",
            "http://127.0.0.1:1925",
            "--namespace",
            "team-ios",
            "--push",
            "--json",
        ])
        .expect("parse cas sync-direct --namespace");
        let crate::Commands::Cas {
            sub: CasSub::SyncDirect(sync),
        } = sync_cli.cmd
        else {
            panic!("expected Commands::Cas SyncDirect");
        };
        assert_eq!(sync.namespace.as_deref(), Some("team-ios"));
    }
}
