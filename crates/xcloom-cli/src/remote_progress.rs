//! Terminal output around a remote build: the Console link when it is queued, phase progress
//! while it runs, and a failure card when it fails.
//!
//! On a terminal, phase lines read `xcloom: [3] Compile (Resolve packages 1.9s)`; in pipes and
//! CI the same line gets a UTC timestamp prefix and no color. Phase names, order and durations
//! come only from the server's `phases` list; nothing is estimated.

use crate::build_flow::StreamOutput;
use crate::term_style::{hyperlink, paint, TermEnv};
use serde_json::{json, Value};
use std::time::Duration;

fn phase_label(p: &Value) -> String {
    let key = p["key"].as_str().unwrap_or("").trim();
    p["label"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| crate::build_flow::default_phase_label(key))
}

/// Concise terminal badge for the server's `vm_boot_kind` field.
pub(crate) fn vm_boot_badge(kind: Option<&str>) -> Option<&'static str> {
    match kind.map(str::trim).unwrap_or("") {
        "warm_reuse" => Some("warm VM"),
        "virgin_standby" => Some("standby VM"),
        "cold_clone" => Some("cold VM"),
        _ => None,
    }
}

/// `xcloom: [n] Label (Previous 1.9s)` for a running status payload: `n` is the current phase's
/// position in the server's list, the parenthesis the phase that just finished. When live
/// compile counters or `vm_boot_kind` are present, appends the VM boot badge and
/// `targets_done/targets_total (cache_hits cached)`.
pub(crate) fn running_line(payload: &Value, current_key: &str, current_label: &str) -> String {
    let phases = payload["phases"].as_array().cloned().unwrap_or_default();
    let pos = phases
        .iter()
        .position(|p| {
            p["key"]
                .as_str()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case(current_key))
        })
        .unwrap_or(phases.len());
    let finished = phases[..pos.min(phases.len())]
        .iter()
        .rev()
        .find(|p| p["status"].as_str() == Some("done") && p["seconds"].as_f64().is_some());
    let mut line = format!("xcloom: [{}] {current_label}", pos + 1);
    if let Some(badge) = vm_boot_badge(payload["vm_boot_kind"].as_str()) {
        line.push_str(&format!(" [{badge}]"));
    }
    if let Some(prog) = payload
        .get("progress")
        .or_else(|| payload.get("live_progress"))
        .and_then(Value::as_object)
    {
        let total = prog
            .get("targets_total")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if total > 0 {
            let done = prog
                .get("targets_done")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let hits = prog.get("cache_hits").and_then(Value::as_u64).unwrap_or(0);
            line.push_str(&format!(" · {done}/{total} ({hits} cached)"));
        }
    }
    if let Some(prev) = finished {
        line.push_str(&format!(
            " ({} {:.1}s)",
            phase_label(prev),
            prev["seconds"].as_f64().unwrap_or(0.0)
        ));
    }
    line
}

/// `HH:MM:SSZ` for a Unix time in seconds.
fn utc_clock(unix_secs: u64) -> String {
    let s = unix_secs % 86_400;
    format!("{:02}:{:02}:{:02}Z", s / 3600, (s % 3600) / 60, s % 60)
}

/// A status line as it is written to a stream: timestamped when the stream is not a terminal,
/// the phase label highlighted when it is.
pub(crate) fn decorate_status_line(line: &str, term: TermEnv, unix_secs: u64) -> String {
    if !term.is_tty {
        return format!("[{}] {line}", utc_clock(unix_secs));
    }
    match line.split_once("] ") {
        Some((head, rest)) if head.starts_with("xcloom: [") && term.color() => {
            let (label, tail) = match rest.find(" (") {
                Some(i) => rest.split_at(i),
                None => (rest, ""),
            };
            format!(
                "{head}] {}{}",
                paint(label, "1", true),
                paint(tail, "2", true)
            )
        }
        _ => line.to_string(),
    }
}

/// Write a status line to the stream `out` targets.
pub(crate) fn emit_status(out: StreamOutput, line: &str) {
    let term = match out {
        StreamOutput::Quiet => return,
        StreamOutput::Stdout => TermEnv::stdout(),
        StreamOutput::Stderr => TermEnv::stderr(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    out.emit_line(&decorate_status_line(line, term, now));
}

/// `xcloom: build <id> queued -> <console link>`.
pub(crate) fn queued_line(bid: &str, console_url: Option<&str>, term: TermEnv) -> String {
    match console_url {
        Some(url) => format!("xcloom: build {bid} queued -> {}", hyperlink(url, term)),
        None => format!("xcloom: build {bid} queued"),
    }
}

/// Write the queued line to the stream `out` targets.
pub(crate) fn emit_queued(out: StreamOutput, bid: &str, console_url: Option<&str>) {
    let term = match out {
        StreamOutput::Quiet => return,
        StreamOutput::Stdout => TermEnv::stdout(),
        StreamOutput::Stderr => TermEnv::stderr(),
    };
    out.emit_line(&queued_line(bid, console_url, term));
}

/// Add `console_url` to a remote build document (server value first, else derived).
pub(crate) fn attach_console_url(build: &mut Value, logical_api_base: &str) {
    if let Some(url) = crate::cloud_api::console_build_url_from_env(build, logical_api_base)
        && let Some(obj) = build.as_object_mut()
    {
        obj.insert("console_url".into(), json!(url));
    }
}

/// For a failed remote build, fetch the server's `xcloom explain` of its log into
/// `remote_explain` (or `{"unavailable": reason}`), bounded to 10 s.
pub(crate) async fn attach_remote_explain(
    http: &reqwest::Client,
    base: &str,
    token: &str,
    build: &mut Value,
) -> bool {
    if build["status"] != "failed" {
        return false;
    }
    let Some(bid) = build["build_id"].as_str().map(str::to_string) else {
        return false;
    };
    let res = http
        .get(format!(
            "{}/v1/builds/{bid}/explain",
            base.trim_end_matches('/')
        ))
        .bearer_auth(token)
        .timeout(Duration::from_secs(10))
        .send()
        .await;
    let explain = match res {
        Ok(r) if r.status().is_success() => match r.json::<Value>().await {
            Ok(v) => v,
            Err(e) => json!({ "unavailable": format!("unreadable explain response: {e}") }),
        },
        Ok(r) => json!({ "unavailable": format!("HTTP {}", r.status()) }),
        Err(e) => json!({ "unavailable": e.without_url().to_string() }),
    };
    if let Some(obj) = build.as_object_mut() {
        obj.insert("remote_explain".into(), explain);
    }
    true
}

/// The card printed under a failed remote build: the server's top diagnosis, the Console link
/// and where to read the full errors. `None` for local builds and successful ones.
pub(crate) fn failure_card(build: &Value, term: TermEnv) -> Option<String> {
    if build["status"] != "failed" || build["console_url"].is_null() {
        return None;
    }
    let bid = build["build_id"].as_str()?;
    let mut lines = Vec::new();
    let top = build["remote_explain"]["diagnoses"]
        .as_array()
        .and_then(|d| d.first());
    if let Some(d) = top {
        let title = d["title"].as_str().unwrap_or("").trim();
        if !title.is_empty() {
            lines.push(format!("Likely cause: {}", paint(title, "1", term.color())));
        }
        if let Some(rc) = d["root_cause"].as_str().filter(|s| !s.trim().is_empty()) {
            lines.push(format!("  {}", rc.trim()));
        }
        if let Some(cmd) = d["suggested_commands"]
            .as_array()
            .and_then(|c| c.first())
            .and_then(Value::as_str)
        {
            lines.push(format!("  Try: {cmd}"));
        }
    } else if let Some(footer) = build["error"]
        .as_str()
        .or_else(|| build["error"]["message"].as_str())
        .and_then(crate::explain_cli::format_error_footer)
    {
        // The server found nothing (or was unreachable): explain the error text locally.
        lines.push(footer);
    }
    if let Some(url) = build["console_url"].as_str() {
        lines.push(format!("Console: {}", hyperlink(url, term)));
    }
    lines.push(format!(
        "Run 'xcloom builds logs {bid} --errors' for the full error output."
    ));
    Some(lines.join("\n"))
}

#[cfg(test)]
#[path = "remote_progress_tests.rs"]
mod tests;
