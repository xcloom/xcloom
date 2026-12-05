//! Text for the server cache endpoints: `GET /v1/cache/stats`, `GET /v1/cache/list`,
//! `POST /v1/cache/clear` and `GET /v1/builds/:id/cache-why`, field for field as the server
//! serializes them. A value the server leaves `null` (SwiftPM hit counts, which it cannot track)
//! prints as `-`, never as `0`.

use crate::cloud_api::{cell, format_bytes, format_unix_utc, render_table};
use serde_json::Value;

fn count(v: &Value) -> String {
    match v.as_i64().or_else(|| v.as_u64().map(|u| u as i64)) {
        Some(n) => n.to_string(),
        None => "-".to_string(),
    }
}

fn scope(doc: &Value) -> String {
    let repo = doc["repo"].as_str().filter(|r| !r.is_empty());
    let slot = doc["slot_id"].as_str().filter(|s| !s.is_empty());
    match (repo, slot) {
        (Some(r), _) => r.to_string(),
        (None, Some(s)) => format!("all repositories of {s}"),
        (None, None) => "all repositories".to_string(),
    }
}

/// `xcloom cache stats --remote`.
pub(crate) fn render_stats(doc: &Value) -> String {
    let mut lines = vec![format!("Server cache: {}", scope(doc))];
    let dc = &doc["direct_cas"];
    let spm = &doc["spm"];
    let spm_note = if spm["available"] == false {
        format!(
            "unavailable ({})",
            spm["unavailable_reason"]
                .as_str()
                .unwrap_or("no reason given")
        )
    } else if spm["listing_truncated"] == true {
        "listing truncated; counts are a lower bound".to_string()
    } else if spm["hits_tracked"] == false {
        "hits not tracked".to_string()
    } else {
        String::new()
    };
    let rows = vec![
        vec![
            "direct_cas".to_string(),
            count(&dc["object_count"]),
            format_bytes(&dc["bytes"]),
            count(&dc["hit_count"]),
            String::new(),
        ],
        vec![
            "spm".to_string(),
            count(&spm["object_count"]),
            format_bytes(&spm["bytes"]),
            count(&spm["hit_count"]),
            spm_note,
        ],
    ];
    lines.push(render_table(
        &["KIND", "OBJECTS", "SIZE", "HITS", ""],
        &rows,
        |_, _, p| p,
    ));
    let total = match doc["quota_bytes"].is_null() {
        true => format_bytes(&doc["total_bytes"]),
        false => format!(
            "{} of {} quota",
            format_bytes(&doc["total_bytes"]),
            format_bytes(&doc["quota_bytes"])
        ),
    };
    lines.push(format!(
        "Total: {total}, {} objects",
        count(&doc["object_count"])
    ));
    let repos = doc["repos"].as_array().cloned().unwrap_or_default();
    if !repos.is_empty() {
        let rows: Vec<Vec<String>> = repos
            .iter()
            .map(|r| {
                vec![
                    cell(&r["repo_id"]),
                    format_bytes(&r["direct_cas_bytes"]),
                    format_bytes(&r["spm_bytes"]),
                    count(&r["object_count"]),
                    count(&r["hit_count"]),
                    format_unix_utc(&r["last_hit_at"]),
                ]
            })
            .collect();
        lines.push(String::new());
        lines.push(render_table(
            &[
                "REPO",
                "DIRECT CAS",
                "SPM",
                "OBJECTS",
                "HITS",
                "LAST HIT (UTC)",
            ],
            &rows,
            |_, _, p| p,
        ));
    }
    lines.join("\n")
}

/// `xcloom cache list`; `next_cursor` becomes the command for the next page.
pub(crate) fn render_list(doc: &Value) -> String {
    let entries = doc["entries"].as_array().cloned().unwrap_or_default();
    let mut text = if entries.is_empty() {
        format!("No cache entries for {}.", scope(doc))
    } else {
        let rows: Vec<Vec<String>> = entries
            .iter()
            .map(|e| {
                vec![
                    cell(&e["kind"]),
                    cell(&e["repo_id"]),
                    cell(&e["bucket"]),
                    cell(&e["key"]),
                    format_bytes(&e["size_bytes"]),
                    count(&e["hit_count"]),
                    format_unix_utc(&e["last_hit_at"]),
                    format_unix_utc(&e["updated_at"]),
                ]
            })
            .collect();
        render_table(
            &[
                "KIND",
                "REPO",
                "BUCKET",
                "KEY",
                "SIZE",
                "HITS",
                "LAST HIT (UTC)",
                "UPDATED",
            ],
            &rows,
            |_, _, p| p,
        )
    };
    if let Some(c) = doc["next_cursor"].as_str().filter(|c| !c.is_empty()) {
        text.push_str(&format!("\n\nMore entries: add `--cursor {c}`"));
    }
    text
}

/// `xcloom cache clear`: the summary, and the failure message when entries are left: the
/// server stopped on an error (`partial`) or hit its per-call row limit (`remaining_count > 0`
/// with `partial: false`). Either way the command exits non-zero and says what is left.
pub(crate) fn clear_outcome(doc: &Value) -> (String, Option<String>) {
    let mut lines = vec![format!(
        "Cleared {} cache of {}: {} entries, {} reclaimed",
        cell(&doc["kind"]),
        scope(doc),
        count(&doc["cleared_count"]),
        format_bytes(&doc["reclaimed_bytes"])
    )];
    if doc["pending_deletes"].as_u64().unwrap_or(0) > 0 {
        lines.push(format!(
            "  {} objects are unreachable and their storage delete is still running",
            count(&doc["pending_deletes"])
        ));
    }
    let mut reasons = Vec::new();
    for part in ["direct_cas", "spm"] {
        if let Some(err) = doc[part]["error"].as_str().filter(|e| !e.is_empty()) {
            lines.push(format!(
                "  {part}: stopped early ({err}), {} entries left",
                count(&doc[part]["remaining_count"])
            ));
            reasons.push(format!("{part}: {err}"));
        }
    }
    let remaining = doc["remaining_count"].as_u64().unwrap_or(0);
    let failure = (doc["partial"] == true || remaining > 0).then(|| {
        let why = if reasons.is_empty() {
            "per-call limit".to_string()
        } else {
            reasons.join(", ")
        };
        format!(
            "cache clear stopped early ({why}): {remaining} entries remain; run the command again"
        )
    });
    if let Some(f) = &failure {
        lines.push(format!("  {f}"));
    }
    (lines.join("\n"), failure)
}

/// `xcloom cache why <vx_id>`: the server's per-build attribution, or why it has none (an
/// explicit failure: no explanation is invented).
pub(crate) fn why_outcome(doc: &Value) -> (String, Option<String>) {
    let id = cell(&doc["build_id"]);
    let mut lines = vec![format!(
        "Build {id} ({}): {} cache hits, {} misses",
        cell(&doc["status"]),
        count(&doc["cache_hits"]),
        count(&doc["cache_misses"])
    )];
    let replay = &doc["cas_replay"];
    if replay["measured"] == true {
        lines.push(format!(
            "  Replay saved {}s over {} tasks ({})",
            cell(&replay["saved_seconds"]),
            count(&replay["measured_tasks"]),
            cell(&replay["source"])
        ));
    } else {
        lines.push("  Replay time saved: not measured".to_string());
    }
    let explain = &doc["cache_explain"];
    if doc["available"] != true || !explain.is_object() {
        let reason = doc["reason"].as_str().unwrap_or("not_reported");
        let text = match reason {
            "logs_purged" => "the build's logs were purged (zero log retention)",
            "build_not_finished" => "the build has not finished",
            _ => "the worker did not report a cache attribution for this build",
        };
        lines.push(format!("  No cache attribution: {text}"));
        return (
            lines.join("\n"),
            Some(format!("no cache attribution for {id}: {reason}")),
        );
    }
    lines.push(format!(
        "  Attribution: {} hits, {} misses ({}% hit)",
        count(&explain["hits"]),
        count(&explain["misses"]),
        cell(&explain["hit_rate_pct"])
    ));
    let causes = explain["top_causes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !causes.is_empty() {
        let rows: Vec<Vec<String>> = causes
            .iter()
            .map(|c| {
                vec![
                    cell(&c["reason"]),
                    count(&c["tasks"]),
                    c["miss_ms"]
                        .as_f64()
                        .map(|ms| format!("{:.1}s", ms / 1000.0))
                        .unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        lines.push(render_table(
            &["CAUSE", "TASKS", "MISS TIME"],
            &rows,
            |_, _, p| p,
        ));
    }
    let targets = explain["by_target"].as_array().cloned().unwrap_or_default();
    if !targets.is_empty() {
        let rows: Vec<Vec<String>> = targets
            .iter()
            .map(|t| {
                vec![
                    cell(&t["target"]),
                    count(&t["hits"]),
                    count(&t["misses"]),
                    t["miss_ms"]
                        .as_f64()
                        .map(|ms| format!("{:.1}s", ms / 1000.0))
                        .unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        lines.push(render_table(
            &["TARGET", "HITS", "MISSES", "MISS TIME"],
            &rows,
            |_, _, p| p,
        ));
    }
    if let Some(scripts) = explain["always_run_scripts"]
        .as_array()
        .filter(|s| !s.is_empty())
    {
        let names: Vec<String> = scripts.iter().map(cell).collect();
        lines.push(format!("  Always-run scripts: {}", names.join(", ")));
    }
    if let Some(url) = doc["console_url"]
        .as_str()
        .and_then(crate::term_style::printable_url)
    {
        lines.push(format!("  Console: {url}"));
    }
    (lines.join("\n"), None)
}

#[cfg(test)]
#[path = "cache_remote_tests.rs"]
mod tests;
