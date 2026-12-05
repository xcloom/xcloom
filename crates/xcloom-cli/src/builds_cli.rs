//! `xcloom builds`: list, inspect, follow, search, cancel and retry remote builds, and reset the
//! workspace's warm build VMs.

use crate::cloud_api::{
    cell, console_build_url_from_env, format_unix_utc, query_string, render_table, repo_filter_id,
    status_color, CloudApi, CloudConnArgs, FormatArgs,
};
use crate::output::CliError;
use crate::term_style::{hyperlink, paint, TermEnv};
use crate::Output;
use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::{json, Value};

#[derive(Subcommand)]
pub(crate) enum BuildsSub {
    /// List recent remote builds, newest first
    List(BuildsListArgs),
    /// Show one build: status, phases, cache hits, links and errors
    View(BuildRefArgs),
    /// Print a build's log (`--follow` streams a running build, `--errors` keeps compiler errors)
    Logs(BuildsLogsArgs),
    /// Show a build's phases with their durations and share of the total
    Steps(BuildRefArgs),
    /// Search build logs on the server
    Search(BuildsSearchArgs),
    /// Cancel a queued or running build
    Cancel(BuildsCancelArgs),
    /// Re-run a finished build with the same inputs and retained source
    Retry(BuildRefArgs),
    /// Retire the warm VMs kept for this workspace so the next build starts on a fresh macOS VM (keeps remote caches; use `xcloom cache clear` for those)
    ResetVm(BuildsResetVmArgs),
}

#[derive(Args)]
pub(crate) struct BuildsResetVmArgs {
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct BuildRefArgs {
    /// Build ID, as printed by `xcloom build --remote` or `xcloom builds list`
    #[arg(value_name = "BUILD_ID")]
    pub(crate) build_id: String,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct BuildsListArgs {
    /// Only builds of this repository: a project directory, `owner/name`, or a repo id
    #[arg(long)]
    pub(crate) repo: Option<String>,
    /// Only builds of this branch
    #[arg(long)]
    pub(crate) branch: Option<String>,
    /// Only builds with this status (queued, running, succeeded, failed, canceled)
    #[arg(long)]
    pub(crate) status: Option<String>,
    /// Builds per page (the server allows up to 100)
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=100))]
    pub(crate) limit: u32,
    /// Page token printed by the previous `builds list`
    #[arg(long)]
    pub(crate) cursor: Option<String>,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct BuildsLogsArgs {
    /// Build ID
    #[arg(value_name = "BUILD_ID")]
    pub(crate) build_id: String,
    /// Stream the log until the build finishes
    #[arg(long, conflicts_with = "errors")]
    pub(crate) follow: bool,
    /// Print only the compiler and build errors found in the log
    #[arg(long)]
    pub(crate) errors: bool,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct BuildsSearchArgs {
    /// Text to look for in build logs
    pub(crate) query: String,
    /// Only builds of this repository: a project directory, `owner/name`, or a repo id
    #[arg(long)]
    pub(crate) repo: Option<String>,
    /// How far back to search
    #[arg(long, default_value = "7d", value_parser = ["24h", "7d", "30d"])]
    pub(crate) window: String,
    /// Only lines the server classifies at this level
    #[arg(long, value_parser = ["error", "warn"])]
    pub(crate) level: Option<String>,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct BuildsCancelArgs {
    /// Build ID
    #[arg(value_name = "BUILD_ID")]
    pub(crate) build_id: String,
    /// Reason recorded with the cancellation
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) reason: String,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

pub(crate) async fn run_builds_sub(sub: BuildsSub, out: Output) -> Result<()> {
    match sub {
        BuildsSub::List(a) => {
            let api = CloudApi::connect(&a.conn)?;
            let doc = list_builds(&api, &a).await?;
            emit(a.fmt.json(out), &doc, || {
                render_builds_list(&doc, TermEnv::stdout())
            })
        }
        BuildsSub::View(a) => {
            let id = checked_id(&a.build_id)?;
            let api = CloudApi::connect(&a.conn)?;
            let mut v = api.get(&format!("/v1/builds/{id}")).await?;
            attach_console_url(&mut v, &api);
            emit(a.fmt.json(out), &v, || {
                render_build_view(id, &v, TermEnv::stdout())
            })
        }
        BuildsSub::Steps(a) => {
            let id = checked_id(&a.build_id)?;
            let api = CloudApi::connect(&a.conn)?;
            let v = api.get(&format!("/v1/builds/{id}")).await?;
            let doc = build_steps_doc(id, &v);
            emit(a.fmt.json(out), &doc, || render_steps(&doc))
        }
        BuildsSub::Logs(a) => run_logs(a, out).await,
        BuildsSub::Search(a) => {
            let api = CloudApi::connect(&a.conn)?;
            let repo = a.repo.as_deref().map(repo_filter_id).unwrap_or_default();
            let q = query_string(&[
                ("q", &a.query),
                ("repo", &repo),
                ("window", &a.window),
                ("level", a.level.as_deref().unwrap_or("")),
            ]);
            let doc = api.get(&format!("/v1/logs/search{q}")).await?;
            emit(a.fmt.json(out), &doc, || render_search(&doc))
        }
        BuildsSub::Cancel(a) => {
            let id = checked_id(&a.build_id)?;
            let api = CloudApi::connect(&a.conn)?;
            let body = json!({ "reason": a.reason });
            let mut v = api
                .json(
                    reqwest::Method::POST,
                    &format!("/v1/builds/{id}/cancel"),
                    Some(&body),
                )
                .await?;
            attach_console_url(&mut v, &api);
            emit(a.fmt.json(out), &v, || {
                format!(
                    "Canceled {id} (status: {})",
                    v["status"].as_str().unwrap_or("unknown")
                )
            })
        }
        BuildsSub::Retry(a) => {
            let id = checked_id(&a.build_id)?;
            let api = CloudApi::connect(&a.conn)?;
            let mut v = api
                .json(
                    reqwest::Method::POST,
                    &format!("/v1/builds/{id}/retry"),
                    None,
                )
                .await?;
            attach_console_url(&mut v, &api);
            emit(a.fmt.json(out), &v, || {
                let mut s = format!(
                    "Retrying {id} as {} ({})",
                    v["build_id"].as_str().unwrap_or("?"),
                    v["status"].as_str().unwrap_or("queued")
                );
                if let Some(url) = v["console_url"].as_str() {
                    s.push_str(&format!(
                        "\n  Console: {}",
                        hyperlink(url, TermEnv::stdout())
                    ));
                }
                s
            })
        }
        BuildsSub::ResetVm(a) => {
            let api = CloudApi::connect(&a.conn)?;
            let v = crate::vm_reuse_cli::reset_vm(&api).await?;
            emit(a.fmt.json(out), &v, || {
                crate::vm_reuse_cli::render_reset_vm(&v)
            })
        }
    }
}

fn emit(json: bool, doc: &Value, human: impl FnOnce() -> String) -> Result<()> {
    if json {
        crate::emit_json_line(serde_json::to_string_pretty(doc)?);
    } else {
        crate::output::write_stdout_line_checked(&human());
    }
    Ok(())
}

fn checked_id(raw: &str) -> Result<&str> {
    crate::cluster_cli::validate_build_id(raw.trim())
        .map_err(|e| CliError::err("usage_error", e.to_string()))
}

fn attach_console_url(v: &mut Value, api: &CloudApi) {
    if let Some(url) = console_build_url_from_env(v, api.logical_base())
        && let Some(obj) = v.as_object_mut()
    {
        obj.insert("console_url".into(), json!(url));
    }
}

fn str_at<'a>(b: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        let v = b.get(*k).or_else(|| b["extra"].get(*k))?;
        v.as_str().map(str::trim).filter(|s| !s.is_empty())
    })
}

/// The branch a build ran on: `extra.branch`, else a `refs/heads/<branch>` ref.
pub(crate) fn build_branch(b: &Value) -> Option<&str> {
    str_at(b, &["branch"]).or_else(|| str_at(b, &["ref"])?.strip_prefix("refs/heads/"))
}

/// The server's `GET /v1/builds` filter applied to one row: repo by id or GitHub name, branch
/// by `extra.branch` or `ref` (with or without `refs/heads/`), status by any of a comma list.
pub(crate) fn build_matches(
    b: &Value,
    repo: Option<&str>,
    branch: Option<&str>,
    status: Option<&str>,
) -> bool {
    let repo_ok = repo.is_none_or(|want| {
        ["repo_id", "repo_name", "github_repo"]
            .iter()
            .any(|k| str_at(b, &[k]).is_some_and(|v| v.eq_ignore_ascii_case(want)))
    });
    let branch_ok = branch.is_none_or(|want| {
        let want = want.strip_prefix("refs/heads/").unwrap_or(want);
        let r = str_at(b, &["ref"]);
        str_at(b, &["branch"]) == Some(want)
            || r == Some(want)
            || r.and_then(|r| r.strip_prefix("refs/heads/")) == Some(want)
    });
    let status_ok = status.is_none_or(|want| {
        str_at(b, &["status"]).is_some_and(|s| {
            want.split(',')
                .map(str::trim)
                .any(|w| !w.is_empty() && s.eq_ignore_ascii_case(w))
        })
    });
    repo_ok && branch_ok && status_ok
}

/// `GET /v1/builds` with the filters passed as query parameters and applied again here, so an
/// older server that ignores them still shows only matching rows (and the output says so).
pub(crate) async fn list_builds(api: &CloudApi, a: &BuildsListArgs) -> Result<Value> {
    let repo = a.repo.as_deref().map(repo_filter_id);
    let branch = a.branch.as_deref().map(str::trim).filter(|s| !s.is_empty());
    // The server accepts lowercase status names, comma-separated.
    let status_lower = a.status.as_deref().map(|s| s.trim().to_ascii_lowercase());
    let status = status_lower.as_deref().filter(|s| !s.is_empty());
    let limit = a.limit.to_string();
    let q = query_string(&[
        ("repo", repo.as_deref().unwrap_or("")),
        ("branch", branch.unwrap_or("")),
        ("status", status.unwrap_or("")),
        ("limit", &limit),
        ("cursor", a.cursor.as_deref().unwrap_or("")),
    ]);
    let v = api.get(&format!("/v1/builds{q}")).await?;
    let rows = v["builds"].as_array().ok_or_else(|| {
        CliError::err(
            "runtime_error",
            "GET /v1/builds: response has no `builds` array",
        )
    })?;
    let mut builds: Vec<Value> = rows
        .iter()
        .filter(|b| build_matches(b, repo.as_deref(), branch, status))
        .cloned()
        .collect();
    let filtered_client_side = builds.len() < rows.len();
    builds.truncate(a.limit as usize);
    for b in &mut builds {
        attach_console_url(b, api);
    }
    Ok(json!({
        "ok": true,
        "builds": builds,
        "server_rows": rows.len(),
        "filtered_client_side": filtered_client_side,
        "next_cursor": v["next_cursor"],
        "filters": { "repo": repo, "branch": branch, "status": status, "limit": a.limit },
    }))
}

fn duration_cell(b: &Value) -> String {
    b["total_seconds"]
        .as_f64()
        .filter(|s| s.is_finite() && *s >= 0.0)
        .map(|s| format!("{s:.1}s"))
        .unwrap_or_else(|| "-".to_string())
}

fn cache_cell(b: &Value) -> String {
    b["cache_hit_rate"]
        .as_f64()
        .filter(|r| r.is_finite() && *r >= 0.0)
        .map(|r| format!("{:.0}%", r * 100.0))
        .unwrap_or_else(|| "-".to_string())
}

pub(crate) fn render_builds_list(doc: &Value, term: TermEnv) -> String {
    let builds = doc["builds"].as_array().cloned().unwrap_or_default();
    let filtered = doc["filtered_client_side"] == true;
    if builds.is_empty() {
        return if filtered {
            format!(
                "No builds match these filters among the {} newest builds the server returned.",
                doc["server_rows"].as_u64().unwrap_or(0)
            )
        } else if ["repo", "branch", "status"]
            .iter()
            .any(|k| !doc["filters"][k].is_null())
        {
            "No builds match these filters.".to_string()
        } else {
            "No builds yet.".to_string()
        };
    }
    let rows: Vec<Vec<String>> = builds
        .iter()
        .map(|b| {
            vec![
                cell(&b["build_id"]),
                cell(&b["status"]),
                str_at(b, &["github_repo", "repo_name", "repo_id"])
                    .unwrap_or("-")
                    .to_string(),
                build_branch(b).unwrap_or("-").to_string(),
                cell(&b["scheme"]),
                format_unix_utc(&b["created_at"]),
                duration_cell(b),
                cache_cell(b),
            ]
        })
        .collect();
    let color = term.color();
    let mut text = render_table(
        &[
            "BUILD ID",
            "STATUS",
            "REPO",
            "BRANCH",
            "SCHEME",
            "CREATED (UTC)",
            "TIME",
            "CACHE",
        ],
        &rows,
        |col, raw, padded| match (col, status_color(raw)) {
            (1, Some(code)) => paint(&padded, code, color),
            _ => padded,
        },
    );
    if filtered {
        text.push_str(&format!(
            "\n\nThis server ignored the filters; filtered here from the {} builds it returned.",
            doc["server_rows"].as_u64().unwrap_or(0)
        ));
    }
    if let Some(c) = doc["next_cursor"].as_str().filter(|c| !c.is_empty()) {
        text.push_str(&format!("\n\nMore builds: add `--cursor {c}`"));
    }
    text
}

pub(crate) fn render_build_view(id: &str, v: &Value, term: TermEnv) -> String {
    let mut text = crate::cluster_cli::format_status_human(id, v);
    if let Some(url) = str_at(v, &["preview_url"]).and_then(crate::term_style::printable_url) {
        text.push_str(&format!("\n  Preview: {}", hyperlink(url, term)));
    }
    if let Some(url) = v["console_url"].as_str() {
        text.push_str(&format!("\n  Console: {}", hyperlink(url, term)));
    }
    if let Some(line) = crate::vm_reuse_cli::vm_reuse_line(v) {
        text.push_str(&format!("\n  {line}"));
    }
    if v["status"] == "failed" {
        text.push_str(&format!(
            "\n  Run 'xcloom builds logs {id} --errors' for the compiler errors."
        ));
    }
    text
}

/// Phase rows with each phase's share of the summed phase time; the longest is marked.
pub(crate) fn build_steps_doc(id: &str, v: &Value) -> Value {
    let phases: Vec<&Value> = v["phases"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|p| p["seconds"].as_f64().is_some())
                .collect()
        })
        .unwrap_or_default();
    let sum: f64 = phases.iter().filter_map(|p| p["seconds"].as_f64()).sum();
    let longest = phases
        .iter()
        .enumerate()
        .max_by(|a, b| {
            let sa = a.1["seconds"].as_f64().unwrap_or(0.0);
            let sb = b.1["seconds"].as_f64().unwrap_or(0.0);
            sa.total_cmp(&sb)
        })
        .map(|(i, _)| i);
    let rows: Vec<Value> = phases
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let secs = p["seconds"].as_f64().unwrap_or(0.0);
            let key = p["key"].as_str().unwrap_or("");
            json!({
                "key": key,
                "label": p["label"].as_str().map(str::to_string)
                    .unwrap_or_else(|| crate::build_flow::default_phase_label(key)),
                "seconds": secs,
                "share": if sum > 0.0 { json!((secs / sum * 1000.0).round() / 1000.0) } else { Value::Null },
                "status": p["status"],
                "longest": Some(i) == longest,
            })
        })
        .collect();
    json!({
        "ok": true,
        "build_id": id,
        "status": v["status"],
        "current_phase": v["current_phase"],
        "phases": rows,
        "phase_seconds_total": (sum * 100.0).round() / 100.0,
        "total_seconds": v["total_seconds"],
    })
}

pub(crate) fn render_steps(doc: &Value) -> String {
    let id = doc["build_id"].as_str().unwrap_or("");
    let phases = doc["phases"].as_array().cloned().unwrap_or_default();
    if phases.is_empty() {
        return format!(
            "Build {id} ({}): the server recorded no phase timings for this build.",
            doc["status"].as_str().unwrap_or("unknown")
        );
    }
    let rows: Vec<Vec<String>> = phases
        .iter()
        .enumerate()
        .map(|(i, p)| {
            vec![
                format!("{}/{}", i + 1, phases.len()),
                cell(&p["label"]),
                format!("{:.1}s", p["seconds"].as_f64().unwrap_or(0.0)),
                p["share"]
                    .as_f64()
                    .map(|s| format!("{:.0}%", s * 100.0))
                    .unwrap_or_else(|| "-".to_string()),
                cell(&p["status"]),
                if p["longest"] == true {
                    "longest".to_string()
                } else {
                    String::new()
                },
            ]
        })
        .collect();
    let mut text = format!(
        "Build {id} ({})\n{}",
        doc["status"].as_str().unwrap_or("unknown"),
        render_table(
            &["#", "PHASE", "TIME", "SHARE", "STATUS", ""],
            &rows,
            |_, _, p| p
        )
    );
    text.push_str(&format!(
        "\nPhases total {:.1}s",
        doc["phase_seconds_total"].as_f64().unwrap_or(0.0)
    ));
    if let Some(total) = doc["total_seconds"].as_f64() {
        text.push_str(&format!(" of {total:.1}s build time"));
    }
    text
}

/// `GET /v1/logs/search` text: matching lines (`text`, `line_no` may be null), how much was
/// searched, and a notice when zero log retention kept logs out of the search.
pub(crate) fn render_search(doc: &Value) -> String {
    let matches = doc["matches"].as_array().cloned().unwrap_or_default();
    let mut lines = Vec::new();
    if matches.is_empty() {
        lines.push(format!(
            "No log lines match in the last {}.",
            cell(&doc["window"])
        ));
    } else {
        let rows: Vec<Vec<String>> = matches
            .iter()
            .map(|m| {
                vec![
                    cell(&m["build_id"]),
                    cell(&m["line_no"]),
                    cell(&m["level"]),
                    str_at(m, &["github_repo", "repo_id"])
                        .unwrap_or("-")
                        .to_string(),
                    str_at(m, &["branch"]).unwrap_or("-").to_string(),
                    cell(&m["text"]),
                ]
            })
            .collect();
        lines.push(render_table(
            &["BUILD ID", "LINE", "LEVEL", "REPO", "BRANCH", "TEXT"],
            &rows,
            |_, _, p| p,
        ));
    }
    let mut searched = format!(
        "Searched {} builds in the last {}",
        cell(&doc["scanned_builds"]),
        cell(&doc["window"])
    );
    if doc["skipped_builds"].as_u64().unwrap_or(0) > 0 {
        searched.push_str(&format!(
            "; {} builds had no searchable log",
            cell(&doc["skipped_builds"])
        ));
    }
    if doc["truncated"] == true {
        searched.push_str("; results truncated, narrow the query or --window");
    }
    lines.push(searched);
    if doc["zero_log_retention"] == true {
        lines.push(
            "This workspace has zero log retention: finished builds keep no log text, so they cannot be searched."
                .to_string(),
        );
    }
    lines.join("\n")
}

/// The log text, or an error when the server purged it (zero log retention).
pub(crate) fn log_text_or_purged(id: &str, body: String) -> Result<String> {
    if body.trim_start().starts_with('{')
        && let Ok(v) = serde_json::from_str::<Value>(&body)
        && v["logs_purged"] == true
    {
        return Err(CliError::err(
            "logs_purged",
            format!("the log of build {id} was purged on the server (zero log retention)"),
        ));
    }
    Ok(body)
}

async fn run_logs(a: BuildsLogsArgs, out: Output) -> Result<()> {
    let id = checked_id(&a.build_id)?.to_string();
    let json_out = a.fmt.json(out);
    let api = CloudApi::connect(&a.conn)?;
    if a.follow {
        let done =
            crate::build_flow::stream_build(api.http(), api.base(), api.token(), &id, json_out)
                .await?;
        let status = done["status"].as_str().unwrap_or("unknown").to_string();
        emit(json_out, &done, || format!("xcloom: build {id} {status}"))?;
        return Ok(());
    }
    let (st, body) = api
        .send(reqwest::Method::GET, &format!("/v1/builds/{id}/logs"), None)
        .await?;
    if !st.is_success() {
        return Err(crate::cloud_api::api_error(
            &format!("GET /v1/builds/{id}/logs"),
            st,
            &body,
        ));
    }
    let log = log_text_or_purged(&id, body)?;
    if a.errors {
        let diags: Vec<_> = xcloom_core::diagnostics::parse_xcode_diagnostics(&log, None, 500)
            .into_iter()
            .filter(|d| d.severity == "error")
            .collect();
        let doc = json!({ "ok": true, "build_id": id, "errors": diags });
        return emit(json_out, &doc, || {
            if diags.is_empty() {
                format!("No compiler or build errors found in the log of {id}.")
            } else {
                xcloom_core::diagnostics::format_diagnostics_human(&diags, usize::MAX)
            }
        });
    }
    if json_out {
        let doc = json!({ "ok": true, "build_id": id, "log": log });
        return emit(true, &doc, String::new);
    }
    crate::output::write_stdout_bytes_checked(log.as_bytes());
    Ok(())
}
