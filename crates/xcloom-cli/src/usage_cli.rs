//! `xcloom usage`: this billing period's plan, hosted Mac time, credit and storage, and
//! optionally the cost broken down by repository or runner class.

use crate::cloud_api::{
    cell, format_bytes, query_string, render_table, CloudApi, CloudConnArgs, FormatArgs,
};
use crate::output::CliError;
use crate::Output;
use anyhow::Result;
use clap::Args;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum BreakdownBy {
    Repo,
    Runner,
}

#[derive(Args)]
pub(crate) struct UsageArgs {
    /// Billing period as YYYY-MM (default: the current period)
    #[arg(long, value_name = "YYYY-MM")]
    pub(crate) period: Option<String>,
    /// Also show cost per repository or per runner class
    #[arg(long = "breakdown-by", value_enum)]
    pub(crate) breakdown_by: Option<BreakdownBy>,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

fn validate_period(raw: &str) -> Result<&str> {
    let p = raw.trim();
    let ok = p.len() == 7
        && p.as_bytes()[4] == b'-'
        && p[..4].bytes().all(|b| b.is_ascii_digit())
        && p[5..].parse::<u8>().is_ok_and(|m| (1..=12).contains(&m));
    if ok {
        Ok(p)
    } else {
        Err(CliError::err(
            "usage_error",
            format!("--period must be YYYY-MM (got {raw:?})"),
        ))
    }
}

pub(crate) async fn run_usage_cmd(a: UsageArgs, out: Output) -> Result<()> {
    let period = a.period.as_deref().map(validate_period).transpose()?;
    let api = CloudApi::connect(&a.conn)?;
    let doc = fetch_usage(&api, period, a.breakdown_by).await?;
    if a.fmt.json(out) {
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
    } else {
        crate::output::write_stdout_line_checked(&render_usage(&doc));
    }
    Ok(())
}

/// `GET /v1/billing/summary` (and `/v1/billing/breakdown` when asked). A server that answers
/// for a different period than requested is an error, never shown as the requested one.
pub(crate) async fn fetch_usage(
    api: &CloudApi,
    period: Option<&str>,
    breakdown_by: Option<BreakdownBy>,
) -> Result<Value> {
    let q = query_string(&[("period", period.unwrap_or(""))]);
    let summary = api.get(&format!("/v1/billing/summary{q}")).await?;
    let served = summary["billing_period_ym"].as_str().unwrap_or("");
    if let Some(want) = period
        && served != want
    {
        return Err(CliError::err(
            "unavailable",
            format!(
                "the server reports billing period {} only; {want} is not available from it",
                if served.is_empty() {
                    "(unknown)"
                } else {
                    served
                }
            ),
        ));
    }
    let mut doc = json!({ "ok": true, "period": served, "summary": summary });
    if let Some(by) = breakdown_by {
        let by = match by {
            BreakdownBy::Repo => "repo",
            BreakdownBy::Runner => "runner",
        };
        let q = query_string(&[("by", by), ("period", served)]);
        doc["breakdown"] = api.get(&format!("/v1/billing/breakdown{q}")).await?;
    }
    Ok(doc)
}

fn cents(v: &Value) -> String {
    v.as_i64()
        .map(|c| format!("${}.{:02}", c / 100, (c % 100).abs()))
        .unwrap_or_else(|| "-".to_string())
}

fn minutes(v: &Value) -> String {
    v.as_f64()
        .filter(|s| s.is_finite())
        .map(|s| format!("{:.0} min", s / 60.0))
        .unwrap_or_else(|| "-".to_string())
}

pub(crate) fn render_usage(doc: &Value) -> String {
    let s = &doc["summary"];
    let mut lines = vec![format!(
        "XCLoom usage, period {} ({} plan, {})",
        cell(&doc["period"]),
        cell(&s["plan_id"]),
        cell(&s["status"])
    )];
    let mut kv = vec![(
        "Hosted Mac time",
        format!(
            "{} of {} free used, {} left",
            minutes(&s["free_seconds_used"]),
            minutes(&s["monthly_free_seconds"]),
            minutes(&s["free_seconds_remaining"])
        ),
    )];
    if !s["in_flight_reserved_seconds"].is_null() {
        kv.push(("Reserved now", minutes(&s["in_flight_reserved_seconds"])));
    }
    kv.push(("Billed this period", cents(&s["total_billed_cents"])));
    kv.push(("Credit balance", cents(&s["credit_balance_cents"])));
    if !s["monthly_spend_cap_cents"].is_null() {
        kv.push(("Spend cap", cents(&s["monthly_spend_cap_cents"])));
    }
    kv.push((
        "Cache storage",
        match s["cas_storage_quota_bytes"].is_null() {
            true => format_bytes(&s["cas_storage_used_bytes"]),
            false => format!(
                "{} of {}",
                format_bytes(&s["cas_storage_used_bytes"]),
                format_bytes(&s["cas_storage_quota_bytes"])
            ),
        },
    ));
    kv.push((
        "Previews",
        quota(&s["previews_used_month"], &s["previews_quota_month"]),
    ));
    kv.push((
        "UI audits",
        quota(&s["audits_used_month"], &s["audits_quota_month"]),
    ));
    for (k, v) in kv {
        lines.push(format!("  {k:<19} {v}"));
    }
    if let Some(url) = s["manage_billing_url"].as_str().filter(|u| !u.is_empty()) {
        lines.push(format!("  {:<19} {url}", "Manage billing"));
    }
    if let Some(rows) = doc["breakdown"]["rows"].as_array() {
        let table: Vec<Vec<String>> = rows
            .iter()
            .map(|r| {
                vec![
                    cell(&r["key"]),
                    minutes(&r["metered_seconds"]),
                    cents(&r["billed_cents"]),
                    format_bytes(&r["cas_storage_bytes"]),
                ]
            })
            .collect();
        let by = doc["breakdown"]["by"]
            .as_str()
            .unwrap_or("repo")
            .to_ascii_uppercase();
        lines.push(String::new());
        lines.push(render_table(
            &[&by, "MAC TIME", "BILLED", "CACHE"],
            &table,
            |_, _, p| p,
        ));
    }
    lines.join("\n")
}

fn quota(used: &Value, limit: &Value) -> String {
    match limit.is_null() {
        true => format!("{} (no limit)", cell(used)),
        false => format!("{} of {}", cell(used), cell(limit)),
    }
}
