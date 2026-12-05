//! `xcloom doctor`'s live XCLoom Cloud check: one `GET /v1/auth/whoami` with a 1.5 s budget,
//! run only when cloud credentials are configured and `--offline` is not set.
//!
//! The result is one of `ok`, `held`, `unauthorized` (expired, revoked, or removed member token),
//! `forbidden`, `unreachable`, `error`, or `skipped` (`--offline`). Nothing is cached or retried.

use crate::doctor_cli::DoctorFinding;
use serde_json::{json, Value};
use std::time::Duration;

pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// The probe for the configured cloud, `skipped` with `--offline`, or `None` when no cloud
/// credentials are configured.
pub(crate) async fn probe_configured_cloud(offline: bool) -> Option<Value> {
    let (url, token) = xcloom_core::config::CloudCredentials::resolve_effective(None, None)?;
    if offline {
        return Some(json!({ "status": "skipped", "reason": "--offline", "url": url }));
    }
    Some(probe_whoami(&url, &token, PROBE_TIMEOUT).await)
}

/// One whoami call, no retries, bounded by `timeout`.
pub(crate) async fn probe_whoami(base: &str, token: &str, timeout: Duration) -> Value {
    let base = base.trim().trim_end_matches('/');
    let started = std::time::Instant::now();
    let http = match xcloom_core::http_client::builder().timeout(timeout).build() {
        Ok(c) => c,
        Err(e) => return json!({ "status": "error", "url": base, "detail": e.to_string() }),
    };
    let sent = http
        .get(format!("{base}/v1/auth/whoami"))
        .bearer_auth(token)
        .send()
        .await;
    let resp = match sent {
        Ok(r) => r,
        Err(e) => {
            let detail = if e.is_timeout() {
                format!("no answer within {:.1}s", timeout.as_secs_f64())
            } else {
                // The innermost cause ("Connection refused") says more than reqwest's summary.
                let mut cause: &dyn std::error::Error = &e;
                while let Some(next) = cause.source() {
                    cause = next;
                }
                cause.to_string()
            };
            return json!({ "status": "unreachable", "url": base, "detail": detail });
        }
    };
    let status = resp.status();
    let text = match resp.text().await {
        Ok(t) => t,
        Err(e) => {
            return json!({ "status": "unreachable", "url": base, "detail": e.without_url().to_string() })
        }
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let detail = body["detail"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| text.trim().chars().take(160).collect());
    let body_code = body["code"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match status.as_u16() {
        200 if body.is_object() => {
            let mut doc = json!({
                "status": "ok",
                "url": base,
                "latency_ms": elapsed_ms,
                "org": body["org_slug"],
                "plan": body["plan_id"],
                "auth_kind": body["auth_kind"],
                "token_id": body["token_id"],
                "token_name": body["token_name"],
                "scopes": body["scopes"],
                "hosted_beta_mode": body["hosted_beta_mode"],
                "beta_status": body["beta_status"],
            });
            if let Some(obj) = doc.as_object_mut() {
                for key in [
                    "role",
                    "workspace_kind",
                    "workspace_name",
                    "billing_status",
                    "workspace_hold",
                    "workspace_hold_reason",
                    "payer_grace_until",
                    "cluster_toolchains",
                ] {
                    if let Some(v) = body.get(key).filter(|v| !v.is_null()) {
                        obj.insert(key.to_string(), v.clone());
                    }
                }
            }
            doc
        }
        200 => {
            json!({ "status": "error", "url": base, "http_status": 200, "detail": "whoami answered with a non-JSON body" })
        }
        401 => {
            let mut doc = json!({
                "status": "unauthorized",
                "url": base,
                "http_status": 401,
                "detail": detail,
            });
            if let Some(code) = body_code
                && let Some(obj) = doc.as_object_mut()
            {
                obj.insert("code".to_string(), json!(code));
            }
            doc
        }
        402 if body_code == Some("payer_plan_inactive") => json!({
            "status": "held",
            "code": "payer_plan_inactive",
            "reason": body["reason"],
            "url": base,
            "http_status": 402,
            "detail": detail,
        }),
        403 => {
            let mut doc = json!({
                "status": "forbidden",
                "url": base,
                "http_status": 403,
                "detail": detail,
            });
            if let Some(code) = body_code
                && let Some(obj) = doc.as_object_mut()
            {
                obj.insert("code".to_string(), json!(code));
            }
            doc
        }
        code => json!({ "status": "error", "url": base, "http_status": code, "detail": detail }),
    }
}

fn list(v: &Value) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".to_string())
}

/// The doctor line for a probe result.
pub(crate) fn format_line(p: &Value) -> String {
    let label = "  {tag} XCLoom Cloud         : ";
    let line = |tag: &str, text: String| format!("{}{text}", label.replace("{tag}", tag));
    match p["status"].as_str().unwrap_or("") {
        "ok" => {
            let mut text = format!(
                "org {} ({})",
                p["org"].as_str().unwrap_or("?"),
                p["plan"].as_str().unwrap_or("free")
            );
            match p["token_id"].as_str() {
                Some(id) => text.push_str(&format!(
                    " · token {id} ({}; scopes: {})",
                    p["token_name"].as_str().unwrap_or("unnamed"),
                    list(&p["scopes"])
                )),
                None => text.push_str(&format!(
                    " · {} credentials (scopes: {})",
                    p["auth_kind"].as_str().unwrap_or("saved"),
                    list(&p["scopes"])
                )),
            }
            if let Some(hold) = p["workspace_hold"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            {
                text.push_str(&format!(" · hold: {hold}"));
                return line("[!!]", text);
            }
            if let Some(grace) = p["payer_grace_until"]
                .as_f64()
                .filter(|g| g.is_finite() && *g > 0.0)
            {
                let utc = crate::cloud_api::format_unix_utc(&json!(grace));
                text.push_str(&format!(" · past_due grace until {utc} UTC"));
                return line("[!!]", text);
            }
            line("[ok]", text)
        }
        "held" => line(
            "[!!]",
            format!(
                "workspace on billing hold (payer_plan_inactive: {})",
                p["detail"].as_str().unwrap_or("")
            ),
        ),
        "unauthorized" => {
            if p["code"].as_str() == Some("token_owner_not_member") {
                line(
                    "[!!]",
                    "account is no longer a member of this workspace (run `xcloom login --workspace <slug>`)"
                        .to_string(),
                )
            } else {
                line(
                    "[!!]",
                    "token expired or revoked (run `xcloom login`)".to_string(),
                )
            }
        }
        "forbidden" => {
            if p["code"].as_str() == Some("slot_paused") {
                line(
                    "[!!]",
                    "workspace paused by an operator (slot_paused; execution and writes blocked)"
                        .to_string(),
                )
            } else {
                line(
                    "[!!]",
                    format!(
                        "access refused (HTTP 403: {})",
                        p["detail"].as_str().unwrap_or("")
                    ),
                )
            }
        }
        "skipped" => line("[--]", "live check skipped (--offline)".to_string()),
        "unreachable" => line(
            "[--]",
            format!(
                "{} not reachable ({})",
                p["url"].as_str().unwrap_or("server"),
                p["detail"].as_str().unwrap_or("")
            ),
        ),
        _ => line(
            "[--]",
            format!(
                "check failed (HTTP {}: {})",
                p["http_status"],
                p["detail"].as_str().unwrap_or("")
            ),
        ),
    }
}

pub(crate) use xcloom_core::sanitize_sdk_build_version;

/// Check whether the local Apple SDK build version diverges from all online cloud workers.
fn toolchain_drift_finding(report: &Value) -> Option<DoctorFinding> {
    let p = &report["cloud_probe"];
    if p["status"].as_str() != Some("ok") {
        return None;
    }
    let local_sdk = report["sdk_manifest"]["sdk_build_version"]
        .as_str()
        .map(sanitize_sdk_build_version)
        .filter(|s| !s.is_empty())?;
    let toolchains = p["cluster_toolchains"].as_array()?;
    let mut cluster_sdks: Vec<String> = Vec::new();
    for tc in toolchains {
        if let Some(sdk) = tc["sdk_build_version"]
            .as_str()
            .map(sanitize_sdk_build_version)
            .filter(|s| !s.is_empty())
            && !cluster_sdks.iter().any(|x| x.eq_ignore_ascii_case(&sdk))
        {
            cluster_sdks.push(sdk);
        }
    }
    if cluster_sdks.is_empty()
        || cluster_sdks
            .iter()
            .any(|sdk| sdk.eq_ignore_ascii_case(&local_sdk))
    {
        return None;
    }
    Some(DoctorFinding {
        check: "toolchain_drift".to_string(),
        severity: "warn",
        message: format!(
            "Local iOS SDK build ({local_sdk}) differs from cloud workers ({}); remote cache hit rates may be lower",
            cluster_sdks.join(", ")
        ),
        remediation: Some(
            "match your local Xcode/SDK build to the cluster toolchain or pass --xcode to select a matching worker"
                .to_string(),
        ),
    })
}

/// Warnings for `doctor`'s health summary: a rejected token, refused access, active billing
/// hold / `past_due` grace window, or local vs cloud SDK build drift.
pub(crate) fn health_findings(report: &Value) -> Vec<DoctorFinding> {
    let mut findings = Vec::new();
    let p = &report["cloud_probe"];
    let auth_issue = match p["status"].as_str() {
        Some("ok") => {
            if let Some(hold) = p["workspace_hold"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            {
                Some((
                    format!("XCLoom Cloud workspace is on hold ({hold})"),
                    "run `xcloom whoami` or resolve workspace billing/pause state in the Console"
                        .to_string(),
                ))
            } else if let Some(grace) = p["payer_grace_until"]
                .as_f64()
                .filter(|g| g.is_finite() && *g > 0.0)
            {
                let utc = crate::cloud_api::format_unix_utc(&json!(grace));
                Some((
                    format!("XCLoom Cloud workspace payer billing is past_due (3-day grace until {utc} UTC)"),
                    "update the payer payment method in the Console before the grace deadline"
                        .to_string(),
                ))
            } else {
                None
            }
        }
        Some("held") => Some((
            format!(
                "XCLoom Cloud workspace is on billing hold (payer_plan_inactive): {}",
                p["detail"].as_str().unwrap_or("HTTP 402")
            ),
            "update the payer subscription or payment method in the Console, then run `xcloom whoami`"
                .to_string(),
        )),
        Some("unauthorized") => {
            if p["code"].as_str() == Some("token_owner_not_member") {
                Some((
                    "XCLoom Cloud account is no longer a member of the saved workspace (token_owner_not_member)"
                        .to_string(),
                    "run `xcloom login --workspace <slug>` to sign in to another workspace"
                        .to_string(),
                ))
            } else {
                Some((
                    "XCLoom Cloud rejected the saved token (expired or revoked)".to_string(),
                    "run `xcloom login`".to_string(),
                ))
            }
        }
        Some("forbidden") => {
            if p["code"].as_str() == Some("slot_paused") {
                Some((
                    "XCLoom Cloud workspace is paused by an operator (slot_paused)".to_string(),
                    "wait for an operator to resume the workspace, or run `xcloom login --workspace <slug>` to switch workspaces"
                        .to_string(),
                ))
            } else {
                Some((
                    format!(
                        "XCLoom Cloud refused access: {}",
                        p["detail"].as_str().unwrap_or("HTTP 403")
                    ),
                    "check the workspace in the XCLoom Console or run `xcloom whoami`".to_string(),
                ))
            }
        }
        _ => None,
    };
    if let Some((message, remediation)) = auth_issue {
        findings.push(DoctorFinding {
            check: "cloud_auth".to_string(),
            severity: "warn",
            message,
            remediation: Some(remediation),
        });
    }
    if let Some(drift) = toolchain_drift_finding(report) {
        findings.push(drift);
    }
    findings
}

#[cfg(test)]
#[path = "doctor_cloud_tests.rs"]
mod tests;
