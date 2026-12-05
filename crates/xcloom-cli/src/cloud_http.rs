//! Retrying HTTP calls to XCLoom Cloud and the remote build server, and strict JSON bodies.
//!
//! Cloudflare in front of the server answers with 408, 429, 5xx and its own 520-524 codes during
//! deploys and origin hiccups. A request that can be repeated safely is retried with exponential
//! backoff on all of them. A request that creates something (a build manifest, a build record)
//! is retried only when the response proves the origin never handled it, so a retry cannot create
//! a second build.

use anyhow::{anyhow, Context, Result};
use reqwest::StatusCode;
use serde_json::Value;
use std::time::Duration;

/// Whether repeating the request can change server state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Replay {
    /// GET, PUT, polling, read-only POST queries.
    Safe,
    /// A POST that creates a resource: retried only when the origin never saw it.
    OnlyIfUnprocessed,
}

/// Attempts and backoff of one call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetryPolicy {
    pub(crate) attempts: u32,
    pub(crate) base_delay: Duration,
    pub(crate) max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 5,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
        }
    }
}

impl RetryPolicy {
    /// Retry budget sized to bridge a ~10 s control-plane restart (0.5 + 1 + 2 + 4 + 8 = 15.5 s).
    pub(crate) fn for_control_plane_restart() -> Self {
        Self {
            attempts: 6,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(8),
        }
    }
}

/// Statuses a call retries, by replay class.
pub(crate) fn status_is_retryable(status: StatusCode, replay: Replay) -> bool {
    let code = status.as_u16();
    match replay {
        // 501 (not implemented) and 507 (storage full) are deterministic rejections that must
        // fail fast rather than burn the full restart retry budget.
        Replay::Safe => matches!(code, 408 | 429 | 500..=599) && !matches!(code, 501 | 507),
        // 503: the server or Cloudflare refused before handling it; 521-523: Cloudflare could
        // not reach the origin. 500, 502, 520 and 524 can follow a request the origin processed.
        Replay::OnlyIfUnprocessed => matches!(code, 408 | 429 | 503 | 521..=523),
    }
}

fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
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

fn backoff(policy: &RetryPolicy, attempt: u32, hint: Option<Duration>) -> Duration {
    hint.unwrap_or_else(|| {
        policy
            .base_delay
            .saturating_mul(1u32 << attempt.saturating_sub(1).min(16))
    })
    .min(policy.max_delay)
}

/// Returns `true` when an HTTP 503 response carries a structured `build_capacity_unavailable`
/// payload from the control plane, which must fail fast rather than silently sleep-retrying.
fn is_non_retryable_503_body(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            crate::source_sync::extract_json_error_code(&v)
                .map(|code| code == "build_capacity_unavailable")
        })
        .unwrap_or(false)
}

/// Returns `true` when an HTTP 409 response reports that an identical idempotent submission is
/// still in flight (`idempotency_in_progress`), which is safe to retry with the same key.
/// `idempotency_key_payload_mismatch` and all other 409s must fail fast.
fn is_retryable_409_body(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            crate::source_sync::extract_json_error_code(&v)
                .map(|code| code == "idempotency_in_progress")
        })
        .unwrap_or(false)
}

async fn sleep_or_yield(wait: Duration) {
    if wait.is_zero() {
        tokio::task::yield_now().await;
    } else {
        tokio::time::sleep(wait).await;
    }
}

fn maybe_attach_retry_after_secs(text: String, retry_hint: Option<Duration>) -> String {
    let Some(secs) = retry_hint.map(|d| d.as_secs()).filter(|&s| s > 0) else {
        return text;
    };
    if let Ok(mut v) = serde_json::from_str::<Value>(&text)
        && let Some(obj) = v.as_object_mut()
        && !obj.contains_key("retry_after_secs")
    {
        obj.insert("retry_after_secs".to_string(), serde_json::json!(secs));
        if let Ok(encoded) = serde_json::to_string(&v) {
            return encoded;
        }
    }
    text
}

/// Send the request `build` makes, retrying per `replay` and `policy`. Returns the final status
/// and body text; the caller decides what a non-success status means.
pub(crate) async fn send_with_retry(
    label: &str,
    replay: Replay,
    policy: RetryPolicy,
    build: impl Fn() -> reqwest::RequestBuilder,
) -> Result<(StatusCode, String)> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let last = attempt >= policy.attempts.max(1);
        match build().send().await {
            Ok(resp) => {
                let status = resp.status();
                let retry_hint = retry_after(&resp);
                if !last && status_is_retryable(status, replay) {
                    if status == StatusCode::SERVICE_UNAVAILABLE {
                        match resp.text().await {
                            Ok(text) => {
                                if is_non_retryable_503_body(&text) {
                                    return Ok((
                                        status,
                                        maybe_attach_retry_after_secs(text, retry_hint),
                                    ));
                                }
                            }
                            Err(_) if replay == Replay::Safe => {}
                            Err(err) => {
                                return Err(anyhow::Error::new(err.without_url())).with_context(
                                    || format!("{label}: reading the response body"),
                                );
                            }
                        }
                    }
                    let wait = backoff(&policy, attempt, retry_hint);
                    sleep_or_yield(wait).await;
                    continue;
                }
                let text = match resp.text().await {
                    Ok(t) => t,
                    Err(_) if !last && replay == Replay::Safe => {
                        sleep_or_yield(backoff(&policy, attempt, None)).await;
                        continue;
                    }
                    Err(err) => {
                        return Err(anyhow::Error::new(err.without_url()))
                            .with_context(|| format!("{label}: reading the response body"));
                    }
                };
                if !last
                    && replay == Replay::Safe
                    && status == StatusCode::CONFLICT
                    && is_retryable_409_body(&text)
                {
                    sleep_or_yield(backoff(&policy, attempt, retry_hint)).await;
                    continue;
                }
                if status == StatusCode::SERVICE_UNAVAILABLE && is_non_retryable_503_body(&text) {
                    return Ok((status, maybe_attach_retry_after_secs(text, retry_hint)));
                }
                return Ok((status, text));
            }
            // A connection that never opened did not reach the server; any other transport error
            // may have happened after the request was sent.
            Err(err) if !last && (replay == Replay::Safe || err.is_connect()) => {
                sleep_or_yield(backoff(&policy, attempt, None)).await;
            }
            Err(err) => {
                return Err(anyhow::Error::new(err.without_url()))
                    .with_context(|| format!("{label} failed after {attempt} attempt(s)"));
            }
        }
    }
}

/// The body of a successful response as JSON. A proxy page (HTML with status 200) or any other
/// non-JSON body is an error naming the call, never an empty object.
pub(crate) fn json_body(label: &str, text: &str) -> Result<Value> {
    serde_json::from_str(text).map_err(|err| {
        let snippet: String = text.trim().chars().take(120).collect();
        anyhow!("{label}: expected a JSON response, got {snippet:?} ({err})")
    })
}

#[cfg(test)]
#[path = "cloud_http_tests.rs"]
mod tests;
