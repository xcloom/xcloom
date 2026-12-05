//! In-app pairing for `xcloom preview --tunnel relay --live`.
//!
//! The phone cannot reach this Mac in relay mode, so the pairing link has to go through the
//! relay. Every `preview --live` run builds a new `.dev` app with a new pairing claim id
//! (`pcl_` + 32 lowercase hex, `XCLoomPairClaimId` in its `Info.plist`), kept in memory only,
//! and registers a 6-digit code for it with `POST <relay>/v1/edge/pair-codes` (room-create bearer
//! token) before the IPA is uploaded. The `.dev` app exchanges the code at that claim as a fallback.
//!
//! The same code and link are also registered in this Mac's host slot (`pclh_`, derived from the
//! persistent host key every `.dev` build carries as `XCLoomHostPubkey`), signed with that key so
//! no one else can replace it. The app exchanges the typed code at the host slot first, so an app
//! installed by an earlier run pairs with the newest code instead of meeting a spent claim. A
//! relay without host slots, or a run with `--ephemeral-host-key`, leaves only the `pcl_` claim,
//! which the app falls back to.
//!
//! The code and the pairing link never enter the `.dev` bundle, the IPA, the manifest or the
//! preview report.

use super::pair_code::{format_pair_code, generate_pair_code_digits, PAIR_CODE_TTL};
use crate::ota_cli::{no_redirect_http_client, random_hex};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::time::Duration;
use xcloom_core::edge_tunnel::{zeroize_string, TunnelKeyPair};

/// What became of the host slot registration of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostPairSlotRegistration {
    /// The code is in this `pclh_` slot too.
    Registered(String),
    /// No persistent host key (`--ephemeral-host-key`): the slot would change every run.
    NoPersistentKey,
    /// The relay refused or could not be reached; only the `pcl_` claim holds the code.
    Failed(String),
}

/// Time limit for one registration request.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(30);
/// Relay error details are cut to this many characters before they reach the terminal.
const MAX_RELAY_DETAIL_CHARS: usize = 200;
/// The relay refuses longer pairing links (`MAX_PAIR_URL_BYTES` in the worker).
const MAX_PAIR_URL_BYTES: usize = 2048;
const PAIR_URL_PREFIX: &str = "xcloom://edge-pair?";

/// A new pairing claim id from the OS CSPRNG: `pcl_` + 16 random bytes as lowercase hex.
pub(crate) fn generate_pair_claim_id() -> String {
    format!("pcl_{}", random_hex(16))
}

/// Why the relay would refuse `pair_url` (the worker's `validatePairUrl`): it must start with
/// `xcloom://edge-pair?`, be at most 2048 bytes, hold no whitespace or `<>"'` backtick or
/// backslash, name an `https://` relay without credentials, and carry a P-256 `host_pub`.
pub(crate) fn pair_url_problem(pair_url: &str) -> Option<&'static str> {
    if !pair_url.starts_with(PAIR_URL_PREFIX) {
        return Some("does not start with xcloom://edge-pair?");
    }
    if pair_url.len() > MAX_PAIR_URL_BYTES {
        return Some("is longer than 2048 bytes");
    }
    if pair_url
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\'))
    {
        return Some("contains whitespace, a quote, an angle bracket or a backslash");
    }
    let Ok(parsed) = reqwest::Url::parse(pair_url) else {
        return Some("is not a URL");
    };
    let param = |name: &str| {
        parsed
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    match reqwest::Url::parse(&param("relay")) {
        Ok(relay)
            if relay.scheme() == "https"
                && relay.username().is_empty()
                && relay.password().is_none() => {}
        _ => return Some("has no https relay without credentials"),
    }
    if TunnelKeyPair::parse_peer_public_key_x963_b64(&param("host_pub")).is_err() {
        return Some("has no valid P-256 host_pub");
    }
    None
}

/// JSON body of `POST /v1/edge/pair-codes`. `host_sig` goes with a `pclh_` claim only.
pub(crate) fn pair_code_registration_body(
    claim_id: &str,
    code_digits: &str,
    pair_url: &str,
    ttl: Duration,
    host_sig: Option<&str>,
) -> Value {
    let mut body = json!({
        "claim_id": claim_id,
        "code": code_digits,
        "pair_url": pair_url,
        "ttl_secs": ttl.as_secs(),
    });
    if let Some(sig) = host_sig {
        body["host_sig"] = json!(sig);
    }
    body
}

/// Body of the host slot registration: this Mac's slot, the same code and link, and the host
/// key's signature over them.
pub(crate) fn host_pair_slot_registration_body(
    host_key: &TunnelKeyPair,
    code_digits: &str,
    pair_url: &str,
    ttl: Duration,
) -> Value {
    let slot = host_key.host_pair_slot();
    let sig = host_key.sign_host_pair_slot(&slot, code_digits, pair_url);
    pair_code_registration_body(&slot, code_digits, pair_url, ttl, Some(&sig))
}

fn relay_error_detail(body: &str) -> String {
    let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let parts: Vec<&str> = ["error", "detail"]
        .iter()
        .filter_map(|k| parsed[*k].as_str())
        .filter(|s| !s.is_empty())
        .collect();
    parts
        .join(": ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_RELAY_DETAIL_CHARS)
        .collect()
}

/// Classify the relay's answer to a registration. `Ok(expires_at_ms)` only for a 201 with
/// `ok: true`, the same claim id and an expiry; everything else is a message for the user.
pub(crate) fn classify_pair_code_registration(
    status: u16,
    body: &str,
    claim_id: &str,
) -> std::result::Result<u64, String> {
    let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    if status == 201 {
        return match (
            parsed["ok"].as_bool(),
            parsed["claim_id"].as_str(),
            parsed["expires_at_ms"].as_u64(),
        ) {
            (Some(true), Some(id), Some(at)) if id == claim_id && at > 0 => Ok(at),
            _ => Err(
                "relay answered HTTP 201 without ok, the same claim_id and expires_at_ms; the relay and this xcloom disagree on the pair-code protocol"
                    .to_string(),
            ),
        };
    }
    let detail = relay_error_detail(body);
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!(" ({detail})")
    };
    Err(match (status, parsed["error"].as_str().unwrap_or("")) {
        (400, "invalid_claim_id") if claim_id.starts_with("pclh_") => format!(
            "relay does not know host slots (HTTP 400){detail}; update the relay so apps from earlier runs can use new codes"
        ),
        (403, "invalid_host_signature") => format!(
            "relay refused the host key signature for slot {claim_id} (HTTP 403){detail}"
        ),
        (400, "invalid_pair_url") => format!(
            "relay refused the pairing link (HTTP 400){detail}; the relay URL must be https:// and the link at most 2048 bytes"
        ),
        (400, _) => format!("relay rejected the pair code registration as invalid (HTTP 400){detail}"),
        (401, _) | (403, _) => format!(
            "relay refused the token for pair code registration (HTTP {status}){detail}; pass the relay's room-create token with --relay-token"
        ),
        (409, _) => format!(
            "relay already holds a live pair code for claim {claim_id} (HTTP 409){detail}; run xcloom preview --live again for a new claim"
        ),
        (404 | 405, _) => format!(
            "relay has no pair-code endpoint (HTTP {status}){detail}; update the relay to a version that serves POST /v1/edge/pair-codes, or use --tunnel cloudflare"
        ),
        (503, _) => format!("relay has no room-create authentication configured (HTTP 503){detail}"),
        (other, _) => format!("relay answered HTTP {other} to the pair code registration{detail}"),
    })
}

/// A code registered at the relay, ready to show on this terminal only.
pub(crate) struct RegisteredPairCode {
    digits: String,
    pub(crate) expires_at_ms: u64,
    pub(crate) host_pair_slot: HostPairSlotRegistration,
}

impl Drop for RegisteredPairCode {
    fn drop(&mut self) {
        zeroize_string(&mut self.digits);
    }
}

impl RegisteredPairCode {
    /// `482-915`, for the terminal.
    pub(crate) fn display(&self) -> String {
        format_pair_code(&self.digits, '-')
    }

    /// Seconds the code stays valid, counted from `now_ms` (Unix milliseconds).
    pub(crate) fn valid_secs(&self, now_ms: u64) -> u64 {
        self.expires_at_ms.saturating_sub(now_ms) / 1000
    }
}

/// Wall-clock Unix milliseconds, to compare with the relay's `expires_at_ms`.
pub(crate) fn unix_millis_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `Pair code: 482-915 (valid 24 h)`. The lifetime is rounded to the nearest minute, so a relay
/// clock a few seconds off still prints the requested 24 hours, then shown as hours and minutes
/// (`23 h 58 min`), minutes below an hour (`45 min`), or seconds below a minute (`45 s`).
pub(crate) fn pair_code_banner(display: &str, valid_secs: u64) -> String {
    let minutes = (valid_secs + 30) / 60;
    let validity = match (valid_secs, minutes / 60, minutes % 60) {
        (0..=59, _, _) => format!("{valid_secs} s"),
        (_, 0, m) => format!("{m} min"),
        (_, h, 0) => format!("{h} h"),
        (_, h, m) => format!("{h} h {m} min"),
    };
    format!("Pair code: {display} (valid {validity})")
}

/// One `POST /v1/edge/pair-codes`: `Ok(expires_at_ms)` or a message for the user.
async fn post_pair_code(
    http: &reqwest::Client,
    url: &str,
    bearer: &str,
    body: Value,
    claim_id: &str,
) -> std::result::Result<u64, String> {
    let resp = http
        .post(url)
        .bearer_auth(bearer)
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            format!(
                "could not register the pair code at {url}: {}",
                e.without_url()
            )
        })?;
    drop(body);
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    classify_pair_code_registration(status, &text, claim_id)
}

/// The line under the code. With a host slot, apps installed by earlier runs of this Mac take the
/// code too; without one, the user is told why they need the QR code.
pub(crate) fn pair_code_hint(host_pair_slot: &HostPairSlotRegistration) -> String {
    match host_pair_slot {
        HostPairSlotRegistration::Registered(_) => "Enter it in any .dev app built by this Mac (earlier runs too), or scan the pairing QR code above. A rerun prints a new code.".to_string(),
        HostPairSlotRegistration::NoPersistentKey => "Enter it in the .dev app from this run, or scan the pairing QR code above. With --ephemeral-host-key, apps from earlier runs pair by QR code only.".to_string(),
        HostPairSlotRegistration::Failed(msg) => format!(
            "Enter it in the .dev app from this run, or scan the pairing QR code above. Apps from earlier runs pair by QR code only: {msg}"
        ),
    }
}

/// Generate a fresh 6-digit code and register it for `claim_id` at `relay_api_base`, then, with
/// the persistent `host_key`, in that key's host slot. A failure of the first is an
/// `XCLOOM-PREVIEW-RELAY-UNAVAILABLE` error (the app could not pair without it); a failure of the
/// second is reported in `host_pair_slot` and the run goes on.
pub(crate) async fn register_relay_pair_code(
    relay_api_base: &str,
    bearer: &str,
    claim_id: &str,
    pair_url: &str,
    host_key: Option<&TunnelKeyPair>,
) -> Result<RegisteredPairCode> {
    if let Some(problem) = pair_url_problem(pair_url) {
        return Err(anyhow!(
            "XCLOOM-PREVIEW-RELAY-UNAVAILABLE: the pairing link {problem}, so the relay would refuse it"
        ));
    }
    let url = format!(
        "{}/v1/edge/pair-codes",
        relay_api_base.trim_end_matches('/')
    );
    let mut code = RegisteredPairCode {
        digits: generate_pair_code_digits(),
        expires_at_ms: 0,
        host_pair_slot: HostPairSlotRegistration::NoPersistentKey,
    };
    let http = no_redirect_http_client(REGISTER_TIMEOUT)?;
    let body = pair_code_registration_body(claim_id, &code.digits, pair_url, PAIR_CODE_TTL, None);
    code.expires_at_ms = post_pair_code(&http, &url, bearer, body, claim_id)
        .await
        .map_err(|msg| anyhow!("XCLOOM-PREVIEW-RELAY-UNAVAILABLE: {msg}"))?;
    if let Some(key) = host_key {
        let slot = key.host_pair_slot();
        let body = host_pair_slot_registration_body(key, &code.digits, pair_url, PAIR_CODE_TTL);
        code.host_pair_slot = match post_pair_code(&http, &url, bearer, body, &slot).await {
            Ok(_) => HostPairSlotRegistration::Registered(slot),
            Err(msg) => HostPairSlotRegistration::Failed(msg),
        };
    }
    Ok(code)
}

#[cfg(test)]
#[path = "relay_pair_tests.rs"]
mod tests;
