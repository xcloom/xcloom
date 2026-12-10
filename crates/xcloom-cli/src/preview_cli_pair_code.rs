//! The local preview hub's install page (`GET /install/:token`) and the 6-digit pairing code
//! helpers that `xcloom preview --tunnel relay --live` uses.
//!
//! The install page only installs the app; it takes no pairing code. A relay-mode `.dev` app
//! takes the code itself (Pair with Mac, `preview_cli/relay_pair.rs`); an app from a local hub
//! pairs with the pairing link or its QR code.

use crate::preview_cli::{claim_phase, ClaimPhase, PreviewHubState};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngExt;
use serde_json::json;
use std::time::{Duration, Instant};
use xcloom_core::edge_tunnel::constant_time_eq_bytes;
use xcloom_pack::ota::{install_page_for_request, install_page_response};

/// Pairing code lifetime: one day, so a code shown at build time still works when the phone is
/// picked up hours later. Five wrong tries lock it and it works once, whatever its lifetime.
pub(crate) const PAIR_CODE_TTL: Duration = Duration::from_secs(86_400);

/// A fresh 6-digit pairing code (`000000..=999999`) from the OS CSPRNG, for the relay code
/// `xcloom preview --tunnel relay --live` registers.
pub(crate) fn generate_pair_code_digits() -> String {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let n: u32 = rng.random_range(0..1_000_000);
    format!("{n:06}")
}

/// `"482917"` as `"482 917"` (`sep = ' '`) or `"482-917"` (`sep = '-'`) for the Mac terminal.
/// The app strips spaces and hyphens before sending the code.
pub(crate) fn format_pair_code(digits: &str, sep: char) -> String {
    match (digits.get(..3), digits.get(3..)) {
        (Some(head), Some(tail)) if digits.len() == 6 => format!("{head}{sep}{tail}"),
        _ => digits.to_string(),
    }
}

/// `410` for a single-claim link that was used or expired: the expired status page for a
/// browser, the JSON error for other clients.
pub(crate) fn closed_claim_response(
    headers: &HeaderMap,
    artifact: &xcloom_pack::ota::OtaArtifact,
) -> Response {
    if !xcloom_pack::ota::request_prefers_html(headers) {
        return (
            StatusCode::GONE,
            Json(json!({"ok": false, "error": "manifest_claim_consumed_or_expired"})),
        )
            .into_response();
    }
    let version = match (
        artifact.version.trim(),
        artifact.build.as_deref().map(str::trim).unwrap_or(""),
    ) {
        ("", _) => None,
        (v, "") => Some(v.to_string()),
        (v, b) => Some(format!("{v} ({b})")),
    };
    xcloom_pack::ota::status_page_response(
        StatusCode::GONE,
        headers,
        xcloom_pack::ota::OtaStatusKind::Expired {
            app_name: Some(artifact.title.clone()).filter(|t| !t.trim().is_empty()),
            version,
            expired_at_unix: None,
        },
    )
}

/// `GET /install/:token` handler for `xcloom preview` local hubs: the standard mobile Safari
/// install page, with no pairing form.
pub(crate) async fn handle_single_claim_install_page(
    State(state): State<PreviewHubState>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let now = Instant::now();
    let page = {
        let guard = match state.slot.lock() {
            Ok(g) => g,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        if !constant_time_eq_bytes(guard.claim_token.as_bytes(), token.as_bytes()) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if claim_phase(&guard, now) == ClaimPhase::Closed {
            return closed_claim_response(&headers, &guard.artifact);
        }
        let manifest_url = format!(
            "{}/ota/claim/{}/manifest.plist",
            guard.public_base_url, guard.claim_token
        );
        let mut page = install_page_for_request(&headers);
        page.title = guard.artifact.title.clone();
        page.bundle_id = guard.artifact.bundle_id.clone();
        page.version = guard.artifact.version.clone();
        page.build = guard.artifact.build.clone();
        page.branch = guard.artifact.branch.clone();
        page.commit = guard.artifact.commit.clone();
        page.ipa_bytes = (guard.ipa_size > 0).then_some(guard.ipa_size);
        page.manifest_https_url = manifest_url;
        page.page_url = format!("{}/install/{}", guard.public_base_url, guard.claim_token);
        let left = guard.expires_at.saturating_duration_since(now);
        page.expires_at_unix = Some(page.now_unix.saturating_add(left.as_secs()));
        page
    };
    install_page_response(page)
}
