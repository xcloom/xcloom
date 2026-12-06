//! Single-claim manifest and range-aware `.ipa` download HTTP handlers for `xcloom preview`.

use crate::preview_cli::{
    claim_phase, parse_content_range_bounds, record_preview_downloaded_range, ClaimPhase,
    PreviewHubState,
};
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use futures_util::stream::Stream;
use serde_json::json;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Instant;
use xcloom_core::edge_tunnel::constant_time_eq_bytes;
use xcloom_pack::ota::{generate_ota_manifest_plist, serve_ipa_file_range};

pub(crate) async fn handle_single_claim_manifest(
    State(state): State<PreviewHubState>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let (ipa_url, bid, ver, title) = {
        let mut guard = match state.slot.lock() {
            Ok(g) => g,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        if !constant_time_eq_bytes(guard.claim_token.as_bytes(), token.as_bytes()) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let now = Instant::now();
        match claim_phase(&guard, now) {
            ClaimPhase::Closed => {
                return (
                    StatusCode::GONE,
                    Json(json!({"ok": false, "error": "manifest_claim_consumed"})),
                )
                    .into_response();
            }
            // iOS may fetch the manifest again while the same install is still downloading.
            ClaimPhase::Downloading => {}
            ClaimPhase::Open => {
                guard.claimed = true;
                guard.claimed_at = Some(now);
            }
        }
        let ipa_url = format!(
            "{}/ipa/{}/app.ipa",
            guard.public_base_url, guard.artifact.token
        );
        (
            ipa_url,
            guard.artifact.bundle_id.clone(),
            guard.artifact.version.clone(),
            guard.artifact.title.clone(),
        )
    };
    let Ok(xml_bytes) = generate_ota_manifest_plist(&ipa_url, &bid, &ver, &title) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut resp = (StatusCode::OK, xml_bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Stream wrapper that records a downloaded IPA byte range, retires the single-claim IPA, and
/// wakes `--once` ONLY after every expected byte of the response body has finished streaming.
struct PreviewIpaCompletionStream<S> {
    inner: Pin<Box<S>>,
    state: PreviewHubState,
    token: String,
    start: u64,
    end_inclusive: u64,
    expected_bytes: u64,
    yielded_bytes: u64,
    ipa_size: u64,
    finished: bool,
}

impl<S> PreviewIpaCompletionStream<S> {
    fn mark_completed_if_full(&mut self) {
        if self.finished || self.yielded_bytes < self.expected_bytes {
            return;
        }
        self.finished = true;
        let retired_now = if let Ok(mut guard) = self.state.slot.lock() {
            if !art_token_mismatch(&guard.artifact.token, &self.token)
                && record_preview_downloaded_range(
                    &mut guard.downloaded_ranges,
                    self.start,
                    self.end_inclusive,
                    self.ipa_size,
                )
            {
                guard.ipa_retired = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        if retired_now {
            self.state.once_notify.notify_waiters();
            self.state.once_notify.notify_one();
        }
    }
}

impl<S, E> Stream for PreviewIpaCompletionStream<S>
where
    S: Stream<Item = std::result::Result<Bytes, E>>,
{
    type Item = std::result::Result<Bytes, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                self.yielded_bytes = self.yielded_bytes.saturating_add(chunk.len() as u64);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => {
                self.mark_completed_if_full();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> Drop for PreviewIpaCompletionStream<S> {
    fn drop(&mut self) {
        self.mark_completed_if_full();
    }
}

pub(crate) async fn handle_dynamic_ipa_download(
    State(state): State<PreviewHubState>,
    AxumPath(token): AxumPath<String>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> Response {
    let (art, ipa_size) = {
        let Ok(guard) = state.slot.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        if art_token_mismatch(&guard.artifact.token, &token) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if claim_phase(&guard, Instant::now()) != ClaimPhase::Downloading {
            return (
                StatusCode::GONE,
                Json(json!({"ok": false, "error": "ipa_claim_not_active_or_expired"})),
            )
                .into_response();
        }
        (guard.artifact.clone(), guard.ipa_size)
    };
    let resp = serve_ipa_file_range(&art.ipa_path, method.clone(), &headers).await;

    // Wrap GET response bodies so multi-range HTTP 206 downloads retire the IPA and wake `--once`
    // ONLY after the body actually finishes streaming (preventing mid-download truncation).
    if method == axum::http::Method::GET && ipa_size > 0 {
        let served_bounds: Option<(u64, u64)> = match resp.status() {
            StatusCode::OK => Some((0, ipa_size - 1)),
            StatusCode::PARTIAL_CONTENT => resp
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_bounds)
                .filter(|&(_, _, total)| total == ipa_size)
                .map(|(s, e, _)| (s, e)),
            _ => None,
        };
        if let Some((start, end_inclusive)) = served_bounds {
            let expected_bytes = end_inclusive.saturating_sub(start).saturating_add(1);
            let (mut parts, body) = resp.into_parts();
            parts
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            let wrapped = PreviewIpaCompletionStream {
                inner: Box::pin(body.into_data_stream()),
                state,
                token,
                start,
                end_inclusive,
                expected_bytes,
                yielded_bytes: 0,
                ipa_size,
                finished: false,
            };
            return Response::from_parts(parts, Body::from_stream(wrapped));
        }
    }
    resp
}

fn art_token_mismatch(expected: &str, actual: &str) -> bool {
    expected.is_empty() || !constant_time_eq_bytes(expected.as_bytes(), actual.as_bytes())
}

/// Rendered QR artifacts for a preview `install_url` written alongside `preview-report.json`.
pub(crate) struct PreviewQrArtifacts {
    pub version: u8,
    pub utf8: String,
    pub svg: String,
    pub svg_path: std::path::PathBuf,
    pub png_path: std::path::PathBuf,
}

/// Encode `install_url` (`https://.../install/<token>`) into a QR code and write `qr.txt`,
/// `qr.svg`, and high-contrast `qr.png` (`quiet_zone = 4`, `module_px = 8`) with `0600` perms.
pub(crate) fn write_preview_qr_artifacts(
    stage_root: &std::path::Path,
    install_url: &str,
) -> anyhow::Result<PreviewQrArtifacts> {
    let qr_matrix = crate::qr::encode_qr_matrix(install_url.as_bytes(), crate::qr::QrEcLevel::M)?;
    let utf8 = crate::qr::render_qr_utf8_half_blocks(&qr_matrix);
    let svg = crate::qr::render_qr_svg(&qr_matrix, 4);
    let png = crate::qr::render_qr_png(&qr_matrix, 4, 8)?;
    let txt_path = stage_root.join("qr.txt");
    let svg_path = stage_root.join("qr.svg");
    let png_path = stage_root.join("qr.png");
    crate::preview_cli::write_private_file_0600(&txt_path, utf8.as_bytes())?;
    crate::preview_cli::write_private_file_0600(&svg_path, svg.as_bytes())?;
    crate::preview_cli::write_private_file_0600(&png_path, &png)?;
    Ok(PreviewQrArtifacts {
        version: qr_matrix.version,
        utf8,
        svg,
        svg_path,
        png_path,
    })
}

/// Build the initial single-line startup ready JSON event emitted to stdout before
/// `run_live_preview_loop` under `xcloom preview --live --json`.
///
/// The transient `pair_code` is attached ONLY to this live stdout line for the calling host
/// terminal/agent and is never written to `preview-report.json`, the `.ipa`, or install HTML.
pub(crate) fn build_live_ready_json_event(
    report: &serde_json::Value,
    pair_code: Option<&str>,
) -> serde_json::Value {
    let mut ready = report.clone();
    if let Some(obj) = ready.as_object_mut() {
        obj.insert(
            "schema_version".to_string(),
            serde_json::json!(xcloom_pack::live_preview::LIVE_EVENT_SCHEMA_VERSION),
        );
        obj.insert("event".to_string(), serde_json::json!("ready"));
        if let Some(rid) = report["room_id"].as_str().filter(|r| !r.trim().is_empty()) {
            obj.insert(
                "wait_command".to_string(),
                serde_json::json!(crate::tunnel_cli::status_wait::wait_hint_command(rid)),
            );
        }
        if let Some(code) = pair_code.filter(|s| !s.trim().is_empty()) {
            obj.insert("pair_code".to_string(), serde_json::json!(code));
        }
    }
    ready
}
