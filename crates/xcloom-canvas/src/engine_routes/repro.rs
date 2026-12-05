use super::http::{read_confined_repo_file_nofollow, workspace_roots, EngineError};
use super::MAX_XCLR_CAPSULE_BYTES;
use crate::server::{ApiResult, CanvasServerState};
use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use xcloom_repro::{unseal_capsule_envelope, ExchangeBody, ReproCapsuleEnvelope, VirtualClockSpec};

#[derive(Debug, Clone, Deserialize)]
pub struct ReproInspectRequest {
    #[serde(default)]
    pub capsule_path_rel: Option<String>,
    #[serde(default)]
    pub capsule_base64: Option<String>,
    pub org_key_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReproSqliteSliceMeta {
    pub name: String,
    pub byte_len: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReproNetworkExchangeMeta {
    pub method: String,
    /// Path component only (query string stripped so un-scrubbed tokens in query params never leak).
    pub path: String,
    pub status: u16,
    pub body_kind: String,
    pub request_header_count: usize,
    pub response_header_count: usize,
    pub recorded_at_unix_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReproBreadcrumbMeta {
    pub timestamp_unix_ms: i64,
    pub kind: String,
    pub target: String,
    pub metadata_key_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReproSqliteWalMeta {
    pub database_label: String,
    pub captured_at_unix_ms: i64,
    pub page_size: u32,
    pub is_wal_mode: bool,
    pub total_pages_in_file: u32,
    pub wal_active_frames: usize,
    pub wal_commit_frames: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReproInspectResponse {
    pub ok: bool,
    pub capsule_bytes: usize,
    pub virtual_clock: VirtualClockSpec,
    pub keychain_entries_count: usize,
    pub keychain_services: Vec<String>,
    pub user_defaults_key_count: usize,
    pub user_defaults_keys: Vec<String>,
    pub sqlite_slice_count: usize,
    pub sqlite_slices: Vec<ReproSqliteSliceMeta>,
    pub sqlite_wal_snapshot_count: usize,
    pub sqlite_wal_snapshots: Vec<ReproSqliteWalMeta>,
    pub network_exchange_count: usize,
    pub network_exchanges: Vec<ReproNetworkExchangeMeta>,
    pub ui_breadcrumb_count: usize,
    pub ui_breadcrumbs: Vec<ReproBreadcrumbMeta>,
}

fn parse_org_key_hex(org_key_hex: &str) -> Result<[u8; 32], EngineError> {
    let trimmed = org_key_hex.trim();
    let decoded = hex::decode(trimmed).map_err(|_| {
        EngineError::BadRequest("org_key_hex must be 64 valid hexadecimal characters".into())
    })?;
    if decoded.len() != 32 {
        return Err(EngineError::BadRequest(format!(
            "org_key_hex must decode to exactly 32 bytes (got {})",
            decoded.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Project ONLY structural metadata from an unsealed `ReproCapsuleEnvelope`.
/// Runs `scrubbed()` as defense-in-depth AND omits all header values, bodies, query strings,
/// user_defaults values, breadcrumb metadata values, keychain secret/shadow values, and SQLite bytes.
fn summarize_repro_envelope(
    envelope: &ReproCapsuleEnvelope,
    capsule_bytes: usize,
) -> ReproInspectResponse {
    let scrubbed_env = envelope.scrubbed();
    let scrubbed = scrubbed_env.payload;

    let keychain_services: Vec<String> = scrubbed
        .keychain_shadow
        .entries
        .iter()
        .map(|e| e.service.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let user_defaults_keys: Vec<String> = scrubbed
        .user_defaults_json
        .as_object()
        .map(|obj| {
            obj.keys()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();

    let sqlite_slices: Vec<ReproSqliteSliceMeta> = scrubbed
        .sqlite_slices
        .iter()
        .map(|(name, bytes)| ReproSqliteSliceMeta {
            name: name.clone(),
            byte_len: bytes.len(),
        })
        .collect();

    let sqlite_wal_snapshots: Vec<ReproSqliteWalMeta> = scrubbed_env
        .sqlite_wal_snapshots
        .iter()
        .map(|snap| ReproSqliteWalMeta {
            database_label: snap.database_label.clone(),
            captured_at_unix_ms: snap.captured_at_unix_ms,
            page_size: snap.db_header.page_size,
            is_wal_mode: snap.db_header.is_wal_mode,
            total_pages_in_file: snap.total_pages_in_file,
            wal_active_frames: snap
                .wal
                .as_ref()
                .map_or(0, |w| w.active_frames_matching_salt),
            wal_commit_frames: snap.wal.as_ref().map_or(0, |w| w.commit_frames_observed),
        })
        .collect();

    let network_exchanges: Vec<ReproNetworkExchangeMeta> = scrubbed
        .network_exchanges
        .iter()
        .map(|ex| {
            let path_only = ex
                .path_and_query
                .split('?')
                .next()
                .unwrap_or("")
                .to_string();
            let body_kind = match &ex.body {
                ExchangeBody::Bytes { .. } => "bytes",
                ExchangeBody::Sse { .. } => "sse",
                ExchangeBody::WebSocket { .. } => "web_socket",
            }
            .to_string();
            ReproNetworkExchangeMeta {
                method: ex.method.clone(),
                path: path_only,
                status: ex.status,
                body_kind,
                request_header_count: ex.request_headers.len(),
                response_header_count: ex.response_headers.len(),
                recorded_at_unix_ms: ex.recorded_at_unix_ms,
            }
        })
        .collect();

    let ui_breadcrumbs: Vec<ReproBreadcrumbMeta> = scrubbed
        .ui_breadcrumbs
        .iter()
        .map(|bc| ReproBreadcrumbMeta {
            timestamp_unix_ms: bc.timestamp_unix_ms,
            kind: bc.kind.clone(),
            target: bc.target.clone(),
            metadata_key_count: bc.metadata.len(),
        })
        .collect();

    ReproInspectResponse {
        ok: true,
        capsule_bytes,
        virtual_clock: scrubbed.virtual_clock,
        keychain_entries_count: scrubbed.keychain_shadow.entries.len(),
        keychain_services,
        user_defaults_key_count: user_defaults_keys.len(),
        user_defaults_keys,
        sqlite_slice_count: sqlite_slices.len(),
        sqlite_slices,
        sqlite_wal_snapshot_count: sqlite_wal_snapshots.len(),
        sqlite_wal_snapshots,
        network_exchange_count: network_exchanges.len(),
        network_exchanges,
        ui_breadcrumb_count: ui_breadcrumbs.len(),
        ui_breadcrumbs,
    }
}

pub(super) async fn handle_repro_inspect(
    State(state): State<CanvasServerState>,
    Json(req): Json<ReproInspectRequest>,
) -> ApiResult<Json<ReproInspectResponse>> {
    let org_key = parse_org_key_hex(&req.org_key_hex).map_err(EngineError::into_api_error)?;
    let (repo_root, _canvas_dir) = workspace_roots(&state).await;

    let res = tokio::task::spawn_blocking(move || -> Result<ReproInspectResponse, EngineError> {
        let capsule_bytes = if let Some(b64) = req
            .capsule_base64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            // Base64 expands 3 bytes to 4 chars (+ padding).
            let max_b64_len = (MAX_XCLR_CAPSULE_BYTES / 3 + 2) * 4;
            if b64.len() as u64 > max_b64_len {
                return Err(EngineError::PayloadTooLarge(format!(
                    "capsule_base64 exceeds maximum decoded size of {MAX_XCLR_CAPSULE_BYTES} bytes"
                )));
            }
            let decoded = BASE64_STANDARD.decode(b64).map_err(|e| {
                EngineError::BadRequest(format!("invalid base64 in capsule_base64: {e}"))
            })?;
            if decoded.len() as u64 > MAX_XCLR_CAPSULE_BYTES {
                return Err(EngineError::PayloadTooLarge(format!(
                    "capsule payload ({} bytes) exceeds maximum {MAX_XCLR_CAPSULE_BYTES} bytes",
                    decoded.len()
                )));
            }
            decoded
        } else if let Some(rel) = req
            .capsule_path_rel
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            read_confined_repo_file_nofollow(&repo_root, rel, MAX_XCLR_CAPSULE_BYTES)?
        } else {
            return Err(EngineError::BadRequest(
                "repro/inspect requires either 'capsule_path_rel' or 'capsule_base64'".into(),
            ));
        };

        let envelope = unseal_capsule_envelope(&capsule_bytes, &org_key).map_err(|e| {
            EngineError::BadRequest(format!("failed to unseal XCLR capsule: {e:#}"))
        })?;

        Ok(summarize_repro_envelope(&envelope, capsule_bytes.len()))
    })
    .await
    .map_err(|e| EngineError::Internal(format!("repro inspect task failed: {e}")).into_api_error())?
    .map_err(EngineError::into_api_error)?;

    Ok(Json(res))
}
