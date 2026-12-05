//! HTTP error mapping, JSON body decoding, artifact safety helpers, and base64 encoding.

use axum::body::Bytes;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

/// PNG 8-byte file signature (`\x89PNG\r\n\x1a\n`).
pub(super) const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

pub(crate) type ApiError = (StatusCode, Json<Value>);
pub(crate) type ApiResult<T> = std::result::Result<T, ApiError>;

pub(crate) fn json_error(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (
        status,
        Json(json!({
            "ok": false,
            "error": msg.into(),
        })),
    )
}

pub(super) fn map_anyhow_error(err: anyhow::Error) -> ApiError {
    let full = format!("{err:#}");
    let lower = full.to_ascii_lowercase();
    let status = if lower.contains("forbidden")
        || lower.contains("disallowed")
        || lower.contains("untrusted")
        || lower.contains("plugin")
        || lower.contains("symlink escape")
        || lower.contains("escaped worktree confinement")
        || lower.contains("refusing to delete")
        || lower.contains("refusing to read symlink")
        || lower.contains("refusing to compile symlink")
    {
        StatusCode::FORBIDDEN
    } else if lower.contains("unsafe ")
        || lower.contains("path traversal")
        || lower.contains("empty relative path")
        || lower.contains("non-directory parent")
        || lower.contains("invalid node id")
        || lower.contains("invalid characters in node id")
        || lower.contains("invalid swift module")
        || lower.contains("invalid swift member token")
        || lower.contains("invalid modifier")
        || lower.contains("modifier rewrite requires")
        || lower.contains("no inspectable swiftui modifiers")
        || lower.contains("no swiftui modifier found")
        || lower.contains("out of range")
        || lower.contains("swift flag")
        || lower.contains("compiler flag")
        || lower.contains("response file")
        || lower.contains("exceeds 16 mib")
        || lower.contains("must not be empty")
        || lower.contains("no measurable feel evidence")
        || lower.contains("unsupported budget_mode")
        || lower.contains("unsupported canvas build platform")
    {
        StatusCode::BAD_REQUEST
    } else if lower.contains("exceeds limit") {
        StatusCode::PAYLOAD_TOO_LARGE
    } else if lower.contains("conflict")
        || lower.contains("no recorded fork base")
        || lower.contains("motion capture unavailable")
        || lower.contains("cannot export pr visual evidence")
        || lower.contains("cannot rewrite modifier")
    {
        if lower.contains("cannot rewrite modifier") {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::CONFLICT
        }
    } else if lower.contains("not found")
        || lower.contains("missing root node")
        || lower.contains("no golden seed")
    {
        StatusCode::NOT_FOUND
    } else if lower.contains("swiftc hot-patch compilation failed")
        || lower.contains("clang failed compiling")
        || lower.contains("feel_gate_failed")
        || lower.contains("feel_gate_unavailable")
    {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    json_error(status, full)
}

pub(crate) fn parse_optional_json<T: Default + DeserializeOwned>(body: &Bytes) -> ApiResult<T> {
    if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice(body)
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")))
}

pub(crate) fn parse_required_json<T: DeserializeOwned>(body: &Bytes) -> ApiResult<T> {
    serde_json::from_slice(body)
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")))
}

pub(super) fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

pub(super) fn write_artifact_if_safe(path: &Path, bytes: &[u8]) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return;
    }
    if let Some(parent) = path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return;
            }
        } else {
            let _ = fs::create_dir_all(parent);
        }
    }
    let _ = fs::write(path, bytes);
}

pub(super) fn bytes_response(content_type: &'static str, bytes: Vec<u8>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, headers, bytes).into_response()
}

pub(super) fn encode_base64(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input)
}

pub(super) fn infer_swift_module_name(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    let candidate = if parts.len() >= 3 && (parts[0] == "Sources" || parts[0] == "Apps") {
        parts[1]
    } else {
        "App"
    };
    let mut clean = String::with_capacity(candidate.len());
    for ch in candidate.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            clean.push(ch);
        }
    }
    if clean.is_empty() || clean.as_bytes()[0].is_ascii_digit() {
        "App".to_string()
    } else {
        clean
    }
}
