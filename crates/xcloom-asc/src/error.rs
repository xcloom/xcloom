use crate::redact::{redact_tokens, truncate_chars};
use serde::{Deserialize, Serialize};

/// Error wrapper preserving the exact list of App Store Connect write calls that already
/// executed on the server before a later step failed mid-flight.
#[derive(Debug, Clone)]
pub struct AscWriteTrackedError {
    pub message: String,
    pub asc_write_calls: Vec<String>,
}

impl std::fmt::Display for AscWriteTrackedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AscWriteTrackedError {}

/// Attach any recorded `asc_write_calls` to an error so callers (CLI JSON/stderr, worker finish)
/// can report partial ASC mutations that completed before failure.
pub fn attach_asc_write_calls(err: anyhow::Error, calls: Vec<String>) -> anyhow::Error {
    if calls.is_empty() {
        return err;
    }
    let mut merged = extract_asc_write_calls(&err);
    for c in calls {
        if !merged.contains(&c) {
            merged.push(c);
        }
    }
    let message = format!("{err:#}");
    anyhow::Error::new(AscWriteTrackedError {
        message,
        asc_write_calls: merged,
    })
}

/// Extract any `asc_write_calls` attached along an error chain.
pub fn extract_asc_write_calls(err: &anyhow::Error) -> Vec<String> {
    err.chain()
        .find_map(|e| e.downcast_ref::<AscWriteTrackedError>())
        .map(|w| w.asc_write_calls.clone())
        .unwrap_or_default()
}
/// One entry of an App Store Connect JSON:API `ErrorResponse.errors` array.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AscApiErrorItem {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub detail: String,
}

/// Structured failure of an App Store Connect API call (non-2xx response).
#[derive(Debug, Clone)]
pub struct AscApiError {
    pub method: String,
    /// Request path without query string (e.g. `/v1/certificates`).
    pub path: String,
    pub status: u16,
    pub status_line: String,
    pub errors: Vec<AscApiErrorItem>,
    /// Response body with bearer tokens redacted, truncated.
    pub body: String,
}

impl AscApiError {
    pub(crate) fn from_response(
        method: &str,
        path: &str,
        status: reqwest::StatusCode,
        bytes: &[u8],
        jwt: &str,
    ) -> Self {
        let raw = String::from_utf8_lossy(bytes);
        let body = redact_tokens(&truncate_chars(&raw, 2000), jwt);
        let errors = serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .and_then(|v| serde_json::from_value::<Vec<AscApiErrorItem>>(v["errors"].clone()).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|mut e| {
                e.detail = redact_tokens(&e.detail, jwt);
                e.title = redact_tokens(&e.title, jwt);
                e
            })
            .collect();
        Self {
            method: method.to_string(),
            path: path.to_string(),
            status: status.as_u16(),
            status_line: status.to_string(),
            errors,
            body,
        }
    }

    /// Find the first [`AscApiError`] in an error chain.
    pub fn find(err: &anyhow::Error) -> Option<&AscApiError> {
        err.chain().find_map(|e| e.downcast_ref::<AscApiError>())
    }

    /// `429` and `5xx` responses are worth retrying later.
    pub fn is_transient(&self) -> bool {
        self.status == 429 || (500..=599).contains(&self.status)
    }

    /// `POST /v1/certificates` refused because the account already holds the maximum number of
    /// certificates of that type. Identified from the JSON:API error `code` + `detail`, not from
    /// the HTTP status alone (other `409` entity errors, e.g. an invalid CSR, are not quota errors).
    pub fn is_certificate_quota_conflict(&self) -> bool {
        if self.status != 409 || self.method != "POST" || self.path != "/v1/certificates" {
            return false;
        }
        self.errors.iter().any(|e| {
            let d = e.detail.to_ascii_lowercase();
            let code_ok = e.code.is_empty() || e.code.starts_with("ENTITY_ERROR");
            code_ok
                && ((d.contains("already have a current") && d.contains("certificate"))
                    || d.contains("maximum number of certificates")
                    || d.contains("certificate limit"))
        })
    }

    /// `POST /v1/buildUploads` (or related build upload call) rejected because App Store Connect
    /// has already closed the marketing version train (`CFBundleShortVersionString`).
    pub fn is_closed_train_conflict(&self) -> bool {
        if !matches!(self.status, 409 | 422) {
            return false;
        }
        if !self.path.contains("/buildUploads") && !self.path.contains("/builds") {
            return false;
        }
        if self.errors.iter().any(|e| {
            text_indicates_closed_train(&e.code)
                || text_indicates_closed_train(&e.title)
                || text_indicates_closed_train(&e.detail)
        }) {
            return true;
        }
        text_indicates_closed_train(&self.body)
    }

    pub fn first_code_and_detail(&self) -> String {
        self.errors
            .first()
            .map(|e| format!("{}: {}", e.code, e.detail))
            .unwrap_or_default()
    }
}

pub(crate) fn text_indicates_closed_train(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("closed train")
        || low.contains("train is closed")
        || low.contains("train has been closed")
        || low.contains("version has been closed")
        || low.contains("version train is closed")
        || low.contains("cannot upload builds for this version")
        || low.contains("cannot upload new builds for this version")
        || low.contains("no longer accepting builds")
        || low.contains("itms-90062")
        || low.contains("itms-90186")
        || (low.contains("redundant binary upload") && low.contains("short version"))
}

/// True when an App Store Connect upload or build-validation error indicates that the
/// `CFBundleShortVersionString` train is closed and requires a bumped marketing version.
pub fn is_closed_train_error(err: &anyhow::Error) -> bool {
    if let Some(api) = AscApiError::find(err)
        && api.is_closed_train_conflict()
    {
        return true;
    }
    let full = format!("{err:#}");
    text_indicates_closed_train(&full)
}

/// Increment the patch component of an Apple marketing version string (`CFBundleShortVersionString`).
///
/// Examples: `"1.0.2"` -> `Some("1.0.3")`, `"1.0"` -> `Some("1.0.1")`, `"2"` -> `Some("2.0.1")`.
/// Returns `None` for empty or non-numeric version strings.
pub fn bump_patch_marketing_version(short_version: &str) -> Option<String> {
    let trimmed = short_version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums: Vec<u64> = Vec::with_capacity(3);
    for p in &parts {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums.push(p.parse::<u64>().ok()?);
    }
    match nums.len() {
        1 => Some(format!("{}.0.1", nums[0])),
        2 => Some(format!("{}.{}.1", nums[0], nums[1])),
        3 => Some(format!(
            "{}.{}.{}",
            nums[0],
            nums[1],
            nums[2].checked_add(1)?
        )),
        _ => None,
    }
}

/// Actionable diagnostic hint appended when an App Store Connect version train is closed.
pub fn format_closed_train_hint(short_version: &str) -> String {
    match bump_patch_marketing_version(short_version) {
        Some(next) => format!(
            "App Store Connect closed version train '{short_version}' (suggested next: '{next}'). Bump MARKETING_VERSION / CFBundleShortVersionString to '{next}' in your project, or re-run with `--auto-bump-closed-train` to bump the uploaded IPA automatically."
        ),
        None => format!(
            "App Store Connect closed version train '{short_version}'. Bump MARKETING_VERSION / CFBundleShortVersionString in your project before uploading."
        ),
    }
}

impl std::fmt::Display for AscApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ASC {} {} failed ({}): {}",
            self.method, self.path, self.status_line, self.body
        )
    }
}

impl std::error::Error for AscApiError {}

/// True for `429` / `5xx` API errors and transport-level timeouts or connection failures.
pub fn is_transient_asc_error(err: &anyhow::Error) -> bool {
    if let Some(api) = AscApiError::find(err) {
        return api.is_transient();
    }
    err.chain().any(|e| {
        e.downcast_ref::<reqwest::Error>()
            .map(|r| r.is_timeout() || r.is_connect() || r.is_request() || r.is_body())
            .unwrap_or(false)
    })
}
