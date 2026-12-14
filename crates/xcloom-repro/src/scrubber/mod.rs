//! Deterministic per-capsule PII, secret, URL, header, JSON, and Keychain redaction.

mod context;
mod keychain;
mod keys;
mod patterns;

pub use context::ScrubContext;
pub use keychain::{KeychainShadowEntry, KeychainShadowManifest, RawKeychainItem};
pub use keys::{
    is_keychain_shadow_token, is_numeric_secret_key, is_redacted_token, is_sensitive_header,
    is_sensitive_json_key, is_sensitive_query_param,
};

use std::collections::BTreeMap;

pub const REDACTED_PREFIX: &str = "XCLOOM_REDACTED_";
pub const KEYCHAIN_SHADOW_PREFIX: &str = "XCLOOM_KC_SHADOW_";

/// Map any secret string to `XCLOOM_REDACTED_<hmac_sha256_16hex>` with a fresh CSPRNG salt.
pub fn redacted_token(raw_secret: &str) -> String {
    ScrubContext::new_random().redacted_token(raw_secret)
}

/// Map a Keychain item's identity and raw secret bytes to `XCLOOM_KC_SHADOW_<hmac_sha256_16hex>`
/// using a fresh CSPRNG salt without retaining any raw secret material.
pub fn keychain_shadow_token(
    service: &str,
    account: &str,
    access_group: Option<&str>,
    raw_secret: &[u8],
) -> String {
    ScrubContext::new_random().keychain_shadow_token(service, account, access_group, raw_secret)
}

/// Scrub a single HTTP header value based on its header name and embedded secret patterns.
pub fn scrub_header_value(name: &str, value: &str) -> String {
    ScrubContext::new_random().scrub_header_value(name, value)
}

/// Scrub all sensitive headers in a header map while preserving header names and structure.
pub fn scrub_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    ScrubContext::new_random().scrub_headers(headers)
}

/// Scrub a string key-value map (such as UI breadcrumb metadata).
pub fn scrub_metadata_map(map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    ScrubContext::new_random().scrub_metadata_map(map)
}

/// Recursively scrub sensitive credential fields in a JSON value while preserving container shapes.
pub fn scrub_json_value(value: &mut serde_json::Value) {
    ScrubContext::new_random().scrub_json_value(value);
}

/// Scrub a JSON payload string if it parses as valid JSON; otherwise scrub secret patterns.
pub fn scrub_json_str_if_valid(input: &str) -> String {
    ScrubContext::new_random().scrub_json_str_if_valid(input)
}

/// Scrub credentials in a URL path and query string (`?access_token=...&api_key=...`).
pub fn scrub_path_and_query(path_and_query: &str) -> String {
    ScrubContext::new_random().scrub_path_and_query(path_and_query)
}

/// Scrub embedded secret value formats (JWT, `ghp_`, `sk-`, `AKIA`, Bearer) in arbitrary text.
pub fn scrub_secret_values_in_str(input: &str) -> String {
    ScrubContext::new_random().scrub_secret_values_in_str(input)
}

/// Scrub HTTP body bytes according to content type (JSON, SSE JSON data lines, or form-urlencoded).
pub fn scrub_body_bytes(content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
    ScrubContext::new_random().scrub_body_bytes(content_type, body)
}

#[cfg(test)]
mod tests;
