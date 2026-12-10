#[cfg(test)]
mod tests;

use anyhow::{bail, Result};
use hmac::{Hmac, KeyInit, Mac};
use rand::rngs::SysRng;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

pub const REDACTED_PREFIX: &str = "XCLOOM_REDACTED_";
pub const KEYCHAIN_SHADOW_PREFIX: &str = "XCLOOM_KC_SHADOW_";

/// Per-capsule CSPRNG salt context for keyed HMAC-SHA256 redaction tokens and Keychain shadows.
///
/// Using a fresh 256-bit random salt per capsule (never persisted inside the capsule) guarantees
/// that identical secrets correlate consistently within a single capsule while preventing offline
/// dictionary/rainbow reversal of low-entropy secrets (passwords, PINs, short tokens).
#[derive(Clone)]
pub struct ScrubContext {
    salt: [u8; 32],
}

impl std::fmt::Debug for ScrubContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScrubContext([REDACTED])")
    }
}

impl Default for ScrubContext {
    fn default() -> Self {
        Self::new_random()
    }
}

/// Standard RFC 2104 HMAC-SHA256 keyed with a 32-byte key.
fn hmac_sha256(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any 32-byte key");
    for chunk in chunks {
        mac.update(chunk);
    }
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

impl ScrubContext {
    /// Create a fresh scrubbing context with a 256-bit CSPRNG salt from `SysRng`.
    pub fn new_random() -> Self {
        let mut salt = [0u8; 32];
        SysRng.try_fill_bytes(&mut salt).expect("OS CSPRNG failed");
        Self { salt }
    }

    /// Create a scrubbing context from an explicit 256-bit salt.
    pub fn from_salt(salt: [u8; 32]) -> Self {
        Self { salt }
    }

    fn hmac_tag_hex16(&self, domain: &[u8], fields: &[&[u8]]) -> String {
        let mut msg = Vec::with_capacity(domain.len() + fields.len() * 16);
        msg.extend_from_slice(domain);
        for field in fields {
            msg.extend_from_slice(&(field.len() as u64).to_le_bytes());
            msg.extend_from_slice(field);
        }
        let mac = hmac_sha256(&self.salt, &[&msg]);
        hex::encode(&mac[..8])
    }

    /// Map any secret string to `XCLOOM_REDACTED_<hmac_sha256_16hex>` using this context's salt.
    pub fn redacted_token(&self, raw_secret: &str) -> String {
        if is_redacted_token(raw_secret) {
            return raw_secret.to_string();
        }
        let hex16 = self.hmac_tag_hex16(b"xcloom:redacted:v2:", &[raw_secret.as_bytes()]);
        format!("{REDACTED_PREFIX}{hex16}")
    }

    /// Map raw secret bytes to `XCLOOM_REDACTED_<hmac_sha256_16hex>` using this context's salt.
    pub fn redacted_token_bytes(&self, raw_secret: &[u8]) -> String {
        if let Ok(s) = std::str::from_utf8(raw_secret)
            && is_redacted_token(s)
        {
            return s.to_string();
        }
        let hex16 = self.hmac_tag_hex16(b"xcloom:redacted-bytes:v2:", &[raw_secret]);
        format!("{REDACTED_PREFIX}{hex16}")
    }

    /// Deterministically replace an unsigned integer secret (such as a PIN, OTP, CVV, or numeric
    /// password) with an HMAC-SHA256-derived integer having the exact same decimal digit count
    /// and guaranteed never to equal the original value.
    pub fn redacted_u64_same_digits(&self, n: u64) -> u64 {
        let s = n.to_string();
        let digits = s.len() as u32;
        let (low, high): (u64, u64) = if digits == 1 {
            (0, 9)
        } else if digits <= 19 {
            let lo = 10u64.pow(digits - 1);
            let hi = lo.saturating_mul(10).saturating_sub(1);
            (lo, hi)
        } else {
            (10_000_000_000_000_000_000u64, u64::MAX)
        };
        let span_minus_one = high - low;
        let mac = hmac_sha256(&self.salt, &[b"xcloom:redacted-num:v1:", s.as_bytes()]);
        let raw = u64::from_le_bytes([
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
        ]);
        let candidate = low + (raw % span_minus_one);
        if candidate >= n {
            candidate + 1
        } else {
            candidate
        }
    }

    /// Deterministically replace a signed integer secret with a same-digit-count HMAC-derived `i64`.
    pub fn redacted_i64_same_digits(&self, n: i64) -> i64 {
        let negative = n < 0;
        let mag = n.unsigned_abs();
        let s = n.to_string();
        let digits = mag.to_string().len() as u32;
        let (low, high): (u64, u64) = if digits == 1 {
            (0, 9)
        } else if digits <= 18 {
            let lo = 10u64.pow(digits - 1);
            (lo, lo * 10 - 1)
        } else {
            (1_000_000_000_000_000_000u64, i64::MAX as u64)
        };
        let mac = hmac_sha256(&self.salt, &[b"xcloom:redacted-num:v1:", s.as_bytes()]);
        let raw = u64::from_le_bytes([
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
        ]);
        let redacted_mag = if mag > high {
            // `i64::MIN` magnitude exceeds `i64::MAX`; any value in `low..=high` is distinct.
            low + (raw % (high - low + 1))
        } else {
            let candidate = low + (raw % (high - low));
            if candidate >= mag {
                candidate + 1
            } else {
                candidate
            }
        };
        if negative {
            -(redacted_mag as i64)
        } else {
            redacted_mag as i64
        }
    }

    /// Deterministically replace a numeric JSON secret while preserving JSON number type and digit count.
    pub fn redacted_json_number(&self, num: &serde_json::Number) -> serde_json::Number {
        if let Some(u) = num.as_u64() {
            return serde_json::Number::from(self.redacted_u64_same_digits(u));
        }
        if let Some(i) = num.as_i64() {
            return serde_json::Number::from(self.redacted_i64_same_digits(i));
        }
        if let Some(f) = num.as_f64() {
            let mag = f.abs().trunc() as u64;
            let redacted = self.redacted_u64_same_digits(mag);
            let signed = if f.is_sign_negative() {
                -(redacted as f64)
            } else {
                redacted as f64
            };
            if let Some(n) = serde_json::Number::from_f64(signed) {
                return n;
            }
            return serde_json::Number::from(redacted);
        }
        serde_json::Number::from(self.redacted_u64_same_digits(0))
    }

    /// Map a Keychain item's identity and raw secret bytes to
    /// `XCLOOM_KC_SHADOW_<hmac_sha256_16hex>` using this context's salt.
    pub fn keychain_shadow_token(
        &self,
        service: &str,
        account: &str,
        access_group: Option<&str>,
        raw_secret: &[u8],
    ) -> String {
        let hex16 = self.hmac_tag_hex16(
            b"xcloom:kc-shadow:v2:",
            &[
                service.as_bytes(),
                account.as_bytes(),
                access_group.unwrap_or("").as_bytes(),
                raw_secret,
            ],
        );
        format!("{KEYCHAIN_SHADOW_PREFIX}{hex16}")
    }

    /// Build a zero-leak Keychain shadow manifest using this context's per-capsule salt.
    pub fn keychain_shadow_manifest(&self, items: &[RawKeychainItem]) -> KeychainShadowManifest {
        KeychainShadowManifest::from_raw_items_with_context(items, self)
    }

    fn scrub_authorization_value(&self, value: &str) -> String {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if let Some(ws_idx) = trimmed.find(|c: char| c.is_ascii_whitespace()) {
            let scheme = &trimmed[..ws_idx];
            let credential = trimmed[ws_idx..].trim();
            if !scheme.is_empty() && !credential.is_empty() {
                return format!("{scheme} {}", self.redacted_token(credential));
            }
        }
        self.redacted_token(trimmed)
    }

    fn scrub_cookie_header_value(&self, value: &str) -> String {
        value
            .split(';')
            .map(|part| {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    return String::new();
                }
                if let Some((name, val)) = trimmed.split_once('=') {
                    format!("{}={}", name.trim(), self.redacted_token(val.trim()))
                } else {
                    self.redacted_token(trimmed)
                }
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn scrub_set_cookie_header_value(&self, value: &str) -> String {
        let mut segments = value.split(';');
        let Some(first) = segments.next() else {
            return String::new();
        };
        let mut out = Vec::new();
        let first_trimmed = first.trim();
        if let Some((name, val)) = first_trimmed.split_once('=') {
            out.push(format!(
                "{}={}",
                name.trim(),
                self.redacted_token(val.trim())
            ));
        } else if !first_trimmed.is_empty() {
            out.push(self.redacted_token(first_trimmed));
        }

        for seg in segments {
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                if is_standard_set_cookie_attr(k) {
                    out.push(format!("{}={}", k.trim(), v.trim()));
                } else {
                    out.push(format!("{}={}", k.trim(), self.redacted_token(v.trim())));
                }
            } else if is_standard_set_cookie_attr(trimmed) {
                out.push(trimmed.to_string());
            } else {
                out.push(self.redacted_token(trimmed));
            }
        }

        out.join("; ")
    }

    /// Scrub a single HTTP header value based on its header name and secret value patterns.
    pub fn scrub_header_value(&self, name: &str, value: &str) -> String {
        let lower = name.trim().to_ascii_lowercase();
        if lower == "authorization"
            || lower == "proxy-authorization"
            || lower.ends_with("-authorization")
        {
            return self.scrub_authorization_value(value);
        }
        if lower == "set-cookie" || lower.ends_with("-set-cookie") {
            return self.scrub_set_cookie_header_value(value);
        }
        if lower == "cookie" || lower.ends_with("-cookie") {
            return self.scrub_cookie_header_value(value);
        }
        if is_sensitive_header(name) {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return String::new();
            }
            if let Some(ws_idx) = trimmed.find(|c: char| c.is_ascii_whitespace()) {
                let scheme = &trimmed[..ws_idx];
                let rest = trimmed[ws_idx..].trim();
                if matches!(
                    scheme.to_ascii_lowercase().as_str(),
                    "bearer" | "basic" | "token" | "digest" | "aws4-hmac-sha256"
                ) && !rest.is_empty()
                {
                    return format!("{scheme} {}", self.redacted_token(rest));
                }
            }
            return self.redacted_token(trimmed);
        }
        self.scrub_string_or_url_value(value)
    }

    /// Scrub all headers in a header map while preserving header names and structure.
    pub fn scrub_headers(&self, headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        headers
            .iter()
            .map(|(k, v)| (k.clone(), self.scrub_header_value(k, v)))
            .collect()
    }

    /// Scrub a string key-value map (such as UI breadcrumb metadata).
    pub fn scrub_metadata_map(&self, map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        map.iter()
            .map(|(k, v)| {
                let scrubbed = if is_sensitive_header(k) {
                    self.scrub_header_value(k, v)
                } else if is_sensitive_json_key(k) {
                    if v.is_empty() {
                        String::new()
                    } else {
                        self.redacted_token(v)
                    }
                } else {
                    let trimmed = v.trim();
                    if trimmed.starts_with('{') || trimmed.starts_with('[') {
                        self.scrub_json_str_if_valid(v)
                    } else {
                        self.scrub_string_or_url_value(v)
                    }
                };
                (k.clone(), scrubbed)
            })
            .collect()
    }

    /// Recursively scrub sensitive credential fields and secret value formats in a JSON value.
    ///
    /// Rules:
    /// 1. When a key matches a sensitive keyword, every non-empty string value is scrubbed
    ///    (metadata qualifiers and `is`/`has` prefixes never exempt string values).
    /// 2. When a sensitive key's value is an object or array, all descendant string leaves
    ///    underneath are scrubbed while keeping container shapes and JSON types intact.
    /// 3. Numeric values under numeric-secret keys (`pin`, `passcode`, `otp`, `cvv`, `password*`,
    ///    `*_pin`, excluding metadata/predicate keys like `minPasswordLength` or `isPinSet`) are
    ///    replaced with deterministic same-digit-count HMAC-derived numbers; numeric and boolean
    ///    values under all other sensitive keys are preserved as their original JSON types.
    pub fn scrub_json_value(&self, value: &mut serde_json::Value) {
        self.scrub_json_value_inner(value, false, false);
    }

    fn scrub_json_value_inner(
        &self,
        value: &mut serde_json::Value,
        in_sensitive_context: bool,
        in_numeric_secret_context: bool,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    let lower = k.trim().to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "authorization" | "proxy-authorization" | "proxy_authorization"
                    ) {
                        match v {
                            serde_json::Value::String(s) => {
                                *s = self.scrub_authorization_value(s);
                            }
                            serde_json::Value::Array(arr) => {
                                for item in arr.iter_mut() {
                                    if let serde_json::Value::String(s) = item {
                                        *s = self.scrub_authorization_value(s);
                                    } else {
                                        self.scrub_json_value_inner(item, true, false);
                                    }
                                }
                            }
                            serde_json::Value::Object(_) => {
                                self.scrub_json_value_inner(v, true, false);
                            }
                            serde_json::Value::Null
                            | serde_json::Value::Bool(_)
                            | serde_json::Value::Number(_) => {}
                        }
                    } else if lower == "cookie" {
                        match v {
                            serde_json::Value::String(s) => {
                                *s = self.scrub_cookie_header_value(s);
                            }
                            serde_json::Value::Array(arr) => {
                                for item in arr.iter_mut() {
                                    if let serde_json::Value::String(s) = item {
                                        *s = self.scrub_cookie_header_value(s);
                                    } else {
                                        self.scrub_json_value_inner(item, true, false);
                                    }
                                }
                            }
                            serde_json::Value::Object(_) => {
                                self.scrub_json_value_inner(v, true, false);
                            }
                            serde_json::Value::Null
                            | serde_json::Value::Bool(_)
                            | serde_json::Value::Number(_) => {}
                        }
                    } else if matches!(lower.as_str(), "set-cookie" | "set_cookie") {
                        match v {
                            serde_json::Value::String(s) => {
                                *s = self.scrub_set_cookie_header_value(s);
                            }
                            serde_json::Value::Array(arr) => {
                                for item in arr.iter_mut() {
                                    if let serde_json::Value::String(s) = item {
                                        *s = self.scrub_set_cookie_header_value(s);
                                    } else {
                                        self.scrub_json_value_inner(item, true, false);
                                    }
                                }
                            }
                            serde_json::Value::Object(_) => {
                                self.scrub_json_value_inner(v, true, false);
                            }
                            serde_json::Value::Null
                            | serde_json::Value::Bool(_)
                            | serde_json::Value::Number(_) => {}
                        }
                    } else {
                        let key_sensitive = is_sensitive_json_key(k) || is_sensitive_header(k);
                        let child_sensitive = in_sensitive_context || key_sensitive;
                        let key_numeric_secret = is_numeric_secret_key(k);
                        let child_numeric_secret = in_numeric_secret_context || key_numeric_secret;

                        match v {
                            serde_json::Value::String(s) => {
                                if child_sensitive {
                                    if !s.is_empty() {
                                        *s = self.redacted_token(s);
                                    }
                                } else {
                                    let scrubbed = self.scrub_string_or_url_value(s);
                                    if scrubbed != *s {
                                        *s = scrubbed;
                                    }
                                }
                            }
                            serde_json::Value::Number(num) => {
                                if child_numeric_secret {
                                    *num = self.redacted_json_number(num);
                                }
                            }
                            serde_json::Value::Object(_) => {
                                self.scrub_json_value_inner(
                                    v,
                                    child_sensitive,
                                    child_numeric_secret,
                                );
                            }
                            serde_json::Value::Array(_) => {
                                self.scrub_json_value_inner(
                                    v,
                                    child_sensitive,
                                    child_numeric_secret,
                                );
                            }
                            serde_json::Value::Null | serde_json::Value::Bool(_) => {}
                        }
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    self.scrub_json_value_inner(
                        item,
                        in_sensitive_context,
                        in_numeric_secret_context,
                    );
                }
            }
            serde_json::Value::String(s) => {
                if in_sensitive_context {
                    if !s.is_empty() {
                        *s = self.redacted_token(s);
                    }
                } else {
                    let scrubbed = self.scrub_string_or_url_value(s);
                    if scrubbed != *s {
                        *s = scrubbed;
                    }
                }
            }
            serde_json::Value::Number(num) => {
                if in_numeric_secret_context {
                    *num = self.redacted_json_number(num);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) => {}
        }
    }

    /// Scrub a string value: scrubs URL query strings, fragments, and userinfo (standalone or
    /// embedded) as well as embedded secret formats (JWT, GitHub/OpenAI/AWS tokens, Bearer, PEM).
    pub fn scrub_string_or_url_value(&self, input: &str) -> String {
        if input.contains('?') || input.contains('#') || input.contains("://") {
            if (input.starts_with('/') || input.contains("://"))
                && !input.bytes().any(|b| b.is_ascii_whitespace())
            {
                let url_scrubbed = self.scrub_possible_url_token(input);
                return self.scrub_secret_values_in_str(&url_scrubbed);
            }
            // Scrub any whitespace-delimited token containing a URL or query/fragment params.
            let mut out = String::with_capacity(input.len());
            let mut cur_start = 0usize;
            for (idx, ch) in input.char_indices() {
                if ch.is_ascii_whitespace() {
                    let seg = &input[cur_start..idx];
                    out.push_str(&self.scrub_possible_url_token(seg));
                    out.push(ch);
                    cur_start = idx + ch.len_utf8();
                }
            }
            out.push_str(&self.scrub_possible_url_token(&input[cur_start..]));
            return self.scrub_secret_values_in_str(&out);
        }
        self.scrub_secret_values_in_str(input)
    }

    fn scrub_possible_url_token(&self, token: &str) -> String {
        let lead_trim = |c: char| matches!(c, '<' | '"' | '\'' | '(' | '[');
        let trail_trim = |c: char| matches!(c, '>' | '"' | '\'' | ')' | ']' | ',' | ';');

        let start = token.find(|c: char| !lead_trim(c)).unwrap_or(token.len());
        let end = token[start..]
            .rfind(|c: char| !trail_trim(c))
            .map_or(start, |rel| {
                let ch = token[start + rel..].chars().next().unwrap();
                start + rel + ch.len_utf8()
            });
        let prefix = &token[..start];
        let core = &token[start..end];
        let suffix = &token[end..];

        let has_query = core
            .split_once('?')
            .is_some_and(|(_, after_q)| after_q.contains('='));
        let has_frag_params = core
            .split_once('#')
            .is_some_and(|(_, after_h)| after_h.contains('='));
        let has_scheme = core.contains("://");

        if has_query || has_frag_params || has_scheme {
            return format!("{prefix}{}{suffix}", self.scrub_path_and_query(core));
        }
        token.to_string()
    }

    /// Scrub a JSON payload string if it parses as valid JSON; otherwise scrub secret patterns.
    pub fn scrub_json_str_if_valid(&self, input: &str) -> String {
        let trimmed = input.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(mut val) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            self.scrub_json_value(&mut val);
            if let Ok(encoded) = serde_json::to_string(&val) {
                return encoded;
            }
        }
        self.scrub_string_or_url_value(input)
    }

    fn scrub_query_pairs(&self, query: &str) -> String {
        query
            .split('&')
            .map(|pair| {
                if let Some((raw_k, raw_v)) = pair.split_once('=') {
                    let decoded_k = percent_decode_lossy(raw_k);
                    if is_sensitive_query_param(&decoded_k) {
                        if raw_v.is_empty() {
                            format!("{raw_k}=")
                        } else {
                            format!("{raw_k}={}", self.redacted_token(raw_v))
                        }
                    } else {
                        let scrubbed_v = self.scrub_secret_values_in_str(raw_v);
                        format!("{raw_k}={scrubbed_v}")
                    }
                } else {
                    self.scrub_secret_values_in_str(pair)
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    }

    fn scrub_url_authority_userinfo(&self, path: &str) -> String {
        let Some(scheme_pos) = path.find("://") else {
            return path.to_string();
        };
        let auth_start = scheme_pos + 3;
        let auth_end = path[auth_start..]
            .find('/')
            .map_or(path.len(), |rel| auth_start + rel);
        let authority = &path[auth_start..auth_end];
        let Some(at_rel) = authority.rfind('@') else {
            return path.to_string();
        };
        let userinfo = &authority[..at_rel];
        let host = &authority[at_rel + 1..];
        let scrubbed_userinfo = if let Some((user, pass)) = userinfo.split_once(':') {
            if pass.is_empty() {
                format!("{user}:")
            } else {
                format!("{user}:{}", self.redacted_token(pass))
            }
        } else if userinfo.is_empty() {
            String::new()
        } else {
            self.redacted_token(userinfo)
        };
        format!(
            "{}{}@{}{}",
            &path[..auth_start],
            scrubbed_userinfo,
            host,
            &path[auth_end..]
        )
    }

    /// Scrub credentials in a URL path, userinfo, query string (`?access_token=...&code=...`), and fragment.
    pub fn scrub_path_and_query(&self, path_and_query: &str) -> String {
        let (before_frag, frag) = match path_and_query.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (path_and_query, None),
        };
        let (path, query) = match before_frag.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (before_frag, None),
        };

        let path_no_userinfo = self.scrub_url_authority_userinfo(path);
        let mut out = self.scrub_secret_values_in_str(&path_no_userinfo);
        if let Some(q) = query {
            out.push('?');
            out.push_str(&self.scrub_query_pairs(q));
        }
        if let Some(f) = frag {
            out.push('#');
            if f.contains('=') {
                out.push_str(&self.scrub_query_pairs(f));
            } else {
                out.push_str(&self.scrub_secret_values_in_str(f));
            }
        }
        out
    }

    /// Scrub HTTP body bytes according to content type (JSON, SSE, form-urlencoded, or plain text).
    pub fn scrub_body_bytes(&self, content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
        if body.is_empty() {
            return Vec::new();
        }
        let ct_lower = content_type.unwrap_or("").to_ascii_lowercase();

        if ct_lower.contains("application/x-www-form-urlencoded")
            && let Ok(text) = std::str::from_utf8(body)
        {
            return self.scrub_query_pairs(text).into_bytes();
        }

        if ct_lower.contains("text/event-stream")
            && let Ok(text) = std::str::from_utf8(body)
        {
            let scrubbed_lines: Vec<String> = text
                .split('\n')
                .map(|line| {
                    if let Some(rest) = line.strip_prefix("data:") {
                        let trimmed = rest.trim_start();
                        let scrubbed = self.scrub_json_str_if_valid(trimmed);
                        format!("data: {scrubbed}")
                    } else {
                        self.scrub_secret_values_in_str(line)
                    }
                })
                .collect();
            return scrubbed_lines.join("\n").into_bytes();
        }

        let trimmed_bytes = body.iter().copied().find(|b| !b.is_ascii_whitespace());
        let looks_json = matches!(trimmed_bytes, Some(b'{') | Some(b'['));
        if (ct_lower.contains("json") || looks_json)
            && let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(body)
        {
            self.scrub_json_value(&mut val);
            if let Ok(encoded) = serde_json::to_vec(&val) {
                return encoded;
            }
        }

        if let Ok(text) = std::str::from_utf8(body) {
            let scrubbed = self.scrub_string_or_url_value(text);
            if scrubbed != text {
                return scrubbed.into_bytes();
            }
        }

        body.to_vec()
    }

    /// Detect and redact embedded secret value formats (JWT `eyJ...`, `ghp_`/`gho_`, `sk-`,
    /// `AKIA`/`ASIA`, `AIza`, `xox*`, `Bearer <token>`, PEM private keys) inside arbitrary text.
    pub fn scrub_secret_values_in_str(&self, input: &str) -> String {
        if input.is_empty() || is_redacted_token(input.trim()) {
            return input.to_string();
        }

        // Redact PEM private key blocks first.
        if input.contains("PRIVATE KEY-----") {
            let mut pem_out = String::with_capacity(input.len());
            let mut rest = input;
            while let Some(begin_pos) = rest.find("-----BEGIN ") {
                pem_out.push_str(&rest[..begin_pos]);
                let after_begin = &rest[begin_pos..];
                if let Some(end_marker) = after_begin.find("PRIVATE KEY-----") {
                    // Find the closing `-----END ... PRIVATE KEY-----` if present.
                    let search_from = end_marker + "PRIVATE KEY-----".len();
                    let block_end =
                        if let Some(end_idx) = after_begin[search_from..].find("-----END ") {
                            let tail = &after_begin[search_from + end_idx..];
                            if let Some(close_rel) = tail.find("PRIVATE KEY-----") {
                                search_from + end_idx + close_rel + "PRIVATE KEY-----".len()
                            } else {
                                after_begin.len()
                            }
                        } else {
                            after_begin.len()
                        };
                    let secret_block = &after_begin[..block_end];
                    pem_out.push_str(&self.redacted_token(secret_block));
                    rest = &after_begin[block_end..];
                } else {
                    pem_out.push_str("-----BEGIN ");
                    rest = &after_begin["-----BEGIN ".len()..];
                }
            }
            pem_out.push_str(rest);
            return self.scrub_inline_tokens(&pem_out);
        }

        self.scrub_inline_tokens(input)
    }

    fn scrub_inline_tokens(&self, input: &str) -> String {
        let bytes = input.as_bytes();
        let len = bytes.len();
        let mut out = String::with_capacity(len);
        let mut i = 0usize;

        while i < len {
            let at_boundary = i == 0 || !is_token_ident_char(bytes[i - 1]);

            // 1. `Bearer <token>` (case-insensitive)
            if at_boundary
                && i + 7 <= len
                && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
                && matches!(bytes[i + 6], b' ' | b'\t')
            {
                let mut ws_end = i + 6;
                while ws_end < len && matches!(bytes[ws_end], b' ' | b'\t') {
                    ws_end += 1;
                }
                let tok_start = ws_end;
                let mut tok_end = tok_start;
                while tok_end < len && is_bearer_token_char(bytes[tok_end]) {
                    tok_end += 1;
                }
                let tok = &input[tok_start..tok_end];
                if tok.len() >= 4 && !is_redacted_token(tok) {
                    out.push_str(&input[i..tok_start]);
                    out.push_str(&self.redacted_token(tok));
                    i = tok_end;
                    continue;
                }
            }

            // 2. Secret prefixes at token boundaries
            if at_boundary && let Some(end_idx) = match_secret_token_at(input, i) {
                let tok = &input[i..end_idx];
                if !is_redacted_token(tok) {
                    out.push_str(&self.redacted_token(tok));
                    i = end_idx;
                    continue;
                }
            }

            // 3. Inline email addresses (e.g. inside breadcrumb targets like `label:alice@example.com`),
            //    skipping already-redacted URL userinfo tokens (`XCLOOM_REDACTED_...@host`).
            if let Some(end_idx) = match_email_at(input, i) {
                let tok = &input[i..end_idx];
                out.push_str(&self.redacted_token(tok));
                i = end_idx;
                continue;
            }

            // 4. Luhn-validated ISO/IEC 7812 payment card numbers (spaced, hyphenated, or contiguous),
            //    e.g. `label:Pay $9.99 with card 4242 4242 4242 4242` -> preserves `label:` prefix.
            if let Some(end_idx) = match_payment_card_at(input, i) {
                let tok = &input[i..end_idx];
                out.push_str(&self.redacted_token(tok));
                i = end_idx;
                continue;
            }

            // Advance by one UTF-8 character.
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }
}

fn is_token_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

/// Decode a `%XY` escape at `p`, if present.
fn percent_escape_at(bytes: &[u8], p: usize) -> Option<u8> {
    if p + 2 < bytes.len() && bytes[p] == b'%' {
        let hi = hex_val(bytes[p + 1])?;
        let lo = hex_val(bytes[p + 2])?;
        return Some(hi * 16 + lo);
    }
    None
}

/// Characters an email local part may carry, whether literal or percent-encoded.
fn is_email_local_decoded_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
}

/// An email may start at `start` only at a token boundary: start of input, a non-local byte, or
/// right after a complete percent escape that decodes to a non-local byte (e.g. `%2F`, `%3D`).
fn email_start_boundary_ok(bytes: &[u8], start: usize) -> bool {
    if start == 0 || !is_email_local_char(bytes[start - 1]) {
        return true;
    }
    start >= 3
        && percent_escape_at(bytes, start - 3).is_some_and(|d| !is_email_local_decoded_char(d))
}

/// Path / asset extensions that look like a TLD after `@` (`hero@2x.png`, `Main@iPad.storyboard`)
/// but never end an email address in captured app traffic.
const NON_EMAIL_TLDS: &[&str] = &[
    "png",
    "jpg",
    "jpeg",
    "webp",
    "svg",
    "gif",
    "heic",
    "heif",
    "tif",
    "tiff",
    "bmp",
    "ico",
    "pdf",
    "json",
    "swift",
    "plist",
    "dylib",
    "xcassets",
    "imageset",
    "appiconset",
    "colorset",
    "storyboard",
    "xib",
    "nib",
    "strings",
    "stringsdict",
    "xcstrings",
    "framework",
    "bundle",
    "appex",
    "lproj",
    "txt",
    "xml",
    "html",
    "htm",
    "js",
    "css",
    "ttf",
    "otf",
    "woff",
    "mp3",
    "mp4",
    "wav",
];

/// `@2x`, `@3x`, `@1.5x` retina scale suffixes (followed by a non-alphanumeric byte).
fn is_retina_scale_suffix(bytes: &[u8], at: usize) -> bool {
    let mut p = at;
    let digits_start = p;
    while p < bytes.len() && bytes[p].is_ascii_digit() {
        p += 1;
    }
    if p == digits_start {
        return false;
    }
    if p < bytes.len() && bytes[p] == b'.' {
        let frac_start = p + 1;
        let mut q = frac_start;
        while q < bytes.len() && bytes[q].is_ascii_digit() {
            q += 1;
        }
        if q > frac_start {
            p = q;
        }
    }
    p < bytes.len()
        && bytes[p].eq_ignore_ascii_case(&b'x')
        && (p + 1 >= bytes.len() || !bytes[p + 1].is_ascii_alphanumeric())
}

/// Parse `domain.tld` starting at `p`; return its end byte.
fn match_email_domain_at(bytes: &[u8], mut p: usize) -> Option<usize> {
    let len = bytes.len();
    if p >= len || !bytes[p].is_ascii_alphanumeric() || is_retina_scale_suffix(bytes, p) {
        return None;
    }
    let mut label_count = 0usize;
    let mut last_label;
    loop {
        let lbl_start = p;
        if lbl_start >= len || !bytes[lbl_start].is_ascii_alphanumeric() {
            return None;
        }
        while p < len && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'-') {
            p += 1;
        }
        let lbl_end = p;
        if lbl_end - lbl_start > 63 || bytes[lbl_end - 1] == b'-' {
            return None;
        }
        label_count += 1;
        last_label = (lbl_start, lbl_end);
        // Continue to another DNS label only if '.' is followed by an ASCII alphanumeric.
        if p + 1 < len && bytes[p] == b'.' && bytes[p + 1].is_ascii_alphanumeric() {
            p += 1;
            continue;
        }
        break;
    }
    if label_count < 2 {
        return None;
    }
    let tld = &bytes[last_label.0..last_label.1];
    if tld.len() < 2 || tld.len() > 24 || !tld.iter().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    if NON_EMAIL_TLDS
        .iter()
        .any(|ext| tld.eq_ignore_ascii_case(ext.as_bytes()))
    {
        return None;
    }
    if p < len && (bytes[p].is_ascii_alphanumeric() || matches!(bytes[p], b'_' | b'-' | b'@')) {
        return None;
    }
    Some(p)
}

/// If a valid email address (`local@domain.tld`, or percent-encoded `local%40domain.tld`) starts
/// at byte offset `start`, return its end byte.
///
/// Guards against matching already-redacted URL userinfo (`https://user:XCLOOM_REDACTED_...@host`),
/// retina asset names (`hero@2x.png`) and file names whose extension follows `@`, and avoids
/// swallowing trailing sentence punctuation (e.g. `alice@example.com.`).
fn match_email_at(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if start >= len || !bytes[start].is_ascii_alphanumeric() {
        return None;
    }
    if !email_start_boundary_ok(bytes, start) {
        return None;
    }

    let mut p = start;
    let mut prev_dot = false;
    loop {
        if p - start > 64 * 3 {
            return None;
        }
        if p >= len {
            return None;
        }
        let b = bytes[p];
        let is_literal_at = b == b'@';
        let encoded = percent_escape_at(bytes, p);
        let is_encoded_at = encoded == Some(b'@');
        if is_literal_at || is_encoded_at {
            if p == start || prev_dot {
                return None;
            }
            let local = &input[start..p];
            if is_redacted_token(local) || is_keychain_shadow_token(local) {
                return None;
            }
            let domain_start = if is_literal_at { p + 1 } else { p + 3 };
            return match_email_domain_at(bytes, domain_start);
        }
        if b == b'%' {
            // Only escapes of ordinary local-part bytes (`%2B` for `+`, `%2E` for `.`) continue the
            // local part; anything else (`%3A`, `%2F`, a bare `%`) ends it without a match.
            match encoded {
                Some(d) if is_email_local_decoded_char(d) => {
                    if d == b'.' && prev_dot {
                        return None;
                    }
                    prev_dot = d == b'.';
                    p += 3;
                    continue;
                }
                _ => return None,
            }
        }
        if !is_email_local_char(b) {
            return None;
        }
        if b == b'.' && prev_dot {
            return None;
        }
        prev_dot = b == b'.';
        p += 1;
    }
}

fn passes_luhn(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// ISO/IEC 7812 IIN + length check.
///
/// `formatted` is true when the digits were written in separator groups (`4242 4242 ...`,
/// `4242-4242-...`). Contiguous digit runs are far more often order, transaction or row IDs, so
/// they only count as PANs for the major brands at their standard lengths; Maestro's wide IIN
/// range (50, 56-69) and the less common Visa 13/19-digit lengths need the card-style grouping.
fn is_known_payment_card_iin(digits: &[u8], formatted: bool) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    let d1 = digits[0];
    let d2 = digits[0] * 10 + digits[1];
    let d3 = u16::from(d2) * 10 + u16::from(digits[2]);
    let d4 = d3 * 10 + u16::from(digits[3]);

    // Visa (4, len 16; 13/19 only when formatted)
    if d1 == 4 && (len == 16 || (formatted && matches!(len, 13 | 19))) {
        return true;
    }
    // Mastercard (51-55 or 2221-2720, len 16)
    if len == 16 && ((51..=55).contains(&d2) || (2221..=2720).contains(&d4)) {
        return true;
    }
    // American Express (34/37, len 15)
    if len == 15 && matches!(d2, 34 | 37) {
        return true;
    }
    let std_len = if formatted {
        (16..=19).contains(&len)
    } else {
        len == 16
    };
    // Discover (6011, 65, 644-649)
    if std_len && (d4 == 6011 || d2 == 65 || (644..=649).contains(&d3)) {
        return true;
    }
    // UnionPay (62)
    if std_len && d2 == 62 {
        return true;
    }
    // JCB (3528-3589)
    if std_len && (3528..=3589).contains(&d4) {
        return true;
    }
    // Diners Club (300-305, 36, 38-39; len 14, or 14-19 when formatted)
    let diners_len = if formatted {
        (14..=19).contains(&len)
    } else {
        len == 14
    };
    if diners_len && ((300..=305).contains(&d3) || matches!(d2, 36 | 38 | 39)) {
        return true;
    }
    // Maestro (50, 56-69, len 13-19) only with card-style grouping.
    if formatted && (d2 == 50 || (56..=69).contains(&d2)) {
        return true;
    }
    false
}

fn is_payment_card(digits: &[u8], formatted: bool) -> bool {
    is_known_payment_card_iin(digits, formatted) && passes_luhn(digits)
}

/// Longest digit run (separators excluded) scanned for one card candidate. Bounds the work per
/// start offset so long spaced digit sequences stay linear-ish.
const MAX_CARD_SCAN_DIGITS: usize = 32;

/// If a Luhn-validated ISO/IEC 7812 payment card PAN starts at byte offset `start`, return its end byte.
///
/// The PAN may be written contiguously or in groups separated by `' '` or `'-'`. When the whole
/// digit run is not a card (it fails Luhn, has the wrong length, or is longer than any PAN), the
/// matcher backtracks to the longest separator-delimited prefix that is one, so trailing numbers
/// such as an expiry or CVV (`4242 4242 4242 4242 123`, `4242424242424242 12/28`,
/// `4242-4242-4242-4242-2028`) do not hide the card.
fn match_payment_card_at(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if start >= len || !bytes[start].is_ascii_digit() {
        return None;
    }
    if start > 0 {
        let prev = bytes[start - 1];
        if prev.is_ascii_alphanumeric() {
            return None;
        }
        // `No.4242...` / `card_4242...` are fine, but never re-scrub the hex tail of an existing
        // `XCLOOM_REDACTED_<hex>` / `XCLOOM_KC_SHADOW_<hex>` token.
        if prev == b'_' {
            let before = &input[..start];
            if before.ends_with(REDACTED_PREFIX) || before.ends_with(KEYCHAIN_SHADOW_PREFIX) {
                return None;
            }
        }
    }

    let mut digits: Vec<u8> = Vec::with_capacity(MAX_CARD_SCAN_DIGITS);
    // (digit count, byte offset of the separator, separators seen before it)
    let mut group_ends: Vec<(usize, usize, usize)> = Vec::new();
    let mut seps = 0usize;
    let mut p = start;
    let mut truncated = false;

    while p < len {
        if bytes[p].is_ascii_digit() {
            if digits.len() == MAX_CARD_SCAN_DIGITS {
                truncated = true;
                break;
            }
            digits.push(bytes[p] - b'0');
            p += 1;
        } else if matches!(bytes[p], b' ' | b'-') && p + 1 < len && bytes[p + 1].is_ascii_digit() {
            group_ends.push((digits.len(), p, seps));
            seps += 1;
            p += 1;
        } else {
            break;
        }
    }

    let run_ends_cleanly =
        !truncated && !(p < len && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_'));
    if run_ends_cleanly && is_payment_card(&digits, seps > 0) {
        return Some(p);
    }

    // Backtrack to the longest separator-delimited prefix that is a card.
    for &(dlen, byte_end, seps_before) in group_ends.iter().rev() {
        if (13..=19).contains(&dlen) && is_payment_card(&digits[..dlen], seps_before > 0) {
            return Some(byte_end);
        }
    }

    None
}

fn is_bearer_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
}

fn is_base64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// If a known secret token format starts at byte index `start` in `input`, return its end offset.
fn match_secret_token_at(input: &str, start: usize) -> Option<usize> {
    let rest = &input[start..];
    let bytes = rest.as_bytes();

    // JWT: `eyJ<b64url>.<b64url>.<b64url>`
    if rest.starts_with("eyJ") {
        let mut p = 0usize;
        let seg1_start = p;
        while p < bytes.len() && is_base64url_char(bytes[p]) {
            p += 1;
        }
        let seg1_len = p - seg1_start;
        if seg1_len >= 6 && p < bytes.len() && bytes[p] == b'.' {
            p += 1;
            let seg2_start = p;
            while p < bytes.len() && is_base64url_char(bytes[p]) {
                p += 1;
            }
            let seg2_len = p - seg2_start;
            if seg2_len >= 6 && p < bytes.len() && bytes[p] == b'.' {
                p += 1;
                let seg3_start = p;
                while p < bytes.len() && is_base64url_char(bytes[p]) {
                    p += 1;
                }
                let seg3_len = p - seg3_start;
                if seg3_len >= 6 {
                    return Some(start + p);
                }
            }
        }
    }

    // GitHub personal/OAuth/server/refresh/fine-grained tokens
    for pfx in ["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if rest.starts_with(pfx) {
            let mut p = pfx.len();
            while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
                p += 1;
            }
            if p - pfx.len() >= 10 {
                return Some(start + p);
            }
        }
    }

    // OpenAI / Anthropic / Stripe-style `sk-`, `sk_live_`, `sk_test_`, `rk_live_`
    if rest.starts_with("sk-") {
        let mut p = 3;
        while p < bytes.len()
            && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_' || bytes[p] == b'-')
        {
            p += 1;
        }
        if p >= 15 {
            return Some(start + p);
        }
    }
    for pfx in ["sk_live_", "sk_test_", "rk_live_", "rk_test_"] {
        if rest.starts_with(pfx) {
            let mut p = pfx.len();
            while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
                p += 1;
            }
            if p - pfx.len() >= 8 {
                return Some(start + p);
            }
        }
    }

    // AWS Access Key ID: `AKIA` / `ASIA` + 16 uppercase alphanumeric chars
    if (rest.starts_with("AKIA") || rest.starts_with("ASIA")) && bytes.len() >= 20 {
        let valid_body = bytes[4..20]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        let clean_end = bytes.len() == 20 || !bytes[20].is_ascii_alphanumeric();
        if valid_body && clean_end {
            return Some(start + 20);
        }
    }

    // Google API Key: `AIza` + 20+ base64url chars
    if rest.starts_with("AIza") {
        let mut p = 4;
        while p < bytes.len() && is_base64url_char(bytes[p]) {
            p += 1;
        }
        if p >= 24 {
            return Some(start + p);
        }
    }

    // Slack tokens: `xox[baprs]-...`
    if bytes.len() >= 15
        && rest.starts_with("xox")
        && matches!(bytes[3], b'b' | b'a' | b'p' | b'r' | b's')
        && bytes[4] == b'-'
    {
        let mut p = 5;
        while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'-') {
            p += 1;
        }
        if p >= 15 {
            return Some(start + p);
        }
    }

    None
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Split an identifier/header/key into lowercase words across delimiters and camelCase boundaries.
fn split_identifier_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = key.trim().chars().collect();

    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if ch.is_uppercase() && !cur.is_empty() {
            let prev = chars[idx - 1];
            let next_is_lower = chars.get(idx + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_uppercase() && next_is_lower)
            {
                words.push(std::mem::take(&mut cur));
            }
        }
        for low in ch.to_lowercase() {
            cur.push(low);
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_numeric_metadata_qualifier(word: &str) -> bool {
    matches!(
        word,
        "count"
            | "counts"
            | "total"
            | "max"
            | "min"
            | "limit"
            | "limits"
            | "length"
            | "len"
            | "size"
            | "policy"
            | "policies"
            | "enabled"
            | "disabled"
            | "valid"
            | "expired"
            | "required"
            | "optional"
            | "timeout"
            | "ttl"
            | "duration"
            | "interval"
            | "expiry"
            | "expires"
            | "expiration"
            | "age"
            | "delay"
            | "attempt"
            | "attempts"
            | "retry"
            | "retries"
            | "version"
            | "at"
            | "date"
            | "time"
            | "timestamp"
            | "ms"
            | "sec"
            | "secs"
            | "seconds"
            | "minutes"
            | "hours"
            | "days"
            | "index"
            | "offset"
            | "page"
            | "status"
            | "state"
            | "set"
    )
}

fn is_predicate_prefix_word(word: &str) -> bool {
    matches!(
        word,
        "is" | "has"
            | "can"
            | "should"
            | "allow"
            | "allows"
            | "enable"
            | "enables"
            | "require"
            | "requires"
            | "use"
            | "uses"
            | "show"
            | "supports"
    )
}

/// Returns true if a key holds a numeric secret (`pin`, `passcode`, `otp`, `cvv`, `password*`,
/// `*_pin`) whose JSON number value must be replaced with a deterministic same-digit-count number.
///
/// Metadata qualifiers (`count`, `max`, `min`, `length`, `limit`, `timeout`, `ttl`, `policy`, etc.)
/// and predicate prefixes (`is*`, `has*`, etc.) exempt numeric metadata fields such as
/// `minPasswordLength`, `passwordLength`, `pinMaxAttempts`, `isPinSet`, or `hasPin`.
pub fn is_numeric_secret_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    let words = split_identifier_words(key);
    if words.is_empty() {
        return false;
    }

    if words.len() >= 2 {
        if is_predicate_prefix_word(&words[0]) {
            return false;
        }
        if words.iter().enumerate().any(|(idx, w)| {
            !(w == "time" && idx > 0 && words[idx - 1] == "one") && is_numeric_metadata_qualifier(w)
        }) {
            return false;
        }
    }

    for w in &words {
        if matches!(
            w.as_str(),
            "pin"
                | "pins"
                | "pincode"
                | "passcode"
                | "passcodes"
                | "otp"
                | "totp"
                | "cvv"
                | "cvc"
                | "password"
                | "passwords"
                | "passwd"
                | "pwd"
                | "verificationcode"
                | "verificationcodes"
                | "securitycode"
                | "securitycodes"
                | "authcode"
                | "authcodes"
                | "smscode"
                | "smscodes"
                | "onetimecode"
                | "onetimecodes"
        ) {
            return true;
        }
    }

    if lower.starts_with("password") || lower.ends_with("_pin") || lower.ends_with("-pin") {
        return true;
    }

    for pair in words.windows(2) {
        if matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("pin", "code")
                | ("pin", "codes")
                | ("pass", "code")
                | ("pass", "codes")
                | ("pass", "word")
                | ("verification", "code")
                | ("verification", "codes")
                | ("security", "code")
                | ("security", "codes")
                | ("auth", "code")
                | ("auth", "codes")
                | ("sms", "code")
                | ("sms", "codes")
        ) {
            return true;
        }
    }

    for triple in words.windows(3) {
        if matches!(
            (triple[0].as_str(), triple[1].as_str(), triple[2].as_str()),
            ("one", "time", "code") | ("one", "time", "codes")
        ) {
            return true;
        }
    }

    false
}

fn is_sensitive_key_common(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    let words = split_identifier_words(key);
    if words.is_empty() {
        return false;
    }

    // Rule 1: Any key matching a sensitive keyword triggers string/container scrubbing.
    // Non-secret qualifiers (`count`, `max`, `min`, `length`, `policy`, `is`/`has` prefixes)
    // ONLY govern numeric/boolean preservation and NEVER exempt string values.
    for w in &words {
        if matches!(
            w.as_str(),
            "token"
                | "tokens"
                | "accesstoken"
                | "refreshtoken"
                | "idtoken"
                | "authtoken"
                | "sessiontoken"
                | "csrftoken"
                | "xsrftoken"
                | "bearertoken"
                | "oauthtoken"
                | "auth"
                | "authn"
                | "authz"
                | "authorization"
                | "oauth"
                | "jwt"
                | "secret"
                | "secrets"
                | "clientsecret"
                | "appsecret"
                | "password"
                | "passwords"
                | "passwd"
                | "passphrase"
                | "passcode"
                | "passcodes"
                | "pwd"
                | "pin"
                | "pins"
                | "pincode"
                | "otp"
                | "totp"
                | "cvv"
                | "cvc"
                | "ssn"
                | "apikey"
                | "apikeys"
                | "credential"
                | "credentials"
                | "creds"
                | "session"
                | "sessions"
                | "sessionid"
                | "sessionkey"
                | "sid"
                | "sess"
                | "cookie"
                | "cookies"
                | "privatekey"
                | "privkey"
                | "secretkey"
                | "accesskey"
                | "bearer"
                | "verificationcode"
                | "verificationcodes"
                | "securitycode"
                | "securitycodes"
                | "authcode"
                | "authcodes"
                | "smscode"
                | "smscodes"
                | "onetimecode"
                | "onetimecodes"
        ) {
            return true;
        }
    }

    if lower.starts_with("password") || lower.ends_with("_pin") || lower.ends_with("-pin") {
        return true;
    }

    for pair in words.windows(2) {
        if matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("api", "key")
                | ("api", "keys")
                | ("access", "key")
                | ("access", "keys")
                | ("secret", "key")
                | ("secret", "keys")
                | ("private", "key")
                | ("private", "keys")
                | ("signing", "key")
                | ("encryption", "key")
                | ("master", "key")
                | ("client", "key")
                | ("auth", "key")
                | ("app", "key")
                | ("service", "key")
                | ("session", "id")
                | ("session", "key")
                | ("pin", "code")
                | ("pin", "codes")
                | ("pass", "code")
                | ("pass", "codes")
                | ("pass", "word")
                | ("verification", "code")
                | ("verification", "codes")
                | ("security", "code")
                | ("security", "codes")
                | ("auth", "code")
                | ("auth", "codes")
                | ("sms", "code")
                | ("sms", "codes")
        ) {
            return true;
        }
    }

    for triple in words.windows(3) {
        if matches!(
            (triple[0].as_str(), triple[1].as_str(), triple[2].as_str()),
            ("one", "time", "code") | ("one", "time", "codes")
        ) {
            return true;
        }
    }

    false
}

/// Return true if a URL query/fragment parameter name holds credentials or OAuth auth codes.
pub fn is_sensitive_query_param(key: &str) -> bool {
    if is_sensitive_json_key(key) || is_sensitive_header(key) {
        return true;
    }
    let lower = key.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "code"
            | "auth_code"
            | "authcode"
            | "authorization_code"
            | "oauth_code"
            | "otp"
            | "totp"
            | "sig"
            | "signature"
            | "x-amz-signature"
            | "x-amz-security-token"
            | "x-amz-credential"
            | "x-goog-signature"
            | "x-goog-credential"
    ) {
        return true;
    }
    let words = split_identifier_words(key);
    for pair in words.windows(2) {
        if matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("auth", "code")
                | ("authorization", "code")
                | ("oauth", "code")
                | ("access", "code")
                | ("verification", "code")
                | ("reset", "code")
                | ("invite", "code")
        ) {
            return true;
        }
    }
    false
}

/// Return true if `s` already matches the canonical `XCLOOM_KC_SHADOW_<hex>` token format.
pub fn is_keychain_shadow_token(s: &str) -> bool {
    s.strip_prefix(KEYCHAIN_SHADOW_PREFIX)
        .is_some_and(|hex_part| {
            (16..=64).contains(&hex_part.len())
                && hex_part.len() % 2 == 0
                && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// Return true if `s` is already an XCLoom redaction or keychain shadow token.
pub fn is_redacted_token(s: &str) -> bool {
    let check_suffix = |prefix: &str| -> bool {
        s.strip_prefix(prefix).is_some_and(|hex_part| {
            (8..=64).contains(&hex_part.len())
                && hex_part.len() % 2 == 0
                && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        })
    };
    check_suffix(REDACTED_PREFIX) || check_suffix(KEYCHAIN_SHADOW_PREFIX)
}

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

/// Returns true if an HTTP header name holds credentials that must be scrubbed.
pub fn is_sensitive_header(name: &str) -> bool {
    if is_sensitive_key_common(name) {
        return true;
    }
    let words = split_identifier_words(name);
    words.iter().any(|w| w == "signature")
}

/// Returns true if a JSON object key, query parameter, or SQLite column holds credentials.
pub fn is_sensitive_json_key(key: &str) -> bool {
    is_sensitive_key_common(key)
}

fn is_standard_set_cookie_attr(attr_name: &str) -> bool {
    matches!(
        attr_name.trim().to_ascii_lowercase().as_str(),
        "path"
            | "domain"
            | "expires"
            | "max-age"
            | "secure"
            | "httponly"
            | "samesite"
            | "partitioned"
            | "priority"
    )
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

/// On-device raw Keychain item input.
///
/// Deliberately does not implement `Serialize` so raw Keychain secret bytes cannot
/// be serialized into a capsule payload by accident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawKeychainItem {
    pub service: String,
    pub account: String,
    pub access_group: Option<String>,
    pub secret_bytes: Vec<u8>,
}

/// Zero-leak Keychain shadow entry stored inside an `XCLR` capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainShadowEntry {
    pub service: String,
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_group: Option<String>,
    pub shadow_value: String,
}

/// Zero-leak Virtual Keychain Shadow manifest keyed with a per-capsule random CSPRNG salt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainShadowManifest {
    pub entries: Vec<KeychainShadowEntry>,
}

fn validate_tsv_field(label: &str, value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|b| matches!(b, b'\t' | b'\r' | b'\n' | 0))
    {
        bail!("keychain shadow {label} contains disallowed control character");
    }
    Ok(())
}

impl KeychainShadowManifest {
    /// Build a zero-leak shadow manifest from raw on-device Keychain items using a fresh CSPRNG salt.
    pub fn from_raw_items(items: &[RawKeychainItem]) -> Self {
        let ctx = ScrubContext::new_random();
        Self::from_raw_items_with_context(items, &ctx)
    }

    /// Build a zero-leak shadow manifest using an explicit per-capsule `ScrubContext`.
    pub fn from_raw_items_with_context(items: &[RawKeychainItem], ctx: &ScrubContext) -> Self {
        let mut entries: Vec<KeychainShadowEntry> = items
            .iter()
            .map(|item| KeychainShadowEntry {
                service: item.service.clone(),
                account: item.account.clone(),
                access_group: item.access_group.clone(),
                shadow_value: ctx.keychain_shadow_token(
                    &item.service,
                    &item.account,
                    item.access_group.as_deref(),
                    &item.secret_bytes,
                ),
            })
            .collect();
        entries.sort_by(|a, b| {
            (&a.service, &a.account, &a.access_group).cmp(&(
                &b.service,
                &b.account,
                &b.access_group,
            ))
        });
        Self { entries }
    }

    /// Return a scrubbed clone in which every entry's `shadow_value` is guaranteed to be a
    /// canonical `XCLOOM_KC_SHADOW_<hex>` token. Already-shadowed entries are preserved; any raw
    /// plaintext value is HMAC-SHA256 scrubbed with `ctx`'s per-capsule random salt.
    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        let entries = self
            .entries
            .iter()
            .map(|entry| {
                let shadow_value = if is_keychain_shadow_token(&entry.shadow_value) {
                    entry.shadow_value.clone()
                } else {
                    ctx.keychain_shadow_token(
                        &entry.service,
                        &entry.account,
                        entry.access_group.as_deref(),
                        entry.shadow_value.as_bytes(),
                    )
                };
                KeychainShadowEntry {
                    service: entry.service.clone(),
                    account: entry.account.clone(),
                    access_group: entry.access_group.clone(),
                    shadow_value,
                }
            })
            .collect();
        Self { entries }
    }

    /// Look up the shadow token for `(service, account, access_group)`.
    pub fn lookup(&self, service: &str, account: &str, access_group: Option<&str>) -> Option<&str> {
        if let Some(hit) = self.entries.iter().find(|e| {
            e.service == service
                && e.account == account
                && e.access_group.as_deref() == access_group
        }) {
            return Some(hit.shadow_value.as_str());
        }
        if access_group.is_none() {
            return self
                .entries
                .iter()
                .find(|e| e.service == service && e.account == account)
                .map(|e| e.shadow_value.as_str());
        }
        None
    }

    /// Encode manifest into the `service\taccount\taccess_group\tshadow_value\n` format
    /// consumed by `xcloom_repro_lookup_keychain_shadow` in `XCLOOM_REPRO_SHIM_C`.
    pub fn to_tsv(&self) -> Result<String> {
        let mut out = String::new();
        for entry in &self.entries {
            validate_tsv_field("service", &entry.service)?;
            validate_tsv_field("account", &entry.account)?;
            if let Some(ag) = entry.access_group.as_deref() {
                validate_tsv_field("access_group", ag)?;
            }
            validate_tsv_field("shadow_value", &entry.shadow_value)?;
            out.push_str(&entry.service);
            out.push('\t');
            out.push_str(&entry.account);
            out.push('\t');
            out.push_str(entry.access_group.as_deref().unwrap_or(""));
            out.push('\t');
            out.push_str(&entry.shadow_value);
            out.push('\n');
        }
        Ok(out)
    }

    /// Parse manifest from `service\taccount\taccess_group\tshadow_value\n` lines.
    pub fn from_tsv(tsv: &str) -> Result<Self> {
        let mut entries = Vec::new();
        for (line_idx, line) in tsv.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 4 {
                bail!(
                    "malformed keychain shadow TSV line {}: expected 4 fields, found {}",
                    line_idx + 1,
                    parts.len()
                );
            }
            entries.push(KeychainShadowEntry {
                service: parts[0].to_string(),
                account: parts[1].to_string(),
                access_group: if parts[2].is_empty() {
                    None
                } else {
                    Some(parts[2].to_string())
                },
                shadow_value: parts[3].to_string(),
            });
        }
        Ok(Self { entries })
    }
}
