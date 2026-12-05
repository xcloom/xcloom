//! Six-digit pairing codes (`/v1/edge/pair-codes`), the local mirror of the Cloudflare Worker
//! (`deploy/cloudflare-relay/src/pair_code.ts` and `handlePairCodeCreate` /
//! `handlePairCodeExchange` in `worker.ts`). Same paths, status codes, `error` strings, field
//! order and limits, with one difference: a `pair_url` whose `relay` is an `http://` loopback URL
//! (`127.0.0.1`, `localhost`, `[::1]`) is also accepted, because local tests and LAN use run
//! without TLS.
//!
//! This module is the decision logic only: request parsing and validation, and a
//! [`PairCodeBook`] that registers and exchanges codes over an injected monotonic clock and salt.
//! The handlers read the request, call it under one lock, and write the [`PairCodeReply`] back.
//! The book stores a salted SHA-256 of the code, never the code, and wipes the link and the hash
//! as soon as a code is used or locked. Neither the code nor the link appears in `Debug` output.
//!
//! Two kinds of claim id share the routes. `pcl_` + 24..=64 hex is random per run and a live one
//! is never replaced (409). `pclh_` + 32 hex is the host slot of one Mac's key
//! (`xcloom_core::edge_tunnel::derive_host_pair_slot`): a create for it must carry `host_sig`,
//! that key's signature over the claim, code and link, and then replaces whatever the slot held
//! (live, used or locked), so an app installed by an earlier run pairs with the newest code.

use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};
use xcloom_core::edge_tunnel::{
    constant_time_eq_bytes, derive_host_pair_slot, is_host_pair_slot_id, verify_host_pair_slot_sig,
    TunnelKeyPair, X963_UNCOMPRESSED_LEN,
};

/// Claim ids are `pcl_` followed by this many lowercase hex digits (`PAIR_CLAIM_RE`).
pub const PAIR_CLAIM_PREFIX: &str = "pcl_";
pub const PAIR_CLAIM_MIN_HEX: usize = 24;
pub const PAIR_CLAIM_MAX_HEX: usize = 64;
/// A code is exactly this many ASCII digits (`PAIR_CODE_RE`).
pub const PAIR_CODE_DIGITS: usize = 6;
/// The fifth wrong code locks the claim for good.
pub const PAIR_CODE_MAX_ATTEMPTS: u32 = 5;
pub const PAIR_CODE_DEFAULT_TTL_SECS: u64 = 86_400;
pub const PAIR_CODE_MIN_TTL_SECS: u64 = 60;
pub const PAIR_CODE_MAX_TTL_SECS: u64 = 86_400;
pub const MAX_PAIR_URL_BYTES: usize = 2048;
/// Largest create or exchange request body.
pub const MAX_PAIR_CODE_BODY_BYTES: usize = 4096;
/// Longest typed code accepted before normalization, in UTF-16 code units like JS `length`.
pub const MAX_PAIR_CODE_INPUT_UNITS: usize = 64;
pub const PAIR_URL_PREFIX: &str = "xcloom://edge-pair?";
/// Most claims one process-local hub keeps; one more evicts the claim that expires first.
pub const MAX_PAIR_CLAIMS: usize = 1024;
const SALT_LEN: usize = 16;

/// Detail strings of the Worker's `pairCodeError` calls.
pub(crate) const DETAIL_INVALID_JSON: &str = "invalid JSON";
pub(crate) const DETAIL_INVALID_CLAIM_ID: &str =
    "claim_id must match pcl_ and 24 to 64 lowercase hex digits, or pclh_ and 32";
pub(crate) const DETAIL_INVALID_CODE: &str = "code must be 6 digits";
pub(crate) const DETAIL_INVALID_PAIR_URL: &str =
    "pair_url must be an xcloom://edge-pair? link of at most 2048 bytes with an https relay and a P-256 host_pub";
pub(crate) const DETAIL_INVALID_TTL_SECS: &str = "ttl_secs must be a number";
pub(crate) const DETAIL_PAIR_CODE_NOT_FOUND: &str = "no pairing code for this claim";
pub(crate) const DETAIL_INVALID_HOST_SIGNATURE: &str =
    "a pclh_ claim needs host_sig, the P-256 signature of the pair_url host_pub key, and must be that key's slot";

/// JSON body of every pair-code reply. Field order matches the Worker's object literals:
/// `{ok, claim_id, expires_at_ms}`, `{ok, pair_url}`, `{ok, error, detail}`,
/// `{ok, error, remaining_attempts}`.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PairCodeBody {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_attempts: Option<u32>,
}

/// Status and body of a pair-code reply (`PairCodeReply` in `pair_code.ts`).
#[derive(Clone, PartialEq, Eq)]
pub struct PairCodeReply {
    pub status: u16,
    pub body: PairCodeBody,
}

impl fmt::Debug for PairCodeReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairCodeReply")
            .field("status", &self.status)
            .field("error", &self.body.error)
            .field("remaining_attempts", &self.body.remaining_attempts)
            .field("has_pair_url", &self.body.pair_url.is_some())
            .finish_non_exhaustive()
    }
}

impl PairCodeReply {
    fn body(status: u16, body: PairCodeBody) -> Self {
        Self { status, body }
    }

    fn empty(ok: bool) -> PairCodeBody {
        PairCodeBody {
            ok,
            claim_id: None,
            expires_at_ms: None,
            pair_url: None,
            error: None,
            detail: None,
            remaining_attempts: None,
        }
    }

    /// `{ok: false, error}` as the Durable Object answers.
    fn error(status: u16, error: &'static str) -> Self {
        Self::body(
            status,
            PairCodeBody {
                error: Some(error),
                ..Self::empty(false)
            },
        )
    }

    /// `{ok: false, error, detail}` as the Worker's `pairCodeError` answers.
    pub(crate) fn error_detail(status: u16, error: &'static str, detail: &'static str) -> Self {
        Self::body(
            status,
            PairCodeBody {
                error: Some(error),
                detail: Some(detail),
                ..Self::empty(false)
            },
        )
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.body).unwrap_or_else(|_| "{}".to_string())
    }
}

/// `PAIR_CLAIM_RE` or `HOST_PAIR_SLOT_RE`.
pub fn is_valid_claim_id(id: &str) -> bool {
    is_host_pair_slot_id(id)
        || id.strip_prefix(PAIR_CLAIM_PREFIX).is_some_and(|hex| {
            (PAIR_CLAIM_MIN_HEX..=PAIR_CLAIM_MAX_HEX).contains(&hex.len())
                && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn is_six_digits(s: &str) -> bool {
    s.len() == PAIR_CODE_DIGITS && s.bytes().all(|b| b.is_ascii_digit())
}

/// JS `\s` and the characters `String.prototype.trim` removes.
fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}

/// `decodeBase64Flexible` in `worker.ts`: trim, base64url to base64, pad, then `atob`
/// (WHATWG forgiving-base64 decode).
fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let normalized: String = js_trim(input)
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    let pad = (4 - normalized.encode_utf16().count() % 4) % 4;
    let mut data: Vec<u8> = Vec::with_capacity(normalized.len() + pad);
    for c in normalized.chars().chain(std::iter::repeat_n('=', pad)) {
        if matches!(c, '\t' | '\n' | '\u{0C}' | '\r' | ' ') {
            continue;
        }
        if !c.is_ascii() {
            return None;
        }
        data.push(c as u8);
    }
    if data.len().is_multiple_of(4) {
        if data.ends_with(b"==") {
            data.truncate(data.len() - 2);
        } else if data.ends_with(b"=") {
            data.truncate(data.len() - 1);
        }
    }
    if data.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for b in data {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// `parseP256X963Base64` in `worker.ts`: a 65-byte uncompressed point on P-256.
fn is_valid_host_pub(b64: &str) -> bool {
    decode_base64_flexible(b64)
        .is_some_and(|raw| TunnelKeyPair::parse_peer_public_key_x963(&raw).is_ok())
}

fn is_allowed_relay(relay: &str, allow_loopback_http: bool) -> bool {
    let Ok(url) = url::Url::parse(relay) else {
        return false;
    };
    if !url.username().is_empty() || !url.password().unwrap_or("").is_empty() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => {
            allow_loopback_http
                && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
        }
        _ => false,
    }
}

/// The first `name` parameter of a pairing link's query, as `URLSearchParams.get` reads it, or
/// the empty string.
fn pair_url_param(query: &str, name: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// `validatePairUrl` in `pair_code.ts`, plus the loopback `http://` relay when
/// `allow_loopback_http` is set. Returns the trimmed link.
pub fn validate_pair_url(raw: Option<&Value>, allow_loopback_http: bool) -> Option<String> {
    let pair_url = js_trim(raw?.as_str()?);
    let query = pair_url.strip_prefix(PAIR_URL_PREFIX)?;
    if pair_url.len() > MAX_PAIR_URL_BYTES
        || pair_url
            .chars()
            .any(|c| is_js_space(c) || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\'))
    {
        return None;
    }
    let param = |name: &str| pair_url_param(query, name);
    if !is_allowed_relay(&param("relay"), allow_loopback_http)
        || !is_valid_host_pub(&param("host_pub"))
    {
        return None;
    }
    Some(pair_url.to_string())
}

/// `clampPairCodeTtlSecs`: absent or null is 86400, a number is floored and clamped to 60..=86400,
/// anything else is `None`.
fn clamp_ttl_secs(raw: Option<&Value>) -> Option<u64> {
    match raw {
        None | Some(Value::Null) => Some(PAIR_CODE_DEFAULT_TTL_SECS),
        Some(Value::Number(n)) => {
            let n = n.as_f64()?.floor();
            Some(n.clamp(PAIR_CODE_MIN_TTL_SECS as f64, PAIR_CODE_MAX_TTL_SECS as f64) as u64)
        }
        Some(_) => None,
    }
}

/// `normalizePairCodeInput`: drop spaces, tabs, line breaks and hyphens from a string of at
/// most 64 UTF-16 units, then require exactly 6 ASCII digits.
pub fn normalize_pair_code_input(raw: Option<&Value>) -> Option<String> {
    let raw = raw?.as_str()?;
    if raw.encode_utf16().count() > MAX_PAIR_CODE_INPUT_UNITS {
        return None;
    }
    let digits: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n' | '-'))
        .collect();
    is_six_digits(&digits).then_some(digits)
}

/// `readPairCodeJson`: the body as a JSON object. Decodes like `TextDecoder` (invalid UTF-8
/// becomes U+FFFD, a leading BOM is dropped).
pub fn read_pair_code_json(raw: &[u8]) -> Result<Map<String, Value>, PairCodeReply> {
    let text = String::from_utf8_lossy(raw);
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(obj)) => Ok(obj),
        _ => Err(PairCodeReply::error_detail(
            400,
            "invalid_json",
            DETAIL_INVALID_JSON,
        )),
    }
}

/// A validated create request.
pub struct PairCodeCreate {
    pub claim_id: String,
    code: String,
    pair_url: String,
    pub ttl_secs: u64,
    /// `host_sig` when it is a string; read only for a `pclh_` claim.
    host_sig: Option<String>,
    /// Set by [`authorize_host_pair_slot`] once the host slot signature checked out.
    host_pair_slot_verified: bool,
}

impl fmt::Debug for PairCodeCreate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairCodeCreate")
            .field("claim_id", &self.claim_id)
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

/// The checks of `handlePairCodeCreate`, in its order.
pub fn parse_create(
    body: &Map<String, Value>,
    allow_loopback_http: bool,
) -> Result<PairCodeCreate, PairCodeReply> {
    let claim_id = body.get("claim_id").and_then(Value::as_str).unwrap_or("");
    if !is_valid_claim_id(claim_id) {
        return Err(PairCodeReply::error_detail(
            400,
            "invalid_claim_id",
            DETAIL_INVALID_CLAIM_ID,
        ));
    }
    let code = body.get("code").and_then(Value::as_str).unwrap_or("");
    if !is_six_digits(code) {
        return Err(PairCodeReply::error_detail(
            400,
            "invalid_code",
            DETAIL_INVALID_CODE,
        ));
    }
    let Some(pair_url) = validate_pair_url(body.get("pair_url"), allow_loopback_http) else {
        return Err(PairCodeReply::error_detail(
            400,
            "invalid_pair_url",
            DETAIL_INVALID_PAIR_URL,
        ));
    };
    let Some(ttl_secs) = clamp_ttl_secs(body.get("ttl_secs")) else {
        return Err(PairCodeReply::error_detail(
            400,
            "invalid_ttl_secs",
            DETAIL_INVALID_TTL_SECS,
        ));
    };
    Ok(PairCodeCreate {
        claim_id: claim_id.to_string(),
        code: code.to_string(),
        pair_url,
        ttl_secs,
        host_sig: body
            .get("host_sig")
            .and_then(Value::as_str)
            .map(str::to_string),
        host_pair_slot_verified: false,
    })
}

/// `verifyHostPairSlot` in `pair_code.ts`, run after the caller is authorized. A `pcl_` claim
/// passes as it is. A `pclh_` claim must be the slot of the link's `host_pub`, and `host_sig`
/// (base64, 64 bytes) must be that key's signature over the claim, code and link; anything else
/// is 403 `invalid_host_signature` and the slot is left alone.
pub fn authorize_host_pair_slot(mut req: PairCodeCreate) -> Result<PairCodeCreate, PairCodeReply> {
    if !is_host_pair_slot_id(&req.claim_id) {
        return Ok(req);
    }
    let query = req
        .pair_url
        .strip_prefix(PAIR_URL_PREFIX)
        .unwrap_or_default();
    let host_pub: Option<[u8; X963_UNCOMPRESSED_LEN]> =
        decode_base64_flexible(&pair_url_param(query, "host_pub"))
            .and_then(|raw| raw.try_into().ok());
    let sig = req.host_sig.as_deref().and_then(decode_base64_flexible);
    let verified = match (host_pub, sig) {
        (Some(host_pub), Some(sig)) => {
            constant_time_eq_bytes(
                derive_host_pair_slot(&host_pub).as_bytes(),
                req.claim_id.as_bytes(),
            ) && verify_host_pair_slot_sig(&host_pub, &req.claim_id, &req.code, &req.pair_url, &sig)
        }
        _ => false,
    };
    if !verified {
        return Err(host_signature_refused());
    }
    req.host_pair_slot_verified = true;
    Ok(req)
}

fn host_signature_refused() -> PairCodeReply {
    PairCodeReply::error_detail(403, "invalid_host_signature", DETAIL_INVALID_HOST_SIGNATURE)
}

/// The checks of `handlePairCodeExchange` after the claim id: the normalized code.
pub fn parse_exchange_code(body: &Map<String, Value>) -> Result<String, PairCodeReply> {
    normalize_pair_code_input(body.get("code")).ok_or_else(|| {
        PairCodeReply::error_detail(400, "invalid_pair_code_format", DETAIL_INVALID_CODE)
    })
}

/// `PairCodeRecord` in `pair_code.ts`.
struct PairCodeRecord {
    salt: [u8; SALT_LEN],
    /// Empty once the code was used or the claim locked.
    code_hash: Option<[u8; 32]>,
    /// Empty once the code was used or the claim locked.
    pair_url: String,
    expires_at: Instant,
    failed_attempts: u32,
    consumed: bool,
    locked: bool,
}

fn salted_code_hash(salt: &[u8; SALT_LEN], digits: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(digits.as_bytes());
    h.finalize().into()
}

/// `exchangePrecheck`: the answer before any comparison, or `None` when the code must be
/// compared.
fn exchange_precheck(rec: Option<&PairCodeRecord>, now: Instant) -> Option<PairCodeReply> {
    let Some(rec) = rec else {
        return Some(PairCodeReply::error(410, "pair_code_not_found"));
    };
    if now >= rec.expires_at {
        return Some(PairCodeReply::error(410, "pair_code_expired"));
    }
    if rec.consumed {
        return Some(PairCodeReply::error(410, "pair_code_consumed"));
    }
    if rec.locked || rec.failed_attempts >= PAIR_CODE_MAX_ATTEMPTS || rec.code_hash.is_none() {
        return Some(PairCodeReply::error(410, "pair_code_locked"));
    }
    None
}

/// All claims of one relay. Callers hold one lock around every call, so a comparison and the
/// attempt count it updates happen together.
pub struct PairCodeBook {
    records: HashMap<String, PairCodeRecord>,
    max_records: usize,
}

impl fmt::Debug for PairCodeBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairCodeBook")
            .field("records", &self.records.len())
            .field("max_records", &self.max_records)
            .finish()
    }
}

impl Default for PairCodeBook {
    fn default() -> Self {
        Self::with_capacity(MAX_PAIR_CLAIMS)
    }
}

impl PairCodeBook {
    pub fn with_capacity(max_records: usize) -> Self {
        Self {
            records: HashMap::new(),
            max_records: max_records.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The Worker's storage alarm: delete every record whose expiry has passed.
    pub fn fire_alarms(&mut self, now: Instant) {
        self.records.retain(|_, r| now < r.expires_at);
    }

    /// `storePairCode`: a live `pcl_` claim is never replaced (409); an expired one is. A host
    /// slot that [`authorize_host_pair_slot`] verified replaces any record, live, used or locked; an
    /// unverified one is refused (403). `wall_now_ms` (Unix ms) only feeds `expires_at_ms` in the
    /// reply.
    pub fn create(
        &mut self,
        req: PairCodeCreate,
        salt: [u8; SALT_LEN],
        now: Instant,
        wall_now_ms: u64,
    ) -> PairCodeReply {
        let host_pair_slot = is_host_pair_slot_id(&req.claim_id);
        if host_pair_slot && !req.host_pair_slot_verified {
            return host_signature_refused();
        }
        if !host_pair_slot
            && self
                .records
                .get(&req.claim_id)
                .is_some_and(|r| now < r.expires_at)
        {
            return PairCodeReply::error(409, "pair_code_exists");
        }
        if !self.records.contains_key(&req.claim_id) && self.records.len() >= self.max_records {
            self.fire_alarms(now);
            if self.records.len() >= self.max_records
                && let Some(first) = self
                    .records
                    .iter()
                    .min_by_key(|(_, r)| r.expires_at)
                    .map(|(k, _)| k.clone())
            {
                self.records.remove(&first);
            }
        }
        let ttl_ms = req.ttl_secs * 1000;
        self.records.insert(
            req.claim_id.clone(),
            PairCodeRecord {
                salt,
                code_hash: Some(salted_code_hash(&salt, &req.code)),
                pair_url: req.pair_url,
                expires_at: now + Duration::from_millis(ttl_ms),
                failed_attempts: 0,
                consumed: false,
                locked: false,
            },
        );
        PairCodeReply::body(
            201,
            PairCodeBody {
                claim_id: Some(req.claim_id),
                expires_at_ms: Some(wall_now_ms.saturating_add(ttl_ms)),
                ..PairCodeReply::empty(true)
            },
        )
    }

    /// `exchangePairCode`: one comparison of normalized `digits` against `claim_id`.
    pub fn exchange(&mut self, claim_id: &str, digits: &str, now: Instant) -> PairCodeReply {
        if let Some(reply) = exchange_precheck(self.records.get(claim_id), now) {
            if reply.body.error == Some("pair_code_expired") {
                self.records.remove(claim_id);
            }
            return reply;
        }
        let Some(rec) = self.records.get_mut(claim_id) else {
            return PairCodeReply::error(410, "pair_code_not_found");
        };
        let stored = rec.code_hash.unwrap_or_default();
        if constant_time_eq_bytes(&salted_code_hash(&rec.salt, digits), &stored) {
            rec.consumed = true;
            rec.code_hash = None;
            let pair_url = std::mem::take(&mut rec.pair_url);
            return PairCodeReply::body(
                200,
                PairCodeBody {
                    pair_url: Some(pair_url),
                    ..PairCodeReply::empty(true)
                },
            );
        }
        rec.failed_attempts += 1;
        if rec.failed_attempts >= PAIR_CODE_MAX_ATTEMPTS {
            rec.locked = true;
            rec.code_hash = None;
            rec.pair_url = String::new();
            return PairCodeReply::error(410, "pair_code_locked");
        }
        PairCodeReply::body(
            401,
            PairCodeBody {
                error: Some("invalid_pair_code"),
                remaining_attempts: Some(PAIR_CODE_MAX_ATTEMPTS - rec.failed_attempts),
                ..PairCodeReply::empty(false)
            },
        )
    }
}

#[cfg(test)]
#[path = "pair_code_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "pair_code_host_pair_slot_tests.rs"]
mod host_pair_slot_tests;
