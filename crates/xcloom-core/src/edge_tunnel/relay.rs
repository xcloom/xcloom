//! Relay URL policy, tunnel key fingerprints, and the edge-room wire DTOs shared
//! with `xcloom-server::edge_routes`.

use super::*;

// ---------------------------------------------------------------------------
// Relay URL policy and key fingerprints
// ---------------------------------------------------------------------------

/// True when `host` (no port, brackets optional) names this machine's loopback interface.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    let h = h.to_ascii_lowercase();
    h == "localhost"
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn url_authority_host(rest_after_scheme: &str) -> &str {
    let authority = rest_after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("");
    }
    authority.split(':').next().unwrap_or("")
}

/// Validate a relay base URL before any room token is sent to it: `https://<host>` anywhere, or
/// `http://` only to a loopback host. Returns the URL without a trailing slash.
pub fn normalize_relay_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("relay URL must not be empty");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("relay URL contains whitespace or control characters");
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        if url_authority_host(rest).is_empty() {
            bail!("relay URL must include a host (got '{trimmed}')");
        }
        return Ok(trimmed.to_string());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        if is_loopback_host(url_authority_host(rest)) {
            return Ok(trimmed.to_string());
        }
        bail!("relay URL must use https:// (plain http:// is accepted only for 127.0.0.1, localhost or ::1; got '{trimmed}')");
    }
    bail!("relay URL must start with https:// (or http:// for a loopback relay; got '{trimmed}')");
}

/// True when the relay URL points at this machine's loopback interface. A physical device
/// resolves such a URL to itself, so it can never reach a relay on the Mac this way.
pub fn relay_url_is_loopback(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    is_loopback_host(url_authority_host(rest))
}

/// Short fingerprint of a P-256 public key for out-of-band comparison: SHA-256 over the 65-byte
/// X9.63 uncompressed point, first 8 bytes as upper-case hex in groups of four (`AB12 CD34 EF56 7890`).
pub fn tunnel_key_fingerprint(pubkey_x963_b64: &str) -> Result<String> {
    let (x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(pubkey_x963_b64)?;
    let digest = Sha256::digest(x963);
    let hex_up = hex::encode_upper(&digest[..8]);
    Ok(hex_up
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" "))
}

/// Compare a user-supplied fingerprint with an expected one, ignoring case, spaces, `:` and `-`.
pub fn fingerprints_match(expected: &str, given: &str) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_uppercase())
            .collect()
    };
    let (e, g) = (norm(expected), norm(given));
    !e.is_empty() && constant_time_eq_bytes(e.as_bytes(), g.as_bytes())
}

/// A relay answered a request with a non-success HTTP status. Callers that act on the status
/// (an `auto` preview falling back to a local tunnel) find it with `downcast_ref` on the error
/// chain instead of reading it back out of the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHttpStatus {
    /// What was asked, for the message (`creating edge relay room at https://...`).
    pub action: String,
    pub status: u16,
    /// The relay's reply body, trimmed.
    pub body: String,
}

impl std::fmt::Display for RelayHttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = http_reason(self.status);
        write!(f, "{} failed (HTTP {}", self.action, self.status)?;
        if !reason.is_empty() {
            write!(f, " {reason}")?;
        }
        write!(f, "): {}", self.body)
    }
}

impl std::error::Error for RelayHttpStatus {}

fn http_reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// Wire DTOs shared by `xcloom-server::edge_routes` and Wave 2 clients
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEdgeRoomRequest {
    pub host_pubkey_x963_b64: String,
    /// Optional hex `SHA-256(HMAC(pair_secret, "xcloom-relay-pair-gate-v1"))`: when present the relay
    /// refuses `POST /pair` unless the device presents the matching `pair_gate`, so knowing only the
    /// `room_token` can neither pair nor lock the room to a rogue device key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_pair_verifier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEdgeRoomResponse {
    pub room_id: String,
    pub room_token: String,
    pub host_pubkey_x963_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairEdgeRoomRequest {
    pub device_pubkey_x963_b64: String,
    #[serde(alias = "hmac", alias = "pair_hmac_hex", alias = "pair_hmac_b64")]
    pub pair_hmac: String,
    /// Optional end-to-end `HMAC-SHA256(pair_secret, room_id || host_pub || device_pub)` authenticating
    /// `pair_secret` directly between Device and Host across an untrusted relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_secret_hmac: Option<String>,
    /// Hex relay pair-gate (`HMAC(pair_secret, "xcloom-relay-pair-gate-v1")`) checked against the
    /// room's `device_pair_verifier` before the relay records the device public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_gate: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairEdgeRoomResponse {
    pub paired: bool,
    pub room_id: String,
    pub host_pubkey_x963_b64: String,
    pub device_pubkey_x963_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_secret_hmac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingChunksRequest {
    pub chunk_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingChunksResponse {
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgePollItem {
    pub seq: u64,
    pub envelope: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgePollResponse {
    pub room_id: String,
    pub paired: bool,
    pub host_pubkey_x963_b64: String,
    pub device_pubkey_x963_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_secret_hmac: Option<String>,
    pub latest_seq: u64,
    pub items: Vec<EdgePollItem>,
    pub envelopes: Vec<serde_json::Value>,
    /// Highest `host_to_device` relay sequence the device has polled past (its delivery cursor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_cursor_seq: Option<u64>,
    /// Milliseconds since the device last polled the room (`None` = never).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_last_poll_age_ms: Option<u64>,
}
