//! Pairing secrets: generation, entropy checks, the relay pair gate, and the
//! `pair_secret_hmac` that binds both public keys.

use super::*;

/// Minimum estimated entropy (bits) accepted for a pairing secret.
pub const MIN_PAIR_SECRET_ENTROPY_BITS: f64 = 128.0;
/// Minimum number of characters accepted for a pairing secret (22 base64url chars = 132 bits).
pub const MIN_PAIR_SECRET_CHARS: usize = 22;
/// Maximum pairing secret length (keeps URLs / env vars bounded).
pub const MAX_PAIR_SECRET_CHARS: usize = 256;
/// Domain-separation label for the relay pair-gate key derived from the pairing secret.
pub const RELAY_PAIR_GATE_LABEL_V1: &[u8] = b"xcloom-relay-pair-gate-v1";

/// Generate a fresh 256-bit pairing secret (43 base64url characters, no padding).
///
/// The host generates this secret and hands it to the device out-of-band (launch environment,
/// QR code / deep link). The relay never sees it: only `pair_secret_hmac` (bound to both public
/// keys) and the one-way relay pair-gate derived from it cross the relay.
pub fn generate_pair_secret() -> String {
    let mut buf = [0u8; 32];
    rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut buf).expect("OS CSPRNG failed");
    B64_URL.encode(buf)
}

/// Conservative entropy estimate for a pairing secret: `len * log2(alphabet)`, where the alphabet
/// is the union of the character classes actually present (lower, upper, digits, other).
pub fn estimate_pair_secret_entropy_bits(secret: &str) -> f64 {
    let s = secret.trim();
    let (mut lower, mut upper, mut digit, mut other) = (false, false, false, false);
    for c in s.chars() {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else {
            other = true;
        }
    }
    let mut alphabet = 0u32;
    if lower {
        alphabet += 26;
    }
    if upper {
        alphabet += 26;
    }
    if digit {
        alphabet += 10;
    }
    if other {
        alphabet += 2; // base64url `-` / `_`; deliberately conservative for other punctuation
    }
    let distinct: BTreeSet<char> = s.chars().collect();
    if alphabet < 2 || distinct.len() < 2 {
        return 0.0;
    }
    // Repetitive secrets (e.g. "abababab...") cannot carry more entropy than their distinct symbols allow.
    let effective_alphabet = alphabet.min(distinct.len() as u32 * 4).max(2);
    s.chars().count() as f64 * f64::from(effective_alphabet).log2()
}

/// Reject pairing secrets that a relay could brute-force offline from `pair_secret_hmac`
/// (`HMAC-SHA256(secret, room_id || host_pub || device_pub)` is computed over public values).
pub fn validate_pair_secret(secret: &str) -> Result<()> {
    let s = secret.trim();
    if s.is_empty() {
        bail!("pair secret must not be empty");
    }
    if s.len() > MAX_PAIR_SECRET_CHARS {
        bail!("pair secret exceeds {MAX_PAIR_SECRET_CHARS} characters");
    }
    if !s.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("pair secret must be printable ASCII without whitespace");
    }
    let bits = estimate_pair_secret_entropy_bits(s);
    if s.chars().count() < MIN_PAIR_SECRET_CHARS || bits < MIN_PAIR_SECRET_ENTROPY_BITS {
        bail!(
            "pair secret is too weak (~{bits:.0} bits, need >= {MIN_PAIR_SECRET_ENTROPY_BITS:.0} bits and >= {MIN_PAIR_SECRET_CHARS} chars): \
             the relay sees HMAC(secret, public values) and could brute-force it offline; omit the secret to let xcloom generate a 256-bit one"
        );
    }
    Ok(())
}

/// Relay pair-gate key: `HMAC-SHA256(pair_secret, "xcloom-relay-pair-gate-v1")` (32 bytes).
pub fn compute_relay_pair_gate_bytes(pair_secret: &str) -> Result<[u8; 32]> {
    let sec = pair_secret.trim();
    if sec.is_empty() {
        bail!("pair secret must not be empty");
    }
    let mut mac = HmacSha256::new_from_slice(sec.as_bytes())
        .map_err(|e| anyhow!("HMAC key init failed: {e}"))?;
    mac.update(RELAY_PAIR_GATE_LABEL_V1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// Hex pair-gate the device presents to the relay in `POST /pair` (`pair_gate`).
pub fn compute_relay_pair_gate_hex(pair_secret: &str) -> Result<String> {
    Ok(hex::encode(compute_relay_pair_gate_bytes(pair_secret)?))
}

/// Hex verifier `SHA-256(pair_gate)` the host registers at room creation (`device_pair_verifier`).
///
/// The relay can check a presented gate against it, but learns neither the gate (until a device
/// pairs) nor the pairing secret itself (one-way HMAC of a >= 128-bit secret).
pub fn compute_relay_pair_verifier_hex(pair_secret: &str) -> Result<String> {
    let gate = compute_relay_pair_gate_bytes(pair_secret)?;
    Ok(hex::encode(Sha256::digest(gate)))
}

/// Constant-time check of a presented hex `pair_gate` against a stored hex verifier.
pub fn verify_relay_pair_gate(verifier_hex: &str, presented_gate_hex: &str) -> bool {
    let Ok(verifier) = hex::decode(verifier_hex.trim()) else {
        return false;
    };
    let Ok(gate) = hex::decode(presented_gate_hex.trim()) else {
        return false;
    };
    if verifier.len() != 32 || gate.len() != 32 {
        return false;
    }
    constant_time_eq_bytes(&Sha256::digest(&gate), &verifier)
}

/// Compute `HMAC-SHA256(room_token, room_id || host_pub_x963 || device_pub_x963)`.
///
/// The key is the relay-issued `room_token`, so this tag only proves the device holds the
/// capability token; it does NOT authenticate the device to the host (the relay knows the key).
/// Device authentication relies on `pair_secret_hmac`, keyed by the host-generated pair secret.
pub fn compute_pair_hmac_bytes(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
) -> Result<[u8; 32]> {
    compute_pair_hmac_bytes_with_secret(
        room_token,
        room_id,
        host_pubkey_x963,
        device_pubkey_x963,
        None,
    )
}

/// Compute pairing HMAC binding optional `pair_secret` (`sec || 0x00` prefix before `room_id`)
/// when `pair_secret` is non-empty; identical to [`compute_pair_hmac_bytes`] when `None`/empty.
pub fn compute_pair_hmac_bytes_with_secret(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
    pair_secret: Option<&str>,
) -> Result<[u8; 32]> {
    if room_token.is_empty() {
        bail!("room_token must not be empty");
    }
    if room_id.is_empty() {
        bail!("room_id must not be empty");
    }
    let _ = TunnelKeyPair::parse_peer_public_key_x963(host_pubkey_x963)?;
    let _ = TunnelKeyPair::parse_peer_public_key_x963(device_pubkey_x963)?;

    let mut mac = HmacSha256::new_from_slice(room_token.as_bytes())
        .map_err(|e| anyhow!("HMAC key init failed: {e}"))?;
    if let Some(sec) = pair_secret.map(str::trim).filter(|s| !s.is_empty()) {
        mac.update(sec.as_bytes());
        mac.update(&[0u8]);
    }
    mac.update(room_id.as_bytes());
    mac.update(host_pubkey_x963);
    mac.update(device_pubkey_x963);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

pub fn compute_pair_hmac_hex(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
) -> Result<String> {
    compute_pair_hmac_hex_with_secret(
        room_token,
        room_id,
        host_pubkey_x963,
        device_pubkey_x963,
        None,
    )
}

pub fn compute_pair_hmac_hex_with_secret(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
    pair_secret: Option<&str>,
) -> Result<String> {
    Ok(hex::encode(compute_pair_hmac_bytes_with_secret(
        room_token,
        room_id,
        host_pubkey_x963,
        device_pubkey_x963,
        pair_secret,
    )?))
}

pub fn compute_pair_hmac_b64(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
) -> Result<String> {
    compute_pair_hmac_b64_with_secret(
        room_token,
        room_id,
        host_pubkey_x963,
        device_pubkey_x963,
        None,
    )
}

pub fn compute_pair_hmac_b64_with_secret(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
    pair_secret: Option<&str>,
) -> Result<String> {
    Ok(B64_STD.encode(compute_pair_hmac_bytes_with_secret(
        room_token,
        room_id,
        host_pubkey_x963,
        device_pubkey_x963,
        pair_secret,
    )?))
}

/// Verify pairing `HMAC(room_token, room_id || host_pub || device_pub)` in constant time,
/// accepting either 64-char hex or base64 representation of the 32-byte tag.
pub fn verify_pair_hmac(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
    candidate_mac: &str,
) -> Result<bool> {
    verify_pair_hmac_with_secret(
        room_token,
        room_id,
        host_pubkey_x963,
        device_pubkey_x963,
        candidate_mac,
        None,
    )
}

pub fn verify_pair_hmac_with_secret(
    room_token: &str,
    room_id: &str,
    host_pubkey_x963: &[u8],
    device_pubkey_x963: &[u8],
    candidate_mac: &str,
    pair_secret: Option<&str>,
) -> Result<bool> {
    let expected = compute_pair_hmac_bytes_with_secret(
        room_token,
        room_id,
        host_pubkey_x963,
        device_pubkey_x963,
        pair_secret,
    )?;
    let trimmed = candidate_mac.trim();
    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        match hex::decode(trimmed) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        }
    } else {
        match decode_b64_flexible(trimmed) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        }
    };
    if decoded.len() != 32 {
        return Ok(false);
    }
    Ok(constant_time_eq_bytes(&decoded, &expected))
}
