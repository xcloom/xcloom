//! Inline token, email, Luhn payment card, and percent-encoding pattern matchers.

use super::keys::{is_keychain_shadow_token, is_redacted_token};
use super::{KEYCHAIN_SHADOW_PREFIX, REDACTED_PREFIX};

pub(super) fn is_token_ident_char(b: u8) -> bool {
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
pub(super) fn match_email_at(input: &str, start: usize) -> Option<usize> {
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
pub(super) fn match_payment_card_at(input: &str, start: usize) -> Option<usize> {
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

pub(super) fn is_bearer_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
}

fn is_base64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// If a known secret token format starts at byte index `start` in `input`, return its end offset.
pub(super) fn match_secret_token_at(input: &str, start: usize) -> Option<usize> {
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

pub(super) fn percent_decode_lossy(input: &str) -> String {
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
