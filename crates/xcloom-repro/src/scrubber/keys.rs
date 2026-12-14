//! Sensitive header, JSON key, query parameter, numeric-secret, and redaction-token classifiers.

use super::{KEYCHAIN_SHADOW_PREFIX, REDACTED_PREFIX};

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

pub(super) fn is_standard_set_cookie_attr(attr_name: &str) -> bool {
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
