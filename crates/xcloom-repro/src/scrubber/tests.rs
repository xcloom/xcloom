use super::context::hmac_sha256;
use super::*;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

#[test]
fn hmac_sha256_matches_rfc4231_test_vector_3() {
    // RFC 4231 Test Case 3 (32-byte key check with 20-byte key zero-padded to 32 bytes isn't
    // identical to 20-byte key, so verify RFC 2104 reference for a 32-byte key directly):
    // key = [0x0b; 32], msg = b"Hi There"
    let key = [0x0bu8; 32];
    let mac = hmac_sha256(&key, &[b"Hi There"]);
    // Independent check: manual outer(sha256((key^opad) || sha256((key^ipad) || msg)))
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= 0x0b;
        opad[i] ^= 0x0b;
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(b"Hi There")
        .finalize();
    let expected = Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize();
    assert_eq!(&mac[..], &expected[..]);
}

#[test]
fn scrubs_headers_preserving_shapes_deterministically_within_context() {
    let ctx = ScrubContext::from_salt([0x33u8; 32]);
    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_string(),
        "Bearer live-jwt-secret-999".to_string(),
    );
    headers.insert(
        "Proxy-Authorization".to_string(),
        "Basic dXNlcjpwYXNz".to_string(),
    );
    headers.insert(
        "Cookie".to_string(),
        "session=top-secret-sess; theme=dark-cookie-secret".to_string(),
    );
    headers.insert(
        "Set-Cookie".to_string(),
        "sid=fresh-secret-cookie; Path=/; HttpOnly; Secure; SameSite=Lax".to_string(),
    );
    headers.insert("X-Api-Key".to_string(), "sk_live_abc123456".to_string());
    headers.insert("Content-Type".to_string(), "application/json".to_string());

    let scrubbed = ctx.scrub_headers(&headers);
    let auth = &scrubbed["Authorization"];
    assert!(auth.starts_with("Bearer XCLOOM_REDACTED_"));
    assert!(!auth.contains("live-jwt-secret-999"));
    assert_eq!(
        auth,
        &ctx.scrub_header_value("authorization", "Bearer live-jwt-secret-999")
    );

    let proxy = &scrubbed["Proxy-Authorization"];
    assert!(proxy.starts_with("Basic XCLOOM_REDACTED_"));
    assert!(!proxy.contains("dXNlcjpwYXNz"));

    let cookie = &scrubbed["Cookie"];
    assert!(cookie.contains("session=XCLOOM_REDACTED_"));
    assert!(cookie.contains("theme=XCLOOM_REDACTED_"));
    assert!(!cookie.contains("top-secret-sess"));
    assert!(!cookie.contains("dark-cookie-secret"));

    let set_cookie = &scrubbed["Set-Cookie"];
    assert!(set_cookie.starts_with("sid=XCLOOM_REDACTED_"));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(!set_cookie.contains("fresh-secret-cookie"));

    let api_key = &scrubbed["X-Api-Key"];
    assert!(api_key.starts_with("XCLOOM_REDACTED_"));
    assert!(!api_key.contains("sk_live_abc123456"));

    assert_eq!(scrubbed["Content-Type"], "application/json");

    // Idempotent on second pass even with a different random context.
    assert_eq!(scrub_headers(&scrubbed), scrubbed);
}

#[test]
fn scrubs_nested_json_fields_and_builds_zero_leak_keychain_shadow() {
    let mut payload = serde_json::json!({
        "user": "alice",
        "auth": {
            "access_token": "tok_live_access_12345",
            "refresh_token": "tok_live_refresh_67890",
            "password": "hunter2-super-secret",
            "nested": {
                "secret": "deep-secret-xyz"
            }
        },
        "keep_count": 42
    });
    scrub_json_value(&mut payload);

    let serialized = serde_json::to_string(&payload).unwrap();
    for raw in [
        "tok_live_access_12345",
        "tok_live_refresh_67890",
        "hunter2-super-secret",
        "deep-secret-xyz",
    ] {
        assert!(!serialized.contains(raw), "raw secret leaked: {raw}");
    }
    assert_eq!(payload["user"], "alice");
    assert_eq!(payload["keep_count"], 42);
    assert!(payload["auth"]["access_token"]
        .as_str()
        .unwrap()
        .starts_with(REDACTED_PREFIX));
    assert!(payload["auth"]["nested"]["secret"]
        .as_str()
        .unwrap()
        .starts_with(REDACTED_PREFIX));

    let manifest = KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
        service: "com.example.app".to_string(),
        account: "primary-session".to_string(),
        access_group: Some("TEAM123.com.example.shared".to_string()),
        secret_bytes: b"raw-keychain-jwt-do-not-leak".to_vec(),
    }]);

    let json_str = serde_json::to_string(&manifest).unwrap();
    assert!(!json_str.contains("raw-keychain-jwt-do-not-leak"));
    let shadow_tok = manifest
        .lookup(
            "com.example.app",
            "primary-session",
            Some("TEAM123.com.example.shared"),
        )
        .unwrap();
    assert!(shadow_tok.starts_with(KEYCHAIN_SHADOW_PREFIX));
    assert_eq!(shadow_tok.len(), KEYCHAIN_SHADOW_PREFIX.len() + 16);

    let tsv = manifest.to_tsv().unwrap();
    let parsed = KeychainShadowManifest::from_tsv(&tsv).unwrap();
    assert_eq!(parsed, manifest);
}

#[test]
fn regression_05_5_scrubs_substring_headers_json_keys_query_strings_secret_formats_and_salts_hmac()
{
    // 1. Extended sensitive headers (X-Auth-Token, X-Goog-Api-Key, X-Session-Id, etc.)
    let mut headers = BTreeMap::new();
    headers.insert(
        "X-Auth-Token".to_string(),
        "tok-header-secret-1".to_string(),
    );
    headers.insert(
        "X-Goog-Api-Key".to_string(),
        "AIzaSyD-ExampleGoogleKey1234567890".to_string(),
    );
    headers.insert(
        "X-Session-Id".to_string(),
        "sess-header-secret-2".to_string(),
    );
    headers.insert("X-Custom-Note".to_string(), "keep-safe-header".to_string());
    headers.insert(
        "X-Trace-Note".to_string(),
        "saw Bearer embedded_bearer_secret_98765 in trace".to_string(),
    );
    let scrubbed_h = scrub_headers(&headers);
    assert!(scrubbed_h["X-Auth-Token"].starts_with(REDACTED_PREFIX));
    assert!(!scrubbed_h["X-Auth-Token"].contains("tok-header-secret-1"));
    assert!(scrubbed_h["X-Goog-Api-Key"].starts_with(REDACTED_PREFIX));
    assert!(!scrubbed_h["X-Goog-Api-Key"].contains("AIzaSyD"));
    assert!(scrubbed_h["X-Session-Id"].starts_with(REDACTED_PREFIX));
    assert_eq!(scrubbed_h["X-Custom-Note"], "keep-safe-header");
    assert!(scrubbed_h["X-Trace-Note"].contains("Bearer XCLOOM_REDACTED_"));
    assert!(!scrubbed_h["X-Trace-Note"].contains("embedded_bearer_secret_98765"));

    // 2. Extended JSON keys + format-based value detection on harmless keys + no false positive on "author"
    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "sigPartAbc123456789"
    );
    let ghp = format!("{}{}", "ghp_", "0".repeat(36));
    let gho = format!("{}{}", "gho_", "1".repeat(36));
    let sk = format!("{}{}", "sk-proj-", "abc1234567890xyz987654");
    let akia = format!("{}{}", "AKIA", "0000000000000001");
    let mut payload = serde_json::json!({
        "token": "plain-token-val",
        "authToken": "camel-auth-token-val",
        "session_id": "sess-999-secret",
        "credential": "cred-secret-val",
        "author": "Ada Lovelace",
        "freeform_jwt": jwt,
        "freeform_ghp": format!("pat={ghp}"),
        "freeform_gho": gho,
        "freeform_sk": sk,
        "freeform_aws": format!("aws_key:{akia}"),
        "freeform_bearer": "Bearer live_inline_token_abc123456",
    });
    scrub_json_value(&mut payload);
    let dumped = serde_json::to_string(&payload).unwrap();
    for leaked in [
        "plain-token-val",
        "camel-auth-token-val",
        "sess-999-secret",
        "cred-secret-val",
        jwt.as_str(),
        ghp.as_str(),
        gho.as_str(),
        sk.as_str(),
        akia.as_str(),
        "live_inline_token_abc123456",
    ] {
        assert!(
            !dumped.contains(leaked),
            "secret survived scrubbing: {leaked}"
        );
    }
    assert_eq!(payload["author"], "Ada Lovelace");

    // 3. URL query-string scrubbing
    let pq = scrub_path_and_query(
        "/v1/items?expand=1&access_token=raw_q_tok_123&api_key=raw_q_key_456&page=2&note=sk-1234567890abcdef",
    );
    assert!(pq.contains("expand=1"));
    assert!(pq.contains("page=2"));
    assert!(pq.contains("access_token=XCLOOM_REDACTED_"));
    assert!(pq.contains("api_key=XCLOOM_REDACTED_"));
    assert!(!pq.contains("raw_q_tok_123"));
    assert!(!pq.contains("raw_q_key_456"));
    assert!(!pq.contains("sk-1234567890abcdef"));

    // 4. Salted HMAC-SHA256 prevents unsalted SHA-256 dictionary reversal of PINs/passwords
    let pin = "1234";
    let tok_a = redacted_token(pin);
    let tok_b = redacted_token(pin);
    assert_ne!(
        tok_a, tok_b,
        "separate random contexts must produce distinct HMAC tokens for the same PIN"
    );
    let kc_a = keychain_shadow_token("svc", "acct", None, b"1234");
    let kc_b = keychain_shadow_token("svc", "acct", None, b"1234");
    assert_ne!(
        kc_a, kc_b,
        "separate random contexts must produce distinct Keychain shadow HMAC tokens"
    );
}

#[test]
fn regression_05_5_scrubs_url_valued_headers_and_metadata_urls() {
    let mut headers = BTreeMap::new();
    headers.insert(
        "Location".to_string(),
        "myapp://cb?access_token=loc_access_secret_1&id_token=loc_id_secret_2&state=ok".to_string(),
    );
    headers.insert(
        "Referer".to_string(),
        "https://auth.example.com/callback?code=oauth_code_999&access_token=ref_tok_888&tab=home"
            .to_string(),
    );
    headers.insert(
        "Content-Location".to_string(),
        "https://api.example.com/v1/doc?api_key=cl_apikey_777&lang=en".to_string(),
    );
    headers.insert(
        "X-Original-URL".to_string(),
        "/oauth/finish?token=orig_tok_666&step=2".to_string(),
    );
    headers.insert(
        "X-Rewrite-URL".to_string(),
        "/internal/cb?code=rw_code_555&id_token=rw_id_444".to_string(),
    );
    headers.insert(
        "X-Custom-Link".to_string(),
        "myapp://deep?access_token=custom_deep_333".to_string(),
    );

    let scrubbed = scrub_headers(&headers);
    let dumped = serde_json::to_string(&scrubbed).unwrap();
    for secret in [
        "loc_access_secret_1",
        "loc_id_secret_2",
        "oauth_code_999",
        "ref_tok_888",
        "cl_apikey_777",
        "orig_tok_666",
        "rw_code_555",
        "rw_id_444",
        "custom_deep_333",
    ] {
        assert!(
            !dumped.contains(secret),
            "URL header secret leaked: {secret} in {dumped}"
        );
    }
    assert!(scrubbed["Location"].contains("state=ok"));
    assert!(scrubbed["Location"].contains("access_token=XCLOOM_REDACTED_"));
    assert!(scrubbed["Location"].contains("id_token=XCLOOM_REDACTED_"));
    assert!(scrubbed["Referer"].contains("code=XCLOOM_REDACTED_"));
    assert!(scrubbed["Referer"].contains("access_token=XCLOOM_REDACTED_"));
    assert!(scrubbed["Referer"].contains("tab=home"));
    assert!(scrubbed["Content-Location"].contains("lang=en"));

    let mut meta = BTreeMap::new();
    meta.insert(
        "url".to_string(),
        "/x?api_key=meta_apikey_111&access_token=meta_tok_222&page=3".to_string(),
    );
    meta.insert(
        "deep_link".to_string(),
        "myapp://cb?code=meta_code_333&id_token=meta_id_444".to_string(),
    );
    let scrubbed_meta = scrub_metadata_map(&meta);
    let meta_dump = serde_json::to_string(&scrubbed_meta).unwrap();
    for secret in [
        "meta_apikey_111",
        "meta_tok_222",
        "meta_code_333",
        "meta_id_444",
    ] {
        assert!(
            !meta_dump.contains(secret),
            "metadata URL secret leaked: {secret} in {meta_dump}"
        );
    }
    assert!(scrubbed_meta["url"].contains("page=3"));
    assert!(scrubbed_meta["url"].contains("api_key=XCLOOM_REDACTED_"));
}

#[test]
fn regression_05_5_preserves_json_types_containers_and_non_secret_compound_names() {
    let mut payload = serde_json::json!({
        "sessionCount": 5,
        "isSessionActive": true,
        "usage": {
            "max_tokens": 4096,
            "prompt_tokens": 256
        },
        "passwordPolicy": {
            "minLength": 12,
            "requireUppercase": true
        },
        "session": {
            "id": "s1",
            "active": true,
            "authToken": "raw-session-auth-secret"
        },
        "token": "raw-plain-token",
        "authToken": "raw-camel-auth-token",
        "access_token": "raw-access-token",
        "session_id": "raw-session-id-secret",
        "password": "raw-password-secret",
        "apiKey": "raw-api-key-secret",
        "secret": "raw-top-secret"
    });

    scrub_json_value(&mut payload);

    // Non-secret numbers, booleans, and compound-named metadata must keep exact JSON types.
    assert_eq!(payload["sessionCount"], serde_json::json!(5));
    assert_eq!(payload["isSessionActive"], serde_json::json!(true));
    assert_eq!(payload["usage"]["max_tokens"], serde_json::json!(4096));
    assert_eq!(payload["usage"]["prompt_tokens"], serde_json::json!(256));
    assert_eq!(
        payload["passwordPolicy"]["minLength"],
        serde_json::json!(12)
    );
    assert_eq!(
        payload["passwordPolicy"]["requireUppercase"],
        serde_json::json!(true)
    );

    // Container object `session` preserves shape & boolean leaf while all descendant string
    // leaves (`id`, `authToken`) are scrubbed.
    assert!(payload["session"].is_object());
    assert!(payload["session"]["id"]
        .as_str()
        .unwrap()
        .starts_with(REDACTED_PREFIX));
    assert_eq!(payload["session"]["active"], serde_json::json!(true));
    assert!(payload["session"]["authToken"]
        .as_str()
        .unwrap()
        .starts_with(REDACTED_PREFIX));

    // Real secrets must still be scrubbed.
    let dumped = serde_json::to_string(&payload).unwrap();
    for raw in [
        "raw-session-auth-secret",
        "raw-plain-token",
        "raw-camel-auth-token",
        "raw-access-token",
        "raw-session-id-secret",
        "raw-password-secret",
        "raw-api-key-secret",
        "raw-top-secret",
    ] {
        assert!(!dumped.contains(raw), "real secret leaked: {raw}");
    }
}

#[test]
fn regression_scrub_rule1_cached_token_string_is_scrubbed() {
    let mut payload = serde_json::json!({ "cachedToken": "tok_abc_secret_1" });
    scrub_json_value(&mut payload);
    let val = payload["cachedToken"]
        .as_str()
        .expect("remains JSON string");
    assert!(
        val.starts_with(REDACTED_PREFIX),
        "cachedToken leaked: {val}"
    );
    assert!(!val.contains("tok_abc_secret_1"));
}

#[test]
fn regression_scrub_rule1_active_session_token_string_is_scrubbed() {
    let mut payload = serde_json::json!({ "activeSessionToken": "raw_active_sess_tok_2" });
    scrub_json_value(&mut payload);
    let val = payload["activeSessionToken"]
        .as_str()
        .expect("remains JSON string");
    assert!(
        val.starts_with(REDACTED_PREFIX),
        "activeSessionToken leaked: {val}"
    );
    assert!(!val.contains("raw_active_sess_tok_2"));
}

#[test]
fn regression_scrub_rule1_password_input_string_is_scrubbed() {
    let mut payload = serde_json::json!({ "passwordInput": "hunter2" });
    scrub_json_value(&mut payload);
    let val = payload["passwordInput"]
        .as_str()
        .expect("remains JSON string");
    assert!(
        val.starts_with(REDACTED_PREFIX),
        "passwordInput leaked: {val}"
    );
    assert!(!val.contains("hunter2"));
}

#[test]
fn regression_scrub_rule1_refresh_token_cached_string_is_scrubbed() {
    let mut payload = serde_json::json!({ "refresh_token_cached": "rt_123_secret" });
    scrub_json_value(&mut payload);
    let val = payload["refresh_token_cached"]
        .as_str()
        .expect("remains JSON string");
    assert!(
        val.starts_with(REDACTED_PREFIX),
        "refresh_token_cached leaked: {val}"
    );
    assert!(!val.contains("rt_123_secret"));
}

#[test]
fn regression_scrub_rule2_credentials_nested_object_key_is_scrubbed() {
    let mut payload = serde_json::json!({
        "credentials": {
            "key": "plain_cred_key_xyz",
            "version": 2
        }
    });
    scrub_json_value(&mut payload);
    assert!(payload["credentials"].is_object());
    assert_eq!(payload["credentials"]["version"], serde_json::json!(2));
    let key_val = payload["credentials"]["key"]
        .as_str()
        .expect("credentials.key remains JSON string");
    assert!(
        key_val.starts_with(REDACTED_PREFIX),
        "credentials.key leaked: {key_val}"
    );
    assert!(!key_val.contains("plain_cred_key_xyz"));
}

#[test]
fn regression_scrub_rule2_tokens_array_object_value_is_scrubbed() {
    let mut payload = serde_json::json!({
        "tokens": [
            {
                "value": "tok_nested_arr_secret",
                "expiresIn": 3600
            }
        ]
    });
    scrub_json_value(&mut payload);
    assert!(payload["tokens"].is_array());
    assert!(payload["tokens"][0].is_object());
    assert_eq!(payload["tokens"][0]["expiresIn"], serde_json::json!(3600));
    let val = payload["tokens"][0]["value"]
        .as_str()
        .expect("tokens[0].value remains JSON string");
    assert!(
        val.starts_with(REDACTED_PREFIX),
        "tokens[0].value leaked: {val}"
    );
    assert!(!val.contains("tok_nested_arr_secret"));
}

#[test]
fn regression_scrub_rule2_session_nested_id_and_user_name_are_scrubbed() {
    let mut payload = serde_json::json!({
        "session": {
            "id": "sess_live_999",
            "active": true,
            "user": {
                "name": "Alice"
            }
        }
    });
    scrub_json_value(&mut payload);
    assert!(payload["session"].is_object());
    assert!(payload["session"]["user"].is_object());
    assert_eq!(payload["session"]["active"], serde_json::json!(true));
    let id_val = payload["session"]["id"]
        .as_str()
        .expect("session.id remains JSON string");
    assert!(
        id_val.starts_with(REDACTED_PREFIX),
        "session.id leaked: {id_val}"
    );
    assert!(!id_val.contains("sess_live_999"));
    let name_val = payload["session"]["user"]["name"]
        .as_str()
        .expect("session.user.name remains JSON string");
    assert!(
        name_val.starts_with(REDACTED_PREFIX),
        "session.user.name leaked: {name_val}"
    );
    assert!(!name_val.contains("Alice"));
}

#[test]
fn regression_scrub_rule3_pin_numeric_secret_replaced_with_same_digit_hmac_int() {
    let ctx_a = ScrubContext::from_salt([0x11u8; 32]);
    let ctx_b = ScrubContext::from_salt([0x22u8; 32]);

    let mut p1 = serde_json::json!({
        "pin": 4321,
        "userPin": 9876,
        "account_pin": 1024,
        "passcode": 654321,
        "otp": 847291,
        "otpCode": 135790,
        "cvv": 942
    });
    let mut p1_again = p1.clone();
    let mut p2 = p1.clone();

    ctx_a.scrub_json_value(&mut p1);
    ctx_a.scrub_json_value(&mut p1_again);
    ctx_b.scrub_json_value(&mut p2);

    // Deterministic within same salt
    assert_eq!(p1, p1_again);

    for (field, orig, expected_digits) in [
        ("pin", 4321u64, 4usize),
        ("userPin", 9876u64, 4usize),
        ("account_pin", 1024u64, 4usize),
        ("passcode", 654321u64, 6usize),
        ("otp", 847291u64, 6usize),
        ("otpCode", 135790u64, 6usize),
        ("cvv", 942u64, 3usize),
    ] {
        let v1 = p1[field]
            .as_u64()
            .unwrap_or_else(|| panic!("{field} must stay a JSON integer"));
        assert_ne!(v1, orig, "{field} leaked original numeric secret {orig}");
        assert_eq!(
            v1.to_string().len(),
            expected_digits,
            "{field} must preserve {expected_digits} digits, got {v1}"
        );
    }

    // Different capsule salts must produce distinct HMAC outputs
    assert_ne!(p1["pin"], p2["pin"]);
}

#[test]
fn regression_scrub_rule3_password_num_numeric_secret_replaced_with_same_digit_hmac_int() {
    let ctx_a = ScrubContext::from_salt([0x33u8; 32]);
    let ctx_b = ScrubContext::from_salt([0x44u8; 32]);

    let mut p1 = serde_json::json!({
        "password_num": 12345678,
        "passwordDigits": 876543
    });
    let mut p1_again = p1.clone();
    let mut p2 = p1.clone();

    ctx_a.scrub_json_value(&mut p1);
    ctx_a.scrub_json_value(&mut p1_again);
    ctx_b.scrub_json_value(&mut p2);

    assert_eq!(p1, p1_again);

    let pw_num = p1["password_num"]
        .as_u64()
        .expect("password_num must stay a JSON integer");
    assert_ne!(pw_num, 12345678, "password_num leaked plaintext 12345678");
    assert_eq!(
        pw_num.to_string().len(),
        8,
        "password_num must preserve 8 digits, got {pw_num}"
    );

    let pw_digits = p1["passwordDigits"]
        .as_u64()
        .expect("passwordDigits must stay a JSON integer");
    assert_ne!(pw_digits, 876543, "passwordDigits leaked plaintext 876543");
    assert_eq!(
        pw_digits.to_string().len(),
        6,
        "passwordDigits must preserve 6 digits, got {pw_digits}"
    );

    assert_ne!(p1["password_num"], p2["password_num"]);
}

#[test]
fn regression_scrub_rule3_preserves_non_secret_numbers_and_booleans_under_sensitive_keys() {
    let mut payload = serde_json::json!({
        "sessionCount": 5,
        "isSessionActive": true,
        "hasAuthToken": false,
        "max_tokens": 4096,
        "tokenExpiry": 3600
    });
    scrub_json_value(&mut payload);

    assert_eq!(payload["sessionCount"], serde_json::json!(5));
    assert_eq!(payload["isSessionActive"], serde_json::json!(true));
    assert_eq!(payload["hasAuthToken"], serde_json::json!(false));
    assert_eq!(payload["max_tokens"], serde_json::json!(4096));
    assert_eq!(payload["tokenExpiry"], serde_json::json!(3600));
}

#[test]
fn regression_scrub_rule3_predicate_prefix_and_metadata_qualifiers_preserve_numeric_metadata() {
    let mut payload = serde_json::json!({
        "minPasswordLength": 8,
        "passwordLength": 12,
        "pinMaxAttempts": 5,
        "otpTimeout": 300,
        "isPinSet": 1,
        "hasPin": 1,
        "isPasswordValid": 1,
        "isSessionActive": true,
        "hasAuthToken": false
    });
    scrub_json_value(&mut payload);

    // Reversing either the metadata-qualifier check or the is/has predicate-prefix check
    // on `is_numeric_secret_key` would corrupt these numeric fields.
    assert_eq!(payload["minPasswordLength"], serde_json::json!(8));
    assert_eq!(payload["passwordLength"], serde_json::json!(12));
    assert_eq!(payload["pinMaxAttempts"], serde_json::json!(5));
    assert_eq!(payload["otpTimeout"], serde_json::json!(300));
    assert_eq!(payload["isPinSet"], serde_json::json!(1));
    assert_eq!(payload["hasPin"], serde_json::json!(1));
    assert_eq!(payload["isPasswordValid"], serde_json::json!(1));
    assert_eq!(payload["isSessionActive"], serde_json::json!(true));
    assert_eq!(payload["hasAuthToken"], serde_json::json!(false));
}

#[test]
fn regression_scrub_rule3_nested_numeric_secrets_under_objects_and_arrays_are_replaced() {
    let ctx_a = ScrubContext::from_salt([0x55u8; 32]);
    let ctx_b = ScrubContext::from_salt([0x66u8; 32]);

    let mut p1 = serde_json::json!({
        "pinObj": { "value": 1357, "nested": { "backup": 9012 } },
        "otpCodes": [
            { "code": 246810 },
            { "code": 753190 }
        ]
    });
    let mut p1_again = p1.clone();
    let mut p2 = p1.clone();

    ctx_a.scrub_json_value(&mut p1);
    ctx_a.scrub_json_value(&mut p1_again);
    ctx_b.scrub_json_value(&mut p2);

    assert_eq!(p1, p1_again);

    let pin_val = p1["pinObj"]["value"]
        .as_u64()
        .expect("pinObj.value must remain a JSON integer");
    assert_ne!(pin_val, 1357, "pinObj.value leaked plaintext 1357");
    assert_eq!(pin_val.to_string().len(), 4);

    let backup_val = p1["pinObj"]["nested"]["backup"]
        .as_u64()
        .expect("pinObj.nested.backup must remain a JSON integer");
    assert_ne!(
        backup_val, 9012,
        "pinObj.nested.backup leaked plaintext 9012"
    );
    assert_eq!(backup_val.to_string().len(), 4);

    let otp0 = p1["otpCodes"][0]["code"]
        .as_u64()
        .expect("otpCodes[0].code must remain a JSON integer");
    assert_ne!(otp0, 246810, "otpCodes[0].code leaked plaintext 246810");
    assert_eq!(otp0.to_string().len(), 6);

    let otp1 = p1["otpCodes"][1]["code"]
        .as_u64()
        .expect("otpCodes[1].code must remain a JSON integer");
    assert_ne!(otp1, 753190, "otpCodes[1].code leaked plaintext 753190");
    assert_eq!(otp1.to_string().len(), 6);

    assert_ne!(p1["pinObj"]["value"], p2["pinObj"]["value"]);
    assert_ne!(p1["otpCodes"][0]["code"], p2["otpCodes"][0]["code"]);
}

#[test]
fn regression_scrub_rule3_verification_security_auth_sms_one_time_codes_vs_broad_code() {
    let ctx_a = ScrubContext::from_salt([0x77u8; 32]);
    let ctx_b = ScrubContext::from_salt([0x88u8; 32]);

    let mut p1 = serde_json::json!({
        "verification_code": 123456,
        "verificationCode": 654321,
        "security_code": 987,
        "securityCode": 321,
        "auth_code": 445566,
        "authCode": 778899,
        "sms_code": 112233,
        "smsCode": 998877,
        "one_time_code": 556677,
        "oneTimeCode": 334455,
        "code": 200,
        "zip_code": 94107,
        "postalCode": 10001,
        "status_code": 404
    });
    let mut p2 = p1.clone();

    ctx_a.scrub_json_value(&mut p1);
    ctx_b.scrub_json_value(&mut p2);

    for (field, orig, digits) in [
        ("verification_code", 123456u64, 6usize),
        ("verificationCode", 654321u64, 6usize),
        ("security_code", 987u64, 3usize),
        ("securityCode", 321u64, 3usize),
        ("auth_code", 445566u64, 6usize),
        ("authCode", 778899u64, 6usize),
        ("sms_code", 112233u64, 6usize),
        ("smsCode", 998877u64, 6usize),
        ("one_time_code", 556677u64, 6usize),
        ("oneTimeCode", 334455u64, 6usize),
    ] {
        let v = p1[field]
            .as_u64()
            .unwrap_or_else(|| panic!("{field} must remain a JSON integer"));
        assert_ne!(v, orig, "{field} leaked plaintext {orig}");
        assert_eq!(
            v.to_string().len(),
            digits,
            "{field} must keep {digits} digits, got {v}"
        );
    }

    assert_ne!(p1["verification_code"], p2["verification_code"]);

    // Broad `code`, postal/zip codes, and HTTP status codes must stay untouched.
    assert_eq!(p1["code"], serde_json::json!(200));
    assert_eq!(p1["zip_code"], serde_json::json!(94107));
    assert_eq!(p1["postalCode"], serde_json::json!(10001));
    assert_eq!(p1["status_code"], serde_json::json!(404));
}

#[test]
fn regression_scrub_rule1_exclusion_qualifier_keys_still_scrub_string_values() {
    let mut payload = serde_json::json!({
        "tokenCount": "tok_secret_value_1",
        "maxToken": "raw_max_token_secret_2",
        "minPasswordLength": "raw_pw_string_secret_3",
        "isSessionActive": "raw_sess_string_secret_4",
        "hasAuthToken": "raw_auth_string_secret_5"
    });
    scrub_json_value(&mut payload);

    for (field, raw) in [
        ("tokenCount", "tok_secret_value_1"),
        ("maxToken", "raw_max_token_secret_2"),
        ("minPasswordLength", "raw_pw_string_secret_3"),
        ("isSessionActive", "raw_sess_string_secret_4"),
        ("hasAuthToken", "raw_auth_string_secret_5"),
    ] {
        let val = payload[field]
            .as_str()
            .unwrap_or_else(|| panic!("{field} must stay a JSON string"));
        assert!(
            val.starts_with(REDACTED_PREFIX),
            "exclusion-word key `{field}` with string value leaked: {val}"
        );
        assert!(!val.contains(raw));
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_zero_raw_secret_bytes_survive_header_json_and_keychain_scrubbing(
        bearer in "[A-Za-z0-9_.-]{16,48}",
        cookie_val in "[A-Za-z0-9_.-]{16,48}",
        api_key in "[A-Za-z0-9_.-]{16,48}",
        access_tok in "[A-Za-z0-9_.-]{16,48}",
        refresh_tok in "[A-Za-z0-9_.-]{16,48}",
        password in "[A-Za-z0-9_.-]{16,48}",
        kc_secret in "[A-Za-z0-9_.-]{16,48}",
    ) {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), format!("Bearer {bearer}"));
        headers.insert("Cookie".to_string(), format!("sid={cookie_val}"));
        headers.insert("X-Api-Key".to_string(), api_key.clone());

        let scrubbed_headers = scrub_headers(&headers);
        let headers_json = serde_json::to_string(&scrubbed_headers).unwrap();

        let mut body_val = serde_json::json!({
            "access_token": access_tok,
            "refresh_token": refresh_tok,
            "password": password,
            "secret": bearer,
        });
        scrub_json_value(&mut body_val);
        let body_json = serde_json::to_string(&body_val).unwrap();

        let manifest = KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
            service: "com.xcloom.test".to_string(),
            account: "user".to_string(),
            access_group: None,
            secret_bytes: kc_secret.as_bytes().to_vec(),
        }]);
        let kc_json = serde_json::to_string(&manifest).unwrap();
        let combined = format!("{headers_json}\n{body_json}\n{kc_json}");

        for secret in [&bearer, &cookie_val, &api_key, &access_tok, &refresh_tok, &password, &kc_secret] {
            prop_assert!(!combined.contains(secret.as_str()));
        }
    }
}

#[test]
fn regression_r8_4_scrubs_payment_cards_emails_and_bearer_in_breadcrumbs_preserving_prefixes() {
    let ctx = ScrubContext::from_salt([0x77u8; 32]);

    // Spaced Visa PAN inside a UI selector breadcrumb target preserves `label:` and price text.
    let target_card = "label:Pay $9.99 with card 4242 4242 4242 4242";
    let scrubbed_card = ctx.scrub_string_or_url_value(target_card);
    assert_eq!(
        scrubbed_card,
        format!(
            "label:Pay $9.99 with card {}",
            ctx.redacted_token("4242 4242 4242 4242")
        ),
        "expected safe label prefix preserved and card scrubbed"
    );
    // Idempotent on second pass.
    assert_eq!(ctx.scrub_string_or_url_value(&scrubbed_card), scrubbed_card);

    // Hyphenated and contiguous PANs (Visa + Amex) are scrubbed.
    for pan in [
        "4242-4242-4242-4242",
        "4242424242424242",
        "3782 822463 10005",
    ] {
        let s = ctx.scrub_string_or_url_value(&format!("id:card_field value:{pan}"));
        assert!(
            s.starts_with("id:card_field value:XCLOOM_REDACTED_"),
            "got: {s}"
        );
        assert!(!s.contains(pan), "PAN leaked: {s}");
    }

    // Inline emails and Bearer tokens in breadcrumb targets preserve selector prefixes & trailing punctuation.
    let target_email = "label:Receipt sent to alice.smith+vip@corp.example.com.";
    let scrubbed_email = ctx.scrub_string_or_url_value(target_email);
    assert!(
        scrubbed_email.starts_with("label:Receipt sent to XCLOOM_REDACTED_")
            && scrubbed_email.ends_with('.'),
        "expected email scrubbed with trailing dot preserved, got: {scrubbed_email}"
    );
    assert!(!scrubbed_email.contains("alice.smith"));
    assert!(!scrubbed_email.contains("example.com"));

    let target_bearer = "label:Authorization Bearer live_secret_tok_998877";
    let scrubbed_bearer = ctx.scrub_string_or_url_value(target_bearer);
    assert!(scrubbed_bearer.starts_with("label:Authorization Bearer XCLOOM_REDACTED_"));
    assert!(!scrubbed_bearer.contains("live_secret_tok_998877"));

    // Non-card numbers (13-digit Unix ms timestamps, invalid Luhn, short IDs) stay intact.
    let safe_ts = "id:row_1798761598000 ts 1798761598000 nonluhn 4242 4242 4242 4243";
    assert_eq!(ctx.scrub_string_or_url_value(safe_ts), safe_ts);

    // Already-redacted URL userinfo (`https://user:XCLOOM_REDACTED_...@api.example.com`) keeps host intact.
    let scrubbed_url = ctx.scrub_path_and_query("https://alice:topsecret99@api.example.com/v1/pay");
    assert!(
        scrubbed_url.contains("@api.example.com/v1/pay"),
        "URL authority host must remain intact after userinfo redaction: {scrubbed_url}"
    );
    assert!(!scrubbed_url.contains("topsecret99"));
}

#[test]
fn regression_r8_4_email_scrubber_skips_retina_assets_and_file_extensions() {
    let ctx = ScrubContext::from_salt([0x21u8; 32]);
    for safe in [
        "/assets/hero@2x.png",
        "icon@3x.webp",
        "image:Logo@1.5x.jpg",
        "Avatar@2X.jpeg",
        "badge@2x~ipad.png",
        "Main@iPad.storyboard",
        "bundle:Icons@dark.xcassets",
        "file:photo@home.heic",
        "Docs/release@notes.pdf",
        "payload@v2.json",
        "src/View@main.swift",
        "Info@debug.plist",
        "lib@x86.dylib",
        "lib/libfoo@arm64.a",
        "obj/foo@arm64.o",
        "include/foo@bar.h",
        "src/foo@bar.m",
    ] {
        assert_eq!(
            ctx.scrub_string_or_url_value(safe),
            safe,
            "asset / file name must not be treated as an email"
        );
    }

    // Real country-code TLD emails (.rs Serbia, .mm Myanmar) MUST still be scrubbed.
    for cctld_email in ["contact@example.rs", "support@company.com.mm"] {
        assert_eq!(
            ctx.scrub_string_or_url_value(cctld_email),
            ctx.redacted_token(cctld_email),
            "real ccTLD email {cctld_email} must be scrubbed"
        );
    }

    // Real addresses next to those names are still scrubbed.
    let mixed = "label:hero@2x.png sent to bob@example.org";
    assert_eq!(
        ctx.scrub_string_or_url_value(mixed),
        format!(
            "label:hero@2x.png sent to {}",
            ctx.redacted_token("bob@example.org")
        )
    );
}

#[test]
fn regression_r8_4_scrubs_percent_encoded_emails_without_breaking_escapes() {
    let ctx = ScrubContext::from_salt([0x22u8; 32]);

    let path = "/v1/users/alice%40example.com/orders";
    assert_eq!(
        ctx.scrub_path_and_query(path),
        format!(
            "/v1/users/{}/orders",
            ctx.redacted_token("alice%40example.com")
        )
    );

    // Lowercase escape and an encoded `+` inside the local part.
    let tagged = "to=alice%2Bvip%40corp.example.com&x=1";
    assert_eq!(
        ctx.scrub_string_or_url_value(tagged),
        format!(
            "to={}&x=1",
            ctx.redacted_token("alice%2Bvip%40corp.example.com")
        )
    );

    // An email right after an encoded separator keeps the escape intact.
    let after_escape = "next%3Dbob%40example.org";
    assert_eq!(
        ctx.scrub_string_or_url_value(after_escape),
        format!("next%3D{}", ctx.redacted_token("bob%40example.org"))
    );

    // Encoded retina asset names and plain escapes stay untouched.
    for safe in [
        "/img/hero%402x.png",
        "/img/icon%403x.webp",
        "q=100%25&r=a%40",
        "%40%40%40",
    ] {
        assert_eq!(ctx.scrub_string_or_url_value(safe), safe);
    }
}

#[test]
fn regression_r8_4_card_backtracking_covers_spaces_hyphens_and_trailing_numbers() {
    let ctx = ScrubContext::from_salt([0x23u8; 32]);
    let red = |raw: &str| ctx.redacted_token(raw);

    let cases: Vec<(&str, String)> = vec![
        // Full run <= 19 digits that fails Luhn: backtrack to the 16-digit card.
        (
            "card 4242 4242 4242 4242 123",
            format!("card {} 123", red("4242 4242 4242 4242")),
        ),
        (
            "card 4242424242424242 12/28",
            format!("card {} 12/28", red("4242424242424242")),
        ),
        (
            "card 4242-4242-4242-4242-2028",
            format!("card {}-2028", red("4242-4242-4242-4242")),
        ),
        (
            "card 4242 4242 4242 4242 2028",
            format!("card {} 2028", red("4242 4242 4242 4242")),
        ),
        // > 24 digits overall: backtracking happens before the long run is rejected.
        (
            "card 4242 4242 4242 4242 1234 5678 9012 3456",
            format!("card {} 1234 5678 9012 3456", red("4242 4242 4242 4242")),
        ),
        // A card after unrelated leading numbers is still found.
        (
            "order 123 4242 4242 4242 4242",
            format!("order 123 {}", red("4242 4242 4242 4242")),
        ),
        // `.` / `_` before a PAN.
        (
            "No.4242424242424242",
            format!("No.{}", red("4242424242424242")),
        ),
        (
            "card_4242424242424242",
            format!("card_{}", red("4242424242424242")),
        ),
        (
            "card_4242-4242-4242-4242",
            format!("card_{}", red("4242-4242-4242-4242")),
        ),
        // Maestro and 19-digit Visa when written with card-style grouping.
        (
            "pay 5012 3456 7890 1236",
            format!("pay {}", red("5012 3456 7890 1236")),
        ),
        (
            "pay 4111 1111 1111 1111 110",
            format!("pay {}", red("4111 1111 1111 1111 110")),
        ),
    ];
    for (input, expected) in cases {
        let out = ctx.scrub_string_or_url_value(input);
        assert_eq!(out, expected, "input: {input}");
        assert_eq!(
            ctx.scrub_string_or_url_value(&out),
            out,
            "scrubbing must be idempotent for: {input}"
        );
    }
}

#[test]
fn regression_r8_4_unformatted_ids_in_url_paths_are_not_treated_as_cards() {
    let ctx = ScrubContext::from_salt([0x24u8; 32]);
    // Luhn-valid contiguous IDs whose IIN is only a card brand with grouping (Maestro 50 / 56-69)
    // or whose length is not a standard contiguous PAN length (Visa 19).
    for path in [
        "/v1/orders/5012345678901236",
        "/v1/transactions/6012345678901234/receipt",
        "/v1/orders/6304123456789015?expand=items",
        "/v1/ledger/4111111111111111110",
        "/v1/rows/581234567890126",
    ] {
        assert_eq!(ctx.scrub_path_and_query(path), path, "false positive PAN");
    }
    // A contiguous Visa PAN in a path is still scrubbed.
    assert_eq!(
        ctx.scrub_path_and_query("/v1/cards/4242424242424242/verify"),
        format!(
            "/v1/cards/{}/verify",
            ctx.redacted_token("4242424242424242")
        )
    );
}

#[test]
fn regression_r8_4_redacted_hex_tails_are_never_rescrubbed_as_cards() {
    let ctx = ScrubContext::from_salt([0x25u8; 32]);
    for tok in [
        "XCLOOM_REDACTED_4242424242424242",
        "XCLOOM_KC_SHADOW_4242424242424242",
    ] {
        let text = format!("label:{tok} done");
        assert_eq!(ctx.scrub_string_or_url_value(&text), text);
    }
}

#[test]
fn regression_r8_4_bearer_detection_does_not_split_multibyte_chars() {
    let ctx = ScrubContext::from_salt([0x26u8; 32]);
    for input in [
        "label:Pay 支付",
        "Pay 支付 bearer",
        "B支付付",
        "label:Bearer 支付令牌",
        "按钮:Bea😀",
    ] {
        assert_eq!(ctx.scrub_string_or_url_value(input), input);
        assert_eq!(ctx.scrub_secret_values_in_str(input), input);
    }
    let mixed = "label:支付 Bearer live_secret_tok_998877";
    assert_eq!(
        ctx.scrub_secret_values_in_str(mixed),
        format!(
            "label:支付 Bearer {}",
            ctx.redacted_token("live_secret_tok_998877")
        )
    );
}
