use super::*;
use crate::tests::{shared_test_http_client, spawn_edge_server};
use crate::{EdgeRelayConfig, EdgeRelayHub};
use serde_json::json;
use std::sync::{Arc, OnceLock};
use url::form_urlencoded::byte_serialize;

const CLAIM: &str = "pcl_0123456789abcdef0123456789abcdef";
const CODE: &str = "482915";
pub(super) const CREATE_TOKEN: &str = "ect_pair_code_test_token";
pub(super) const SALT: [u8; 16] = [7; 16];

fn host_pub_b64() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| TunnelKeyPair::generate().public_key_x963_b64())
}

pub(super) fn enc(s: &str) -> String {
    byte_serialize(s.as_bytes()).collect()
}

pub(super) fn pair_url_with(relay: &str, host_pub: &str) -> String {
    format!(
        "xcloom://edge-pair?relay={}&room=rm_secretroom&token=rtk_secrettoken&ps=secretpair&host_pub={}",
        enc(relay),
        enc(host_pub)
    )
}

fn pair_url() -> String {
    pair_url_with("https://relay.example.com", host_pub_b64())
}

fn create_body(code: &str, ttl: Value) -> Map<String, Value> {
    let mut body = json!({ "claim_id": CLAIM, "code": code, "pair_url": pair_url() });
    if !ttl.is_null() {
        body["ttl_secs"] = ttl;
    }
    body.as_object().unwrap().clone()
}

fn create_req(code: &str) -> PairCodeCreate {
    parse_create(&create_body(code, json!(600)), true).unwrap()
}

fn error_of(r: Result<impl fmt::Debug, PairCodeReply>) -> &'static str {
    r.unwrap_err().body.error.unwrap()
}

// ---------------------------------------------------------------------------------------------
// The Worker's source is the contract: fail when it drifts from this mirror
// ---------------------------------------------------------------------------------------------

/// Reads `deploy/cloudflare-relay/src/<name>` (read-only). The public Fair Source export has no
/// `deploy/cloudflare-relay`, so there is nothing to drift from there; anywhere the directory
/// exists the file must be present.
pub(super) fn worker_source(name: &str) -> Option<String> {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/cloudflare-relay");
    if !dir.is_dir() {
        eprintln!(
            "worker drift check: {} absent (public export), nothing to compare",
            dir.display()
        );
        return None;
    }
    let path = dir.join("src").join(name);
    Some(std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())))
}

#[test]
fn constants_errors_and_headers_match_the_worker_source() {
    let (Some(pc), Some(worker)) = (worker_source("pair_code.ts"), worker_source("worker.ts"))
    else {
        return;
    };
    let pair_code_ts = [
        format!(
            "export const PAIR_CLAIM_RE = /^{PAIR_CLAIM_PREFIX}[0-9a-f]{{{PAIR_CLAIM_MIN_HEX},{PAIR_CLAIM_MAX_HEX}}}$/;"
        ),
        format!("export const PAIR_CODE_RE = /^[0-9]{{{PAIR_CODE_DIGITS}}}$/;"),
        format!("export const PAIR_CODE_MAX_ATTEMPTS = {PAIR_CODE_MAX_ATTEMPTS};"),
        format!("export const PAIR_CODE_DEFAULT_TTL_SECS = {PAIR_CODE_DEFAULT_TTL_SECS};"),
        format!("export const PAIR_CODE_MIN_TTL_SECS = {PAIR_CODE_MIN_TTL_SECS};"),
        format!("export const PAIR_CODE_MAX_TTL_SECS = {PAIR_CODE_MAX_TTL_SECS};"),
        format!("export const MAX_PAIR_URL_BYTES = {MAX_PAIR_URL_BYTES};"),
        format!("export const MAX_PAIR_CODE_BODY_BYTES = {MAX_PAIR_CODE_BODY_BYTES};"),
        format!("const PAIR_URL_PREFIX = \"{PAIR_URL_PREFIX}\";"),
        format!("raw.length > {MAX_PAIR_CODE_INPUT_UNITS}"),
        r#"raw.replace(/[ \t\r\n-]/g, "")"#.to_string(),
        r#"/[\s<>"'`\\]/.test(pairUrl)"#.to_string(),
        r#"relayUrl.protocol !== "https:""#.to_string(),
        "Math.floor(raw)".to_string(),
        "crypto.getRandomValues(new Uint8Array(16))".to_string(),
        r#""cache-control": "no-store""#.to_string(),
        r#""content-security-policy": "default-src 'none'""#.to_string(),
        r#""x-content-type-options": "nosniff""#.to_string(),
        r#""referrer-policy": "no-referrer""#.to_string(),
        r#""content-type": "application/json; charset=utf-8""#.to_string(),
    ];
    let mut checked = 0;
    for needle in &pair_code_ts {
        assert!(
            pc.contains(needle.as_str()),
            "pair_code.ts no longer contains {needle}"
        );
        checked += 1;
    }
    for error in [
        "pair_code_not_found",
        "pair_code_expired",
        "pair_code_consumed",
        "pair_code_locked",
        "invalid_pair_code",
        "pair_code_exists",
    ] {
        assert!(
            pc.contains(&format!("error: \"{error}\"")),
            "pair_code.ts no longer answers {error}"
        );
        checked += 1;
    }
    let worker_ts = [
        format!("pairCodeError(400, \"invalid_json\", \"{DETAIL_INVALID_JSON}\")"),
        format!("pairCodeError(400, \"invalid_claim_id\", \"{DETAIL_INVALID_CLAIM_ID}\")"),
        format!("pairCodeError(400, \"invalid_code\", \"{DETAIL_INVALID_CODE}\")"),
        format!("\"invalid_pair_url\",\n      \"{DETAIL_INVALID_PAIR_URL}\","),
        format!("pairCodeError(400, \"invalid_ttl_secs\", \"{DETAIL_INVALID_TTL_SECS}\")"),
        format!("pairCodeError(400, \"invalid_pair_code_format\", \"{DETAIL_INVALID_CODE}\")"),
        format!("pairCodeError(410, \"pair_code_not_found\", \"{DETAIL_PAIR_CODE_NOT_FOUND}\")"),
        "body: { ok: false, error, detail }".to_string(),
        r#"url.pathname === "/v1/edge/pair-codes""#.to_string(),
        r"/^\/v1\/edge\/pair-codes\/([^/]+)\/exchange$/".to_string(),
        r#"jsonResponse(405, { detail: "method not allowed" })"#.to_string(),
        "detail: `payload exceeds maximum ${maxBytes} bytes`".to_string(),
        "readBoundedBytes(req, MAX_PAIR_CODE_BODY_BYTES)".to_string(),
        "normalizePairCodeInput(parsed.body.code)".to_string(),
        r#"authorizeRelayCaller(req, env, "pair_code", 0)"#.to_string(),
    ];
    for needle in &worker_ts {
        assert!(
            worker.contains(needle.as_str()),
            "worker.ts no longer contains {needle}"
        );
        checked += 1;
    }
    eprintln!("worker drift check: {checked} needles found in pair_code.ts and worker.ts");
}

/// Request bodies with the Worker's recorded answers (`protocol/record-pair-code-vectors.mjs`
/// runs the real Worker); the local relay must give the same status and `error` for each. The
/// local relay's loopback `http://` exception is off here, as it is on the Worker.
#[test]
fn worker_recorded_vectors_give_the_same_status_and_error() {
    let fx: Value =
        serde_json::from_str(include_str!("../protocol/pair-code-worker-vectors.json")).unwrap();
    let mut seen = 0;
    for (op, vectors) in [("create", &fx["create"]), ("exchange", &fx["exchange"])] {
        for v in vectors.as_array().unwrap() {
            let raw = v["raw"].as_str().unwrap().as_bytes();
            let body = read_pair_code_json(raw);
            let got = match op {
                "create" => body
                    .and_then(|b| parse_create(&b, false))
                    .and_then(authorize_host_pair_slot)
                    .map(|_| 201),
                _ => body.and_then(|b| parse_exchange_code(&b)).map(|_| 410),
            };
            let (status, error) = match got {
                Ok(201) => (201, Value::Null),
                Ok(_) => (410, json!("pair_code_not_found")),
                Err(reply) => (reply.status, json!(reply.body.error)),
            };
            assert_eq!(
                (u64::from(status), error),
                (v["status"].as_u64().unwrap(), v["error"].clone()),
                "{op} {}",
                v["raw"]
            );
            seen += 1;
        }
    }
    assert!(seen >= 100, "only {seen} recorded vectors");
}

// ---------------------------------------------------------------------------------------------
// Pure core
// ---------------------------------------------------------------------------------------------

#[test]
fn create_answers_201_with_the_worker_body_and_409_while_live() {
    let start = Instant::now();
    let mut book = PairCodeBook::default();
    let created = book.create(create_req(CODE), SALT, start, 1_800_000_000_000);
    assert_eq!(created.status, 201);
    assert_eq!(
        created.to_json(),
        format!(r#"{{"ok":true,"claim_id":"{CLAIM}","expires_at_ms":1800000600000}}"#)
    );
    let again = book.create(create_req("111111"), SALT, start, 0);
    assert_eq!(again.status, 409);
    assert_eq!(
        again.to_json(),
        r#"{"ok":false,"error":"pair_code_exists"}"#
    );

    // A used code still blocks the claim until it expires.
    assert_eq!(book.exchange(CLAIM, CODE, start).status, 200);
    let later = start + Duration::from_secs(599);
    assert_eq!(
        book.create(create_req("111111"), SALT, later, 0).status,
        409
    );
    let expired = start + Duration::from_secs(600);
    assert_eq!(
        book.create(create_req("111111"), SALT, expired, 0).status,
        201
    );
    assert_eq!(book.exchange(CLAIM, "111111", expired).status, 200);
}

#[test]
fn exchange_is_single_use_and_wipes_the_link_and_hash() {
    let now = Instant::now();
    let mut book = PairCodeBook::default();
    book.create(create_req(CODE), SALT, now, 0);
    let rec = &book.records[CLAIM];
    assert_ne!(
        rec.code_hash,
        Some(Sha256::digest(CODE.as_bytes()).into()),
        "code is salted"
    );
    assert_eq!(rec.code_hash, Some(salted_code_hash(&SALT, CODE)));

    let ok = book.exchange(CLAIM, CODE, now);
    assert_eq!(ok.status, 200);
    assert_eq!(
        ok.to_json(),
        format!(r#"{{"ok":true,"pair_url":"{}"}}"#, pair_url())
    );
    let rec = &book.records[CLAIM];
    assert!(rec.consumed && rec.code_hash.is_none() && rec.pair_url.is_empty());
    let second = book.exchange(CLAIM, CODE, now);
    assert_eq!(
        second.to_json(),
        r#"{"ok":false,"error":"pair_code_consumed"}"#
    );
    assert_eq!(second.status, 410);
}

#[test]
fn the_fifth_wrong_code_answers_410_locked_and_wipes_the_record() {
    let now = Instant::now();
    let mut book = PairCodeBook::default();
    book.create(create_req(CODE), SALT, now, 0);
    for remaining in (1..=4).rev() {
        let wrong = book.exchange(CLAIM, "000000", now);
        assert_eq!(wrong.status, 401);
        assert_eq!(
            wrong.to_json(),
            format!(
                r#"{{"ok":false,"error":"invalid_pair_code","remaining_attempts":{remaining}}}"#
            )
        );
    }
    let fifth = book.exchange(CLAIM, "000000", now);
    assert_eq!(fifth.status, 410);
    assert_eq!(
        fifth.to_json(),
        r#"{"ok":false,"error":"pair_code_locked"}"#
    );
    let rec = &book.records[CLAIM];
    assert!(rec.locked && rec.code_hash.is_none() && rec.pair_url.is_empty());
    assert_eq!(
        book.exchange(CLAIM, CODE, now).body.error,
        Some("pair_code_locked")
    );
}

#[test]
fn expired_unknown_and_alarmed_claims_answer_410() {
    let start = Instant::now();
    let mut book = PairCodeBook::default();
    let unknown = book.exchange(CLAIM, CODE, start);
    assert_eq!(unknown.status, 410);
    assert_eq!(
        unknown.to_json(),
        r#"{"ok":false,"error":"pair_code_not_found"}"#
    );

    let req = parse_create(&create_body(CODE, json!(60)), true).unwrap();
    book.create(req, SALT, start, 0);
    let at_expiry = start + Duration::from_secs(60);
    assert_eq!(
        book.exchange(CLAIM, CODE, at_expiry).body.error,
        Some("pair_code_expired")
    );
    assert!(book.is_empty(), "an expired record is dropped");
    assert_eq!(
        book.exchange(CLAIM, CODE, at_expiry).body.error,
        Some("pair_code_not_found")
    );

    let req = parse_create(&create_body(CODE, json!(60)), true).unwrap();
    book.create(req, SALT, start, 0);
    book.fire_alarms(at_expiry);
    assert!(book.is_empty(), "the alarm deletes the record at expiry");
}

#[test]
fn a_full_book_evicts_the_claim_that_expires_first() {
    let start = Instant::now();
    let mut book = PairCodeBook::with_capacity(2);
    for (i, ttl) in [(1u8, 300), (2, 120), (3, 600)] {
        let mut body = create_body(CODE, json!(ttl));
        body["claim_id"] = json!(format!("pcl_{:024x}", i));
        let req = parse_create(&body, true).unwrap();
        assert_eq!(book.create(req, SALT, start, 0).status, 201);
    }
    assert_eq!(book.len(), 2);
    let gone = book.exchange(&format!("pcl_{:024x}", 2), CODE, start);
    assert_eq!(gone.body.error, Some("pair_code_not_found"));
    assert_eq!(
        book.exchange(&format!("pcl_{:024x}", 1), CODE, start)
            .status,
        200
    );
}

#[test]
fn create_validation_follows_the_worker_order_and_rules() {
    let check = |body: Value| error_of(parse_create(body.as_object().unwrap(), true));
    let base = || json!({ "claim_id": CLAIM, "code": CODE, "pair_url": pair_url() });
    let with = |key: &str, v: Value| {
        let mut b = base();
        b[key] = v;
        b
    };
    let hex = |n: usize| "a".repeat(n);
    for claim in [
        format!("pcl_{}", hex(23)),
        format!("pcl_{}", hex(65)),
        format!("pcl_{}", "A".repeat(32)),
        format!("pcx_{}", hex(32)),
    ] {
        assert_eq!(
            check(with("claim_id", json!(claim))),
            "invalid_claim_id",
            "{claim}"
        );
    }
    for claim in [format!("pcl_{}", hex(24)), format!("pcl_{}", hex(64))] {
        assert!(parse_create(with("claim_id", json!(claim)).as_object().unwrap(), true).is_ok());
    }
    assert_eq!(check(with("claim_id", json!(42))), "invalid_claim_id");
    for code in [
        json!("12345"),
        json!("1234567"),
        json!("123 456"),
        json!("\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}"),
        json!(482915),
    ] {
        assert_eq!(check(with("code", code.clone())), "invalid_code", "{code}");
    }
    // Claim is checked before code, code before pair_url, pair_url before ttl_secs.
    let mut all_bad = json!({ "claim_id": "x", "code": "x", "pair_url": "x", "ttl_secs": "x" });
    assert_eq!(check(all_bad.clone()), "invalid_claim_id");
    all_bad["claim_id"] = json!(CLAIM);
    assert_eq!(check(all_bad.clone()), "invalid_code");
    all_bad["code"] = json!(CODE);
    assert_eq!(check(all_bad.clone()), "invalid_pair_url");
    all_bad["pair_url"] = json!(pair_url());
    assert_eq!(check(all_bad), "invalid_ttl_secs");

    let ttl = |v: Option<Value>| {
        let mut b = base();
        if let Some(v) = v {
            b["ttl_secs"] = v;
        }
        parse_create(b.as_object().unwrap(), true).map(|r| r.ttl_secs)
    };
    let cases = [
        (None, 86_400),
        (Some(json!(null)), 86_400),
        (Some(json!(0)), 60),
        (Some(json!(-5)), 60),
        (Some(json!(59.9)), 60),
        (Some(json!(120.9)), 120),
        (Some(json!(600.9)), 600),
        (Some(json!(86_400.9)), 86_400),
        (Some(json!(1e12)), 86_400),
    ];
    for (raw, want) in cases {
        assert_eq!(ttl(raw.clone()).unwrap(), want, "{raw:?}");
    }
    for raw in [json!("60"), json!(true), json!([60]), json!({})] {
        assert_eq!(
            error_of(ttl(Some(raw.clone()))),
            "invalid_ttl_secs",
            "{raw}"
        );
    }
}

#[test]
fn pair_url_validation_matches_validate_pair_url() {
    let valid =
        |url: &str, loopback: bool| validate_pair_url(Some(&json!(url)), loopback).is_some();
    let key = host_pub_b64();
    assert!(valid(&pair_url(), false));
    // Base64url and percent-encoded keys pass; a raw `+` becomes a space in URLSearchParams.
    let urlsafe = key.replace('+', "-").replace('/', "_");
    assert!(valid(&pair_url_with("https://r.example", &urlsafe), false));
    let raw_plus = format!("xcloom://edge-pair?relay=https%3A%2F%2Fr.example&host_pub={key}");
    assert_eq!(valid(&raw_plus, false), !key.contains('+'), "{key}");
    // Surrounding JS whitespace is trimmed and the trimmed link is returned.
    let padded = format!("\u{FEFF} {} \n", pair_url());
    assert_eq!(
        validate_pair_url(Some(&json!(padded)), false),
        Some(pair_url())
    );

    for relay in [
        "http://127.0.0.1:8080",
        "http://localhost:1",
        "http://[::1]:9",
    ] {
        assert!(valid(&pair_url_with(relay, key), true), "{relay}");
        assert!(
            !valid(&pair_url_with(relay, key), false),
            "{relay} needs the local exception"
        );
    }
    let refused = [
        pair_url_with("http://relay.example.com", key),
        pair_url_with("http://192.168.1.2", key),
        pair_url_with("https://user@relay.example.com", key),
        pair_url_with("https://:pw@relay.example.com", key),
        pair_url_with("ftp://relay.example.com", key),
        pair_url_with("not a url", key),
        pair_url_with("https://relay.example.com", "AAAA"),
        // 0x04 followed by 64 zero bytes: the right length, not a point on P-256.
        pair_url_with(
            "https://relay.example.com",
            &format!("BA{}", "A".repeat(85)),
        ),
        "xcloom://edge-pair?host_pub=x".to_string(),
        format!("https://x/?{}", &pair_url()["xcloom://edge-pair?".len()..]),
        format!("{}&x=a b", pair_url()),
        format!("{}&x=<", pair_url()),
        format!("{}&x=\"", pair_url()),
        format!("{}&x='", pair_url()),
        format!("{}&x=`", pair_url()),
        format!("{}&x=\\", pair_url()),
        format!("{}&x=a\u{A0}b", pair_url()),
    ];
    for url in &refused {
        assert!(!valid(url, true), "{url}");
    }
    let base = pair_url();
    let at_limit = format!(
        "{base}&p={}",
        "a".repeat(MAX_PAIR_URL_BYTES - base.len() - 3)
    );
    assert_eq!(at_limit.len(), MAX_PAIR_URL_BYTES);
    assert!(valid(&at_limit, false));
    assert!(!valid(&format!("{at_limit}a"), false));
    assert!(validate_pair_url(Some(&json!(7)), true).is_none());
    assert!(validate_pair_url(None, true).is_none());
}

#[test]
fn forgiving_base64_matches_atob() {
    let key = host_pub_b64();
    let std = decode_base64_flexible(key).unwrap();
    assert_eq!(std.len(), 65);
    // Padding is computed before atob drops ASCII whitespace, as in `decodeBase64Flexible`:
    // four inner spaces keep the length a multiple of 4, other counts leave a stray `=`.
    assert_eq!(decode_base64_flexible("YW J j Z GVm").unwrap(), b"abcdef");
    assert!(decode_base64_flexible("YW Jj ZGVm").is_none());
    let spaced: String = key.chars().flat_map(|c| [c, ' ']).collect();
    assert!(decode_base64_flexible(&spaced).is_none());
    assert_eq!(
        decode_base64_flexible(key.trim_end_matches('=')).unwrap(),
        std
    );
    assert_eq!(decode_base64_flexible("YQ").unwrap(), b"a");
    assert_eq!(decode_base64_flexible("YWI").unwrap(), b"ab");
    assert_eq!(
        decode_base64_flexible("YR").unwrap(),
        b"a",
        "trailing bits are dropped"
    );
    assert!(decode_base64_flexible("Y").is_none());
    assert!(decode_base64_flexible("YQ=A").is_none());
    assert!(decode_base64_flexible("Y\u{E9}==").is_none());
}

#[test]
fn exchange_input_is_normalized_like_the_worker() {
    let norm = |v: Value| normalize_pair_code_input(Some(&v));
    assert_eq!(norm(json!(" 482-915 ")).as_deref(), Some(CODE));
    assert_eq!(norm(json!("48\t29\r\n15")).as_deref(), Some(CODE));
    assert_eq!(
        norm(json!(format!("{CODE}{}", " ".repeat(58)))).as_deref(),
        Some(CODE)
    );
    for bad in [
        json!(format!("{CODE}{}", " ".repeat(59))),
        json!("12345"),
        json!("1234567"),
        json!("48_915"),
        json!("\u{FF14}\u{FF18}\u{FF12}\u{FF19}\u{FF11}\u{FF15}"),
        json!(482915),
        json!(null),
    ] {
        assert!(norm(bad.clone()).is_none(), "{bad}");
    }
    assert!(normalize_pair_code_input(None).is_none());
    let err = parse_exchange_code(json!({ "code": "12" }).as_object().unwrap()).unwrap_err();
    assert_eq!(
        err.to_json(),
        r#"{"ok":false,"error":"invalid_pair_code_format","detail":"code must be 6 digits"}"#
    );
}

#[test]
fn request_bodies_decode_like_text_decoder_and_json_parse() {
    assert!(
        read_pair_code_json(b"\xEF\xBB\xBF{\"a\":1}").is_ok(),
        "BOM is dropped"
    );
    assert!(
        read_pair_code_json(b"{\"a\":\"\xFF\"}").is_ok(),
        "invalid UTF-8 becomes U+FFFD"
    );
    for bad in [&b"[]"[..], b"null", b"\"x\"", b"{", b""] {
        let err = read_pair_code_json(bad).unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(
            err.to_json(),
            r#"{"ok":false,"error":"invalid_json","detail":"invalid JSON"}"#
        );
    }
}

#[test]
fn debug_output_never_shows_the_code_or_the_link() {
    let now = Instant::now();
    let mut book = PairCodeBook::default();
    let req = create_req(CODE);
    let texts = [
        format!("{req:?}"),
        format!("{:?}", book.create(req, SALT, now, 0)),
        format!("{book:?}"),
        format!("{:?}", book.exchange(CLAIM, CODE, now)),
    ];
    for text in &texts {
        for secret in [CODE, "rtk_secrettoken", "secretpair", "secretroom"] {
            assert!(!text.contains(secret), "{text:?} shows {secret:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------------

pub(super) fn token_hub() -> Arc<EdgeRelayHub> {
    Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(CREATE_TOKEN.to_string()),
        custom_create_auth: None,
        ..EdgeRelayConfig::default()
    }))
}

pub(super) struct Reply {
    pub(super) status: u16,
    pub(super) headers: axum::http::HeaderMap,
    pub(super) text: String,
}

async fn post(base: &str, path: &str, bearer: Option<&str>, body: Vec<u8>) -> Reply {
    let mut req = shared_test_http_client()
        .post(format!("{base}{path}"))
        .header("content-type", "application/json")
        .body(body);
    if let Some(token) = bearer {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await.unwrap();
    Reply {
        status: resp.status().as_u16(),
        headers: resp.headers().clone(),
        text: resp.text().await.unwrap(),
    }
}

pub(super) async fn create(base: &str, bearer: Option<&str>, body: Value) -> Reply {
    post(
        base,
        "/v1/edge/pair-codes",
        bearer,
        serde_json::to_vec(&body).unwrap(),
    )
    .await
}

pub(super) async fn exchange(base: &str, claim: &str, code: &str) -> Reply {
    let body = serde_json::to_vec(&json!({ "code": code })).unwrap();
    post(
        base,
        &format!("/v1/edge/pair-codes/{claim}/exchange"),
        None,
        body,
    )
    .await
}

fn good_body() -> Value {
    json!({ "claim_id": CLAIM, "code": CODE, "pair_url": pair_url(), "ttl_secs": 600 })
}

#[tokio::test]
async fn http_create_checks_auth_in_the_worker_order() {
    let unconfigured = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: None,
        custom_create_auth: None,
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(unconfigured).await;
    assert_eq!(
        create(&base, Some(CREATE_TOKEN), good_body()).await.status,
        503
    );
    srv.abort();

    let (base, srv) = spawn_edge_server(token_hub()).await;
    assert_eq!(
        create(&base, None, json!({})).await.status,
        401,
        "no token before body checks"
    );
    let bad_body_wrong_token = create(&base, Some("ect_wrong"), json!({ "claim_id": "x" })).await;
    assert_eq!(
        bad_body_wrong_token.status, 400,
        "body checks before the token itself"
    );
    assert_eq!(
        create(&base, Some("ect_wrong"), good_body()).await.status,
        401
    );
    assert_eq!(
        exchange(&base, CLAIM, CODE).await.status,
        410,
        "nothing was stored"
    );

    let ok = create(&base, Some(CREATE_TOKEN), good_body()).await;
    assert_eq!(ok.status, 201);
    let body: Value = serde_json::from_str(&ok.text).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["claim_id"], CLAIM);
    assert!(body["expires_at_ms"].as_u64().unwrap() > 1_700_000_000_000);
    assert!(ok.text.starts_with(&format!(
        r#"{{"ok":true,"claim_id":"{CLAIM}","expires_at_ms":"#
    )));
    for (name, value) in [
        ("content-type", "application/json; charset=utf-8"),
        ("cache-control", "no-store"),
        ("content-security-policy", "default-src 'none'"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ] {
        assert_eq!(ok.headers[name], value, "{name}");
    }
    let dup = create(&base, Some(CREATE_TOKEN), good_body()).await;
    assert_eq!(
        (dup.status, dup.text.as_str()),
        (409, r#"{"ok":false,"error":"pair_code_exists"}"#)
    );
    srv.abort();
}

#[tokio::test]
async fn http_exchange_mirrors_the_worker_replies() {
    let (base, srv) = spawn_edge_server(token_hub()).await;
    assert_eq!(
        create(&base, Some(CREATE_TOKEN), good_body()).await.status,
        201
    );

    let malformed = exchange(&base, "pcl_nothex", CODE).await;
    assert_eq!(malformed.status, 410);
    assert_eq!(
        malformed.text,
        r#"{"ok":false,"error":"pair_code_not_found","detail":"no pairing code for this claim"}"#
    );
    assert_eq!(malformed.headers["cache-control"], "no-store");
    let encoded = exchange(&base, &CLAIM.replace("pcl_0", "pcl_%30"), CODE).await;
    assert_eq!(
        encoded.status, 410,
        "the raw path is matched, not the decoded one"
    );

    let format = exchange(&base, CLAIM, "12-34").await;
    assert_eq!(format.status, 400);
    assert!(format
        .text
        .contains(r#""error":"invalid_pair_code_format""#));
    let not_json = post(
        &base,
        &format!("/v1/edge/pair-codes/{CLAIM}/exchange"),
        None,
        b"{".to_vec(),
    )
    .await;
    assert_eq!(not_json.status, 400);
    assert!(not_json.text.contains(r#""error":"invalid_json""#));

    let wrong = exchange(&base, CLAIM, "000000").await;
    assert_eq!(
        (wrong.status, wrong.text.as_str()),
        (
            401,
            r#"{"ok":false,"error":"invalid_pair_code","remaining_attempts":4}"#
        )
    );
    let ok = exchange(&base, CLAIM, " 482-915\n").await;
    assert_eq!(ok.status, 200);
    let body: Value = serde_json::from_str(&ok.text).unwrap();
    assert_eq!(body, json!({ "ok": true, "pair_url": pair_url() }));
    assert_eq!(ok.headers["content-security-policy"], "default-src 'none'");
    let again = exchange(&base, CLAIM, CODE).await;
    assert_eq!(
        (again.status, again.text.as_str()),
        (410, r#"{"ok":false,"error":"pair_code_consumed"}"#)
    );
    srv.abort();
}

#[tokio::test]
async fn http_limits_methods_and_expiry() {
    let hub = token_hub();
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let big = vec![b' '; MAX_PAIR_CODE_BODY_BYTES + 1];
    for (path, bearer) in [
        ("/v1/edge/pair-codes".to_string(), Some(CREATE_TOKEN)),
        (format!("/v1/edge/pair-codes/{CLAIM}/exchange"), None),
    ] {
        let over = post(&base, &path, bearer, big.clone()).await;
        assert_eq!(over.status, 413, "{path}");
        assert_eq!(
            over.text,
            r#"{"detail":"payload exceeds maximum 4096 bytes"}"#
        );
        assert_eq!(over.headers["cache-control"], "no-store");
        let get = shared_test_http_client()
            .get(format!("{base}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(get.status().as_u16(), 405, "{path}");
        assert_eq!(
            get.text().await.unwrap(),
            r#"{"detail":"method not allowed"}"#
        );
    }

    let mut body = good_body();
    body["ttl_secs"] = json!(60);
    assert_eq!(
        create(&base, Some(CREATE_TOKEN), body.clone()).await.status,
        201
    );
    hub.advance_virtual_time(Duration::from_secs(59));
    assert_eq!(
        create(&base, Some(CREATE_TOKEN), body.clone()).await.status,
        409
    );
    hub.advance_virtual_time(Duration::from_secs(1));
    let gone = exchange(&base, CLAIM, CODE).await;
    assert_eq!(gone.status, 410);
    assert!(
        gone.text.contains("pair_code_not_found"),
        "the alarm deleted it: {}",
        gone.text
    );
    assert_eq!(
        create(&base, Some(CREATE_TOKEN), body).await.status,
        201,
        "re-registration after expiry"
    );
    srv.abort();
}

/// Twenty wrong guesses at once: the shared lock counts them one by one, so four get 401 with
/// 4, 3, 2, 1 attempts left and the rest get 410 locked; the right code is refused afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_concurrent_wrong_codes_lock_after_exactly_five_attempts() {
    let (base, srv) = spawn_edge_server(token_hub()).await;
    assert_eq!(
        create(&base, Some(CREATE_TOKEN), good_body()).await.status,
        201
    );
    let guesses = (0..20).map(|i| {
        let base = base.clone();
        tokio::spawn(async move { exchange(&base, CLAIM, &format!("{:06}", 900_000 + i)).await })
    });
    let mut remaining = Vec::new();
    let mut locked = 0;
    for task in guesses {
        let reply = task.await.unwrap();
        let body: Value = serde_json::from_str(&reply.text).unwrap();
        match (reply.status, body["error"].as_str()) {
            (401, Some("invalid_pair_code")) => {
                remaining.push(body["remaining_attempts"].as_u64().unwrap())
            }
            (410, Some("pair_code_locked")) => locked += 1,
            other => panic!("unexpected {other:?}: {}", reply.text),
        }
    }
    remaining.sort_unstable();
    assert_eq!(remaining, vec![1, 2, 3, 4]);
    assert_eq!(locked, 16);
    assert_eq!(exchange(&base, CLAIM, CODE).await.status, 410);
    srv.abort();
}
