//! Host slots (`pclh_`): the shared derivation vectors, the signature check, and replacement of
//! a live, used or locked slot, in the pure book and over HTTP.

use super::tests::{create, enc, exchange, pair_url_with, token_hub, CREATE_TOKEN, SALT};
use super::*;
use crate::tests::spawn_edge_server;
use base64::Engine;
use serde_json::json;
use xcloom_core::edge_tunnel::{
    derive_host_pair_slot_b64, HOST_PAIR_SIG_LABEL_V1, HOST_PAIR_SLOT_LABEL_V1,
};

const VECTORS_PATH: &str = "protocol/host-pair-slot-vectors.json";
/// Set to rewrite the vectors file from `xcloom-core` instead of comparing with it.
const RECORD_ENV: &str = "XCLOOM_RECORD_HOST_PAIR_SLOT_VECTORS";
const RELAY: &str = "https://relay.example.test";

/// A fixed test key: every scalar byte is `n`.
fn key(n: u8) -> TunnelKeyPair {
    TunnelKeyPair::from_secret_scalar_bytes(&[n; 32]).unwrap()
}

fn link(k: &TunnelKeyPair, room: &str) -> String {
    pair_url_with(RELAY, &k.public_key_x963_b64()).replace("rm_secretroom", room)
}

fn body(claim: &str, code: &str, pair_url: &str, host_sig: Option<&str>) -> Map<String, Value> {
    let mut b = json!({ "claim_id": claim, "code": code, "pair_url": pair_url, "ttl_secs": 600 });
    if let Some(sig) = host_sig {
        b["host_sig"] = json!(sig);
    }
    b.as_object().unwrap().clone()
}

/// A registration signed by `k` for its own slot.
fn signed(k: &TunnelKeyPair, code: &str, pair_url: &str) -> Map<String, Value> {
    let slot = k.host_pair_slot();
    let sig = k.sign_host_pair_slot(&slot, code, pair_url);
    body(&slot, code, pair_url, Some(&sig))
}

fn authorized(b: &Map<String, Value>) -> Result<PairCodeCreate, PairCodeReply> {
    parse_create(b, false).and_then(authorize_host_pair_slot)
}

/// The vectors file `xcloom-core` produces: three fixed keys (one per scalar byte) whose standard
/// base64 holds `+` or `/`, their slots, and two signed registrations. The Worker's tests verify
/// these Rust signatures with WebCrypto and the Swift oracle derives the same slots.
fn expected_vectors() -> Value {
    let keys: Vec<u8> = (1u8..=255)
        .filter(|n| {
            let b = key(*n).public_key_x963_b64();
            b.contains('+') || b.contains('/')
        })
        .take(3)
        .collect();
    let key_rows: Vec<Value> = keys
        .iter()
        .map(|n| {
            let k = key(*n);
            json!({
                "scalar_byte": n,
                "host_pub_b64": k.public_key_x963_b64(),
                "host_pub_b64url": base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(k.public_key_x963()),
                "slot": k.host_pair_slot(),
            })
        })
        .collect();
    let registrations: Vec<Value> = [
        (keys[0], "482915", "rm_vector_a"),
        (keys[1], "000017", "rm_vector_b"),
    ]
    .iter()
    .map(|(n, code, room)| {
        let k = key(*n);
        let pair_url = link(&k, room);
        let slot = k.host_pair_slot();
        json!({
            "scalar_byte": n,
            "claim_id": slot,
            "code": code,
            "pair_url": pair_url,
            "host_sig": k.sign_host_pair_slot(&slot, code, &pair_url),
        })
    })
    .collect();
    json!({
        "comment": "Host pair slot vectors produced by xcloom-core (edge_tunnel/host_pair_slot.rs). Rewrite with XCLOOM_RECORD_HOST_PAIR_SLOT_VECTORS=1 cargo test -p xcloom-edge-relay host_pair_slot_vectors; read by deploy/cloudflare-relay/test/host_pair_slot.test.mjs and crates/xcloom-sim/tests/hot_agent_runtime_oracle.rs.",
        "slot_label": HOST_PAIR_SLOT_LABEL_V1,
        "sig_label": HOST_PAIR_SIG_LABEL_V1,
        "keys": key_rows,
        "registrations": registrations,
    })
}

#[test]
fn host_pair_slot_vectors_match_xcloom_core() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTORS_PATH);
    let want = expected_vectors();
    if std::env::var_os(RECORD_ENV).is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&want).unwrap() + "\n").unwrap();
    }
    let got: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        got, want,
        "{VECTORS_PATH} drifted; rewrite it with {RECORD_ENV}=1"
    );
    let mut checked = 0;
    for row in got["keys"].as_array().unwrap() {
        let slot = row["slot"].as_str().unwrap();
        for spelling in ["host_pub_b64", "host_pub_b64url"] {
            let b64 = row[spelling].as_str().unwrap();
            assert_eq!(
                derive_host_pair_slot_b64(b64).as_deref(),
                Some(slot),
                "{spelling}"
            );
            checked += 1;
        }
    }
    for reg in got["registrations"].as_array().unwrap() {
        let b = reg.as_object().unwrap().clone();
        let req = authorized(&b).expect("the recorded registration verifies");
        assert!(req.host_pair_slot_verified);
        checked += 1;
    }
    assert_eq!(
        checked, 8,
        "three keys in two spellings and two registrations"
    );
}

#[test]
fn only_the_slot_key_signature_over_these_exact_fields_is_accepted() {
    let k = key(7);
    let other = key(9);
    let url = link(&k, "rm_a");
    let slot = k.host_pair_slot();
    let sig = k.sign_host_pair_slot(&slot, "482915", &url);
    assert!(authorized(&signed(&k, "482915", &url)).is_ok());
    // URL-safe signature spelling decodes like the Worker's `decodeBase64Flexible`.
    let raw_sig = base64::engine::general_purpose::STANDARD
        .decode(&sig)
        .unwrap();
    let url_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw_sig);
    assert!(authorized(&body(&slot, "482915", &url, Some(&url_sig))).is_ok());

    let other_url = link(&other, "rm_a");
    let other_slot = other.host_pair_slot();
    let refused = [
        ("no host_sig", body(&slot, "482915", &url, None)),
        ("host_sig not a string", {
            let mut b = body(&slot, "482915", &url, None);
            b.insert("host_sig".into(), json!(42));
            b
        }),
        ("empty host_sig", body(&slot, "482915", &url, Some(""))),
        (
            "63-byte sig",
            body(
                &slot,
                "482915",
                &url,
                Some(&base64::engine::general_purpose::STANDARD.encode(&raw_sig[..63])),
            ),
        ),
        ("other code", body(&slot, "482916", &url, Some(&sig))),
        (
            "other link",
            body(&slot, "482915", &link(&k, "rm_b"), Some(&sig)),
        ),
        (
            "link names another Mac",
            body(&slot, "482915", &other_url, Some(&sig)),
        ),
        (
            "another Mac's slot signed by it, link names this Mac",
            body(
                &other_slot,
                "482915",
                &url,
                Some(&other.sign_host_pair_slot(&other_slot, "482915", &url)),
            ),
        ),
        (
            "this slot signed by another Mac",
            body(
                &slot,
                "482915",
                &other_url,
                Some(&other.sign_host_pair_slot(&slot, "482915", &other_url)),
            ),
        ),
        (
            "signature over another slot",
            body(
                &slot,
                "482915",
                &url,
                Some(&k.sign_host_pair_slot(&other_slot, "482915", &url)),
            ),
        ),
    ];
    for (why, b) in refused {
        let reply = authorized(&b).unwrap_err();
        assert_eq!(
            (reply.status, reply.body.error),
            (403, Some("invalid_host_signature")),
            "{why}"
        );
    }

    // A `pcl_` claim never needs or reads host_sig.
    let pcl = body(
        "pcl_0123456789abcdef0123456789abcdef",
        "482915",
        &url,
        Some("junk"),
    );
    assert!(!authorized(&pcl).unwrap().host_pair_slot_verified);
    // A 31- or 33-hex host slot is no claim id at all.
    for bad in [&slot[..slot.len() - 1], &format!("{slot}0")] {
        let reply = authorized(&body(bad, "482915", &url, Some(&sig))).unwrap_err();
        assert_eq!(reply.body.error, Some("invalid_claim_id"), "{bad}");
    }
}

#[test]
fn a_verified_slot_replaces_live_used_and_locked_records() {
    let k = key(7);
    let slot = k.host_pair_slot();
    let now = Instant::now();
    let mut book = PairCodeBook::default();
    let reg = |code: &str, room: &str| authorized(&signed(&k, code, &link(&k, room))).unwrap();

    assert_eq!(book.create(reg("111111", "rm_1"), SALT, now, 0).status, 201);
    // Live: replaced, and the old code is gone.
    assert_eq!(book.create(reg("222222", "rm_2"), SALT, now, 0).status, 201);
    assert_eq!(book.exchange(&slot, "111111", now).status, 401);
    let ok = book.exchange(&slot, "222222", now);
    assert_eq!(ok.body.pair_url.as_deref(), Some(link(&k, "rm_2").as_str()));
    // Used: replaced.
    assert_eq!(
        book.exchange(&slot, "222222", now).body.error,
        Some("pair_code_consumed")
    );
    assert_eq!(book.create(reg("333333", "rm_3"), SALT, now, 0).status, 201);
    // Locked: replaced with zero failed attempts.
    for _ in 0..PAIR_CODE_MAX_ATTEMPTS {
        book.exchange(&slot, "000000", now);
    }
    assert_eq!(
        book.exchange(&slot, "333333", now).body.error,
        Some("pair_code_locked")
    );
    let later = now + Duration::from_secs(30);
    let renewed = book.create(reg("444444", "rm_4"), SALT, later, 1_000);
    assert_eq!(renewed.body.expires_at_ms, Some(601_000));
    let rec = &book.records[&slot];
    assert!(!rec.locked && !rec.consumed && rec.failed_attempts == 0);
    assert_eq!(
        rec.expires_at,
        later + Duration::from_secs(600),
        "expiry restarts"
    );
    assert_eq!(
        book.exchange(&slot, "000000", later)
            .body
            .remaining_attempts,
        Some(4)
    );
    assert_eq!(book.exchange(&slot, "444444", later).status, 200);

    // A host slot that skipped `authorize_host_pair_slot` never reaches the book's records.
    let before = book.records[&slot].consumed;
    let unverified = parse_create(&signed(&k, "555555", &link(&k, "rm_5")), false).unwrap();
    let reply = book.create(unverified, SALT, later, 0);
    assert_eq!(
        (reply.status, reply.body.error),
        (403, Some("invalid_host_signature"))
    );
    assert_eq!(book.records[&slot].consumed, before, "slot untouched");
}

#[tokio::test]
async fn http_host_pair_slot_replaces_and_refuses_bad_signatures_without_touching_the_slot() {
    let (base, srv) = spawn_edge_server(token_hub()).await;
    let k = key(7);
    let slot = k.host_pair_slot();
    let post = |b: Map<String, Value>, token: Option<&'static str>| {
        let base = base.clone();
        async move { create(&base, token, Value::Object(b)).await }
    };

    let first = post(signed(&k, "111111", &link(&k, "rm_1")), Some(CREATE_TOKEN)).await;
    assert_eq!(first.status, 201, "{}", first.text);
    assert!(first.text.contains(&format!(r#""claim_id":"{slot}""#)));
    assert_eq!(exchange(&base, &slot, "111111").await.status, 200);

    // Used slot, new run: replaced.
    let second = post(signed(&k, "222222", &link(&k, "rm_2")), Some(CREATE_TOKEN)).await;
    assert_eq!(second.status, 201, "{}", second.text);

    // Bad signatures: 403, and the slot still answers the code registered above.
    let url = link(&k, "rm_3");
    let sig = k.sign_host_pair_slot(&slot, "333333", &url);
    for b in [
        body(&slot, "333333", &url, None),
        body(&slot, "333334", &url, Some(&sig)),
        body(&slot, "333333", &link(&k, "rm_x"), Some(&sig)),
        body(&slot, "333333", &link(&key(9), "rm_3"), Some(&sig)),
    ] {
        let r = post(b, Some(CREATE_TOKEN)).await;
        assert_eq!(r.status, 403, "{}", r.text);
        assert_eq!(
            r.text,
            format!(
                r#"{{"ok":false,"error":"invalid_host_signature","detail":"{DETAIL_INVALID_HOST_SIGNATURE}"}}"#
            )
        );
        assert_eq!(r.headers["cache-control"], "no-store");
    }
    // Credential first: a bad token is 401 before any signature check.
    let r = post(body(&slot, "333333", &url, None), Some("wrong")).await;
    assert_eq!(r.status, 401, "{}", r.text);
    let ok = exchange(&base, &slot, "222-222").await;
    assert_eq!(ok.status, 200, "{}", ok.text);
    let got: Value = serde_json::from_str(&ok.text).unwrap();
    assert_eq!(got["pair_url"], link(&k, "rm_2"));

    // Locked slot: replaced, and the new code works.
    post(signed(&k, "444444", &link(&k, "rm_4")), Some(CREATE_TOKEN)).await;
    for _ in 0..PAIR_CODE_MAX_ATTEMPTS {
        exchange(&base, &slot, "000000").await;
    }
    assert_eq!(exchange(&base, &slot, "444444").await.status, 410);
    let renewed = post(signed(&k, "555555", &link(&k, "rm_5")), Some(CREATE_TOKEN)).await;
    assert_eq!(renewed.status, 201, "{}", renewed.text);
    assert_eq!(exchange(&base, &slot, "555555").await.status, 200);

    // `pcl_` keeps its no-replace rule.
    let pcl = json!({ "claim_id": "pcl_0123456789abcdef0123456789abcdef", "code": "111111", "pair_url": link(&k, "rm_1") });
    assert_eq!(
        create(&base, Some(CREATE_TOKEN), pcl.clone()).await.status,
        201
    );
    assert_eq!(create(&base, Some(CREATE_TOKEN), pcl).await.status, 409);
    // An unknown host slot is not found, like an unknown claim.
    let unknown = exchange(&base, &key(9).host_pair_slot(), "111111").await;
    assert!(
        unknown.text.contains("pair_code_not_found"),
        "{}",
        unknown.text
    );
    assert_eq!(enc("+"), "%2B", "links percent-encode the key");
    srv.abort();
}

#[test]
fn host_pair_slot_rules_match_the_worker_source() {
    let (Some(pc), Some(worker)) = (
        super::tests::worker_source("pair_code.ts"),
        super::tests::worker_source("worker.ts"),
    ) else {
        return;
    };
    let pair_code_ts = [
        format!(
            "export const HOST_PAIR_SLOT_RE = /^{}[0-9a-f]{{{}}}$/;",
            xcloom_core::edge_tunnel::HOST_PAIR_SLOT_PREFIX,
            xcloom_core::edge_tunnel::HOST_PAIR_SLOT_HEX
        ),
        format!("export const HOST_PAIR_SLOT_LABEL = \"{HOST_PAIR_SLOT_LABEL_V1}\";"),
        format!(
            "export const HOST_PAIR_SIG_LABEL = \"{}\";",
            HOST_PAIR_SIG_LABEL_V1.replace('\n', "\\n")
        ),
        format!(
            "export const HOST_PAIR_SIG_LEN = {};",
            xcloom_core::edge_tunnel::HOST_PAIR_SIG_LEN
        ),
        format!("  \"{DETAIL_INVALID_HOST_SIGNATURE}\";"),
        r#"error: "invalid_host_signature""#.to_string(),
        r#"{ name: "ECDSA", namedCurve: "P-256" }"#.to_string(),
        r#"{ name: "ECDSA", hash: "SHA-256" }"#.to_string(),
        r#"if (!hostPairSlot && existing && nowMs < existing.expiresAtMs) {"#.to_string(),
    ];
    let worker_ts = [
        r#"authorizeRelayCaller(req, env, "pair_code", 0);
  if (!auth.ok) return auth.response;
  // A host slot is replaced only by its own key"#
            .to_string(),
        "hostSig: parsed.body.host_sig".to_string(),
        "hostPairSlotVerified: payload.hostPairSlotVerified === true".to_string(),
    ];
    let mut checked = 0;
    for (file, src, needles) in [
        ("pair_code.ts", &pc, &pair_code_ts[..]),
        ("worker.ts", &worker, &worker_ts[..]),
    ] {
        for needle in needles {
            assert!(
                src.contains(needle.as_str()),
                "{file} no longer contains {needle}"
            );
            checked += 1;
        }
    }
    eprintln!("host slot drift check: {checked} needles found in pair_code.ts and worker.ts");
}
