use super::*;
use crate::scrubber::{RawKeychainItem, KEYCHAIN_SHADOW_PREFIX, REDACTED_PREFIX};
use proptest::prelude::*;

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn breadcrumb_ring_buffer_enforces_15s_window_and_30_event_cap() {
    let mut ring = BreadcrumbRingBuffer::default();
    ring.push(UiBreadcrumb {
        timestamp_unix_ms: 4_999,
        kind: "tap".to_string(),
        target: "StaleButton".to_string(),
        metadata: BTreeMap::new(),
    });
    ring.push(UiBreadcrumb {
        timestamp_unix_ms: 5_000,
        kind: "tap".to_string(),
        target: "BoundaryButton".to_string(),
        metadata: BTreeMap::new(),
    });
    ring.push(UiBreadcrumb {
        timestamp_unix_ms: 20_000,
        kind: "shake".to_string(),
        target: "RootWindow".to_string(),
        metadata: BTreeMap::new(),
    });

    let snap = ring.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].target, "BoundaryButton");
    assert_eq!(snap[1].target, "RootWindow");

    // Pushing an older-than-15s event out of order is dropped immediately.
    ring.push(UiBreadcrumb {
        timestamp_unix_ms: 1_000,
        kind: "tap".to_string(),
        target: "TooOld".to_string(),
        metadata: BTreeMap::new(),
    });
    assert_eq!(ring.len(), 2);

    // Exceeding 30 events within 15s evicts oldest events down to 30.
    let mut cap_ring = BreadcrumbRingBuffer::default();
    for idx in 0..50i64 {
        cap_ring.push(UiBreadcrumb {
            timestamp_unix_ms: 100_000 + idx * 100,
            kind: "tap".to_string(),
            target: format!("btn-{idx}"),
            metadata: BTreeMap::new(),
        });
    }
    let capped = cap_ring.snapshot();
    assert_eq!(capped.len(), 30);
    assert_eq!(capped.first().unwrap().target, "btn-20");
    assert_eq!(capped.last().unwrap().target, "btn-49");
}

fn make_verified_slice_bytes() -> Vec<u8> {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src.sqlite");
    let conn = rusqlite::Connection::open(&src).unwrap();
    conn.execute_batch(
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT);
         INSERT INTO notes VALUES (1, 'hello');",
    )
    .unwrap();
    drop(conn);
    let mut rs = crate::sqlite_slicer::SqliteReadSet::new();
    rs.record_rowid("notes", 1);
    let (bytes, _) = crate::sqlite_slicer::slice_sqlite_to_bytes(&src, &rs).unwrap();
    bytes
}

#[test]
fn seal_and_unseal_rejects_wrong_key_and_any_single_bit_flip() {
    let org_key = [0x42u8; 32];
    let wrong_key = [0x99u8; 32];
    let verified_slice = make_verified_slice_bytes();

    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
            service: "com.example.demo".to_string(),
            account: "alice".to_string(),
            access_group: None,
            secret_bytes: b"ultra-secret-kc-token".to_vec(),
        }]),
        user_defaults_json: serde_json::json!({
            "theme": "dark",
            "access_token": "raw-defaults-token-12345"
        }),
        sqlite_slices: BTreeMap::from([("app.sqlite".to_string(), verified_slice)]),
        network_exchanges: vec![NetworkExchange {
            method: "get".to_string(),
            path_and_query: "/v1/me?access_token=raw-query-tok&api_key=raw-query-key&expand=1"
                .to_string(),
            request_headers: BTreeMap::from([
                (
                    "Authorization".to_string(),
                    "Bearer super-secret-jwt-value".to_string(),
                ),
                (
                    "X-Auth-Token".to_string(),
                    "super-secret-x-auth".to_string(),
                ),
                (
                    "X-Goog-Api-Key".to_string(),
                    "AIzaSyD-SecretGoogApiKey9999999".to_string(),
                ),
            ]),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            body: ExchangeBody::Bytes {
                data: br#"{"user":"alice","refresh_token":"super-secret-refresh-value","authToken":"raw-auth-tok"}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_798_761_597_000,
        }],
        ui_breadcrumbs: vec![],
    };

    let sealed = seal_capsule(&payload, &org_key).unwrap();
    assert_eq!(&sealed[..4], b"XCLR");
    assert_eq!(sealed[4], XCLR_VERSION);

    // Wrong key must fail.
    assert!(unseal_capsule(&sealed, &wrong_key).is_err());

    // Flipping a bit in header, nonce, ciphertext, and tag must fail.
    for flip_pos in [0, 4, 5, 16, 17, sealed.len() / 2, sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[flip_pos] ^= 0x01;
        assert!(
            unseal_capsule(&tampered, &org_key).is_err(),
            "bit flip at offset {flip_pos} was not rejected"
        );
    }

    // Round-trip with right key succeeds and preserves scrubbed invariants.
    let unsealed = unseal_capsule(&sealed, &org_key).unwrap();
    assert_eq!(unsealed.virtual_clock.anchor_unix_ms, 1_798_761_598_000);
    assert!(unsealed.user_defaults_json["access_token"]
        .as_str()
        .unwrap()
        .starts_with(REDACTED_PREFIX));
    assert!(unsealed.keychain_shadow.entries[0]
        .shadow_value
        .starts_with(KEYCHAIN_SHADOW_PREFIX));
    assert_eq!(unsealed.network_exchanges[0].method, "GET");
    assert!(
        unsealed.network_exchanges[0].request_headers["Authorization"]
            .starts_with("Bearer XCLOOM_REDACTED_")
    );
    assert!(!unsealed.network_exchanges[0]
        .path_and_query
        .contains("raw-query-tok"));
    assert!(!unsealed.network_exchanges[0]
        .path_and_query
        .contains("raw-query-key"));
    assert!(unsealed.network_exchanges[0]
        .path_and_query
        .contains("expand=1"));

    // Second seal uses a fresh per-capsule CSPRNG salt so identical raw secrets map differently.
    let sealed2 = seal_capsule(&payload, &org_key).unwrap();
    let unsealed2 = unseal_capsule(&sealed2, &org_key).unwrap();
    assert_ne!(
        unsealed.user_defaults_json["access_token"],
        unsealed2.user_defaults_json["access_token"]
    );
}

#[test]
fn regression_05_6_seal_capsule_refuses_raw_unsliced_sqlite_database() {
    let td = tempfile::tempdir().unwrap();
    let raw_db = td.path().join("raw.sqlite");
    let conn = rusqlite::Connection::open(&raw_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE session (id INTEGER PRIMARY KEY, token TEXT);
         INSERT INTO session VALUES (1, 'raw-secret-token');",
    )
    .unwrap();
    drop(conn);

    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::default(),
        user_defaults_json: serde_json::json!({}),
        sqlite_slices: BTreeMap::from([(
            "raw.sqlite".to_string(),
            std::fs::read(&raw_db).unwrap(),
        )]),
        network_exchanges: vec![],
        ui_breadcrumbs: vec![],
    };
    let err = seal_capsule(&payload, &[0x55u8; 32]).unwrap_err();
    assert!(
        err.to_string().contains("slice-sqlite"),
        "expected error directing to slice-sqlite, got: {err}"
    );
}

#[test]
fn regression_05_5_breadcrumb_target_and_url_headers_scrubbed_in_capsule() {
    let org_key = [0x61u8; 32];
    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::default(),
        user_defaults_json: serde_json::json!({}),
        sqlite_slices: BTreeMap::new(),
        network_exchanges: vec![NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/redirect".to_string(),
            request_headers: BTreeMap::from([(
                "Referer".to_string(),
                "https://idp.example.com/cb?code=ref_code_abc&access_token=ref_tok_xyz&keep=1"
                    .to_string(),
            )]),
            request_body: None,
            status: 302,
            response_headers: BTreeMap::from([(
                "Location".to_string(),
                "myapp://cb?access_token=loc_tok_123&id_token=loc_id_456&ok=true".to_string(),
            )]),
            body: ExchangeBody::Bytes { data: Vec::new() },
            recorded_at_unix_ms: 1_798_761_597_000,
        }],
        ui_breadcrumbs: vec![UiBreadcrumb {
            timestamp_unix_ms: 1_798_761_597_500,
            kind: "deep_link".to_string(),
            target: "myapp://cb?access_token=target_tok_789&code=target_code_012".to_string(),
            metadata: BTreeMap::from([(
                "url".to_string(),
                "/x?api_key=meta_key_345&tab=2".to_string(),
            )]),
        }],
    };

    let sealed = seal_capsule(&payload, &org_key).unwrap();
    let unsealed = unseal_capsule(&sealed, &org_key).unwrap();
    let dumped = serde_json::to_string(&unsealed).unwrap();
    for secret in [
        "ref_code_abc",
        "ref_tok_xyz",
        "loc_tok_123",
        "loc_id_456",
        "target_tok_789",
        "target_code_012",
        "meta_key_345",
    ] {
        assert!(
            !dumped.contains(secret),
            "secret leaked in capsule: {secret}"
        );
    }
    assert!(unsealed.ui_breadcrumbs[0]
        .target
        .contains("access_token=XCLOOM_REDACTED_"));
    assert!(unsealed.ui_breadcrumbs[0]
        .target
        .contains("code=XCLOOM_REDACTED_"));
    assert!(unsealed.ui_breadcrumbs[0].metadata["url"].contains("tab=2"));
}

#[test]
fn regression_keychain_shadow_raw_values_hmac_scrubbed_on_seal() {
    let org_key = [0x72u8; 32];
    let existing_shadow = format!("{KEYCHAIN_SHADOW_PREFIX}0123456789abcdef");
    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest {
            entries: vec![
                crate::scrubber::KeychainShadowEntry {
                    service: "com.example.pin".to_string(),
                    account: "alice".to_string(),
                    access_group: None,
                    shadow_value: "MyRawPIN_4321".to_string(),
                },
                crate::scrubber::KeychainShadowEntry {
                    service: "com.example.already".to_string(),
                    account: "bob".to_string(),
                    access_group: None,
                    shadow_value: existing_shadow.clone(),
                },
            ],
        },
        user_defaults_json: serde_json::json!({}),
        sqlite_slices: BTreeMap::new(),
        network_exchanges: vec![],
        ui_breadcrumbs: vec![],
    };

    let sealed1 = seal_capsule(&payload, &org_key).unwrap();
    let unsealed1 = unseal_capsule(&sealed1, &org_key).unwrap();
    let dumped1 = serde_json::to_string(&unsealed1).unwrap();
    assert!(
        !dumped1.contains("MyRawPIN_4321"),
        "raw keychain shadow_value leaked in plaintext"
    );
    let pin_val1 = &unsealed1.keychain_shadow.entries[0].shadow_value;
    assert!(pin_val1.starts_with(KEYCHAIN_SHADOW_PREFIX));
    assert_eq!(pin_val1.len(), KEYCHAIN_SHADOW_PREFIX.len() + 16);
    assert_eq!(
        unsealed1.keychain_shadow.entries[1].shadow_value,
        existing_shadow
    );

    let sealed2 = seal_capsule(&payload, &org_key).unwrap();
    let unsealed2 = unseal_capsule(&sealed2, &org_key).unwrap();
    assert_ne!(
        unsealed1.keychain_shadow.entries[0].shadow_value,
        unsealed2.keychain_shadow.entries[0].shadow_value,
        "per-capsule random salt must produce distinct HMAC shadow tokens"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_capsule_plaintext_and_xclr_ciphertext_leak_zero_raw_secrets(
        org_key in any::<[u8; 32]>(),
        bearer in "[A-Za-z0-9_.-]{16,40}",
        cookie_val in "[A-Za-z0-9_.-]{16,40}",
        api_key in "[A-Za-z0-9_.-]{16,40}",
        access_token in "[A-Za-z0-9_.-]{16,40}",
        refresh_token in "[A-Za-z0-9_.-]{16,40}",
        password in "[A-Za-z0-9_.-]{16,40}",
        kc_secret in "[A-Za-z0-9_.-]{16,40}",
    ) {
        let payload = ReproCapsulePayload {
            virtual_clock: VirtualClockSpec {
                anchor_unix_ms: 1_798_761_598_000,
                timezone_iana: "America/Los_Angeles".to_string(),
                locale_id: "en_US".to_string(),
            },
            keychain_shadow: KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
                service: "com.xcloom.proptest".to_string(),
                account: "session".to_string(),
                access_group: Some("GROUP.xcloom".to_string()),
                secret_bytes: kc_secret.as_bytes().to_vec(),
            }]),
            user_defaults_json: serde_json::json!({
                "password": password,
                "secret": bearer,
                "feature_flag": true,
            }),
            sqlite_slices: BTreeMap::new(),
            network_exchanges: vec![
                NetworkExchange {
                    method: "POST".to_string(),
                    path_and_query: "/v1/auth".to_string(),
                    request_headers: BTreeMap::from([
                        ("Authorization".to_string(), format!("Bearer {bearer}")),
                        ("Proxy-Authorization".to_string(), format!("Basic {password}")),
                        ("Cookie".to_string(), format!("session={cookie_val}")),
                        ("X-Api-Key".to_string(), api_key.clone()),
                        ("Content-Type".to_string(), "application/json".to_string()),
                    ]),
                    request_body: Some(
                        serde_json::to_vec(&serde_json::json!({
                            "password": password,
                            "access_token": access_token,
                        })).unwrap()
                    ),
                    status: 200,
                    response_headers: BTreeMap::from([
                        ("Set-Cookie".to_string(), format!("sid={cookie_val}; Path=/; HttpOnly")),
                        ("Content-Type".to_string(), "application/json".to_string()),
                    ]),
                    body: ExchangeBody::Bytes {
                        data: serde_json::to_vec(&serde_json::json!({
                            "access_token": access_token,
                            "refresh_token": refresh_token,
                        })).unwrap(),
                    },
                    recorded_at_unix_ms: 1_798_761_590_000,
                },
                NetworkExchange {
                    method: "GET".to_string(),
                    path_and_query: "/v1/stream".to_string(),
                    request_headers: BTreeMap::from([
                        ("Authorization".to_string(), format!("Bearer {bearer}")),
                    ]),
                    request_body: None,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: ExchangeBody::Sse {
                        frames: vec![SseFrame {
                            event: Some("token".to_string()),
                            id: Some("1".to_string()),
                            data: serde_json::json!({
                                "chunk": "hello",
                                "secret": api_key,
                            }).to_string(),
                            delay_ms: 0,
                        }],
                    },
                    recorded_at_unix_ms: 1_798_761_595_000,
                },
            ],
            ui_breadcrumbs: vec![UiBreadcrumb {
                timestamp_unix_ms: 1_798_761_596_000,
                kind: "tap".to_string(),
                target: "LoginButton".to_string(),
                metadata: BTreeMap::from([
                    ("password".to_string(), password.clone()),
                    ("Authorization".to_string(), format!("Bearer {bearer}")),
                ]),
            }],
        };

        let plaintext = serialize_scrubbed_plaintext(&payload).unwrap();
        let sealed = seal_capsule(&payload, &org_key).unwrap();

        for secret in [&bearer, &cookie_val, &api_key, &access_token, &refresh_token, &password, &kc_secret] {
            let secret_bytes = secret.as_bytes();
            prop_assert!(
                !contains_subslice(&plaintext, secret_bytes),
                "raw secret leaked into capsule plaintext"
            );
            prop_assert!(
                !contains_subslice(&sealed, secret_bytes),
                "raw secret leaked into XCLR capsule bytes"
            );
        }

        let unsealed = unseal_capsule(&sealed, &org_key).unwrap();
        let roundtrip_plaintext = serde_json::to_vec(&unsealed).unwrap();
        for secret in [&bearer, &cookie_val, &api_key, &access_token, &refresh_token, &password, &kc_secret] {
            prop_assert!(
                !contains_subslice(&roundtrip_plaintext, secret.as_bytes()),
                "raw secret leaked into unsealed roundtrip JSON"
            );
        }
        // Scrubbing an already-unsealed payload must be strictly idempotent.
        prop_assert_eq!(unsealed.scrubbed(), unsealed);

        let mut wrong_key = org_key;
        wrong_key[0] ^= 0xff;
        prop_assert!(unseal_capsule(&sealed, &wrong_key).is_err());
    }

    #[test]
    fn prop_http_ring_buffer_and_wal_envelope_roundtrip_zero_secret_leaks(
        org_key in any::<[u8; 32]>(),
        bearer_short in "[A-Za-z0-9_-]{6,14}",
        bearer_long in "[A-Za-z0-9_.-]{16,40}",
        cookie_val in "[A-Za-z0-9_.-]{12,32}",
        set_cookie_val in "[A-Za-z0-9_.-]{12,32}",
        api_key in "[A-Za-z0-9_.-]{12,36}",
        extra_header_tok in "[A-Za-z0-9_-]{8,24}",
    ) {
        let td = tempfile::tempdir().unwrap();
        let db_path = td.path().join("flight.sqlite");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT, secret TEXT);
             INSERT INTO items VALUES (1, 'row1', 'db-secret-must-stay-out');",
        )
        .unwrap();

        let mut recorder = ReproFlightRecorder::new(15_000);
        recorder
            .capture_sqlite_wal_snapshot(&db_path, "flight.sqlite", 1_798_761_595_000)
            .unwrap();

        recorder.record_http_exchange(NetworkExchange {
            method: "post".to_string(),
            path_and_query: format!("/v2/sync?api_key={api_key}&page=1"),
            request_headers: BTreeMap::from([
                ("Authorization".to_string(), format!("Bearer {bearer_long}")),
                ("Cookie".to_string(), format!("sid={cookie_val}; theme=dark")),
                ("X-Api-Key".to_string(), api_key.clone()),
                ("X-Debug-Note".to_string(), format!("Bearer {bearer_short}")),
                ("X-Custom-Trace".to_string(), format!("token Bearer {extra_header_tok}")),
                ("Content-Type".to_string(), "application/json".to_string()),
            ]),
            request_body: Some(
                serde_json::to_vec(&serde_json::json!({
                    "authorization": format!("Bearer {bearer_long}"),
                    "api_key": api_key,
                    "ok": true
                }))
                .unwrap(),
            ),
            status: 200,
            response_headers: BTreeMap::from([
                (
                    "Set-Cookie".to_string(),
                    format!("session={set_cookie_val}; HttpOnly; Secure"),
                ),
                ("Content-Type".to_string(), "application/json".to_string()),
            ]),
            body: ExchangeBody::Bytes {
                data: serde_json::to_vec(&serde_json::json!({
                    "status": "ok",
                    "note": format!("Bearer {bearer_short}"),
                }))
                .unwrap(),
            },
            recorded_at_unix_ms: 1_798_761_596_000,
        });

        // Verify raw secrets never even survive inside the in-memory ring buffer snapshot.
        let ring_json = serde_json::to_vec(&recorder.http_traces.snapshot()).unwrap();
        for secret in [
            bearer_short.as_str(),
            bearer_long.as_str(),
            cookie_val.as_str(),
            set_cookie_val.as_str(),
            api_key.as_str(),
            extra_header_tok.as_str(),
        ] {
            prop_assert!(
                !contains_subslice(&ring_json, secret.as_bytes()),
                "secret leaked inside HttpTraceRingBuffer snapshot"
            );
        }

        let envelope = recorder.build_envelope(
            VirtualClockSpec {
                anchor_unix_ms: 1_798_761_598_000,
                timezone_iana: "UTC".to_string(),
                locale_id: "en_US".to_string(),
            },
            KeychainShadowManifest::default(),
            serde_json::json!({ "env": "test" }),
            BTreeMap::new(),
        );
        drop(conn);

        let plaintext = serialize_scrubbed_envelope_plaintext(&envelope).unwrap();
        let sealed = seal_capsule_envelope(&envelope, &org_key).unwrap();
        let unsealed = unseal_capsule_envelope(&sealed, &org_key).unwrap();
        let unsealed_json = serde_json::to_vec(&unsealed).unwrap();

        for secret in [
            bearer_short.as_str(),
            bearer_long.as_str(),
            cookie_val.as_str(),
            set_cookie_val.as_str(),
            api_key.as_str(),
            extra_header_tok.as_str(),
            "db-secret-must-stay-out",
        ] {
            prop_assert!(!contains_subslice(&plaintext, secret.as_bytes()));
            prop_assert!(!contains_subslice(&sealed, secret.as_bytes()));
            prop_assert!(!contains_subslice(&unsealed_json, secret.as_bytes()));
        }

        prop_assert_eq!(unsealed.sqlite_wal_snapshots.len(), 1);
        prop_assert!(unsealed.sqlite_wal_snapshots[0].wal.is_some());
        prop_assert_eq!(unsealed.payload.network_exchanges.len(), 1);

        // Envelope capsules must remain readable by legacy `unseal_capsule`.
        let legacy_payload = unseal_capsule(&sealed, &org_key).unwrap();
        prop_assert_eq!(legacy_payload.network_exchanges.len(), 1);
    }
}

#[test]
fn http_trace_ring_buffer_enforces_window_capacity_body_truncation_and_header_redaction() {
    let mut ring = HttpTraceRingBuffer::new(15_000, 3, 16);
    let mk = |ts: i64, path: &str, body_len: usize| NetworkExchange {
        method: "POST".to_string(),
        path_and_query: path.to_string(),
        request_headers: BTreeMap::from([
            (
                "Authorization".to_string(),
                "Bearer tok_secret_alpha".to_string(),
            ),
            ("Cookie".to_string(), "sid=cookie_secret_beta".to_string()),
            ("X-Api-Key".to_string(), "key_secret_gamma".to_string()),
        ]),
        request_body: Some(vec![b'a'; body_len]),
        status: 200,
        response_headers: BTreeMap::from([(
            "Set-Cookie".to_string(),
            "refresh=setcookie_secret_delta; Path=/; HttpOnly".to_string(),
        )]),
        body: ExchangeBody::Bytes {
            data: vec![b'b'; body_len],
        },
        recorded_at_unix_ms: ts,
    };

    ring.push(mk(1_000, "/old", 8));
    ring.push(mk(10_000, "/keep-1", 64));
    ring.push(mk(18_000, "/keep-2", 8));
    ring.push(mk(19_000, "/keep-3", 8));
    ring.push(mk(20_000, "/keep-4", 8));

    assert_eq!(ring.len(), 3);
    assert_eq!(ring.dropped_count(), 2);
    assert_eq!(ring.truncated_body_count(), 2); // request_body + response body of /keep-1

    let snap = ring.snapshot();
    let paths: Vec<&str> = snap.iter().map(|e| e.path_and_query.as_str()).collect();
    assert_eq!(paths, vec!["/keep-2", "/keep-3", "/keep-4"]);

    let json = serde_json::to_string(&snap).unwrap();
    for secret in [
        "tok_secret_alpha",
        "cookie_secret_beta",
        "key_secret_gamma",
        "setcookie_secret_delta",
    ] {
        assert!(
            !json.contains(secret),
            "secret `{secret}` survived ring buffer"
        );
    }
    assert!(snap[0].request_headers["Authorization"].starts_with("Bearer XCLOOM_REDACTED_"));
    assert!(snap[0].request_headers["X-Api-Key"].starts_with(REDACTED_PREFIX));
    assert!(snap[0].response_headers["Set-Cookie"].contains(REDACTED_PREFIX));
}

#[test]
fn envelope_seal_unseal_compatibility_and_tamper_detection() {
    let org_key = [0x24u8; 32];
    let verified_slice = make_verified_slice_bytes();

    let td = tempfile::tempdir().unwrap();
    let db_path = td.path().join("env.sqlite");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
         INSERT INTO t VALUES (1, 'hello');",
    )
    .unwrap();
    let wal_snap = crate::sqlite_slicer::capture_sqlite_wal_page_header_snapshot(
        &db_path,
        "env.sqlite",
        1_798_761_597_000,
        16,
        16,
    )
    .unwrap();
    drop(conn);

    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::default(),
        user_defaults_json: serde_json::json!({"ok": true}),
        sqlite_slices: BTreeMap::from([("app.sqlite".to_string(), verified_slice)]),
        network_exchanges: vec![],
        ui_breadcrumbs: vec![],
    };

    // Legacy payload sealed with `seal_capsule` can be unsealed via `unseal_capsule_envelope`.
    let legacy_sealed = seal_capsule(&payload, &org_key).unwrap();
    let legacy_as_env = unseal_capsule_envelope(&legacy_sealed, &org_key).unwrap();
    assert!(legacy_as_env.sqlite_wal_snapshots.is_empty());
    assert_eq!(legacy_as_env.payload.sqlite_slices.len(), 1);

    // Envelope sealed with `seal_capsule_envelope` round-trips WAL snapshots and rejects flips.
    let env = ReproCapsuleEnvelope {
        payload,
        sqlite_wal_snapshots: vec![wal_snap.clone()],
    };
    let sealed = seal_capsule_envelope(&env, &org_key).unwrap();
    let unsealed = unseal_capsule_envelope(&sealed, &org_key).unwrap();
    assert_eq!(unsealed.sqlite_wal_snapshots, vec![wal_snap]);

    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x80;
    assert!(unseal_capsule_envelope(&flipped, &org_key).is_err());
}

#[test]
fn ws_binary_frame_scrubs_embedded_json_and_secret_tokens_while_keeping_opaque_bytes() {
    let ctx = ScrubContext::new_random();

    let secret_json = br#"{"token":"sk_live_secret999","password":"hunter2","safe":"ok"}"#;
    let scrubbed_json = WsFrame::Binary {
        payload: secret_json.to_vec(),
        delay_ms: 10,
    }
    .scrubbed_with(&ctx);
    match scrubbed_json {
        WsFrame::Binary { payload, delay_ms } => {
            assert_eq!(delay_ms, 10);
            let text = String::from_utf8(payload).unwrap();
            assert!(!text.contains("sk_live_secret999"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            assert!(text.contains("ok"), "{text}");
        }
        _ => panic!("expected Binary frame"),
    }

    let bearer = b"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl";
    let scrubbed_bearer = WsFrame::Binary {
        payload: bearer.to_vec(),
        delay_ms: 5,
    }
    .scrubbed_with(&ctx);
    match scrubbed_bearer {
        WsFrame::Binary { payload, .. } => {
            let text = String::from_utf8(payload).unwrap();
            assert!(!text.contains("eyJhbGciOiJIUzI1NiJ9"), "{text}");
        }
        _ => panic!("expected Binary frame"),
    }

    let opaque = vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00, 0xFE];
    let scrubbed_opaque = WsFrame::Binary {
        payload: opaque.clone(),
        delay_ms: 0,
    }
    .scrubbed_with(&ctx);
    assert_eq!(
        scrubbed_opaque,
        WsFrame::Binary {
            payload: opaque,
            delay_ms: 0,
        }
    );
}
