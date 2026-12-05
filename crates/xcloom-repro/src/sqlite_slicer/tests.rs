use super::*;

#[test]
fn slices_selected_rowids_drops_dangling_triggers_and_preserves_types_and_indexes() {
    let td = tempfile::tempdir().unwrap();
    let src_path = td.path().join("source.sqlite");
    let dst_path = td.path().join("slice.sqlite");

    {
        let conn = Connection::open(&src_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, detail TEXT);
             CREATE TABLE notes (
                 id INTEGER PRIMARY KEY,
                 title TEXT NOT NULL,
                 body TEXT,
                 score REAL,
                 raw_blob BLOB
             );
             CREATE INDEX idx_notes_title ON notes(title);
             CREATE TRIGGER trg_notes_audit AFTER INSERT ON notes
             BEGIN
                 INSERT INTO audit_log(detail) VALUES (NEW.title);
             END;
             CREATE TABLE kv_no_int_pk (
                 k TEXT PRIMARY KEY,
                 v TEXT NOT NULL
             );",
        )
        .unwrap();

        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut ins = tx
                .prepare("INSERT INTO notes (id, title, body, score, raw_blob) VALUES (?1, ?2, ?3, ?4, ?5)")
                .unwrap();
            for i in 1..=500i64 {
                let payload = format!("private-body-{i:04}-{}", "x".repeat(120));
                ins.execute(rusqlite::params![
                    i,
                    format!("note-{i}"),
                    payload,
                    (i as f64) * 0.5,
                    vec![0u8, (i % 251) as u8, 0xff]
                ])
                .unwrap();
            }
            let mut kv_ins = tx
                .prepare("INSERT INTO kv_no_int_pk (k, v) VALUES (?1, ?2)")
                .unwrap();
            for i in 1..=50i64 {
                kv_ins
                    .execute(rusqlite::params![format!("key-{i}"), format!("val-{i}")])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    }

    let mut read_set = SqliteReadSet::new();
    read_set.record_rowids("notes", [7, 42, 99]);
    read_set.record_rowids("kv_no_int_pk", [10, 25]);

    let report = slice_sqlite_database(&src_path, &dst_path, &read_set).unwrap();
    assert_eq!(report.integrity_check, "ok");
    assert_eq!(report.total_rows_copied, 5);
    assert_eq!(report.rows_copied.get("notes"), Some(&3));
    assert_eq!(report.rows_copied.get("kv_no_int_pk"), Some(&2));
    assert_eq!(report.indexes_copied, vec!["idx_notes_title".to_string()]);
    assert!(report.output_bytes < report.source_bytes);

    let verify = Connection::open(&dst_path).unwrap();
    let note_count: i64 = verify
        .query_row("SELECT COUNT(*) FROM notes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(note_count, 3);

    let trigger_count: i64 = verify
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(trigger_count, 0, "dangling triggers must not be copied");

    let audit_exists: i64 = verify
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit_log'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audit_exists, 0);

    // Verify exact rowid preservation for non-INTEGER-PRIMARY-KEY table too.
    let mut stmt = verify
        .prepare("SELECT rowid, k, v FROM kv_no_int_pk ORDER BY rowid ASC")
        .unwrap();
    let rows: Vec<(i64, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            (10, "key-10".to_string(), "val-10".to_string()),
            (25, "key-25".to_string(), "val-25".to_string()),
        ]
    );

    // Verify BLOB and REAL fidelity on notes.
    let (title, score, blob): (String, f64, Vec<u8>) = verify
        .query_row(
            "SELECT title, score, raw_blob FROM notes WHERE id = 42",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(title, "note-42");
    assert!((score - 21.0).abs() < f64::EPSILON);
    assert_eq!(blob, vec![0u8, 42u8, 0xff]);
}

#[test]
fn slices_via_recorded_select_queries_and_rejects_writes_or_missing_tables() {
    let td = tempfile::tempdir().unwrap();
    let src_path = td.path().join("source.sqlite");
    let dst_path = td.path().join("slice.sqlite");

    {
        let conn = Connection::open(&src_path).unwrap();
        conn.execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT, secret TEXT);")
            .unwrap();
        for i in 1..=100i64 {
            conn.execute(
                "INSERT INTO items (id, label, secret) VALUES (?1, ?2, ?3)",
                rusqlite::params![i, format!("item-{i}"), format!("private-{i}")],
            )
            .unwrap();
        }
    }

    let mut rs = SqliteReadSet::new();
    rs.record_query("SELECT label FROM items WHERE id IN (5, 77)");
    let report = slice_sqlite_database(&src_path, &dst_path, &rs).unwrap();
    assert_eq!(report.total_rows_copied, 2);
    assert_eq!(report.integrity_check, "ok");

    let conn = Connection::open(&dst_path).unwrap();
    let ids: Vec<i64> = conn
        .prepare("SELECT id FROM items ORDER BY id ASC")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(ids, vec![5, 77]);

    // Mutating recorded query must be rejected by authorizer (never silently ignored).
    let mut bad_rs = SqliteReadSet::new();
    bad_rs.record_query("DELETE FROM items WHERE id = 1");
    assert!(slice_sqlite_database(&src_path, &dst_path, &bad_rs).is_err());

    // Missing table must return explicit error.
    let mut missing_rs = SqliteReadSet::new();
    missing_rs.record_rowid("nonexistent_table", 1);
    assert!(slice_sqlite_database(&src_path, &dst_path, &missing_rs).is_err());

    // String literals containing FROM in SELECT list must not confuse query rewriting.
    let mut quoted_rs = SqliteReadSet::new();
    quoted_rs.record_query("SELECT 'FROM literal', label FROM items WHERE id = 12");
    let q_report = slice_sqlite_database(&src_path, &dst_path, &quoted_rs).unwrap();
    assert_eq!(q_report.total_rows_copied, 1);

    // Stacked multi-statement query must be rejected.
    let mut stacked_rs = SqliteReadSet::new();
    stacked_rs.record_query("SELECT label FROM items WHERE id = 1; DROP TABLE items");
    assert!(slice_sqlite_database(&src_path, &dst_path, &stacked_rs).is_err());
}

#[test]
fn rejects_without_rowid_table_slicing_explicitly() {
    let td = tempfile::tempdir().unwrap();
    let src_path = td.path().join("without_rowid.sqlite");
    let dst_path = td.path().join("out.sqlite");

    {
        let conn = Connection::open(&src_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
             INSERT INTO kv (k, v) VALUES ('a', '1');",
        )
        .unwrap();
    }

    let mut rs = SqliteReadSet::new();
    rs.record_rowid("kv", 1);
    let err = slice_sqlite_database(&src_path, &dst_path, &rs).unwrap_err();
    assert!(
        err.to_string().contains("WITHOUT ROWID"),
        "unexpected error: {err}"
    );
}

#[test]
fn regression_05_6_sqlite_slicer_stamps_metadata_scrubs_columns_and_rejects_raw_db() {
    let td = tempfile::tempdir().unwrap();
    let src_path = td.path().join("raw_app.sqlite");
    let dst_path = td.path().join("sliced.sqlite");

    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiJ1c2VyXzQ2In0", "sigPayloadXYZ123456"
    );
    {
        let conn = Connection::open(&src_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE session (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                token TEXT NOT NULL,
                password TEXT,
                notes TEXT
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session (id, username, token, password, notes) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                1,
                "alice",
                "raw-session-token-999",
                "super-secret-pw-42",
                format!("bearer={jwt} url=/v1/me?api_key=raw_url_key_888")
            ],
        )
        .unwrap();
    }

    // Raw unsliced DB must be rejected by verify_sliced_sqlite_file / verify_sliced_sqlite_bytes.
    let raw_err = verify_sliced_sqlite_file(&src_path).unwrap_err();
    assert!(
        raw_err.to_string().contains("slice-sqlite"),
        "expected error directing to slice-sqlite, got: {raw_err}"
    );

    let mut rs = SqliteReadSet::new();
    rs.record_rowid("session", 1);
    let report = slice_sqlite_database(&src_path, &dst_path, &rs).unwrap();
    assert_eq!(report.integrity_check, "ok");
    assert_eq!(report.total_rows_copied, 1);

    // Verified slice must pass verification.
    verify_sliced_sqlite_file(&dst_path).unwrap();

    // Raw slice bytes must contain zero plaintext secrets.
    let slice_bytes = fs::read(&dst_path).unwrap();
    for secret in [
        "raw-session-token-999",
        "super-secret-pw-42",
        jwt.as_str(),
        "raw_url_key_888",
    ] {
        assert!(
            !slice_bytes
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "secret `{secret}` survived SQLite slicing"
        );
    }

    // Sensitive columns are replaced with XCLOOM_REDACTED_* while non-sensitive columns survive.
    let verify = Connection::open(&dst_path).unwrap();
    let (username, token, password, notes): (String, String, String, String) = verify
        .query_row(
            "SELECT username, token, password, notes FROM session WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(username, "alice");
    assert!(token.starts_with(crate::scrubber::REDACTED_PREFIX));
    assert!(password.starts_with(crate::scrubber::REDACTED_PREFIX));
    assert!(!notes.contains(jwt.as_str()));
    assert!(!notes.contains("raw_url_key_888"));
}

#[test]
fn regression_sqlite_slicer_replaces_numeric_secrets_preserving_digit_count_and_non_secret_ints() {
    let td = tempfile::tempdir().unwrap();
    let src_path = td.path().join("raw_numeric.sqlite");
    let dst_path_a = td.path().join("sliced_a.sqlite");
    let dst_path_b = td.path().join("sliced_b.sqlite");

    {
        let conn = Connection::open(&src_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE user_auth (
                id INTEGER PRIMARY KEY,
                pin INTEGER NOT NULL,
                password_num INTEGER NOT NULL,
                verification_code INTEGER NOT NULL,
                sessionCount INTEGER NOT NULL,
                max_tokens INTEGER NOT NULL,
                minPasswordLength INTEGER NOT NULL,
                status_code INTEGER NOT NULL
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO user_auth (id, pin, password_num, verification_code, sessionCount, max_tokens, minPasswordLength, status_code)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![1, 4321i64, 12345678i64, 654321i64, 5i64, 4096i64, 8i64, 200i64],
        )
        .unwrap();
    }

    let mut rs = SqliteReadSet::new();
    rs.record_rowid("user_auth", 1);
    slice_sqlite_database(&src_path, &dst_path_a, &rs).unwrap();
    slice_sqlite_database(&src_path, &dst_path_b, &rs).unwrap();

    let conn_a = Connection::open(&dst_path_a).unwrap();
    let row_a: (i64, i64, i64, i64, i64, i64, i64) = conn_a
        .query_row(
            "SELECT pin, password_num, verification_code, sessionCount, max_tokens, minPasswordLength, status_code
             FROM user_auth WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .unwrap();

    let (pin_a, pw_num_a, ver_code_a, sess_cnt, max_toks, min_pw_len, status_code) = row_a;
    assert_ne!(pin_a, 4321, "SQLite pin leaked plaintext 4321");
    assert_eq!(pin_a.to_string().len(), 4);
    assert_ne!(
        pw_num_a, 12345678,
        "SQLite password_num leaked plaintext 12345678"
    );
    assert_eq!(pw_num_a.to_string().len(), 8);
    assert_ne!(
        ver_code_a, 654321,
        "SQLite verification_code leaked plaintext 654321"
    );
    assert_eq!(ver_code_a.to_string().len(), 6);

    // Non-secret numeric columns must stay intact.
    assert_eq!(sess_cnt, 5);
    assert_eq!(max_toks, 4096);
    assert_eq!(min_pw_len, 8);
    assert_eq!(status_code, 200);

    // Two separate slices use independent CSPRNG salts, so at least one of the large
    // numeric secrets must differ across slices.
    let conn_b = Connection::open(&dst_path_b).unwrap();
    let (pw_num_b, ver_code_b): (i64, i64) = conn_b
        .query_row(
            "SELECT password_num, verification_code FROM user_auth WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(
        pw_num_a != pw_num_b || ver_code_a != ver_code_b,
        "separate SQLite slices must use fresh per-capsule HMAC salts"
    );
}

#[test]
fn wal_and_page_header_snapshot_captures_active_wal_frames_without_row_payloads() {
    let td = tempfile::tempdir().unwrap();
    let db_path = td.path().join("wal_app.sqlite");
    let secret_sentinel = "ULTRA_SECRET_ROW_VALUE_SHOULD_NEVER_APPEAR_IN_HEADERS_9944";

    // Keep connection open in WAL mode with autocheckpoint disabled so frames remain in -wal.
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE secrets (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
         INSERT INTO secrets VALUES (1, 'initial-row');",
    )
    .unwrap();
    for idx in 2..=40i64 {
        conn.execute(
            "INSERT INTO secrets (id, body) VALUES (?1, ?2)",
            rusqlite::params![idx, format!("{secret_sentinel}-{idx}-{}", "z".repeat(120))],
        )
        .unwrap();
    }

    let snap = capture_sqlite_wal_page_header_snapshot(
        &db_path,
        "wal_app.sqlite",
        1_798_761_595_000,
        DEFAULT_SQLITE_MAX_PAGE_HEADERS,
        DEFAULT_SQLITE_MAX_WAL_FRAMES,
    )
    .unwrap();

    assert_eq!(snap.database_label, "wal_app.sqlite");
    assert_eq!(snap.db_header.page_size, 4096);
    assert!(snap.db_header.is_wal_mode);
    assert!(snap.total_pages_in_file >= 1);
    assert!(!snap.page_headers.is_empty());
    assert_eq!(snap.page_headers[0].page_number, 1);
    assert_eq!(snap.page_headers[0].page_type_label, "leaf_table");

    let wal = snap
        .wal
        .as_ref()
        .expect("active WAL sidecar must be captured");
    assert!(wal.magic == SQLITE_WAL_MAGIC_LE || wal.magic == SQLITE_WAL_MAGIC_BE);
    assert_eq!(wal.page_size, 4096);
    assert!(wal.active_frames_matching_salt >= 2);
    assert!(wal.commit_frames_observed >= 1);
    assert!(!wal.frames.is_empty());
    assert!(wal.frames.iter().any(|f| f.is_commit_frame));

    // Verify strict bounding flags when caller requests smaller caps.
    let bounded = capture_sqlite_wal_page_header_snapshot(
        &db_path,
        "wal_app.sqlite",
        1_798_761_595_100,
        1,
        1,
    )
    .unwrap();
    assert_eq!(bounded.page_headers.len(), 1);
    let bounded_wal = bounded.wal.as_ref().unwrap();
    assert_eq!(bounded_wal.frames.len(), 1);
    assert!(bounded_wal.frames_truncated);

    // Serialized snapshot JSON must never leak row cell payloads.
    let serialized = serde_json::to_string(&snap).unwrap();
    assert!(
        !serialized.contains(secret_sentinel),
        "row payload leaked into SQLite page/WAL header snapshot"
    );
    drop(conn);
}

#[test]
fn sqlite_wal_snapshot_ring_buffer_enforces_window_and_capacity() {
    let td = tempfile::tempdir().unwrap();
    let db_path = td.path().join("ring.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE events (id INTEGER PRIMARY KEY, label TEXT);
         INSERT INTO events VALUES (1, 'boot');",
    )
    .unwrap();

    let mut ring = SqliteWalSnapshotRingBuffer::new(15_000, 4, 16, 32);
    ring.capture_and_push(&db_path, "ring.sqlite", 1_000)
        .unwrap();
    ring.capture_and_push(&db_path, "ring.sqlite", 6_000)
        .unwrap();
    ring.capture_and_push(&db_path, "ring.sqlite", 12_000)
        .unwrap();
    ring.capture_and_push(&db_path, "ring.sqlite", 17_000)
        .unwrap();
    // Timestamp 1_000 is now older than 17_000 - 15_000 = 2_000 -> evicted.
    assert_eq!(ring.len(), 3);
    assert_eq!(ring.dropped_count(), 1);

    // Push 3 more inside window to exceed max_snapshots = 4.
    ring.capture_and_push(&db_path, "ring.sqlite", 18_000)
        .unwrap();
    ring.capture_and_push(&db_path, "ring.sqlite", 19_000)
        .unwrap();
    ring.capture_and_push(&db_path, "ring.sqlite", 20_000)
        .unwrap();
    assert_eq!(ring.len(), 4);
    let snaps = ring.snapshot();
    let times: Vec<i64> = snaps.iter().map(|s| s.captured_at_unix_ms).collect();
    assert_eq!(times, vec![17_000, 18_000, 19_000, 20_000]);
    assert_eq!(ring.dropped_count(), 3);

    // Out-of-window historical push is dropped immediately.
    let old =
        capture_sqlite_wal_page_header_snapshot(&db_path, "ring.sqlite", 1_500, 8, 8).unwrap();
    ring.push(old);
    assert_eq!(ring.len(), 4);
    assert_eq!(ring.dropped_count(), 4);
    drop(conn);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 24,
        max_shrink_iters: 32,
        failure_persistence: None,
        .. proptest::prelude::ProptestConfig::default()
    })]

    #[test]
    fn prop_sqlite_wal_ring_buffer_never_exceeds_bounds_and_keeps_sorted_window(
        timestamps in proptest::collection::vec(0i64..100_000, 1..40),
        window_ms in 0i64..20_000,
        max_snapshots in 1usize..12,
    ) {
        let td = tempfile::tempdir().unwrap();
        let db_path = td.path().join("prop.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'ok');").unwrap();
        let template = capture_sqlite_wal_page_header_snapshot(&db_path, "prop.sqlite", 0, 8, 8).unwrap();
        drop(conn);

        let mut ring = SqliteWalSnapshotRingBuffer::new(window_ms, max_snapshots, 8, 8);
        let mut max_ts = i64::MIN;
        for ts in timestamps {
            max_ts = max_ts.max(ts);
            let mut snap = template.clone();
            snap.captured_at_unix_ms = ts;
            ring.push(snap);
            proptest::prop_assert!(ring.len() <= max_snapshots);
        }
        let out = ring.snapshot();
        proptest::prop_assert!(out.len() <= max_snapshots);
        for pair in out.windows(2) {
            proptest::prop_assert!(pair[0].captured_at_unix_ms <= pair[1].captured_at_unix_ms);
        }
        if let Some(first) = out.first() {
            proptest::prop_assert!(first.captured_at_unix_ms >= max_ts.saturating_sub(window_ms));
        }
    }
}
