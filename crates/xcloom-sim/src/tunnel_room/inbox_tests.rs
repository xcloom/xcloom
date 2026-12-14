use super::*;

fn mk_entry(kind: &str, env_seq: u64, payload: &[u8]) -> SharedD2hInboxEntry {
    SharedD2hInboxEntry {
        entry_kind: kind.to_string(),
        env_seq,
        ack_seq: (kind == "ack").then_some(env_seq),
        payload_b64: BASE64_STD.encode(payload),
        received_at_unix: 1_700_000_000 + env_seq,
    }
}

#[test]
fn shared_inbox_byte_budget_evicts_oldest_non_crash_first_and_never_exceeds_cap() {
    let crash_payload = br#"{"kind":"crash_report","id":"c1"}"#;
    let big_pin_a = vec![b'A'; 400];
    let big_pin_b = vec![b'B'; 400];
    let ack_c = br#"{"ack_seq":3,"ok":true}"#;

    let entries = vec![
        mk_entry("artifact", 1, &big_pin_a),
        mk_entry("artifact", 2, crash_payload),
        mk_entry("artifact", 3, &big_pin_b),
        mk_entry("ack", 4, ack_c),
    ];

    // Budget fits only crash_report (seq 2) + ack_c (seq 4): both non-crash pins (seq 1 and
    // seq 3) must be evicted while crash_report survives. Plain FIFO would evict seq 2 as well
    // and leave only `[4]`.
    let crash_len = serde_json::to_string(&entries[1]).unwrap().len() + 1;
    let ack_len = serde_json::to_string(&entries[3]).unwrap().len() + 1;
    let budget = crash_len + ack_len;

    let serialized = serialize_shared_inbox_within_budget(&entries, 256, budget).unwrap();
    assert!(
        serialized.len() <= budget,
        "len={} budget={budget}",
        serialized.len()
    );
    let parsed: Vec<SharedD2hInboxEntry> = serialized
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let seqs: Vec<u64> = parsed.iter().map(|e| e.env_seq).collect();
    assert_eq!(
        seqs,
        vec![2, 4],
        "non-crash entries (seq 1, 3) must be evicted ahead of crash report (seq 2)"
    );

    // When every entry is a crash report, fall back to FIFO eviction of the oldest crash.
    let crashes = vec![
        mk_entry("artifact", 10, br#"{"kind":"crash_report","id":"c1"}"#),
        mk_entry("artifact", 11, br#"{"kind":"crash_report","id":"c2"}"#),
        mk_entry("artifact", 12, br#"{"kind":"crash_report","id":"c3"}"#),
    ];
    let crash_budget = serde_json::to_string(&crashes[1]).unwrap().len()
        + 1
        + serde_json::to_string(&crashes[2]).unwrap().len()
        + 1;
    let crash_serialized =
        serialize_shared_inbox_within_budget(&crashes, 256, crash_budget).unwrap();
    assert!(crash_serialized.len() <= crash_budget);
    let crash_seqs: Vec<u64> = crash_serialized
        .lines()
        .map(|l| {
            serde_json::from_str::<SharedD2hInboxEntry>(l)
                .unwrap()
                .env_seq
        })
        .collect();
    assert_eq!(
        crash_seqs,
        vec![11, 12],
        "all-crash inbox must fall back to FIFO eviction"
    );
}

#[test]
fn load_shared_inbox_propagates_oversized_and_symlink_errors_instead_of_returning_empty() {
    let td = tempfile::tempdir().unwrap();
    let missing = td.path().join("missing.inbox.jsonl");
    assert!(load_shared_inbox_entries(&missing).unwrap().is_empty());

    let oversized = td.path().join("oversized.inbox.jsonl");
    let e = mk_entry("artifact", 1, &vec![b'X'; 512]);
    save_shared_inbox_entries(&oversized, &[e]).unwrap();
    // Reading with a tighter limit must return Err (never Ok(vec![]) that would trigger silent overwrite).
    let err = load_shared_inbox_entries_with_limit(&oversized, 128).unwrap_err();
    assert!(
        format!("{err:#}").contains("oversized"),
        "expected size-limit error, got: {err:#}"
    );

    // Corrupt JSON / non-UTF-8 inbox files must also return Err instead of silently wiping.
    let corrupt = td.path().join("corrupt.inbox.jsonl");
    std::fs::write(&corrupt, b"{not valid json\n").unwrap();
    let corrupt_err = load_shared_inbox_entries(&corrupt).unwrap_err();
    assert!(
        format!("{corrupt_err:#}").contains("corrupt shared tunnel inbox"),
        "expected corrupt error, got: {corrupt_err:#}"
    );

    let bad_utf8 = td.path().join("bad-utf8.inbox.jsonl");
    std::fs::write(&bad_utf8, [0xff, 0xfe, 0xfd]).unwrap();
    let utf8_err = load_shared_inbox_entries(&bad_utf8).unwrap_err();
    assert!(
        format!("{utf8_err:#}").contains("invalid UTF-8"),
        "expected utf8 error, got: {utf8_err:#}"
    );

    #[cfg(unix)]
    {
        let link = td.path().join("link.inbox.jsonl");
        std::os::unix::fs::symlink(&oversized, &link).unwrap();
        let err = load_shared_inbox_entries(&link).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
    }
}
