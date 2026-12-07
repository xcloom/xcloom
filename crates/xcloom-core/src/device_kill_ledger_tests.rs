use super::*;
use std::os::unix::fs::PermissionsExt;

const HW: &str = "00008110-001A2B3C4D5E801E";
const HW_OTHER: &str = "00008120-000C11D22E33F401";
const CORE: &str = "4B1D3D1A-1F57-4C3B-9D6B-111111111111";
const CORE_OTHER: &str = "4B1D3D1A-1F57-4C3B-9D6B-222222222222";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_796_560_000_000;

fn entry(udid: &str, bundle_id: &str, at_ms: u64) -> KillEntry {
    KillEntry {
        udid: udid.to_string(),
        bundle_id: bundle_id.to_string(),
        at_ms,
    }
}

fn line(udid: &str, bundle_id: &str, at_ms: u64) -> String {
    encode_line(&entry(udid, bundle_id, at_ms))
}

#[test]
fn lines_parse_only_when_complete_and_of_this_version() {
    let good = line(HW, "com.acme.App", 42);
    assert_eq!(parse_line(&good), Some(entry(HW, "com.acme.App", 42)));
    let cases = [
        ("torn", &good[..good.len() / 2]),
        ("empty", ""),
        ("not json", "kill com.acme.App"),
        (
            "other version",
            r#"{"schema_version":2,"udid":"x","bundle_id":"com.acme.App","at_ms":1}"#,
        ),
        (
            "no bundle",
            r#"{"schema_version":1,"udid":"x","bundle_id":"","at_ms":1}"#,
        ),
        (
            "negative time",
            r#"{"schema_version":1,"udid":"x","bundle_id":"a","at_ms":-1}"#,
        ),
        (
            "missing field",
            r#"{"schema_version":1,"bundle_id":"a","at_ms":1}"#,
        ),
    ];
    for (name, raw) in cases {
        assert_eq!(parse_line(raw), None, "{name}");
    }
}

#[test]
fn device_identifiers_of_the_same_form_must_be_equal_to_match() {
    let cases = [
        (HW, HW, true),
        (HW, &HW.to_ascii_lowercase(), true),
        (HW, HW_OTHER, false),
        (CORE, CORE_OTHER, false),
        ("1234567890", "1234567891", false),
        // Different forms cannot be compared without devicectl.
        (HW, CORE, true),
        (CORE, "1234567890", true),
        (HW, "", true),
        (HW, "Test iPhone", true),
        ("Phone A", "Phone B", true),
        (&"a".repeat(40), &"b".repeat(40), false),
    ];
    for (a, b, want) in cases {
        assert_eq!(may_be_same_device(a, b), want, "{a} vs {b}");
        assert_eq!(may_be_same_device(b, a), want, "{b} vs {a}");
    }
}

#[test]
fn matching_kills_filters_by_bundle_device_and_time_and_skips_bad_lines() {
    let text = [
        line(HW, "com.acme.App", 300),
        line(HW, "com.acme.Other", 310),
        line(HW_OTHER, "com.acme.App", 320),
        line(CORE, "com.acme.App", 330),
        line(HW, "com.acme.App", 100),
        "{not json\n".to_string(),
        line(HW, "COM.ACME.APP", 200),
        // A torn last line from a crashed writer.
        line(HW, "com.acme.App", 400)[..20].to_string(),
    ]
    .concat();
    let cases: [(Option<&str>, u64, &[u64]); 4] = [
        (Some(HW), 0, &[100, 200, 300, 330]),
        (Some(HW), 250, &[300, 330]),
        (None, 0, &[100, 200, 300, 320, 330]),
        (Some(CORE), 0, &[100, 200, 300, 320, 330]),
    ];
    for (udid, since, want) in cases {
        assert_eq!(
            matching_kills(&text, "com.acme.App", udid, since),
            want,
            "{udid:?} since {since}"
        );
    }
    assert!(matching_kills(&text, "com.acme.None", None, 0).is_empty());
}

#[test]
fn plan_appends_until_something_has_to_go() {
    let new = entry(HW, "com.acme.App", NOW);
    let fresh = line(HW, "com.acme.App", NOW - DAY_MS);
    assert_eq!(
        plan_write("", &new, NOW),
        WritePlan::Append(encode_line(&new))
    );
    assert_eq!(
        plan_write(&fresh, &new, NOW),
        WritePlan::Append(encode_line(&new))
    );

    let stale = line(HW, "com.acme.App", NOW - 8 * DAY_MS);
    let rewrites: [(&str, String, &[u64]); 5] = [
        (
            "stale entry",
            format!("{stale}{fresh}"),
            &[NOW - DAY_MS, NOW],
        ),
        (
            "bad line",
            format!("garbage\n{fresh}"),
            &[NOW - DAY_MS, NOW],
        ),
        (
            "blank line",
            format!("{fresh}\n   \n"),
            &[NOW - DAY_MS, NOW],
        ),
        (
            "torn tail",
            format!("{fresh}{}", &fresh[..20]),
            &[NOW - DAY_MS, NOW],
        ),
        (
            "missing final newline",
            fresh.trim_end().to_string(),
            &[NOW - DAY_MS, NOW],
        ),
    ];
    for (name, existing, want) in rewrites {
        let WritePlan::Rewrite(content) = plan_write(&existing, &new, NOW) else {
            panic!("{name}: expected a rewrite");
        };
        let kept: Vec<u64> = content
            .lines()
            .filter_map(parse_line)
            .map(|e| e.at_ms)
            .collect();
        assert_eq!(kept, want, "{name}");
        assert_eq!(content.lines().count(), want.len(), "{name}: no bad lines");
    }
}

#[test]
fn plan_keeps_the_newest_entries_up_to_the_cap() {
    let full: String = (0..MAX_ENTRIES as u64)
        .map(|i| line(HW, "com.acme.App", NOW - 1000 + i))
        .collect();
    let new = entry(HW, "com.acme.App", NOW);
    let WritePlan::Rewrite(content) = plan_write(&full, &new, NOW) else {
        panic!("a full ledger must be trimmed");
    };
    let kept: Vec<u64> = content
        .lines()
        .filter_map(parse_line)
        .map(|e| e.at_ms)
        .collect();
    assert_eq!(kept.len(), MAX_ENTRIES);
    assert_eq!(kept.first(), Some(&(NOW - 999)));
    assert_eq!(kept.last(), Some(&NOW));
}

#[test]
fn record_creates_an_owner_only_file_and_trims_it() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("state").join(FILE_NAME);
    assert!(kills_for(&path, "com.acme.App", None, 0).is_empty());

    record_at(
        &path,
        &entry(HW, "com.acme.App", NOW - 8 * DAY_MS),
        NOW - 8 * DAY_MS,
    )
    .unwrap();
    record_at(
        &path,
        &entry(HW, "com.acme.App", NOW - DAY_MS),
        NOW - DAY_MS,
    )
    .unwrap();
    assert_eq!(
        kills_for(&path, "com.acme.App", Some(HW), 0),
        [NOW - 8 * DAY_MS, NOW - DAY_MS]
    );
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // The next write drops the entry older than 7 days by replacing the file.
    record_at(&path, &entry(HW, "com.acme.App", NOW), NOW).unwrap();
    assert_eq!(
        kills_for(&path, "com.acme.App", Some(HW), 0),
        [NOW - DAY_MS, NOW]
    );
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the rewritten file stays owner-only");

    assert!(record_at(&path, &entry(HW, " ", NOW), NOW).is_err());
    assert!(kills_for(&tmp.path().join("missing"), "com.acme.App", None, 0).is_empty());
}

#[test]
fn concurrent_writers_lose_no_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(FILE_NAME);
    std::thread::scope(|s| {
        for t in 0..4u64 {
            let path = &path;
            s.spawn(move || {
                for i in 0..10u64 {
                    record_at(path, &entry(HW, "com.acme.App", NOW + t * 100 + i), NOW).unwrap();
                }
            });
        }
    });
    assert_eq!(kills_for(&path, "com.acme.App", None, 0).len(), 40);
}

#[test]
fn concurrent_rewrites_keep_all_new_entries_and_stay_capped() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(FILE_NAME);
    // Seed near MAX_ENTRIES with a mix of stale and fresh lines so concurrent writers force
    // atomic rewrites and inode replacement under the flock.
    let mut seed = String::new();
    for i in 0..10u64 {
        seed.push_str(&line(HW, "com.acme.Stale", NOW - 8 * DAY_MS + i));
    }
    for i in 0..(MAX_ENTRIES as u64 - 5) {
        seed.push_str(&line(HW, "com.acme.Seed", NOW - 10_000 + i));
    }
    fs::write(&path, seed).unwrap();

    std::thread::scope(|s| {
        for t in 0..4u64 {
            let path = &path;
            s.spawn(move || {
                for i in 0..10u64 {
                    record_at(
                        path,
                        &entry(HW, " com.acme.App ", NOW + t * 100 + i),
                        NOW + t * 100 + i,
                    )
                    .unwrap();
                }
            });
        }
    });

    let app_kills = kills_for(&path, "com.acme.App", Some(HW), NOW);
    assert_eq!(app_kills.len(), 40);
    let total_lines = fs::read_to_string(&path).unwrap().lines().count();
    assert_eq!(total_lines, MAX_ENTRIES);
    assert!(kills_for(&path, "com.acme.Stale", None, 0).is_empty());
}

#[test]
fn symlinks_fifos_and_oversized_ledgers_are_refused() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let real_target = tmp.path().join("target.jsonl");
    fs::write(&real_target, line(HW, "com.acme.App", NOW)).unwrap();

    // Symlink data file: both reads and writes refuse it.
    let sym_data = tmp.path().join("sym-data.jsonl");
    symlink(&real_target, &sym_data).unwrap();
    assert!(kills_for(&sym_data, "com.acme.App", None, 0).is_empty());
    assert!(record_at(&sym_data, &entry(HW, "com.acme.App", NOW), NOW).is_err());

    // Symlink lock file: writes refuse it without clobbering target.
    let data_with_sym_lock = tmp.path().join("locked.jsonl");
    let sym_lock = lock_path(&data_with_sym_lock);
    symlink(&real_target, &sym_lock).unwrap();
    assert!(record_at(&data_with_sym_lock, &entry(HW, "com.acme.App", NOW), NOW).is_err());

    // FIFO data file: opens non-blocking and refuses non-regular file immediately.
    let fifo = tmp.path().join("fifo.jsonl");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    assert!(kills_for(&fifo, "com.acme.App", None, 0).is_empty());
    assert!(record_at(&fifo, &entry(HW, "com.acme.App", NOW), NOW).is_err());

    // Oversized data file: bounded read refuses without OOM.
    let big = tmp.path().join("oversized.jsonl");
    fs::write(&big, vec![b'a'; MAX_LEDGER_BYTES + 1]).unwrap();
    assert!(kills_for(&big, "com.acme.App", None, 0).is_empty());
    assert!(record_at(&big, &entry(HW, "com.acme.App", NOW), NOW).is_err());

    // Under `cargo test` without XCLOOM_LOCAL_CACHE_DIR, the default path stays disabled.
    if crate::cache_root::local_cache_override().is_none() {
        assert!(default_path_if_enabled().is_none());
    }
}
