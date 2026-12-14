use super::*;
use std::time::{Duration, SystemTime};

fn backdate_mtime(p: &Path, secs_ago: u64) {
    let ts = SystemTime::now()
        .checked_sub(Duration::from_secs(secs_ago))
        .unwrap();
    let f = fs::OpenOptions::new().write(true).open(p).unwrap();
    f.set_modified(ts).unwrap();
}

#[test]
fn stat_hash_cache_persists_appintents_and_invalidates_on_edit() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let a = td.path().join("A.swift");
    let b = td.path().join("B.swift");
    fs::write(&a, "import Foundation\nstruct Plain {}\n").unwrap();
    fs::write(&b, "import AppIntents\nstruct MyIntent: AppIntent {}\n").unwrap();
    backdate_mtime(&a, 10);
    backdate_mtime(&b, 10);

    let detector = |bytes: &[u8]| {
        std::str::from_utf8(bytes)
            .map(|s| s.contains("AppIntents"))
            .unwrap_or(false)
    };

    let sc1 = StatHashCache::load(&cache_dir);
    assert!(!sc1.file_uses_appintents(&a, detector));
    assert!(sc1.file_uses_appintents(&b, detector));
    sc1.hash_file(&a).unwrap();
    assert!(sc1.snapshot_touched_paths().contains(&a));
    sc1.save_if_dirty();

    let raw = fs::read(cache_dir.join("stat-hash-v1.bin")).unwrap();
    assert!(raw.starts_with(STAT_HASH_MAGIC_V4));
    assert_eq!(raw[8], APPINTENTS_DETECTOR_VERSION);

    let sc2 = StatHashCache::load(&cache_dir);
    assert_eq!(sc2.entry_count(), 2);
    assert!(sc2.file_uses_appintents(&b, detector));
    // Overwrite A.swift in the same second with AppIntents -> must invalidate immediately!
    fs::write(&a, "import AppIntents\nstruct NowIntent {}\n").unwrap();
    assert!(sc2.file_uses_appintents(&a, detector));

    // Mismatched detector version must reset appintents flags to 0 while keeping SHA-256.
    let mut stale_det = raw.clone();
    stale_det[8] = APPINTENTS_DETECTOR_VERSION.wrapping_add(1);
    fs::write(cache_dir.join("stat-hash-v1.bin"), &stale_det).unwrap();
    let sc3 = StatHashCache::load(&cache_dir);
    assert_eq!(sc3.entry_count(), 2);
    assert!(sc3.all_entries_appintents_zero());

    // Corrupt entry with `plen = u32::MAX` must bail safely without integer overflow.
    let mut corrupt = Vec::new();
    corrupt.extend_from_slice(STAT_HASH_MAGIC_V4);
    corrupt.push(APPINTENTS_DETECTOR_VERSION);
    corrupt.extend_from_slice(&1u32.to_le_bytes());
    corrupt.extend_from_slice(&u32::MAX.to_le_bytes());
    fs::write(cache_dir.join("stat-hash-v1.bin"), &corrupt).unwrap();
    let sc4 = StatHashCache::load(&cache_dir);
    assert_eq!(sc4.entry_count(), 0);
}

#[cfg(unix)]
#[test]
fn restored_mtime_invalidates_imports_hashes_and_header_memos() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let p = root.join("A.swift");
    let before = b"import Foundation\n";
    let after = b"import AppIntents\n";
    let detector = |bytes: &[u8]| bytes == after;
    fs::write(&p, before).unwrap();
    backdate_mtime(&p, 20);
    let modified = fs::metadata(&p).unwrap().modified().unwrap();
    let cache = StatHashCache::load(root);
    assert!(!cache.file_uses_appintents(&p, detector));
    assert!(!cache.file_imports_testing(&p, detector));
    let original = cache.hash_file(&p).unwrap();
    cache.save_if_dirty();
    let disk = StatHashCache::load(root);
    assert_eq!(disk.entry_count(), 1);
    assert!(!disk.file_uses_appintents(&p, |_| panic!("unchanged file was read")));

    let headers = root.join("Headers");
    fs::create_dir(&headers).unwrap();
    let header = headers.join("Value.h");
    fs::write(&header, before).unwrap();
    let old_headers = cache.hash_dir_headers(&headers);
    for file in [&p, &header] {
        let time = fs::metadata(file).unwrap().modified().unwrap();
        fs::write(file, after).unwrap();
        fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }
    assert_eq!(fs::metadata(&p).unwrap().modified().unwrap(), modified);
    assert_ne!(cache.hash_dir_headers(&headers), old_headers);
    assert!(cache.file_imports_testing(&p, detector));
    assert!(disk.file_uses_appintents(&p, detector));
    let new_hash = StatHashCache::load(root).hash_file(&p).unwrap();
    assert_eq!(original.0, new_hash.0);
    assert_ne!(original.1, new_hash.1);
    assert_eq!(new_hash, (after.len() as u64, Sha256::digest(after).into()));
    assert_eq!(disk.hash_file(&p).unwrap(), new_hash);
    assert_eq!(disk.snapshot_touched_entries()[0].1.sha256, original.1);
}

#[test]
fn stat_hash_rejects_rows_without_change_time_and_incomplete_rows() {
    let td = tempfile::tempdir().unwrap();
    let path = td.path().join("stat-hash-v1.bin");
    for magic in [b"XLSH0001", b"XLSH0002", b"XLSH0003", b"XLSH0004"] {
        let mut bytes = magic.to_vec();
        if magic >= b"XLSH0003" {
            bytes.push(APPINTENTS_DETECTOR_VERSION);
        }
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.push(b'a');
        bytes.extend_from_slice(&[0; 60]);
        if magic != b"XLSH0001" {
            bytes.push(1);
        }
        fs::write(&path, bytes).unwrap();
        assert_eq!(StatHashCache::load(td.path()).entry_count(), 0, "{magic:?}");
    }
}
