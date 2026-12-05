//! Scanner that lists local direct-CAS entries with their sizes and newest mtimes.

use super::*;

#[derive(Debug, Clone)]
pub struct DirectCasLocalEntry {
    pub bucket: String,
    pub key: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

fn dir_or_file_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return 0;
    }
    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for ent in rd.flatten() {
            sum = sum.saturating_add(dir_or_file_size(&ent.path()));
        }
    }
    sum
}

fn entry_newest_mtime(path: &Path) -> Option<SystemTime> {
    let meta = fs::symlink_metadata(path).ok()?;
    let mut newest = meta.modified().ok();
    if meta.is_dir()
        && !meta.file_type().is_symlink()
        && let Ok(rd) = fs::read_dir(path)
    {
        for ent in rd.flatten() {
            if let Ok(em) = fs::symlink_metadata(ent.path())
                && let Ok(mt) = em.modified()
            {
                newest = Some(match newest {
                    Some(cur) if cur >= mt => cur,
                    _ => mt,
                });
            }
        }
    }
    newest
}

/// Scan local `direct-cas` (and optionally newly modified entries in `global-direct-cas`) for
/// all valid, relocatable content-addressed entries across `SYNCABLE_DIRECT_CAS_BUCKETS`.
pub fn scan_local_direct_cas(
    cas_dir: &Path,
    global_cas_dir: Option<&Path>,
    global_modified_since: Option<SystemTime>,
) -> Result<Vec<DirectCasLocalEntry>> {
    scan_local_direct_cas_with_used(cas_dir, global_cas_dir, global_modified_since, &[])
}

/// Like [`scan_local_direct_cas`], also including explicitly tracked `(bucket, key)` entries
/// accessed from `global_cas_dir` during the build so warm-Mac hits whose mtime predates
/// `global_modified_since` are still uploaded to a remote CAS server.
pub fn scan_local_direct_cas_with_used(
    cas_dir: &Path,
    global_cas_dir: Option<&Path>,
    global_modified_since: Option<SystemTime>,
    used_global_entries: &[(String, String)],
) -> Result<Vec<DirectCasLocalEntry>> {
    let mut by_key: BTreeMap<(String, String), DirectCasLocalEntry> = BTreeMap::new();
    let used_set: BTreeSet<(&str, &str)> = used_global_entries
        .iter()
        .map(|(b, k)| (b.as_str(), k.as_str()))
        .collect();

    let scan_root =
        |root: &Path,
         min_mtime: Option<SystemTime>,
         allow_used_override: bool,
         map: &mut BTreeMap<(String, String), DirectCasLocalEntry>| {
            for &bucket in SYNCABLE_DIRECT_CAS_BUCKETS {
                let rel_dir = direct_cas_bucket_rel_dir(bucket);
                let bdir = root.join(rel_dir);
                if !bdir.is_dir() {
                    continue;
                }
                let Ok(rd) = fs::read_dir(&bdir) else {
                    continue;
                };
                for ent in rd.flatten() {
                    let Some(key) = ent.file_name().to_str().map(String::from) else {
                        continue;
                    };
                    if key.starts_with('.')
                        || cas_entry::is_seal_name(&key)
                        || !is_valid_direct_cas_key(&key)
                    {
                        continue;
                    }
                    let path = ent.path();
                    // Never ship an entry whose seal disagrees with its contents; move it aside
                    // so the next build rebuilds it. Unsealed entries predate seals and are kept.
                    if !cas_entry::usable_or_quarantine(&path) {
                        continue;
                    }
                    let Ok(meta) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || (!meta.is_file() && !meta.is_dir()) {
                        continue;
                    }
                    let explicitly_used = allow_used_override
                        && (used_set.contains(&(bucket, key.as_str()))
                            || used_set.contains(&(rel_dir, key.as_str())));
                    if !explicitly_used && let Some(since) = min_mtime {
                        let mt = entry_newest_mtime(&path);
                        if !mt.is_some_and(|t| t >= since) {
                            continue;
                        }
                    }
                    let id = (bucket.to_string(), key.clone());
                    map.entry(id).or_insert_with(|| DirectCasLocalEntry {
                        bucket: bucket.to_string(),
                        key,
                        size_bytes: dir_or_file_size(&path),
                        path,
                    });
                }
            }
        };

    if cas_dir.is_dir() {
        scan_root(cas_dir, None, false, &mut by_key);
    }
    if let Some(gdir) = global_cas_dir
        && gdir.is_dir()
        && gdir != cas_dir
    {
        scan_root(gdir, global_modified_since, true, &mut by_key);
    }

    Ok(by_key.into_values().collect())
}
