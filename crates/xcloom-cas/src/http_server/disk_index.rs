//! On-disk blob index with a bounded byte quota and scan-resistant S3-FIFO
//! eviction (probation FIFO, main FIFO, and ghost ring).

use super::*;

// ---------------------------------------------------------------------------
// Bounded Disk Quota + Scan-Resistant S3-FIFO Index
// ---------------------------------------------------------------------------

const S3FIFO_MAX_FREQ: u8 = 3;
pub(super) const S3FIFO_MIN_GHOST_CAP: usize = 1024;
const S3FIFO_MAX_GHOST_CAP: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct BlobId {
    pub(super) namespace: String,
    pub(super) bucket: String,
    pub(super) key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum S3FifoQueue {
    Small,
    Main,
}

#[derive(Debug, Clone)]
pub(super) struct BlobIndexEntry {
    pub(super) size_bytes: u64,
    gen_id: u64,
    updated_unix: u64,
    sha256: Option<String>,
    pub(super) file_name: String,
    queue: S3FifoQueue,
    freq: u8,
}

pub(super) struct PutRecordOutcome {
    pub(super) existed: bool,
    pub(super) ghost_hit: bool,
    pub(super) replaced_file: Option<String>,
}

pub(super) struct EvictionPlan {
    pub(super) victims: Vec<(BlobId, u64, String)>,
    pub(super) promotions: u64,
}

/// Scan-resistant S3-FIFO index (Yang et al., SOSP '23):
/// - `small`: probation FIFO targeting ~10% of `max_bytes` (minimum 1 blob). One-shot PR bursts
///   enter and exit here without displacing hot trunk artifacts in `main`.
/// - `main`: protected FIFO (~90% of `max_bytes`) receiving blobs accessed at least once before
///   leaving `small` or re-admitted via `ghost`, using saturating 2-bit frequency (`0..=3`).
/// - `ghost`: bounded ring of keys recently evicted from `small` for direct promotion to `main`.
pub(super) struct CasDiskIndex {
    pub(super) entries: HashMap<BlobId, BlobIndexEntry>,
    small: VecDeque<(BlobId, u64)>,
    main: VecDeque<(BlobId, u64)>,
    ghost: VecDeque<(BlobId, u64)>,
    pub(super) ghost_map: HashMap<BlobId, u64>,
    next_ghost_gen: u64,
    small_bytes: u64,
    main_bytes: u64,
    pub(super) total_bytes: u64,
    next_gen: u64,
    pub(super) last_ttl_sweep_unix: u64,
    pub(super) manifest_keys: BTreeSet<(String, String)>,
}

impl CasDiskIndex {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            small: VecDeque::new(),
            main: VecDeque::new(),
            ghost: VecDeque::new(),
            ghost_map: HashMap::new(),
            next_ghost_gen: 1,
            small_bytes: 0,
            main_bytes: 0,
            total_bytes: 0,
            next_gen: 1,
            last_ttl_sweep_unix: 0,
            manifest_keys: BTreeSet::new(),
        }
    }

    pub(super) fn load_from_disk(storage_dir: &Path) -> Result<Self> {
        // Deduplicate multiple on-disk generations per BlobId, keeping the highest `(file_gen, mtime)`.
        let mut best_per_id: HashMap<BlobId, (u64, u64, u64, String, PathBuf)> = HashMap::new();
        let mut stale_files: Vec<PathBuf> = Vec::new();
        let mut max_file_gen: u64 = 0;
        let mut manifest_keys = BTreeSet::new();
        let ns_root = storage_dir.join("namespaces");
        if storage_dir.is_dir() {
            for top_ent in fs::read_dir(storage_dir)?.flatten() {
                let p = top_ent.path();
                if p.is_file()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(is_orphaned_tmp_filename)
                {
                    stale_files.push(p);
                }
            }
        }
        if ns_root.is_dir() {
            for ns_ent in fs::read_dir(&ns_root)?.flatten() {
                let ns_path = ns_ent.path();
                if ns_path.is_file() {
                    if ns_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(is_orphaned_tmp_filename)
                    {
                        stale_files.push(ns_path);
                    }
                    continue;
                }
                if !ns_path.is_dir() {
                    continue;
                }
                let Some(ns) = ns_path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_valid_direct_cas_namespace(ns) {
                    continue;
                }
                for sub_ent in fs::read_dir(&ns_path)?.flatten() {
                    let sp = sub_ent.path();
                    if sp.is_file()
                        && sp
                            .file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(is_orphaned_tmp_filename)
                    {
                        stale_files.push(sp);
                    }
                }
                let blobs_dir = ns_path.join("blobs");
                if blobs_dir.is_dir() {
                    for b_ent in fs::read_dir(&blobs_dir)?.flatten() {
                        let b_path = b_ent.path();
                        if b_path.is_file() {
                            if b_path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(is_orphaned_tmp_filename)
                            {
                                stale_files.push(b_path);
                            }
                            continue;
                        }
                        if !b_path.is_dir() {
                            continue;
                        }
                        let Some(bucket) = b_path.file_name().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        if !is_valid_direct_cas_bucket(bucket) {
                            continue;
                        }
                        for f_ent in fs::read_dir(&b_path)?.flatten() {
                            let f_path = f_ent.path();
                            let Some(fname) = f_path.file_name().and_then(|s| s.to_str()) else {
                                continue;
                            };
                            if is_orphaned_tmp_filename(fname) {
                                if fs::metadata(&f_path).is_ok_and(|m| m.is_file()) {
                                    stale_files.push(f_path);
                                }
                                continue;
                            }
                            let Some((key, file_gen)) = parse_blob_filename(fname) else {
                                continue;
                            };
                            let Ok(meta) = fs::metadata(&f_path) else {
                                continue;
                            };
                            if !meta.is_file() {
                                continue;
                            }
                            max_file_gen = max_file_gen.max(file_gen);
                            let mtime_secs = meta
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let id = BlobId {
                                namespace: ns.to_string(),
                                bucket: bucket.to_string(),
                                key,
                            };
                            let cand =
                                (file_gen, mtime_secs, meta.len(), fname.to_string(), f_path);
                            if let Some(prev) = best_per_id.get(&id) {
                                if (cand.0, cand.1) > (prev.0, prev.1) {
                                    stale_files.push(prev.4.clone());
                                    best_per_id.insert(id, cand);
                                } else {
                                    stale_files.push(cand.4);
                                }
                            } else {
                                best_per_id.insert(id, cand);
                            }
                        }
                    }
                }
                let manifests_dir = ns_path.join("manifests");
                if manifests_dir.is_dir() {
                    for m_ent in fs::read_dir(&manifests_dir)?.flatten() {
                        let m_path = m_ent.path();
                        let Some(fname) = m_ent.file_name().to_str().map(String::from) else {
                            continue;
                        };
                        if is_orphaned_tmp_filename(&fname) {
                            if fs::metadata(&m_path).is_ok_and(|m| m.is_file()) {
                                stale_files.push(m_path);
                            }
                            continue;
                        }
                        if let Some(scope_key) = fname.strip_suffix(".json")
                            && is_valid_direct_cas_scope_key(scope_key)
                        {
                            manifest_keys.insert((ns.to_string(), scope_key.to_string()));
                        }
                    }
                }
            }
        }
        for old in stale_files {
            let _ = fs::remove_file(old);
        }
        if max_file_gen > 0 {
            BLOB_FILE_GEN.fetch_max(max_file_gen.saturating_add(1), Ordering::Relaxed);
        }

        let mut loaded_blobs: Vec<(u64, BlobId, u64, String)> = best_per_id
            .into_iter()
            .map(|(id, (_fgen, mtime_secs, size_bytes, fname, _path))| {
                (mtime_secs, id, size_bytes, fname)
            })
            .collect();

        // Deterministic startup FIFO ordering: oldest mtime first, breaking ties lexicographically.
        loaded_blobs.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.namespace.cmp(&b.1.namespace))
                .then_with(|| a.1.bucket.cmp(&b.1.bucket))
                .then_with(|| a.1.key.cmp(&b.1.key))
        });

        let mut idx = Self {
            entries: HashMap::with_capacity(loaded_blobs.len()),
            small: VecDeque::with_capacity(loaded_blobs.len()),
            main: VecDeque::new(),
            ghost: VecDeque::new(),
            ghost_map: HashMap::new(),
            next_ghost_gen: 1,
            small_bytes: 0,
            main_bytes: 0,
            total_bytes: 0,
            next_gen: 1,
            last_ttl_sweep_unix: 0,
            manifest_keys,
        };
        for (mtime_secs, id, size_bytes, file_name) in loaded_blobs {
            let gen_id = idx.next_gen;
            idx.next_gen += 1;
            idx.small.push_back((id.clone(), gen_id));
            idx.entries.insert(
                id,
                BlobIndexEntry {
                    size_bytes,
                    gen_id,
                    updated_unix: mtime_secs,
                    sha256: None,
                    file_name,
                    queue: S3FifoQueue::Small,
                    freq: 0,
                },
            );
            idx.small_bytes = idx.small_bytes.saturating_add(size_bytes);
            idx.total_bytes = idx.total_bytes.saturating_add(size_bytes);
        }
        Ok(idx)
    }

    pub(super) fn is_entry_expired(ent: &BlobIndexEntry, max_age_secs: u64, now_unix: u64) -> bool {
        if max_age_secs == 0 {
            return false;
        }
        let cutoff = now_unix.saturating_sub(max_age_secs);
        ent.updated_unix > 0 && ent.updated_unix < cutoff
    }

    fn subtract_queue_bytes(&mut self, queue: S3FifoQueue, size_bytes: u64) {
        match queue {
            S3FifoQueue::Small => self.small_bytes = self.small_bytes.saturating_sub(size_bytes),
            S3FifoQueue::Main => self.main_bytes = self.main_bytes.saturating_sub(size_bytes),
        }
        self.total_bytes = self.total_bytes.saturating_sub(size_bytes);
    }

    pub(super) fn record_ghost(&mut self, id: BlobId) {
        if self.ghost_map.contains_key(&id) {
            return;
        }
        let ggen = self.next_ghost_gen;
        self.next_ghost_gen += 1;
        self.ghost_map.insert(id.clone(), ggen);
        self.ghost.push_back((id, ggen));
        let ghost_cap = self
            .entries
            .len()
            .clamp(S3FIFO_MIN_GHOST_CAP, S3FIFO_MAX_GHOST_CAP);
        while self.ghost_map.len() > ghost_cap {
            let Some((old, old_gen)) = self.ghost.pop_front() else {
                break;
            };
            if self.ghost_map.get(&old) == Some(&old_gen) {
                self.ghost_map.remove(&old);
            }
        }
        while self.ghost.len() > ghost_cap.saturating_mul(2) {
            let Some((old, old_gen)) = self.ghost.pop_front() else {
                break;
            };
            if self.ghost_map.get(&old) == Some(&old_gen) {
                self.ghost_map.remove(&old);
            }
        }
    }

    pub(super) fn record_put(
        &mut self,
        id: BlobId,
        size_bytes: u64,
        sha256: String,
        now_unix: u64,
        file_name: String,
    ) -> PutRecordOutcome {
        if let Some(prev) = self.entries.get_mut(&id) {
            let old_size = prev.size_bytes;
            let queue = prev.queue;
            let old_file = if prev.file_name != file_name {
                Some(std::mem::replace(&mut prev.file_name, file_name))
            } else {
                None
            };
            prev.size_bytes = size_bytes;
            prev.updated_unix = now_unix;
            prev.sha256 = Some(sha256);
            match queue {
                S3FifoQueue::Small => {
                    self.small_bytes = self
                        .small_bytes
                        .saturating_sub(old_size)
                        .saturating_add(size_bytes);
                }
                S3FifoQueue::Main => {
                    self.main_bytes = self
                        .main_bytes
                        .saturating_sub(old_size)
                        .saturating_add(size_bytes);
                }
            }
            self.total_bytes = self
                .total_bytes
                .saturating_sub(old_size)
                .saturating_add(size_bytes);
            return PutRecordOutcome {
                existed: true,
                ghost_hit: false,
                replaced_file: old_file,
            };
        }

        let ghost_hit = self.ghost_map.remove(&id).is_some();
        let gen_id = self.next_gen;
        self.next_gen += 1;
        let queue = if ghost_hit {
            self.main.push_back((id.clone(), gen_id));
            self.main_bytes = self.main_bytes.saturating_add(size_bytes);
            S3FifoQueue::Main
        } else {
            self.small.push_back((id.clone(), gen_id));
            self.small_bytes = self.small_bytes.saturating_add(size_bytes);
            S3FifoQueue::Small
        };
        self.entries.insert(
            id,
            BlobIndexEntry {
                size_bytes,
                gen_id,
                updated_unix: now_unix,
                sha256: Some(sha256),
                file_name,
                queue,
                freq: 0,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(size_bytes);
        PutRecordOutcome {
            existed: false,
            ghost_hit,
            replaced_file: None,
        }
    }

    pub(super) fn touch(&mut self, id: &BlobId, now_unix: u64) -> Option<Option<String>> {
        let ent = self.entries.get_mut(id)?;
        ent.freq = ent.freq.saturating_add(1).min(S3FIFO_MAX_FREQ);
        ent.updated_unix = now_unix;
        Some(ent.sha256.clone())
    }

    pub(super) fn remove_if_expired(
        &mut self,
        id: &BlobId,
        max_age_secs: u64,
        now_unix: u64,
    ) -> Option<(u64, String)> {
        let expired = self
            .entries
            .get(id)
            .is_some_and(|e| Self::is_entry_expired(e, max_age_secs, now_unix));
        if !expired {
            return None;
        }
        let ent = self.entries.remove(id)?;
        self.subtract_queue_bytes(ent.queue, ent.size_bytes);
        Some((ent.size_bytes, ent.file_name))
    }

    pub(super) fn remove_if_file_matches(&mut self, id: &BlobId, file_name: &str) {
        let matches = self
            .entries
            .get(id)
            .is_some_and(|e| e.file_name == file_name);
        if matches && let Some(prev) = self.entries.remove(id) {
            self.subtract_queue_bytes(prev.queue, prev.size_bytes);
        }
    }

    fn evict_one_from_small(
        &mut self,
        protect_id: Option<&BlobId>,
        victims: &mut Vec<(BlobId, u64, String)>,
        promotions: &mut u64,
    ) -> bool {
        let max_steps = self.small.len();
        let mut rotated_protected = 0usize;
        for _ in 0..max_steps {
            let Some((id, gen_id)) = self.small.pop_front() else {
                return false;
            };
            let is_live = self
                .entries
                .get(&id)
                .is_some_and(|e| e.gen_id == gen_id && e.queue == S3FifoQueue::Small);
            if !is_live {
                continue;
            }
            if protect_id.is_some_and(|p| p == &id) {
                self.small.push_back((id, gen_id));
                rotated_protected += 1;
                if rotated_protected >= self.small.len() {
                    return false;
                }
                continue;
            }
            let freq = self.entries[&id].freq;
            if freq > 0 {
                let ent = self.entries.get_mut(&id).unwrap();
                let sz = ent.size_bytes;
                ent.freq = 0;
                ent.queue = S3FifoQueue::Main;
                self.small_bytes = self.small_bytes.saturating_sub(sz);
                self.main_bytes = self.main_bytes.saturating_add(sz);
                self.main.push_back((id, gen_id));
                *promotions += 1;
                return true;
            }
            if let Some(ent) = self.entries.remove(&id) {
                self.subtract_queue_bytes(S3FifoQueue::Small, ent.size_bytes);
                self.record_ghost(id.clone());
                victims.push((id, ent.size_bytes, ent.file_name));
                return true;
            }
        }
        false
    }

    fn evict_one_from_main(
        &mut self,
        protect_id: Option<&BlobId>,
        victims: &mut Vec<(BlobId, u64, String)>,
    ) -> bool {
        // Each live main entry can take up to S3FIFO_MAX_FREQ + 1 pops before reaching freq == 0.
        let max_steps = self
            .main
            .len()
            .saturating_mul((S3FIFO_MAX_FREQ as usize) + 2);
        let mut protected_only_streak = 0usize;
        for _ in 0..max_steps {
            let Some((id, gen_id)) = self.main.pop_front() else {
                return false;
            };
            let is_live = self
                .entries
                .get(&id)
                .is_some_and(|e| e.gen_id == gen_id && e.queue == S3FifoQueue::Main);
            if !is_live {
                continue;
            }
            if protect_id.is_some_and(|p| p == &id) {
                self.main.push_back((id, gen_id));
                protected_only_streak += 1;
                if protected_only_streak >= self.main.len() {
                    return false;
                }
                continue;
            }
            protected_only_streak = 0;
            let freq = self.entries[&id].freq;
            if freq > 0 {
                self.entries.get_mut(&id).unwrap().freq = freq - 1;
                self.main.push_back((id, gen_id));
                continue;
            }
            if let Some(ent) = self.entries.remove(&id) {
                self.subtract_queue_bytes(S3FifoQueue::Main, ent.size_bytes);
                victims.push((id, ent.size_bytes, ent.file_name));
                return true;
            }
        }
        false
    }

    /// Collect entries to evict by TTL (`max_age_secs`) and bounded disk quota (`max_bytes`)
    /// using S3-FIFO, never evicting `protect_id` (the blob that was just written).
    pub(super) fn plan_evictions(
        &mut self,
        max_bytes: u64,
        max_age_secs: u64,
        now_unix: u64,
        protect_id: Option<&BlobId>,
    ) -> EvictionPlan {
        let mut victims: Vec<(BlobId, u64, String)> = Vec::new();
        let mut promotions = 0u64;

        if max_age_secs > 0
            && (self.last_ttl_sweep_unix == 0
                || now_unix.saturating_sub(self.last_ttl_sweep_unix) >= max_age_secs.min(30))
        {
            self.last_ttl_sweep_unix = now_unix;
            let mut expired: Vec<BlobId> = self
                .entries
                .iter()
                .filter(|(id, ent)| {
                    if protect_id.is_some_and(|p| p == *id) {
                        return false;
                    }
                    Self::is_entry_expired(ent, max_age_secs, now_unix)
                })
                .map(|(id, _)| id.clone())
                .collect();
            expired.sort_by(|a, b| {
                a.namespace
                    .cmp(&b.namespace)
                    .then_with(|| a.bucket.cmp(&b.bucket))
                    .then_with(|| a.key.cmp(&b.key))
            });
            for id in expired {
                if let Some(ent) = self.entries.remove(&id) {
                    self.subtract_queue_bytes(ent.queue, ent.size_bytes);
                    victims.push((id, ent.size_bytes, ent.file_name));
                }
            }
        }

        if max_bytes > 0 && self.total_bytes > max_bytes {
            let small_cap = (max_bytes / 10).max(1);
            while self.total_bytes > max_bytes {
                let progressed = if self.small_bytes > small_cap || self.main_bytes == 0 {
                    if self.evict_one_from_small(protect_id, &mut victims, &mut promotions) {
                        true
                    } else {
                        self.evict_one_from_main(protect_id, &mut victims)
                    }
                } else if self.evict_one_from_main(protect_id, &mut victims) {
                    true
                } else {
                    self.evict_one_from_small(protect_id, &mut victims, &mut promotions)
                };
                if !progressed {
                    break;
                }
            }
        }

        EvictionPlan {
            victims,
            promotions,
        }
    }
}

/// Outcome of inserting or updating an object in [`S3FifoIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3FifoPutResult {
    pub existed: bool,
    pub ghost_hit: bool,
    pub evicted_count: usize,
    pub evicted_bytes: u64,
    pub promotions: u64,
}

/// Point-in-time accounting snapshot for [`S3FifoIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3FifoStats {
    pub entries: usize,
    pub small_bytes: u64,
    pub main_bytes: u64,
    pub total_bytes: u64,
    pub ghost_entries: usize,
}

/// Public policy facade over the production HTTP Direct-CAS S3-FIFO index (`CasDiskIndex`).
///
/// Wraps the exact eviction and TTL sweep implementation used by [`start_direct_cas_http_server`]
/// so benchmarks and tests exercise production logic directly without duplicating policy code.
pub struct S3FifoIndex {
    pub(super) inner: CasDiskIndex,
    max_bytes: u64,
    max_age_secs: u64,
}

impl S3FifoIndex {
    pub fn new(max_bytes: u64, max_age_secs: u64) -> Self {
        Self {
            inner: CasDiskIndex::new(),
            max_bytes,
            max_age_secs,
        }
    }

    pub fn get(&mut self, namespace: &str, bucket: &str, key: &str, now_unix: u64) -> bool {
        let id = BlobId {
            namespace: namespace.to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
        };
        if self
            .inner
            .remove_if_expired(&id, self.max_age_secs, now_unix)
            .is_some()
        {
            return false;
        }
        self.inner.touch(&id, now_unix).is_some()
    }

    pub fn contains(&self, namespace: &str, bucket: &str, key: &str) -> bool {
        let id = BlobId {
            namespace: namespace.to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
        };
        self.inner.entries.contains_key(&id)
    }

    pub fn put(
        &mut self,
        namespace: &str,
        bucket: &str,
        key: &str,
        size_bytes: u64,
        now_unix: u64,
    ) -> S3FifoPutResult {
        let id = BlobId {
            namespace: namespace.to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
        };
        let fname = format!("{key}.xdc1");
        let put_outcome =
            self.inner
                .record_put(id.clone(), size_bytes, String::new(), now_unix, fname);
        let plan =
            self.inner
                .plan_evictions(self.max_bytes, self.max_age_secs, now_unix, Some(&id));
        let evicted_count = plan.victims.len();
        let evicted_bytes = plan
            .victims
            .iter()
            .fold(0u64, |acc, (_, sz, _)| acc.saturating_add(*sz));
        S3FifoPutResult {
            existed: put_outcome.existed,
            ghost_hit: put_outcome.ghost_hit,
            evicted_count,
            evicted_bytes,
            promotions: plan.promotions,
        }
    }

    pub fn stats(&self) -> S3FifoStats {
        S3FifoStats {
            entries: self.inner.entries.len(),
            small_bytes: self.inner.small_bytes,
            main_bytes: self.inner.main_bytes,
            total_bytes: self.inner.total_bytes,
            ghost_entries: self.inner.ghost_map.len(),
        }
    }
}
