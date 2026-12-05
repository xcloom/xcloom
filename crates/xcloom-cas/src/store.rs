use crate::codec::{
    decode_x8_action_cache, decode_x8_cas_record, derive_x8_cas_id, encode_x8_action_cache,
    encode_x8_cas_record, MAX_KEY_LEN, MAX_REFS,
};
use crate::s3::{S3Client, S3Config};
use anyhow::{bail, Result};
use bytes::Bytes;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
use xcloom_core::fs_clone::clone_or_copy_entry;

mod types;
pub use types::{CasClock, CasGcStats, CasMetrics, CasMetricsSnapshot, CasStoreOptions};

/// Advisory lock file inside an L1 root. Store operations hold it shared while touching L1 files;
/// `gc_l1` holds it exclusively so eviction never races with concurrent reads or writes.
pub const L1_GC_LOCK_FILENAME: &str = ".gc.lock";

/// Directory prefix for namespaced action-cache entries under `kv/` (never a 2-hex shard name).
const KV_NAMESPACE_DIR_PREFIX: &str = "ns-";

/// Upper bound on in-memory `uploaded_s3` deduplication entries (disk `s3ok/` markers remain durable).
const MAX_UPLOADED_S3_ENTRIES: usize = 100_000;

static TEMP_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validate and normalize an action-cache namespace: ASCII is lower-cased, then only
/// `[a-z0-9._-/]` is allowed, at most 128 bytes, no `..`, no empty / leading / trailing segments.
pub fn normalize_kv_namespace(raw: &str) -> Result<String> {
    let ns = raw.trim().to_ascii_lowercase();
    if ns.is_empty() {
        return Ok(ns);
    }
    if ns.len() > 128 {
        bail!("kv namespace longer than 128 bytes");
    }
    if !ns.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b'/')
    }) {
        bail!("kv namespace '{ns}' contains characters outside [a-z0-9._-/]");
    }
    if ns.contains("..") || ns.split('/').any(|seg| seg.is_empty() || seg == ".") {
        bail!("kv namespace '{ns}' has an empty, '.' or '..' segment");
    }
    Ok(ns)
}

struct S3Breaker {
    threshold: u32,
    cooldown: Duration,
    clock: CasClock,
    /// (consecutive failures, open until)
    state: Mutex<(u32, Option<Instant>)>,
    /// Gates half-open transition so only ONE concurrent caller probes S3 recovery.
    half_open_probe: AtomicBool,
}

struct S3BreakerPermit<'a> {
    breaker: &'a S3Breaker,
    is_probe: bool,
    resolved: bool,
}

impl<'a> S3BreakerPermit<'a> {
    fn on_success(mut self) {
        self.resolved = true;
        self.breaker.on_success();
    }

    fn on_failure(mut self) {
        self.resolved = true;
        self.breaker.on_failure();
    }
}

impl Drop for S3BreakerPermit<'_> {
    fn drop(&mut self) {
        if !self.resolved && self.is_probe {
            self.breaker.half_open_probe.store(false, Ordering::Release);
        }
    }
}

impl S3Breaker {
    fn is_open(&self) -> bool {
        let g = self.state.lock().unwrap();
        match g.1 {
            Some(until) => (self.clock)() < until || self.half_open_probe.load(Ordering::Acquire),
            None => false,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn allow(&self) -> bool {
        let g = self.state.lock().unwrap();
        match g.1 {
            None => true,
            Some(until) => {
                if (self.clock)() < until {
                    return false;
                }
                self.half_open_probe
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            }
        }
    }

    fn try_enter(&self) -> Option<S3BreakerPermit<'_>> {
        let g = self.state.lock().unwrap();
        match g.1 {
            None => Some(S3BreakerPermit {
                breaker: self,
                is_probe: false,
                resolved: false,
            }),
            Some(until) => {
                if (self.clock)() < until {
                    return None;
                }
                if self
                    .half_open_probe
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    Some(S3BreakerPermit {
                        breaker: self,
                        is_probe: true,
                        resolved: false,
                    })
                } else {
                    None
                }
            }
        }
    }

    fn on_success(&self) {
        let mut g = self.state.lock().unwrap();
        *g = (0, None);
        self.half_open_probe.store(false, Ordering::Release);
    }

    fn on_failure(&self) {
        let mut g = self.state.lock().unwrap();
        g.0 = g.0.saturating_add(1);
        if self.threshold > 0 && g.0 >= self.threshold {
            g.1 = Some((self.clock)() + self.cooldown);
        }
        self.half_open_probe.store(false, Ordering::Release);
    }
}

/// Process-wide shared hold on `l1_root/.gc.lock`: the first concurrent operation takes the
/// shared `flock`, the last one releases it. Guards are never held across `.await` points.
struct L1Lock {
    file: fs::File,
    active: Mutex<usize>,
}

struct L1Guard(Arc<L1Lock>);

impl L1Lock {
    fn open(l1_root: &Path) -> Result<Arc<Self>> {
        let lock_path = l1_root.join(L1_GC_LOCK_FILENAME);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| anyhow::anyhow!("opening L1 GC lock {}: {e}", lock_path.display()))?;
        Ok(Arc::new(Self {
            file,
            active: Mutex::new(0),
        }))
    }

    fn shared(self: &Arc<Self>) -> Result<L1Guard> {
        let mut n = self.active.lock().unwrap();
        if *n == 0 {
            self.file
                .lock_shared()
                .map_err(|e| anyhow::anyhow!("acquiring shared L1 GC lock: {e}"))?;
        }
        *n += 1;
        Ok(L1Guard(self.clone()))
    }
}

impl Drop for L1Guard {
    fn drop(&mut self) {
        let mut n = self.0.active.lock().unwrap();
        *n = n.saturating_sub(1);
        if *n == 0 {
            let _ = self.0.file.unlock();
        }
    }
}

/// Bounded FIFO deduplication set preventing unbounded RAM growth in long-lived CAS daemons.
struct BoundedSeenSet {
    entries: HashSet<String>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl BoundedSeenSet {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashSet::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn insert(&mut self, key: String) -> bool {
        if self.entries.contains(&key) {
            return false;
        }
        while self.entries.len() >= self.max_entries {
            match self.order.pop_front() {
                Some(old) => {
                    self.entries.remove(&old);
                }
                None => {
                    self.entries.clear();
                    break;
                }
            }
        }
        self.entries.insert(key.clone());
        self.order.push_back(key);
        if self.order.len() > self.max_entries.saturating_mul(2) {
            self.order.retain(|k| self.entries.contains(k));
        }
        true
    }

    fn remove(&mut self, key: &str) {
        self.entries.remove(key);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn contains(&self, key: &str) -> bool {
        self.entries.contains(key)
    }
}

fn is_not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == ErrorKind::NotFound)
    })
}

/// Refresh `p`'s mtime to now when it is older than `interval`, so `gc_l1` (which evicts by
/// mtime) behaves as LRU. Best effort: failures are ignored.
fn touch_for_lru(p: &Path, interval: Duration) {
    let now = SystemTime::now();
    let Ok(meta) = fs::metadata(p) else {
        return;
    };
    let stale = meta
        .modified()
        .map(|m| {
            now.duration_since(m)
                .map(|age| age >= interval)
                .unwrap_or(false)
        })
        .unwrap_or(true);
    if stale && let Ok(f) = fs::OpenOptions::new().write(true).open(p) {
        let _ = f.set_modified(now);
    }
}

#[cfg(test)]
type ReadHook = Box<dyn Fn(&Path) + Send>;

pub enum ReadPayload {
    Inline(Vec<u8>),
    DiskPath(PathBuf),
}

enum UploadBody {
    Inline(Bytes),
    /// Encoded at upload time from the L1 copy so queued CAS objects do not pin memory.
    CasFromL1 {
        raw: PathBuf,
        refs: PathBuf,
    },
}

struct PendingUpload {
    s3_key: String,
    body: UploadBody,
    marker_path: Option<PathBuf>,
    _bytes_permit: OwnedSemaphorePermit,
}

/// Self-contained, `Send + 'static` handle for running blocking L1 filesystem I/O and
/// Zstd/SHA-256 codec operations inside `tokio::task::spawn_blocking`, never on Tokio workers.
#[derive(Clone)]
struct L1IoContext {
    temp_out_dir: PathBuf,
    l1_lock: Arc<L1Lock>,
    shard_ready: Arc<[AtomicU64; 16]>,
    temp_seq: Arc<AtomicU64>,
    lru_touch_interval: Duration,
    #[cfg(test)]
    read_hook: Arc<Mutex<Option<ReadHook>>>,
}

impl L1IoContext {
    fn ensure_shard_dir(&self, ns_idx: usize, dest: &Path, hex_id: &str) -> Result<()> {
        if ns_idx < 4
            && hex_id.len() >= 2
            && let Ok(shard_byte) = u8::from_str_radix(&hex_id[..2], 16)
        {
            let bit = ns_idx * 256 + (shard_byte as usize);
            let word = bit / 64;
            let mask = 1u64 << (bit % 64);
            if (self.shard_ready[word].load(Ordering::Acquire) & mask) != 0 {
                return Ok(());
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            self.shard_ready[word].fetch_or(mask, Ordering::Release);
            return Ok(());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(())
    }

    fn materialize_payload(&self, raw_path: &Path, write_to_disk: bool) -> Result<ReadPayload> {
        if write_to_disk {
            let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
            let out_path = self.temp_out_dir.join(format!("obj-{seq}.bin"));
            clone_or_copy_entry(raw_path, &out_path)?;
            Ok(ReadPayload::DiskPath(out_path))
        } else {
            Ok(ReadPayload::Inline(fs::read(raw_path)?))
        }
    }

    #[cfg(test)]
    fn run_read_hook(&self, p: &Path) {
        if let Some(h) = self.read_hook.lock().unwrap().as_ref() {
            h(p);
        }
    }

    #[cfg(not(test))]
    fn run_read_hook(&self, _p: &Path) {}
}

pub struct HybridCasStore {
    l1_root: PathBuf,
    temp_out_dir: PathBuf,
    s3: Option<S3Client>,
    upload_tx: Option<mpsc::Sender<PendingUpload>>,
    upload_bytes: Arc<Semaphore>,
    upload_bytes_budget: u32,
    inflight_uploads: Arc<AtomicU64>,
    idle_notify: Arc<Notify>,
    uploaded_s3: Arc<Mutex<BoundedSeenSet>>,
    shard_ready: Arc<[AtomicU64; 16]>,
    temp_seq: Arc<AtomicU64>,
    kv_namespace: String,
    s3_key_prefix: String,
    s3_read_only: bool,
    breaker: Arc<S3Breaker>,
    l1_lock: Arc<L1Lock>,
    lru_touch_interval: Duration,
    pub metrics: Arc<CasMetrics>,
    #[cfg(test)]
    read_hook: Arc<Mutex<Option<ReadHook>>>,
}

impl HybridCasStore {
    pub fn new(
        l1_root: PathBuf,
        temp_out_dir: PathBuf,
        s3_cfg: Option<S3Config>,
    ) -> Result<Arc<Self>> {
        Self::new_with_options(l1_root, temp_out_dir, s3_cfg, CasStoreOptions::default())
    }

    pub fn new_with_options(
        l1_root: PathBuf,
        temp_out_dir: PathBuf,
        s3_cfg: Option<S3Config>,
        opts: CasStoreOptions,
    ) -> Result<Arc<Self>> {
        let kv_namespace = normalize_kv_namespace(&opts.kv_namespace)?;
        // Create the 4 namespace roots upfront; individual 2-hex shard dirs are created once on first
        // touch via lock-free `shard_ready` bitset so initialization is O(1) while hot RPCs stay 0-mkdir.
        for sub in ["raw", "refs", "kv", "s3ok"] {
            fs::create_dir_all(l1_root.join(sub))?;
        }
        fs::create_dir_all(&temp_out_dir)?;
        let _ = clean_temp_out_dir(&temp_out_dir);
        let l1_lock = L1Lock::open(&l1_root)?;

        let s3 = match s3_cfg {
            Some(c)
                if !c.endpoint.is_empty() && !c.bucket.is_empty() && !c.secret_key.is_empty() =>
            {
                Some(S3Client::new_with_timeouts(c, opts.s3_timeouts)?)
            }
            _ => None,
        };

        let clock: CasClock = opts.clock.clone().unwrap_or_else(|| Arc::new(Instant::now));
        let breaker = Arc::new(S3Breaker {
            threshold: opts.s3_failure_threshold,
            cooldown: opts.s3_cooldown,
            clock,
            state: Mutex::new((0, None)),
            half_open_probe: AtomicBool::new(false),
        });
        let metrics = Arc::new(CasMetrics::default());
        let inflight_uploads = Arc::new(AtomicU64::new(0));
        let idle_notify = Arc::new(Notify::new());
        let uploaded_s3 = Arc::new(Mutex::new(BoundedSeenSet::new(MAX_UPLOADED_S3_ENTRIES)));
        let upload_bytes_budget =
            opts.max_pending_upload_bytes.clamp(1, u64::from(u32::MAX)) as u32;
        let upload_bytes = Arc::new(Semaphore::new(upload_bytes_budget as usize));

        // Write-behind needs a runtime to drain the queue; without one (or when s3_read_only is
        // true), uploads are disabled and only S3 reads are served.
        let runtime = tokio::runtime::Handle::try_current().ok();
        let upload_tx = match (&s3, runtime, opts.s3_read_only) {
            (Some(s3_client), Some(handle), false) => {
                let (tx, mut rx) = mpsc::channel::<PendingUpload>(opts.max_pending_uploads.max(1));
                let s3_bg = s3_client.clone();
                let inflight_bg = inflight_uploads.clone();
                let notify_bg = idle_notify.clone();
                let seen_bg = uploaded_s3.clone();
                let breaker_bg = breaker.clone();
                let metrics_bg = metrics.clone();
                let lock_bg = l1_lock.clone();
                let sem = Arc::new(Semaphore::new(opts.max_concurrent_uploads.max(1)));

                handle.spawn(async move {
                    while let Some(job) = rx.recv().await {
                        let permit = match sem.clone().acquire_owned().await {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let s3_one = s3_bg.clone();
                        let inf_one = inflight_bg.clone();
                        let not_one = notify_bg.clone();
                        let seen_one = seen_bg.clone();
                        let brk = breaker_bg.clone();
                        let met = metrics_bg.clone();
                        let lck = lock_bg.clone();
                        tokio::spawn(async move {
                            let _p = permit;
                            let PendingUpload {
                                s3_key,
                                body,
                                marker_path,
                                _bytes_permit,
                            } = job;
                            let uploaded = match brk.try_enter() {
                                None => {
                                    met.s3_breaker_skips.fetch_add(1, Ordering::Relaxed);
                                    met.s3_uploads_dropped.fetch_add(1, Ordering::Relaxed);
                                    false
                                }
                                Some(brk_permit) => {
                                    let payload = match body {
                                        UploadBody::Inline(b) => Some(b),
                                        UploadBody::CasFromL1 { raw, refs } => {
                                            let lck_bg = lck.clone();
                                            tokio::task::spawn_blocking(move || {
                                                let _g = lck_bg.shared().ok()?;
                                                match (fs::read(&raw), fs::read(&refs)) {
                                                    (Ok(data), Ok(refs_buf)) => {
                                                        HybridCasStore::decode_refs_only(&refs_buf)
                                                            .ok()
                                                            .map(|r| {
                                                                Bytes::from(encode_x8_cas_record(
                                                                    &data, &r,
                                                                ))
                                                            })
                                                    }
                                                    _ => None,
                                                }
                                            })
                                            .await
                                            .ok()
                                            .flatten()
                                        }
                                    };
                                    match payload {
                                        None => {
                                            drop(brk_permit);
                                            met.s3_uploads_dropped.fetch_add(1, Ordering::Relaxed);
                                            false
                                        }
                                        Some(b) => match s3_one.put_object(&s3_key, b).await {
                                            Ok(()) => {
                                                brk_permit.on_success();
                                                true
                                            }
                                            Err(_) => {
                                                brk_permit.on_failure();
                                                met.s3_write_errors.fetch_add(1, Ordering::Relaxed);
                                                false
                                            }
                                        },
                                    }
                                }
                            };
                            if uploaded {
                                if let Some(mp) = marker_path {
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Some(parent) = mp.parent() {
                                            let _ = fs::create_dir_all(parent);
                                        }
                                        let _ = fs::write(mp, b"");
                                    })
                                    .await;
                                }
                            } else if let Ok(mut g) = seen_one.lock() {
                                g.remove(&s3_key);
                            }
                            drop(_bytes_permit);
                            if inf_one.fetch_sub(1, Ordering::AcqRel) == 1 {
                                not_one.notify_waiters();
                            }
                        });
                    }
                });
                Some(tx)
            }
            _ => None,
        };

        let s3_key_prefix = opts.s3_key_prefix.trim().trim_matches('/').to_string();
        let s3_read_only = opts.s3_read_only;

        Ok(Arc::new(Self {
            l1_root,
            temp_out_dir,
            s3,
            upload_tx,
            upload_bytes,
            upload_bytes_budget,
            inflight_uploads,
            idle_notify,
            uploaded_s3,
            shard_ready: Arc::new(std::array::from_fn(|_| AtomicU64::new(0))),
            temp_seq: Arc::new(AtomicU64::new(1)),
            kv_namespace,
            s3_key_prefix,
            s3_read_only,
            breaker,
            l1_lock,
            lru_touch_interval: opts.lru_touch_interval,
            metrics,
            #[cfg(test)]
            read_hook: Arc::new(Mutex::new(None)),
        }))
    }

    /// Normalized action-cache namespace (empty for the legacy layout).
    pub fn kv_namespace(&self) -> &str {
        &self.kv_namespace
    }

    /// Whether S3 is currently being skipped by the circuit breaker.
    pub fn s3_breaker_open(&self) -> bool {
        self.s3.is_some() && self.breaker.is_open()
    }

    /// Bytes currently reserved by queued or in-flight write-behind uploads.
    pub fn pending_upload_bytes(&self) -> u64 {
        u64::from(self.upload_bytes_budget)
            .saturating_sub(self.upload_bytes.available_permits() as u64)
    }

    fn l1_io_context(&self) -> L1IoContext {
        L1IoContext {
            temp_out_dir: self.temp_out_dir.clone(),
            l1_lock: self.l1_lock.clone(),
            shard_ready: self.shard_ready.clone(),
            temp_seq: self.temp_seq.clone(),
            lru_touch_interval: self.lru_touch_interval,
            #[cfg(test)]
            read_hook: self.read_hook.clone(),
        }
    }

    /// Drain all queued background S3 write-behind uploads before shutting down the worker's CAS session.
    pub async fn flush_uploads(&self) {
        loop {
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inflight_uploads.load(Ordering::Acquire) == 0 {
                return;
            }
            let _ = tokio::time::timeout(std::time::Duration::from_millis(250), notified).await;
        }
    }

    fn forget_uploaded(&self, s3_key: &str) {
        if let Ok(mut g) = self.uploaded_s3.lock() {
            g.remove(s3_key);
        }
    }

    /// Queue a write-behind upload. Applies backpressure (awaits) when the byte budget or queue is
    /// full; drops the upload instead when the S3 breaker is open (the L1 copy is unaffected).
    async fn enqueue_s3_upload(
        &self,
        s3_key: String,
        body: UploadBody,
        size: u64,
        marker_path: Option<PathBuf>,
    ) {
        let Some(tx) = &self.upload_tx else {
            return;
        };
        if self.breaker.is_open() {
            self.metrics
                .s3_breaker_skips
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .s3_uploads_dropped
                .fetch_add(1, Ordering::Relaxed);
            self.forget_uploaded(&s3_key);
            return;
        }
        let weight = size.clamp(1, u64::from(self.upload_bytes_budget)) as u32;
        let Ok(permit) = self.upload_bytes.clone().acquire_many_owned(weight).await else {
            self.forget_uploaded(&s3_key);
            return;
        };
        self.inflight_uploads.fetch_add(1, Ordering::AcqRel);
        let job = PendingUpload {
            s3_key: s3_key.clone(),
            body,
            marker_path,
            _bytes_permit: permit,
        };
        if tx.send(job).await.is_err() {
            self.forget_uploaded(&s3_key);
            if self.inflight_uploads.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.idle_notify.notify_waiters();
            }
        }
    }

    fn l1_raw_path(&self, hex_id: &str) -> PathBuf {
        let prefix = &hex_id[..hex_id.len().min(2)];
        self.l1_root.join("raw").join(prefix).join(hex_id)
    }

    fn l1_refs_path(&self, hex_id: &str) -> PathBuf {
        let prefix = &hex_id[..hex_id.len().min(2)];
        self.l1_root.join("refs").join(prefix).join(hex_id)
    }

    fn l1_kv_path(&self, hex_key: &str) -> PathBuf {
        let prefix = &hex_key[..hex_key.len().min(2)];
        let mut base = self.l1_root.join("kv");
        if !self.kv_namespace.is_empty() {
            base = base.join(format!(
                "{KV_NAMESPACE_DIR_PREFIX}{}",
                self.kv_namespace.replace('/', "+")
            ));
        }
        base.join(prefix).join(hex_key)
    }

    pub fn has_s3_l2(&self) -> bool {
        self.s3.is_some()
    }

    pub fn s3_read_only(&self) -> bool {
        self.s3_read_only
    }

    fn cas_s3_key(&self, hex_id: &str) -> String {
        if self.s3_key_prefix.is_empty() {
            format!("cas/{hex_id}")
        } else {
            format!("{}/cas/{hex_id}", self.s3_key_prefix)
        }
    }

    fn kv_s3_key(&self, hex_key: &str) -> String {
        let base = if self.kv_namespace.is_empty() {
            format!("action-cache/{hex_key}")
        } else {
            format!("action-cache/{}/{hex_key}", self.kv_namespace)
        };
        if self.s3_key_prefix.is_empty() {
            base
        } else {
            format!("{}/{base}", self.s3_key_prefix)
        }
    }

    fn l1_s3ok_path(&self, hex_id: &str) -> PathBuf {
        let prefix = &hex_id[..hex_id.len().min(2)];
        self.l1_root.join("s3ok").join(prefix).join(hex_id)
    }

    fn unique_tmp_path(dest: &Path) -> PathBuf {
        let seq = TEMP_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = rand_u64();
        let suffix = format!("tmp.{:x}.{:x}.{:x}", std::process::id(), seq, nonce);
        let name = dest.file_name().and_then(|s| s.to_str()).unwrap_or("entry");
        dest.with_file_name(format!(".{name}.{suffix}"))
    }

    fn cleanup_tmp_path(tmp: &Path) {
        if let Ok(meta) = fs::symlink_metadata(tmp) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let _ = fs::remove_dir_all(tmp);
            } else {
                let _ = fs::remove_file(tmp);
            }
        }
    }

    fn atomic_write(dest: &Path, bytes: &[u8]) -> Result<()> {
        if dest.is_file() {
            return Ok(());
        }
        match xcloom_core::fs_safe::atomic_write_bytes(dest, bytes) {
            Ok(()) => Ok(()),
            Err(err) => {
                if dest.is_file() {
                    return Ok(());
                }
                Err(err)
            }
        }
    }

    fn atomic_stage_clone_or_copy(src: &Path, dest: &Path) -> Result<()> {
        if dest.is_file() {
            return Ok(());
        }
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p)?;
        }
        let tmp = Self::unique_tmp_path(dest);
        if let Err(err) = clone_or_copy_entry(src, &tmp) {
            Self::cleanup_tmp_path(&tmp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp, dest) {
            Self::cleanup_tmp_path(&tmp);
            if dest.is_file() {
                return Ok(());
            }
            return Err(err.into());
        }
        Ok(())
    }

    fn encode_refs_only(refs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + refs.len() * 40);
        out.extend_from_slice(&(refs.len() as u64).to_be_bytes());
        for r in refs {
            out.extend_from_slice(&(r.len() as u64).to_be_bytes());
            out.extend_from_slice(r);
        }
        out
    }

    fn decode_refs_only(buf: &[u8]) -> Result<Vec<Vec<u8>>> {
        if buf.len() < 8 {
            bail!("corrupt refs file");
        }
        let count_u64 = u64::from_be_bytes(buf[0..8].try_into().unwrap());
        let count = usize::try_from(count_u64)
            .ok()
            .filter(|&c| c <= MAX_REFS)
            .ok_or_else(|| anyhow::anyhow!("corrupt refs count {count_u64} exceeds MAX_REFS"))?;
        let mut pos = 8usize;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            if pos.checked_add(8).is_none_or(|end| end > buf.len()) {
                bail!("truncated refs entry");
            }
            let rlen_u64 = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let rlen = usize::try_from(rlen_u64)
                .ok()
                .filter(|&l| l <= MAX_KEY_LEN)
                .ok_or_else(|| anyhow::anyhow!("invalid refs entry length {rlen_u64}"))?;
            let r_end = pos
                .checked_add(rlen)
                .filter(|&end| end <= buf.len())
                .ok_or_else(|| anyhow::anyhow!("truncated refs bytes"))?;
            out.push(buf[pos..r_end].to_vec());
            pos = r_end;
        }
        Ok(out)
    }

    /// Serve a CAS object from L1 off the Tokio async worker pool. A file vanishing between the
    /// existence check and the read (e.g. evicted by a GC in another process) is a miss.
    async fn read_l1_cas(
        &self,
        hex_id: &str,
        write_to_disk: bool,
    ) -> Result<Option<(ReadPayload, Vec<Vec<u8>>)>> {
        let io = self.l1_io_context();
        let raw_dest = self.l1_raw_path(hex_id);
        let refs_dest = self.l1_refs_path(hex_id);
        tokio::task::spawn_blocking(move || {
            let _g = io.l1_lock.shared()?;
            if !raw_dest.is_file() || !refs_dest.is_file() {
                return Ok(None);
            }
            io.run_read_hook(&raw_dest);
            let refs_buf = match fs::read(&refs_dest) {
                Ok(b) => b,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let refs = Self::decode_refs_only(&refs_buf)?;
            let payload = match io.materialize_payload(&raw_dest, write_to_disk) {
                Ok(p) => p,
                Err(e) if is_not_found(&e) => return Ok(None),
                Err(e) => return Err(e),
            };
            touch_for_lru(&raw_dest, io.lru_touch_interval);
            touch_for_lru(&refs_dest, io.lru_touch_interval);
            Ok(Some((payload, refs)))
        })
        .await
        .map_err(|e| anyhow::anyhow!("L1 CAS read blocking task failed: {e}"))?
    }

    /// Fetch an object from S3 through the circuit breaker. Any failure is recorded and returned
    /// as `None` so the caller reports a cache miss.
    async fn s3_get_guarded(&self, s3: &S3Client, s3_key: &str) -> Option<Bytes> {
        let Some(brk_permit) = self.breaker.try_enter() else {
            self.metrics
                .s3_breaker_skips
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        match s3.get_object(s3_key).await {
            Ok(v) => {
                brk_permit.on_success();
                v
            }
            Err(_) => {
                brk_permit.on_failure();
                self.metrics.s3_read_errors.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub async fn put_cas(
        &self,
        payload_source: Result<Vec<u8>, PathBuf>,
        references: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let io = self.l1_io_context();
        let l1_root = self.l1_root.clone();
        let has_s3 = self.s3.is_some();
        let (id, hex_id, upload_size, need_s3_upload) =
            tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, String, u64, bool)> {
                let (bytes, src_file) = match payload_source {
                    Ok(b) => (b, None),
                    Err(p) => (fs::read(&p)?, Some(p)),
                };
                let id = derive_x8_cas_id(&bytes, &references);
                let hex_id = hex::encode(&id);
                let prefix = &hex_id[..hex_id.len().min(2)];
                let raw_dest = l1_root.join("raw").join(prefix).join(&hex_id);
                let refs_dest = l1_root.join("refs").join(prefix).join(&hex_id);
                let upload_size = {
                    let _g = io.l1_lock.shared()?;
                    if !raw_dest.is_file() {
                        io.ensure_shard_dir(0, &raw_dest, &hex_id)?;
                        if let Some(src_p) = src_file.as_ref() {
                            Self::atomic_stage_clone_or_copy(src_p, &raw_dest)?;
                        } else {
                            Self::atomic_write(&raw_dest, &bytes)?;
                        }
                    }
                    if !refs_dest.is_file() {
                        io.ensure_shard_dir(1, &refs_dest, &hex_id)?;
                        Self::atomic_write(&refs_dest, &Self::encode_refs_only(&references))?;
                    }
                    let refs_len: usize = references.iter().map(|r| r.len() + 8).sum();
                    (bytes.len() + refs_len + 8) as u64
                };
                let need_s3_upload =
                    has_s3 && !l1_root.join("s3ok").join(prefix).join(&hex_id).is_file();
                Ok((id, hex_id, upload_size, need_s3_upload))
            })
            .await
            .map_err(|e| anyhow::anyhow!("L1 CAS put blocking task failed: {e}"))??;

        self.metrics.cas_puts.fetch_add(1, Ordering::Relaxed);

        if need_s3_upload {
            let s3_marker = self.l1_s3ok_path(&hex_id);
            let s3_key = self.cas_s3_key(&hex_id);
            let should_upload = {
                let mut seen = self.uploaded_s3.lock().unwrap();
                seen.insert(s3_key.clone())
            };
            if should_upload {
                let body = UploadBody::CasFromL1 {
                    raw: self.l1_raw_path(&hex_id),
                    refs: self.l1_refs_path(&hex_id),
                };
                self.enqueue_s3_upload(s3_key, body, upload_size, Some(s3_marker))
                    .await;
            }
        }
        Ok(id)
    }

    pub async fn get_cas(
        &self,
        id: &[u8],
        write_to_disk: bool,
    ) -> Result<Option<(ReadPayload, Vec<Vec<u8>>)>> {
        let hex_id = hex::encode(id);
        if let Some(hit) = self.read_l1_cas(&hex_id, write_to_disk).await? {
            self.metrics.cas_hits_l1.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(hit));
        }

        if let Some(s3) = &self.s3 {
            let s3_key = self.cas_s3_key(&hex_id);
            if let Some(remote_bytes) = self.s3_get_guarded(s3, &s3_key).await {
                // Decode Zstd, verify SHA-256 digest, and stage to L1 off the Tokio worker pool.
                let io = self.l1_io_context();
                let expected_id = id.to_vec();
                let raw_dest = self.l1_raw_path(&hex_id);
                let refs_dest = self.l1_refs_path(&hex_id);
                let s3ok = self.l1_s3ok_path(&hex_id);
                let hex_owned = hex_id.clone();
                let decoded = tokio::task::spawn_blocking(
                    move || -> Result<Option<(ReadPayload, Vec<Vec<u8>>)>> {
                        let verified =
                            decode_x8_cas_record(&remote_bytes)
                                .ok()
                                .filter(|(payload, refs)| {
                                    derive_x8_cas_id(payload, refs) == expected_id
                                });
                        let Some((payload_bytes, refs)) = verified else {
                            return Ok(None);
                        };
                        let _g = io.l1_lock.shared()?;
                        io.ensure_shard_dir(0, &raw_dest, &hex_owned)?;
                        io.ensure_shard_dir(1, &refs_dest, &hex_owned)?;
                        Self::atomic_write(&raw_dest, &payload_bytes)?;
                        Self::atomic_write(&refs_dest, &Self::encode_refs_only(&refs))?;
                        io.ensure_shard_dir(3, &s3ok, &hex_owned)?;
                        let _ = fs::write(s3ok, b"");
                        let out_payload = if write_to_disk {
                            io.materialize_payload(&raw_dest, true)?
                        } else {
                            ReadPayload::Inline(payload_bytes)
                        };
                        Ok(Some((out_payload, refs)))
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("S3 CAS decode/stage blocking task failed: {e}"))??;
                match decoded {
                    None => {
                        self.metrics.s3_read_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(hit) => {
                        {
                            let mut seen = self.uploaded_s3.lock().unwrap();
                            seen.insert(s3_key);
                        }
                        self.metrics.cas_hits_s3.fetch_add(1, Ordering::Relaxed);
                        return Ok(Some(hit));
                    }
                }
            }
        }

        self.metrics.cas_misses.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }

    async fn put_kv_encoded(&self, key: &[u8], encoded: &Bytes) -> Result<()> {
        let hex_key = hex::encode(key);
        let kv_dest = self.l1_kv_path(&hex_key);
        let io = self.l1_io_context();
        let hex_owned = hex_key.clone();
        let encoded_bg = encoded.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _g = io.l1_lock.shared()?;
            io.ensure_shard_dir(2, &kv_dest, &hex_owned)?;
            let tmp = Self::unique_tmp_path(&kv_dest);
            if fs::write(&tmp, encoded_bg.as_ref()).is_err() {
                if let Some(p) = kv_dest.parent() {
                    fs::create_dir_all(p)?;
                }
                if let Err(e) = fs::write(&tmp, encoded_bg.as_ref()) {
                    Self::cleanup_tmp_path(&tmp);
                    return Err(e.into());
                }
            }
            if let Err(e) = fs::rename(&tmp, &kv_dest) {
                Self::cleanup_tmp_path(&tmp);
                return Err(e.into());
            }
            Ok(())
        })
        .await
        .map_err(|e| anyhow::anyhow!("L1 KV write blocking task failed: {e}"))??;

        if self.s3.is_some() {
            let size = encoded.len() as u64;
            self.enqueue_s3_upload(
                self.kv_s3_key(&hex_key),
                UploadBody::Inline(encoded.clone()),
                size,
                None,
            )
            .await;
        }
        Ok(())
    }

    async fn get_kv_raw(&self, key: &[u8]) -> Result<Option<(HashMap<String, Vec<u8>>, bool)>> {
        let hex_key = hex::encode(key);
        let kv_dest = self.l1_kv_path(&hex_key);
        let io = self.l1_io_context();
        let kv_dest_read = kv_dest.clone();
        let l1_hit =
            tokio::task::spawn_blocking(move || -> Result<Option<HashMap<String, Vec<u8>>>> {
                let _g = io.l1_lock.shared()?;
                if let Ok(raw) = fs::read(&kv_dest_read)
                    && let Ok(entries) = decode_x8_action_cache(&raw)
                {
                    touch_for_lru(&kv_dest_read, io.lru_touch_interval);
                    return Ok(Some(entries));
                }
                Ok(None)
            })
            .await
            .map_err(|e| anyhow::anyhow!("L1 KV read blocking task failed: {e}"))??;
        if let Some(entries) = l1_hit {
            return Ok(Some((entries, false)));
        }
        if let Some(s3) = &self.s3 {
            let s3_key = self.kv_s3_key(&hex_key);
            if let Some(remote_bytes) = self.s3_get_guarded(s3, &s3_key).await {
                let io = self.l1_io_context();
                let hex_owned = hex_key.clone();
                let decoded = tokio::task::spawn_blocking(
                    move || -> Result<Option<HashMap<String, Vec<u8>>>> {
                        let Ok(entries) = decode_x8_action_cache(&remote_bytes) else {
                            return Ok(None);
                        };
                        let _g = io.l1_lock.shared()?;
                        io.ensure_shard_dir(2, &kv_dest, &hex_owned)?;
                        Self::atomic_write(&kv_dest, &remote_bytes)?;
                        Ok(Some(entries))
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("S3 KV decode/stage blocking task failed: {e}"))??;
                match decoded {
                    Some(entries) => return Ok(Some((entries, true))),
                    None => {
                        self.metrics.s3_read_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn put_kv(&self, key: &[u8], entries: HashMap<String, Vec<u8>>) -> Result<()> {
        let encoded =
            tokio::task::spawn_blocking(move || Bytes::from(encode_x8_action_cache(&entries)))
                .await
                .map_err(|e| anyhow::anyhow!("KV encode blocking task failed: {e}"))?;
        self.put_kv_encoded(key, &encoded).await?;
        self.metrics.kv_puts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub async fn get_kv(&self, key: &[u8]) -> Result<Option<HashMap<String, Vec<u8>>>> {
        if let Some((entries, from_s3)) = self.get_kv_raw(key).await? {
            if from_s3 {
                self.metrics.kv_hits_s3.fetch_add(1, Ordering::Relaxed);
            } else {
                self.metrics.kv_hits_l1.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(Some(entries));
        }

        self.metrics.kv_misses.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }
}

fn clean_temp_out_dir(temp_out_dir: &Path) -> (u64, u64) {
    let mut cleaned = 0u64;
    let mut reclaimed = 0u64;
    if let Ok(entries) = fs::read_dir(temp_out_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if (name.starts_with("obj-") && name.ends_with(".bin")) || name.contains(".tmp.") {
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(&p).is_ok() {
                    cleaned += 1;
                    reclaimed += sz;
                }
            }
        }
    }
    (cleaned, reclaimed)
}

/// Prune local L1 CAS entries (`raw`, `refs`, `kv` incl. namespaced `kv/ns-*`, `s3ok`) older than
/// `max_age_days` (when `> 0`) and then least-recently-used first (by mtime, which L1 read hits
/// refresh) until total L1 disk usage is `<= max_bytes`. Also cleans stale materialized
/// `obj-*.bin` / `.tmp.*` files. Blocks until no store operation holds the L1 lock.
pub fn gc_l1(l1_root: &Path, max_bytes: u64, max_age_days: u64) -> Result<CasGcStats> {
    gc_l1_at(l1_root, max_bytes, max_age_days, SystemTime::now())
}

pub fn gc_l1_at(
    l1_root: &Path,
    max_bytes: u64,
    max_age_days: u64,
    now: SystemTime,
) -> Result<CasGcStats> {
    if !l1_root.exists() {
        return Ok(CasGcStats::default());
    }
    let lock = open_gc_lock(l1_root)?;
    lock.lock()?;
    let res = gc_l1_locked(l1_root, max_bytes, max_age_days, now);
    let _ = lock.unlock();
    res
}

/// Non-blocking variant of [`gc_l1_at`]: returns `Ok(None)` without touching anything when a
/// store operation currently holds the L1 lock.
pub fn try_gc_l1_at(
    l1_root: &Path,
    max_bytes: u64,
    max_age_days: u64,
    now: SystemTime,
) -> Result<Option<CasGcStats>> {
    if !l1_root.exists() {
        return Ok(Some(CasGcStats::default()));
    }
    let lock = open_gc_lock(l1_root)?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Ok(None),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let res = gc_l1_locked(l1_root, max_bytes, max_age_days, now);
    let _ = lock.unlock();
    res.map(Some)
}

fn open_gc_lock(l1_root: &Path) -> Result<fs::File> {
    Ok(fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(l1_root.join(L1_GC_LOCK_FILENAME))?)
}

/// Shard directories to scan for one L1 namespace, with the relative prefix used to group files.
fn l1_shard_dirs(base: &Path, nested_namespaces: bool) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let Ok(children) = fs::read_dir(base) else {
        return out;
    };
    for child in children.flatten() {
        let p = child.path();
        if !p.is_dir() {
            continue;
        }
        let name = child.file_name().to_string_lossy().into_owned();
        if nested_namespaces && name.starts_with(KV_NAMESPACE_DIR_PREFIX) {
            if let Ok(shards) = fs::read_dir(&p) {
                for shard in shards.flatten() {
                    let sp = shard.path();
                    if sp.is_dir() {
                        let sname = shard.file_name().to_string_lossy().into_owned();
                        out.push((sp, format!("{name}/{sname}")));
                    }
                }
            }
        } else {
            out.push((p, name));
        }
    }
    out
}

fn gc_l1_locked(
    l1_root: &Path,
    max_bytes: u64,
    max_age_days: u64,
    now: SystemTime,
) -> Result<CasGcStats> {
    let mut stats = CasGcStats::default();

    // Clean stale materialized temp files in common temp subdirectories if present.
    for sub_tmp in ["materialized", "cas-materialized", "tmp"] {
        let dir = l1_root.join(sub_tmp);
        if dir.is_dir() {
            let (cnt, bytes) = clean_temp_out_dir(&dir);
            stats.temp_files_cleaned += cnt;
            stats.reclaimed_bytes += bytes;
        }
    }

    struct LogicalEntry {
        mtime: SystemTime,
        files: Vec<(PathBuf, u64)>,
    }

    let mut grouped: HashMap<(u8, String), LogicalEntry> = HashMap::new();

    for (ns_tag, sub) in [(0u8, "raw"), (0u8, "refs"), (0u8, "s3ok"), (1u8, "kv")] {
        // raw/refs/s3ok of one CAS object share a file name and are evicted together; kv entries
        // are keyed by their path relative to `kv/` so namespaces never alias each other.
        for (shard_path, rel_prefix) in l1_shard_dirs(&l1_root.join(sub), ns_tag == 1) {
            let Ok(files) = fs::read_dir(&shard_path) else {
                continue;
            };
            for file_ent in files.flatten() {
                let fp = file_ent.path();
                let Ok(meta) = file_ent.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let fname = file_ent.file_name().to_string_lossy().into_owned();
                if fname.contains(".tmp.") {
                    let sz = meta.len();
                    if fs::remove_file(&fp).is_ok() {
                        stats.temp_files_cleaned += 1;
                        stats.reclaimed_bytes += sz;
                    }
                    continue;
                }
                let sz = meta.len();
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                stats.scanned_files += 1;
                stats.total_bytes_before += sz;

                let group_key = if ns_tag == 1 {
                    format!("{rel_prefix}/{fname}")
                } else {
                    fname
                };
                let entry = grouped
                    .entry((ns_tag, group_key))
                    .or_insert_with(|| LogicalEntry {
                        mtime,
                        files: Vec::with_capacity(3),
                    });
                if mtime > entry.mtime {
                    entry.mtime = mtime;
                }
                entry.files.push((fp, sz));
            }
        }
    }

    let mut items: Vec<LogicalEntry> = grouped.into_values().collect();
    // Sort least recently used first; break ties deterministically by minimum file path.
    for item in &mut items {
        item.files.sort_by(|a, b| a.0.cmp(&b.0));
    }
    items.sort_by(|a, b| {
        a.mtime.cmp(&b.mtime).then_with(|| {
            a.files
                .first()
                .map(|x| &x.0)
                .cmp(&b.files.first().map(|x| &x.0))
        })
    });

    let age_cutoff = if max_age_days > 0 {
        now.checked_sub(Duration::from_secs(max_age_days.saturating_mul(86_400)))
    } else {
        None
    };

    let mut remaining_bytes = stats.total_bytes_before;

    for item in items {
        let expired = age_cutoff.map(|cut| item.mtime < cut).unwrap_or(false);
        let over_budget = remaining_bytes > max_bytes;
        if !expired && !over_budget {
            continue;
        }
        for (fp, sz) in item.files {
            if fs::remove_file(&fp).is_ok() {
                stats.removed_files += 1;
                stats.reclaimed_bytes += sz;
                remaining_bytes = remaining_bytes.saturating_sub(sz);
            }
        }
    }

    stats.total_bytes_after = remaining_bytes;
    Ok(stats)
}

fn rand_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod hardening_tests;

#[cfg(test)]
mod tests;
