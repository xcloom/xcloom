use crate::s3::S3Timeouts;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasGcStats {
    pub scanned_files: u64,
    pub total_bytes_before: u64,
    pub total_bytes_after: u64,
    pub removed_files: u64,
    pub reclaimed_bytes: u64,
    pub temp_files_cleaned: u64,
}

#[derive(Default)]
pub struct CasMetrics {
    pub cas_hits_l1: AtomicU64,
    pub cas_hits_s3: AtomicU64,
    pub cas_misses: AtomicU64,
    pub cas_puts: AtomicU64,
    pub kv_hits_l1: AtomicU64,
    pub kv_hits_s3: AtomicU64,
    pub kv_misses: AtomicU64,
    pub kv_puts: AtomicU64,
    /// S3 GETs that failed (transport, timeout, non-404 HTTP error, corrupt or tampered object).
    /// Every one of them is reported to the build as a cache miss.
    pub s3_read_errors: AtomicU64,
    /// S3 PUTs that failed.
    pub s3_write_errors: AtomicU64,
    /// S3 reads or writes skipped because the circuit breaker was open.
    pub s3_breaker_skips: AtomicU64,
    /// Write-behind uploads dropped (breaker open or L1 source vanished); the L1 copy is kept.
    pub s3_uploads_dropped: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CasMetricsSnapshot {
    pub cas_hits_l1: u64,
    pub cas_hits_s3: u64,
    pub cas_misses: u64,
    pub cas_puts: u64,
    pub kv_hits_l1: u64,
    pub kv_hits_s3: u64,
    pub kv_misses: u64,
    pub kv_puts: u64,
    pub s3_read_errors: u64,
    pub s3_write_errors: u64,
    pub s3_breaker_skips: u64,
    pub s3_uploads_dropped: u64,
}

impl CasMetricsSnapshot {
    pub fn action_hits(&self) -> u64 {
        self.kv_hits_l1 + self.kv_hits_s3
    }
    pub fn action_misses(&self) -> u64 {
        self.kv_misses
    }
}

impl CasMetrics {
    pub fn snapshot(&self) -> CasMetricsSnapshot {
        CasMetricsSnapshot {
            cas_hits_l1: self.cas_hits_l1.load(Ordering::Relaxed),
            cas_hits_s3: self.cas_hits_s3.load(Ordering::Relaxed),
            cas_misses: self.cas_misses.load(Ordering::Relaxed),
            cas_puts: self.cas_puts.load(Ordering::Relaxed),
            kv_hits_l1: self.kv_hits_l1.load(Ordering::Relaxed),
            kv_hits_s3: self.kv_hits_s3.load(Ordering::Relaxed),
            kv_misses: self.kv_misses.load(Ordering::Relaxed),
            kv_puts: self.kv_puts.load(Ordering::Relaxed),
            s3_read_errors: self.s3_read_errors.load(Ordering::Relaxed),
            s3_write_errors: self.s3_write_errors.load(Ordering::Relaxed),
            s3_breaker_skips: self.s3_breaker_skips.load(Ordering::Relaxed),
            s3_uploads_dropped: self.s3_uploads_dropped.load(Ordering::Relaxed),
        }
    }
}

/// Monotonic clock source, injectable so breaker cooldowns are testable without sleeping.
pub type CasClock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Tuning knobs for [`super::HybridCasStore::new_with_options`].
#[derive(Clone)]
pub struct CasStoreOptions {
    /// Action-cache namespace (e.g. `trusted/xc-27a9275/sdk-27.1`). Empty = legacy un-namespaced
    /// layout. Entries written under one namespace are never read under another, so builds from
    /// different trust domains or toolchains cannot see each other's key -> value mappings.
    pub kv_namespace: String,
    /// Byte budget for queued + in-flight S3 write-behind uploads.
    pub max_pending_upload_bytes: u64,
    /// Maximum number of queued write-behind uploads.
    pub max_pending_uploads: usize,
    /// Maximum number of concurrent S3 PUTs.
    pub max_concurrent_uploads: usize,
    /// Consecutive S3 failures that open the circuit breaker (`0` disables the breaker).
    pub s3_failure_threshold: u32,
    /// How long S3 is skipped once the breaker opens; afterwards one request probes it (half-open).
    pub s3_cooldown: Duration,
    pub s3_timeouts: S3Timeouts,
    /// L1 read hits refresh an entry's mtime (its LRU position) at most once per this interval.
    pub lru_touch_interval: Duration,
    /// Clock for the breaker; `None` uses `Instant::now`.
    pub clock: Option<CasClock>,
    /// Optional key prefix prepended to S3/R2 `cas/` and `action-cache/` object keys.
    pub s3_key_prefix: String,
    /// When `true`, serve S3/R2 L2 reads without spawning background S3 write-behind uploads.
    pub s3_read_only: bool,
}

impl Default for CasStoreOptions {
    fn default() -> Self {
        Self {
            kv_namespace: String::new(),
            max_pending_upload_bytes: 256 * 1024 * 1024,
            max_pending_uploads: 4096,
            max_concurrent_uploads: 16,
            s3_failure_threshold: 5,
            s3_cooldown: Duration::from_secs(60),
            s3_timeouts: S3Timeouts::default(),
            lru_touch_interval: Duration::from_secs(60),
            clock: None,
            s3_key_prefix: String::new(),
            s3_read_only: false,
        }
    }
}

impl std::fmt::Debug for CasStoreOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CasStoreOptions")
            .field("kv_namespace", &self.kv_namespace)
            .field("max_pending_upload_bytes", &self.max_pending_upload_bytes)
            .field("max_pending_uploads", &self.max_pending_uploads)
            .field("max_concurrent_uploads", &self.max_concurrent_uploads)
            .field("s3_failure_threshold", &self.s3_failure_threshold)
            .field("s3_cooldown", &self.s3_cooldown)
            .field("s3_timeouts", &self.s3_timeouts)
            .field("lru_touch_interval", &self.lru_touch_interval)
            .field("clock", &self.clock.as_ref().map(|_| "custom"))
            .field("s3_key_prefix", &self.s3_key_prefix)
            .field("s3_read_only", &self.s3_read_only)
            .finish()
    }
}
