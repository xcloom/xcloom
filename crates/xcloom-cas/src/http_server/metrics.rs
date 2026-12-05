//! Request counters and per-operation latency histograms, exported as JSON
//! snapshots and Prometheus text.

use super::*;

// ---------------------------------------------------------------------------
// Metrics & Latency Histograms (JSON + Prometheus Exposition)
// ---------------------------------------------------------------------------

const LATENCY_BUCKET_BOUNDS_MS: &[f64] = &[
    1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 5000.0,
];

pub(super) struct LatencyHistogram {
    /// Cumulative bucket counts aligned with `LATENCY_BUCKET_BOUNDS_MS` plus `+Inf` at the end.
    buckets: Vec<AtomicU64>,
    count: AtomicU64,
    sum_micros: AtomicU64,
}

impl LatencyHistogram {
    fn new() -> Self {
        let mut buckets = Vec::with_capacity(LATENCY_BUCKET_BOUNDS_MS.len() + 1);
        for _ in 0..=LATENCY_BUCKET_BOUNDS_MS.len() {
            buckets.push(AtomicU64::new(0));
        }
        Self {
            buckets,
            count: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }

    pub(super) fn observe(&self, elapsed: Duration) {
        let ms = elapsed.as_secs_f64() * 1000.0;
        let micros = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            if ms <= bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.buckets[LATENCY_BUCKET_BOUNDS_MS.len()].fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> LatencyHistogramSnapshot {
        let mut buckets = BTreeMap::new();
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            let label = if bound.fract() == 0.0 {
                format!("{bound:.0}")
            } else {
                format!("{bound}")
            };
            buckets.insert(label, self.buckets[idx].load(Ordering::Relaxed));
        }
        let count = self.count.load(Ordering::Relaxed);
        let sum_ms = self.sum_micros.load(Ordering::Relaxed) as f64 / 1000.0;
        LatencyHistogramSnapshot {
            count,
            sum_ms,
            le_ms: buckets,
            inf: self.buckets[LATENCY_BUCKET_BOUNDS_MS.len()].load(Ordering::Relaxed),
        }
    }

    fn write_prometheus(&self, out: &mut String, metric: &str, op: &str) {
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            let val = self.buckets[idx].load(Ordering::Relaxed);
            out.push_str(&format!(
                "{metric}_bucket{{op=\"{op}\",le=\"{bound}\"}} {val}\n"
            ));
        }
        let inf = self.buckets[LATENCY_BUCKET_BOUNDS_MS.len()].load(Ordering::Relaxed);
        out.push_str(&format!(
            "{metric}_bucket{{op=\"{op}\",le=\"+Inf\"}} {inf}\n"
        ));
        let sum_ms = self.sum_micros.load(Ordering::Relaxed) as f64 / 1000.0;
        let count = self.count.load(Ordering::Relaxed);
        out.push_str(&format!("{metric}_sum{{op=\"{op}\"}} {sum_ms:.3}\n"));
        out.push_str(&format!("{metric}_count{{op=\"{op}\"}} {count}\n"));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyHistogramSnapshot {
    pub count: u64,
    pub sum_ms: f64,
    pub le_ms: BTreeMap<String, u64>,
    pub inf: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasLatencySnapshots {
    pub blob_get: LatencyHistogramSnapshot,
    pub blob_put: LatencyHistogramSnapshot,
    pub manifest_get: LatencyHistogramSnapshot,
    pub manifest_put: LatencyHistogramSnapshot,
    pub missing_check: LatencyHistogramSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasMetricsSnapshot {
    pub requests_total: u64,
    pub auth_failures: u64,
    pub blob_gets: u64,
    pub blob_hits: u64,
    pub blob_misses: u64,
    pub blob_hit_rate: f64,
    pub blob_puts: u64,
    pub blob_put_dedup_hits: u64,
    pub manifest_gets: u64,
    pub manifest_hits: u64,
    pub manifest_misses: u64,
    pub manifest_hit_rate: f64,
    pub manifest_puts: u64,
    pub manifest_merges: u64,
    pub missing_checks: u64,
    pub missing_refs_checked: u64,
    pub missing_refs_hit: u64,
    pub missing_refs_miss: u64,
    pub bytes_served: u64,
    pub bytes_ingested: u64,
    pub stored_blobs: u64,
    pub stored_manifests: u64,
    pub stored_bytes: u64,
    pub max_bytes: u64,
    pub evictions_total: u64,
    pub evicted_bytes_total: u64,
    #[serde(default)]
    pub s3fifo_promotions_total: u64,
    #[serde(default)]
    pub s3fifo_ghost_hits_total: u64,
    #[serde(default)]
    pub blob_batch_puts: u64,
    #[serde(default)]
    pub blob_batch_fetches: u64,
    pub latency_ms: DirectCasLatencySnapshots,
}

pub struct DirectCasHttpMetrics {
    pub requests_total: AtomicU64,
    pub auth_failures: AtomicU64,
    pub blob_gets: AtomicU64,
    pub blob_hits: AtomicU64,
    pub blob_misses: AtomicU64,
    pub blob_puts: AtomicU64,
    pub blob_put_dedup_hits: AtomicU64,
    pub blob_batch_puts: AtomicU64,
    pub blob_batch_fetches: AtomicU64,
    pub manifest_gets: AtomicU64,
    pub manifest_hits: AtomicU64,
    pub manifest_misses: AtomicU64,
    pub manifest_puts: AtomicU64,
    pub manifest_merges: AtomicU64,
    pub missing_checks: AtomicU64,
    pub missing_refs_checked: AtomicU64,
    pub missing_refs_hit: AtomicU64,
    pub missing_refs_miss: AtomicU64,
    pub bytes_served: AtomicU64,
    pub bytes_ingested: AtomicU64,
    pub stored_blobs: AtomicU64,
    pub stored_manifests: AtomicU64,
    pub stored_bytes: AtomicU64,
    pub evictions_total: AtomicU64,
    pub evicted_bytes_total: AtomicU64,
    pub s3fifo_promotions_total: AtomicU64,
    pub s3fifo_ghost_hits_total: AtomicU64,
    pub(super) lat_blob_get: LatencyHistogram,
    pub(super) lat_blob_put: LatencyHistogram,
    pub(super) lat_manifest_get: LatencyHistogram,
    pub(super) lat_manifest_put: LatencyHistogram,
    pub(super) lat_missing_check: LatencyHistogram,
}

impl DirectCasHttpMetrics {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            blob_gets: AtomicU64::new(0),
            blob_hits: AtomicU64::new(0),
            blob_misses: AtomicU64::new(0),
            blob_puts: AtomicU64::new(0),
            blob_put_dedup_hits: AtomicU64::new(0),
            blob_batch_puts: AtomicU64::new(0),
            blob_batch_fetches: AtomicU64::new(0),
            manifest_gets: AtomicU64::new(0),
            manifest_hits: AtomicU64::new(0),
            manifest_misses: AtomicU64::new(0),
            manifest_puts: AtomicU64::new(0),
            manifest_merges: AtomicU64::new(0),
            missing_checks: AtomicU64::new(0),
            missing_refs_checked: AtomicU64::new(0),
            missing_refs_hit: AtomicU64::new(0),
            missing_refs_miss: AtomicU64::new(0),
            bytes_served: AtomicU64::new(0),
            bytes_ingested: AtomicU64::new(0),
            stored_blobs: AtomicU64::new(0),
            stored_manifests: AtomicU64::new(0),
            stored_bytes: AtomicU64::new(0),
            evictions_total: AtomicU64::new(0),
            evicted_bytes_total: AtomicU64::new(0),
            s3fifo_promotions_total: AtomicU64::new(0),
            s3fifo_ghost_hits_total: AtomicU64::new(0),
            lat_blob_get: LatencyHistogram::new(),
            lat_blob_put: LatencyHistogram::new(),
            lat_manifest_get: LatencyHistogram::new(),
            lat_manifest_put: LatencyHistogram::new(),
            lat_missing_check: LatencyHistogram::new(),
        }
    }

    pub fn snapshot(&self, max_bytes: u64) -> DirectCasMetricsSnapshot {
        let blob_gets = self.blob_gets.load(Ordering::Relaxed);
        let blob_hits = self.blob_hits.load(Ordering::Relaxed);
        let blob_misses = self.blob_misses.load(Ordering::Relaxed);
        let blob_hit_rate = if blob_gets > 0 {
            blob_hits as f64 / blob_gets as f64
        } else {
            0.0
        };
        let manifest_gets = self.manifest_gets.load(Ordering::Relaxed);
        let manifest_hits = self.manifest_hits.load(Ordering::Relaxed);
        let manifest_misses = self.manifest_misses.load(Ordering::Relaxed);
        let manifest_hit_rate = if manifest_gets > 0 {
            manifest_hits as f64 / manifest_gets as f64
        } else {
            0.0
        };
        DirectCasMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            blob_gets,
            blob_hits,
            blob_misses,
            blob_hit_rate,
            blob_puts: self.blob_puts.load(Ordering::Relaxed),
            blob_put_dedup_hits: self.blob_put_dedup_hits.load(Ordering::Relaxed),
            manifest_gets,
            manifest_hits,
            manifest_misses,
            manifest_hit_rate,
            manifest_puts: self.manifest_puts.load(Ordering::Relaxed),
            manifest_merges: self.manifest_merges.load(Ordering::Relaxed),
            missing_checks: self.missing_checks.load(Ordering::Relaxed),
            missing_refs_checked: self.missing_refs_checked.load(Ordering::Relaxed),
            missing_refs_hit: self.missing_refs_hit.load(Ordering::Relaxed),
            missing_refs_miss: self.missing_refs_miss.load(Ordering::Relaxed),
            bytes_served: self.bytes_served.load(Ordering::Relaxed),
            bytes_ingested: self.bytes_ingested.load(Ordering::Relaxed),
            stored_blobs: self.stored_blobs.load(Ordering::Relaxed),
            stored_manifests: self.stored_manifests.load(Ordering::Relaxed),
            stored_bytes: self.stored_bytes.load(Ordering::Relaxed),
            max_bytes,
            evictions_total: self.evictions_total.load(Ordering::Relaxed),
            evicted_bytes_total: self.evicted_bytes_total.load(Ordering::Relaxed),
            s3fifo_promotions_total: self.s3fifo_promotions_total.load(Ordering::Relaxed),
            s3fifo_ghost_hits_total: self.s3fifo_ghost_hits_total.load(Ordering::Relaxed),
            blob_batch_puts: self.blob_batch_puts.load(Ordering::Relaxed),
            blob_batch_fetches: self.blob_batch_fetches.load(Ordering::Relaxed),
            latency_ms: DirectCasLatencySnapshots {
                blob_get: self.lat_blob_get.snapshot(),
                blob_put: self.lat_blob_put.snapshot(),
                manifest_get: self.lat_manifest_get.snapshot(),
                manifest_put: self.lat_manifest_put.snapshot(),
                missing_check: self.lat_missing_check.snapshot(),
            },
        }
    }

    pub fn render_prometheus(&self, max_bytes: u64) -> String {
        let s = self.snapshot(max_bytes);
        let mut out = String::with_capacity(2048);
        out.push_str("# HELP xcloom_cas_requests_total Total direct-CAS API requests handled.\n");
        out.push_str("# TYPE xcloom_cas_requests_total counter\n");
        out.push_str(&format!("xcloom_cas_requests_total {}\n", s.requests_total));

        out.push_str(
            "# HELP xcloom_cas_auth_failures_total Authentication or authorization failures.\n",
        );
        out.push_str("# TYPE xcloom_cas_auth_failures_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_auth_failures_total {}\n",
            s.auth_failures
        ));

        out.push_str("# HELP xcloom_cas_blob_gets_total Total blob GET requests by outcome.\n");
        out.push_str("# TYPE xcloom_cas_blob_gets_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_blob_gets_total{{outcome=\"hit\"}} {}\n",
            s.blob_hits
        ));
        out.push_str(&format!(
            "xcloom_cas_blob_gets_total{{outcome=\"miss\"}} {}\n",
            s.blob_misses
        ));

        out.push_str("# HELP xcloom_cas_blob_hit_ratio Current blob GET hit ratio (0..1).\n");
        out.push_str("# TYPE xcloom_cas_blob_hit_ratio gauge\n");
        out.push_str(&format!(
            "xcloom_cas_blob_hit_ratio {:.6}\n",
            s.blob_hit_rate
        ));

        out.push_str("# HELP xcloom_cas_blob_puts_total Total blob PUT requests.\n");
        out.push_str("# TYPE xcloom_cas_blob_puts_total counter\n");
        out.push_str(&format!("xcloom_cas_blob_puts_total {}\n", s.blob_puts));

        out.push_str(
            "# HELP xcloom_cas_manifest_gets_total Total manifest GET requests by outcome.\n",
        );
        out.push_str("# TYPE xcloom_cas_manifest_gets_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_manifest_gets_total{{outcome=\"hit\"}} {}\n",
            s.manifest_hits
        ));
        out.push_str(&format!(
            "xcloom_cas_manifest_gets_total{{outcome=\"miss\"}} {}\n",
            s.manifest_misses
        ));

        out.push_str(
            "# HELP xcloom_cas_manifest_hit_ratio Current manifest GET hit ratio (0..1).\n",
        );
        out.push_str("# TYPE xcloom_cas_manifest_hit_ratio gauge\n");
        out.push_str(&format!(
            "xcloom_cas_manifest_hit_ratio {:.6}\n",
            s.manifest_hit_rate
        ));

        out.push_str("# HELP xcloom_cas_manifest_puts_total Total manifest PUT requests.\n");
        out.push_str("# TYPE xcloom_cas_manifest_puts_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_manifest_puts_total {}\n",
            s.manifest_puts
        ));

        out.push_str(
            "# HELP xcloom_cas_manifest_merges_total Total additive manifest merge PUTs.\n",
        );
        out.push_str("# TYPE xcloom_cas_manifest_merges_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_manifest_merges_total {}\n",
            s.manifest_merges
        ));

        out.push_str(
            "# HELP xcloom_cas_bytes_served_total Total response bytes served to clients.\n",
        );
        out.push_str("# TYPE xcloom_cas_bytes_served_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_bytes_served_total {}\n",
            s.bytes_served
        ));

        out.push_str("# HELP xcloom_cas_bytes_ingested_total Total blob bytes ingested via PUT.\n");
        out.push_str("# TYPE xcloom_cas_bytes_ingested_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_bytes_ingested_total {}\n",
            s.bytes_ingested
        ));

        out.push_str("# HELP xcloom_cas_stored_blobs Current number of stored blobs.\n");
        out.push_str("# TYPE xcloom_cas_stored_blobs gauge\n");
        out.push_str(&format!("xcloom_cas_stored_blobs {}\n", s.stored_blobs));

        out.push_str("# HELP xcloom_cas_stored_manifests Current number of stored manifests.\n");
        out.push_str("# TYPE xcloom_cas_stored_manifests gauge\n");
        out.push_str(&format!(
            "xcloom_cas_stored_manifests {}\n",
            s.stored_manifests
        ));

        out.push_str("# HELP xcloom_cas_stored_bytes Current total stored blob bytes.\n");
        out.push_str("# TYPE xcloom_cas_stored_bytes gauge\n");
        out.push_str(&format!("xcloom_cas_stored_bytes {}\n", s.stored_bytes));

        out.push_str(
            "# HELP xcloom_cas_max_bytes Configured bounded disk quota in bytes (0 = unbounded).\n",
        );
        out.push_str("# TYPE xcloom_cas_max_bytes gauge\n");
        out.push_str(&format!("xcloom_cas_max_bytes {}\n", s.max_bytes));

        out.push_str("# HELP xcloom_cas_evictions_total Total blobs evicted by S3-FIFO or TTL.\n");
        out.push_str("# TYPE xcloom_cas_evictions_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_evictions_total {}\n",
            s.evictions_total
        ));

        out.push_str("# HELP xcloom_cas_evicted_bytes_total Total bytes reclaimed by eviction.\n");
        out.push_str("# TYPE xcloom_cas_evicted_bytes_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_evicted_bytes_total {}\n",
            s.evicted_bytes_total
        ));

        out.push_str(
            "# HELP xcloom_cas_s3fifo_promotions_total Blobs promoted from S3-FIFO small queue to main queue.\n",
        );
        out.push_str("# TYPE xcloom_cas_s3fifo_promotions_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_s3fifo_promotions_total {}\n",
            s.s3fifo_promotions_total
        ));

        out.push_str(
            "# HELP xcloom_cas_s3fifo_ghost_hits_total Blobs re-admitted directly to S3-FIFO main queue via ghost queue.\n",
        );
        out.push_str("# TYPE xcloom_cas_s3fifo_ghost_hits_total counter\n");
        out.push_str(&format!(
            "xcloom_cas_s3fifo_ghost_hits_total {}\n",
            s.s3fifo_ghost_hits_total
        ));

        out.push_str(
            "# HELP xcloom_cas_request_duration_ms Request latency histogram in milliseconds.\n",
        );
        out.push_str("# TYPE xcloom_cas_request_duration_ms histogram\n");
        self.lat_blob_get
            .write_prometheus(&mut out, "xcloom_cas_request_duration_ms", "blob_get");
        self.lat_blob_put
            .write_prometheus(&mut out, "xcloom_cas_request_duration_ms", "blob_put");
        self.lat_manifest_get.write_prometheus(
            &mut out,
            "xcloom_cas_request_duration_ms",
            "manifest_get",
        );
        self.lat_manifest_put.write_prometheus(
            &mut out,
            "xcloom_cas_request_duration_ms",
            "manifest_put",
        );
        self.lat_missing_check.write_prometheus(
            &mut out,
            "xcloom_cas_request_duration_ms",
            "missing_check",
        );

        out
    }
}

impl Default for DirectCasHttpMetrics {
    fn default() -> Self {
        Self::new()
    }
}
