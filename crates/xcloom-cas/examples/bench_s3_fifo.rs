//! Release benchmark comparing XCLoom's production S3-FIFO index (`xcloom_cas::S3FifoIndex`)
//! against a textbook O(1) doubly-linked-index LRU baseline across CI cache workloads.
//!
//! Run:
//!   cargo run --release -p xcloom-cas --example bench_s3_fifo
//!   cargo run --release -p xcloom-cas --example bench_s3_fifo -- --json

use serde::Serialize;
use std::collections::HashMap;
use std::env;
use std::time::Instant;
use xcloom_cas::S3FifoIndex;

const NAMESPACE: &str = "default";
const BUCKET: &str = "clang";
const OBJ_SIZE_BYTES: u64 = 4096;
const UNIVERSE_OBJECTS: usize = 20_000;
const HOT_SET_OBJECTS: usize = 500;
const BASE_UNIX_SECS: u64 = 1_700_000_000;
const SEVEN_DAYS_SECS: u64 = 7 * 86_400;

// ---------------------------------------------------------------------------
// Deterministic SplitMix64 PRNG & Exact Zipfian (s = 1.0) Sampler
// ---------------------------------------------------------------------------

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        // 53 bits of precision in [0.0, 1.0)
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

struct ZipfSampler {
    cdf: Vec<f64>,
}

impl ZipfSampler {
    fn new(n: usize, s: f64) -> Self {
        let mut cdf = Vec::with_capacity(n);
        let mut sum = 0.0f64;
        for rank in 1..=n {
            sum += 1.0 / (rank as f64).powf(s);
            cdf.push(sum);
        }
        for c in &mut cdf {
            *c /= sum;
        }
        if let Some(last) = cdf.last_mut() {
            *last = 1.0;
        }
        Self { cdf }
    }

    fn sample(&self, rng: &mut SplitMix64) -> usize {
        let u = rng.next_f64();
        let idx = self.cdf.partition_point(|&c| c < u);
        idx.min(self.cdf.len() - 1)
    }
}

// ---------------------------------------------------------------------------
// O(1) Doubly-Linked-Index LRU Baseline (Zero Extra Dependencies)
// ---------------------------------------------------------------------------

struct LruNode {
    key: String,
    size_bytes: u64,
    prev: Option<usize>,
    next: Option<usize>,
}

struct LruIndex {
    max_bytes: u64,
    total_bytes: u64,
    map: HashMap<String, usize>,
    nodes: Vec<Option<LruNode>>,
    free: Vec<usize>,
    head: Option<usize>, // MRU
    tail: Option<usize>, // LRU
}

impl LruIndex {
    fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            total_bytes: 0,
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn contains(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn get(&mut self, key: &str) -> bool {
        let Some(&idx) = self.map.get(key) else {
            return false;
        };
        self.move_to_front(idx);
        true
    }

    fn put(&mut self, key: &str, size_bytes: u64) {
        if let Some(&idx) = self.map.get(key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                let old_size = node.size_bytes;
                node.size_bytes = size_bytes;
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(old_size)
                    .saturating_add(size_bytes);
            }
            self.move_to_front(idx);
            self.evict_over_quota(Some(idx));
            return;
        }

        let idx = self.alloc_node(LruNode {
            key: key.to_string(),
            size_bytes,
            prev: None,
            next: None,
        });
        self.push_front(idx);
        self.map.insert(key.to_string(), idx);
        self.total_bytes = self.total_bytes.saturating_add(size_bytes);
        self.evict_over_quota(Some(idx));
    }

    fn alloc_node(&mut self, node: LruNode) -> usize {
        if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            if let Some(hnode) = self.nodes[h].as_mut() {
                hnode.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_ref().unwrap();
            (node.prev, node.next)
        };
        match prev {
            Some(p) => {
                if let Some(pnode) = self.nodes[p].as_mut() {
                    pnode.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(n) => {
                if let Some(nnode) = self.nodes[n].as_mut() {
                    nnode.prev = prev;
                }
            }
            None => self.tail = prev,
        }
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = None;
        }
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_front(idx);
    }

    fn evict_over_quota(&mut self, protect_idx: Option<usize>) {
        if self.max_bytes == 0 {
            return;
        }
        while self.total_bytes > self.max_bytes {
            let Some(victim_idx) = self.tail else {
                break;
            };
            if protect_idx == Some(victim_idx) {
                break;
            }
            self.detach(victim_idx);
            if let Some(node) = self.nodes[victim_idx].take() {
                self.map.remove(&node.key);
                self.total_bytes = self.total_bytes.saturating_sub(node.size_bytes);
                self.free.push(victim_idx);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Percentile Helper & Report Types
// ---------------------------------------------------------------------------

fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let rank = ((pct / 100.0) * (sorted_ns.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted_ns.len() - 1);
    sorted_ns[idx] as f64 / 1000.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[derive(Debug, Serialize)]
struct WorkloadComparisonResult {
    id: String,
    name: String,
    universe_objects: usize,
    capacity_objects: usize,
    capacity_pct: f64,
    total_requests: usize,
    hot_set_objects: usize,
    s3_fifo_hit_rate_pct: f64,
    lru_hit_rate_pct: f64,
    delta_hit_rate_pct: f64,
    s3_fifo_trunk_hit_rate_pct: f64,
    lru_trunk_hit_rate_pct: f64,
    s3_fifo_hot_survival_pct: f64,
    lru_hot_survival_pct: f64,
    s3_fifo_ghost_hits: u64,
    s3_fifo_promotions: u64,
    s3_fifo_evictions: u64,
    s3_fifo_ops_per_sec: f64,
    lru_ops_per_sec: f64,
    s3_fifo_p50_us: f64,
    s3_fifo_p95_us: f64,
    s3_fifo_p99_us: f64,
    s3_fifo_final_entries: usize,
    s3_fifo_final_ghost_entries: usize,
}

#[derive(Debug, Serialize)]
struct Throughput100kTtlResult {
    id: String,
    name: String,
    cached_entries: usize,
    ttl_secs: u64,
    measured_ops: usize,
    gets: usize,
    puts: usize,
    hits: usize,
    misses: usize,
    evictions: u64,
    promotions: u64,
    ghost_hits: u64,
    elapsed_ms: f64,
    ops_per_sec: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    get_p50_us: f64,
    get_p95_us: f64,
    get_p99_us: f64,
    put_p50_us: f64,
    put_p95_us: f64,
    put_p99_us: f64,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    benchmark: String,
    workloads: Vec<WorkloadComparisonResult>,
    throughput_100k_ttl_7d: Throughput100kTtlResult,
}

// ---------------------------------------------------------------------------
// Workload Trace Builders & Runners
// ---------------------------------------------------------------------------

struct TraceData {
    keys: Vec<String>,
    /// Sequence of `(key_index, is_trunk)`.
    requests: Vec<(usize, bool)>,
}

fn build_mixed_scan_trace(
    universe: usize,
    phases: usize,
    trunk_per_phase: usize,
    scan_per_phase: usize,
    seed: u64,
) -> TraceData {
    let total_scans = phases * scan_per_phase;
    let mut keys = Vec::with_capacity(universe + total_scans);
    for i in 0..universe {
        keys.push(format!("trunk-{i:06}"));
    }
    for i in 0..total_scans {
        keys.push(format!("scan-{i:06}"));
    }

    let zipf = ZipfSampler::new(universe, 1.0);
    let mut rng = SplitMix64::new(seed);
    let mut requests = Vec::with_capacity(phases * (trunk_per_phase + scan_per_phase));
    let mut scan_idx = 0usize;

    for _ in 0..phases {
        for _ in 0..trunk_per_phase {
            let k = zipf.sample(&mut rng);
            requests.push((k, true));
        }
        for _ in 0..scan_per_phase {
            let k = universe + scan_idx;
            scan_idx += 1;
            requests.push((k, false));
        }
    }

    TraceData { keys, requests }
}

fn run_comparison_workload(
    id: &str,
    name: &str,
    capacity_pct: f64,
    trace: &TraceData,
) -> WorkloadComparisonResult {
    let capacity_objects = ((UNIVERSE_OBJECTS as f64) * (capacity_pct / 100.0)).round() as usize;
    let max_bytes = (capacity_objects as u64) * OBJ_SIZE_BYTES;
    let total_requests = trace.requests.len();
    let total_trunk = trace.requests.iter().filter(|(_, is_t)| *is_t).count();

    // --- Run 1: Production S3-FIFO ---
    let mut s3 = S3FifoIndex::new(max_bytes, 0);
    let mut s3_hits = 0usize;
    let mut s3_trunk_hits = 0usize;
    let mut s3_ghost_hits = 0u64;
    let mut s3_promotions = 0u64;
    let mut s3_evictions = 0u64;
    let mut s3_latencies_ns = Vec::with_capacity(total_requests);

    let s3_start = Instant::now();
    for (step, &(key_idx, is_trunk)) in trace.requests.iter().enumerate() {
        let key = &trace.keys[key_idx];
        let now_unix = BASE_UNIX_SECS + (step as u64 / 1000);
        let op_t0 = Instant::now();
        if s3.get(NAMESPACE, BUCKET, key, now_unix) {
            s3_hits += 1;
            if is_trunk {
                s3_trunk_hits += 1;
            }
        } else {
            let res = s3.put(NAMESPACE, BUCKET, key, OBJ_SIZE_BYTES, now_unix);
            if res.ghost_hit {
                s3_ghost_hits += 1;
            }
            s3_promotions += res.promotions;
            s3_evictions += res.evicted_count as u64;
        }
        s3_latencies_ns.push(op_t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
    }
    let s3_elapsed = s3_start.elapsed();
    let s3_stats = s3.stats();
    assert!(
        s3_stats.total_bytes <= max_bytes,
        "S3-FIFO exceeded max_bytes: {} > {}",
        s3_stats.total_bytes,
        max_bytes
    );

    let s3_hot_surviving = (0..HOT_SET_OBJECTS)
        .filter(|&i| s3.contains(NAMESPACE, BUCKET, &trace.keys[i]))
        .count();

    s3_latencies_ns.sort_unstable();
    let s3_p50_us = percentile_us(&s3_latencies_ns, 50.0);
    let s3_p95_us = percentile_us(&s3_latencies_ns, 95.0);
    let s3_p99_us = percentile_us(&s3_latencies_ns, 99.0);

    // --- Run 2: O(1) LRU Baseline ---
    let mut lru = LruIndex::new(max_bytes);
    let mut lru_hits = 0usize;
    let mut lru_trunk_hits = 0usize;

    let lru_start = Instant::now();
    for &(key_idx, is_trunk) in &trace.requests {
        let key = &trace.keys[key_idx];
        if lru.get(key) {
            lru_hits += 1;
            if is_trunk {
                lru_trunk_hits += 1;
            }
        } else {
            lru.put(key, OBJ_SIZE_BYTES);
        }
    }
    let lru_elapsed = lru_start.elapsed();
    assert!(
        lru.total_bytes <= max_bytes,
        "LRU exceeded max_bytes: {} > {}",
        lru.total_bytes,
        max_bytes
    );

    let lru_hot_surviving = (0..HOT_SET_OBJECTS)
        .filter(|&i| lru.contains(&trace.keys[i]))
        .count();

    let s3_hit_rate = 100.0 * (s3_hits as f64) / (total_requests as f64);
    let lru_hit_rate = 100.0 * (lru_hits as f64) / (total_requests as f64);
    let s3_trunk_rate = 100.0 * (s3_trunk_hits as f64) / (total_trunk.max(1) as f64);
    let lru_trunk_rate = 100.0 * (lru_trunk_hits as f64) / (total_trunk.max(1) as f64);
    let s3_hot_surv = 100.0 * (s3_hot_surviving as f64) / (HOT_SET_OBJECTS as f64);
    let lru_hot_surv = 100.0 * (lru_hot_surviving as f64) / (HOT_SET_OBJECTS as f64);

    WorkloadComparisonResult {
        id: id.to_string(),
        name: name.to_string(),
        universe_objects: UNIVERSE_OBJECTS,
        capacity_objects,
        capacity_pct,
        total_requests,
        hot_set_objects: HOT_SET_OBJECTS,
        s3_fifo_hit_rate_pct: round2(s3_hit_rate),
        lru_hit_rate_pct: round2(lru_hit_rate),
        delta_hit_rate_pct: round2(s3_hit_rate - lru_hit_rate),
        s3_fifo_trunk_hit_rate_pct: round2(s3_trunk_rate),
        lru_trunk_hit_rate_pct: round2(lru_trunk_rate),
        s3_fifo_hot_survival_pct: round2(s3_hot_surv),
        lru_hot_survival_pct: round2(lru_hot_surv),
        s3_fifo_ghost_hits: s3_ghost_hits,
        s3_fifo_promotions: s3_promotions,
        s3_fifo_evictions: s3_evictions,
        s3_fifo_ops_per_sec: round2((total_requests as f64) / s3_elapsed.as_secs_f64()),
        lru_ops_per_sec: round2((total_requests as f64) / lru_elapsed.as_secs_f64()),
        s3_fifo_p50_us: round3(s3_p50_us),
        s3_fifo_p95_us: round3(s3_p95_us),
        s3_fifo_p99_us: round3(s3_p99_us),
        s3_fifo_final_entries: s3_stats.entries,
        s3_fifo_final_ghost_entries: s3_stats.ghost_entries,
    }
}

fn run_workload_c_100k_ttl() -> Throughput100kTtlResult {
    const CACHED_ENTRIES: usize = 100_000;
    const MEASURED_OPS: usize = 50_000;

    let max_bytes = (CACHED_ENTRIES as u64) * OBJ_SIZE_BYTES;
    let mut s3 = S3FifoIndex::new(max_bytes, SEVEN_DAYS_SECS);

    // Pre-populate 100,000 cached objects and warm top 10,000 so both small & main queues are populated.
    let mut keys = Vec::with_capacity(CACHED_ENTRIES + MEASURED_OPS);
    for i in 0..CACHED_ENTRIES {
        let k = format!("cached-{i:06}");
        s3.put(NAMESPACE, BUCKET, &k, OBJ_SIZE_BYTES, BASE_UNIX_SECS);
        keys.push(k);
    }
    for key in keys.iter().take(10_000) {
        let _ = s3.get(NAMESPACE, BUCKET, key, BASE_UNIX_SECS);
    }
    assert_eq!(s3.stats().entries, CACHED_ENTRIES);

    // Pre-generate 50,000 mixed GET (50%) + PUT (50%) ops triggering evictions at the 100k cap.
    let zipf = ZipfSampler::new(CACHED_ENTRIES, 1.0);
    let mut rng = SplitMix64::new(0x5333_F1F0_0000_000C);
    let mut ops: Vec<(bool, usize)> = Vec::with_capacity(MEASURED_OPS);
    let mut next_new_id = CACHED_ENTRIES;
    for i in 0..MEASURED_OPS {
        if i % 2 == 0 {
            let k_idx = zipf.sample(&mut rng);
            ops.push((false, k_idx)); // GET
        } else {
            let k = format!("new-{next_new_id:06}");
            keys.push(k);
            ops.push((true, next_new_id)); // PUT
            next_new_id += 1;
        }
    }

    let mut all_ns = Vec::with_capacity(MEASURED_OPS);
    let mut get_ns = Vec::with_capacity(MEASURED_OPS / 2);
    let mut put_ns = Vec::with_capacity(MEASURED_OPS / 2);
    let mut gets = 0usize;
    let mut puts = 0usize;
    let mut hits = 0usize;
    let mut misses = 0usize;
    let mut evictions = 0u64;
    let mut promotions = 0u64;
    let mut ghost_hits = 0u64;

    // Advance simulated clock by +1s every 1,000 ops (50s total), triggering 1 real 30s TTL sweep
    // over 100,000 entries while keeping the remaining 24,999 PUTs amortized O(1).
    let t_start = Instant::now();
    for (step, &(is_put, key_idx)) in ops.iter().enumerate() {
        let key = &keys[key_idx];
        let now_unix = BASE_UNIX_SECS + 1 + (step as u64 / 1000);
        let op_t0 = Instant::now();
        if is_put {
            puts += 1;
            let res = s3.put(NAMESPACE, BUCKET, key, OBJ_SIZE_BYTES, now_unix);
            evictions += res.evicted_count as u64;
            promotions += res.promotions;
            if res.ghost_hit {
                ghost_hits += 1;
            }
            let ns = op_t0.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            put_ns.push(ns);
            all_ns.push(ns);
        } else {
            gets += 1;
            if s3.get(NAMESPACE, BUCKET, key, now_unix) {
                hits += 1;
            } else {
                misses += 1;
            }
            let ns = op_t0.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            get_ns.push(ns);
            all_ns.push(ns);
        }
    }
    let elapsed = t_start.elapsed();
    let final_stats = s3.stats();
    assert_eq!(final_stats.entries, CACHED_ENTRIES);
    assert!(final_stats.total_bytes <= max_bytes);

    all_ns.sort_unstable();
    get_ns.sort_unstable();
    put_ns.sort_unstable();

    Throughput100kTtlResult {
        id: "workload_c_100k_ttl_7d".to_string(),
        name: "100k cached entries + 7d TTL (50k mixed PUT/GET)".to_string(),
        cached_entries: CACHED_ENTRIES,
        ttl_secs: SEVEN_DAYS_SECS,
        measured_ops: MEASURED_OPS,
        gets,
        puts,
        hits,
        misses,
        evictions,
        promotions,
        ghost_hits,
        elapsed_ms: round3(elapsed.as_secs_f64() * 1000.0),
        ops_per_sec: round2((MEASURED_OPS as f64) / elapsed.as_secs_f64()),
        p50_us: round3(percentile_us(&all_ns, 50.0)),
        p95_us: round3(percentile_us(&all_ns, 95.0)),
        p99_us: round3(percentile_us(&all_ns, 99.0)),
        get_p50_us: round3(percentile_us(&get_ns, 50.0)),
        get_p95_us: round3(percentile_us(&get_ns, 95.0)),
        get_p99_us: round3(percentile_us(&get_ns, 99.0)),
        put_p50_us: round3(percentile_us(&put_ns, 50.0)),
        put_p95_us: round3(percentile_us(&put_ns, 95.0)),
        put_p99_us: round3(percentile_us(&put_ns, 99.0)),
    }
}

fn print_human_table(report: &BenchReport) {
    println!("XCLoom Production S3-FIFO vs O(1) LRU Benchmark");
    println!("================================================");
    println!(
        "{:<42} {:>7} {:>7} {:>8} {:>9} {:>9} {:>10} {:>10} {:>8} {:>8}",
        "Workload",
        "S3 Hit%",
        "LRU%",
        "Delta",
        "S3 Hot%",
        "LRU Hot%",
        "Ghosts",
        "Promotes",
        "p50(us)",
        "p99(us)"
    );
    println!("{}", "-".repeat(126));
    for w in &report.workloads {
        println!(
            "{:<42} {:>6.2}% {:>6.2}% {:>+7.2}% {:>8.2}% {:>8.2}% {:>10} {:>10} {:>8.3} {:>8.3}",
            w.name,
            w.s3_fifo_hit_rate_pct,
            w.lru_hit_rate_pct,
            w.delta_hit_rate_pct,
            w.s3_fifo_hot_survival_pct,
            w.lru_hot_survival_pct,
            w.s3_fifo_ghost_hits,
            w.s3_fifo_promotions,
            w.s3_fifo_p50_us,
            w.s3_fifo_p99_us
        );
    }

    let c = &report.throughput_100k_ttl_7d;
    println!();
    println!(
        "Workload C — {} (entries={}, ttl={}s, ops={})",
        c.name, c.cached_entries, c.ttl_secs, c.measured_ops
    );
    println!(
        "  Total: {:.2} ops/sec ({:.2} ms) | p50={:.3} us | p95={:.3} us | p99={:.3} us",
        c.ops_per_sec, c.elapsed_ms, c.p50_us, c.p95_us, c.p99_us
    );
    println!(
        "  GET:   p50={:.3} us | p95={:.3} us | p99={:.3} us ({} hits / {} misses)",
        c.get_p50_us, c.get_p95_us, c.get_p99_us, c.hits, c.misses
    );
    println!(
        "  PUT:   p50={:.3} us | p95={:.3} us | p99={:.3} us ({} evictions, {} promotions, {} ghost hits)",
        c.put_p50_us, c.put_p95_us, c.put_p99_us, c.evictions, c.promotions, c.ghost_hits
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut json_mode = false;
    for arg in &args {
        match arg.as_str() {
            "--json" => json_mode = true,
            "-h" | "--help" => {
                println!("Usage: bench_s3_fifo [--json]");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    // Workload A: 20,000-object Zipf(1.0) universe, 200,000 total accesses:
    // 10 phases x (16,000 Zipfian trunk + 4,000 one-shot fork-PR cold scan) = 80% trunk / 20% scan.
    let trace_a =
        build_mixed_scan_trace(UNIVERSE_OBJECTS, 10, 16_000, 4_000, 0x5333_F1F0_0000_000A);

    // Workload B: 20,000-object Zipf(1.0) universe, 100,000 total accesses:
    // 20 phases x (2,500 Zipfian trunk + 2,500 one-shot scan burst) = 50% trunk / 50% scan storm.
    let trace_b = build_mixed_scan_trace(UNIVERSE_OBJECTS, 20, 2_500, 2_500, 0x5333_F1F0_0000_000B);

    let workloads = vec![
        run_comparison_workload(
            "workload_a_cap_5pct",
            "A: Zipf(1.0)+20% 4k PR scans (5% cap)",
            5.0,
            &trace_a,
        ),
        run_comparison_workload(
            "workload_a_cap_10pct",
            "A: Zipf(1.0)+20% 4k PR scans (10% cap)",
            10.0,
            &trace_a,
        ),
        run_comparison_workload(
            "workload_a_cap_20pct",
            "A: Zipf(1.0)+20% 4k PR scans (20% cap)",
            20.0,
            &trace_a,
        ),
        run_comparison_workload(
            "workload_b_scan_storm_10pct",
            "B: 50% one-hit scan storm (10% cap)",
            10.0,
            &trace_b,
        ),
    ];

    let throughput_100k_ttl_7d = run_workload_c_100k_ttl();

    let report = BenchReport {
        benchmark: "xcloom-cas-s3-fifo".to_string(),
        workloads,
        throughput_100k_ttl_7d,
    };

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize benchmark report")
        );
    } else {
        print_human_table(&report);
    }
}
