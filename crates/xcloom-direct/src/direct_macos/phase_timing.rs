//! Pure, zero-I/O wall-clock attribution for overlapping direct-engine build phases.
//!
//! Phase 2 (`compile_full_spm_graph_direct`) runs SwiftPM compilation, host macros, overlapped
//! Xcode `PreCompile`/`PostCompile` scripts, asset compilation, and Xcode Swift/C compilation
//! concurrently inside one thread scope. Summing raw per-thread durations double-counts
//! overlapped work and can exceed wall time, while attributing only a subset leaves large gaps
//! unattributed.
//!
//! [`attribute_overlapped_wall_ms`] sweeps the union of active `(start_us, end_us, bucket)`
//! intervals within `[0, wall_us]`, splits each simultaneously active sub-interval evenly across
//! the distinct active buckets, and rounds to integer milliseconds using largest-remainder
//! allocation bounded by `wall_ms`. This guarantees:
//! - `spm_ms + scripts_ms + assets_ms + compile_ms <= wall_ms` always.
//! - Duplicate concurrent spans within the same bucket (e.g. 40 parallel SPM targets) count as
//!   one active bucket rather than drowning out a concurrent bucket.
//! - Sequential non-overlapping spans receive their exact wall-clock durations.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(super) enum PhaseBucket {
    Spm = 0,
    Scripts = 1,
    Assets = 2,
    Compile = 3,
}

impl PhaseBucket {
    const COUNT: usize = 4;
}

// Exact integer twelfth-microseconds (`LCM(1, 2, 3, 4) = 12`): splitting `dt` across
// `active_buckets in 1..=PhaseBucket::COUNT` is exact with zero floating-point rounding drift.
const TWELVE: u128 = 12;
const TWELVE_PER_MS: u128 = TWELVE * 1000;

const _: () = {
    assert!(PhaseBucket::COUNT >= 1);
    let mut k = 1usize;
    while k <= PhaseBucket::COUNT {
        assert!(TWELVE.is_multiple_of(k as u128));
        k += 1;
    }
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WallInterval {
    pub(super) start_us: u64,
    pub(super) end_us: u64,
    pub(super) bucket: PhaseBucket,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct OverlappedPhaseMs {
    pub(super) spm_ms: u64,
    pub(super) scripts_ms: u64,
    pub(super) assets_ms: u64,
    pub(super) compile_ms: u64,
}

#[cfg(test)]
impl OverlappedPhaseMs {
    pub(super) fn total_ms(self) -> u64 {
        self.spm_ms
            .saturating_add(self.scripts_ms)
            .saturating_add(self.assets_ms)
            .saturating_add(self.compile_ms)
    }
}

/// Attribute `[0, wall_us]` (corresponding to `wall_ms`) across the four concurrent Phase-2
/// buckets without double-counting overlapped intervals.
pub(super) fn attribute_overlapped_wall_ms(
    wall_ms: u64,
    wall_us: u64,
    intervals: &[WallInterval],
) -> OverlappedPhaseMs {
    if wall_ms == 0 || wall_us == 0 || intervals.is_empty() {
        return OverlappedPhaseMs::default();
    }

    // Clamp every interval into `[0, wall_us]` and collect unique sweep boundaries.
    let mut clamped: Vec<WallInterval> = Vec::with_capacity(intervals.len());
    let mut points: Vec<u64> = Vec::with_capacity(intervals.len() * 2);
    for &iv in intervals {
        let s = iv.start_us.min(wall_us);
        let e = iv.end_us.min(wall_us);
        if s < e {
            clamped.push(WallInterval {
                start_us: s,
                end_us: e,
                bucket: iv.bucket,
            });
            points.push(s);
            points.push(e);
        }
    }
    if clamped.is_empty() {
        return OverlappedPhaseMs::default();
    }
    points.sort_unstable();
    points.dedup();

    // Sweep elementary intervals `[points[i], points[i + 1])`.
    // Use per-bucket event deltas so the sweep is O((N + P) log N) rather than O(N * P).
    let mut events: Vec<(u64, usize, i32)> = Vec::with_capacity(clamped.len() * 2);
    for iv in &clamped {
        let b = iv.bucket as usize;
        events.push((iv.start_us, b, 1));
        events.push((iv.end_us, b, -1));
    }
    events.sort_unstable_by_key(|&(t, _, _)| t);

    let mut active_counts = [0i32; PhaseBucket::COUNT];
    let mut bucket_twelfths = [0u128; PhaseBucket::COUNT];
    let mut covered_us = 0u64;
    let mut ev_idx = 0usize;

    for win in points.windows(2) {
        let t0 = win[0];
        let t1 = win[1];
        while ev_idx < events.len() && events[ev_idx].0 <= t0 {
            let (_, b, delta) = events[ev_idx];
            active_counts[b] += delta;
            ev_idx += 1;
        }
        let active_buckets = active_counts.iter().filter(|&&c| c > 0).count();
        if active_buckets == 0 {
            continue;
        }
        let dt = t1 - t0;
        covered_us = covered_us.saturating_add(dt);
        let share_twelfths = (dt as u128) * (TWELVE / active_buckets as u128);
        for b in 0..PhaseBucket::COUNT {
            if active_counts[b] > 0 {
                bucket_twelfths[b] = bucket_twelfths[b].saturating_add(share_twelfths);
            }
        }
    }

    // Largest-remainder rounding from twelfth-microseconds to integer milliseconds, capped at `wall_ms`.
    let target_ms = ((covered_us as u128 + 500) / 1000).min(wall_ms as u128) as u64;
    let mut floors = [0u64; PhaseBucket::COUNT];
    let mut rems = [(0usize, 0u128); PhaseBucket::COUNT];
    let mut floor_sum = 0u64;
    for b in 0..PhaseBucket::COUNT {
        let fl = (bucket_twelfths[b] / TWELVE_PER_MS) as u64;
        let rem = bucket_twelfths[b] % TWELVE_PER_MS;
        floors[b] = fl;
        floor_sum = floor_sum.saturating_add(fl);
        rems[b] = (b, rem);
    }

    if floor_sum > target_ms {
        // Guard when a caller passes `wall_ms < wall_us / 1000`: trim smallest remainders.
        rems.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)));
        let mut excess = floor_sum - target_ms;
        for &(b, _) in &rems {
            if excess == 0 {
                break;
            }
            let take = floors[b].min(excess);
            floors[b] -= take;
            excess -= take;
        }
    } else if floor_sum < target_ms {
        rems.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut rem_slots = (target_ms - floor_sum) as usize;
        for &(b, rem) in &rems {
            if rem_slots == 0 || (rem == 0 && bucket_twelfths[b] == 0) {
                break;
            }
            floors[b] += 1;
            rem_slots -= 1;
        }
    }

    OverlappedPhaseMs {
        spm_ms: floors[PhaseBucket::Spm as usize],
        scripts_ms: floors[PhaseBucket::Scripts as usize],
        assets_ms: floors[PhaseBucket::Assets as usize],
        compile_ms: floors[PhaseBucket::Compile as usize],
    }
}

#[cfg(test)]
#[path = "phase_timing_tests.rs"]
mod tests;
