use std::sync::{Condvar, Mutex};

/// Global 4-tier priority CPU-core permit pool bounding concurrent `swift-frontend`, `swiftc`,
/// and `clang` subprocesses to `effective_jobs()`:
/// - Tier 0 (`EmitModule` & critical-path app compile): unblocks downstream Swift DAG immediately.
/// - Tier 1 (Heavy Swift `>= 40`-file batches & `.appex` targets): runs critical-path modules first.
/// - Tier 2 (Medium/small Swift batches): runs ahead of C batches.
/// - Tier 3 (C/C++/Asm batches): fills every spare core without ever delaying Swift DAG work.
pub(super) struct CoreBudget {
    pub(super) total: usize,
    // (available_p_slots, desired_min_slots_per_tier, available_e_bonus_slots)
    pub(super) state: Mutex<(usize, [usize; 4], usize)>,
    pub(super) cv: Condvar,
}

pub(super) struct CorePermit<'a> {
    pub(super) budget: &'a CoreBudget,
    pub(super) slots: usize,
    pub(super) from_e_bonus: bool,
}

impl<'a> Drop for CorePermit<'a> {
    fn drop(&mut self) {
        let mut guard = self.budget.state.lock().unwrap();
        if self.from_e_bonus {
            guard.2 += self.slots;
        } else {
            guard.0 += self.slots;
        }
        self.budget.cv.notify_all();
    }
}

impl CoreBudget {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn new(total: usize) -> Self {
        Self::new_with_e_bonus(total, 0)
    }

    pub(super) fn new_with_e_bonus(p_total: usize, e_bonus: usize) -> Self {
        let t = p_total.max(1);
        Self {
            total: t,
            state: Mutex::new((t, [0; 4], e_bonus)),
            cv: Condvar::new(),
        }
    }

    pub(super) fn acquire_tier(&self, tier: usize, want: usize) -> CorePermit<'_> {
        let need = want.clamp(1, self.total);
        self.acquire_tier_up_to(tier, need, need)
    }

    pub(super) fn acquire_tier_up_to(
        &self,
        tier: usize,
        min_slots: usize,
        max_slots: usize,
    ) -> CorePermit<'_> {
        let tier = tier.min(3);
        let min_s = min_slots.clamp(1, self.total);
        let max_s = max_slots.clamp(min_s, self.total);
        let mut guard = self.state.lock().unwrap();
        guard.1[tier] += min_s;
        loop {
            let higher_needed: usize = guard.1[..tier].iter().sum();
            let usable = guard.0.saturating_sub(higher_needed);
            if usable >= min_s {
                let take = usable.min(max_s);
                guard.1[tier] -= min_s;
                guard.0 -= take;
                return CorePermit {
                    budget: self,
                    slots: take,
                    from_e_bonus: false,
                };
            }
            guard = self.cv.wait(guard).unwrap();
        }
    }

    /// Acquire a single slot for C/C++/Assembly compilation: immediately uses spare E-core bonus
    /// slots (running C libraries in parallel from `t=0` without competing with Swift P-cores!),
    /// and spills into idle P-core slots whenever Swift tiers have free headroom.
    pub(super) fn acquire_c_slot(&self) -> CorePermit<'_> {
        let mut guard = self.state.lock().unwrap();
        guard.1[3] += 1;
        loop {
            if guard.2 >= 1 {
                guard.1[3] -= 1;
                guard.2 -= 1;
                return CorePermit {
                    budget: self,
                    slots: 1,
                    from_e_bonus: true,
                };
            }
            let higher_needed: usize = guard.1[..3].iter().sum();
            let usable = guard.0.saturating_sub(higher_needed);
            if usable >= 1 {
                guard.1[3] -= 1;
                guard.0 -= 1;
                return CorePermit {
                    budget: self,
                    slots: 1,
                    from_e_bonus: false,
                };
            }
            guard = self.cv.wait(guard).unwrap();
        }
    }

    pub(super) fn acquire_high(&self, want: usize) -> CorePermit<'_> {
        self.acquire_tier(0, want)
    }

    pub(super) fn acquire_medium_up_to(
        &self,
        min_slots: usize,
        max_slots: usize,
    ) -> CorePermit<'_> {
        self.acquire_tier_up_to(1, min_slots, max_slots)
    }

    pub(super) fn acquire_low_up_to(&self, min_slots: usize, max_slots: usize) -> CorePermit<'_> {
        self.acquire_tier_up_to(3, min_slots, max_slots)
    }
}

/// Size-aware LPT (Longest Processing Time first) batch packer for direct `swift-frontend -c`:
/// - For small/medium modules (`n < 120`), large files (`>= 20 KiB`, plus top 16/4 files) launch
///   solo on their own core at `t=0`, and remaining files pack into byte-capped 2–8 file batches.
/// - For large monolithic modules (`n >= 120`, e.g. 500–1,200 Swift files), cap total frontend
///   invocations by packing files into balanced LPT byte-bins (`~24` files/batch, matching Apple
///   `swift-driver`) so Clang importer and whole-module AST parsing run once per core wave rather
///   than 150–200 times.
pub(super) fn pack_lpt_swift_batches(file_sizes: &[(usize, u64)]) -> Vec<Vec<usize>> {
    let n = file_sizes.len();
    if n == 0 {
        return Vec::new();
    }
    let mut sorted: Vec<(usize, u64)> = file_sizes.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    if n >= 16 {
        // Pack medium and large modules (`n >= 16`) into balanced LPT byte-bins so each
        // `swift-frontend -c` invocation amortizes whole-module AST parsing and SwiftUI/UIKit
        // SDK module imports across ~6–8 files (medium) or ~24–48 files (monolithic) instead of
        // spawning 20–24 separate frontend processes per 40–76 file target. Because LPT assigns the
        // largest files first into the lightest bin, giant outlier files naturally stay isolated.
        let workers = super::toolchain::perf_core_jobs().max(8);
        let total_bytes: u64 = sorted.iter().map(|(_, sz)| *sz).sum();
        let num_bins = if n >= 120 {
            n.div_ceil(48).max(workers).min(n)
        } else if total_bytes >= 1_500_000 {
            n.div_ceil(6).clamp(6, workers.min(12)).min(n)
        } else {
            n.div_ceil(7).clamp(3, workers.min(10)).min(n)
        };
        let mut bins: Vec<(u64, Vec<usize>)> = (0..num_bins).map(|_| (0u64, Vec::new())).collect();
        for &(idx, sz) in &sorted {
            let best = bins
                .iter()
                .enumerate()
                .min_by_key(|(_, (bytes, items))| (*bytes, items.len()))
                .map(|(i, _)| i)
                .unwrap_or(0);
            bins[best].0 = bins[best].0.saturating_add(sz.max(512));
            bins[best].1.push(idx);
        }
        // Launch heaviest bins first so tail latency stays minimized.
        bins.sort_by_key(|a| std::cmp::Reverse(a.0));
        return bins
            .into_iter()
            .filter_map(|(_, b)| (!b.is_empty()).then_some(b))
            .collect();
    }

    let large_count = sorted.iter().take_while(|(_, sz)| *sz >= 20_480).count();
    let solo_count = large_count.min(4).min(n);
    let max_batch_files: usize = if n >= 12 { 4 } else { 2 };
    const MAX_BATCH_BYTES: u64 = 65_536;

    let mut batches: Vec<Vec<usize>> = Vec::new();
    for &(idx, _) in sorted.iter().take(solo_count) {
        batches.push(vec![idx]);
    }
    let mut cur: Vec<usize> = Vec::new();
    let mut cur_bytes: u64 = 0;
    for &(idx, sz) in sorted.iter().skip(solo_count) {
        if !cur.is_empty()
            && (cur.len() >= max_batch_files || cur_bytes.saturating_add(sz) > MAX_BATCH_BYTES)
        {
            batches.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur.push(idx);
        cur_bytes = cur_bytes.saturating_add(sz);
    }
    if !cur.is_empty() {
        batches.push(cur);
    }
    batches
}
