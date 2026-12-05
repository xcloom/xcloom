//! Waterline-safe parallel multi-simulator planner and concurrent shard scheduler for
//! `xcloom matrix` and `xcloom diff-ui`.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Upper bound on concurrent matrix worker shards.
pub const DEFAULT_MAX_PARALLEL_WORKERS: usize = 8;
/// Default effective simulator weight waterline matching a shared Mac's simulator boot queue
/// (4.0 stock-equivalents).
pub const DEFAULT_MAX_EFFECTIVE_WEIGHT: f64 = 4.0;
/// Default 1-minute host load average above which parallel fan-out scales down to 1 worker.
pub const DEFAULT_MAX_HOST_LOAD: f64 = 60.0;
/// Effective steady-state weight of a slim simulator (`1/3` of a stock simulator).
pub const SLIM_EFFECTIVE_WEIGHT: f64 = 1.0 / 3.0;
/// Effective steady-state weight of a stock simulator (`1.0`).
pub const STOCK_EFFECTIVE_WEIGHT: f64 = 1.0;

/// Inputs to [`plan_parallel_matrix`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParallelMatrixPlanInput {
    /// Caller-requested worker parallelism (`1..=8`).
    pub requested_parallel: usize,
    /// Ordered list of matrix/UI state names to execute.
    pub states: Vec<String>,
    /// Current 1-minute host load average.
    pub host_load_1m: f64,
    /// Sum of effective weights of already-booted simulators on this host (`stock = 1.0`, `slim = 1/3`).
    pub active_sim_effective_weight: f64,
    /// Effective simulator weight ceiling (defaults to [`DEFAULT_MAX_EFFECTIVE_WEIGHT`] = `4.0`).
    pub max_effective_weight: f64,
    /// 1-minute host load ceiling (defaults to [`DEFAULT_MAX_HOST_LOAD`] = `60.0`).
    pub max_host_load: f64,
    /// Whether worker simulators run in slim mode (`1/3` weight) vs stock mode (`1.0` weight).
    pub slim_enabled: bool,
}

impl Default for ParallelMatrixPlanInput {
    fn default() -> Self {
        Self {
            requested_parallel: 1,
            states: Vec::new(),
            host_load_1m: 0.0,
            active_sim_effective_weight: 0.0,
            max_effective_weight: DEFAULT_MAX_EFFECTIVE_WEIGHT,
            max_host_load: DEFAULT_MAX_HOST_LOAD,
            slim_enabled: true,
        }
    }
}

/// One deterministic worker shard of matrix states preserving exact original state indices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixStateShard {
    pub shard_index: usize,
    pub states: Vec<String>,
    pub original_indices: Vec<usize>,
}

/// Waterline-bounded parallel execution plan produced by [`plan_parallel_matrix`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParallelMatrixPlan {
    pub requested_workers: usize,
    pub actual_workers: usize,
    pub per_worker_weight: f64,
    pub projected_effective_weight: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttle_reason: Option<String>,
    pub shards: Vec<MatrixStateShard>,
    pub total_states: usize,
}

/// Compute a waterline-safe parallel worker count and balanced deterministic shards for `input.states`.
///
/// Safety guarantees:
/// - Never exceeds `states.len()` or [`DEFAULT_MAX_PARALLEL_WORKERS`] (`8`).
/// - Scales down to `1` worker when `host_load_1m >= max_host_load` (or non-finite), recording `throttle_reason`.
/// - Never schedules additional workers beyond `active_sim_effective_weight + added * per_worker_weight <= max_effective_weight`
///   (falling back to `1` serial worker when remaining weight cannot accommodate 2+ concurrent workers).
/// - Partitions `states` evenly across `actual_workers` shards while preserving original indices for
///   deterministic merged output order.
pub fn plan_parallel_matrix(input: &ParallelMatrixPlanInput) -> ParallelMatrixPlan {
    let total_states = input.states.len();
    let per_worker_weight = if input.slim_enabled {
        SLIM_EFFECTIVE_WEIGHT
    } else {
        STOCK_EFFECTIVE_WEIGHT
    };
    let active_weight = if input.active_sim_effective_weight.is_finite() {
        input.active_sim_effective_weight.max(0.0)
    } else {
        0.0
    };
    let max_weight = if input.max_effective_weight.is_finite() && input.max_effective_weight > 0.0 {
        input.max_effective_weight
    } else {
        DEFAULT_MAX_EFFECTIVE_WEIGHT
    };
    let max_load = if input.max_host_load.is_finite() && input.max_host_load > 0.0 {
        input.max_host_load
    } else {
        DEFAULT_MAX_HOST_LOAD
    };

    if total_states == 0 {
        return ParallelMatrixPlan {
            requested_workers: input.requested_parallel,
            actual_workers: 0,
            per_worker_weight,
            projected_effective_weight: active_weight,
            throttle_reason: None,
            shards: Vec::new(),
            total_states: 0,
        };
    }

    let mut throttle_reasons: Vec<String> = Vec::new();
    let mut workers = input.requested_parallel.max(1);
    if workers > DEFAULT_MAX_PARALLEL_WORKERS {
        throttle_reasons.push(format!(
            "requested {} workers exceeds max cap {DEFAULT_MAX_PARALLEL_WORKERS}",
            input.requested_parallel
        ));
        workers = DEFAULT_MAX_PARALLEL_WORKERS;
    }

    // 1. Host 1-minute load average guard
    if !input.host_load_1m.is_finite() {
        if workers > 1 {
            throttle_reasons.push("host 1m load unavailable; scaled down to 1 worker".to_string());
        }
        workers = 1;
    } else if input.host_load_1m >= max_load {
        if workers > 1 {
            throttle_reasons.push(format!(
                "host 1m load {:.2} >= {:.1} limit; scaled down to 1 worker",
                input.host_load_1m, max_load
            ));
        }
        workers = 1;
    }

    // 2. Shared simulator waterline weight guard (`active + added * weight <= max_effective_weight`)
    if workers > 1 {
        let remaining = (max_weight - active_weight).max(0.0);
        // Small epsilon handles binary float representation of `k * (1.0 / 3.0)`.
        let max_by_weight = ((remaining + 1e-6) / per_worker_weight).floor() as usize;
        let weight_capped = max_by_weight.max(1);
        if weight_capped < workers {
            throttle_reasons.push(format!(
                "active simulator weight {:.2}/{:.2} allows at most {} {} worker(s) (weight {:.2} each)",
                active_weight,
                max_weight,
                weight_capped,
                if input.slim_enabled { "slim" } else { "stock" },
                per_worker_weight
            ));
            workers = weight_capped;
        }
    }

    // 3. Never spawn more workers than states
    if workers > total_states {
        workers = total_states;
    }

    // Partition states evenly across `workers` contiguous shards (differing in length by at most 1).
    let base_chunk = total_states / workers;
    let remainder = total_states % workers;
    let mut shards = Vec::with_capacity(workers);
    let mut cursor = 0usize;
    for shard_index in 0..workers {
        let len = base_chunk + usize::from(shard_index < remainder);
        let states = input.states[cursor..cursor + len].to_vec();
        let original_indices = (cursor..cursor + len).collect();
        shards.push(MatrixStateShard {
            shard_index,
            states,
            original_indices,
        });
        cursor += len;
    }

    let projected_effective_weight = active_weight + (workers as f64) * per_worker_weight;
    let throttle_reason = if throttle_reasons.is_empty() {
        None
    } else {
        Some(throttle_reasons.join("; "))
    };

    ParallelMatrixPlan {
        requested_workers: input.requested_parallel,
        actual_workers: workers,
        per_worker_weight,
        projected_effective_weight,
        throttle_reason,
        shards,
        total_states,
    }
}

/// Output produced for a single state inside a parallel matrix execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixStateExecution<T> {
    pub state: String,
    pub original_index: usize,
    pub shard_index: usize,
    pub output: T,
}

/// Honest runtime telemetry recorded by [`execute_parallel_matrix_shards`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParallelMatrixTelemetry {
    pub requested_workers: usize,
    pub actual_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttle_reason: Option<String>,
    pub total_wall_ms: u128,
    pub sum_shard_ms: u128,
    pub speedup_ratio: f64,
    pub shard_durations_ms: Vec<u128>,
}

/// Merged deterministic outcome returned by [`execute_parallel_matrix_shards`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParallelMatrixOutcome<T> {
    pub items: Vec<MatrixStateExecution<T>>,
    pub telemetry: ParallelMatrixTelemetry,
}

/// Injectable execution strategy for each worker shard (e.g. leasing a slim simulator +
/// APFS snapshot seeding + capturing states).
pub trait MatrixShardRunner: Send + Sync {
    type Output: Send + 'static;

    /// Execute all `shard.states` in order and return one output per state (same length as `shard.states`).
    ///
    /// Implementations should observe `cancel.load(Ordering::Acquire)` between steps and exit
    /// promptly when another shard fails.
    fn run_shard(&self, shard: &MatrixStateShard, cancel: &AtomicBool)
        -> Result<Vec<Self::Output>>;

    /// Invoked if `shard` failed or observed cancellation, allowing explicit simulator/resource cleanup.
    fn cleanup_shard(&self, _shard: &MatrixStateShard) {}
}

struct ShardRunRecord<T> {
    shard_index: usize,
    elapsed: Duration,
    result: Result<Vec<MatrixStateExecution<T>>>,
}

fn run_single_shard<R: MatrixShardRunner>(
    runner: &R,
    shard: &MatrixStateShard,
    cancel: &AtomicBool,
) -> ShardRunRecord<R::Output> {
    let t0 = Instant::now();
    if cancel.load(Ordering::Acquire) {
        runner.cleanup_shard(shard);
        return ShardRunRecord {
            shard_index: shard.shard_index,
            elapsed: t0.elapsed(),
            result: Err(anyhow::anyhow!(
                "shard {} cancelled before start",
                shard.shard_index
            )),
        };
    }

    let raw = runner.run_shard(shard, cancel);
    let elapsed = t0.elapsed();

    match raw {
        Ok(outputs) => {
            if outputs.len() != shard.states.len() {
                cancel.store(true, Ordering::Release);
                runner.cleanup_shard(shard);
                return ShardRunRecord {
                    shard_index: shard.shard_index,
                    elapsed,
                    result: Err(anyhow::anyhow!(
                        "shard {} returned {} outputs for {} states",
                        shard.shard_index,
                        outputs.len(),
                        shard.states.len()
                    )),
                };
            }
            if cancel.load(Ordering::Acquire) {
                runner.cleanup_shard(shard);
            }
            let items = shard
                .states
                .iter()
                .zip(shard.original_indices.iter())
                .zip(outputs)
                .map(|((state, &original_index), output)| MatrixStateExecution {
                    state: state.clone(),
                    original_index,
                    shard_index: shard.shard_index,
                    output,
                })
                .collect();
            ShardRunRecord {
                shard_index: shard.shard_index,
                elapsed,
                result: Ok(items),
            }
        }
        Err(err) => {
            cancel.store(true, Ordering::Release);
            runner.cleanup_shard(shard);
            ShardRunRecord {
                shard_index: shard.shard_index,
                elapsed,
                result: Err(err.context(format!("matrix shard {} failed", shard.shard_index))),
            }
        }
    }
}

/// Execute `plan.shards` concurrently across `plan.actual_workers` scoped threads, reassembling
/// outputs in exact original input state order with honest speedup telemetry.
///
/// On any shard failure, immediately signals cancellation to all sibling shards, invokes
/// [`MatrixShardRunner::cleanup_shard`] on failed/cancelled shards, joins all worker threads cleanly
/// (zero orphan threads), and returns an error.
pub fn execute_parallel_matrix_shards<R: MatrixShardRunner>(
    plan: &ParallelMatrixPlan,
    runner: &R,
) -> Result<ParallelMatrixOutcome<R::Output>> {
    execute_parallel_matrix_shards_with_cancel(plan, runner, Arc::new(AtomicBool::new(false)))
}

/// Same as [`execute_parallel_matrix_shards`], accepting a caller-owned `cancel` flag that can be
/// tripped externally (e.g. `SIGINT`, async future drop, or MCP `notifications/cancelled`).
pub fn execute_parallel_matrix_shards_with_cancel<R: MatrixShardRunner>(
    plan: &ParallelMatrixPlan,
    runner: &R,
    cancel: Arc<AtomicBool>,
) -> Result<ParallelMatrixOutcome<R::Output>> {
    if cancel.load(Ordering::Acquire) {
        bail!("parallel matrix execution cancelled before start");
    }
    if plan.shards.is_empty() {
        return Ok(ParallelMatrixOutcome {
            items: Vec::new(),
            telemetry: ParallelMatrixTelemetry {
                requested_workers: plan.requested_workers,
                actual_workers: 0,
                throttle_reason: plan.throttle_reason.clone(),
                total_wall_ms: 0,
                sum_shard_ms: 0,
                speedup_ratio: 1.0,
                shard_durations_ms: Vec::new(),
            },
        });
    }

    let wall_t0 = Instant::now();

    let records: Vec<ShardRunRecord<R::Output>> = if plan.shards.len() == 1 {
        vec![run_single_shard(runner, &plan.shards[0], &cancel)]
    } else {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(plan.shards.len());
            for shard in &plan.shards {
                let cancel_ref = Arc::clone(&cancel);
                handles.push(scope.spawn(move || run_single_shard(runner, shard, &cancel_ref)));
            }
            let mut collected = Vec::with_capacity(handles.len());
            for (idx, handle) in handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(rec) => collected.push(rec),
                    Err(_) => {
                        cancel.store(true, Ordering::Release);
                        runner.cleanup_shard(&plan.shards[idx]);
                        collected.push(ShardRunRecord {
                            shard_index: idx,
                            elapsed: Duration::ZERO,
                            result: Err(anyhow::anyhow!("matrix shard {idx} panicked")),
                        });
                    }
                }
            }
            collected
        })
    };

    let wall_elapsed = wall_t0.elapsed();
    let mut sorted_records = records;
    sorted_records.sort_by_key(|r| r.shard_index);

    let mut errors: Vec<anyhow::Error> = Vec::new();
    let mut shard_durations_ms = Vec::with_capacity(sorted_records.len());
    let mut sum_shard_dur = Duration::ZERO;
    let mut slots: Vec<Option<MatrixStateExecution<R::Output>>> =
        (0..plan.total_states).map(|_| None).collect();

    for rec in sorted_records {
        shard_durations_ms.push(rec.elapsed.as_millis());
        sum_shard_dur += rec.elapsed;
        match rec.result {
            Ok(shard_items) => {
                for item in shard_items {
                    if let Some(slot) = slots.get_mut(item.original_index) {
                        *slot = Some(item);
                    }
                }
            }
            Err(err) => errors.push(err),
        }
    }

    if !errors.is_empty() {
        let count = errors.len();
        let first = errors.remove(0);
        if count == 1 {
            return Err(first);
        }
        return Err(first.context(format!(
            "{count} of {} parallel matrix shards failed",
            plan.shards.len()
        )));
    }
    if cancel.load(Ordering::Acquire) {
        bail!("parallel matrix execution cancelled");
    }

    let mut items = Vec::with_capacity(plan.total_states);
    for (idx, maybe_item) in slots.into_iter().enumerate() {
        let Some(item) = maybe_item else {
            bail!("internal scheduler error: missing output for state index {idx}");
        };
        items.push(item);
    }

    let wall_secs = wall_elapsed.as_secs_f64();
    let sum_secs = sum_shard_dur.as_secs_f64();
    let speedup_ratio = if wall_secs > 0.0 {
        sum_secs / wall_secs
    } else {
        1.0
    };

    Ok(ParallelMatrixOutcome {
        items,
        telemetry: ParallelMatrixTelemetry {
            requested_workers: plan.requested_workers,
            actual_workers: plan.shards.len(),
            throttle_reason: plan.throttle_reason.clone(),
            total_wall_ms: wall_elapsed.as_millis(),
            sum_shard_ms: sum_shard_dur.as_millis(),
            speedup_ratio,
            shard_durations_ms,
        },
    })
}

#[cfg(test)]
#[path = "parallel_matrix_tests.rs"]
mod parallel_matrix_tests;
