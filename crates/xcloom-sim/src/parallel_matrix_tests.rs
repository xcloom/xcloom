use super::*;
use std::sync::{Barrier, Condvar, Mutex};

fn states(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("state-{i}")).collect()
}

#[test]
fn planner_respects_waterline_slim_vs_stock_and_host_load() {
    // 1. Clean host with slim simulators: 4 requested workers fit under 4.0 waterline (4 * 1/3 = 1.33)
    let plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 4,
        states: states(10),
        host_load_1m: 12.5,
        active_sim_effective_weight: 0.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(plan.actual_workers, 4);
    assert!(plan.throttle_reason.is_none());
    assert_eq!(plan.shards.len(), 4);
    // Balanced partition of 10 across 4: [3, 3, 2, 2]
    let lens: Vec<usize> = plan.shards.iter().map(|s| s.states.len()).collect();
    assert_eq!(lens, vec![3, 3, 2, 2]);
    assert!(plan.projected_effective_weight <= 4.0 + 1e-6);

    // 2. Active weight already at 3.0 with stock sims (weight 1.0): only 1 worker fits
    let stock_throttled = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 4,
        states: states(8),
        host_load_1m: 8.0,
        active_sim_effective_weight: 3.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: false,
    });
    assert_eq!(stock_throttled.actual_workers, 1);
    assert!(stock_throttled
        .throttle_reason
        .as_deref()
        .unwrap()
        .contains("active simulator weight"));

    // 3. Active weight at 3.0 with slim sims (weight 1/3): 3 slim workers fit (3.0 + 3 * 0.333 = 4.0)
    let slim_fit = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 6,
        states: states(9),
        host_load_1m: 8.0,
        active_sim_effective_weight: 3.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(slim_fit.actual_workers, 3);
    assert!(slim_fit.throttle_reason.is_some());

    // 4. High host 1-minute load >= 60.0 scales down to 1 worker with clear reason
    let load_throttled = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 4,
        states: states(6),
        host_load_1m: 64.2,
        active_sim_effective_weight: 0.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(load_throttled.actual_workers, 1);
    assert!(load_throttled
        .throttle_reason
        .as_deref()
        .unwrap()
        .contains("host 1m load 64.20 >= 60.0"));

    // 5. Never spawns more workers than states, and clamps requested_parallel > 8
    let fewer_states = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 12,
        states: states(3),
        host_load_1m: 2.0,
        active_sim_effective_weight: 0.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(fewer_states.actual_workers, 3);
    assert!(fewer_states.throttle_reason.is_some());

    // 6. Empty states returns 0 workers cleanly
    let empty = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 4,
        states: Vec::new(),
        ..Default::default()
    });
    assert_eq!(empty.actual_workers, 0);
    assert!(empty.shards.is_empty());
}

struct BarrierConcurrentRunner {
    barrier: Barrier,
}

impl MatrixShardRunner for BarrierConcurrentRunner {
    type Output = String;

    fn run_shard(
        &self,
        shard: &MatrixStateShard,
        _cancel: &AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        // Proves genuine simultaneous execution across all shards with zero sleeps:
        // sequential execution would deadlock here.
        self.barrier.wait();
        Ok(shard
            .states
            .iter()
            .map(|s| format!("captured:{s}@shard-{}", shard.shard_index))
            .collect())
    }
}

#[test]
fn executes_shards_concurrently_and_preserves_deterministic_state_order() {
    let input_states = vec![
        "light-default".to_string(),
        "dark-default".to_string(),
        "light-ax3".to_string(),
        "dark-ax3".to_string(),
        "rtl-light".to_string(),
        "rtl-dark".to_string(),
        "se-compact".to_string(),
    ];
    let plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 3,
        states: input_states.clone(),
        host_load_1m: 4.0,
        active_sim_effective_weight: 0.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(plan.actual_workers, 3);

    let runner = BarrierConcurrentRunner {
        barrier: Barrier::new(3),
    };
    let outcome = execute_parallel_matrix_shards(&plan, &runner).unwrap();
    assert_eq!(outcome.items.len(), input_states.len());
    for (idx, (item, expected_state)) in outcome.items.iter().zip(input_states.iter()).enumerate() {
        assert_eq!(item.original_index, idx);
        assert_eq!(&item.state, expected_state);
        assert!(item
            .output
            .starts_with(&format!("captured:{expected_state}@shard-")));
    }
    assert_eq!(outcome.telemetry.requested_workers, 3);
    assert_eq!(outcome.telemetry.actual_workers, 3);
    assert_eq!(outcome.telemetry.shard_durations_ms.len(), 3);
    assert!(outcome.telemetry.speedup_ratio.is_finite());
    assert!(outcome.telemetry.speedup_ratio > 0.0);
}

struct PartialFailureRunner {
    start_barrier: Barrier,
    fail_lock: Mutex<bool>,
    fail_cv: Condvar,
    cleaned_shards: Mutex<Vec<usize>>,
}

impl MatrixShardRunner for PartialFailureRunner {
    type Output = String;

    fn run_shard(
        &self,
        shard: &MatrixStateShard,
        cancel: &AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        self.start_barrier.wait();
        if shard.shard_index == 0 {
            let mut failed = self.fail_lock.lock().unwrap();
            *failed = true;
            self.fail_cv.notify_all();
            bail!("simulated shard-0 capture failure");
        }
        // Wait via Condvar (zero sleeps!) until shard 0 sets fail + cancel flag
        let mut failed = self.fail_lock.lock().unwrap();
        while !*failed {
            failed = self.fail_cv.wait(failed).unwrap();
        }
        drop(failed);

        // Spin briefly only until the scheduler's cancel flag is visible, then abort cleanly
        while !cancel.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        bail!("aborted after sibling failure");
    }

    fn cleanup_shard(&self, shard: &MatrixStateShard) {
        self.cleaned_shards.lock().unwrap().push(shard.shard_index);
    }
}

#[test]
fn partial_failure_cancels_siblings_and_invokes_cleanup_on_all_shards() {
    let plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 2,
        states: states(4),
        host_load_1m: 1.0,
        active_sim_effective_weight: 0.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(plan.actual_workers, 2);

    let runner = PartialFailureRunner {
        start_barrier: Barrier::new(2),
        fail_lock: Mutex::new(false),
        fail_cv: Condvar::new(),
        cleaned_shards: Mutex::new(Vec::new()),
    };

    let err = execute_parallel_matrix_shards(&plan, &runner).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("simulated shard-0 capture failure"), "{msg}");

    let mut cleaned = runner.cleaned_shards.lock().unwrap().clone();
    cleaned.sort_unstable();
    assert_eq!(
        cleaned,
        vec![0, 1],
        "both failed and cancelled sibling shards must run cleanup"
    );
}

struct DroppedStateRunner;

impl MatrixShardRunner for DroppedStateRunner {
    type Output = String;

    fn run_shard(
        &self,
        _shard: &MatrixStateShard,
        _cancel: &AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        // Deliberately return fewer outputs than states to verify strict completeness enforcement
        Ok(Vec::new())
    }
}

#[test]
fn rejects_incomplete_shard_outputs_and_handles_saturated_waterline() {
    let saturated = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 4,
        states: states(4),
        host_load_1m: 2.0,
        active_sim_effective_weight: 4.5,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(
        saturated.actual_workers, 1,
        "saturated waterline must serialize to 1 worker instead of 0"
    );
    assert!(saturated.throttle_reason.is_some());

    let zero_req = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 0,
        states: states(2),
        host_load_1m: 1.0,
        active_sim_effective_weight: 0.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(zero_req.actual_workers, 1);

    let err = execute_parallel_matrix_shards(&zero_req, &DroppedStateRunner).unwrap_err();
    assert!(format!("{err:#}").contains("returned 0 outputs for 2 states"));
}

struct ExternalCancelRunner {
    started_barrier: Barrier,
    cleaned_shards: Mutex<Vec<usize>>,
}

impl MatrixShardRunner for ExternalCancelRunner {
    type Output = String;

    fn run_shard(
        &self,
        shard: &MatrixStateShard,
        cancel: &AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        self.started_barrier.wait();
        while !cancel.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        bail!("shard {} observed external cancel", shard.shard_index);
    }

    fn cleanup_shard(&self, shard: &MatrixStateShard) {
        self.cleaned_shards.lock().unwrap().push(shard.shard_index);
    }
}

#[test]
fn external_cancel_flag_aborts_parallel_shards_and_runs_cleanup() {
    let plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 2,
        states: states(4),
        host_load_1m: 1.0,
        active_sim_effective_weight: 0.0,
        max_effective_weight: 4.0,
        max_host_load: 60.0,
        slim_enabled: true,
    });
    assert_eq!(plan.actual_workers, 2);

    // Pre-cancelled flag aborts before running any shard.
    let pre_cancel = Arc::new(AtomicBool::new(true));
    let runner_pre = ExternalCancelRunner {
        started_barrier: Barrier::new(2),
        cleaned_shards: Mutex::new(Vec::new()),
    };
    let err_pre =
        execute_parallel_matrix_shards_with_cancel(&plan, &runner_pre, pre_cancel).unwrap_err();
    assert!(format!("{err_pre:#}").contains("cancelled"), "{err_pre:#}");

    // External thread trips cancel once both shards are active (Barrier ensures zero sleeps).
    let cancel = Arc::new(AtomicBool::new(false));
    let runner = Arc::new(ExternalCancelRunner {
        started_barrier: Barrier::new(3),
        cleaned_shards: Mutex::new(Vec::new()),
    });
    let cancel_trigger = Arc::clone(&cancel);
    let runner_trigger = Arc::clone(&runner);
    let trigger_thread = std::thread::spawn(move || {
        runner_trigger.started_barrier.wait();
        cancel_trigger.store(true, Ordering::Release);
    });

    let err =
        execute_parallel_matrix_shards_with_cancel(&plan, runner.as_ref(), cancel).unwrap_err();
    trigger_thread.join().unwrap();
    assert!(format!("{err:#}").contains("external cancel"), "{err:#}");
    let mut cleaned = runner.cleaned_shards.lock().unwrap().clone();
    cleaned.sort_unstable();
    assert_eq!(cleaned, vec![0, 1]);
}
