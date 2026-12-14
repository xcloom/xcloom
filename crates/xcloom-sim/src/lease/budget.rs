//! Hardware-adaptive simulator concurrency budget and slim/stock slot weight calculations.

use super::query_host_memory_bytes;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Default conservative fallback maximum concurrent slim simulator slots when host RAM cannot be
/// determined and `XCLOOM_MAX_CONCURRENT_SIMS` is unset.
pub const DEFAULT_MAX_CONCURRENT_SIMS: usize = 2;

/// Environment variable overriding steady-state simulator slot capacity (`max_slim_slots`).
pub const ENV_MAX_CONCURRENT_SIMS: &str = "XCLOOM_MAX_CONCURRENT_SIMS";

/// Default maximum concurrent cold-boot permits through `<lease_dir>/.boot-gate.lock`
/// (`2` slim boots or `1` stock boot at once).
pub const DEFAULT_MAX_CONCURRENT_BOOTS: usize = 2;

/// Environment variable overriding concurrent cold-boot permits (`max_concurrent_boots`).
pub const ENV_MAX_CONCURRENT_BOOTS: &str = "XCLOOM_MAX_CONCURRENT_BOOTS";

/// Slot weight in integer thirds for a slim simulator (`1` unit = 1/3 of a stock simulator).
pub const SLIM_SLOT_WEIGHT_THIRDS: usize = 1;

/// Slot weight in integer thirds for a stock simulator (`3` units = 3 slim slots).
pub const STOCK_SLOT_WEIGHT_THIRDS: usize = 3;

/// Cold-boot gate permit weight for a slim boot (`1` permit; 2 slim boots run concurrently under
/// the default boot cap of 2).
pub const SLIM_BOOT_WEIGHT: usize = 1;

/// Cold-boot gate permit weight for a stock boot (`2` permits; only 1 stock boot runs at once
/// under the default boot cap of 2).
pub const STOCK_BOOT_WEIGHT: usize = 2;

/// Weight of one simulator in steady-state slim-slot units (`1` for slim, `3` for stock).
pub const fn sim_slot_weight_thirds(slim: bool) -> usize {
    if slim {
        SLIM_SLOT_WEIGHT_THIRDS
    } else {
        STOCK_SLOT_WEIGHT_THIRDS
    }
}

/// Permit cost of one simulator cold boot against `max_concurrent_boots` (`1` slim, `2` stock).
pub const fn sim_boot_weight(slim: bool) -> usize {
    if slim {
        SLIM_BOOT_WEIGHT
    } else {
        STOCK_BOOT_WEIGHT
    }
}

/// Pure hardware-adaptive slim simulator capacity curve indexed by host physical RAM in GiB:
/// `<=16 -> 2`, `17..=24 -> 3`, `25..=36 -> 4`, `37..=48 -> 6`, `49..=64 -> 8`,
/// `65..=96 -> 10`, `>=97 -> 12`.
pub const fn hardware_adaptive_slim_cap_for_ram_gb(ram_gb: u64) -> usize {
    match ram_gb {
        0..=16 => 2,
        17..=24 => 3,
        25..=36 => 4,
        37..=48 => 6,
        49..=64 => 8,
        65..=96 => 10,
        _ => 12,
    }
}

/// Convert total physical host memory bytes into rounded GiB (at least 1 GiB for non-zero inputs).
pub(crate) fn bytes_to_ram_gb(bytes: u64) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    const HALF_GIB: u64 = GIB / 2;
    if bytes == 0 {
        return 0;
    }
    bytes.saturating_add(HALF_GIB).saturating_div(GIB).max(1)
}

/// Provenance of [`SimPoolBudget::max_slim_slots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimPoolBudgetSource {
    /// Explicitly overridden via `XCLOOM_MAX_CONCURRENT_SIMS`.
    Env,
    /// Derived from host physical memory via [`hardware_adaptive_slim_cap_for_ram_gb`].
    HardwareAdaptive,
    /// Conservative baseline (`DEFAULT_MAX_CONCURRENT_SIMS`) when host memory is unavailable.
    DefaultFallback,
}

impl SimPoolBudgetSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::HardwareAdaptive => "hardware-adaptive",
            Self::DefaultFallback => "default",
        }
    }
}

impl fmt::Display for SimPoolBudgetSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical steady-state simulator pool capacity and concurrent cold-boot throttling budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPoolBudget {
    /// Steady-state capacity in slim-slot units (`1` per slim sim, `3` per stock sim).
    pub max_slim_slots: usize,
    /// Concurrent cold-boot permit ceiling (`1` per slim boot, `2` per stock boot).
    pub max_concurrent_boots: usize,
    /// Physical host memory in GiB when detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ram_gb: Option<u64>,
    /// Where `max_slim_slots` came from (`env`, `hardware-adaptive`, or `default`).
    pub source: SimPoolBudgetSource,
}

fn parse_positive_usize(raw: Option<&str>) -> Option<usize> {
    raw.and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
}

#[cfg(test)]
pub(crate) fn parse_max_concurrent_sims(raw: Option<&str>) -> usize {
    parse_positive_usize(raw).unwrap_or(DEFAULT_MAX_CONCURRENT_SIMS)
}

/// Pure resolver for [`SimPoolBudget`] from explicit host memory bytes and env override strings.
pub fn resolve_sim_pool_budget_from_inputs(
    host_mem_bytes: Option<u64>,
    env_max_sims: Option<&str>,
    env_max_boots: Option<&str>,
) -> SimPoolBudget {
    let host_ram_gb = host_mem_bytes.filter(|&b| b > 0).map(bytes_to_ram_gb);
    let (max_slim_slots, source) = match (parse_positive_usize(env_max_sims), host_ram_gb) {
        (Some(n), _) => (n, SimPoolBudgetSource::Env),
        (None, Some(gb)) => (
            hardware_adaptive_slim_cap_for_ram_gb(gb),
            SimPoolBudgetSource::HardwareAdaptive,
        ),
        (None, None) => (
            DEFAULT_MAX_CONCURRENT_SIMS,
            SimPoolBudgetSource::DefaultFallback,
        ),
    };
    let max_concurrent_boots =
        parse_positive_usize(env_max_boots).unwrap_or(DEFAULT_MAX_CONCURRENT_BOOTS);
    SimPoolBudget {
        max_slim_slots,
        max_concurrent_boots,
        host_ram_gb,
        source,
    }
}

/// Resolve the canonical machine simulator pool budget from physical host RAM and optional
/// `XCLOOM_MAX_CONCURRENT_SIMS` / `XCLOOM_MAX_CONCURRENT_BOOTS` overrides.
pub fn resolve_sim_pool_budget() -> SimPoolBudget {
    let mem_bytes = query_host_memory_bytes();
    let env_sims = std::env::var(ENV_MAX_CONCURRENT_SIMS).ok();
    let env_boots = std::env::var(ENV_MAX_CONCURRENT_BOOTS).ok();
    resolve_sim_pool_budget_from_inputs(mem_bytes, env_sims.as_deref(), env_boots.as_deref())
}

/// Resolve the steady-state concurrent slim-slot cap (delegating to [`resolve_sim_pool_budget`]).
pub fn max_concurrent_sims_from_env() -> usize {
    resolve_sim_pool_budget().max_slim_slots
}
