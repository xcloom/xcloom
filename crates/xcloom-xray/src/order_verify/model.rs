//! Data types, schedule builders, and options for startup `-order_file` verification.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub(super) const MAX_LINKMAP_BYTES: u64 = 256 * 1024 * 1024;
pub(super) const MAX_TRACKED_PAGES_PER_SYMBOL: u64 = 65_536;
pub(super) const DEFAULT_VERIFY_ROUNDS: usize = 4;
pub(super) const DEFAULT_TIMEOUT_MS: u64 = 30_000;
pub(super) const DEFAULT_SIM_SETTLE_MS: u64 = 500;
pub(super) const TOP_HOT_SYMBOLS_PER_PACKAGE: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageOwnerKind {
    AppTarget,
    CocoaPod,
    SwiftPackage,
    StaticLibrary,
    Framework,
    Module,
    LinkerSynthesized,
}

impl PackageOwnerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AppTarget => "app",
            Self::CocoaPod => "cocoapod",
            Self::SwiftPackage => "swiftpm",
            Self::StaticLibrary => "static-lib",
            Self::Framework => "framework",
            Self::Module => "module",
            Self::LinkerSynthesized => "linker",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderFileEntry {
    pub arch: Option<String>,
    pub object_file: Option<String>,
    pub symbol: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HotSymbolContribution {
    pub raw_symbol: String,
    pub symbol: String,
    pub address: u64,
    pub bytes: u64,
    pub pages_touched: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackageLaunchContribution {
    pub package: String,
    pub kind: PackageOwnerKind,
    pub total_code_bytes: u64,
    pub hot_startup_bytes: u64,
    pub hot_pages_touched: usize,
    pub cold_bytes: u64,
    pub share_of_startup_pct: f64,
    pub hot_symbol_count: usize,
    pub total_symbol_count: usize,
    pub top_hot_symbols: Vec<HotSymbolContribution>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkMapOrderAnalysis {
    pub arch: String,
    pub page_size_bytes: u64,
    pub hot_symbol_source: String,
    pub total_code_bytes: u64,
    pub hot_symbol_bytes: u64,
    pub hot_pages_before: usize,
    pub hot_pages_after: usize,
    pub estimated_page_reduction: usize,
    pub matched_order_symbols: usize,
    pub unmatched_order_symbols: usize,
    pub package_leaderboard: Vec<PackageLaunchContribution>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbArm {
    Baseline,
    Ordered,
}

impl AbArm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Ordered => "ordered",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbScheduleStep {
    pub round: usize,
    pub first: AbArm,
    pub second: AbArm,
}

impl AbScheduleStep {
    pub fn label(&self) -> &'static str {
        match (self.first, self.second) {
            (AbArm::Baseline, AbArm::Ordered) => "baseline-then-ordered",
            (AbArm::Ordered, AbArm::Baseline) => "ordered-then-baseline",
            (AbArm::Baseline, AbArm::Baseline) => "baseline-then-baseline",
            (AbArm::Ordered, AbArm::Ordered) => "ordered-then-ordered",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaunchRusageSample {
    pub launch_ms: f64,
    pub exit_code: i32,
    /// `wait4` major page faults (`ru_majflt`). `None` when not collected (e.g. simulator live query).
    pub ru_majflt: Option<u64>,
    /// `wait4` minor page faults (`ru_minflt`). `None` when not collected.
    pub ru_minflt: Option<u64>,
    /// `wait4` maximum resident set size in bytes (`ru_maxrss`). `None` when not collected.
    pub ru_maxrss_bytes: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_pageins`.
    pub ri_pageins: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_wired_size`.
    pub ri_wired_size: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_phys_footprint`.
    pub ri_phys_footprint: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_lifetime_max_phys_footprint`.
    pub ri_lifetime_max_phys_footprint: Option<u64>,
}

impl LaunchRusageSample {
    /// Return live `ri_phys_footprint` when nonzero, otherwise `ri_lifetime_max_phys_footprint`.
    pub fn effective_phys_footprint(&self) -> Option<u64> {
        match (self.ri_phys_footprint, self.ri_lifetime_max_phys_footprint) {
            (Some(live), Some(peak)) => Some(live.max(peak)),
            (Some(live), None) => Some(live),
            (None, Some(peak)) => Some(peak),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbRoundMeasurement {
    pub round: usize,
    pub order: String,
    pub baseline: LaunchRusageSample,
    pub ordered: LaunchRusageSample,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachoOrderLayoutCheck {
    pub arch: String,
    pub page_size_bytes: u64,
    pub total_order_symbols: usize,
    pub matched_baseline_symbols: usize,
    pub matched_ordered_symbols: usize,
    pub unmatched_order_symbols: usize,
    pub hot_symbol_bytes_before: u64,
    pub hot_symbol_bytes_after: u64,
    pub hot_pages_before: usize,
    pub hot_pages_after: usize,
    pub page_reduction: i64,
    pub hot_span_bytes_before: u64,
    pub hot_span_bytes_after: u64,
    pub leading_text_offset_bytes: u64,
    pub order_concordance_pct: f64,
    pub contiguous_leading_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderVerifyStatus {
    Verified,
    NoImprovement,
    Unavailable,
}

impl OrderVerifyStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NoImprovement => "no_improvement",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbVerifyTarget {
    /// Direct macOS Mach-O executable measured via POSIX `waitid(WNOWAIT)` + `proc_pid_rusage` + `wait4`.
    MacosExecutable {
        baseline_binary: PathBuf,
        ordered_binary: PathBuf,
        args: Vec<String>,
        env: BTreeMap<String, String>,
    },
    /// iOS Simulator `.app` bundle on an explicit already-booted simulator UDID.
    /// Never boots an unmanaged simulator itself.
    IosSimulatorApp {
        simulator_udid: String,
        baseline_app: PathBuf,
        ordered_app: PathBuf,
        bundle_id: Option<String>,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        settle_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderVerifyOptions {
    pub target: AbVerifyTarget,
    pub order_file: PathBuf,
    pub linkmap_path: Option<PathBuf>,
    pub rounds: usize,
    pub timeout_ms: u64,
    pub page_size_override: Option<u64>,
}

impl OrderVerifyOptions {
    pub fn macos_executable(
        baseline_binary: PathBuf,
        ordered_binary: PathBuf,
        order_file: PathBuf,
    ) -> Self {
        Self {
            target: AbVerifyTarget::MacosExecutable {
                baseline_binary,
                ordered_binary,
                args: Vec::new(),
                env: BTreeMap::new(),
            },
            order_file,
            linkmap_path: None,
            rounds: DEFAULT_VERIFY_ROUNDS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            page_size_override: None,
        }
    }

    pub fn ios_simulator_app(
        simulator_udid: impl Into<String>,
        baseline_app: PathBuf,
        ordered_app: PathBuf,
        order_file: PathBuf,
    ) -> Self {
        Self {
            target: AbVerifyTarget::IosSimulatorApp {
                simulator_udid: simulator_udid.into(),
                baseline_app,
                ordered_app,
                bundle_id: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                settle_ms: DEFAULT_SIM_SETTLE_MS,
            },
            order_file,
            linkmap_path: None,
            rounds: DEFAULT_VERIFY_ROUNDS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            page_size_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderVerifyReport {
    pub status: OrderVerifyStatus,
    pub status_reason: String,
    pub target_kind: String,
    pub baseline_path: String,
    pub ordered_path: String,
    pub order_file_path: String,
    pub linkmap_path: Option<String>,
    pub page_size_bytes: u64,
    pub hot_pages_before: usize,
    pub hot_pages_after: usize,
    pub page_reduction: i64,
    pub hot_symbol_bytes: u64,
    pub matched_order_symbols: usize,
    pub unmatched_order_symbols: usize,
    pub layout_check: MachoOrderLayoutCheck,
    pub rounds: Vec<AbRoundMeasurement>,
    pub median_pageins_before: Option<f64>,
    pub median_pageins_after: Option<f64>,
    pub median_majflt_before: Option<f64>,
    pub median_majflt_after: Option<f64>,
    pub median_minflt_before: Option<f64>,
    pub median_minflt_after: Option<f64>,
    pub median_phys_footprint_before: Option<f64>,
    pub median_phys_footprint_after: Option<f64>,
    pub median_launch_ms_before: Option<f64>,
    pub median_launch_ms_after: Option<f64>,
    pub linkmap_analysis: Option<LinkMapOrderAnalysis>,
    pub package_leaderboard: Vec<PackageLaunchContribution>,
}

/// Build an alternating ABBA counterbalanced schedule across `rounds` pairs to cancel cache warmup bias.
///
/// Round 1 runs `baseline -> ordered`, round 2 runs `ordered -> baseline`, round 3 runs `baseline -> ordered`, etc.
pub fn build_alternating_schedule(rounds: usize) -> Vec<AbScheduleStep> {
    (0..rounds)
        .map(|idx| {
            let (first, second) = if idx % 2 == 0 {
                (AbArm::Baseline, AbArm::Ordered)
            } else {
                (AbArm::Ordered, AbArm::Baseline)
            };
            AbScheduleStep {
                round: idx + 1,
                first,
                second,
            }
        })
        .collect()
}
