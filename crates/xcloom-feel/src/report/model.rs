//! Telemetry data structures, bounded event ring buffer, and sliding-window metrics.

use crate::flicker::VisualStabilityReport;
use crate::probe_source::KeyboardDetachReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Explicit unavailable reason for `scroll_jumps` when scroll-jump instrumentation is absent.
pub const SCROLL_JUMPS_UNAVAILABLE_REASON: &str =
    "scroll-jump instrumentation is not included in this probe build";

/// Honest telemetry container distinguishing fully measured, partial (overflow/dropped), and unavailable signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MetricState<T> {
    Measured {
        value: T,
    },
    Partial {
        value: T,
        dropped: u64,
        reason: String,
    },
    Unavailable {
        reason: String,
    },
}

impl<T> MetricState<T> {
    pub fn measured(value: T) -> Self {
        Self::Measured { value }
    }

    pub fn partial(value: T, dropped: u64, reason: impl Into<String>) -> Self {
        Self::Partial {
            value,
            dropped,
            reason: reason.into(),
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::Unavailable {
            reason: reason.into(),
        }
    }

    pub fn is_measured(&self) -> bool {
        matches!(self, Self::Measured { .. })
    }

    pub fn is_partial(&self) -> bool {
        matches!(self, Self::Partial { .. })
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }

    pub fn as_measured(&self) -> Option<&T> {
        match self {
            Self::Measured { value } => Some(value),
            Self::Partial { .. } | Self::Unavailable { .. } => None,
        }
    }

    pub fn as_partial(&self) -> Option<(&T, u64, &str)> {
        match self {
            Self::Partial {
                value,
                dropped,
                reason,
            } => Some((value, *dropped, reason.as_str())),
            Self::Measured { .. } | Self::Unavailable { .. } => None,
        }
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Measured { value } | Self::Partial { value, .. } => Some(value),
            Self::Unavailable { .. } => None,
        }
    }

    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Measured { .. } => None,
            Self::Partial { reason, .. } | Self::Unavailable { reason } => Some(reason.as_str()),
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> MetricState<U> {
        match self {
            Self::Measured { value } => MetricState::Measured { value: f(value) },
            Self::Partial {
                value,
                dropped,
                reason,
            } => MetricState::Partial {
                value: f(value),
                dropped,
                reason,
            },
            Self::Unavailable { reason } => MetricState::Unavailable { reason },
        }
    }
}

/// Fixed-capacity bounded ring buffer mirroring the probe's lock-free event rings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRingBuffer<T> {
    storage: Vec<Option<T>>,
    capacity: usize,
    write_pos: usize,
    len: usize,
    dropped: usize,
}

impl<T> EventRingBuffer<T> {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let mut storage = Vec::with_capacity(cap);
        storage.resize_with(cap, || None);
        Self {
            storage,
            capacity: cap,
            write_pos: 0,
            len: 0,
            dropped: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn dropped(&self) -> usize {
        self.dropped
    }

    pub fn push(&mut self, item: T) {
        if self.len == self.capacity {
            self.dropped += 1;
        } else {
            self.len += 1;
        }
        self.storage[self.write_pos] = Some(item);
        self.write_pos = (self.write_pos + 1) % self.capacity;
    }

    pub fn iter(&self) -> Vec<&T> {
        let mut out = Vec::with_capacity(self.len);
        let start = if self.len == self.capacity {
            self.write_pos
        } else {
            0
        };
        for i in 0..self.len {
            let idx = (start + i) % self.capacity;
            if let Some(ref item) = self.storage[idx] {
                out.push(item);
            }
        }
        out
    }
}

/// Compute the maximum number of monotonically sorted nanosecond timestamps falling
/// inside any inclusive sliding window `[t, t + window_ns]`.
pub fn max_events_in_sliding_window(sorted_timestamps_ns: &[u64], window_ns: u64) -> usize {
    if sorted_timestamps_ns.is_empty() {
        return 0;
    }
    let mut left = 0usize;
    let mut max_count = 0usize;
    for right in 0..sorted_timestamps_ns.len() {
        while left <= right
            && sorted_timestamps_ns[right].saturating_sub(sorted_timestamps_ns[left]) > window_ns
        {
            left += 1;
        }
        let count = right - left + 1;
        if count > max_count {
            max_count = count;
        }
    }
    max_count
}

/// Raw frame entry emitted by `libXCLoomFeelProbe.dylib`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedFrame {
    pub address: String,
    pub symbol: Option<String>,
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_load_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_offset: Option<u64>,
}

/// Stack frame enriched with ASLR-safe `(image_uuid, image_load_address, pc_offset)` metadata,
/// in-process `symbolic-demangle` output, and optional DWARF `File.swift:line` attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemangledFrame {
    pub address: String,
    pub raw_symbol: Option<String>,
    pub demangled_symbol: Option<String>,
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_load_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
}

/// Alias matching the runtime profiler specification for ASLR-safe sampled hitch frames.
pub type SampledFrame = DemangledFrame;

/// Aggregated stack trace sampled at `3ms` intervals during a single main-thread hitch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampledStack {
    pub sample_count: u32,
    pub frames: Vec<DemangledFrame>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct RawSampledStack {
    pub(super) sample_count: u32,
    pub(super) frames: Vec<CapturedFrame>,
}

/// Non-zero compiler SanitizerCoverage function-entry counter recorded by `sancov_body_rt.c`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SancovPcCounter {
    pub image_uuid: String,
    pub image_load_address: String,
    pub func_pc_offset: u64,
    pub eval_count: u64,
}

/// DWARF source attribution for a SwiftUI `View` or `ViewModifier` body witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyViewLocation {
    pub qualified_type: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
}

/// Initialization metadata recorded by the Darwin probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeMetadata {
    pub pid: i32,
    pub hitch_budget_ms: f64,
    pub idle_settle_ms: f64,
    pub body_counter_state: String,
    pub discovered_body_symbols: u64,
    pub scanned_user_images: u64,
    pub skipped_shared_cache_images: u64,
    pub mach_arch: String,
    #[serde(default)]
    pub observer_active: bool,
    #[serde(default)]
    pub watcher_active: bool,
    #[serde(default)]
    pub runloop_iterations: u64,
    #[serde(default)]
    pub scroll_hook_calls: u64,
    #[serde(default)]
    pub interaction_hook_calls: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_ts_ms: Option<f64>,
    #[serde(default)]
    pub hitches_truncated: bool,
    #[serde(default)]
    pub hitches_dropped: u64,
    #[serde(default)]
    pub ring_dropped: u64,
    #[serde(default)]
    pub sancov_truncated: bool,
    #[serde(default)]
    pub sancov_dropped: u64,
}

/// Captured main-thread RunLoop stall exceeding the configured frame budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HitchEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<f64>,
    pub code: String,
    pub duration_ms: f64,
    pub budget_ms: f64,
    pub sample_overhead_us: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_count: Option<u32>,
    pub frames: Vec<DemangledFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sampled_stacks: Vec<SampledStack>,
}

/// Summary of captured main-thread hitches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HitchReport {
    pub budget_ms: f64,
    pub max_hitch_ms: f64,
    pub hitches: Vec<HitchEvent>,
    #[serde(default)]
    pub hitches_truncated: bool,
    #[serde(default)]
    pub hitches_dropped: u64,
    #[serde(default)]
    pub ring_dropped: u64,
}

/// Measured SwiftUI view body evaluation counts and optional DWARF `File.swift:line` locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyEvaluationReport {
    pub total_evals: u64,
    pub discovered_body_symbols: u64,
    pub per_view: BTreeMap<String, u64>,
    #[serde(default)]
    pub dropped: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub per_view_locations: BTreeMap<String, BodyViewLocation>,
}

/// Recorded un-animated scroll offset jump or uncompensated content layout shift.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScrollAnchorJump {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<f64>,
    pub code: String,
    pub scroll_view: String,
    pub delta_pt: f64,
    pub previous_offset_pt: f64,
    pub current_offset_pt: f64,
    pub user_tracking: bool,
    pub animated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_y_pt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_x_pt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_size_delta_y_pt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_timestamp_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Recorded interaction target that produced zero observable side effects within its 300ms post-touch-up window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadInteractionTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<f64>,
    pub code: String,
    pub target: String,
    pub window_ms: f64,
    pub body_evals: u64,
    pub scroll_or_route_events: u64,
    pub side_effect_signals: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_view_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessibility_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occluding_view: Option<String>,
}

/// Recorded post-settle RunLoop timer/callback spin event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleCpuSpin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<f64>,
    pub code: String,
    pub callbacks_in_window: u64,
    pub window_ms: f64,
    pub settle_ms: f64,
}

/// Measured idle quiescence evaluation result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleQuiescenceReport {
    pub quiescent: bool,
    pub spins: Vec<IdleCpuSpin>,
}

/// Recorded single-process trait sweep execution step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraitSweepRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<f64>,
    pub override_id: String,
    pub style: String,
    pub dynamic_type: String,
    pub direction: String,
    pub width_pt: u32,
    pub height_pt: u32,
}

/// Combined runtime feel, physics, and visual stability audit report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeelAuditReport {
    pub probe_metadata: MetricState<ProbeMetadata>,
    pub hitches: MetricState<HitchReport>,
    pub body_evaluations: MetricState<BodyEvaluationReport>,
    pub discovered_body_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sancov_counts: Vec<SancovPcCounter>,
    pub scroll_jumps: MetricState<Vec<ScrollAnchorJump>>,
    pub dead_interactions: MetricState<Vec<DeadInteractionTarget>>,
    pub idle_quiescence: MetricState<IdleQuiescenceReport>,
    pub visual_stability: MetricState<VisualStabilityReport>,
    pub keyboard_geometry: MetricState<KeyboardDetachReport>,
    pub trait_sweeps: Vec<TraitSweepRecord>,
}

/// Alias matching the runtime profiler specification (`FeelReport`).
pub type FeelReport = FeelAuditReport;
