use crate::flicker::{analyze_frame_sequence, RgbaFrame, VisualStabilityReport};
use crate::probe_source::{
    validate_keyboard_detach_gap, KeyboardDetachReport, KeyboardGeometrySample,
    DEFAULT_HITCH_BUDGET_120HZ_MS, DEFAULT_HITCH_BUDGET_60HZ_MS,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use xcloom_sym::{DsymIndex, SwiftUiBodyWitnessKind};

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

fn strip_compiler_clone_suffix(sym: &str) -> &str {
    for marker in [".cold", ".llvm.", ".isra.", ".part.", ".constprop."] {
        if let Some(idx) = sym.find(marker)
            && idx > 0
        {
            return &sym[..idx];
        }
    }
    sym
}

/// Demangle a raw Mach-O / `dladdr` Swift, C++, or Rust symbol in-process.
pub fn demangle_symbol(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let base = strip_compiler_clone_suffix(trimmed);
    for cand in [base, trimmed] {
        let dem = symbolic_demangle::demangle(cand);
        if dem != cand {
            return dem.into_owned();
        }

        if let Some(stripped) = cand.strip_prefix('_') {
            if stripped.starts_with("$s")
                || stripped.starts_with("$S")
                || stripped.starts_with("$e")
                || stripped.starts_with("_T0")
                || stripped.starts_with("_Z")
                || stripped.starts_with("_R")
            {
                let dem2 = symbolic_demangle::demangle(stripped);
                if dem2 != stripped {
                    return dem2.into_owned();
                }
            }
            if let Some(rest) = stripped.strip_prefix("$e") {
                let synth = format!("$s{rest}");
                let dem_e = symbolic_demangle::demangle(&synth);
                if dem_e != synth {
                    return dem_e.into_owned();
                }
            }
        }

        if let Some(rest) = cand.strip_prefix("$e") {
            let synth = format!("$s{rest}");
            let dem_e = symbolic_demangle::demangle(&synth);
            if dem_e != synth {
                return dem_e.into_owned();
            }
        }
    }

    trimmed.to_string()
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
struct RawSampledStack {
    sample_count: u32,
    frames: Vec<CapturedFrame>,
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

/// Demangle all captured frames in a hitch stack trace while preserving ASLR UUID/load/offset fields.
pub fn demangle_stack_frames(frames: &[CapturedFrame]) -> Vec<DemangledFrame> {
    frames
        .iter()
        .map(|f| {
            let demangled_symbol = f.symbol.as_deref().map(demangle_symbol);
            DemangledFrame {
                address: f.address.clone(),
                raw_symbol: f.symbol.clone(),
                demangled_symbol,
                image: f.image.clone(),
                image_uuid: f.image_uuid.clone(),
                image_load_address: f.image_load_address.clone(),
                pc_offset: f.pc_offset,
                file: None,
                line: None,
                column: None,
            }
        })
        .collect()
}

/// Compute the DWARF lookup offset for a captured stack frame.
///
/// Frame `0` is the interrupted PC and is resolved as-is. Frames `>= 1` are return
/// addresses pointing to the instruction after the call site, so subtract `1` byte
/// (saturating at `0`) to attribute the call instruction's line and symbol while
/// keeping the raw `pc_offset` untouched for display.
pub fn dwarf_lookup_offset_for_frame(pc_offset: u64, frame_index: usize) -> u64 {
    if frame_index >= 1 {
        pc_offset.saturating_sub(1)
    } else {
        pc_offset
    }
}

fn resolve_frame_with_symbolicator<F>(
    frame: &mut DemangledFrame,
    frame_index: usize,
    mut symbolicate: F,
) -> bool
where
    F: FnMut(&str, u64) -> Option<xcloom_sym::SymbolicatedLocation>,
{
    let Some(uuid) = frame.image_uuid.as_deref().filter(|u| !u.trim().is_empty()) else {
        return false;
    };
    let effective_offset = frame.pc_offset.or_else(|| {
        let addr = xcloom_sym::parse_hex_or_dec_u64(&frame.address).ok()?;
        let load = xcloom_sym::parse_hex_or_dec_u64(frame.image_load_address.as_deref()?).ok()?;
        let clean_addr = xcloom_sym::strip_arm64e_pac_with_base(addr, load);
        let clean_load = xcloom_sym::strip_arm64e_pac(load);
        (clean_addr >= clean_load).then_some(clean_addr - clean_load)
    });
    let Some(raw_pc_offset) = effective_offset else {
        return false;
    };
    let lookup_offset = dwarf_lookup_offset_for_frame(raw_pc_offset, frame_index);

    let Some(mut loc) = symbolicate(uuid, lookup_offset) else {
        return false;
    };
    if !loc.resolved {
        return false;
    }

    // ARM64 non-leaf frames record `LR = call_site + 4`, and Swift 6 emits DWARF `.loc file 0`
    // (`line == None`) across generic iterator / witness call blocks (up to ~128–200 bytes in
    // `-Onone`). Step back by 4-byte instruction words within the same symbol to recover the
    // enclosing statement line without ever crossing into an adjacent function.
    let has_concrete_line = |l: &xcloom_sym::SymbolicatedLocation| -> bool {
        l.line.unwrap_or(0) > 0 || l.frames.iter().any(|fr| fr.line.unwrap_or(0) > 0)
    };
    if !has_concrete_line(&loc) {
        for step in 1u64..=64 {
            let Some(prev_off) = lookup_offset.checked_sub(step * 4) else {
                break;
            };
            let Some(cand) = symbolicate(uuid, prev_off) else {
                break;
            };
            if !cand.resolved || cand.symbol != loc.symbol {
                break;
            }
            if has_concrete_line(&cand) {
                loc = cand;
                break;
            }
        }
    }

    let resolved_sym = loc
        .frames
        .first()
        .map(|fr| fr.function.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(loc.symbol.as_str());
    if !resolved_sym.is_empty() {
        let crossed_function_boundary = frame_index >= 1
            && lookup_offset != raw_pc_offset
            && symbolicate(uuid, raw_pc_offset)
                .is_some_and(|raw_loc| raw_loc.resolved && raw_loc.symbol != loc.symbol);
        if frame.demangled_symbol.is_none() || crossed_function_boundary {
            frame.demangled_symbol = Some(resolved_sym.to_string());
        }
    }

    // Prefer innermost frame with a concrete (non-`<compiler-generated>`) file and non-zero line.
    if let Some(best_inlined) = loc.frames.iter().find(|fr| {
        fr.line.unwrap_or(0) > 0
            && fr
                .file
                .as_deref()
                .is_some_and(|f| !f.is_empty() && !f.contains("<compiler-generated>"))
    }) {
        frame.file = best_inlined.file.clone();
        frame.line = best_inlined.line;
        frame.column = best_inlined.column;
    } else if (loc.line.unwrap_or(0) > 0
        && loc
            .file
            .as_deref()
            .is_some_and(|f| !f.is_empty() && !f.contains("<compiler-generated>")))
        || frame.file.is_none()
    {
        frame.file = loc.file;
        frame.line = loc.line;
        frame.column = loc.column;
    }

    true
}

/// Resolve a single [`SampledFrame`] (`(image_uuid, pc_offset)`) at `frame_index` against a
/// `.dSYM` or unstripped Mach-O [`DsymIndex`] into exact `File.swift:line` and symbol name.
///
/// Frame `0` resolves `pc_offset` as-is; frames `>= 1` resolve `pc_offset.saturating_sub(1)`
/// while keeping the raw `pc_offset` on `frame` for display.
pub fn resolve_frame_with_dsym_at_index(
    frame: &mut DemangledFrame,
    dsym: &DsymIndex,
    frame_index: usize,
) -> bool {
    resolve_frame_with_symbolicator(frame, frame_index, |uuid, off| {
        dsym.symbolicate_uuid_offset(uuid, off)
    })
}

/// Resolve a single [`SampledFrame`] (`(image_uuid, pc_offset)`) against a `.dSYM` or unstripped
/// Mach-O [`DsymIndex`] into exact `File.swift:line` and symbol name.
pub fn resolve_frame_with_dsym(frame: &mut DemangledFrame, dsym: &DsymIndex) -> bool {
    resolve_frame_with_dsym_at_index(frame, dsym, 0)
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

#[derive(Debug, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum RawProbeEvent {
    ProbeInit {
        #[serde(default)]
        ts_ms: Option<f64>,
        #[serde(default)]
        epoch_ms: Option<u64>,
        pid: i32,
        hitch_budget_ms: f64,
        idle_settle_ms: f64,
        body_counter_state: String,
        discovered_body_symbols: u64,
        scanned_user_images: u64,
        skipped_shared_cache_images: u64,
        mach_arch: String,
        #[serde(default)]
        observer_active: bool,
        #[serde(default)]
        watcher_active: bool,
        #[serde(default)]
        runloop_iterations: u64,
        #[serde(default)]
        scroll_hook_calls: u64,
        #[serde(default)]
        interaction_hook_calls: u64,
    },
    Hitch {
        #[serde(default)]
        ts_ms: Option<f64>,
        code: String,
        duration_ms: f64,
        budget_ms: f64,
        sample_overhead_us: f64,
        #[serde(default)]
        sample_count: Option<u32>,
        frames: Vec<CapturedFrame>,
        #[serde(default)]
        sampled_stacks: Vec<RawSampledStack>,
    },
    BodyEvalSummary {
        #[allow(dead_code)]
        #[serde(default)]
        ts_ms: Option<f64>,
        state: String,
        reason: Option<String>,
        total_evals: u64,
        discovered_body_symbols: u64,
        #[serde(default)]
        discovered_body_symbol_names: Vec<String>,
        per_view: BTreeMap<String, u64>,
        #[serde(default)]
        sancov_truncated: bool,
        #[serde(default)]
        sancov_dropped: u64,
        #[serde(default)]
        sancov_counts: Vec<SancovPcCounter>,
    },
    ScrollAnchorJump {
        #[serde(default)]
        ts_ms: Option<f64>,
        code: String,
        scroll_view: String,
        delta_pt: f64,
        previous_offset_pt: f64,
        current_offset_pt: f64,
        user_tracking: bool,
        animated: bool,
        #[serde(default)]
        delta_y_pt: Option<f64>,
        #[serde(default)]
        delta_x_pt: Option<f64>,
        #[serde(default)]
        content_size_delta_y_pt: Option<f64>,
        #[serde(default)]
        frame_timestamp_ms: Option<f64>,
        #[serde(default)]
        reason: Option<String>,
    },
    DeadInteractionTarget {
        #[serde(default)]
        ts_ms: Option<f64>,
        code: String,
        target: String,
        window_ms: f64,
        body_evals: u64,
        scroll_or_route_events: u64,
        side_effect_signals: u64,
        #[serde(default)]
        hit_view_class: Option<String>,
        #[serde(default)]
        accessibility_label: Option<String>,
        #[serde(default)]
        occluding_view: Option<String>,
    },
    IdleCpuSpin {
        #[serde(default)]
        ts_ms: Option<f64>,
        code: String,
        callbacks_in_window: u64,
        window_ms: f64,
        settle_ms: f64,
    },
    TraitSweepStep {
        #[serde(default)]
        ts_ms: Option<f64>,
        override_id: String,
        style: String,
        dynamic_type: String,
        direction: String,
        width_pt: u32,
        height_pt: u32,
    },
    ProbeSummary {
        #[serde(default)]
        ts_ms: Option<f64>,
        #[allow(dead_code)]
        #[serde(default)]
        epoch_ms: Option<u64>,
        #[allow(dead_code)]
        total_hitches: usize,
        #[serde(default)]
        hitches_truncated: bool,
        #[serde(default)]
        hitches_dropped: u64,
        #[serde(default)]
        ring_dropped: u64,
        #[serde(default)]
        sancov_truncated: bool,
        #[serde(default)]
        sancov_dropped: u64,
        max_hitch_ms: f64,
        body_counter_state: String,
        body_counter_reason: Option<String>,
        total_body_evals: u64,
        discovered_body_symbols: u64,
        #[allow(dead_code)]
        #[serde(default)]
        scroll_jump_count: Option<usize>,
        #[allow(dead_code)]
        dead_tap_count: usize,
        #[allow(dead_code)]
        idle_spin_count: usize,
        idle_quiescence_checked: bool,
        idle_quiescent: bool,
        #[serde(default)]
        observer_active: bool,
        #[serde(default)]
        watcher_active: bool,
        #[serde(default)]
        runloop_iterations: u64,
        #[serde(default)]
        scroll_hook_calls: u64,
        #[serde(default)]
        interaction_hook_calls: u64,
    },
}

fn format_body_partial_reason(ring_dropped: u64, sancov_dropped: u64) -> String {
    if sancov_dropped > 0 && ring_dropped > 0 {
        format!(
            "SanitizerCoverage snapshot truncated ({sancov_dropped} function counter(s) dropped) and lock-free body evaluation ring overflowed ({ring_dropped} event(s) dropped); per_view counts are incomplete"
        )
    } else if sancov_dropped > 0 {
        format!(
            "SanitizerCoverage snapshot truncated ({sancov_dropped} function counter(s) dropped); per_view counts are incomplete"
        )
    } else {
        format!(
            "lock-free body evaluation ring overflowed ({ring_dropped} event(s) dropped); per_view counts are incomplete"
        )
    }
}

impl FeelAuditReport {
    /// Construct an explicitly unavailable report when no probe output or frames exist.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        let msg = reason.into();
        Self {
            probe_metadata: MetricState::unavailable(msg.clone()),
            hitches: MetricState::unavailable(msg.clone()),
            body_evaluations: MetricState::unavailable(msg.clone()),
            discovered_body_symbols: Vec::new(),
            sancov_counts: Vec::new(),
            scroll_jumps: MetricState::unavailable(msg.clone()),
            dead_interactions: MetricState::unavailable(msg.clone()),
            idle_quiescence: MetricState::unavailable(msg.clone()),
            visual_stability: MetricState::unavailable(
                "no RGBA frame sequence was supplied for visual stability analysis",
            ),
            keyboard_geometry: MetricState::unavailable(
                "no keyboard geometry frame pairs were supplied",
            ),
            trait_sweeps: Vec::new(),
        }
    }

    /// Parse a JSONL report emitted by `libXCLoomFeelProbe.dylib` and demangle all stack frames.
    pub fn from_probe_jsonl(jsonl: &str) -> Result<Self> {
        if jsonl.trim().is_empty() {
            return Ok(Self::unavailable("probe JSONL report is empty"));
        }

        let mut metadata: Option<ProbeMetadata> = None;
        let mut hitches = Vec::new();
        let mut max_hitch_ms = 0.0f64;
        let mut scroll_jumps = Vec::new();
        let mut dead_interactions = Vec::new();
        let mut idle_spins = Vec::new();
        let mut trait_sweeps = Vec::new();
        let mut raw_sancov_counts = Vec::new();

        let mut body_eval_state: Option<MetricState<BodyEvaluationReport>> = None;
        let mut discovered_body_symbols_demangled = Vec::new();
        let mut idle_checked = false;
        let mut idle_quiescent = false;
        let mut saw_summary = false;
        let mut summary_observer_active = false;
        let mut summary_watcher_active = false;
        let mut summary_runloop_iterations = 0u64;
        let mut summary_scroll_hook_calls = 0u64;
        let mut summary_interaction_hook_calls = 0u64;
        let mut summary_hitches_truncated = false;
        let mut summary_hitches_dropped = 0u64;
        let mut summary_ring_dropped = 0u64;
        let mut summary_sancov_truncated = false;
        let mut summary_sancov_dropped = 0u64;

        for (line_idx, raw_line) in jsonl.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let ev: RawProbeEvent = serde_json::from_str(line).with_context(|| {
                format!("parsing feel probe JSONL line {}: {}", line_idx + 1, line)
            })?;

            match ev {
                RawProbeEvent::ProbeInit {
                    ts_ms,
                    epoch_ms,
                    pid,
                    hitch_budget_ms,
                    idle_settle_ms,
                    body_counter_state,
                    discovered_body_symbols,
                    scanned_user_images,
                    skipped_shared_cache_images,
                    mach_arch,
                    observer_active,
                    watcher_active,
                    runloop_iterations,
                    scroll_hook_calls,
                    interaction_hook_calls,
                } => {
                    metadata = Some(ProbeMetadata {
                        pid,
                        hitch_budget_ms,
                        idle_settle_ms,
                        body_counter_state,
                        discovered_body_symbols,
                        scanned_user_images,
                        skipped_shared_cache_images,
                        mach_arch,
                        observer_active,
                        watcher_active,
                        runloop_iterations,
                        scroll_hook_calls,
                        interaction_hook_calls,
                        ts_ms,
                        epoch_ms,
                        summary_ts_ms: None,
                        hitches_truncated: false,
                        hitches_dropped: 0,
                        ring_dropped: 0,
                        sancov_truncated: false,
                        sancov_dropped: 0,
                    });
                }
                RawProbeEvent::Hitch {
                    ts_ms,
                    code,
                    duration_ms,
                    budget_ms,
                    sample_overhead_us,
                    sample_count,
                    frames,
                    sampled_stacks,
                } => {
                    if duration_ms > max_hitch_ms {
                        max_hitch_ms = duration_ms;
                    }
                    let converted_stacks = sampled_stacks
                        .into_iter()
                        .map(|st| SampledStack {
                            sample_count: st.sample_count,
                            frames: demangle_stack_frames(&st.frames),
                        })
                        .collect();
                    hitches.push(HitchEvent {
                        ts_ms,
                        code,
                        duration_ms,
                        budget_ms,
                        sample_overhead_us,
                        sample_count,
                        frames: demangle_stack_frames(&frames),
                        sampled_stacks: converted_stacks,
                    });
                }
                RawProbeEvent::BodyEvalSummary {
                    state,
                    reason,
                    total_evals,
                    discovered_body_symbols,
                    discovered_body_symbol_names,
                    per_view,
                    sancov_truncated,
                    sancov_dropped,
                    sancov_counts,
                    ..
                } => {
                    discovered_body_symbols_demangled = discovered_body_symbol_names
                        .iter()
                        .map(|s| demangle_symbol(s))
                        .collect();
                    summary_sancov_truncated =
                        summary_sancov_truncated || sancov_truncated || sancov_dropped > 0;
                    summary_sancov_dropped = summary_sancov_dropped.max(sancov_dropped);
                    raw_sancov_counts = sancov_counts;
                    if state == "measured" {
                        body_eval_state = Some(MetricState::measured(BodyEvaluationReport {
                            total_evals,
                            discovered_body_symbols,
                            per_view,
                            dropped: 0,
                            per_view_locations: BTreeMap::new(),
                        }));
                    } else {
                        body_eval_state =
                            Some(MetricState::unavailable(reason.unwrap_or_else(|| {
                                format!("body evaluation counter state is '{state}'")
                            })));
                    }
                }
                RawProbeEvent::ScrollAnchorJump {
                    ts_ms,
                    code,
                    scroll_view,
                    delta_pt,
                    previous_offset_pt,
                    current_offset_pt,
                    user_tracking,
                    animated,
                    delta_y_pt,
                    delta_x_pt,
                    content_size_delta_y_pt,
                    frame_timestamp_ms,
                    reason,
                } => {
                    scroll_jumps.push(ScrollAnchorJump {
                        ts_ms,
                        code,
                        scroll_view,
                        delta_pt,
                        previous_offset_pt,
                        current_offset_pt,
                        user_tracking,
                        animated,
                        delta_y_pt,
                        delta_x_pt,
                        content_size_delta_y_pt,
                        frame_timestamp_ms,
                        reason,
                    });
                }
                RawProbeEvent::DeadInteractionTarget {
                    ts_ms,
                    code,
                    target,
                    window_ms,
                    body_evals,
                    scroll_or_route_events,
                    side_effect_signals,
                    hit_view_class,
                    accessibility_label,
                    occluding_view,
                } => {
                    dead_interactions.push(DeadInteractionTarget {
                        ts_ms,
                        code,
                        target,
                        window_ms,
                        body_evals,
                        scroll_or_route_events,
                        side_effect_signals,
                        hit_view_class,
                        accessibility_label,
                        occluding_view,
                    });
                }
                RawProbeEvent::IdleCpuSpin {
                    ts_ms,
                    code,
                    callbacks_in_window,
                    window_ms,
                    settle_ms,
                } => {
                    idle_spins.push(IdleCpuSpin {
                        ts_ms,
                        code,
                        callbacks_in_window,
                        window_ms,
                        settle_ms,
                    });
                }
                RawProbeEvent::TraitSweepStep {
                    ts_ms,
                    override_id,
                    style,
                    dynamic_type,
                    direction,
                    width_pt,
                    height_pt,
                } => {
                    trait_sweeps.push(TraitSweepRecord {
                        ts_ms,
                        override_id,
                        style,
                        dynamic_type,
                        direction,
                        width_pt,
                        height_pt,
                    });
                }
                RawProbeEvent::ProbeSummary {
                    ts_ms,
                    hitches_truncated,
                    hitches_dropped,
                    ring_dropped,
                    sancov_truncated,
                    sancov_dropped,
                    max_hitch_ms: summary_max,
                    body_counter_state,
                    body_counter_reason,
                    total_body_evals,
                    discovered_body_symbols,
                    idle_quiescence_checked,
                    idle_quiescent: summary_quiescent,
                    observer_active,
                    watcher_active,
                    runloop_iterations,
                    scroll_hook_calls,
                    interaction_hook_calls,
                    ..
                } => {
                    saw_summary = true;
                    summary_observer_active = observer_active;
                    summary_watcher_active = watcher_active;
                    summary_runloop_iterations = runloop_iterations;
                    summary_scroll_hook_calls = scroll_hook_calls;
                    summary_interaction_hook_calls = interaction_hook_calls;
                    summary_hitches_truncated = hitches_truncated || hitches_dropped > 0;
                    summary_hitches_dropped = hitches_dropped;
                    summary_ring_dropped = ring_dropped;
                    summary_sancov_truncated =
                        summary_sancov_truncated || sancov_truncated || sancov_dropped > 0;
                    summary_sancov_dropped = summary_sancov_dropped.max(sancov_dropped);
                    if let Some(ref mut m) = metadata {
                        m.observer_active = observer_active;
                        m.watcher_active = watcher_active;
                        m.runloop_iterations = runloop_iterations;
                        m.scroll_hook_calls = scroll_hook_calls;
                        m.interaction_hook_calls = interaction_hook_calls;
                        m.hitches_truncated = summary_hitches_truncated;
                        m.hitches_dropped = summary_hitches_dropped;
                        m.ring_dropped = summary_ring_dropped;
                        m.sancov_truncated = summary_sancov_truncated;
                        m.sancov_dropped = summary_sancov_dropped;
                        if ts_ms.is_some() {
                            m.summary_ts_ms = ts_ms;
                        }
                        if body_counter_state == "measured" {
                            m.body_counter_state = body_counter_state.clone();
                        }
                    }
                    if summary_max > max_hitch_ms {
                        max_hitch_ms = summary_max;
                    }
                    idle_checked = idle_quiescence_checked;
                    idle_quiescent = summary_quiescent && idle_spins.is_empty();
                    if body_eval_state.is_none() {
                        if body_counter_state == "measured" {
                            body_eval_state = Some(MetricState::measured(BodyEvaluationReport {
                                total_evals: total_body_evals,
                                discovered_body_symbols,
                                per_view: BTreeMap::new(),
                                dropped: 0,
                                per_view_locations: BTreeMap::new(),
                            }));
                        } else {
                            body_eval_state = Some(MetricState::unavailable(
                                body_counter_reason.unwrap_or_else(|| {
                                    format!(
                                        "body evaluation counter state is '{body_counter_state}'"
                                    )
                                }),
                            ));
                        }
                    }
                }
            }
        }

        if metadata.is_none() && !saw_summary {
            return Ok(Self::unavailable(
                "probe JSONL report is missing probe_init and probe_summary records",
            ));
        }

        if let Some(ref mut m) = metadata {
            m.sancov_truncated = summary_sancov_truncated || summary_sancov_dropped > 0;
            m.sancov_dropped = summary_sancov_dropped;
        }

        let budget_ms = metadata
            .as_ref()
            .map(|m| m.hitch_budget_ms)
            .unwrap_or(DEFAULT_HITCH_BUDGET_120HZ_MS);

        let has_metadata = metadata.is_some();
        let probe_metadata = match metadata {
            Some(m) => MetricState::measured(m),
            None => MetricState::unavailable("probe_init record missing from probe output"),
        };

        let effective_sancov_dropped =
            summary_sancov_dropped.max(u64::from(summary_sancov_truncated));
        let total_body_dropped = summary_ring_dropped.saturating_add(effective_sancov_dropped);

        let body_evaluations = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; body evaluation provenance unverified",
            )
        } else {
            match body_eval_state {
                Some(MetricState::Measured { mut value }) if total_body_dropped > 0 => {
                    value.dropped = total_body_dropped;
                    MetricState::partial(
                        value,
                        total_body_dropped,
                        format_body_partial_reason(summary_ring_dropped, effective_sancov_dropped),
                    )
                }
                Some(state) => state,
                None => {
                    MetricState::unavailable("body_eval_summary record missing from probe output")
                }
            }
        };

        let idle_quiescence = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; idle quiescence provenance unverified",
            )
        } else if idle_checked || !idle_spins.is_empty() {
            MetricState::measured(IdleQuiescenceReport {
                quiescent: idle_quiescent && idle_spins.is_empty(),
                spins: idle_spins,
            })
        } else {
            MetricState::unavailable(
                "idle quiescence check was not executed during this probe session",
            )
        };

        let hitches_state = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; hitch sampling budget unverified",
            )
        } else if !saw_summary {
            MetricState::unavailable(
                "probe_summary record missing from probe output; hitch sampling completion unverified",
            )
        } else if !summary_observer_active
            || !summary_watcher_active
            || summary_runloop_iterations == 0
        {
            MetricState::unavailable(format!(
                "hitch sampler did not observe active main-thread RunLoop execution (observer_active={summary_observer_active}, watcher_active={summary_watcher_active}, runloop_iterations={summary_runloop_iterations})"
            ))
        } else {
            MetricState::measured(HitchReport {
                budget_ms,
                max_hitch_ms,
                hitches,
                hitches_truncated: summary_hitches_truncated,
                hitches_dropped: summary_hitches_dropped,
                ring_dropped: summary_ring_dropped,
            })
        };

        let scroll_jumps_state = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; scroll hook provenance unverified",
            )
        } else if !saw_summary {
            MetricState::unavailable(
                "probe_summary record missing from probe output; scroll hook coverage unverified",
            )
        } else if summary_scroll_hook_calls == 0 {
            MetricState::unavailable(SCROLL_JUMPS_UNAVAILABLE_REASON)
        } else {
            MetricState::measured(scroll_jumps)
        };

        let dead_interactions_state = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; interaction hook provenance unverified",
            )
        } else if !saw_summary {
            MetricState::unavailable(
                "probe_summary record missing from probe output; interaction hook coverage unverified",
            )
        } else if summary_interaction_hook_calls == 0 {
            MetricState::unavailable(
                "no xcloom_feel_begin_interaction hook calls were observed during this probe session",
            )
        } else {
            MetricState::measured(dead_interactions)
        };

        Ok(Self {
            probe_metadata,
            hitches: hitches_state,
            body_evaluations,
            discovered_body_symbols: discovered_body_symbols_demangled,
            sancov_counts: raw_sancov_counts,
            scroll_jumps: scroll_jumps_state,
            dead_interactions: dead_interactions_state,
            idle_quiescence,
            visual_stability: MetricState::unavailable(
                "no RGBA frame sequence was supplied for visual stability analysis",
            ),
            keyboard_geometry: MetricState::unavailable(
                "no keyboard geometry frame pairs were supplied",
            ),
            trait_sweeps,
        })
    }

    /// Parse a probe JSONL report and immediately resolve ASLR hitch frames and SanitizerCoverage
    /// `SwiftUI.View.body` / `SwiftUI.ViewModifier.body` witness counts against `dsym`.
    pub fn from_probe_jsonl_with_dsym(jsonl: &str, dsym: &DsymIndex) -> Result<Self> {
        let mut rep = Self::from_probe_jsonl(jsonl)?;
        rep.resolve_with_dsym(dsym);
        Ok(rep)
    }

    /// Load a probe report file from disk, returning `MetricState::Unavailable` fields on missing output.
    pub fn from_probe_report_path(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(content) => match Self::from_probe_jsonl(&content) {
                Ok(report) => report,
                Err(err) => Self::unavailable(format!(
                    "failed to parse probe report at {}: {err}",
                    path.display()
                )),
            },
            Err(err) => Self::unavailable(format!(
                "probe report missing or unreadable at {}: {err}",
                path.display()
            )),
        }
    }

    /// Load a probe report file from disk and enrich hitch frames + SanitizerCoverage SwiftUI
    /// `View.body` heatmap against `dsym`.
    pub fn from_probe_report_path_with_dsym(path: &Path, dsym: &DsymIndex) -> Self {
        let mut rep = Self::from_probe_report_path(path);
        rep.resolve_with_dsym(dsym);
        rep
    }

    /// Resolve ASLR-safe `(image_uuid, pc_offset)` hitch frames to exact `File.swift:line` and
    /// convert raw SanitizerCoverage counters into exact `SwiftUI.View.body` / `ViewModifier.body`
    /// evaluation heatmaps (`body_counter_state: "measured"` or `MetricState::Partial` when truncated).
    pub fn resolve_with_dsym(&mut self, dsym: &DsymIndex) {
        // 1. Enrich hitch stack frames and 3ms sampled stacks with DWARF `File.swift:line`.
        //    Frame 0 resolves pc_offset as-is; frames >= 1 resolve pc_offset.saturating_sub(1).
        match &mut self.hitches {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                for hitch in &mut value.hitches {
                    for (frame_idx, frame) in hitch.frames.iter_mut().enumerate() {
                        resolve_frame_with_dsym_at_index(frame, dsym, frame_idx);
                    }
                    for stack in &mut hitch.sampled_stacks {
                        for (frame_idx, frame) in stack.frames.iter_mut().enumerate() {
                            resolve_frame_with_dsym_at_index(frame, dsym, frame_idx);
                        }
                    }
                }
            }
            MetricState::Unavailable { .. } => {}
        }

        // 2. Filter compiler SanitizerCoverage counters strictly through SwiftUI View/ViewModifier
        //    protocol witness thunks (`TW`), mapping each view to its concrete DWARF `File.swift:line`.
        self.resolve_sancov_counts_with(
            |uuid| dsym.get_by_uuid(uuid).is_some(),
            |uuid, pc_offset| dsym.resolve_swiftui_body_witness(uuid, pc_offset),
        );
    }

    fn resolve_sancov_counts_with<H, R>(&mut self, mut has_uuid: H, mut resolve_witness: R)
    where
        H: FnMut(&str) -> bool,
        R: FnMut(&str, u64) -> Option<xcloom_sym::SwiftUiBodyWitnessInfo>,
    {
        if self.sancov_counts.is_empty() {
            return;
        }
        let has_verified_metadata = matches!(
            &self.probe_metadata,
            MetricState::Measured { .. } | MetricState::Partial { .. }
        );
        if !has_verified_metadata {
            return;
        }

        let mut any_uuid_matched = false;
        let mut per_view: BTreeMap<String, u64> = BTreeMap::new();
        let mut per_view_locations: BTreeMap<String, BodyViewLocation> = BTreeMap::new();
        let mut total_evals = 0u64;

        for entry in &self.sancov_counts {
            if entry.eval_count == 0 || entry.image_uuid.trim().is_empty() {
                continue;
            }
            if has_uuid(&entry.image_uuid) {
                any_uuid_matched = true;
            }
            if let Some(witness) = resolve_witness(&entry.image_uuid, entry.func_pc_offset) {
                *per_view.entry(witness.short_name.clone()).or_insert(0) += entry.eval_count;
                total_evals = total_evals.saturating_add(entry.eval_count);

                if !self
                    .discovered_body_symbols
                    .contains(&witness.demangled_symbol)
                {
                    self.discovered_body_symbols
                        .push(witness.demangled_symbol.clone());
                }

                let kind_str = match witness.kind {
                    SwiftUiBodyWitnessKind::View => "view",
                    SwiftUiBodyWitnessKind::ViewModifier => "view_modifier",
                };
                per_view_locations
                    .entry(witness.short_name)
                    .or_insert(BodyViewLocation {
                        qualified_type: witness.qualified_type,
                        kind: kind_str.to_string(),
                        file: witness.file,
                        line: witness.line,
                        column: witness.column,
                    });
            }
        }

        if !any_uuid_matched {
            return;
        }

        // Merge with any explicit `xcloom_feel_record_body_eval` counts if present.
        if let MetricState::Measured { value: existing }
        | MetricState::Partial {
            value: existing, ..
        } = &self.body_evaluations
        {
            for (k, &v) in &existing.per_view {
                if !per_view.contains_key(k) {
                    per_view.insert(k.clone(), v);
                    total_evals = total_evals.saturating_add(v);
                }
            }
        }

        let mut discovered_count = self.discovered_body_symbols.len() as u64;
        let mut meta_ring_dropped = 0u64;
        let mut meta_sancov_dropped = 0u64;
        let mut meta_sancov_truncated = false;
        if let MetricState::Measured { value: meta } | MetricState::Partial { value: meta, .. } =
            &mut self.probe_metadata
        {
            meta.body_counter_state = "measured".to_string();
            meta_ring_dropped = meta.ring_dropped;
            meta_sancov_dropped = meta.sancov_dropped;
            meta_sancov_truncated = meta.sancov_truncated;
            if meta.discovered_body_symbols > discovered_count {
                discovered_count = meta.discovered_body_symbols;
            } else {
                meta.discovered_body_symbols = discovered_count;
            }
        }

        let effective_sancov_dropped = meta_sancov_dropped.max(u64::from(meta_sancov_truncated));
        let total_dropped = effective_sancov_dropped.saturating_add(meta_ring_dropped);

        let body_report = BodyEvaluationReport {
            total_evals,
            discovered_body_symbols: discovered_count.max(per_view.len() as u64),
            per_view,
            dropped: total_dropped,
            per_view_locations,
        };
        if total_dropped > 0 {
            self.body_evaluations = MetricState::partial(
                body_report,
                total_dropped,
                format_body_partial_reason(meta_ring_dropped, effective_sancov_dropped),
            );
        } else {
            self.body_evaluations = MetricState::measured(body_report);
        }
    }

    /// Attach frame-sequence visual flicker and sibling jitter analysis.
    pub fn with_visual_frames(mut self, frames: &[RgbaFrame]) -> Self {
        self.visual_stability = analyze_frame_sequence(frames);
        self
    }

    /// Attach keyboard-to-input-accessory geometry gap validation.
    pub fn with_keyboard_samples(
        mut self,
        samples: &[KeyboardGeometrySample],
        max_allowed_gap_pt: f64,
    ) -> Self {
        self.keyboard_geometry = validate_keyboard_detach_gap(samples, max_allowed_gap_pt);
        self
    }
}

/// Pass/fail thresholds for runtime feel, responsiveness, and visual stability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeelBudget {
    pub max_body_evals_per_action: u64,
    pub max_hitch_ms: f64,
    pub allow_scroll_jumps: bool,
    pub allow_visual_flicker: bool,
    pub require_idle_quiescence: bool,
    pub allow_dead_interactions: bool,
    pub max_keyboard_detach_gap_pt: f64,
}

impl FeelBudget {
    /// Strict 120Hz budget enforcing zero scroll jumps, zero flicker, zero dead taps, and idle quiescence.
    pub fn strict() -> Self {
        Self {
            max_body_evals_per_action: 4,
            max_hitch_ms: DEFAULT_HITCH_BUDGET_120HZ_MS,
            allow_scroll_jumps: false,
            allow_visual_flicker: false,
            require_idle_quiescence: true,
            allow_dead_interactions: false,
            max_keyboard_detach_gap_pt: 1.0,
        }
    }

    /// Strict 60Hz budget (`16.67ms` frame time) with identical stability invariants.
    pub fn sixty_hz() -> Self {
        Self {
            max_hitch_ms: DEFAULT_HITCH_BUDGET_60HZ_MS,
            ..Self::strict()
        }
    }

    /// Evaluate a [`FeelAuditReport`] against this budget.
    pub fn evaluate(&self, report: &FeelAuditReport) -> BudgetEvaluation {
        let mut violations = Vec::new();
        let mut unavailable_metrics = Vec::new();
        let mut measured_domains = 0usize;

        let verified_meta: Result<&ProbeMetadata, String> = match &report.probe_metadata {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                if value.pid <= 0 {
                    Err(format!(
                        "probe_metadata has invalid pid {} (expected > 0)",
                        value.pid
                    ))
                } else if value.mach_arch.trim().is_empty() {
                    Err("probe_metadata has empty mach_arch".to_string())
                } else if !value.hitch_budget_ms.is_finite() || value.hitch_budget_ms <= 0.0 {
                    Err(format!(
                        "probe_metadata has invalid hitch_budget_ms {}",
                        value.hitch_budget_ms
                    ))
                } else {
                    Ok(value)
                }
            }
            MetricState::Unavailable { reason } => {
                Err(format!("probe_metadata is unavailable ({reason})"))
            }
        };

        match &report.hitches {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match &verified_meta {
                    Err(meta_reason) => {
                        let detail = format!(
                            "hitches reported as measured without verified probe_metadata: {meta_reason}"
                        );
                        unavailable_metrics.push(format!("hitches: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(meta) => {
                        if !meta.observer_active
                            || !meta.watcher_active
                            || meta.runloop_iterations == 0
                        {
                            let detail = format!(
                                "hitches reported as measured without active main-thread RunLoop sampler evidence (observer_active={}, watcher_active={}, runloop_iterations={})",
                                meta.observer_active, meta.watcher_active, meta.runloop_iterations
                            );
                            unavailable_metrics.push(format!("hitches: {detail}"));
                            violations.push(BudgetViolation {
                                code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                                detail,
                            });
                        } else if !value.budget_ms.is_finite()
                            || value.budget_ms <= 0.0
                            || meta.hitch_budget_ms.max(value.budget_ms) > self.max_hitch_ms + 1e-6
                        {
                            let collected_budget_ms = meta.hitch_budget_ms.max(value.budget_ms);
                            let reason = format!(
                                "probe collected hitches at {:.2}ms threshold, looser than evaluation budget {:.2}ms; stalls between {:.2}ms and {:.2}ms were not recorded",
                                collected_budget_ms,
                                self.max_hitch_ms,
                                self.max_hitch_ms,
                                collected_budget_ms
                            );
                            unavailable_metrics.push(format!("hitches: {reason}"));
                            violations.push(BudgetViolation {
                                code: "HITCH_BUDGET_MISMATCH".to_string(),
                                detail: reason,
                            });
                        } else {
                            measured_domains += 1;
                        }
                    }
                }
                for h in &value.hitches {
                    if h.duration_ms > self.max_hitch_ms {
                        let top_frame = h
                            .frames
                            .first()
                            .and_then(|f| f.demangled_symbol.as_deref())
                            .unwrap_or("<unresolved>");
                        let loc_suffix = h
                            .frames
                            .first()
                            .and_then(|f| {
                                let file = f.file.as_deref()?;
                                let line = f.line?;
                                let base = file.rsplit('/').next().unwrap_or(file);
                                Some(format!(" at {base}:{line}"))
                            })
                            .unwrap_or_default();
                        violations.push(BudgetViolation {
                            code: "MAIN_THREAD_HITCH".to_string(),
                            detail: format!(
                                "main-thread stall {:.2}ms exceeded budget {:.2}ms (top frame: {}{})",
                                h.duration_ms, self.max_hitch_ms, top_frame, loc_suffix
                            ),
                        });
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                unavailable_metrics.push(format!("hitches: {reason}"));
            }
        }

        match &report.body_evaluations {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                if let MetricState::Partial {
                    dropped, reason, ..
                } = &report.body_evaluations
                {
                    unavailable_metrics.push(format!(
                        "body_evaluations (partial, dropped={dropped}): {reason}"
                    ));
                }
                match &verified_meta {
                    Err(meta_reason) => {
                        let detail = format!(
                            "body_evaluations reported as measured without verified probe_metadata: {meta_reason}"
                        );
                        unavailable_metrics.push(format!("body_evaluations: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(meta) => {
                        if meta.body_counter_state != "measured"
                            && value.total_evals == 0
                            && value.per_view.is_empty()
                        {
                            let detail = format!(
                                "body_evaluations reported as measured while probe_metadata body_counter_state is '{}' with 0 recorded evals",
                                meta.body_counter_state
                            );
                            unavailable_metrics.push(format!("body_evaluations: {detail}"));
                            violations.push(BudgetViolation {
                                code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                                detail,
                            });
                        } else {
                            measured_domains += 1;
                        }
                    }
                }
                for (view, &count) in &value.per_view {
                    if count > self.max_body_evals_per_action {
                        let loc_suffix = value
                            .per_view_locations
                            .get(view)
                            .and_then(|loc| {
                                let f = loc.file.as_deref()?;
                                let l = loc.line?;
                                let base = f.rsplit('/').next().unwrap_or(f);
                                Some(format!(" ({base}:{l})"))
                            })
                            .unwrap_or_default();
                        violations.push(BudgetViolation {
                            code: "EXCESSIVE_BODY_EVALS".to_string(),
                            detail: format!(
                                "view '{view}'{loc_suffix} evaluated body {count} times (limit: {})",
                                self.max_body_evals_per_action
                            ),
                        });
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                unavailable_metrics.push(format!("body_evaluations: {reason}"));
            }
        }

        match &report.scroll_jumps {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match &verified_meta {
                    Err(meta_reason) => {
                        let detail = format!(
                            "scroll_jumps reported as measured without verified probe_metadata: {meta_reason}"
                        );
                        unavailable_metrics.push(format!("scroll_jumps: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(meta) if meta.scroll_hook_calls == 0 => {
                        let detail =
                            "scroll_jumps reported as measured with scroll_hook_calls=0 in probe_metadata"
                                .to_string();
                        unavailable_metrics.push(format!("scroll_jumps: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(_) => {
                        measured_domains += 1;
                    }
                }
                if !self.allow_scroll_jumps {
                    for jump in value {
                        violations.push(BudgetViolation {
                            code: jump.code.clone(),
                            detail: format!(
                                "scroll view '{}' jumped {:.2}pt ({:.2} -> {:.2}) outside tracking/animation",
                                jump.scroll_view,
                                jump.delta_pt,
                                jump.previous_offset_pt,
                                jump.current_offset_pt
                            ),
                        });
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                unavailable_metrics.push(format!("scroll_jumps: {reason}"));
            }
        }

        match &report.dead_interactions {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match &verified_meta {
                    Err(meta_reason) => {
                        let detail = format!(
                            "dead_interactions reported as measured without verified probe_metadata: {meta_reason}"
                        );
                        unavailable_metrics.push(format!("dead_interactions: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(meta) if meta.interaction_hook_calls == 0 => {
                        let detail =
                            "dead_interactions reported as measured with interaction_hook_calls=0 in probe_metadata"
                                .to_string();
                        unavailable_metrics.push(format!("dead_interactions: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(_) => {
                        measured_domains += 1;
                    }
                }
                if !self.allow_dead_interactions {
                    for dead in value {
                        let occ = dead
                            .occluding_view
                            .as_deref()
                            .map(|o| format!(" [occluding_view: {o}]"))
                            .unwrap_or_default();
                        violations.push(BudgetViolation {
                            code: dead.code.clone(),
                            detail: format!(
                                "interaction target '{}' had zero side effects over {:.1}ms{}",
                                dead.target, dead.window_ms, occ
                            ),
                        });
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                unavailable_metrics.push(format!("dead_interactions: {reason}"));
            }
        }

        match &report.idle_quiescence {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match &verified_meta {
                    Err(meta_reason) => {
                        let detail = format!(
                            "idle_quiescence reported as measured without verified probe_metadata: {meta_reason}"
                        );
                        unavailable_metrics.push(format!("idle_quiescence: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(meta) if !meta.observer_active || meta.runloop_iterations == 0 => {
                        let detail = format!(
                            "idle_quiescence reported as measured without active RunLoop observer evidence (observer_active={}, runloop_iterations={})",
                            meta.observer_active, meta.runloop_iterations
                        );
                        unavailable_metrics.push(format!("idle_quiescence: {detail}"));
                        violations.push(BudgetViolation {
                            code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                            detail,
                        });
                    }
                    Ok(_) => {
                        measured_domains += 1;
                    }
                }
                if self.require_idle_quiescence && !value.quiescent {
                    for spin in &value.spins {
                        violations.push(BudgetViolation {
                            code: spin.code.clone(),
                            detail: format!(
                                "main RunLoop fired {} callbacks in {:.1}ms after {:.1}ms settle",
                                spin.callbacks_in_window, spin.window_ms, spin.settle_ms
                            ),
                        });
                    }
                    if value.spins.is_empty() {
                        violations.push(BudgetViolation {
                            code: "IDLE_CPU_SPIN".to_string(),
                            detail: "idle quiescence check reported non-quiescent RunLoop"
                                .to_string(),
                        });
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                unavailable_metrics.push(format!("idle_quiescence: {reason}"));
            }
        }

        match &report.visual_stability {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                if value.frame_count < 2 || value.width == 0 || value.height == 0 {
                    let detail = format!(
                        "visual_stability reported as measured with insufficient frame evidence (frame_count={}, dimensions={}x{})",
                        value.frame_count, value.width, value.height
                    );
                    unavailable_metrics.push(format!("visual_stability: {detail}"));
                    violations.push(BudgetViolation {
                        code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                        detail,
                    });
                } else {
                    measured_domains += 1;
                }
                if !self.allow_visual_flicker {
                    for f in &value.flickers {
                        violations.push(BudgetViolation {
                            code: f.code.clone(),
                            detail: format!(
                                "transient flash on frames {}..={} reverting at frame {} ({:.1}% pixels, mean delta {:.2})",
                                f.spike_start_frame,
                                f.spike_end_frame,
                                f.revert_frame,
                                f.affected_pixel_ratio * 100.0,
                                f.mean_luma_delta
                            ),
                        });
                    }
                }
                match &value.jitter {
                    MetricState::Measured { value: jitters }
                    | MetricState::Partial { value: jitters, .. } => {
                        if !self.allow_visual_flicker {
                            for j in jitters {
                                violations.push(BudgetViolation {
                                    code: j.code.clone(),
                                    detail: format!(
                                        "element '{}' oscillated {} times across frames {}..={} (max {:.2}pt)",
                                        j.element_id,
                                        j.oscillation_count,
                                        j.start_frame,
                                        j.end_frame,
                                        j.max_displacement_pt
                                    ),
                                });
                            }
                        }
                    }
                    MetricState::Unavailable { reason } => {
                        unavailable_metrics.push(format!("sibling_jitter: {reason}"));
                        if !self.allow_visual_flicker {
                            for j in &value.sibling_jitters {
                                violations.push(BudgetViolation {
                                    code: j.code.clone(),
                                    detail: format!(
                                        "element '{}' oscillated {} times across frames {}..={} (max {:.2}pt)",
                                        j.element_id,
                                        j.oscillation_count,
                                        j.start_frame,
                                        j.end_frame,
                                        j.max_displacement_pt
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                unavailable_metrics.push(format!("visual_stability: {reason}"));
            }
        }

        match &report.keyboard_geometry {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                if value.visible_frame_count == 0 {
                    let detail =
                        "keyboard_geometry reported as measured with visible_frame_count=0"
                            .to_string();
                    unavailable_metrics.push(format!("keyboard_geometry: {detail}"));
                    violations.push(BudgetViolation {
                        code: "UNVERIFIED_PROBE_EVIDENCE".to_string(),
                        detail,
                    });
                } else {
                    measured_domains += 1;
                }
                for v in &value.violations {
                    if v.gap_pt.abs() > self.max_keyboard_detach_gap_pt {
                        violations.push(BudgetViolation {
                            code: v.code.clone(),
                            detail: format!(
                                "frame {} input_bottom_y={:.2} vs keyboard_top_y={:.2} (gap {:.2}pt > {:.2}pt)",
                                v.frame_index,
                                v.input_bottom_y,
                                v.keyboard_top_y,
                                v.gap_pt,
                                self.max_keyboard_detach_gap_pt
                            ),
                        });
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                unavailable_metrics.push(format!("keyboard_geometry: {reason}"));
            }
        }

        if measured_domains == 0 {
            violations.push(BudgetViolation {
                code: "TELEMETRY_UNAVAILABLE".to_string(),
                detail: "no feel telemetry domains were measured; refusing to pass an empty audit"
                    .to_string(),
            });
        }

        BudgetEvaluation {
            passed: violations.is_empty(),
            measured_domains,
            violations,
            unavailable_metrics,
        }
    }
}

/// Single budget failure with its machine-readable defect code and factual description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetViolation {
    pub code: String,
    pub detail: String,
}

/// Complete budget audit verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetEvaluation {
    pub passed: bool,
    pub measured_domains: usize,
    pub violations: Vec<BudgetViolation>,
    pub unavailable_metrics: Vec<String>,
}

impl BudgetEvaluation {
    pub fn has_violation_code(&self, code: &str) -> bool {
        self.violations.iter().any(|v| v.code == code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_loc(symbol: &str, file: &str, line: u32) -> xcloom_sym::SymbolicatedLocation {
        xcloom_sym::SymbolicatedLocation {
            query_address: "0x0".to_string(),
            vmaddr: "0x0".to_string(),
            image_name: "DemoApp".to_string(),
            uuid: "AABBCCDDEEFF00112233445566778899".to_string(),
            symbol: symbol.to_string(),
            symbol_offset: 0,
            inlined_frames: Vec::new(),
            file: Some(file.to_string()),
            line: Some(line),
            column: Some(1),
            frames: vec![xcloom_sym::SourceFrame {
                function: symbol.to_string(),
                file: Some(file.to_string()),
                line: Some(line),
                column: Some(1),
                inlined: false,
            }],
            resolved: true,
        }
    }

    #[test]
    fn dwarf_return_address_attribution_uses_pc_as_is_for_frame_0_and_pc_minus_1_for_callers() {
        assert_eq!(dwarf_lookup_offset_for_frame(0x1040, 0), 0x1040);
        assert_eq!(dwarf_lookup_offset_for_frame(0x1040, 1), 0x103f);
        assert_eq!(dwarf_lookup_offset_for_frame(0x1040, 2), 0x103f);
        assert_eq!(dwarf_lookup_offset_for_frame(0, 1), 0);

        let mut seen_offsets = Vec::new();
        let make_frame = |pc_offset: u64, sym: Option<&str>| DemangledFrame {
            address: format!("0x{:x}", 0x1_0000_0000u64 + pc_offset),
            raw_symbol: sym.map(str::to_string),
            demangled_symbol: sym.map(str::to_string),
            image: Some("DemoApp".to_string()),
            image_uuid: Some("AABBCCDDEEFF00112233445566778899".to_string()),
            image_load_address: Some("0x100000000".to_string()),
            pc_offset: Some(pc_offset),
            file: None,
            line: None,
            column: None,
        };

        // Frame 0: interrupted PC at 0x1040 resolves 0x1040 directly (line 42).
        let mut f0 = make_frame(0x1040, Some("leafWork"));
        assert!(resolve_frame_with_symbolicator(&mut f0, 0, |_uuid, off| {
            seen_offsets.push((0usize, off));
            match off {
                0x1040 => Some(make_loc("leafWork", "Worker.swift", 42)),
                0x103f => Some(make_loc("leafWork", "Worker.swift", 41)),
                _ => None,
            }
        }));
        assert_eq!(
            f0.pc_offset,
            Some(0x1040),
            "raw pc_offset must stay unchanged for display"
        );
        assert_eq!(f0.line, Some(42));
        assert_eq!(seen_offsets, vec![(0, 0x1040)]);

        // Frame 1: return address at 0x1040 resolves 0x103f (call site line 41), keeping raw 0x1040.
        seen_offsets.clear();
        let mut f1 = make_frame(0x1040, Some("callerWork"));
        assert!(resolve_frame_with_symbolicator(&mut f1, 1, |_uuid, off| {
            seen_offsets.push((1usize, off));
            match off {
                0x1040 => Some(make_loc("callerWork", "Caller.swift", 42)),
                0x103f => Some(make_loc("callerWork", "Caller.swift", 41)),
                _ => None,
            }
        }));
        assert_eq!(
            f1.pc_offset,
            Some(0x1040),
            "raw pc_offset must stay unchanged for display"
        );
        assert_eq!(f1.file.as_deref(), Some("Caller.swift"));
        assert_eq!(f1.line, Some(41));
        assert_eq!(seen_offsets[0], (1, 0x103f));

        // Frame 2: noreturn call at end of callerFn where return address 0x2000 lands on nextFn.
        let mut f2 = make_frame(0x2000, Some("nextFn"));
        assert!(resolve_frame_with_symbolicator(&mut f2, 2, |_uuid, off| {
            match off {
                0x1fff => Some(make_loc("callerFn", "Caller.swift", 88)),
                0x2000 => Some(make_loc("nextFn", "Next.swift", 1)),
                _ => None,
            }
        }));
        assert_eq!(
            f2.pc_offset,
            Some(0x2000),
            "raw pc_offset must stay unchanged for display"
        );
        assert_eq!(f2.demangled_symbol.as_deref(), Some("callerFn"));
        assert_eq!(f2.file.as_deref(), Some("Caller.swift"));
        assert_eq!(f2.line, Some(88));
    }

    #[test]
    fn truncated_sancov_snapshot_surfaces_partial_metric_state_with_dropped_count() {
        let jsonl = concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.0,\"pid\":910,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":2000.0,",
            "\"body_counter_state\":\"sancov_raw\",\"discovered_body_symbols\":2,\"scanned_user_images\":2,",
            "\"skipped_shared_cache_images\":64,\"mach_arch\":\"arm64\",\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":24,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"body_eval_summary\",\"ts_ms\":500.0,\"state\":\"sancov_raw\",",
            "\"reason\":\"compiler SanitizerCoverage PC counters recorded\",\"total_evals\":0,",
            "\"discovered_body_symbols\":2,\"discovered_body_symbol_names\":[],\"per_view\":{},",
            "\"sancov_truncated\":true,\"sancov_dropped\":37,",
            "\"sancov_counts\":[{\"image_uuid\":\"AABBCCDDEEFF00112233445566778899\",",
            "\"image_load_address\":\"0x104000000\",\"func_pc_offset\":16384,\"eval_count\":7}]}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":500.0,\"total_hitches\":0,\"hitches_truncated\":false,",
            "\"hitches_dropped\":0,\"ring_dropped\":0,\"sancov_truncated\":true,\"sancov_dropped\":37,",
            "\"max_hitch_ms\":0.0,\"body_counter_state\":\"sancov_raw\",\"body_counter_reason\":\"sancov\",",
            "\"total_body_evals\":0,\"discovered_body_symbols\":2,\"dead_tap_count\":0,\"idle_spin_count\":0,",
            "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":24,\"interaction_hook_calls\":0}\n"
        );

        let mut report = FeelAuditReport::from_probe_jsonl(jsonl).unwrap();
        let meta = report.probe_metadata.as_measured().unwrap();
        assert!(meta.sancov_truncated);
        assert_eq!(meta.sancov_dropped, 37);

        // Resolving sancov witnesses must yield MetricState::Partial with dropped == 37,
        // NEVER silent MetricState::Measured with dropped == 0.
        report.resolve_sancov_counts_with(
            |uuid| uuid == "AABBCCDDEEFF00112233445566778899",
            |_uuid, pc_offset| {
                (pc_offset == 16384).then(|| xcloom_sym::SwiftUiBodyWitnessInfo {
                    raw_symbol: "_$s7DemoApp11FeedRowViewV7SwiftUI0D0AadEP4body4BodyQzvgTW"
                        .to_string(),
                    short_name: "FeedRowView".to_string(),
                    qualified_type: "DemoApp.FeedRowView".to_string(),
                    demangled_symbol:
                        "protocol witness for SwiftUI.View.body.getter in DemoApp.FeedRowView"
                            .to_string(),
                    kind: SwiftUiBodyWitnessKind::View,
                    file: Some("FeedRowView.swift".to_string()),
                    line: Some(14),
                    column: Some(5),
                })
            },
        );

        assert!(
            report.body_evaluations.is_partial() && !report.body_evaluations.is_measured(),
            "truncated sancov must surface MetricState::Partial, got: {:#?}",
            report.body_evaluations
        );
        let (body, dropped, reason) = report.body_evaluations.as_partial().unwrap();
        assert_eq!(dropped, 37);
        assert_eq!(body.dropped, 37);
        assert_eq!(body.total_evals, 7);
        assert_eq!(body.per_view.get("FeedRowView"), Some(&7));
        assert!(reason.contains("37"), "reason={reason}");

        // Explicit measured summary with sancov_truncated=true also marks Partial immediately.
        let explicit_jsonl = concat!(
            "{\"event\":\"probe_init\",\"ts_ms\":0.0,\"pid\":911,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":2000.0,",
            "\"body_counter_state\":\"measured\",\"discovered_body_symbols\":1,\"scanned_user_images\":1,",
            "\"skipped_shared_cache_images\":64,\"mach_arch\":\"arm64\",\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":10,\"interaction_hook_calls\":0}\n",
            "{\"event\":\"body_eval_summary\",\"ts_ms\":100.0,\"state\":\"measured\",\"reason\":null,",
            "\"total_evals\":3,\"discovered_body_symbols\":1,\"discovered_body_symbol_names\":[],",
            "\"per_view\":{\"Card\":3},\"sancov_truncated\":true,\"sancov_dropped\":12}\n",
            "{\"event\":\"probe_summary\",\"ts_ms\":100.0,\"total_hitches\":0,\"ring_dropped\":0,",
            "\"sancov_truncated\":true,\"sancov_dropped\":12,\"max_hitch_ms\":0.0,",
            "\"body_counter_state\":\"measured\",\"body_counter_reason\":null,\"total_body_evals\":3,",
            "\"discovered_body_symbols\":1,\"dead_tap_count\":0,\"idle_spin_count\":0,",
            "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
            "\"watcher_active\":true,\"runloop_iterations\":10,\"interaction_hook_calls\":0}\n"
        );
        let explicit_rep = FeelAuditReport::from_probe_jsonl(explicit_jsonl).unwrap();
        let (exp_body, exp_dropped, _) = explicit_rep
            .body_evaluations
            .as_partial()
            .expect("explicit measured body summary with sancov_dropped > 0 must be Partial");
        assert_eq!(exp_dropped, 12);
        assert_eq!(exp_body.dropped, 12);
    }
}
