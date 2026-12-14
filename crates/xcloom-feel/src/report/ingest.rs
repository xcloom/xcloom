//! Probe JSONL ingestion, SanitizerCoverage witness attribution, and report assembly.

use super::model::{
    BodyEvaluationReport, BodyViewLocation, CapturedFrame, DeadInteractionTarget, FeelAuditReport,
    HitchEvent, HitchReport, IdleCpuSpin, IdleQuiescenceReport, MetricState, ProbeMetadata,
    RawSampledStack, SampledStack, SancovPcCounter, ScrollAnchorJump, TraitSweepRecord,
    SCROLL_JUMPS_UNAVAILABLE_REASON,
};
use super::symbolicate::{
    demangle_stack_frames, demangle_symbol, resolve_frame_with_dsym_at_index,
};
use crate::flicker::{analyze_frame_sequence, RgbaFrame};
use crate::probe_source::{
    validate_keyboard_detach_gap, KeyboardGeometrySample, DEFAULT_HITCH_BUDGET_120HZ_MS,
};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use xcloom_sym::{DsymIndex, SwiftUiBodyWitnessKind};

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

#[derive(Default)]
struct ProbeAccumulator {
    metadata: Option<ProbeMetadata>,
    hitches: Vec<HitchEvent>,
    max_hitch_ms: f64,
    scroll_jumps: Vec<ScrollAnchorJump>,
    dead_interactions: Vec<DeadInteractionTarget>,
    idle_spins: Vec<IdleCpuSpin>,
    trait_sweeps: Vec<TraitSweepRecord>,
    raw_sancov_counts: Vec<SancovPcCounter>,
    body_eval_state: Option<MetricState<BodyEvaluationReport>>,
    discovered_body_symbols_demangled: Vec<String>,
    idle_checked: bool,
    idle_quiescent: bool,
    saw_summary: bool,
    summary_observer_active: bool,
    summary_watcher_active: bool,
    summary_runloop_iterations: u64,
    summary_scroll_hook_calls: u64,
    summary_interaction_hook_calls: u64,
    summary_hitches_truncated: bool,
    summary_hitches_dropped: u64,
    summary_ring_dropped: u64,
    summary_sancov_truncated: bool,
    summary_sancov_dropped: u64,
}

impl ProbeAccumulator {
    fn apply_event(&mut self, ev: RawProbeEvent) {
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
                self.metadata = Some(ProbeMetadata {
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
                if duration_ms > self.max_hitch_ms {
                    self.max_hitch_ms = duration_ms;
                }
                let converted_stacks = sampled_stacks
                    .into_iter()
                    .map(|st| SampledStack {
                        sample_count: st.sample_count,
                        frames: demangle_stack_frames(&st.frames),
                    })
                    .collect();
                self.hitches.push(HitchEvent {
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
                self.discovered_body_symbols_demangled = discovered_body_symbol_names
                    .iter()
                    .map(|s| demangle_symbol(s))
                    .collect();
                self.summary_sancov_truncated =
                    self.summary_sancov_truncated || sancov_truncated || sancov_dropped > 0;
                self.summary_sancov_dropped = self.summary_sancov_dropped.max(sancov_dropped);
                self.raw_sancov_counts = sancov_counts;
                if state == "measured" {
                    self.body_eval_state = Some(MetricState::measured(BodyEvaluationReport {
                        total_evals,
                        discovered_body_symbols,
                        per_view,
                        dropped: 0,
                        per_view_locations: BTreeMap::new(),
                    }));
                } else {
                    self.body_eval_state =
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
                self.scroll_jumps.push(ScrollAnchorJump {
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
                self.dead_interactions.push(DeadInteractionTarget {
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
                self.idle_spins.push(IdleCpuSpin {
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
                self.trait_sweeps.push(TraitSweepRecord {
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
                self.saw_summary = true;
                self.summary_observer_active = observer_active;
                self.summary_watcher_active = watcher_active;
                self.summary_runloop_iterations = runloop_iterations;
                self.summary_scroll_hook_calls = scroll_hook_calls;
                self.summary_interaction_hook_calls = interaction_hook_calls;
                self.summary_hitches_truncated = hitches_truncated || hitches_dropped > 0;
                self.summary_hitches_dropped = hitches_dropped;
                self.summary_ring_dropped = ring_dropped;
                self.summary_sancov_truncated =
                    self.summary_sancov_truncated || sancov_truncated || sancov_dropped > 0;
                self.summary_sancov_dropped = self.summary_sancov_dropped.max(sancov_dropped);
                if let Some(ref mut m) = self.metadata {
                    m.observer_active = observer_active;
                    m.watcher_active = watcher_active;
                    m.runloop_iterations = runloop_iterations;
                    m.scroll_hook_calls = scroll_hook_calls;
                    m.interaction_hook_calls = interaction_hook_calls;
                    m.hitches_truncated = self.summary_hitches_truncated;
                    m.hitches_dropped = self.summary_hitches_dropped;
                    m.ring_dropped = self.summary_ring_dropped;
                    m.sancov_truncated = self.summary_sancov_truncated;
                    m.sancov_dropped = self.summary_sancov_dropped;
                    if ts_ms.is_some() {
                        m.summary_ts_ms = ts_ms;
                    }
                    if body_counter_state == "measured" {
                        m.body_counter_state = body_counter_state.clone();
                    }
                }
                if summary_max > self.max_hitch_ms {
                    self.max_hitch_ms = summary_max;
                }
                self.idle_checked = idle_quiescence_checked;
                self.idle_quiescent = summary_quiescent && self.idle_spins.is_empty();
                if self.body_eval_state.is_none() {
                    if body_counter_state == "measured" {
                        self.body_eval_state = Some(MetricState::measured(BodyEvaluationReport {
                            total_evals: total_body_evals,
                            discovered_body_symbols,
                            per_view: BTreeMap::new(),
                            dropped: 0,
                            per_view_locations: BTreeMap::new(),
                        }));
                    } else {
                        self.body_eval_state = Some(MetricState::unavailable(
                            body_counter_reason.unwrap_or_else(|| {
                                format!("body evaluation counter state is '{body_counter_state}'")
                            }),
                        ));
                    }
                }
            }
        }
    }

    fn finish(mut self) -> FeelAuditReport {
        if self.metadata.is_none() && !self.saw_summary {
            return FeelAuditReport::unavailable(
                "probe JSONL report is missing probe_init and probe_summary records",
            );
        }

        if let Some(ref mut m) = self.metadata {
            m.sancov_truncated = self.summary_sancov_truncated || self.summary_sancov_dropped > 0;
            m.sancov_dropped = self.summary_sancov_dropped;
        }

        let budget_ms = self
            .metadata
            .as_ref()
            .map(|m| m.hitch_budget_ms)
            .unwrap_or(DEFAULT_HITCH_BUDGET_120HZ_MS);

        let has_metadata = self.metadata.is_some();
        let probe_metadata = match self.metadata {
            Some(m) => MetricState::measured(m),
            None => MetricState::unavailable("probe_init record missing from probe output"),
        };

        let effective_sancov_dropped = self
            .summary_sancov_dropped
            .max(u64::from(self.summary_sancov_truncated));
        let total_body_dropped = self
            .summary_ring_dropped
            .saturating_add(effective_sancov_dropped);

        let body_evaluations = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; body evaluation provenance unverified",
            )
        } else {
            match self.body_eval_state {
                Some(MetricState::Measured { mut value }) if total_body_dropped > 0 => {
                    value.dropped = total_body_dropped;
                    MetricState::partial(
                        value,
                        total_body_dropped,
                        format_body_partial_reason(
                            self.summary_ring_dropped,
                            effective_sancov_dropped,
                        ),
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
        } else if self.idle_checked || !self.idle_spins.is_empty() {
            MetricState::measured(IdleQuiescenceReport {
                quiescent: self.idle_quiescent && self.idle_spins.is_empty(),
                spins: self.idle_spins,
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
        } else if !self.saw_summary {
            MetricState::unavailable(
                "probe_summary record missing from probe output; hitch sampling completion unverified",
            )
        } else if !self.summary_observer_active
            || !self.summary_watcher_active
            || self.summary_runloop_iterations == 0
        {
            MetricState::unavailable(format!(
                "hitch sampler did not observe active main-thread RunLoop execution (observer_active={}, watcher_active={}, runloop_iterations={})",
                self.summary_observer_active,
                self.summary_watcher_active,
                self.summary_runloop_iterations
            ))
        } else {
            MetricState::measured(HitchReport {
                budget_ms,
                max_hitch_ms: self.max_hitch_ms,
                hitches: self.hitches,
                hitches_truncated: self.summary_hitches_truncated,
                hitches_dropped: self.summary_hitches_dropped,
                ring_dropped: self.summary_ring_dropped,
            })
        };

        let scroll_jumps_state = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; scroll hook provenance unverified",
            )
        } else if !self.saw_summary {
            MetricState::unavailable(
                "probe_summary record missing from probe output; scroll hook coverage unverified",
            )
        } else if self.summary_scroll_hook_calls == 0 {
            MetricState::unavailable(SCROLL_JUMPS_UNAVAILABLE_REASON)
        } else {
            MetricState::measured(self.scroll_jumps)
        };

        let dead_interactions_state = if !has_metadata {
            MetricState::unavailable(
                "probe_init record missing from probe output; interaction hook provenance unverified",
            )
        } else if !self.saw_summary {
            MetricState::unavailable(
                "probe_summary record missing from probe output; interaction hook coverage unverified",
            )
        } else if self.summary_interaction_hook_calls == 0 {
            MetricState::unavailable(
                "no xcloom_feel_begin_interaction hook calls were observed during this probe session",
            )
        } else {
            MetricState::measured(self.dead_interactions)
        };

        FeelAuditReport {
            probe_metadata,
            hitches: hitches_state,
            body_evaluations,
            discovered_body_symbols: self.discovered_body_symbols_demangled,
            sancov_counts: self.raw_sancov_counts,
            scroll_jumps: scroll_jumps_state,
            dead_interactions: dead_interactions_state,
            idle_quiescence,
            visual_stability: MetricState::unavailable(
                "no RGBA frame sequence was supplied for visual stability analysis",
            ),
            keyboard_geometry: MetricState::unavailable(
                "no keyboard geometry frame pairs were supplied",
            ),
            trait_sweeps: self.trait_sweeps,
        }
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

        let mut acc = ProbeAccumulator::default();
        for (line_idx, raw_line) in jsonl.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let ev: RawProbeEvent = serde_json::from_str(line).with_context(|| {
                format!("parsing feel probe JSONL line {}: {}", line_idx + 1, line)
            })?;
            acc.apply_event(ev);
        }

        Ok(acc.finish())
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

    pub(super) fn resolve_sancov_counts_with<H, R>(
        &mut self,
        mut has_uuid: H,
        mut resolve_witness: R,
    ) where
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
