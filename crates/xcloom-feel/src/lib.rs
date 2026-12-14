//! Runtime UI smoothness and responsiveness metrics (`xcloom feel`).
//!
//! Owns hitch/frame-drop analysis, launch latency sampling, memory/CPU probes,
//! and regression report rendering against symbolicated stacks.
//! Does not own simulator launching or visual screenshot diffing.
//! Depends on `xcloom-sym`.

pub mod flicker;
pub mod probe_source;
pub mod report;
pub mod scroll_jump;

pub use flicker::{
    analyze_frame_sequence, detect_sibling_jitter, pixel_luma, ElementBoundingBox, FlickerPolarity,
    FrameSequenceAnalyzer, RgbaFrame, SiblingJitterEvent, VisualFlickerEvent,
    VisualStabilityReport, FLICKER_MAX_REVERT_BASELINE_DIFF, FLICKER_MIN_LUMA_DELTA,
    FLICKER_MIN_PIXEL_RATIO, FLICKER_MIN_REVERT_STEP,
};
pub use probe_source::{
    assert_zero_objc_mutation_symbols, compile_feel_probe_dylib,
    compile_feel_probe_dylib_for_platform, compile_feel_sancov_runtime_object,
    compile_feel_scroll_probe_dylib_ios_simulator, feel_body_coverage_clang_flags,
    feel_body_coverage_swift_flags, inspect_probe_undefined_symbols_nm, probe_injection_env,
    probe_ios_simulator_source_sha256, probe_source_sha256, sancov_runtime_source_sha256,
    validate_feel_probe_platform, validate_keyboard_detach_gap, ColorStyle, DynamicTypeSize,
    KeyboardDetachKind, KeyboardDetachReport, KeyboardDetachViolation, KeyboardGeometrySample,
    LayoutDirection, TraitOverride, TraitSweepMatrix, TraitSweepProtocol,
    DEFAULT_HITCH_BUDGET_120HZ_MS, DEFAULT_HITCH_BUDGET_60HZ_MS, FORBIDDEN_OBJC_MUTATION_SYMBOLS,
    XCLOOM_FEEL_PROBE_C, XCLOOM_FEEL_SANCOV_BODY_RT_C, XCLOOM_FEEL_SCROLL_SENSOR_IOS_OBJC,
};
pub use report::{
    demangle_stack_frames, demangle_symbol, dwarf_lookup_offset_for_frame,
    max_events_in_sliding_window, resolve_frame_with_dsym, resolve_frame_with_dsym_at_index,
    BodyEvaluationReport, BodyViewLocation, BudgetEvaluation, BudgetViolation, CapturedFrame,
    DeadInteractionTarget, DemangledFrame, EventRingBuffer, FeelAuditReport, FeelBudget,
    FeelReport, HitchEvent, HitchReport, IdleCpuSpin, IdleQuiescenceReport, MetricState,
    ProbeMetadata, SampledFrame, SampledStack, SancovPcCounter, ScrollAnchorJump, TraitSweepRecord,
    SCROLL_JUMPS_UNAVAILABLE_REASON,
};
pub use scroll_jump::{
    DetectedScrollJump, ScrollAnchorSample, ScrollJumpDetector, ScrollJumpDetectorConfig,
    ScrollJumpReason, ScrollViewFrameSnapshot, DEFAULT_SCROLL_JUMP_THRESHOLD_PT,
    DEFAULT_SCROLL_MAX_FRAME_GAP_MS, DEFAULT_SCROLL_STATIONARY_EPS_PT,
};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
