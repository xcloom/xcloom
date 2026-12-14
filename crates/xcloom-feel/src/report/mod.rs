//! Runtime feel, responsiveness, hitch, body-evaluation, and visual stability audit report.

mod budget;
mod ingest;
mod model;
mod symbolicate;

pub use budget::{BudgetEvaluation, BudgetViolation, FeelBudget};
pub use model::{
    max_events_in_sliding_window, BodyEvaluationReport, BodyViewLocation, CapturedFrame,
    DeadInteractionTarget, DemangledFrame, EventRingBuffer, FeelAuditReport, FeelReport,
    HitchEvent, HitchReport, IdleCpuSpin, IdleQuiescenceReport, MetricState, ProbeMetadata,
    SampledFrame, SampledStack, SancovPcCounter, ScrollAnchorJump, TraitSweepRecord,
    SCROLL_JUMPS_UNAVAILABLE_REASON,
};
pub use symbolicate::{
    demangle_stack_frames, demangle_symbol, dwarf_lookup_offset_for_frame, resolve_frame_with_dsym,
    resolve_frame_with_dsym_at_index,
};

#[cfg(test)]
mod tests;
