//! Build trace data model, Apple `.xcactivitylog` (gzipped SLF0) parser,
//! critical-path and slow Swift type-check analyzer, Chrome Trace JSON exporter,
//! and terminal waterfall renderer.

mod analyze;
mod discover;
mod driver;
mod model;
mod render;
mod slf0;
mod spans;

pub use analyze::{
    diff_build_traces, extract_typecheck_duration_ms, finalize_build_trace_report,
    parse_slow_typecheck_warnings,
};
pub use discover::find_latest_xcactivitylog;
pub use driver::{
    extract_xcactivitylog_driver_lines_bytes, extract_xcactivitylog_driver_lines_bytes_with_limit,
    extract_xcactivitylog_driver_lines_file,
};
pub use model::{
    ActivityLogDriverLine, ActivityLogDriverSummary, BuildTraceDiff, BuildTraceReport,
    BuildTraceSpan, FileTimingDelta, MemorySpanEntry, SlowSourceEntry, SlowTypecheckEntry,
    TargetTimingDelta, TargetTimingSummary, BUILD_TRACE_SCHEMA_VERSION,
    MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES,
};
pub use render::{
    build_chrome_trace_value, render_build_trace_diff_human, render_build_trace_human,
    render_build_trace_human_with_limit, render_chrome_trace_json,
};
pub use spans::{
    parse_xcactivitylog_bytes, parse_xcactivitylog_bytes_with_limit, parse_xcactivitylog_file,
};

#[cfg(test)]
mod tests;
