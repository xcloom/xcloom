//! Offline DWARF and Mach-O symbolication, `.ips` crash report parsing, crash triage, and
//! SwiftUI body-witness resolution.
//!
//! Owns: lazy `.dSYM` UUID indexing (`DsymIndex`), DWARF inline-frame unwinding, `.ips` v1/v2
//! crash report parsing, and crash discovery/classification.
//! Does not own: simulator log collection (`xcloom-sim`) or binary size audits (`xcloom-xray`).
//! Depends on: `xcloom-core`.

pub mod crash;
mod dsym_index;
mod dwarf;
pub mod ips;
mod model;
pub mod swiftui_witness;

pub use crash::{
    analyze_crash_file, analyze_crash_report, default_diagnostic_reports_dirs,
    default_dsym_search_roots, discover_crash_reports, discover_matching_dsyms,
    extract_crash_header, extract_ips_image_refs, extract_ips_image_uuids, is_apple_system_image,
    read_crash_file_bounded, render_crash_report_human, render_crash_summary_one_liner,
    symbolicate_crash_text, CrashAnalysisReport, CrashAppFrame, CrashDiscoveryOptions,
    CrashImageRef, CrashReportHeader, CrashRootCause, CrashRootCauseKind, CrashSymbolication,
    DsymDiscoveryOptions, DsymDiscoveryReport, DsymDiscoveryResult, CRASH_TIME_FILE_MTIME,
    CRASH_TIME_REPORT, DEFAULT_CRASH_READ_CAP_BYTES,
};
pub use dsym_index::{parse_hex_or_dec_u64, DsymIndex};
pub(crate) use dwarf::{
    clean_symbol_name, format_hyphenated_uuid_32, norm_uuid, strip_compiler_clone_suffix,
};
pub use dwarf::{strip_arm64e_pac, strip_arm64e_pac_with_base, LoadedDsymSlice};
#[cfg(test)]
pub(crate) use dwarf::{FAT_CIGAM, FAT_MAGIC, FAT_MAGIC_64, LC_SEGMENT_64, LC_SYMTAB, LC_UUID};
#[cfg(test)]
pub(crate) use ips::format_ips_symbol_name;
pub use model::{
    CrashThreadReport, SourceFrame, SymbolicatedCrashReport, SymbolicatedFrame,
    SymbolicatedLocation,
};
#[cfg(all(test, target_os = "macos", feature = "oracle-tests"))]
pub(crate) use serde_json::Value;
pub use swiftui_witness::{
    classify_swiftui_body_witness_symbol, SwiftUiBodyWitnessInfo, SwiftUiBodyWitnessKind,
};

#[cfg(all(test, target_os = "macos", feature = "oracle-tests"))]
mod atos_paths_tests;

#[cfg(test)]
mod tests;
