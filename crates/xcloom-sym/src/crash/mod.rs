//! Auto-discovering crash report scanner, UUID-matched dSYM resolver, root-cause classifier,
//! and terminal card renderer built on top of [`DsymIndex::symbolicate_ips_crash`].

mod classify;
mod discover;
mod dsym;
mod header;
mod model;
mod render;

#[cfg(test)]
use classify::recent_logs_hint;
use classify::{classify_crash_root_cause, extract_diagnostic_messages, find_first_app_frame};
#[cfg(test)]
pub(crate) use classify::{is_app_function_name, is_app_source_frame};
pub use discover::{default_diagnostic_reports_dirs, discover_crash_reports};
pub use dsym::{
    default_dsym_search_roots, discover_matching_dsyms, symbolicate_crash_text, CrashSymbolication,
};
use header::read_bounded_utf8;
pub use header::{
    extract_crash_header, extract_ips_image_refs, extract_ips_image_uuids, is_apple_system_image,
    read_crash_file_bounded, simulator_udid_from_crash_text,
};
pub use model::{
    CrashAnalysisReport, CrashAppFrame, CrashDiscoveryOptions, CrashImageRef, CrashReportHeader,
    CrashRootCause, CrashRootCauseKind, DsymDiscoveryOptions, DsymDiscoveryReport,
    DsymDiscoveryResult, CRASH_TIME_FILE_MTIME, CRASH_TIME_REPORT, DEFAULT_CRASH_READ_CAP_BYTES,
    DEFAULT_DSYM_SCAN_MAX_DEPTH, DEFAULT_DSYM_SCAN_MAX_ENTRIES,
};
pub use render::{render_crash_report_human, render_crash_summary_one_liner};

use crate::{norm_uuid, DsymIndex};
use anyhow::Result;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Analyze a raw `.ips` v1/v2 or `.crash` report using [`DsymIndex::symbolicate_ips_crash`],
/// identifying the topmost app frame, concrete root cause, and exact dSYM symbolication provenance.
pub fn analyze_crash_report(
    ips_raw: &str,
    dsym_index: Option<&DsymIndex>,
    dsym_discovery: Option<DsymDiscoveryReport>,
) -> Result<CrashAnalysisReport> {
    let empty = DsymIndex::empty();
    let idx = dsym_index.unwrap_or(&empty);
    let symbolicated = idx.symbolicate_ips_crash(ips_raw)?;

    let default_report_path = Path::new("crash.ips");
    let header = extract_crash_header(ips_raw, default_report_path, ips_raw.len() as u64, 0)
        .unwrap_or(CrashReportHeader {
            app_name: symbolicated.app_name.clone(),
            bundle_id: None,
            timestamp: None,
            modified_unix: 0,
            exception_type: None,
            exception_signal: None,
            exception_subtype: None,
            termination_reason: None,
            os_version: None,
            pid: None,
            simulator_udid: None,
            file_path: default_report_path.to_path_buf(),
            size_bytes: ips_raw.len() as u64,
        });

    let all_images = extract_ips_image_refs(ips_raw).unwrap_or_default();
    let mut image_paths: BTreeMap<String, String> = BTreeMap::new();
    for im in &all_images {
        if let Some(p) = im.path.as_ref() {
            image_paths
                .entry(im.name.clone())
                .or_insert_with(|| p.clone());
        }
    }
    let app_images: Vec<CrashImageRef> = all_images
        .into_iter()
        .filter(|im| !im.is_system_image)
        .collect();

    let mut matched_uuid_set: HashSet<String> = HashSet::new();
    for label in &symbolicated.matched_dsyms {
        if let (Some(lp), Some(rp)) = (label.rfind('('), label.rfind(')'))
            && rp > lp + 1
        {
            matched_uuid_set.insert(norm_uuid(&label[lp + 1..rp]));
        }
    }
    if let Some(ref disc) = dsym_discovery {
        for u in &disc.matched_uuids {
            matched_uuid_set.insert(norm_uuid(u));
        }
    }

    let mut matched_app_dsyms = Vec::new();
    let mut missing_app_dsyms = Vec::new();
    for img in &app_images {
        let key = norm_uuid(&img.uuid);
        if matched_uuid_set.contains(&key) {
            matched_app_dsyms.push(format!("{} ({})", img.name, img.uuid));
        } else {
            missing_app_dsyms.push(img.clone());
        }
    }

    let diagnostic_msgs = extract_diagnostic_messages(ips_raw);
    let first_app_frame = find_first_app_frame(&symbolicated, &image_paths);
    let root_cause = classify_crash_root_cause(
        &header,
        &symbolicated,
        &diagnostic_msgs,
        first_app_frame.as_ref(),
    );

    Ok(CrashAnalysisReport {
        app_name: symbolicated.app_name.clone(),
        bundle_id: header.bundle_id,
        timestamp: header.timestamp,
        os_version: header.os_version,
        pid: header.pid,
        exception_type: header.exception_type,
        exception_signal: header.exception_signal,
        exception_subtype: header.exception_subtype,
        termination_reason: header.termination_reason,
        file_path: None,
        simulator_udid: header.simulator_udid,
        root_cause,
        first_app_frame,
        app_images,
        image_paths,
        matched_app_dsyms,
        missing_app_dsyms,
        dsym_discovery,
        symbolicated,
    })
}

/// One-shot helper: read a crash report file (bounded), auto-discover UUID-matched dSYMs for its
/// app/embedded images, symbolicate, and classify the root cause.
pub fn analyze_crash_file(
    path: &Path,
    dsym_opts: Option<&DsymDiscoveryOptions>,
) -> Result<CrashAnalysisReport> {
    let (raw, _size) = read_bounded_utf8(path, DEFAULT_CRASH_READ_CAP_BYTES)?;
    let image_refs = extract_ips_image_refs(&raw)?;
    let target_uuids: Vec<String> = image_refs
        .iter()
        .filter(|im| !im.is_system_image)
        .map(|im| im.uuid.clone())
        .collect();

    let mut report = if let Some(opts) = dsym_opts {
        let disc = discover_matching_dsyms(&target_uuids, opts)?;
        let prov = disc.provenance();
        analyze_crash_report(&raw, Some(&disc.index), Some(prov))?
    } else {
        analyze_crash_report(&raw, None, None)?
    };
    report.file_path = Some(path.to_path_buf());
    Ok(report)
}

#[cfg(test)]
mod tests;
