//! Atomic persistence and freshest-source loading of [`BuildTraceReport`]s for local
//! Direct Engine and `xcodebuild` pipelines.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use xcloom_core::trace::{
    finalize_build_trace_report, find_latest_xcactivitylog, parse_slow_typecheck_warnings,
    parse_xcactivitylog_file, BuildTraceReport, BuildTraceSpan,
};
use xcloom_direct::MacosDirectBuildResult;

static TRACE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Origin of a trace returned by [`load_latest_build_trace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "path", rename_all = "snake_case")]
pub enum BuildTraceSource {
    PersistedJson(PathBuf),
    Xcactivitylog(PathBuf),
}

/// Loaded trace report together with the file it was read from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadedBuildTrace {
    pub source: BuildTraceSource,
    pub report: BuildTraceReport,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_trace_filename(repo_id: &str) -> String {
    let cleaned: String = repo_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "repo".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Directory where persisted JSON build traces live (`<cache_base>/traces`, or isolated under
/// `<cache_base>/untrusted/traces` for `--untrusted-pr`).
pub fn traces_dir(cache_base: &Path, untrusted_pr: bool) -> PathBuf {
    if untrusted_pr {
        cache_base.join("untrusted").join("traces")
    } else {
        cache_base.join("traces")
    }
}

fn write_json_atomic(dest: &Path, report: &BuildTraceReport) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating trace directory {}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlinked trace file {}",
            dest.display()
        );
    }
    let seq = TRACE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_extension(format!("json.tmp-{}-{seq}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(report).context("serializing BuildTraceReport JSON")?;
    fs::write(&tmp, bytes).with_context(|| format!("writing temp trace {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| {
            format!(
                "atomically replacing trace file {} -> {}",
                tmp.display(),
                dest.display()
            )
        });
    }
    Ok(())
}

/// Atomically persist `report` to `<cache_base>/traces/latest.json` and, when `repo_id` is
/// supplied, also to `<cache_base>/traces/<repo_id>.json`.
pub fn persist_build_trace_report(
    cache_base: &Path,
    repo_id: Option<&str>,
    report: &BuildTraceReport,
) -> Result<PathBuf> {
    persist_build_trace_report_scoped(cache_base, false, repo_id, report)
}

pub(crate) fn persist_build_trace_report_scoped(
    cache_base: &Path,
    untrusted_pr: bool,
    repo_id: Option<&str>,
    report: &BuildTraceReport,
) -> Result<PathBuf> {
    let dir = traces_dir(cache_base, untrusted_pr);
    let latest_path = dir.join("latest.json");
    write_json_atomic(&latest_path, report)?;
    // `dag-trace` is this report's hashed projection; buffered `cas-trace` events go out with it.
    // Both are written only under `XCLOOM_OPT_TRACE_DIR` and never fail the build.
    if let Err(err) = xcloom_core::opt_trace::record_build(report) {
        eprintln!("xcloom: writing optimization traces failed: {err:#}");
    }
    if let Some(rid) = repo_id.map(str::trim).filter(|s| !s.is_empty()) {
        let repo_path = dir.join(format!("{}.json", sanitize_trace_filename(rid)));
        write_json_atomic(&repo_path, report)?;
        return Ok(repo_path);
    }
    Ok(latest_path)
}

/// Construct a real [`BuildTraceReport`] directly from measured Direct Engine timings
/// (`MacosDirectBuildResult::phase_timings_ms`, CAS pull/push timings, and optional archive
/// export timing). Never fabricates durations or spans.
pub fn build_trace_report_from_direct_result(
    res: &MacosDirectBuildResult,
    repo_dir: Option<&Path>,
    total_wall_ms: f64,
    remote_cas_pull_ms: f64,
    remote_cas_push_ms: f64,
    export_ms: Option<f64>,
) -> BuildTraceReport {
    build_trace_report_from_direct_result_with_scheme(
        res,
        repo_dir,
        None,
        total_wall_ms,
        remote_cas_pull_ms,
        remote_cas_push_ms,
        export_ms,
    )
}

/// Variant of [`build_trace_report_from_direct_result`] that records the resolved Xcode scheme
/// name (distinct from `res.target_name` when scheme and target/product names differ).
pub fn build_trace_report_from_direct_result_with_scheme(
    res: &MacosDirectBuildResult,
    repo_dir: Option<&Path>,
    scheme: Option<&str>,
    total_wall_ms: f64,
    remote_cas_pull_ms: f64,
    remote_cas_push_ms: f64,
    export_ms: Option<f64>,
) -> BuildTraceReport {
    let target = if res.target_name.trim().is_empty() {
        "App".to_string()
    } else {
        res.target_name.clone()
    };
    let resolved_scheme = scheme
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| target.clone());

    struct PhaseBuilder {
        spans: Vec<BuildTraceSpan>,
        seq: usize,
        cursor_ms: f64,
    }
    impl PhaseBuilder {
        fn push(
            &mut self,
            name: &str,
            category: &str,
            phase_target: &str,
            dur_ms: f64,
            cached: bool,
        ) {
            let clean_dur = if dur_ms.is_finite() && dur_ms > 0.0 {
                dur_ms
            } else {
                0.0
            };
            if clean_dur <= 0.0 && !cached {
                return;
            }
            let id = format!("direct-{:03}", self.seq);
            self.seq += 1;
            self.spans.push(BuildTraceSpan {
                id,
                name: name.to_string(),
                category: category.to_string(),
                target: phase_target.to_string(),
                file: None,
                start_ms: self.cursor_ms,
                duration_ms: clean_dur,
                cached,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            self.cursor_ms += clean_dur;
        }
    }

    let mut pb = PhaseBuilder {
        spans: Vec::new(),
        seq: 1,
        cursor_ms: 0.0,
    };

    if !res.trace_spans.is_empty() {
        let offset_ms = if remote_cas_pull_ms.is_finite() && remote_cas_pull_ms > 0.0 {
            pb.push(
                "Prefetch remote CAS",
                "other",
                &target,
                remote_cas_pull_ms,
                false,
            );
            remote_cas_pull_ms
        } else {
            0.0
        };
        let mut max_end_ms = offset_ms;
        for raw in &res.trace_spans {
            let start = if raw.start_ms.is_finite() && raw.start_ms >= 0.0 {
                raw.start_ms + offset_ms
            } else {
                offset_ms
            };
            let dur = if raw.duration_ms.is_finite() && raw.duration_ms > 0.0 {
                raw.duration_ms
            } else if raw.cached {
                0.1
            } else {
                continue;
            };
            let id = format!("direct-{:03}", pb.seq);
            pb.seq += 1;
            let end = start + dur;
            if end > max_end_ms {
                max_end_ms = end;
            }
            pb.spans.push(BuildTraceSpan {
                id,
                name: raw.name.clone(),
                category: raw.category.clone(),
                target: raw.target.clone(),
                file: raw.file.clone(),
                start_ms: start,
                duration_ms: dur,
                cached: raw.cached,
                lane: 0,
                max_rss_bytes: raw.max_rss_bytes,
                cpu_time_ms: raw.cpu_time_ms,
            });
        }
        pb.cursor_ms = max_end_ms;
        if let Some(exp) = export_ms.filter(|&v| v.is_finite() && v > 0.0) {
            pb.push("Archive & pack IPA", "other", &target, exp, false);
        }
        if remote_cas_push_ms > 0.0 {
            pb.push(
                "Push remote CAS",
                "other",
                &target,
                remote_cas_push_ms,
                false,
            );
        }
    } else {
        let pt = &res.phase_timings_ms;
        if remote_cas_pull_ms > 0.0 {
            pb.push(
                "Prefetch remote CAS",
                "other",
                &target,
                remote_cas_pull_ms,
                false,
            );
        }
        pb.push(
            "Plan build graph",
            "other",
            &target,
            pt.plan_ms as f64,
            false,
        );

        let spm_cached = res.compiled_spm_targets == 0 && res.cached_spm_targets > 0;
        if pt.spm_ms > 0 || spm_cached {
            pb.push(
                "Build SwiftPM packages",
                "compile-swift",
                "SwiftPM",
                pt.spm_ms as f64,
                spm_cached,
            );
        }
        if pt.scripts_ms > 0 {
            pb.push(
                "Run script phases",
                "other",
                &target,
                pt.scripts_ms as f64,
                false,
            );
        }

        let swift_cached = res.compiled_swift_targets == 0 && res.cached_swift_targets > 0;
        let compile_cat = if res.explicit_module_hits + res.explicit_module_misses > 0
            && !res.explicit_module_fallback
        {
            "explicit-modules"
        } else {
            "compile-swift"
        };
        if pt.compile_ms > 0 || swift_cached {
            pb.push(
                "Compile Swift/C targets",
                compile_cat,
                &target,
                pt.compile_ms as f64,
                swift_cached,
            );
        }

        let assets_cached = res.compiled_actool_catalogs == 0 && res.cached_actool_catalogs > 0;
        if pt.assets_ms > 0 || assets_cached {
            pb.push(
                "Compile asset catalogs & resources",
                "resource",
                &target,
                pt.assets_ms as f64,
                assets_cached,
            );
        }

        if pt.link_ms > 0 {
            pb.push(
                "Link product binary",
                "link",
                &target,
                pt.link_ms as f64,
                false,
            );
        }
        if pt.bundle_sign_ms > 0 {
            pb.push(
                "Bundle & code sign",
                "codesign",
                &target,
                pt.bundle_sign_ms as f64,
                false,
            );
        }
        if pt.dsym_ms > 0 {
            pb.push("Generate dSYMs", "other", &target, pt.dsym_ms as f64, false);
        }
        if pt.finalize_ms > 0 {
            pb.push(
                "Finalize build",
                "other",
                &target,
                pt.finalize_ms as f64,
                false,
            );
        }
        if pt.receipt_ms > 0 {
            pb.push(
                "Build receipt",
                "other",
                &target,
                pt.receipt_ms as f64,
                false,
            );
        }
        if let Some(exp) = export_ms.filter(|&v| v.is_finite() && v > 0.0) {
            pb.push("Archive & pack IPA", "other", &target, exp, false);
        }
        if remote_cas_push_ms > 0.0 {
            pb.push(
                "Push remote CAS",
                "other",
                &target,
                remote_cas_push_ms,
                false,
            );
        }
    }
    let spans = pb.spans;

    let mut slow_typechecks = Vec::new();
    for w in &res.warnings {
        slow_typechecks.extend(parse_slow_typecheck_warnings(w));
    }

    let wall_ms = if total_wall_ms.is_finite() && total_wall_ms > 0.0 {
        total_wall_ms
    } else {
        res.total_seconds * 1000.0
    };

    finalize_build_trace_report(
        "direct",
        now_unix_secs(),
        repo_dir.map(|p| p.to_string_lossy().into_owned()),
        Some(resolved_scheme),
        Some(wall_ms),
        spans,
        slow_typechecks,
        res.warnings.clone(),
    )
}

/// Measured phase timings captured around a local `xcodebuild` invocation.
pub(crate) struct XcodebuildTraceCapture<'a> {
    pub(crate) repo_dir: &'a Path,
    pub(crate) scheme: &'a str,
    pub(crate) dd_dir: &'a Path,
    pub(crate) log_txt: &'a str,
    pub(crate) total_wall_ms: f64,
    pub(crate) xcode_resolve_ms: f64,
    pub(crate) cas_server_ready_ms: f64,
    pub(crate) cache_prepare_ms: f64,
    pub(crate) xcodebuild_ms: f64,
    pub(crate) post_build_collect_ms: f64,
    pub(crate) export_ms: Option<f64>,
    pub(crate) upload_ms: Option<f64>,
    pub(crate) slot_rewriter: Option<&'a super::warm_slots::SlotPathRewriter>,
}

/// Build a real [`BuildTraceReport`] after a local `xcodebuild` run: prefers parsing the real
/// `.xcactivitylog` generated under `dd_dir/Logs/Build/`, falling back to the measured pipeline
/// phases + compiler warnings extracted from `log_txt` when no `.xcactivitylog` was emitted.
pub(crate) fn build_trace_report_from_xcodebuild(
    cap: &XcodebuildTraceCapture<'_>,
) -> BuildTraceReport {
    if let Some(log_path) = find_latest_xcactivitylog(&[cap.dd_dir.to_path_buf()], None)
        && let Ok(mut parsed) = parse_xcactivitylog_file(&log_path)
    {
        parsed.repo = Some(cap.repo_dir.to_string_lossy().into_owned());
        if parsed.scheme.is_none() && !cap.scheme.trim().is_empty() {
            parsed.scheme = Some(cap.scheme.to_string());
        }
        let extra_tc = parse_slow_typecheck_warnings(cap.log_txt);
        if !extra_tc.is_empty() && parsed.slow_typechecks.is_empty() {
            parsed.slow_typechecks = extra_tc;
        }
        if let Some(rw) = cap.slot_rewriter {
            for span in &mut parsed.spans {
                span.name = rw.rewrite(&span.name);
                if let Some(ref f) = span.file {
                    span.file = Some(rw.rewrite(f));
                }
            }
            for tc in &mut parsed.slow_typechecks {
                tc.file = rw.rewrite(&tc.file);
                tc.symbol_or_message = rw.rewrite(&tc.symbol_or_message);
            }
            for sf in &mut parsed.slowest_files {
                sf.file = rw.rewrite(&sf.file);
            }
            for w in &mut parsed.warnings {
                *w = rw.rewrite(w);
            }
        }
        return parsed;
    }

    let target = if cap.scheme.trim().is_empty() {
        "xcodebuild".to_string()
    } else {
        cap.scheme.to_string()
    };
    let mut spans = Vec::new();
    let mut cursor_ms = 0.0_f64;
    let mut seq = 1usize;
    let mut push_phase = |name: &str, category: &str, dur_ms: f64| {
        if !dur_ms.is_finite() || dur_ms <= 0.0 {
            return;
        }
        let id = format!("xcbuild-{seq:03}");
        seq += 1;
        spans.push(BuildTraceSpan {
            id,
            name: name.to_string(),
            category: category.to_string(),
            target: target.clone(),
            file: None,
            start_ms: cursor_ms,
            duration_ms: dur_ms,
            cached: false,
            lane: 1,
            max_rss_bytes: None,
            cpu_time_ms: None,
        });
        cursor_ms += dur_ms;
    };

    push_phase("Resolve Xcode toolchain", "other", cap.xcode_resolve_ms);
    push_phase("Start embedded CAS", "other", cap.cas_server_ready_ms);
    push_phase("Prepare build cache", "other", cap.cache_prepare_ms);
    push_phase("xcodebuild compile & link", "target", cap.xcodebuild_ms);
    push_phase(
        "Collect build diagnostics",
        "other",
        cap.post_build_collect_ms,
    );
    if let Some(exp) = cap.export_ms {
        push_phase("Export IPA", "other", exp);
    }
    if let Some(up) = cap.upload_ms {
        push_phase("Upload to TestFlight", "other", up);
    }

    let slow_typechecks = parse_slow_typecheck_warnings(cap.log_txt);
    finalize_build_trace_report(
        "xcodebuild",
        now_unix_secs(),
        Some(cap.repo_dir.to_string_lossy().into_owned()),
        Some(target),
        Some(cap.total_wall_ms),
        spans,
        slow_typechecks,
        Vec::new(),
    )
}

fn load_persisted_trace_json(path: &Path) -> Result<BuildTraceReport> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting trace file {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlinked trace file {}", path.display());
    }
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&raw)
        .with_context(|| format!("parsing persisted BuildTraceReport {}", path.display()))
}

/// Load the newest available build trace between persisted Direct Engine JSON
/// (`<cache_base>/traces/<repo_id>.json`, or `latest.json` when no `repo_id` is given) and Xcode
/// `.xcactivitylog` logs discovered under `derived_data_roots`. With `repo_dir`, only
/// DerivedData folders whose `info.plist` names a workspace inside `repo_dir` count, so another
/// project's build in Xcode's shared DerivedData is never reported for this one.
pub fn load_latest_build_trace(
    cache_base: &Path,
    repo_id: Option<&str>,
    repo_dir: Option<&Path>,
    derived_data_roots: &[PathBuf],
) -> Result<LoadedBuildTrace> {
    let dir = traces_dir(cache_base, false);
    let repo_id = repo_id.map(str::trim).filter(|s| !s.is_empty());
    let json_name = repo_id
        .map(|rid| format!("{}.json", sanitize_trace_filename(rid)))
        .unwrap_or_else(|| "latest.json".to_string());
    let json_candidate = Some(dir.join(json_name)).filter(|p| {
        fs::symlink_metadata(p)
            .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
            .unwrap_or(false)
    });

    let mut roots: Vec<PathBuf> = derived_data_roots.to_vec();
    if let Some(rid) = repo_id {
        for sub in ["derived-data", "local-dd"] {
            let cand = cache_base.join(sub).join(rid);
            if cand.is_dir() && !roots.contains(&cand) {
                roots.push(cand);
            }
        }
    }
    let xc_candidate = find_latest_xcactivitylog(&roots, repo_dir);

    match (json_candidate, xc_candidate) {
        (Some(jp), Some(xp)) => {
            let j_mtime = fs::metadata(&jp)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            let x_mtime = fs::metadata(&xp)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);

            let close_mtime = match j_mtime.duration_since(x_mtime) {
                Ok(d) => d.as_secs() <= 1,
                Err(e) => e.duration().as_secs() <= 1,
            };

            if close_mtime {
                // When mtimes are within filesystem timestamp granularity, compare recorded_at_unix.
                let j_rep = load_persisted_trace_json(&jp)?;
                if let Ok(x_rep) = parse_xcactivitylog_file(&xp)
                    && x_rep.recorded_at_unix > j_rep.recorded_at_unix {
                        return Ok(LoadedBuildTrace {
                            source: BuildTraceSource::Xcactivitylog(xp),
                            report: x_rep,
                        });
                    }
                return Ok(LoadedBuildTrace {
                    source: BuildTraceSource::PersistedJson(jp),
                    report: j_rep,
                });
            }

            if j_mtime >= x_mtime {
                let report = load_persisted_trace_json(&jp)?;
                Ok(LoadedBuildTrace {
                    source: BuildTraceSource::PersistedJson(jp),
                    report,
                })
            } else {
                let report = parse_xcactivitylog_file(&xp)?;
                Ok(LoadedBuildTrace {
                    source: BuildTraceSource::Xcactivitylog(xp),
                    report,
                })
            }
        }
        (Some(jp), None) => {
            let report = load_persisted_trace_json(&jp)?;
            Ok(LoadedBuildTrace {
                source: BuildTraceSource::PersistedJson(jp),
                report,
            })
        }
        (None, Some(xp)) => {
            let report = parse_xcactivitylog_file(&xp)?;
            Ok(LoadedBuildTrace {
                source: BuildTraceSource::Xcactivitylog(xp),
                report,
            })
        }
        (None, None) => match repo_dir {
            Some(repo) => bail!(
                "no build trace for {} found under {} or in a DerivedData folder whose info.plist WorkspacePath is inside it; build this project first",
                repo.display(),
                dir.display()
            ),
            None => bail!(
                "no build trace found under {} or the supplied DerivedData roots; run a build first",
                dir.display()
            ),
        },
    }
}

#[cfg(test)]
#[path = "trace_store_tests.rs"]
mod tests;
