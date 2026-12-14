//! Per-build [`LocalCacheSession`] pipeline coordinator (`filter_env` -> `prepare` ->
//! `begin_build` -> `after_build` -> `setup_json` / `report_json`).

use super::gc::{
    activity_lock_path, global_direct_cas_dir, mark_derived_data_owner, maybe_auto_gc, ActivityLock,
};
use super::policy::{
    plan_local_cache, stable_build_env, write_lldb_source_map, CachePolicy, LocalCacheInputs,
    LocalCachePlan, ENV_BUILD_ENV, VIRTUAL_WORKTREE_ROOT,
};
use super::spm::{
    mark_source_packages_verified, package_resolved_path, publish_source_packages,
    seed_source_packages,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

fn supported_priors_versions() -> Vec<String> {
    crate::swift_priors::SUPPORTED_VERSIONS
        .iter()
        .map(|(maj, min)| format!("{maj}.{min}"))
        .collect()
}

fn is_unsupported_priors_version(reason: &str) -> bool {
    crate::swift_priors::is_unverified_version_reason(reason)
}

fn build_priors_notices(skipped: &[(PathBuf, String)]) -> Vec<String> {
    let mut order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, (usize, String)> = HashMap::new();
    for (path, reason) in skipped {
        let base = if reason.starts_with("priors fix skipped:") {
            reason.clone()
        } else {
            format!("priors fix skipped: {reason}")
        };
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(String::from)
            .unwrap_or_else(|| path.display().to_string());
        grouped
            .entry(base.clone())
            .and_modify(|(count, _)| *count += 1)
            .or_insert_with(|| {
                order.push(base);
                (1, label)
            });
    }
    order
        .into_iter()
        .filter_map(|base| {
            let (count, first) = grouped.get(&base)?;
            if *count == 1 {
                Some(format!("{base} ({first})"))
            } else {
                Some(format!("{base} ({count} files, e.g. {first})"))
            }
        })
        .collect()
}

fn write_priors_fix_notices(priors_fix: &Value, mut out: impl std::io::Write) {
    for notice in crate::cache_explain::priors_fix_notices(priors_fix) {
        let _ = writeln!(out, "xcloom: {notice}");
    }
}

fn priors_fix_skipped_json(reason: &str) -> Value {
    json!({
        "enabled": true,
        "active": false,
        "skipped_reason": reason,
        "supported_versions": supported_priors_versions(),
        "files_scanned": 0,
        "files_patched": 0,
        "inputs_marked": 0,
        "skipped_unsupported_version": 0,
        "notices": [],
    })
}

/// Per-build state threaded through `run_local_pipeline` so the pipeline itself only needs a few
/// call sites: `filter_env` -> `prepare` -> `begin_build` -> `after_build` -> `json`.
pub struct LocalCacheSession {
    pub policy: CachePolicy,
    worktree: PathBuf,
    /// Caller's real worktree root (equals `worktree` unless executing inside a warm build slot).
    caller_worktree: PathBuf,
    derived_data: PathBuf,
    cache_base: PathBuf,
    l1_dir: PathBuf,
    resolved: Option<PathBuf>,
    xcode_build: String,
    developer_dir: String,
    cas_path: PathBuf,
    plan: LocalCachePlan,
    dropped_env: Vec<String>,
    lldbinit: Option<PathBuf>,
    activity: Option<ActivityLock>,
    untrusted_pr: bool,
    build_started_at: Option<SystemTime>,
    priors_fix: Option<Value>,
    report: Value,
    gc: Value,
    after_build_timings_ms: Value,
    notes: Vec<String>,
}

impl LocalCacheSession {
    pub fn new(worktree: &Path, derived_data: &Path, cache_base: &Path, l1_dir: &Path) -> Self {
        Self {
            policy: CachePolicy::from_process_env(),
            worktree: worktree.to_path_buf(),
            caller_worktree: worktree.to_path_buf(),
            derived_data: derived_data.to_path_buf(),
            cache_base: cache_base.to_path_buf(),
            l1_dir: l1_dir.to_path_buf(),
            resolved: None,
            xcode_build: String::new(),
            developer_dir: String::new(),
            cas_path: PathBuf::new(),
            plan: LocalCachePlan::default(),
            dropped_env: Vec::new(),
            lldbinit: None,
            activity: None,
            untrusted_pr: false,
            build_started_at: None,
            priors_fix: None,
            report: Value::Null,
            gc: Value::Null,
            after_build_timings_ms: Value::Null,
            notes: Vec::new(),
        }
    }

    /// Set the caller's real worktree path when `worktree` points at a warm build slot `src/`.
    /// Keeps `repo_family_id`, `cache-explain` ledger & `cache-why.json`, and `lldb_source_map`
    /// anchored to the caller's worktree while prefix-mapping and log parsing track `worktree`.
    pub fn set_caller_worktree(&mut self, caller_worktree: PathBuf) {
        self.caller_worktree = caller_worktree;
    }

    /// Mark whether this build comes from an untrusted PR (disables trusted-only shared caches
    /// and post-build hooks such as `.priors` incremental-state repair so local untrusted runs
    /// never read or write the user's shared `xcode-shared` / SwiftPM caches).
    pub fn set_untrusted_pr(&mut self, untrusted_pr: bool) {
        self.untrusted_pr = untrusted_pr;
        if untrusted_pr {
            self.policy.shared_modules = false;
            self.policy.shared_spm = false;
        }
    }

    /// Supply a pre-resolved Xcode product build version (e.g. from `resolve_job_xcode_install`)
    /// so `prepare` skips re-reading `Xcode.app/Contents/version.plist` and `Info.plist`.
    pub fn set_xcode_build(&mut self, xcode_build: String) {
        self.xcode_build = xcode_build;
    }

    pub fn policy(&self) -> &CachePolicy {
        &self.policy
    }

    fn priors_fix_json(&self) -> Value {
        if let Some(ref v) = self.priors_fix {
            return v.clone();
        }
        if !self.policy.fix_priors {
            return json!({ "enabled": false });
        }
        let reason = if self.untrusted_pr {
            "untrusted_pr"
        } else {
            "not_run"
        };
        priors_fix_skipped_json(reason)
    }

    fn run_priors_fix(&mut self, stderr: &mut impl std::io::Write) -> Value {
        if !self.policy.fix_priors {
            return json!({ "enabled": false });
        }
        if self.untrusted_pr {
            self.notes
                .push("swift priors fix: disabled for untrusted PR build".to_string());
            return priors_fix_skipped_json("untrusted_pr");
        }
        let Some(started_at) = self.build_started_at else {
            self.notes
                .push("swift priors fix: skipped (build start timestamp unavailable)".to_string());
            return priors_fix_skipped_json("build_start_unknown");
        };
        let intermediates = self
            .derived_data
            .join("Build")
            .join("Intermediates.noindex");
        if !intermediates.is_dir() {
            self.notes
                .push("swift priors fix: no Intermediates.noindex directory".to_string());
            return json!({
                "enabled": true,
                "active": true,
                "supported_versions": supported_priors_versions(),
                "files_scanned": 0,
                "files_patched": 0,
                "inputs_marked": 0,
                "skipped_unsupported_version": 0,
                "skipped_other": 0,
                "skipped": [],
                "notices": [],
                "seconds": 0.0,
            });
        }
        let t_priors = std::time::Instant::now();
        match crate::swift_priors::mark_replayed_inputs(&intermediates, started_at) {
            Ok(report) => {
                let elapsed = t_priors.elapsed().as_secs_f64();
                let skipped_unsupported = report
                    .skipped
                    .iter()
                    .filter(|(_, reason)| is_unsupported_priors_version(reason))
                    .count();
                let skipped_other = report.skipped.len().saturating_sub(skipped_unsupported);
                let skipped_json: Vec<Value> = report
                    .skipped
                    .iter()
                    .map(|(p, r)| json!({ "path": p.to_string_lossy(), "reason": r }))
                    .collect();
                let notices = build_priors_notices(&report.skipped);
                let mut note = format!(
                    "swift priors fix: marked {} input(s) across {}/{} .priors file(s)",
                    report.inputs_marked, report.files_changed, report.files_seen
                );
                if skipped_unsupported > 0 {
                    note.push_str(&format!(
                        "; skipped {skipped_unsupported} unverified format version(s)"
                    ));
                }
                if skipped_other > 0 {
                    note.push_str(&format!("; skipped {skipped_other} other"));
                }
                self.notes.push(note);
                for notice in &notices {
                    self.notes.push(notice.clone());
                }
                let out = json!({
                    "enabled": true,
                    "active": true,
                    "supported_versions": supported_priors_versions(),
                    "files_scanned": report.files_seen,
                    "files_patched": report.files_changed,
                    "inputs_marked": report.inputs_marked,
                    "skipped_unsupported_version": skipped_unsupported,
                    "skipped_other": skipped_other,
                    "skipped": skipped_json,
                    "notices": notices,
                    "seconds": elapsed,
                });
                write_priors_fix_notices(&out, stderr);
                out
            }
            Err(err) => {
                let msg = format!("{err:#}");
                let notice = format!("priors fix skipped: {msg}");
                self.notes.push(notice.clone());
                let out = json!({
                    "enabled": true,
                    "active": true,
                    "supported_versions": supported_priors_versions(),
                    "files_scanned": 0,
                    "files_patched": 0,
                    "inputs_marked": 0,
                    "skipped_unsupported_version": 0,
                    "skipped_other": 0,
                    "skipped": [],
                    "notices": [notice],
                    "error": msg,
                    "seconds": t_priors.elapsed().as_secs_f64(),
                });
                write_priors_fix_notices(&out, stderr);
                out
            }
        }
    }

    /// Trusted-build environment (see [`stable_build_env`]).
    pub fn filter_env(
        &mut self,
        raw: impl IntoIterator<Item = (String, String)>,
    ) -> HashMap<String, String> {
        let (env, dropped) = stable_build_env(raw, &self.policy);
        if !dropped.is_empty() {
            self.notes.push(format!(
                "build environment: {} session-specific variable(s) not passed to xcodebuild ({ENV_BUILD_ENV}=inherit passes all)",
                dropped.len()
            ));
        }
        self.dropped_env = dropped;
        env
    }

    /// Plan settings and return the arguments to append to `xcodebuild`.
    pub fn prepare(
        &mut self,
        container_args: &[String],
        cas_env: &[(String, String)],
        xcode_major: u32,
        build_env: &HashMap<String, String>,
        repo_cfg: Option<&xcloom_core::config::XCLoomRepoConfig>,
        extra_xcode_args: &[String],
    ) -> Vec<String> {
        let requested: Vec<String> = repo_cfg
            .into_iter()
            .flat_map(|c| c.build_settings.iter().chain(c.build_only_settings.iter()))
            .map(|(k, v)| format!("{k}={v}"))
            .chain(extra_xcode_args.iter().cloned())
            .collect();
        let requested = requested.as_slice();
        let developer_dir = build_env
            .get("DEVELOPER_DIR")
            .map(String::as_str)
            .unwrap_or("");
        mark_derived_data_owner(&self.derived_data, &self.worktree);
        self.plan = plan_local_cache(
            &LocalCacheInputs {
                worktree: &self.worktree,
                derived_data: &self.derived_data,
                cache_base: &self.cache_base,
                fallback_cas: &self.l1_dir,
                cas_env,
                xcode_major,
                requested,
            },
            &self.policy,
        );
        if self.caller_worktree != self.worktree {
            let caller_canon = fs::canonicalize(&self.caller_worktree)
                .unwrap_or_else(|_| self.caller_worktree.clone())
                .to_string_lossy()
                .into_owned();
            for (virt, real) in &mut self.plan.lldb_source_map {
                if virt == VIRTUAL_WORKTREE_ROOT {
                    *real = caller_canon.clone();
                }
            }
        }
        self.lldbinit = write_lldb_source_map(&self.derived_data, &self.plan.lldb_source_map);
        if self.xcode_build.is_empty() {
            self.xcode_build = crate::xcode_build_version(developer_dir);
        }
        self.developer_dir = developer_dir.to_string();
        self.cas_path = self
            .plan
            .settings
            .iter()
            .chain(requested.iter())
            .rev()
            .find_map(|s| s.strip_prefix("COMPILATION_CACHE_CAS_PATH="))
            .map(PathBuf::from)
            .unwrap_or_else(|| self.derived_data.join("CompilationCache.noindex"));
        self.resolved = package_resolved_path(&self.worktree, container_args);
        let mut out = self.plan.settings.clone();
        out.extend(self.plan.options.iter().cloned());
        out
    }

    /// Seed SwiftPM checkouts, record the build start time, and hold the shared build-activity
    /// lock while `xcodebuild` runs. Not called when the build is answered from existing products.
    pub fn begin_build(&mut self) {
        self.begin_build_at(SystemTime::now());
    }

    /// Deterministic variant of [`begin_build`] with an explicit build start timestamp.
    pub fn begin_build_at(&mut self, started_at: SystemTime) {
        self.build_started_at = Some(started_at);
        if self.policy.shared_spm {
            match seed_source_packages(
                &self.cache_base,
                &self.derived_data,
                self.resolved.as_deref(),
                &self.xcode_build,
            ) {
                Ok(Some(n)) => self.notes.push(n),
                Ok(None) => {}
                Err(e) => self.notes.push(format!("SwiftPM: seeding skipped ({e})")),
            }
        }
        self.activity = ActivityLock::shared(&activity_lock_path(&self.cache_base));
    }

    /// Product build version of the Xcode this build uses (empty when unknown).
    pub fn xcode_build(&self) -> &str {
        &self.xcode_build
    }

    pub fn developer_dir(&self) -> &str {
        &self.developer_dir
    }

    /// True when the project's package graph is pinned by a `Package.resolved` in the worktree.
    pub fn has_resolved_packages(&self) -> bool {
        self.resolved.is_some()
    }

    /// Persist the log, then (on success) optionally repair `.priors` incremental status for
    /// trusted local builds, publish SwiftPM checkouts, attribute cache misses and run bounded
    /// automatic disk collection. Returns the saved log path.
    pub fn after_build(
        &mut self,
        work_dir: &Path,
        log: &str,
        build_env: &HashMap<String, String>,
        succeeded: bool,
    ) -> Option<String> {
        let mut stderr = std::io::stderr();
        self.after_build_with_stderr(work_dir, log, build_env, succeeded, &mut stderr)
    }

    /// Same as [`after_build`], writing diagnostic notices to `stderr` (injectable for tests).
    pub(crate) fn after_build_with_stderr(
        &mut self,
        work_dir: &Path,
        log: &str,
        build_env: &HashMap<String, String>,
        succeeded: bool,
        stderr: &mut impl std::io::Write,
    ) -> Option<String> {
        let ms =
            |t: std::time::Instant| (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        let t_log = std::time::Instant::now();
        let log_path = work_dir.join("xcodebuild.log");
        let saved = fs::write(&log_path, log)
            .ok()
            .map(|_| log_path.to_string_lossy().into_owned());
        let log_write_ms = ms(t_log);
        if !succeeded {
            self.activity = None;
            self.priors_fix = Some(if !self.policy.fix_priors {
                json!({ "enabled": false })
            } else if self.untrusted_pr {
                priors_fix_skipped_json("untrusted_pr")
            } else {
                priors_fix_skipped_json("build_failed")
            });
            let failed_record = json!({
                "status": "failed",
                "worktree": fs::canonicalize(&self.caller_worktree).unwrap_or_else(|_| self.caller_worktree.clone()),
                "derived_data": self.derived_data,
                "cache_base": self.cache_base,
                "developer_dir": self.developer_dir,
                "cas_path": self.cas_path,
                "xcodebuild_log": saved,
                "cache_setup": self.setup_json(),
                "cache_report": Value::Null,
            });
            let t_cw = std::time::Instant::now();
            if let Err(err) = crate::cache_explain::write_cache_why_record(work_dir, &failed_record)
            {
                self.notes
                    .push(format!("cache-why failed record not written ({err})"));
            }
            self.after_build_timings_ms = json!({
                "log_write_ms": log_write_ms,
                "priors_fix_ms": 0.0,
                "spm_publish_ms": 0.0,
                "repo_family_ms": 0.0,
                "prior_ledger_snapshot_ms": 0.0,
                "explain_eval_ms": 0.0,
                "cache_explain_ms": 0.0,
                "auto_gc_ms": 0.0,
                "cache_why_write_ms": ms(t_cw),
            });
            return saved;
        }
        let t_priors = std::time::Instant::now();
        let priors_fix = self.run_priors_fix(stderr);
        let priors_fix_ms = ms(t_priors);
        self.priors_fix = Some(priors_fix.clone());
        let t_spm = std::time::Instant::now();
        if self.policy.shared_spm {
            // `xcodebuild` just completed a verified build against `self.resolved`, so stamp the
            // checkouts marker before publishing into the shared worktree snapshot store.
            let _ = mark_source_packages_verified(
                &self.derived_data,
                self.resolved.as_deref(),
                &self.xcode_build,
            );
            match publish_source_packages(
                &self.cache_base,
                &self.derived_data,
                self.resolved.as_deref(),
                &self.xcode_build,
            ) {
                Ok(Some(n)) => self.notes.push(n),
                Ok(None) => {}
                Err(e) => self
                    .notes
                    .push(format!("SwiftPM: publishing skipped ({e})")),
            }
        }
        let spm_publish_ms = ms(t_spm);
        let t_explain = std::time::Instant::now();
        let t_fam = std::time::Instant::now();
        let family = crate::cache_explain::repo_family_id(&self.caller_worktree);
        let repo_family_ms = ms(t_fam);
        let explain_ledger = if self.untrusted_pr {
            // Isolate untrusted builds from the shared trusted ledger: neither read trusted flags
            // nor snapshot/write `<cache_base>/cache-explain/`.
            crate::cache_explain::ledger_path(&self.cache_base.join("untrusted"), &family)
        } else {
            crate::cache_explain::ledger_path(&self.cache_base, &family)
        };
        let t_snap = std::time::Instant::now();
        let prior_ledger_path = if self.untrusted_pr {
            None
        } else {
            crate::cache_explain::snapshot_prior_ledger(&explain_ledger, work_dir).ok()
        };
        let prior_ledger_snapshot_ms = ms(t_snap);
        let t_eval = std::time::Instant::now();
        let decoder =
            crate::cache_explain::KeyDecoder::for_xcode(&self.developer_dir, &self.cas_path);
        let explain_inputs = crate::cache_explain::ExplainInputs {
            log,
            worktree: &self.caller_worktree,
            derived_data: &self.derived_data,
            cache_base: &self.cache_base,
            decoder: &decoder,
            ledger_path: &explain_ledger,
            build_env,
            dropped_env: &self.dropped_env,
        };
        self.report = if self.untrusted_pr {
            crate::cache_explain::explain_read_only(&explain_inputs)
        } else {
            crate::cache_explain::explain(&explain_inputs)
        };
        let explain_eval_ms = ms(t_eval);
        let cache_explain_ms = ms(t_explain);
        if let Some(o) = self.report.as_object_mut() {
            o.insert(
                "attribution_seconds".into(),
                json!(t_explain.elapsed().as_secs_f64()),
            );
            o.insert("priors_fix".into(), priors_fix);
        }
        self.activity = None;
        let t_gc = std::time::Instant::now();
        self.gc = if self.untrusted_pr {
            json!({"skipped": "untrusted_pr"})
        } else {
            maybe_auto_gc(
                &self.cache_base,
                &self.l1_dir,
                global_direct_cas_dir().as_deref(),
                &self.policy,
                SystemTime::now(),
            )
        };
        let auto_gc_ms = ms(t_gc);
        let t_cw = std::time::Instant::now();
        let roots = crate::cache_explain::Roots::new(
            &self.caller_worktree,
            &self.derived_data,
            &self.cache_base,
        );
        let env_digest = crate::cache_explain::env_digest_normalized(build_env, &roots);
        let cache_why_record = json!({
            "status": "ok",
            "worktree": fs::canonicalize(&self.caller_worktree).unwrap_or_else(|_| self.caller_worktree.clone()),
            "derived_data": self.derived_data,
            "cache_base": self.cache_base,
            "developer_dir": self.developer_dir,
            "cas_path": self.cas_path,
            "family": family,
            "xcodebuild_log": saved,
            "xcodebuild_log_sha256": crate::cache_explain::sha256_hex(log.as_bytes()),
            "prior_ledger_path": prior_ledger_path,
            "build_env_digest": env_digest,
            "dropped_env_count": self.dropped_env.len(),
            "cache_setup": self.setup_json(),
            "cache_report": self.report,
        });
        if let Err(err) = crate::cache_explain::write_cache_why_record(work_dir, &cache_why_record)
        {
            self.notes
                .push(format!("cache-why record not written ({err})"));
        }
        let cache_why_write_ms = ms(t_cw);
        self.after_build_timings_ms = json!({
            "log_write_ms": log_write_ms,
            "priors_fix_ms": priors_fix_ms,
            "spm_publish_ms": spm_publish_ms,
            "repo_family_ms": repo_family_ms,
            "prior_ledger_snapshot_ms": prior_ledger_snapshot_ms,
            "explain_eval_ms": explain_eval_ms,
            "cache_explain_ms": cache_explain_ms,
            "auto_gc_ms": auto_gc_ms,
            "cache_why_write_ms": cache_why_write_ms,
        });
        saved
    }

    /// Detailed millisecond breakdown of `after_build` steps.
    pub fn after_build_timings_ms(&self) -> Value {
        self.after_build_timings_ms.clone()
    }

    /// `cache_setup` JSON: what was shared/mapped and why.
    pub fn setup_json(&self) -> Value {
        let mut decisions = self.plan.decisions.clone();
        decisions.extend(self.notes.iter().cloned());
        json!({
            "prefix_mapping": self.plan.prefix_mapping,
            "lldb_source_map": self.plan.lldb_source_map.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
            "lldbinit": self.lldbinit,
            "decisions": decisions,
            "auto_gc": self.gc,
            "priors_fix": self.priors_fix_json(),
        })
    }

    /// `cache_report` JSON (see [`crate::cache_explain::explain`]); `null` for failed builds.
    pub fn report_json(&self) -> Value {
        self.report.clone()
    }
}

/// Tests that assert on `flock` state hold this for writing; tests that start child processes
/// hold it for reading. A child process has a copy of every open lock file from the moment it is
/// spawned until it executes its program, so a lock one test has just released can look held for
/// an instant while another test starts a process.
#[cfg(test)]
pub(crate) static CHILD_PROCESS_GATE: std::sync::RwLock<()> = std::sync::RwLock::new(());
