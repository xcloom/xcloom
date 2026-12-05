use super::decoder::KeyDecoder;
use super::explain::{explain_inner, EnvCompareMode};
use super::parser::parse_xcodebuild_log;
use super::types::{
    sha256_hex, CacheWhyUnavailable, ExplainInputs, Roots, CACHE_WHY_FILENAME,
    CACHE_WHY_PRIOR_LEDGER_FILENAME,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LedgerEntry {
    pub key: String,
    /// Additional keys emitted for the same normalized `task_identity` in one build (for example,
    /// mixed Swift+C frameworks emit two `CoreKit-<HASH>.pcm` module contexts under the same name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alt_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input: String,
    /// Worktree root the key was produced in (canonical).
    #[serde(default)]
    pub worktree: String,
    /// DerivedData root the key was produced in.
    #[serde(default)]
    pub derived_data: String,
}

impl LedgerEntry {
    pub(super) fn matches_key(&self, k: &str) -> bool {
        self.key == k || self.alt_keys.iter().any(|alt| alt == k)
    }

    pub(super) fn all_keys(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(1 + self.alt_keys.len());
        if !self.key.is_empty() {
            out.push(self.key.as_str());
        }
        for k in &self.alt_keys {
            if !k.is_empty() {
                out.push(k.as_str());
            }
        }
        out
    }

    pub(super) fn add_key(&mut self, k: String) {
        if self.key.is_empty() {
            self.key = k;
        } else if self.key != k && !self.alt_keys.contains(&k) && self.alt_keys.len() < 8 {
            self.alt_keys.push(k);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ledger {
    #[serde(default)]
    pub tasks: BTreeMap<String, LedgerEntry>,
    /// worktree -> (variable name -> value digest)
    #[serde(default)]
    pub env: BTreeMap<String, BTreeMap<String, String>>,
}

impl Ledger {
    pub fn load(path: &Path) -> Self {
        fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Merge `self` into the ledger on disk under an exclusive lock and write it atomically.
    pub fn store_merged(&self, path: &Path) -> Result<()> {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        let _lock =
            crate::worktree_cache::ActivityLock::exclusive_blocking(&path.with_extension("lock"));
        let mut disk = Self::load(path);
        for (k, v) in &self.tasks {
            disk.tasks.insert(k.clone(), v.clone());
        }
        for (k, v) in &self.env {
            disk.env.insert(k.clone(), v.clone());
        }
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        fs::write(&tmp, serde_json::to_vec(&disk)?)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Digest of each variable's value (values themselves are never stored).
pub fn env_digest(env: &HashMap<String, String>) -> BTreeMap<String, String> {
    env.iter()
        .map(|(k, v)| (k.clone(), hex::encode(&Sha256::digest(v.as_bytes())[..6])))
        .collect()
}

/// Worktree-normalized digest of each variable's value so sibling worktrees with identical
/// logical environments do not report false drift while real env differences are caught.
pub fn env_digest_normalized(
    env: &HashMap<String, String>,
    roots: &Roots,
) -> BTreeMap<String, String> {
    env.iter()
        .map(|(k, v)| {
            let norm = roots.normalize(v);
            (
                k.clone(),
                hex::encode(&Sha256::digest(norm.as_bytes())[..6]),
            )
        })
        .collect()
}

/// Fast pure-Rust resolution of git's `--git-common-dir` when `worktree` is a repository or
/// linked worktree root (avoids spawning a ~15-25 ms `git` subprocess on every build).
/// Returns `None` when `worktree` is not a git root (e.g. a subdirectory) so callers fall back
/// to `git rev-parse`.
pub(crate) fn fast_git_common_dir(worktree: &Path) -> Option<PathBuf> {
    let dot_git = worktree.join(".git");
    let meta = fs::metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git);
    }
    if !meta.is_file() {
        return None;
    }
    let raw = fs::read_to_string(&dot_git).ok()?;
    let target = raw.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    if target.is_empty() {
        return None;
    }
    let gitdir = {
        let p = Path::new(target);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            worktree.join(p)
        }
    };
    if !gitdir.is_dir() {
        return None;
    }
    let commondir_file = gitdir.join("commondir");
    if let Ok(common_raw) = fs::read_to_string(&commondir_file) {
        let rel = common_raw.trim();
        if !rel.is_empty() {
            let p = Path::new(rel);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                gitdir.join(p)
            };
            if resolved.is_dir() {
                return Some(resolved);
            }
        }
    }
    Some(gitdir)
}

/// Repository family shared by all worktrees of one git repository (its common git dir), so
/// attribution can compare against builds made in sibling worktrees.
pub fn repo_family_id(worktree: &Path) -> String {
    let common = fast_git_common_dir(worktree).unwrap_or_else(|| {
        let s = std::process::Command::new("git")
            .args([
                "-C",
                &worktree.to_string_lossy(),
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| worktree.to_string_lossy().into_owned());
        PathBuf::from(s)
    });
    let real = fs::canonicalize(&common).unwrap_or(common);
    hex::encode(&Sha256::digest(real.to_string_lossy().as_bytes())[..8])
}

pub fn ledger_path(cache_base: &Path, family: &str) -> PathBuf {
    cache_base
        .join("cache-explain")
        .join(format!("{family}.json"))
}

/// Default local cache root (see [`xcloom_core::cache_root::cache_root`]).
pub fn default_local_cache_base() -> PathBuf {
    xcloom_core::cache_root::cache_root()
}

/// Path where a worktree's latest `build --local` persists its attribution record.
pub fn cache_why_record_path(cache_base: &Path, worktree: &Path) -> Result<PathBuf> {
    let repo_real = fs::canonicalize(worktree)
        .with_context(|| format!("resolving worktree {}", worktree.display()))?;
    let repo_id = xcloom_core::config::repo_id_for_dir(&repo_real);
    Ok(cache_base
        .join("local-work")
        .join(repo_id)
        .join(CACHE_WHY_FILENAME))
}

/// Snapshot the pre-build ledger into `<work_dir>/cache-why-prior-ledger.json` before
/// `explain()` mutates the shared repository ledger, so read-only `--log` analysis of that
/// build's log compares against the exact pre-build state rather than the post-build ledger.
pub fn snapshot_prior_ledger(ledger_path: &Path, work_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(work_dir)
        .with_context(|| format!("creating work dir {}", work_dir.display()))?;
    let dest = work_dir.join(CACHE_WHY_PRIOR_LEDGER_FILENAME);
    let tmp = work_dir.join(format!(
        "{CACHE_WHY_PRIOR_LEDGER_FILENAME}.tmp.{}",
        std::process::id()
    ));
    let bytes = match fs::read(ledger_path) {
        Ok(raw) if serde_json::from_slice::<Ledger>(&raw).is_ok() => raw,
        _ => serde_json::to_vec(&Ledger::default())?,
    };
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, &dest)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), dest.display()))?;
    Ok(dest)
}

/// Persist `record` atomically to `<work_dir>/cache-why.json`.
pub fn write_cache_why_record(work_dir: &Path, record: &Value) -> Result<PathBuf> {
    fs::create_dir_all(work_dir)
        .with_context(|| format!("creating work dir {}", work_dir.display()))?;
    let dest = work_dir.join(CACHE_WHY_FILENAME);
    let tmp = work_dir.join(format!("{CACHE_WHY_FILENAME}.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(record)?;
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, &dest)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), dest.display()))?;
    Ok(dest)
}

/// Filter a build's `cache_report` JSON down to one specific Xcode target.
pub fn filter_report_for_target(report: &Value, target: &str) -> Result<Value> {
    let by_target = report
        .get("by_target")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            anyhow::anyhow!("cache report does not include per-target breakdown (`by_target`)")
        })?;
    let Some(tg) = by_target.get(target) else {
        let mut available: Vec<&str> = by_target.keys().map(String::as_str).collect();
        available.sort();
        bail!(
            "target '{}' not found in build cache report (available targets: {})",
            target,
            if available.is_empty() {
                "none".to_string()
            } else {
                available.join(", ")
            }
        );
    };
    let mut scoped = tg.clone();
    if let Some(obj) = scoped.as_object_mut() {
        obj.insert("target".into(), json!(target));
        obj.insert(
            "tasks_executed".into(),
            json!(tg["cacheable_tasks"].as_u64().unwrap_or(0)),
        );
        if let Some(kc) = report.get("keys_compared") {
            obj.insert("keys_compared".into(), kc.clone());
        }
        if let Some(env) = report.get("environment") {
            obj.insert("environment".into(), env.clone());
        }
        if let Some(secs) = report.get("attribution_seconds") {
            obj.insert("attribution_seconds".into(), secs.clone());
        }
        if let Some(pf) = report.get("priors_fix") {
            obj.insert("priors_fix".into(), pf.clone());
        }
    }
    Ok(scoped)
}

fn unavailable_err(
    reason: impl Into<String>,
    worktree: &Path,
    xcodebuild_log: Option<String>,
) -> anyhow::Error {
    anyhow::Error::new(CacheWhyUnavailable {
        reason: reason.into(),
        worktree: worktree.to_path_buf(),
        xcodebuild_log,
    })
}

/// Inspect why compilation cache tasks missed in the latest local build of `worktree`
/// (or in an explicit `xcodebuild.log` compared read-only against the matching pre-build
/// ledger snapshot).
pub fn run_cache_why(
    worktree: &Path,
    target: Option<&str>,
    log_override: Option<&Path>,
    cache_base_override: Option<&Path>,
) -> Result<Value> {
    let t0 = Instant::now();
    let repo_real = fs::canonicalize(worktree)
        .with_context(|| format!("resolving worktree {}", worktree.display()))?;
    let cache_base = cache_base_override
        .map(PathBuf::from)
        .unwrap_or_else(default_local_cache_base);
    let record_path = cache_why_record_path(&cache_base, &repo_real)?;
    let saved_record: Option<Value> = fs::read(&record_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());

    let (report, cache_setup, xcodebuild_log, source) = if let Some(log_path) = log_override {
        let log_txt = fs::read_to_string(log_path)
            .with_context(|| format!("reading xcodebuild log {}", log_path.display()))?;
        let parsed = parse_xcodebuild_log(&log_txt);
        if parsed.hits() + parsed.misses() == 0 {
            return Err(unavailable_err(
                format!(
                    "log {} contains no Xcode compilation cache lines (0 hits, 0 misses)",
                    log_path.display()
                ),
                &repo_real,
                Some(log_path.to_string_lossy().into_owned()),
            ));
        }

        let log_sha = sha256_hex(log_txt.as_bytes());
        let matching_rec = saved_record.as_ref().filter(|rec| {
            rec["status"].as_str() != Some("failed")
                && rec["xcodebuild_log_sha256"].as_str() == Some(log_sha.as_str())
        });
        let prior_ledger = matching_rec
            .and_then(|rec| rec["prior_ledger_path"].as_str())
            .map(PathBuf::from)
            .filter(|p| p.is_file());
        let Some(prior_ledger_path) = prior_ledger else {
            return Err(unavailable_err(
                format!(
                    "no matching pre-build ledger snapshot for log {}; `--log` attribution requires the log from this worktree's latest successful `xcloom build --local` run",
                    log_path.display()
                ),
                &repo_real,
                Some(log_path.to_string_lossy().into_owned()),
            ));
        };

        let rec = matching_rec.expect("matching record exists when prior_ledger_path is Some");
        let repo_id = xcloom_core::config::repo_id_for_dir(&repo_real);
        let derived_data = rec["derived_data"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cache_base.join("derived-data").join(&repo_id));
        let developer_dir = rec["developer_dir"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(crate::select_developer_dir);
        let cas_path = rec["cas_path"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| crate::worktree_cache::plugin_cas_path(&cache_base));
        let decoder = KeyDecoder::for_xcode(&developer_dir, &cas_path);
        let env_mode = match rec
            .get("build_env_digest")
            .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()).ok())
        {
            Some(digest) => EnvCompareMode::RecordedDigest {
                digest,
                dropped_count: rec["dropped_env_count"].as_u64().map(|n| n as usize),
            },
            None => EnvCompareMode::Unavailable,
        };
        let empty_env = HashMap::new();
        let mut rep = explain_inner(
            &ExplainInputs {
                log: &log_txt,
                worktree: &repo_real,
                derived_data: &derived_data,
                cache_base: &cache_base,
                decoder: &decoder,
                ledger_path: &prior_ledger_path,
                build_env: &empty_env,
                dropped_env: &[],
            },
            false,
            env_mode,
        );
        if let Some(pf) = rec["cache_report"]
            .get("priors_fix")
            .or_else(|| rec["cache_setup"].get("priors_fix"))
            .filter(|v| !v.is_null())
            && let Some(obj) = rep.as_object_mut()
        {
            obj.insert("priors_fix".into(), pf.clone());
        }
        let setup = rec["cache_setup"].clone();
        (
            rep,
            setup,
            json!(log_path.to_string_lossy()),
            "log_read_only",
        )
    } else {
        let Some(rec) = saved_record else {
            let fallback_log = record_path
                .parent()
                .map(|d| d.join("xcodebuild.log"))
                .filter(|p| p.is_file());
            if let Some(log_p) = fallback_log {
                return Err(unavailable_err(
                    format!("last local build failed; see {}", log_p.display()),
                    &repo_real,
                    Some(log_p.to_string_lossy().into_owned()),
                ));
            }
            return Err(unavailable_err(
                format!(
                    "no local build cache-why record found for {} (checked {}); run `xcloom build --local --repo {}` first",
                    repo_real.display(),
                    record_path.display(),
                    repo_real.display()
                ),
                &repo_real,
                None,
            ));
        };
        if rec["status"].as_str() == Some("failed") {
            let is_direct_failed = rec["engine"].as_str() == Some("direct");
            if is_direct_failed {
                let err_summary = rec["error"].as_str().and_then(|s| {
                    let chosen = s
                        .lines()
                        .map(str::trim)
                        .find(|l| l.to_ascii_lowercase().contains("error:"))
                        .or_else(|| s.lines().map(str::trim).find(|l| !l.is_empty()))?;
                    let mut out = String::new();
                    for (i, ch) in chosen.chars().enumerate() {
                        if i >= 240 {
                            out.push_str("...");
                            break;
                        }
                        out.push(ch);
                    }
                    Some(out)
                });
                let detail = match err_summary {
                    Some(summary) => format!("last local direct build failed: {summary}"),
                    None => "last local direct build failed".to_string(),
                };
                return Err(unavailable_err(detail, &repo_real, None));
            }
            let log_hint = rec["xcodebuild_log"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
                .or_else(|| {
                    let cand = record_path.parent()?.join("xcodebuild.log");
                    if !cand.is_file() {
                        return None;
                    }
                    // Never point a newer failed record at a stale xcodebuild.log from an older run.
                    let rec_mtime = fs::metadata(&record_path).ok()?.modified().ok()?;
                    let log_mtime = fs::metadata(&cand).ok()?.modified().ok()?;
                    let stale_cutoff = rec_mtime
                        .checked_sub(std::time::Duration::from_secs(1))
                        .unwrap_or(rec_mtime);
                    (log_mtime >= stale_cutoff).then(|| cand.to_string_lossy().into_owned())
                });
            let detail = match &log_hint {
                Some(p) => format!("last local build failed; see {p}"),
                None => "last local build failed".to_string(),
            };
            return Err(unavailable_err(detail, &repo_real, log_hint));
        }
        let rep = rec
            .get("cache_report")
            .filter(|v| v.is_object())
            .cloned()
            .ok_or_else(|| {
                unavailable_err(
                    format!(
                        "saved cache-why record at {} has no valid cache_report",
                        record_path.display()
                    ),
                    &repo_real,
                    rec["xcodebuild_log"].as_str().map(String::from),
                )
            })?;
        let cacheable = rep["cacheable_tasks"].as_u64().unwrap_or(0);
        let executed = rep["tasks_executed"].as_u64().unwrap_or(0);
        let is_direct_rec =
            rec["engine"].as_str() == Some("direct") || rep["engine"].as_str() == Some("direct");
        if cacheable == 0 && executed == 0 && !is_direct_rec {
            return Err(unavailable_err(
                "latest local build recorded no Xcode compilation cache lines (0 cacheable tasks, 0 executed tasks)",
                &repo_real,
                rec["xcodebuild_log"].as_str().map(String::from),
            ));
        }
        (
            rep,
            rec.get("cache_setup").cloned().unwrap_or(Value::Null),
            rec.get("xcodebuild_log").cloned().unwrap_or(Value::Null),
            "last_local_build",
        )
    };

    let target_trimmed = target.map(str::trim).filter(|s| !s.is_empty());
    let final_report = match target_trimmed {
        Some(t) => filter_report_for_target(&report, t)?,
        None => report,
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(json!({
        "ok": true,
        "status": "ok",
        "source": source,
        "worktree": repo_real,
        "target": target_trimmed,
        "xcodebuild_log": xcodebuild_log,
        "latency_ms": elapsed_ms,
        "cache_setup": cache_setup,
        "cache_report": final_report,
    }))
}
