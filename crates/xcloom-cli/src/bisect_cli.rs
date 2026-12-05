//! Binary-search git regression finder (`xcloom bisect` and MCP `xcloom_build` `action: "bisect"`).
//!
//! Evaluates `good..bad` commits in an isolated temporary detached git worktree (never dirtying the
//! user's checkout), running the Direct Engine build, optional `--max-app-bytes` / `--max-ipa-bytes`
//! binary size thresholds, and/or `--cmd <script>`, and reports the exact first-bad commit, step log,
//! and binary size delta.

use crate::output::Output;
use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_worker::{resolve_local_build_engine, run_local_pipeline, LocalBuildOptions};

fn default_repo_path() -> PathBuf {
    PathBuf::from(".")
}
fn default_bad_rev() -> String {
    "HEAD".to_string()
}
fn default_bisect_platform() -> String {
    "ios-simulator".to_string()
}
fn default_bisect_engine() -> String {
    "direct".to_string()
}

/// Clap-free options struct shared between `xcloom bisect` and MCP `xcloom_build` (`action: "bisect"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BisectOptions {
    #[serde(alias = "repo_dir")]
    pub repo: PathBuf,
    pub good: String,
    pub bad: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub platform: String,
    pub engine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_app_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ipa_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    pub json: bool,
}

impl Default for BisectOptions {
    fn default() -> Self {
        Self {
            repo: default_repo_path(),
            good: String::new(),
            bad: default_bad_rev(),
            scheme: None,
            platform: default_bisect_platform(),
            engine: default_bisect_engine(),
            max_app_bytes: None,
            max_ipa_bytes: None,
            cmd: None,
            json: false,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct BisectArgs {
    /// Repository root to bisect
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Known-good git commit, tag, or ref (ancestor of --bad)
    #[arg(long)]
    pub good: String,
    /// Known-bad git commit, tag, or ref
    #[arg(long, default_value = "HEAD")]
    pub bad: String,
    /// Xcode scheme or target to build when running build/size checks
    #[arg(long)]
    pub scheme: Option<String>,
    /// Target platform for build checks (ios-simulator, ios, macos)
    #[arg(long, default_value = "ios-simulator", value_parser = crate::args::PlatformValueParser)]
    pub platform: String,
    /// Local build engine to run (`direct`, `auto`, or `xcodebuild`)
    #[arg(long, default_value = "direct")]
    pub engine: String,
    /// Fail a commit when the built `.app` bundle exceeds this size in bytes
    #[arg(long = "max-app-bytes")]
    pub max_app_bytes: Option<u64>,
    /// Fail a commit when the packaged `.ipa` exceeds this size in bytes
    #[arg(long = "max-ipa-bytes")]
    pub max_ipa_bytes: Option<u64>,
    /// Shell predicate command run in the detached worktree (`0` = good, non-zero = bad)
    #[arg(long)]
    pub cmd: Option<String>,
    /// Also run a build before `--cmd` so `XCLOOM_BISECT_APP_PATH` and size metrics are populated
    #[arg(long = "build-before-cmd")]
    pub build_before_cmd: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BisectStepRecord {
    pub step: usize,
    pub commit: String,
    pub subject: String,
    pub verdict: String,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipa_bytes: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BisectReport {
    pub ok: bool,
    pub good_commit: String,
    pub bad_commit: String,
    pub commits_in_range: usize,
    pub steps_executed: usize,
    pub first_bad_commit: String,
    pub first_bad_subject: String,
    pub first_bad_author: String,
    pub failure_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_app_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_app_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_ipa_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_ipa_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_delta_bytes: Option<i64>,
    pub steps: Vec<BisectStepRecord>,
}

struct DetachedWorktreeGuard {
    repo_root: PathBuf,
    worktree_dir: PathBuf,
    _temp_holder: tempfile::TempDir,
}

impl DetachedWorktreeGuard {
    fn create(repo_root: &Path, initial_sha: &str) -> Result<Self> {
        let holder = tempfile::tempdir().context("creating temporary bisect directory")?;
        let wt_dir = holder.path().join("bisect-wt");
        let out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["worktree", "add", "--detach"])
            .arg(&wt_dir)
            .arg(initial_sha)
            .output()
            .context("spawning git worktree add --detach")?;
        if !out.status.success() {
            bail!(
                "git worktree add failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            worktree_dir: wt_dir,
            _temp_holder: holder,
        })
    }
}

impl Drop for DetachedWorktreeGuard {
    fn drop(&mut self) {
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "remove", "--force"])
            .arg(&self.worktree_dir)
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "prune"])
            .output();
    }
}

fn validate_git_rev(label: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--{label} git revision must not be empty");
    }
    if trimmed.starts_with('-') || trimmed.contains('\0') || trimmed.contains('\n') {
        bail!("invalid --{label} git revision '{trimmed}'");
    }
    Ok(trimmed.to_string())
}

fn git_stdout(repo: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .with_context(|| format!("running git {:?}", args))?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn dir_regular_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if meta.is_dir() {
        let mut sum = 0u64;
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                sum = sum.saturating_add(dir_regular_bytes(&entry.path()));
            }
        }
        return sum;
    }
    0
}

fn find_first_app_bundle(root: &Path, max_depth: usize) -> Option<PathBuf> {
    if max_depth == 0 {
        return None;
    }
    let rd = fs::read_dir(root).ok()?;
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.is_dir() {
            continue;
        }
        if p.extension().and_then(|s| s.to_str()) == Some("app") {
            return Some(p);
        }
        if p.file_name().and_then(|s| s.to_str()) == Some(".git") {
            continue;
        }
        if let Some(found) = find_first_app_bundle(&p, max_depth - 1) {
            return Some(found);
        }
    }
    None
}

fn commit_subject_and_author(repo: &Path, sha: &str) -> (String, String) {
    let raw = git_stdout(repo, &["show", "-s", "--format=%s%n%an <%ae>", sha]).unwrap_or_default();
    let mut lines = raw.lines();
    let subject = lines.next().unwrap_or("").trim().to_string();
    let author = lines.next().unwrap_or("").trim().to_string();
    (subject, author)
}

fn local_build_outcome_failure(outcome: &serde_json::Value) -> Option<String> {
    let ok_val = outcome.get("ok").and_then(serde_json::Value::as_bool);
    let status = outcome
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let is_failed = ok_val == Some(false)
        || status == "failed"
        || status == "canceled"
        || status == "timed_out"
        || (!status.is_empty() && status != "succeeded")
        || (ok_val != Some(true) && status != "succeeded");
    if !is_failed {
        return None;
    }
    let err_msg = outcome
        .get("error")
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.get("message").and_then(serde_json::Value::as_str))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.lines().next().unwrap_or(s).trim().to_string());
    Some(match err_msg {
        Some(msg) => format!("build failed: {msg}"),
        None if !status.is_empty() => format!("build failed (status={status})"),
        None => "build failed".to_string(),
    })
}

async fn evaluate_commit(
    repo: &Path,
    wt_dir: &Path,
    sha: &str,
    step_num: usize,
    opts: &BisectOptions,
    build_before_cmd: bool,
) -> Result<(bool, BisectStepRecord)> {
    let checkout = Command::new("git")
        .arg("-C")
        .arg(wt_dir)
        .args(["checkout", "--detach", "--force", sha])
        .output()
        .context("running git checkout --detach in bisect worktree")?;
    if !checkout.status.success() {
        bail!(
            "git checkout {sha} failed in bisect worktree: {}",
            String::from_utf8_lossy(&checkout.stderr).trim()
        );
    }
    let _ = Command::new("git")
        .arg("-C")
        .arg(wt_dir)
        .args(["clean", "-fdx"])
        .output();

    let (subject, _) = commit_subject_and_author(repo, sha);
    let t0 = Instant::now();
    let should_build = opts.cmd.is_none()
        || build_before_cmd
        || (opts.max_app_bytes.is_some() && opts.cmd.is_none())
        || (opts.max_ipa_bytes.is_some() && opts.cmd.is_none());

    let mut app_path_opt: Option<PathBuf> = None;
    let mut app_bytes: Option<u64> = None;
    let mut ipa_bytes: Option<u64> = None;

    if should_build {
        let b_engine = resolve_local_build_engine(Some(opts.engine.as_str()))?;
        let lopts = LocalBuildOptions {
            repo_dir: wt_dir.to_path_buf(),
            mode: "build".to_string(),
            scheme: opts.scheme.clone().unwrap_or_default(),
            platform: opts.platform.clone(),
            engine: b_engine,
            quiet: true,
            ..Default::default()
        };
        match run_local_pipeline(lopts).await {
            Ok(outcome) => {
                if let Some(detail) = local_build_outcome_failure(&outcome) {
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    return Ok((
                        false,
                        BisectStepRecord {
                            step: step_num,
                            commit: sha.to_string(),
                            subject,
                            verdict: "bad".to_string(),
                            elapsed_ms,
                            app_bytes,
                            ipa_bytes,
                            detail,
                        },
                    ));
                }
                if let Some(ap) = outcome["app_path"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    && ap.is_dir()
                {
                    app_bytes = Some(dir_regular_bytes(&ap));
                    app_path_opt = Some(ap);
                }
                if opts.max_ipa_bytes.is_some() {
                    if let Some(ip) = outcome["ipa_path"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .filter(|p| p.is_file())
                    {
                        ipa_bytes = fs::metadata(&ip).ok().map(|m| m.len());
                    } else if let Some(ref ap) = app_path_opt {
                        let pack_tmp = tempfile::tempdir()?;
                        let payload_app = pack_tmp
                            .path()
                            .join("Payload")
                            .join(ap.file_name().unwrap_or_default());
                        fs::create_dir_all(payload_app.parent().unwrap())?;
                        xcloom_core::fs_clone::clone_or_copy_entry(ap, &payload_app)?;
                        let tmp_ipa = pack_tmp.path().join("bisect.ipa");
                        pack_directory_to_ipa_zip(pack_tmp.path(), &["Payload"], &tmp_ipa)?;
                        ipa_bytes = Some(fs::metadata(&tmp_ipa)?.len());
                    }
                }
            }
            Err(err) => {
                let elapsed_ms = t0.elapsed().as_millis() as u64;
                let detail = format!("build failed: {err:#}");
                return Ok((
                    false,
                    BisectStepRecord {
                        step: step_num,
                        commit: sha.to_string(),
                        subject,
                        verdict: "bad".to_string(),
                        elapsed_ms,
                        app_bytes,
                        ipa_bytes,
                        detail,
                    },
                ));
            }
        }
    }

    let mut cmd_failed_detail: Option<String> = None;
    if let Some(ref script) = opts.cmd {
        let mut sh = Command::new("/bin/sh");
        sh.arg("-c")
            .arg(script)
            .current_dir(wt_dir)
            .env("XCLOOM_BISECT_COMMIT", sha)
            .env("XCLOOM_BISECT_WORKTREE", wt_dir);
        if let Some(ref ap) = app_path_opt {
            sh.env("XCLOOM_BISECT_APP_PATH", ap);
        }
        if let Some(ab) = app_bytes {
            sh.env("XCLOOM_BISECT_APP_BYTES", ab.to_string());
        }
        if let Some(ib) = ipa_bytes {
            sh.env("XCLOOM_BISECT_IPA_BYTES", ib.to_string());
        }
        let out = sh
            .output()
            .with_context(|| format!("running --cmd script on commit {sha}"))?;

        // If `--cmd` produced an `.app` or `.ipa` inside the worktree without `run_local_pipeline`,
        // measure its bytes so `--max-app-bytes` / `--max-ipa-bytes` and `size_delta_bytes` work seamlessly.
        if app_bytes.is_none()
            && let Some(found_app) = find_first_app_bundle(wt_dir, 4)
        {
            app_bytes = Some(dir_regular_bytes(&found_app));
            if opts.max_ipa_bytes.is_some() && ipa_bytes.is_none() {
                let pack_tmp = tempfile::tempdir()?;
                let payload_app = pack_tmp
                    .path()
                    .join("Payload")
                    .join(found_app.file_name().unwrap_or_default());
                fs::create_dir_all(payload_app.parent().unwrap())?;
                xcloom_core::fs_clone::clone_or_copy_entry(&found_app, &payload_app)?;
                let tmp_ipa = pack_tmp.path().join("bisect.ipa");
                pack_directory_to_ipa_zip(pack_tmp.path(), &["Payload"], &tmp_ipa)?;
                ipa_bytes = Some(fs::metadata(&tmp_ipa)?.len());
            }
        }

        if !out.status.success() {
            let code = out.status.code().unwrap_or(1);
            if code == 125 {
                bail!("--cmd exited with 125 (untestable commit) at {sha}");
            }
            let stderr_snip = String::from_utf8_lossy(&out.stderr)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            cmd_failed_detail = Some(if stderr_snip.is_empty() {
                format!("command exited with status {code}")
            } else {
                format!("command exited with status {code}: {stderr_snip}")
            });
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if let Some(detail) = cmd_failed_detail {
        return Ok((
            false,
            BisectStepRecord {
                step: step_num,
                commit: sha.to_string(),
                subject,
                verdict: "bad".to_string(),
                elapsed_ms,
                app_bytes,
                ipa_bytes,
                detail,
            },
        ));
    }

    if let Some(limit) = opts.max_app_bytes {
        let actual = app_bytes.ok_or_else(|| {
            anyhow::anyhow!(
                "--max-app-bytes {limit} specified, but commit {sha} produced no measurable .app bundle"
            )
        })?;
        if actual > limit {
            return Ok((
                false,
                BisectStepRecord {
                    step: step_num,
                    commit: sha.to_string(),
                    subject,
                    verdict: "bad".to_string(),
                    elapsed_ms,
                    app_bytes,
                    ipa_bytes,
                    detail: format!("app_bytes {actual} exceeds --max-app-bytes {limit}"),
                },
            ));
        }
    }

    if let Some(limit) = opts.max_ipa_bytes {
        let actual = ipa_bytes.ok_or_else(|| {
            anyhow::anyhow!(
                "--max-ipa-bytes {limit} specified, but commit {sha} produced no measurable .ipa"
            )
        })?;
        if actual > limit {
            return Ok((
                false,
                BisectStepRecord {
                    step: step_num,
                    commit: sha.to_string(),
                    subject,
                    verdict: "bad".to_string(),
                    elapsed_ms,
                    app_bytes,
                    ipa_bytes,
                    detail: format!("ipa_bytes {actual} exceeds --max-ipa-bytes {limit}"),
                },
            ));
        }
    }

    Ok((
        true,
        BisectStepRecord {
            step: step_num,
            commit: sha.to_string(),
            subject,
            verdict: "good".to_string(),
            elapsed_ms,
            app_bytes,
            ipa_bytes,
            detail: "passed".to_string(),
        },
    ))
}

pub async fn execute_bisect(opts: &BisectOptions, build_before_cmd: bool) -> Result<BisectReport> {
    let repo_root = crate::project_detect::resolve_repo_dir(&opts.repo)?;
    let _ = git_stdout(&repo_root, &["rev-parse", "--git-dir"])?;

    let good_rev = validate_git_rev("good", &opts.good)?;
    let bad_rev = validate_git_rev("bad", &opts.bad)?;
    let good_sha = git_stdout(
        &repo_root,
        &["rev-parse", "--verify", &format!("{good_rev}^{{commit}}")],
    )?;
    let bad_sha = git_stdout(
        &repo_root,
        &["rev-parse", "--verify", &format!("{bad_rev}^{{commit}}")],
    )?;

    if good_sha == bad_sha {
        bail!("--good and --bad resolve to the same commit ({good_sha})");
    }

    let anc = Command::new("git")
        .arg("-C")
        .arg(&repo_root)
        .args(["merge-base", "--is-ancestor", &good_sha, &bad_sha])
        .status()
        .context("checking git merge-base --is-ancestor")?;
    if !anc.success() {
        bail!("--good ({good_sha}) is not an ancestor of --bad ({bad_sha})");
    }

    let range_arg = format!("{good_sha}..{bad_sha}");
    let rev_list = git_stdout(
        &repo_root,
        &["rev-list", "--ancestry-path", "--reverse", &range_arg],
    )?;
    let candidates: Vec<String> = rev_list
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if candidates.is_empty() {
        bail!("no commits found in range {good_sha}..{bad_sha}");
    }

    let wt = DetachedWorktreeGuard::create(&repo_root, &good_sha)?;
    let mut steps = Vec::new();

    // 1. Verify `--good` passes and capture baseline sizes.
    let (good_ok, good_rec) = evaluate_commit(
        &repo_root,
        &wt.worktree_dir,
        &good_sha,
        1,
        opts,
        build_before_cmd,
    )
    .await?;
    let baseline_app_bytes = good_rec.app_bytes;
    let baseline_ipa_bytes = good_rec.ipa_bytes;
    steps.push(good_rec);
    if !good_ok {
        bail!(
            "--good commit {good_sha} failed the bisect predicate ({}); pick an earlier passing --good commit",
            steps[0].detail
        );
    }

    // 2. Verify `--bad` fails before searching interior commits.
    let last_idx = candidates.len() - 1;
    let (bad_ok, bad_rec) = evaluate_commit(
        &repo_root,
        &wt.worktree_dir,
        &candidates[last_idx],
        steps.len() + 1,
        opts,
        build_before_cmd,
    )
    .await?;
    let mut cached_bad_records = std::collections::BTreeMap::new();
    cached_bad_records.insert(last_idx, bad_rec.clone());
    steps.push(bad_rec);
    if bad_ok {
        bail!("--bad commit {bad_sha} passed the bisect predicate; no regression reproduced");
    }

    // 3. Binary search `0..=last_idx` (`candidates[last_idx]` is already proven bad).
    let mut lo = 0usize;
    let mut hi = last_idx;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (is_good, rec) = evaluate_commit(
            &repo_root,
            &wt.worktree_dir,
            &candidates[mid],
            steps.len() + 1,
            opts,
            build_before_cmd,
        )
        .await?;
        if !is_good {
            cached_bad_records.insert(mid, rec.clone());
            hi = mid;
        } else {
            lo = mid + 1;
        }
        steps.push(rec);
    }

    let first_bad_commit = candidates[lo].clone();
    let (first_bad_subject, first_bad_author) =
        commit_subject_and_author(&repo_root, &first_bad_commit);
    let winning_rec = cached_bad_records
        .get(&lo)
        .expect("winning bad index was evaluated");
    let first_bad_app_bytes = winning_rec.app_bytes;
    let first_bad_ipa_bytes = winning_rec.ipa_bytes;
    let size_delta_bytes = if opts.max_ipa_bytes.is_some() {
        match (baseline_ipa_bytes, first_bad_ipa_bytes) {
            (Some(b), Some(f)) => Some(f as i64 - b as i64),
            _ => None,
        }
    } else {
        match (baseline_app_bytes, first_bad_app_bytes) {
            (Some(b), Some(f)) => Some(f as i64 - b as i64),
            _ => None,
        }
    };

    Ok(BisectReport {
        ok: true,
        good_commit: good_sha,
        bad_commit: bad_sha,
        commits_in_range: candidates.len(),
        steps_executed: steps.len(),
        first_bad_commit,
        first_bad_subject,
        first_bad_author,
        failure_reason: winning_rec.detail.clone(),
        baseline_app_bytes,
        first_bad_app_bytes,
        baseline_ipa_bytes,
        first_bad_ipa_bytes,
        size_delta_bytes,
        steps,
    })
}

pub async fn run_bisect_cmd(args: BisectArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    let opts = BisectOptions {
        repo: args.repo,
        good: args.good,
        bad: args.bad,
        scheme: args.scheme,
        platform: args.platform,
        engine: args.engine,
        max_app_bytes: args.max_app_bytes,
        max_ipa_bytes: args.max_ipa_bytes,
        cmd: args.cmd,
        json: as_json,
    };
    let rep = execute_bisect(&opts, args.build_before_cmd).await?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "xcloom bisect: first bad commit is {} ({})",
            &rep.first_bad_commit[..rep.first_bad_commit.len().min(12)],
            rep.first_bad_subject
        );
        println!("  author : {}", rep.first_bad_author);
        println!("  reason : {}", rep.failure_reason);
        if let Some(delta) = rep.size_delta_bytes {
            println!("  delta  : {:+} bytes", delta);
        }
        println!(
            "  steps  : {} evaluated across {} commit(s)",
            rep.steps_executed, rep.commits_in_range
        );
        for s in &rep.steps {
            println!(
                "    #{:<2} [{}] {} ({} ms) — {}",
                s.step,
                s.verdict,
                &s.commit[..s.commit.len().min(10)],
                s.elapsed_ms,
                s.detail
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_run(repo: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.fsync=none",
                "-c",
                "gc.auto=0",
            ])
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[tokio::test]
    async fn bisect_finds_exact_first_bad_commit_and_size_delta_in_detached_worktree() {
        use std::io::Write;
        use std::process::Stdio;

        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git_run(&repo, &["init", "-q", "-b", "main"]);
        let _ = fs::remove_dir_all(repo.join(".git/hooks"));
        let cfg_path = repo.join(".git/config");
        if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
            cfg.push_str(
                "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
            );
            fs::write(&cfg_path, cfg).unwrap();
        }

        // Create 5 commits in one `git fast-import` pass (c0 = good baseline, c1..c2 good,
        // c3 bloats .app past 1024 bytes, c4 stays bloated) so binary search exercises both
        // lo-advance (c2 good) and hi-shrink (c3 bad) branches without extra git steps.
        let mut stream = Vec::new();
        for idx in 0..5usize {
            let payload_len = if idx >= 3 {
                2048 + (idx - 3) * 16
            } else {
                256 + idx * 16
            };
            let msg = format!("commit-{idx}");
            writeln!(stream, "commit refs/heads/main").unwrap();
            writeln!(stream, "mark :{}", idx + 1).unwrap();
            writeln!(
                stream,
                "committer Test <test@example.com> {} +0000",
                1_700_000_000 + idx
            )
            .unwrap();
            writeln!(stream, "data {}", msg.len()).unwrap();
            stream.extend_from_slice(msg.as_bytes());
            stream.push(b'\n');
            if idx > 0 {
                writeln!(stream, "from :{idx}").unwrap();
            }
            writeln!(stream, "M 100644 inline payload.bin").unwrap();
            writeln!(stream, "data {payload_len}").unwrap();
            stream.extend(std::iter::repeat_n(b'X', payload_len));
            stream.push(b'\n');
        }
        let mut fi = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["-c", "core.fsync=none", "fast-import", "--quiet"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        fi.stdin.take().unwrap().write_all(&stream).unwrap();
        let fi_out = fi.wait_with_output().unwrap();
        assert!(
            fi_out.status.success(),
            "git fast-import failed: {}",
            String::from_utf8_lossy(&fi_out.stderr)
        );
        git_run(&repo, &["checkout", "-q", "-f", "main"]);
        let shas: Vec<String> = git_stdout(&repo, &["rev-list", "--reverse", "HEAD"])
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(shas.len(), 5);

        // Leave an untracked marker in main working tree to prove bisect never touches the user's checkout.
        fs::write(repo.join("UNTOUCHED_WORKING_TREE"), "safe").unwrap();

        let opts = BisectOptions {
            repo: repo.clone(),
            good: shas[0].clone(),
            bad: shas[4].clone(),
            max_app_bytes: Some(1024),
            cmd: Some("mkdir -p Demo.app && cp payload.bin Demo.app/DemoBin".to_string()),
            ..BisectOptions::default()
        };
        let rep = execute_bisect(&opts, false).await.unwrap();
        assert!(rep.ok);
        assert_eq!(rep.first_bad_commit, shas[3]);
        assert_eq!(rep.first_bad_subject, "commit-3");
        assert_eq!(rep.commits_in_range, 4);
        assert!(
            rep.steps_executed <= 4,
            "binary search over 4 commits + good/bad endpoints took too many steps: {}",
            rep.steps_executed
        );
        assert_eq!(rep.baseline_app_bytes, Some(256));
        assert_eq!(rep.first_bad_app_bytes, Some(2048));
        assert_eq!(rep.size_delta_bytes, Some(2048 - 256));
        assert!(rep.failure_reason.contains("exceeds --max-app-bytes 1024"));

        // Main checkout stayed on c4 with untracked file untouched and zero leftover git worktrees.
        assert_eq!(git_stdout(&repo, &["rev-parse", "HEAD"]).unwrap(), shas[4]);
        assert_eq!(
            fs::read_to_string(repo.join("UNTOUCHED_WORKING_TREE")).unwrap(),
            "safe"
        );
        let wt_list = git_stdout(&repo, &["worktree", "list"]).unwrap();
        assert_eq!(
            wt_list.lines().count(),
            1,
            "detached bisect worktree must be cleaned up on drop: {wt_list}"
        );
    }

    #[test]
    fn bisect_classifies_ok_false_and_failed_local_pipeline_outcomes_as_bad() {
        use serde_json::json;

        let compile_fail = json!({
            "ok": false,
            "status": "failed",
            "engine": "direct",
            "error": "App/Main.swift:12:5: error: cannot find 'broken' in scope\nextra line"
        });
        let detail = local_build_outcome_failure(&compile_fail)
            .expect("ok: false / status: failed must be classified as bad");
        assert!(detail.contains("cannot find 'broken'"), "{detail}");

        let status_fail_obj_err = json!({
            "status": "failed",
            "error": { "code": "build_failed", "message": "swiftc exited 1" }
        });
        let detail2 = local_build_outcome_failure(&status_fail_obj_err)
            .expect("status: failed must be classified as bad");
        assert!(detail2.contains("swiftc exited 1"), "{detail2}");

        assert!(
            local_build_outcome_failure(&json!({ "ok": false, "status": "succeeded" })).is_some(),
            "explicit ok: false must always be bad"
        );
        assert!(
            local_build_outcome_failure(&json!({})).is_some(),
            "empty outcome without ok: true or status: succeeded must be bad"
        );
        assert_eq!(
            local_build_outcome_failure(&json!({ "ok": true, "status": "succeeded" })),
            None
        );
        assert_eq!(
            local_build_outcome_failure(&json!({ "status": "succeeded" })),
            None
        );
    }
}
