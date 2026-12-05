//! Drop-in `xcloom xcodebuild` passthrough accelerated by fixed-path warm build slots and
//! XCLoom's embedded Unix-socket LLVM/Swift CAS.
//!
//! Users prefix any existing `xcodebuild ...` command with `xcloom`:
//!   `xcloom xcodebuild -project App.xcodeproj -scheme App -destination ... build`
//!
//! Under the hood, XCLoom:
//! 1. Resolves the git worktree root (or `-project` / `-workspace` parent) and acquires an
//!    affinity-ranked warm build slot (`slot-0..N`), mirroring the worktree into `slot/src` via
//!    content-diffed APFS `clonefile(2)` + a constant-path slot-local `.git` pointer.
//! 2. Optionally starts an embedded Unix-socket CAS server backed by `~/.cache/xcloom/cas-l1`
//!    when `--cas` (`XCLOOM_XCODEBUILD_CAS=1` or `XCLOOM_REMOTE_CAS_URL`) is enabled so even cold
//!    concurrent slots (`slot-1`, `slot-2`) share compiled artifacts across slots. By default CAS
//!    plugin injection stays off for warm-slot inner-loop builds to avoid Xcode's per-edit CAS
//!    upload/query task overhead when `slot/DerivedData` already holds incremental outputs.
//! 3. Scrubs per-session environment noise (`TERM_SESSION_ID`, `CLAUDE_CODE_SESSION_ID`, `OLDPWD`,
//!    `GIT_DIR`, `GIT_WORK_TREE`) and sets `PWD` to the fixed slot path so Xcode's build-description
//!    environment hash stays identical across worktrees.
//! 4. Streams `stdout` and `stderr` live with slot paths rewritten back to the caller worktree,
//!    copies updated `Package.resolved` back, optionally clones `Build/Products` into `--products-to`,
//!    and returns `xcodebuild`'s exact exit code.

use super::warm_slots::{
    absolutize_xcodebuild_paths, prepare_warm_slot, resolve_git_toplevel_and_common_dir,
    sync_package_resolved_back, SlotPathRewriter, WarmSlotPreparation, WarmSlotRequest,
};
use crate::job_io::apply_clean_build_env;
use crate::local_pipeline::short_unix_socket_tempdir;
use crate::toolchain_select::{
    resolve_job_xcode_install, select_developer_dir, xcode_major_version,
};
use crate::worktree_cache;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use xcloom_cas::{start_unix_cas_server, HybridCasStore};
use xcloom_core::cache_root::cache_root;
use xcloom_core::fs_safe::lexical_normalize;

/// Options for [`run_xcodebuild_passthrough`].
#[derive(Debug, Clone)]
pub struct XcodebuildPassthroughOptions {
    pub caller_cwd: PathBuf,
    pub repo_override: Option<PathBuf>,
    pub products_to: Option<PathBuf>,
    pub cache_dir_override: Option<PathBuf>,
    pub xcodebuild_bin_override: Option<PathBuf>,
    pub no_warm_slots: bool,
    pub enable_cas: bool,
    /// Treat this invocation as an untrusted PR (skips shared warm slots, isolates local CAS
    /// store and Unix socket, forces L2 read-only, ignores untrusted repo `.xcloom.json`).
    /// Also escalated strictly when `XCLOOM_UNTRUSTED_PR` is truthy.
    pub untrusted_pr: bool,
    /// Force read-only L2 CAS (never push blobs/manifests). Also escalated strictly when
    /// `untrusted_pr` or `XCLOOM_REMOTE_CAS_READ_ONLY` is truthy.
    pub remote_cas_read_only: bool,
    /// Optional explicit remote CAS URL override (primarily for deterministic tests; defaults to
    /// `XCLOOM_REMOTE_CAS_URL` and trusted config lookup).
    pub remote_cas_url_override: Option<String>,
    pub quiet: bool,
    pub capture_output: bool,
    pub xcodebuild_args: Vec<String>,
}

/// Structured result of one [`run_xcodebuild_passthrough`] invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XcodebuildPassthroughOutcome {
    pub exit_code: i32,
    pub repo_root: PathBuf,
    pub used_warm_slot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affinity_hit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synced_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unchanged_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
    pub cas_enabled: bool,
    pub cas_hits: u64,
    pub cas_misses: u64,
    #[serde(default)]
    pub remote_cas_l2_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cas_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cas_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived_data_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub products_copied_to: Option<PathBuf>,
    pub elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

const QUERY_ONLY_FLAGS: &[&str] = &[
    "-version",
    "-showsdks",
    "-list",
    "-showBuildSettings",
    "-showdestinations",
    "-usage",
    "-help",
    "-h",
    "-checkFirstLaunchStatus",
    "-license",
    "-downloadPlatform",
    "-downloadComponent",
    "-exportArchive",
    "-exportLocalizations",
    "-importLocalizations",
    "-create-xcframework",
];

/// Returns a clear user-facing notice when `raw_url` is an `http://` or `https://` hosted
/// control-plane Direct-CAS URL, which `xcloom xcodebuild` does not use (it only uses `s3://` or
/// `r2://` for embedded Xcode CAS L2). Strips any userinfo/query/fragment before display.
pub fn hosted_direct_cas_xcodebuild_notice(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    let display_url = reqwest::Url::parse(trimmed)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?;
            let mut base = format!("{}://{host}", u.scheme());
            if let Some(port) = u.port() {
                base.push_str(&format!(":{port}"));
            }
            Some(base)
        })
        .unwrap_or_else(|| "http(s)://...".to_string());
    Some(format!(
        "hosted control-plane Direct-CAS ({display_url}) is not used by `xcloom xcodebuild` (continuing with local cache only); run `xcloom build --local --engine auto` for remote Direct-CAS"
    ))
}

/// Returns true when the `xcodebuild` invocation is a metadata/query/export utility call that
/// should bypass warm-slot locking and CAS server startup.
pub fn is_query_only_xcodebuild_args(args: &[String]) -> bool {
    if args.is_empty() {
        return false;
    }
    args.iter().any(|a| QUERY_ONLY_FLAGS.contains(&a.as_str()))
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find_map(|w| (w[0] == flag).then_some(w[1].as_str()))
}

fn has_user_cas_override(args: &[String]) -> bool {
    args.iter().any(|a| {
        a.starts_with("COMPILATION_CACHE_ENABLE_CACHING=")
            || a.starts_with("COMPILATION_CACHE_REMOTE_SERVICE_PATH=")
            || a.starts_with("COMPILATION_CACHE_ENABLE_PLUGIN=")
    })
}

/// Resolve the repository root for `xcloom xcodebuild` (`--repo`, else git worktree toplevel from
/// `-project`/`-workspace` parent or `caller_cwd`, else container parent or `caller_cwd`).
pub fn resolve_passthrough_repo_root(
    caller_cwd: &Path,
    repo_override: Option<&Path>,
    xcodebuild_args: &[String],
) -> PathBuf {
    if let Some(ov) = repo_override.filter(|p| !p.as_os_str().is_empty()) {
        let abs = if ov.is_absolute() {
            ov.to_path_buf()
        } else {
            lexical_normalize(&caller_cwd.join(ov))
        };
        return fs::canonicalize(&abs).unwrap_or(abs);
    }

    let anchor_dir = flag_value(xcodebuild_args, "-workspace")
        .or_else(|| flag_value(xcodebuild_args, "-project"))
        .map(|val| {
            let p = Path::new(val);
            let abs = if p.is_absolute() {
                p.to_path_buf()
            } else {
                lexical_normalize(&caller_cwd.join(p))
            };
            abs.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| caller_cwd.to_path_buf())
        })
        .unwrap_or_else(|| caller_cwd.to_path_buf());

    let canon_anchor = fs::canonicalize(&anchor_dir).unwrap_or(anchor_dir);
    if let Some((top, _)) = resolve_git_toplevel_and_common_dir(&canon_anchor) {
        return top;
    }
    canon_anchor
}

/// Rewrite `-project` / `-workspace` paths pointing inside `repo_root` so they point to the
/// corresponding path inside `slot_src` when running inside a warm slot.
fn rewrite_container_args_for_slot(
    args: &[String],
    caller_cwd: &Path,
    repo_root: &Path,
    slot_src: &Path,
) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::with_capacity(args.len());
    let mut container_args = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if (arg == "-project" || arg == "-workspace") && i + 1 < args.len() {
            let val = &args[i + 1];
            let raw_path = Path::new(val);
            let abs = if raw_path.is_absolute() {
                raw_path.to_path_buf()
            } else {
                lexical_normalize(&caller_cwd.join(raw_path))
            };
            let canon_abs = fs::canonicalize(&abs).unwrap_or(abs);
            let mapped = if let Ok(rel) = canon_abs.strip_prefix(repo_root) {
                if raw_path.is_absolute() {
                    slot_src.join(rel).to_string_lossy().into_owned()
                } else {
                    // Relative path works directly when `exec_cwd` mirrors `caller_cwd` under `slot_src`.
                    val.clone()
                }
            } else {
                canon_abs.to_string_lossy().into_owned()
            };
            out.push(arg.clone());
            out.push(mapped.clone());
            container_args.push(arg.clone());
            container_args.push(mapped);
            i += 2;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    (out, container_args)
}

fn copy_products_tree(slot_dd: &Path, products_to: &Path) -> Result<Option<PathBuf>> {
    let src_products = slot_dd.join("Build").join("Products");
    if !src_products.is_dir() {
        return Ok(None);
    }
    fs::create_dir_all(products_to)
        .with_context(|| format!("creating products destination {}", products_to.display()))?;
    for ent in fs::read_dir(&src_products)
        .with_context(|| format!("reading {}", src_products.display()))?
    {
        let ent = ent?;
        let src = ent.path();
        let dst = products_to.join(ent.file_name());
        if dst.exists() || fs::symlink_metadata(&dst).is_ok() {
            if dst.is_dir() && !dst.is_symlink() {
                let _ = fs::remove_dir_all(&dst);
            } else {
                let _ = fs::remove_file(&dst);
            }
        }
        xcloom_core::fs_clone::clone_or_copy_entry(&src, &dst).with_context(|| {
            format!(
                "copying build products {} -> {}",
                src.display(),
                dst.display()
            )
        })?;
    }
    Ok(Some(products_to.to_path_buf()))
}

/// Run an arbitrary `xcodebuild` invocation through XCLoom's warm build slots and embedded CAS.
pub async fn run_xcodebuild_passthrough(
    opts: XcodebuildPassthroughOptions,
) -> Result<XcodebuildPassthroughOutcome> {
    let t_start = Instant::now();
    let caller_cwd = fs::canonicalize(&opts.caller_cwd).unwrap_or_else(|_| opts.caller_cwd.clone());
    let repo_root = resolve_passthrough_repo_root(
        &caller_cwd,
        opts.repo_override.as_deref(),
        &opts.xcodebuild_args,
    );
    let cache_base = opts.cache_dir_override.clone().unwrap_or_else(cache_root);
    let xcodebuild_bin = opts
        .xcodebuild_bin_override
        .clone()
        .unwrap_or_else(|| PathBuf::from("xcodebuild"));

    let query_only = is_query_only_xcodebuild_args(&opts.xcodebuild_args);
    let untrusted_pr = xcloom_core::config::resolve_untrusted_pr(
        opts.untrusted_pr,
        std::env::var("XCLOOM_UNTRUSTED_PR").ok().as_deref(),
    );
    let remote_cas_read_only = opts.remote_cas_read_only
        || untrusted_pr
        || super::options::parse_env_truthy("XCLOOM_REMOTE_CAS_READ_ONLY");
    let caller_set_dd = has_flag(&opts.xcodebuild_args, "-derivedDataPath");
    let user_cas_override = has_user_cas_override(&opts.xcodebuild_args);
    let caller_set_timing = has_flag(&opts.xcodebuild_args, "-showBuildTimingSummary");
    let caller_set_remarks = opts
        .xcodebuild_args
        .iter()
        .any(|a| a.starts_with("COMPILATION_CACHE_ENABLE_DIAGNOSTIC_REMARKS="));

    // Step 1: Acquire & sync a warm build slot when eligible (not query-only, no custom -derivedDataPath).
    let (warm_lease, slot_report, effective_args, exec_repo, exec_cwd, exec_dd) = if query_only {
        (
            None,
            super::warm_slots::WarmSlotReport::skipped("query-only xcodebuild invocation"),
            opts.xcodebuild_args.clone(),
            repo_root.clone(),
            caller_cwd.clone(),
            None,
        )
    } else if caller_set_dd {
        (
            None,
            super::warm_slots::WarmSlotReport::skipped("custom -derivedDataPath specified"),
            opts.xcodebuild_args.clone(),
            repo_root.clone(),
            caller_cwd.clone(),
            flag_value(&opts.xcodebuild_args, "-derivedDataPath").map(PathBuf::from),
        )
    } else {
        match absolutize_xcodebuild_paths(&caller_cwd, &repo_root, None, &opts.xcodebuild_args) {
            Err(reason) => (
                None,
                super::warm_slots::WarmSlotReport::skipped(reason),
                opts.xcodebuild_args.clone(),
                repo_root.clone(),
                caller_cwd.clone(),
                None,
            ),
            Ok((_, abs_args)) => {
                let req = WarmSlotRequest {
                    caller_repo: repo_root.clone(),
                    cache_dir: cache_base.clone(),
                    workspace_root: None,
                    no_warm_slots: opts.no_warm_slots,
                    untrusted_pr,
                    derived_data_override: false,
                    quiet: opts.quiet,
                };
                let prep = tokio::task::spawn_blocking(move || prepare_warm_slot(&req))
                    .await
                    .context("warm build slot preparation task failed")?;
                match prep {
                    WarmSlotPreparation::Active { lease, report } => {
                        let slot_src = lease.src_dir().to_path_buf();
                        let slot_dd = lease.derived_data_dir().to_path_buf();
                        let rel_cwd = caller_cwd
                            .strip_prefix(&repo_root)
                            .ok()
                            .filter(|p| !p.as_os_str().is_empty())
                            .map(|p| slot_src.join(p));
                        let slot_cwd = rel_cwd
                            .filter(|p| p.is_dir())
                            .unwrap_or_else(|| slot_src.clone());
                        if !opts.quiet {
                            let aff = if report.affinity_hit == Some(true) {
                                " [affinity]"
                            } else {
                                ""
                            };
                            eprintln!(
                                "xcloom: slot {}: synced {} files ({} unchanged, {} removed) in {:.0}ms{aff}",
                                lease.slot_index(),
                                report.synced_files.unwrap_or(0),
                                report.unchanged_files.unwrap_or(0),
                                report.removed_files.unwrap_or(0),
                                report.sync_ms.unwrap_or(0.0),
                            );
                        }
                        (
                            Some(lease),
                            report,
                            abs_args,
                            slot_src,
                            slot_cwd,
                            Some(slot_dd),
                        )
                    }
                    WarmSlotPreparation::Skipped(report) => {
                        if !opts.quiet
                            && let Some(ref why) = report.skipped_reason
                        {
                            eprintln!("xcloom: warm slots skipped ({why}); running in-place");
                        }
                        (
                            None,
                            report,
                            opts.xcodebuild_args.clone(),
                            repo_root.clone(),
                            caller_cwd.clone(),
                            None,
                        )
                    }
                }
            }
        }
    };

    let (mut final_args, container_args) = if warm_lease.is_some() {
        rewrite_container_args_for_slot(&effective_args, &caller_cwd, &repo_root, &exec_repo)
    } else {
        let mut cargs = Vec::new();
        for w in effective_args.windows(2) {
            if w[0] == "-project" || w[0] == "-workspace" {
                cargs.push(w[0].clone());
                cargs.push(w[1].clone());
            }
        }
        (effective_args, cargs)
    };

    if let Some(ref dd) = exec_dd
        && !caller_set_dd
    {
        final_args.push("-derivedDataPath".to_string());
        final_args.push(dd.to_string_lossy().into_owned());
    }

    // Step 2: Build deterministic environment (matching `xcloom build` stable env policy).
    let policy = worktree_cache::CachePolicy::from_process_env();
    let (mut build_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
    let resolved_xcode = resolve_job_xcode_install(Some(&repo_root), None, None, "build").ok();
    let dev_dir = resolved_xcode
        .as_ref()
        .map(|x| x.developer_dir.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(select_developer_dir);
    if !dev_dir.is_empty() && !build_env.contains_key("DEVELOPER_DIR") {
        build_env.insert("DEVELOPER_DIR".into(), dev_dir.clone());
    }
    let xc_major = resolved_xcode
        .as_ref()
        .map(|x| x.major)
        .filter(|m| *m > 0)
        .unwrap_or_else(|| xcode_major_version(&dev_dir));

    // Step 3: Optional embedded Unix-socket LLVM/Swift CAS shared across all warm slots.
    let cas_active =
        !query_only && opts.enable_cas && !user_cas_override && xc_major >= 26 && exec_dd.is_some();
    let l2_cas = super::options::resolve_local_xcodebuild_l2_s3_cas(
        false,
        opts.remote_cas_url_override.as_deref(),
        remote_cas_read_only,
        untrusted_pr,
        &repo_root,
        None,
    );
    let mut cas_handle_opt = None;
    let mut cas_metrics_opt = None;
    let mut _sock_tmp_guard = None;
    let mut _sock_lock_guard = None;
    let mut wt_cache_opt = None;
    let mut remote_cas_l2_active = false;
    let mut remote_cas_url = None;
    let hosted_http_notice = match &l2_cas {
        super::options::LocalXcodebuildL2CasResolution::UnsupportedForXcodebuild {
            url, ..
        } => hosted_direct_cas_xcodebuild_notice(url),
        _ => None,
    };
    let mut remote_cas_note = hosted_http_notice
        .clone()
        .or_else(|| l2_cas.note().map(String::from));

    // Always emit a single clear stderr notice when a hosted control-plane HTTP(S) Direct-CAS
    // URL is configured (even when embedded xcodebuild CAS stays off), so `xcloom xcodebuild`
    // never silently falls back to local-only cache.
    let mut remote_cas_note_printed = false;
    if !query_only
        && !opts.quiet
        && let Some(ref note) = hosted_http_notice
    {
        eprintln!("xcloom: note: {note}");
        remote_cas_note_printed = true;
    }

    if cas_active {
        if !remote_cas_note_printed
            && let Some(ref note) = remote_cas_note
            && !opts.quiet
        {
            eprintln!("xcloom: note: {note}");
        }
        if let Some(ref dd) = exec_dd
            && let Ok(sock_tmp) = short_unix_socket_tempdir()
        {
            let (l1_dir, mat_dir, sock_path, sock_lock) = if untrusted_pr {
                let untrusted_root = cache_base.join("untrusted");
                (
                    untrusted_root.join("cas-l1"),
                    untrusted_root.join("cas-materialized"),
                    sock_tmp.path().join("cas-untrusted.sock"),
                    None,
                )
            } else {
                let (sp, sl) = worktree_cache::stable_cas_socket(dd, sock_tmp.path());
                (
                    cache_base.join("cas-l1"),
                    cache_base.join("cas-materialized"),
                    sp,
                    sl,
                )
            };
            let cas_xcode_build = resolved_xcode
                .as_ref()
                .map(|x| x.product_build_version.as_str())
                .unwrap_or("");
            let cas_opts = super::options::build_local_xcodebuild_cas_options(
                untrusted_pr,
                cas_xcode_build,
                "",
                &l2_cas,
            );
            if let Ok(cas_store) = HybridCasStore::new_with_options(
                l1_dir.clone(),
                mat_dir,
                l2_cas.s3_config().cloned(),
                cas_opts,
            ) {
                let s3_active = cas_store.has_s3_l2();
                if let Ok(handle) = start_unix_cas_server(&sock_path, cas_store) {
                    remote_cas_l2_active = s3_active;
                    if s3_active {
                        remote_cas_url = l2_cas.active_url().map(String::from);
                        remote_cas_note = None;
                    }
                    let cas_env = handle.xcode_build_env_for(xc_major);
                    let metrics = handle.metrics.clone();
                    let mut sess = worktree_cache::LocalCacheSession::new(
                        &exec_repo,
                        dd,
                        &cache_base,
                        &l1_dir,
                    );
                    sess.set_caller_worktree(repo_root.clone());
                    sess.set_untrusted_pr(untrusted_pr);
                    if let Some(ref xc) = resolved_xcode
                        && !xc.product_build_version.is_empty()
                    {
                        sess.set_xcode_build(xc.product_build_version.clone());
                    }
                    let cache_flags = sess.prepare(
                        &container_args,
                        &cas_env,
                        xc_major,
                        &build_env,
                        None,
                        &final_args,
                    );
                    for flag in cache_flags {
                        if flag == "-showBuildTimingSummary" && !caller_set_timing {
                            continue;
                        }
                        if flag == "COMPILATION_CACHE_ENABLE_DIAGNOSTIC_REMARKS=YES"
                            && !caller_set_remarks
                        {
                            final_args
                                .push("COMPILATION_CACHE_ENABLE_DIAGNOSTIC_REMARKS=NO".to_string());
                            continue;
                        }
                        final_args.push(flag);
                    }
                    sess.begin_build();
                    cas_handle_opt = Some(handle);
                    cas_metrics_opt = Some(metrics);
                    _sock_tmp_guard = Some(sock_tmp);
                    _sock_lock_guard = sock_lock;
                    wt_cache_opt = Some(sess);
                }
            }
        }
    }

    // Step 4: Spawn `xcodebuild` with clean deterministic env and stream rewritten output live.
    let mut cmd = Command::new(&xcodebuild_bin);
    cmd.args(&final_args)
        .current_dir(&exec_cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_clean_build_env(&mut cmd, &build_env);
    cmd.env("PWD", &exec_cwd)
        .env_remove("OLDPWD")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE");

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning {}", xcodebuild_bin.display()))?;

    let rewriter = warm_lease
        .as_ref()
        .map(|_| SlotPathRewriter::new(&exec_repo, &repo_root));
    let capture = opts.capture_output;
    let rw_out = rewriter.clone();
    let rw_err = rewriter;

    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let stderr_pipe = child.stderr.take().expect("piped stderr");

    let t_out = std::thread::spawn(move || -> Vec<String> {
        let mut lines = Vec::new();
        let mut out_handle = std::io::stdout().lock();
        for raw in BufReader::new(stdout_pipe).lines().map_while(Result::ok) {
            let line = match &rw_out {
                Some(rw) => rw.rewrite(&raw),
                None => raw,
            };
            if !capture {
                let _ = writeln!(out_handle, "{line}");
                let _ = out_handle.flush();
            }
            lines.push(line);
        }
        lines
    });

    let t_err = std::thread::spawn(move || -> Vec<String> {
        let mut lines = Vec::new();
        let mut err_handle = std::io::stderr().lock();
        for raw in BufReader::new(stderr_pipe).lines().map_while(Result::ok) {
            let line = match &rw_err {
                Some(rw) => rw.rewrite(&raw),
                None => raw,
            };
            if !capture {
                let _ = writeln!(err_handle, "{line}");
                let _ = err_handle.flush();
            }
            lines.push(line);
        }
        lines
    });

    let status = child.wait().context("waiting for xcodebuild")?;
    let exit_code = status.code().unwrap_or(1);
    let out_lines = t_out.join().unwrap_or_default();
    let err_lines = t_err.join().unwrap_or_default();

    // Run Swift `.priors` repair & post-build cache hooks while slot lease is still held.
    if let Some(mut sess) = wt_cache_opt {
        let tmp_log_dir = exec_dd
            .as_deref()
            .unwrap_or(&cache_base)
            .join("xcloom-passthrough-logs");
        let _ = fs::create_dir_all(&tmp_log_dir);
        let combined = out_lines.join("\n");
        let _ = sess.after_build(&tmp_log_dir, &combined, &build_env, status.success());
    }

    if warm_lease.is_some() {
        let _ = sync_package_resolved_back(&exec_repo, &repo_root, &container_args);
    }

    let products_copied_to = if status.success() {
        match (&opts.products_to, &exec_dd) {
            (Some(dst), Some(dd)) => copy_products_tree(dd, dst)?,
            _ => None,
        }
    } else {
        None
    };

    let stdout_hits = out_lines
        .iter()
        .filter(|l| l.starts_with("Cache hit"))
        .count() as u64;
    let stdout_misses = out_lines
        .iter()
        .filter(|l| l.starts_with("Cache miss"))
        .count() as u64;
    let (cas_hits, cas_misses) = if stdout_hits + stdout_misses > 0 {
        (stdout_hits, stdout_misses)
    } else {
        cas_metrics_opt
            .as_ref()
            .map(|m| {
                let snap = m.snapshot();
                (snap.action_hits(), snap.action_misses())
            })
            .unwrap_or((0, 0))
    };

    if let Some(mut handle) = cas_handle_opt {
        handle.shutdown().await;
    }

    let elapsed_ms = (t_start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let cas_was_enabled = cas_metrics_opt.is_some();

    if !opts.quiet {
        let slot_label = match warm_lease.as_ref() {
            Some(l) => format!("slot {}", l.slot_index()),
            None => "in-place".to_string(),
        };
        let cas_part = if cas_was_enabled && (cas_hits + cas_misses > 0) {
            format!(" (cas: {cas_hits} hits, {cas_misses} misses)")
        } else {
            String::new()
        };
        let prod_part = products_copied_to
            .as_ref()
            .map(|p| format!("; products -> {}", p.display()))
            .unwrap_or_default();
        eprintln!(
            "xcloom: {slot_label}: xcodebuild exited {exit_code} in {:.2}s{cas_part}{prod_part}",
            elapsed_ms / 1000.0
        );
    }

    let used_warm_slot = warm_lease.is_some();
    drop(warm_lease);

    Ok(XcodebuildPassthroughOutcome {
        exit_code,
        repo_root,
        used_warm_slot,
        slot_index: slot_report.slot_index,
        affinity_hit: slot_report.affinity_hit,
        synced_files: slot_report.synced_files,
        unchanged_files: slot_report.unchanged_files,
        removed_files: slot_report.removed_files,
        sync_ms: slot_report.sync_ms,
        skipped_reason: slot_report.skipped_reason,
        cas_enabled: cas_was_enabled,
        cas_hits,
        cas_misses,
        remote_cas_l2_active,
        remote_cas_url,
        remote_cas_note,
        derived_data_dir: exec_dd,
        products_copied_to,
        elapsed_ms,
        stdout: capture.then(|| out_lines.join("\n")),
        stderr: capture.then(|| err_lines.join("\n")),
    })
}
