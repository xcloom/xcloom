//! Local & remote build, archive, TestFlight, single-file hot-patch, and cache-why pipelines.

use crate::args::{BuildArgs, CacheWhyArgs, HotCmdArgs};
use crate::devux;
use crate::dry_run;
use crate::output::{CliError, Output, EXIT_FAILURE};
use crate::scanner::{self, scan_repo_manifest};
use crate::{CLI_START_INSTANT, TOKIO_INIT_MS};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::time::Duration;
use xcloom_core::batch_codec::encode_blob_batch;
use xcloom_core::config::{ClientConfig, XCLoomRepoConfig};
use xcloom_core::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use xcloom_core::tunnel::SshTunnel;
use xcloom_direct::{build_direct_hot_dylib, DirectHotPatchOptions};
use xcloom_sign::SigningMaterial;
use xcloom_worker::{resolve_local_build_engine, run_local_pipeline, LocalBuildOptions};

mod artifact_download;
pub(crate) use artifact_download::{
    download_and_unpack_unsigned_app, download_artifact, NoRedirectClient,
};
mod failure_report;
mod live_progress;
mod report_format;
pub(crate) use failure_report::{
    build_failure_error, drop_pre_build_diagnostics, local_build_failure,
    print_build_report_details, shown_build_error,
};
pub(crate) use report_format::{default_phase_label, format_stream_status_line, format_summary};
use report_format::{format_local_build_summary, local_build_next_step};
mod event_stream;
pub(crate) use event_stream::{
    cancel_remote_build, stream_build, stream_build_or_cancel_on, stream_build_with_policy,
    StreamOutput,
};
mod linux_local;
pub(crate) use linux_local::*;
mod remote_request;
pub(crate) use remote_request::{
    apply_remote_build_extra_fields, build_remote_manifest_body, check_remote_read_only_capability,
    inject_github_actions_metadata, normalize_remote_build_asc_writes,
};

pub(crate) fn run_cache_why_cmd(args: CacheWhyArgs, out: Output) -> Result<()> {
    let as_json = out.is_json();
    let CacheWhyArgs {
        target,
        repo,
        log,
        cache_dir,
    } = args;
    match xcloom_worker::cache_explain::run_cache_why(
        &repo,
        target.as_deref(),
        log.as_deref(),
        cache_dir.as_deref(),
    ) {
        Ok(res) => {
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&res)?);
            } else {
                let target_lbl = res["target"].as_str().unwrap_or("all");
                println!(
                    "xcloom cache-why: worktree={} target={} latency={:.1}ms",
                    res["worktree"].as_str().unwrap_or(""),
                    target_lbl,
                    res["latency_ms"].as_f64().unwrap_or(0.0)
                );
                print!(
                    "{}",
                    xcloom_worker::cache_explain::format_human(&res["cache_report"])
                );
                if let Some(p) = res["xcodebuild_log"].as_str() {
                    println!("full xcodebuild log: {p}");
                }
            }
        }
        Err(err) => {
            if let Some(unavail) =
                err.downcast_ref::<xcloom_worker::cache_explain::CacheWhyUnavailable>()
            {
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "status": "unavailable",
                        "worktree": unavail.worktree,
                        "target": target,
                        "xcodebuild_log": unavail.xcodebuild_log,
                        "reason": unavail.reason,
                        "error": {
                            "code": "unavailable",
                            "message": unavail.reason,
                            "exit_code": EXIT_FAILURE,
                        },
                    }))?);
                }
                return Err(CliError::err("unavailable", unavail.reason.clone()));
            }
            return Err(err);
        }
    }

    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "[::1]" | "::1")
}

/// If `url` points at a loopback host, compute `(remote_port, rewritten_url)` using `local_port`,
/// preserving scheme (`http`/`https`), path prefix, and query string via `reqwest::Url`.
pub(crate) fn rewrite_tunneled_url(url: &str, local_port: u16) -> Result<Option<(u16, String)>> {
    let mut parsed = reqwest::Url::parse(url)?;
    let host = parsed.host_str().unwrap_or("");
    if !is_loopback_host(host) {
        return Ok(None);
    }
    let remote_port = parsed.port_or_known_default().unwrap_or(1924);
    parsed
        .set_host(Some("127.0.0.1"))
        .map_err(|_| anyhow::anyhow!("rewriting tunneled host for '{url}'"))?;
    parsed
        .set_port(Some(local_port))
        .map_err(|_| anyhow::anyhow!("rewriting tunneled port for '{url}'"))?;
    let active = parsed.as_str().trim_end_matches('/').to_string();
    Ok(Some((remote_port, active)))
}

pub(crate) fn with_optional_tunnel(
    url: &str,
    ssh_host: &str,
) -> Result<(String, Option<SshTunnel>)> {
    if ssh_host.is_empty() {
        return Ok((url.to_string(), None));
    }
    let Some((remote_port, _)) = rewrite_tunneled_url(url, 1)? else {
        return Ok((url.to_string(), None));
    };
    eprintln!(
        "xcloom: connecting to {} via SSH tunnel ({ssh_host})",
        crate::sensitive_args::redact_url_arg(url)
    );
    let tun = SshTunnel::establish(ssh_host, &[remote_port])?;
    let (_, active) = rewrite_tunneled_url(url, tun.local_ports[0])?
        .ok_or_else(|| anyhow::anyhow!("failed to rewrite tunneled URL for '{url}'"))?;
    Ok((active, Some(tun)))
}

/// Maximum number of source blobs packed into a single `POST /v1/blobs/batch` HTTP call.
/// Keeping each batch <= 128 files (and <= 16 MiB uncompressed) prevents large repos from
/// triggering edge-proxy origin timeouts during cold R2 uploads.
pub(crate) const MAX_UPLOAD_BATCH_FILES: usize = 128;
pub(crate) const MAX_UPLOAD_BATCH_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn resolve_testflight_preflight_hook(
    mode: &str,
    dry_run: bool,
    skip_preflight: bool,
) -> Option<fn(&Path) -> Result<()>> {
    if mode != "testflight" || dry_run {
        return None;
    }
    if skip_preflight {
        Some(|p| devux::enforce_appstore_upload_gates(p, true))
    } else {
        Some(devux::enforce_appstore_preflight)
    }
}

pub(crate) fn load_repo_config_with_fallback(
    repo_dir: &Path,
    fallback: Option<&Path>,
    untrusted_pr: bool,
) -> Result<Option<XCLoomRepoConfig>> {
    if untrusted_pr && let Some(fb) = fallback {
        let raw = fs::read_to_string(fb)
            .with_context(|| format!("reading --fallback-config {}", fb.display()))?;
        let cfg: XCLoomRepoConfig = serde_json::from_str(&raw)
            .with_context(|| format!("parsing --fallback-config {}", fb.display()))?;
        return Ok(Some(cfg));
    }
    if let Some(cfg) = XCLoomRepoConfig::load_optional(repo_dir)? {
        return Ok(Some(cfg));
    }
    let Some(fb) = fallback else {
        return Ok(None);
    };
    let raw = fs::read_to_string(fb)
        .with_context(|| format!("reading --fallback-config {}", fb.display()))?;
    let cfg: XCLoomRepoConfig = serde_json::from_str(&raw)
        .with_context(|| format!("parsing --fallback-config {}", fb.display()))?;
    Ok(Some(cfg))
}

pub(crate) fn inject_fallback_config_manifest_entry(
    repo_dir: &Path,
    fallback: Option<&Path>,
    untrusted_pr: bool,
    manifest: &mut Vec<scanner::ManifestEntry>,
    sha_to_path: &mut BTreeMap<String, PathBuf>,
) -> Result<()> {
    let Some(fb) = fallback else {
        return Ok(());
    };
    if !untrusted_pr {
        if repo_dir.join(".xcloom.json").is_file() || repo_dir.join(".velox.json").is_file() {
            return Ok(());
        }
        if manifest
            .iter()
            .any(|m| m.path == ".xcloom.json" || m.path == ".velox.json")
        {
            return Ok(());
        }
    } else {
        manifest.retain(|m| {
            !m.path.eq_ignore_ascii_case(".xcloom.json")
                && !m.path.eq_ignore_ascii_case(".velox.json")
        });
    }
    let fb_real = fs::canonicalize(fb)
        .with_context(|| format!("resolving --fallback-config {}", fb.display()))?;
    let bytes = fs::read(&fb_real)?;
    let sha = hex::encode(Sha256::digest(&bytes));
    manifest.push(scanner::ManifestEntry {
        path: ".xcloom.json".to_string(),
        sha256: sha.clone(),
        mode: 0o644,
        size: bytes.len() as u64,
    });
    manifest.sort_by(|a, b| a.path.cmp(&b.path));
    sha_to_path.insert(sha, fb_real);
    if untrusted_pr {
        let live_shas: std::collections::BTreeSet<&str> =
            manifest.iter().map(|m| m.sha256.as_str()).collect();
        sha_to_path.retain(|k, _| live_shas.contains(k.as_str()));
    }
    Ok(())
}

/// What asked this run to use the remote cluster, if anything: `--remote`, a server or slot on
/// the command line, or a `slot` in the repository's `.xcloom.json`. A server saved by
/// `xcloom login` alone does not send builds away; without one of these the build runs on this
/// Mac. The text names the flag or config key so `--dry-run` can say why a build is remote.
pub(crate) fn remote_request_reason(args: &BuildArgs, repo_slot: &str) -> Option<String> {
    if args.remote {
        return Some("--remote".into());
    }
    if let Some(ctx) = args
        .context
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(format!("--context {ctx}"));
    }
    for (flag, value) in [
        ("--url", &args.url),
        ("--ssh", &args.ssh),
        ("--slot", &args.slot),
    ] {
        if !value.trim().is_empty() {
            // `--url https://ci:secret@host` is echoed by `--dry-run`; the password never is.
            let shown = crate::sensitive_args::redact_url_arg(value.trim());
            return Some(format!("{flag} {shown}"));
        }
    }
    let repo_slot = repo_slot.trim();
    (!repo_slot.is_empty()).then(|| format!("\"slot\": \"{repo_slot}\" in .xcloom.json"))
}

pub(crate) fn remote_requested(args: &BuildArgs, repo_slot: &str) -> bool {
    remote_request_reason(args, repo_slot).is_some()
}

/// Resolve the token override for local Cloud build recording using the same precedence as
/// `resolve_direct_remote_cas_config`: `--remote-cas-token` > `--token` > `XCLOOM_REMOTE_CAS_TOKEN`
/// (returning `None` so `CloudCredentials::resolve_effective` then applies `XCLOOM_TOKEN` >
/// `~/.xcloom/cloud.json` > matching `~/.config/xcloom/config.json`).
pub(crate) fn resolve_local_cloud_report_token(
    remote_cas_token: Option<&str>,
    cli_token: Option<&str>,
    env_remote_cas_token: Option<&str>,
) -> Option<String> {
    [remote_cas_token, cli_token, env_remote_cas_token]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_string)
}

/// Attach `cloud_build` metadata on success or an explicit `cloud_build_error` field on failure
/// so `--json` callers never see a silently swallowed `/v1/builds/record` error.
pub(crate) fn apply_cloud_build_report_result(
    out: &mut Value,
    report_res: Result<Value>,
    as_json: bool,
) {
    match report_res {
        Ok(cloud_meta) => {
            if let Some(obj) = out.as_object_mut() {
                obj.insert("cloud_build".into(), cloud_meta);
            }
        }
        Err(err) => {
            let msg = format!("{err:#}");
            if let Some(obj) = out.as_object_mut() {
                obj.insert("cloud_build_error".into(), json!(msg));
            }
            if !as_json {
                eprintln!("xcloom: warning: failed to record this build in XCLoom Cloud: {msg}");
            }
        }
    }
}

/// Check a remote CAS resolution made before a local build or test starts. Returns `true` when
/// `--remote-cas auto` has no XCLoom Cloud login (the run then has no remote CAS), after printing
/// one note to stderr unless `--json` output was requested.
pub(crate) fn note_auto_remote_cas_without_login(
    resolution: xcloom_worker::RemoteCasResolution,
    as_json: bool,
) -> bool {
    let off = matches!(
        resolution,
        xcloom_worker::RemoteCasResolution::AutoNotLoggedIn
    );
    if off && !as_json {
        eprintln!(
            "xcloom: note: {}",
            xcloom_worker::AUTO_REMOTE_CAS_NOT_LOGGED_IN_NOTE
        );
    }
    off
}

/// `true` only when the build actually synced with XCLoom Cloud's remote CAS: the pipeline
/// reports the remote CAS URL it used (`remote_cas`), and that URL is the saved or resolved Cloud
/// URL. Asking for `--remote-cas auto` alone does not count.
pub(crate) fn cloud_remote_cas_used(
    out: &Value,
    untrusted_pr: bool,
    saved_cloud_url: &str,
    resolved_cloud_url: Option<&str>,
) -> bool {
    let norm = |u: &str| u.trim().trim_end_matches('/').to_string();
    let Some(used) = out["remote_cas"]
        .as_str()
        .map(norm)
        .filter(|u| !u.is_empty())
    else {
        return false;
    };
    !untrusted_pr
        && ((!saved_cloud_url.trim().is_empty() && norm(saved_cloud_url) == used)
            || resolved_cloud_url.is_some_and(|cu| norm(cu) == used))
}

pub(crate) async fn run_build_flow(args: &BuildArgs, mode: &str) -> Result<Value> {
    run_build_flow_with_signal_guard(args, mode, false).await
}

pub(crate) async fn run_build_flow_with_signal_guard(
    args: &BuildArgs,
    mode: &str,
    install_signal_guard: bool,
) -> Result<Value> {
    let mut doc = Box::pin(run_build_flow_inner_with_signal_guard(
        args,
        mode,
        install_signal_guard,
    ))
    .await?;
    set_build_ok_field_for_wait(&mut doc, args.no_wait);
    xcloom_worker::sync_build_warnings(&mut doc);
    Ok(doc)
}

/// Build statuses that are not failures: finished or a `--dry-run` plan, plus `"queued"` /
/// `"running"` ONLY when `no_wait == true` (caller explicitly asked to submit without waiting).
pub(crate) fn build_status_is_success_for_wait(status: &str, no_wait: bool) -> bool {
    if no_wait {
        matches!(status, "succeeded" | "queued" | "running" | "dry_run")
    } else {
        matches!(status, "succeeded" | "dry_run")
    }
}

/// Build statuses accepted as non-failures by MCP payload inspection (which inspects raw JSON
/// returned by tools that may represent submitted or finished runs).
pub(crate) fn build_status_is_success(status: &str) -> bool {
    build_status_is_success_for_wait(status, true)
}

/// Give every finished or submitted build document (CLI `--json` and MCP `xcloom_build`) the
/// same top-level `ok` that failures and `xcloom test` carry. Documents that already set it and
/// other kinds (dry-run plans, scans) are left as they are.
pub(crate) fn set_build_ok_field_for_wait(doc: &mut Value, no_wait: bool) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    if obj.contains_key("ok") {
        return;
    }
    let ok = match obj.get("status").and_then(Value::as_str) {
        Some("succeeded") => true,
        Some("queued" | "running") => no_wait,
        Some("failed" | "canceled" | "timed_out") => false,
        _ => return,
    };
    obj.insert("ok".into(), json!(ok));
}

#[cfg(test)]
pub(crate) fn set_build_ok_field(doc: &mut Value) {
    set_build_ok_field_for_wait(doc, false);
}

pub(crate) fn validate_build_signing_inputs(
    args: &BuildArgs,
    is_local_execution: bool,
) -> Result<()> {
    if args.cert.is_some() != args.key.is_some() {
        bail!(
            "XCLOOM-DIRECT-SIGNING: `--cert` and `--key` must both be provided together (needs both a certificate and its private key)"
        );
    }
    let has_p12_password = args.p12_password.as_deref().is_some_and(|s| !s.is_empty());
    let has_explicit_p12_password_env = args.p12_password_env_explicit
        || (!args.p12_password_env.trim().is_empty()
            && args.p12_password_env.trim() != "XCLOOM_P12_PASSWORD");
    if args.p12.is_none() && (has_p12_password || has_explicit_p12_password_env) {
        bail!(
            "XCLOOM-DIRECT-SIGNING: `p12_password` / `p12_password_env` requires `p12` to be provided"
        );
    }
    if !is_local_execution {
        let mut local_only = Vec::new();
        if args.p12.is_some() {
            local_only.push("p12");
        }
        if has_p12_password {
            local_only.push("p12_password");
        }
        if has_explicit_p12_password_env {
            local_only.push("p12_password_env");
        }
        if args.cert.is_some() {
            local_only.push("cert");
        }
        if args.key.is_some() {
            local_only.push("key");
        }
        if args.chain.is_some() {
            local_only.push("chain");
        }
        if args.profile.is_some() {
            local_only.push("profile");
        }
        if !args.extension_profile.is_empty() {
            local_only.push("extension_profile");
        }
        if !local_only.is_empty() {
            bail!(
                "XCLOOM-SIGNING-LOCAL-ONLY: signing argument(s) {} apply only to local builds, but this build targets a remote cluster; pass `--local` / `local: true` or omit local signing arguments",
                local_only.join(", ")
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_build_mode_flag_compatibility(
    args: &BuildArgs,
    is_local_execution: bool,
) -> Result<()> {
    if !is_local_execution && args.workspace_root.is_some() {
        return Err(crate::output::CliError::err(
            "usage_error",
            "XCLOOM-MODE-FLAG: `--workspace-root` applies only to local builds (remote builds upload and resolve from `--repo`); pass `--local` or omit `--workspace-root`",
        ));
    }
    if is_local_execution && args.fresh_vm {
        return Err(crate::output::CliError::err(
            "usage_error",
            "XCLOOM-MODE-FLAG: `--fresh-vm` applies only to remote builds (local builds run on this machine); pass `--remote` or omit `--fresh-vm`",
        ));
    }
    if args.dirty && args.require_clean {
        return Err(crate::output::CliError::err(
            "usage_error",
            "XCLOOM-MODE-FLAG: `--dirty` and `--require-clean` contradict each other; pass at most one",
        ));
    }
    if !is_local_execution && args.products_dir.is_some() {
        return Err(crate::output::CliError::err(
            "usage_error",
            "XCLOOM-MODE-FLAG: `--products-dir` applies only to local builds; for remote builds pass `--download-app DIR` to get the `.app`, or pass `--local`",
        ));
    }
    if is_local_execution && args.download_app.is_some() {
        return Err(crate::output::CliError::err(
            "usage_error",
            "XCLOOM-MODE-FLAG: `--download-app` applies only to remote builds (local builds already write the `.app` on this machine); pass `--remote` or omit `--download-app`",
        ));
    }
    if !is_local_execution && args.hot_ready {
        return Err(crate::output::CliError::err(
            "usage_error",
            "XCLOOM-MODE-FLAG: `--hot-ready` applies only to local builds; pass `--local` or omit `--hot-ready`",
        ));
    }
    Ok(())
}

/// How a checked run (a remote run, or a local `archive` / `testflight`) treats a working tree
/// that differs from `HEAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirtyTreePolicy {
    /// Fail with `dirty_working_tree`.
    Refuse(RefuseCause),
    /// `--dirty`: read the tree as it is and record the build as `<commit>-dirty-<hash>`.
    Allow,
    /// A plain remote `build`: a clean tree is recorded under its bare commit; a dirty one is read
    /// as it is, recorded as `<commit>-dirty-<hash>`, and a note on stderr says so.
    AllowWithNote,
}

/// Why [`DirtyTreePolicy::Refuse`] refuses a dirty tree; picks the next step the error suggests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefuseCause {
    /// `archive`, `testflight`, or a local run: strict unless `--dirty`.
    Default,
    /// `--require-clean` (clap refuses it together with `--dirty`).
    RequireCleanFlag,
    /// `"remote_dirty": false` in `.xcloom.json` (`--dirty` still overrides it).
    RemoteDirtyConfig,
}

impl RefuseCause {
    /// Next step for a `dirty_working_tree` refusal, replacing [`scanner::DIRTY_TREE_HINT`].
    fn hint(self) -> &'static str {
        match self {
            Self::Default => scanner::DIRTY_TREE_HINT,
            Self::RequireCleanFlag => {
                "Commit or stash these changes, or drop --require-clean to upload the working tree as it is (the build is then recorded as <commit>-dirty-<hash>)"
            }
            Self::RemoteDirtyConfig => {
                "Commit or stash these changes, or set \"remote_dirty\": true in .xcloom.json (or pass --dirty for this run) to upload the working tree as it is (the build is then recorded as <commit>-dirty-<hash>)"
            }
        }
    }
}

/// Decides [`DirtyTreePolicy`] for a checked run. `archive` and `testflight` ship what they
/// build, so they read a dirty tree only with `--dirty`. A remote `build` is a development build
/// and reads one by default, unless `--require-clean` or `"remote_dirty": false` in
/// `.xcloom.json` asks for the strict check (`--dirty` still overrides the config).
pub(crate) fn dirty_tree_policy(
    mode: &str,
    is_local_execution: bool,
    dirty: bool,
    require_clean: bool,
    config_remote_dirty: Option<bool>,
) -> DirtyTreePolicy {
    let remote_build = mode == "build" && !is_local_execution;
    if require_clean {
        DirtyTreePolicy::Refuse(RefuseCause::RequireCleanFlag)
    } else if dirty {
        DirtyTreePolicy::Allow
    } else if remote_build && config_remote_dirty == Some(false) {
        DirtyTreePolicy::Refuse(RefuseCause::RemoteDirtyConfig)
    } else if remote_build {
        DirtyTreePolicy::AllowWithNote
    } else {
        DirtyTreePolicy::Refuse(RefuseCause::Default)
    }
}

/// Printed on stderr when a remote `build` reads a dirty tree under
/// [`DirtyTreePolicy::AllowWithNote`].
const DIRTY_TREE_NOTE: &str = "note: this build includes uncommitted changes and is recorded as <commit>-dirty-<hash>; pass --require-clean to refuse a working tree that differs from HEAD";

/// Refuses a build whose sources differ from the commit it would be recorded or shipped as,
/// unless [`dirty_tree_policy`] allows it (see [`scanner::resolve_source_commit`]). It runs
/// before `--dry-run` returns, so a dry run fails the way the real run would, and before any
/// network call. Remote builds check `--repo`, which is what they upload (the upload scan checks
/// again). Local archive and TestFlight runs check the whole work tree, because a local build
/// also reads local packages outside `--repo`. Local `build` runs are development builds: only
/// their `--ref` is checked. The caller passes the directory the user named, before a React
/// Native or Flutter repo is rebased to its `ios/` folder (so JavaScript and Dart changes count),
/// and the rebased folder too when it differs (it may be a repository of its own).
///
/// Returns `true` when the tree differs from `HEAD` and the run reads it under
/// [`DirtyTreePolicy::AllowWithNote`]; the caller then builds with `dirty` set.
pub(crate) fn check_build_source(
    args: &BuildArgs,
    mode: &str,
    repo_dir: &Path,
    is_local_execution: bool,
    config_remote_dirty: Option<bool>,
) -> Result<bool> {
    let scope = if !is_local_execution {
        scanner::SourceScope::RepoDir
    } else if matches!(mode, "archive" | "testflight") {
        scanner::SourceScope::WorkTree
    } else if matches!(args.git_ref.trim(), "" | "HEAD") {
        return Ok(false);
    } else {
        scanner::resolve_source_commit(
            repo_dir,
            &args.git_ref,
            true,
            scanner::SourceScope::RepoDir,
        )?;
        return Ok(false);
    };
    let policy = dirty_tree_policy(
        mode,
        is_local_execution,
        args.dirty,
        args.require_clean,
        config_remote_dirty,
    );
    let allow_dirty = policy == DirtyTreePolicy::Allow;
    match scanner::resolve_source_commit(repo_dir, &args.git_ref, allow_dirty, scope) {
        Ok(_) => Ok(false),
        Err(e)
            if policy == DirtyTreePolicy::AllowWithNote
                && crate::output::error_code(&e) == "dirty_working_tree" =>
        {
            Ok(true)
        }
        Err(e) => match policy {
            DirtyTreePolicy::Refuse(cause)
                if cause != RefuseCause::Default
                    && crate::output::error_code(&e) == "dirty_working_tree" =>
            {
                Err(crate::output::CliError::err(
                    "dirty_working_tree",
                    e.to_string()
                        .replace(scanner::DIRTY_TREE_HINT, cause.hint()),
                ))
            }
            _ => Err(e),
        },
    }
}

/// `args` with `dirty` set when [`check_build_source`] accepted a dirty tree by default, after
/// printing [`DIRTY_TREE_NOTE`] on stderr (never on stdout, which carries `--json`).
fn with_default_dirty(args: &BuildArgs, uses_dirty_tree: bool) -> Option<BuildArgs> {
    if !uses_dirty_tree || args.dirty {
        return None;
    }
    eprintln!("{DIRTY_TREE_NOTE}");
    Some(BuildArgs {
        dirty: true,
        ..args.clone()
    })
}

#[cfg(test)]
pub(crate) async fn run_build_flow_inner(args: &BuildArgs, mode: &str) -> Result<Value> {
    run_build_flow_inner_with_signal_guard(args, mode, false).await
}

pub(crate) async fn run_build_flow_inner_with_signal_guard(
    args: &BuildArgs,
    mode: &str,
    install_signal_guard: bool,
) -> Result<Value> {
    // Defense-in-depth strict-only escalation: even callers that construct `BuildArgs` directly
    // (MCP, CI wrappers, tests) honor `XCLOOM_UNTRUSTED_PR=1/true/yes/on`, while env can never
    // weaken an explicit `args.untrusted_pr = true`.
    let escalated_args;
    let args = if !args.untrusted_pr && xcloom_core::config::is_untrusted_pr_env() {
        escalated_args = BuildArgs {
            untrusted_pr: true,
            ..args.clone()
        };
        &escalated_args
    } else {
        args
    };
    // Start of the remote pipeline for `client_phases` (`prepare_ms`, `cli_total_ms`).
    let pipeline_start = std::time::Instant::now();
    let repo_dir = crate::project_detect::resolve_repo_dir(&args.repo)?;
    if args.scan_only {
        // `--scan-only` lists what a remote run would upload, so it reads a dirty tree exactly
        // when that run would.
        let remote_dirty = load_repo_config_with_fallback(
            &repo_dir,
            args.fallback_config.as_deref(),
            args.untrusted_pr,
        )?
        .and_then(|c| c.remote_dirty);
        let uses_dirty_tree = check_build_source(args, mode, &repo_dir, false, remote_dirty)?;
        let dirty_args = with_default_dirty(args, uses_dirty_tree);
        let args = dirty_args.as_ref().unwrap_or(args);
        let (effective_ref, mut manifest, mut sha_to_path) =
            scan_repo_manifest(&repo_dir, &args.git_ref, args.dirty)?;
        inject_fallback_config_manifest_entry(
            &repo_dir,
            args.fallback_config.as_deref(),
            args.untrusted_pr,
            &mut manifest,
            &mut sha_to_path,
        )?;
        let total_bytes: u64 = manifest.iter().map(|m| m.size).sum();
        return Ok(json!({
            "status": "succeeded",
            "mode": "scan-only",
            "ref": effective_ref,
            "files": manifest.len(),
            "unique_blobs": sha_to_path.len(),
            "total_bytes": total_bytes,
        }));
    }

    let ccfg = ClientConfig::load();
    let vcfg = XCLoomRepoConfig::with_workspace_root_override(
        load_repo_config_with_fallback(
            &repo_dir,
            args.fallback_config.as_deref(),
            args.untrusted_pr,
        )?,
        args.workspace_root.as_deref(),
    )?;
    let slot_hint = vcfg.as_ref().map(|c| c.slot.clone()).unwrap_or_default();
    let explicit_remote_flag = args.remote
        || args
            .context
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || !args.url.trim().is_empty()
        || !args.ssh.trim().is_empty()
        || !args.slot.trim().is_empty();
    let force_remote = args.remote || (!args.local && explicit_remote_flag);
    let remote_auth_ready = !args.local
        && remote_requested(args, &slot_hint)
        && ccfg.has_remote_configured_with_context(&args.url, &args.ssh, args.context.as_deref())
        && ccfg
            .resolve_auth_with_context(
                args.context.as_deref(),
                &args.url,
                &args.token,
                &args.ssh,
                &args.slot,
                &slot_hint,
                false,
            )
            .is_ok();

    let is_local_execution = !force_remote && (args.local || !remote_auth_ready);
    validate_build_signing_inputs(args, is_local_execution)?;
    validate_build_mode_flag_compatibility(args, is_local_execution)?;
    let remote_dirty = vcfg.as_ref().and_then(|c| c.remote_dirty);
    let uses_dirty_tree =
        check_build_source(args, mode, &repo_dir, is_local_execution, remote_dirty)?;
    let dirty_args = with_default_dirty(args, uses_dirty_tree);
    let args = dirty_args.as_ref().unwrap_or(args);

    // Rebase React Native / Flutter wrapper repos (`<repo>/ios`) before `--dry-run` too so
    // dry-run and real local runs inspect the exact same directory and `.xcloom.json`.
    let (repo_dir, vcfg) = if is_local_execution {
        let rebased = crate::project_detect::rebase_to_native_ios_subdir(repo_dir.clone());
        if rebased == repo_dir {
            (repo_dir, vcfg)
        } else {
            check_build_source(args, mode, &rebased, is_local_execution, remote_dirty)?;
            let rebased_vcfg = XCLoomRepoConfig::with_workspace_root_override(
                load_repo_config_with_fallback(
                    &rebased,
                    args.fallback_config.as_deref(),
                    args.untrusted_pr,
                )?,
                args.workspace_root.as_deref(),
            )?;
            (rebased, rebased_vcfg)
        }
    } else {
        (repo_dir, vcfg)
    };

    if args.dry_run {
        // Dry runs never build, upload, or contact a server (see `dry_run.rs`).
        let execution = if is_local_execution {
            if std::env::consts::OS == "macos" {
                dry_run::Execution::LocalMac
            } else {
                #[cfg(feature = "linux-cross")]
                let toolchain_ready = probe_linux_apple_toolchain().ready;
                #[cfg(not(feature = "linux-cross"))]
                let toolchain_ready = false;
                dry_run::Execution::LocalLinux { toolchain_ready }
            }
        } else {
            let url = ccfg
                .resolve_auth_with_context(
                    args.context.as_deref(),
                    &args.url,
                    &args.token,
                    &args.ssh,
                    &args.slot,
                    &slot_hint,
                    false,
                )
                .map(|(u, _, _)| u)
                .unwrap_or_else(|_| "<remote cluster not configured>".to_string());
            let slot = if args.slot.is_empty() {
                slot_hint.as_str()
            } else {
                args.slot.as_str()
            };
            dry_run::Execution::Remote {
                url: crate::sensitive_args::redact_url_arg(&url).into_owned(),
                slot: slot.to_string(),
            }
        };
        return dry_run::build_plan(args, mode, &repo_dir, vcfg.as_ref(), &execution);
    }

    if is_local_execution {
        if args.untrusted_pr {
            xcloom_worker::validate_local_untrusted_pr_inputs(&repo_dir, mode, vcfg.as_ref(), &[])?;
        }
        crate::project_detect::require_local_project(&repo_dir, vcfg.as_ref(), mode)?;
        if std::env::consts::OS == "macos" {
            let p12_pw = if args.p12.is_some() {
                args.p12_password
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| std::env::var(&args.p12_password_env).unwrap_or_default())
            } else {
                String::new()
            };
            let preflight_hook =
                resolve_testflight_preflight_hook(mode, args.dry_run, args.skip_preflight);
            let mut effective_vcfg = vcfg;
            apply_default_archive_upload_symbols(
                &repo_dir,
                args.fallback_config.as_deref(),
                args.untrusted_pr,
                mode,
                args.no_upload_symbols,
                &mut effective_vcfg,
            );
            let mut extra_xcode_args = Vec::new();
            if args.hot_ready {
                extra_xcode_args.extend(crate::hot_reload_cli::hot_ready_extra_xcode_args());
            }
            let eff_xc_req =
                resolve_required_xcode_version(&args.xcode, effective_vcfg.as_ref(), &repo_dir);
            if let Some(ref xc_req) = eff_xc_req {
                let policy = if mode == "archive" || mode == "testflight" {
                    xcloom_core::toolchain::ToolchainSelectionPolicy::ReleaseAppStore
                } else {
                    xcloom_core::toolchain::ToolchainSelectionPolicy::Development
                };
                let resolved_xc = xcloom_core::toolchain::resolve_xcode_install(
                    Some(&repo_dir),
                    Some(xc_req.as_str()),
                    policy,
                )?;
                extra_xcode_args.push(format!(
                    "DEVELOPER_DIR={}",
                    resolved_xc.developer_dir.display()
                ));
            }
            let local_scheme = if !args.scheme.is_empty() {
                args.scheme.clone()
            } else {
                effective_vcfg
                    .as_ref()
                    .map(|c| c.scheme.clone())
                    .unwrap_or_default()
            };
            let local_platform = if !args.platform.is_empty() {
                args.platform.clone()
            } else {
                effective_vcfg
                    .as_ref()
                    .map(|c| c.platform.clone())
                    .unwrap_or_default()
            };
            let local_team = if !args.team_id.is_empty() {
                args.team_id.clone()
            } else {
                effective_vcfg
                    .as_ref()
                    .map(|c| c.team_id.clone())
                    .unwrap_or_default()
            };
            let engine = resolve_local_build_engine(args.engine.as_deref())?;
            let engine_requested = args
                .engine
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| engine.as_str().to_string());
            let cli_init_ms = CLI_START_INSTANT
                .get()
                .map(|t| (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0)
                .unwrap_or(0.0);
            let local_t0 = std::time::Instant::now();
            let repo_dir_for_diag = repo_dir.clone();
            let scheme_for_diag = local_scheme.clone();
            let has_explicit_device_signing = args.p12.is_some()
                || (args.cert.is_some() && args.key.is_some())
                || args.profile.is_some()
                || args.adhoc_inspect;
            let platform_for_diag = xcloom_worker::resolve_local_build_platform(
                &local_platform,
                effective_vcfg.as_ref().map(|c| c.platform.as_str()),
                mode,
                has_explicit_device_signing,
                Some(&repo_dir),
            )?
            .as_str()
            .to_string();
            let remote_cas_token_arg = args
                .remote_cas_token
                .clone()
                .or_else(|| (!args.token.trim().is_empty()).then(|| args.token.clone()));
            let auto_remote_cas_off = note_auto_remote_cas_without_login(
                xcloom_worker::resolve_direct_remote_cas(
                    args.remote_cas.as_deref(),
                    remote_cas_token_arg.as_deref(),
                    args.remote_cas_read_only,
                    args.untrusted_pr,
                    &repo_dir,
                    args.fallback_config.as_deref(),
                ),
                args.json,
            );
            let cli_spm_server_url = (!args.url.trim().is_empty())
                .then_some(args.url.as_str())
                .or(args.remote_cas.as_deref());
            let cli_remote_spm_cache = xcloom_worker::resolve_local_cli_spm_cache_config(
                cli_spm_server_url,
                remote_cas_token_arg.as_deref(),
                args.untrusted_pr,
                &repo_dir,
            );
            // Progress on stderr (a live line on a terminal, else a line per finished target):
            // both engines report into these counters.
            let progress_mode = live_progress::progress_mode(
                crate::term_style::TermEnv::stderr(),
                args.json,
                engine,
            );
            let live_counters = progress_mode
                .map(|_| std::sync::Arc::new(xcloom_direct::DirectProgressCounters::default()));
            let live = live_counters
                .clone()
                .zip(progress_mode)
                .map(|(counters, mode)| {
                    let name = if local_scheme.trim().is_empty() {
                        repo_dir
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "app".to_string())
                    } else {
                        local_scheme.clone()
                    };
                    live_progress::LiveBuildProgress::start(name, counters, local_t0, mode)
                });
            #[cfg(unix)]
            let sig_guard = install_signal_guard
                .then(xcloom_core::process_guard::TerminationSignalGuard::install);
            #[cfg(unix)]
            let build_cancel = sig_guard.as_ref().map(|g| g.cancel_token());
            #[cfg(not(unix))]
            let build_cancel = {
                let _ = install_signal_guard;
                None
            };
            let pipeline_res = run_local_pipeline(LocalBuildOptions {
                repo_dir,
                mode: mode.to_string(),
                scheme: local_scheme,
                platform: local_platform,
                team_id: local_team,
                out_ipa: if args.out.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&args.out))
                },
                archive_out: args.archive_out.clone(),
                products_dir: args.products_dir.clone(),
                overwrite: args.overwrite,
                build_number: if args.build_number.trim().is_empty() {
                    None
                } else {
                    Some(args.build_number.trim().to_string())
                },
                xcode_archive: args.xcode_archive,
                xcode_export: args.xcode_export,
                upload_symbols: args.no_upload_symbols.then_some(false),
                allow_asc_writes: args.allow_asc_writes,
                archive_path: None,
                prebuilt_ipa: None,
                p12_path: args.p12.clone(),
                p12_password: p12_pw,
                cert_path: args.cert.clone(),
                key_path: args.key.clone(),
                cert_chain_path: args.chain.clone(),
                explicit_profile: args.profile.clone(),
                extension_profiles: args.extension_profile.clone(),
                adhoc_inspect: args.adhoc_inspect,
                hot_ready: args.hot_ready,
                wait_processing: args.wait,
                changelog: args.changelog.clone(),
                groups: args.groups.clone(),
                uses_non_exempt_encryption: args.uses_non_exempt_encryption,
                submit_beta_review: args.submit_beta_review,
                auto_bump_closed_train: args.auto_bump_closed_train,
                extra_xcode_args,
                preflight_hook,
                skip_preflight: args.skip_preflight,
                untrusted_pr: args.untrusted_pr,
                resolved_repo_config: effective_vcfg,
                configuration: (!args.configuration.trim().is_empty())
                    .then(|| args.configuration.trim().to_string()),
                dry_run: args.dry_run,
                quiet: args.json,
                explain_cache: args.explain_cache,
                direct_progress: live_counters,
                engine,
                cloned_source_packages_dir: args.cloned_source_packages_dir.clone(),
                locked_packages: args.locked_packages,
                no_warm_slots: args.no_warm_slots,
                remote_cas_url: args.remote_cas.clone(),
                remote_cas_token: remote_cas_token_arg,
                remote_cas_read_only: args.remote_cas_read_only,
                remote_cas_required: args.remote_cas_required,
                remote_cas_disabled: auto_remote_cas_off,
                fallback_config_path: args.fallback_config.clone(),
                cli_remote_spm_cache,
                cancel: build_cancel,
                ..Default::default()
            })
            .await;
            if let Some(live) = live {
                live.finish();
            }
            #[cfg(unix)]
            if let Some(guard) = sig_guard
                && let Some(sig) = guard.caught_signal()
            {
                guard.restore_and_reraise(sig);
            }
            let mut out = match pipeline_res {
                Ok(mut v) => {
                    if let Some(obj) = v.as_object_mut() {
                        // Preserve the caller's actual requested engine (`"auto"` stays `"auto"`).
                        obj.insert("engine_requested".into(), json!(engine_requested));
                        // Same value a `--dry-run` plan reports; selects the local summary.
                        obj.insert("execution".into(), json!("local"));
                    }
                    if args.json && v["status"].as_str() == Some("failed") {
                        normalize_local_build_failure_json(&mut v, "build_failed");
                    }
                    if let (false, Some(note)) = (args.json, v["remote_cas_fallback"].as_str()) {
                        eprintln!("xcloom: note: {note}");
                    }
                    v
                }
                Err(err) => {
                    if args.json
                        && xcloom_asc::KeychainExportError::find(&err).is_none()
                        && err.downcast_ref::<CliError>().is_none()
                    {
                        let raw_msg = format!("{err:#}");
                        let (engine_resolved, fallback_reason) =
                            resolve_local_pipeline_error_engine(engine, &err);
                        let code = match crate::output::error_code(&err) {
                            "runtime_error" => "build_failed",
                            other => other,
                        };
                        let mut doc = format_local_build_failure_json(
                            mode,
                            &engine_requested,
                            engine_resolved,
                            fallback_reason,
                            &scheme_for_diag,
                            &platform_for_diag,
                            local_t0.elapsed().as_secs_f64(),
                            &repo_dir_for_diag,
                            code,
                            &raw_msg,
                        );
                        if let Some(err_obj) = doc["error"].as_object_mut() {
                            let facts = crate::error_guidance::error_facts(&err);
                            crate::error_guidance::insert_facts(err_obj, &facts);
                        }
                        drop_pre_build_diagnostics(&mut doc, &err);
                        return Ok(doc);
                    }
                    return Err(err);
                }
            };
            if let Some(pt) = out
                .get_mut("phase_timings_ms")
                .and_then(|v| v.as_object_mut())
            {
                pt.insert("cli_init_ms".into(), json!(cli_init_ms));
                if let Some(&t_ms) = TOKIO_INIT_MS.get() {
                    pt.insert("tokio_init_ms".into(), json!(t_ms));
                }
                if let Some(t0) = CLI_START_INSTANT.get() {
                    pt.insert(
                        "process_total_ms".into(),
                        json!((t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0),
                    );
                }
            }
            let cloud_tok_override = resolve_local_cloud_report_token(
                args.remote_cas_token.as_deref(),
                (!args.token.trim().is_empty()).then_some(args.token.as_str()),
                std::env::var("XCLOOM_REMOTE_CAS_TOKEN").ok().as_deref(),
            );
            let cloud_url_override = (!args.url.trim().is_empty()).then_some(args.url.as_str());
            let resolved_cloud_creds = xcloom_core::config::CloudCredentials::resolve_effective(
                cloud_url_override,
                cloud_tok_override.as_deref(),
            );
            let saved_cloud_url = xcloom_core::config::CloudCredentials::load().url;
            let used_cloud_remote_cas = cloud_remote_cas_used(
                &out,
                args.untrusted_pr,
                &saved_cloud_url,
                resolved_cloud_creds.as_ref().map(|(u, _)| u.as_str()),
            );
            let env_remote_cas = std::env::var("XCLOOM_REMOTE_CAS_URL").ok();
            let auto_remote_cas_requested = auto_remote_cas_off
                || args
                    .remote_cas
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        env_remote_cas
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .is_some_and(xcloom_worker::is_auto_remote_cas_sentinel);
            crate::telemetry::record_build_telemetry_from_json(
                &out,
                used_cloud_remote_cas,
                args.remote_cas.is_some() && !auto_remote_cas_requested,
            );
            if auto_remote_cas_off && let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "remote_cas_note".into(),
                    json!(xcloom_worker::AUTO_REMOTE_CAS_NOT_LOGGED_IN_NOTE),
                );
            }
            // Record the build in Cloud when it used Cloud remote CAS, or when `auto` was asked for
            // with a login; without a login the up-front note already said remote CAS is off.
            let record_in_cloud = used_cloud_remote_cas
                || (!args.untrusted_pr
                    && auto_remote_cas_requested
                    && resolved_cloud_creds.is_some());
            if record_in_cloud {
                let cloud_report_res = match resolved_cloud_creds {
                    Some((cloud_url, cloud_tok)) => {
                        crate::cloud_cli::report_local_build_to_cloud(
                            &cloud_url,
                            &cloud_tok,
                            &repo_dir_for_diag,
                            &out,
                            mode,
                        )
                        .await
                    }
                    None => Err(anyhow::anyhow!(
                        "missing XCLoom Cloud credentials for build recording (run `xcloom login` or set XCLOOM_CLOUD_URL + XCLOOM_TOKEN)"
                    )),
                };
                apply_cloud_build_report_result(&mut out, cloud_report_res, args.json);
            }
            return Ok(out);
        } else {
            return run_linux_local_cross_build(&repo_dir, vcfg.as_ref(), args, mode).await;
        }
    }

    crate::remote_build::run_remote_build(crate::remote_build::RemoteBuildInput {
        args,
        mode,
        repo_dir: &repo_dir,
        vcfg: vcfg.as_ref(),
        ccfg: &ccfg,
        slot_hint: &slot_hint,
        pipeline_start,
    })
    .await
}

#[cfg(test)]
pub(crate) async fn upload_batch_or_fallback(
    http: &Client,
    active_url: &str,
    token: &str,
    items: &[(String, Vec<u8>)],
) -> Result<()> {
    upload_batch_or_fallback_with_policy(
        http,
        active_url,
        token,
        items,
        crate::cloud_http::RetryPolicy::for_control_plane_restart(),
    )
    .await
}

pub(crate) async fn upload_batch_or_fallback_with_policy(
    http: &Client,
    active_url: &str,
    token: &str,
    items: &[(String, Vec<u8>)],
    retry_policy: crate::cloud_http::RetryPolicy,
) -> Result<()> {
    let encoded = encode_blob_batch(items, 1)?;
    let url = format!("{active_url}/v1/blobs/batch");

    let (st, text) = crate::cloud_http::send_with_retry(
        "POST /v1/blobs/batch",
        crate::cloud_http::Replay::Safe,
        retry_policy,
        || {
            http.post(&url)
                .bearer_auth(token)
                .header("content-type", "application/x-xcloom-vxb1")
                .body(encoded.clone())
        },
    )
    .await?;

    if st.is_success() {
        return Ok(());
    }
    if st.as_u16() == 404 {
        for (h, bytes) in items {
            let label = format!("PUT /v1/blobs/{h}");
            let (put_st, _put_text) = crate::cloud_http::send_with_retry(
                &label,
                crate::cloud_http::Replay::Safe,
                retry_policy,
                || {
                    http.put(format!("{active_url}/v1/blobs/{h}"))
                        .bearer_auth(token)
                        .header("content-type", "application/octet-stream")
                        .body(bytes.clone())
                },
            )
            .await?;
            if !put_st.is_success() {
                bail!("PUT /v1/blobs/{h} failed: {put_st}");
            }
        }
        return Ok(());
    }
    Err(format_remote_http_error(st, &text))
}

/// Extract clean user-facing error text from a remote HTTP error response, never dumping raw JSON
/// (such as internal `"beta_status": "waitlist"` wire fields) to the terminal. Coded refusals
/// (`beta_waitlist`, quota and spend-cap codes, workspace holds) keep the server's code through
/// [`crate::cloud_auth::classify_cloud_http_body`].
pub(crate) fn format_remote_http_error(status: reqwest::StatusCode, body: &str) -> anyhow::Error {
    if let Some(cap_err) = crate::source_sync::parse_build_capacity_unavailable(status, body) {
        return anyhow::Error::new(cap_err);
    }
    if let Some(coded) =
        crate::cloud_auth::classify_cloud_http_body("remote build request", status, body, None)
    {
        return coded;
    }
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v
            .get("error")
            .and_then(|e| e.get("message").and_then(Value::as_str))
            .or_else(|| v.get("detail").and_then(Value::as_str))
            .or_else(|| v.get("error").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return anyhow::anyhow!("xcloom: {msg} (HTTP {status})");
    }
    match status.as_u16() {
        524 => {
            return anyhow::anyhow!(
                "xcloom: remote server timed out behind the edge proxy (HTTP 524). Retry the build or check server health."
            );
        }
        502..=504 => {
            return anyhow::anyhow!(
                "xcloom: remote build server temporarily unavailable (HTTP {}). Retry shortly.",
                status.as_u16()
            );
        }
        _ => {}
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        anyhow::anyhow!("xcloom: request failed (HTTP {status})")
    } else {
        let snippet: String = trimmed.chars().take(240).collect();
        anyhow::anyhow!("xcloom: {snippet} (HTTP {status})")
    }
}

/// Read and sanitize `<repo_dir>/.xcode-version` (first non-empty, non-comment line).
pub(crate) fn read_repo_xcode_version_file(repo_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(repo_dir.join(".xcode-version")).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.len() <= 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b' '))
        {
            return Some(trimmed.to_string());
        }
        return None;
    }
    None
}

/// Resolve required Xcode version in priority order: `--xcode`, `<repo_dir>/.xcode-version`,
/// then `.xcloom.json` `xcode_version` (matching `xcloom-core::toolchain` and `xcloom-worker`).
pub(crate) fn resolve_required_xcode_version(
    explicit_xcode: &str,
    vcfg: Option<&XCLoomRepoConfig>,
    repo_dir: &Path,
) -> Option<String> {
    let trimmed = explicit_xcode.trim();
    if !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    if let Some(from_file) = read_repo_xcode_version_file(repo_dir) {
        return Some(from_file);
    }
    vcfg.and_then(|c| c.xcode_version.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn raw_config_explicit_upload_symbols(
    repo_dir: &Path,
    fallback_config: Option<&Path>,
    untrusted_pr: bool,
) -> Option<bool> {
    let candidates: Vec<PathBuf> = if untrusted_pr {
        fallback_config.into_iter().map(Path::to_path_buf).collect()
    } else {
        let mut v = vec![repo_dir.join(".xcloom.json")];
        if let Some(fb) = fallback_config {
            v.push(fb.to_path_buf());
        }
        v
    };
    for p in candidates {
        if let Ok(raw) = fs::read_to_string(&p)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Some(b) = val
                .get("export")
                .and_then(|e| e.get("upload_symbols"))
                .and_then(Value::as_bool)
        {
            return Some(b);
        }
    }
    None
}

/// Default `export.upload_symbols = true` for `archive` and `testflight` unless `--no-upload-symbols`
/// or an explicit `export.upload_symbols: false` in `.xcloom.json` opts out.
pub(crate) fn apply_default_archive_upload_symbols(
    repo_dir: &Path,
    fallback_config: Option<&Path>,
    untrusted_pr: bool,
    mode: &str,
    no_upload_symbols: bool,
    vcfg: &mut Option<XCLoomRepoConfig>,
) -> bool {
    if mode != "archive" && mode != "testflight" {
        return vcfg.as_ref().is_some_and(|c| c.export.upload_symbols);
    }
    let effective = if no_upload_symbols {
        false
    } else {
        raw_config_explicit_upload_symbols(repo_dir, fallback_config, untrusted_pr).unwrap_or(true)
    };
    vcfg.get_or_insert_with(XCLoomRepoConfig::default)
        .export
        .upload_symbols = effective;
    effective
}

pub(crate) async fn put_single_blob_with_policy(
    http: &Client,
    active_url: &str,
    token: &str,
    h: &str,
    path: &Path,
    retry_policy: crate::cloud_http::RetryPolicy,
) -> Result<()> {
    let data = Bytes::from(fs::read(path)?);
    let label = format!("PUT /v1/blobs/{h}");
    let (st, _text) = crate::cloud_http::send_with_retry(
        &label,
        crate::cloud_http::Replay::Safe,
        retry_policy,
        || {
            http.put(format!("{active_url}/v1/blobs/{h}"))
                .bearer_auth(token)
                .header("content-type", "application/octet-stream")
                .body(data.clone())
        },
    )
    .await?;
    if st.is_success() {
        Ok(())
    } else {
        bail!("PUT /v1/blobs/{h} failed: {st}")
    }
}

pub(crate) async fn run_cli_hot(args: &HotCmdArgs, as_json: bool) -> Result<()> {
    if let Some(ref sub) = args.action {
        return crate::hot_session_cli::run_cli_hot_subcommand(sub, args, as_json).await;
    }
    if args.reload || args.hook {
        let req = crate::hot_reload_cli::HotReloadRequest::from_hot_cmd_args(args);
        let resp = crate::hot_reload_cli::execute_hot_reload_once(&req).await?;
        let (line, result) = crate::hot_reload_cli::hot_reload_outcome(&resp);
        if as_json {
            // One document: the response, with the shared `error` object when it failed.
            let mut doc = serde_json::to_value(&resp)?;
            if let Err(err) = &result {
                let failure =
                    crate::output::render_cli_error_json(err, crate::output::EXIT_FAILURE);
                doc["ok"] = serde_json::Value::Bool(false);
                doc["error"] = failure["error"].clone();
                Output::mark_json_emitted();
            }
            crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
        } else if let (Some(line), false) = (line, req.quiet) {
            println!("{line}");
        }
        result?;
        return Ok(());
    }
    let engine = resolve_local_build_engine(args.engine.as_deref())?;
    if !matches!(
        engine,
        xcloom_worker::LocalBuildEngine::Direct | xcloom_worker::LocalBuildEngine::Auto
    ) {
        bail!(
            "`xcloom hot` requires `--engine auto` or `--engine direct` (or `XCLOOM_BUILD_ENGINE=direct`), got '{}'",
            engine.as_str()
        );
    }
    let repo_given = crate::project_detect::resolve_repo_dir(&args.target.repo)?;
    // Same project directory (and so the same derived data) that `xcloom build` used.
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(repo_given.clone());
    crate::project_detect::require_local_project(
        &repo_real,
        xcloom_core::config::XCLoomRepoConfig::load_optional(&repo_real)?.as_ref(),
        "hot",
    )?;
    let req_plat = (!args.platform.trim().is_empty()).then(|| args.platform.trim().to_string());
    let session_variant =
        crate::hot_reload_cli::load_hot_session_state(&repo_real).and_then(|s| s.build_variant);
    let work_dir = crate::hot_reload_cli::resolve_active_direct_hot_work_dir_for_platform(
        &repo_real,
        session_variant.as_ref(),
        req_plat.as_deref(),
    );

    let file_path = match args.file {
        Some(ref f) if f.is_absolute() => f.clone(),
        // A relative `--file` stays relative to the `--repo` the user gave.
        Some(ref f) => repo_given.join(f),
        None => PathBuf::new(),
    };
    let is_ios_device = req_plat
        .as_deref()
        .is_some_and(|p| p.eq_ignore_ascii_case("ios") || p.eq_ignore_ascii_case("iphoneos"));
    let (signing_material, resolved_store_team) = if let Some(ref p12_p) = args.signing.p12 {
        let pw = std::env::var(&args.signing.p12_password_env).unwrap_or_default();
        (
            SigningMaterial::from_p12_file(p12_p, &pw, args.signing.chain.as_deref())?,
            None,
        )
    } else if let (Some(cert_p), Some(key_p)) = (&args.signing.cert, &args.signing.key) {
        (
            SigningMaterial::from_files(cert_p, key_p, args.signing.chain.as_deref())?,
            None,
        )
    } else if args.signing.cert.is_some() || args.signing.key.is_some() {
        bail!("XCLOOM-DIRECT-SIGNING: `--cert` and `--key` must both be provided together");
    } else if is_ios_device && !args.adhoc_inspect {
        let prov_root = xcloom_asc::default_provisioning_cache_dir();
        let team_opt = (!args.team_id.trim().is_empty()).then(|| args.team_id.trim().to_string());
        match xcloom_asc::resolve_local_signing_bundle(&xcloom_asc::LocalSigningResolveRequest {
            cache_root: prov_root.clone(),
            team_id: team_opt.clone(),
            channel: xcloom_sign::ProfileChannel::Development,
            bundle_ids: Vec::new(),
            required_device_udid: None,
            entitlements_by_bundle_id: std::collections::BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        }) {
            Ok(bundle) => (bundle.load_signing_material(None)?, Some(bundle.team_id)),
            Err(_) => {
                if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
                    team_opt.as_deref(),
                    Some(xcloom_asc::IdentityChannel::Development),
                    Some(&prov_root),
                    None,
                    &xcloom_asc::KeychainHintTarget {
                        platform: Some(xcloom_core::config::ApplePlatform::Ios),
                        simulator_alternative: true,
                    },
                ) {
                    return Err(kc_err.into());
                }
                bail!(
                    "XCLOOM-DIRECT-SIGNING: `xcloom hot --platform ios` requires cached development credentials (`xcloom sign import-keychain --team-id <TEAM_ID>`) or `--p12 <file>` / `--cert <file> --key <file>` (or pass `--adhoc-inspect` for inspection only)"
                );
            }
        }
    } else {
        (SigningMaterial::AdHoc, None)
    };
    let eff_team = if !args.team_id.trim().is_empty() {
        args.team_id.trim().to_string()
    } else if let Some(t) = resolved_store_team {
        t
    } else {
        signing_material.certificate_team_id().unwrap_or_default()
    };
    #[cfg(unix)]
    let sig_guard = xcloom_core::process_guard::TerminationSignalGuard::install();
    #[cfg(unix)]
    let hot_run = xcloom_direct::HotRunControl {
        cancel: Some(sig_guard.cancel_token()),
        ..Default::default()
    };
    #[cfg(not(unix))]
    let hot_run = Default::default();
    let res = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: hot_run,
        work_dir,
        file_path,
        scheme_or_target: (!args.target.scheme.trim().is_empty())
            .then(|| args.target.scheme.trim().to_string()),
        platform: req_plat,
        out_dylib: args.out.clone(),
        developer_dir: args.developer_dir.clone(),
        team_id: eff_team,
        signing_material,
    });
    #[cfg(unix)]
    if let Some(sig) = sig_guard.caught_signal() {
        sig_guard.restore_and_reraise(sig);
    }
    let res = res?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        println!(
            "{}",
            crate::hot_reload_cli::format_hot_patch_text(&res, home.as_deref())
        );
    }
    Ok(())
}

/// The text summary `finish_cli_build` prints: the local build summary for `xcloom build` runs
/// on this Mac, the shared build summary otherwise (remote builds, archives, uploads).
pub(crate) fn format_build_summary_human(args: &BuildArgs, mode: &str, res: &Value) -> String {
    if mode != "build" || res["execution"].as_str() != Some("local") {
        return format_summary(res);
    }
    let repo_flag = if Path::new(&args.repo) == Path::new(".") {
        String::new()
    } else {
        format!(
            " --repo {}",
            crate::merge_cli::shell_quote_posix_arg(&args.repo)
        )
    };
    let next = local_build_next_step(res["platform"].as_str().unwrap_or(""), &repo_flag);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    format_local_build_summary(
        res,
        crate::term_style::TermEnv::stdout(),
        home.as_deref(),
        next.as_deref(),
    )
}

pub(crate) fn format_build_json_stderr_summary(res: &Value) -> String {
    let status = res["status"].as_str().unwrap_or("failed");
    let code = res["error"]["code"].as_str().unwrap_or("build_failed");
    let raw_err = res["error"]
        .as_str()
        .or_else(|| res["error"]["message"].as_str())
        .unwrap_or("");
    let headline = raw_err
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or(status);
    let mut lines = vec![crate::output::format_json_stderr_summary(code, headline)];
    if let Ok(diags) = serde_json::from_value::<Vec<CompilerDiagnostic>>(res["diagnostics"].clone())
    {
        for d in diags
            .iter()
            .filter(|d| d.severity.eq_ignore_ascii_case("error"))
            .take(2)
        {
            let loc = match (&d.file, d.line) {
                (Some(f), Some(l)) => format!("{f}:{l}: "),
                (Some(f), None) => format!("{f}: "),
                _ => String::new(),
            };
            let msg: String = d.message.trim().chars().take(160).collect();
            lines.push(format!("  {loc}{msg}"));
        }
    }
    lines.join("\n")
}

pub(crate) async fn finish_cli_build(args: &BuildArgs, mode: &str) -> Result<()> {
    let res = run_build_flow_with_signal_guard(args, mode, true).await?;
    if res["status"].as_str() == Some("dry_run") {
        if args.json {
            crate::emit_json_line(serde_json::to_string_pretty(&res)?);
        } else {
            dry_run::print_plan_text(&res);
        }
        return Ok(());
    }
    if args.explain_cache && !args.json {
        xcloom_worker::cache_explain::print_explain_report(&res);
    }
    let failed =
        !build_status_is_success_for_wait(res["status"].as_str().unwrap_or(""), args.no_wait);
    if args.json {
        crate::emit_json_line(serde_json::to_string_pretty(&res)?);
        if failed {
            eprintln!("{}", format_build_json_stderr_summary(&res));
        }
    } else {
        println!("{}", format_build_summary_human(args, mode, &res));
        let details = print_build_report_details(&res, failed);
        let err_text = res["error"]
            .as_str()
            .or_else(|| res["error"]["message"].as_str());
        if let Some(err) = err_text {
            if !err.is_empty() && !err.contains("[ERROR]") {
                eprintln!(
                    "error: {}",
                    shown_build_error(err, details.printed_diagnostics)
                );
            }
            if !err.is_empty()
                && details.card.is_none()
                && let Some(footer) = crate::explain_cli::format_error_footer(err)
            {
                eprintln!("{footer}");
            }
        }
        if let Some(card) = details.card {
            eprintln!("{card}");
        }
    }
    if failed {
        let code = res["error"]["exit_code"]
            .as_i64()
            .and_then(|v| i32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or(EXIT_FAILURE);
        let err_code = res["error"]["code"].as_str().unwrap_or("build_failed");
        crate::telemetry::finish_cli_invocation(code, Some(err_code)).await;
        std::process::exit(code);
    }
    Ok(())
}

/// Normalizes a failed local-pipeline JSON payload onto the single top-level CLI error contract
/// documented in `main.rs` (`ok: false`, `error: { code, message, exit_code }`) while preserving
/// build metadata (`status`, `engine`, `engine_requested`, `scheme`, `platform`, `diagnostics`).
pub(crate) fn normalize_local_build_failure_json(doc: &mut Value, default_code: &str) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    obj.insert("ok".into(), json!(false));
    let is_direct = obj.get("engine").and_then(Value::as_str) == Some("direct");
    if !is_direct && obj.get("build_id").and_then(Value::as_str) == Some("local_direct") {
        obj.remove("build_id");
    }
    let already_structured = obj
        .get("error")
        .and_then(Value::as_object)
        .is_some_and(|e| {
            e.contains_key("code") && e.contains_key("message") && e.contains_key("exit_code")
        });
    if !already_structured {
        let message = obj
            .get("error")
            .and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("message").and_then(Value::as_str))
            })
            .unwrap_or("build failed")
            .to_string();
        let code = obj
            .get("error")
            .and_then(|v| v.get("code").and_then(Value::as_str))
            .unwrap_or(default_code)
            .to_string();
        obj.insert(
            "error".into(),
            json!({
                "code": code,
                "message": message,
                "exit_code": EXIT_FAILURE,
            }),
        );
    }
}

/// Attribute a local pipeline `Err` to the exact resolved execution engine using the typed
/// [`xcloom_worker::LocalPipelineEngineError`] wrapper (`anyhow::Error::downcast_ref`), with no
/// error-message substring heuristics.
pub(crate) fn resolve_local_pipeline_error_engine(
    requested: xcloom_worker::LocalBuildEngine,
    err: &anyhow::Error,
) -> (&'static str, Option<&str>) {
    if let Some(typed) = err
        .downcast_ref::<xcloom_worker::LocalPipelineEngineError>()
        .or_else(|| xcloom_worker::LocalPipelineEngineError::find(err))
    {
        return (typed.engine.as_str(), typed.fallback_reason.as_deref());
    }
    (requested.as_str(), None)
}

/// Builds a structured JSON build-failure payload aligned with the top-level CLI error contract
/// (`ok: false`, `error: { code, message, exit_code }`) alongside build metadata (`status: "failed"`,
/// `engine`, `engine_requested`, `scheme`, `platform`, `total_seconds`, `diagnostics`).
///
/// Only attaches `"build_id": "local_direct"` when `engine_resolved == "direct"`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_local_build_failure_json(
    mode: &str,
    engine_requested: &str,
    engine_resolved: &str,
    engine_fallback_reason: Option<&str>,
    scheme: &str,
    platform: &str,
    total_seconds: f64,
    repo_dir: &Path,
    code: &str,
    err_msg: &str,
) -> Value {
    let diagnostics = parse_xcode_diagnostics(err_msg, Some(repo_dir), 50);
    let exit_code = if code == "usage_error" {
        crate::output::EXIT_USAGE
    } else {
        EXIT_FAILURE
    };
    let mut doc = json!({
        "ok": false,
        "status": "failed",
        "mode": mode,
        "engine": engine_resolved,
        "engine_requested": engine_requested,
        "engine_fallback_reason": engine_fallback_reason,
        "scheme": scheme,
        "platform": platform,
        "total_seconds": total_seconds,
        "diagnostics": diagnostics,
        "error": {
            "code": code,
            "message": err_msg,
            "exit_code": exit_code,
        },
    });
    if engine_resolved == "direct" {
        doc["build_id"] = json!("local_direct");
    }
    doc
}

#[cfg(test)]
#[path = "build_flow_tests.rs"]
mod tests;
