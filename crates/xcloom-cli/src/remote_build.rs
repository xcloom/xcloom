//! Remote build pipeline: source sync, build creation, SSE stream, artifact download, and the
//! `client_phases` timing breakdown of the client side (see `client_phases.rs`).

use crate::args::BuildArgs;
use crate::build_flow::{
    apply_default_archive_upload_symbols, check_remote_read_only_capability, download_artifact,
    inject_github_actions_metadata, normalize_remote_build_asc_writes,
    resolve_required_xcode_version, stream_build_or_cancel_on, with_optional_tunnel,
    NoRedirectClient, StreamOutput,
};
use crate::client_phases::{ms_since, ClientPhases, QueueObserver};
use crate::scanner::git_metadata;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use xcloom_core::config::{repo_id_for_dir, ClientConfig, XCLoomRepoConfig};

pub(crate) struct RemoteBuildInput<'a> {
    pub(crate) args: &'a BuildArgs,
    pub(crate) mode: &'a str,
    pub(crate) repo_dir: &'a Path,
    pub(crate) vcfg: Option<&'a XCLoomRepoConfig>,
    pub(crate) ccfg: &'a ClientConfig,
    pub(crate) slot_hint: &'a str,
    /// When the build pipeline started; `prepare_ms` and `cli_total_ms` are measured from here.
    pub(crate) pipeline_start: Instant,
}

/// Submit a remote build, stream it to a terminal status (unless `--no-wait`), download its
/// artifact when asked, and attach `client_phases` to the returned build JSON.
pub(crate) async fn run_remote_build(inp: RemoteBuildInput<'_>) -> Result<Value> {
    let RemoteBuildInput {
        args,
        mode,
        repo_dir,
        vcfg,
        ccfg,
        slot_hint,
        pipeline_start,
    } = inp;
    let mut phases = ClientPhases::default();
    if args.untrusted_pr {
        xcloom_worker::validate_local_untrusted_pr_inputs(repo_dir, mode, vcfg, &[])?;
    }
    let (url, token, ssh_host) = ccfg.resolve_auth_with_context(
        args.context.as_deref(),
        &args.url,
        &args.token,
        &args.ssh,
        &args.slot,
        slot_hint,
        false,
    )?;
    // Open the tunnel, build the client, and connect to the control plane while git metadata and
    // the source scan run locally; the first API call then finds a warm connection.
    let (active_url, _tun) = with_optional_tunnel(&url, &ssh_host)?;
    let http_task = spawn_connected_client(active_url.clone());

    let repo_id = repo_id_for_dir(repo_dir);
    let team_id = if !args.team_id.is_empty() {
        args.team_id.clone()
    } else if let Some(c) = vcfg {
        if !c.team_id.is_empty() {
            c.team_id.clone()
        } else {
            std::env::var("ASC_TEAM_ID").unwrap_or_default()
        }
    } else {
        std::env::var("ASC_TEAM_ID").unwrap_or_default()
    };
    let scheme = if !args.scheme.is_empty() {
        args.scheme.clone()
    } else {
        vcfg.map(|c| c.scheme.clone()).unwrap_or_default()
    };

    let mut extra = git_metadata(repo_dir, &args.git_ref, vcfg);
    inject_github_actions_metadata(&mut extra, |k| std::env::var(k).ok());
    if args.untrusted_pr {
        extra["untrusted_pr"] = json!(true);
    }
    if args.dry_run {
        extra["dry_run"] = json!(true);
    }
    if !args.trigger.is_empty() {
        extra["trigger"] = json!(args.trigger);
    }
    if !args.cancel_group.is_empty() {
        extra["cancel_group"] = json!(args.cancel_group);
    }
    if !args.platform.is_empty() {
        extra["platform"] = json!(args.platform);
    } else if let Some(c) = vcfg
        && !c.platform.is_empty()
    {
        extra["platform"] = json!(c.platform);
    }
    let required_xcode = resolve_required_xcode_version(&args.xcode, vcfg, repo_dir);
    if let Some(ref rx) = required_xcode {
        extra["required_xcode"] = json!(rx);
    }
    if mode == "archive" || mode == "testflight" {
        let mut remote_vcfg = vcfg.cloned();
        let effective_upload_symbols = apply_default_archive_upload_symbols(
            repo_dir,
            args.fallback_config.as_deref(),
            args.untrusted_pr,
            mode,
            args.no_upload_symbols,
            &mut remote_vcfg,
        );
        extra["upload_symbols"] = json!(effective_upload_symbols);
    }
    if let Some(c) = vcfg
        && !c.xcode.is_empty()
    {
        extra["xcode_build"] = json!(c.xcode);
    }
    if args.wait {
        extra["wait_processing"] = json!(true);
    }
    if !args.changelog.trim().is_empty() {
        extra["changelog"] = json!(args.changelog.trim());
    }
    if !args.groups.is_empty() {
        extra["groups"] = json!(args.groups);
    }
    if let Some(v) = args.uses_non_exempt_encryption {
        extra["uses_non_exempt_encryption"] = json!(v);
    }
    if args.submit_beta_review {
        extra["submit_beta_review"] = json!(true);
    }

    let (client, _warm_up) = http_task
        .await
        .context("joining remote build HTTP client task")??;
    let http = client.http();

    // Downgrade protection (Report 77 #3): before submitting a read-only remote archive/testflight
    // job, verify the server (and online signing workers) advertise `supports_allow_asc_writes: true`
    // so legacy workers can never silently mutate App Store Connect.
    if (mode == "archive" || mode == "testflight") && !args.allow_asc_writes {
        let (health_status, health_text) = crate::cloud_http::send_with_retry(
            "checking remote server capability via /health before read-only signing job",
            crate::cloud_http::Replay::Safe,
            crate::cloud_http::RetryPolicy::default(),
            || http.get(format!("{active_url}/health")).bearer_auth(&token),
        )
        .await?;
        if !health_status.is_success() {
            bail!(
                "xcloom: HTTP {health_status} /health while verifying supports_allow_asc_writes capability"
            );
        }
        let health = crate::cloud_http::json_body("GET /health", &health_text)?;
        check_remote_read_only_capability(&health, mode, args.allow_asc_writes)?;
    }

    let stream_out = StreamOutput::from_quiet_and_env(args.json);
    let effective_slot_hint = if !args.slot.trim().is_empty() {
        args.slot.as_str()
    } else {
        slot_hint
    };
    phases.prepare_ms = Some(ms_since(pipeline_start));
    let mut build = crate::source_sync::submit_remote_build_manifest(
        crate::source_sync::RemoteBuildSubmitInput {
            http,
            logical_url: &url,
            active_url: &active_url,
            ssh_host: &ssh_host,
            token: &token,
            slot_hint: effective_slot_hint,
            repo_dir,
            repo_id: &repo_id,
            mode,
            scheme: &scheme,
            team_id: &team_id,
            extra,
            required_xcode: required_xcode.as_deref(),
            args,
            stream_out,
            phases: &mut phases,
        },
    )
    .await?;
    crate::remote_progress::attach_console_url(&mut build, &url);
    if !args.json
        && let Some(cluster_sdk) = build["cluster_sdk_build_version"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Some(local_sdk) = detect_local_sdk_build_version(repo_dir, required_xcode.as_deref())
        && let Some(note) = format_toolchain_drift_warning(Some(&local_sdk), Some(cluster_sdk))
    {
        stream_out.emit_line(&note);
    }
    if args.no_wait {
        phases.cli_total_ms = Some(ms_since(pipeline_start));
        phases.attach(&mut build);
        return Ok(build);
    }

    let bid = build["build_id"].as_str().unwrap_or("");
    if !bid.is_empty() {
        crate::remote_progress::emit_queued(stream_out, bid, build["console_url"].as_str());
    }
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let mut queue = QueueObserver::default();
    let stream_start = Instant::now();
    let mut final_build = stream_build_or_cancel_on(
        http,
        &active_url,
        &token,
        bid,
        args.json,
        &mut queue,
        ctrl_c,
    )
    .await?;
    phases.stream_ms = Some(ms_since(stream_start));
    phases.queue_wait_ms = queue.queue_wait_ms(stream_start);
    if let Some(warn) = normalize_remote_build_asc_writes(&mut final_build, mode) {
        eprintln!("{warn}");
    }
    crate::remote_progress::attach_console_url(&mut final_build, &url);
    let explain_start = Instant::now();
    if crate::remote_progress::attach_remote_explain(http, &active_url, &token, &mut final_build)
        .await
    {
        phases.explain_ms = Some(ms_since(explain_start));
    }
    if mode == "archive" && !args.out.is_empty() && final_build["status"] == "succeeded" {
        let t = Instant::now();
        download_artifact(&client, &active_url, &token, bid, Path::new(&args.out)).await?;
        phases.download_ms = Some(ms_since(t));
    }
    if mode == "build"
        && final_build["status"] == "succeeded"
        && let Some(ref dest_dir) = args.download_app
    {
        let t = Instant::now();
        let (app_path, app_download) =
            crate::app_download::download_unsigned_app(&client, &active_url, &token, bid, dest_dir)
                .await?;
        phases.download_ms = Some(ms_since(t));
        if let Some(obj) = final_build.as_object_mut() {
            obj.insert(
                "downloaded_app_path".into(),
                json!(app_path.display().to_string()),
            );
            let audit = obj.entry("perf_audit").or_insert_with(|| json!({}));
            if let Some(audit) = audit.as_object_mut() {
                audit.insert("app_download".into(), app_download);
            }
        }
    }
    phases.cli_total_ms = Some(ms_since(pipeline_start));
    phases.attach(&mut final_build);
    Ok(final_build)
}

/// Longest the background connection warm-up may take; it never delays the build.
const WARM_UP_TIMEOUT: Duration = Duration::from_secs(10);

/// Build the remote build client and open its connection in the background.
fn spawn_connected_client(
    active_url: String,
) -> JoinHandle<Result<(NoRedirectClient, JoinHandle<()>)>> {
    tokio::spawn(connect_client(active_url))
}

/// Build the remote build client off the async threads (the first build in a process loads the
/// platform trust store), then open its connection with an unauthenticated `GET /health` in a
/// task whose handle is returned. The warm-up result is discarded: the real requests that follow
/// report any connection error. Dropping the handle leaves the warm-up running.
async fn connect_client(active_url: String) -> Result<(NoRedirectClient, JoinHandle<()>)> {
    let client = tokio::task::spawn_blocking(NoRedirectClient::for_remote_build)
        .await
        .context("building remote build HTTP client")??;
    let warm = client.http().clone();
    let warm_up = tokio::spawn(async move {
        if let Ok(resp) = warm
            .get(format!("{active_url}/health"))
            .timeout(WARM_UP_TIMEOUT)
            .send()
            .await
        {
            // Drain the body so an HTTP/1.1 connection goes back to the pool.
            let _ = resp.bytes().await;
        }
    });
    Ok((client, warm_up))
}

/// Non-blocking note when the local Apple SDK build differs from the cluster's SDK build.
pub(crate) fn format_toolchain_drift_warning(
    local_sdk_build: Option<&str>,
    cluster_sdk_build: Option<&str>,
) -> Option<String> {
    let local = local_sdk_build
        .map(crate::doctor_cloud::sanitize_sdk_build_version)
        .filter(|s| !s.is_empty())?;
    let cluster = cluster_sdk_build
        .map(crate::doctor_cloud::sanitize_sdk_build_version)
        .filter(|s| !s.is_empty())?;
    if local.eq_ignore_ascii_case(&cluster) {
        return None;
    }
    Some(format!(
        "xcloom: note: local iOS SDK build {local} differs from cluster SDK build {cluster}; remote Direct-CAS hit rates may be lower."
    ))
}

fn detect_local_sdk_build_version(repo_dir: &Path, required_xcode: Option<&str>) -> Option<String> {
    let inst = xcloom_core::toolchain::resolve_xcode_install(
        Some(repo_dir),
        required_xcode,
        xcloom_core::toolchain::ToolchainSelectionPolicy::Development,
    )
    .ok()?;
    for rel in [
        "Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk",
        "Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk",
        "Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
    ] {
        let sdk_dir = inst.developer_dir.join(rel);
        if sdk_dir.is_dir()
            && let Ok(m) = xcloom_core::toolchain::SdkManifest::load_or_probe(&sdk_dir)
        {
            let bv = m.sdk_build_version.trim();
            if !bv.is_empty() {
                return Some(bv.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "remote_build_tests.rs"]
mod tests;
