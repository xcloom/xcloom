//! `xcloom preview --remote` and `xcloom run --remote`: compile on a remote Mac through the
//! normal `xcloom build --remote` path (changed files only, the team's remote cache), download the
//! unsigned `.app`, then continue with the local preview or install-and-launch steps.
//!
//! The download goes to `<cache root>/remote-apps/<repo id>/<platform>`, replaced on each run.

use crate::args::BuildArgs;
use crate::output::CliError;
use anyhow::Result;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// What to build remotely.
pub(crate) struct RemoteAppRequest<'a> {
    pub(crate) repo: &'a Path,
    pub(crate) scheme: &'a str,
    pub(crate) configuration: &'a str,
    /// `ios`, `ios-simulator`, `macos`, ...
    pub(crate) platform: &'a str,
    /// JSON mode: build progress is not streamed to stdout.
    pub(crate) json: bool,
    /// Control-plane URL and token; empty uses `xcloom login` / XCLOOM_URL / XCLOOM_TOKEN.
    pub(crate) url: &'a str,
    pub(crate) token: &'a str,
}

/// Where the remote `.app` for `repo` and `platform` is unpacked.
pub(crate) fn download_dir(cache_root: &Path, repo: &Path, platform: &str) -> PathBuf {
    cache_root
        .join("remote-apps")
        .join(xcloom_core::config::repo_id_for_dir(repo))
        .join(platform)
}

/// The `xcloom build --remote` options for one remote `.app` build.
pub(crate) fn remote_build_args(req: &RemoteAppRequest<'_>, dest: &Path) -> BuildArgs {
    BuildArgs {
        repo: req.repo.display().to_string(),
        git_ref: "HEAD".to_string(),
        scheme: req.scheme.trim().to_string(),
        configuration: req.configuration.trim().to_string(),
        platform: req.platform.to_string(),
        remote: true,
        // A dev loop builds what is on disk, including new files not yet added to git.
        dirty: true,
        url: req.url.to_string(),
        token: req.token.to_string(),
        download_app: Some(dest.to_path_buf()),
        p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
        json: req.json,
        ..BuildArgs::default()
    }
}

/// Build remotely and download the `.app`. Returns the build document with `status`,
/// `build_id`, `console_url` and `app_path`; a failed build prints its failure card (text mode)
/// and returns `build_failed`.
pub(crate) async fn build_app_remotely(req: RemoteAppRequest<'_>) -> Result<Value> {
    build_app_remotely_in(&xcloom_core::cache_root::cache_root(), req).await
}

/// [`build_app_remotely`] downloading under `cache_root`.
pub(crate) async fn build_app_remotely_in(
    cache_root: &Path,
    req: RemoteAppRequest<'_>,
) -> Result<Value> {
    let dest = download_dir(cache_root, req.repo, req.platform);
    if dest.exists() {
        std::fs::remove_dir_all(&dest)?;
    }
    std::fs::create_dir_all(&dest)?;
    let args = remote_build_args(&req, &dest);
    let mut res = crate::build_flow::run_build_flow(&args, "build").await?;
    finish_remote_app(&mut res, req.json)?;
    Ok(res)
}

/// Check a finished remote build and expose the downloaded bundle as `app_path`.
pub(crate) fn finish_remote_app(res: &mut Value, json_mode: bool) -> Result<()> {
    let bid = res["build_id"].as_str().unwrap_or("?").to_string();
    if res["status"] != "succeeded" {
        if !json_mode
            && let Some(card) =
                crate::remote_progress::failure_card(res, crate::term_style::TermEnv::stderr())
        {
            eprintln!("{card}");
        }
        let detail = res["error"]
            .as_str()
            .or_else(|| res["error"]["message"].as_str())
            .unwrap_or("no error detail from the server");
        return Err(CliError::err(
            "build_failed",
            format!(
                "remote build {bid} ended with status '{}': {detail}",
                res["status"].as_str().unwrap_or("unknown")
            ),
        ));
    }
    let app = res["downloaded_app_path"]
        .as_str()
        .map(str::to_string)
        .filter(|p| Path::new(p).is_dir())
        .ok_or_else(|| {
            CliError::err(
                "unavailable",
                format!("remote build {bid} succeeded but no .app was downloaded"),
            )
        })?;
    if let Some(obj) = res.as_object_mut() {
        obj.insert("app_path".into(), json!(app));
        obj.insert("remote".into(), json!(true));
    }
    Ok(())
}

/// `preview --remote`: build the device `.app` remotely, then preview it like `--target <app>`.
/// Without `--live`, `--relay-url` or `--prepare-only` the preview is published to XCLoom
/// Cloud (`--persist`) so the QR and HTTPS link work from any network.
pub(crate) async fn prepare_remote_preview(
    args: &mut crate::preview_cli::PreviewArgs,
    json_mode: bool,
) -> Result<()> {
    let built = build_app_remotely(RemoteAppRequest {
        repo: &args.repo,
        scheme: args.scheme.as_deref().unwrap_or(""),
        configuration: "",
        platform: "ios",
        json: json_mode,
        url: "",
        token: "",
    })
    .await?;
    apply_remote_preview_target(args, &built);
    Ok(())
}

/// Point the preview at the downloaded app and link it to the remote build.
pub(crate) fn apply_remote_preview_target(
    args: &mut crate::preview_cli::PreviewArgs,
    built: &Value,
) {
    args.target = built["app_path"].as_str().map(PathBuf::from);
    if !args.live && args.relay_url.is_none() && args.prepare_only.is_none() {
        args.persist = true;
    }
    if args.build_id.is_none() {
        args.build_id = built["build_id"].as_str().map(str::to_string);
    }
}

#[cfg(test)]
#[path = "remote_loop_tests.rs"]
mod tests;
