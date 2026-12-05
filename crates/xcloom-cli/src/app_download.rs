//! `--download-app` transfer: rebuild the unsigned `.app` from the worker's file manifest over
//! Direct-CAS (see `xcloom_cas::app_tree`), and download the `.app.zip` artifact instead when
//! that path cannot produce a complete, verified bundle.

use crate::build_flow::{download_and_unpack_unsigned_app, NoRedirectClient};
use crate::client_phases::ms_since;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_cas::app_tree::{AppTreeLimits, AppTreeMiss, AppTreePullError, AppTreePullReport};
use xcloom_cas::{DirectRemoteCasClient, DirectRemoteCasConfig};

/// Same bounds the `.app.zip` unpack enforces.
const LIMITS: AppTreeLimits = AppTreeLimits {
    max_entries: 65_536,
    max_file_bytes: 512 * 1024 * 1024,
    max_total_bytes: 1024 * 1024 * 1024,
};

/// Download the unsigned `.app` of `build_id` into `dest_dir`. Returns its path and the
/// `perf_audit.app_download` record: `transfer` is `file_manifest` or `zip`, and a zip transfer
/// carries the `fallback_reason` the file-level path gave.
pub(crate) async fn download_unsigned_app(
    http: &NoRedirectClient,
    base_url: &str,
    token: &str,
    build_id: &str,
    dest_dir: &Path,
) -> Result<(PathBuf, Value)> {
    download_unsigned_app_with_cache(http, base_url, token, build_id, dest_dir, &app_cache_dir())
        .await
}

/// The local Direct-CAS root shared with local builds: the global cache when enabled, else the
/// per-user one.
fn app_cache_dir() -> PathBuf {
    xcloom_direct::default_global_direct_cas_dir()
        .unwrap_or_else(|| xcloom_core::cache_root::cache_root().join("direct-cas"))
}

pub(crate) async fn download_unsigned_app_with_cache(
    http: &NoRedirectClient,
    base_url: &str,
    token: &str,
    build_id: &str,
    dest_dir: &Path,
    cas_dir: &Path,
) -> Result<(PathBuf, Value)> {
    let started = Instant::now();
    let err = match pull_file_manifest(http, base_url, token, build_id, dest_dir, cas_dir).await {
        Ok((app, report)) => {
            let mut audit = json!({ "transfer": "file_manifest", "ms": ms_since(started) });
            if let (Some(obj), Ok(Value::Object(r))) =
                (audit.as_object_mut(), serde_json::to_value(&report))
            {
                obj.extend(r);
            }
            return Ok((app, audit));
        }
        Err(e) => e,
    };
    eprintln!(
        "xcloom: file-level .app download unavailable ({}); downloading the .app.zip",
        err
    );
    let app = download_and_unpack_unsigned_app(http, base_url, token, build_id, dest_dir).await?;
    Ok((
        app,
        json!({
            "transfer": "zip",
            "fallback_reason": err.miss.as_str(),
            "ms": ms_since(started),
        }),
    ))
}

async fn pull_file_manifest(
    http: &NoRedirectClient,
    base_url: &str,
    token: &str,
    build_id: &str,
    dest_dir: &Path,
    cas_dir: &Path,
) -> std::result::Result<(PathBuf, AppTreePullReport), AppTreePullError> {
    let mut cfg = DirectRemoteCasConfig::new(base_url.trim_end_matches('/'));
    cfg.bearer_token = Some(token.to_string());
    cfg.read_only = true;
    // Reuse the remote build's client, whose connection to the control plane is already open.
    let client = DirectRemoteCasClient::new(cfg)
        .map_err(|e| AppTreePullError {
            miss: AppTreeMiss::Config,
            error: anyhow!("{e:#}"),
        })?
        .with_http_client(http.http().clone());
    client
        .pull_app_tree(build_id, cas_dir, dest_dir, LIMITS)
        .await
}

#[cfg(test)]
#[path = "app_download_tests.rs"]
mod tests;
