//! XCLoom Cloud v1 HTTP client for persistent `.dev` preview uploads, hosted PR visual audit
//! uploads, X-Ray size uploads, local build telemetry, and test summaries.
//!
//! Authentication (`login`, `logout`, `whoami`) lives in `cloud_auth.rs` and is re-exported here.

#[cfg(all(test, feature = "embedded-server"))]
pub(crate) use crate::cloud_auth::run_cloud_device_login_with_poll_interval;
pub(crate) use crate::cloud_auth::{
    classify_cloud_http_body, cloud_http_client, format_cloud_http_error,
    require_cloud_credentials, resolve_login_api_url, run_cloud_device_login,
    run_cloud_token_login_for_workspace, run_login_status_cmd, run_logout_cmd, run_whoami_cmd,
};
#[cfg(test)]
pub(crate) use crate::cloud_auth::{
    clear_legacy_client_credentials, format_whoami_human,
    sync_legacy_client_config_for_cloud_login, DEFAULT_CLOUD_API_URL,
};

use crate::qr::{encode_qr_matrix, render_qr_utf8_half_blocks, QrEcLevel};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::multipart::{Form, Part};
#[cfg(test)]
use reqwest::Client;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_core::config::repo_id_for_dir;
#[cfg(test)]
use xcloom_core::config::ClientConfig;
use xcloom_core::plist_ext::read_plist_preserving_format;

/// Extracted metadata from an `.ipa` bundle for `xcloom preview --persist`.
#[derive(Debug, Clone)]
pub(crate) struct IpaPreviewMetadata {
    pub(crate) app_name: String,
    pub(crate) bundle_id: String,
    pub(crate) version: String,
    pub(crate) build_number: String,
    pub(crate) icon_png: Option<Vec<u8>>,
}

/// Unpack an `.ipa` safely via `xcloom_pack::unpack_ipa_confined` and read `Info.plist` metadata.
pub(crate) fn extract_ipa_preview_metadata(ipa_path: &Path) -> Result<IpaPreviewMetadata> {
    let stage = tempfile::tempdir().context("creating temporary IPA inspection dir")?;
    xcloom_pack::unpack_ipa_confined(ipa_path, stage.path())
        .with_context(|| format!("unpacking IPA '{}'", ipa_path.display()))?;
    let payload_dir = stage.path().join("Payload");
    let app_dir = fs::read_dir(&payload_dir)
        .with_context(|| format!("reading Payload inside '{}'", ipa_path.display()))?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app"))
        .ok_or_else(|| anyhow!("no Payload/*.app found inside '{}'", ipa_path.display()))?;
    let info_path = app_dir.join("Info.plist");
    let (dict, _) = read_plist_preserving_format(&info_path)
        .with_context(|| format!("reading {}", info_path.display()))?;
    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing CFBundleIdentifier in {}", info_path.display()))?
        .to_string();
    let app_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            app_dir
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
                .to_string()
        });
    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.0")
        .to_string();
    let build_number = dict
        .get("CFBundleVersion")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1")
        .to_string();

    // Opportunistically attach a top-level AppIcon PNG if bundled inside the `.app`.
    let icon_png = fs::read_dir(&app_dir).ok().and_then(|rd| {
        rd.flatten()
            .map(|e| e.path())
            .find(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("AppIcon") && n.ends_with(".png"))
            })
            .and_then(|p| fs::read(p).ok())
    });

    Ok(IpaPreviewMetadata {
        app_name,
        bundle_id,
        version,
        build_number,
        icon_png,
    })
}

/// Detect `(repo_slug, branch, commit_sha)` from a local git repository without failing when git
/// metadata is unavailable.
pub(crate) fn detect_git_context(repo_dir: &Path) -> (String, String, String) {
    let run_git = |args: &[&str]| -> Option<String> {
        Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let branch = run_git(&["rev-parse", "--abbrev-ref", "HEAD"])
        .filter(|b| b != "HEAD")
        .unwrap_or_default();
    let commit_sha = run_git(&["rev-parse", "HEAD"]).unwrap_or_default();
    let repo_slug = run_git(&["remote", "get-url", "origin"])
        .and_then(|u| parse_repo_slug_from_remote(&u))
        .unwrap_or_else(|| repo_id_for_dir(repo_dir));
    (repo_slug, branch, commit_sha)
}

fn parse_repo_slug_from_remote(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(".git").trim_end_matches('/');
    let path = if let Some(rest) = trimmed.strip_prefix("git@") {
        rest.split_once(':').map(|(_, p)| p)?
    } else if let Some((_, rest)) = trimmed.split_once("://") {
        rest.split_once('/').map(|(_, p)| p)?
    } else {
        return None;
    };
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 {
        Some(format!(
            "{}/{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        ))
    } else {
        None
    }
}

/// Resolve an explicit `--build-id` or fall back to `XCLOOM_BUILD_ID` from the environment.
pub(crate) fn resolve_upload_build_id(explicit: Option<&str>) -> Option<String> {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("XCLOOM_BUILD_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

pub(crate) struct CloudPreviewUploadRequest<'a> {
    pub(crate) ipa_path: &'a Path,
    pub(crate) app_name: &'a str,
    pub(crate) bundle_id: &'a str,
    pub(crate) version: &'a str,
    pub(crate) build_number: &'a str,
    pub(crate) branch: &'a str,
    pub(crate) commit_sha: &'a str,
    pub(crate) icon_png: Option<&'a [u8]>,
    pub(crate) passcode: Option<&'a str>,
    pub(crate) build_id: Option<&'a str>,
}

/// Upload an `.ipa` to XCLoom Cloud `POST /v1/previews` for persistent `/p/<id>` OTA sharing.
pub(crate) async fn upload_cloud_preview(req: CloudPreviewUploadRequest<'_>) -> Result<Value> {
    let (api_base, tok) = require_cloud_credentials(None, None)?;
    let ipa_bytes = fs::read(req.ipa_path)
        .with_context(|| format!("reading preview IPA '{}'", req.ipa_path.display()))?;
    let mut form = Form::new()
        .text("app_name", req.app_name.to_string())
        .text("bundle_id", req.bundle_id.to_string())
        .text("version", req.version.to_string())
        .text("build_number", req.build_number.to_string())
        .text("branch", req.branch.to_string())
        .text("commit_sha", req.commit_sha.to_string())
        .part(
            "ipa",
            Part::bytes(ipa_bytes)
                .file_name("app.ipa")
                .mime_str("application/octet-stream")?,
        );
    if let Some(icon) = req.icon_png.filter(|b| !b.is_empty()) {
        form = form.part(
            "icon_png",
            Part::bytes(icon.to_vec())
                .file_name("icon.png")
                .mime_str("image/png")?,
        );
    }
    if let Some(pc) = req.passcode.map(str::trim).filter(|s| !s.is_empty()) {
        form = form.text("passcode", pc.to_string());
    }
    if let Some(bid) = resolve_upload_build_id(req.build_id) {
        form = form.text("build_id", bid);
    }

    let http = cloud_http_client(Duration::from_secs(300))?;
    let resp = http
        .post(format!("{api_base}/v1/previews"))
        .bearer_auth(&tok)
        .multipart(form)
        .send()
        .await
        .with_context(|| format!("uploading persistent preview to {api_base}/v1/previews"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format_cloud_http_error("POST /v1/previews", status, &text));
    }
    let mut v: Value = serde_json::from_str(&text).context("parsing preview upload response")?;
    if let Some(share_url) = v["url"].as_str().map(str::to_string)
        && let Ok(qr) = encode_qr_matrix(share_url.as_bytes(), QrEcLevel::M)
            .or_else(|_| encode_qr_matrix(share_url.as_bytes(), QrEcLevel::L))
        && let Some(obj) = v.as_object_mut()
    {
        obj.insert(
            "qr_utf8".to_string(),
            json!(render_qr_utf8_half_blocks(&qr)),
        );
    }
    Ok(v)
}

pub(crate) struct CloudAuditUploadRequest<'a> {
    pub(crate) kind: &'a str,
    pub(crate) repo: &'a str,
    pub(crate) pr_number: Option<u64>,
    pub(crate) build_id: Option<&'a str>,
    pub(crate) branch: &'a str,
    pub(crate) commit_sha: &'a str,
    pub(crate) verdict: &'a str,
    pub(crate) findings_count: usize,
    pub(crate) report_json: String,
    pub(crate) composite_png: Option<&'a Path>,
    pub(crate) base_png: Option<&'a Path>,
    pub(crate) base_png_name: Option<String>,
    pub(crate) head_png: Option<&'a Path>,
    pub(crate) head_png_name: Option<String>,
    pub(crate) diff_png: Option<&'a Path>,
    pub(crate) diff_png_name: Option<String>,
    pub(crate) extra_assets: Vec<(String, PathBuf)>,
}

/// Upload a `matrix` or `diff-ui` visual audit bundle to XCLoom Cloud `POST /v1/audits`.
pub(crate) async fn upload_cloud_audit(req: CloudAuditUploadRequest<'_>) -> Result<Value> {
    let (api_base, tok) = require_cloud_credentials(None, None)?;
    let mut form = Form::new()
        .text("kind", req.kind.to_string())
        .text("repo", req.repo.to_string())
        .text("branch", req.branch.to_string())
        .text("commit_sha", req.commit_sha.to_string())
        .text("verdict", req.verdict.to_string())
        .text("findings_count", req.findings_count.to_string())
        .text("report_json", req.report_json);
    if let Some(pr) = req.pr_number {
        form = form.text("pr_number", pr.to_string());
    }
    if let Some(bid) = resolve_upload_build_id(req.build_id) {
        form = form.text("build_id", bid);
    }
    for (field, default_name, path_opt, name_override) in [
        ("composite_png", "composite.png", req.composite_png, None),
        (
            "base_png",
            "base.png",
            req.base_png,
            req.base_png_name.as_deref(),
        ),
        (
            "head_png",
            "head.png",
            req.head_png,
            req.head_png_name.as_deref(),
        ),
        (
            "diff_png",
            "diff.png",
            req.diff_png,
            req.diff_png_name.as_deref(),
        ),
    ] {
        if let Some(p) = path_opt.filter(|p| p.is_file()) {
            let bytes =
                fs::read(p).with_context(|| format!("reading {field} '{}'", p.display()))?;
            let fname = name_override
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    p.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(default_name)
                        .to_string()
                });
            form = form.part(
                field,
                Part::bytes(bytes).file_name(fname).mime_str("image/png")?,
            );
        }
    }
    for (name, path) in req.extra_assets {
        if !path.is_file() {
            continue;
        }
        let bytes =
            fs::read(&path).with_context(|| format!("reading audit asset '{}'", path.display()))?;
        form = form.part(format!("asset:{name}"), Part::bytes(bytes).file_name(name));
    }

    let http = cloud_http_client(Duration::from_secs(120))?;
    let resp = http
        .post(format!("{api_base}/v1/audits"))
        .bearer_auth(&tok)
        .multipart(form)
        .send()
        .await
        .with_context(|| format!("uploading visual audit to {api_base}/v1/audits"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format_cloud_http_error("POST /v1/audits", status, &text));
    }
    serde_json::from_str(&text).context("parsing audit upload response")
}

fn is_swift_runtime_dylib_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let fname = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    fname.starts_with("libswift") && fname.ends_with(".dylib")
}

fn normalize_xray_kind(path: &str, category: &str) -> &'static str {
    if is_swift_runtime_dylib_path(path) {
        return "swift_lib";
    }
    match category {
        "Mach-O Binaries" => "binary",
        "Frameworks & Dylibs" => "framework",
        "App Extensions" => "extension",
        "Asset Catalogs (CAR)" => "asset_catalog",
        "ML Models" => "ml_model",
        "Localizations" => "localization",
        "Media & Fonts" => "media",
        _ => "resource",
    }
}

/// Build the JSON body for `PUT /v1/builds/:build_id/xray` from an [`xcloom_xray::XrayReport`].
pub(crate) fn build_xray_upload_payload(
    report: &xcloom_xray::XrayReport,
    base_branch_override: Option<&str>,
    repo_dir_hint: Option<&Path>,
) -> Value {
    let total_bytes = report.total_bytes.max(report.uncompressed_bytes);
    let install_bytes = report.uncompressed_bytes;
    let download_bytes = report
        .thinned_compressed_bytes
        .or_else(|| (report.compressed_bytes > 0).then_some(report.compressed_bytes));

    let swift_libs_bytes: u64 = if !report.all_file_sizes.is_empty() {
        report
            .all_file_sizes
            .iter()
            .filter(|(p, _)| is_swift_runtime_dylib_path(p))
            .map(|(_, &sz)| sz)
            .sum()
    } else {
        report
            .top_files
            .iter()
            .filter(|e| is_swift_runtime_dylib_path(&e.path))
            .map(|e| e.uncompressed_bytes)
            .sum()
    };

    let mut binary_bytes = 0u64;
    let mut frameworks_raw = 0u64;
    let mut resources_bytes = 0u64;
    for (cat, sz) in &report.categories {
        match cat.as_str() {
            "Mach-O Binaries" => binary_bytes = binary_bytes.saturating_add(*sz),
            "Frameworks & Dylibs" | "App Extensions" => {
                frameworks_raw = frameworks_raw.saturating_add(*sz);
            }
            _ => resources_bytes = resources_bytes.saturating_add(*sz),
        }
    }
    let frameworks_bytes = frameworks_raw.saturating_sub(swift_libs_bytes);

    let top_items: Vec<Value> = report
        .top_files
        .iter()
        .take(50)
        .map(|entry| {
            json!({
                "name": entry.path,
                "kind": normalize_xray_kind(&entry.path, &entry.category),
                "bytes": entry.uncompressed_bytes,
            })
        })
        .collect();

    let (git_repo, git_branch, git_sha) = repo_dir_hint
        .filter(|p| p.is_dir())
        .map(detect_git_context)
        .unwrap_or_default();
    let env_non_empty = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let github_repo =
        env_non_empty("GITHUB_REPOSITORY").or_else(|| (!git_repo.is_empty()).then_some(git_repo));
    let branch = env_non_empty("GITHUB_HEAD_REF")
        .or_else(|| env_non_empty("GITHUB_REF_NAME"))
        .or_else(|| (!git_branch.is_empty()).then_some(git_branch));
    let base_branch = base_branch_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_non_empty("GITHUB_BASE_REF"));
    let commit_sha =
        env_non_empty("GITHUB_SHA").or_else(|| (!git_sha.is_empty()).then_some(git_sha));

    let mut payload = json!({
        "total_bytes": total_bytes,
        "install_bytes": install_bytes,
        "download_bytes": download_bytes,
        "binary_bytes": binary_bytes,
        "resources_bytes": resources_bytes,
        "frameworks_bytes": frameworks_bytes,
        "swift_libs_bytes": swift_libs_bytes,
        "top_items": top_items,
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(r) = github_repo {
            obj.insert("github_repo".into(), json!(r));
        }
        if let Some(b) = branch {
            obj.insert("branch".into(), json!(b));
        }
        if let Some(bb) = base_branch {
            obj.insert("base_branch".into(), json!(bb));
        }
        if let Some(sha) = commit_sha {
            obj.insert("commit_sha".into(), json!(sha));
        }
    }
    payload
}

/// Upload an [`xcloom_xray::XrayReport`] to XCLoom Cloud `PUT /v1/builds/:build_id/xray`.
pub(crate) async fn upload_build_xray(
    build_id: &str,
    url_override: Option<&str>,
    token_override: Option<&str>,
    report: &xcloom_xray::XrayReport,
    base_branch: Option<&str>,
) -> Result<Value> {
    let bid = build_id.trim();
    if bid.is_empty() {
        bail!("--upload requires --build-id <id> or XCLOOM_BUILD_ID");
    }
    let (api_base, tok) = require_cloud_credentials(url_override, token_override)?;
    let cwd = std::env::current_dir().ok();
    let payload = build_xray_upload_payload(report, base_branch, cwd.as_deref());
    let http = cloud_http_client(Duration::from_secs(30))?;
    let resp = http
        .put(format!("{api_base}/v1/builds/{bid}/xray"))
        .bearer_auth(&tok)
        .json(&payload)
        .send()
        .await
        .with_context(|| format!("uploading xray report to {api_base}/v1/builds/{bid}/xray"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format_cloud_http_error(
            &format!("PUT /v1/builds/{bid}/xray"),
            status,
            &text,
        ));
    }
    serde_json::from_str(&text).context("parsing xray upload response")
}

/// Best-effort zero-subprocess detection of the active local Xcode short version (e.g. `"27.2"`).
fn detect_local_xcode_version() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let dev_dir = std::env::var_os("DEVELOPER_DIR")
            .map(std::path::PathBuf::from)
            .or_else(|| fs::read_link("/var/db/xcode_select_link").ok())
            .unwrap_or_else(|| {
                std::path::PathBuf::from("/Applications/Xcode.app/Contents/Developer")
            });
        let version_plist = dev_dir.parent()?.join("version.plist");
        let val = plist::Value::from_file(version_plist).ok()?;
        let short = val
            .as_dictionary()?
            .get("CFBundleShortVersionString")?
            .as_string()?
            .trim();
        (!short.is_empty()).then(|| short.to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn round_3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn read_direct_cas_ms(build_out: &Value, key: &str) -> Option<f64> {
    let parse = |v: &Value| v.as_f64().filter(|x| x.is_finite() && *x >= 0.0);
    let from_pt = build_out
        .get("phase_timings_ms")
        .and_then(Value::as_object)
        .and_then(|pt| pt.get(key))
        .and_then(parse);
    let from_top = build_out.get(key).and_then(parse);
    match (from_pt, from_top) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Convert real measured local Direct Engine `phase_timings_ms` and remote CAS transfer timings
/// into standardized Cloud build phase entries. Never fabricates durations when timings are
/// absent, never sets `metered: true` because local Mac builds are not cloud-metered, and prefers
/// non-overlapped `remote_cas_push_wait_ms` over raw background `remote_cas_push_ms` so overlapped
/// archive/export/outbox work is not double-counted.
pub(crate) fn build_local_cloud_phases(build_out: &Value, ok: bool) -> Vec<Value> {
    let pt = build_out.get("phase_timings_ms").and_then(Value::as_object);
    let read_pt = |key: &str| -> f64 {
        pt.and_then(|m| m.get(key))
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0)
    };

    let mut phases = Vec::new();

    let plan_ms = read_pt("plan_ms") + read_pt("pipeline_ms") + read_pt("receipt_ms");
    if plan_ms > 0.0 {
        phases.push(json!({
            "key": "plan",
            "label": "Plan build graph",
            "seconds": round_3(plan_ms / 1000.0),
            "status": "done",
        }));
    }

    let pull_ms = read_direct_cas_ms(build_out, "remote_cas_pull_ms").unwrap_or(0.0);
    if pull_ms > 0.0 {
        phases.push(json!({
            "key": "cas_prefetch",
            "label": "Cache prefetch",
            "seconds": round_3(pull_ms / 1000.0),
            "status": "done",
        }));
    }

    let compile_ms = read_pt("spm_ms")
        + read_pt("scripts_ms")
        + read_pt("compile_ms")
        + read_pt("assets_ms")
        + read_pt("link_ms");
    if compile_ms > 0.0 {
        phases.push(json!({
            "key": "compile",
            "label": "Compile & link",
            "seconds": round_3(compile_ms / 1000.0),
            "status": if ok { "done" } else { "failed" },
        }));
    }

    let export_ms = read_pt("bundle_sign_ms") + read_pt("dsym_ms") + read_pt("finalize_ms");
    if export_ms > 0.0 {
        phases.push(json!({
            "key": "export",
            "label": "Bundle & sign",
            "seconds": round_3(export_ms / 1000.0),
            "status": if ok { "done" } else { "failed" },
        }));
    }

    let push_ms = read_direct_cas_ms(build_out, "remote_cas_push_wait_ms")
        .or_else(|| read_direct_cas_ms(build_out, "remote_cas_push_ms"))
        .unwrap_or(0.0);
    if push_ms > 0.0 {
        phases.push(json!({
            "key": "cas_push",
            "label": "Cache push",
            "seconds": round_3(push_ms / 1000.0),
            "status": "done",
        }));
    }

    phases
}

/// Best-effort sync of a finished local build (record + Chrome Trace JSON) to XCLoom Cloud
/// when the build ran with Cloud remote CAS credentials.
pub(crate) async fn report_local_build_to_cloud(
    api_base: &str,
    token: &str,
    repo_dir: &Path,
    build_out: &Value,
    mode: &str,
) -> Result<Value> {
    let base = api_base.trim_end_matches('/');
    let http = cloud_http_client(Duration::from_secs(10))?;
    let (repo_slug, branch, commit_sha) = detect_git_context(repo_dir);
    let repo_id = repo_id_for_dir(repo_dir);
    let engine = build_out["engine"].as_str().unwrap_or("direct");
    let scheme = build_out["scheme"].as_str().unwrap_or("");
    let ok = build_out["status"].as_str() == Some("succeeded");
    let total_seconds = build_out["total_seconds"].as_f64().unwrap_or(0.0);
    let cache_hits = build_out["cache_hits"].as_i64().unwrap_or(0);
    let cache_misses = build_out["cache_misses"].as_i64().unwrap_or(0);
    let cache_hit_rate: Option<f64> = if cache_hits + cache_misses > 0 {
        Some((cache_hits as f64) / ((cache_hits + cache_misses) as f64))
    } else {
        build_out["cache_hit_rate"].as_f64()
    };
    let remote_pulled = build_out["remote_cas_pulled"].as_u64().unwrap_or(0);
    let remote_pushed = build_out["remote_cas_pushed"].as_u64().unwrap_or(0);
    let inferred_kind = if cache_hits == 0 && cache_misses > 0 {
        Some("cold")
    } else if cache_hits > 0 && cache_misses == 0 {
        Some("noop")
    } else if cache_hits > 0 && cache_misses > 0 {
        Some("incremental")
    } else {
        None
    };
    let build_kind = build_out["build_kind"]
        .as_str()
        .map(str::trim)
        .filter(|s| matches!(*s, "cold" | "incremental" | "noop"))
        .or(inferred_kind);
    let required_xcode = build_out["xcode_version"]
        .as_str()
        .or_else(|| build_out["required_xcode"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(detect_local_xcode_version);

    let mut extra_obj = json!({
        "repo_name": repo_slug,
        "engine": engine,
        "commit_sha": commit_sha,
        "branch": branch,
        "remote_cas_pulled": remote_pulled,
        "remote_cas_pushed": remote_pushed,
    });
    if let Some(kind) = build_kind {
        extra_obj["build_kind"] = json!(kind);
    }
    let local_phases = build_local_cloud_phases(build_out, ok);
    if !local_phases.is_empty() {
        extra_obj["phases"] = json!(local_phases);
    }
    if let Some(pull_ms) = read_direct_cas_ms(build_out, "remote_cas_pull_ms") {
        extra_obj["direct_cas_pull_ms"] = json!(pull_ms.round() as u64);
    }
    if let Some(push_ms) = read_direct_cas_ms(build_out, "remote_cas_push_ms") {
        extra_obj["direct_cas_push_ms"] = json!(push_ms.round() as u64);
    }

    let mut rec_payload = json!({
        "repo_id": repo_id,
        "mode": mode,
        "ref": if commit_sha.is_empty() { "HEAD" } else { commit_sha.as_str() },
        "scheme": scheme,
        "worker_id": "local-cli",
        "ok": ok,
        "total_seconds": total_seconds,
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "cache_hit_rate": cache_hit_rate,
        "extra": extra_obj,
    });
    if let Some(xcode) = required_xcode {
        rec_payload["required_xcode"] = json!(xcode);
    }
    let (rec_status, rec_text) = crate::cloud_http::send_with_retry(
        "recording local build on XCLoom Cloud (POST /v1/builds/record)",
        crate::cloud_http::Replay::OnlyIfUnprocessed,
        crate::cloud_http::RetryPolicy::default(),
        || {
            http.post(format!("{base}/v1/builds/record"))
                .bearer_auth(token)
                .json(&rec_payload)
        },
    )
    .await?;
    if !rec_status.is_success() {
        return Err(format_cloud_http_error(
            "POST /v1/builds/record",
            rec_status,
            &rec_text,
        ));
    }
    let rec_json = crate::cloud_http::json_body("POST /v1/builds/record", &rec_text)?;
    let cloud_build_id = rec_json["build_id"].as_str().unwrap_or("").to_string();

    // Upload the freshly persisted local build trace in Chrome Trace JSON format if available.
    let mut trace_uploaded = false;
    if !cloud_build_id.is_empty() {
        let cache_base = xcloom_core::cache_root::cache_root();
        if let Ok(loaded) =
            xcloom_worker::load_latest_build_trace(&cache_base, Some(&repo_id), Some(repo_dir), &[])
            && let Ok(chrome_json) = xcloom_core::trace::render_chrome_trace_json(&loaded.report)
            && let Ok(tr) = http
                .put(format!("{base}/v1/builds/{cloud_build_id}/trace"))
                .bearer_auth(token)
                .header("content-type", "application/json")
                .body(chrome_json)
                .send()
                .await
        {
            trace_uploaded = tr.status().is_success();
        }
    }

    Ok(json!({
        "cloud_build_id": cloud_build_id,
        "repo_id": repo_id,
        "repo_name": repo_slug,
        "trace_uploaded": trace_uploaded,
        "server_url": base,
    }))
}

/// Format a [`crate::devux::StructuredTestReport`] into the `PUT /v1/builds/:build_id/summary`
/// JSON body expected by XCLoom Cloud (`{ "test_summary": { total, passed, failed, skipped, duration_ms, device, failed_tests } }`).
pub(crate) fn build_test_summary_upload_payload(rep: &crate::devux::StructuredTestReport) -> Value {
    let duration_ms = (rep.duration_secs.max(0.0) * 1000.0).round() as u64;
    let total = rep.executed.max(rep.passed + rep.failed + rep.skipped);
    let device = rep
        .simulator
        .as_ref()
        .map(|s| s.udid.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| rep.runner.clone());
    let failed_tests: Vec<Value> = rep
        .failures
        .iter()
        .take(50)
        .map(|f| {
            json!({
                "name": f.test_case,
                "message": f.message,
            })
        })
        .collect();
    json!({
        "test_summary": {
            "total": total,
            "passed": rep.passed,
            "failed": rep.failed,
            "skipped": rep.skipped,
            "duration_ms": duration_ms,
            "device": device,
            "failed_tests": failed_tests,
        }
    })
}

/// Upload a `xcloom test` summary to XCLoom Cloud (`PUT /v1/builds/:build_id/summary`).
pub(crate) async fn upload_build_test_summary(
    url_override: Option<&str>,
    build_id_override: Option<&str>,
    rep: &crate::devux::StructuredTestReport,
) -> Result<Value> {
    let build_id = build_id_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("XCLOOM_BUILD_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            anyhow!(
                "xcloom test --upload requires `--build-id <BUILD_ID>` or `XCLOOM_BUILD_ID` in the environment"
            )
        })?;
    let (api_base, token) = require_cloud_credentials(url_override, None)?;
    upload_build_test_summary_to(&api_base, &token, &build_id, rep).await
}

pub(crate) async fn upload_build_test_summary_to(
    api_base: &str,
    token: &str,
    build_id: &str,
    rep: &crate::devux::StructuredTestReport,
) -> Result<Value> {
    let base = api_base.trim_end_matches('/');
    let bid = build_id.trim();
    if bid.is_empty() {
        bail!("build_id must not be empty");
    }
    let http = cloud_http_client(Duration::from_secs(15))?;
    let payload = build_test_summary_upload_payload(rep);
    let (status, text) = crate::cloud_http::send_with_retry(
        &format!("uploading test summary for build {bid} to {base}"),
        crate::cloud_http::Replay::Safe,
        crate::cloud_http::RetryPolicy::default(),
        || {
            http.put(format!("{base}/v1/builds/{bid}/summary"))
                .bearer_auth(token)
                .json(&payload)
        },
    )
    .await?;
    if !status.is_success() {
        return Err(format_cloud_http_error(
            &format!("PUT /v1/builds/{bid}/summary"),
            status,
            &text,
        ));
    }
    // An empty 2xx body is a plain acknowledgement; anything else must be JSON.
    let mut parsed = if text.trim().is_empty() {
        json!({})
    } else {
        crate::cloud_http::json_body(&format!("PUT /v1/builds/{bid}/summary"), &text)?
    };
    if let Some(obj) = parsed.as_object_mut() {
        obj.entry("build_id".to_string())
            .or_insert_with(|| json!(bid));
        obj.entry("server_url".to_string())
            .or_insert_with(|| json!(base));
        obj.entry("uploaded".to_string())
            .or_insert_with(|| json!(true));
    }
    Ok(parsed)
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn default_cloud_api_url_targets_production_and_honors_explicit_override() {
        assert_eq!(DEFAULT_CLOUD_API_URL, "https://cloud.xcloom.dev");
        assert_eq!(
            resolve_login_api_url("http://127.0.0.1:1924/"),
            "http://127.0.0.1:1924"
        );
        assert_eq!(
            resolve_login_api_url("https://self-hosted.example.com/"),
            "https://self-hosted.example.com"
        );
    }

    #[test]
    fn http_client_trusts_the_os_certificate_store() {
        // `tls_built_in_native_certs` exists only when the workspace builds reqwest with
        // `rustls-tls-native-roots`. Without it, a CA that a TLS-inspecting proxy installs in
        // the macOS Keychain or `/etc/ssl/certs` is not trusted and every HTTPS call fails.
        let _native_roots_enabled = Client::builder().no_proxy().tls_built_in_native_certs(true);
        cloud_http_client(Duration::from_secs(1)).expect("default Cloud HTTP client");
    }

    #[test]
    fn build_local_cloud_phases_records_measured_timings_without_metered_or_fabrication() {
        // Missing or empty phase_timings_ms never fabricates phase durations.
        assert!(build_local_cloud_phases(
            &json!({ "status": "succeeded", "total_seconds": 4.2 }),
            true
        )
        .is_empty());
        assert!(build_local_cloud_phases(
            &json!({
                "status": "succeeded",
                "total_seconds": 4.2,
                "phase_timings_ms": {},
                "remote_cas_pull_ms": 0,
                "remote_cas_push_ms": 0
            }),
            true
        )
        .is_empty());

        // Real Direct Engine timings produce ordered phases with `metered` never set to true.
        let build_ok = json!({
            "status": "succeeded",
            "phase_timings_ms": {
                "plan_ms": 124,
                "spm_ms": 50,
                "compile_ms": 1400,
                "assets_ms": 150,
                "link_ms": 300,
                "bundle_sign_ms": 220,
                "dsym_ms": 80
            },
            "remote_cas_pull_ms": 456,
            "remote_cas_push_ms": 189
        });
        let phases_ok = build_local_cloud_phases(&build_ok, true);
        assert_eq!(
            phases_ok,
            vec![
                json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.124, "status": "done" }),
                json!({ "key": "cas_prefetch", "label": "Cache prefetch", "seconds": 0.456, "status": "done" }),
                json!({ "key": "compile", "label": "Compile & link", "seconds": 1.9, "status": "done" }),
                json!({ "key": "export", "label": "Bundle & sign", "seconds": 0.3, "status": "done" }),
                json!({ "key": "cas_push", "label": "Cache push", "seconds": 0.189, "status": "done" }),
            ]
        );
        for p in &phases_ok {
            assert!(
                p.get("metered").is_none(),
                "local builds must never set metered: true: {p}"
            );
        }

        // Failed local build marks compile/export failed while keeping plan/prefetch done,
        // and supports remote_cas_pull_ms nested under phase_timings_ms.
        let build_fail = json!({
            "status": "failed",
            "phase_timings_ms": {
                "plan_ms": 80,
                "remote_cas_pull_ms": 210,
                "compile_ms": 950,
                "bundle_sign_ms": 0,
                "dsym_ms": 0
            }
        });
        let phases_fail = build_local_cloud_phases(&build_fail, false);
        assert_eq!(
            phases_fail,
            vec![
                json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.08, "status": "done" }),
                json!({ "key": "cas_prefetch", "label": "Cache prefetch", "seconds": 0.21, "status": "done" }),
                json!({ "key": "compile", "label": "Compile & link", "seconds": 0.95, "status": "failed" }),
            ]
        );

        // Additive Direct Engine fields (`pipeline_ms`, `receipt_ms`, `scripts_ms`, `finalize_ms`)
        // roll into their parent Cloud phases without creating unknown keys.
        let build_extended = json!({
            "status": "succeeded",
            "phase_timings_ms": {
                "plan_ms": 200,
                "pipeline_ms": 15,
                "receipt_ms": 435,
                "spm_ms": 300,
                "scripts_ms": 1050,
                "compile_ms": 800,
                "assets_ms": 50,
                "link_ms": 500,
                "bundle_sign_ms": 120,
                "dsym_ms": 0,
                "finalize_ms": 30,
                "unattributed_ms": 10
            }
        });
        let phases_ext = build_local_cloud_phases(&build_extended, true);
        assert_eq!(
            phases_ext,
            vec![
                json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.65, "status": "done" }),
                json!({ "key": "compile", "label": "Compile & link", "seconds": 2.7, "status": "done" }),
                json!({ "key": "export", "label": "Bundle & sign", "seconds": 0.15, "status": "done" }),
            ]
        );

        // Overlapped background CAS push reports only its non-overlapped wait tail in `cas_push`
        // so phase durations stay additive and never exceed total build wall time.
        let build_overlapped_partial = json!({
            "status": "succeeded",
            "total_seconds": 1.64,
            "phase_timings_ms": {
                "plan_ms": 100,
                "pipeline_ms": 75,
                "receipt_ms": 5,
                "spm_ms": 200,
                "scripts_ms": 100,
                "compile_ms": 400,
                "assets_ms": 50,
                "link_ms": 100,
                "bundle_sign_ms": 40,
                "dsym_ms": 0,
                "finalize_ms": 5,
                "unattributed_ms": 15
            },
            "remote_cas_push_ms": 500,
            "remote_cas_push_wait_ms": 50
        });
        let phases_partial = build_local_cloud_phases(&build_overlapped_partial, true);
        assert_eq!(
            phases_partial,
            vec![
                json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.18, "status": "done" }),
                json!({ "key": "compile", "label": "Compile & link", "seconds": 0.85, "status": "done" }),
                json!({ "key": "export", "label": "Bundle & sign", "seconds": 0.045, "status": "done" }),
                json!({ "key": "cas_push", "label": "Cache push", "seconds": 0.05, "status": "done" }),
            ]
        );
        let sum_partial: f64 = phases_partial
            .iter()
            .map(|p| p["seconds"].as_f64().unwrap())
            .sum();
        assert!(sum_partial <= 1.64, "sum={sum_partial}");

        // When background push finished completely during archive/export (`remote_cas_push_wait_ms = 0`),
        // `cas_push` is omitted rather than falling back to the overlapped `remote_cas_push_ms`.
        let mut build_overlapped_zero = build_overlapped_partial.clone();
        build_overlapped_zero["remote_cas_push_wait_ms"] = json!(0);
        let phases_zero = build_local_cloud_phases(&build_overlapped_zero, true);
        assert!(
            !phases_zero.iter().any(|p| p["key"] == json!("cas_push")),
            "fully overlapped push must not emit duplicate cas_push phase: {phases_zero:?}"
        );
    }

    #[tokio::test]
    async fn report_local_build_to_cloud_forwards_measured_phases_and_cas_timings() {
        use axum::routing::post;
        use axum::{Json, Router};
        use std::sync::{Arc, Mutex};

        let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = captured.clone();
        let router = Router::new().route(
            "/v1/builds/record",
            post(move |Json(body): Json<Value>| {
                let cap = cap_clone.clone();
                async move {
                    cap.lock().unwrap().push(body);
                    Json(json!({ "build_id": "b_local_rec_1" }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let td = tempfile::tempdir().unwrap();
        let build_out = json!({
            "status": "succeeded",
            "engine": "direct",
            "scheme": "DemoApp",
            "total_seconds": 2.6,
            "cache_hits": 10,
            "cache_misses": 2,
            "remote_cas_pulled": 10,
            "remote_cas_pushed": 2,
            "remote_cas_pull_ms": 340,
            "remote_cas_push_ms": 120,
            "phase_timings_ms": {
                "plan_ms": 90,
                "compile_ms": 1500,
                "link_ms": 200,
                "bundle_sign_ms": 250
            }
        });
        let res = report_local_build_to_cloud(&base, "tok_test", td.path(), &build_out, "build")
            .await
            .unwrap();
        assert_eq!(res["cloud_build_id"], json!("b_local_rec_1"));

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let extra = &reqs[0]["extra"];
        assert_eq!(extra["direct_cas_pull_ms"], json!(340));
        assert_eq!(extra["direct_cas_push_ms"], json!(120));
        let phases = extra["phases"].as_array().expect("expected extra.phases");
        assert_eq!(phases.len(), 5);
        assert_eq!(phases[0]["key"], json!("plan"));
        assert_eq!(phases[1]["key"], json!("cas_prefetch"));
        assert_eq!(phases[2]["key"], json!("compile"));
        assert_eq!(phases[2]["seconds"], json!(1.7));
        assert!(phases[2].get("metered").is_none());
        assert_eq!(phases[3]["key"], json!("export"));
        assert_eq!(phases[4]["key"], json!("cas_push"));

        srv.abort();
    }

    #[test]
    fn cloud_login_sync_and_logout_clear_stale_ssh_admin_token_and_slots() {
        use std::collections::BTreeMap;

        let mut cfg = ClientConfig {
            url: "http://127.0.0.1:1924".into(),
            ssh_host: "mac-studio".into(),
            token: "old_tok".into(),
            admin_token: "old_adm".into(),
            slots: BTreeMap::from([("team".into(), "slot_tok".into())]),
            ..Default::default()
        };
        sync_legacy_client_config_for_cloud_login(
            &mut cfg,
            "https://cloud.xcloom.dev/",
            "cloud_tok_1",
        );
        assert_eq!(cfg.url, "https://cloud.xcloom.dev");
        assert_eq!(cfg.token, "cloud_tok_1");
        assert!(cfg.ssh_host.is_empty());
        assert!(cfg.admin_token.is_empty());
        assert!(cfg.slots.is_empty());

        // Same-server device login preserves admin_token and slots.
        cfg.admin_token = "cloud_adm".into();
        cfg.slots.insert("ios".into(), "ios_tok".into());
        sync_legacy_client_config_for_cloud_login(
            &mut cfg,
            "https://cloud.xcloom.dev",
            "cloud_tok_2",
        );
        assert_eq!(cfg.token, "cloud_tok_2");
        assert_eq!(cfg.admin_token, "cloud_adm");
        assert_eq!(cfg.slots.get("ios").map(String::as_str), Some("ios_tok"));

        // Logout clears token, admin_token, and all slot tokens.
        assert!(clear_legacy_client_credentials(&mut cfg));
        assert!(cfg.token.is_empty());
        assert!(cfg.admin_token.is_empty());
        assert!(cfg.slots.is_empty());
        assert!(!clear_legacy_client_credentials(&mut cfg));
    }

    #[tokio::test]
    async fn upload_build_test_summary_puts_expected_payload_to_summary_endpoint() {
        use axum::extract::Path as AxumPath;
        use axum::routing::put;
        use axum::{Json, Router};
        use std::sync::{Arc, Mutex};

        let captured: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = captured.clone();
        let router = Router::new().route(
            "/v1/builds/{build_id}/summary",
            put(
                move |AxumPath(bid): AxumPath<String>, Json(body): Json<Value>| {
                    let cap = cap_clone.clone();
                    async move {
                        cap.lock().unwrap().push((bid.clone(), body));
                        Json(json!({ "ok": true, "build_id": bid }))
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let mut rep = crate::devux::parse_test_output(
            "direct",
            false,
            "Test Case '-[AuthTests testOk]' passed (0.010 seconds).\nTest Case '-[AuthTests testBad]' failed (0.020 seconds).\n",
            1.25,
            Vec::new(),
            None,
        );
        rep.skipped = 1;
        rep.executed = 3;
        let out = upload_build_test_summary_to(&base, "tok_test", "b_test_42", &rep)
            .await
            .unwrap();
        assert_eq!(out["ok"], json!(true));
        assert_eq!(out["build_id"], json!("b_test_42"));

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].0, "b_test_42");
        let ts = &reqs[0].1["test_summary"];
        assert_eq!(ts["total"], json!(3));
        assert_eq!(ts["passed"], json!(1));
        assert_eq!(ts["failed"], json!(1));
        assert_eq!(ts["skipped"], json!(1));
        assert_eq!(ts["duration_ms"], json!(1250));
        assert_eq!(ts["failed_tests"].as_array().unwrap().len(), 1);

        srv.abort();
    }
}
