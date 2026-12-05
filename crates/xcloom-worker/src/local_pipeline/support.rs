//! Cache namespaces and L1 CAS paths, cleanup guards, TestFlight gates, and Direct Engine
//! diagnostics/warning attachment for local pipeline results.

use anyhow::Result;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, UnknownPlatform, XCLoomRepoConfig};
use xcloom_pack::{enforce_appstore_upload_gates, enforce_archive_dsyms_252_hard_gate};

/// L1 CAS root for a slot within one trust domain. Untrusted builds never share an L1 tree
/// with trusted ones (`untrusted.noindex` can't collide with a slot id).
pub fn cas_l1_dir_for_trust(l1_cas_root: &Path, slot_id: &str, cache_trust: &str) -> PathBuf {
    if cache_trust == "trusted" {
        l1_cas_root.join(slot_id)
    } else {
        l1_cas_root.join("untrusted.noindex").join(slot_id)
    }
}

/// Action-cache namespace: `{trusted|untrusted}/xc-<xcode build>/sdk-<sdk version>`.
pub fn cache_kv_namespace(cache_trust: &str, xcode_build: &str, sdk_version: &str) -> String {
    let clean = |s: &str| -> String {
        let v: String = s
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(40)
            .collect();
        let v = v.trim_matches('.').to_string();
        if v.is_empty() {
            "unknown".to_string()
        } else {
            v
        }
    };
    let trust = if cache_trust == "trusted" {
        "trusted"
    } else {
        "untrusted"
    };
    format!(
        "{trust}/xc-{}/sdk-{}",
        clean(xcode_build),
        clean(sdk_version)
    )
}

/// The job's platform: `extra.platform`, else `.xcloom.json` `platform`, else iOS (the remote
/// default). An unknown name is an error.
pub fn platform_for_cache(
    extra: &Value,
    cfg: Option<&XCLoomRepoConfig>,
) -> Result<ApplePlatform, UnknownPlatform> {
    let given = extra
        .get("platform")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            cfg.map(|c| c.platform.as_str())
                .filter(|s| !s.trim().is_empty())
        });
    given.map_or(Ok(ApplePlatform::Ios), str::parse)
}

/// Create a short, `0700`-confined ephemeral directory under `/tmp` so Unix domain socket paths
/// (`c.sock`) always stay well under Darwin's 104-byte `SUN_LEN` limit regardless of `HOME`/`TMPDIR` length.
pub fn short_unix_socket_tempdir() -> Result<tempfile::TempDir> {
    let base = Path::new("/tmp");
    if base.is_dir() {
        Ok(tempfile::Builder::new()
            .prefix(&format!("xcl-{}-", std::process::id()))
            .tempdir_in(base)?)
    } else {
        Ok(tempfile::Builder::new().prefix("xcl-").tempdir()?)
    }
}

/// RAII guard that joins any background `dsymutil` thread and cleans up `.unstripped-dsym-stage`
/// on both normal completion and early `?` error returns.
pub struct AsyncDsymJoinGuard {
    pub(crate) handle: Option<std::thread::JoinHandle<Result<()>>>,
    pub(crate) stage_dir: Option<PathBuf>,
}

impl AsyncDsymJoinGuard {
    pub fn new(
        handle: Option<std::thread::JoinHandle<Result<()>>>,
        archive_path: Option<&Path>,
    ) -> Self {
        Self {
            handle,
            stage_dir: archive_path.map(|p| p.join(".unstripped-dsym-stage")),
        }
    }

    pub fn set(
        &mut self,
        handle: Option<std::thread::JoinHandle<Result<()>>>,
        archive_path: &Path,
    ) {
        if let Some(prev) = self.handle.take() {
            let _ = prev.join();
        }
        if let Some(ref prev_sd) = self.stage_dir.take() {
            let _ = fs::remove_dir_all(prev_sd);
        }
        self.handle = handle;
        self.stage_dir = Some(archive_path.join(".unstripped-dsym-stage"));
    }

    pub fn join_now(&mut self) -> Option<Result<()>> {
        let out = self.handle.take().map(|h| match h.join() {
            Ok(r) => r,
            Err(_) => Err(anyhow::anyhow!("background dsymutil thread panicked")),
        });
        if let Some(ref sd) = self.stage_dir.take() {
            let _ = fs::remove_dir_all(sd);
        }
        out
    }
}

impl Drop for AsyncDsymJoinGuard {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Some(ref sd) = self.stage_dir.take() {
            let _ = fs::remove_dir_all(sd);
        }
    }
}

/// RAII guard that removes a temporary `.ipa` (or staging file) when dropped unless explicitly disarmed.
pub struct TempFileCleanupGuard {
    pub(crate) path: Option<PathBuf>,
}

impl TempFileCleanupGuard {
    pub fn new(path: PathBuf, active: bool) -> Self {
        Self {
            path: if active { Some(path) } else { None },
        }
    }

    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// RAII guard that recursively removes an ephemeral directory (e.g. `<stem>.xcarchive` or
/// `work_dir/linux-build`) when dropped unless explicitly disarmed.
pub struct TempDirCleanupGuard {
    pub(crate) path: Option<PathBuf>,
}

impl TempDirCleanupGuard {
    pub fn new(path: PathBuf, active: bool) -> Self {
        Self {
            path: if active { Some(path) } else { None },
        }
    }

    #[allow(dead_code)]
    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// Enforce the un-bypassable App Store Review Guideline `2.5.2` zero-leak hard gate and signing
/// facts, the offline `ITMS-*` preflight unless `skip_preflight` is `true`, plus any optional caller `preflight_hook`
/// across `.ipa`/`.xcarchive` and `.xcarchive/dSYMs` artifacts on every TestFlight / App Store worker path.
pub fn enforce_worker_testflight_gates(
    artifact_path: &Path,
    archive_path: Option<&Path>,
    skip_preflight: bool,
    preflight_hook: Option<fn(&Path) -> Result<()>>,
) -> Result<()> {
    if let Some(arch) = archive_path {
        enforce_archive_dsyms_252_hard_gate(arch)?;
    }
    enforce_appstore_upload_gates(artifact_path, skip_preflight)?;
    if let Some(hook) = preflight_hook {
        hook(artifact_path)?;
    }
    Ok(())
}

/// Extract structured diagnostics from a Direct Engine or preflight failure string, guaranteeing
/// that shell script phase failures (e.g. `PBXShellScriptBuildPhase ... failed (exit Some(127)):
/// /bin/sh: ...: No such file or directory`) and other non-clang/swiftc errors always produce at
/// least one `"error"` [`xcloom_core::diagnostics::CompilerDiagnostic`] entry.
pub fn extract_direct_engine_diagnostics(
    msg: &str,
    repo_root: Option<&Path>,
    max_items: usize,
) -> Vec<xcloom_core::diagnostics::CompilerDiagnostic> {
    if max_items == 0 {
        return Vec::new();
    }
    let mut diagnostics =
        xcloom_core::diagnostics::parse_xcode_diagnostics(msg, repo_root, max_items);
    if !diagnostics.iter().any(|d| d.severity == "error") {
        let trimmed = msg.trim();
        if !trimmed.is_empty() {
            let lines: Vec<&str> = trimmed
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let (primary, snippet) = if lines.len() > 1 {
                let head = lines[0];
                let detail = lines
                    .iter()
                    .skip(1)
                    .find(|l| {
                        l.contains("No such file or directory")
                            || l.contains("command not found")
                            || l.contains("error:")
                            || l.contains("Permission denied")
                            || l.starts_with("/bin/")
                    })
                    .copied()
                    .unwrap_or(lines[1]);
                let primary = if head.contains(detail) {
                    head.to_string()
                } else {
                    format!("{head}: {detail}")
                };
                let ctx: Vec<&str> = lines.iter().take(8).copied().collect();
                (primary, Some(ctx.join("\n")))
            } else {
                (trimmed.to_string(), None)
            };
            diagnostics.insert(
                0,
                xcloom_core::diagnostics::CompilerDiagnostic {
                    severity: "error".to_string(),
                    file: None,
                    line: None,
                    column: None,
                    message: primary,
                    snippet,
                },
            );
            diagnostics.truncate(max_items);
        }
    }
    diagnostics
}

/// `--adhoc-inspect` output is signed without a certificate or profile; say so in every result.
pub const ADHOC_INSPECT_WARNING: &str = "--adhoc-inspect output is ad-hoc signed without a provisioning profile: use it for inspection (xcloom xray, xcloom preflight); it cannot be installed on a device or uploaded to App Store Connect";

/// Appends non-blocking prerequisite warning messages into the top-level JSON `"warnings"` array.
pub fn attach_prereq_warnings(result: &mut Value, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    if let Some(obj) = result.as_object_mut() {
        match obj.get_mut("warnings") {
            Some(Value::Array(arr)) => {
                for w in warnings {
                    if !arr
                        .iter()
                        .any(|existing| existing.as_str() == Some(w.as_str()))
                    {
                        arr.push(json!(w));
                    }
                }
            }
            _ => {
                obj.insert("warnings".to_string(), json!(warnings));
            }
        }
    }
}

/// Attaches non-empty framework environment warnings to a build result JSON object.
pub fn attach_framework_env_warnings(result: &mut Value, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    if let Some(obj) = result.as_object_mut() {
        obj.insert("framework_env_warnings".to_string(), json!(warnings));
    }
}
