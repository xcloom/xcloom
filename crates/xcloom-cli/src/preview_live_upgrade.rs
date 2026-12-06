//! Full-OTA rebuild & `/v1/preview/needs-full-ota` repackaging and `.dev` `--source-tags`
//! shadow staging for `xcloom preview` / `xcloom preview --live`.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use xcloom_branches::{
    build_switch_branch_command, find_switch_branch_ack, normalize_lc_uuid,
    stage_swift_with_dev_source_tags, SwitchBranchSpec, SwitchGear, ACK_KIND_BRANCH_NEEDS_FULL_OTA,
};
use xcloom_sim::{EdgeTunnelHostClient, TunnelPayloadKind};
use xcloom_worker::{run_local_pipeline, LocalBuildEngine, LocalBuildOptions};

use crate::preview_live::LiveDeviceGate;
use xcloom_pack::live_preview::full_ota::OtaFailPhase;

const MAX_UPGRADE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const FULL_OTA_ENDPOINT_TIMEOUT: Duration = Duration::from_secs(120);

/// Directories skipped while staging a shadow copy of a repository for `--source-tags`.
const SKIP_STAGE_DIRS: &[&str] = &[".xcloom", "DerivedData", ".build", "target", ".swiftpm"];
/// Heavy read-only dependency trees symlinked instead of copied into the `--source-tags` stage.
/// `.git` is linked too, so build scripts that run `git rev-parse` or `git describe` work.
const SYMLINK_DEP_DIRS: &[&str] = &[
    ".git",
    "Pods",
    "Carthage",
    "node_modules",
    "vendor",
    ".cocoapods",
];
/// What the stage remembers about each source file it staged, at the stage root.
const STAGE_MANIFEST: &str = ".xcloom-source-tags.json";
/// Lock that orders every change to one stage (a run, a full OTA rebuild, a live re-stage).
const STAGE_LOCK: &str = ".xcloom-source-tags.lock";

/// Summary of staging a repository into a shadow directory with `XCLoomSourceTag` SwiftUI metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SourceTaggedRepoStage {
    pub(crate) staged_repo_dir: PathBuf,
    pub(crate) swift_files_scanned: usize,
    pub(crate) swift_files_tagged: usize,
    pub(crate) tagged_sites: usize,
    /// Files written this time; the rest were unchanged since the last stage of this repo.
    #[serde(default)]
    pub(crate) files_restaged: usize,
}

/// One staged source file: its size and modification time when staged, and the tag sites it got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct StagedFile {
    len: u64,
    mtime_ns: i128,
    tagged_sites: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StageManifest {
    /// [`stage_format`] when written; a different one restages everything.
    format: String,
    files: std::collections::BTreeMap<String, StagedFile>,
}

/// Changes whenever the tagger's output would: the CLI version and the tagged form of a probe.
fn stage_format() -> String {
    use sha2::{Digest, Sha256};
    let probe = "import SwiftUI\nstruct P: View { var body: some View { Text(\"p\") } }\n";
    let tagged = xcloom_branches::rewrite_swiftui_opaque_bodies_with_source_tags(probe, Some("p"))
        .map(|r| r.rewritten_source)
        .unwrap_or_default();
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(tagged.as_bytes());
    hex::encode(h.finalize())[..16].to_string()
}

fn mtime_ns(meta: &fs::Metadata) -> i128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

fn path_is_inside(candidate: &Path, ancestor: &Path) -> bool {
    candidate == ancestor || candidate.starts_with(ancestor)
}

fn rel_posix_string(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn copy_dir_recursive_plain(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("creating {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                let _ = link_target;
                if src_path.is_dir() {
                    copy_dir_recursive_plain(&src_path, &dst_path)?;
                } else {
                    fs::copy(&src_path, &dst_path)?;
                }
            }
        } else if meta.is_dir() {
            copy_dir_recursive_plain(&src_path, &dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path).with_context(|| {
                format!("copying {} to {}", src_path.display(), dst_path.display())
            })?;
        }
    }
    Ok(())
}

/// Make `dst` a symlink to `target`, leaving an identical link alone.
fn ensure_symlink(target: &Path, dst: &Path) -> Result<()> {
    if fs::read_link(dst).is_ok_and(|cur| cur == target) {
        return Ok(());
    }
    remove_stage_entry(dst)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, dst)
            .with_context(|| format!("symlinking {} -> {}", dst.display(), target.display()))
    }
    #[cfg(not(unix))]
    {
        if target.is_dir() {
            copy_dir_recursive_plain(target, dst)
        } else {
            fs::copy(target, dst).map(|_| ()).map_err(Into::into)
        }
    }
}

/// Remove whatever is at `p` in the stage (file, link or directory), if anything.
fn remove_stage_entry(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p)
            .with_context(|| format!("removing stale stage dir {}", p.display())),
        Ok(_) => fs::remove_file(p).with_context(|| format!("removing stale {}", p.display())),
        Err(_) => Ok(()),
    }
}

/// Remove the stage entry `rel` of a source file that is gone, without ever following a link:
/// when any parent of it in the stage is no longer a real directory (the source turned into a
/// link or a file) or the entry itself is no longer a regular file (a directory or a link the
/// new stage put there), it belongs to the new stage and is left alone.
fn remove_gone_entry(stage_root: &Path, rel: &str) -> Result<()> {
    let mut cur = stage_root.to_path_buf();
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let Some((last, parents)) = parts.split_last() else {
        return Ok(());
    };
    for part in parents {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_dir() => {}
            _ => return Ok(()),
        }
    }
    cur.push(last);
    match fs::symlink_metadata(&cur) {
        // The manifest records regular files only.
        Ok(m) if m.file_type().is_file() => {
            fs::remove_file(&cur).with_context(|| format!("removing stale {}", cur.display()))
        }
        _ => Ok(()),
    }
}

/// Make `dst` ready for a staged Swift file: anything there that is not a regular file (a link,
/// which a write would follow out of the stage, or a directory) is removed first.
fn clear_non_file_target(dst: &Path) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(m) if !m.file_type().is_file() => remove_stage_entry(dst),
        _ => Ok(()),
    }
}

/// Write `manifest` atomically (unique temporary file, then rename). Call under [`STAGE_LOCK`].
fn write_stage_manifest(stage_root: &Path, manifest: &StageManifest) -> Result<()> {
    use std::io::Write;
    let mut tmp = tempfile::Builder::new()
        .prefix(".xcloom-source-tags.")
        .suffix(".tmp")
        .tempfile_in(stage_root)
        .with_context(|| format!("creating a manifest file in {}", stage_root.display()))?;
    tmp.write_all(&serde_json::to_vec(manifest)?)?;
    tmp.persist(stage_root.join(STAGE_MANIFEST))
        .map(|_| ())
        .with_context(|| format!("writing {}", stage_root.join(STAGE_MANIFEST).display()))
}

fn read_stage_manifest(stage_root: &Path) -> Option<StageManifest> {
    fs::read(stage_root.join(STAGE_MANIFEST))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

/// Empty a stage whose manifest is missing or of another format, keeping only its lock, so no
/// file of an older stage outlives it. Never follows links.
fn reset_stage(stage_root: &Path) -> Result<()> {
    for entry in
        fs::read_dir(stage_root).with_context(|| format!("reading {}", stage_root.display()))?
    {
        let entry = entry?;
        if entry.file_name() == STAGE_LOCK {
            continue;
        }
        remove_stage_entry(&entry.path())?;
    }
    Ok(())
}

struct StageWalk<'a> {
    src_root: &'a Path,
    skip_exact_dir: Option<&'a Path>,
    old: &'a std::collections::BTreeMap<String, StagedFile>,
    new: std::collections::BTreeMap<String, StagedFile>,
    stats: SourceTaggedRepoStage,
}

fn stage_repo_dir_walk(w: &mut StageWalk<'_>, src_cur: &Path, dst_cur: &Path) -> Result<()> {
    if fs::symlink_metadata(dst_cur).is_ok_and(|m| !m.is_dir()) {
        remove_stage_entry(dst_cur)?;
    }
    fs::create_dir_all(dst_cur).with_context(|| format!("creating {}", dst_cur.display()))?;
    let mut entries: Vec<_> = fs::read_dir(src_cur)
        .with_context(|| format!("reading {}", src_cur.display()))?
        .collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let src_path = entry.path();
        if let Some(skip) = w.skip_exact_dir
            && path_is_inside(&src_path, skip)
        {
            continue;
        }
        let dst_path = dst_cur.join(&name_os);
        let meta = fs::symlink_metadata(&src_path)
            .with_context(|| format!("stat {}", src_path.display()))?;
        if meta.file_type().is_symlink() {
            ensure_symlink(&fs::read_link(&src_path)?, &dst_path)?;
            continue;
        }
        if SYMLINK_DEP_DIRS.contains(&name.as_ref()) {
            // `.git` is a directory, or a file in a git worktree; link either.
            ensure_symlink(&src_path, &dst_path)?;
            continue;
        }
        if meta.is_dir() {
            if SKIP_STAGE_DIRS.contains(&name.as_ref()) {
                continue;
            }
            stage_repo_dir_walk(w, &src_path, &dst_path)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let rel = src_path
            .strip_prefix(w.src_root)
            .unwrap_or(src_path.as_path());
        let key = rel_posix_string(rel);
        let is_swift = src_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("swift"));
        let (len, mtime) = (meta.len(), mtime_ns(&meta));
        let unchanged = w
            .old
            .get(&key)
            .filter(|f| f.len == len && f.mtime_ns == mtime)
            .copied()
            .filter(|_| fs::symlink_metadata(&dst_path).is_ok_and(|m| m.is_file()));
        let staged = match unchanged {
            Some(f) => f,
            None => {
                w.stats.files_restaged += 1;
                if is_swift {
                    clear_non_file_target(&dst_path)?;
                    let rewritten = stage_swift_with_dev_source_tags(
                        &src_path,
                        &dst_path,
                        (!key.is_empty()).then_some(key.as_str()),
                    )?;
                    StagedFile {
                        len,
                        mtime_ns: mtime,
                        tagged_sites: rewritten.tagged_sites.len(),
                    }
                } else {
                    remove_stage_entry(&dst_path)?;
                    xcloom_core::fs_clone::clone_or_copy_entry(&src_path, &dst_path).with_context(
                        || format!("staging {} to {}", src_path.display(), dst_path.display()),
                    )?;
                    StagedFile {
                        len,
                        mtime_ns: mtime,
                        tagged_sites: 0,
                    }
                }
            }
        };
        if is_swift {
            w.stats.swift_files_scanned += 1;
            if staged.tagged_sites > 0 {
                w.stats.swift_files_tagged += 1;
                w.stats.tagged_sites += staged.tagged_sites;
            }
        }
        w.new.insert(key, staged);
    }
    Ok(())
}

/// Stage a repository into a separate shadow directory with `XCLoomSourceTag` (`#fileID:#line`)
/// SwiftUI body instrumentation, never modifying any file inside `repo_dir`.
///
/// The stage is incremental: `stage_dir` keeps a manifest of each staged file's size and
/// modification time, so a later run (or a full OTA rebuild) rewrites only files that changed,
/// removes files that are gone, and keeps the build products of an unchanged stage valid. Other
/// files are cloned (APFS `clonefile(2)` on one volume); `.git` and dependency folders are
/// symlinked to the repository.
pub(crate) fn stage_repo_with_dev_source_tags(
    repo_dir: &Path,
    stage_dir: &Path,
) -> Result<SourceTaggedRepoStage> {
    let repo_canon = fs::canonicalize(repo_dir)
        .with_context(|| format!("canonicalizing repo {}", repo_dir.display()))?;
    if stage_dir == repo_canon || stage_dir == repo_dir {
        bail!(
            "refusing to stage --source-tags in place over repo {}",
            repo_canon.display()
        );
    }
    fs::create_dir_all(stage_dir)
        .with_context(|| format!("creating source-tags stage dir {}", stage_dir.display()))?;
    let stage_canon = fs::canonicalize(stage_dir)
        .with_context(|| format!("canonicalizing stage dir {}", stage_dir.display()))?;
    if stage_canon == repo_canon || path_is_inside(&repo_canon, &stage_canon) {
        bail!(
            "stage dir {} must not match or enclose repo {}",
            stage_canon.display(),
            repo_canon.display()
        );
    }
    let _lock =
        crate::preview_live::artifacts::events::lock_exclusive(&stage_canon.join(STAGE_LOCK))?;
    let format = stage_format();
    let old = match read_stage_manifest(&stage_canon).filter(|m| m.format == format) {
        Some(m) => m,
        None => {
            reset_stage(&stage_canon)?;
            StageManifest::default()
        }
    };
    let skip_nested_stage =
        path_is_inside(&stage_canon, &repo_canon).then_some(stage_canon.as_path());
    let mut walk = StageWalk {
        src_root: &repo_canon,
        skip_exact_dir: skip_nested_stage,
        old: &old.files,
        new: std::collections::BTreeMap::new(),
        stats: SourceTaggedRepoStage {
            staged_repo_dir: stage_canon.clone(),
            swift_files_scanned: 0,
            swift_files_tagged: 0,
            tagged_sites: 0,
            files_restaged: 0,
        },
    };
    stage_repo_dir_walk(&mut walk, &repo_canon, &stage_canon)?;
    for gone in old.files.keys().filter(|k| !walk.new.contains_key(*k)) {
        remove_gone_entry(&stage_canon, gone)?;
    }
    let manifest = StageManifest {
        format,
        files: walk.new,
    };
    write_stage_manifest(&stage_canon, &manifest)?;
    Ok(walk.stats)
}

/// The stable `--source-tags` stage of `repo_dir`: `<cache>/source-tags/<16 hex of its path>`,
/// so each run and each full OTA rebuild reuses the last stage and its build products.
pub(crate) fn source_tags_stage_dir(repo_dir: &Path) -> Result<PathBuf> {
    use sha2::{Digest, Sha256};
    let canon = fs::canonicalize(repo_dir)
        .with_context(|| format!("canonicalizing repo {}", repo_dir.display()))?;
    let id = hex::encode(Sha256::digest(canon.as_os_str().as_encoded_bytes()));
    Ok(xcloom_core::cache_root::cache_root()
        .join("source-tags")
        .join(&id[..16]))
}

/// Re-stage one modified `.swift` file from the user's real repo into the `--source-tags` shadow
/// repo so `--live` hot-reload compiles the tagged copy without modifying user sources.
pub(crate) fn stage_single_swift_file_for_live(
    repo_root: &Path,
    staged_root: &Path,
    abs_swift_path: &Path,
) -> Result<PathBuf> {
    let repo_canon = fs::canonicalize(repo_root)
        .with_context(|| format!("canonicalizing repo {}", repo_root.display()))?;
    let file_canon = fs::canonicalize(abs_swift_path).with_context(|| {
        format!(
            "canonicalizing changed Swift file {}",
            abs_swift_path.display()
        )
    })?;
    let rel = file_canon.strip_prefix(&repo_canon).map_err(|_| {
        anyhow!(
            "changed Swift file {} is outside repo root {}",
            file_canon.display(),
            repo_canon.display()
        )
    })?;
    let staged_dst = staged_root.join(rel);
    let hint = rel_posix_string(rel);
    let _lock =
        crate::preview_live::artifacts::events::lock_exclusive(&staged_root.join(STAGE_LOCK))?;
    // Never write through a link: a file under a folder the stage links to the repository
    // (`Pods`, `.git`, or a folder that became a link) is compiled from the repository as is.
    let mut parent = staged_root.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    for c in &components[..components.len().saturating_sub(1)] {
        parent.push(c);
        match fs::symlink_metadata(&parent) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(m) if m.file_type().is_symlink() => return Ok(staged_dst),
            Ok(_) => bail!(
                "cannot stage {}: {} in the source-tags stage is not a folder",
                rel.display(),
                parent.display()
            ),
            Err(_) => break,
        }
    }
    clear_non_file_target(&staged_dst)?;
    // Read before staging, so the manifest records the source the staged copy was made from.
    let source_meta = fs::metadata(&file_canon).ok();
    let rewritten = stage_swift_with_dev_source_tags(
        &file_canon,
        &staged_dst,
        (!hint.is_empty()).then_some(hint.as_str()),
    )?;
    // Keep the manifest in step, so the next full stage neither rewrites this file needlessly
    // nor keeps it when the repository later puts back an older copy with an older mtime.
    if let Some(mut manifest) = read_stage_manifest(staged_root)
        && let Some(meta) = source_meta
    {
        manifest.files.insert(
            hint.clone(),
            StagedFile {
                len: meta.len(),
                mtime_ns: mtime_ns(&meta),
                tagged_sites: rewritten.tagged_sites.len(),
            },
        );
        write_stage_manifest(staged_root, &manifest)?;
    }
    Ok(staged_dst)
}

/// Extract the primary Mach-O `LC_UUID` from an `.app` bundle's main executable, preferring
/// `arm64`/`arm64e` slices when present.
pub(crate) fn extract_app_bundle_lc_uuid(app_dir: &Path) -> Option<String> {
    let exec = crate::preview_live::symbols::resolve_app_bundle_executable(app_dir).ok()?;
    let uuids = xcloom_core::macho::parse_macho_uuids(&exec).ok()?;
    let chosen = uuids
        .iter()
        .find(|u| u.arch == "arm64" || u.arch == "arm64e")
        .or_else(|| uuids.iter().next())?;
    normalize_lc_uuid(&chosen.uuid).ok()
}

/// Structured receipt emitted whenever `preview --live` rebuilds and repackages a fresh `.dev` OTA
/// via `POST /v1/preview/needs-full-ota` after a non-Swift, deleted-Swift, or structural change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FullOtaUpgradeReceipt {
    pub(crate) trigger_reason: String,
    pub(crate) bundle_id: String,
    pub(crate) install_url: String,
    pub(crate) manifest_url: String,
    pub(crate) itms_services_url: String,
    pub(crate) qr_utf8: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) qr_svg_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) qr_png_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_host_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_bundle_build_id: Option<String>,
    pub(crate) device_notified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) device_notify_error: Option<String>,
}

/// Parameters needed to rebuild the `.app` from source when a structural edit cannot be hot-patched.
#[derive(Debug, Clone)]
pub(crate) struct PreviewRebuildSpec {
    pub(crate) repo_dir: PathBuf,
    pub(crate) staged_source_tags_dir: Option<PathBuf>,
    pub(crate) scheme: Option<String>,
    pub(crate) team_id: String,
    pub(crate) adhoc_inspect: bool,
    pub(crate) quiet: bool,
}

/// Where a full `.dev` OTA upgrade is published.
#[derive(Debug, Clone)]
pub(crate) enum FullOtaTarget {
    /// The local preview hub's `POST /v1/preview/needs-full-ota` (Cloudflare tunnel mode).
    LocalHub {
        upgrade_url: String,
        upgrade_token: String,
    },
    /// Re-sign here and upload to the relay under a new OTA link (relay mode).
    Relay(std::sync::Arc<crate::preview_cli::RelayFullOta>),
}

/// How `PreviewHotTunnelBackend` publishes a full `.dev` OTA upgrade when an edit cannot be
/// hot-patched.
#[derive(Debug, Clone)]
pub(crate) struct LiveFullOtaUpgradeConfig {
    pub(crate) target: FullOtaTarget,
    pub(crate) registered_app_path: PathBuf,
    pub(crate) target_id: String,
    pub(crate) branch_id: Option<String>,
    pub(crate) rebuild_spec: Option<PreviewRebuildSpec>,
    /// Test-only escape hatch allowing repackaging an already-updated `registered_app_path`
    /// without invoking `run_local_pipeline`. Always `false` in production CLI paths.
    pub(crate) allow_repackage_without_rebuild: bool,
}

fn sync_rebuilt_app_bundle(src_app: &Path, dst_app: &Path) -> Result<()> {
    let src_canon = fs::canonicalize(src_app)
        .with_context(|| format!("canonicalizing rebuilt app {}", src_app.display()))?;
    if let Ok(dst_canon) = fs::canonicalize(dst_app)
        && src_canon == dst_canon
    {
        return Ok(());
    }
    let parent = dst_app
        .parent()
        .ok_or_else(|| anyhow!("registered app path {} has no parent", dst_app.display()))?;
    fs::create_dir_all(parent)?;
    let tmp_name = format!(
        ".xcloom-rebuilt-{}-{}",
        std::process::id(),
        dst_app
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("App.app")
    );
    let tmp_dir = parent.join(&tmp_name);
    if tmp_dir.exists() {
        fs::remove_dir_all(&tmp_dir)?;
    }
    copy_dir_recursive_plain(&src_canon, &tmp_dir)?;
    let backup = parent.join(format!("{tmp_name}.old"));
    if backup.exists() {
        let _ = fs::remove_dir_all(&backup);
    }
    if dst_app.exists() {
        fs::rename(dst_app, &backup)
            .with_context(|| format!("staging old bundle {}", dst_app.display()))?;
    }
    if let Err(err) = fs::rename(&tmp_dir, dst_app) {
        if backup.exists() {
            let _ = fs::rename(&backup, dst_app);
        }
        return Err(err).with_context(|| {
            format!(
                "replacing registered app bundle {} with rebuilt output",
                dst_app.display()
            )
        });
    }
    if backup.exists() {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

/// Call the local preview hub's `POST /v1/preview/needs-full-ota` endpoint with Bearer auth and
/// parse the rotated single-claim OTA manifest URL, install page URL, and QR artifacts.
pub(crate) async fn call_needs_full_ota_endpoint(
    upgrade_url: &str,
    upgrade_token: &str,
    target_id: Option<&str>,
    branch_id: Option<&str>,
    trigger_reason: &str,
) -> Result<FullOtaUpgradeReceipt> {
    let url = upgrade_url.trim();
    if !(url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://[::1]:")
        || url.starts_with("https://"))
    {
        bail!("invalid needs-full-ota endpoint URL '{url}'");
    }
    if upgrade_token.trim().is_empty() {
        bail!("needs-full-ota upgrade_token is empty");
    }
    let client = crate::ota_cli::no_redirect_http_client(FULL_OTA_ENDPOINT_TIMEOUT)
        .context("building HTTP client for /v1/preview/needs-full-ota")?;
    let mut payload = serde_json::Map::new();
    if let Some(tid) = target_id.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("target_id".to_string(), json!(tid));
    }
    if let Some(bid) = branch_id.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("branch_id".to_string(), json!(bid));
    }
    let resp = client
        .post(url)
        .timeout(FULL_OTA_ENDPOINT_TIMEOUT)
        .bearer_auth(upgrade_token.trim())
        .json(&Value::Object(payload))
        .send()
        .await
        .with_context(|| format!("calling {url}"))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .with_context(|| format!("reading response from {url}"))?;
    if bytes.len() > MAX_UPGRADE_RESPONSE_BYTES {
        bail!(
            "/v1/preview/needs-full-ota response exceeded {} bytes",
            MAX_UPGRADE_RESPONSE_BYTES
        );
    }
    let body: Value = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "parsing JSON response from {url} (HTTP {}): {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        )
    })?;
    if !status.is_success() || body["ok"] != json!(true) {
        let err_code = body["error"].as_str().unwrap_or("unknown_error");
        bail!(
            "/v1/preview/needs-full-ota failed (HTTP {}): {}",
            status.as_u16(),
            err_code
        );
    }
    let install_url = body["install_url"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("/v1/preview/needs-full-ota response missing install_url"))?
        .to_string();
    let manifest_url = body["manifest_url"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("/v1/preview/needs-full-ota response missing manifest_url"))?
        .to_string();
    let itms_services_url = body["itms_services_url"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("/v1/preview/needs-full-ota response missing itms_services_url"))?
        .to_string();
    let bundle_id = body["bundle_id"].as_str().unwrap_or("").to_string();
    let qr_utf8 = body["qr_utf8"].as_str().unwrap_or("").to_string();
    let qr_svg_path = body["qr_svg_path"].as_str().map(PathBuf::from);
    let qr_png_path = body["qr_png_path"].as_str().map(PathBuf::from);
    let target_host_uuid = body["target_host_uuid"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(String::from);
    let target_bundle_build_id = body["target_bundle_build_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(String::from);
    Ok(FullOtaUpgradeReceipt {
        trigger_reason: trigger_reason.to_string(),
        bundle_id,
        install_url,
        manifest_url,
        itms_services_url,
        qr_utf8,
        qr_svg_path,
        qr_png_path,
        target_host_uuid,
        target_bundle_build_id,
        device_notified: false,
        device_notify_error: None,
    })
}

/// The stage a full `.dev` upgrade failed at, attached to its error as context.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FullOtaStage(pub(crate) OtaFailPhase);

impl std::fmt::Display for FullOtaStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            OtaFailPhase::Build => f.write_str("rebuilding the .dev app"),
            OtaFailPhase::Publish => f.write_str("publishing the rebuilt .dev app"),
            OtaFailPhase::Notify => f.write_str("prompting the device to install"),
            OtaFailPhase::InstallTimeout => f.write_str("waiting for the install"),
        }
    }
}

/// The stage a [`rebuild_and_trigger_full_ota`] error happened in.
pub(crate) fn failed_phase(err: &anyhow::Error) -> OtaFailPhase {
    err.downcast_ref::<FullOtaStage>()
        .map_or(OtaFailPhase::Build, |s| s.0)
}

/// Rebuild the iOS `.app` from source (if configured), refresh the registered target bundle, and
/// re-sign and publish it: through the local hub's `POST /v1/preview/needs-full-ota` (a fresh
/// single-claim OTA slot), or straight to the relay under a new OTA link. Errors carry a
/// [`FullOtaStage`].
pub(crate) async fn rebuild_and_trigger_full_ota(
    cfg: &LiveFullOtaUpgradeConfig,
    trigger_reason: &str,
) -> Result<FullOtaUpgradeReceipt> {
    rebuild_for_full_ota(cfg, trigger_reason)
        .await
        .context(FullOtaStage(OtaFailPhase::Build))?;
    publish_full_ota(cfg, trigger_reason)
        .await
        .context(FullOtaStage(OtaFailPhase::Publish))
}

async fn rebuild_for_full_ota(cfg: &LiveFullOtaUpgradeConfig, trigger_reason: &str) -> Result<()> {
    if let Some(ref spec) = cfg.rebuild_spec {
        let build_repo = if let Some(ref staged_dir) = spec.staged_source_tags_dir {
            let staged = stage_repo_with_dev_source_tags(&spec.repo_dir, staged_dir)
                .context("re-staging --source-tags repository before full OTA rebuild")?;
            staged.staged_repo_dir
        } else {
            spec.repo_dir.clone()
        };
        let extra_xcode_args = vec![
            "OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic -Xfrontend -enable-private-imports".to_string(),
            "OTHER_LDFLAGS=$(inherited) -Wl,-interposable".to_string(),
        ];
        let built = run_local_pipeline(LocalBuildOptions {
            repo_dir: build_repo,
            mode: "build".to_string(),
            scheme: spec.scheme.clone().unwrap_or_default(),
            platform: "ios".to_string(),
            team_id: spec.team_id.clone(),
            engine: LocalBuildEngine::Auto,
            adhoc_inspect: spec.adhoc_inspect,
            quiet: spec.quiet,
            extra_xcode_args,
            ..Default::default()
        })
        .await
        .context("rebuilding iOS .app for full .dev OTA upgrade")?;
        let rebuilt_app = built["app_path"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("full OTA rebuild succeeded without returning an app_path"))?;
        sync_rebuilt_app_bundle(&rebuilt_app, &cfg.registered_app_path)?;
    } else if !cfg.allow_repackage_without_rebuild {
        bail!(
            "live preview was started from a prebuilt --target; cannot rebuild from source automatically ({trigger_reason}); rerun `xcloom preview --live --repo <path>` without `--target`"
        );
    }
    Ok(())
}

async fn publish_full_ota(
    cfg: &LiveFullOtaUpgradeConfig,
    trigger_reason: &str,
) -> Result<FullOtaUpgradeReceipt> {
    let mut receipt = match &cfg.target {
        FullOtaTarget::LocalHub {
            upgrade_url,
            upgrade_token,
        } => {
            call_needs_full_ota_endpoint(
                upgrade_url,
                upgrade_token,
                Some(&cfg.target_id),
                cfg.branch_id.as_deref(),
                trigger_reason,
            )
            .await?
        }
        FullOtaTarget::Relay(relay) => {
            crate::preview_cli::republish_full_ota_to_relay(
                relay.clone(),
                Some(cfg.target_id.clone()),
                cfg.branch_id.clone(),
                trigger_reason,
            )
            .await?
        }
    };
    if receipt.target_host_uuid.is_none() {
        receipt.target_host_uuid = extract_app_bundle_lc_uuid(&cfg.registered_app_path);
    }
    Ok(receipt)
}

/// If a physical iPhone is already paired and approved on the tunnel, send an encrypted
/// `switch_branch` (`gear: incremental_ota`) control payload carrying the fresh OTA manifest URL
/// and rebuilt binary `LC_UUID` so the app opens `itms-services://` immediately.
pub(crate) async fn notify_paired_device_full_ota(
    tunnel_client: &mut EdgeTunnelHostClient,
    gate: &mut LiveDeviceGate,
    receipt: &mut FullOtaUpgradeReceipt,
    ack_timeout: Duration,
) {
    if !tunnel_client.is_paired() {
        return;
    }
    let Some(ref target_uuid) = receipt.target_host_uuid else {
        receipt.device_notify_error = Some(
            "repackaged binary has no Mach-O LC_UUID; scan the new QR or open install_url on the device"
                .to_string(),
        );
        return;
    };
    let res: Result<()> = async {
        let device_pub = tunnel_client
            .device_pubkey_x963_b64()
            .map(str::to_string)
            .context("paired tunnel missing device key")?;
        crate::tunnel_cli::approve_room_device(
            &gate.state_paths,
            &gate.room_id,
            &device_pub,
            gate.accept_device.as_deref(),
            &crate::tunnel_cli::pairing::tty_confirm_device,
        )
        .await?;
        let rotated_to = crate::tunnel_cli::rotation::rotate_room_if_due(
            &gate.state_paths,
            &gate.room_id,
            tunnel_client,
        )
        .await?
        .map(|r| r.pair_payload.room_id);
        if let Some(new_rid) = rotated_to {
            if let Some(ref tracker) = gate.active_room_id
                && let Ok(mut g) = tracker.lock()
            {
                *g = new_rid.clone();
            }
            gate.room_id = new_rid;
        }
        let active_room_id = gate.room_id.clone();
        let generation = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
            &gate.state_paths.rooms_dir,
            &gate.state_paths.active_file,
            &active_room_id,
            tunnel_client,
            true,
        )
        .await?
        .ok_or_else(|| anyhow!("no generation reserved for room {active_room_id}"))?;
        if let Some(sess) = tunnel_client.session_mut() {
            sess.set_tx_payload_generation(Some(generation));
        }
        let cmd = build_switch_branch_command(&SwitchBranchSpec {
            branch_id: format!("preview-ota-{generation}"),
            gear: SwitchGear::IncrementalOta {
                reasons: vec![receipt.trigger_reason.clone()],
                changed_types: Vec::new(),
            },
            generation: Some(generation),
            dylib: None,
            api_base_url: None,
            api_rewrite_hosts: Vec::new(),
            ota_manifest_url: Some(receipt.manifest_url.clone()),
            agent_session_id: None,
            target_host_uuid: Some(target_uuid.clone()),
        })?;
        let payload_bytes = serde_json::to_vec(&cmd)?;
        // Disable built-in ack waiting during push_payload_bytes: Swift's `incremental_ota` handler
        // replies with `{"ok": false, "kind": "branch_needs_full_ota", "needs_full_ota": true}`,
        // which `wait_for_device_ack` would reject on `!ack.ok` (and would otherwise double-wait).
        let prev_ack_timeout = tunnel_client.ack_timeout();
        tunnel_client.set_ack_timeout(None);
        let push_res = tunnel_client
            .push_payload_bytes(TunnelPayloadKind::ControlJson, &payload_bytes)
            .await;
        tunnel_client.set_ack_timeout(prev_ack_timeout);
        let metrics = push_res?;
        let _ = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
            &gate.state_paths.rooms_dir,
            &gate.state_paths.active_file,
            &active_room_id,
            tunnel_client,
            false,
        )
        .await;
        let ((_env_seq, bytes), _routed) =
            crate::preview_live::artifacts::wait_for_shared_inbox_ack_payload(
                &gate.state_paths,
                &active_room_id,
                tunnel_client,
                metrics.seq,
                ack_timeout,
                None,
            )
            .await
            .with_context(|| {
                format!(
                    "waiting for device full-OTA handoff receipt for seq {}",
                    metrics.seq
                )
            })?;
        match find_switch_branch_ack(&bytes, metrics.seq) {
            Some(ack) => {
                if ack.needs_full_ota || ack.kind == ACK_KIND_BRANCH_NEEDS_FULL_OTA || ack.ok {
                    Ok(())
                } else {
                    Err(anyhow!(
                        "device rejected full-OTA handoff (kind='{}'): {}",
                        ack.kind,
                        ack.error.as_deref().unwrap_or("unknown error")
                    ))
                }
            }
            None => Err(anyhow!(
                "device replied to full-OTA handoff seq {} with unrecognized receipt",
                metrics.seq
            )),
        }
    }
    .await;

    match res {
        Ok(()) => receipt.device_notified = true,
        Err(err) => receipt.device_notify_error = Some(format!("{err:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_repo_with_dev_source_tags_tags_swiftui_views_without_touching_source_repo() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let app_dir = repo.join("App");
        let pods_dir = repo.join("Pods");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&pods_dir).unwrap();

        let original_swift = "import SwiftUI\n\nstruct CheckoutView: View {\n    var body: some View {\n        Text(\"Pay\")\n    }\n}\n";
        let swift_file = app_dir.join("CheckoutView.swift");
        fs::write(&swift_file, original_swift).unwrap();
        fs::write(app_dir.join("Info.plist"), "<plist/>").unwrap();
        fs::write(pods_dir.join("Pod.swift"), "struct Pod {}\n").unwrap();

        let stage_dir = td.path().join("staged");
        let staged = stage_repo_with_dev_source_tags(&repo, &stage_dir).unwrap();
        assert_eq!(staged.swift_files_scanned, 1);
        assert_eq!(staged.swift_files_tagged, 1);
        assert_eq!(staged.tagged_sites, 1);

        // User's original repository must remain byte-for-byte untouched.
        assert_eq!(fs::read_to_string(&swift_file).unwrap(), original_swift);

        // Staged Swift file must have XCLoomSourceTag referencing repo-relative path + AnyView.
        let staged_swift =
            fs::read_to_string(staged.staged_repo_dir.join("App/CheckoutView.swift")).unwrap();
        assert!(staged_swift.contains("var body: AnyView"));
        assert!(staged_swift.contains("XCLoomSourceTag.attach("));
        assert!(staged_swift.contains("file: \"App/CheckoutView.swift\""));
        assert!(staged_swift.contains("view: \"CheckoutView\""));
        assert!(staged.staged_repo_dir.join("App/Info.plist").is_file());

        // Incremental single-file re-stage for `--live` hot-reload preserves the exact same hint.
        let updated = "import SwiftUI\n\nstruct CheckoutView: View {\n    var body: some View {\n        Text(\"Pay Now\")\n    }\n}\n";
        fs::write(&swift_file, updated).unwrap();
        let restaged_path =
            stage_single_swift_file_for_live(&repo, &staged.staged_repo_dir, &swift_file).unwrap();
        let restaged_src = fs::read_to_string(&restaged_path).unwrap();
        assert!(restaged_src.contains("Text(\"Pay Now\")"));
        assert!(restaged_src.contains("file: \"App/CheckoutView.swift\""));
        assert_eq!(fs::read_to_string(&swift_file).unwrap(), updated);
    }

    /// A second stage of an unchanged repo writes nothing (so build products of the stage stay
    /// valid); an edit restages that file only; a deleted file leaves the stage; `.git` is a link
    /// to the repository; a different tagger format restages everything.
    #[test]
    fn source_tags_stage_is_incremental_and_links_git() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(repo.join("App")).unwrap();
        fs::create_dir_all(repo.join(".git/refs")).unwrap();
        fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let view = "import SwiftUI\nstruct A: View { var body: some View { Text(\"a\") } }\n";
        fs::write(repo.join("App/A.swift"), view).unwrap();
        fs::write(repo.join("App/Model.swift"), "struct M {}\n").unwrap();
        fs::write(repo.join("App/Info.plist"), "<plist/>").unwrap();
        let stage = td.path().join("stage");

        let first = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        assert_eq!(first.files_restaged, 3);
        assert_eq!(
            (first.swift_files_scanned, first.swift_files_tagged),
            (2, 1)
        );
        let root = first.staged_repo_dir.clone();
        assert_eq!(
            fs::read_link(root.join(".git")).unwrap(),
            fs::canonicalize(&repo).unwrap().join(".git")
        );
        assert_eq!(
            fs::read_to_string(root.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        let staged_a = root.join("App/A.swift");
        let a_mtime = fs::metadata(&staged_a).unwrap().modified().unwrap();

        let again = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        assert_eq!(
            again.files_restaged, 0,
            "an unchanged repo restages nothing"
        );
        assert_eq!(
            (again.swift_files_tagged, again.tagged_sites),
            (1, 1),
            "counts are kept"
        );
        assert_eq!(
            fs::metadata(&staged_a).unwrap().modified().unwrap(),
            a_mtime
        );

        // One edit (size changes): one file restaged.
        fs::write(repo.join("App/Model.swift"), "struct M { let x = 1 }\n").unwrap();
        let edited = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        assert_eq!(edited.files_restaged, 1);
        assert_eq!(
            fs::read_to_string(root.join("App/Model.swift")).unwrap(),
            "struct M { let x = 1 }\n"
        );

        // A deleted file leaves the stage.
        fs::remove_file(repo.join("App/Info.plist")).unwrap();
        stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        assert!(!root.join("App/Info.plist").exists());

        // Another tagger format restages every file.
        let manifest = root.join(STAGE_MANIFEST);
        let mut m: StageManifest = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
        m.format = "older".into();
        fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
        assert_eq!(
            stage_repo_with_dev_source_tags(&repo, &stage)
                .unwrap()
                .files_restaged,
            2
        );
        // The repository itself is never written.
        assert_eq!(fs::read_to_string(repo.join("App/A.swift")).unwrap(), view);
    }

    /// A file that became a folder: the new folder survives the cleanup of the old file.
    #[test]
    fn a_file_turned_folder_keeps_its_new_stage() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("Views"), "was a file\n").unwrap();
        let stage = td.path().join("stage");
        stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        fs::remove_file(repo.join("Views")).unwrap();
        fs::create_dir_all(repo.join("Views")).unwrap();
        fs::write(repo.join("Views/A.swift"), "struct A {}\n").unwrap();
        let s = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        assert_eq!(
            fs::read_to_string(s.staged_repo_dir.join("Views/A.swift")).unwrap(),
            "struct A {}\n"
        );
    }

    /// A folder that became a link into the repository: cleaning up its old files never follows
    /// the new link, so the user's files stay.
    #[cfg(unix)]
    #[test]
    fn a_folder_turned_link_never_deletes_through_the_link() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(repo.join("Shared")).unwrap();
        fs::write(repo.join("Shared/Keep.swift"), "struct Keep {}\n").unwrap();
        let stage = td.path().join("stage");
        stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        // `Shared` becomes a link to a folder that holds a file of the same name.
        let real = td.path().join("elsewhere");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("Keep.swift"), "user's own\n").unwrap();
        fs::remove_dir_all(repo.join("Shared")).unwrap();
        std::os::unix::fs::symlink(&real, repo.join("Shared")).unwrap();
        let s = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        assert_eq!(
            fs::read_to_string(real.join("Keep.swift")).unwrap(),
            "user's own\n"
        );
        assert!(fs::symlink_metadata(s.staged_repo_dir.join("Shared"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// A file that became a link keeps the link the new stage installed.
    #[cfg(unix)]
    #[test]
    fn a_file_turned_link_keeps_its_new_stage() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(repo.join("Res")).unwrap();
        fs::write(repo.join("Res/data.json"), "{}\n").unwrap();
        let stage = td.path().join("stage");
        stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        let real = td.path().join("shared.json");
        fs::write(&real, "[1]\n").unwrap();
        fs::remove_file(repo.join("Res/data.json")).unwrap();
        std::os::unix::fs::symlink(&real, repo.join("Res/data.json")).unwrap();
        let s = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        let staged = s.staged_repo_dir.join("Res/data.json");
        assert!(
            fs::symlink_metadata(&staged)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link the new stage installed is kept"
        );
        assert_eq!(fs::read_to_string(&staged).unwrap(), "[1]\n");
        assert_eq!(fs::read_to_string(&real).unwrap(), "[1]\n");
    }

    /// A link where a Swift file is staged is replaced, never written through; a link above a
    /// file re-staged during `--live` leaves the target untouched.
    #[cfg(unix)]
    #[test]
    fn swift_staging_never_writes_through_a_link() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(repo.join("App")).unwrap();
        let src = "import SwiftUI\nstruct V: View { var body: some View { Text(\"v\") } }\n";
        fs::write(repo.join("App/V.swift"), src).unwrap();
        let stage = td.path().join("stage");
        let s = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        let outside = td.path().join("outside.swift");
        fs::write(&outside, "outside\n").unwrap();
        let staged = s.staged_repo_dir.join("App/V.swift");
        fs::remove_file(&staged).unwrap();
        std::os::unix::fs::symlink(&outside, &staged).unwrap();
        // A link in place of the staged file: the live re-stage replaces it.
        stage_single_swift_file_for_live(&repo, &s.staged_repo_dir, &repo.join("App/V.swift"))
            .unwrap();
        assert_eq!(fs::read_to_string(&outside).unwrap(), "outside\n");
        assert!(fs::read_to_string(&staged)
            .unwrap()
            .contains("XCLoomSourceTag"));
        // A folder in place of the staged file: replaced too (no EISDIR).
        fs::remove_file(&staged).unwrap();
        fs::create_dir_all(staged.join("junk")).unwrap();
        stage_single_swift_file_for_live(&repo, &s.staged_repo_dir, &repo.join("App/V.swift"))
            .unwrap();
        assert!(fs::symlink_metadata(&staged).unwrap().file_type().is_file());

        // A file under a linked folder (`Pods`) is compiled from the repository as it is.
        fs::create_dir_all(repo.join("Pods/Lib")).unwrap();
        fs::write(repo.join("Pods/Lib/P.swift"), src).unwrap();
        stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        let out = stage_single_swift_file_for_live(
            &repo,
            &s.staged_repo_dir,
            &repo.join("Pods/Lib/P.swift"),
        )
        .unwrap();
        assert_eq!(out, s.staged_repo_dir.join("Pods/Lib/P.swift"));
        assert_eq!(
            fs::read_to_string(repo.join("Pods/Lib/P.swift")).unwrap(),
            src
        );
    }

    /// The live re-stage records the file in the manifest; a stage of another format (or without
    /// a manifest) is emptied first, so files of an older stage do not linger.
    #[test]
    fn manifest_follows_live_restages_and_old_formats_leave_no_orphans() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(repo.join("App")).unwrap();
        fs::write(repo.join("App/A.swift"), "struct A {}\n").unwrap();
        let stage = td.path().join("stage");
        let s = stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        fs::write(repo.join("App/A.swift"), "struct A { let x = 1 }\n").unwrap();
        stage_single_swift_file_for_live(&repo, &s.staged_repo_dir, &repo.join("App/A.swift"))
            .unwrap();
        assert_eq!(
            stage_repo_with_dev_source_tags(&repo, &stage)
                .unwrap()
                .files_restaged,
            0,
            "the live re-stage already recorded the edit"
        );

        fs::write(s.staged_repo_dir.join("App/Orphan.swift"), "old\n").unwrap();
        fs::remove_file(s.staged_repo_dir.join(STAGE_MANIFEST)).unwrap();
        stage_repo_with_dev_source_tags(&repo, &stage).unwrap();
        assert!(!s.staged_repo_dir.join("App/Orphan.swift").exists());
        assert!(s.staged_repo_dir.join("App/A.swift").is_file());
    }

    /// Two stages of one repository at once (a run and a full OTA rebuild) take turns.
    #[test]
    fn concurrent_stages_take_turns() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(repo.join("App")).unwrap();
        for i in 0..20 {
            fs::write(
                repo.join(format!("App/F{i}.swift")),
                format!("struct F{i} {{}}\n"),
            )
            .unwrap();
        }
        let stage = td.path().join("stage");
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let (repo, stage) = (repo.clone(), stage.clone());
                std::thread::spawn(move || stage_repo_with_dev_source_tags(&repo, &stage))
            })
            .collect();
        for w in workers {
            assert_eq!(w.join().unwrap().unwrap().swift_files_scanned, 20);
        }
        let m = read_stage_manifest(&fs::canonicalize(&stage).unwrap()).unwrap();
        assert_eq!(m.files.len(), 20);
    }

    #[test]
    fn source_tags_stage_dir_is_stable_per_repo() {
        let td = tempfile::tempdir().unwrap();
        let (a, b) = (td.path().join("a"), td.path().join("b"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let sa = source_tags_stage_dir(&a).unwrap();
        assert_eq!(sa, source_tags_stage_dir(&a.join(".")).unwrap());
        assert_ne!(sa, source_tags_stage_dir(&b).unwrap());
        assert!(sa.parent().unwrap().ends_with("source-tags"));
        assert_eq!(sa.file_name().unwrap().len(), 16);
    }

    #[test]
    fn stage_repo_with_dev_source_tags_refuses_in_place_staging() {
        let td = tempfile::tempdir().unwrap();
        let err = stage_repo_with_dev_source_tags(td.path(), td.path()).unwrap_err();
        assert!(format!("{err:#}").contains("refusing to stage --source-tags in place"));
    }
}
