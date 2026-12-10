//! Offline HTML trace viewer, declarative E2E replay exporter, and SHA-256-verified repro pack
//! builder/verifier for `xcloom ux report` and `xcloom ux verify-pack` (Automatic UX Testing System Pass 3).

use crate::e2e::{
    parse_e2e_flow_yaml, E2eAssertStep, E2eFlowSpec, E2eLaunchStep, E2eStep, E2eTapStep,
};
use crate::ux_explore::audit::{
    UxExploreEdge, UxExploreGraph, UxFinding, UxReplayStep, UxStateNode,
};
use anyhow::{bail, Context, Result};
use base64::Engine as _;
use flate2::{Compression, GzBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

/// Schema version for `UxReportResult`, `UxReproPackManifest`, and `UxVerifyPackResult`.
pub const UX_REPORT_SCHEMA_VERSION: u32 = 1;

/// Repro pack format identifier written inside `manifest.json`.
pub const UX_REPRO_PACK_FORMAT: &str = "xcloom-ux-repro-v1";

/// Maximum accepted single PNG asset size (64 MiB).
const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum cumulative PNG bytes read across a single report run (256 MiB).
const MAX_TOTAL_ASSETS_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum compressed `.tar.gz` / `.tgz` repro pack size accepted by `verify_ux_repro_pack` (128 MiB).
pub const MAX_REPRO_PACK_COMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum cumulative decompressed bytes accepted by `verify_ux_repro_pack` (512 MiB).
pub const MAX_REPRO_PACK_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum archive entry count accepted by `verify_ux_repro_pack`.
const MAX_REPRO_PACK_ENTRIES: usize = 4096;

/// Standard 8-byte PNG signature.
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Standard 2-byte gzip magic header.
const GZIP_MAGIC: &[u8; 2] = &[0x1f, 0x8b];

/// Configuration for `xcloom ux report`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxReportOptions {
    /// Path to `ux-graph.json` or a directory containing `ux-graph.json`.
    pub graph_path: PathBuf,
    /// Output directory where `index.html`, `repro-flows/*.yaml`, and (when not inlined) `assets/` are written.
    pub out_dir: PathBuf,
    /// Embed referenced PNG screenshots as `data:image/png;base64,...` URIs directly inside `index.html`.
    pub inline_images: bool,
    /// Optional destination path (`.tar.gz` or `.tgz`) for an unencrypted deterministic SHA-256-verified repro pack.
    pub repro_pack: Option<PathBuf>,
}

/// One SHA-256-verified archive entry recorded inside `manifest.json` of a UX repro pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxReproPackEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Integrity manifest written as `manifest.json` inside a UX repro pack archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxReproPackManifest {
    pub schema_version: u32,
    pub format: String,
    pub bundle_id: String,
    pub device_name: String,
    pub verdict: String,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub findings_count: usize,
    pub replay_flows_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_assets: Vec<String>,
    pub files: Vec<UxReproPackEntry>,
}

/// Structured result emitted by `xcloom ux report` (CLI `--json` and MCP `xcloom_ux` `action: "report"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxReportResult {
    pub schema_version: u32,
    pub ok: bool,
    /// Mirrored directly from the source `ux-graph.json` (`"pass"`, `"fail"`, or `"unverified"`).
    pub verdict: String,
    pub bundle_id: String,
    pub device_name: String,
    pub graph_path: PathBuf,
    pub out_dir: PathBuf,
    pub html_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_pack_path: Option<PathBuf>,
    pub inline_images: bool,
    pub replay_flows_written: Vec<PathBuf>,
    pub nodes_rendered: usize,
    pub edges_rendered: usize,
    pub findings_count: usize,
    pub missing_assets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Structured result emitted by `xcloom ux verify-pack` (CLI `--json` and MCP `xcloom_ux` `action: "verify_pack"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxVerifyPackResult {
    pub schema_version: u32,
    pub ok: bool,
    pub valid: bool,
    pub pack_path: PathBuf,
    pub format: String,
    pub bundle_id: String,
    pub device_name: String,
    pub verdict: String,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub findings_count: usize,
    pub replay_flows_count: usize,
    pub files_verified: usize,
    pub missing_assets: Vec<String>,
    pub manifest: UxReproPackManifest,
}

#[derive(Debug, Serialize)]
struct ViewerPayload {
    graph: UxExploreGraph,
    /// Map from normalized relative screenshot path (e.g. `"nodes/n0.png"`) to `"assets/..."` or `"data:image/png;base64,..."`.
    assets: BTreeMap<String, String>,
    missing_assets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    /// Map from target key (`"edge:<id>"` or `"node:<id>"`) to `{ filename, yaml }`.
    replay_flows: BTreeMap<String, ViewerReplayFlow>,
    inline_images: bool,
}

#[derive(Debug, Serialize)]
struct ViewerReplayFlow {
    filename: String,
    yaml: String,
}

#[derive(Debug)]
struct EmittedReplayFlow {
    target_key: String,
    filename: String,
    rel_path: String,
    yaml: String,
}

/// On macOS, `/tmp` (-> `private/tmp`) and `/var` (-> `private/var`) are standard root-level
/// system symlinks used by `TMPDIR` and `tempfile::tempdir()`. Permit ONLY those exact root
/// aliases while rejecting every other symlinked path component.
fn is_allowed_macos_system_root_symlink(prefix: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if prefix == Path::new("/tmp") {
            return fs::canonicalize(prefix)
                .map(|c| c == Path::new("/private/tmp"))
                .unwrap_or(false);
        }
        if prefix == Path::new("/var") {
            return fs::canonicalize(prefix)
                .map(|c| c == Path::new("/private/var"))
                .unwrap_or(false);
        }
    }
    let _ = prefix;
    false
}

/// Walk every existing prefix component of `path` and reject any symlinked intermediate or leaf
/// component (except macOS `/tmp` and `/var` root aliases).
pub(crate) fn reject_symlink_components(path: &Path, label: &str) -> Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                bail!(
                    "{label} '{}' must not contain '..' path traversal components",
                    path.display()
                );
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink()
                            && !is_allowed_macos_system_root_symlink(&cur)
                        {
                            bail!(
                                "refusing symlinked path component '{}' in {label} '{}'",
                                cur.display(),
                                path.display()
                            );
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => break,
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!(
                                "inspecting component '{}' of {label} '{}'",
                                cur.display(),
                                path.display()
                            )
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Resolve a path against the current working directory by canonicalizing its deepest existing
/// ancestor and appending any non-existent trailing components.
fn resolve_canonical_prefix_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("reading current working directory")?
            .join(path)
    };
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = abs.as_path();
    loop {
        if probe.exists() {
            let mut base = fs::canonicalize(probe)
                .with_context(|| format!("canonicalizing {}", probe.display()))?;
            for seg in missing_tail.into_iter().rev() {
                base.push(seg);
            }
            return Ok(base);
        }
        let Some(name) = probe.file_name() else {
            return Ok(abs);
        };
        missing_tail.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            return Ok(abs);
        };
        if parent.as_os_str().is_empty() {
            return Ok(abs);
        }
        probe = parent;
    }
}

/// Reject empty paths, NUL bytes, `..` traversal components, symlinked components,
/// filesystem root `/`, and bare `$HOME` (even via `.` when `cwd == $HOME`).
pub fn validate_ux_report_output_path(path: &Path, label: &str) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        bail!("{label} must not be empty");
    }
    if raw.contains('\0') {
        bail!("{label} must not contain NUL bytes");
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "{label} '{}' must not contain '..' path traversal components",
                path.display()
            );
        }
    }
    if path == Path::new("/") {
        bail!("{label} must not be filesystem root '/'");
    }
    reject_symlink_components(path, label)?;

    let resolved = resolve_canonical_prefix_path(path)?;
    if resolved == Path::new("/") {
        bail!("{label} must not resolve to filesystem root '/'");
    }
    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(&home);
        if path == home_path {
            bail!(
                "{label} must be a dedicated path, not HOME ({})",
                home_path.display()
            );
        }
        if let Ok(canon_home) = fs::canonicalize(&home_path)
            && resolved == canon_home
        {
            bail!(
                "{label} '{}' resolves to HOME ({}); use a dedicated subdirectory or file",
                path.display(),
                canon_home.display()
            );
        }
    }
    Ok(())
}

/// Validate a `--repro-pack` destination path: must satisfy [`validate_ux_report_output_path`],
/// end with `.tar.gz` or `.tgz` (reserving `.xclr` strictly for encrypted `xcloom repro` capsules),
/// and never target a non-archive file.
pub fn validate_ux_repro_pack_path(path: &Path) -> Result<()> {
    validate_ux_report_output_path(path, "repro_pack")?;
    let file_name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        anyhow::anyhow!("repro_pack '{}' must have a valid filename", path.display())
    })?;
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".xclr") {
        bail!(
            "repro_pack '{}' must end with .tar.gz or .tgz (.xclr is reserved for encrypted `xcloom repro` capsules)",
            path.display()
        );
    }
    let valid_ext = (lower.ends_with(".tar.gz") && lower.len() > ".tar.gz".len())
        || (lower.ends_with(".tgz") && lower.len() > ".tgz".len());
    if !valid_ext {
        bail!(
            "repro_pack '{}' must end with .tar.gz or .tgz (for example `./ux-report/run.uxpack.tar.gz`)",
            path.display()
        );
    }
    Ok(())
}

fn resolve_graph_file(input: &Path) -> Result<(PathBuf, PathBuf)> {
    let raw = input.to_string_lossy();
    if raw.trim().is_empty() {
        bail!("graph_path must not be empty");
    }
    if raw.contains('\0') {
        bail!("graph_path must not contain NUL bytes");
    }
    reject_symlink_components(input, "graph_path")?;
    let meta = fs::symlink_metadata(input)
        .with_context(|| format!("inspecting graph path {}", input.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked graph_path '{}' (pass the real ux-graph.json or directory path)",
            input.display()
        );
    }
    let graph_file = if meta.is_dir() {
        let candidate = input.join("ux-graph.json");
        let fmeta = fs::symlink_metadata(&candidate).with_context(|| {
            format!(
                "ux-graph.json not found inside directory {}",
                input.display()
            )
        })?;
        if fmeta.file_type().is_symlink() {
            bail!("refusing symlinked graph file '{}'", candidate.display());
        }
        if !fmeta.is_file() {
            bail!("'{}' is not a regular file", candidate.display());
        }
        candidate
    } else if meta.is_file() {
        input.to_path_buf()
    } else {
        bail!(
            "graph_path '{}' must be a regular file or directory containing ux-graph.json",
            input.display()
        );
    };

    let parent = graph_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_dir = fs::canonicalize(parent)
        .with_context(|| format!("canonicalizing graph directory {}", parent.display()))?;
    let canon_file = fs::canonicalize(&graph_file)
        .with_context(|| format!("canonicalizing graph file {}", graph_file.display()))?;
    if !canon_file.starts_with(&canon_dir) {
        bail!(
            "graph file '{}' resolves outside its directory '{}'",
            graph_file.display(),
            canon_dir.display()
        );
    }
    Ok((canon_file, canon_dir))
}

/// Strictly validate a relative asset path from `ux-graph.json`. Rejects absolute paths,
/// Windows drive prefixes, NUL bytes, and `..` traversal components.
fn normalize_relative_asset_path(raw: &str) -> Result<Option<(String, Vec<String>)>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('\0') {
        bail!("refusing screenshot path containing NUL byte");
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        bail!(
            "refusing absolute screenshot path '{}': paths must stay relative to the graph directory",
            raw
        );
    }
    let mut segments: Vec<String> = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s.contains('\\') || s.contains(':') {
                    bail!(
                        "refusing unsafe screenshot path segment '{}' in '{}'",
                        s,
                        raw
                    );
                }
                segments.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "refusing unsafe screenshot path '{}': path traversal outside graph directory is forbidden",
                    raw
                );
            }
        }
    }
    if segments.is_empty() {
        bail!("refusing empty normalized screenshot path '{}'", raw);
    }
    let norm = segments.join("/");
    Ok(Some((norm, segments)))
}

/// Read a PNG asset confined strictly inside `canon_graph_dir`, rejecting any symlink segment,
/// enforcing per-file and cumulative size caps via `Read::take`, and verifying the 8-byte PNG signature.
/// Returns `Ok(None)` if the file genuinely does not exist on disk (so caller records it in `missing_assets`).
fn read_confined_graph_asset(
    canon_graph_dir: &Path,
    raw_rel: &str,
    segments: &[String],
    remaining_total_budget: u64,
) -> Result<Option<Vec<u8>>> {
    let mut cur = canon_graph_dir.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "inspecting screenshot asset '{}' at {}",
                        raw_rel,
                        cur.display()
                    )
                });
            }
        };
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlinked screenshot asset '{}' (symlink at '{}')",
                raw_rel,
                cur.display()
            );
        }
        let is_last = idx + 1 == segments.len();
        if is_last {
            if !meta.is_file() {
                bail!("screenshot asset '{}' is not a regular file", raw_rel);
            }
        } else if !meta.is_dir() {
            bail!(
                "screenshot asset '{}' traverses non-directory component '{}'",
                raw_rel,
                seg
            );
        }
    }

    let canon_asset = fs::canonicalize(&cur)
        .with_context(|| format!("canonicalizing screenshot asset '{}'", raw_rel))?;
    if !canon_asset.starts_with(canon_graph_dir) {
        bail!(
            "refusing screenshot asset '{}': resolved path escapes graph directory",
            raw_rel
        );
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = open_opts
        .open(&canon_asset)
        .with_context(|| format!("opening screenshot asset '{}'", raw_rel))?;
    let fmeta = file
        .metadata()
        .with_context(|| format!("stat screenshot asset '{}'", raw_rel))?;
    if !fmeta.is_file() {
        bail!("screenshot asset '{}' is not a regular file", raw_rel);
    }
    let cap = MAX_ASSET_BYTES.min(remaining_total_budget);
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading screenshot asset '{}'", raw_rel))?;
    if bytes.len() as u64 > MAX_ASSET_BYTES {
        bail!(
            "screenshot asset '{}' exceeds {} byte per-asset safety cap",
            raw_rel,
            MAX_ASSET_BYTES
        );
    }
    if bytes.len() as u64 > remaining_total_budget {
        bail!(
            "screenshot asset '{}' exceeds {} byte cumulative asset safety cap",
            raw_rel,
            MAX_TOTAL_ASSETS_BYTES
        );
    }
    if bytes.len() < PNG_MAGIC.len() || &bytes[..PNG_MAGIC.len()] != PNG_MAGIC {
        bail!(
            "screenshot asset '{}' is not a valid PNG file (missing PNG signature)",
            raw_rel
        );
    }
    Ok(Some(bytes))
}

pub(crate) fn prepare_confined_out_dir(out_dir: &Path) -> Result<PathBuf> {
    validate_ux_report_output_path(out_dir, "out_dir")?;
    match fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlinked out_dir '{}'", out_dir.display());
            }
            if !meta.is_dir() {
                bail!(
                    "out_dir '{}' exists and is not a directory",
                    out_dir.display()
                );
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(out_dir)
                .with_context(|| format!("creating out_dir {}", out_dir.display()))?;
        }
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting out_dir {}", out_dir.display()));
        }
    }
    fs::canonicalize(out_dir)
        .with_context(|| format!("canonicalizing out_dir {}", out_dir.display()))
}

fn clean_stale_replay_flows(canon_out_dir: &Path) -> Result<()> {
    let dir = canon_out_dir.join("repro-flows");
    let meta = match fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", dir.display())),
    };
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked directory '{}'", dir.display());
    }
    if !meta.is_dir() {
        bail!("'{}' exists and is not a directory", dir.display());
    }
    for entry_res in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry_res?;
        let p = entry.path();
        let emeta = fs::symlink_metadata(&p)?;
        if emeta.file_type().is_symlink() {
            bail!(
                "refusing symlinked file '{}' inside repro-flows directory",
                p.display()
            );
        }
        if emeta.is_file() {
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase());
            if matches!(ext.as_deref(), Some("yaml" | "yml")) {
                fs::remove_file(&p)
                    .with_context(|| format!("removing stale replay flow {}", p.display()))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn write_bytes_atomic_nofollow(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink '{}'", dest.display());
        }
        if meta.is_dir() {
            bail!("refusing to overwrite directory '{}'", dest.display());
        }
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact");
    let pid = std::process::id();
    for attempt in 0u32..64 {
        let tmp = parent.join(format!(".{file_name}.tmp.{pid}.{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                if let Err(err) = f.write_all(bytes).and_then(|_| f.flush()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(err).with_context(|| format!("writing {}", tmp.display()));
                }
                drop(f);
                if let Err(err) = fs::rename(&tmp, dest) {
                    let _ = fs::remove_file(&tmp);
                    return Err(err).with_context(|| {
                        format!("renaming {} -> {}", tmp.display(), dest.display())
                    });
                }
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("creating temp file {}", tmp.display()));
            }
        }
    }
    bail!("exhausted temp file names while writing {}", dest.display())
}

fn write_confined_out_file(
    canon_out_dir: &Path,
    segments: &[String],
    bytes: &[u8],
) -> Result<PathBuf> {
    if segments.is_empty() {
        bail!("destination relative path inside out_dir must not be empty");
    }
    let mut cur = canon_out_dir.to_path_buf();
    for seg in &segments[..segments.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing symlinked directory '{}' inside out_dir",
                        cur.display()
                    );
                }
                if !meta.is_dir() {
                    bail!(
                        "non-directory '{}' blocks output path inside out_dir",
                        cur.display()
                    );
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("creating directory {}", cur.display()))?;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("inspecting {}", cur.display()));
            }
        }
        let canon_sub = fs::canonicalize(&cur)?;
        if !canon_sub.starts_with(canon_out_dir) {
            bail!(
                "directory '{}' resolves outside out_dir '{}'",
                cur.display(),
                canon_out_dir.display()
            );
        }
    }
    cur.push(&segments[segments.len() - 1]);
    write_bytes_atomic_nofollow(&cur, bytes)?;
    Ok(cur)
}

fn sanitize_path_component_id(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn file_basename_string(p: &Path, fallback: &str) -> String {
    p.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

fn is_path_segment_boundary(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '/' | '\\'
                | '"'
                | '\''
                | ')'
                | '('
                | ']'
                | '['
                | '}'
                | '{'
                | ','
                | ';'
                | '>'
                | '<'
                | '\0'
        )
}

/// Consume up to `max_segments` `/segment` components starting right after a trailing `/` prefix.
/// Returns the byte length consumed (not including the trailing `/` after the last consumed segment).
fn consume_path_segments(rest: &str, max_segments: usize) -> usize {
    let mut idx = 0usize;
    let mut consumed_segments = 0usize;
    while consumed_segments < max_segments && idx < rest.len() {
        let seg_start = idx;
        while idx < rest.len() {
            let ch = rest[idx..].chars().next().unwrap();
            if is_path_segment_boundary(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        if idx == seg_start {
            break;
        }
        consumed_segments += 1;
        if consumed_segments < max_segments && idx < rest.len() && rest.as_bytes()[idx] == b'/' {
            // Peek ahead to ensure another non-empty segment follows before advancing over '/'.
            let after_slash = idx + 1;
            if after_slash < rest.len() {
                let next_ch = rest[after_slash..].chars().next().unwrap();
                if !is_path_segment_boundary(next_ch) {
                    idx = after_slash;
                    continue;
                }
            }
            break;
        }
        break;
    }
    idx
}

/// Pattern-based redaction for foreign workstation, CI runner, external volume, and macOS temp
/// directory paths (`/Users/<user>`, `/home/<user>`, `/Volumes/<mount>`, `/private/var/folders/...`,
/// `/var/folders/...`).
pub fn scrub_foreign_host_paths(text: &str) -> String {
    // Keep all host-path prefixes inside a single NUL-delimited literal so LLVM's `.rodata`
    // string packing can never place `/Users/` or `/Volumes/` immediately before an unrelated
    // literal and trigger release host-path binary scans.
    const PREFIXES_NUL: &str =
        "\0/private/var/folders/\0/var/folders/\0/Users/\0/home/\0/Volumes/\0";
    const ACTIONS: &[(usize, &str)] = &[
        (3, "<tmp>"),
        (3, "<tmp>"),
        (1, "~"),
        (1, "~"),
        (1, "<volume>"),
    ];
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < text.len() {
        let rest = &text[i..];
        let mut matched = false;
        for (prefix, &(max_segs, replacement)) in PREFIXES_NUL
            .split('\0')
            .filter(|s| !s.is_empty())
            .zip(ACTIONS.iter())
        {
            if let Some(after_prefix) = rest.strip_prefix(prefix) {
                let seg_len = consume_path_segments(after_prefix, max_segs);
                if seg_len > 0 {
                    out.push_str(replacement);
                    i += prefix.len() + seg_len;
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_host_paths_in_text(text: &str, replacements: &[(String, String)]) -> String {
    let mut out = text.to_string();
    for (needle, replacement) in replacements {
        if !needle.is_empty() && out.contains(needle.as_str()) {
            out = out.replace(needle.as_str(), replacement.as_str());
        }
    }
    scrub_foreign_host_paths(&out)
}

/// Produce a portable copy of [`UxExploreGraph`] with all local and foreign workstation absolute
/// paths redacted or replaced by relative names so neither `index.html` nor a repro pack leaks host paths.
fn sanitize_graph_for_export(graph: &UxExploreGraph, canon_graph_dir: &Path) -> UxExploreGraph {
    let mut replacements: Vec<(String, String)> = Vec::new();
    let mut push_rep = |needle: String, repl: String| {
        if !needle.is_empty() && needle != "/" && needle != "." {
            replacements.push((needle, repl));
        }
    };

    push_rep(
        graph.graph_path.display().to_string(),
        "ux-graph.json".to_string(),
    );
    push_rep(graph.out_dir.display().to_string(), ".".to_string());
    push_rep(canon_graph_dir.display().to_string(), ".".to_string());
    if let Some(ref app) = graph.app_path {
        let base = file_basename_string(app, "App.app");
        push_rep(app.display().to_string(), base);
    }
    for edge in &graph.edges {
        for crash in &edge.crashes {
            let base = file_basename_string(&crash.ips_path, "crash.ips");
            push_rep(crash.ips_path.display().to_string(), base);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim_end_matches('/').to_string();
        if !trimmed.is_empty() && trimmed != "/" {
            push_rep(trimmed, "~".to_string());
        }
    }
    // Longest needles first so specific paths match before shorter prefixes like $HOME.
    replacements.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let scrub = |s: &str| scrub_host_paths_in_text(s, &replacements);
    let scrub_finding = |f: &mut UxFinding| {
        f.message = scrub(&f.message);
        f.suggestion = scrub(&f.suggestion);
        if let Some(ref mut lbl) = f.element_label {
            *lbl = scrub(lbl);
        }
    };

    let mut clean = graph.clone();
    clean.app_path = graph
        .app_path
        .as_ref()
        .map(|p| PathBuf::from(file_basename_string(p, "App.app")));
    clean.out_dir = PathBuf::from(".");
    clean.graph_path = PathBuf::from("ux-graph.json");
    clean.feel_probe.reason = scrub(&clean.feel_probe.reason);
    clean.cow_stats.warnings = clean.cow_stats.warnings.iter().map(|w| scrub(w)).collect();
    if let Some(ref mut r) = clean.shared_not_isolated.reason {
        *r = scrub(r);
    }
    for node in &mut clean.nodes {
        node.title = scrub(&node.title);
        for step in &mut node.path_from_root {
            step.label = scrub(&step.label);
            step.selector = scrub(&step.selector);
        }
        for sk in &mut node.skipped_actions {
            sk.label = scrub(&sk.label);
            sk.identifier = scrub(&sk.identifier);
            sk.reason = scrub(&sk.reason);
        }
        for f in &mut node.findings {
            scrub_finding(f);
        }
        for vc in &mut node.variant_checks {
            if let Some(ref mut err) = vc.error {
                *err = scrub(err);
            }
            if let Some(ref mut reason) = vc.skip_reason {
                *reason = scrub(reason);
            }
            for f in &mut vc.findings {
                scrub_finding(f);
            }
        }
    }
    for edge in &mut clean.edges {
        edge.target_label = scrub(&edge.target_label);
        edge.target_selector = scrub(&edge.target_selector);
        edge.tree_diff.summary = scrub(&edge.tree_diff.summary);
        edge.tree_diff.added_elements = edge
            .tree_diff
            .added_elements
            .iter()
            .map(|e| scrub(e))
            .collect();
        edge.tree_diff.removed_elements = edge
            .tree_diff
            .removed_elements
            .iter()
            .map(|e| scrub(e))
            .collect();
        if let Some(ref mut foc) = edge.tree_diff.focus_changed_to {
            *foc = scrub(foc);
        }
        edge.oslog_errors = edge.oslog_errors.iter().map(|l| scrub(l)).collect();
        for crash in &mut edge.crashes {
            crash.ips_path = PathBuf::from(file_basename_string(&crash.ips_path, "crash.ips"));
            crash.exception_summary = scrub(&crash.exception_summary);
            crash.top_frames = crash.top_frames.iter().map(|fr| scrub(fr)).collect();
            if let Some(ref mut full) = crash.full_report {
                full.exception_summary = scrub(&full.exception_summary);
                full.matched_dsyms = full
                    .matched_dsyms
                    .iter()
                    .map(|d| scrub(&file_basename_string(Path::new(d), d)))
                    .collect();
                for th in &mut full.threads {
                    if let Some(ref mut name) = th.name {
                        *name = scrub(name);
                    }
                    th.frames = th.frames.iter().map(|fr| scrub(fr)).collect();
                    for rf in &mut th.rich_frames {
                        if let Some(ref mut file) = rf.file {
                            *file = scrub(file);
                        }
                        rf.inlined_frames = rf.inlined_frames.iter().map(|fr| scrub(fr)).collect();
                        for sf in &mut rf.frames {
                            sf.function = scrub(&sf.function);
                            if let Some(ref mut file) = sf.file {
                                *file = scrub(file);
                            }
                        }
                    }
                }
            }
        }
        for f in &mut edge.findings {
            scrub_finding(f);
        }
    }
    for f in &mut clean.findings {
        scrub_finding(f);
    }
    // Keep header OSLog count consistent with all OSLOG_ERROR findings (including run-wide
    // findings attached to n0 rather than a specific transition edge).
    let oslog_finding_count = if !clean.findings.is_empty() {
        clean
            .findings
            .iter()
            .filter(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"))
            .count()
    } else {
        clean
            .nodes
            .iter()
            .flat_map(|n| {
                n.findings
                    .iter()
                    .chain(n.variant_checks.iter().flat_map(|vc| vc.findings.iter()))
            })
            .chain(clean.edges.iter().flat_map(|e| e.findings.iter()))
            .filter(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"))
            .count()
    };
    let oslog_edge_count = clean
        .edges
        .iter()
        .filter(|e| !e.oslog_errors.is_empty())
        .count();
    clean.summary.oslog_error_edges = clean
        .summary
        .oslog_error_edges
        .max(oslog_finding_count)
        .max(oslog_edge_count);
    clean
}

/// Consistent finding count matching the HTML viewer's exact aggregation across top-level
/// `graph.findings` or (when empty) nested node, variant, and edge findings.
fn effective_findings_count(graph: &UxExploreGraph) -> usize {
    if !graph.findings.is_empty() {
        return graph.findings.len();
    }
    let node_sum: usize = graph
        .nodes
        .iter()
        .map(|n| {
            n.findings.len()
                + n.variant_checks
                    .iter()
                    .map(|vc| vc.findings.len())
                    .sum::<usize>()
        })
        .sum();
    let edge_sum: usize = graph.edges.iter().map(|e| e.findings.len()).sum();
    node_sum + edge_sum
}

/// Strip all libyaml line-break characters (`\n`, `\r`, `\u{0085}`, `\u{2028}`, `\u{2029}`) and NUL
/// so untrusted app strings can never break out of a YAML comment line or inject keys.
fn sanitize_yaml_line(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}' | '\0' => ' ',
            other => other,
        })
        .collect()
}

fn tap_step_from_replay(step: &UxReplayStep) -> E2eStep {
    let sel = sanitize_yaml_line(step.selector.trim());
    if !sel.trim().is_empty() {
        E2eStep::Tap(E2eTapStep {
            target: Some(sel),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    } else {
        E2eStep::Tap(E2eTapStep {
            point: Some([step.tap_x, step.tap_y]),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    }
}

fn tap_step_from_edge(edge: &UxExploreEdge) -> E2eStep {
    let sel = sanitize_yaml_line(edge.target_selector.trim());
    if !sel.trim().is_empty() {
        E2eStep::Tap(E2eTapStep {
            target: Some(sel),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    } else {
        E2eStep::Tap(E2eTapStep {
            point: Some(edge.tap_point),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    }
}

/// UX replay flow as written to disk; field order is the order in the output file.
#[derive(Serialize)]
struct ReplayFlowYaml {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app: Option<String>,
    steps: Vec<ReplayStepYaml>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ReplayStepYaml {
    Launch(String),
    Tap {
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        point: Option<[f64; 2]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        settle: Option<String>,
    },
    Assert {
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        no_crashes: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        no_error_logs: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        no_truncation: bool,
    },
}

fn render_e2e_replay_yaml(spec: &E2eFlowSpec, comment_lines: &[String]) -> Result<String> {
    let mut steps = Vec::with_capacity(spec.steps.len());
    for step in &spec.steps {
        steps.push(match step {
            E2eStep::Launch(l) => match &l.bundle_id {
                Some(b) if !b.trim().is_empty() => {
                    ReplayStepYaml::Launch(sanitize_yaml_line(b.trim()))
                }
                _ => bail!("replay flow launch step requires a non-empty bundle_id"),
            },
            E2eStep::Tap(t) => {
                let (target, point) = match (&t.target, t.point) {
                    (Some(target), _) => (Some(sanitize_yaml_line(target)), None),
                    (None, Some(point)) => (None, Some(point)),
                    (None, None) => bail!("replay flow tap step requires target or point"),
                };
                ReplayStepYaml::Tap {
                    target,
                    point,
                    settle: t.settle.as_deref().map(sanitize_yaml_line),
                }
            }
            E2eStep::Assert(a) => ReplayStepYaml::Assert {
                no_crashes: a.no_crashes,
                no_error_logs: a.no_error_logs,
                no_truncation: a.no_truncation,
            },
            other => {
                bail!(
                    "unsupported step op '{}' in UX replay flow exporter",
                    other.op_name()
                );
            }
        });
    }
    let flow = ReplayFlowYaml {
        name: spec.name.as_deref().map(sanitize_yaml_line),
        app: spec.app.as_deref().map(sanitize_yaml_line),
        steps,
    };

    let mut header = String::new();
    for line in comment_lines {
        header.push_str("# ");
        header.push_str(&sanitize_yaml_line(line));
        header.push('\n');
    }
    let body = serde_saphyr::to_string(&flow).context("serializing E2E replay flow YAML")?;
    let yaml = format!("{header}{body}");
    // Self-check every generated YAML file against the real E2E schema parser.
    let _ = parse_e2e_flow_yaml(&yaml, None)
        .context("validating generated E2E replay YAML against schema")?;
    Ok(yaml)
}

fn edge_is_failing(edge: &UxExploreEdge) -> bool {
    edge.status != "ok"
        || edge.dead_tap
        || !edge.crashes.is_empty()
        || edge
            .findings
            .iter()
            .any(|f| f.severity.eq_ignore_ascii_case("error"))
}

fn node_has_error_findings(node: &UxStateNode, top_findings: &[UxFinding]) -> bool {
    node.findings
        .iter()
        .any(|f| f.severity.eq_ignore_ascii_case("error"))
        || node.variant_checks.iter().any(|vc| {
            vc.error.is_some()
                || vc
                    .findings
                    .iter()
                    .any(|f| f.severity.eq_ignore_ascii_case("error"))
        })
        || top_findings.iter().any(|f| {
            f.severity.eq_ignore_ascii_case("error")
                && f.edge_id.is_none()
                && f.node_id.as_deref() == Some(node.id.as_str())
        })
}

fn collect_edge_assertions_and_notes(edge: &UxExploreEdge) -> (E2eAssertStep, Vec<String>) {
    let mut assert_step = E2eAssertStep {
        no_crashes: true,
        no_error_logs: !edge.oslog_errors.is_empty()
            || !edge.crashes.is_empty()
            || edge
                .findings
                .iter()
                .any(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR")),
        no_truncation: edge
            .findings
            .iter()
            .any(|f| f.code.eq_ignore_ascii_case("TEXT_TRUNCATION")),
        ..Default::default()
    };
    let mut manual_codes: BTreeSet<String> = BTreeSet::new();
    if edge.dead_tap {
        manual_codes.insert("DEAD_TAP (use `xcloom sim tap --wait-change` or `xcloom ux explore` to assert screen delta)".to_string());
    }
    if edge.status != "ok" && edge.status != "crashed" {
        manual_codes.insert(format!("edge status={}", edge.status));
    }
    for f in &edge.findings {
        let code = f.code.as_str();
        if code.eq_ignore_ascii_case("TEXT_TRUNCATION") {
            assert_step.no_truncation = true;
        } else if !matches!(code, "APP_CRASH" | "OSLOG_ERROR" | "DEAD_TAP") {
            manual_codes.insert(code.to_string());
        }
    }
    let mut notes = Vec::new();
    if !manual_codes.is_empty() {
        let list: Vec<String> = manual_codes.into_iter().collect();
        notes.push(format!(
            "Verification scope: E2E checks launch/navigation + crash/log/truncation assertions; re-verify {} via `xcloom ux explore` or `xcloom matrix`.",
            list.join(", ")
        ));
    }
    (assert_step, notes)
}

fn collect_node_assertions_and_notes(
    node: &UxStateNode,
    top_findings: &[UxFinding],
) -> (E2eAssertStep, Vec<String>) {
    let mut all_node_findings: Vec<&UxFinding> = node.findings.iter().collect();
    for vc in &node.variant_checks {
        all_node_findings.extend(vc.findings.iter());
    }
    for f in top_findings {
        if f.edge_id.is_none() && f.node_id.as_deref() == Some(node.id.as_str()) {
            all_node_findings.push(f);
        }
    }

    let has_truncation = all_node_findings
        .iter()
        .any(|f| f.code.eq_ignore_ascii_case("TEXT_TRUNCATION"));
    let has_oslog = all_node_findings
        .iter()
        .any(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"));

    let assert_step = E2eAssertStep {
        no_crashes: true,
        no_error_logs: has_oslog,
        no_truncation: has_truncation,
        ..Default::default()
    };

    let mut manual_codes: BTreeSet<String> = BTreeSet::new();
    let mut variants_needed: BTreeSet<String> = BTreeSet::new();
    for f in &all_node_findings {
        if f.severity.eq_ignore_ascii_case("error") {
            if let Some(ref v) = f.variant {
                variants_needed.insert(v.clone());
            }
            if !matches!(
                f.code.as_str(),
                "APP_CRASH" | "OSLOG_ERROR" | "TEXT_TRUNCATION"
            ) {
                manual_codes.insert(f.code.clone());
            }
        }
    }
    for vc in &node.variant_checks {
        if vc.error.is_some()
            || vc
                .findings
                .iter()
                .any(|f| f.severity.eq_ignore_ascii_case("error"))
        {
            variants_needed.insert(vc.variant.clone());
            if vc.error.is_some() {
                manual_codes.insert(format!("VARIANT_CHECK_ERROR({})", vc.variant));
            }
        }
    }

    let mut notes = Vec::new();
    if !variants_needed.is_empty() {
        let vars: Vec<String> = variants_needed.into_iter().collect();
        notes.push(format!(
            "Variant context: error occurred under variant(s) [{}]; apply traits via `xcloom sim ui` / `xcloom sim unfold` before replaying.",
            vars.join(", ")
        ));
    }
    if !manual_codes.is_empty() {
        let codes: Vec<String> = manual_codes.into_iter().collect();
        notes.push(format!(
            "Verification scope: E2E reproduces navigation + listed assertions; geometry/variant checks [{}] require `xcloom ux explore` or `xcloom matrix`.",
            codes.join(", ")
        ));
    }
    (assert_step, notes)
}

fn build_replay_flows(graph: &UxExploreGraph) -> Result<(Vec<EmittedReplayFlow>, Vec<String>)> {
    let mut warnings = Vec::new();
    if graph.bundle_id.trim().is_empty() {
        warnings.push(
            "skipped E2E replay flow export: ux-graph.json has an empty bundle_id".to_string(),
        );
        return Ok((Vec::new(), warnings));
    }

    let mut nodes_by_id: BTreeMap<&str, &UxStateNode> = BTreeMap::new();
    for n in &graph.nodes {
        nodes_by_id.entry(n.id.as_str()).or_insert(n);
    }
    let mut flows = Vec::new();
    let mut used_filenames: BTreeSet<String> = BTreeSet::new();

    let mut alloc_filename = |base: String| -> String {
        let mut candidate = format!("{base}.yaml");
        let mut idx = 2usize;
        while !used_filenames.insert(candidate.clone()) {
            candidate = format!("{base}-{idx}.yaml");
            idx += 1;
        }
        candidate
    };

    for (edge_idx, edge) in graph.edges.iter().enumerate() {
        if !edge_is_failing(edge) {
            continue;
        }
        if !edge.action.trim().eq_ignore_ascii_case("tap") {
            warnings.push(format!(
                "skipped replay flow for edge '{}': unsupported action '{}' (only tap actions are exported)",
                edge.id, edge.action
            ));
            continue;
        }
        let Some(src) = nodes_by_id.get(edge.from_node.as_str()) else {
            warnings.push(format!(
                "skipped replay flow for edge '{}': source node '{}' not found in graph.nodes (cannot reconstruct path_from_root)",
                edge.id, edge.from_node
            ));
            continue;
        };
        if src.has_non_tap_ancestry {
            warnings.push(format!(
                "skipped replay flow for edge '{}': source node '{}' depends on non-tap interactive session steps (swipe/type/back/relaunch)",
                edge.id, src.id
            ));
            continue;
        }
        let safe_id = sanitize_path_component_id(&edge.id, &format!("e{edge_idx}"));
        let filename = alloc_filename(format!("edge-{safe_id}"));
        let mut steps = Vec::new();
        steps.push(E2eStep::Launch(E2eLaunchStep {
            bundle_id: Some(graph.bundle_id.clone()),
            ..Default::default()
        }));
        for s in &src.path_from_root {
            steps.push(tap_step_from_replay(s));
        }
        steps.push(tap_step_from_edge(edge));
        let (assert_step, extra_notes) = collect_edge_assertions_and_notes(edge);
        steps.push(E2eStep::Assert(assert_step));

        let spec = E2eFlowSpec {
            name: Some(format!("ux-repro-edge-{safe_id}")),
            app: Some(graph.bundle_id.clone()),
            udid: None,
            inspect: false,
            timeout_ms: None,
            steps,
        };
        let reason = if !edge.crashes.is_empty() {
            "crash"
        } else if edge.dead_tap {
            "dead_tap"
        } else {
            edge.status.as_str()
        };
        let mut comments = vec![format!(
            "Auto-generated by xcloom ux report for edge {} (status={}, reason={}, from={} -> to={})",
            edge.id, edge.status, reason, edge.from_node, edge.to_node
        )];
        comments.extend(extra_notes);
        let yaml = render_e2e_replay_yaml(&spec, &comments)?;
        flows.push(EmittedReplayFlow {
            target_key: format!("edge:{}", edge.id),
            rel_path: format!("repro-flows/{filename}"),
            filename,
            yaml,
        });
    }

    for (node_idx, node) in graph.nodes.iter().enumerate() {
        if !node_has_error_findings(node, &graph.findings) {
            continue;
        }
        if node.has_non_tap_ancestry {
            warnings.push(format!(
                "skipped replay flow for node '{}': path_from_root depends on non-tap interactive session steps (swipe/type/back/relaunch)",
                node.id
            ));
            continue;
        }
        let safe_id = sanitize_path_component_id(&node.id, &format!("n{node_idx}"));
        let filename = alloc_filename(format!("node-{safe_id}"));
        let mut steps = Vec::new();
        steps.push(E2eStep::Launch(E2eLaunchStep {
            bundle_id: Some(graph.bundle_id.clone()),
            ..Default::default()
        }));
        for s in &node.path_from_root {
            steps.push(tap_step_from_replay(s));
        }
        let (assert_step, extra_notes) = collect_node_assertions_and_notes(node, &graph.findings);
        steps.push(E2eStep::Assert(assert_step));

        let spec = E2eFlowSpec {
            name: Some(format!("ux-repro-node-{safe_id}")),
            app: Some(graph.bundle_id.clone()),
            udid: None,
            inspect: false,
            timeout_ms: None,
            steps,
        };
        let mut comments = vec![format!(
            "Auto-generated by xcloom ux report for node {} (title={:?}, depth={})",
            node.id, node.title, node.depth
        )];
        comments.extend(extra_notes);
        let yaml = render_e2e_replay_yaml(&spec, &comments)?;
        flows.push(EmittedReplayFlow {
            target_key: format!("node:{}", node.id),
            rel_path: format!("repro-flows/{filename}"),
            filename,
            yaml,
        });
    }

    Ok((flows, warnings))
}

/// Strict HTML entity escaping (`&`, `<`, `>`, `"`, `'`).
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Serialize a value to JSON safe for direct embedding inside an HTML `<script>` element.
/// Neutralizes `</script>`, `<!--`, `-->`, `<`, `>`, `&`, U+2028, and U+2029 so untrusted
/// strings can never break out of the script tag or inject HTML/JS.
pub fn serialize_json_for_html_script<T: Serialize>(value: &T) -> Result<String> {
    let raw = serde_json::to_string(value).context("serializing viewer payload JSON")?;
    let mut out = String::with_capacity(raw.len() + 32);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let ch = raw[i..].chars().next().unwrap();
        match ch {
            '<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push_str("\\u003c\\/");
                    i += 2;
                    continue;
                }
                out.push_str("\\u003c");
            }
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
        i += ch.len_utf8();
    }
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn ensure_safe_repro_pack_destination(
    repro_pack_path: &Path,
    canon_graph_file: &Path,
) -> Result<()> {
    validate_ux_repro_pack_path(repro_pack_path)?;
    let resolved_pack = resolve_canonical_prefix_path(repro_pack_path)?;
    if resolved_pack == canon_graph_file {
        bail!(
            "refusing to overwrite input graph_path '{}' with repro_pack",
            repro_pack_path.display()
        );
    }
    if let Ok(meta) = fs::symlink_metadata(repro_pack_path) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlinked repro_pack destination '{}'",
                repro_pack_path.display()
            );
        }
        if meta.is_dir() {
            bail!(
                "repro_pack destination '{}' is a directory",
                repro_pack_path.display()
            );
        }
        if meta.len() > 0 {
            let mut f = File::open(repro_pack_path).with_context(|| {
                format!(
                    "inspecting existing repro_pack {}",
                    repro_pack_path.display()
                )
            })?;
            let mut magic = [0u8; 2];
            let n = f.read(&mut magic)?;
            if n < 2 || &magic != GZIP_MAGIC {
                bail!(
                    "refusing to overwrite existing non-gzip file '{}' with repro_pack",
                    repro_pack_path.display()
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_deterministic_repro_pack(
    repro_pack_path: &Path,
    canon_graph_file: &Path,
    graph: &UxExploreGraph,
    sanitized_graph_json: &[u8],
    html_bytes: &[u8],
    replay_flows: &[EmittedReplayFlow],
    raw_assets: BTreeMap<String, Vec<u8>>,
    missing_assets: &[String],
) -> Result<UxReproPackManifest> {
    ensure_safe_repro_pack_destination(repro_pack_path, canon_graph_file)?;
    if let Some(parent) = repro_pack_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        reject_symlink_components(parent, "repro_pack parent")?;
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "creating parent directory for {}",
                repro_pack_path.display()
            )
        })?;
    }

    let mut archive_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    archive_files.insert("ux-graph.json".to_string(), sanitized_graph_json.to_vec());
    archive_files.insert("index.html".to_string(), html_bytes.to_vec());
    for flow in replay_flows {
        archive_files.insert(flow.rel_path.clone(), flow.yaml.as_bytes().to_vec());
    }
    for (norm_rel, png_bytes) in raw_assets {
        archive_files.insert(format!("assets/{norm_rel}"), png_bytes);
    }

    let entries: Vec<UxReproPackEntry> = archive_files
        .iter()
        .map(|(path, data)| UxReproPackEntry {
            path: path.clone(),
            bytes: data.len() as u64,
            sha256: sha256_hex(data),
        })
        .collect();

    let manifest = UxReproPackManifest {
        schema_version: UX_REPORT_SCHEMA_VERSION,
        format: UX_REPRO_PACK_FORMAT.to_string(),
        bundle_id: graph.bundle_id.clone(),
        device_name: graph.device_name.clone(),
        verdict: graph.verdict.clone(),
        nodes_count: graph.nodes.len(),
        edges_count: graph.edges.len(),
        findings_count: effective_findings_count(graph),
        replay_flows_count: replay_flows.len(),
        missing_assets: missing_assets.to_vec(),
        files: entries,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).context("serializing repro pack manifest.json")?;
    archive_files.insert("manifest.json".to_string(), manifest_bytes);

    let gz_encoder = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    let mut tar_builder = tar::Builder::new(gz_encoder);
    for (entry_path, data) in &archive_files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        tar_builder
            .append_data(&mut header, entry_path, data.as_slice())
            .with_context(|| format!("adding '{entry_path}' to repro pack"))?;
    }
    let gz_encoder = tar_builder
        .into_inner()
        .context("finalizing repro pack tar archive")?;
    let gz_bytes = gz_encoder
        .finish()
        .context("finalizing repro pack gzip stream")?;

    write_bytes_atomic_nofollow(repro_pack_path, &gz_bytes)?;
    Ok(manifest)
}

/// Strictly validate an archive entry path inside a UX repro pack.
/// Rejects absolute paths, `..` traversal components, `./` aliases, `//`, `\`, `:`, and NUL bytes,
/// while allowing valid filenames containing consecutive dots such as `assets/nodes/n0..png`.
fn validate_archive_entry_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("empty archive entry path in repro pack");
    }
    if raw.contains('\0') || raw.contains('\\') || raw.contains(':') {
        bail!("unsafe archive entry path '{raw}' in repro pack");
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
        bail!("unsafe archive entry path '{raw}' in repro pack");
    }
    let mut segments: Vec<String> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    bail!("unsafe archive entry path '{raw}' in repro pack");
                }
                segments.push(s.into_owned());
            }
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                bail!(
                    "unsafe or non-canonical archive entry path '{raw}' in repro pack (leading ./ and .. are forbidden)"
                );
            }
        }
    }
    if segments.is_empty() {
        bail!("empty archive entry path '{raw}' in repro pack");
    }
    let canonical = segments.join("/");
    if canonical != raw {
        bail!("non-canonical archive entry path '{raw}' in repro pack (expected '{canonical}')");
    }
    Ok(canonical)
}

fn verify_ux_repro_pack_with_caps(
    path: &Path,
    max_compressed_bytes: u64,
    max_uncompressed_bytes: u64,
) -> Result<UxReproPackManifest> {
    let raw_p = path.to_string_lossy();
    if raw_p.trim().is_empty() {
        bail!("pack_path must not be empty");
    }
    if raw_p.contains('\0') {
        bail!("pack_path must not contain NUL bytes");
    }
    reject_symlink_components(path, "pack_path")?;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting repro pack {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked repro pack '{}'", path.display());
    }
    if !meta.is_file() {
        bail!("repro pack '{}' is not a regular file", path.display());
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = open_opts
        .open(path)
        .with_context(|| format!("opening repro pack {}", path.display()))?;
    let mut gz_bytes = Vec::new();
    file.take(max_compressed_bytes.saturating_add(1))
        .read_to_end(&mut gz_bytes)
        .with_context(|| format!("reading repro pack {}", path.display()))?;
    if gz_bytes.len() as u64 > max_compressed_bytes {
        bail!(
            "repro pack '{}' exceeds {} byte compressed size cap",
            path.display(),
            max_compressed_bytes
        );
    }
    if gz_bytes.len() < GZIP_MAGIC.len() || &gz_bytes[..GZIP_MAGIC.len()] != GZIP_MAGIC {
        bail!(
            "repro pack '{}' is not a valid gzip-compressed tar archive",
            path.display()
        );
    }

    // Bound decompressed stream directly on the GzDecoder to stop gzip bombs before tar reads them.
    let bounded_gz = flate2::read::GzDecoder::new(gz_bytes.as_slice())
        .take(max_uncompressed_bytes.saturating_add(1));
    // PAX and GNU long-name records are read whole by `tar`; the guard refuses large ones.
    let mut archive = tar::Archive::new(xcloom_core::tar_guard::TarHeaderGuard::new(bounded_gz));
    let mut unpacked: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_uncompressed: u64 = 0;

    for entry_res in archive
        .entries()
        .context("reading repro pack tar entries")?
    {
        let entry = entry_res.context("reading repro pack tar entry")?;
        if unpacked.len() >= MAX_REPRO_PACK_ENTRIES {
            bail!("repro pack exceeds maximum entry limit ({MAX_REPRO_PACK_ENTRIES})");
        }
        let etype = entry.header().entry_type();
        if etype != tar::EntryType::Regular {
            bail!(
                "refusing non-regular archive entry type {:?} in repro pack (only regular files are allowed)",
                etype
            );
        }
        // Inspect the raw path bytes before tar's own normalization so `./index.html` is caught.
        let raw_path_bytes = entry.path_bytes();
        let raw_rel = std::str::from_utf8(raw_path_bytes.as_ref())
            .context("repro pack archive entry path is not valid UTF-8")?;
        let rel = validate_archive_entry_path(raw_rel)?;

        let remaining = max_uncompressed_bytes.saturating_sub(total_uncompressed);
        let declared_size = entry.size();
        if declared_size > remaining {
            bail!(
                "repro pack decompressed size exceeds {} byte cap at entry '{}'",
                max_uncompressed_bytes,
                rel
            );
        }
        let mut buf = Vec::new();
        entry
            .take(remaining.saturating_add(1))
            .read_to_end(&mut buf)
            .with_context(|| format!("reading archive entry '{rel}'"))?;
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);
        if total_uncompressed > max_uncompressed_bytes {
            bail!(
                "repro pack decompressed size exceeds {} byte cap",
                max_uncompressed_bytes
            );
        }
        if unpacked.insert(rel.clone(), buf).is_some() {
            bail!("duplicate archive entry '{rel}' in repro pack");
        }
    }

    // Drain any trailing bytes from the bounded gzip stream so a trailing bomb past EOF is caught.
    // The bytes after the archive are not tar blocks: read them past the guard.
    let mut bounded_tail = archive.into_inner().into_inner();
    let mut sink = [0u8; 4096];
    loop {
        let n = bounded_tail
            .read(&mut sink)
            .context("verifying repro pack gzip stream")?;
        if n == 0 {
            break;
        }
    }
    if bounded_tail.limit() == 0 {
        bail!(
            "repro pack decompressed stream exceeds {} byte cap",
            max_uncompressed_bytes
        );
    }

    let manifest_raw = unpacked
        .get("manifest.json")
        .ok_or_else(|| anyhow::anyhow!("repro pack is missing manifest.json"))?;
    let manifest: UxReproPackManifest =
        serde_json::from_slice(manifest_raw).context("parsing repro pack manifest.json")?;
    if manifest.schema_version != UX_REPORT_SCHEMA_VERSION {
        bail!(
            "unsupported repro pack schema_version {} (expected {})",
            manifest.schema_version,
            UX_REPORT_SCHEMA_VERSION
        );
    }
    if manifest.format != UX_REPRO_PACK_FORMAT {
        bail!(
            "unexpected repro pack format '{}' (expected '{}')",
            manifest.format,
            UX_REPRO_PACK_FORMAT
        );
    }

    let mut listed_paths: BTreeSet<String> = BTreeSet::new();
    for entry in &manifest.files {
        let rel = validate_archive_entry_path(&entry.path)?;
        if rel == "manifest.json" {
            bail!("manifest.json must not list itself inside manifest.files");
        }
        if !listed_paths.insert(rel.clone()) {
            bail!("duplicate entry '{rel}' in manifest.json");
        }
        let actual = unpacked
            .get(&rel)
            .ok_or_else(|| anyhow::anyhow!("manifest entry '{rel}' is missing from archive"))?;
        if actual.len() as u64 != entry.bytes {
            bail!(
                "size mismatch for '{rel}': manifest says {} bytes, archive has {} bytes",
                entry.bytes,
                actual.len()
            );
        }
        let actual_sha = sha256_hex(actual);
        if actual_sha != entry.sha256 {
            bail!(
                "SHA-256 mismatch for '{rel}': expected {}, got {}",
                entry.sha256,
                actual_sha
            );
        }
    }

    // Bidirectional completeness check: reject any unlisted tar entry.
    for key in unpacked.keys() {
        if key != "manifest.json" && !listed_paths.contains(key) {
            bail!(
                "repro pack contains unlisted archive entry '{key}' not present in manifest.json"
            );
        }
    }

    // Cross-check manifest metadata against unpacked `ux-graph.json`.
    let graph_raw = unpacked
        .get("ux-graph.json")
        .ok_or_else(|| anyhow::anyhow!("repro pack is missing ux-graph.json"))?;
    let unpacked_graph: UxExploreGraph =
        serde_json::from_slice(graph_raw).context("parsing ux-graph.json inside repro pack")?;
    if manifest.nodes_count != unpacked_graph.nodes.len() {
        bail!(
            "manifest nodes_count ({}) does not match ux-graph.json ({})",
            manifest.nodes_count,
            unpacked_graph.nodes.len()
        );
    }
    if manifest.edges_count != unpacked_graph.edges.len() {
        bail!(
            "manifest edges_count ({}) does not match ux-graph.json ({})",
            manifest.edges_count,
            unpacked_graph.edges.len()
        );
    }
    let expected_findings = effective_findings_count(&unpacked_graph);
    if manifest.findings_count != expected_findings {
        bail!(
            "manifest findings_count ({}) does not match ux-graph.json ({})",
            manifest.findings_count,
            expected_findings
        );
    }
    if manifest.verdict != unpacked_graph.verdict {
        bail!(
            "manifest verdict '{}' does not match ux-graph.json '{}'",
            manifest.verdict,
            unpacked_graph.verdict
        );
    }
    if manifest.bundle_id != unpacked_graph.bundle_id {
        bail!(
            "manifest bundle_id '{}' does not match ux-graph.json '{}'",
            manifest.bundle_id,
            unpacked_graph.bundle_id
        );
    }

    Ok(manifest)
}

/// Verify a UX repro pack archive's structure, path safety, gzip/tar caps, bidirectional manifest
/// completeness, per-entry SHA-256 checksums, and consistency with unpacked `ux-graph.json`.
pub fn verify_ux_repro_pack(path: &Path) -> Result<UxReproPackManifest> {
    verify_ux_repro_pack_with_caps(
        path,
        MAX_REPRO_PACK_COMPRESSED_BYTES,
        MAX_REPRO_PACK_UNCOMPRESSED_BYTES,
    )
}

/// Verify a UX repro pack archive and return a structured [`UxVerifyPackResult`] for CLI and MCP.
pub fn verify_ux_repro_pack_result(path: &Path) -> Result<UxVerifyPackResult> {
    let manifest = verify_ux_repro_pack(path)?;
    let canon_pack = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Ok(UxVerifyPackResult {
        schema_version: UX_REPORT_SCHEMA_VERSION,
        ok: true,
        valid: true,
        pack_path: canon_pack,
        format: manifest.format.clone(),
        bundle_id: manifest.bundle_id.clone(),
        device_name: manifest.device_name.clone(),
        verdict: manifest.verdict.clone(),
        nodes_count: manifest.nodes_count,
        edges_count: manifest.edges_count,
        findings_count: manifest.findings_count,
        replay_flows_count: manifest.replay_flows_count,
        files_verified: manifest.files.len(),
        missing_assets: manifest.missing_assets.clone(),
        manifest,
    })
}

fn collect_referenced_screenshot_paths(graph: &UxExploreGraph) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut push_ref = |s: &str| {
        if !s.trim().is_empty() && seen.insert(s.to_string()) {
            ordered.push(s.to_string());
        }
    };
    for node in &graph.nodes {
        push_ref(&node.screenshot_rel);
        for vc in &node.variant_checks {
            if let Some(ref rel) = vc.screenshot_rel {
                push_ref(rel);
            }
        }
    }
    for edge in &graph.edges {
        push_ref(&edge.before_screenshot_rel);
        push_ref(&edge.after_screenshot_rel);
    }
    ordered
}

fn render_offline_html(payload: &ViewerPayload) -> Result<String> {
    let title = escape_html(&format!(
        "XCLoom UX Trace — {} ({})",
        payload.graph.bundle_id,
        payload.graph.verdict.to_uppercase()
    ));
    let json_blob = serialize_json_for_html_script(payload)?;

    Ok(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
<title>{title}</title>
<style>
{VIEWER_CSS}
</style>
</head>
<body>
<div id="app">
  <header id="topbar" class="topbar"></header>
  <div id="missing-banner" class="missing-banner" hidden></div>
  <section id="metrics-strip" class="metrics-strip"></section>
  <main class="workspace">
    <section class="panel graph-panel">
      <div class="panel-head">
        <h2>State-Tree Graph</h2>
        <div class="graph-controls">
          <span class="legend"><i class="dot ok"></i>ok</span>
          <span class="legend"><i class="dot loop"></i>loop</span>
          <span class="legend"><i class="dot dead"></i>dead tap</span>
          <span class="legend"><i class="dot fail"></i>crash / failed</span>
          <button type="button" id="zoom-out" class="btn-sm" title="Zoom out">-</button>
          <button type="button" id="zoom-reset" class="btn-sm" title="Reset zoom to 100%">100%</button>
          <button type="button" id="zoom-in" class="btn-sm" title="Zoom in">+</button>
          <button type="button" id="zoom-fit" class="btn-sm" title="Fit graph to panel">Fit</button>
        </div>
      </div>
      <div id="graph-viewport" class="graph-viewport"></div>
    </section>
    <aside class="panel inspector-panel">
      <div class="panel-head">
        <h2 id="inspector-title">Inspector</h2>
        <div id="inspector-subtitle" class="muted mono"></div>
      </div>
      <div id="inspector-body" class="inspector-body"></div>
    </aside>
  </main>
  <section class="panel findings-panel">
    <div class="panel-head findings-head">
      <h2>Findings</h2>
      <div class="findings-filters">
        <div id="sev-buttons" class="btn-group"></div>
        <select id="code-filter" class="select-sm" aria-label="Filter by finding code"></select>
        <label class="muted" for="search-filter">Filter</label>
        <input id="search-filter" class="input-sm" type="search" aria-label="Search findings">
      </div>
    </div>
    <div class="table-wrap">
      <table class="findings-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Code</th>
            <th>Location</th>
            <th>Element</th>
            <th>Message &amp; Suggestion</th>
          </tr>
        </thead>
        <tbody id="findings-tbody"></tbody>
      </table>
    </div>
  </section>
</div>
<script id="ux-report-data" type="application/json">{json_blob}</script>
<script>
{VIEWER_JS}
</script>
</body>
</html>
"#
    ))
}

/// Generate a self-contained offline HTML trace viewer, declarative E2E replay flows,
/// and optional deterministic SHA-256-verified `.tar.gz`/`.tgz` repro pack from a `ux-graph.json`.
pub fn generate_ux_report(opts: &UxReportOptions) -> Result<UxReportResult> {
    let (canon_graph_file, canon_graph_dir) = resolve_graph_file(&opts.graph_path)?;
    if let Some(ref pack_path) = opts.repro_pack {
        ensure_safe_repro_pack_destination(pack_path, &canon_graph_file)?;
    }

    let raw_graph = fs::read_to_string(&canon_graph_file)
        .with_context(|| format!("reading {}", canon_graph_file.display()))?;
    let graph: UxExploreGraph = serde_json::from_str(&raw_graph)
        .with_context(|| format!("parsing ux-graph.json at {}", canon_graph_file.display()))?;

    let canon_out_dir = prepare_confined_out_dir(&opts.out_dir)?;

    // Resolve and validate every referenced screenshot path (reject traversal, symlinks, non-PNGs; report missing PNGs).
    let referenced = collect_referenced_screenshot_paths(&graph);
    let need_raw_assets = opts.repro_pack.is_some();
    let mut raw_assets: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut viewer_assets: BTreeMap<String, String> = BTreeMap::new();
    let mut missing_assets_set: BTreeSet<String> = BTreeSet::new();
    let mut total_asset_bytes: u64 = 0;

    for raw_rel in &referenced {
        let Some((norm_rel, segments)) = normalize_relative_asset_path(raw_rel)? else {
            continue;
        };
        let remaining_budget = MAX_TOTAL_ASSETS_BYTES.saturating_sub(total_asset_bytes);
        match read_confined_graph_asset(&canon_graph_dir, raw_rel, &segments, remaining_budget)? {
            Some(png_bytes) => {
                total_asset_bytes = total_asset_bytes.saturating_add(png_bytes.len() as u64);
                if opts.inline_images {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
                    viewer_assets.insert(norm_rel.clone(), format!("data:image/png;base64,{b64}"));
                } else {
                    let mut dest_segments = Vec::with_capacity(segments.len() + 1);
                    dest_segments.push("assets".to_string());
                    dest_segments.extend(segments.iter().cloned());
                    let _ = write_confined_out_file(&canon_out_dir, &dest_segments, &png_bytes)?;
                    viewer_assets.insert(norm_rel.clone(), format!("assets/{norm_rel}"));
                }
                if need_raw_assets {
                    raw_assets.insert(norm_rel, png_bytes);
                }
            }
            None => {
                missing_assets_set.insert(norm_rel);
            }
        }
    }
    let missing_assets: Vec<String> = missing_assets_set.into_iter().collect();

    // Sanitize host paths for viewer HTML and repro pack archive.
    let mut sanitized_graph = sanitize_graph_for_export(&graph, &canon_graph_dir);
    for node in &mut sanitized_graph.nodes {
        if let Some((norm, _)) = normalize_relative_asset_path(&node.screenshot_rel)? {
            node.screenshot_rel = norm;
        }
        for vc in &mut node.variant_checks {
            if let Some(ref rel) = vc.screenshot_rel
                && let Some((norm, _)) = normalize_relative_asset_path(rel)?
            {
                vc.screenshot_rel = Some(norm);
            }
        }
    }
    for edge in &mut sanitized_graph.edges {
        if let Some((norm, _)) = normalize_relative_asset_path(&edge.before_screenshot_rel)? {
            edge.before_screenshot_rel = norm;
        }
        if let Some((norm, _)) = normalize_relative_asset_path(&edge.after_screenshot_rel)? {
            edge.after_screenshot_rel = norm;
        }
    }

    // Clean stale replay flows from prior runs before writing new ones.
    clean_stale_replay_flows(&canon_out_dir)?;

    let (emitted_flows, warnings) = build_replay_flows(&sanitized_graph)?;
    let mut replay_flows_written = Vec::with_capacity(emitted_flows.len());
    let mut viewer_replay_flows: BTreeMap<String, ViewerReplayFlow> = BTreeMap::new();
    for flow in &emitted_flows {
        let dest_segments = vec!["repro-flows".to_string(), flow.filename.clone()];
        let written =
            write_confined_out_file(&canon_out_dir, &dest_segments, flow.yaml.as_bytes())?;
        replay_flows_written.push(written);
        viewer_replay_flows.insert(
            flow.target_key.clone(),
            ViewerReplayFlow {
                filename: flow.rel_path.clone(),
                yaml: flow.yaml.clone(),
            },
        );
    }

    let findings_count = effective_findings_count(&sanitized_graph);

    let payload = ViewerPayload {
        graph: sanitized_graph.clone(),
        assets: viewer_assets,
        missing_assets: missing_assets.clone(),
        warnings: warnings.clone(),
        replay_flows: viewer_replay_flows,
        inline_images: opts.inline_images,
    };
    let html = render_offline_html(&payload)?;
    let html_path =
        write_confined_out_file(&canon_out_dir, &["index.html".to_string()], html.as_bytes())?;

    let repro_pack_path = if let Some(ref pack_path) = opts.repro_pack {
        let sanitized_graph_json = serde_json::to_vec_pretty(&sanitized_graph)
            .context("serializing sanitized ux-graph.json for repro pack")?;
        let _manifest = write_deterministic_repro_pack(
            pack_path,
            &canon_graph_file,
            &sanitized_graph,
            &sanitized_graph_json,
            html.as_bytes(),
            &emitted_flows,
            raw_assets,
            &missing_assets,
        )?;
        Some(pack_path.clone())
    } else {
        None
    };

    Ok(UxReportResult {
        schema_version: UX_REPORT_SCHEMA_VERSION,
        ok: true,
        verdict: graph.verdict,
        bundle_id: graph.bundle_id,
        device_name: graph.device_name,
        graph_path: canon_graph_file,
        out_dir: canon_out_dir,
        html_path,
        repro_pack_path,
        inline_images: opts.inline_images,
        replay_flows_written,
        nodes_rendered: sanitized_graph.nodes.len(),
        edges_rendered: sanitized_graph.edges.len(),
        findings_count,
        missing_assets,
        warnings,
    })
}

use super::report_assets::{VIEWER_CSS, VIEWER_JS};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{SymbolicatedCrashSummary, TreeDiffSummary};
    use crate::ux_explore::audit::{
        UxBudgetStatus, UxCowStats, UxExploreSummary, UxFeelProbeStatus, UxSharedStateIsolation,
        UxSkippedAction, UxVariantCheck,
    };
    use xcloom_sym::{
        CrashThreadReport, SourceFrame, SymbolicatedCrashReport, SymbolicatedLocation,
    };

    const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00,
        0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    fn sample_graph(graph_dir: &Path) -> UxExploreGraph {
        let finding_err = UxFinding {
            code: "VIEWPORT_OVERFLOW".to_string(),
            severity: "error".to_string(),
            node_id: Some("n0".to_string()),
            edge_id: None,
            variant: None,
            element_ref: Some("e1".to_string()),
            element_label: Some("Overflow CTA".to_string()),
            bounds: Some([10.0, 20.0, 420.0, 44.0]),
            message: "Button overflows viewport width".to_string(),
            suggestion: "Constrain horizontal padding".to_string(),
        };
        let crash_finding = UxFinding {
            code: "APP_CRASH".to_string(),
            severity: "error".to_string(),
            node_id: Some("n0".to_string()),
            edge_id: Some("e0".to_string()),
            variant: None,
            element_ref: Some("e2".to_string()),
            element_label: Some("Checkout".to_string()),
            bounds: None,
            message: "App crashed after tapping \"Checkout\": EXC_BAD_ACCESS (/Users/alice/Library/Logs/DiagnosticReports/Demo-2026.ips)".to_string(),
            suggestion: "Inspect symbolicated frames".to_string(),
        };
        UxExploreGraph {
            schema_version: 1,
            ok: false,
            passed: false,
            verdict: "fail".to_string(),
            generated_at_unix: 1_795_540_000,
            udid: "11111111-2222-3333-4444-555555555555".to_string(),
            device_name: "iPhone 18 Pro".to_string(),
            bundle_id: "com.example.Demo".to_string(),
            app_path: Some(PathBuf::from(
                "/Users/alice/Library/Developer/Xcode/DerivedData/Demo/Demo.app",
            )),
            out_dir: graph_dir.to_path_buf(),
            graph_path: graph_dir.join("ux-graph.json"),
            leased_by_explore: true,
            released_and_shut_down: true,
            slim_source: None,
            elapsed_ms: 4200,
            budget: UxBudgetStatus {
                strategy: "bfs".to_string(),
                max_depth: 2,
                max_nodes: 10,
                max_edges: 20,
                max_seconds: 60,
                stop_reason: "frontier_exhausted".to_string(),
            },
            cow_stats: UxCowStats {
                enabled: true,
                snapshots_saved: 2,
                snapshot_failures: 0,
                restores_performed: 3,
                clonefile_used: true,
                replay_steps_executed: 1,
                warnings: Vec::new(),
            },
            shared_not_isolated: UxSharedStateIsolation {
                status: "known".to_string(),
                app_groups: vec!["group.com.example.shared".to_string()],
                reason: None,
            },
            feel_probe: UxFeelProbeStatus {
                status: "unavailable".to_string(),
                reason: "not attached".to_string(),
            },
            variant_nodes_capped_at: None,
            summary: UxExploreSummary {
                nodes_discovered: 2,
                edges_explored: 2,
                failed_edges: 1,
                dead_taps: 1,
                crashes: 1,
                oslog_error_edges: 1,
                layout_errors: 1,
                total_findings: 2,
                error_findings: 2,
                ..Default::default()
            },
            nodes: vec![
                UxStateNode {
                    id: "n0".to_string(),
                    fingerprint: "s_root".to_string(),
                    title: "Home".to_string(),
                    depth: 0,
                    viewport_width: 393.0,
                    viewport_height: 852.0,
                    element_count: 12,
                    interactive_count: 4,
                    screenshot_rel: "nodes/n0.png".to_string(),
                    cow_snapshot: Some("ux_n0".to_string()),
                    path_from_root: Vec::new(),
                    has_non_tap_ancestry: false,
                    skipped_actions: Vec::new(),
                    findings: vec![finding_err.clone()],
                    variant_checks: vec![UxVariantCheck {
                        variant: "dark".to_string(),
                        skipped: false,
                        skip_reason: None,
                        error: None,
                        screenshot_rel: Some("nodes/n0-dark.png".to_string()),
                        element_count: 12,
                        findings: Vec::new(),
                    }],
                    interactive_signatures: BTreeSet::new(),
                },
                UxStateNode {
                    id: "n1".to_string(),
                    fingerprint: "s_detail".to_string(),
                    title: "Detail".to_string(),
                    depth: 1,
                    viewport_width: 393.0,
                    viewport_height: 852.0,
                    element_count: 8,
                    interactive_count: 2,
                    screenshot_rel: "nodes/n1.png".to_string(),
                    cow_snapshot: Some("ux_n1".to_string()),
                    path_from_root: vec![UxReplayStep {
                        selector: "label:Open Detail".to_string(),
                        label: "Open Detail".to_string(),
                        tap_x: 120.0,
                        tap_y: 240.0,
                    }],
                    has_non_tap_ancestry: false,
                    skipped_actions: Vec::new(),
                    findings: Vec::new(),
                    variant_checks: Vec::new(),
                    interactive_signatures: BTreeSet::new(),
                },
            ],
            edges: vec![
                UxExploreEdge {
                    id: "e0".to_string(),
                    status: "crashed".to_string(),
                    from_node: "n0".to_string(),
                    to_node: "n0".to_string(),
                    is_loop_edge: true,
                    action: "tap".to_string(),
                    target_selector: "label:Checkout".to_string(),
                    target_role: "Button".to_string(),
                    target_label: "Checkout".to_string(),
                    tap_point: [196.0, 740.0],
                    driver: "daemon".to_string(),
                    elapsed_ms: 420,
                    settled_ms: Some(120),
                    visual_mismatch_pct: 48.2,
                    dead_tap: false,
                    before_screenshot_rel: "edges/edge-0-before.png".to_string(),
                    after_screenshot_rel: "edges/edge-0-after.png".to_string(),
                    tree_diff: TreeDiffSummary {
                        pre_element_count: 12,
                        post_element_count: 0,
                        added_elements: Vec::new(),
                        removed_elements: vec!["Button Checkout".to_string()],
                        focus_changed_to: None,
                        summary: "-12 elements".to_string(),
                    },
                    oslog_errors: vec!["Fatal error: Unexpectedly found nil".to_string()],
                    crashes: vec![SymbolicatedCrashSummary {
                        ips_path: PathBuf::from(
                            "/Users/alice/Library/Logs/DiagnosticReports/Demo-2026.ips",
                        ),
                        app_name: "Demo".to_string(),
                        exception_summary: "EXC_BAD_ACCESS (SIGSEGV)".to_string(),
                        faulting_thread: Some(0),
                        symbolicated_with_dsym: true,
                        top_frames: vec![
                            "0 Demo CheckoutVC.pay() (CheckoutVC.swift:42)".to_string()
                        ],
                        full_report: None,
                    }],
                    findings: vec![crash_finding.clone()],
                },
                UxExploreEdge {
                    id: "e1".to_string(),
                    status: "ok".to_string(),
                    from_node: "n1".to_string(),
                    to_node: "n1".to_string(),
                    is_loop_edge: true,
                    action: "tap".to_string(),
                    target_selector: "id:dead_btn".to_string(),
                    target_role: "Button".to_string(),
                    target_label: "Broken".to_string(),
                    tap_point: [80.0, 300.0],
                    driver: "daemon".to_string(),
                    elapsed_ms: 300,
                    settled_ms: Some(150),
                    visual_mismatch_pct: 0.01,
                    dead_tap: true,
                    before_screenshot_rel: "edges/edge-1-before.png".to_string(),
                    after_screenshot_rel: "edges/edge-1-after.png".to_string(),
                    tree_diff: TreeDiffSummary::default(),
                    oslog_errors: Vec::new(),
                    crashes: Vec::new(),
                    findings: Vec::new(),
                },
            ],
            findings: vec![finding_err, crash_finding],
        }
    }

    fn write_fixture_pngs(graph_dir: &Path, rels: &[&str]) {
        for rel in rels {
            let p = graph_dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, TINY_PNG).unwrap();
        }
    }

    fn write_custom_tar_gz(path: &Path, entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) {
        let gz = GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(gz);
        for &(name, etype, data, link_target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(etype);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            if let Some(target) = link_target {
                header.set_size(0);
                header.set_link_name(target).unwrap();
                header.set_cksum();
                builder.append_data(&mut header, name, &[][..]).unwrap();
            } else {
                header.set_size(data.len() as u64);
                header.set_cksum();
                builder.append_data(&mut header, name, data).unwrap();
            }
        }
        let gz_bytes = builder.into_inner().unwrap().finish().unwrap();
        fs::write(path, gz_bytes).unwrap();
    }

    #[test]
    fn generates_offline_html_assets_replay_flows_and_verified_repro_pack() {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();
        let graph = sample_graph(&graph_dir);
        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();
        // Deliberately omit `nodes/n1.png` to verify honest `missing_assets` reporting.
        write_fixture_pngs(
            &graph_dir,
            &[
                "nodes/n0.png",
                "nodes/n0-dark.png",
                "edges/edge-0-before.png",
                "edges/edge-0-after.png",
                "edges/edge-1-before.png",
                "edges/edge-1-after.png",
            ],
        );

        let out_dir = td.path().join("report");
        // Seed a stale replay flow to verify prior-run YAML cleanup.
        fs::create_dir_all(out_dir.join("repro-flows")).unwrap();
        let stale_flow = out_dir.join("repro-flows/stale-old.yaml");
        fs::write(&stale_flow, "name: stale\nsteps: []\n").unwrap();

        let pack_path = out_dir.join("demo.uxpack.tar.gz");
        let res = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.clone(),
            out_dir: out_dir.clone(),
            inline_images: false,
            repro_pack: Some(pack_path.clone()),
        })
        .unwrap();

        assert!(!stale_flow.exists(), "stale replay YAML must be cleaned");
        assert!(res.ok);
        assert_eq!(res.verdict, "fail");
        assert_eq!(res.nodes_rendered, 2);
        assert_eq!(res.edges_rendered, 2);
        assert_eq!(res.findings_count, 2);
        assert_eq!(res.missing_assets, vec!["nodes/n1.png".to_string()]);
        assert!(res.html_path.is_file());
        assert!(out_dir.join("assets/nodes/n0.png").is_file());
        assert!(out_dir.join("assets/nodes/n0-dark.png").is_file());
        assert!(!out_dir.join("assets/nodes/n1.png").exists());

        let html = fs::read_to_string(&res.html_path).unwrap();
        let html_no_svg_ns = html.replace("http://www.w3.org/2000/svg", "");
        assert!(!html_no_svg_ns.contains("http://"));
        assert!(!html_no_svg_ns.contains("https://"));
        assert!(!html.contains("<link "));
        assert!(!html.contains("<script src="));
        assert!(html.contains("Content-Security-Policy"));

        let marker = r#"<script id="ux-report-data" type="application/json">"#;
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find("</script>").unwrap() + start;
        let payload_val: serde_json::Value = serde_json::from_str(&html[start..end]).unwrap();
        assert_eq!(payload_val["assets"]["nodes/n0.png"], "assets/nodes/n0.png");
        assert!(payload_val["assets"]
            .as_object()
            .unwrap()
            .values()
            .all(|v| !v.as_str().unwrap().starts_with("data:image/png;base64,")));

        assert_eq!(res.replay_flows_written.len(), 3);
        for flow_path in &res.replay_flows_written {
            let yaml = fs::read_to_string(flow_path).unwrap();
            let parsed = parse_e2e_flow_yaml(&yaml, Some(flow_path)).unwrap();
            assert_eq!(parsed.app.as_deref(), Some("com.example.Demo"));
            assert!(parsed.steps.len() >= 2);
        }
        let e1_yaml = fs::read_to_string(out_dir.join("repro-flows/edge-e1.yaml")).unwrap();
        assert!(e1_yaml.contains("DEAD_TAP"));
        let e1_spec = parse_e2e_flow_yaml(&e1_yaml, None).unwrap();
        assert_eq!(e1_spec.steps.len(), 4);

        // Verify repro pack SHA-256 manifest, cross-check, and structured result.
        let verify_res = verify_ux_repro_pack_result(&pack_path).unwrap();
        assert!(verify_res.ok && verify_res.valid);
        assert_eq!(verify_res.format, UX_REPRO_PACK_FORMAT);
        assert_eq!(verify_res.verdict, "fail");
        assert_eq!(verify_res.missing_assets, vec!["nodes/n1.png".to_string()]);
        assert!(verify_res
            .manifest
            .files
            .iter()
            .any(|f| f.path == "ux-graph.json"));
        assert!(verify_res
            .manifest
            .files
            .iter()
            .any(|f| f.path == "index.html"));

        // Determinism: regenerating yields byte-identical archive.
        let pack_path_2 = td.path().join("demo-2.uxpack.tar.gz");
        let _ = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: td.path().join("report2"),
            inline_images: false,
            repro_pack: Some(pack_path_2.clone()),
        })
        .unwrap();
        assert_eq!(
            fs::read(&pack_path).unwrap(),
            fs::read(&pack_path_2).unwrap()
        );
    }

    #[test]
    fn inline_images_embeds_base64_data_uris_without_copying_assets_dir() {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();
        let graph = sample_graph(&graph_dir);
        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();
        write_fixture_pngs(
            &graph_dir,
            &[
                "nodes/n0.png",
                "nodes/n0-dark.png",
                "nodes/n1.png",
                "edges/edge-0-before.png",
                "edges/edge-0-after.png",
                "edges/edge-1-before.png",
                "edges/edge-1-after.png",
            ],
        );

        let out_dir = td.path().join("report-inlined");
        let res = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: out_dir.clone(),
            inline_images: true,
            repro_pack: None,
        })
        .unwrap();

        assert!(res.missing_assets.is_empty());
        assert!(!out_dir.join("assets").exists());
        let html = fs::read_to_string(&res.html_path).unwrap();
        let expected_b64 = base64::engine::general_purpose::STANDARD.encode(TINY_PNG);
        assert!(html.contains(&format!("data:image/png;base64,{expected_b64}")));
    }

    #[test]
    fn escapes_xss_and_script_breakout_payloads_in_html_and_embedded_json() {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();
        let mut graph = sample_graph(&graph_dir);
        let xss = "</script><img src=x onerror=alert(1)><!-- \"'& -->";
        graph.bundle_id = format!("com.xss.{xss}");
        graph.nodes[0].title = xss.to_string();
        graph.edges[0].target_label = xss.to_string();
        graph.edges[0].oslog_errors = vec![xss.to_string()];
        graph.findings[0].message = xss.to_string();
        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();

        let out_dir = td.path().join("report-xss");
        let res = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir,
            inline_images: false,
            repro_pack: None,
        })
        .unwrap();

        let html = fs::read_to_string(&res.html_path).unwrap();
        assert!(!html.contains("</script><img"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(!html.contains("onerror=alert(1)>"));
        assert!(html.contains("&lt;/script&gt;&lt;img"));

        let marker = r#"<script id="ux-report-data" type="application/json">"#;
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find("</script>").unwrap() + start;
        let embedded = &html[start..end];
        assert!(!embedded.contains("</script>"));
        assert!(!embedded.contains("<img"));
        let parsed: serde_json::Value = serde_json::from_str(embedded).unwrap();
        assert_eq!(parsed["graph"]["nodes"][0]["title"], xss);
    }

    #[test]
    fn redacts_foreign_host_paths_source_frames_inlined_frames_and_remaining_fields() {
        const TEST_VOL_MOUNT: &str = concat!("/", "Volumes", "/Build");
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();
        let mut graph = sample_graph(&graph_dir);
        graph.feel_probe.reason =
            "probe missing at /Users/exampledev/work/app/libFeel.dylib".to_string();
        graph.nodes[0].title = format!("Screen {TEST_VOL_MOUNT}/Projects/Demo");
        graph.nodes[0].skipped_actions = vec![UxSkippedAction {
            ref_id: "e9".to_string(),
            role: "Button".to_string(),
            label: "Delete /home/ci/data/file".to_string(),
            identifier: "/private/var/folders/ab/cdef12/T/id".to_string(),
            reason: "destructive".to_string(),
        }];
        graph.findings[0].element_label = Some("Btn /Users/bob/src/Foo.swift".to_string());
        graph.edges[0].target_label = format!("Tap {TEST_VOL_MOUNT}/secret");
        graph.edges[0].target_selector = "label:/Users/exampledev/btn".to_string();
        graph.edges[0].tree_diff.summary = "diff in /var/folders/aa/bb/T/dump".to_string();
        graph.edges[0].tree_diff.added_elements =
            vec!["StaticText /Users/exampledev/added".to_string()];
        graph.edges[0].tree_diff.removed_elements =
            vec![format!("StaticText {TEST_VOL_MOUNT}/removed")];
        graph.edges[0].crashes[0].full_report = Some(SymbolicatedCrashReport {
            app_name: "Demo".to_string(),
            exception_summary: "EXC_CRASH in /Users/exampledev/App".to_string(),
            faulting_thread: Some(0),
            matched_dsyms: vec![format!("{TEST_VOL_MOUNT}/DerivedData/Demo.app.dSYM")],
            threads: vec![CrashThreadReport {
                index: 0,
                name: Some("main".to_string()),
                triggered: true,
                frames: vec!["0 Demo (/Users/exampledev/App/Main.swift:12)".to_string()],
                rich_frames: vec![SymbolicatedLocation {
                    query_address: "0x1000".to_string(),
                    vmaddr: "0x1000".to_string(),
                    image_name: "Demo".to_string(),
                    uuid: "UUID".to_string(),
                    symbol: "pay()".to_string(),
                    symbol_offset: 8,
                    inlined_frames: vec![
                        "inlineHelper (/Users/exampledev/work/Inlined.swift:9)".to_string()
                    ],
                    file: Some(format!("{TEST_VOL_MOUNT}/Sources/Pay.swift")),
                    line: Some(42),
                    column: Some(1),
                    resolved: true,
                    frames: vec![SourceFrame {
                        function: "helper".to_string(),
                        file: Some("/home/ci/repo/SourceFrame.swift".to_string()),
                        line: Some(77),
                        column: None,
                        inlined: true,
                    }],
                }],
            }],
            elapsed_ms: 1.5,
        });

        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();
        let pack_path = td.path().join("redacted.uxpack.tar.gz");
        let _ = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: td.path().join("out"),
            inline_images: false,
            repro_pack: Some(pack_path.clone()),
        })
        .unwrap();

        let gz = fs::read(&pack_path).unwrap();
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
        let mut archived_graph = String::new();
        for entry in ar.entries().unwrap() {
            let mut e = entry.unwrap();
            if e.path().unwrap().to_string_lossy() == "ux-graph.json" {
                e.read_to_string(&mut archived_graph).unwrap();
            }
        }
        for forbidden in [
            "/Users/alice",
            "/Users/exampledev",
            "/Users/bob",
            "/home/ci",
            TEST_VOL_MOUNT,
            "/private/var/folders/ab/cdef12/T",
            "/var/folders/aa/bb/T",
        ] {
            assert!(
                !archived_graph.contains(forbidden),
                "leaked foreign host path '{forbidden}' in archived ux-graph.json: {archived_graph}"
            );
        }
        assert!(archived_graph.contains("Inlined.swift:9"));
        assert!(archived_graph.contains("SourceFrame.swift"));
    }

    #[test]
    fn rejects_invalid_repro_pack_extensions_overwrite_and_path_traversal() {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();
        let graph = sample_graph(&graph_dir);
        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();

        // `.xclr`, `.zshrc`, `.json` must be rejected.
        for bad in ["pack.xclr", ".zshrc", "data.json", ".tar.gz"] {
            let err = generate_ux_report(&UxReportOptions {
                graph_path: graph_dir.join("ux-graph.json"),
                out_dir: td.path().join("out_bad"),
                inline_images: false,
                repro_pack: Some(td.path().join(bad)),
            })
            .unwrap_err();
            assert!(
                err.to_string().contains(".tar.gz or .tgz"),
                "expected extension rejection for '{bad}', got: {err:#}"
            );
        }

        // Refuses overwriting an existing non-gzip file even with `.tar.gz` suffix.
        let non_gzip = td.path().join("not-an-archive.tar.gz");
        fs::write(&non_gzip, b"important plaintext data").unwrap();
        let err = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: td.path().join("out_non_gzip"),
            inline_images: false,
            repro_pack: Some(non_gzip),
        })
        .unwrap_err();
        assert!(err.to_string().contains("non-gzip"));

        // Non-PNG screenshot file must be rejected.
        let bad_png_dir = td.path().join("bad_png_explore");
        fs::create_dir_all(bad_png_dir.join("nodes")).unwrap();
        fs::write(bad_png_dir.join("nodes/n0.png"), b"not a png").unwrap();
        fs::write(
            bad_png_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&sample_graph(&bad_png_dir)).unwrap(),
        )
        .unwrap();
        let err = generate_ux_report(&UxReportOptions {
            graph_path: bad_png_dir.join("ux-graph.json"),
            out_dir: td.path().join("out_bad_png"),
            inline_images: false,
            repro_pack: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("not a valid PNG"));

        // `../secret.png` traversal & absolute screenshot path rejected.
        let secret_file = td.path().join("secret.png");
        fs::write(&secret_file, TINY_PNG).unwrap();
        let gdir1 = td.path().join("explore1");
        fs::create_dir_all(&gdir1).unwrap();
        let mut g1 = sample_graph(&gdir1);
        g1.nodes[0].screenshot_rel = "../secret.png".to_string();
        fs::write(
            gdir1.join("ux-graph.json"),
            serde_json::to_vec_pretty(&g1).unwrap(),
        )
        .unwrap();
        assert!(generate_ux_report(&UxReportOptions {
            graph_path: gdir1.join("ux-graph.json"),
            out_dir: td.path().join("out1"),
            inline_images: true,
            repro_pack: None,
        })
        .unwrap_err()
        .to_string()
        .contains("path traversal"));

        #[cfg(unix)]
        {
            // Symlinked screenshot inside graph dir rejected.
            let gdir3 = td.path().join("explore3");
            fs::create_dir_all(gdir3.join("nodes")).unwrap();
            std::os::unix::fs::symlink(&secret_file, gdir3.join("nodes/n0.png")).unwrap();
            fs::write(
                gdir3.join("ux-graph.json"),
                serde_json::to_vec_pretty(&sample_graph(&gdir3)).unwrap(),
            )
            .unwrap();
            assert!(generate_ux_report(&UxReportOptions {
                graph_path: gdir3.join("ux-graph.json"),
                out_dir: td.path().join("out3"),
                inline_images: true,
                repro_pack: None,
            })
            .unwrap_err()
            .to_string()
            .contains("symlinked screenshot asset"));

            // Symlinked intermediate ancestor in out_dir or repro_pack rejected.
            let real_dir = td.path().join("real_parent");
            fs::create_dir_all(&real_dir).unwrap();
            let link_parent = td.path().join("link_parent");
            std::os::unix::fs::symlink(&real_dir, &link_parent).unwrap();
            let err = generate_ux_report(&UxReportOptions {
                graph_path: graph_dir.join("ux-graph.json"),
                out_dir: link_parent.join("sub"),
                inline_images: false,
                repro_pack: None,
            })
            .unwrap_err();
            assert!(err.to_string().contains("symlinked path component"));

            let err = generate_ux_report(&UxReportOptions {
                graph_path: graph_dir.join("ux-graph.json"),
                out_dir: td.path().join("ok_out"),
                inline_images: false,
                repro_pack: Some(link_parent.join("pack.tar.gz")),
            })
            .unwrap_err();
            assert!(err.to_string().contains("symlinked path component"));
        }
    }

    #[test]
    fn verify_repro_pack_rejects_tampering_bombs_symlinks_extra_entries_and_accepts_double_dot_filename(
    ) {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();
        let mut graph = sample_graph(&graph_dir);
        // Valid filename containing `..` inside a normal filename must NOT be falsely rejected!
        graph.nodes[0].screenshot_rel = "nodes/n0..png".to_string();
        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();
        write_fixture_pngs(&graph_dir, &["nodes/n0..png"]);

        let valid_pack = td.path().join("valid.uxpack.tar.gz");
        let _ = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: td.path().join("out_valid"),
            inline_images: false,
            repro_pack: Some(valid_pack.clone()),
        })
        .unwrap();
        let manifest = verify_ux_repro_pack(&valid_pack).unwrap();
        assert!(manifest
            .files
            .iter()
            .any(|f| f.path == "assets/nodes/n0..png"));

        // Extract valid files so we can craft targeted tampered archives.
        let mut base_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        {
            let gz = fs::read(&valid_pack).unwrap();
            let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
            for entry in ar.entries().unwrap() {
                let mut e = entry.unwrap();
                let p = e.path().unwrap().to_string_lossy().into_owned();
                let mut buf = Vec::new();
                e.read_to_end(&mut buf).unwrap();
                base_files.insert(p, buf);
            }
        }
        fn to_tuples(
            map: &BTreeMap<String, Vec<u8>>,
        ) -> Vec<(&str, tar::EntryType, &[u8], Option<&str>)> {
            map.iter()
                .map(|(k, v)| (k.as_str(), tar::EntryType::Regular, v.as_slice(), None))
                .collect()
        }

        // 1. Corrupted SHA-256 (flip a byte in index.html keeping same size).
        let mut bad_sha = base_files.clone();
        bad_sha.get_mut("index.html").unwrap()[0] ^= 0x01;
        let p_sha = td.path().join("bad_sha.tar.gz");
        write_custom_tar_gz(&p_sha, &to_tuples(&bad_sha));
        assert!(verify_ux_repro_pack(&p_sha)
            .unwrap_err()
            .to_string()
            .contains("SHA-256 mismatch"));

        // 2. Size mismatch.
        let mut bad_sz = base_files.clone();
        bad_sz.get_mut("index.html").unwrap().push(b' ');
        let p_sz = td.path().join("bad_sz.tar.gz");
        write_custom_tar_gz(&p_sz, &to_tuples(&bad_sz));
        assert!(verify_ux_repro_pack(&p_sz)
            .unwrap_err()
            .to_string()
            .contains("size mismatch"));

        // 3. Wrong format.
        let mut bad_fmt = base_files.clone();
        let mut m: UxReproPackManifest = serde_json::from_slice(&bad_fmt["manifest.json"]).unwrap();
        m.format = "wrong-format".to_string();
        bad_fmt.insert("manifest.json".to_string(), serde_json::to_vec(&m).unwrap());
        let p_fmt = td.path().join("bad_fmt.tar.gz");
        write_custom_tar_gz(&p_fmt, &to_tuples(&bad_fmt));
        assert!(verify_ux_repro_pack(&p_fmt)
            .unwrap_err()
            .to_string()
            .contains("unexpected repro pack format"));

        // 4. Missing manifest.json.
        let mut no_man = base_files.clone();
        no_man.remove("manifest.json");
        let p_nman = td.path().join("no_man.tar.gz");
        write_custom_tar_gz(&p_nman, &to_tuples(&no_man));
        assert!(verify_ux_repro_pack(&p_nman)
            .unwrap_err()
            .to_string()
            .contains("missing manifest.json"));

        // 5. Extra unmanifested entry.
        let mut extra = base_files.clone();
        extra.insert("sneaky.txt".to_string(), b"injected".to_vec());
        let p_extra = td.path().join("extra.tar.gz");
        write_custom_tar_gz(&p_extra, &to_tuples(&extra));
        assert!(verify_ux_repro_pack(&p_extra)
            .unwrap_err()
            .to_string()
            .contains("unlisted archive entry"));

        // 6a. Duplicate entry rejected.
        let mut dup_entries = to_tuples(&base_files);
        dup_entries.push(("index.html", tar::EntryType::Regular, b"spoof", None));
        let p_dup = td.path().join("dup.tar.gz");
        write_custom_tar_gz(&p_dup, &dup_entries);
        assert!(verify_ux_repro_pack(&p_dup)
            .unwrap_err()
            .to_string()
            .contains("duplicate archive entry"));

        // 6b. Literal `./index.html` raw tar header alias rejected as non-canonical.
        let p_alias = td.path().join("alias.tar.gz");
        {
            let gz = GzBuilder::new()
                .mtime(0)
                .write(Vec::new(), Compression::default());
            let mut builder = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(5);
            let raw_name = b"./index.html";
            header.as_gnu_mut().unwrap().name[..raw_name.len()].copy_from_slice(raw_name);
            header.set_cksum();
            builder.append(&header, &b"spoof"[..]).unwrap();
            let gz_bytes = builder.into_inner().unwrap().finish().unwrap();
            fs::write(&p_alias, gz_bytes).unwrap();
        }
        assert!(verify_ux_repro_pack(&p_alias)
            .unwrap_err()
            .to_string()
            .contains("non-canonical"));

        // 7. Symlink entry rejected.
        let mut sym_entries = to_tuples(&base_files);
        sym_entries.push((
            "evil_link",
            tar::EntryType::Symlink,
            &[],
            Some("/etc/passwd"),
        ));
        let p_sym = td.path().join("sym.tar.gz");
        write_custom_tar_gz(&p_sym, &sym_entries);
        assert!(verify_ux_repro_pack(&p_sym)
            .unwrap_err()
            .to_string()
            .contains("non-regular archive entry"));

        // 8. Decompressed cap exceeded (gzip bomb protection).
        let p_bomb = td.path().join("bomb.tar.gz");
        let big = vec![b'A'; 128 * 1024];
        write_custom_tar_gz(&p_bomb, &[("big.txt", tar::EntryType::Regular, &big, None)]);
        assert!(
            verify_ux_repro_pack_with_caps(&p_bomb, 1024 * 1024, 32 * 1024)
                .unwrap_err()
                .to_string()
                .contains("exceeds")
        );
    }

    #[test]
    fn yaml_unicode_newline_injection_missing_from_node_truncation_and_empty_graph() {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();
        let mut graph = sample_graph(&graph_dir);
        // Inject Unicode line separator U+2028 in node title and edge fields.
        graph.nodes[0].title = "Home\u{2028}steps: []\u{2029}evil: true".to_string();
        graph.nodes[0].findings.push(UxFinding {
            code: "TEXT_TRUNCATION".to_string(),
            severity: "error".to_string(),
            node_id: Some("n0".to_string()),
            edge_id: None,
            variant: Some("ax-xxxl".to_string()),
            element_ref: Some("e5".to_string()),
            element_label: Some("Title".to_string()),
            bounds: None,
            message: "Truncated".to_string(),
            suggestion: "Allow wrapping".to_string(),
        });
        graph.edges[0].target_selector = "label:Pay\u{2028}injected: 1".to_string();
        // Add an edge whose `from_node` does not exist — must be skipped with warning, NOT fabricated as root tap.
        let mut orphan_edge = graph.edges[0].clone();
        orphan_edge.id = "e_orphan".to_string();
        orphan_edge.from_node = "n_missing".to_string();
        graph.edges.push(orphan_edge);

        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();
        let out_dir = td.path().join("out");
        let res = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: out_dir.clone(),
            inline_images: false,
            repro_pack: None,
        })
        .unwrap();

        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("e_orphan") && w.contains("n_missing")),
            "expected warning for missing from_node, got: {:?}",
            res.warnings
        );
        assert!(!out_dir.join("repro-flows/edge-e_orphan.yaml").exists());

        let node_yaml = fs::read_to_string(out_dir.join("repro-flows/node-n0.yaml")).unwrap();
        assert!(!node_yaml.contains('\u{2028}'));
        assert!(!node_yaml.contains('\u{2029}'));
        assert!(node_yaml.contains("no_truncation: true"));
        assert!(node_yaml.contains("ax-xxxl"));
        let parsed = parse_e2e_flow_yaml(&node_yaml, None).unwrap();
        assert!(parsed.steps.iter().any(|s| matches!(
            s,
            E2eStep::Assert(a) if a.no_truncation
        )));

        // Empty graph (0 nodes, 0 edges, 0 findings) renders cleanly without panics.
        let empty_dir = td.path().join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        let mut empty_graph = sample_graph(&empty_dir);
        empty_graph.verdict = "unverified".to_string();
        empty_graph.nodes.clear();
        empty_graph.edges.clear();
        empty_graph.findings.clear();
        fs::write(
            empty_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&empty_graph).unwrap(),
        )
        .unwrap();
        let empty_res = generate_ux_report(&UxReportOptions {
            graph_path: empty_dir.join("ux-graph.json"),
            out_dir: td.path().join("out_empty"),
            inline_images: false,
            repro_pack: Some(td.path().join("empty.uxpack.tar.gz")),
        })
        .unwrap();
        assert!(empty_res.ok);
        assert_eq!(empty_res.nodes_rendered, 0);
        assert_eq!(empty_res.edges_rendered, 0);
        assert_eq!(empty_res.findings_count, 0);
        verify_ux_repro_pack(&td.path().join("empty.uxpack.tar.gz")).unwrap();
    }

    #[test]
    fn report_header_oslog_error_count_matches_run_wide_oslog_findings() {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();

        // Simulate a graph where `summary.oslog_error_edges` was stale `0` and edges have no
        // per-edge oslog_errors, while a run-wide `OSLOG_ERROR` finding exists in `findings`.
        let mut graph = sample_graph(&graph_dir);
        graph.summary.oslog_error_edges = 0;
        for edge in &mut graph.edges {
            edge.oslog_errors.clear();
        }
        graph.findings.push(UxFinding {
            code: "OSLOG_ERROR".to_string(),
            severity: "warning".to_string(),
            node_id: Some("n0".to_string()),
            edge_id: None,
            variant: None,
            element_ref: None,
            element_label: None,
            bounds: None,
            message: "2 OSLog error/fault line(s) emitted during exploration".to_string(),
            suggestion: "Inspect simulator logs.".to_string(),
        });
        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();

        let out_dir = td.path().join("report");
        let res = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: out_dir.clone(),
            inline_images: false,
            repro_pack: None,
        })
        .unwrap();
        assert!(res.ok);

        let html = fs::read_to_string(out_dir.join("index.html")).unwrap();
        // Embedded sanitized JSON summary MUST normalize oslog_error_edges to 1 (matching the OSLOG_ERROR finding).
        assert!(
            html.contains("\"oslog_error_edges\":1") || html.contains("\"oslog_error_edges\": 1"),
            "report embedded summary must reflect OSLOG_ERROR findings count (1), not 0"
        );
        // Viewer JS also computes OSLog Errors from findings/edges defensively.
        assert!(html.contains("oslogFromFindings"));
    }

    #[test]
    fn report_state_graph_layout_includes_right_edge_padding_overflow_and_autofit() {
        let td = tempfile::tempdir().unwrap();
        let graph_dir = td.path().join("explore");
        fs::create_dir_all(&graph_dir).unwrap();

        // Build a 4-column horizontal graph (depth 0..=3) where unpadded layout would clip n3.
        let mut graph = sample_graph(&graph_dir);
        let mut n2 = graph.nodes[1].clone();
        n2.id = "n2".to_string();
        n2.depth = 2;
        n2.title = "Depth Two".to_string();
        let mut n3 = graph.nodes[1].clone();
        n3.id = "n3".to_string();
        n3.depth = 3;
        n3.title = "Rightmost Node".to_string();
        graph.nodes.push(n2);
        graph.nodes.push(n3);
        fs::write(
            graph_dir.join("ux-graph.json"),
            serde_json::to_vec_pretty(&graph).unwrap(),
        )
        .unwrap();

        let out_dir = td.path().join("report");
        let res = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: out_dir.clone(),
            inline_images: false,
            repro_pack: None,
        })
        .unwrap();
        assert!(res.ok);
        assert_eq!(res.nodes_rendered, 4);

        let html = fs::read_to_string(out_dir.join("index.html")).unwrap();
        assert!(
            html.contains("overflow-x: auto;"),
            "graph viewport CSS must enable horizontal scroll overflow"
        );
        assert!(
            html.contains("min-width: 0;"),
            "grid panels must set min-width: 0 to prevent clipping"
        );
        assert!(
            html.contains("nx + nodeW + strokeShadowBadgePad"),
            "SVG viewBox width calculation must include full rightmost node width plus stroke/shadow/badge padding"
        );
        assert!(
            html.contains("id=\"zoom-fit\"") && html.contains("STATE.autoFit"),
            "graph controls must provide initial auto-fit and Fit button"
        );
        assert!(
            html.contains("requestAnimationFrame"),
            "resize handler must be throttled with requestAnimationFrame"
        );
        assert!(
            html.contains("scrollbarPad"),
            "autoFit must reserve scrollbar width so vertical scrolling does not trigger horizontal clipping"
        );

        // Parse the actual numeric layout constants emitted into the generated HTML script and
        // verify the computed viewBox strictly contains the rightmost depth=3 node + padding.
        let parse_js_const = |name: &str| -> f64 {
            let prefix = format!("const {name} = ");
            let start = html
                .find(&prefix)
                .unwrap_or_else(|| panic!("missing JS constant `{name}`"))
                + prefix.len();
            let end = html[start..].find(';').unwrap() + start;
            html[start..end].trim().parse::<f64>().unwrap()
        };
        let node_w = parse_js_const("nodeW");
        let col_gap = parse_js_const("colGap");
        let pad_x = parse_js_const("padX");
        let pad_right = parse_js_const("strokeShadowBadgePad");
        let scrollbar_pad = parse_js_const("scrollbarPad");
        assert!(pad_right >= 32.0, "right pad too small: {pad_right}");
        assert!(
            scrollbar_pad >= 14.0,
            "scrollbar pad too small: {scrollbar_pad}"
        );

        let rightmost_x = pad_x + 3.0 * (node_w + col_gap);
        let rightmost_edge = rightmost_x + node_w;
        let viewbox_w = (rightmost_edge + pad_right).ceil();
        assert!(
            viewbox_w >= rightmost_edge + pad_right,
            "viewBox width ({viewbox_w}) must strictly enclose rightmost node edge ({rightmost_edge}) + padding ({pad_right})"
        );
        // Simulate a 640px panel viewport width with autoFit: scaled SVG width must fit inside
        // `clientWidth - 36 - scrollbarPad` with zero horizontal clipping.
        let panel_w = 640.0_f64;
        let avail_w = (panel_w - 36.0 - scrollbar_pad).max(220.0);
        let fit_zoom = ((avail_w / viewbox_w) * 100.0).floor() / 100.0;
        let clamped_zoom = fit_zoom.clamp(0.45, 1.0);
        let rendered_svg_w = (viewbox_w * clamped_zoom).ceil();
        assert!(
            rendered_svg_w <= avail_w + 1.0,
            "autoFit rendered SVG width ({rendered_svg_w}) must fit inside available viewport width ({avail_w})"
        );
    }
}
