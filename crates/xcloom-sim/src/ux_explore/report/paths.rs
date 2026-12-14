//! Path confinement, symlink rejection, bounded PNG asset reads, and atomic `O_NOFOLLOW` writes.

use super::{MAX_ASSET_BYTES, MAX_TOTAL_ASSETS_BYTES, PNG_MAGIC};
use anyhow::{bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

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
pub(super) fn resolve_canonical_prefix_path(path: &Path) -> Result<PathBuf> {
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

pub(super) fn resolve_graph_file(input: &Path) -> Result<(PathBuf, PathBuf)> {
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
pub(super) fn normalize_relative_asset_path(raw: &str) -> Result<Option<(String, Vec<String>)>> {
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
pub(super) fn read_confined_graph_asset(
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

pub(super) fn clean_stale_replay_flows(canon_out_dir: &Path) -> Result<()> {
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

pub(super) fn write_confined_out_file(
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
