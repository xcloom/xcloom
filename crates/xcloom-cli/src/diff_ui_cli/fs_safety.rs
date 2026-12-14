//! Symlink-refusing atomic writes, MCP output-path repository confinement, scratch tempdirs,
//! and `.xcloom-ui-baseline.json` initialization.

use crate::output::CliError;
use anyhow::{bail, Context, Result};
use rand::TryRng;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use xcloom_canvas::diff_ui_baseline::{
    render_default_baseline_template, DIFF_UI_BASELINE_FILENAME,
};

pub(super) fn reject_symlink_if_exists(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!("refusing symlinked {label} '{}'", path.display());
    }
    Ok(())
}

/// Write `bytes` to `dest` atomically via a sibling temporary file (`O_CREAT | O_EXCL`) and
/// `rename`, refusing a symlinked destination leaf.
pub(crate) fn write_bytes_atomic_nofollow(dest: &Path, bytes: &[u8], label: &str) -> Result<()> {
    reject_symlink_if_exists(dest, label)?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory for {label} {}", dest.display()))?;
    reject_symlink_if_exists(dest, label)?;

    let stem = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let mut nonce = [0u8; 8];
    rand::rngs::SysRng
        .try_fill_bytes(&mut nonce)
        .expect("OS CSPRNG failed");
    let tmp_path = parent.join(format!(
        ".{stem}.xcloom-tmp-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("creating temp file for {label} {}", tmp_path.display()))?;
    if let Err(err) = f
        .write_all(bytes)
        .and_then(|()| crate::durable::sync_to_disk(&f))
    {
        drop(f);
        drop(fs::remove_file(&tmp_path));
        return Err(err)
            .with_context(|| format!("writing temp file for {label} {}", dest.display()));
    }
    drop(f);
    if let Err(err) = fs::rename(&tmp_path, dest) {
        drop(fs::remove_file(&tmp_path));
        return Err(err)
            .with_context(|| format!("renaming temp file into {label} {}", dest.display()));
    }
    Ok(())
}

/// Confine an MCP-supplied output path strictly inside `canon_repo`, rejecting `..` traversal
/// outside the repository and any symlinked leaf or intermediate component inside the repository.
pub(crate) fn confine_mcp_output_path(
    canon_repo: &Path,
    raw: &Path,
    tool_name: &str,
    label: &str,
) -> Result<PathBuf> {
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        canon_repo.join(raw)
    };
    reject_symlink_if_exists(&candidate, label)?;

    let mut existing = candidate;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let Ok(meta) = fs::symlink_metadata(&existing)
            && meta.file_type().is_symlink()
        {
            bail!(
                "{tool_name}: refusing symlinked {label} '{}'",
                existing.display()
            );
        }
        let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
            bail!(
                "{tool_name}: {label} '{}' has no existing ancestor directory",
                raw.display()
            );
        };
        tail.push(name);
        let Some(parent) = existing.parent() else {
            bail!(
                "{tool_name}: {label} '{}' has no existing ancestor directory",
                raw.display()
            );
        };
        existing = parent.to_path_buf();
    }
    tail.reverse();

    for seg in &tail {
        if seg == ".." || seg == "." {
            bail!(
                "{tool_name}: refusing relative traversal segment in {label} '{}'",
                raw.display()
            );
        }
    }

    let canon_existing = fs::canonicalize(&existing).with_context(|| {
        format!(
            "{tool_name}: resolving ancestor '{}' for {label}",
            existing.display()
        )
    })?;
    if !canon_existing.starts_with(canon_repo) {
        bail!(
            "{tool_name}: {label} '{}' must stay confined inside repository '{}'",
            raw.display(),
            canon_repo.display()
        );
    }

    for prefix_path in [&canon_existing, &existing] {
        if let Ok(rel) = prefix_path.strip_prefix(canon_repo) {
            let mut cursor = canon_repo.to_path_buf();
            for comp in rel.components() {
                if let Component::Normal(seg) = comp {
                    cursor.push(seg);
                    reject_symlink_if_exists(&cursor, label)?;
                }
            }
        } else if prefix_path == &existing
            && let Ok(meta) = fs::symlink_metadata(&existing)
            && meta.file_type().is_symlink()
        {
            bail!(
                "{tool_name}: refusing symlinked {label} '{}'",
                existing.display()
            );
        }
    }

    let mut confined = canon_existing;
    for seg in tail {
        confined.push(seg);
    }
    if !confined.starts_with(canon_repo) {
        bail!(
            "{tool_name}: {label} '{}' escapes repository '{}'",
            raw.display(),
            canon_repo.display()
        );
    }
    reject_symlink_if_exists(&confined, label)?;
    Ok(confined)
}

pub(super) fn create_diff_ui_scratch_tempdir() -> Result<tempfile::TempDir> {
    if let Some(cache_dir) = xcloom_core::cache_root::cache_root_override() {
        let parent = cache_dir.join("diff-ui-scratch");
        fs::create_dir_all(&parent).with_context(|| {
            format!(
                "creating XCLOOM_LOCAL_CACHE_DIR/XCLOOM_CACHE_DIR diff-ui scratch dir {}",
                parent.display()
            )
        })?;
        return tempfile::Builder::new()
            .prefix("diff-ui-")
            .tempdir_in(&parent)
            .with_context(|| {
                format!(
                    "creating diff-ui scratch tempdir under {}",
                    parent.display()
                )
            });
    }
    tempfile::tempdir().context("creating diff-ui scratch dir")
}

pub(super) fn sanitize_filename_token(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "state".to_string()
    } else {
        clean
    }
}

/// Write a starter `.xcloom-ui-baseline.json` file atomically (`O_CREAT | O_EXCL` unless `force`
/// is true), refusing symlinks.
pub(crate) fn init_baseline_config_file(
    repo_root: &Path,
    explicit_path: Option<&Path>,
    force: bool,
) -> Result<PathBuf> {
    let dest = explicit_path
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join(DIFF_UI_BASELINE_FILENAME));
    reject_symlink_if_exists(&dest, "baseline_config")?;
    let template = render_default_baseline_template();
    if force {
        write_bytes_atomic_nofollow(&dest, template.as_bytes(), "baseline_config")?;
    } else {
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "creating parent directory for baseline config {}",
                    dest.display()
                )
            })?;
        }
        reject_symlink_if_exists(&dest, "baseline_config")?;
        let mut f = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CliError::err(
                    "baseline_exists",
                    format!(
                        "baseline config already exists at '{}' (pass --force to overwrite)",
                        dest.display()
                    ),
                ));
            }
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "creating starter baseline config '{}'",
                    dest.display()
                )));
            }
        };
        f.write_all(template.as_bytes())
            .and_then(|()| crate::durable::sync_to_disk(&f))
            .with_context(|| format!("writing starter baseline config '{}'", dest.display()))?;
    }
    Ok(fs::canonicalize(&dest).unwrap_or(dest))
}
