//! `xcloom build --products-dir <DIR>`: put the built `.app` and its dSYMs at
//! `<DIR>/<Configuration>-<sdk>/` (the `Build/Products` layout of `xcodebuild`, plain
//! `<Configuration>` for macOS), whichever engine produced them: the Direct Engine
//! (`direct-build/`), `xcodebuild` (`Build/Products/`), or product reuse (`ReusedProducts/`).
//!
//! The new directory is assembled in a sibling staging directory and swapped into place, so a
//! failed placement never leaves a half-written app. An existing destination is replaced only
//! when it is empty or carries the marker an earlier placement wrote.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::{clone_or_copy_entry, replace_dir_with_staged, sibling_temp_path};

/// File written into every placed products directory; its presence allows a later build to
/// replace the directory.
pub const PRODUCTS_MARKER: &str = ".xcloom-products.json";

/// A `--products-dir` failure. The CLI reports it with its own error code, apart from a failed
/// compile.
#[derive(Debug)]
pub struct ProductsDirError(pub String);

impl fmt::Display for ProductsDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot place build products: {}", self.0)
    }
}

impl std::error::Error for ProductsDirError {}

impl ProductsDirError {
    /// The `ProductsDirError` in `err`'s chain, if any.
    pub fn find(err: &anyhow::Error) -> Option<&ProductsDirError> {
        err.chain()
            .find_map(|e| e.downcast_ref::<ProductsDirError>())
    }
}

fn fail(msg: String) -> anyhow::Error {
    anyhow::Error::new(ProductsDirError(msg))
}

/// Check `root` before the build starts: only `build` runs take it, and it must be a directory
/// this process can create. Returns its canonical path.
pub fn prepare_products_root(root: &Path, mode: &str) -> Result<PathBuf> {
    if mode != "build" {
        return Err(fail(format!(
            "--products-dir applies only to `xcloom build`, not `{mode}`"
        )));
    }
    fs::create_dir_all(root).map_err(|e| {
        fail(format!(
            "--products-dir {}: cannot create directory: {e}",
            root.display()
        ))
    })?;
    // Resolved after creation, so `..` and symlinks read the way the kernel reads them.
    fs::canonicalize(root).map_err(|e| {
        fail(format!(
            "--products-dir {}: cannot resolve path: {e}",
            root.display()
        ))
    })
}

/// The products directory name for `platform` and `configuration`, rejecting a configuration
/// that is not a single plain path component.
pub fn products_subdir_name(platform: ApplePlatform, configuration: &str) -> Result<String> {
    let c = configuration.trim();
    if c.is_empty()
        || c.starts_with('.')
        || c.contains(['/', '\\', '\0'])
        || c.chars().any(char::is_control)
    {
        return Err(fail(format!(
            "--products-dir: build configuration `{configuration}` is not usable as a directory name"
        )));
    }
    Ok(platform.products_dir_name(c))
}

/// Move the products of a successful `build` report under `root` and rewrite the report:
/// `app_path` and `dsym_paths` point into the placed directory, `products_dir` names it, and
/// `source_app_path` keeps the engine's own path. Reports whose status is not `succeeded` are
/// left as they are. `fallback_configuration` is used when the report has no `configuration`.
pub fn place_products(report: &mut Value, root: &Path, fallback_configuration: &str) -> Result<()> {
    if report["status"].as_str() != Some("succeeded") {
        return Ok(());
    }
    let app = report["app_path"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            fail("--products-dir: the build succeeded but reported no app_path to place".into())
        })?;
    let platform_s = report["platform"].as_str().unwrap_or("").trim();
    if platform_s.is_empty() {
        return Err(fail(
            "--products-dir: the build report has no platform".into(),
        ));
    }
    let platform = platform_s
        .parse::<ApplePlatform>()
        .map_err(|e| fail(format!("--products-dir: the build report's platform: {e}")))?;
    let configuration = report["configuration"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_configuration);
    let dest = root.join(products_subdir_name(platform, configuration)?);
    let dsyms: Vec<PathBuf> = report["dsym_paths"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default();

    // The build itself succeeded: say where its own copy is so a CI step can still use it.
    let placed = place_bundles(&app, &dsyms, &dest, report["engine"].as_str()).map_err(|e| {
        fail(format!(
            "{e:#} (the build succeeded; its own copy is at source_app_path {})",
            app.display()
        ))
    })?;
    let obj = report
        .as_object_mut()
        .context("build report is not a JSON object")?;
    obj.insert("source_app_path".into(), json!(app.to_string_lossy()));
    obj.insert("app_path".into(), json!(placed.app.to_string_lossy()));
    obj.insert(
        "dsym_paths".into(),
        json!(placed
            .dsyms
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()),
    );
    obj.insert("products_dir".into(), json!(dest.to_string_lossy()));
    Ok(())
}

struct Placed {
    app: PathBuf,
    dsyms: Vec<PathBuf>,
}

fn bundle_name(p: &Path) -> Result<std::ffi::OsString> {
    p.file_name()
        .map(|n| n.to_os_string())
        .ok_or_else(|| fail(format!("--products-dir: {} has no file name", p.display())))
}

/// Refuse to replace `dest` unless it is missing, empty, or an earlier placement.
fn check_replaceable(dest: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(fail(format!(
                "--products-dir: stat {}: {e}",
                dest.display()
            )))
        }
    };
    if !meta.file_type().is_dir() {
        return Err(fail(format!(
            "--products-dir: {} exists and is not a directory; remove it or pick another --products-dir",
            dest.display()
        )));
    }
    let empty = fs::read_dir(dest)
        .map_err(|e| fail(format!("--products-dir: reading {}: {e}", dest.display())))?
        .next()
        .is_none();
    if !empty && !dest.join(PRODUCTS_MARKER).is_file() {
        return Err(fail(format!(
            "--products-dir: {} already holds files XCLoom did not place there; remove it or pick another --products-dir",
            dest.display()
        )));
    }
    Ok(())
}

fn place_bundles(
    app: &Path,
    dsyms: &[PathBuf],
    dest: &Path,
    engine: Option<&str>,
) -> Result<Placed> {
    if !app.is_dir() {
        return Err(fail(format!(
            "--products-dir: built app {} does not exist",
            app.display()
        )));
    }
    if app.starts_with(dest) {
        return Err(fail(format!(
            "--products-dir: built app {} is already inside {}; pick a --products-dir outside the build's own output",
            app.display(),
            dest.display()
        )));
    }
    check_replaceable(dest)?;
    let staging =
        sibling_temp_path(dest, "staging").map_err(|e| fail(format!("--products-dir: {e:#}")))?;
    let res = stage_bundles(app, dsyms, dest, &staging, engine);
    let res = res.and_then(|placed| {
        replace_dir_with_staged(&staging, dest)
            .map_err(|e| fail(format!("--products-dir: {e:#}")))?;
        Ok(placed)
    });
    if res.is_err() && fs::symlink_metadata(&staging).is_ok() {
        let _ = fs::remove_dir_all(&staging);
    }
    res
}

fn stage_bundles(
    app: &Path,
    dsyms: &[PathBuf],
    dest: &Path,
    staging: &Path,
    engine: Option<&str>,
) -> Result<Placed> {
    fs::create_dir(staging).map_err(|e| {
        fail(format!(
            "--products-dir: cannot write {}: {e}",
            staging.display()
        ))
    })?;
    let clone = |src: &Path| -> Result<PathBuf> {
        let name = bundle_name(src)?;
        clone_or_copy_entry(src, &staging.join(&name)).map_err(|e| {
            fail(format!(
                "--products-dir: copying {} into {}: {e:#}",
                src.display(),
                dest.display()
            ))
        })?;
        Ok(dest.join(name))
    };
    let placed_app = clone(app)?;
    let mut placed_dsyms = Vec::with_capacity(dsyms.len());
    for d in dsyms {
        placed_dsyms.push(clone(d)?);
    }
    let marker = json!({
        "written_by": "xcloom build --products-dir",
        "engine": engine,
        "source_app_path": app.to_string_lossy(),
    });
    fs::write(
        staging.join(PRODUCTS_MARKER),
        serde_json::to_vec_pretty(&marker)?,
    )
    .map_err(|e| fail(format!("--products-dir: writing marker: {e}")))?;
    Ok(Placed {
        app: placed_app,
        dsyms: placed_dsyms,
    })
}

#[cfg(test)]
#[path = "products_dir_tests.rs"]
mod tests;
