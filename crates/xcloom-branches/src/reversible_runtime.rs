#[cfg(target_os = "macos")]
#[path = "reversible_runtime/sys_macos.rs"]
mod sys;
#[cfg(not(target_os = "macos"))]
#[path = "reversible_runtime/sys_stub.rs"]
mod sys;

#[cfg(test)]
#[path = "reversible_runtime/tests.rs"]
mod tests;

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static STAGING_NONCE: AtomicU64 = AtomicU64::new(1);

/// Embedded Darwin C/ObjC runtime (`libXCLoomBranchRuntime.dylib`): a reversible table of Swift
/// `TX` slots and Objective-C methods that each switch plans and then writes as a difference,
/// branch images deduplicated by SHA-256 (at most `XCLOOM_MAX_LOADED_BRANCHES = 24` distinct
/// ones), main-thread teardown hooks, cold-launch restore from
/// `Library/XCLoomBranches/active_state.json`, and `XCLoomBranchApiRewriteProtocol` routing of
/// `URLSession` requests to the branch API base URL. The device-side Swift counterpart lives in
/// `xcloom-sim/runtime/hot_agent_core.swift`.
pub static XCLOOM_BRANCH_RUNTIME_C: &str = include_str!("../runtime/branch_runtime.c");

/// Compile `XCLOOM_BRANCH_RUNTIME_C` into a real macOS Darwin `libXCLoomBranchRuntime.dylib` via `clang`.
pub fn compile_branch_runtime_dylib(output_dylib: &Path) -> Result<PathBuf> {
    compile_branch_runtime_dylib_for_platform(output_dylib, "macos")
}

/// Compile `XCLOOM_BRANCH_RUNTIME_C` into a Darwin `libXCLoomBranchRuntime.dylib` for
/// `"macos"` (`LC_BUILD_VERSION` platform `1`), `"ios-simulator"` / `"iphonesimulator"` (platform `7`),
/// or `"ios"` / `"iphoneos"` (`arm64-apple-ios17.0`, platform `2`), verifying `LC_BUILD_VERSION` via `otool -l`.
pub fn compile_branch_runtime_dylib_for_platform(
    output_dylib: &Path,
    platform: &str,
) -> Result<PathBuf> {
    sys::compile_branch_runtime_dylib_for_platform(output_dylib, platform)
}

/// Telemetry returned when provisioning or resetting an isolated per-branch sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchSandboxProvision {
    pub branch_id: String,
    pub path: PathBuf,
    pub reused_existing: bool,
    pub used_apfs_clonefile: bool,
    pub elapsed_micros: u128,
}

/// APFS `clonefile(2)` per-branch sandbox manager isolating per-branch SQLite/file writes
/// under `<branches_root>/<branch_id>` with `< 2ms` CoW creation and reset.
#[derive(Debug, Clone)]
pub struct BranchSandboxManager {
    seed_dir: PathBuf,
    branches_root: PathBuf,
}

fn resolve_canonical_allowing_nonexistent(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("reading current working directory")?
            .join(path)
    };

    let mut cur = abs.as_path();
    let mut missing_tail: Vec<&std::ffi::OsStr> = Vec::new();

    while fs::symlink_metadata(cur).is_err() {
        let Some(name) = cur.file_name() else {
            break;
        };
        missing_tail.push(name);
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }

    let mut resolved = if fs::symlink_metadata(cur).is_ok() {
        fs::canonicalize(cur)
            .with_context(|| format!("canonicalizing existing ancestor {}", cur.display()))?
    } else {
        cur.to_path_buf()
    };

    for seg in missing_tail.into_iter().rev() {
        for comp in Path::new(seg).components() {
            match comp {
                Component::Normal(p) => resolved.push(p),
                Component::CurDir => {}
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::RootDir | Component::Prefix(_) => {}
            }
        }
    }

    let mut normalized = PathBuf::new();
    for comp in resolved.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

/// Reject directory pairs where one path equals or is contained inside the other.
pub fn ensure_disjoint_directories(
    label_a: &str,
    path_a: &Path,
    label_b: &str,
    path_b: &Path,
) -> Result<()> {
    let canon_a = resolve_canonical_allowing_nonexistent(path_a)?;
    let canon_b = resolve_canonical_allowing_nonexistent(path_b)?;

    if canon_a == canon_b {
        bail!(
            "{label_a} ({}) and {label_b} ({}) resolve to the same directory ({}); they must be disjoint",
            path_a.display(),
            path_b.display(),
            canon_a.display()
        );
    }
    if canon_a.starts_with(&canon_b) {
        bail!(
            "{label_a} ({}) is inside {label_b} ({}); nested sandbox/seed directories are disallowed to prevent recursive copy",
            canon_a.display(),
            canon_b.display()
        );
    }
    if canon_b.starts_with(&canon_a) {
        bail!(
            "{label_b} ({}) is inside {label_a} ({}); nested sandbox/seed directories are disallowed to prevent recursive copy",
            canon_b.display(),
            canon_a.display()
        );
    }
    Ok(())
}

impl BranchSandboxManager {
    pub fn new(seed_dir: impl AsRef<Path>, branches_root: impl AsRef<Path>) -> Result<Self> {
        let seed_dir = seed_dir.as_ref().to_path_buf();
        let branches_root = branches_root.as_ref().to_path_buf();
        if !seed_dir.is_dir() {
            bail!(
                "branch sandbox seed directory does not exist or is not a directory: {}",
                seed_dir.display()
            );
        }
        ensure_disjoint_directories("seed_dir", &seed_dir, "branches_root", &branches_root)?;
        fs::create_dir_all(&branches_root).with_context(|| {
            format!("creating branches sandbox root {}", branches_root.display())
        })?;
        Ok(Self {
            seed_dir,
            branches_root,
        })
    }

    pub fn seed_dir(&self) -> &Path {
        &self.seed_dir
    }

    pub fn branches_root(&self) -> &Path {
        &self.branches_root
    }

    pub fn validate_branch_id(branch_id: &str) -> Result<()> {
        if branch_id.is_empty() || branch_id.len() > 128 {
            bail!("invalid branch_id length: '{}'", branch_id);
        }
        if branch_id.contains("..") {
            bail!("invalid branch_id (dot traversal disallowed): '{branch_id}'");
        }
        if branch_id.starts_with('/') || branch_id.ends_with('/') || branch_id.contains("//") {
            bail!(
                "invalid branch_id (leading, trailing, or consecutive '/' disallowed): '{branch_id}'"
            );
        }
        if !branch_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        {
            bail!(
                "invalid branch_id (only ASCII alphanumeric, '-', '_', '.', '/' allowed): '{branch_id}'"
            );
        }
        for segment in branch_id.split('/') {
            if segment.is_empty() || segment.starts_with('.') || segment.ends_with('.') {
                bail!("invalid branch_id (dot traversal disallowed): '{branch_id}'");
            }
        }
        Ok(())
    }

    /// Map a validated `branch_id` to a single-component directory name (`/` -> `~`).
    /// `~` is rejected by [`Self::validate_branch_id`], so the mapping is collision-free and
    /// reversible while preserving slash-free branch IDs verbatim.
    pub fn encode_branch_dir_slug(branch_id: &str) -> Result<String> {
        Self::validate_branch_id(branch_id)?;
        Ok(branch_id.replace('/', "~"))
    }

    /// Invert [`Self::encode_branch_dir_slug`] back to the logical `branch_id`.
    pub fn decode_branch_dir_slug(slug: &str) -> String {
        slug.replace('~', "/")
    }

    pub fn branch_dir(&self, branch_id: &str) -> Result<PathBuf> {
        let slug = Self::encode_branch_dir_slug(branch_id)?;
        Ok(self.branches_root.join(slug))
    }

    pub fn ensure_branch(&self, branch_id: &str) -> Result<BranchSandboxProvision> {
        let start = Instant::now();
        let target = self.branch_dir(branch_id)?;
        if target.is_dir() {
            return Ok(BranchSandboxProvision {
                branch_id: branch_id.to_string(),
                path: target,
                reused_existing: true,
                used_apfs_clonefile: false,
                elapsed_micros: start.elapsed().as_micros(),
            });
        }

        let staged = self.staging_path(branch_id, "stage");
        let used_apfs = clone_directory_tree(&self.seed_dir, &staged)?;
        if let Err(err) = fs::rename(&staged, &target) {
            let _ = fs::remove_dir_all(&staged);
            return Err(err).with_context(|| {
                format!(
                    "moving staged branch sandbox {} -> {}",
                    staged.display(),
                    target.display()
                )
            });
        }

        Ok(BranchSandboxProvision {
            branch_id: branch_id.to_string(),
            path: target,
            reused_existing: false,
            used_apfs_clonefile: used_apfs,
            elapsed_micros: start.elapsed().as_micros(),
        })
    }

    pub fn reset_branch(&self, branch_id: &str) -> Result<BranchSandboxProvision> {
        let start = Instant::now();
        let target = self.branch_dir(branch_id)?;
        let fresh = self.staging_path(branch_id, "reset");
        let used_apfs = clone_directory_tree(&self.seed_dir, &fresh)?;

        let trash = self.staging_path(branch_id, "trash");
        let had_existing = target.exists() || target.symlink_metadata().is_ok();
        if had_existing {
            fs::rename(&target, &trash).with_context(|| {
                format!(
                    "moving dirty sandbox aside {} -> {}",
                    target.display(),
                    trash.display()
                )
            })?;
        }

        if let Err(err) = fs::rename(&fresh, &target) {
            if had_existing {
                let _ = fs::rename(&trash, &target);
            }
            let _ = fs::remove_dir_all(&fresh);
            return Err(err).with_context(|| {
                format!(
                    "swapping reset sandbox {} -> {}",
                    fresh.display(),
                    target.display()
                )
            });
        }

        if had_existing {
            let _ = fs::remove_dir_all(&trash);
        }

        Ok(BranchSandboxProvision {
            branch_id: branch_id.to_string(),
            path: target,
            reused_existing: false,
            used_apfs_clonefile: used_apfs,
            elapsed_micros: start.elapsed().as_micros(),
        })
    }

    pub fn remove_branch(&self, branch_id: &str) -> Result<bool> {
        let target = self.branch_dir(branch_id)?;
        if !target.exists() {
            return Ok(false);
        }
        fs::remove_dir_all(&target)
            .with_context(|| format!("removing branch sandbox {}", target.display()))?;
        Ok(true)
    }

    pub fn list_branches(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.branches_root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            if entry.file_type()?.is_dir() {
                out.push(Self::decode_branch_dir_slug(&name));
            }
        }
        out.sort();
        Ok(out)
    }

    fn staging_path(&self, branch_id: &str, kind: &str) -> PathBuf {
        let n = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
        let slug = branch_id.replace('/', "~");
        self.branches_root
            .join(format!(".xcloom-{kind}-{slug}-{}-{n}", std::process::id()))
    }
}

fn clone_directory_tree(src: &Path, dst: &Path) -> Result<bool> {
    ensure_disjoint_directories("src", src, "dst", dst)?;
    if dst.exists() || dst.symlink_metadata().is_ok() {
        if dst.is_dir() && !dst.symlink_metadata()?.file_type().is_symlink() {
            fs::remove_dir_all(dst)?;
        } else {
            fs::remove_file(dst)?;
        }
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if xcloom_core::fs_clone::try_apfs_clonefile_strict(src, dst).with_context(|| {
        format!(
            "APFS clonefile({}) -> {} failed",
            src.display(),
            dst.display()
        )
    })? {
        return Ok(true);
    }
    copy_recursive_fallback(src, dst)?;
    Ok(false)
}

fn copy_recursive_fallback(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src).with_context(|| format!("stat {}", src.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return sys::copy_symlink(src, dst);
    }
    if ft.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_recursive_fallback(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::set_permissions(dst, meta.permissions())?;
    } else {
        fs::copy(src, dst)?;
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(())
}
