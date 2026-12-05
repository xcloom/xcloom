//! Visual, layout, runtime feel, and binary-size regression diff engine for `xcloom diff-ui`.
//!
//! Compares two git refs (`<base>..<head>`, `<base>...<head>`, or `<base>`) using isolated
//! detached worktrees cleaned up on drop, computes exact RGBA pixel diffs and 3-panel annotated
//! comparison composites (`Base | Diff Heatmap | Head`), stitches N-state PR matrix PNGs, and
//! renders structured regression reports and Markdown PR health cards.

mod comparators;
mod markdown;
mod pixel;
mod report;
#[cfg(test)]
mod tests;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

pub use comparators::{
    annotation_rects_from_matrix_findings, diff_binary_sizes, diff_feel_metrics,
    diff_layout_audits, extract_issue_annotation_rect, BinarySizeDeltaReport, BinarySizeSnapshot,
    ComponentSizeDelta, FeelDeltaReport, FeelSnapshot, LayoutRegressionDiff,
};
pub use markdown::render_diff_ui_markdown;
pub(crate) use markdown::{escape_md_cell, format_bytes_human, format_signed_bytes, short_sha};
pub use pixel::{
    compare_png_frames, compare_png_frames_with_masks, compose_diff_ui_matrix_png,
    IssueAnnotationRect, PixelDiffOptions, StateDiffCompositeInput, StateVisualDiff,
};
pub use report::{
    assemble_diff_ui_report, DiffUiAssembleInput, DiffUiBudgets, DiffUiReport, DiffUiStateInput,
    DiffUiStateReport, DiffUiVerdict,
};

/// Default per-channel delta threshold (`0..=255`) above which a pixel is considered changed.
pub const DEFAULT_PIXEL_THRESHOLD: u8 = 6;
/// Default maximum allowed changed-pixel percentage (`0.0..=100.0`) enforced when neither an
/// explicit pixel failure budget nor a warning-only threshold is configured.
pub const DEFAULT_DIFF_UI_MAX_CHANGED_PCT: f64 = 0.5;
/// Header bar height (pixels) rendered above each panel in a 3-panel diff image.
pub const DIFF_UI_PANEL_HEADER_PX: u32 = 24;
/// Horizontal gap (pixels) between `Base`, `Diff`, and `Head` panels.
pub const DIFF_UI_PANEL_GAP_PX: u32 = 8;
/// Outer padding (pixels) around the 3-panel diff image.
pub const DIFF_UI_PANEL_PAD_PX: u32 = 8;
/// Crisp border color drawn around masked ignore regions on the center `Diff` panel.
pub const DIFF_UI_MASK_BORDER_RGBA: [u8; 4] = [148, 163, 184, 255];

const MAX_DIFF_IMAGE_PIXELS: u64 = 64_000_000;
const MAX_DIFF_REF_LEN: usize = 256;

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// 1. Git Ref Range Validation & Dual Detached Worktree Manager
// ---------------------------------------------------------------------------

/// Git range operator parsed from a `diff-ui` ref specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffRangeKind {
    /// `<base>..<head>` direct comparison between two refs.
    TwoDot,
    /// `<base>...<head>` comparison using the merge base of `<base>` and `<head>`.
    ThreeDot,
    /// Single `<base>` ref with `<head>` defaulted to `HEAD`.
    SingleBase,
}

/// Validated git ref pair parsed by [`parse_diff_ui_range`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffUiRefRange {
    pub base_ref: String,
    pub head_ref: String,
    pub kind: DiffRangeKind,
    pub raw_spec: String,
}

/// Validate a single git ref for safe non-shell `git` invocation.
///
/// Rejects empty strings, leading `-` option flags, path traversal (`..`, leading/trailing `/`),
/// whitespace, control characters, and shell metacharacters.
pub fn validate_diff_ui_git_ref(raw: &str) -> Result<()> {
    if raw.is_empty() {
        bail!("git ref must not be empty");
    }
    if raw.len() > MAX_DIFF_REF_LEN {
        bail!("git ref exceeds maximum length ({MAX_DIFF_REF_LEN} bytes)");
    }
    if raw.starts_with('-') {
        bail!("git ref '{raw}' must not start with '-' (option flag rejected)");
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        bail!("git ref '{raw}' must not start or end with '.'");
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        bail!("git ref '{raw}' must not start or end with '/'");
    }
    if raw.starts_with('~') || raw.starts_with('^') {
        bail!("git ref '{raw}' must not start with '~' or '^'");
    }
    if raw.contains("..") {
        bail!("git ref '{raw}' contains forbidden '..' sequence");
    }
    if raw.contains("//") {
        bail!("git ref '{raw}' contains consecutive slashes '//'");
    }
    if raw.contains("@{") || raw.ends_with(".lock") {
        bail!("git ref '{raw}' contains disallowed reflog or lock syntax");
    }
    for ch in raw.chars() {
        if ch.is_whitespace() || ch.is_control() {
            bail!("git ref '{raw}' contains whitespace or control characters");
        }
        let allowed = ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-' | '~' | '^');
        if !allowed {
            bail!("git ref '{raw}' contains disallowed character '{ch}'");
        }
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.ends_with(".lock") {
            bail!("git ref '{raw}' contains invalid path segment '{segment}'");
        }
    }
    Ok(())
}

/// Parse `<base>..<head>`, `<base>...<head>`, or `<base>` (head defaults to `HEAD`).
///
/// Strictly rejects empty refs, leading `-` flags, whitespace, `..` traversal, and shell
/// metacharacters.
pub fn parse_diff_ui_range(spec: &str) -> Result<DiffUiRefRange> {
    if spec.is_empty() {
        bail!("diff-ui ref range must not be empty");
    }
    if spec.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("diff-ui ref range '{spec}' must not contain whitespace or control characters");
    }
    if spec.contains("../")
        || spec.contains("/..")
        || spec.starts_with("..")
        || spec.ends_with("..")
    {
        bail!("diff-ui ref range '{spec}' contains path traversal or missing ref boundary");
    }

    let (base_ref, head_ref, kind) = if let Some((base, head)) = spec.split_once("...") {
        (base.to_string(), head.to_string(), DiffRangeKind::ThreeDot)
    } else if let Some((base, head)) = spec.split_once("..") {
        (base.to_string(), head.to_string(), DiffRangeKind::TwoDot)
    } else {
        (
            spec.to_string(),
            "HEAD".to_string(),
            DiffRangeKind::SingleBase,
        )
    };

    validate_diff_ui_git_ref(&base_ref)
        .with_context(|| format!("invalid base ref in range '{spec}'"))?;
    validate_diff_ui_git_ref(&head_ref)
        .with_context(|| format!("invalid head ref in range '{spec}'"))?;

    Ok(DiffUiRefRange {
        base_ref,
        head_ref,
        kind,
        raw_spec: spec.to_string(),
    })
}

fn ensure_path_not_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!("refusing symlinked path '{}'", path.display());
    }
    Ok(())
}

fn run_git_capture(repo_root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .with_context(|| format!("invoking git {:?}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("git {} failed: {stderr}", args.join(" "));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn resolve_commit_sha(repo_root: &Path, git_ref: &str) -> Result<String> {
    validate_diff_ui_git_ref(git_ref)?;
    let spec = format!("{git_ref}^{{commit}}");
    let sha = run_git_capture(repo_root, &["rev-parse", "--verify", &spec])
        .with_context(|| format!("resolving git commit for ref '{git_ref}'"))?;
    if sha.is_empty() {
        bail!("git rev-parse returned empty commit for ref '{git_ref}'");
    }
    Ok(sha)
}

fn force_remove_worktree(repo_root: &Path, worktree_dir: &Path) {
    let remove_res = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["worktree", "remove", "--force"])
        .arg(worktree_dir)
        .output();
    drop(remove_res);
    if worktree_dir.exists() {
        let rm_res = fs::remove_dir_all(worktree_dir);
        drop(rm_res);
    }
}

fn prune_git_worktrees(repo_root: &Path) {
    let prune_res = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["worktree", "prune"])
        .output();
    drop(prune_res);
}

/// Pair of isolated detached `git worktree` checkouts (`base` and `head`) owned by a single
/// `diff-ui` run under a confined scratch root.
///
/// Always removes both worktrees, deletes the scratch run directory, and runs `git worktree prune`
/// in [`Drop`] (and on explicit [`Self::cleanup`]), never mutating the caller's working tree.
#[derive(Debug)]
pub struct DiffUiWorktreePair {
    repo_root: PathBuf,
    run_dir: PathBuf,
    base_dir: PathBuf,
    head_dir: PathBuf,
    base_ref: String,
    head_ref: String,
    base_commit: String,
    head_commit: String,
    cleaned_up: bool,
}

impl DiffUiWorktreePair {
    /// Create two isolated detached `git worktree` checkouts for `base_ref` and `head_ref` under
    /// `scratch_root`.
    pub fn checkout(
        repo_root: &Path,
        base_ref: &str,
        head_ref: &str,
        scratch_root: &Path,
    ) -> Result<Self> {
        validate_diff_ui_git_ref(base_ref)?;
        validate_diff_ui_git_ref(head_ref)?;
        let canon_repo = validate_git_repo_root(repo_root)?;
        let base_commit = resolve_commit_sha(&canon_repo, base_ref)?;
        let head_commit = resolve_commit_sha(&canon_repo, head_ref)?;
        Self::checkout_resolved(
            canon_repo,
            base_ref.to_string(),
            head_ref.to_string(),
            base_commit,
            head_commit,
            scratch_root,
        )
    }

    /// Checkout a parsed [`DiffUiRefRange`], resolving `git merge-base` for `...` three-dot ranges.
    pub fn checkout_range(
        repo_root: &Path,
        range: &DiffUiRefRange,
        scratch_root: &Path,
    ) -> Result<Self> {
        validate_diff_ui_git_ref(&range.base_ref)?;
        validate_diff_ui_git_ref(&range.head_ref)?;
        let canon_repo = validate_git_repo_root(repo_root)?;
        let head_commit = resolve_commit_sha(&canon_repo, &range.head_ref)?;
        let base_commit = match range.kind {
            DiffRangeKind::ThreeDot => {
                let raw_base = resolve_commit_sha(&canon_repo, &range.base_ref)?;
                run_git_capture(&canon_repo, &["merge-base", &raw_base, &head_commit])
                    .with_context(|| {
                        format!(
                            "computing git merge-base for '{}' and '{}'",
                            range.base_ref, range.head_ref
                        )
                    })?
            }
            DiffRangeKind::TwoDot | DiffRangeKind::SingleBase => {
                resolve_commit_sha(&canon_repo, &range.base_ref)?
            }
        };
        Self::checkout_resolved(
            canon_repo,
            range.base_ref.clone(),
            range.head_ref.clone(),
            base_commit,
            head_commit,
            scratch_root,
        )
    }

    fn checkout_resolved(
        canon_repo: PathBuf,
        base_ref: String,
        head_ref: String,
        base_commit: String,
        head_commit: String,
        scratch_root: &Path,
    ) -> Result<Self> {
        ensure_path_not_symlink(scratch_root)?;
        fs::create_dir_all(scratch_root)
            .with_context(|| format!("creating scratch root {}", scratch_root.display()))?;
        let canon_scratch = fs::canonicalize(scratch_root)
            .with_context(|| format!("canonicalizing scratch root {}", scratch_root.display()))?;

        let unique = Uuid::new_v4().simple().to_string();
        let run_dir = canon_scratch.join(format!(
            "xcloom-diff-ui-{}-{}",
            std::process::id(),
            &unique[..12]
        ));
        if !run_dir.starts_with(&canon_scratch) {
            bail!(
                "scratch run directory '{}' escaped scratch root '{}'",
                run_dir.display(),
                canon_scratch.display()
            );
        }
        fs::create_dir_all(&run_dir)
            .with_context(|| format!("creating diff-ui scratch dir {}", run_dir.display()))?;

        let base_dir = run_dir.join("base");
        let head_dir = run_dir.join("head");

        let mut pair = Self {
            repo_root: canon_repo,
            run_dir,
            base_dir,
            head_dir,
            base_ref,
            head_ref,
            base_commit,
            head_commit,
            cleaned_up: false,
        };

        let base_add = Command::new("git")
            .arg("-C")
            .arg(&pair.repo_root)
            .args(["worktree", "add", "--detach"])
            .arg(&pair.base_dir)
            .arg(&pair.base_commit)
            .output()
            .context("running git worktree add for base ref")?;
        if !base_add.status.success() {
            let stderr = String::from_utf8_lossy(&base_add.stderr).trim().to_string();
            let clean_res = pair.cleanup();
            drop(clean_res);
            bail!(
                "git worktree add failed for base '{}' ({}): {stderr}",
                pair.base_ref,
                pair.base_commit
            );
        }

        let head_add = Command::new("git")
            .arg("-C")
            .arg(&pair.repo_root)
            .args(["worktree", "add", "--detach"])
            .arg(&pair.head_dir)
            .arg(&pair.head_commit)
            .output()
            .context("running git worktree add for head ref")?;
        if !head_add.status.success() {
            let stderr = String::from_utf8_lossy(&head_add.stderr).trim().to_string();
            let clean_res = pair.cleanup();
            drop(clean_res);
            bail!(
                "git worktree add failed for head '{}' ({}): {stderr}",
                pair.head_ref,
                pair.head_commit
            );
        }

        Ok(pair)
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    pub fn base_path(&self) -> &Path {
        &self.base_dir
    }

    pub fn head_path(&self) -> &Path {
        &self.head_dir
    }

    pub fn base_ref(&self) -> &str {
        &self.base_ref
    }

    pub fn head_ref(&self) -> &str {
        &self.head_ref
    }

    pub fn base_commit(&self) -> &str {
        &self.base_commit
    }

    pub fn head_commit(&self) -> &str {
        &self.head_commit
    }

    /// Explicitly remove both detached worktrees, delete the scratch run directory, and prune
    /// stale git worktree metadata. Safe to call more than once.
    pub fn cleanup(&mut self) -> Result<()> {
        if self.cleaned_up {
            return Ok(());
        }
        self.cleaned_up = true;
        force_remove_worktree(&self.repo_root, &self.base_dir);
        force_remove_worktree(&self.repo_root, &self.head_dir);
        let remove_res = if self.run_dir.exists() {
            fs::remove_dir_all(&self.run_dir)
                .with_context(|| format!("removing scratch run dir {}", self.run_dir.display()))
        } else {
            Ok(())
        };
        prune_git_worktrees(&self.repo_root);
        remove_res
    }
}

impl Drop for DiffUiWorktreePair {
    fn drop(&mut self) {
        let clean_res = self.cleanup();
        drop(clean_res);
    }
}

fn validate_git_repo_root(repo_root: &Path) -> Result<PathBuf> {
    if !repo_root.exists() {
        bail!("repository root does not exist: {}", repo_root.display());
    }
    let canon = fs::canonicalize(repo_root)
        .with_context(|| format!("canonicalizing repository root {}", repo_root.display()))?;
    let top = run_git_capture(&canon, &["rev-parse", "--show-toplevel"])
        .with_context(|| format!("'{}' is not a git repository", canon.display()))?;
    if top.is_empty() {
        bail!("'{}' is not a git repository", canon.display());
    }
    Ok(canon)
}
