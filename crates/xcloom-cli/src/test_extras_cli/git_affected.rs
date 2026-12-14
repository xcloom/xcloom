//! Git changed-file discovery, scheme-scoped `--affected` selection, and Swift Testing
//! declaration indexing for `xcloom test`.

use super::{affected_scope, AffectedSelection};
use crate::devux::test_direct_helpers::test_container_path;
use crate::devux::TestArgs;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_canvas::parse_diff_ui_range;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_direct::{compute_affected_test_targets, AffectedTestsRequest};
use xcloom_worker::scheme_discovery::discover_test_target;

/// Collect repo-relative changed file paths for a validated git ref range (e.g. `HEAD~1..HEAD`,
/// `main..HEAD`, `main...HEAD`, or `<base>`).
fn collect_git_changed_files(top: &Path, range_spec: &str) -> Result<Vec<String>> {
    let parsed = parse_diff_ui_range(range_spec)
        .with_context(|| format!("validating `--affected` git range '{range_spec}'"))?;
    let diff_spec = match parsed.kind {
        xcloom_canvas::DiffRangeKind::ThreeDot => {
            format!("{}...{}", parsed.base_ref, parsed.head_ref)
        }
        xcloom_canvas::DiffRangeKind::TwoDot | xcloom_canvas::DiffRangeKind::SingleBase => {
            format!("{}..{}", parsed.base_ref, parsed.head_ref)
        }
    };

    // A move can affect two targets. Ask Git for the deletion and the addition.
    let out = Command::new("git")
        .arg("-C")
        .arg(top)
        .args([
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            &diff_spec,
            "--",
        ])
        .output()
        .with_context(|| format!("running `git diff --name-only {diff_spec}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "git diff --name-only {diff_spec} failed in '{}': {stderr}",
            top.display()
        );
    }

    Ok(std::str::from_utf8(&out.stdout)
        .context("Git returned a non-UTF-8 path. Run the full suite without affected selection")?
        .split_terminator('\0')
        .map(String::from)
        .collect())
}

/// Resolve the Git root once, including when --repo points into a monorepo.
fn git_toplevel(dir: &Path) -> Result<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("running `git rev-parse --show-toplevel`")?;
    if !out.status.success() {
        return Err(crate::output::CliError::err(
            "usage_error",
            format!(
                "affected test selection needs a Git work tree at '{}'. Run without --affected and --affected-worktree or from a Git checkout",
                dir.display()
            ),
        ));
    }
    let top = std::str::from_utf8(&out.stdout)?.trim_end_matches(['\r', '\n']);
    Ok(fs::canonicalize(top)?)
}

/// `git diff --name-only` prints paths relative to the work tree top level; the affected-tests
/// graph keys files relative to the confine root. Re-express each path against `root` and drop
/// files outside it, which no target of this build can read.
pub(crate) fn rebase_changed_files(
    toplevel: &Path,
    root: &Path,
    files: Vec<String>,
) -> Vec<String> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    files
        .into_iter()
        .filter_map(|f| {
            toplevel
                .join(&f)
                .strip_prefix(&root)
                .ok()
                .map(|rel| rel.to_string_lossy().into_owned())
        })
        .collect()
}

/// Compute the selective affected test targets report for `repo_real` from the requested change sets,
/// kept to the testables of the scheme the run uses.
pub(crate) fn compute_affected_for_args(
    repo_real: &Path,
    args: &TestArgs,
    vcfg: Option<&XCLoomRepoConfig>,
    layout: &mut crate::devux::test_direct_helpers::LocalTestProjectLayout,
) -> Result<AffectedSelection> {
    let mut req = affected_request(repo_real, args, vcfg, layout.platform);
    let root = fs::canonicalize(&req.repo_root).unwrap_or_else(|_| req.repo_root.clone());
    let top = git_toplevel(repo_real)?;
    let range = args.affected.as_deref().map(str::trim).map(|r| match r {
        "" => "HEAD~1..HEAD",
        other => other,
    });
    let mut paths = Vec::new();
    if let Some(spec) = range {
        paths = collect_git_changed_files(&top, spec)?;
    }
    if args.affected_worktree {
        paths.extend(crate::scanner::worktree_changed_paths(&top, repo_real)?);
    }
    paths.sort_unstable();
    paths.dedup();
    let changed = rebase_changed_files(&top, &root, paths);
    // The graph normalizes surrounding whitespace and backslashes. Never
    // silently attribute an ambiguous Git path to a different target.
    if changed
        .iter()
        .any(|p| p.trim() != p || p.contains(['\\', '\u{fffd}']))
    {
        bail!("ambiguous Git path in affected selection. Run the full suite without affected selection");
    }
    // Snapshot Git first: generation can write project files, but those are not user edits.
    // Read membership only after generation, including for committed ranges.
    if !changed.is_empty() && layout.prepare(repo_real, args, vcfg)? {
        req.project_or_workspace_path = test_container_path(repo_real, vcfg);
        req.platform = layout.platform;
    }
    let (kept, ignored) = affected_scope::split_other_project_changes(&root, repo_real, changed);
    req.changed_files = kept;
    let (report, packages) = xcloom_direct::affected::compute_affected_test_targets_with_packages(
        &req, false,
    )
    .map_err(|err| {
        if crate::output::error_code(&err) == "runtime_error" {
            crate::output::CliError::err(
                "affected_graph_unavailable",
                format!("Cannot map changes to test targets: {err:#}"),
            )
        } else {
            err
        }
    })?;
    let mut sel = AffectedSelection::unscoped(report);
    sel.git_range = range.map(String::from);
    sel.worktree = args.affected_worktree;
    sel.ignored_changed_files = ignored;
    let hint = req.scheme.as_deref().unwrap_or_default();
    let dropped = if !layout.standalone_spm
        && let Ok(target) = discover_test_target(repo_real, vcfg, hint, req.platform, None)
    {
        let testables =
            scheme_testable_names(repo_real, &root, &target.container_args, &target.scheme);
        let dropped = affected_scope::restrict_to_scheme(&mut sel.report, &testables);
        if !testables.is_empty() || !dropped.is_empty() {
            sel.scheme = Some(target.scheme);
        }
        dropped
    } else {
        if !layout.standalone_spm && !sel.report.excluded_affected_targets.is_empty() {
            sel.scheme = req.scheme;
        }
        std::mem::take(&mut sel.report.excluded_affected_targets)
    };
    sel.not_in_scheme = affected_scope::describe_not_in_scheme(&root, &packages, &dropped);
    Ok(sel)
}

/// The affected-tests graph request for `repo_real` with no changed files yet. Its `repo_root`
/// is the boundary the build uses, so local packages a monorepo app references with `../`
/// paths are part of the graph instead of an `outside source_root` error.
fn affected_request(
    repo_real: &Path,
    args: &TestArgs,
    vcfg: Option<&XCLoomRepoConfig>,
    platform: ApplePlatform,
) -> AffectedTestsRequest {
    let container = test_container_path(repo_real, vcfg);
    let root = xcloom_direct::resolve_trusted_project_confine_root(
        repo_real,
        &container,
        vcfg,
        args.untrusted_pr,
    );
    let scheme = args.requested_scheme(vcfg).map(String::from);
    AffectedTestsRequest::new(root, container, scheme, platform, Vec::new())
}

/// Swift Testing declarations of the project at `repo_real`, each tied to the test target that
/// compiles its file: from the project graph `--affected` uses, else from the scheme's
/// `testables` (the only one, or the one named like a folder the file is in).
pub(crate) fn swift_testing_index_for_repo(
    repo_real: &Path,
    args: &TestArgs,
    vcfg: Option<&XCLoomRepoConfig>,
    platform: ApplePlatform,
    testables: &[String],
) -> crate::swift_testing_index::SwiftTestingIndex {
    let mut index = crate::swift_testing_index::SwiftTestingIndex::scan_repo(repo_real);
    let files = index.files();
    if files.is_empty() {
        return index;
    }
    let repo_canon = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    let mut owners: Vec<(String, String)> = Vec::new();
    let mut req = affected_request(repo_real, args, vcfg, platform);
    // Graph paths are relative to the request root; keep each file's repo-relative name.
    let graph_names: Vec<(String, String)> = files
        .iter()
        .filter_map(|f| {
            rebase_changed_files(&repo_canon, &req.repo_root, vec![f.clone()])
                .pop()
                .map(|g| (f.clone(), g))
        })
        .collect();
    req.changed_files = graph_names.iter().map(|(_, g)| g.clone()).collect();
    if let Ok(report) = compute_affected_test_targets(&req) {
        // A test file compiled by target T is reported as `<file> -> T`.
        for (target, lines) in &report.reasons {
            for (f, g) in &graph_names {
                if lines.contains(&format!("{g} -> {target}")) {
                    owners.push((f.clone(), target.clone()));
                }
            }
        }
    }
    for f in &files {
        if owners.iter().any(|(owned, _)| owned == f) {
            continue;
        }
        let in_folder: Vec<&String> = testables
            .iter()
            .filter(|t| {
                Path::new(f)
                    .components()
                    .any(|c| c.as_os_str() == t.as_str())
            })
            .collect();
        let owner = match (testables, in_folder.as_slice()) {
            ([only], _) => Some(only),
            (_, [only]) => Some(*only),
            _ => None,
        };
        if let Some(t) = owner {
            owners.push((f.clone(), t.clone()));
        }
    }
    index.set_file_targets(&owners);
    index
}

/// Test targets `scheme` runs, from its `.xcscheme` in the `-project` or `-workspace`
/// container xcodebuild is given, confined to `confine_root`.
pub(crate) fn scheme_testable_names(
    repo_real: &Path,
    confine_root: &Path,
    container_args: &[String],
    scheme: &str,
) -> Vec<String> {
    match container_args {
        [flag, path] if flag == "-project" || flag == "-workspace" => {
            xcloom_direct::xcscheme::container_test_config(
                &repo_real.join(path),
                scheme,
                confine_root,
            )
            .map(|config| config.testable_names)
            .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}
