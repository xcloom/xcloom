//! Developer disk audit and safe pruner CLI (`xcloom disk`) and MCP (`xcloom_disk`) handlers.

use crate::output::{CliError, Output};
use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::disk::{
    prune_developer_disk, render_disk_audit_markdown, render_disk_audit_table,
    render_disk_prune_summary, scan_developer_disk, DiskCategory, DiskPruneOptions, DiskRoots,
    DiskScanOptions,
};

/// CLI arguments for `xcloom disk`.
#[derive(Args, Debug, Clone)]
pub struct DiskArgs {
    /// Optional disk subcommand (`audit` or `prune`; omit for a read-only audit)
    #[command(subcommand)]
    pub sub: Option<DiskSub>,
    /// Render the audit report as GitHub-Flavored Markdown
    #[arg(long)]
    pub markdown: bool,
    /// Query `xcrun simctl list devices -j` to detect booted and unavailable simulators
    #[arg(long = "probe-simctl")]
    pub probe_simctl: bool,
    /// Restrict the audit to specific categories (`derived_data`, `sim_devices_unavailable`, `sim_caches`, `ios_device_support`, `xcode_previews`, `archives`, `swiftpm_cache`, `xcloom_cas`; repeatable)
    #[arg(long = "category", value_name = "CATEGORY")]
    pub category: Vec<String>,
    /// Print the audit report as JSON
    #[arg(long)]
    pub json: bool,
}

/// Subcommands under `xcloom disk`.
#[derive(Subcommand, Debug, Clone)]
pub enum DiskSub {
    /// Audit Apple developer caches, DerivedData, simulator storage, and XCLoom CAS (read-only)
    Audit {
        /// Render the audit report as GitHub-Flavored Markdown
        #[arg(long)]
        markdown: bool,
        /// Query `xcrun simctl list devices -j` to detect booted and unavailable simulators
        #[arg(long = "probe-simctl")]
        probe_simctl: bool,
        /// Restrict the audit to specific categories (repeatable)
        #[arg(long = "category", value_name = "CATEGORY")]
        category: Vec<String>,
        /// Print the audit report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Prune reclaimable developer caches safely (defaults to dry-run; pass `--apply` to delete)
    Prune {
        /// Restrict pruning strictly to `PruneSafety::Safe` entries (default; never deletes Xcode Archives)
        #[arg(long)]
        safe: bool,
        /// Execute deletions on disk instead of dry-run preview
        #[arg(long)]
        apply: bool,
        /// Allow pruning `ManualReview` Xcode Archives when `--category archives` is explicitly passed
        #[arg(long = "unsafe-include-archives", conflicts_with = "safe")]
        unsafe_include_archives: bool,
        /// Categories to prune (`derived_data`, `sim_devices_unavailable`, `sim_caches`, `ios_device_support`, `xcode_previews`, `archives`, `swiftpm_cache`, `xcloom_cas`; repeatable)
        #[arg(long = "category", value_name = "CATEGORY")]
        category: Vec<String>,
        /// Only prune entries modified more than N days ago
        #[arg(long = "older-than-days", value_name = "DAYS")]
        older_than_days: Option<u64>,
        /// Query `xcrun simctl list devices -j` before pruning to protect booted simulators
        #[arg(long = "probe-simctl")]
        probe_simctl: bool,
        /// Print the prune plan or receipt as JSON
        #[arg(long)]
        json: bool,
    },
}

fn push_unique_root(roots: &mut Vec<PathBuf>, path: PathBuf) {
    if !roots.contains(&path) {
        roots.push(path.clone());
    }
    if let Ok(canon) = fs::canonicalize(&path)
        && !roots.contains(&canon)
    {
        roots.push(canon);
    }
}

fn collect_git_worktree_roots_for_dir(dir: &Path, roots: &mut Vec<PathBuf>) {
    push_unique_root(roots, dir.to_path_buf());
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !raw.is_empty() {
            push_unique_root(roots, PathBuf::from(raw));
        }
    }
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["worktree", "list", "--porcelain"])
        .output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(wt) = line.strip_prefix("worktree ") {
                let trimmed = wt.trim();
                if !trimmed.is_empty() {
                    push_unique_root(roots, PathBuf::from(trimmed));
                }
            }
        }
    }
}

fn discover_active_worktree_roots(
    extra_repo_dir: Option<&Path>,
    include_cwd_worktrees: bool,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(repo) = extra_repo_dir {
        collect_git_worktree_roots_for_dir(repo, &mut roots);
    }
    if include_cwd_worktrees && let Ok(cwd) = std::env::current_dir() {
        collect_git_worktree_roots_for_dir(&cwd, &mut roots);
    }
    roots
}

fn parse_categories(raw: &[String]) -> Result<Vec<DiskCategory>> {
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let cat = DiskCategory::parse(part)?;
            if !out.contains(&cat) {
                out.push(cat);
            }
        }
    }
    Ok(out)
}

fn build_scan_options(
    roots: DiskRoots,
    probe_simctl: bool,
    raw_categories: &[String],
    include_cwd_worktrees: bool,
    extra_repo_dir: Option<&Path>,
) -> Result<DiskScanOptions> {
    let mut opts = DiskScanOptions::with_roots(roots);
    opts.query_simctl = probe_simctl;
    opts.categories = parse_categories(raw_categories)?;
    if include_cwd_worktrees || extra_repo_dir.is_some() {
        opts.active_worktree_roots =
            discover_active_worktree_roots(extra_repo_dir, include_cwd_worktrees);
    }
    Ok(opts)
}

fn parse_opt_bool_strict(args_obj: &Value, key: &str) -> Result<Option<bool>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => bail!("xcloom_disk: argument `{key}` must be a boolean"),
    }
}

fn parse_opt_u64_strict(args_obj: &Value, key: &str) -> Result<Option<u64>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| {
            anyhow::anyhow!("xcloom_disk: argument `{key}` must be a non-negative integer")
        }),
        Some(_) => bail!("xcloom_disk: argument `{key}` must be a non-negative integer"),
    }
}

fn parse_opt_string_strict(args_obj: &Value, key: &str) -> Result<Option<String>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => bail!("xcloom_disk: argument `{key}` must be a string"),
    }
}

pub(crate) fn resolve_cli_disk_roots() -> DiskRoots {
    if let Ok(override_home) = std::env::var("XCLOOM_DISK_HOME") {
        let trimmed = override_home.trim();
        if !trimmed.is_empty() {
            return DiskRoots::from_home_with_cache_env(Path::new(trimmed));
        }
    }
    DiskRoots::default_macos()
}

/// Scan only `categories` (e.g. `xcloom_cas`, `swiftpm_cache`) under this user's cache roots,
/// without asking `simctl`; `xcloom cache stats` reports local cache size with it.
pub(crate) fn scan_cache_categories(
    categories: &[&str],
) -> Result<xcloom_core::disk::DiskAuditReport> {
    scan_cache_categories_in(resolve_cli_disk_roots(), categories)
}

/// [`scan_cache_categories`] under explicit `roots`.
pub(crate) fn scan_cache_categories_in(
    roots: DiskRoots,
    categories: &[&str],
) -> Result<xcloom_core::disk::DiskAuditReport> {
    let raw: Vec<String> = categories.iter().map(|c| c.to_string()).collect();
    let opts = build_scan_options(roots, false, &raw, false, None)?;
    scan_developer_disk(&opts)
}

pub(crate) fn run_disk_cmd(args: DiskArgs, out: Output) -> Result<()> {
    let roots = resolve_cli_disk_roots();
    let include_cwd = std::env::var_os("XCLOOM_DISK_HOME").is_none();
    match args.sub {
        None => {
            let as_json = out.json_with(args.json);
            let query_simctl = args.probe_simctl || include_cwd;
            let scan_opts =
                build_scan_options(roots, query_simctl, &args.category, include_cwd, None)?;
            let report = scan_developer_disk(&scan_opts)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if args.markdown {
                println!("{}", render_disk_audit_markdown(&report));
            } else {
                println!("{}", render_disk_audit_table(&report));
            }
        }
        Some(DiskSub::Audit {
            markdown,
            probe_simctl,
            category,
            json: sub_json,
        }) => {
            let as_json = out.json_with(sub_json);
            let query_simctl = probe_simctl || include_cwd;
            let scan_opts = build_scan_options(roots, query_simctl, &category, include_cwd, None)?;
            let report = scan_developer_disk(&scan_opts)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if markdown {
                println!("{}", render_disk_audit_markdown(&report));
            } else {
                println!("{}", render_disk_audit_table(&report));
            }
        }
        Some(DiskSub::Prune {
            safe: _safe,
            apply,
            unsafe_include_archives,
            category,
            older_than_days,
            probe_simctl,
            json: sub_json,
        }) => {
            let as_json = out.json_with(sub_json);
            let query_simctl = probe_simctl || include_cwd;
            let scan = build_scan_options(roots, query_simctl, &[], include_cwd, None)?;
            let expanded_categories: Vec<String> = category
                .iter()
                .flat_map(|s| s.split(','))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let prune_opts = DiskPruneOptions {
                scan,
                dry_run: !apply,
                safe_only: !unsafe_include_archives,
                categories: expanded_categories,
                older_than_days,
            };
            let report = prune_developer_disk(&prune_opts)?;
            let failure = (!report.errors.is_empty()).then(|| {
                let details: Vec<String> = report
                    .errors
                    .iter()
                    .map(|e| format!("{}: {}", e.path.display(), e.message))
                    .collect();
                format!(
                    "xcloom disk prune reported {} error(s): {}",
                    report.errors.len(),
                    details.join("; ")
                )
            });
            if as_json {
                crate::output::emit_json_report(
                    &report,
                    failure.as_deref().map(|m| ("disk_prune_failed", m)),
                )?;
            } else {
                println!("{}", render_disk_prune_summary(&report));
            }
            if let Some(msg) = failure {
                return Err(CliError::err("disk_prune_failed", msg));
            }
        }
    }
    Ok(())
}

/// Dispatch MCP `xcloom_disk` (`action: "scan" | "prune"`).
pub(crate) fn run_mcp_disk(args_obj: &Value) -> Result<String> {
    let roots = resolve_cli_disk_roots();
    let include_cwd = std::env::var_os("XCLOOM_DISK_HOME").is_none();
    run_mcp_disk_with_roots(args_obj, roots, include_cwd)
}

pub(crate) fn run_mcp_disk_with_roots(
    args_obj: &Value,
    roots: DiskRoots,
    include_cwd_worktrees: bool,
) -> Result<String> {
    let action = parse_opt_string_strict(args_obj, "action")?.unwrap_or_else(|| "scan".to_string());
    let repo_dir = parse_opt_string_strict(args_obj, "repo_dir")?.map(PathBuf::from);
    if let Some(ref rd) = repo_dir
        && !rd.is_dir()
    {
        bail!(
            "xcloom_disk: `repo_dir` '{}' is not an existing directory",
            rd.display()
        );
    }
    let categories: Vec<String> = match args_obj.get("categories") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    anyhow::anyhow!("argument `categories` entries must be strings")
                })?;
                if !s.trim().is_empty() {
                    out.push(s.trim().to_string());
                }
            }
            out
        }
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        Some(_) => bail!("argument `categories` must be an array of strings"),
    };
    let probe_simctl =
        parse_opt_bool_strict(args_obj, "probe_simctl")?.unwrap_or(include_cwd_worktrees);

    match action.as_str() {
        "scan" | "audit" => {
            let markdown = parse_opt_bool_strict(args_obj, "markdown")?.unwrap_or(false);
            let scan_opts = build_scan_options(
                roots,
                probe_simctl,
                &categories,
                include_cwd_worktrees,
                repo_dir.as_deref(),
            )?;
            let report = scan_developer_disk(&scan_opts)?;
            if markdown {
                return Ok(render_disk_audit_markdown(&report));
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "prune" => {
            let apply = parse_opt_bool_strict(args_obj, "apply")?.unwrap_or(false);
            let unsafe_include_archives =
                parse_opt_bool_strict(args_obj, "unsafe_include_archives")?.unwrap_or(false);
            let safe = parse_opt_bool_strict(args_obj, "safe")?;
            if safe == Some(true) && unsafe_include_archives {
                bail!("xcloom_disk(prune): `safe: true` cannot be combined with `unsafe_include_archives: true`");
            }
            // Never allow `safe: false` alone to delete Xcode Archives without explicit
            // `unsafe_include_archives: true`.
            let safe_only = !unsafe_include_archives;
            let older_than_days = parse_opt_u64_strict(args_obj, "older_than_days")?;
            let scan = build_scan_options(
                roots,
                probe_simctl,
                &[],
                include_cwd_worktrees,
                repo_dir.as_deref(),
            )?;
            let prune_opts = DiskPruneOptions {
                scan,
                dry_run: !apply,
                safe_only,
                categories,
                older_than_days,
            };
            let report = prune_developer_disk(&prune_opts)?;
            let mut doc = serde_json::to_value(&report)?;
            if let Some(obj) = doc.as_object_mut() {
                obj.insert(
                    "summary".to_string(),
                    json!(render_disk_prune_summary(&report)),
                );
            }
            Ok(serde_json::to_string_pretty(&doc)?)
        }
        other => bail!("unknown xcloom_disk action '{other}' (expected 'scan' or 'prune')"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn backdate_path(path: &Path, age_secs: u64) {
        let target_ts = SystemTime::now()
            .checked_sub(Duration::from_secs(age_secs))
            .unwrap_or(UNIX_EPOCH);
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let secs = target_ts
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as libc::time_t)
                .unwrap_or(0);
            let tv = [
                libc::timeval {
                    tv_sec: secs,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: secs,
                    tv_usec: 0,
                },
            ];
            let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
            unsafe {
                let rc = libc::utimes(c_path.as_ptr(), tv.as_ptr());
                assert_eq!(rc, 0, "utimes failed for {}", path.display());
            }
        }
        #[cfg(not(unix))]
        if path.is_file() {
            let f = fs::OpenOptions::new().write(true).open(path).unwrap();
            f.set_modified(target_ts).unwrap();
        }
    }

    fn seed_temp_disk_home(root: &Path) -> DiskRoots {
        let roots = DiskRoots::from_home(root);
        let sim_cache_item = roots.sim_caches_dir.join("dyld-old");
        fs::create_dir_all(&sim_cache_item).unwrap();
        let cache_file = sim_cache_item.join("cache.bin");
        fs::write(&cache_file, vec![0xAB; 4096]).unwrap();
        // Backdate > 24h so recent-mtime protection never blocks pruning in tests.
        backdate_path(&cache_file, 48 * 3600);
        backdate_path(&sim_cache_item, 48 * 3600);

        let archive_item = roots.archives_dir.join("2026-11-01/Demo.xcarchive");
        fs::create_dir_all(&archive_item).unwrap();
        let plist_p = archive_item.join("Info.plist");
        fs::write(&plist_p, b"<plist/>").unwrap();
        backdate_path(&plist_p, 48 * 3600);
        backdate_path(&archive_item, 48 * 3600);
        backdate_path(&roots.archives_dir.join("2026-11-01"), 48 * 3600);
        roots
    }

    #[test]
    fn mcp_disk_scan_and_prune_default_safe_dry_run_and_apply_deletes_only_safe() {
        let td = tempfile::tempdir().unwrap();
        let roots = seed_temp_disk_home(td.path());

        // 1. Scan reports both sim_caches (safe) and archives (manual_review).
        let scan_json: Value = serde_json::from_str(
            &run_mcp_disk_with_roots(&json!({ "action": "scan" }), roots.clone(), false).unwrap(),
        )
        .unwrap();
        assert!(scan_json["total_items"].as_u64().unwrap_or(0) >= 2);
        assert!(
            scan_json["total_reclaimable_logical_bytes"]
                .as_u64()
                .unwrap_or(0)
                >= 4096
        );

        // 2. Default prune is safe dry-run (never deletes anything).
        let dry_json: Value = serde_json::from_str(
            &run_mcp_disk_with_roots(&json!({ "action": "prune" }), roots.clone(), false).unwrap(),
        )
        .unwrap();
        assert_eq!(dry_json["dry_run"], json!(true));
        assert_eq!(dry_json["safe_only"], json!(true));
        assert_eq!(dry_json["deleted_paths"].as_array().unwrap().len(), 0);
        assert!(
            !dry_json["planned_paths"].as_array().unwrap().is_empty(),
            "expected safe cache to be planned: {dry_json}"
        );
        assert!(roots.sim_caches_dir.join("dyld-old").exists());
        assert!(roots.archives_dir.join("2026-11-01").exists());

        // 3. Apply safe prune deletes sim_caches but preserves ManualReview archives.
        let apply_json: Value = serde_json::from_str(
            &run_mcp_disk_with_roots(
                &json!({ "action": "prune", "apply": true }),
                roots.clone(),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(apply_json["dry_run"], json!(false));
        assert_eq!(apply_json["deleted_paths"].as_array().unwrap().len(), 1);
        assert!(!roots.sim_caches_dir.join("dyld-old").exists());
        assert!(
            roots.archives_dir.join("2026-11-01").exists(),
            "safe prune must never delete Xcode Archives"
        );
    }

    #[test]
    fn mcp_disk_safe_false_alone_never_deletes_archives_without_unsafe_flag() {
        let td = tempfile::tempdir().unwrap();
        let roots = seed_temp_disk_home(td.path());

        let res: Value = serde_json::from_str(
            &run_mcp_disk_with_roots(
                &json!({
                    "action": "prune",
                    "apply": true,
                    "safe": false,
                    "categories": ["archives"]
                }),
                roots.clone(),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(res["safe_only"], json!(true));
        assert_eq!(res["deleted_paths"].as_array().unwrap().len(), 0);
        assert!(
            roots.archives_dir.join("2026-11-01/Demo.xcarchive").exists(),
            "`safe: false` without `unsafe_include_archives: true` must never delete Xcode Archives"
        );
    }

    #[test]
    fn mcp_disk_rejects_wrong_json_types_strictly() {
        let td = tempfile::tempdir().unwrap();
        let roots = seed_temp_disk_home(td.path());

        for bad in [
            json!({ "action": "prune", "older_than_days": "30" }),
            json!({ "action": "prune", "older_than_days": -1 }),
            json!({ "action": "prune", "older_than_days": 30.0 }),
            json!({ "action": "prune", "apply": "true" }),
            json!({ "action": "prune", "safe": "false" }),
            json!({ "action": "prune", "unsafe_include_archives": 1 }),
            json!({ "action": "scan", "markdown": "yes" }),
            json!({ "action": "scan", "probe_simctl": "false" }),
            json!({ "action": "scan", "repo_dir": 123 }),
        ] {
            let err = run_mcp_disk_with_roots(&bad, roots.clone(), false)
                .expect_err(&format!("expected strict type rejection for {bad}"));
            assert!(
                format!("{err:#}").contains("must be"),
                "unexpected error for {bad}: {err:#}"
            );
        }
    }

    #[test]
    fn disk_active_worktree_discovery_includes_sibling_git_worktrees() {
        let td = tempfile::tempdir().unwrap();
        let main_repo = td.path().join("MainRepo");
        let sibling_wt = td.path().join("SiblingWt");
        fs::create_dir_all(&main_repo).unwrap();
        assert!(Command::new("git")
            .args([
                "-C",
                main_repo.to_str().unwrap(),
                "-c",
                "core.fsync=none",
                "init",
                "-q",
            ])
            .status()
            .unwrap()
            .success());
        let _ = fs::remove_dir_all(main_repo.join(".git/hooks"));
        fs::write(main_repo.join("README.md"), "hi\n").unwrap();
        assert!(Command::new("git")
            .args([
                "-C",
                main_repo.to_str().unwrap(),
                "-c",
                "core.fsync=none",
                "add",
                ".",
            ])
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args([
                "-C",
                main_repo.to_str().unwrap(),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.com",
                "-c",
                "core.fsync=none",
                "-c",
                "gc.auto=0",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "init",
            ])
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args([
                "-C",
                main_repo.to_str().unwrap(),
                "-c",
                "core.fsync=none",
                "worktree",
                "add",
                "-q",
                "--detach",
                sibling_wt.to_str().unwrap(),
                "HEAD",
            ])
            .status()
            .unwrap()
            .success());

        let discovered = discover_active_worktree_roots(Some(&main_repo), false);
        let canon_main = fs::canonicalize(&main_repo).unwrap();
        let canon_sib = fs::canonicalize(&sibling_wt).unwrap();
        assert!(
            discovered.contains(&canon_main),
            "missing main repo {canon_main:?} in {discovered:?}"
        );
        assert!(
            discovered.contains(&canon_sib),
            "missing sibling worktree {canon_sib:?} in {discovered:?}"
        );
    }
}
