//! `xcloom cache`: one place for the compilation cache on this machine and on the server.
//!
//! `gc`, `sync`, `serve` and `serve-plugin` run the same code as the older top-level `cas-gc`,
//! `cas sync-direct`, `cas serve` and `cas-serve`; `why` runs `cache-why` locally or asks the
//! server about one remote build. The older names stay callable but are hidden from `--help`
//! (`help_groups::CACHE_ALIASES`).

use crate::args::{CacheWhyArgs, CasServeArgs, CasSub, DirectCasServeArgs, DirectCasSyncArgs};
use crate::cloud_api::{
    cell, format_bytes, query_string, render_table, repo_filter_id, CloudApi, CloudConnArgs,
    FormatArgs,
};
use crate::output::CliError;
use crate::{CasGcCmdArgs, Output};
use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::io::IsTerminal;

#[derive(Subcommand)]
pub(crate) enum CacheSub {
    /// Show how much disk each folder of XCLoom's cache takes on this machine and how to clean it, or a repository's cache on the server with --remote
    Stats(CacheStatsArgs),
    /// List a repository's cache entries stored on the server
    List(CacheListArgs),
    /// Delete a repository's cache entries on the server (asks first unless --yes)
    Clear(CacheClearArgs),
    /// Explain cache misses: a remote build when given a `vx_...` build ID, else the latest local build
    #[command(mut_arg("target", |a| a.value_name("TARGET_OR_BUILD_ID").help(
        "A remote build ID (`vx_...`) to ask the server about, or an Xcode target name to scope the local report to"
    )))]
    Why(Box<CacheWhyCmdArgs>),
    /// Shrink the local compilation cache to a size and age limit
    Gc(Box<CasGcCmdArgs>),
    /// Push or pull direct-engine cache entries against a remote cache
    Sync(Box<DirectCasSyncArgs>),
    /// Run an HTTP remote cache server
    Serve(Box<DirectCasServeArgs>),
    /// Run the local Unix-socket LLVM CAS plugin server that xcodebuild connects to
    ServePlugin(Box<CasServeArgs>),
}

/// Cache kinds the server keeps per repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum CacheKind {
    #[value(name = "direct_cas")]
    DirectCas,
    #[value(name = "spm")]
    Spm,
    #[value(name = "all")]
    All,
}

impl CacheKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::DirectCas => "direct_cas",
            Self::Spm => "spm",
            Self::All => "all",
        }
    }
}

#[derive(Args)]
pub(crate) struct CacheStatsArgs {
    /// Ask the server for a repository's cache instead of measuring this machine
    #[arg(long)]
    pub(crate) remote: bool,
    /// With --remote: only this repository (project directory, `owner/name`, or repo id); default: every repository, with a per-repository table
    #[arg(long, requires = "remote")]
    pub(crate) repo: Option<String>,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct CacheListArgs {
    /// Only this repository: a project directory, `owner/name`, or a repo id (default: every repository)
    #[arg(long)]
    pub(crate) repo: Option<String>,
    /// Only entries of this kind
    #[arg(long, value_parser = ["direct_cas", "spm"])]
    pub(crate) kind: Option<String>,
    /// Entries per page
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub(crate) limit: Option<u32>,
    /// Page token printed by the previous `cache list`
    #[arg(long)]
    pub(crate) cursor: Option<String>,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct CacheClearArgs {
    /// Repository: a project directory, `owner/name`, or a repo id
    #[arg(long, default_value = ".")]
    pub(crate) repo: String,
    /// What to delete
    #[arg(long, value_enum, default_value_t = CacheKind::All)]
    pub(crate) kind: CacheKind,
    /// Delete without asking
    #[arg(long)]
    pub(crate) yes: bool,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
    #[command(flatten)]
    pub(crate) fmt: FormatArgs,
}

#[derive(Args)]
pub(crate) struct CacheWhyCmdArgs {
    #[command(flatten)]
    pub(crate) local: CacheWhyArgs,
    #[command(flatten)]
    pub(crate) conn: CloudConnArgs,
}

pub(crate) async fn run_cache_sub(sub: CacheSub, out: Output) -> Result<()> {
    match sub {
        CacheSub::Stats(a) => {
            let json_out = a.fmt.json(out);
            let doc = if a.remote {
                let api = CloudApi::connect(&a.conn)?;
                let repo = a.repo.as_deref().map(repo_filter_id).unwrap_or_default();
                api.get(&format!(
                    "/v1/cache/stats{}",
                    query_string(&[("repo", &repo)])
                ))
                .await?
            } else {
                local_cache_stats()?
            };
            emit(json_out, &doc, || render_stats(&doc))
        }
        CacheSub::List(a) => {
            let api = CloudApi::connect(&a.conn)?;
            let repo = a.repo.as_deref().map(repo_filter_id).unwrap_or_default();
            let limit = a.limit.map(|l| l.to_string()).unwrap_or_default();
            let q = query_string(&[
                ("repo", &repo),
                ("kind", a.kind.as_deref().unwrap_or("")),
                ("limit", &limit),
                ("cursor", a.cursor.as_deref().unwrap_or("")),
            ]);
            let doc = api.get(&format!("/v1/cache/list{q}")).await?;
            emit(a.fmt.json(out), &doc, || {
                crate::cache_remote::render_list(&doc)
            })
        }
        CacheSub::Clear(a) => {
            let repo = repo_filter_id(&a.repo);
            let json_out = a.fmt.json(out);
            confirm_clear(&repo, a.kind, a.yes, json_out)?;
            let api = CloudApi::connect(&a.conn)?;
            let body = json!({ "repo": repo, "kind": a.kind.as_str() });
            let doc = api
                .json(reqwest::Method::POST, "/v1/cache/clear", Some(&body))
                .await?;
            let (text, failure) = crate::cache_remote::clear_outcome(&doc);
            report(json_out, &doc, &text, failure)
        }
        CacheSub::Why(a) => run_why(*a, out).await,
        CacheSub::Gc(a) => {
            let CasGcCmdArgs {
                l1_dir,
                max_gb,
                max_bytes,
                max_age_days,
                json,
            } = *a;
            crate::cluster_cli::run_cas_gc_cmd(&l1_dir, max_gb, max_bytes, max_age_days, json, out)
        }
        CacheSub::Sync(a) => crate::cluster_cli::run_cas_sub(CasSub::SyncDirect(a), out).await,
        CacheSub::Serve(a) => crate::cluster_cli::run_cas_sub(CasSub::Serve(a), out).await,
        CacheSub::ServePlugin(a) => crate::cluster_cli::run_cas_serve_cmd(*a).await,
    }
}

fn emit(json: bool, doc: &Value, human: impl FnOnce() -> String) -> Result<()> {
    if json {
        crate::emit_json_line(serde_json::to_string_pretty(doc)?);
    } else {
        crate::output::write_stdout_line_checked(&human());
    }
    Ok(())
}

/// Local cache size: every folder under the XCLoom cache root, measured like `xcloom disk`
/// measures, plus the `xcloom disk` categories (compilation cache, SwiftPM caches) as before.
fn local_cache_stats() -> Result<Value> {
    let roots = crate::disk_cli::resolve_cli_disk_roots();
    let report = crate::disk_cli::scan_cache_categories(LOCAL_CACHE_CATEGORIES)?;
    let dirs = cache_root_usage(&roots.xcloom_cache_dir)?;
    let mut doc = local_cache_stats_doc(&report);
    add_cache_root(&mut doc, &roots.xcloom_cache_dir, &dirs);
    Ok(doc)
}

const LOCAL_CACHE_CATEGORIES: &[&str] = &["xcloom_cas", "swiftpm_cache"];

/// Command that cleans each folder XCLoom keeps under its cache root. Folders not listed here are
/// still measured and shown by name, with no command.
const CACHE_DIR_CLEANERS: &[(&str, &str)] = &[
    ("derived-data", "xcloom clean (in each project)"),
    ("local-dd", "xcloom clean (in each project)"),
    ("local-work", "xcloom clean (in each project)"),
    ("workspaces", "xcloom clean (in each project)"),
    ("warm-slots", "xcloom clean (in each project)"),
    ("cas-l1", "xcloom cache gc, or xcloom clean --cas"),
    ("direct-cas", "xcloom cache gc, or xcloom clean --cas"),
    (
        "global-direct-cas",
        "xcloom cache gc, or xcloom clean --cas",
    ),
    ("untrusted", "xcloom cache gc, or xcloom clean --cas"),
    ("xcode-shared", "none; rebuilt by the next build if deleted"),
];

/// Row name for the files directly in the cache root.
const ROOT_FILES_ROW: &str = "(files in the cache root)";

/// One row of `cache stats`: a folder under the cache root, or [`ROOT_FILES_ROW`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheDirUsage {
    name: String,
    usage: xcloom_core::disk::PathUsage,
}

/// Every entry directly under `root`, measured, largest first. Files at the top level are summed
/// into one row. A missing root has no rows.
fn cache_root_usage(root: &std::path::Path) -> Result<Vec<CacheDirUsage>> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Ok(Vec::new());
    };
    let mut rows: Vec<CacheDirUsage> = Vec::new();
    let mut loose = xcloom_core::disk::PathUsage::default();
    for entry in entries.flatten() {
        let path = entry.path();
        let usage = xcloom_core::disk::measure_path(&path)?;
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            rows.push(CacheDirUsage {
                name: entry.file_name().to_string_lossy().into_owned(),
                usage,
            });
        } else {
            loose.allocated_bytes += usage.allocated_bytes;
            loose.logical_bytes += usage.logical_bytes;
            loose.file_count += usage.file_count;
        }
    }
    if loose.file_count > 0 || loose.allocated_bytes > 0 {
        rows.push(CacheDirUsage {
            name: ROOT_FILES_ROW.to_string(),
            usage: loose,
        });
    }
    rows.sort_by(|a, b| {
        b.usage
            .allocated_bytes
            .cmp(&a.usage.allocated_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(rows)
}

fn cleaner_for(name: &str) -> Option<&'static str> {
    CACHE_DIR_CLEANERS
        .iter()
        .find(|(dir, _)| *dir == name)
        .map(|(_, cmd)| *cmd)
}

/// Adds `cache_root`, `dirs` and `cache_root_allocated_bytes` to the local `cache stats` document.
fn add_cache_root(doc: &mut Value, root: &std::path::Path, dirs: &[CacheDirUsage]) {
    let rows: Vec<Value> = dirs
        .iter()
        .map(|d| {
            json!({
                "name": d.name,
                "path": (d.name != ROOT_FILES_ROW).then(|| root.join(&d.name)),
                "allocated_bytes": d.usage.allocated_bytes,
                "logical_bytes": d.usage.logical_bytes,
                "files": d.usage.file_count,
                "clean_command": cleaner_for(&d.name),
            })
        })
        .collect();
    doc["cache_root"] = json!(root);
    doc["cache_root_allocated_bytes"] =
        json!(dirs.iter().map(|d| d.usage.allocated_bytes).sum::<u64>());
    doc["dirs"] = json!(rows);
}

fn local_cache_stats_doc(report: &xcloom_core::disk::DiskAuditReport) -> Value {
    let categories: Vec<Value> = report
        .categories
        .iter()
        .map(|c| {
            json!({
                "kind": c.id,
                "name": c.display_name,
                "roots": c.roots,
                "exists": c.exists,
                "items": c.item_count,
                "allocated_bytes": c.allocated_bytes,
                "logical_bytes": c.logical_bytes,
            })
        })
        .collect();
    json!({
        "ok": true,
        "scope": "local",
        "categories": categories,
        "total_allocated_bytes": report.total_allocated_bytes,
        "warnings": report.warnings,
    })
}

fn render_stats(doc: &Value) -> String {
    if doc["scope"] != "local" {
        return crate::cache_remote::render_stats(doc);
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    render_local_stats(doc, home.as_deref())
}

/// The folders under the cache root with their size and cleaning command, then the total.
fn render_local_stats(doc: &Value, home: Option<&std::path::Path>) -> String {
    let root = crate::term_style::tilde_path(doc["cache_root"].as_str().unwrap_or(""), home);
    let rows: Vec<Vec<String>> = doc["dirs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| {
            vec![
                cell(&d["name"]),
                format_bytes(&d["allocated_bytes"]),
                d["clean_command"].as_str().unwrap_or("-").to_string(),
            ]
        })
        .collect();
    let body = if rows.is_empty() {
        format!("XCLoom cache {root}: empty")
    } else {
        format!(
            "XCLoom cache {root}\n{}\nTotal on disk: {}",
            render_table(&["FOLDER", "ON DISK", "CLEAN WITH"], &rows, |_, _, p| p),
            format_bytes(&doc["cache_root_allocated_bytes"])
        )
    };
    format!("{body}\nXcode DerivedData, simulators and SwiftPM caches: xcloom disk")
}

/// `--yes`, or an interactive "y" on stdin; refuses in JSON mode or without a terminal.
fn confirm_clear(repo: &str, kind: CacheKind, yes: bool, json_out: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if json_out || !std::io::stdin().is_terminal() {
        return Err(CliError::err(
            "usage_error",
            format!(
                "`cache clear` deletes the {} cache of {repo} on the server; pass --yes to confirm",
                kind.as_str()
            ),
        ));
    }
    eprint!(
        "Delete the {} cache of {repo} on the server? [y/N] ",
        kind.as_str()
    );
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(CliError::err(
            "runtime_error",
            "cache clear canceled; nothing was deleted",
        ))
    }
}

fn is_remote_build_id(raw: &str) -> bool {
    raw.starts_with("vx_") && crate::cluster_cli::validate_build_id(raw).is_ok()
}

async fn run_why(a: CacheWhyCmdArgs, out: Output) -> Result<()> {
    let remote_id = a.local.target.as_deref().filter(|t| is_remote_build_id(t));
    let Some(id) = remote_id else {
        return crate::build_flow::run_cache_why_cmd(a.local, out);
    };
    let api = CloudApi::connect(&a.conn)?;
    let doc = api.get(&format!("/v1/builds/{id}/cache-why")).await?;
    let (text, failure) = crate::cache_remote::why_outcome(&doc);
    report(out.is_json(), &doc, &text, failure)
}

/// Print `doc` (JSON) or `text`, then fail with `unavailable` / `runtime_error` when the server
/// answered but could not do everything asked.
fn report(json: bool, doc: &Value, text: &str, failure: Option<String>) -> Result<()> {
    let code = if doc["available"] == false {
        "unavailable"
    } else {
        "runtime_error"
    };
    if json {
        crate::output::emit_json_report(doc, failure.as_deref().map(|m| (code, m)))?;
    } else {
        crate::output::write_stdout_line_checked(text);
    }
    match failure {
        Some(msg) => Err(CliError::err(code, msg)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcloom_core::disk::DiskRoots;
    use xcloom_core::units::format_bytes_binary;

    fn write(path: &std::path::Path, bytes: usize) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, vec![7u8; bytes]).unwrap();
    }

    /// Every folder under the cache root is counted, not only the compilation cache: the audit
    /// found `cache stats` reporting about a fifth of `du -sh ~/.cache/xcloom`.
    #[test]
    fn cache_stats_counts_every_folder_under_the_root_with_its_cleaner() {
        let home = tempfile::tempdir().unwrap();
        let roots = DiskRoots::from_home(home.path());
        let root = roots.xcloom_cache_dir.clone();
        write(&root.join("derived-data/App-1/Build/obj"), 3 * 1024 * 1024);
        write(
            &root.join("xcode-shared/ModuleCache/m.pcm"),
            2 * 1024 * 1024,
        );
        write(&root.join("cas-l1/aa/blob"), 512 * 1024);
        write(&root.join("mystery-tool/state.bin"), 40 * 1024);
        write(&root.join("file-hashes-v3.json"), 8 * 1024);

        let dirs = cache_root_usage(&root).unwrap();
        let names: Vec<&str> = dirs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "derived-data",
                "xcode-shared",
                "cas-l1",
                "mystery-tool",
                ROOT_FILES_ROW
            ]
        );
        let measured: u64 = dirs.iter().map(|d| d.usage.allocated_bytes).sum();
        // Only the root directory's own entry is left out of the rows.
        let whole = xcloom_core::disk::measure_path(&root)
            .unwrap()
            .allocated_bytes;
        assert!(whole - measured <= 64 * 1024, "rows {measured} of {whole}");
        assert!(measured >= 5 * 1024 * 1024 + 512 * 1024, "{measured}");

        let report =
            crate::disk_cli::scan_cache_categories_in(roots, LOCAL_CACHE_CATEGORIES).unwrap();
        let mut doc = local_cache_stats_doc(&report);
        add_cache_root(&mut doc, &root, &dirs);
        assert_eq!(doc["cache_root_allocated_bytes"], measured);
        assert!(doc["categories"].is_array(), "older fields stay: {doc}");
        let row = |name: &str| {
            doc["dirs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["name"] == name)
                .unwrap()
                .clone()
        };
        assert_eq!(
            row("derived-data")["clean_command"],
            "xcloom clean (in each project)"
        );
        assert_eq!(row("mystery-tool")["clean_command"], Value::Null);
        assert_eq!(row(ROOT_FILES_ROW)["path"], Value::Null);
        assert_eq!(row("cas-l1")["path"], json!(root.join("cas-l1")),);

        let text = render_local_stats(&doc, Some(home.path()));
        assert!(text.starts_with("XCLoom cache ~/.cache/xcloom\n"), "{text}");
        let line = |name: &str| {
            text.lines()
                .find(|l| l.starts_with(name))
                .unwrap_or_else(|| panic!("no {name} row:\n{text}"))
                .to_string()
        };
        for d in &dirs {
            let l = line(&d.name);
            assert!(
                l.contains(&format_bytes_binary(d.usage.allocated_bytes)),
                "{l}"
            );
        }
        assert!(line("mystery-tool").trim_end().ends_with('-'), "{text}");
        assert!(line("cas-l1").contains("xcloom cache gc"), "{text}");
        assert!(
            text.contains(&format!("Total on disk: {}", format_bytes_binary(measured))),
            "{text}"
        );
        assert!(!text.contains(" MB") && !text.contains(" KB"), "{text}");
    }

    #[test]
    fn cache_stats_on_a_missing_root_says_empty() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(".cache/xcloom");
        let dirs = cache_root_usage(&root).unwrap();
        assert!(dirs.is_empty());
        let mut doc = json!({ "scope": "local" });
        add_cache_root(&mut doc, &root, &dirs);
        let text = render_local_stats(&doc, Some(home.path()));
        assert!(
            text.starts_with("XCLoom cache ~/.cache/xcloom: empty"),
            "{text}"
        );
        assert_eq!(doc["cache_root_allocated_bytes"], 0);
    }

    /// The `cache --help` list names no older command. That the older names still run is
    /// covered by `older_cache_commands_are_hidden_and_their_cache_subcommands_take_every_flag`.
    #[test]
    fn cache_help_names_no_older_commands() {
        let mut cmd = crate::help_groups::grouped_command_at(false, 100);
        let help = cmd
            .find_subcommand_mut("cache")
            .unwrap()
            .render_help()
            .to_string();
        for old in [
            "cas-gc",
            "cas-serve",
            "cas serve",
            "cas sync-direct",
            "same as",
        ] {
            assert!(!help.contains(old), "{old}: {help}");
        }
        assert!(help.contains("serve-plugin"), "{help}");
    }
}
