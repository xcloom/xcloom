use crate::mcp_server::{opt_path_arg, req_path_arg};
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_merge::{
    detect_migration_collisions, merge_pbxproj_3way, merge_xcstrings_3way, parse_pbxproj,
    resolve_pbxproj_conflict_sides, verify_pbxproj_integrity_detailed,
    verify_pbxproj_integrity_differential, ConflictSideFallback, MergeOutcome,
    XcstringsMergeOutcome,
};

/// Error code for a 3-way merge that left conflicting edits for a person to resolve.
const MERGE_CONFLICT_CODE: &str = "merge_conflict";
const PBXPROJ_ATTR_LINE: &str = "*.pbxproj merge=xcloom-pbxproj";
const XCSTRINGS_ATTR_LINE: &str = "*.xcstrings merge=xcloom-xcstrings";
#[cfg(test)]
const PBXPROJ_DRIVER_CMD: &str = "xcloom merge pbxproj \"%O\" \"%A\" \"%B\" --path \"%P\"";
#[cfg(test)]
const XCSTRINGS_DRIVER_CMD: &str = "xcloom merge xcstrings \"%O\" \"%A\" \"%B\" --path \"%P\"";
const MERGE_DRIVER_BINARY_NAME: &str = "xcloom";
const GUI_SAFE_SYSTEM_PATH_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Quote a POSIX shell argument when it contains spaces or shell metacharacters.
pub(crate) fn shell_quote_posix_arg(raw: &str) -> String {
    if !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b':' | b'@')
        })
    {
        return raw.to_string();
    }
    let escaped = raw.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Resolve the `xcloom` executable path for Git merge driver commands:
/// - Canonicalizes `std::env::current_exe()` so GUI Git clients (Xcode, Cursor, Fork) that do not
///   inherit interactive shell `PATH` never fail with `ENOENT`.
/// - Falls back to bare `"xcloom"` only inside Cargo unit-test harnesses or when `PATH` resolves
///   `"xcloom"` inside a GUI-safe system directory to the exact same canonical binary.
pub(crate) fn resolve_merge_driver_binary() -> String {
    if xcloom_core::config::is_cargo_test_process() {
        return MERGE_DRIVER_BINARY_NAME.to_string();
    }
    let exe = std::env::current_exe().ok();
    let path_var = std::env::var_os("PATH");
    resolve_merge_driver_binary_with(
        exe.as_deref(),
        path_var.as_deref(),
        GUI_SAFE_SYSTEM_PATH_DIRS,
    )
}

pub(crate) fn resolve_merge_driver_binary_with(
    exe: Option<&Path>,
    path_var: Option<&std::ffi::OsStr>,
    gui_safe_dirs: &[&str],
) -> String {
    let Some(raw_exe) = exe else {
        return MERGE_DRIVER_BINARY_NAME.to_string();
    };
    let canonical_exe: PathBuf =
        fs::canonicalize(raw_exe).unwrap_or_else(|_| raw_exe.to_path_buf());
    if let Some(pv) = path_var {
        for dir in std::env::split_paths(pv) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(MERGE_DRIVER_BINARY_NAME);
            if !cand.is_file() {
                continue;
            }
            let dir_str = dir.to_string_lossy();
            let in_gui_safe_dir = gui_safe_dirs.iter().any(|safe| dir_str == *safe);
            if in_gui_safe_dir
                && fs::canonicalize(&cand).ok().as_deref() == Some(canonical_exe.as_path())
            {
                return MERGE_DRIVER_BINARY_NAME.to_string();
            }
            break;
        }
    }
    shell_quote_posix_arg(&canonical_exe.to_string_lossy())
}

pub(crate) fn format_git_merge_driver_commands_for_bin(bin_token: &str) -> (String, String) {
    let tok = if bin_token.trim().is_empty() {
        MERGE_DRIVER_BINARY_NAME
    } else {
        bin_token.trim()
    };
    (
        format!("{tok} merge pbxproj \"%O\" \"%A\" \"%B\" --path \"%P\""),
        format!("{tok} merge xcstrings \"%O\" \"%A\" \"%B\" --path \"%P\""),
    )
}

#[derive(Subcommand, Debug, Clone)]
pub enum MergeSub {
    /// Semantic 3-way merge for Xcode project.pbxproj files (Git merge driver compatible)
    Pbxproj {
        /// Ancestor (base, %O) .pbxproj file
        base: PathBuf,
        /// Current branch (ours, %A) .pbxproj file; overwritten in place with the merged result or a single whole-file conflict block when --out is omitted
        ours: PathBuf,
        /// Incoming branch (theirs, %B) .pbxproj file
        theirs: PathBuf,
        /// Optional output path (defaults to overwriting <ours> in place for Git merge drivers)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional repository path (%P from Git merge drivers) shown in diagnostics and verify hints
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Semantic 3-way merge for Xcode Localizable.xcstrings catalogs (Git merge driver compatible)
    Xcstrings {
        /// Ancestor (base, %O) .xcstrings file
        base: PathBuf,
        /// Current branch (ours, %A) .xcstrings file; overwritten in place with the merged result or 3-way conflict markers when --out is omitted
        ours: PathBuf,
        /// Incoming branch (theirs, %B) .xcstrings file
        theirs: PathBuf,
        /// Optional output path (defaults to overwriting <ours> in place for Git merge drivers)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional repository path (%P from Git merge drivers) shown in diagnostics
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Verify OpenStep syntax and 24-hex object referential integrity of a project.pbxproj file
    Verify {
        /// Path to a project.pbxproj file (or .xcodeproj bundle) to verify
        pbxproj: PathBuf,
    },
    /// Detect duplicate SQL/GRDB migration prefixes and SwiftData Schema.Version collisions
    CheckMigrations {
        /// Directory to scan recursively for SQL, GRDB, and SwiftData migration definitions
        dir: PathBuf,
    },
    /// Idempotently configure .gitattributes and local Git merge drivers for .pbxproj and .xcstrings
    InstallGitDriver {
        /// Git repository root to configure
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
}

fn non_empty_display_path(repo_path: Option<&Path>, fallback: &str) -> String {
    repo_path
        .map(|p| p.display().to_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn format_side_fallback_warning(side: &str, reason: &str, dropped: &[&str]) -> String {
    let other = if side == "ours" { "theirs" } else { "ours" };
    if dropped.is_empty() {
        format!(
            "WARNING: `{side}` side could not auto-merge clean changes from `{other}` ({reason}) and fell back to verbatim `{side}`.\n"
        )
    } else {
        let mut out = format!(
            "WARNING: `{side}` side could not auto-merge clean changes from `{other}` ({reason}) and fell back to verbatim `{side}`. Choosing `{side}` will drop these clean `{other}` change(s):\n"
        );
        for item in dropped {
            out.push_str(&format!("  - {item}\n"));
        }
        out
    }
}

fn format_pbxproj_notes_from_report(report: &Value) -> String {
    let mut out = String::new();
    for (side_label, key) in [("ours", "ours_revived"), ("theirs", "theirs_revived")] {
        if let Some(arr) = report[key].as_array()
            && !arr.is_empty()
        {
            out.push_str(&format!("Revived object(s) on `{side_label}` side:\n"));
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push_str(&format!("  - {s}\n"));
                }
            }
        }
    }
    for (side_label, key) in [("ours", "ours_pruned"), ("theirs", "theirs_pruned")] {
        if let Some(arr) = report[key].as_array()
            && !arr.is_empty()
        {
            out.push_str(&format!(
                "Pruned dependent object(s) on `{side_label}` side:\n"
            ));
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push_str(&format!("  - {s}\n"));
                }
            }
        }
    }
    if let Some(fallbacks) = report["side_fallbacks"].as_array() {
        for fb in fallbacks {
            let side = fb["side"].as_str().unwrap_or("unknown");
            let reason = fb["reason"].as_str().unwrap_or("verification failed");
            let dropped: Vec<&str> = fb["dropped_other_side_changes"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            out.push_str(&format_side_fallback_warning(side, reason, &dropped));
        }
    }
    out
}

fn format_pbxproj_conflict_stderr(report: &Value, repo_path: Option<&Path>) -> String {
    let fallback = report["output_path"].as_str().unwrap_or("");
    let display_target = non_empty_display_path(repo_path, fallback);
    let verify_target = if display_target.is_empty() {
        "<project.pbxproj>".to_string()
    } else if display_target.contains(' ') {
        format!("\"{display_target}\"")
    } else {
        display_target.clone()
    };

    let mut out = if report["status"].as_str() == Some("error") {
        format!(
            "xcloom merge pbxproj: semantic merge error ({}) (wrote conflict block to {display_target}):\n",
            report["error"].as_str().unwrap_or("unknown error"),
        )
    } else {
        format!(
            "xcloom merge pbxproj: {} semantic conflict(s) detected (wrote single conflict block to {display_target}):\n",
            report["conflict_count"],
        )
    };
    if let Some(arr) = report["conflicts"].as_array() {
        for c in arr {
            let ids_suffix = match (c["ours_object_id"].as_str(), c["theirs_object_id"].as_str()) {
                (Some(o), Some(t)) if o == t => format!(" [id={o}]"),
                (Some(o), Some(t)) => format!(" [ours_id={o}, theirs_id={t}]"),
                (Some(o), None) => format!(" [ours_id={o}]"),
                (None, Some(t)) => format!(" [theirs_id={t}]"),
                (None, None) => String::new(),
            };
            out.push_str(&format!(
                "  - [{}] {}{}: {}\n",
                c["kind"].as_str().unwrap_or("conflict"),
                c["subject"].as_str().unwrap_or(""),
                ids_suffix,
                c["description"].as_str().unwrap_or("")
            ));
        }
    }
    out.push_str(&format_pbxproj_notes_from_report(report));
    out.push_str(&format!(
        "After resolving conflicts, run `xcloom merge verify {verify_target}` to check referential integrity.\n"
    ));
    out
}

pub fn run_merge_sub(sub: MergeSub, as_json: bool) -> Result<()> {
    match sub {
        MergeSub::Pbxproj {
            base,
            ours,
            theirs,
            out,
            path,
        } => {
            let (report, had_conflicts) =
                execute_pbxproj_merge(&base, &ours, &theirs, out.as_deref())?;
            // A merge that could not run at all (unparsable input) keeps `runtime_error`;
            // conflicting edits get `merge_conflict`.
            let failure = had_conflicts.then(|| match report["error"].as_str() {
                Some(err_msg) => ("runtime_error", err_msg.to_string()),
                None => (
                    MERGE_CONFLICT_CODE,
                    format!(
                        "pbxproj semantic merge failed with {} conflict(s)",
                        report["conflict_count"]
                    ),
                ),
            });
            if as_json {
                crate::output::emit_json_report(
                    &report,
                    failure.as_ref().map(|(code, m)| (*code, m.as_str())),
                )?;
            } else if !had_conflicts {
                let target = non_empty_display_path(
                    path.as_deref(),
                    report["output_path"].as_str().unwrap_or(""),
                );
                println!(
                    "xcloom merge pbxproj: clean merge -> {target} (objects={}, added={}, deduplicated={}, deleted={})",
                    report["stats"]["objects_total"],
                    report["stats"]["objects_added"],
                    report["stats"]["objects_deduplicated"],
                    report["stats"]["objects_deleted"],
                );
                if let Some(warnings) = report["warnings"].as_array() {
                    for w in warnings {
                        if let Some(msg) = w.as_str() {
                            eprintln!("xcloom merge pbxproj: warning: {msg}");
                        }
                    }
                }
            } else {
                eprint!(
                    "{}",
                    format_pbxproj_conflict_stderr(&report, path.as_deref())
                );
            }
            if let Some((code, msg)) = failure {
                return Err(crate::output::CliError::err(code, msg));
            }
            Ok(())
        }
        MergeSub::Xcstrings {
            base,
            ours,
            theirs,
            out,
            path,
        } => {
            let (report, had_conflicts) =
                execute_xcstrings_merge(&base, &ours, &theirs, out.as_deref())?;
            let failure = had_conflicts.then(|| {
                format!(
                    "xcstrings semantic merge failed with {} conflict(s)",
                    report["conflict_count"]
                )
            });
            if as_json {
                crate::output::emit_json_report(
                    &report,
                    failure.as_deref().map(|m| (MERGE_CONFLICT_CODE, m)),
                )?;
            } else if !had_conflicts {
                let target = non_empty_display_path(
                    path.as_deref(),
                    report["output_path"].as_str().unwrap_or(""),
                );
                println!(
                    "xcloom merge xcstrings: clean merge -> {target} (keys={}, added={}, deleted={}, locales_merged={})",
                    report["stats"]["total_keys"],
                    report["stats"]["keys_added"],
                    report["stats"]["keys_deleted"],
                    report["stats"]["locales_merged"],
                );
            } else {
                let target = non_empty_display_path(
                    path.as_deref(),
                    report["output_path"].as_str().unwrap_or(""),
                );
                eprintln!(
                    "xcloom merge xcstrings: {} semantic conflict(s) detected in {target}:",
                    report["conflict_count"]
                );
                if let Some(arr) = report["conflicts"].as_array() {
                    for c in arr {
                        eprintln!(
                            "  - [{}] {}: {}",
                            c["kind"].as_str().unwrap_or("conflict"),
                            c["string_key"].as_str().unwrap_or(""),
                            c["description"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            if let Some(msg) = failure {
                return Err(crate::output::CliError::err(MERGE_CONFLICT_CODE, msg));
            }
            Ok(())
        }
        MergeSub::Verify { pbxproj } => {
            let (report, is_valid) = execute_verify_pbxproj(&pbxproj)?;
            let failure = (!is_valid).then(|| {
                format!(
                    "pbxproj integrity verification failed with {} violation(s)",
                    report["violation_count"]
                )
            });
            if as_json {
                crate::output::emit_json_report(
                    &report,
                    failure.as_deref().map(|m| ("runtime_error", m)),
                )?;
            } else if is_valid {
                println!(
                    "xcloom merge verify: valid -> {} (objects={}, violations=0)",
                    report["path"].as_str().unwrap_or(""),
                    report["objects_total"]
                );
                if let Some(warnings) = report["warnings"].as_array() {
                    for w in warnings {
                        if let Some(s) = w.as_str() {
                            eprintln!("xcloom merge verify: warning: {s}");
                        }
                    }
                }
            } else {
                eprintln!(
                    "xcloom merge verify: {} integrity violation(s) in {}:",
                    report["violation_count"],
                    report["path"].as_str().unwrap_or("")
                );
                if let Some(arr) = report["violation_messages"].as_array() {
                    for msg in arr {
                        if let Some(s) = msg.as_str() {
                            eprintln!("  - {s}");
                        }
                    }
                }
            }
            if let Some(msg) = failure {
                bail!("{msg}");
            }
            Ok(())
        }
        MergeSub::CheckMigrations { dir } => {
            let (report, has_collisions) = execute_check_migrations(&dir)?;
            let failure = has_collisions.then(|| {
                format!(
                    "migration check found {} collision(s)",
                    report["collision_count"]
                )
            });
            if as_json {
                crate::output::emit_json_report(
                    &report,
                    failure.as_deref().map(|m| ("runtime_error", m)),
                )?;
            } else if !has_collisions {
                println!(
                    "xcloom merge check-migrations: clean (sql_migrations={}, swiftdata_versions={}, collisions=0)",
                    report["sql_migration_count"], report["swiftdata_version_count"]
                );
            } else {
                eprintln!(
                    "xcloom merge check-migrations: {} collision(s) detected in {}",
                    report["collision_count"],
                    dir.display()
                );
                if let Some(arr) = report["collision_messages"].as_array() {
                    for msg in arr {
                        if let Some(s) = msg.as_str() {
                            eprintln!("  - {s}");
                        }
                    }
                }
            }
            if let Some(msg) = failure {
                bail!("{msg}");
            }
            Ok(())
        }
        MergeSub::InstallGitDriver { repo } => {
            let report = install_git_merge_drivers(&repo)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom merge install-git-driver: configured {} and local git merge drivers (pbxproj, xcstrings)",
                    report["gitattributes_path"].as_str().unwrap_or(".gitattributes")
                );
            }
            Ok(())
        }
    }
}

fn write_output_file(target: &Path, bytes: &[u8], label: &str) -> Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating output directory {}", parent.display()))?;
    }
    fs::write(target, bytes).with_context(|| format!("writing {label} {}", target.display()))
}

/// Deterministic pure-Rust 3-way line merge fallback that preserves common prefix/suffix lines
/// and wraps the differing region in standard `<<<<<<< ours` / `=======` / `>>>>>>> theirs`
/// conflict markers so both branches remain visible even without `git` or when a semantic
/// conflict occurs on disjoint textual lines.
fn render_3way_line_conflict(base: &str, ours: &str, theirs: &str) -> String {
    let b_lines: Vec<&str> = base.split_inclusive('\n').collect();
    let o_lines: Vec<&str> = ours.split_inclusive('\n').collect();
    let t_lines: Vec<&str> = theirs.split_inclusive('\n').collect();

    let min_len = b_lines.len().min(o_lines.len()).min(t_lines.len());
    let mut prefix = 0usize;
    while prefix < min_len
        && b_lines[prefix] == o_lines[prefix]
        && o_lines[prefix] == t_lines[prefix]
    {
        prefix += 1;
    }

    let b_rem = b_lines.len() - prefix;
    let o_rem = o_lines.len() - prefix;
    let t_rem = t_lines.len() - prefix;
    let max_suffix = b_rem.min(o_rem).min(t_rem);
    let mut suffix = 0usize;
    while suffix < max_suffix
        && b_lines[b_lines.len() - 1 - suffix] == o_lines[o_lines.len() - 1 - suffix]
        && o_lines[o_lines.len() - 1 - suffix] == t_lines[t_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let (o_mid, t_mid, pre_slice, suf_slice) =
        if prefix + suffix == o_lines.len() && prefix + suffix == t_lines.len() {
            // Identical lines on ours and theirs (e.g. both sides fail to parse identically):
            // wrap full content so conflict markers are always visible.
            (&o_lines[..], &t_lines[..], &o_lines[..0], &o_lines[..0])
        } else {
            (
                &o_lines[prefix..o_lines.len() - suffix],
                &t_lines[prefix..t_lines.len() - suffix],
                &o_lines[..prefix],
                &o_lines[o_lines.len() - suffix..],
            )
        };

    let mut out = String::with_capacity(ours.len() + theirs.len() + 64);
    for line in pre_slice {
        out.push_str(line);
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("<<<<<<< ours\n");
    for line in o_mid {
        out.push_str(line);
    }
    if !o_mid.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("=======\n");
    for line in t_mid {
        out.push_str(line);
    }
    if !t_mid.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(">>>>>>> theirs\n");
    for line in suf_slice {
        out.push_str(line);
    }
    out
}

enum GitMergeFileOutcome {
    Conflicted(Vec<u8>),
    Unavailable,
}

fn try_git_merge_file(base: &Path, ours: &Path, theirs: &Path) -> GitMergeFileOutcome {
    let Ok(out) = Command::new("git")
        .args([
            "merge-file",
            "-p",
            "-L",
            "ours",
            "-L",
            "base",
            "-L",
            "theirs",
        ])
        .arg(ours)
        .arg(base)
        .arg(theirs)
        .output()
    else {
        return GitMergeFileOutcome::Unavailable;
    };
    let Some(code) = out.status.code() else {
        return GitMergeFileOutcome::Unavailable;
    };
    if !(0..=127).contains(&code) {
        return GitMergeFileOutcome::Unavailable;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("<<<<<<<") && text.contains("=======") && text.contains(">>>>>>>") {
        GitMergeFileOutcome::Conflicted(out.stdout)
    } else {
        GitMergeFileOutcome::Unavailable
    }
}

/// Wraps two complete, verified `.pbxproj` documents (`ours_resolved` and `theirs_resolved`) into
/// a single conflict block (`<<<<<<< ours` / `=======` / `>>>>>>> theirs`), preserving any
/// identical leading and trailing lines outside the conflict block.
///
/// Resolving the single block to `ours` recovers `ours_resolved` byte-for-byte, and resolving it
/// to `theirs` recovers `theirs_resolved` byte-for-byte.
fn render_2way_single_conflict_block(ours_resolved: &str, theirs_resolved: &str) -> String {
    let o_lines: Vec<&str> = ours_resolved.split_inclusive('\n').collect();
    let t_lines: Vec<&str> = theirs_resolved.split_inclusive('\n').collect();

    let min_len = o_lines.len().min(t_lines.len());
    let mut prefix = 0usize;
    while prefix < min_len && o_lines[prefix] == t_lines[prefix] {
        prefix += 1;
    }

    let max_suffix = (o_lines.len() - prefix).min(t_lines.len() - prefix);
    let mut suffix = 0usize;
    while suffix < max_suffix
        && o_lines[o_lines.len() - 1 - suffix] == t_lines[t_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let (o_mid, t_mid, pre_slice, suf_slice) =
        if prefix + suffix == o_lines.len() && prefix + suffix == t_lines.len() {
            (&o_lines[..], &t_lines[..], &o_lines[..0], &o_lines[..0])
        } else {
            (
                &o_lines[prefix..o_lines.len() - suffix],
                &t_lines[prefix..t_lines.len() - suffix],
                &o_lines[..prefix],
                &o_lines[o_lines.len() - suffix..],
            )
        };

    let mut out = String::with_capacity(ours_resolved.len() + theirs_resolved.len() + 64);
    for line in pre_slice {
        out.push_str(line);
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("<<<<<<< ours\n");
    for line in o_mid {
        out.push_str(line);
    }
    if !o_mid.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("=======\n");
    for line in t_mid {
        out.push_str(line);
    }
    if !t_mid.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(">>>>>>> theirs\n");
    for line in suf_slice {
        out.push_str(line);
    }
    out
}

#[derive(Debug, Default)]
struct ConflictWriteNotes {
    side_fallbacks: Vec<ConflictSideFallback>,
    ours_pruned: Vec<String>,
    theirs_pruned: Vec<String>,
    ours_revived: Vec<String>,
    theirs_revived: Vec<String>,
}

/// Writes a single whole-file-consistent 3-way conflict block (`<<<<<<< ours` / `=======` /
/// `>>>>>>> theirs`) to `target` for `.pbxproj` conflicts.
///
/// Computes two complete, differential-`verify_pbxproj_integrity_differential`-verified merged
/// documents via `resolve_pbxproj_conflict_sides`, keeping each branch's original 24-hex IDs for
/// conflicted objects. If either side fails verification, ONLY that side falls back to its
/// verbatim branch file and records an explicit `ConflictSideFallback` enumerating every clean
/// change from the other side that would be dropped (never silent fallback).
fn write_pbxproj_conflict_markers(
    target: &Path,
    base_text: &str,
    ours_text: &str,
    theirs_text: &str,
) -> Result<ConflictWriteNotes> {
    let mut notes = ConflictWriteNotes::default();
    let text = match resolve_pbxproj_conflict_sides(base_text, ours_text, theirs_text) {
        Ok(pair) => {
            if let Some(fb) = pair.ours_fallback {
                notes.side_fallbacks.push(fb);
            }
            if let Some(fb) = pair.theirs_fallback {
                notes.side_fallbacks.push(fb);
            }
            notes.ours_pruned = pair.ours_pruned;
            notes.theirs_pruned = pair.theirs_pruned;
            notes.ours_revived = pair.ours_revived;
            notes.theirs_revived = pair.theirs_revived;
            render_2way_single_conflict_block(&pair.ours_resolved, &pair.theirs_resolved)
        }
        Err(err) => {
            let reason = err.to_string();
            notes.side_fallbacks.push(ConflictSideFallback {
                side: "ours".to_string(),
                reason: reason.clone(),
                dropped_other_side_changes: vec![
                    "all non-conflicting changes on `theirs` (input could not be semantically merged)"
                        .to_string(),
                ],
            });
            notes.side_fallbacks.push(ConflictSideFallback {
                side: "theirs".to_string(),
                reason,
                dropped_other_side_changes: vec![
                    "all non-conflicting changes on `ours` (input could not be semantically merged)"
                        .to_string(),
                ],
            });
            render_3way_line_conflict(base_text, ours_text, theirs_text)
        }
    };
    write_output_file(target, text.as_bytes(), "conflicted merge output")?;
    Ok(notes)
}

/// Writes 3-way conflict-marked output to `target` for `.xcstrings` when semantic merge detects
/// conflicts or fails to parse. Tries `git merge-file -p -L ours -L base -L theirs` first when
/// `allow_git_merge_file` is true; falls back to `render_3way_line_conflict` otherwise.
#[allow(clippy::too_many_arguments)]
fn write_conflict_markers(
    base: &Path,
    ours: &Path,
    theirs: &Path,
    target: &Path,
    base_text: &str,
    ours_text: &str,
    theirs_text: &str,
    allow_git_merge_file: bool,
) -> Result<()> {
    let git_merged = if allow_git_merge_file {
        match try_git_merge_file(base, ours, theirs) {
            GitMergeFileOutcome::Conflicted(buf) => Some(buf),
            GitMergeFileOutcome::Unavailable => None,
        }
    } else {
        None
    };

    let bytes = match git_merged {
        Some(buf) => buf,
        None => render_3way_line_conflict(base_text, ours_text, theirs_text).into_bytes(),
    };
    write_output_file(target, &bytes, "conflicted merge output")
}

fn execute_pbxproj_merge(
    base: &Path,
    ours: &Path,
    theirs: &Path,
    out: Option<&Path>,
) -> Result<(Value, bool)> {
    let base_text = fs::read_to_string(base)
        .with_context(|| format!("reading base pbxproj {}", base.display()))?;
    let ours_text = fs::read_to_string(ours)
        .with_context(|| format!("reading ours pbxproj {}", ours.display()))?;
    let theirs_text = fs::read_to_string(theirs)
        .with_context(|| format!("reading theirs pbxproj {}", theirs.display()))?;

    let target = out.unwrap_or(ours);
    let outcome = match merge_pbxproj_3way(&base_text, &ours_text, &theirs_text) {
        Ok(outcome) => outcome,
        Err(err) => {
            let notes =
                write_pbxproj_conflict_markers(target, &base_text, &ours_text, &theirs_text)?;
            return Ok((
                json!({
                    "ok": false,
                    "status": "error",
                    "error": err.to_string(),
                    "output_path": target,
                    "in_place": out.is_none(),
                    "conflict_markers_written": true,
                    "integrity_verified": false,
                    "conflict_count": 0,
                    "conflicts": [],
                    "side_fallbacks": notes.side_fallbacks,
                    "ours_pruned": notes.ours_pruned,
                    "theirs_pruned": notes.theirs_pruned,
                    "ours_revived": notes.ours_revived,
                    "theirs_revived": notes.theirs_revived,
                }),
                true,
            ));
        }
    };

    match outcome {
        MergeOutcome::Clean(res) => {
            let base_doc = parse_pbxproj(&base_text).ok();
            let ours_doc = parse_pbxproj(&ours_text).ok();
            let theirs_doc = parse_pbxproj(&theirs_text).ok();
            let mut input_refs = Vec::with_capacity(3);
            if let Some(d) = base_doc.as_ref() {
                input_refs.push(d);
            }
            if let Some(d) = ours_doc.as_ref() {
                input_refs.push(d);
            }
            if let Some(d) = theirs_doc.as_ref() {
                input_refs.push(d);
            }
            if let Err(violations) =
                verify_pbxproj_integrity_differential(&res.document, &input_refs)
            {
                let notes =
                    write_pbxproj_conflict_markers(target, &base_text, &ours_text, &theirs_text)?;
                let details: Vec<String> = violations.iter().map(ToString::to_string).collect();
                let err_msg = format!(
                    "post-merge pbxproj integrity check failed ({} violation(s)): {}",
                    details.len(),
                    details.join("; ")
                );
                return Ok((
                    json!({
                        "ok": false,
                        "status": "error",
                        "error": err_msg,
                        "output_path": target,
                        "in_place": out.is_none(),
                        "conflict_markers_written": true,
                        "integrity_verified": false,
                        "conflict_count": 0,
                        "conflicts": [],
                        "side_fallbacks": notes.side_fallbacks,
                        "ours_pruned": notes.ours_pruned,
                        "theirs_pruned": notes.theirs_pruned,
                        "ours_revived": notes.ours_revived,
                        "theirs_revived": notes.theirs_revived,
                    }),
                    true,
                ));
            }
            write_output_file(target, res.content.as_bytes(), "merged pbxproj")?;
            Ok((
                json!({
                    "ok": true,
                    "status": "clean",
                    "output_path": target,
                    "in_place": out.is_none(),
                    "integrity_verified": true,
                    "stats": res.stats,
                    "warnings": res.warnings,
                    "conflict_count": 0,
                    "conflicts": [],
                }),
                false,
            ))
        }
        MergeOutcome::Conflict(conflicts) => {
            let notes =
                write_pbxproj_conflict_markers(target, &base_text, &ours_text, &theirs_text)?;
            Ok((
                json!({
                    "ok": false,
                    "status": "conflict",
                    "output_path": target,
                    "in_place": out.is_none(),
                    "conflict_markers_written": true,
                    "integrity_verified": false,
                    "conflict_count": conflicts.len(),
                    "conflicts": conflicts,
                    "side_fallbacks": notes.side_fallbacks,
                    "ours_pruned": notes.ours_pruned,
                    "theirs_pruned": notes.theirs_pruned,
                    "ours_revived": notes.ours_revived,
                    "theirs_revived": notes.theirs_revived,
                }),
                true,
            ))
        }
    }
}

fn resolve_pbxproj_path(path: &Path) -> PathBuf {
    if path.is_dir() {
        let candidate = path.join("project.pbxproj");
        if candidate.is_file() {
            return candidate;
        }
    }
    path.to_path_buf()
}

fn find_residual_conflict_marker_lines(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("<<<<<<<")
            || trimmed.starts_with("|||||||")
            || trimmed.starts_with(">>>>>>>")
            || trimmed == "======="
            || trimmed.starts_with("======= ")
        {
            lines.push(idx + 1);
        }
    }
    lines
}

fn execute_verify_pbxproj(pbxproj: &Path) -> Result<(Value, bool)> {
    let resolved = resolve_pbxproj_path(pbxproj);
    let text = fs::read_to_string(&resolved)
        .with_context(|| format!("reading pbxproj {}", resolved.display()))?;

    let conflict_marker_lines = find_residual_conflict_marker_lines(&text);
    let has_conflict_markers = !conflict_marker_lines.is_empty();

    let doc = match parse_pbxproj(&text) {
        Ok(doc) => doc,
        Err(err) => {
            let msg = if has_conflict_markers {
                let line_list: Vec<String> = conflict_marker_lines
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                format!(
                    "residual conflict markers found at line(s) {} ({err})",
                    line_list.join(", ")
                )
            } else {
                format!("pbxproj parse error: {err}")
            };
            return Ok((
                json!({
                    "ok": false,
                    "path": resolved,
                    "valid": false,
                    "has_conflict_markers": has_conflict_markers,
                    "conflict_marker_lines": conflict_marker_lines,
                    "parse_error": err.to_string(),
                    "objects_total": 0,
                    "violation_count": 1,
                    "violation_messages": [msg],
                    "violations": [],
                }),
                false,
            ));
        }
    };

    let objects_total = doc.objects().map_or(0, |objs| objs.len());
    let detailed = verify_pbxproj_integrity_detailed(&doc);
    if detailed.violations.is_empty() {
        Ok((
            json!({
                "ok": true,
                "path": resolved,
                "valid": true,
                "has_conflict_markers": false,
                "objects_total": objects_total,
                "violation_count": 0,
                "violation_messages": [],
                "violations": [],
                "warnings": detailed.warnings,
            }),
            true,
        ))
    } else {
        let violation_messages: Vec<String> = detailed
            .violations
            .iter()
            .map(ToString::to_string)
            .collect();
        Ok((
            json!({
                "ok": false,
                "path": resolved,
                "valid": false,
                "has_conflict_markers": false,
                "objects_total": objects_total,
                "violation_count": detailed.violations.len(),
                "violation_messages": violation_messages,
                "violations": detailed.violations,
                "warnings": detailed.warnings,
            }),
            false,
        ))
    }
}

fn execute_xcstrings_merge(
    base: &Path,
    ours: &Path,
    theirs: &Path,
    out: Option<&Path>,
) -> Result<(Value, bool)> {
    execute_xcstrings_merge_inner(base, ours, theirs, out, true)
}

fn execute_xcstrings_merge_inner(
    base: &Path,
    ours: &Path,
    theirs: &Path,
    out: Option<&Path>,
    allow_git_merge_file: bool,
) -> Result<(Value, bool)> {
    let base_text = fs::read_to_string(base)
        .with_context(|| format!("reading base xcstrings {}", base.display()))?;
    let ours_text = fs::read_to_string(ours)
        .with_context(|| format!("reading ours xcstrings {}", ours.display()))?;
    let theirs_text = fs::read_to_string(theirs)
        .with_context(|| format!("reading theirs xcstrings {}", theirs.display()))?;

    let target = out.unwrap_or(ours);
    let outcome = match merge_xcstrings_3way(&base_text, &ours_text, &theirs_text) {
        Ok(outcome) => outcome,
        Err(err) => {
            write_conflict_markers(
                base,
                ours,
                theirs,
                target,
                &base_text,
                &ours_text,
                &theirs_text,
                allow_git_merge_file,
            )?;
            bail!("{err}");
        }
    };

    match outcome {
        XcstringsMergeOutcome::Clean(res) => {
            write_output_file(target, res.content.as_bytes(), "merged xcstrings")?;
            Ok((
                json!({
                    "ok": true,
                    "status": "clean",
                    "output_path": target,
                    "in_place": out.is_none(),
                    "stats": res.stats,
                    "conflict_count": 0,
                    "conflicts": [],
                }),
                false,
            ))
        }
        XcstringsMergeOutcome::Conflict(conflicts) => {
            write_conflict_markers(
                base,
                ours,
                theirs,
                target,
                &base_text,
                &ours_text,
                &theirs_text,
                allow_git_merge_file,
            )?;
            Ok((
                json!({
                    "ok": false,
                    "status": "conflict",
                    "output_path": target,
                    "in_place": out.is_none(),
                    "conflict_markers_written": true,
                    "conflict_count": conflicts.len(),
                    "conflicts": conflicts,
                }),
                true,
            ))
        }
    }
}

fn execute_check_migrations(dir: &Path) -> Result<(Value, bool)> {
    let report = detect_migration_collisions(&[dir])?;
    let has_collisions = report.has_collisions();
    let collision_messages: Vec<String> =
        report.collisions.iter().map(ToString::to_string).collect();
    Ok((
        json!({
            "ok": !has_collisions,
            "dir": dir,
            "sql_migration_count": report.sql_migrations.len(),
            "swiftdata_version_count": report.swiftdata_versions.len(),
            "collision_count": report.collisions.len(),
            "collision_messages": collision_messages,
            "report": report,
        }),
        has_collisions,
    ))
}

fn run_git_config(repo: &Path, key: &str, value: &str) -> Result<()> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["config", "--local", key, value])
        .output()
        .with_context(|| format!("invoking git config --local {key}"))?;
    if !out.status.success() {
        bail!(
            "git config --local {key} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// `git rev-parse --git-path <rel>`: a path inside the git directory, resolved the way git
/// itself does (shared directories of linked worktrees included).
pub(crate) fn git_path(repo_real: &Path, rel: &str) -> Result<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_real)
        .args(["rev-parse", "--git-path", rel])
        .output()
        .with_context(|| format!("running git rev-parse in {}", repo_real.display()))?;
    if !out.status.success() {
        bail!(
            "git rev-parse --git-path {rel} failed in {}: {}",
            repo_real.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    Ok(if p.is_absolute() {
        p
    } else {
        repo_real.join(p)
    })
}

/// Where the merge-driver attribute rules go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MergeAttributes {
    /// `<repo>/.gitattributes`, which the team can commit.
    Tracked,
    /// `$GIT_DIR/info/attributes`, local to this clone and invisible to `git status`, like the
    /// driver commands in `.git/config` that every clone has to set up anyway.
    Local,
}

/// Idempotently configure `.gitattributes` and `.git/config` merge drivers for `.pbxproj`
/// and `.xcstrings` in `repo`.
pub(crate) fn install_git_merge_drivers(repo: &Path) -> Result<Value> {
    install_git_merge_drivers_to(repo, MergeAttributes::Tracked)
}

/// [`install_git_merge_drivers`] with the attribute rules written to `attributes`.
pub(crate) fn install_git_merge_drivers_to(
    repo: &Path,
    attributes: MergeAttributes,
) -> Result<Value> {
    let repo_real = fs::canonicalize(repo)
        .with_context(|| format!("resolving repo path {}", repo.display()))?;
    if !repo_real.is_dir() {
        bail!(
            "repository path is not a directory: {}",
            repo_real.display()
        );
    }

    let check = Command::new("git")
        .arg("-C")
        .arg(&repo_real)
        .args(["rev-parse", "--git-dir"])
        .output()
        .with_context(|| format!("checking git repository at {}", repo_real.display()))?;
    if !check.status.success() {
        bail!(
            "{} is not a git repository (run `git init` first): {}",
            repo_real.display(),
            String::from_utf8_lossy(&check.stderr).trim()
        );
    }
    let git_dir_raw = String::from_utf8_lossy(&check.stdout).trim().to_string();
    let git_dir = {
        let p = PathBuf::from(&git_dir_raw);
        if p.is_absolute() {
            p
        } else {
            repo_real.join(p)
        }
    };

    let attrs_path = match attributes {
        MergeAttributes::Tracked => repo_real.join(".gitattributes"),
        MergeAttributes::Local => git_path(&repo_real, "info/attributes")?,
    };
    if let Some(parent) = attrs_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let existing = if attrs_path.is_file() {
        fs::read_to_string(&attrs_path)
            .with_context(|| format!("reading {}", attrs_path.display()))?
    } else {
        String::new()
    };

    let mut lines: Vec<String> = existing.lines().map(ToString::to_string).collect();
    let mut added_attributes = Vec::new();
    for rule in [PBXPROJ_ATTR_LINE, XCSTRINGS_ATTR_LINE] {
        if !lines.iter().any(|l| l.trim() == rule) {
            lines.push(rule.to_string());
            added_attributes.push(rule);
        }
    }
    let mut updated = lines.join("\n");
    if !updated.is_empty() {
        updated.push('\n');
    }
    let attributes_written = updated != existing || !attrs_path.is_file();
    if attributes_written {
        fs::write(&attrs_path, updated.as_bytes())
            .with_context(|| format!("writing {}", attrs_path.display()))?;
    }

    let bin_token = resolve_merge_driver_binary();
    let (pbxproj_driver_cmd, xcstrings_driver_cmd) =
        format_git_merge_driver_commands_for_bin(&bin_token);

    run_git_config(
        &repo_real,
        "merge.xcloom-pbxproj.name",
        "XCLoom semantic Xcode pbxproj 3-way merge driver",
    )?;
    run_git_config(
        &repo_real,
        "merge.xcloom-pbxproj.driver",
        &pbxproj_driver_cmd,
    )?;
    run_git_config(
        &repo_real,
        "merge.xcloom-xcstrings.name",
        "XCLoom semantic String Catalog 3-way merge driver",
    )?;
    run_git_config(
        &repo_real,
        "merge.xcloom-xcstrings.driver",
        &xcstrings_driver_cmd,
    )?;

    Ok(json!({
        "ok": true,
        "repo": repo_real,
        "git_dir": git_dir,
        "gitattributes_path": attrs_path,
        "attributes_written": attributes_written,
        "added_attributes": added_attributes,
        "drivers": {
            "xcloom-pbxproj": pbxproj_driver_cmd,
            "xcloom-xcstrings": xcstrings_driver_cmd,
        },
    }))
}

pub fn run_mcp_merge(args: &Value) -> Result<String> {
    let action = args["action"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("xcloom_merge requires `action`"))?;
    match action {
        "pbxproj" => {
            let base = req_path_arg(args, "base", "xcloom_merge(pbxproj)")?;
            let ours = req_path_arg(args, "ours", "xcloom_merge(pbxproj)")?;
            let theirs = req_path_arg(args, "theirs", "xcloom_merge(pbxproj)")?;
            let out = opt_path_arg(args, "out");
            let (report, had_conflicts) =
                execute_pbxproj_merge(&base, &ours, &theirs, out.as_deref())?;
            if had_conflicts {
                bail!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "xcstrings" => {
            let base = req_path_arg(args, "base", "xcloom_merge(xcstrings)")?;
            let ours = req_path_arg(args, "ours", "xcloom_merge(xcstrings)")?;
            let theirs = req_path_arg(args, "theirs", "xcloom_merge(xcstrings)")?;
            let out = opt_path_arg(args, "out");
            let (report, had_conflicts) =
                execute_xcstrings_merge(&base, &ours, &theirs, out.as_deref())?;
            if had_conflicts {
                bail!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "verify" => {
            let pbxproj = req_path_arg(args, "pbxproj", "xcloom_merge(verify)")?;
            let (report, is_valid) = execute_verify_pbxproj(&pbxproj)?;
            if !is_valid {
                bail!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "check_migrations" => {
            let dir = req_path_arg(args, "dir", "xcloom_merge(check_migrations)")?;
            let (report, has_collisions) = execute_check_migrations(&dir)?;
            if has_collisions {
                bail!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "install_git_driver" => {
            let repo = opt_path_arg(args, "repo_dir").unwrap_or_else(|| PathBuf::from("."));
            let report = install_git_merge_drivers(&repo)?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        other => bail!(
            "xcloom_merge unknown action '{other}'; expected one of: pbxproj | xcstrings | verify | check_migrations | install_git_driver"
        ),
    }
}

#[cfg(test)]
#[path = "merge_cli_tests.rs"]
mod tests;
