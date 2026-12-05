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

fn req_path_arg(args: &Value, key: &str, ctx: &str) -> Result<PathBuf> {
    let s = args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{ctx} requires `{key}`"))?;
    Ok(PathBuf::from(s))
}

fn opt_path_arg(args: &Value, key: &str) -> Option<PathBuf> {
    args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn resolve_single_conflict_block(text: &str, pick_ours: bool) -> String {
        let mut out = String::with_capacity(text.len());
        let mut state = 0u8; // 0 = outside, 1 = ours, 2 = theirs
        let mut block_count = 0usize;
        for line in text.split_inclusive('\n') {
            if line.starts_with("<<<<<<<") {
                assert_eq!(state, 0, "nested conflict marker:\n{text}");
                state = 1;
                block_count += 1;
                continue;
            }
            if line.starts_with("=======") {
                assert_eq!(state, 1, "unexpected ======= marker:\n{text}");
                state = 2;
                continue;
            }
            if line.starts_with(">>>>>>>") {
                assert_eq!(state, 2, "unexpected >>>>>>> marker:\n{text}");
                state = 0;
                continue;
            }
            match state {
                0 => out.push_str(line),
                1 if pick_ours => out.push_str(line),
                2 if !pick_ours => out.push_str(line),
                _ => {}
            }
        }
        assert_eq!(state, 0, "unterminated conflict block:\n{text}");
        assert_eq!(
            block_count, 1,
            "pbxproj conflict must emit strictly 1 conflict block, got {block_count}:\n{text}"
        );
        out
    }

    fn assert_both_conflict_sides_valid_and_preserve_clean_edits(
        td: &TempDir,
        label: &str,
        written: &str,
        expected_both: &[&str],
        expected_ours_only: &[&str],
        expected_theirs_only: &[&str],
    ) -> (String, String) {
        let resolved_ours = resolve_single_conflict_block(written, true);
        let resolved_theirs = resolve_single_conflict_block(written, false);

        for (side_name, text) in [("ours", &resolved_ours), ("theirs", &resolved_theirs)] {
            let p = td.path().join(format!("{label}_{side_name}.pbxproj"));
            fs::write(&p, text).unwrap();
            let (verify_rep, is_valid) = execute_verify_pbxproj(&p).unwrap();
            assert!(
                is_valid,
                "{label} ({side_name}) MUST pass xcloom merge verify with 0 violations, got: {verify_rep}\n{text}"
            );
            for needle in expected_both {
                assert!(
                    text.contains(needle),
                    "{label} ({side_name}) MUST preserve non-conflicting change `{needle}`:\n{text}"
                );
            }
        }
        for needle in expected_ours_only {
            assert!(
                resolved_ours.contains(needle),
                "{label} (ours) missing `{needle}`:\n{resolved_ours}"
            );
        }
        for needle in expected_theirs_only {
            assert!(
                resolved_theirs.contains(needle),
                "{label} (theirs) missing `{needle}`:\n{resolved_theirs}"
            );
        }
        (resolved_ours, resolved_theirs)
    }

    #[test]
    fn p1_09_item1_pbxproj_conflict_single_block_both_sides_pass_integrity() {
        let td = TempDir::new().unwrap();
        let base_p = td.path().join("base.pbxproj");
        let ours_p = td.path().join("ours.pbxproj");
        let theirs_p = td.path().join("theirs.pbxproj");

        // Case 1: DuplicateAddDivergence (Shared.swift added with fileEncoding = 4 on ours and
        // fileEncoding = 10 on theirs) PLUS clean non-conflicting Alpha.swift on ours AND clean
        // non-conflicting Beta.swift on theirs.
        let render_shared = |extra_top: &str,
                             extra_bottom: &str,
                             child_top: &str,
                             child_bottom: &str| {
            format!(
                "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tclasses = {{\n\t}};\n\tobjectVersion = 56;\n\tobjects = {{\n{extra_top}\t\t111111111111111111111101 /* main.swift */ = {{\n\t\t\tisa = PBXFileReference;\n\t\t\tlastKnownFileType = sourcecode.swift;\n\t\t\tpath = main.swift;\n\t\t\tsourceTree = \"<group>\";\n\t\t}};\n\t\t333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n{child_top}\t\t\t\t111111111111111111111101,\n\t\t\t\t333333333333333333333301,\n{child_bottom}\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t}};\n\t\t555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};\n\t\t666666666666666666666601 /* Debug */ = {{\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {{\n\t\t\t\tSWIFT_VERSION = 5.0;\n\t\t\t}};\n\t\t\tname = Debug;\n\t\t}};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 /* App */ = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 /* Project object */ = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n{extra_bottom}\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
            )
        };

        let base = render_shared("", "", "", "");
        let ours = render_shared(
            "\t\t0000000000000000000000AA /* Shared.swift */ = {\n\t\t\tisa = PBXFileReference;\n\t\t\tfileEncoding = 4;\n\t\t\tlastKnownFileType = sourcecode.swift;\n\t\t\tpath = Shared.swift;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t1111111111111111111111AA /* Alpha.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Alpha.swift; sourceTree = \"<group>\"; };\n",
            "",
            "\t\t\t\t0000000000000000000000AA,\n\t\t\t\t1111111111111111111111AA,\n",
            "",
        );
        let theirs = render_shared(
            "",
            "\t\tFFFFFFFFFFFFFFFFFFFFFFBB /* Shared.swift */ = {\n\t\t\tisa = PBXFileReference;\n\t\t\tfileEncoding = 10;\n\t\t\tlastKnownFileType = sourcecode.swift;\n\t\t\tpath = Shared.swift;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t2222222222222222222222BB /* Beta.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Beta.swift; sourceTree = \"<group>\"; };\n",
            "",
            "\t\t\t\tFFFFFFFFFFFFFFFFFFFFFFBB,\n\t\t\t\t2222222222222222222222BB,\n",
        );

        fs::write(&base_p, &base).unwrap();
        fs::write(&ours_p, &ours).unwrap();
        fs::write(&theirs_p, &theirs).unwrap();

        let (report, had_conflicts) =
            execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(had_conflicts, "expected DuplicateAddDivergence conflict");
        assert_eq!(report["conflict_markers_written"], true);

        let written = fs::read_to_string(&ours_p).unwrap();
        assert_both_conflict_sides_valid_and_preserve_clean_edits(
            &td,
            "dup_add",
            &written,
            &["Alpha.swift", "Beta.swift", "Shared.swift"],
            &["fileEncoding = 4;"],
            &["fileEncoding = 10;"],
        );

        // stderr summary MUST list conflicted object(s), their 24-hex IDs, and the real --path repo path!
        let stderr_msg = format_pbxproj_conflict_stderr(
            &report,
            Some(Path::new("Demo.xcodeproj/project.pbxproj")),
        );
        assert!(
            stderr_msg.contains("Shared.swift")
                && stderr_msg.contains("0000000000000000000000AA")
                && stderr_msg.contains("FFFFFFFFFFFFFFFFFFFFFFBB")
                && stderr_msg.contains("Demo.xcodeproj/project.pbxproj")
                && stderr_msg.contains("xcloom merge verify Demo.xcodeproj/project.pbxproj")
                && !stderr_msg.contains("ours.pbxproj"),
            "stderr must list conflicted objects, 24-hex IDs, and real repo path in verify hint, got:\n{stderr_msg}"
        );

        // Case 2: Mixed DeleteVsReference + BuildSettingDivergence + clean Alpha.swift (ours) +
        // clean Beta.swift (theirs). BOTH sides MUST preserve Alpha.swift AND Beta.swift AND pass
        // xcloom merge verify with 0 dangling references!
        let del_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t111111111111111111111102 /* Legacy.swift */ = {isa = PBXFileReference; path = Legacy.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t111111111111111111111101,\n\t\t\t\t111111111111111111111102,\n\t\t\t\t333333333333333333333301,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t555555555555555555555501 /* Sources */ = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 /* App */ = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 /* Project object */ = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let del_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t1111111111111111111111AA /* Alpha.swift */ = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t111111111111111111111101,\n\t\t\t\t1111111111111111111111AA,\n\t\t\t\t333333333333333333333301,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t555555555555555555555501 /* Sources */ = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.9; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 /* App */ = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 /* Project object */ = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let del_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t111111111111111111111102 /* Legacy.swift */ = {isa = PBXFileReference; path = Legacy.swift; sourceTree = \"<group>\"; };\n\t\t222222222222222222222299 /* Legacy.swift in Sources */ = {isa = PBXBuildFile; fileRef = 111111111111111111111102; };\n\t\t2222222222222222222222BB /* Beta.swift */ = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t111111111111111111111101,\n\t\t\t\t111111111111111111111102,\n\t\t\t\t2222222222222222222222BB,\n\t\t\t\t333333333333333333333301,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t555555555555555555555501 /* Sources */ = {isa = PBXSourcesBuildPhase; files = (222222222222222222222299,); };\n\t\t666666666666666666666601 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 6.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 /* App */ = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 /* Project object */ = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";

        fs::write(&base_p, del_base).unwrap();
        fs::write(&ours_p, del_ours).unwrap();
        fs::write(&theirs_p, del_theirs).unwrap();
        let (del_report, del_conflict) =
            execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(del_conflict);
        assert_eq!(del_report["conflict_markers_written"], true);

        let del_written = fs::read_to_string(&ours_p).unwrap();
        let (del_res_ours, del_res_theirs) =
            assert_both_conflict_sides_valid_and_preserve_clean_edits(
                &td,
                "del_vs_ref",
                &del_written,
                &["Alpha.swift", "Beta.swift"],
                &["SWIFT_VERSION = 5.9;"],
                &["SWIFT_VERSION = 6.0;", "Legacy.swift"],
            );
        assert!(
            !del_res_ours.contains("Legacy.swift"),
            "ours side must keep Legacy.swift deleted cleanly without dangling PBXBuildFile"
        );
        assert!(
            del_res_theirs.contains("222222222222222222222299"),
            "theirs side must retain PBXBuildFile referencing resurrected Legacy.swift"
        );

        let del_stderr = format_pbxproj_conflict_stderr(&del_report, None);
        assert!(
            del_stderr.contains("111111111111111111111102")
                && del_stderr.contains("666666666666666666666601")
                && del_stderr.contains("xcloom merge verify "),
            "stderr must list conflicted object IDs and verify command:\n{del_stderr}"
        );

        // Case 3: OrderedListConflict (middle buildPhases insertion) + clean Alpha.swift (ours)
        // + clean Beta.swift (theirs) -> BOTH sides preserve Alpha.swift AND Beta.swift AND pass verify!
        let ord_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t555555555555555555555502 = {isa = PBXFrameworksBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501, 555555555555555555555502,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let ord_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (1111111111111111111111AA, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t555555555555555555555502 = {isa = PBXFrameworksBuildPhase; files = (); };\n\t\tAA0000000000000000000001 = {isa = PBXShellScriptBuildPhase; files = (); name = Codegen; shellPath = /bin/sh; shellScript = \"swiftgen\"; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501, AA0000000000000000000001, 555555555555555555555502,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let ord_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (2222222222222222222222BB, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t555555555555555555555502 = {isa = PBXFrameworksBuildPhase; files = (); };\n\t\tBB0000000000000000000002 = {isa = PBXShellScriptBuildPhase; files = (); name = SwiftLint; shellPath = /bin/sh; shellScript = \"swiftlint\"; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501, BB0000000000000000000002, 555555555555555555555502,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";

        fs::write(&base_p, ord_base).unwrap();
        fs::write(&ours_p, ord_ours).unwrap();
        fs::write(&theirs_p, ord_theirs).unwrap();
        let (_, ord_conflict) = execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(ord_conflict);
        let ord_written = fs::read_to_string(&ours_p).unwrap();
        assert_both_conflict_sides_valid_and_preserve_clean_edits(
            &td,
            "ordered_list",
            &ord_written,
            &["Alpha.swift", "Beta.swift", "Codegen", "SwiftLint"],
            &[],
            &[],
        );
    }

    #[test]
    fn p1_09_item2_no_git_path_preserves_theirs_only_additions() {
        let td = TempDir::new().unwrap();

        // 1. .pbxproj conflict via direct/MCP path (zero external `git` subprocess!):
        // ours adds Alpha.swift + sets SWIFT_VERSION = 5.9,
        // theirs adds Beta.swift (ONLY in theirs!) + sets SWIFT_VERSION = 6.0.
        // BOTH resolved sides of the single conflict block MUST contain BOTH Alpha.swift (ours-only)
        // AND Beta.swift (theirs-only) and pass xcloom merge verify! (This fails against both the
        // old ours-only fallback AND raw ours-vs-theirs emission!)
        let render_pbx = |swift_version: &str, extra_obj: &str, extra_child: &str| {
            format!(
                "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n{extra_obj}\t\t333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = ({extra_child}333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n\t\t666666666666666666666601 = {{\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {{\n\t\t\t\tSDKROOT = macosx;\n\t\t\t\tSWIFT_VERSION = {swift_version};\n\t\t\t}};\n\t\t\tname = Debug;\n\t\t}};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
            )
        };

        let base_p = td.path().join("base.pbxproj");
        let ours_p = td.path().join("ours.pbxproj");
        let theirs_p = td.path().join("theirs.pbxproj");
        fs::write(&base_p, render_pbx("5.0", "", "")).unwrap();
        fs::write(
            &ours_p,
            render_pbx(
                "5.9",
                "\t\t1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n",
                "1111111111111111111111AA, ",
            ),
        )
        .unwrap();
        fs::write(
            &theirs_p,
            render_pbx(
                "6.0",
                "\t\t2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n",
                "2222222222222222222222BB, ",
            ),
        )
        .unwrap();

        let err = run_mcp_merge(&json!({
            "action": "pbxproj",
            "base": base_p.to_str().unwrap(),
            "ours": ours_p.to_str().unwrap(),
            "theirs": theirs_p.to_str().unwrap(),
        }))
        .expect_err("MCP merge on conflict must return Err containing structured report");
        let report: Value = serde_json::from_str(&err.to_string()).expect("valid JSON report");
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "conflict");
        assert_eq!(report["in_place"], true);
        assert_eq!(report["conflict_markers_written"], true);

        let written = fs::read_to_string(&ours_p).unwrap();
        assert_both_conflict_sides_valid_and_preserve_clean_edits(
            &td,
            "nogit_mcp",
            &written,
            &[
                "Alpha.swift",
                "1111111111111111111111AA",
                "Beta.swift",
                "2222222222222222222222BB",
            ],
            &["SWIFT_VERSION = 5.9;"],
            &["SWIFT_VERSION = 6.0;"],
        );

        // 2. .xcstrings conflict with allow_git_merge_file = false (zero external `git` subprocess!)
        // MUST preserve a key added ONLY in theirs alongside the conflicted greeting key.
        let xs_base = td.path().join("base.xcstrings");
        let xs_ours = td.path().join("ours.xcstrings");
        let xs_theirs = td.path().join("theirs.xcstrings");
        fs::write(
            &xs_base,
            "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"Base\" } }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
        )
        .unwrap();
        fs::write(
            &xs_ours,
            "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"Hello Ours\" } }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
        )
        .unwrap();
        fs::write(
            &xs_theirs,
            "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"Hello Theirs\" } }\n      }\n    },\n    \"theirs_only_key\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"From Theirs\" } }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
        )
        .unwrap();

        let (xs_report, xs_conflicts) =
            execute_xcstrings_merge_inner(&xs_base, &xs_ours, &xs_theirs, None, false).unwrap();
        assert!(xs_conflicts);
        assert_eq!(xs_report["ok"], false);
        assert_eq!(xs_report["in_place"], true);
        assert_eq!(xs_report["conflict_markers_written"], true);
        let xs_written = fs::read_to_string(&xs_ours).unwrap();
        assert!(
            xs_written.contains("<<<<<<<")
                && xs_written.contains("=======")
                && xs_written.contains(">>>>>>>")
                && xs_written.contains("Hello Ours")
                && xs_written.contains("Hello Theirs")
                && xs_written.contains("theirs_only_key"),
            "xcstrings no-git conflict markers must preserve both sides and theirs-only additions:\n{xs_written}"
        );
        // The command reports the conflict as `merge_conflict`, not a generic runtime error.
        let xs_ours2 = td.path().join("ours2.xcstrings");
        fs::write(
            &xs_ours2,
            fs::read_to_string(&xs_base)
                .unwrap()
                .replace("\"Base\"", "\"Hello Ours\""),
        )
        .unwrap();
        let err = run_merge_sub(
            MergeSub::Xcstrings {
                base: xs_base.clone(),
                ours: xs_ours2,
                theirs: xs_theirs.clone(),
                out: Some(td.path().join("merged2.xcstrings")),
                path: None,
            },
            false,
        )
        .unwrap_err();
        assert_eq!(crate::output::error_code(&err), MERGE_CONFLICT_CODE);

        // 3. Clean trailing buildPhases append surfaces structured `warnings` in driver report.
        let bp_base = td.path().join("bp_base.pbxproj");
        let bp_ours = td.path().join("bp_ours.pbxproj");
        let bp_theirs = td.path().join("bp_theirs.pbxproj");
        let render_bp = |extra_def: &str, phases: &str| {
            format!(
                "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n\t\t333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n{extra_def}\t\t666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = ({phases}); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
            )
        };
        fs::write(&bp_base, render_bp("", "555555555555555555555501,")).unwrap();
        fs::write(
            &bp_ours,
            render_bp(
                "\t\tAA0000000000000000000001 = {isa = PBXShellScriptBuildPhase; files = (); name = SwiftLint; shellPath = /bin/sh; shellScript = \"swiftlint\"; };\n",
                "555555555555555555555501, AA0000000000000000000001,",
            ),
        )
        .unwrap();
        fs::write(
            &bp_theirs,
            render_bp(
                "\t\tBB0000000000000000000002 = {isa = PBXCopyFilesBuildPhase; dstPath = \"\"; dstSubfolderSpec = 10; files = (); name = Embed; };\n",
                "555555555555555555555501, BB0000000000000000000002,",
            ),
        )
        .unwrap();

        let (bp_report, bp_conflicts) =
            execute_pbxproj_merge(&bp_base, &bp_ours, &bp_theirs, None).unwrap();
        assert!(!bp_conflicts);
        assert_eq!(bp_report["ok"], true);
        let warnings = bp_report["warnings"]
            .as_array()
            .expect("warnings array present in clean merge report");
        assert!(
            warnings
                .iter()
                .filter_map(|w| w.as_str())
                .any(|w| w.contains("SwiftLint") && w.contains("Embed")),
            "expected warning mentioning both SwiftLint and Embed, got: {warnings:?}"
        );

        // 4. Git merge driver command quotes placeholders and passes --path "%P" so paths with
        // spaces (e.g. `Food Truck.xcodeproj/project.pbxproj`) never split across shell words.
        assert!(PBXPROJ_DRIVER_CMD.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""));
        assert!(XCSTRINGS_DRIVER_CMD.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""));
    }

    #[test]
    fn p0_13_merge_driver_quotes_placeholders_resolves_canonical_exe_and_handles_spaces() {
        let td = TempDir::new().unwrap();

        // 1. Non-GUI Homebrew path resolves to canonical executable path.
        let brew_bin = td.path().join("opt/homebrew/bin");
        fs::create_dir_all(&brew_bin).unwrap();
        let brew_exe = brew_bin.join("xcloom");
        fs::write(&brew_exe, "#!/bin/sh\n").unwrap();
        let resolved_brew = resolve_merge_driver_binary_with(
            Some(&brew_exe),
            Some(brew_bin.as_os_str()),
            GUI_SAFE_SYSTEM_PATH_DIRS,
        );
        let canon_brew = fs::canonicalize(&brew_exe).unwrap();
        assert_eq!(resolved_brew, canon_brew.to_string_lossy());

        // 2. Binary path containing spaces is POSIX single-quoted so `sh -c` keeps it intact.
        let spaced_bin = td.path().join("My Tools/App's Bin");
        fs::create_dir_all(&spaced_bin).unwrap();
        let spaced_exe = spaced_bin.join("xcloom");
        fs::write(&spaced_exe, "#!/bin/sh\n").unwrap();
        let resolved_spaced = resolve_merge_driver_binary_with(
            Some(&spaced_exe),
            Some(spaced_bin.as_os_str()),
            GUI_SAFE_SYSTEM_PATH_DIRS,
        );
        assert!(
            resolved_spaced.starts_with('\'') && resolved_spaced.ends_with('\''),
            "expected shell-quoted executable path, got: {resolved_spaced}"
        );
        let (pbx_cmd, xcs_cmd) = format_git_merge_driver_commands_for_bin(&resolved_spaced);
        assert!(pbx_cmd.ends_with(" merge pbxproj \"%O\" \"%A\" \"%B\" --path \"%P\""));
        assert!(xcs_cmd.ends_with(" merge xcstrings \"%O\" \"%A\" \"%B\" --path \"%P\""));

        // 3. GUI-safe system directory falls back to bare `xcloom`.
        let safe_dir = td.path().join("usr_bin");
        fs::create_dir_all(&safe_dir).unwrap();
        let safe_exe = safe_dir.join("xcloom");
        fs::write(&safe_exe, "#!/bin/sh\n").unwrap();
        let safe_str = safe_dir.to_string_lossy().into_owned();
        let resolved_safe = resolve_merge_driver_binary_with(
            Some(&safe_exe),
            Some(safe_dir.as_os_str()),
            &[safe_str.as_str()],
        );
        assert_eq!(resolved_safe, "xcloom");

        // 4. `install_git_merge_drivers` writes quoted placeholders inside a repo path with spaces.
        let repo = td.path().join("Food Truck Repo");
        fs::create_dir_all(repo.join("Food Truck.xcodeproj")).unwrap();
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["-c", "core.fsync=none", "init", "-q"])
            .status()
            .unwrap()
            .success());
        let rep = install_git_merge_drivers(&repo).unwrap();
        let pbx_drv = rep["drivers"]["xcloom-pbxproj"].as_str().unwrap();
        let xcs_drv = rep["drivers"]["xcloom-xcstrings"].as_str().unwrap();
        assert!(
            pbx_drv.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""),
            "{pbx_drv}"
        );
        assert!(
            xcs_drv.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""),
            "{xcs_drv}"
        );
        let cfg_out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["config", "--local", "--get", "merge.xcloom-pbxproj.driver"])
            .output()
            .unwrap();
        assert!(cfg_out.status.success());
        assert_eq!(String::from_utf8_lossy(&cfg_out.stdout).trim(), pbx_drv);
    }

    #[test]
    fn p1_09_merge_verify_valid_dangling_and_conflict_markers() {
        let td = TempDir::new().unwrap();
        let proj_dir = td.path().join("Demo.xcodeproj");
        fs::create_dir_all(&proj_dir).unwrap();
        let valid_p = proj_dir.join("project.pbxproj");

        let valid_pbx = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        fs::write(&valid_p, valid_pbx).unwrap();

        // 1. Valid file passes (directly and via .xcodeproj bundle path + MCP verify).
        let (ok_rep, ok_valid) = execute_verify_pbxproj(&valid_p).unwrap();
        assert!(ok_valid);
        assert_eq!(ok_rep["ok"], true);
        assert_eq!(ok_rep["valid"], true);
        assert_eq!(ok_rep["violation_count"], 0);
        assert_eq!(ok_rep["objects_total"], 7);

        let (dir_rep, dir_valid) = execute_verify_pbxproj(&proj_dir).unwrap();
        assert!(dir_valid);
        assert_eq!(dir_rep["ok"], true);

        let mcp_ok = run_mcp_merge(&json!({
            "action": "verify",
            "pbxproj": valid_p.to_str().unwrap(),
        }))
        .expect("MCP verify on valid pbxproj must succeed");
        let mcp_ok_val: Value = serde_json::from_str(&mcp_ok).unwrap();
        assert_eq!(mcp_ok_val["ok"], true);

        // 2. Dangling 24-hex references in PBXGroup.children AND fileSystemSynchronizedGroups MUST fail
        // and report every dangling target ID.
        let dangling_p = td.path().join("dangling.pbxproj");
        let dangling_pbx = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 77;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301, FFFFFFFFFFFFFFFFFFFFFFBB,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); fileSystemSynchronizedGroups = (DEAD00000000000000000099,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        fs::write(&dangling_p, dangling_pbx).unwrap();

        let (bad_rep, bad_valid) = execute_verify_pbxproj(&dangling_p).unwrap();
        assert!(!bad_valid);
        assert_eq!(bad_rep["ok"], false);
        assert_eq!(bad_rep["valid"], false);
        assert_eq!(bad_rep["violation_count"], 2);
        let msgs: Vec<&str> = bad_rep["violation_messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            msgs.iter().any(|m| m.contains("FFFFFFFFFFFFFFFFFFFFFFBB"))
                && msgs.iter().any(|m| m.contains("DEAD00000000000000000099")),
            "expected both dangling 24-hex IDs reported, got: {msgs:?}"
        );

        let mcp_err = run_mcp_merge(&json!({
            "action": "verify",
            "pbxproj": dangling_p.to_str().unwrap(),
        }))
        .expect_err("MCP verify on dangling pbxproj must fail");
        assert!(mcp_err.to_string().contains("FFFFFFFFFFFFFFFFFFFFFFBB"));

        // 3. Complete OR partial/stray conflict markers MUST explicitly report residual conflict markers!
        for (name, sample) in [
            ("full", "<<<<<<< ours\nfoo\n=======\nbar\n>>>>>>> theirs\n"),
            (
                "stray_end",
                "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n>>>>>>> theirs\n}\n",
            ),
            (
                "stray_mid",
                "// !$*UTF8*$!\n{\n=======\n\tarchiveVersion = 1;\n}\n",
            ),
            (
                "stray_start",
                "// !$*UTF8*$!\n{\n<<<<<<< ours\n\tarchiveVersion = 1;\n}\n",
            ),
        ] {
            let conflict_p = td.path().join(format!("conflicted_{name}.pbxproj"));
            fs::write(&conflict_p, sample).unwrap();
            let (cm_rep, cm_valid) = execute_verify_pbxproj(&conflict_p).unwrap();
            assert!(!cm_valid, "{name} conflict markers must fail verify");
            assert_eq!(cm_rep["ok"], false);
            assert_eq!(cm_rep["has_conflict_markers"], true);
            let cm_msg = cm_rep["violation_messages"][0].as_str().unwrap_or("");
            assert!(
                cm_msg.contains("residual conflict markers"),
                "{name} must explicitly report residual conflict markers, got: {cm_msg}"
            );
        }
    }

    #[test]
    fn p1_09_rule2_explicit_per_side_fallback_and_stderr_dropped_list() {
        let td = TempDir::new().unwrap();
        let base_p = td.path().join("base.pbxproj");
        let ours_p = td.path().join("ours.pbxproj");
        let theirs_p = td.path().join("theirs.pbxproj");

        // Trigger a genuine per-side strengthened-verify failure on `theirs` ONLY:
        // - base has XCConfigurationList (7777...01) with TWO build configurations: Debug (6666...01)
        //   and Release (6666...02).
        // - ours cleanly deletes Debug (theirs does not touch Debug), modifies Release
        //   (SWIFT_VERSION = 5.9), and cleanly adds Alpha.swift (1111...AA).
        // - theirs deletes Release (DeleteVsModify conflict with ours!), leaves Debug untouched,
        //   and cleanly adds Beta.swift (2222...BB).
        // Now:
        // - On `ours` side: Debug is deleted cleanly and Release survives -> XCConfigurationList
        //   keeps `(Release,)` and BOTH Alpha.swift and Beta.swift are merged cleanly -> PASSES verify!
        // - On `theirs` side: merging ours's clean deletion of Debug together with theirs's deletion
        //   of Release leaves XCConfigurationList.buildConfigurations EMPTY -> cascades to rootObject
        //   -> FAILS strengthened verify!
        // Rule 2 requires: ONLY `theirs` falls back to verbatim `theirs` with an explicit
        // `side_fallbacks` entry and stderr warning listing `Alpha.swift` item-by-item, while `ours`
        // STILL merges BOTH `Alpha.swift` and `Beta.swift` and passes strengthened `verify`!
        let base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t1111111111111111111111AA /* Alpha.swift */ = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 1111111111111111111111AA, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.9; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t2222222222222222222222BB /* Beta.swift */ = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";

        fs::write(&base_p, base).unwrap();
        fs::write(&ours_p, ours).unwrap();
        fs::write(&theirs_p, theirs).unwrap();

        let (report, had_conflicts) =
            execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(had_conflicts);
        let fallbacks = report["side_fallbacks"]
            .as_array()
            .expect("side_fallbacks must be present");
        assert_eq!(
            fallbacks.len(),
            1,
            "ONLY the failing theirs side must fall back (ours must stay merged), got: {fallbacks:?}"
        );
        assert_eq!(fallbacks[0]["side"], "theirs");
        let dropped: Vec<&str> = fallbacks[0]["dropped_other_side_changes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            dropped.iter().any(|d| d.contains("Alpha.swift")),
            "fallback must enumerate clean ours additions item-by-item, got: {dropped:?}"
        );

        let stderr_msg = format_pbxproj_conflict_stderr(
            &report,
            Some(Path::new("Demo.xcodeproj/project.pbxproj")),
        );
        assert!(
            stderr_msg
                .contains("WARNING: `theirs` side could not auto-merge clean changes from `ours`")
                && stderr_msg.contains("Choosing `theirs` will drop these clean `ours` change(s):")
                && stderr_msg.contains("Alpha.swift"),
            "stderr must explicitly warn and list dropped ours changes, got:\n{stderr_msg}"
        );

        let written = fs::read_to_string(&ours_p).unwrap();
        let resolved_ours = resolve_single_conflict_block(&written, true);
        let resolved_theirs = resolve_single_conflict_block(&written, false);
        // Merged ours side passes verify AND preserves BOTH Alpha.swift (ours) and Beta.swift (theirs)
        let r_ours_p = td.path().join("r_ours.pbxproj");
        fs::write(&r_ours_p, &resolved_ours).unwrap();
        let (v_o, ok_o) = execute_verify_pbxproj(&r_ours_p).unwrap();
        assert!(ok_o, "merged ours side must pass verify: {v_o}");
        assert!(
            resolved_ours.contains("Alpha.swift") && resolved_ours.contains("Beta.swift"),
            "merged ours side must keep BOTH Alpha.swift and Beta.swift:\n{resolved_ours}"
        );

        // Verbatim theirs fallback passes verify and keeps Debug + Beta.swift (without Alpha.swift)
        let r_theirs_p = td.path().join("r_theirs.pbxproj");
        fs::write(&r_theirs_p, &resolved_theirs).unwrap();
        let (v_t, ok_t) = execute_verify_pbxproj(&r_theirs_p).unwrap();
        assert!(ok_t, "verbatim theirs fallback must pass verify: {v_t}");
        assert!(
            resolved_theirs.contains("Beta.swift")
                && resolved_theirs.contains("Debug")
                && !resolved_theirs.contains("Alpha.swift")
        );

        // Also test the mirrored `ours`-side fallback (swapping ours/theirs so ONLY `ours` fails
        // strengthened verify and falls back to verbatim `ours` while `theirs` stays merged!).
        fs::write(&ours_p, theirs).unwrap();
        fs::write(&theirs_p, ours).unwrap();
        let (ours_fb_rep, ours_fb_conflict) =
            execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(ours_fb_conflict);
        let ours_fbs = ours_fb_rep["side_fallbacks"].as_array().unwrap();
        assert_eq!(ours_fbs.len(), 1);
        assert_eq!(ours_fbs[0]["side"], "ours");
        let ours_fb_stderr = format_pbxproj_conflict_stderr(
            &ours_fb_rep,
            Some(Path::new("Demo.xcodeproj/project.pbxproj")),
        );
        assert!(
            ours_fb_stderr.contains("WARNING: `ours` side could not auto-merge clean changes from `theirs`")
                && ours_fb_stderr.contains("Choosing `ours` will drop these clean `theirs` change(s):")
                && ours_fb_stderr.contains("Alpha.swift"),
            "ours-side fallback stderr must warn and list dropped theirs changes:\n{ours_fb_stderr}"
        );

        // Also confirm `errpath` (ours deletes Release, theirs deletes Debug, both add clean
        // settings): NEITHER side prunes PBXNativeTarget `App`; BOTH sides fall back to valid
        // verbatim branch files with `side_fallbacks` enumerating the dropped clean changes!
        let err_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = macosx; }; name = Debug; };\n\t\t777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let err_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { OURS_SETTING = YES; SDKROOT = macosx; }; name = Debug; };\n\t\t777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let err_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = macosx; THEIRS_SETTING = YES; }; name = Debug; };\n\t\t777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        fs::write(&base_p, err_base).unwrap();
        fs::write(&ours_p, err_ours).unwrap();
        fs::write(&theirs_p, err_theirs).unwrap();
        let (ep_rep, ep_conflict) =
            execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(ep_conflict);
        assert_eq!(ep_rep["side_fallbacks"].as_array().unwrap().len(), 2);
        let ep_written = fs::read_to_string(&ours_p).unwrap();
        let ep_ours = resolve_single_conflict_block(&ep_written, true);
        let ep_theirs = resolve_single_conflict_block(&ep_written, false);
        assert!(
            ep_ours.contains("PBXNativeTarget") && ep_ours.contains("888888888888888888888801"),
            "errpath ours side MUST NEVER delete target App:\n{ep_ours}"
        );
        assert!(
            ep_theirs.contains("PBXNativeTarget") && ep_theirs.contains("888888888888888888888801"),
            "errpath theirs side MUST NEVER delete target App:\n{ep_theirs}"
        );
        let ep_stderr = format_pbxproj_conflict_stderr(
            &ep_rep,
            Some(Path::new("Demo.xcodeproj/project.pbxproj")),
        );
        assert!(
            ep_stderr.contains("WARNING: `ours` side")
                && ep_stderr.contains("WARNING: `theirs` side"),
            "errpath stderr must warn for both fallback sides:\n{ep_stderr}"
        );

        // Also confirm Err path (unparseable base) returns structured JSON with `side_fallbacks`
        // AND `format_pbxproj_conflict_stderr` prints non-empty warnings (never silent!).
        let broken_base = td.path().join("broken_base.pbxproj");
        let broken_out = td.path().join("broken_out.pbxproj");
        fs::write(&broken_base, "{ broken").unwrap();
        let (err_rep, err_had_conflict) =
            execute_pbxproj_merge(&broken_base, &ours_p, &theirs_p, Some(&broken_out)).unwrap();
        assert!(err_had_conflict);
        assert_eq!(err_rep["status"], "error");
        assert_eq!(err_rep["conflict_markers_written"], true);
        assert_eq!(err_rep["side_fallbacks"].as_array().unwrap().len(), 2);
        let err_stderr = format_pbxproj_conflict_stderr(
            &err_rep,
            Some(Path::new("Demo.xcodeproj/project.pbxproj")),
        );
        assert!(
            err_stderr.contains("semantic merge error")
                && err_stderr.contains("WARNING: `ours` side")
                && err_stderr.contains("WARNING: `theirs` side"),
            "Err fallback path must emit explicit warnings to stderr and JSON (never silent):\n{err_stderr}"
        );
    }

    #[test]
    fn p1_09_rule3_stderr_conflict_ids_and_gdel_pruned_items() {
        let td = TempDir::new().unwrap();
        let base_p = td.path().join("base.pbxproj");
        let ours_p = td.path().join("ours.pbxproj");
        let theirs_p = td.path().join("theirs.pbxproj");

        // 1. N7: DuplicateAddDivergence keeps original branch IDs on BOTH sides, matching stderr verbatim!
        let render_n7 = |extra_obj: &str, extra_child: &str| {
            format!(
                "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n{extra_obj}\t\t333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = ({extra_child}333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n\t\t666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
            )
        };
        fs::write(&base_p, render_n7("", "")).unwrap();
        fs::write(
            &ours_p,
            render_n7(
                "\t\t0000000000000000000000AA = {isa = PBXFileReference; fileEncoding = 4; path = Shared.swift; sourceTree = \"<group>\"; };\n",
                "0000000000000000000000AA, ",
            ),
        )
        .unwrap();
        fs::write(
            &theirs_p,
            render_n7(
                "\t\tFFFFFFFFFFFFFFFFFFFFFFBB = {isa = PBXFileReference; fileEncoding = 10; path = Shared.swift; sourceTree = \"<group>\"; };\n",
                "FFFFFFFFFFFFFFFFFFFFFFBB, ",
            ),
        )
        .unwrap();

        let (rep, had_conflicts) =
            execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(had_conflicts);
        let written = fs::read_to_string(&ours_p).unwrap();
        let (res_ours, res_theirs) = assert_both_conflict_sides_valid_and_preserve_clean_edits(
            &td,
            "rule3_n7",
            &written,
            &["Shared.swift"],
            &["0000000000000000000000AA", "fileEncoding = 4;"],
            &["FFFFFFFFFFFFFFFFFFFFFFBB", "fileEncoding = 10;"],
        );
        assert!(!res_ours.contains("FFFFFFFFFFFFFFFFFFFFFFBB"));
        assert!(!res_theirs.contains("0000000000000000000000AA"));

        let stderr_n7 = format_pbxproj_conflict_stderr(&rep, None);
        for c in rep["conflicts"].as_array().unwrap() {
            if let Some(oid) = c["ours_object_id"].as_str() {
                assert!(stderr_n7.contains(oid));
                assert!(
                    res_ours.contains(oid),
                    "stderr ours_id {oid} must exist verbatim in ours side"
                );
            }
            if let Some(tid) = c["theirs_object_id"].as_str() {
                assert!(stderr_n7.contains(tid));
                assert!(
                    res_theirs.contains(tid),
                    "stderr theirs_id {tid} must exist verbatim in theirs side"
                );
            }
        }

        // 2. GDEL: ours deletes Feature group, theirs adds NewFile.swift inside Feature + Sources ->
        // ours side prunes NewFile.swift + its PBXBuildFile and lists BOTH in stderr!
        let gdel_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444402, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t444444444444444444444402 = {isa = PBXGroup; children = (); path = Feature; sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let gdel_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        let gdel_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\tAB0000000000000000000F01 = {isa = PBXFileReference; path = NewFile.swift; sourceTree = \"<group>\"; };\n\t\tAB0000000000000000000B01 = {isa = PBXBuildFile; fileRef = AB0000000000000000000F01; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444402, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t444444444444444444444402 = {isa = PBXGroup; children = (AB0000000000000000000F01,); path = Feature; sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (AB0000000000000000000B01,); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
        fs::write(&base_p, gdel_base).unwrap();
        fs::write(&ours_p, gdel_ours).unwrap();
        fs::write(&theirs_p, gdel_theirs).unwrap();

        let (gdel_rep, gdel_conflict) =
            execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
        assert!(gdel_conflict);
        let gdel_written = fs::read_to_string(&ours_p).unwrap();
        let (gdel_o, _) = assert_both_conflict_sides_valid_and_preserve_clean_edits(
            &td,
            "rule4_gdel_cli",
            &gdel_written,
            &[],
            &[],
            &["NewFile.swift"],
        );
        assert!(!gdel_o.contains("NewFile.swift"));
        let gdel_stderr = format_pbxproj_conflict_stderr(&gdel_rep, None);
        assert!(
            gdel_stderr.contains("Pruned dependent object(s) on `ours` side:")
                && gdel_stderr.contains("NewFile.swift"),
            "GDEL stderr must name pruned NewFile.swift on ours side, got:\n{gdel_stderr}"
        );
    }
}
