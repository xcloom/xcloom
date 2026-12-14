//! Unread device feedback for coding agents, with nothing for the agent to remember.
//!
//! `xcloom preview --live` indexes every Circle & Pin and trace the `.dev` app sends in
//! `<artifacts_dir>/events.jsonl`. This module keeps a cursor next to it, `.agent-seen-seq`, the
//! highest `seq` already shown to an agent. The Claude Code hooks (`PostToolUse`,
//! `UserPromptSubmit`) consume a page with [`take_unread_in`]. MCP replies call
//! [`peek_unread_in`] and acknowledge only events retained in the final text.
//! The cursor is read and written under `.agent-seen-seq.lock` (an exclusive `flock`, which
//! also orders the threads of one MCP server), only ever moves forward, and is replaced
//! atomically from a uniquely named temporary file. An MCP reply moves it only for the feedback
//! its final text carries ([`mark_delivered`]).

use crate::preview_live::artifacts::events::{
    lock_exclusive, read_artifact_events, ArtifactEventKind, ArtifactEventLine,
};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// Cursor file in an artifacts directory: the highest `seq` already shown to an agent.
pub(crate) const SEEN_CURSOR_FILE: &str = ".agent-seen-seq";
/// Lock file that orders every read-and-move of the cursor.
pub(crate) const SEEN_LOCK_FILE: &str = ".agent-seen-seq.lock";
/// Read a prefix so the cursor never skips an unseen event.
pub(crate) const MAX_SHOWN: usize = 5;
/// Longest note text shown per event.
const MAX_NOTE_CHARS: usize = 400;

/// Unread feedback of one artifacts directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnreadFeedback {
    pub(crate) artifacts_dir: PathBuf,
    /// The oldest unread events, in sequence order, at most [`MAX_SHOWN`].
    pub(crate) events: Vec<ArtifactEventLine>,
    /// Newer events still queued for the next read.
    pub(crate) not_shown: usize,
    /// Last sequence number in this page.
    pub(crate) seen_through: u64,
}

/// The artifacts directories `xcloom preview --live` uses for a project at `root` under
/// `cache_root`: the project's own and its native `ios/` directory's
/// (`<cache_root>/preview-artifacts/repos/<repo_id>`), those that exist.
pub(crate) fn project_artifacts_dirs_in(cache_root: &Path, root: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![crate::preview_live::preview_artifacts_dir_in(
        cache_root, root,
    )];
    if let Some(ios) = crate::project_detect::native_ios_subdir(root) {
        dirs.push(crate::preview_live::preview_artifacts_dir_in(
            cache_root, &ios,
        ));
    }
    dirs.retain(|d| d.is_dir());
    dirs.dedup();
    dirs
}

/// [`project_artifacts_dirs_in`] under this user's cache root.
pub(crate) fn project_artifacts_dirs(root: &Path) -> Vec<PathBuf> {
    project_artifacts_dirs_in(&xcloom_core::cache_root::cache_root(), root)
}

/// The cursor of `dir` (0 when absent or unreadable).
pub(crate) fn read_seen(dir: &Path) -> u64 {
    fs::read_to_string(dir.join(SEEN_CURSOR_FILE))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Write the cursor atomically: a uniquely named temporary file in `dir`, then rename. Call
/// under [`SEEN_LOCK_FILE`].
fn write_seen(dir: &Path, seq: u64) -> Result<()> {
    use std::io::Write;
    let mut tmp = tempfile::Builder::new()
        .prefix(".agent-seen-seq.")
        .suffix(".tmp")
        .tempfile_in(dir)
        .with_context(|| format!("creating a cursor file in {}", dir.display()))?;
    tmp.write_all(format!("{seq}\n").as_bytes())?;
    tmp.persist(dir.join(SEEN_CURSOR_FILE))
        .map(|_| ())
        .with_context(|| format!("updating the cursor in {}", dir.display()))
}

/// The unread part of `events` after cursor `seen`. Pure.
pub(crate) fn unread_after(
    dir: &Path,
    events: Vec<ArtifactEventLine>,
    seen: u64,
) -> Option<UnreadFeedback> {
    let mut unread: Vec<ArtifactEventLine> = events.into_iter().filter(|e| e.seq > seen).collect();
    unread.sort_by_key(|e| e.seq);
    let not_shown = unread.len().saturating_sub(MAX_SHOWN);
    unread.truncate(MAX_SHOWN);
    Some(UnreadFeedback {
        seen_through: unread.last()?.seq,
        artifacts_dir: dir.to_path_buf(),
        events: unread,
        not_shown,
    })
}

/// Move the cursor of `dir` to `seq`, never back (re-read under the lock).
pub(crate) fn mark_seen(dir: &Path, seq: u64) -> Result<()> {
    let _lock = lock_exclusive(&dir.join(SEEN_LOCK_FILE))?;
    let seen = read_seen(dir);
    if seq > seen {
        write_seen(dir, seq)?;
    }
    Ok(())
}

/// Hooks consume a page under the lock. MCP defers the write until it has the
/// rendered reply, which may contain fewer events than requested.
fn read_page(dir: &Path, consume: bool) -> Option<UnreadFeedback> {
    let _lock = lock_exclusive(&dir.join(SEEN_LOCK_FILE)).ok()?;
    let unread = unread_after(dir, read_artifact_events(dir).ok()?, read_seen(dir))?;
    if consume {
        // A failed write leaves the same page available for retry.
        let _ = write_seen(dir, unread.seen_through);
    }
    Some(unread)
}

/// Consume a page for every artifacts directory of the project at `root`.
pub(crate) fn take_unread_in(root: &Path) -> Vec<UnreadFeedback> {
    take_unread_in_dirs(&project_artifacts_dirs(root))
}

/// Consume a page for each of `dirs`.
pub(crate) fn take_unread_in_dirs(dirs: &[PathBuf]) -> Vec<UnreadFeedback> {
    dirs.iter().filter_map(|d| read_page(d, true)).collect()
}

/// Peek at a page for every artifacts directory of the project at `root`.
pub(crate) fn peek_unread_in(root: &Path) -> Vec<UnreadFeedback> {
    peek_unread_in_dirs(&project_artifacts_dirs(root))
}

/// Peek at a page for each of `dirs`.
pub(crate) fn peek_unread_in_dirs(dirs: &[PathBuf]) -> Vec<UnreadFeedback> {
    dirs.iter().filter_map(|d| read_page(d, false)).collect()
}

/// Cap whole events. Recursing into an event would discard screenshot paths even
/// though the cursor advances past that event.
pub(crate) fn cap_feedback(value: &mut Value, keep: usize, omitted: &mut usize) {
    let Some(groups) = value.as_array_mut() else {
        return;
    };
    *omitted += groups.len().saturating_sub(keep);
    groups.truncate(keep);
    for entry in groups {
        let Some(events) = entry.get_mut("events").and_then(Value::as_array_mut) else {
            continue;
        };
        if events.len() <= keep {
            continue;
        }
        let dropped = events.len() - keep;
        events.truncate(keep);
        *omitted += dropped;
        if let (Some(seq), Some(dir)) = (delivered_through(entry), entry["artifacts_dir"].as_str())
        {
            entry["wait_command"] = json!(feedback_wait_command(Path::new(dir), seq));
            entry["seen_through"] = json!(seq);
            entry["not_shown"] = json!(entry["not_shown"]
                .as_u64()
                .unwrap_or(0)
                .saturating_add(dropped as u64));
        }
    }
}

/// How far the cursor of one `device_feedback` entry may move: to the newest event the entry
/// still holds, at most `seen_through`. A reply whose arrays were capped keeps the oldest
/// events, so the newer ones it dropped stay unread. `None` when the entry lost its events.
/// Pure.
pub(crate) fn delivered_through(entry: &Value) -> Option<u64> {
    let newest = entry["events"]
        .as_array()?
        .iter()
        .filter_map(|e| e["seq"].as_u64())
        .max()?;
    Some(
        entry["seen_through"]
            .as_u64()
            .map_or(newest, |s| s.min(newest)),
    )
}

/// Move the cursors for the `device_feedback` that `final_text` (a reply as the agent gets it)
/// carries: only what reached the agent counts as seen. Returns how many cursors moved.
pub(crate) fn mark_delivered(final_text: &str) -> usize {
    let Ok(v) = serde_json::from_str::<Value>(final_text) else {
        return 0;
    };
    v["device_feedback"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| Some((d["artifacts_dir"].as_str()?, delivered_through(d)?)))
        .filter(|(dir, seq)| mark_seen(Path::new(dir), *seq).is_ok())
        .count()
}

fn cut(s: &str, n: usize) -> String {
    let one_line: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= n {
        return one_line;
    }
    let mut out: String = one_line.chars().take(n.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

/// The `tunnel wait` command for the feedback after `seq` in `dir`.
pub(crate) fn feedback_wait_command(dir: &Path, seq: u64) -> String {
    let d = dir.display().to_string();
    let d = shlex::try_quote(&d).map_or(d.clone(), |q| q.into_owned());
    format!("xcloom tunnel wait --artifacts-dir {d} --for feedback --since-seq {seq} --json")
}

/// Text for the agent's context, or `None` when nothing is unread. Pure.
pub(crate) fn render_context(unread: &[UnreadFeedback]) -> Option<String> {
    let total: usize = unread.iter().map(|u| u.events.len() + u.not_shown).sum();
    if total == 0 {
        return None;
    }
    let all_crashes = unread
        .iter()
        .all(|u| u.events.iter().all(|e| e.kind == ArtifactEventKind::Crash));
    let any_crashes = unread
        .iter()
        .any(|u| u.events.iter().any(|e| e.kind == ArtifactEventKind::Crash));
    let mut out = if all_crashes {
        format!("xcloom: new crash report(s) from the .dev app on the iPhone ({total}):")
    } else if any_crashes {
        format!(
            "xcloom: new feedback and crash report(s) from the .dev app on the iPhone ({total}):"
        )
    } else {
        format!(
            "xcloom: new feedback from the .dev app on the iPhone ({total}). The user circled these on the device:"
        )
    };
    for u in unread {
        for e in &u.events {
            out.push_str(&format!("\n#{} {}", e.seq, cut(&e.summary, MAX_NOTE_CHARS)));
            if let Some(note) = e.note.as_deref().filter(|n| !e.summary.contains(n.trim())) {
                out.push_str(&format!(" note: \"{}\"", cut(note, MAX_NOTE_CHARS)));
            }
            if e.kind == ArtifactEventKind::Crash {
                let report_path = e.txt_path.as_ref().unwrap_or(&e.artifact_path);
                out.push_str(&format!(
                    "\n   crash report: {}",
                    u.artifacts_dir.join(report_path).display()
                ));
            }
            let shots: Vec<&PathBuf> = if e.screenshot_paths.is_empty() {
                e.screenshot_path.iter().collect()
            } else {
                e.screenshot_paths.iter().collect()
            };
            for p in shots {
                out.push_str(&format!(
                    "\n   screenshot: {}",
                    u.artifacts_dir.join(p).display()
                ));
            }
        }
        if u.not_shown > 0 {
            out.push_str(&format!(
                "\n({} more queued for the next read)",
                u.not_shown
            ));
        }
        if let Some(last) = u.events.last() {
            if all_crashes {
                let d = u.artifacts_dir.display().to_string();
                let d = shlex::try_quote(&d).map_or(d.clone(), |q| q.into_owned());
                out.push_str(&format!(
                    "\nnext: inspect the crash report above; wait for more with: xcloom tunnel wait --artifacts-dir {d} --for crash --since-seq {} --json",
                    last.seq
                ));
            } else {
                out.push_str(&format!(
                    "\nnext: look at each screenshot and make the change; wait for more with: {}",
                    feedback_wait_command(&u.artifacts_dir, last.seq)
                ));
            }
        }
    }
    Some(out)
}

/// `device_feedback` for an MCP reply: the shown events and the wait command per directory.
pub(crate) fn summary_json(unread: &[UnreadFeedback]) -> Value {
    Value::Array(
        unread
            .iter()
            .map(|u| {
                json!({
                    "artifacts_dir": u.artifacts_dir,
                    "events": u.events,
                    "not_shown": u.not_shown,
                    "seen_through": u.seen_through,
                    "wait_command": u.events.last().map(|l| feedback_wait_command(&u.artifacts_dir, l.seq)),
                })
            })
            .collect(),
    )
}

#[cfg(test)]
#[path = "preview_live_feedback_inbox_tests.rs"]
mod tests;
