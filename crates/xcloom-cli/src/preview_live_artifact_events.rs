//! `events.jsonl`: an append-only index of the device artifacts persisted in one artifacts
//! directory, so `xcloom tunnel wait --for pin|trace|crash|feedback` can wait for the next one
//! without touching the relay or the E2EE session.
//!
//! - One JSON line per persisted `voice_pin` or `voice_pin_batch` (`kind: "pin"`; a batch's line
//!   carries `item_count`), `repro_blackbox_xclr` (`kind: "trace"`) or `crash_report`
//!   (`kind: "crash"`), appended by [`append_artifact_event`] only after the artifact files are
//!   on disk. Lines hold paths, ids, the source tag, the note text and a summary; never key
//!   material, room tokens or pair secrets.
//! - `seq` is the line's position in this log (1, 2, ...), assigned under an exclusive `flock`
//!   on the log, so it grows even when several rooms or host tools write the same directory.
//!   `tunnel_seq` is the relay sequence the payload arrived with.
//! - The same artifact delivered twice (relay retry, shared inbox replay) is indexed once.
//! - Readers ([`parse_artifact_event_log`]) skip a last line that has no newline yet (a write in
//!   progress) and any line that does not parse.

use super::ReceivedDeviceArtifactEvent;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// File name of the index inside an artifacts directory.
pub(crate) const ARTIFACT_EVENTS_FILE: &str = "events.jsonl";
/// Longest note text copied into a line; the artifact's JSON file keeps the full text.
const MAX_NOTE_CHARS: usize = 2_000;

/// Kind of a persisted device artifact as `tunnel wait` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ArtifactEventKind {
    /// Circle & Pin (`voice_pin`, or several sent together as `voice_pin_batch`).
    Pin,
    /// Capture 15s Trace (`repro_blackbox_xclr`).
    Trace,
    /// An earlier process of the `.dev` app crashed (`crash_report`).
    Crash,
}

/// One line of `events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ArtifactEventLine {
    pub(crate) seq: u64,
    pub(crate) kind: ArtifactEventKind,
    pub(crate) artifact_kind: String,
    pub(crate) tunnel_seq: u64,
    pub(crate) id: String,
    /// `voice-pins/<id>.json` or `repro-capsules/<id>.xclr`.
    pub(crate) artifact_path: PathBuf,
    /// Comments in a `voice_pin_batch`; absent for a single pin and a trace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) item_count: Option<usize>,
    /// The page with the circles drawn on it: a pin's, or a batch's first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) screenshot_path: Option<PathBuf>,
    /// Every screenshot of a batch, one per page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) screenshot_paths: Vec<PathBuf>,
    /// What the best element under the circle says (`New Orders`), when it says anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hit_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) voice_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) meta_path: Option<PathBuf>,
    /// A crash's short text summary (`crashes/<id>.txt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) txt_path: Option<PathBuf>,
    /// Path of the session key that opens a host-sealed trace capsule (the path, not the key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_file: Option<PathBuf>,
    /// `File.swift:42`, from the matched source location or the `xcloom.src:` element id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) view_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
    pub(crate) summary: String,
    pub(crate) persisted_at_ms: u64,
}

/// `File.swift:42` for a pin: the matched source file and line, else the file and line of an
/// `xcloom.src:<file>:<line>:<view>` element id.
pub(crate) fn pin_source_tag(
    matched_file: Option<&str>,
    matched_line: Option<u32>,
    hit_element_id: &str,
) -> Option<String> {
    if let (Some(file), Some(line)) = (matched_file.filter(|f| !f.trim().is_empty()), matched_line)
    {
        return Some(format!("{}:{line}", file.trim()));
    }
    let rest = hit_element_id.trim().strip_prefix("xcloom.src:")?;
    let mut parts = rest.splitn(3, ':');
    let file = parts.next().filter(|f| !f.is_empty())?;
    let line: u32 = parts.next()?.parse().ok()?;
    Some(format!("{file}:{line}"))
}

fn count_of(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The index line for a persisted artifact, before `seq` and the timestamp are assigned.
pub(crate) fn artifact_event_line(ev: &ReceivedDeviceArtifactEvent) -> ArtifactEventLine {
    match ev {
        ReceivedDeviceArtifactEvent::VoicePin {
            seq,
            pin_id,
            json_path,
            audio_path,
            transcript,
            hit_element_id,
            matched_source_file,
            matched_source_line,
            matched_view_type,
            screenshot_path,
            hit_label,
            ..
        } => {
            let source_tag = pin_source_tag(
                matched_source_file.as_deref(),
                *matched_source_line,
                hit_element_id,
            );
            let note = Some(transcript.trim())
                .filter(|t| !t.is_empty())
                .map(|t| t.chars().take(MAX_NOTE_CHARS).collect::<String>());
            // Where: the source line, else what the element says.
            let place = source_tag
                .as_ref()
                .map(|tag| format!(" at {tag}"))
                .or_else(|| hit_label.as_ref().map(|l| format!(" on \"{l}\"")))
                .unwrap_or_default();
            let summary = match (&note, audio_path) {
                (Some(n), _) => format!("pin{place}: {n}"),
                (None, Some(_)) => format!("pin{place} with a voice note"),
                (None, None) => format!("pin{place}"),
            };
            ArtifactEventLine {
                seq: 0,
                kind: ArtifactEventKind::Pin,
                artifact_kind: "voice_pin".to_string(),
                tunnel_seq: *seq,
                id: pin_id.clone(),
                artifact_path: json_path.clone(),
                item_count: None,
                screenshot_path: screenshot_path.clone(),
                screenshot_paths: Vec::new(),
                hit_label: hit_label.clone(),
                voice_path: audio_path.clone(),
                meta_path: None,
                txt_path: None,
                key_file: None,
                source_tag,
                view_type: matched_view_type.clone(),
                note,
                summary: summary.chars().take(MAX_NOTE_CHARS).collect(),
                persisted_at_ms: 0,
            }
        }
        ReceivedDeviceArtifactEvent::VoicePinBatch {
            seq,
            batch_id,
            json_path,
            count,
            audio_paths,
            source_tag,
            view_type,
            first_note,
            screenshot_paths,
            hit_label,
            ..
        } => {
            let note = first_note
                .as_deref()
                .map(|t| t.chars().take(MAX_NOTE_CHARS).collect::<String>());
            let mut summary = format!("pin batch ({}", count_of(*count, "comment", "comments"));
            if !audio_paths.is_empty() {
                summary += &format!(
                    ", {}",
                    count_of(audio_paths.len(), "voice note", "voice notes")
                );
            }
            summary.push(')');
            if let Some(tag) = source_tag {
                summary += &format!(", first at {tag}");
            } else if let Some(label) = hit_label {
                summary += &format!(", first on \"{label}\"");
            }
            if let Some(n) = &note {
                summary += &format!(": {n}");
            }
            ArtifactEventLine {
                seq: 0,
                kind: ArtifactEventKind::Pin,
                artifact_kind: "voice_pin_batch".to_string(),
                tunnel_seq: *seq,
                id: batch_id.clone(),
                artifact_path: json_path.clone(),
                item_count: Some(*count),
                screenshot_path: screenshot_paths.first().cloned(),
                screenshot_paths: screenshot_paths.clone(),
                hit_label: hit_label.clone(),
                // The memos are listed per comment in the batch file.
                voice_path: None,
                meta_path: None,
                txt_path: None,
                key_file: None,
                source_tag: source_tag.clone(),
                view_type: view_type.clone(),
                note,
                summary: summary.chars().take(MAX_NOTE_CHARS).collect(),
                persisted_at_ms: 0,
            }
        }
        ReceivedDeviceArtifactEvent::ReproBlackboxXclr {
            seq,
            capsule_id,
            capsule_path,
            meta_path,
            key_file,
            branch_id,
            breadcrumb_count,
            network_exchange_count,
            redacted_count,
            ..
        } => ArtifactEventLine {
            seq: 0,
            kind: ArtifactEventKind::Trace,
            artifact_kind: "repro_blackbox_xclr".to_string(),
            tunnel_seq: *seq,
            id: capsule_id.clone(),
            artifact_path: capsule_path.clone(),
            item_count: None,
            screenshot_path: None,
            screenshot_paths: Vec::new(),
            hit_label: None,
            voice_path: None,
            meta_path: Some(meta_path.clone()),
            txt_path: None,
            key_file: key_file.clone(),
            source_tag: None,
            view_type: None,
            note: None,
            summary: format!(
                "trace on {branch_id}: {}, {}, {}",
                count_of(*breadcrumb_count, "UI step", "UI steps"),
                count_of(
                    *network_exchange_count,
                    "network exchange",
                    "network exchanges"
                ),
                count_of(*redacted_count, "value redacted", "values redacted"),
            ),
            persisted_at_ms: 0,
        },
        ReceivedDeviceArtifactEvent::Crash {
            seq,
            crash_id,
            json_path,
            txt_path,
            summary,
            ..
        } => ArtifactEventLine {
            seq: 0,
            kind: ArtifactEventKind::Crash,
            artifact_kind: "crash_report".to_string(),
            tunnel_seq: *seq,
            id: crash_id.clone(),
            artifact_path: json_path.clone(),
            item_count: None,
            screenshot_path: None,
            screenshot_paths: Vec::new(),
            hit_label: None,
            voice_path: None,
            meta_path: None,
            txt_path: Some(txt_path.clone()),
            key_file: None,
            source_tag: None,
            view_type: None,
            note: None,
            summary: summary.chars().take(MAX_NOTE_CHARS).collect(),
            persisted_at_ms: 0,
        },
    }
}

/// Complete, parseable lines of `raw`. A last line without `\n` is a write in progress and is
/// skipped, as is any line that does not parse.
pub(crate) fn parse_artifact_event_log(raw: &[u8]) -> Vec<ArtifactEventLine> {
    let complete = match raw.iter().rposition(|&b| b == b'\n') {
        Some(end) => &raw[..=end],
        None => return Vec::new(),
    };
    complete
        .split(|&b| b == b'\n')
        .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
        .filter_map(|l| serde_json::from_slice::<ArtifactEventLine>(l).ok())
        .collect()
}

/// Largest `seq` in `events` (0 when empty): the baseline a wait without `--since-seq` starts
/// from, so it never returns an event persisted before it started.
pub(crate) fn artifact_event_baseline(events: &[ArtifactEventLine]) -> u64 {
    events.iter().map(|e| e.seq).max().unwrap_or(0)
}

/// The first event (lowest `seq`) after `since_seq` whose kind is in `wanted`.
pub(crate) fn match_next_artifact_event<'a>(
    events: &'a [ArtifactEventLine],
    wanted: &[ArtifactEventKind],
    since_seq: u64,
) -> Option<&'a ArtifactEventLine> {
    events
        .iter()
        .filter(|e| e.seq > since_seq && wanted.contains(&e.kind))
        .min_by_key(|e| e.seq)
}

/// Read `<artifacts_dir>/events.jsonl` (missing file = no events).
pub(crate) fn read_artifact_events(artifacts_dir: &Path) -> Result<Vec<ArtifactEventLine>> {
    let path = artifacts_dir.join(ARTIFACT_EVENTS_FILE);
    match fs::read(&path) {
        Ok(raw) => Ok(parse_artifact_event_log(&raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn open_event_log(path: &Path) -> Result<fs::File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        bail!("refusing non-regular artifact event log {}", path.display());
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .with_context(|| format!("opening {}", path.display()))
}

/// An exclusive `flock` on a lock file, held until dropped. Threads of one process that each
/// call [`lock_exclusive`] wait for each other too (each opens its own descriptor).
pub(crate) struct ExclusiveLock {
    // Dropped first: unlock, then close.
    _guard: LogLock,
    _file: fs::File,
}

/// Lock `path` (created `0600` when missing, never through a symlink), waiting for the holder.
pub(crate) fn lock_exclusive(path: &Path) -> Result<ExclusiveLock> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("opening lock file {}", path.display()))?;
    let guard = LogLock::acquire(&file, path)?;
    Ok(ExclusiveLock {
        _guard: guard,
        _file: file,
    })
}

/// Exclusive `flock` on the log, released on drop (the descriptor outlives the guard).
struct LogLock {
    #[cfg(unix)]
    fd: std::os::fd::RawFd,
}

impl LogLock {
    /// Lock `file`, the open lock file at `path` (named in the error).
    fn acquire(file: &fs::File, path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd = file.as_raw_fd();
            // SAFETY: `fd` is an open descriptor owned by `file`, which the caller keeps open
            // for the life of the guard.
            if unsafe { libc::flock(fd, libc::LOCK_EX) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("locking {}", path.display()));
            }
            Ok(Self { fd })
        }
        #[cfg(not(unix))]
        {
            let _ = (file, path);
            Ok(Self {})
        }
    }
}

impl Drop for LogLock {
    fn drop(&mut self) {
        // SAFETY: unlocks the descriptor locked in `acquire`; its file is still open.
        #[cfg(unix)]
        unsafe {
            libc::flock(self.fd, libc::LOCK_UN);
        }
    }
}

/// Append the index line for a persisted artifact to `<artifacts_dir>/events.jsonl` and return
/// its `seq` (the existing one when this artifact was indexed before). Call only after the
/// artifact files are written.
pub(crate) fn append_artifact_event(
    artifacts_dir: &Path,
    ev: &ReceivedDeviceArtifactEvent,
) -> Result<u64> {
    let path = artifacts_dir.join(ARTIFACT_EVENTS_FILE);
    let mut file = open_event_log(&path)?;
    let _lock = LogLock::acquire(&file, &path)?;
    let mut raw = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut raw)
        .with_context(|| format!("reading {}", path.display()))?;
    let existing = parse_artifact_event_log(&raw);
    let mut line = artifact_event_line(ev);
    if let Some(dup) = existing
        .iter()
        .find(|e| e.kind == line.kind && e.id == line.id && e.tunnel_seq == line.tunnel_seq)
    {
        return Ok(dup.seq);
    }
    line.seq = artifact_event_baseline(&existing) + 1;
    line.persisted_at_ms = now_unix_ms();
    let mut out = Vec::new();
    if raw.last().is_some_and(|&b| b != b'\n') {
        // End a torn line left by an interrupted writer so it cannot swallow this one.
        out.push(b'\n');
    }
    serde_json::to_writer(&mut out, &line)?;
    out.push(b'\n');
    // One write on an `O_APPEND` descriptor, under the lock. A reader that sees only part of it
    // finds no newline at the end and skips the partial line.
    file.write_all(&out)
        .with_context(|| format!("appending to {}", path.display()))?;
    file.sync_data()
        .with_context(|| format!("syncing {}", path.display()))?;
    Ok(line.seq)
}

#[cfg(test)]
#[path = "preview_live_artifact_events_tests.rs"]
mod tests;
