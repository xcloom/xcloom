//! `events.jsonl`: canonical schema, bounded reader, and exclusively-locked append writer for
//! persisted device artifacts (`pin`, `trace`, `crash`).
//!
//! Single canonical owner shared between `xcloom-sim::tunnel_room::wait` (which polls
//! `events.jsonl` without touching the relay or E2EE session) and `xcloom-cli` (which builds and
//! appends newly ingested artifact records).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use xcloom_core::fs_safe::{read_bounded_regular_bytes, sync_data_to_disk, BoundedReadError};

/// File name of the index inside an artifacts directory.
pub const ARTIFACT_EVENTS_FILE: &str = "events.jsonl";
/// Maximum size read from `<artifacts_dir>/events.jsonl` (16 MiB).
pub const MAX_ARTIFACT_EVENTS_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Attempts for bounded regular reads if a concurrent writer appends during the read.
const MAX_CHANGED_READ_ATTEMPTS: usize = 3;

/// Kind of a persisted device artifact as `tunnel wait` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactEventKind {
    /// Circle & Pin (`voice_pin`, or several sent together as `voice_pin_batch`).
    Pin,
    /// Capture 15s Trace (`repro_blackbox_xclr`).
    Trace,
    /// An earlier process of the `.dev` app crashed (`crash_report`).
    Crash,
}

/// One line of `events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEventLine {
    pub seq: u64,
    pub kind: ArtifactEventKind,
    pub artifact_kind: String,
    pub tunnel_seq: u64,
    pub id: String,
    /// `voice-pins/<id>.json` or `repro-capsules/<id>.xclr`.
    pub artifact_path: PathBuf,
    /// Comments in a `voice_pin_batch`; absent for a single pin and a trace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_count: Option<usize>,
    /// The page with the circles drawn on it: a pin's, or a batch's first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_path: Option<PathBuf>,
    /// Every screenshot of a batch, one per page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screenshot_paths: Vec<PathBuf>,
    /// What the best element under the circle says (`New Orders`), when it says anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_path: Option<PathBuf>,
    /// A crash's short text summary (`crashes/<id>.txt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txt_path: Option<PathBuf>,
    /// Path of the session key that opens a host-sealed trace capsule (the path, not the key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// `File.swift:42`, from the matched source location or the `xcloom.src:` element id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub summary: String,
    pub persisted_at_ms: u64,
}

/// `File.swift:42` for a pin: the matched source file and line, else the file and line of an
/// `xcloom.src:<file>:<line>:<view>` element id.
pub fn pin_source_tag(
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

/// Complete, parseable lines of `raw`. A last line without `\n` is a write in progress and is
/// skipped, as is any line that does not parse.
pub fn parse_artifact_event_log(raw: &[u8]) -> Vec<ArtifactEventLine> {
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
pub fn artifact_event_baseline(events: &[ArtifactEventLine]) -> u64 {
    events.iter().map(|e| e.seq).max().unwrap_or(0)
}

/// The first event (lowest `seq`) after `since_seq` whose kind is in `wanted`.
pub fn match_next_artifact_event<'a>(
    events: &'a [ArtifactEventLine],
    wanted: &[ArtifactEventKind],
    since_seq: u64,
) -> Option<&'a ArtifactEventLine> {
    events
        .iter()
        .filter(|e| e.seq > since_seq && wanted.contains(&e.kind))
        .min_by_key(|e| e.seq)
}

/// Read `<artifacts_dir>/events.jsonl` using a bounded non-symlink regular-file read
/// (missing file = no events). Retries briefly if a concurrent append changes size mid-read.
pub fn read_artifact_events(artifacts_dir: &Path) -> Result<Vec<ArtifactEventLine>> {
    let path = artifacts_dir.join(ARTIFACT_EVENTS_FILE);
    for attempt in 0..MAX_CHANGED_READ_ATTEMPTS {
        match read_bounded_regular_bytes(&path, MAX_ARTIFACT_EVENTS_FILE_BYTES, None) {
            Ok(raw) => return Ok(parse_artifact_event_log(&raw)),
            Err(BoundedReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Vec::new())
            }
            Err(BoundedReadError::ChangedDuringRead) if attempt + 1 < MAX_CHANGED_READ_ATTEMPTS => {
                continue;
            }
            Err(err) => return Err(err.into_anyhow("artifact event log", &path, None, None)),
        }
    }
    unreachable!("loop always returns on the final attempt")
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

/// An exclusive file lock (`std::fs::File::lock`), explicitly unlocked on drop. Threads of one
/// process that each call [`lock_exclusive`] wait for each other too (each opens its own
/// descriptor).
pub struct ExclusiveLock {
    lock: xcloom_core::fs_safe::LockedFile,
}

impl ExclusiveLock {
    fn acquire_open(file: fs::File, path: &Path) -> Result<Self> {
        let lock = xcloom_core::fs_safe::LockedFile::lock_exclusive(file)
            .with_context(|| format!("locking {}", path.display()))?;
        Ok(Self { lock })
    }

    fn file_mut(&mut self) -> &mut fs::File {
        self.lock.file_mut()
    }
}

/// Lock `path` (created `0600` when missing, never through a symlink), waiting for the holder.
pub fn lock_exclusive(path: &Path) -> Result<ExclusiveLock> {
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
    ExclusiveLock::acquire_open(file, path)
}

/// Append one [`ArtifactEventLine`] to `<artifacts_dir>/events.jsonl` under an exclusive `flock`,
/// deduplicating by `(kind, id, tunnel_seq)` and assigning monotonic `seq` and `persisted_at_ms`.
/// Call only after the artifact's files are persisted on disk.
pub fn append_artifact_event_line(
    artifacts_dir: &Path,
    mut line: ArtifactEventLine,
) -> Result<u64> {
    let path = artifacts_dir.join(ARTIFACT_EVENTS_FILE);
    let mut lock = ExclusiveLock::acquire_open(open_event_log(&path)?, &path)?;
    let file = lock.file_mut();
    let mut raw = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut raw)
        .with_context(|| format!("reading {}", path.display()))?;
    let existing = parse_artifact_event_log(&raw);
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
    sync_data_to_disk(file).with_context(|| format!("syncing {}", path.display()))?;
    Ok(line.seq)
}
