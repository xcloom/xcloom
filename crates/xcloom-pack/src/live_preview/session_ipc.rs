//! Files through which other processes see and drive a running `xcloom preview --live`.
//!
//! The session owns `<work_dir>/live-session/` while it runs (an exclusive `flock` on
//! `session.lock`):
//!
//! - `state.json`: the session's current view, replaced atomically on every change.
//! - `events.ndjson`: every [`LiveEvent`], one line each, appended. `xcloom hot wait` reads it
//!   from an offset and answers with [`super::events::first_outcome_after`].
//! - `apply.trigger`: written by `xcloom hot apply` ([`request_apply`]); the session consumes it
//!   ([`take_apply_request`]) and runs everything pending. Requests made before the session
//!   picks one up coalesce into the newest; a waiter matches on generations, not request ids.
//! - `chain/`: the patch chain ([`super::chain_store`]).

use super::events::LiveEvent;
use super::full_ota::OtaStateUpdate;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, DeviceState};
use xcloom_core::fs_safe::atomic_write_bytes;

pub const LIVE_SESSION_DIR: &str = "live-session";
pub const LIVE_SESSION_STATE_SCHEMA_VERSION: u32 = 1;

/// The files of one session directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSessionPaths {
    pub dir: PathBuf,
    pub state: PathBuf,
    pub events: PathBuf,
    pub apply_trigger: PathBuf,
    pub triggers_dir: PathBuf,
    pub lock: PathBuf,
    pub chain_dir: PathBuf,
}

impl LiveSessionPaths {
    /// The session directory of the direct-engine work dir that holds `hot-index.json`.
    pub fn for_work_dir(work_dir: &Path) -> Self {
        Self::in_dir(work_dir.join(LIVE_SESSION_DIR))
    }

    pub fn in_dir(dir: PathBuf) -> Self {
        Self {
            state: dir.join("state.json"),
            events: dir.join("events.ndjson"),
            apply_trigger: dir.join("apply.trigger"),
            triggers_dir: dir.join("triggers"),
            lock: dir.join("session.lock"),
            chain_dir: dir.join("chain"),
            dir,
        }
    }

    pub fn create(&self) -> Result<()> {
        create_private_dir(&self.dir)?;
        create_private_dir(&self.triggers_dir)?;
        create_private_dir(&self.chain_dir)
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    Ok(())
}

/// `state.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveSessionState {
    pub schema_version: u32,
    pub session_id: String,
    pub pid: u32,
    /// The build hot patches are compiled for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_uuid: Option<BaselineUuid>,
    /// The newest generation this session (or an earlier one on this work dir) used.
    pub latest_gen: u64,
    /// The highest generation that has reached a terminal outcome in this session (or earlier on
    /// this work dir). Defaults to `0` when omitted by older state files.
    #[serde(default)]
    pub settled_gen: u64,
    /// The last chain generation the device reported loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_device_state: Option<DeviceState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ota_state: Option<OtaStateUpdate>,
    pub manual_apply: bool,
    /// Byte offset in `events.ndjson` where the current session started, so `--after-gen` never
    /// reads stale events from an earlier session.
    #[serde(default)]
    pub session_start_offset: u64,
    /// Byte length of `events.ndjson` when this state was written, so a waiter can start reading
    /// right after it.
    pub events_offset: u64,
    pub updated_at_ms: u64,
    /// The last crash the device reported in this session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_crash: Option<LastCrash>,
}

/// A crash report the device sent, as `state.json` and the `device_crash` event show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCrash {
    pub crash_id: String,
    /// `crashed` or `foreground_termination`.
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_frame: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_frame_patch_gen: Option<u64>,
    pub applied_gen: u64,
    pub json_path: String,
    pub summary: String,
    /// Unix milliseconds when this host saved the report.
    pub at_ms: u64,
}

pub fn write_state(paths: &LiveSessionPaths, state: &LiveSessionState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state).context("serializing live session state")?;
    atomic_write_bytes(&paths.state, &bytes)
}

pub fn read_state(paths: &LiveSessionPaths) -> Result<LiveSessionState> {
    let raw =
        fs::read(&paths.state).with_context(|| format!("reading {}", paths.state.display()))?;
    let state: LiveSessionState = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing {}", paths.state.display()))?;
    if state.schema_version != LIVE_SESSION_STATE_SCHEMA_VERSION {
        bail!(
            "{} has schema_version {}; this build reads {}",
            paths.state.display(),
            state.schema_version,
            LIVE_SESSION_STATE_SCHEMA_VERSION
        );
    }
    Ok(state)
}

/// The append-only `events.ndjson` of a running session.
#[derive(Debug)]
pub struct EventLog {
    file: File,
    len: u64,
}

impl EventLog {
    pub fn open(paths: &LiveSessionPaths) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&paths.events)
            .with_context(|| format!("opening {}", paths.events.display()))?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }

    /// Append `event` as one line, in a single write, so readers never see half of it.
    pub fn append(&mut self, event: &LiveEvent) -> Result<()> {
        let mut line = event.to_line()?;
        line.push('\n');
        self.file
            .write_all(line.as_bytes())
            .context("appending to events.ndjson")?;
        self.len += line.len() as u64;
        Ok(())
    }

    /// Bytes written so far.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Complete lines of `events.ndjson` from byte `offset`, and the offset after the last complete
/// line. A line still being written is left for the next call; a line from another schema
/// version fails the read.
pub fn read_events_from(path: &Path, offset: u64) -> Result<(Vec<LiveEvent>, u64)> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), offset)),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let complete = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let mut events = Vec::new();
    for line in buf[..complete].split(|&b| b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let text = std::str::from_utf8(line).context("events.ndjson is not UTF-8")?;
        events.push(LiveEvent::parse_line(text)?);
    }
    Ok((events, offset + complete as u64))
}

/// One `xcloom hot apply` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRequestFile {
    pub request_id: String,
    pub requested_at_ms: u64,
}

fn sanitize_request_id(id: &str) -> String {
    let clean: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    if clean.is_empty() {
        "req".to_string()
    } else {
        clean
    }
}

/// Ask the session in `paths` to apply everything pending now.
///
/// Writes a per-request trigger file under `triggers/` so concurrent `xcloom hot apply --wait`
/// callers never clobber one another's `request_id`.
pub fn request_apply(paths: &LiveSessionPaths, req: &ApplyRequestFile) -> Result<()> {
    create_private_dir(&paths.triggers_dir)?;
    let bytes = serde_json::to_vec(req).context("serializing apply request")?;
    let file_name = format!(
        "{:020}-{}.json",
        req.requested_at_ms,
        sanitize_request_id(&req.request_id)
    );
    atomic_write_bytes(&paths.triggers_dir.join(file_name), &bytes)
}

/// Take all pending apply requests in chronological filename order (draining both per-request
/// files under `triggers/` and any legacy `apply.trigger`). Malformed trigger files are removed
/// immediately so they never wedge later valid requests.
pub fn take_apply_requests(paths: &LiveSessionPaths) -> Result<Vec<ApplyRequestFile>> {
    let mut out = Vec::new();
    let mut parse_err: Option<anyhow::Error> = None;

    if let Ok(entries) = fs::read_dir(&paths.triggers_dir) {
        let mut names: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        names.sort();
        for path in names {
            let taken = path.with_extension(format!("taken-{}", std::process::id()));
            match fs::rename(&path, &taken) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).context("taking queued apply trigger"),
            }
            let raw = fs::read(&taken);
            let _ = fs::remove_file(&taken);
            match raw
                .context("reading queued apply trigger")
                .and_then(|b| serde_json::from_slice(&b).context("parsing queued apply trigger"))
            {
                Ok(req) => out.push(req),
                Err(err) => {
                    if parse_err.is_none() {
                        parse_err = Some(err);
                    }
                }
            }
        }
    }

    // Legacy single-file `apply.trigger` fallback.
    let taken_legacy = paths
        .dir
        .join(format!("apply.trigger.taken-{}", std::process::id()));
    match fs::rename(&paths.apply_trigger, &taken_legacy) {
        Ok(()) => {
            let raw = fs::read(&taken_legacy);
            let _ = fs::remove_file(&taken_legacy);
            match raw
                .context("reading the taken apply request")
                .and_then(|b| serde_json::from_slice(&b).context("parsing apply.trigger"))
            {
                Ok(req) => out.push(req),
                Err(err) => {
                    if parse_err.is_none() {
                        parse_err = Some(err);
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("taking apply.trigger"),
    }

    if out.is_empty()
        && let Some(err) = parse_err
    {
        return Err(err);
    }
    Ok(out)
}

/// Take the oldest pending apply request, if any.
pub fn take_apply_request(paths: &LiveSessionPaths) -> Result<Option<ApplyRequestFile>> {
    if let Ok(entries) = fs::read_dir(&paths.triggers_dir) {
        let mut names: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        names.sort();
        if let Some(first) = names.into_iter().next() {
            let taken = first.with_extension(format!("taken-{}", std::process::id()));
            match fs::rename(&first, &taken) {
                Ok(()) => {
                    let raw = fs::read(&taken);
                    let _ = fs::remove_file(&taken);
                    let req = serde_json::from_slice(&raw.context("reading queued apply trigger")?)
                        .context("parsing queued apply trigger")?;
                    return Ok(Some(req));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("taking queued apply trigger"),
            }
        }
    }
    let taken = paths
        .dir
        .join(format!("apply.trigger.taken-{}", std::process::id()));
    match fs::rename(&paths.apply_trigger, &taken) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("taking apply.trigger"),
    }
    let raw = fs::read(&taken);
    let _ = fs::remove_file(&taken);
    let req = serde_json::from_slice(&raw.context("reading the taken apply request")?)
        .context("parsing apply.trigger")?;
    Ok(Some(req))
}

/// Another live session holds the session directory.
#[derive(Debug)]
pub struct SessionBusy {
    pub dir: PathBuf,
    pub holder_pid: String,
}

impl std::fmt::Display for SessionBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "another `xcloom preview --live` session (pid {}) is running for this project ({}); stop it first",
            self.holder_pid,
            self.dir.display()
        )
    }
}

impl std::error::Error for SessionBusy {}

/// Exclusive ownership of a session directory for the life of the session.
#[derive(Debug)]
pub struct SessionLock {
    _file: File,
}

impl SessionLock {
    /// Fails at once when another live session holds the directory.
    pub fn acquire(paths: &LiveSessionPaths) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&paths.lock)
            .with_context(|| format!("opening {}", paths.lock.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                // SAFETY: `flock` on a descriptor this function owns; no memory is passed.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                let mut holder = String::new();
                let _ = file.read_to_string(&mut holder);
                return Err(anyhow::Error::new(SessionBusy {
                    dir: paths.dir.clone(),
                    holder_pid: holder.trim().to_string(),
                }));
            }
        }
        file.set_len(0)?;
        write!(file, "{}", std::process::id())?;
        Ok(Self { _file: file })
    }
}

/// Non-blocking liveness probe: returns `true` iff a live `xcloom preview --live` process
/// currently holds the exclusive `flock` on `paths.lock`.
pub fn is_session_running(paths: &LiveSessionPaths) -> bool {
    if !paths.lock.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let Ok(file) = OpenOptions::new().read(true).write(true).open(&paths.lock) else {
            return false;
        };
        loop {
            // SAFETY: `flock` on an open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                // We acquired the lock, so no live session holds it; drop releases it immediately.
                return false;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return err.kind() == std::io::ErrorKind::WouldBlock;
        }
    }
    #[cfg(not(unix))]
    {
        paths.state.is_file()
    }
}

#[cfg(test)]
#[path = "session_ipc_tests.rs"]
mod tests;
