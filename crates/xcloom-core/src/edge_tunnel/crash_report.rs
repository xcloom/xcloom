//! Wire type of the `crash_report` payload a `.dev` app sends after a process of it ended
//! abnormally (a signal, an uncaught exception, or a foreground process that never reached a
//! clean exit).
//!
//! The device only records facts: the crash record its signal handler wrote, the flight-recorder
//! ring, and what it knew about the previous and the current process. Whether a foreground
//! process that vanished was killed for memory, for a hang, or was an install, a reboot or a
//! deliberate kill is decided on the host from those facts; which hot patch a frame belongs to
//! is decided on the host from the image UUIDs. A `crash_report` is sent through the persistent
//! end-to-end encrypted outbox and identified by `crash_id`, so a resend is idempotent.
//!
//! Pure types and validation only; no I/O.

use super::patch_chain::BaselineUuid;
use serde::{Deserialize, Serialize};
use std::fmt;

/// The only [`CrashReport::schema_version`] this host understands.
pub const CRASH_REPORT_SCHEMA_VERSION: u32 = 1;
/// `kind` of the device-to-host payload.
pub const CRASH_REPORT_KIND: &str = "crash_report";
/// Largest serialized report accepted (192 KiB: a 64 KiB ring as JSON plus frames and images).
pub const MAX_CRASH_REPORT_BYTES: usize = 192 * 1024;
/// Frames of the crashing thread.
pub const MAX_FRAMES: usize = 128;
/// Images listed: the main executable, the XCLoom kernel, every hot patch, and the images that
/// hold a frame.
pub const MAX_IMAGES: usize = 256;
pub const MAX_RING_RECORDS: usize = 1024;
pub const MAX_RING_TEXT_BYTES: usize = 512;
pub const MAX_CRASH_INFO_MESSAGES: usize = 16;
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024;
pub const MAX_STDIO_TAIL_BYTES: usize = 8 * 1024;
const MAX_ID_BYTES: usize = 64;
const MAX_FIELD_BYTES: usize = 1024;

/// Why a crash report was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashReportError(String);

impl fmt::Display for CrashReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CrashReportError {}

fn err(msg: impl Into<String>) -> CrashReportError {
    CrashReportError(msg.into())
}

/// `<process_epoch>-<seq>`: the epoch of the process that crashed and a counter within it. A
/// signal handler cannot make a UUID, and the two halves of an uncaught exception (the
/// exception handler, then `SIGABRT`) share one id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CrashId(String);

impl CrashId {
    pub fn parse(raw: &str) -> Result<Self, CrashReportError> {
        let (epoch, seq) = raw.rsplit_once('-').ok_or_else(|| {
            err(format!(
                "crash_id must be <process_epoch>-<seq> (got '{raw}')"
            ))
        })?;
        let epoch_ok = !epoch.is_empty()
            && epoch.len() <= MAX_ID_BYTES
            && epoch
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let seq_ok = !seq.is_empty() && seq.len() <= 20 && seq.bytes().all(|b| b.is_ascii_digit());
        if !epoch_ok || !seq_ok {
            return Err(err(format!(
                "crash_id must be <process_epoch>-<seq> (got '{raw}')"
            )));
        }
        Ok(Self(raw.to_string()))
    }

    /// The `process_epoch` half.
    pub fn process_epoch(&self) -> &str {
        self.0.rsplit_once('-').map_or("", |(e, _)| e)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CrashId {
    type Error = CrashReportError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<CrashId> for String {
    fn from(id: CrashId) -> Self {
        id.0
    }
}

impl fmt::Display for CrashId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who produced the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashSource {
    /// The in-app recorder (signal handler, exception handler, session sentinel).
    #[default]
    Recorder,
    /// A `MXCrashDiagnostic` MetricKit delivered; corroborates or replaces a recorder report.
    Metrickit,
}

/// How the crashed process ended, as recorded at the time. Absent when nothing was recorded:
/// the process vanished (a `SIGKILL` from the system, a user, or an installer), and the host
/// decides from [`SessionFacts`] whether that counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Termination {
    Signal {
        signal: i32,
        code: i32,
        /// `si_addr` (the faulting address for `SIGSEGV`/`SIGBUS`).
        addr: u64,
    },
    /// An uncaught Objective-C exception; `signal` is the `SIGABRT` that followed, when the
    /// signal handler got to record it.
    Exception {
        name: String,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
    },
    /// What MetricKit reported (only with [`CrashSource::Metrickit`]).
    Metrickit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exception_type: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exception_code: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        termination_reason: Option<String>,
    },
}

/// arm64 registers of the crashing thread (PAC bits stripped).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registers {
    pub pc: u64,
    pub lr: u64,
    pub fp: u64,
    pub sp: u64,
}

/// One loaded Mach-O image. The host names it by UUID (a hot patch, the app, a system
/// library), so the device sends no paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRecord {
    pub uuid: BaselineUuid,
    pub load_addr: u64,
    pub vm_size: u64,
}

impl ImageRecord {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.load_addr && addr - self.load_addr < self.vm_size
    }
}

/// Where a flight-recorder line came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingSource {
    /// The hot-reload kernel (launch, patch applied, foreground, memory warning).
    Kernel,
    /// The optional overlay (taps, navigation).
    Breadcrumb,
    /// Captured stdout or stderr (only with the opt-in stdio tee).
    Stdio,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingRecord {
    /// Unix milliseconds.
    pub t_ms: u64,
    pub tid: u64,
    pub src: RingSource,
    pub text: String,
}

/// The flight-recorder ring of the crashed process, up to the record the crash was written at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightRing {
    /// Slot index the ring had reached when the crash record was written.
    pub head: u64,
    /// Records lost: overwritten before the crash, torn, or dropped by a full stdio tee.
    #[serde(default)]
    pub dropped: u64,
    pub records: Vec<RingRecord>,
}

/// Where a process stood in its life the last time it recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    /// Started, not active yet.
    Launching,
    Active,
    /// Resigned active (app switcher, control center, a call) without going to the background.
    Inactive,
    Background,
    /// `willTerminate` or `exit()` ran.
    Terminating,
}

/// What a process recorded about itself in its session sentinel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFacts {
    pub process_epoch: String,
    pub lifecycle: Lifecycle,
    /// `exit()` / `willTerminate` ran.
    pub clean_exit: bool,
    /// The process was being traced (Xcode, LLDB) at its last sentinel write.
    pub debugger_attached: bool,
    /// Launched without ever coming to the foreground (silent push, background task).
    #[serde(default)]
    pub launched_in_background: bool,
    pub baseline_uuid: BaselineUuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_build_id: Option<String>,
    /// The bundle's container directory; every install gets a new one.
    pub bundle_container: String,
    pub os_version: String,
    /// `kern.boottime` in seconds; a reboot changes it.
    pub boottime_sec: u64,
    /// Unix milliseconds.
    pub launched_at_ms: u64,
    /// Last tick of the main thread (unix ms), while active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_main_heartbeat_ms: Option<u64>,
    /// Last tick of a background thread (unix ms), while active: a main heartbeat well behind
    /// it means the main thread stopped while the process still ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_alive_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phys_footprint_bytes: Option<u64>,
    /// `os_proc_available_memory()` at the last sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_memory_bytes: Option<u64>,
    pub applied_gen: u64,
}

/// A `crash_report` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashReport {
    pub schema_version: u32,
    pub crash_id: CrashId,
    #[serde(default)]
    pub source: CrashSource,
    pub install_id: String,
    /// The crashed process (also the epoch half of `crash_id`).
    pub previous_session: SessionFacts,
    /// The process sending the report.
    pub current_session: SessionFacts,
    /// Whether the crashed process was replaying its hot-patch chain at launch.
    pub replay_in_progress: bool,
    pub consecutive_launch_crashes: u32,
    /// The kernel dropped the hot-patch chain at this launch (three launch crashes in a row).
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination: Option<Termination>,
    /// Strings from the `__DATA,__crash_info` sections (Swift `fatalError`, libc++abi).
    #[serde(default)]
    pub crash_info_messages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registers: Option<Registers>,
    /// Return addresses of the crashing thread, innermost first.
    #[serde(default)]
    pub frames: Vec<u64>,
    #[serde(default)]
    pub images: Vec<ImageRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring: Option<FlightRing>,
    /// Unflushed stdio buffer and tee tail at the crash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdio_tail: Option<String>,
    /// The handler died while writing (the record was still `WRITING` at the next launch), or
    /// limits cut something.
    #[serde(default)]
    pub truncated: bool,
}

fn check_len(name: &str, v: &str, max: usize) -> Result<(), CrashReportError> {
    if v.len() > max {
        return Err(err(format!("{name} is {} bytes (limit {max})", v.len())));
    }
    Ok(())
}

fn check_id(name: &str, v: &str) -> Result<(), CrashReportError> {
    if v.trim().is_empty() {
        return Err(err(format!("{name} is empty")));
    }
    check_len(name, v, MAX_ID_BYTES)
}

impl SessionFacts {
    fn validate(&self, which: &str) -> Result<(), CrashReportError> {
        check_id(&format!("{which}.process_epoch"), &self.process_epoch)?;
        check_len(
            &format!("{which}.bundle_container"),
            &self.bundle_container,
            MAX_FIELD_BYTES,
        )?;
        check_len(
            &format!("{which}.os_version"),
            &self.os_version,
            MAX_ID_BYTES,
        )?;
        if let Some(b) = &self.bundle_build_id {
            check_len(&format!("{which}.bundle_build_id"), b, MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

impl CrashReport {
    /// Parse and validate a decrypted payload. Fails closed on another schema version, a
    /// payload over [`MAX_CRASH_REPORT_BYTES`], and any field over its limit.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CrashReportError> {
        if bytes.len() > MAX_CRASH_REPORT_BYTES {
            return Err(err(format!(
                "crash_report is {} bytes (limit {MAX_CRASH_REPORT_BYTES})",
                bytes.len()
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| err(format!("crash_report is not JSON: {e}")))?;
        if value.get("kind").and_then(|k| k.as_str()) != Some(CRASH_REPORT_KIND) {
            return Err(err(format!("payload kind is not '{CRASH_REPORT_KIND}'")));
        }
        let report: Self = serde_json::from_value(value)
            .map_err(|e| err(format!("crash_report is malformed: {e}")))?;
        report.validate()?;
        Ok(report)
    }

    /// The payload bytes, with `kind`.
    pub fn to_payload(&self) -> Result<Vec<u8>, CrashReportError> {
        let mut v = serde_json::to_value(self).map_err(|e| err(e.to_string()))?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert("kind".into(), serde_json::json!(CRASH_REPORT_KIND));
        }
        serde_json::to_vec(&v).map_err(|e| err(e.to_string()))
    }

    pub fn validate(&self) -> Result<(), CrashReportError> {
        if self.schema_version != CRASH_REPORT_SCHEMA_VERSION {
            return Err(err(format!(
                "crash_report schema_version {} is not supported (this host reads {CRASH_REPORT_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        check_id("install_id", &self.install_id)?;
        self.previous_session.validate("previous_session")?;
        self.current_session.validate("current_session")?;
        if self.current_session.process_epoch == self.previous_session.process_epoch {
            return Err(err(
                "previous_session and current_session are the same process",
            ));
        }
        // A recorder report is named by the process that crashed; a MetricKit diagnostic arrives
        // in a later process that cannot tell which earlier one it describes, so it is named by
        // the process that received it.
        let (owner, owner_name) = match self.source {
            CrashSource::Recorder => (&self.previous_session.process_epoch, "the crashed process"),
            CrashSource::Metrickit => {
                (&self.current_session.process_epoch, "the receiving process")
            }
        };
        if self.crash_id.process_epoch() != owner {
            return Err(err(format!(
                "crash_id {} does not belong to {owner_name} {owner}",
                self.crash_id
            )));
        }
        match (self.source, &self.termination) {
            (CrashSource::Metrickit, Some(Termination::Metrickit { .. })) => {}
            (CrashSource::Metrickit, _) => {
                return Err(err("a metrickit report needs a metrickit termination"));
            }
            (CrashSource::Recorder, Some(Termination::Metrickit { .. })) => {
                return Err(err("a metrickit termination needs source metrickit"));
            }
            (CrashSource::Recorder, _) => {}
        }
        match &self.termination {
            Some(Termination::Exception { name, reason, .. }) => {
                check_len("termination.name", name, MAX_FIELD_BYTES)?;
                check_len("termination.reason", reason, MAX_MESSAGE_BYTES)?;
            }
            Some(Termination::Metrickit {
                termination_reason: Some(r),
                ..
            }) => check_len("termination.termination_reason", r, MAX_MESSAGE_BYTES)?,
            _ => {}
        }
        if self.crash_info_messages.len() > MAX_CRASH_INFO_MESSAGES {
            return Err(err(format!(
                "{} crash_info messages (limit {MAX_CRASH_INFO_MESSAGES})",
                self.crash_info_messages.len()
            )));
        }
        for m in &self.crash_info_messages {
            check_len("crash_info message", m, MAX_MESSAGE_BYTES)?;
        }
        if self.frames.len() > MAX_FRAMES {
            return Err(err(format!(
                "{} frames (limit {MAX_FRAMES})",
                self.frames.len()
            )));
        }
        if self.images.len() > MAX_IMAGES {
            return Err(err(format!(
                "{} images (limit {MAX_IMAGES})",
                self.images.len()
            )));
        }
        if self
            .images
            .iter()
            .any(|i| i.vm_size == 0 || i.load_addr.checked_add(i.vm_size).is_none())
        {
            return Err(err("an image has an empty or overflowing address range"));
        }
        if let Some(ring) = &self.ring {
            if ring.records.len() > MAX_RING_RECORDS {
                return Err(err(format!(
                    "{} ring records (limit {MAX_RING_RECORDS})",
                    ring.records.len()
                )));
            }
            for r in &ring.records {
                check_len("ring record", &r.text, MAX_RING_TEXT_BYTES)?;
            }
        }
        if let Some(t) = &self.stdio_tail {
            check_len("stdio_tail", t, MAX_STDIO_TAIL_BYTES)?;
        }
        Ok(())
    }

    /// The image holding `addr`, if any was listed.
    pub fn image_for(&self, addr: u64) -> Option<&ImageRecord> {
        self.images.iter().find(|i| i.contains(addr))
    }
}

#[cfg(test)]
#[path = "crash_report_tests.rs"]
mod tests;
