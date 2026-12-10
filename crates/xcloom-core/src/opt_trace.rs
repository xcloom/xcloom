//! Local optimization traces: `cas-trace.jsonl` (one line per cache lookup or publish) and
//! `dag-trace.jsonl` (one line per build), written only when `XCLOOM_OPT_TRACE_DIR` is set.
//!
//! With the variable unset the whole module costs one `OnceLock` read per call: nothing is
//! buffered and nothing is written, so the no-change build path does no extra file I/O.
//!
//! When set, cache events are buffered in memory (bounded at [`MAX_BUFFERED_CAS_EVENTS`]) and
//! written in one append when the build's trace report is persisted ([`record_build`]). Every
//! identifier is a truncated `HMAC-SHA256` keyed by a random 32-byte key kept in the trace
//! directory (`.trace-key`, `0600`), so lines from one directory can be joined to each other but
//! not to key names, file paths, or target names without that key. Each stream file is moved to
//! `<stream>.1.jsonl` once it passes [`MAX_STREAM_BYTES`], so a stream never holds more than twice
//! that on disk.

use anyhow::{Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cas_entry::PublishMeta;
use crate::trace::BuildTraceReport;

/// Directory that turns trace collection on.
pub const OPT_TRACE_DIR_ENV: &str = "XCLOOM_OPT_TRACE_DIR";
/// Schema version written as `v` on every line.
pub const TRACE_SCHEMA_VERSION: u32 = 1;
/// Size at which a stream file is rotated to `<stream>.1.jsonl`.
pub const MAX_STREAM_BYTES: u64 = 32 * 1024 * 1024;
/// Cache events buffered per process between two [`record_build`] calls; later ones are counted
/// as dropped.
pub const MAX_BUFFERED_CAS_EVENTS: usize = 200_000;
/// Name of the stream files.
pub const CAS_STREAM: &str = "cas-trace";
pub const DAG_STREAM: &str = "dag-trace";
const KEY_FILE: &str = ".trace-key";
/// Hex characters kept from each keyed hash (64 bits).
const HASH_HEX_LEN: usize = 16;

/// The trace directory from `XCLOOM_OPT_TRACE_DIR`, read once per process.
pub fn trace_dir() -> Option<&'static Path> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        std::env::var_os(OPT_TRACE_DIR_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
    .as_deref()
}

/// Kind of cache event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CasOp {
    GetHit,
    GetMiss,
    Put,
}

/// One buffered cache event. `name` is the entry's file name; it is hashed when written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasEvent {
    pub ts_ms: u64,
    pub op: CasOp,
    pub bucket: String,
    pub name: String,
    pub bytes: Option<u64>,
    pub meta: PublishMeta,
}

#[derive(Default)]
struct CasBuffer {
    events: Vec<CasEvent>,
    dropped: u64,
}

static CAS_BUFFER: Mutex<CasBuffer> = Mutex::new(CasBuffer {
    events: Vec::new(),
    dropped: 0,
});

/// Buffer a cache event for `entry` when tracing is on; otherwise return after one `OnceLock`
/// read.
pub fn push_cas(op: CasOp, entry: &Path, bytes: Option<u64>, meta: PublishMeta) {
    if trace_dir().is_none() {
        return;
    }
    let event = CasEvent {
        ts_ms: now_ms(),
        op,
        bucket: bucket_of(entry),
        name: entry
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        bytes,
        meta,
    };
    if let Ok(mut buf) = CAS_BUFFER.lock() {
        push_bounded(&mut buf, event);
    }
}

fn push_bounded(buf: &mut CasBuffer, event: CasEvent) {
    if buf.events.len() >= MAX_BUFFERED_CAS_EVENTS {
        buf.dropped += 1;
    } else {
        buf.events.push(event);
    }
}

/// Take every buffered event and the count of events dropped since the last drain.
pub fn drain_cas() -> (Vec<CasEvent>, u64) {
    CAS_BUFFER
        .lock()
        .map(|mut buf| {
            (
                std::mem::take(&mut buf.events),
                std::mem::take(&mut buf.dropped),
            )
        })
        .unwrap_or_default()
}

/// The entry's bucket: the cache directory XCLoom created it under (`clang`, `perfile-swift`,
/// `link`, ...). Up to three parent directories are read, skipping `objs` and key directories
/// (`link/<key>/bin` reports `link`). A name that is not a short lowercase token reads `other`.
pub fn bucket_of(entry: &Path) -> String {
    let is_key =
        |n: &str| n.len() > 32 || (n.len() >= 16 && n.bytes().all(|b| b.is_ascii_hexdigit()));
    let is_token = |n: &str| {
        !n.is_empty()
            && n.as_bytes()[0].is_ascii_lowercase()
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    entry
        .ancestors()
        .skip(1)
        .take(3)
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
        .find(|n| *n != "objs" && !is_key(n))
        .filter(|n| is_token(n))
        .unwrap_or("other")
        .to_string()
}

/// Keyed hash for identifiers written to trace lines.
pub struct TraceKey([u8; 32]);

impl TraceKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Read `<dir>/.trace-key`, creating it (32 random bytes, `0600`) on first use. A concurrent
    /// creator wins through `hard_link`, which never replaces an existing key.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let path = dir.join(KEY_FILE);
        if let Some(key) = read_key(&path)? {
            return Ok(key);
        }
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let mut bytes = [0u8; 32];
        rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut bytes)
            .expect("OS CSPRNG failed");
        let tmp = dir.join(format!(".trace-key.tmp.{}", std::process::id()));
        write_private(&tmp, &bytes)?;
        let linked = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => Ok(Self(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                read_key(&path)?.with_context(|| format!("{} is not a 32-byte key", path.display()))
            }
            Err(err) => Err(err).with_context(|| format!("writing {}", path.display())),
        }
    }

    pub fn hash(&self, value: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts any key size");
        mac.update(value.as_bytes());
        let mut out = hex::encode(mac.finalize().into_bytes());
        out.truncate(HASH_HEX_LEN);
        out
    }
}

fn read_key(path: &Path) -> Result<Option<TraceKey>> {
    match fs::read(path) {
        Ok(raw) => {
            let bytes: [u8; 32] = raw
                .try_into()
                .map_err(|_| anyhow::anyhow!("{} is not a 32-byte key", path.display()))?;
            Ok(Some(TraceKey(bytes)))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}

/// One `cas-trace.jsonl` line.
#[derive(Debug, Serialize)]
pub struct CasTraceLine {
    pub v: u32,
    pub ts_ms: u64,
    pub op: CasOp,
    pub tier: &'static str,
    pub bucket: String,
    pub key_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub producer_wall_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub producer_outputs: Option<u32>,
}

pub fn cas_trace_line(event: &CasEvent, key: &TraceKey) -> CasTraceLine {
    CasTraceLine {
        v: TRACE_SCHEMA_VERSION,
        ts_ms: event.ts_ms,
        op: event.op,
        tier: "local",
        bucket: event.bucket.clone(),
        key_hash: key.hash(&event.name),
        bytes: event.bytes,
        producer_wall_ms: event.meta.producer_wall_ms,
        producer_outputs: event.meta.producer_outputs,
    }
}

/// One node of a `dag-trace.jsonl` line: a span of the build's trace report. The report records
/// no dependency edges, so a node has none; `critical` marks spans on its critical path.
#[derive(Debug, Serialize, PartialEq)]
pub struct DagNode {
    pub node_hash: String,
    pub target_hash: String,
    pub kind: &'static str,
    pub start_ms: f64,
    pub duration_ms: f64,
    pub cache_hit: bool,
    pub lane: u32,
    pub critical: bool,
}

/// One `dag-trace.jsonl` line, projected from a [`BuildTraceReport`].
#[derive(Debug, Serialize, PartialEq)]
pub struct DagTraceLine {
    pub v: u32,
    pub ts_ms: u64,
    pub build_hash: String,
    pub engine: &'static str,
    pub total_ms: f64,
    pub critical_path_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncovered_wall_ms: Option<f64>,
    pub nodes: Vec<DagNode>,
}

const SPAN_KINDS: &[&str] = &[
    "compile-swift",
    "compile-c",
    "explicit-modules",
    "link",
    "resource",
    "script",
    "codesign",
    "target",
];

fn closed(value: &str, set: &[&'static str]) -> &'static str {
    set.iter()
        .find(|s| **s == value)
        .copied()
        .unwrap_or("other")
}

pub fn dag_trace_line(report: &BuildTraceReport, key: &TraceKey) -> DagTraceLine {
    let build_id = format!(
        "{}\0{}\0{}\0{}",
        report.recorded_at_unix,
        report.repo.as_deref().unwrap_or(""),
        report.scheme.as_deref().unwrap_or(""),
        report.total_wall_ms
    );
    let nodes = report
        .spans
        .iter()
        .map(|span| DagNode {
            node_hash: key.hash(&span.id),
            target_hash: key.hash(&span.target),
            kind: closed(&span.category, SPAN_KINDS),
            start_ms: span.start_ms,
            duration_ms: span.duration_ms,
            cache_hit: span.cached,
            lane: span.lane,
            critical: report.critical_path_spans.contains(&span.id),
        })
        .collect();
    DagTraceLine {
        v: TRACE_SCHEMA_VERSION,
        ts_ms: report.recorded_at_unix.saturating_mul(1000),
        build_hash: key.hash(&build_id),
        engine: closed(&report.engine, &["direct", "xcodebuild"]),
        total_ms: report.total_wall_ms,
        critical_path_ms: report.critical_path_ms,
        uncovered_wall_ms: report.uncovered_wall_ms,
        nodes,
    }
}

/// Write the build's `dag-trace` line and every buffered cache event when tracing is on. Returns
/// the number of lines written (0 when off). Never called on a path whose failure should fail a
/// build; callers log the error.
pub fn record_build(report: &BuildTraceReport) -> Result<usize> {
    let Some(dir) = trace_dir() else {
        return Ok(0);
    };
    write_build(dir, report, drain_cas())
}

/// [`record_build`] for an explicit directory and drained events.
pub fn write_build(
    dir: &Path,
    report: &BuildTraceReport,
    (events, dropped): (Vec<CasEvent>, u64),
) -> Result<usize> {
    let key = TraceKey::load_or_create(dir)?;
    let mut cas = String::new();
    for event in &events {
        cas.push_str(&serde_json::to_string(&cas_trace_line(event, &key))?);
        cas.push('\n');
    }
    if dropped > 0 {
        cas.push_str(&serde_json::to_string(&serde_json::json!({
            "v": TRACE_SCHEMA_VERSION,
            "ts_ms": now_ms(),
            "op": "dropped",
            "count": dropped,
        }))?);
        cas.push('\n');
    }
    append_stream(dir, CAS_STREAM, cas.as_bytes())?;
    let mut dag = serde_json::to_string(&dag_trace_line(report, &key))?;
    dag.push('\n');
    append_stream(dir, DAG_STREAM, dag.as_bytes())?;
    Ok(events.len() + usize::from(dropped > 0) + 1)
}

/// Append `bytes` to `<dir>/<stream>.jsonl` in one `O_APPEND` write, first moving a file past
/// [`MAX_STREAM_BYTES`] to `<stream>.1.jsonl` (replacing the older one).
pub fn append_stream(dir: &Path, stream: &str, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(format!("{stream}.jsonl"));
    if fs::metadata(&path).is_ok_and(|m| m.len() >= MAX_STREAM_BYTES) {
        let _ = fs::rename(&path, dir.join(format!("{stream}.1.jsonl")));
    }
    let mut opts = OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("appending {}", path.display()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "opt_trace_tests.rs"]
mod tests;
