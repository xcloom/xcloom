//! Resident auto-expiring Simulator RPC daemon (`xcloom sim daemon`).
//!
//! Hoists [`crate::session::SimSessionManager`] and a persistent native macOS `SimulatorKit` HID
//! pool into a local `AF_UNIX` daemon auto-spawned transparently by `xcloom sim` / `xcloom e2e` /
//! MCP and automatically reaped after inactivity.

#[cfg(target_os = "macos")]
#[path = "hid_macos.rs"]
mod hid;
#[cfg(not(target_os = "macos"))]
#[path = "hid_stub.rs"]
mod hid;

pub mod protocol;
pub mod server;

pub(crate) use hid::{
    invalidate_shared_native_hid, native_drag_on_display, native_press_button, native_press_key,
    native_tap_on_display, native_type_text,
};
pub use hid::{native_tap_raw, NativeHidPool};
pub use protocol::{
    DaemonActionResult, DaemonAfterSnapshot, DaemonLaunchResult, DaemonRequest, DaemonResponse,
    DaemonScreenshotResult, DaemonSettleResult, DaemonSnapshotResult, DaemonStatus,
};
pub use server::{serve_sim_daemon, DaemonSimSessionBackend, SimDaemonState};

use anyhow::{bail, Context, Result};
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Outcome of querying a simulator's live per-boot identity token via CoreSimulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootTokenQuery {
    /// Simulator is confirmed `Booted` with a stable per-boot identity token (e.g. `lb=<us>` or
    /// `bs=<UUID>;gen=<n>`).
    Booted(String),
    /// Simulator is confirmed NOT `Booted` (`Shutdown`, `Booting`, `Shutting Down`, or missing).
    NotBooted(String),
    /// CoreSimulator query or per-boot identity property is unavailable on this host/SDK; callers
    /// should skip generation-mismatch enforcement instead of breaking `simctl` fallbacks.
    Unavailable(String),
}

/// Error from native SimulatorKit / DTUHID input delivery that distinguishes pre-delivery
/// failures (safe to fall back to `axe`) from partial/post-touch-down failures (unsafe to
/// replay the full gesture via `axe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HidGestureError {
    pub delivered_partial: bool,
    pub phase: &'static str,
    pub message: String,
}

impl HidGestureError {
    pub fn pre_delivery(phase: &'static str, message: impl Into<String>) -> Self {
        Self {
            delivered_partial: false,
            phase,
            message: message.into(),
        }
    }

    pub fn partial_delivery(phase: &'static str, message: impl Into<String>) -> Self {
        Self {
            delivered_partial: true,
            phase,
            message: message.into(),
        }
    }
}

impl fmt::Display for HidGestureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.delivered_partial {
            write!(
                f,
                "native HID partial delivery failure during {} (refusing axe fallback to avoid duplicate gesture): {}",
                self.phase, self.message
            )
        } else {
            write!(
                f,
                "native HID pre-delivery failure during {}: {}",
                self.phase, self.message
            )
        }
    }
}

impl std::error::Error for HidGestureError {}

/// Returns `true` only when a native HID failure happened before any touch/key event was
/// transmitted to the simulator, so falling back to `axe` will not replay a partial gesture.
pub fn should_fallback_to_axe(err: &anyhow::Error) -> bool {
    // A coded error (`device_busy`, `display_off`, ...) describes the simulator, not the native
    // channel: axe would send the same input to the same stuck or dark display.
    if crate::error::SimError::find(err).is_some() {
        return false;
    }
    err.downcast_ref::<HidGestureError>()
        .is_none_or(|e| !e.delivered_partial)
}

/// Phase at which a single daemon Unix-socket RPC attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonSendStage {
    /// Failed locally while serializing the request JSON before connecting.
    Serialize,
    /// Failed before any request byte was written to the daemon socket (e.g., socket missing,
    /// connection refused, or peer closed before byte 0 was accepted). Safe to auto-spawn/retry.
    PreWrite,
    /// Failed after at least one request byte was written to the socket; daemon state is uncertain.
    PartialWrite,
    /// Request was fully written and flushed; failed waiting for, reading, or parsing the reply
    /// (e.g., read timeout, EOF, or invalid JSON). Non-idempotent mutations MUST NOT be retried.
    PostWrite,
}

/// Typed daemon IPC error exposing whether request bytes were already transmitted to the socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonRpcError {
    pub stage: DaemonSendStage,
    pub message: String,
}

impl DaemonRpcError {
    fn new(stage: DaemonSendStage, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
        }
    }
}

impl fmt::Display for DaemonRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DaemonRpcError {}

/// Decide whether [`SimDaemonClient::call`] may auto-restart the daemon and replay `req` once.
pub fn should_retry_daemon_call(req: &DaemonRequest, err: &DaemonRpcError) -> bool {
    match err.stage {
        DaemonSendStage::Serialize => false,
        DaemonSendStage::PreWrite => req.allows_cold_spawn(),
        DaemonSendStage::PartialWrite | DaemonSendStage::PostWrite => req.is_idempotent(),
    }
}

const DEFAULT_DAEMON_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_DAEMON_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Environment variable overriding the simulator daemon Unix socket path (used in tests).
pub const ENV_SIM_DAEMON_SOCK: &str = "XCLOOM_SIM_DAEMON_SOCK";
/// Environment variable overriding the simulator daemon idle auto-reap timeout in seconds.
pub const ENV_SIM_DAEMON_IDLE_SECS: &str = "XCLOOM_SIM_DAEMON_IDLE_SECS";
/// Default inactivity timeout (`180s`) before the resident daemon shuts itself down cleanly.
pub const DEFAULT_DAEMON_IDLE_SECS: u64 = 180;

/// Resolve the user-private `AF_UNIX` socket path for the resident simulator daemon (short
/// `< 104 bytes` path inside `temp_dir()` so macOS `sun_path` never overflows).
///
/// The name carries a fingerprint of the running `xcloom` binary: the daemon speaks an
/// unversioned JSON protocol, so a newly installed CLI must not reach a daemon an older binary
/// spawned (it rejects request variants it does not know).
pub fn default_daemon_socket_path() -> PathBuf {
    if let Ok(explicit) = std::env::var(ENV_SIM_DAEMON_SOCK) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let uid = unsafe { libc::geteuid() };
    std::env::temp_dir().join(format!(
        "xcloom-sim-daemon-u{uid}-{}.sock",
        process_fingerprint()
    ))
}

/// Version of the daemon's request/response JSON. Bump it whenever a request or response field
/// changes meaning, so a CLI never talks to a daemon that reads the old shape.
pub const DAEMON_PROTOCOL_VERSION: u32 = 2;

/// Identity a daemon reports in its `Ping` reply (`pong <build id>`): protocol version plus the
/// fingerprint of the binary that runs it. A client that reads another build ID stops that
/// daemon and starts its own, instead of sending requests it may not understand.
///
/// Computed once per process: a running daemon whose binary was rebuilt in place must keep
/// reporting the build it runs, not the file now on disk.
pub fn daemon_build_id() -> String {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| format!("p{DAEMON_PROTOCOL_VERSION}-{}", process_fingerprint()))
        .clone()
}

/// `true` when a `Ping` reply comes from a daemon of this build.
pub fn is_same_build_pong(resp: &DaemonResponse) -> bool {
    resp.ok && resp.message.as_deref() == Some(format!("pong {}", daemon_build_id()).as_str())
}

/// Fingerprint of the binary this process started from, read once. The socket path and the
/// build ID both use it: if they used the file on disk, a process whose binary was replaced in
/// place would reach the new build's daemon, see a foreign build ID, and shut it down.
fn process_fingerprint() -> &'static str {
    static FP: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    FP.get_or_init(daemon_binary_fingerprint)
}

/// Error code: this process's `xcloom` binary was replaced on disk since it started.
pub const BINARY_UPGRADED: &str = "binary_upgraded";

/// The error for a process whose binary on disk is no longer the one it runs (`fingerprint_now`
/// differs from `started_as`), or `None`.
pub fn upgraded_binary_error(started_as: &str, fingerprint_now: &str) -> Option<anyhow::Error> {
    (started_as != fingerprint_now).then(|| {
        crate::error::SimError::err(
            BINARY_UPGRADED,
            "xcloom was upgraded on disk after this process started; restart this process (for an MCP server, reconnect it) to use the new simulator daemon. The running daemons are left alone",
        )
    })
}

fn this_binary_was_replaced() -> Option<anyhow::Error> {
    #[cfg(test)]
    if let Some(now) = tests::FINGERPRINT_NOW.with(|f| f.borrow().clone()) {
        return upgraded_binary_error(process_fingerprint(), &now);
    }
    upgraded_binary_error(process_fingerprint(), &daemon_binary_fingerprint())
}

/// Short hex fingerprint of the running executable (version, path, size, mtime).
fn daemon_binary_fingerprint() -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    if let Ok(exe) = std::env::current_exe() {
        h.update(exe.as_os_str().as_encoded_bytes());
        if let Ok(meta) = std::fs::metadata(&exe) {
            h.update(meta.len().to_le_bytes());
            if let Ok(d) = meta
                .modified()
                .map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default())
            {
                h.update(d.as_nanos().to_le_bytes());
            }
        }
    }
    hex::encode(&h.finalize()[..6])
}

pub fn default_daemon_idle_secs() -> u64 {
    std::env::var(ENV_SIM_DAEMON_IDLE_SECS)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_DAEMON_IDLE_SECS)
        .clamp(5, 3600)
}

/// Synchronous low-latency client speaking line-delimited JSON over `AF_UNIX` to the resident
/// simulator daemon (`< 1ms` IPC overhead when warm).
#[derive(Debug, Clone)]
pub struct SimDaemonClient {
    socket_path: PathBuf,
    idle_timeout_secs: u64,
    /// `None`: wait as long as the daemon may work on the request ([`client_read_timeout`]).
    read_timeout: Option<Duration>,
    write_timeout: Duration,
}

/// How long a client waits for the answer to `req`: the daemon's own deadline for it plus a
/// margin, so the daemon's `daemon_request_timeout` (or `device_busy`) reaches the caller
/// instead of a client-side read timeout that looks like a stuck daemon.
pub fn client_read_timeout(req: &DaemonRequest) -> Duration {
    (server::request_deadline(req) + Duration::from_secs(15)).max(DEFAULT_DAEMON_READ_TIMEOUT)
}

impl Default for SimDaemonClient {
    fn default() -> Self {
        Self::new(default_daemon_socket_path(), default_daemon_idle_secs())
    }
}

impl SimDaemonClient {
    pub fn new(socket_path: PathBuf, idle_timeout_secs: u64) -> Self {
        Self {
            socket_path,
            idle_timeout_secs,
            read_timeout: None,
            write_timeout: DEFAULT_DAEMON_WRITE_TIMEOUT,
        }
    }

    pub fn with_timeouts(mut self, read_timeout: Duration, write_timeout: Duration) -> Self {
        self.read_timeout = Some(read_timeout);
        self.write_timeout = write_timeout;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Send one RPC directly to an already-running daemon without auto-spawning, returning a
    /// [`DaemonRpcError`] that records whether request bytes were already written.
    fn send_direct_classified(
        &self,
        req: &DaemonRequest,
    ) -> std::result::Result<DaemonResponse, DaemonRpcError> {
        let mut payload = serde_json::to_vec(req).map_err(|e| {
            DaemonRpcError::new(
                DaemonSendStage::Serialize,
                format!("serializing simulator daemon request: {e}"),
            )
        })?;
        payload.push(b'\n');

        let read_timeout = self
            .read_timeout
            .unwrap_or_else(|| client_read_timeout(req));
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            DaemonRpcError::new(
                DaemonSendStage::PreWrite,
                format!(
                    "connecting to simulator daemon socket {}: {e}",
                    self.socket_path.display()
                ),
            )
        })?;
        stream.set_read_timeout(Some(read_timeout)).map_err(|e| {
            DaemonRpcError::new(
                DaemonSendStage::PreWrite,
                format!("setting daemon socket read timeout: {e}"),
            )
        })?;
        stream
            .set_write_timeout(Some(self.write_timeout))
            .map_err(|e| {
                DaemonRpcError::new(
                    DaemonSendStage::PreWrite,
                    format!("setting daemon socket write timeout: {e}"),
                )
            })?;

        let mut written = 0usize;
        while written < payload.len() {
            match stream.write(&payload[written..]) {
                Ok(0) => {
                    let stage = if written == 0 {
                        DaemonSendStage::PreWrite
                    } else {
                        DaemonSendStage::PartialWrite
                    };
                    return Err(DaemonRpcError::new(
                        stage,
                        format!(
                            "writing to simulator daemon socket {} returned 0 bytes (written {written}/{})",
                            self.socket_path.display(),
                            payload.len()
                        ),
                    ));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let stage = if written == 0 {
                        DaemonSendStage::PreWrite
                    } else {
                        DaemonSendStage::PartialWrite
                    };
                    return Err(DaemonRpcError::new(
                        stage,
                        format!(
                            "writing to simulator daemon socket {} (written {written}/{}): {e}",
                            self.socket_path.display(),
                            payload.len()
                        ),
                    ));
                }
            }
        }
        if let Err(e) = stream.flush() {
            return Err(DaemonRpcError::new(
                DaemonSendStage::PartialWrite,
                format!(
                    "flushing simulator daemon socket {}: {e}",
                    self.socket_path.display()
                ),
            ));
        }

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        if let Err(e) = reader.read_line(&mut line) {
            // A read timeout surfaces as EAGAIN ("Resource temporarily unavailable"); say what
            // it means instead.
            let detail = if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                format!(
                    "the daemon did not answer within {}s; it ends every request at its own deadline with `daemon_request_timeout`, so a daemon that stays silent is stuck: `xcloom sim daemon stop` restarts it",
                    read_timeout.as_secs()
                )
            } else {
                e.to_string()
            };
            return Err(DaemonRpcError::new(
                DaemonSendStage::PostWrite,
                format!(
                    "reading response from simulator daemon socket {} after request was sent: {detail}",
                    self.socket_path.display()
                ),
            ));
        }
        if line.trim().is_empty() {
            return Err(DaemonRpcError::new(
                DaemonSendStage::PostWrite,
                "empty response from xcloom simulator daemon after request was sent",
            ));
        }
        serde_json::from_str::<DaemonResponse>(line.trim()).map_err(|e| {
            DaemonRpcError::new(
                DaemonSendStage::PostWrite,
                format!("parsing simulator daemon JSON response: {e}"),
            )
        })
    }

    /// Send one RPC directly to an already-running daemon without auto-spawning.
    pub fn send_direct(&self, req: &DaemonRequest) -> Result<DaemonResponse> {
        self.send_direct_classified(req).map_err(anyhow::Error::new)
    }

    /// Ensure the resident daemon is listening on `self.socket_path`, spawning `xcloom sim daemon
    /// serve` detached in its own process group if not running.
    pub fn ensure_running(&self) -> Result<()> {
        if let Ok(resp) = self.send_direct(&DaemonRequest::Ping) {
            if is_same_build_pong(&resp) {
                return Ok(());
            }
            if let Some(err) = this_binary_was_replaced() {
                return Err(err);
            }
            self.stop_foreign_build();
        }
        // The executable on disk would start a daemon of another build than this process.
        if let Some(err) = this_binary_was_replaced() {
            return Err(err);
        }
        let exe = std::env::current_exe().context("locating current xcloom executable")?;
        let mut cmd = Command::new(&exe);
        cmd.args([
            "sim",
            "daemon",
            "serve",
            "--socket",
            &self.socket_path.to_string_lossy(),
            "--idle-timeout",
            &self.idle_timeout_secs.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
        cmd.spawn()
            .with_context(|| format!("spawning resident simulator daemon via {}", exe.display()))?;

        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            if self.socket_path.exists()
                && let Ok(resp) = self.send_direct(&DaemonRequest::Ping)
                && is_same_build_pong(&resp)
            {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(12));
        }
        bail!(
            "resident simulator daemon did not become ready on {} within 2.5s",
            self.socket_path.display()
        )
    }

    fn call_with_starter<F>(&self, req: &DaemonRequest, ensure_running: F) -> Result<DaemonResponse>
    where
        F: FnOnce() -> Result<()>,
    {
        match self.send_direct_classified(req) {
            Ok(resp) => Ok(resp),
            Err(err) if should_retry_daemon_call(req, &err) => {
                ensure_running()?;
                self.send_direct(req)
            }
            Err(err) => {
                let stage = err.stage;
                Err(anyhow::Error::new(err).context(format!(
                    "not retrying non-idempotent simulator daemon request after {stage:?} failure"
                )))
            }
        }
    }

    /// Execute an RPC against the resident simulator daemon, transparently auto-spawning it when
    /// cold so repeated calls pay zero startup overhead.
    ///
    /// Retries ONLY on pre-write connection failures (or for read-only/idempotent requests). A
    /// post-write read error or timeout on a mutating request (`Tap`, `Type`, `Swipe`, `Button`,
    /// `Key`, `Launch`, etc.) is returned directly without re-sending the request.
    pub fn call(&self, req: &DaemonRequest) -> Result<DaemonResponse> {
        self.check_build_once()?;
        self.call_with_starter(req, || self.ensure_running())
    }

    /// Once per process and socket: if a daemon of another build answers on the socket, stop it
    /// so the next call starts one of this build.
    fn check_build_once(&self) -> Result<()> {
        use std::collections::HashSet;
        use std::sync::{Mutex, OnceLock};
        static CHECKED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
        let checked = CHECKED.get_or_init(|| Mutex::new(HashSet::new()));
        if checked
            .lock()
            .map(|c| c.contains(&self.socket_path))
            .unwrap_or(false)
        {
            return Ok(());
        }
        match self.send_direct(&DaemonRequest::Ping) {
            Ok(resp) if is_same_build_pong(&resp) => {
                if let Ok(mut c) = checked.lock() {
                    c.insert(self.socket_path.clone());
                }
            }
            // A process running a replaced binary must not stop a daemon (it is likely the
            // newer one, serving other agents); it is told to restart instead.
            Ok(_) => match this_binary_was_replaced() {
                Some(err) => return Err(err),
                None => self.stop_foreign_build(),
            },
            Err(_) => {}
        }
        Ok(())
    }

    /// Stop the daemon of another build listening on this socket and wait for it to let go of
    /// the socket.
    fn stop_foreign_build(&self) {
        let _ = self.send_direct(&DaemonRequest::Shutdown);
        let deadline = Instant::now() + Duration::from_millis(2000);
        while Instant::now() < deadline {
            if self.send_direct(&DaemonRequest::Ping).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        if self.send_direct(&DaemonRequest::Ping).is_err() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    /// Query daemon status without auto-spawning a new daemon.
    pub fn status(&self) -> DaemonStatus {
        match self.send_direct(&DaemonRequest::Status) {
            Ok(DaemonResponse {
                ok: true,
                status: Some(st),
                ..
            }) => st,
            _ => DaemonStatus {
                running: false,
                pid: 0,
                socket_path: self.socket_path.display().to_string(),
                uptime_ms: 0,
                idle_ms: 0,
                idle_timeout_secs: self.idle_timeout_secs,
                active_sessions: Vec::new(),
                cached_snapshots: 0,
                native_hid_ready: NativeHidPool::is_available(),
                warm_hid_connections: 0,
                session_reconnects: 0,
                hid_reconnects: 0,
            },
        }
    }

    /// Cleanly stop the resident daemon if running.
    pub fn stop(&self) -> Result<bool> {
        if !self.socket_path.exists() {
            return Ok(false);
        }
        let stopped = self
            .send_direct(&DaemonRequest::Shutdown)
            .is_ok_and(|r| r.ok);
        let deadline = Instant::now() + Duration::from_millis(800);
        while self.socket_path.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        Ok(stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::png_diff::{encode_png_rgba, RgbaImage};

    thread_local! {
        /// Stands in for the fingerprint of the binary on disk (`None`: the real one).
        pub(super) static FINGERPRINT_NOW: std::cell::RefCell<Option<String>> =
            const { std::cell::RefCell::new(None) };
    }
    use crate::session::{
        BootedSimInfo, LumaHash16x16, SettleMode, SimGestureReceipt, SimSessionBackend,
        SimSessionFrame, SimSessionGesture,
    };
    use crate::udid::SimUdid;
    use bytes::Bytes;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct FakeDaemonBackend {
        verify_calls: AtomicUsize,
        taps: std::sync::Mutex<Vec<(f64, f64)>>,
    }

    impl FakeDaemonBackend {
        fn new() -> Self {
            Self {
                verify_calls: AtomicUsize::new(0),
                taps: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl SimSessionBackend for FakeDaemonBackend {
        fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(BootedSimInfo {
                udid: udid.clone(),
                device_name: "Fake iPhone".to_string(),
                device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".to_string(),
                viewport_width_pt: 393,
                viewport_height_pt: 852,
                is_iphone_duo: false,
            })
        }

        fn execute_gesture(
            &self,
            udid: &SimUdid,
            gesture: &SimSessionGesture,
        ) -> Result<SimGestureReceipt> {
            if let SimSessionGesture::Tap { x_pt, y_pt } = gesture {
                self.taps.lock().unwrap().push((*x_pt, *y_pt));
            }
            Ok(SimGestureReceipt {
                udid: udid.clone(),
                driver: "fake_daemon_backend".to_string(),
                command_summary: format!("{gesture:?}"),
            })
        }

        fn capture_png_frame(
            &self,
            _udid: &SimUdid,
            seq: u64,
            _display: Option<crate::display::SimDisplayTarget>,
        ) -> Result<SimSessionFrame> {
            let mut pixels = Vec::with_capacity(16 * 16 * 4);
            for _ in 0..(16 * 16) {
                pixels.extend_from_slice(&[200, 210, 220, 255]);
            }
            let png = encode_png_rgba(&RgbaImage {
                width: 16,
                height: 16,
                pixels,
            })?;
            let (luma, w, h) = LumaHash16x16::from_png_bytes(&png)?;
            Ok(SimSessionFrame {
                seq,
                captured_at: Instant::now(),
                content_type: "image/png",
                bytes: Bytes::from(png),
                width_px: w,
                height_px: h,
                luma,
            })
        }
    }

    #[tokio::test]
    async fn resident_daemon_reuses_warm_session_handles_taps_and_auto_reaps_on_idle() {
        let td = tempfile::tempdir().unwrap();
        let sock = td.path().join("sim-daemon-test.sock");
        let backend = Arc::new(FakeDaemonBackend::new());
        let backend_dyn: Arc<dyn SimSessionBackend> = backend.clone();

        let sock_srv = sock.clone();
        let server_task = tokio::spawn(async move {
            serve_sim_daemon(&sock_srv, Duration::from_millis(50), Some(backend_dyn))
                .await
                .unwrap();
        });

        // Wait for socket bind
        let deadline = Instant::now() + Duration::from_secs(2);
        while !sock.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sock.exists());

        let client = SimDaemonClient::new(sock.clone(), 1);
        let udid = "550e8400-e29b-41d4-a716-446655440000".to_string();

        // Dispatch 3 coordinate taps over the Unix socket; SimSession verifies Booted state ONCE!
        for i in 0..3 {
            let c = client.clone();
            let u = udid.clone();
            let resp = tokio::task::spawn_blocking(move || {
                c.send_direct(&DaemonRequest::Tap {
                    udid: u,
                    target: format!("{},{}", 100 + i * 10, 200 + i * 10),
                    settle: SettleMode::None,
                    after_snapshot: false,
                    display: None,
                    include_private_views: false,
                    inspect_bundle_id: None,
                    first: false,
                })
            })
            .await
            .unwrap()
            .unwrap();
            assert!(resp.ok, "tap failed: {:?}", resp.error);
            let act = resp.action.unwrap();
            assert_eq!(act.driver, "fake_daemon_backend");
        }

        assert_eq!(backend.verify_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.taps.lock().unwrap().len(), 3);

        // Status reports active session
        let c_st = client.clone();
        let st = tokio::task::spawn_blocking(move || c_st.status())
            .await
            .unwrap();
        assert!(st.running);
        assert_eq!(st.active_sessions.len(), 1);

        // Wait for idle auto-reap (250ms timeout -> should exit cleanly and remove socket!)
        tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("daemon should auto-reap on idle timeout")
            .unwrap();
        assert!(!sock.exists(), "socket must be unlinked on idle exit");
    }

    #[test]
    fn a_daemon_error_keeps_its_code_across_the_socket() {
        let sent = DaemonResponse::from_error(&crate::error::SimError::err(
            "display_off",
            "the inner display is off while folded",
        ));
        let wire = serde_json::to_string(&sent).unwrap();
        let got: DaemonResponse = serde_json::from_str(&wire).unwrap();
        let err = got.into_error("screenshot failed");
        assert_eq!(
            crate::error::SimError::find(&err).map(|e| e.code.as_str()),
            Some("display_off")
        );

        // A screenshot error travels as `<code>: <message>` text and is still recognised.
        let shot = DaemonResponse::from_error(&anyhow::anyhow!(crate::SimScreenshotError {
            code: crate::SCREENSHOT_TIMEOUT,
            udid: "U".into(),
            state: None,
            message: "late".into(),
        }))
        .into_error("screenshot failed");
        assert_eq!(
            crate::SimScreenshotError::from_error(&shot).map(|e| e.code),
            Some(crate::SCREENSHOT_TIMEOUT)
        );
    }

    #[test]
    fn daemon_request_idempotency_classification_protects_mutations() {
        assert!(DaemonRequest::Ping.is_idempotent());
        assert!(DaemonRequest::Status.is_idempotent());
        assert!(DaemonRequest::Snapshot {
            udid: "booted".into(),
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            inspect_port: None,
        }
        .is_idempotent());
        assert!(DaemonRequest::Settle {
            udid: "booted".into(),
            mode: SettleMode::None,
        }
        .is_idempotent());
        assert!(DaemonRequest::InvalidateCache {
            udid: "booted".into(),
        }
        .is_idempotent());

        assert!(!DaemonRequest::Tap {
            udid: "booted".into(),
            target: "10,20".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        }
        .is_idempotent());
        assert!(!DaemonRequest::Type {
            udid: "booted".into(),
            target: None,
            text: "hello".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            first: false,
        }
        .is_idempotent());
        assert!(!DaemonRequest::Drag {
            udid: "booted".into(),
            waypoints: vec![(10.0, 20.0), (100.0, 200.0)],
            duration_ms: 400,
            steps: Some(30),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
        }
        .is_idempotent());
        assert!(!DaemonRequest::Swipe {
            udid: "booted".into(),
            direction: Some("up".into()),
            distance: 200.0,
            start: None,
            end: None,
            duration_ms: 300,
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
        }
        .is_idempotent());
        assert!(!DaemonRequest::Button {
            udid: "booted".into(),
            button: "home".into(),
            settle: SettleMode::None,
        }
        .is_idempotent());
        assert!(!DaemonRequest::Key {
            udid: "booted".into(),
            key: "enter".into(),
            settle: SettleMode::None,
        }
        .is_idempotent());
        assert!(!DaemonRequest::Launch {
            udid: "booted".into(),
            bundle_id: "com.example.App".into(),
            args: Vec::new(),
            terminate_existing: true,
            clear_state: false,
            inspect: false,
            inspect_port: None,
            settle_ms: 0,
        }
        .is_idempotent());
        assert!(!DaemonRequest::OpenUrl {
            udid: "booted".into(),
            url: "myapp://open".into(),
        }
        .is_idempotent());
        assert!(!DaemonRequest::Shutdown.is_idempotent());
        assert!(!DaemonRequest::Shutdown.allows_cold_spawn());
    }

    #[test]
    fn clear_state_launch_fails_closed_unless_daemon_confirms_state_cleared() {
        use super::protocol::verify_launch_state_cleared;

        // Receipt from a daemon that predates `clear_state`: the field is absent.
        let stale: DaemonLaunchResult = serde_json::from_str(
            r#"{"udid":"U","bundle_id":"com.example.App","detail":"launched","elapsed_ms":5}"#,
        )
        .unwrap();
        assert!(!stale.state_cleared);
        let err = verify_launch_state_cleared(true, Some(&stale)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("state_cleared=false") && msg.contains("com.example.App"),
            "{msg}"
        );
        assert!(verify_launch_state_cleared(true, None).is_err());

        // Not requested: no confirmation needed, even from a stale daemon.
        assert!(verify_launch_state_cleared(false, Some(&stale)).is_ok());
        assert!(verify_launch_state_cleared(false, None).is_ok());

        // Current daemon confirms the wipe and the field survives a JSON round trip.
        let confirmed = DaemonLaunchResult {
            state_cleared: true,
            ..stale
        };
        let round: DaemonLaunchResult =
            serde_json::from_str(&serde_json::to_string(&confirmed).unwrap()).unwrap();
        assert!(round.state_cleared);
        assert!(verify_launch_state_cleared(true, Some(&round)).is_ok());
    }

    #[test]
    fn post_write_timeout_on_tap_and_type_is_never_retried() {
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;

        let reqs = [
            DaemonRequest::Tap {
                udid: "booted".into(),
                target: "100,200".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            },
            DaemonRequest::Type {
                udid: "booted".into(),
                target: None,
                text: "secret".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                first: false,
            },
        ];
        thread::scope(|scope| {
            for req in &reqs {
                scope.spawn(move || {
                    let td = tempfile::tempdir().unwrap();
                    let sock = td.path().join("timeout-mutation.sock");
                    let listener = UnixListener::bind(&sock).unwrap();
                    let received = Arc::new(AtomicUsize::new(0));
                    let received_srv = Arc::clone(&received);
                    let (release_tx, release_rx) = mpsc::channel::<()>();

                    // Accept one connection, consume the written request line, then block until released
                    // so the client's read timeout triggers after the request was written.
                    let srv = thread::spawn(move || {
                        if let Ok((stream, _)) = listener.accept() {
                            let mut reader = BufReader::new(stream);
                            let mut line = String::new();
                            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                                received_srv.fetch_add(1, Ordering::SeqCst);
                            }
                            let _ = release_rx.recv();
                        }
                    });

                    let client = SimDaemonClient::new(sock, 30)
                        .with_timeouts(Duration::from_millis(25), Duration::from_secs(2));
                    let starter_calls = AtomicUsize::new(0);
                    let err = client
                        .call_with_starter(req, || {
                            starter_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        })
                        .expect_err("post-write timeout on mutating RPC must return error");

                    let _ = release_tx.send(());
                    srv.join().unwrap();

                    assert_eq!(
                        received.load(Ordering::SeqCst),
                        1,
                        "mutating request must be delivered at most once"
                    );
                    assert_eq!(
                        starter_calls.load(Ordering::SeqCst),
                        0,
                        "must NOT restart/retry daemon after post-write timeout on mutation"
                    );
                    let rpc_err = err
                        .downcast_ref::<DaemonRpcError>()
                        .expect("error chain should expose DaemonRpcError");
                    assert_eq!(rpc_err.stage, DaemonSendStage::PostWrite);
                });
            }
        });
    }

    #[test]
    fn pre_write_connect_failure_on_tap_is_retried_once_after_spawn() {
        use std::os::unix::net::UnixListener;

        let td = tempfile::tempdir().unwrap();
        let sock = td.path().join("cold-spawn.sock");
        let received = Arc::new(AtomicUsize::new(0));
        let received_srv = Arc::clone(&received);
        let starter_calls = AtomicUsize::new(0);
        let sock_for_starter = sock.clone();
        let mut srv_handle = None;

        let client = SimDaemonClient::new(sock, 30)
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));
        let req = DaemonRequest::Tap {
            udid: "booted".into(),
            target: "50,60".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        };

        let resp = client
            .call_with_starter(&req, || {
                starter_calls.fetch_add(1, Ordering::SeqCst);
                let listener = UnixListener::bind(&sock_for_starter)?;
                srv_handle = Some(thread::spawn(move || {
                    if let Ok((mut stream, _)) = listener.accept() {
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                            received_srv.fetch_add(1, Ordering::SeqCst);
                        }
                        let mut encoded =
                            serde_json::to_vec(&DaemonResponse::ok_msg("ok")).unwrap();
                        encoded.push(b'\n');
                        let _ = stream.write_all(&encoded);
                        let _ = stream.flush();
                    }
                }));
                Ok(())
            })
            .expect("pre-write connect failure should auto-spawn and succeed on retry");

        if let Some(h) = srv_handle {
            h.join().unwrap();
        }
        assert!(resp.ok);
        assert_eq!(starter_calls.load(Ordering::SeqCst), 1);
        assert_eq!(received.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn handshake_matches_only_this_build() {
        assert!(is_same_build_pong(&DaemonResponse::ok_msg(format!(
            "pong {}",
            daemon_build_id()
        ))));
        assert!(!is_same_build_pong(&DaemonResponse::ok_msg("pong")));
        assert!(!is_same_build_pong(&DaemonResponse::ok_msg(
            "pong p1-000000000000"
        )));
        assert!(daemon_build_id().starts_with(&format!("p{DAEMON_PROTOCOL_VERSION}-")));
    }

    #[test]
    fn a_daemon_of_another_build_is_stopped_before_the_first_request() {
        use std::os::unix::net::UnixListener;

        let td = tempfile::tempdir().unwrap();
        let sock = td.path().join("old-build.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let got_shutdown = Arc::new(AtomicUsize::new(0));
        let got_shutdown_srv = Arc::clone(&got_shutdown);
        let sock_srv = sock.clone();
        let srv = thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                // An older daemon: its Ping reply carries no build ID.
                let shutdown = line.contains("\"shutdown\"");
                let mut encoded = serde_json::to_vec(&DaemonResponse::ok_msg(if shutdown {
                    "stopping"
                } else {
                    "pong"
                }))
                .unwrap();
                encoded.push(b'\n');
                let _ = stream.write_all(&encoded);
                if shutdown {
                    got_shutdown_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = std::fs::remove_file(&sock_srv);
                    break;
                }
            }
        });
        let client = SimDaemonClient::new(sock.clone(), 5);
        client.check_build_once().unwrap();
        srv.join().unwrap();
        assert_eq!(got_shutdown.load(Ordering::SeqCst), 1);
        assert!(!sock.exists(), "the old daemon's socket must be gone");
    }

    /// A daemon on the socket that answers Ping with `pong <id>` and counts Shutdown requests.
    fn foreign_daemon(sock: &Path, id: &'static str) -> (Arc<AtomicUsize>, thread::JoinHandle<()>) {
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(sock).unwrap();
        listener.set_nonblocking(false).unwrap();
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&shutdowns);
        let h = thread::spawn(move || {
            for stream in listener.incoming().take(3) {
                let Ok(mut stream) = stream else { break };
                let mut line = String::new();
                if BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .is_err()
                {
                    continue;
                }
                if line.contains("\"shutdown\"") {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                let mut encoded =
                    serde_json::to_vec(&DaemonResponse::ok_msg(format!("pong {id}"))).unwrap();
                encoded.push(b'\n');
                let _ = stream.write_all(&encoded);
            }
        });
        (shutdowns, h)
    }

    #[test]
    fn a_process_whose_binary_was_replaced_asks_for_a_restart_and_stops_nothing() {
        let td = tempfile::tempdir().unwrap();
        let sock = td.path().join("newer-build.sock");
        // The daemon on the socket is the newer build; this process's binary was replaced.
        let (shutdowns, srv) = foreign_daemon(&sock, "p2-newerbuild0");
        FINGERPRINT_NOW.with(|f| *f.borrow_mut() = Some("0123456789ab".into()));
        let client = SimDaemonClient::new(sock.clone(), 5);
        let err = client.check_build_once().unwrap_err();
        assert_eq!(
            crate::error::SimError::find(&err).map(|e| e.code.as_str()),
            Some(BINARY_UPGRADED)
        );
        let err = client.ensure_running().unwrap_err();
        assert!(
            format!("{err:#}").contains("restart this process"),
            "{err:#}"
        );
        FINGERPRINT_NOW.with(|f| *f.borrow_mut() = None);
        drop(client);
        // Wake the listener so its thread ends.
        let _ = std::os::unix::net::UnixStream::connect(&sock);
        srv.join().unwrap();
        assert_eq!(
            shutdowns.load(Ordering::SeqCst),
            0,
            "a stale process must not stop the daemon"
        );
        assert!(sock.exists());
    }

    #[test]
    fn the_socket_path_and_build_id_come_from_the_same_fingerprint() {
        assert!(daemon_build_id().ends_with(process_fingerprint()));
        assert!(upgraded_binary_error("aa", "aa").is_none());
        assert!(upgraded_binary_error("aa", "bb").is_some());
    }

    #[test]
    fn the_client_waits_longer_than_the_daemon_works_on_a_request() {
        for req in [
            DaemonRequest::Ping,
            DaemonRequest::Settle {
                udid: "booted".into(),
                mode: SettleMode::None,
            },
            DaemonRequest::EnsureLease {
                udid: None,
                stock: false,
            },
        ] {
            assert!(
                client_read_timeout(&req) > server::request_deadline(&req),
                "{req:?}"
            );
        }
    }

    #[test]
    fn post_write_eof_on_idempotent_ping_is_retried_once() {
        use std::os::unix::net::UnixListener;

        let td = tempfile::tempdir().unwrap();
        let sock = td.path().join("idempotent-retry.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let received_srv = Arc::clone(&received);

        let srv = thread::spawn(move || {
            // First connection: read Ping then drop immediately (EOF -> PostWrite).
            if let Ok((stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                    received_srv.fetch_add(1, Ordering::SeqCst);
                }
            }
            // Second connection: read Ping and answer pong.
            if let Ok((mut stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                    received_srv.fetch_add(1, Ordering::SeqCst);
                }
                let mut encoded = serde_json::to_vec(&DaemonResponse::ok_msg("pong")).unwrap();
                encoded.push(b'\n');
                let _ = stream.write_all(&encoded);
                let _ = stream.flush();
            }
        });

        let client = SimDaemonClient::new(sock, 30)
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));
        let starter_calls = AtomicUsize::new(0);
        let resp = client
            .call_with_starter(&DaemonRequest::Ping, || {
                starter_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .expect("idempotent Ping should recover on retry");

        srv.join().unwrap();
        assert!(resp.ok);
        assert_eq!(resp.message.as_deref(), Some("pong"));
        assert_eq!(starter_calls.load(Ordering::SeqCst), 1);
        assert_eq!(received.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn daemon_act_and_capture_screenshot_idempotency_and_serialization() {
        let act_req = DaemonRequest::Act {
            udid: "550e8400-e29b-41d4-a716-446655440000".into(),
            action: crate::telemetry::SimActionKind::Tap {
                target: "100,200".into(),
            },
            options: crate::telemetry::SimActOptions {
                bundle_id: Some("com.example.App".into()),
                return_tree: true,
                collect_telemetry: true,
                settle_timeout_ms: 1500,
                dsym_path: None,
                wait_change_ms: Some(3000),
                first: false,
            },
            display: Some(crate::display::SimDisplayTarget::Primary),
            include_private_views: false,
        };
        assert!(
            !act_req.is_idempotent(),
            "DaemonRequest::Act mutates UI state"
        );
        let encoded = serde_json::to_string(&act_req).unwrap();
        let decoded: DaemonRequest = serde_json::from_str(&encoded).unwrap();
        assert!(!decoded.is_idempotent());

        let readonly_shot = DaemonRequest::CaptureScreenshot {
            req: crate::capture::SimScreenshotRequest {
                udid: "booted".into(),
                out: PathBuf::from("/tmp/out.png"),
                ..Default::default()
            },
        };
        assert!(readonly_shot.is_idempotent());

        let launch_shot = DaemonRequest::CaptureScreenshot {
            req: crate::capture::SimScreenshotRequest {
                udid: "booted".into(),
                out: PathBuf::from("/tmp/out.png"),
                launch: Some("com.example.App".into()),
                ..Default::default()
            },
        };
        assert!(!launch_shot.is_idempotent());
    }

    #[tokio::test]
    async fn resident_daemon_act_routes_tap_natively_without_axe_and_returns_outcome() {
        let td = tempfile::tempdir().unwrap();
        let sock = td.path().join("sim-daemon-act.sock");
        let backend = Arc::new(FakeDaemonBackend::new());
        let backend_dyn: Arc<dyn SimSessionBackend> = backend.clone();

        let sock_srv = sock.clone();
        let server_task = tokio::spawn(async move {
            serve_sim_daemon(&sock_srv, Duration::from_secs(5), Some(backend_dyn))
                .await
                .unwrap();
        });

        // Wait until socket appears.
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !sock.exists() && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let udid = "550e8400-e29b-41d4-a716-446655440000".to_string();
        let sock_cli = sock.clone();
        let udid_cli = udid.clone();
        let resp = tokio::task::spawn_blocking(move || {
            let client = SimDaemonClient::new(sock_cli, 5);
            client.call(&DaemonRequest::Act {
                udid: udid_cli,
                action: crate::telemetry::SimActionKind::Tap {
                    target: "120,340".into(),
                },
                options: crate::telemetry::SimActOptions {
                    bundle_id: None,
                    return_tree: false,
                    collect_telemetry: false,
                    settle_timeout_ms: 0,
                    dsym_path: None,
                    wait_change_ms: None,
                    first: false,
                },
                display: None,
                include_private_views: false,
            })
        })
        .await
        .unwrap()
        .unwrap();

        let client_stop = SimDaemonClient::new(sock, 5);
        let _ = tokio::task::spawn_blocking(move || client_stop.stop()).await;
        let _ = server_task.await;

        assert!(resp.ok, "expected ok response: {:?}", resp.error);
        let outcome = resp.outcome.expect("expected ActionOutcome payload");
        assert_eq!(outcome.action, "tap");
        assert_eq!(outcome.driver.as_deref(), Some("fake_daemon_backend"));
        assert!(!outcome.driver.as_deref().unwrap_or("").contains("axe"));
        assert_eq!(*backend.taps.lock().unwrap(), vec![(120.0, 340.0)]);
    }
}
