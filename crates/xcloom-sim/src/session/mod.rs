//! Persistent per-UDID Simulator session manager (`SimSessionManager`):
//! - Caches verified `Booted` state per [`SimUdid`] so gestures and frame reads do not re-run
//!   `xcrun simctl list devices -j` on every call;
//! - Serializes HID gestures (`tap`, `long_press`, `swipe`, `drag` with intermediate `touch_move`
//!   waypoints, `touch_down`, `touch_move`, `touch_up`, `scroll`, `pinch`) per UDID via a FIFO
//!   async worker queue;
//! - Holds a reusable latest-frame `tokio::sync::watch` channel (`axe stream-video` when `axe` is
//!   available, falling back cleanly to `simctl io screenshot`) with `16x16` luminance perceptual
//!   hash screen-settle detection (`SettleMode`) and automatic idle/drop reaping.

use crate::display::SimDisplayTarget;
pub mod luma_hash;

#[cfg(target_os = "macos")]
#[path = "driver_macos.rs"]
mod driver;
#[cfg(not(target_os = "macos"))]
#[path = "driver_stub.rs"]
mod driver;

#[cfg(test)]
mod stuck_gesture_tests;
#[cfg(test)]
mod tests;

pub use driver::SystemSimSessionBackend;
pub use luma_hash::LumaHash16x16;

use crate::udid::SimUdid;
use anyhow::{bail, Result};
use bytes::Bytes;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch, Mutex};

/// Default inactivity timeout (`120s`) before `SimSessionManager` reaps an idle `SimSession`.
pub const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

fn default_first_change_max_wait_ms() -> u64 {
    1200
}

fn default_stable_quiet_ms() -> u64 {
    120
}

fn default_stable_max_wait_ms() -> u64 {
    1500
}

/// Screen-settle strategy evaluated against consecutive [`LumaHash16x16`] perceptual hashes.
///
/// Accepts both shorthand strings (`"none"`, `"first_change"`, `"stable"`) and structured objects
/// (`{"mode": "stable", "quiet_ms": 120, "max_wait_ms": 1500}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleMode {
    None,
    FirstChange { max_wait_ms: u64 },
    Stable { quiet_ms: u64, max_wait_ms: u64 },
}

impl Default for SettleMode {
    fn default() -> Self {
        Self::Stable {
            quiet_ms: default_stable_quiet_ms(),
            max_wait_ms: default_stable_max_wait_ms(),
        }
    }
}

impl SettleMode {
    pub fn mode_name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FirstChange { .. } => "first_change",
            Self::Stable { .. } => "stable",
        }
    }
}

impl Serialize for SettleMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match *self {
            Self::None => {
                let mut m = serializer.serialize_map(Some(1))?;
                m.serialize_entry("mode", "none")?;
                m.end()
            }
            Self::FirstChange { max_wait_ms } => {
                let mut m = serializer.serialize_map(Some(2))?;
                m.serialize_entry("mode", "first_change")?;
                m.serialize_entry("max_wait_ms", &max_wait_ms)?;
                m.end()
            }
            Self::Stable {
                quiet_ms,
                max_wait_ms,
            } => {
                let mut m = serializer.serialize_map(Some(3))?;
                m.serialize_entry("mode", "stable")?;
                m.serialize_entry("quiet_ms", &quiet_ms)?;
                m.serialize_entry("max_wait_ms", &max_wait_ms)?;
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for SettleMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct SettleVisitor;

        impl<'de> Visitor<'de> for SettleVisitor {
            type Value = SettleMode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a settle mode string ('none', 'first_change', 'stable') or object")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<SettleMode, E> {
                match v.trim().to_ascii_lowercase().as_str() {
                    "none" | "off" | "immediate" => Ok(SettleMode::None),
                    "first_change" | "first-change" => Ok(SettleMode::FirstChange {
                        max_wait_ms: default_first_change_max_wait_ms(),
                    }),
                    "stable" | "settle" => Ok(SettleMode::Stable {
                        quiet_ms: default_stable_quiet_ms(),
                        max_wait_ms: default_stable_max_wait_ms(),
                    }),
                    other => Err(E::custom(format!(
                        "unknown settle mode '{other}' (expected none, first_change, or stable)"
                    ))),
                }
            }

            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<SettleMode, M::Error> {
                let mut mode: Option<String> = None;
                let mut quiet_ms: Option<u64> = None;
                let mut max_wait_ms: Option<u64> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "mode" | "kind" => mode = Some(map.next_value()?),
                        "quiet_ms" => quiet_ms = Some(map.next_value()?),
                        "max_wait_ms" | "timeout_ms" => max_wait_ms = Some(map.next_value()?),
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let raw = mode
                    .as_deref()
                    .unwrap_or("stable")
                    .trim()
                    .to_ascii_lowercase();
                match raw.as_str() {
                    "none" | "off" | "immediate" => Ok(SettleMode::None),
                    "first_change" | "first-change" => Ok(SettleMode::FirstChange {
                        max_wait_ms: max_wait_ms
                            .unwrap_or_else(default_first_change_max_wait_ms)
                            .clamp(10, 30_000),
                    }),
                    "stable" | "settle" => Ok(SettleMode::Stable {
                        quiet_ms: quiet_ms
                            .unwrap_or_else(default_stable_quiet_ms)
                            .clamp(10, 10_000),
                        max_wait_ms: max_wait_ms
                            .unwrap_or_else(default_stable_max_wait_ms)
                            .clamp(20, 30_000),
                    }),
                    other => Err(de::Error::custom(format!(
                        "unknown settle mode '{other}' (expected none, first_change, or stable)"
                    ))),
                }
            }
        }

        deserializer.deserialize_any(SettleVisitor)
    }
}

/// Cached device metadata captured once when a [`SimSession`] verifies `Booted` state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootedSimInfo {
    pub udid: SimUdid,
    pub device_name: String,
    pub device_type_id: String,
    pub viewport_width_pt: u32,
    pub viewport_height_pt: u32,
    pub is_iphone_duo: bool,
}

/// HID gesture command serialized per UDID inside [`SimSession`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SimSessionGesture {
    Tap {
        x_pt: f64,
        y_pt: f64,
    },
    LongPress {
        x_pt: f64,
        y_pt: f64,
        duration_ms: u64,
    },
    Swipe {
        start_x_pt: f64,
        start_y_pt: f64,
        end_x_pt: f64,
        end_y_pt: f64,
        duration_ms: u64,
    },
    /// Continuous drag supporting intermediate `touch_move` waypoints (`len >= 2`).
    Drag {
        waypoints_pt: Vec<(f64, f64)>,
        duration_ms: u64,
        #[serde(default)]
        steps: Option<usize>,
    },
    TouchDown {
        x_pt: f64,
        y_pt: f64,
    },
    TouchMove {
        x_pt: f64,
        y_pt: f64,
    },
    TouchUp {
        x_pt: f64,
        y_pt: f64,
    },
    Scroll {
        start_x_pt: f64,
        start_y_pt: f64,
        delta_x_pt: f64,
        delta_y_pt: f64,
        duration_ms: u64,
    },
    Pinch {
        arms: [(f64, f64, f64, f64); 2],
        duration_ms: u64,
    },
}

/// Receipt emitted after executing a single serialized HID gesture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimGestureReceipt {
    pub udid: SimUdid,
    pub driver: String,
    pub command_summary: String,
}

/// Captured simulator frame stored in the per-UDID `tokio::sync::watch` channel.
#[derive(Debug, Clone)]
pub struct SimSessionFrame {
    pub seq: u64,
    pub captured_at: Instant,
    pub content_type: &'static str,
    pub bytes: Bytes,
    pub width_px: u32,
    pub height_px: u32,
    pub luma: LumaHash16x16,
}

/// Outcome of waiting for screen settle via 16x16 luminance perceptual hashing.
#[derive(Debug, Clone)]
pub struct SettleReceipt {
    pub mode: SettleMode,
    pub settled: bool,
    pub waited_ms: u64,
    pub frames_observed: u32,
    pub changed_from_baseline: bool,
    pub frame: SimSessionFrame,
}

/// Reason a cached [`SimSession`] was evicted from [`SimSessionManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionInvalidationReason {
    /// Simulator rebooted to a new boot generation or failed live boot verification.
    StaleOrRebooted,
    /// Normal session teardown (idle reap, explicit disconnect/ReleaseLease, or daemon exit).
    NormalTeardown,
}

/// Pluggable OS/test backend driving a persistent per-UDID [`SimSession`].
pub trait SimSessionBackend: Send + Sync + 'static {
    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo>;

    fn execute_gesture(
        &self,
        udid: &SimUdid,
        gesture: &SimSessionGesture,
    ) -> Result<SimGestureReceipt>;

    /// Execute a gesture targeting a specific display on multi-display simulators (e.g. iPhone Duo
    /// `"primary"` / `"primary-1"` / `"inner"` / `"unfolded"`).
    ///
    /// Backends that do not override this method (including display-unaware `axe` fallback) refuse
    /// non-primary displays explicitly rather than silently delivering inner-display coordinates to
    /// the primary screen.
    fn execute_gesture_on_display(
        &self,
        udid: &SimUdid,
        gesture: &SimSessionGesture,
        display: Option<SimDisplayTarget>,
    ) -> Result<SimGestureReceipt> {
        if let Some(disp) = display.filter(|d| d.is_non_primary()) {
            bail!(
                "cannot execute gesture on non-primary display '{disp}' for {udid} via display-unaware backend (`axe` does not support `--display` targeting; native CoreSimulator HID is required)"
            );
        }
        self.execute_gesture(udid, gesture)
    }

    /// Capture one frame of `display` (`None`: the default display).
    fn capture_png_frame(
        &self,
        udid: &SimUdid,
        seq: u64,
        display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame>;

    fn ensure_png_bytes(&self, udid: &SimUdid, frame: &SimSessionFrame) -> Result<Bytes> {
        if frame.content_type == "image/png" {
            return Ok(frame.bytes.clone());
        }
        Ok(self.capture_png_frame(udid, frame.seq, None)?.bytes)
    }

    fn poll_interval(&self) -> Duration {
        Duration::from_millis(45)
    }

    /// Longest one gesture may take in [`Self::execute_gesture_on_display`] before the session
    /// gives up on it (the longest regular gesture, a 10 s drag, and the 60 s wait for another
    /// gesture's HID connection both fit).
    fn gesture_exec_limit(&self) -> Duration {
        Duration::from_secs(90)
    }

    fn spawn_frame_pump(
        &self,
        _udid: &SimUdid,
        _seq_counter: Arc<AtomicU64>,
        _tx: watch::Sender<Option<SimSessionFrame>>,
        _stop_rx: watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        None
    }

    /// Return an opaque per-boot identity token for a currently booted simulator, or `Ok(None)`
    /// when the backend does not track simulator boot generations natively.
    ///
    /// Returning `Err(_)` indicates that the simulator is no longer `Booted` (e.g. Shutdown or
    /// erased), causing [`SimSessionManager`] to evict any cached session immediately.
    fn boot_generation(&self, _udid: &SimUdid) -> Result<Option<String>> {
        Ok(None)
    }

    /// Hook called whenever [`SimSessionManager`] or [`SimSession`] evicts or replaces a session
    /// (simulator reboot, shutdown, explicit disconnect, or idle reap).
    ///
    /// Invoked on a blocking thread by async callers so implementations may acquire `std::sync`
    /// locks or touch the filesystem without stalling tokio worker threads.
    fn on_session_invalidated(&self, _udid: &SimUdid, _reason: SessionInvalidationReason) {}
}

struct QueuedGesture {
    gesture: SimSessionGesture,
    display: Option<SimDisplayTarget>,
    reply: oneshot::Sender<Result<SimGestureReceipt>>,
}

/// Active persistent session for a single booted Simulator UDID.
pub struct SimSession {
    udid: SimUdid,
    boot_generation: Option<String>,
    epoch: Instant,
    last_active_ms: AtomicU64,
    seq_counter: Arc<AtomicU64>,
    boot_cache: StdMutex<Option<BootedSimInfo>>,
    backend: Arc<dyn SimSessionBackend>,
    gesture_tx: mpsc::Sender<QueuedGesture>,
    frame_tx: watch::Sender<Option<SimSessionFrame>>,
    frame_rx: watch::Receiver<Option<SimSessionFrame>>,
    pump_slot: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stop_tx: watch::Sender<bool>,
    worker_handle: tokio::task::JoinHandle<()>,
}

impl SimSession {
    fn start(udid: SimUdid, backend: Arc<dyn SimSessionBackend>) -> Result<Arc<Self>> {
        let booted_info = backend.verify_booted(&udid)?;
        let boot_generation = backend.boot_generation(&udid)?;
        let epoch = Instant::now();
        let seq_counter = Arc::new(AtomicU64::new(1));
        let (frame_tx, frame_rx) = watch::channel::<Option<SimSessionFrame>>(None);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (gesture_tx, mut gesture_rx) = mpsc::channel::<QueuedGesture>(64);

        let worker_udid = udid.clone();
        let worker_backend = Arc::clone(&backend);
        let mut worker_stop = stop_rx.clone();

        let exec_limit = backend.gesture_exec_limit();
        let worker_handle = tokio::spawn(async move {
            loop {
                let maybe_cmd = tokio::select! {
                    biased;
                    _ = worker_stop.changed() => {
                        if *worker_stop.borrow() {
                            break;
                        }
                        continue;
                    }
                    cmd = gesture_rx.recv() => cmd,
                };
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                // The requester gave up (its deadline passed or its client disconnected): input
                // sent now would land long after anyone expected it.
                if cmd.reply.is_closed() {
                    continue;
                }
                let exec_udid = worker_udid.clone();
                let exec_backend = Arc::clone(&worker_backend);
                let gesture = cmd.gesture;
                let display = cmd.display;
                let task = tokio::task::spawn_blocking(move || {
                    exec_backend.execute_gesture_on_display(&exec_udid, &gesture, display)
                });
                match tokio::time::timeout(exec_limit, task).await {
                    Ok(joined) => {
                        let res = joined.unwrap_or_else(|e| {
                            Err(anyhow::anyhow!("gesture worker task panicked: {e}"))
                        });
                        let _ = cmd.reply.send(res);
                    }
                    Err(_) => {
                        let busy = || {
                            crate::error::SimError::err(
                                "device_busy",
                                format!(
                                    "a gesture on simulator {worker_udid} has not returned for {}s; CoreSimulator is not responding, so queued input is dropped instead of being sent late",
                                    exec_limit.as_secs()
                                ),
                            )
                        };
                        let _ = cmd.reply.send(Err(busy()));
                        // Fail everything queued behind the stuck gesture and end this worker;
                        // the next request finds the session dead and connects a new one.
                        gesture_rx.close();
                        while let Ok(queued) = gesture_rx.try_recv() {
                            let _ = queued.reply.send(Err(busy()));
                        }
                        break;
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            udid,
            boot_generation,
            epoch,
            last_active_ms: AtomicU64::new(0),
            seq_counter,
            boot_cache: StdMutex::new(Some(booted_info)),
            backend,
            gesture_tx,
            frame_tx,
            frame_rx,
            pump_slot: Mutex::new(None),
            stop_tx,
            worker_handle,
        }))
    }

    pub fn udid(&self) -> &SimUdid {
        &self.udid
    }

    pub fn boot_generation(&self) -> Option<&str> {
        self.boot_generation.as_deref()
    }

    /// `false` once the gesture worker ended (a gesture got stuck past its limit).
    pub fn gesture_worker_alive(&self) -> bool {
        !self.worker_handle.is_finished()
    }

    async fn abort_pump(&self) {
        let mut slot = self.pump_slot.lock().await;
        if let Some(h) = slot.take() {
            h.abort();
        }
    }

    fn touch(&self) {
        let ms = self.epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        self.last_active_ms.store(ms, Ordering::Relaxed);
    }

    pub fn idle_duration(&self) -> Duration {
        let last = self.last_active_ms.load(Ordering::Relaxed);
        let now = self.epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Duration::from_millis(now.saturating_sub(last))
    }

    /// Return cached `BootedSimInfo` without spawning `simctl list`, re-probing only if cleared.
    pub async fn booted_info(&self) -> Result<BootedSimInfo> {
        self.touch();
        if let Some(cached) = self
            .boot_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Ok(cached);
        }
        let udid = self.udid.clone();
        let backend = Arc::clone(&self.backend);
        let fresh = tokio::task::spawn_blocking(move || backend.verify_booted(&udid))
            .await
            .map_err(|e| anyhow::anyhow!("verify_booted task failed: {e}"))??;
        *self.boot_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        Ok(fresh)
    }

    pub fn frame_watch(&self) -> watch::Receiver<Option<SimSessionFrame>> {
        self.touch();
        self.frame_rx.clone()
    }

    async fn ensure_pump_started(&self) -> bool {
        let mut guard = self.pump_slot.lock().await;
        if let Some(ref handle) = *guard
            && !handle.is_finished()
        {
            return true;
        }
        if let Some(handle) = self.backend.spawn_frame_pump(
            &self.udid,
            Arc::clone(&self.seq_counter),
            self.frame_tx.clone(),
            self.stop_tx.subscribe(),
        ) {
            *guard = Some(handle);
            true
        } else {
            false
        }
    }

    /// Capture an immediate PNG frame and publish it into the session's `watch` channel.
    pub async fn capture_fresh_png(&self) -> Result<SimSessionFrame> {
        self.capture_fresh_png_on(None).await
    }

    /// Capture an immediate PNG frame of `display`. Frames of the default display are published
    /// into the session's `watch` channel; frames of another display are not, since the pump
    /// streams the default display only.
    pub async fn capture_fresh_png_on(
        &self,
        display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        self.touch();
        let seq = self.seq_counter.fetch_add(1, Ordering::Relaxed);
        let udid = self.udid.clone();
        let backend = Arc::clone(&self.backend);
        let res =
            tokio::task::spawn_blocking(move || backend.capture_png_frame(&udid, seq, display))
                .await
                .map_err(|e| anyhow::anyhow!("capture_png_frame task failed: {e}"))?;
        match res {
            Ok(frame) => {
                if !crate::display::is_non_primary(display) {
                    let _ = self.frame_tx.send(Some(frame.clone()));
                }
                Ok(frame)
            }
            Err(err) => {
                *self.boot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
                Err(err)
            }
        }
    }

    /// Return the latest frame from the `watch` channel if fresh within `max_age`, else capture one.
    pub async fn latest_or_capture_frame(&self, max_age: Duration) -> Result<SimSessionFrame> {
        self.touch();
        let _ = self.ensure_pump_started().await;
        if let Some(existing) = self.frame_rx.borrow().clone()
            && existing.captured_at.elapsed() <= max_age
        {
            return Ok(existing);
        }
        self.capture_fresh_png().await
    }

    /// Return lossless PNG bytes for a [`SimSessionFrame`] (converting in-process if streamed as JPEG).
    pub async fn frame_to_png_bytes(&self, frame: &SimSessionFrame) -> Result<Bytes> {
        if frame.content_type == "image/png" {
            return Ok(frame.bytes.clone());
        }
        let udid = self.udid.clone();
        let backend = Arc::clone(&self.backend);
        let cloned = frame.clone();
        tokio::task::spawn_blocking(move || backend.ensure_png_bytes(&udid, &cloned))
            .await
            .map_err(|e| anyhow::anyhow!("frame_to_png_bytes task failed: {e}"))?
    }

    /// Enqueue and execute a gesture strictly in FIFO order for this `SimUdid`, then optionally
    /// wait for the screen to settle using 16x16 luminance perceptual hashing.
    pub async fn dispatch_gesture(
        &self,
        gesture: SimSessionGesture,
        settle: SettleMode,
    ) -> Result<(SimGestureReceipt, Option<SettleReceipt>)> {
        self.dispatch_gesture_on_display(gesture, None, settle)
            .await
    }

    /// Like [`Self::dispatch_gesture`], threading an optional display target (e.g. iPhone Duo
    /// `"inner"` / `"unfolded"` / `"primary-1"`) into HID coordinate normalization.
    pub async fn dispatch_gesture_on_display(
        &self,
        gesture: SimSessionGesture,
        display: Option<SimDisplayTarget>,
        settle: SettleMode,
    ) -> Result<(SimGestureReceipt, Option<SettleReceipt>)> {
        self.touch();
        if let Some(expected_gen) = self.boot_generation.as_deref() {
            let check_udid = self.udid.clone();
            let check_backend = Arc::clone(&self.backend);
            let live_res =
                tokio::task::spawn_blocking(move || check_backend.boot_generation(&check_udid))
                    .await
                    .map_err(|e| anyhow::anyhow!("boot_generation check task failed: {e}"))?;
            let matches = match &live_res {
                Ok(Some(live)) => live == expected_gen,
                _ => false,
            };
            if !matches {
                self.abort_pump().await;
                *self.boot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
                let inv_udid = self.udid.clone();
                let inv_backend = Arc::clone(&self.backend);
                let _ = tokio::task::spawn_blocking(move || {
                    inv_backend.on_session_invalidated(
                        &inv_udid,
                        SessionInvalidationReason::StaleOrRebooted,
                    );
                })
                .await;
                match live_res {
                    Err(err) => return Err(err),
                    Ok(_) => bail!(
                        "simulator {} boot generation changed; session must reconnect",
                        self.udid
                    ),
                }
            }
        }
        let _ = self.booted_info().await?;

        let baseline_hash = if settle == SettleMode::None {
            None
        } else if crate::display::is_non_primary(display) {
            self.capture_fresh_png_on(display)
                .await
                .ok()
                .map(|f| f.luma)
        } else {
            let _ = self.ensure_pump_started().await;
            let cached = self.frame_rx.borrow().as_ref().map(|f| f.luma);
            match cached {
                Some(h) => Some(h),
                None => self.capture_fresh_png().await.ok().map(|f| f.luma),
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        self.gesture_tx
            .send(QueuedGesture {
                gesture,
                display,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("simulator session {} is closed", self.udid))?;

        let receipt = match reply_rx.await {
            Ok(Ok(r)) => r,
            Ok(Err(err)) => {
                *self.boot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
                return Err(err);
            }
            Err(_) => bail!("simulator session {} dropped gesture reply", self.udid),
        };

        let settle_receipt = if settle == SettleMode::None {
            None
        } else {
            Some(
                self.wait_for_settle_on(baseline_hash.as_ref(), settle, display)
                    .await?,
            )
        };

        Ok((receipt, settle_receipt))
    }

    /// Wait for the simulator framebuffer to settle according to `settle` using 16x16 luminance
    /// perceptual hashes across streamed `watch` frames (or fallback `simctl io` captures).
    pub async fn wait_for_settle(
        &self,
        baseline: Option<&LumaHash16x16>,
        settle: SettleMode,
    ) -> Result<SettleReceipt> {
        self.wait_for_settle_on(baseline, settle, None).await
    }

    /// [`Self::wait_for_settle`] on `display`. Another display than the default one is polled
    /// directly; the frame pump streams the default display only, and an iPhone Duo's cover
    /// display is dark while the inner one changes.
    pub async fn wait_for_settle_on(
        &self,
        baseline: Option<&LumaHash16x16>,
        settle: SettleMode,
        display: Option<SimDisplayTarget>,
    ) -> Result<SettleReceipt> {
        self.touch();
        let started = Instant::now();
        let other_display = crate::display::is_non_primary(display);
        match settle {
            SettleMode::None => {
                let frame = if other_display {
                    self.capture_fresh_png_on(display).await?
                } else {
                    self.latest_or_capture_frame(Duration::from_millis(250))
                        .await?
                };
                let changed = baseline.is_some_and(|b| !b.frames_match(&frame.luma));
                Ok(SettleReceipt {
                    mode: settle,
                    settled: true,
                    waited_ms: started.elapsed().as_millis() as u64,
                    frames_observed: 1,
                    changed_from_baseline: changed,
                    frame,
                })
            }
            SettleMode::FirstChange { max_wait_ms } => {
                let pump_active = !other_display && self.ensure_pump_started().await;
                let mut rx = self.frame_rx.clone();
                let start_seq = rx.borrow().as_ref().map(|f| f.seq).unwrap_or(0);
                let base_hash = match baseline {
                    Some(&h) => h,
                    None => self.capture_fresh_png_on(display).await?.luma,
                };
                let deadline = tokio::time::Instant::now() + Duration::from_millis(max_wait_ms);
                let mut observed = 0u32;
                let mut last_frame: Option<SimSessionFrame> = None;

                loop {
                    let next = self
                        .next_settle_frame(
                            &mut rx,
                            start_seq,
                            observed,
                            pump_active,
                            deadline,
                            display,
                        )
                        .await?;
                    let Some(frame) = next else {
                        let final_frame = match last_frame {
                            Some(f) => f,
                            None => self.capture_fresh_png_on(display).await?,
                        };
                        let changed = !base_hash.frames_match(&final_frame.luma);
                        return Ok(SettleReceipt {
                            mode: settle,
                            settled: changed,
                            waited_ms: started.elapsed().as_millis() as u64,
                            frames_observed: observed.max(1),
                            changed_from_baseline: changed,
                            frame: final_frame,
                        });
                    };
                    observed += 1;
                    if !base_hash.frames_match(&frame.luma) {
                        return Ok(SettleReceipt {
                            mode: settle,
                            settled: true,
                            waited_ms: started.elapsed().as_millis() as u64,
                            frames_observed: observed,
                            changed_from_baseline: true,
                            frame,
                        });
                    }
                    last_frame = Some(frame);
                }
            }
            SettleMode::Stable {
                quiet_ms,
                max_wait_ms,
            } => {
                let pump_active = !other_display && self.ensure_pump_started().await;
                let mut rx = self.frame_rx.clone();
                let start_seq = rx.borrow().as_ref().map(|f| f.seq).unwrap_or(0);
                let deadline = tokio::time::Instant::now() + Duration::from_millis(max_wait_ms);
                let quiet_dur = Duration::from_millis(quiet_ms);

                let mut observed = 0u32;
                let mut anchor_frame: Option<SimSessionFrame> = None;
                let mut stable_since = Instant::now();
                let mut matching_after_anchor = 0u32;

                loop {
                    let next = self
                        .next_settle_frame(
                            &mut rx,
                            start_seq,
                            observed,
                            pump_active,
                            deadline,
                            display,
                        )
                        .await?;
                    let Some(frame) = next else {
                        let final_frame = match anchor_frame {
                            Some(f) => f,
                            None => self.capture_fresh_png_on(display).await?,
                        };
                        let changed = baseline.is_some_and(|b| !b.frames_match(&final_frame.luma));
                        return Ok(SettleReceipt {
                            mode: settle,
                            settled: matching_after_anchor >= 1,
                            waited_ms: started.elapsed().as_millis() as u64,
                            frames_observed: observed.max(1),
                            changed_from_baseline: changed,
                            frame: final_frame,
                        });
                    };
                    observed += 1;
                    match anchor_frame {
                        Some(ref prev) if prev.luma.frames_match(&frame.luma) => {
                            matching_after_anchor += 1;
                            let quiet_elapsed =
                                frame.captured_at.saturating_duration_since(stable_since);
                            if quiet_elapsed >= quiet_dur
                                || (!pump_active && matching_after_anchor >= 1)
                            {
                                let changed =
                                    baseline.is_some_and(|b| !b.frames_match(&frame.luma));
                                return Ok(SettleReceipt {
                                    mode: settle,
                                    settled: true,
                                    waited_ms: started.elapsed().as_millis() as u64,
                                    frames_observed: observed,
                                    changed_from_baseline: changed,
                                    frame,
                                });
                            }
                            anchor_frame = Some(frame);
                        }
                        _ => {
                            stable_since = frame.captured_at;
                            anchor_frame = Some(frame);
                            matching_after_anchor = 0;
                        }
                    }
                }
            }
        }
    }

    async fn frame_is_near_uniform(&self, frame: &SimSessionFrame) -> bool {
        if frame.content_type == "image/png" {
            return crate::capture::is_near_uniform_frame(&frame.bytes);
        }
        match self.frame_to_png_bytes(frame).await {
            Ok(png) => crate::capture::is_near_uniform_frame(&png),
            Err(_) => true,
        }
    }

    /// Wait up to `max_wait_ms` for the simulator framebuffer to show non-blank app content and
    /// remain visually quiet for `quiet_ms`.
    ///
    /// Unlike [`Self::wait_for_settle`] with [`SettleMode::Stable`], blank/uniform frames (such as
    /// a solid white launch window) never start the quiet window or finish the wait early, so a
    /// caller's `settle_ms` budget is honored while waiting for the app's first rendered frame.
    pub async fn wait_for_non_blank_settle(
        &self,
        quiet_ms: u64,
        max_wait_ms: u64,
    ) -> Result<SettleReceipt> {
        self.touch();
        let started = Instant::now();
        let mode = SettleMode::Stable {
            quiet_ms,
            max_wait_ms,
        };
        let pump_active = self.ensure_pump_started().await;
        let mut rx = self.frame_rx.clone();
        let start_seq = rx.borrow().as_ref().map(|f| f.seq).unwrap_or(0);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(max_wait_ms);
        let quiet_dur = Duration::from_millis(quiet_ms);

        let mut observed = 0u32;
        let mut anchor_frame: Option<SimSessionFrame> = None;
        let mut last_frame: Option<SimSessionFrame> = None;
        let mut stable_since = Instant::now();
        let mut matching_after_anchor = 0u32;

        loop {
            let next = self
                .next_settle_frame(&mut rx, start_seq, observed, pump_active, deadline, None)
                .await?;
            let Some(frame) = next else {
                let final_frame = match anchor_frame.or(last_frame) {
                    Some(f) => f,
                    None => self.capture_fresh_png().await?,
                };
                let non_blank = !self.frame_is_near_uniform(&final_frame).await;
                return Ok(SettleReceipt {
                    mode,
                    settled: non_blank && matching_after_anchor >= 1,
                    waited_ms: started.elapsed().as_millis() as u64,
                    frames_observed: observed.max(1),
                    changed_from_baseline: false,
                    frame: final_frame,
                });
            };
            observed += 1;
            if self.frame_is_near_uniform(&frame).await {
                // Blank/uniform frame: keep polling until `deadline` rather than settling early.
                anchor_frame = None;
                matching_after_anchor = 0;
                last_frame = Some(frame);
                continue;
            }
            last_frame = Some(frame.clone());
            match anchor_frame {
                Some(ref prev) if prev.luma.frames_match(&frame.luma) => {
                    matching_after_anchor += 1;
                    let quiet_elapsed = frame.captured_at.saturating_duration_since(stable_since);
                    if quiet_elapsed >= quiet_dur {
                        return Ok(SettleReceipt {
                            mode,
                            settled: true,
                            waited_ms: started.elapsed().as_millis() as u64,
                            frames_observed: observed,
                            changed_from_baseline: false,
                            frame,
                        });
                    }
                    anchor_frame = Some(frame);
                }
                _ => {
                    stable_since = frame.captured_at;
                    anchor_frame = Some(frame);
                    matching_after_anchor = 0;
                }
            }
        }
    }

    async fn next_settle_frame(
        &self,
        rx: &mut watch::Receiver<Option<SimSessionFrame>>,
        start_seq: u64,
        observed: u32,
        pump_active: bool,
        deadline: tokio::time::Instant,
        display: Option<SimDisplayTarget>,
    ) -> Result<Option<SimSessionFrame>> {
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        if pump_active {
            if observed == 0
                && let Some(cur) = rx.borrow_and_update().clone()
                && cur.seq > start_seq
            {
                return Ok(Some(cur));
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => Ok(rx.borrow_and_update().clone()),
                _ => Ok(None),
            }
        } else {
            if observed > 0 {
                let mut tick = tokio::time::interval(self.backend.poll_interval());
                tick.tick().await;
                if tokio::time::timeout_at(deadline, tick.tick())
                    .await
                    .is_err()
                {
                    return Ok(None);
                }
            }
            match tokio::time::timeout_at(deadline, self.capture_fresh_png_on(display)).await {
                Ok(Ok(f)) => Ok(Some(f)),
                Ok(Err(e)) => Err(e),
                Err(_) => Ok(None),
            }
        }
    }

    pub fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        self.worker_handle.abort();
        if let Ok(mut slot) = self.pump_slot.try_lock()
            && let Some(h) = slot.take()
        {
            h.abort();
        }
    }
}

impl Drop for SimSession {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.worker_handle.abort();
        if let Ok(mut slot) = self.pump_slot.try_lock()
            && let Some(h) = slot.take()
        {
            h.abort();
        }
    }
}

/// Manager owning persistent per-UDID [`SimSession`] instances and an automatic idle reaper.
pub struct SimSessionManager {
    sessions: Mutex<HashMap<SimUdid, Arc<SimSession>>>,
    backend: Arc<dyn SimSessionBackend>,
    idle_timeout: Duration,
    reconnect_count: AtomicU64,
    reaper_stop_tx: watch::Sender<bool>,
    reaper_handle: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Default for SimSessionManager {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_IDLE_TIMEOUT)
    }
}

impl SimSessionManager {
    pub fn new(idle_timeout: Duration) -> Self {
        Self::with_backend(Arc::new(SystemSimSessionBackend::default()), idle_timeout)
    }

    pub fn with_backend(backend: Arc<dyn SimSessionBackend>, idle_timeout: Duration) -> Self {
        let (reaper_stop_tx, _) = watch::channel(false);
        Self {
            sessions: Mutex::new(HashMap::new()),
            backend,
            idle_timeout,
            reconnect_count: AtomicU64::new(0),
            reaper_stop_tx,
            reaper_handle: StdMutex::new(None),
        }
    }

    /// Number of times a stale cached session was evicted and replaced after a simulator reboot.
    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::Relaxed)
    }

    async fn notify_invalidated(&self, udid: &SimUdid, reason: SessionInvalidationReason) {
        let inv_udid = udid.clone();
        let inv_backend = Arc::clone(&self.backend);
        let _ = tokio::task::spawn_blocking(move || {
            inv_backend.on_session_invalidated(&inv_udid, reason);
        })
        .await;
    }

    async fn evict_session_if_same(
        &self,
        udid: &SimUdid,
        expected: &Arc<SimSession>,
        reason: SessionInvalidationReason,
    ) -> bool {
        let removed = {
            let mut map = self.sessions.lock().await;
            if map.get(udid).is_some_and(|cur| Arc::ptr_eq(cur, expected)) {
                map.remove(udid)
            } else {
                None
            }
        };
        if let Some(sess) = removed {
            sess.shutdown();
            self.notify_invalidated(udid, reason).await;
            true
        } else {
            false
        }
    }

    fn ensure_reaper_spawned(self: &Arc<Self>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut guard = self.reaper_handle.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let weak = Arc::downgrade(self);
        let period =
            (self.idle_timeout / 2).clamp(Duration::from_millis(50), Duration::from_secs(15));
        let mut stop_rx = self.reaper_stop_tx.subscribe();
        *guard = Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let Some(mgr) = weak.upgrade() else {
                            break;
                        };
                        let _ = mgr.reap_idle_sessions().await;
                    }
                }
            }
        }));
    }

    fn generations_match(cached: Option<&str>, live: Option<&str>) -> bool {
        match (cached, live) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    async fn probe_boot_generation(&self, udid: &SimUdid) -> Result<Option<String>> {
        let probe_udid = udid.clone();
        let probe_backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || probe_backend.boot_generation(&probe_udid))
            .await
            .map_err(|e| anyhow::anyhow!("boot_generation task failed: {e}"))?
    }

    /// Return the cached [`SimSession`] for `raw_udid`, or create/reconnect one if absent or if
    /// the simulator's live boot generation changed (e.g., after shutdown/reboot).
    ///
    /// Returns `(session, reconnected)` where `reconnected == true` when a stale pre-reboot
    /// session was evicted and replaced.
    pub async fn get_or_connect_checked(
        self: &Arc<Self>,
        raw_udid: &str,
    ) -> Result<(Arc<SimSession>, bool)> {
        let udid = SimUdid::parse(raw_udid)?;
        self.ensure_reaper_spawned();

        let mut reconnected = false;
        for _attempt in 0..3 {
            let existing = {
                let map = self.sessions.lock().await;
                map.get(&udid).cloned()
            };

            if let Some(sess) = existing {
                match self.probe_boot_generation(&udid).await {
                    Ok(live_gen) => {
                        if Self::generations_match(sess.boot_generation(), live_gen.as_deref())
                            && sess.gesture_worker_alive()
                        {
                            sess.touch();
                            return Ok((sess, reconnected));
                        }
                        if self
                            .evict_session_if_same(
                                &udid,
                                &sess,
                                SessionInvalidationReason::StaleOrRebooted,
                            )
                            .await
                        {
                            self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                        }
                        reconnected = true;
                    }
                    Err(err) => {
                        self.evict_session_if_same(
                            &udid,
                            &sess,
                            SessionInvalidationReason::StaleOrRebooted,
                        )
                        .await;
                        return Err(err);
                    }
                }
            }

            let create_udid = udid.clone();
            let backend = Arc::clone(&self.backend);
            let created =
                tokio::task::spawn_blocking(move || SimSession::start(create_udid, backend))
                    .await
                    .map_err(|e| anyhow::anyhow!("SimSession::start task failed: {e}"))??;

            // Fast path: insert if slot is empty, or keep `raced` if both match the same boot.
            let collided = {
                let mut map = self.sessions.lock().await;
                match map.get(&udid) {
                    None => {
                        map.insert(udid.clone(), Arc::clone(&created));
                        return Ok((created, reconnected));
                    }
                    Some(raced) if raced.boot_generation() == created.boot_generation() => {
                        let winner = Arc::clone(raced);
                        drop(map);
                        created.shutdown();
                        winner.touch();
                        return Ok((winner, reconnected));
                    }
                    Some(raced) => Arc::clone(raced),
                }
            };

            // Concurrent-creation mismatch (`raced.boot_generation() != created.boot_generation()`):
            // re-check live boot generation instead of blindly letting a slower pre-reboot creator
            // overwrite a newer session already installed by another task.
            let live_gen = match self.probe_boot_generation(&udid).await {
                Ok(g) => g,
                Err(err) => {
                    created.shutdown();
                    self.evict_session_if_same(
                        &udid,
                        &collided,
                        SessionInvalidationReason::StaleOrRebooted,
                    )
                    .await;
                    return Err(err);
                }
            };

            let raced_matches_live =
                Self::generations_match(collided.boot_generation(), live_gen.as_deref());
            let created_matches_live =
                Self::generations_match(created.boot_generation(), live_gen.as_deref());

            if raced_matches_live {
                created.shutdown();
                collided.touch();
                return Ok((collided, reconnected));
            }
            if created_matches_live {
                let evicted_raced = {
                    let mut map = self.sessions.lock().await;
                    match map.get(&udid) {
                        Some(cur) if Arc::ptr_eq(cur, &collided) => {
                            map.insert(udid.clone(), Arc::clone(&created))
                        }
                        Some(cur) if cur.boot_generation() == created.boot_generation() => {
                            let winner = Arc::clone(cur);
                            drop(map);
                            created.shutdown();
                            winner.touch();
                            return Ok((winner, true));
                        }
                        None => {
                            map.insert(udid.clone(), Arc::clone(&created));
                            None
                        }
                        Some(_) => {
                            // Another task already installed a different session; retry once.
                            drop(map);
                            created.shutdown();
                            reconnected = true;
                            continue;
                        }
                    }
                };
                if let Some(old) = evicted_raced {
                    old.shutdown();
                    self.notify_invalidated(&udid, SessionInvalidationReason::StaleOrRebooted)
                        .await;
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                    return Ok((created, true));
                }
                return Ok((created, reconnected));
            }

            // Neither `raced` nor `created` matches the latest live boot (back-to-back reboot):
            // evict `collided`, drop `created`, and loop to connect for the live boot.
            created.shutdown();
            if self
                .evict_session_if_same(&udid, &collided, SessionInvalidationReason::StaleOrRebooted)
                .await
            {
                self.reconnect_count.fetch_add(1, Ordering::Relaxed);
            }
            reconnected = true;
        }

        bail!(
            "simulator {} rebooted repeatedly while connecting session",
            udid
        )
    }

    /// Return the cached [`SimSession`] for `raw_udid`, or create/reconnect one if absent or stale.
    pub async fn get_or_connect(self: &Arc<Self>, raw_udid: &str) -> Result<Arc<SimSession>> {
        self.get_or_connect_checked(raw_udid).await.map(|(s, _)| s)
    }

    /// Reap and shut down any session idle for at least `idle_timeout`, returning reaped UDIDs.
    pub async fn reap_idle_sessions(&self) -> Vec<SimUdid> {
        self.reap_sessions_idle_for(self.idle_timeout).await
    }

    /// Reap and shut down any session idle for at least `threshold`.
    pub async fn reap_sessions_idle_for(&self, threshold: Duration) -> Vec<SimUdid> {
        let mut map = self.sessions.lock().await;
        let stale: Vec<SimUdid> = map
            .iter()
            .filter(|(_, sess)| sess.idle_duration() >= threshold)
            .map(|(u, _)| u.clone())
            .collect();
        for u in &stale {
            if let Some(sess) = map.remove(u) {
                sess.shutdown();
            }
        }
        drop(map);
        for u in &stale {
            self.notify_invalidated(u, SessionInvalidationReason::NormalTeardown)
                .await;
        }
        stale
    }

    /// Active session count currently held in memory.
    pub async fn active_session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }

    /// Configured inactivity timeout before sessions are reaped.
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Snapshot of currently warm simulator UDIDs held in memory.
    pub async fn active_udids(&self) -> Vec<SimUdid> {
        self.sessions.lock().await.keys().cloned().collect()
    }

    /// Disconnect and shut down a single session if present.
    pub async fn disconnect(&self, raw_udid: &str) -> bool {
        let Ok(udid) = SimUdid::parse(raw_udid) else {
            return false;
        };
        let removed = {
            let mut map = self.sessions.lock().await;
            map.remove(&udid)
        };
        if let Some(sess) = removed {
            sess.shutdown();
            self.notify_invalidated(&udid, SessionInvalidationReason::NormalTeardown)
                .await;
            true
        } else {
            false
        }
    }

    /// Explicitly tear down all active simulator sessions and abort their frame pumps.
    pub async fn shutdown_all(&self) {
        let drained: Vec<(SimUdid, Arc<SimSession>)> = {
            let mut map = self.sessions.lock().await;
            map.drain().collect()
        };
        for (udid, sess) in drained {
            sess.shutdown();
            self.notify_invalidated(&udid, SessionInvalidationReason::NormalTeardown)
                .await;
        }
    }
}

impl Drop for SimSessionManager {
    fn drop(&mut self) {
        let _ = self.reaper_stop_tx.send(true);
        if let Ok(mut guard) = self.reaper_handle.lock()
            && let Some(h) = guard.take()
        {
            h.abort();
        }
        if let Ok(mut map) = self.sessions.try_lock() {
            for (_, sess) in map.drain() {
                sess.shutdown();
            }
        }
    }
}
