//! `SimSessionBackend` that sends gestures through the warm native HID pool and falls back to
//! `axe` + `simctl` when native HID is unavailable.

use super::*;

/// Default touch dwell for native HID tap (ms): long enough for Liquid Glass SwiftUI buttons
/// while keeping total CLI tap round-trip around ~90ms.
/// Dwell duration (ms) for native HID touch taps (80ms matches iOS 26/27 Liquid Glass button
/// recognition while keeping median end-to-end CLI tap latency near ~110ms).
const NATIVE_TAP_DWELL_MS: u64 = 80;

/// [`SimSessionBackend`] combining warm in-process `SimulatorKit` HID (`NativeHidPool`) with
/// automatic `SystemSimSessionBackend` (`axe` + `simctl`) fallback and live `axe stream-video`
/// watch-channel framing.
pub struct DaemonSimSessionBackend {
    native_hid: Arc<NativeHidPool>,
    fallback: SystemSimSessionBackend,
}

impl DaemonSimSessionBackend {
    pub fn new(native_hid: Arc<NativeHidPool>) -> Self {
        Self {
            native_hid,
            fallback: SystemSimSessionBackend::default(),
        }
    }
}

pub(super) fn dispatch_button_native_or_fallback<FInvalidate, FFallback>(
    udid: &SimUdid,
    native_attempt: Result<String>,
    invalidate: FInvalidate,
    fallback: FFallback,
) -> Result<(String, String)>
where
    FInvalidate: FnOnce(),
    FFallback: FnOnce() -> Result<String>,
{
    match native_attempt {
        Ok(detail) => {
            invalidate_tree_cache(udid.as_str());
            Ok(("simulator_daemon_native_hid".to_string(), detail))
        }
        Err(err) => {
            invalidate();
            if !should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid.as_str());
                return Err(err);
            }
            let detail = fallback()?;
            Ok(("simulator_daemon_axe".to_string(), detail))
        }
    }
}

pub(super) fn dispatch_native_or_fallback<FInvalidate, FFallback>(
    udid: &SimUdid,
    native_attempt: Option<Result<String>>,
    invalidate: FInvalidate,
    fallback: FFallback,
) -> Result<SimGestureReceipt>
where
    FInvalidate: FnOnce(),
    FFallback: FnOnce() -> Result<SimGestureReceipt>,
{
    // A gesture can rotate the app or change the posture; the next one re-reads the orientation
    // instead of reusing the cached transform.
    crate::display::invalidate_live_transform(udid.as_str());
    match native_attempt {
        Some(Ok(summary)) => {
            invalidate_tree_cache(udid.as_str());
            Ok(SimGestureReceipt {
                udid: udid.clone(),
                driver: "simulator_daemon_native_hid".to_string(),
                command_summary: summary,
            })
        }
        Some(Err(err)) => {
            invalidate();
            if !should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid.as_str());
                return Err(err);
            }
            fallback()
        }
        None => fallback(),
    }
}

/// UI size in points of `display` as the device shows it now: the live transform's oriented size
/// (a landscape iPhone reports its landscape width), or the static default when the live
/// transform could not be read.
pub(super) fn viewport_for_display(
    info: &BootedSimInfo,
    display: Option<SimDisplayTarget>,
    live: Option<&crate::display::LiveTransform>,
) -> (f64, f64) {
    if let Some(live) = live {
        return live.ui_size_pt();
    }
    if info.is_iphone_duo
        && let Some(d) = display
    {
        return SimPlatformFamily::Ios.default_viewport_for_display(&info.device_type_id, Some(d));
    }
    (
        f64::from(info.viewport_width_pt),
        f64::from(info.viewport_height_pt),
    )
}

/// Live transform of `display`, read off the async runtime.
pub(super) async fn live_transform_async(
    udid: &SimUdid,
    display: Option<SimDisplayTarget>,
) -> Option<crate::display::LiveTransform> {
    let u = udid.as_str().to_string();
    tokio::task::spawn_blocking(move || crate::display::live_transform(&u, display).ok())
        .await
        .ok()
        .flatten()
}

impl SimSessionBackend for DaemonSimSessionBackend {
    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
        if let Ok(info) = self.native_hid.resolve_booted_device(udid.as_str()) {
            return Ok(info);
        }
        self.fallback.verify_booted(udid)
    }

    fn execute_gesture(
        &self,
        udid: &SimUdid,
        gesture: &SimSessionGesture,
    ) -> Result<SimGestureReceipt> {
        self.execute_gesture_on_display(udid, gesture, None)
    }

    fn execute_gesture_on_display(
        &self,
        udid: &SimUdid,
        gesture: &SimSessionGesture,
        display: Option<SimDisplayTarget>,
    ) -> Result<SimGestureReceipt> {
        let native_attempt = match gesture {
            SimSessionGesture::Tap { x_pt, y_pt } => Some(self.native_hid.tap_on_display(
                udid,
                *x_pt,
                *y_pt,
                NATIVE_TAP_DWELL_MS,
                display,
            )),
            SimSessionGesture::LongPress {
                x_pt,
                y_pt,
                duration_ms,
            } => Some(
                self.native_hid
                    .tap_on_display(udid, *x_pt, *y_pt, *duration_ms, display),
            ),
            SimSessionGesture::Swipe {
                start_x_pt,
                start_y_pt,
                end_x_pt,
                end_y_pt,
                duration_ms,
            } => Some(self.native_hid.drag_on_display(
                udid,
                &[(*start_x_pt, *start_y_pt), (*end_x_pt, *end_y_pt)],
                *duration_ms,
                display,
            )),
            SimSessionGesture::Drag {
                waypoints_pt,
                duration_ms,
                steps,
            } => Some(self.native_hid.drag_on_display_with_steps(
                udid,
                waypoints_pt,
                *duration_ms,
                *steps,
                display,
            )),
            SimSessionGesture::TouchDown { x_pt, y_pt } => Some(
                self.native_hid
                    .touch_phase_on_display(udid, *x_pt, *y_pt, "down", display),
            ),
            SimSessionGesture::TouchMove { x_pt, y_pt } => Some(
                self.native_hid
                    .touch_phase_on_display(udid, *x_pt, *y_pt, "move", display),
            ),
            SimSessionGesture::TouchUp { x_pt, y_pt } => Some(
                self.native_hid
                    .touch_phase_on_display(udid, *x_pt, *y_pt, "up", display),
            ),
            SimSessionGesture::Scroll {
                start_x_pt,
                start_y_pt,
                delta_x_pt,
                delta_y_pt,
                duration_ms,
            } => {
                let ex = (start_x_pt - delta_x_pt).max(0.0);
                let ey = (start_y_pt - delta_y_pt).max(0.0);
                Some(self.native_hid.drag_on_display(
                    udid,
                    &[(*start_x_pt, *start_y_pt), (ex, ey)],
                    *duration_ms,
                    display,
                ))
            }
            SimSessionGesture::Pinch { .. } => None,
        };
        // `axe` cannot address another display, so falling back would only replace the native
        // error (for example "the inner display is off while folded") with a generic refusal.
        let native_attempt = match native_attempt {
            Some(Err(err)) if crate::display::is_non_primary(display) => {
                self.native_hid.invalidate(udid);
                invalidate_tree_cache(udid.as_str());
                return Err(err);
            }
            other => other,
        };

        dispatch_native_or_fallback(
            udid,
            native_attempt,
            || self.native_hid.invalidate(udid),
            || {
                self.fallback
                    .execute_gesture_on_display(udid, gesture, display)
            },
        )
    }

    fn capture_png_frame(
        &self,
        udid: &SimUdid,
        seq: u64,
        display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        if let Ok(rgba) = crate::capture::capture_native_rgba(udid.as_str(), display, false)
            && let Ok(png) = crate::png_diff::encode_png_rgba(&rgba)
            && let Ok((luma, w, h)) = LumaHash16x16::from_png_bytes(&png)
        {
            return Ok(SimSessionFrame {
                seq,
                captured_at: Instant::now(),
                content_type: "image/png",
                bytes: Bytes::from(png),
                width_px: w,
                height_px: h,
                luma,
            });
        }
        self.fallback.capture_png_frame(udid, seq, display)
    }

    fn ensure_png_bytes(&self, udid: &SimUdid, frame: &SimSessionFrame) -> Result<Bytes> {
        self.fallback.ensure_png_bytes(udid, frame)
    }

    fn spawn_frame_pump(
        &self,
        udid: &SimUdid,
        seq_counter: Arc<AtomicU64>,
        tx: watch::Sender<Option<SimSessionFrame>>,
        stop_rx: watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        self.fallback
            .spawn_frame_pump(udid, seq_counter, tx, stop_rx)
    }

    fn boot_generation(&self, udid: &SimUdid) -> Result<Option<String>> {
        match self.native_hid.query_boot_token(udid) {
            BootTokenQuery::Booted(token) => Ok(Some(token)),
            BootTokenQuery::NotBooted(msg) => bail!("{msg}"),
            BootTokenQuery::Unavailable(_) => self.fallback.boot_generation(udid),
        }
    }

    fn on_session_invalidated(&self, udid: &SimUdid, reason: SessionInvalidationReason) {
        match reason {
            SessionInvalidationReason::StaleOrRebooted => {
                self.native_hid.invalidate_if_stale(udid);
                invalidate_tree_cache(udid.as_str());
                clear_active_inspector_state(udid.as_str());
                crate::capture::invalidate_native_capture(udid.as_str());
            }
            SessionInvalidationReason::NormalTeardown => {
                self.native_hid.invalidate(udid);
                crate::capture::invalidate_native_capture(udid.as_str());
            }
        }
    }
}
