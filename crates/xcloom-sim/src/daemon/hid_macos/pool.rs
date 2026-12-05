//! Warm per-UDID HID handles (CoreSimulator device lookup plus transport) and the sharded
//! `NativeHidPool` that drives taps, drags, keys, and buttons.

use super::*;

pub(super) enum HidTransport {
    DtuXpc(DtuHidClient),
    LegacyIndigo(ObjcId),
}

impl Drop for HidTransport {
    fn drop(&mut self) {
        if let Self::LegacyIndigo(hid_client) = self {
            let _pool = AutoreleasePoolGuard::new();
            unsafe {
                objc_release(*hid_client);
            }
        }
    }
}

pub(super) struct WarmHidHandle {
    device: ObjcId,
    transport: HidTransport,
    boot_token: Option<String>,
    info: BootedSimInfo,
    screen_pt: CGSize,
    screen_px: CGSize,
    screen_scale: f64,
}

// SAFETY: Access to `WarmHidHandle` is strictly synchronized behind `NativeHidPool`'s `Mutex`,
// and both XPC and `SimDeviceLegacyHIDClient` dispatch messages onto their own serial queues.
unsafe impl Send for WarmHidHandle {}

impl Drop for WarmHidHandle {
    fn drop(&mut self) {
        let _pool = AutoreleasePoolGuard::new();
        unsafe {
            objc_release(self.device);
        }
    }
}

impl WarmHidHandle {
    /// Digitizer position and screen ID for a touch.
    ///
    /// A UI point goes through the device's live transform (display spec from
    /// `capabilities.plist`, interface orientation from `simctl io enumerate`, rotation from the
    /// calibration record when one exists). The default display keeps screen ID `0`; another
    /// display (the iPhone Duo inner panel) is addressed by its own ID: with `0`, `dtuhidd` sends
    /// the touch to the cover display, which is off while the device is unfolded.
    fn touch_target(&mut self, at: TouchAt) -> Result<(f64, f64, u64)> {
        let (x_pt, y_pt, display) = match at {
            TouchAt::Native { u, v, screen_id } => {
                return Ok((u.clamp(0.0, 1.0), v.clamp(0.0, 1.0), screen_id))
            }
            TouchAt::Ui {
                x_pt,
                y_pt,
                display,
            } => (x_pt, y_pt, display),
        };
        let live = match crate::display::live_transform(self.info.udid.as_str(), display) {
            Ok(live) => live,
            Err(e) if !crate::display::is_non_primary(display) => {
                // No readable display spec: the default display, unrotated, against the
                // device's main screen size.
                let _ = e;
                let (rx, ry) = normalized_ratio_for_dimensions(
                    self.screen_pt,
                    self.screen_px,
                    self.screen_scale,
                    x_pt,
                    y_pt,
                );
                return Ok((rx, ry, 0));
            }
            Err(e) => {
                return Err(HidGestureError::pre_delivery("display_spec", format!("{e:#}")).into())
            }
        };
        if live.hid_screen_id != 0
            && live.device_name == "primary-1"
            && crate::display::live::inner_display_folded(self.info.udid.as_str())
        {
            return Err(HidGestureError::pre_delivery(
                "display_off",
                format!(
                    "{} is folded, so its inner display (`{}`) is off; run `xcloom sim unfold` first or tap the cover display",
                    self.info.udid, live.device_name
                ),
            )
            .into());
        }
        let (u, v) = live
            .to_digitizer(x_pt, y_pt)
            .map_err(|e| HidGestureError::pre_delivery("unverified_transform", format!("{e:#}")))?;
        Ok((u, v, live.hid_screen_id))
    }

    fn transport_tag(&self) -> &'static str {
        match self.transport {
            HidTransport::DtuXpc(_) => "dtuhid_xpc",
            HidTransport::LegacyIndigo(_) => "indigo_hid",
        }
    }

    fn is_transport_dead(&self) -> bool {
        match &self.transport {
            HidTransport::DtuXpc(dtu) => dtu.is_invalidated(),
            HidTransport::LegacyIndigo(_) => false,
        }
    }
}

/// The warm handle of one simulator. Each simulator has its own lock, held for the length of
/// one gesture, so a slow or stuck gesture on one simulator never delays another simulator's
/// input, session check, or screenshot.
type HandleShard = std::sync::Arc<Mutex<HashMap<SimUdid, WarmHidHandle>>>;

/// Longest wait for another gesture on the same simulator to release its HID connection. The
/// longest regular gesture (a 10 s drag, a long `type`) fits; a holder past it is stuck, and the
/// caller fails with `device_busy` instead of queueing behind it.
const HID_DEVICE_LOCK_WAIT: Duration = Duration::from_secs(60);

/// Longest wait for the cached handle in a session check; past it the check reads the device
/// without the cache.
#[cfg(not(test))]
const HID_CACHE_LOOKUP_WAIT: Duration = Duration::from_millis(500);
#[cfg(test)]
const HID_CACHE_LOOKUP_WAIT: Duration = Duration::from_millis(25);

/// Persistent per-UDID native Simulator HID connection pool (Xcode 27 DTUHID XPC + Legacy IndigoHID).
#[derive(Default)]
pub struct NativeHidPool {
    /// One shard per simulator. This map's own lock is held only to look a shard up.
    shards: Mutex<HashMap<SimUdid, HandleShard>>,
    reconnect_count: AtomicU64,
}

/// Lock `m`, waiting at most `wait`. `None` when another holder kept it the whole time. A
/// poisoned lock is taken over: the pool's state is a cache of handles, valid after a panic.
pub(crate) fn lock_until<T>(m: &Mutex<T>, wait: Duration) -> Option<std::sync::MutexGuard<'_, T>> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match m.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

impl NativeHidPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub(super) fn shard(&self, udid: &SimUdid) -> HandleShard {
        let mut map = self.shards.lock().unwrap_or_else(|e| e.into_inner());
        std::sync::Arc::clone(map.entry(udid.clone()).or_default())
    }

    fn lock_shard<'a>(
        shard: &'a HandleShard,
        udid: &SimUdid,
    ) -> Result<std::sync::MutexGuard<'a, HashMap<SimUdid, WarmHidHandle>>> {
        lock_until(shard, HID_DEVICE_LOCK_WAIT).ok_or_else(|| {
            crate::error::SimError::err(
                "device_busy",
                format!(
                    "another input on simulator {udid} has held its HID connection for more than {}s; it is stuck, so this request is not queued behind it (`xcloom sim daemon stop` resets the connection)",
                    HID_DEVICE_LOCK_WAIT.as_secs()
                ),
            )
        })
    }

    pub fn is_available() -> bool {
        load_frameworks().is_ok()
    }

    /// Query a simulator's live boot generation token via CoreSimulator (`< 1ms`, zero subprocess),
    /// distinguishing confirmed `NotBooted` from `Unavailable` (framework/SDK unsupported).
    pub fn query_boot_token(&self, udid: &SimUdid) -> BootTokenQuery {
        let dev_dir = crate::capture::active_developer_dir_for_capture();
        let Ok(udid_c) = CString::new(udid.as_str()) else {
            return BootTokenQuery::Unavailable("simulator UDID contains NUL byte".to_string());
        };
        let Ok(dev_c) = CString::new(dev_dir.as_str()) else {
            return BootTokenQuery::Unavailable("DEVELOPER_DIR contains NUL byte".to_string());
        };
        let mut out_token = [0u8; 256];
        let mut err_buf = [0u8; 512];
        let rc = unsafe {
            xcloom_sim_query_boot_token(
                udid_c.as_ptr(),
                dev_c.as_ptr(),
                out_token.as_mut_ptr().cast(),
                out_token.len(),
                err_buf.as_mut_ptr().cast(),
                err_buf.len(),
            )
        };
        let err_msg = || {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr().cast()) }
                .to_string_lossy()
                .trim()
                .to_string();
            if msg.is_empty() {
                format!("simulator {udid} boot token query failed (rc={rc})")
            } else {
                msg
            }
        };
        match rc {
            XCLOOM_CAP_OK => {
                let token = unsafe { CStr::from_ptr(out_token.as_ptr().cast()) }
                    .to_string_lossy()
                    .trim()
                    .to_string();
                if token.is_empty() {
                    BootTokenQuery::Unavailable(format!(
                        "CoreSimulator returned empty boot token for {udid}"
                    ))
                } else {
                    BootTokenQuery::Booted(token)
                }
            }
            XCLOOM_CAP_ERR_STALE => BootTokenQuery::NotBooted(err_msg()),
            _ => BootTokenQuery::Unavailable(err_msg()),
        }
    }

    /// Resolve a booted simulator's metadata directly through CoreSimulator (`< 2ms`, zero
    /// `xcrun simctl list` subprocess spawn), validating live boot generation under the pool lock.
    pub fn resolve_booted_device(&self, udid_or_booted: &str) -> Result<BootedSimInfo> {
        let q = udid_or_booted.trim();
        if let Ok(parsed) = SimUdid::parse(q) {
            let mut need_capture_invalidation = false;
            let mut not_booted_err: Option<String> = None;
            let mut cached_info: Option<BootedSimInfo> = None;
            'cache: {
                let shard = self.shard(&parsed);
                // Busy with a gesture on this simulator: read the device without the cache.
                let Some(mut guard) = lock_until(&shard, HID_CACHE_LOOKUP_WAIT) else {
                    break 'cache;
                };
                match self.query_boot_token(&parsed) {
                    BootTokenQuery::NotBooted(msg) => {
                        if guard.remove(&parsed).is_some() {
                            self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                        }
                        need_capture_invalidation = true;
                        not_booted_err = Some(msg);
                    }
                    BootTokenQuery::Booted(live) => {
                        if let Some(h) = guard.get(&parsed) {
                            if evaluate_handle_health(
                                h.boot_token.as_deref(),
                                Some(live.as_str()),
                                h.is_transport_dead(),
                            ) == HandleHealth::Reuse
                            {
                                cached_info = Some(h.info.clone());
                            } else {
                                guard.remove(&parsed);
                                self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                                need_capture_invalidation = true;
                            }
                        }
                    }
                    BootTokenQuery::Unavailable(_) => {
                        if let Some(h) = guard.get(&parsed) {
                            if !h.is_transport_dead() {
                                cached_info = Some(h.info.clone());
                            } else {
                                guard.remove(&parsed);
                                self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                                need_capture_invalidation = true;
                            }
                        }
                    }
                }
            }
            if need_capture_invalidation {
                crate::capture::invalidate_native_capture(parsed.as_str());
            }
            if let Some(msg) = not_booted_err {
                bail!("{msg}");
            }
            if let Some(info) = cached_info {
                return Ok(info);
            }
        }
        let fw = load_frameworks()?;
        let _pool = AutoreleasePoolGuard::new();
        unsafe {
            let dev_set = lookup_default_device_set(fw)?;
            let device = find_booted_sim_device(dev_set, q)?;
            let (info, _, _, _) = extract_device_info(device)?;
            Ok(info)
        }
    }

    /// Ensure a warm handle for `udid` under `map`'s mutex guard, querying live boot generation
    /// inside the same critical section so concurrent requests can never stamp a stale boot token
    /// onto a newly opened handle.
    fn ensure_warm_handle<'a>(
        &self,
        map: &'a mut HashMap<SimUdid, WarmHidHandle>,
        udid: &SimUdid,
    ) -> Result<&'a mut WarmHidHandle> {
        let live_boot_token = match self.query_boot_token(udid) {
            BootTokenQuery::Booted(tok) => Some(tok),
            BootTokenQuery::NotBooted(msg) => {
                if map.remove(udid).is_some() {
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                }
                crate::capture::invalidate_native_capture(udid.as_str());
                bail!("{msg}");
            }
            BootTokenQuery::Unavailable(_) => None,
        };
        let mut stale_evicted = false;
        if let Some(existing) = map.get(udid)
            && evaluate_handle_health(
                existing.boot_token.as_deref(),
                live_boot_token.as_deref(),
                existing.is_transport_dead(),
            ) != HandleHealth::Reuse
        {
            map.remove(udid);
            self.reconnect_count.fetch_add(1, Ordering::Relaxed);
            stale_evicted = true;
        }
        if stale_evicted {
            crate::capture::invalidate_native_capture(udid.as_str());
        }
        if !map.contains_key(udid) {
            let fw = load_frameworks()?;
            let _pool = AutoreleasePoolGuard::new();
            let handle = unsafe {
                let dev_set = lookup_default_device_set(fw)?;
                let device = find_booted_sim_device(dev_set, udid.as_str())?;
                let (info, screen_pt, screen_px, screen_scale) = extract_device_info(device)?;

                // Prefer Xcode 27 DTUHID XPC transport when `dtuhidd` exposes the digitizer Mach
                // service on this simulator (legacy IndigoHID is suppressed by `dtuhidd` on iOS 27).
                let transport = if let Some(dtu) = DtuHidClient::try_connect(fw, device) {
                    HidTransport::DtuXpc(dtu)
                } else {
                    let Some(hid_cls) = fw.hid_client_cls else {
                        bail!("SimDeviceLegacyHIDClient class unavailable and DTUHID connect failed on {udid}");
                    };
                    let alloc_fn: unsafe extern "C" fn(ObjcClass, ObjcSel) -> ObjcId =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let init_fn: unsafe extern "C" fn(
                        ObjcId,
                        ObjcSel,
                        ObjcId,
                        *mut ObjcId,
                    ) -> ObjcId = std::mem::transmute(objc_msgSend as *const c_void);
                    let raw_client = alloc_fn(hid_cls, sel(b"alloc\0"));
                    if raw_client.is_null() {
                        bail!("SimDeviceLegacyHIDClient alloc returned nil");
                    }
                    let mut err: ObjcId = std::ptr::null_mut();
                    let hid_client = init_fn(
                        raw_client,
                        sel(b"initWithDevice:error:\0"),
                        device,
                        &mut err,
                    );
                    if hid_client.is_null() {
                        bail!(
                            "SimDeviceLegacyHIDClient initWithDevice:error: failed on {udid}: {}",
                            nserror_description(err)
                        );
                    }
                    HidTransport::LegacyIndigo(hid_client)
                };

                objc_retain(device);
                WarmHidHandle {
                    device,
                    transport,
                    boot_token: live_boot_token,
                    info,
                    screen_pt,
                    screen_px,
                    screen_scale,
                }
            };
            map.insert(udid.clone(), handle);
        }
        map.get_mut(udid)
            .ok_or_else(|| anyhow::anyhow!("missing warm HID handle for {udid}"))
    }

    pub(super) fn evict_handle_only(&self, udid: &SimUdid) -> bool {
        lock_until(&self.shard(udid), HID_CACHE_LOOKUP_WAIT)
            .and_then(|mut guard| guard.remove(udid))
            .is_some()
    }

    pub fn invalidate(&self, udid: &SimUdid) {
        self.evict_handle_only(udid);
        crate::capture::invalidate_native_capture(udid.as_str());
    }

    /// Evict any warm HID handle for `udid` caused by simulator reboot/shutdown, incrementing
    /// [`Self::reconnect_count`] when a live handle was torn down.
    pub fn invalidate_if_stale(&self, udid: &SimUdid) -> bool {
        let removed = lock_until(&self.shard(udid), HID_CACHE_LOOKUP_WAIT)
            .and_then(|mut guard| guard.remove(udid))
            .is_some();
        crate::capture::invalidate_native_capture(udid.as_str());
        if removed {
            self.reconnect_count.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    pub fn clear_all(&self) {
        let shards: Vec<(SimUdid, HandleShard)> = self
            .shards
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(u, sh)| (u.clone(), std::sync::Arc::clone(sh)))
                    .collect()
            })
            .unwrap_or_default();
        let mut udids = Vec::new();
        for (u, shard) in shards {
            // A shard held by a stuck gesture is left to it; the rest are cleared.
            if let Some(mut guard) = lock_until(&shard, HID_CACHE_LOOKUP_WAIT) {
                guard.clear_all_entries();
                udids.push(u);
            }
        }
        for u in udids {
            crate::capture::invalidate_native_capture(u.as_str());
        }
    }

    pub fn warm_count(&self) -> usize {
        let shards: Vec<HandleShard> = self
            .shards
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        shards
            .iter()
            .map(|sh| sh.try_lock().map(|g| g.len()).unwrap_or(1))
            .sum()
    }

    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::Relaxed)
    }

    fn send_touch_event(
        fw: &LoadedFrameworks,
        handle: &mut WarmHidHandle,
        at: TouchAt,
        event_type: usize,
    ) -> Result<()> {
        let (rx, ry, target) = handle.touch_target(at)?;
        let device = handle.device;
        match &mut handle.transport {
            HidTransport::DtuXpc(dtu) => {
                let is_down = event_type != NS_EVENT_LEFT_MOUSE_UP;
                unsafe { dtu.send_digitizer(fw, device, rx, ry, target, is_down) }
            }
            HidTransport::LegacyIndigo(_) if target != 0 => Err(HidGestureError::pre_delivery(
                "indigo_mouse",
                "the legacy Indigo HID client only touches the default display; touches on another display need the dtuhidd digitizer (Xcode 27 runtimes)",
            )
            .into()),
            HidTransport::LegacyIndigo(hid_client) => {
                let Some(indigo_mouse) = fw.indigo_mouse else {
                    return Err(HidGestureError::pre_delivery(
                        "indigo_mouse",
                        "IndigoHIDMessageForMouseNSEvent symbol unavailable",
                    )
                    .into());
                };
                let pt = CGPoint { x: rx, y: ry };
                let unit = CGSize {
                    width: 1.0,
                    height: 1.0,
                };
                unsafe {
                    let msg = indigo_mouse(
                        &pt,
                        std::ptr::null(),
                        INDIGO_TARGET_HARDWARE,
                        event_type,
                        unit,
                        0,
                    );
                    if msg.is_null() {
                        return Err(HidGestureError::pre_delivery(
                            "indigo_mouse",
                            "IndigoHIDMessageForMouseNSEvent returned NULL",
                        )
                        .into());
                    }
                    let send_fn: unsafe extern "C" fn(
                        ObjcId,
                        ObjcSel,
                        *mut c_void,
                        bool,
                        *mut c_void,
                        *mut c_void,
                    ) = std::mem::transmute(objc_msgSend as *const c_void);
                    send_fn(
                        *hid_client,
                        sel(b"sendWithMessage:freeWhenDone:completionQueue:completion:\0"),
                        msg,
                        true,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
                Ok(())
            }
        }
    }

    fn send_touch_up_best_effort(fw: &LoadedFrameworks, handle: &mut WarmHidHandle, at: TouchAt) {
        let Ok((rx, ry, target)) = handle.touch_target(at) else {
            return;
        };
        match &mut handle.transport {
            HidTransport::DtuXpc(dtu) => unsafe {
                dtu.send_digitizer_end_best_effort(rx, ry, target);
            },
            HidTransport::LegacyIndigo(_) => {
                let _ = Self::send_touch_event(fw, handle, at, NS_EVENT_LEFT_MOUSE_UP);
            }
        }
    }

    /// Execute a low-latency touch tap (touch down -> dwell -> touch up) over the warm native
    /// simulator HID channel (DTUHID XPC on Xcode 27 / IndigoHID on earlier Xcode).
    pub fn tap(&self, udid: &SimUdid, x_pt: f64, y_pt: f64, dwell_ms: u64) -> Result<String> {
        self.tap_on_display(udid, x_pt, y_pt, dwell_ms, None)
    }

    /// Like [`Self::tap`], normalizing coordinates against `display` when specified (e.g. iPhone
    /// Duo `"inner"` / `"unfolded"` / `"primary-1"`).
    pub fn tap_on_display(
        &self,
        udid: &SimUdid,
        x_pt: f64,
        y_pt: f64,
        dwell_ms: u64,
        display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        self.tap_at(
            udid,
            TouchAt::Ui {
                x_pt,
                y_pt,
                display,
            },
            dwell_ms,
        )
    }

    /// Tap at raw normalized digitizer coordinates on `screen_id`, skipping the UI transform.
    /// Used by `sim calibrate` to measure which rotation a runtime's digitizer applies.
    pub fn tap_native(
        &self,
        udid: &SimUdid,
        u: f64,
        v: f64,
        screen_id: u64,
        dwell_ms: u64,
    ) -> Result<String> {
        self.tap_at(udid, TouchAt::Native { u, v, screen_id }, dwell_ms)
    }

    fn tap_at(&self, udid: &SimUdid, at: TouchAt, dwell_ms: u64) -> Result<String> {
        let fw = load_frameworks().map_err(|e| classify_hid_error(e, false, "framework_load"))?;
        let _pool = AutoreleasePoolGuard::new();
        for attempt in 0..=1 {
            let shard = self.shard(udid);
            let mut guard = Self::lock_shard(&shard, udid)?;
            let handle = self
                .ensure_warm_handle(&mut guard, udid)
                .map_err(|e| classify_hid_error(e, false, "connect"))?;
            let tag = handle.transport_tag();
            let tap_res = run_tap_sequence(
                |ev| Self::send_touch_event(fw, handle, at, ev),
                || {
                    if dwell_ms > 0 {
                        thread::sleep(Duration::from_millis(dwell_ms.min(5000)));
                    }
                },
                || {},
            );
            if let Err(err) = tap_res {
                if err
                    .downcast_ref::<HidGestureError>()
                    .is_some_and(|e| e.delivered_partial)
                {
                    Self::send_touch_up_best_effort(fw, handle, at);
                }
                let dead = handle.is_transport_dead();
                if dead {
                    guard.remove(udid);
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                    crate::capture::invalidate_native_capture(udid.as_str());
                }
                if should_retry_pre_delivery_dead_transport(&err, dead, attempt) {
                    continue;
                }
                return Err(err);
            }
            let target = match at {
                TouchAt::Ui {
                    x_pt,
                    y_pt,
                    display,
                } => format!(
                    "({x_pt:.1},{y_pt:.1}){}",
                    display.map(|d| format!(" display={d}")).unwrap_or_default()
                ),
                TouchAt::Native { u, v, screen_id } => {
                    format!("native ({u:.4},{v:.4}) screen={screen_id}")
                }
            };
            return Ok(format!("native_hid({tag}) tap {target} dwell={dwell_ms}ms"));
        }
        unreachable!("bounded tap retry loop always returns on attempt 1")
    }

    /// Execute a continuous touch drag/swipe along `waypoints` over `duration_ms`.
    pub fn drag(
        &self,
        udid: &SimUdid,
        waypoints: &[(f64, f64)],
        duration_ms: u64,
    ) -> Result<String> {
        self.drag_on_display(udid, waypoints, duration_ms, None)
    }

    /// Like [`Self::drag`], normalizing coordinates against `display` when specified.
    pub fn drag_on_display(
        &self,
        udid: &SimUdid,
        waypoints: &[(f64, f64)],
        duration_ms: u64,
        display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        self.drag_on_display_with_steps(udid, waypoints, duration_ms, None, display)
    }

    /// Execute a continuous touch drag along `waypoints` over `duration_ms`, optionally specifying
    /// the total interpolation step count (`2..=240`) and CoreSimulator `display`.
    pub fn drag_on_display_with_steps(
        &self,
        udid: &SimUdid,
        waypoints: &[(f64, f64)],
        duration_ms: u64,
        steps: Option<usize>,
        display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        if waypoints.len() < 2 {
            return Err(HidGestureError::pre_delivery(
                "validate",
                "drag requires at least 2 waypoints",
            )
            .into());
        }
        let fw = load_frameworks().map_err(|e| classify_hid_error(e, false, "framework_load"))?;
        let _pool = AutoreleasePoolGuard::new();
        let total_ms = duration_ms.clamp(20, 10_000);
        let segments = waypoints.len() - 1;
        let steps_per_seg = match steps {
            Some(requested) => {
                let clamped = requested.clamp(2, 240);
                (clamped / segments).clamp(1, 240)
            }
            None => (24usize / segments).clamp(6, 30),
        };
        let total_steps = segments * steps_per_seg;
        let step_us = ((total_ms * 1000) / total_steps.max(1) as u64).max(2_000);
        let step_sleep = Duration::from_micros(step_us);
        let (x0, y0) = waypoints[0];
        let (lx, ly) = *waypoints.last().unwrap();

        for attempt in 0..=1 {
            let shard = self.shard(udid);
            let mut guard = Self::lock_shard(&shard, udid)?;
            let handle = self
                .ensure_warm_handle(&mut guard, udid)
                .map_err(|e| classify_hid_error(e, false, "connect"))?;
            let tag = handle.transport_tag();

            let mut release_pt: Option<(f64, f64)> = None;
            let drag_res = run_drag_sequence(
                waypoints,
                steps_per_seg,
                |px, py, ev| {
                    Self::send_touch_event(
                        fw,
                        handle,
                        TouchAt::Ui {
                            x_pt: px,
                            y_pt: py,
                            display,
                        },
                        ev,
                    )
                },
                || thread::sleep(step_sleep),
                |rx, ry| {
                    release_pt = Some((rx, ry));
                },
            );
            if let Err(err) = drag_res {
                if let Some((rx, ry)) = release_pt {
                    Self::send_touch_up_best_effort(
                        fw,
                        handle,
                        TouchAt::Ui {
                            x_pt: rx,
                            y_pt: ry,
                            display,
                        },
                    );
                }
                let dead = handle.is_transport_dead();
                if dead {
                    guard.remove(udid);
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                    crate::capture::invalidate_native_capture(udid.as_str());
                }
                if should_retry_pre_delivery_dead_transport(&err, dead, attempt) {
                    continue;
                }
                return Err(err);
            }
            let disp_suffix = display.map(|d| format!(" display={d}")).unwrap_or_default();
            return Ok(format!(
                "native_hid({tag}) drag ({x0:.1},{y0:.1}) -> ({lx:.1},{ly:.1}) duration={total_ms}ms steps={total_steps}{disp_suffix}"
            ));
        }
        unreachable!("bounded drag retry loop always returns on attempt 1")
    }

    pub fn touch_phase(&self, udid: &SimUdid, x_pt: f64, y_pt: f64, phase: &str) -> Result<String> {
        self.touch_phase_on_display(udid, x_pt, y_pt, phase, None)
    }

    pub fn touch_phase_on_display(
        &self,
        udid: &SimUdid,
        x_pt: f64,
        y_pt: f64,
        phase: &str,
        display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        let event_type = match phase {
            "down" => NS_EVENT_LEFT_MOUSE_DOWN,
            "move" => NS_EVENT_LEFT_MOUSE_DRAGGED,
            "up" => NS_EVENT_LEFT_MOUSE_UP,
            other => {
                return Err(HidGestureError::pre_delivery(
                    "validate",
                    format!("unsupported touch phase '{other}'"),
                )
                .into());
            }
        };
        let fw = load_frameworks().map_err(|e| classify_hid_error(e, false, "framework_load"))?;
        let _pool = AutoreleasePoolGuard::new();
        for attempt in 0..=1 {
            let shard = self.shard(udid);
            let mut guard = Self::lock_shard(&shard, udid)?;
            let handle = self
                .ensure_warm_handle(&mut guard, udid)
                .map_err(|e| classify_hid_error(e, false, "connect"))?;
            let tag = handle.transport_tag();
            let at = TouchAt::Ui {
                x_pt,
                y_pt,
                display,
            };
            if let Err(e) = Self::send_touch_event(fw, handle, at, event_type) {
                let classified = classify_hid_error(e, false, "touch_phase");
                let dead = handle.is_transport_dead();
                if dead {
                    guard.remove(udid);
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                    crate::capture::invalidate_native_capture(udid.as_str());
                }
                if should_retry_pre_delivery_dead_transport(&classified, dead, attempt) {
                    continue;
                }
                return Err(classified);
            }
            return Ok(format!(
                "native_hid({tag}) touch_{phase} ({x_pt:.1},{y_pt:.1})"
            ));
        }
        unreachable!("bounded touch_phase retry loop always returns on attempt 1")
    }

    pub fn press_key(&self, udid: &SimUdid, keycode: u8) -> Result<String> {
        let fw = load_frameworks().map_err(|e| classify_hid_error(e, false, "framework_load"))?;
        let _pool = AutoreleasePoolGuard::new();
        for attempt in 0..=1 {
            let shard = self.shard(udid);
            let mut guard = Self::lock_shard(&shard, udid)?;
            let handle = self
                .ensure_warm_handle(&mut guard, udid)
                .map_err(|e| classify_hid_error(e, false, "connect"))?;
            let tag = handle.transport_tag();
            let device = handle.device;
            let key_res = match &mut handle.transport {
                HidTransport::DtuXpc(dtu) => match unsafe {
                    dtu.ensure_keyboard_channel(fw, device)
                } {
                    Ok(()) => {
                        let dtu_ref: &DtuHidClient = &*dtu;
                        run_press_sequence(
                            "key_down",
                            "key_up",
                            || unsafe { dtu_ref.send_keyboard(keycode, u64::from(INDIGO_OP_DOWN)) },
                            || thread::sleep(Duration::from_millis(20)),
                            || unsafe { dtu_ref.send_keyboard(keycode, u64::from(INDIGO_OP_UP)) },
                            || unsafe { dtu_ref.send_keyboard_up_best_effort(keycode) },
                        )
                    }
                    Err(err) => Err(err),
                },
                HidTransport::LegacyIndigo(hid_client) => {
                    let Some(kbd_fn) = fw.indigo_keyboard else {
                        return Err(HidGestureError::pre_delivery(
                            "indigo_keyboard",
                            "IndigoHIDMessageForKeyboardArbitrary unavailable",
                        )
                        .into());
                    };
                    let client = *hid_client;
                    run_key_sequence(
                        || unsafe {
                            let down = kbd_fn(u32::from(keycode), INDIGO_OP_DOWN);
                            if down.is_null() {
                                return Err(HidGestureError::pre_delivery(
                                    "key_down",
                                    "IndigoHIDMessageForKeyboardArbitrary(down) returned NULL",
                                )
                                .into());
                            }
                            let send_fn: unsafe extern "C" fn(
                                ObjcId,
                                ObjcSel,
                                *mut c_void,
                                bool,
                                *mut c_void,
                                *mut c_void,
                            ) = std::mem::transmute(objc_msgSend as *const c_void);
                            send_fn(
                                client,
                                sel(b"sendWithMessage:freeWhenDone:completionQueue:completion:\0"),
                                down,
                                true,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                            );
                            Ok(())
                        },
                        || thread::sleep(Duration::from_millis(20)),
                        || unsafe {
                            let up = kbd_fn(u32::from(keycode), INDIGO_OP_UP);
                            if up.is_null() {
                                return Err(HidGestureError::partial_delivery(
                                    "key_up",
                                    "IndigoHIDMessageForKeyboardArbitrary(up) returned NULL",
                                )
                                .into());
                            }
                            let send_fn: unsafe extern "C" fn(
                                ObjcId,
                                ObjcSel,
                                *mut c_void,
                                bool,
                                *mut c_void,
                                *mut c_void,
                            ) = std::mem::transmute(objc_msgSend as *const c_void);
                            send_fn(
                                client,
                                sel(b"sendWithMessage:freeWhenDone:completionQueue:completion:\0"),
                                up,
                                true,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                            );
                            Ok(())
                        },
                    )
                }
            };
            if let Err(err) = key_res {
                let dead = handle.is_transport_dead();
                if dead {
                    guard.remove(udid);
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                    crate::capture::invalidate_native_capture(udid.as_str());
                }
                if should_retry_pre_delivery_dead_transport(&err, dead, attempt) {
                    continue;
                }
                return Err(err);
            }
            return Ok(format!("native_hid({tag}) key HID={keycode}"));
        }
        unreachable!("bounded key retry loop always returns on attempt 1")
    }

    /// Type arbitrary UTF-8 text natively through SimulatorKit/DTUHID keyboard events without
    /// spawning `axe`. Pure ASCII strings are typed key-by-key with Left Shift (`0xE1`) for
    /// shifted characters; strings containing non-ASCII characters are copied to the simulator
    /// pasteboard and pasted via a native Command+V (`0xE3` + `0x19`) HID chord.
    pub fn type_text(&self, udid: &SimUdid, text: &str) -> Result<String> {
        let normalized = normalize_crlf_for_typing(text);
        let text = normalized.as_ref();
        let char_count = text.chars().count();
        if char_count == 0 {
            return Ok(format!("native_hid typed 0 chars into {udid}"));
        }
        let ascii_keys: Option<Vec<(u8, bool)>> = text.chars().map(ascii_char_to_hid).collect();
        let fw = load_frameworks().map_err(|e| classify_hid_error(e, false, "framework_load"))?;
        let _pool = AutoreleasePoolGuard::new();

        if let Some(ref seq) = ascii_keys {
            for attempt in 0..=1 {
                let shard = self.shard(udid);
                let mut guard = Self::lock_shard(&shard, udid)?;
                let handle = self
                    .ensure_warm_handle(&mut guard, udid)
                    .map_err(|e| classify_hid_error(e, false, "connect"))?;
                let tag = handle.transport_tag();
                let device = handle.device;
                let res = send_hid_key_sequence(&mut handle.transport, fw, device, seq);
                if let Err(err) = res {
                    let dead = handle.is_transport_dead();
                    if dead {
                        guard.remove(udid);
                        self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                        crate::capture::invalidate_native_capture(udid.as_str());
                    }
                    if should_retry_pre_delivery_dead_transport(&err, dead, attempt) {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(format!(
                    "native_hid({tag}) typed {char_count} chars into {udid}"
                ));
            }
            unreachable!("bounded type_text retry loop always returns on attempt 1")
        }

        copy_to_sim_pasteboard(udid.as_str(), text)?;
        for attempt in 0..=1 {
            let shard = self.shard(udid);
            let mut guard = Self::lock_shard(&shard, udid)?;
            let handle = self
                .ensure_warm_handle(&mut guard, udid)
                .map_err(|e| classify_hid_error(e, false, "connect"))?;
            let tag = handle.transport_tag();
            let device = handle.device;
            let res =
                send_hid_modified_key(&mut handle.transport, fw, device, HID_LEFT_GUI, HID_KEY_V);
            if let Err(err) = res {
                let dead = handle.is_transport_dead();
                if dead {
                    guard.remove(udid);
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                    crate::capture::invalidate_native_capture(udid.as_str());
                }
                if should_retry_pre_delivery_dead_transport(&err, dead, attempt) {
                    continue;
                }
                return Err(err);
            }
            return Ok(format!(
                "native_hid({tag}) pasted {char_count} chars into {udid}"
            ));
        }
        unreachable!("bounded paste retry loop always returns on attempt 1")
    }

    /// Press a simulator hardware button (`home`, `lock`, `side-button`, `siri`, `apple-pay`) via
    /// Xcode 27 `dtuhidd` `IndigoButtonEvent` (or Legacy `IndigoHIDMessageForButton` /
    /// `IndigoHIDMessageForHIDArbitrary` on older Xcode).
    pub fn press_button(&self, udid: &SimUdid, button: &str) -> Result<String> {
        let _ = crate::tree::normalize_sim_button(button)?;
        let fw = load_frameworks().map_err(|e| classify_hid_error(e, false, "framework_load"))?;
        let _pool = AutoreleasePoolGuard::new();
        for attempt in 0..=1 {
            let shard = self.shard(udid);
            let mut guard = Self::lock_shard(&shard, udid)?;
            let handle = self
                .ensure_warm_handle(&mut guard, udid)
                .map_err(|e| classify_hid_error(e, false, "connect"))?;
            let platform = SimPlatformFamily::from_runtime_and_device(
                &handle.info.device_type_id,
                &handle.info.device_type_id,
            );
            let code = resolve_button_code(button, platform)?;
            let tag = handle.transport_tag();
            let device = handle.device;
            let btn_res = match &mut handle.transport {
                HidTransport::DtuXpc(dtu) => match unsafe { dtu.ensure_button_channel(fw, device) }
                {
                    Ok(()) => {
                        let dtu_ref: &DtuHidClient = &*dtu;
                        run_button_sequence(
                            || unsafe {
                                dtu_ref.send_button(
                                    code.usage_page,
                                    code.usage_code,
                                    u64::from(INDIGO_OP_DOWN),
                                )
                            },
                            || thread::sleep(Duration::from_millis(DTU_BUTTON_DWELL_MS)),
                            || unsafe {
                                dtu_ref.send_button(
                                    code.usage_page,
                                    code.usage_code,
                                    u64::from(INDIGO_OP_UP),
                                )
                            },
                            || unsafe {
                                dtu_ref.send_button_up_best_effort(code.usage_page, code.usage_code)
                            },
                        )
                    }
                    Err(err) => Err(err),
                },
                HidTransport::LegacyIndigo(hid_client) => {
                    let client = *hid_client;
                    let build_msg = |op: u32| -> Result<*mut c_void> {
                        if let Some(legacy_code) = code.legacy_button_code {
                            let Some(btn_fn) = fw.indigo_button else {
                                return Err(HidGestureError::pre_delivery(
                                    "indigo_button",
                                    "IndigoHIDMessageForButton unavailable",
                                )
                                .into());
                            };
                            let msg = unsafe { btn_fn(legacy_code, op, code.legacy_target) };
                            if msg.is_null() {
                                bail!("IndigoHIDMessageForButton returned NULL");
                            }
                            Ok(msg)
                        } else {
                            let Some(arb_fn) = fw.indigo_arbitrary else {
                                return Err(HidGestureError::pre_delivery(
                                    "indigo_button",
                                    "IndigoHIDMessageForHIDArbitrary unavailable",
                                )
                                .into());
                            };
                            let msg = unsafe {
                                arb_fn(
                                    code.legacy_target,
                                    u32::from(code.usage_page),
                                    u32::from(code.usage_code),
                                    op,
                                )
                            };
                            if msg.is_null() {
                                bail!("IndigoHIDMessageForHIDArbitrary returned NULL");
                            }
                            Ok(msg)
                        }
                    };
                    run_button_sequence(
                        || {
                            let down = build_msg(INDIGO_OP_DOWN)
                                .map_err(|e| classify_hid_error(e, false, "button_down"))?;
                            unsafe {
                                let send_fn: unsafe extern "C" fn(
                                    ObjcId,
                                    ObjcSel,
                                    *mut c_void,
                                    bool,
                                    *mut c_void,
                                    *mut c_void,
                                ) = std::mem::transmute(objc_msgSend as *const c_void);
                                send_fn(
                                    client,
                                    sel(b"sendWithMessage:freeWhenDone:completionQueue:completion:\0"),
                                    down,
                                    true,
                                    std::ptr::null_mut(),
                                    std::ptr::null_mut(),
                                );
                            }
                            Ok(())
                        },
                        || thread::sleep(Duration::from_millis(DTU_BUTTON_DWELL_MS)),
                        || {
                            let up = build_msg(INDIGO_OP_UP)
                                .map_err(|e| classify_hid_error(e, true, "button_up"))?;
                            unsafe {
                                let send_fn: unsafe extern "C" fn(
                                    ObjcId,
                                    ObjcSel,
                                    *mut c_void,
                                    bool,
                                    *mut c_void,
                                    *mut c_void,
                                ) = std::mem::transmute(objc_msgSend as *const c_void);
                                send_fn(
                                    client,
                                    sel(b"sendWithMessage:freeWhenDone:completionQueue:completion:\0"),
                                    up,
                                    true,
                                    std::ptr::null_mut(),
                                    std::ptr::null_mut(),
                                );
                            }
                            Ok(())
                        },
                        || {},
                    )
                }
            };
            if let Err(err) = btn_res {
                let dead = handle.is_transport_dead();
                if dead {
                    guard.remove(udid);
                    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
                    crate::capture::invalidate_native_capture(udid.as_str());
                }
                if should_retry_pre_delivery_dead_transport(&err, dead, attempt) {
                    continue;
                }
                return Err(err);
            }
            return Ok(format!(
                "native_hid({tag}) button '{}' (page=0x{:02x}, usage=0x{:02x})",
                code.normalized, code.usage_page, code.usage_code
            ));
        }
        unreachable!("bounded button retry loop always returns on attempt 1")
    }
}

trait ClearEntries {
    fn clear_all_entries(&mut self);
}

impl ClearEntries for HashMap<SimUdid, WarmHidHandle> {
    fn clear_all_entries(&mut self) {
        self.clear();
    }
}

unsafe fn lookup_default_device_set(fw: &LoadedFrameworks) -> Result<ObjcId> {
    unsafe {
        let dev_dir_ns = nsstring_from_str(&fw.dev_dir)
            .ok_or_else(|| anyhow::anyhow!("failed creating NSString for developer dir"))?;
        let mut err: ObjcId = std::ptr::null_mut();
        let ctx_fn: unsafe extern "C" fn(ObjcClass, ObjcSel, ObjcId, *mut ObjcId) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);
        let ctx = ctx_fn(
            fw.sim_service_ctx_cls,
            sel(b"sharedServiceContextForDeveloperDir:error:\0"),
            dev_dir_ns,
            &mut err,
        );
        if ctx.is_null() {
            bail!(
                "SimServiceContext init failed: {}",
                nserror_description(err)
            );
        }
        let set_fn: unsafe extern "C" fn(ObjcId, ObjcSel, *mut ObjcId) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);
        let dev_set = set_fn(ctx, sel(b"defaultDeviceSetWithError:\0"), &mut err);
        if dev_set.is_null() {
            bail!(
                "defaultDeviceSetWithError failed: {}",
                nserror_description(err)
            );
        }
        Ok(dev_set)
    }
}

unsafe fn find_booted_sim_device(dev_set: ObjcId, udid_or_booted: &str) -> Result<ObjcId> {
    unsafe {
        let q = udid_or_booted.trim();
        let get_obj: unsafe extern "C" fn(ObjcId, ObjcSel) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);

        // Fast path: direct UUID lookup in `devicesByUDID`.
        if let Ok(parsed) = SimUdid::parse(q) {
            let dict = get_obj(dev_set, sel(b"devicesByUDID\0"));
            if !dict.is_null()
                && let Some(udid_ns) = nsstring_from_str(parsed.as_str())
            {
                let uuid_cls = cls(b"NSUUID\0");
                let alloc_fn: unsafe extern "C" fn(ObjcClass, ObjcSel) -> ObjcId =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let init_uuid: unsafe extern "C" fn(ObjcId, ObjcSel, ObjcId) -> ObjcId =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let uuid = init_uuid(
                    alloc_fn(uuid_cls, sel(b"alloc\0")),
                    sel(b"initWithUUIDString:\0"),
                    udid_ns,
                );
                if !uuid.is_null() {
                    let obj_for_key: unsafe extern "C" fn(ObjcId, ObjcSel, ObjcId) -> ObjcId =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let dev = obj_for_key(dict, sel(b"objectForKey:\0"), uuid);
                    objc_release(uuid);
                    if !dev.is_null() {
                        let st = string_from_nsstring(get_obj(dev, sel(b"stateString\0")))
                            .unwrap_or_default();
                        if st.eq_ignore_ascii_case("Booted") {
                            return Ok(dev);
                        }
                        bail!("simulator {parsed} is {st} (not Booted)");
                    }
                }
            }
        }

        // Fallback scan across `devices` NSArray for `"booted"` or device name.
        let arr = get_obj(dev_set, sel(b"devices\0"));
        if arr.is_null() {
            bail!("CoreSimulator device set returned no devices");
        }
        let count_fn: unsafe extern "C" fn(ObjcId, ObjcSel) -> usize =
            std::mem::transmute(objc_msgSend as *const c_void);
        let idx_fn: unsafe extern "C" fn(ObjcId, ObjcSel, usize) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);
        let count = count_fn(arr, sel(b"count\0"));
        let want_any_booted = q.is_empty() || q.eq_ignore_ascii_case("booted");
        // Implicit target: every booted device, so a second booted simulator is refused rather than
        // silently picked (it may be another project's on a shared Mac).
        let mut any_booted: Vec<(ObjcId, String, String)> = Vec::new();
        for i in 0..count {
            let dev = idx_fn(arr, sel(b"objectAtIndex:\0"), i);
            if dev.is_null() {
                continue;
            }
            let st = string_from_nsstring(get_obj(dev, sel(b"stateString\0"))).unwrap_or_default();
            if !st.eq_ignore_ascii_case("Booted") {
                continue;
            }
            let name = string_from_nsstring(get_obj(dev, sel(b"name\0"))).unwrap_or_default();
            if want_any_booted {
                let udid_obj = get_obj(dev, sel(b"UDID\0"));
                let udid = if udid_obj.is_null() {
                    String::new()
                } else {
                    string_from_nsstring(get_obj(udid_obj, sel(b"UUIDString\0")))
                        .unwrap_or_default()
                };
                any_booted.push((dev, name, udid));
                continue;
            }
            if name.eq_ignore_ascii_case(q)
                || name.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
            {
                return Ok(dev);
            }
        }
        match any_booted.as_slice() {
            [(dev, _, _)] => return Ok(*dev),
            [] => {}
            many => {
                return Err(crate::boot::ambiguous_booted_error(
                    many.iter().map(|(_, n, u)| (n.as_str(), u.as_str())),
                ))
            }
        }
        bail!("no booted Apple Simulator matching '{q}' found")
    }
}

unsafe fn extract_device_info(device: ObjcId) -> Result<(BootedSimInfo, CGSize, CGSize, f64)> {
    unsafe {
        let get_obj: unsafe extern "C" fn(ObjcId, ObjcSel) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);
        let uuid_obj = get_obj(device, sel(b"UDID\0"));
        let uuid_str = string_from_nsstring(get_obj(uuid_obj, sel(b"UUIDString\0")))
            .ok_or_else(|| anyhow::anyhow!("SimDevice missing UDID string"))?;
        let udid = SimUdid::parse(&uuid_str)?;
        let device_name = string_from_nsstring(get_obj(device, sel(b"name\0")))
            .unwrap_or_else(|| "iPhone".into());
        let dev_type = get_obj(device, sel(b"deviceType\0"));
        let device_type_id = if !dev_type.is_null() {
            string_from_nsstring(get_obj(dev_type, sel(b"identifier\0"))).unwrap_or_default()
        } else {
            String::new()
        };

        let (mut vw, mut vh) =
            SimPlatformFamily::from_runtime_and_device(&device_type_id, &device_type_id)
                .default_viewport(&device_type_id);
        let mut px_size = CGSize {
            width: vw * 3.0,
            height: vh * 3.0,
        };
        let mut scale = 3.0f64;
        if !dev_type.is_null() {
            let size_fn: unsafe extern "C" fn(ObjcId, ObjcSel) -> CGSize =
                std::mem::transmute(objc_msgSend as *const c_void);
            let scale_fn: unsafe extern "C" fn(ObjcId, ObjcSel) -> f32 =
                std::mem::transmute(objc_msgSend as *const c_void);
            let raw_px = size_fn(dev_type, sel(b"mainScreenSize\0"));
            let raw_scale = f64::from(scale_fn(dev_type, sel(b"mainScreenScale\0")));
            if raw_px.width > 10.0 && raw_px.height > 10.0 && (1.0..=6.0).contains(&raw_scale) {
                px_size = raw_px;
                scale = raw_scale;
                vw = (raw_px.width / raw_scale).round();
                vh = (raw_px.height / raw_scale).round();
            }
        }

        let is_iphone_duo = crate::boot::is_iphone_duo_device_type(&device_type_id)
            || crate::boot::is_iphone_duo_device_type(&device_name);
        let info = BootedSimInfo {
            udid,
            device_name,
            device_type_id,
            viewport_width_pt: vw.max(1.0) as u32,
            viewport_height_pt: vh.max(1.0) as u32,
            is_iphone_duo,
        };
        Ok((
            info,
            CGSize {
                width: vw.max(1.0),
                height: vh.max(1.0),
            },
            px_size,
            scale,
        ))
    }
}
