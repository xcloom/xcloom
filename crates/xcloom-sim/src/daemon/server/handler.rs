//! Per-request dispatch for the resident simulator daemon: one match arm per `DaemonRequest`.

use super::*;

impl SimDaemonState {
    pub(super) async fn handle_request_inner(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Ping => {
                DaemonResponse::ok_msg(format!("pong {}", crate::daemon::daemon_build_id()))
            }
            DaemonRequest::Status => {
                let active: Vec<String> = self
                    .sessions
                    .active_udids()
                    .await
                    .into_iter()
                    .map(|u| u.into_inner())
                    .collect();
                let cached = self.snapshots.lock().await.len();
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: Some(DaemonStatus {
                        running: true,
                        pid: std::process::id(),
                        socket_path: self.socket_path.display().to_string(),
                        uptime_ms: self.started_at.elapsed().as_millis() as u64,
                        idle_ms: self.idle_duration().as_millis() as u64,
                        idle_timeout_secs: self.idle_timeout.as_secs(),
                        active_sessions: active,
                        cached_snapshots: cached,
                        native_hid_ready: NativeHidPool::is_available(),
                        warm_hid_connections: self.native_hid.warm_count(),
                        session_reconnects: self.sessions.reconnect_count(),
                        hid_reconnects: self.native_hid.reconnect_count(),
                    }),
                    snapshot: None,
                    action: None,
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Shutdown => {
                self.shutdown_requested.store(true, Ordering::SeqCst);
                let _ = self.shutdown_tx.send(true);
                DaemonResponse::ok_msg("shutting down simulator daemon")
            }
            DaemonRequest::Snapshot {
                udid,
                display,
                include_private_views,
                inspect_bundle_id,
                inspect_port,
            } => {
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                // Verify live boot generation & warm session (evicts stale caches on reboot/shutdown).
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                match self
                    .capture_unified_snapshot(
                        &resolved,
                        display,
                        include_private_views,
                        inspect_bundle_id.as_deref(),
                        inspect_port,
                        session.boot_generation(),
                    )
                    .await
                {
                    Ok(snap_res) => DaemonResponse {
                        ok: true,
                        error_code: None,
                        error: None,
                        status: None,
                        snapshot: Some(snap_res),
                        action: None,
                        launch: None,
                        screenshot: None,
                        settle: None,
                        outcome: None,
                        screenshot_report: None,
                        message: None,
                    },
                    Err(e) => DaemonResponse::from_error(&e),
                }
            }
            DaemonRequest::Tap {
                udid,
                target,
                settle,
                after_snapshot,
                display,
                include_private_views,
                inspect_bundle_id,
                first,
            } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let TargetCoords {
                    x,
                    y,
                    desc,
                    snapshot: pre_snap,
                    ..
                } = match self
                    .resolve_target_coords(
                        &TargetQuery {
                            udid: &resolved,
                            display,
                            include_private_views,
                            inspect_bundle_id: inspect_bundle_id.as_deref(),
                            expected_boot_token: session.boot_generation(),
                            opts: crate::selector::SelectOptions { first },
                        },
                        &target,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let effective_settle = if after_snapshot && settle == SettleMode::None {
                    SettleMode::default()
                } else {
                    settle
                };
                let (receipt, settle_rec) = match session
                    .dispatch_gesture_on_display(
                        SimSessionGesture::Tap { x_pt: x, y_pt: y },
                        display,
                        effective_settle,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                self.invalidate_udid_snapshots(&resolved).await;

                let after_snap_payload = if after_snapshot {
                    match self
                        .capture_unified_snapshot(
                            &resolved,
                            display,
                            include_private_views,
                            inspect_bundle_id.as_deref(),
                            None,
                            session.boot_generation(),
                        )
                        .await
                    {
                        Ok(post) => {
                            let delta = diff_ui_trees(pre_snap.as_ref(), Some(&post.snapshot));
                            // No settle record means nothing was observed: report null, not "settled and changed".
                            let settled = settle_rec.as_ref().map(|sr| sr.settled);
                            let waited_ms = settle_rec.as_ref().map(|sr| sr.waited_ms);
                            let changed = settle_rec.as_ref().map(|sr| sr.changed_from_baseline);
                            Some(DaemonAfterSnapshot {
                                settled,
                                settle_waited_ms: waited_ms,
                                changed_from_baseline: changed,
                                snapshot: post.snapshot,
                                compact_text: post.compact_text,
                                delta,
                            })
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };

                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: Some(DaemonActionResult {
                        udid: resolved.to_string(),
                        action: "tap".to_string(),
                        driver: receipt.driver,
                        detail: format!("tapped {desc} on {resolved}"),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        settled: settle_rec.as_ref().map(|s| s.settled),
                        settle_waited_ms: settle_rec.as_ref().map(|s| s.waited_ms),
                        after_snapshot: after_snap_payload,
                    }),
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Type {
                udid,
                target,
                text,
                settle,
                after_snapshot,
                display,
                include_private_views,
                first,
            } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let pre_snap = self.get_fresh_cached_snapshot(&resolved, display).await;
                let mut type_target = None;
                if let Some(sel_target) = target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "focused")
                {
                    let TargetCoords { x, y, node, .. } = match self
                        .resolve_target_coords(
                            &TargetQuery {
                                udid: &resolved,
                                display,
                                include_private_views,
                                inspect_bundle_id: None,
                                expected_boot_token: session.boot_generation(),
                                opts: crate::selector::SelectOptions { first },
                            },
                            sel_target,
                        )
                        .await
                    {
                        Ok(v) => v,
                        Err(e) => return DaemonResponse::from_error(&e),
                    };
                    type_target = Some(crate::type_verify::TypeTarget::from_tapped(
                        sel_target, node,
                    ));
                    if let Err(e) = session
                        .dispatch_gesture_on_display(
                            SimSessionGesture::Tap { x_pt: x, y_pt: y },
                            display,
                            SettleMode::None,
                        )
                        .await
                    {
                        return DaemonResponse::from_error(&e);
                    }
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                let u_clone = resolved.clone();
                let native_hid = Arc::clone(&self.native_hid);
                let txt = text.clone();
                let (type_driver, typed_detail) = match tokio::task::spawn_blocking(move || {
                    crate::type_text_verified_with(
                        u_clone.as_str(),
                        display,
                        type_target.as_ref(),
                        &txt,
                        |u, t| match native_hid.type_text(&u_clone, t) {
                            Ok(detail) => {
                                invalidate_tree_cache(u);
                                Ok(("simulator_daemon_native_hid".to_string(), detail))
                            }
                            Err(err) => {
                                native_hid.invalidate(&u_clone);
                                if !should_fallback_to_axe(&err) {
                                    invalidate_tree_cache(u);
                                    return Err(err);
                                }
                                let Some(axe) = crate::tree::discover_axe_binary() else {
                                    return Err(err);
                                };
                                let out = std::process::Command::new(&axe)
                                    .args(["type", t, "--udid", u])
                                    .output()
                                    .with_context(|| format!("running {}", axe.display()))?;
                                if !out.status.success() {
                                    bail!(
                                        "axe type failed on {u}: {}",
                                        String::from_utf8_lossy(&out.stderr).trim()
                                    );
                                }
                                invalidate_tree_cache(u);
                                Ok((
                                    "simulator_daemon_axe".to_string(),
                                    format!("typed {} chars into {u}", t.chars().count()),
                                ))
                            }
                        },
                    )
                })
                .await
                {
                    Ok(Ok(d)) => d,
                    Ok(Err(e)) => return DaemonResponse::from_error(&e),
                    Err(e) => return DaemonResponse::err(format!("type task panicked: {e}")),
                };
                self.invalidate_udid_snapshots(&resolved).await;

                let effective_settle = if after_snapshot && settle == SettleMode::None {
                    SettleMode::default()
                } else {
                    settle
                };
                let settle_rec = if effective_settle != SettleMode::None {
                    session
                        .wait_for_settle_on(None, effective_settle, display)
                        .await
                        .ok()
                } else {
                    None
                };
                let after_snap_payload = if after_snapshot {
                    self.capture_unified_snapshot(
                        &resolved,
                        display,
                        include_private_views,
                        None,
                        None,
                        session.boot_generation(),
                    )
                    .await
                    .ok()
                    .map(|post| {
                        let delta = diff_ui_trees(pre_snap.as_ref(), Some(&post.snapshot));
                        // No settle record means nothing was observed: report null, not "settled and changed".
                        let settled = settle_rec.as_ref().map(|sr| sr.settled);
                        let waited_ms = settle_rec.as_ref().map(|sr| sr.waited_ms);
                        let changed = settle_rec.as_ref().map(|sr| sr.changed_from_baseline);
                        DaemonAfterSnapshot {
                            settled,
                            settle_waited_ms: waited_ms,
                            changed_from_baseline: changed,
                            snapshot: post.snapshot,
                            compact_text: post.compact_text,
                            delta,
                        }
                    })
                } else {
                    None
                };

                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: Some(DaemonActionResult {
                        udid: resolved.to_string(),
                        action: "type".to_string(),
                        driver: type_driver,
                        detail: typed_detail,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        settled: settle_rec.as_ref().map(|s| s.settled),
                        settle_waited_ms: settle_rec.as_ref().map(|s| s.waited_ms),
                        after_snapshot: after_snap_payload,
                    }),
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Swipe {
                udid,
                direction,
                distance,
                start,
                end,
                duration_ms,
                settle,
                after_snapshot,
                display,
                include_private_views,
            } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let info = match session.booted_info().await {
                    Ok(i) => i,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let live = live_transform_async(&resolved, display).await;
                let (vw, vh) = viewport_for_display(&info, display, live.as_ref());
                let (sx, sy, ex, ey) = if let (Some((x0, y0)), Some((x1, y1))) = (start, end) {
                    (x0, y0, x1, y1)
                } else {
                    let dir = direction.as_deref().unwrap_or("up");
                    match compute_directional_swipe(dir, distance, vw, vh) {
                        Ok(pts) => pts,
                        Err(e) => return DaemonResponse::from_error(&e),
                    }
                };
                let pre_snap = self.get_fresh_cached_snapshot(&resolved, display).await;
                let effective_settle = if after_snapshot && settle == SettleMode::None {
                    SettleMode::default()
                } else {
                    settle
                };
                let (receipt, settle_rec) = match session
                    .dispatch_gesture_on_display(
                        SimSessionGesture::Swipe {
                            start_x_pt: sx,
                            start_y_pt: sy,
                            end_x_pt: ex,
                            end_y_pt: ey,
                            duration_ms,
                        },
                        display,
                        effective_settle,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                self.invalidate_udid_snapshots(&resolved).await;
                let after_snap_payload = if after_snapshot {
                    self.capture_unified_snapshot(
                        &resolved,
                        display,
                        include_private_views,
                        None,
                        None,
                        session.boot_generation(),
                    )
                    .await
                    .ok()
                    .map(|post| {
                        let delta = diff_ui_trees(pre_snap.as_ref(), Some(&post.snapshot));
                        // No settle record means nothing was observed: report null, not "settled and changed".
                        let settled = settle_rec.as_ref().map(|sr| sr.settled);
                        let waited_ms = settle_rec.as_ref().map(|sr| sr.waited_ms);
                        let changed = settle_rec.as_ref().map(|sr| sr.changed_from_baseline);
                        DaemonAfterSnapshot {
                            settled,
                            settle_waited_ms: waited_ms,
                            changed_from_baseline: changed,
                            snapshot: post.snapshot,
                            compact_text: post.compact_text,
                            delta,
                        }
                    })
                } else {
                    None
                };

                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: Some(DaemonActionResult {
                        udid: resolved.to_string(),
                        action: "swipe".to_string(),
                        driver: receipt.driver,
                        detail: format!(
                            "swiped ({sx:.0},{sy:.0} -> {ex:.0},{ey:.0}) on {resolved}"
                        ),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        settled: settle_rec.as_ref().map(|s| s.settled),
                        settle_waited_ms: settle_rec.as_ref().map(|s| s.waited_ms),
                        after_snapshot: after_snap_payload,
                    }),
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Drag {
                udid,
                waypoints,
                duration_ms,
                steps,
                settle,
                after_snapshot,
                display,
                include_private_views,
            } => {
                let t0 = Instant::now();
                if waypoints.len() < 2 {
                    return DaemonResponse::err("drag requires at least 2 waypoints".to_string());
                }
                for (x, y) in &waypoints {
                    if !x.is_finite() || !y.is_finite() || *x < 0.0 || *y < 0.0 {
                        return DaemonResponse::err(format!(
                            "invalid drag waypoint ({x}, {y}): coordinates must be finite and >= 0"
                        ));
                    }
                }
                if let Some(n) = steps
                    && !(2..=240).contains(&n)
                {
                    return DaemonResponse::err(format!(
                        "invalid drag steps {n}: expected 2..=240"
                    ));
                }
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let pre_snap = self.get_fresh_cached_snapshot(&resolved, display).await;
                let effective_settle = if after_snapshot && settle == SettleMode::None {
                    SettleMode::default()
                } else {
                    settle
                };
                let (sx, sy) = waypoints[0];
                let (ex, ey) = *waypoints.last().expect("validated >= 2 waypoints");
                let (receipt, settle_rec) = match session
                    .dispatch_gesture_on_display(
                        SimSessionGesture::Drag {
                            waypoints_pt: waypoints,
                            duration_ms,
                            steps,
                        },
                        display,
                        effective_settle,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                self.invalidate_udid_snapshots(&resolved).await;
                let after_snap_payload = if after_snapshot {
                    self.capture_unified_snapshot(
                        &resolved,
                        display,
                        include_private_views,
                        None,
                        None,
                        session.boot_generation(),
                    )
                    .await
                    .ok()
                    .map(|post| {
                        let delta = diff_ui_trees(pre_snap.as_ref(), Some(&post.snapshot));
                        // No settle record means nothing was observed: report null, not "settled and changed".
                        let settled = settle_rec.as_ref().map(|sr| sr.settled);
                        let waited_ms = settle_rec.as_ref().map(|sr| sr.waited_ms);
                        let changed = settle_rec.as_ref().map(|sr| sr.changed_from_baseline);
                        DaemonAfterSnapshot {
                            settled,
                            settle_waited_ms: waited_ms,
                            changed_from_baseline: changed,
                            snapshot: post.snapshot,
                            compact_text: post.compact_text,
                            delta,
                        }
                    })
                } else {
                    None
                };

                let steps_suffix = steps.map(|n| format!(" steps={n}")).unwrap_or_default();
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: Some(DaemonActionResult {
                        udid: resolved.to_string(),
                        action: "drag".to_string(),
                        driver: receipt.driver,
                        detail: format!(
                            "dragged ({sx:.0},{sy:.0} -> {ex:.0},{ey:.0}) duration={}ms{steps_suffix} on {resolved}",
                            duration_ms.clamp(20, 10_000)
                        ),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        settled: settle_rec.as_ref().map(|s| s.settled),
                        settle_waited_ms: settle_rec.as_ref().map(|s| s.waited_ms),
                        after_snapshot: after_snap_payload,
                    }),
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Button {
                udid,
                button,
                settle,
            } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let is_menu = button.trim().eq_ignore_ascii_case("menu");
                let normalized_btn = if is_menu {
                    None
                } else {
                    match normalize_sim_button(&button) {
                        Ok(n) => Some(n),
                        Err(e) => return DaemonResponse::from_error(&e),
                    }
                };
                let native_hid = Arc::clone(&self.native_hid);
                let u_clone = resolved.clone();
                let (driver, detail) =
                    match tokio::task::spawn_blocking(move || -> Result<(String, String)> {
                        if is_menu {
                            let keycode = resolve_hid_keycode("menu")?;
                            dispatch_button_native_or_fallback(
                                &u_clone,
                                native_hid.press_key(&u_clone, keycode),
                                || native_hid.invalidate(&u_clone),
                                || sim_press_key_axe_fallback(u_clone.as_str(), "menu"),
                            )
                        } else {
                            let norm = normalized_btn.expect("validated button");
                            dispatch_button_native_or_fallback(
                                &u_clone,
                                native_hid.press_button(&u_clone, norm),
                                || native_hid.invalidate(&u_clone),
                                || sim_press_button_axe_fallback(u_clone.as_str(), norm),
                            )
                        }
                    })
                    .await
                    {
                        Ok(Ok(v)) => v,
                        Ok(Err(e)) => return DaemonResponse::from_error(&e),
                        Err(e) => return DaemonResponse::err(format!("button task panicked: {e}")),
                    };
                self.invalidate_udid_snapshots(&resolved).await;
                let settle_rec = if settle != SettleMode::None {
                    session.wait_for_settle(None, settle).await.ok()
                } else {
                    None
                };
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: Some(DaemonActionResult {
                        udid: resolved.to_string(),
                        action: "button".to_string(),
                        driver,
                        detail,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        settled: settle_rec.as_ref().map(|s| s.settled),
                        settle_waited_ms: settle_rec.as_ref().map(|s| s.waited_ms),
                        after_snapshot: None,
                    }),
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Key { udid, key, settle } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let keycode = match resolve_hid_keycode(&key) {
                    Ok(k) => k,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let native_hid = Arc::clone(&self.native_hid);
                let u_clone = resolved.clone();
                let k_name = key.clone();
                let (driver, detail) =
                    match tokio::task::spawn_blocking(move || -> Result<(String, String)> {
                        match native_hid.press_key(&u_clone, keycode) {
                            Ok(d) => {
                                invalidate_tree_cache(u_clone.as_str());
                                Ok(("simulator_daemon_native_hid".to_string(), d))
                            }
                            Err(err) => {
                                native_hid.invalidate(&u_clone);
                                if !should_fallback_to_axe(&err) {
                                    invalidate_tree_cache(u_clone.as_str());
                                    return Err(err);
                                }
                                let d = sim_press_key_axe_fallback(u_clone.as_str(), &k_name)?;
                                Ok(("simulator_daemon_axe".to_string(), d))
                            }
                        }
                    })
                    .await
                    {
                        Ok(Ok(v)) => v,
                        Ok(Err(e)) => return DaemonResponse::from_error(&e),
                        Err(e) => return DaemonResponse::err(format!("key task panicked: {e}")),
                    };
                self.invalidate_udid_snapshots(&resolved).await;
                let settle_rec = if settle != SettleMode::None {
                    session.wait_for_settle(None, settle).await.ok()
                } else {
                    None
                };
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: Some(DaemonActionResult {
                        udid: resolved.to_string(),
                        action: "key".to_string(),
                        driver,
                        detail,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        settled: settle_rec.as_ref().map(|s| s.settled),
                        settle_waited_ms: settle_rec.as_ref().map(|s| s.waited_ms),
                        after_snapshot: None,
                    }),
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Launch {
                udid,
                bundle_id,
                args,
                terminate_existing,
                clear_state,
                inspect,
                inspect_port,
                settle_ms,
            } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                if clear_state {
                    let u_clear = resolved.as_str().to_string();
                    let bid_clear = bundle_id.clone();
                    match tokio::task::spawn_blocking(move || {
                        crate::runtime_launch::clear_sim_app_state(&u_clear, &bid_clear)
                    })
                    .await
                    {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            return DaemonResponse::err(format!(
                                "clear_state for '{bundle_id}' failed: {e:#}"
                            ));
                        }
                        Err(e) => {
                            return DaemonResponse::err(format!("clear_state task panicked: {e}"));
                        }
                    }
                }
                let effective_terminate = terminate_existing || clear_state;
                let u_str = resolved.as_str().to_string();
                let bid = bundle_id.clone();
                let launch_args = args.clone();
                let (detail, inspector_rec) = if inspect {
                    match tokio::task::spawn_blocking(move || {
                        launch_app_with_view_inspector(
                            &u_str,
                            &bid,
                            &launch_args,
                            effective_terminate,
                            inspect_port,
                        )
                    })
                    .await
                    {
                        Ok(Ok(rec)) => {
                            if rec.inspector_ready {
                                self.active_inspect_bundle
                                    .lock()
                                    .await
                                    .insert(resolved.clone(), rec.bundle_id.clone());
                            } else {
                                self.active_inspect_bundle.lock().await.remove(&resolved);
                            }
                            let summary = format!(
                                "launched {} on {} (inspector_ready={}, port={:?})",
                                rec.bundle_id, rec.udid, rec.inspector_ready, rec.port
                            );
                            (summary, Some(rec))
                        }
                        Ok(Err(e)) => return DaemonResponse::from_error(&e),
                        Err(e) => {
                            return DaemonResponse::err(format!("launch --inspect panicked: {e}"))
                        }
                    }
                } else {
                    self.active_inspect_bundle.lock().await.remove(&resolved);
                    clear_active_inspector_state(resolved.as_str());
                    match tokio::task::spawn_blocking(move || {
                        crate::sim_launch_app_with_terminate(
                            &u_str,
                            &bid,
                            &launch_args,
                            &[],
                            effective_terminate,
                        )
                    })
                    .await
                    {
                        Ok(Ok(d)) => (d, None),
                        Ok(Err(e)) => return DaemonResponse::from_error(&e),
                        Err(e) => return DaemonResponse::err(format!("launch task panicked: {e}")),
                    }
                };
                self.invalidate_udid_snapshots(&resolved).await;
                if settle_ms > 0 {
                    let quiet_ms = 250u64.min(settle_ms.max(1));
                    let _ = session.wait_for_non_blank_settle(quiet_ms, settle_ms).await;
                }
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: None,
                    launch: Some(DaemonLaunchResult {
                        udid: resolved.to_string(),
                        bundle_id,
                        detail,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        inspector: inspector_rec,
                        // Reached only after `clear_sim_app_state` succeeded (errors return early).
                        state_cleared: clear_state,
                    }),
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::OpenUrl { udid, url } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                if let Err(e) = self.ensure_live_session(&resolved).await {
                    return DaemonResponse::from_error(&e);
                }
                let u_str = resolved.as_str().to_string();
                let u_val = url.clone();
                let detail = match tokio::task::spawn_blocking(move || sim_open_url(&u_str, &u_val))
                    .await
                {
                    Ok(Ok(d)) => d,
                    Ok(Err(e)) => return DaemonResponse::from_error(&e),
                    Err(e) => return DaemonResponse::err(format!("open_url task panicked: {e}")),
                };
                self.invalidate_udid_snapshots(&resolved).await;
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: Some(DaemonActionResult {
                        udid: resolved.to_string(),
                        action: "open_url".to_string(),
                        driver: "simulator_daemon".to_string(),
                        detail,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        settled: None,
                        settle_waited_ms: None,
                        after_snapshot: None,
                    }),
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Screenshot {
                udid,
                out_path,
                settle_ms,
                allow_blank,
            } => {
                let t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let frame = if settle_ms > 0 {
                    let quiet_ms = 200u64.min(settle_ms.max(1));
                    match session.wait_for_non_blank_settle(quiet_ms, settle_ms).await {
                        Ok(rec) => rec.frame,
                        Err(e) => return DaemonResponse::from_error(&e),
                    }
                } else {
                    match session.capture_fresh_png().await {
                        Ok(f) => f,
                        Err(e) => return DaemonResponse::from_error(&e),
                    }
                };
                let png = match session.frame_to_png_bytes(&frame).await {
                    Ok(b) => b,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty())
                    && let Err(e) = fs::create_dir_all(parent)
                {
                    return DaemonResponse::err(format!("creating screenshot dir: {e}"));
                }
                if let Err(e) = fs::write(&out_path, &png) {
                    return DaemonResponse::err(format!(
                        "writing screenshot {}: {e}",
                        out_path.display()
                    ));
                }
                let near_uniform = crate::capture::is_near_uniform_frame(&png);
                // A sparse or empty-state screen can be near-uniform while the app is fully
                // rendered; only then is the AX tree consulted to tell it from a blank window.
                let app_ui_ready = if near_uniform && !allow_blank {
                    match self
                        .capture_unified_snapshot(
                            &resolved,
                            None,
                            false,
                            None,
                            None,
                            session.boot_generation(),
                        )
                        .await
                    {
                        Ok(snap) => crate::capture::is_app_ui_ready_tree(&snap.snapshot, None),
                        Err(_) => false,
                    }
                } else {
                    false
                };
                let verdict =
                    crate::capture::classify_frame_content(near_uniform, allow_blank, || {
                        app_ui_ready
                    });
                let content_drawn = verdict.content_drawn();
                let payload = DaemonScreenshotResult {
                    udid: resolved.to_string(),
                    path: out_path.clone(),
                    bytes: png.len(),
                    width_px: frame.width_px,
                    height_px: frame.height_px,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    content_drawn,
                };
                if !verdict.accepted() {
                    return DaemonResponse {
                        ok: false,
                        error_code: None,
                        error: Some(format!(
                            "screenshot '{}' is blank/uniform (at least 99.5% one color between 10% and 90% height) and the accessibility tree shows no rendered app UI; app drew no content within settle_ms={settle_ms} (set allow_blank for an intentionally solid-color screen)",
                            out_path.display()
                        )),
                        status: None,
                        snapshot: None,
                        action: None,
                        launch: None,
                        screenshot: Some(payload),
                        settle: None,
                        outcome: None,
                        screenshot_report: None,
                        message: None,
                    };
                }
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: None,
                    launch: None,
                    screenshot: Some(payload),
                    settle: None,
                    outcome: None,
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::Settle { udid, mode } => {
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                match session.wait_for_settle(None, mode).await {
                    Ok(rec) => DaemonResponse {
                        ok: true,
                        error_code: None,
                        error: None,
                        status: None,
                        snapshot: None,
                        action: None,
                        launch: None,
                        screenshot: None,
                        settle: Some(DaemonSettleResult {
                            udid: resolved.to_string(),
                            settled: rec.settled,
                            waited_ms: rec.waited_ms,
                            frames_observed: rec.frames_observed,
                            changed_from_baseline: rec.changed_from_baseline,
                        }),
                        outcome: None,
                        screenshot_report: None,
                        message: None,
                    },
                    Err(e) => DaemonResponse::from_error(&e),
                }
            }
            DaemonRequest::InvalidateCache { udid } => {
                if let Ok(resolved) = self.resolve_udid_fast(&udid).await {
                    self.invalidate_udid_snapshots(&resolved).await;
                    invalidate_tree_cache(resolved.as_str());
                    crate::capture::invalidate_native_capture(resolved.as_str());
                    crate::display::invalidate_live_transform(resolved.as_str());
                }
                DaemonResponse::ok_msg("invalidated snapshot cache")
            }
            DaemonRequest::EnsureLease { udid, stock } => {
                let target_opt = udid.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut opts = BootOptions::from_env(!stock, false)?;
                    opts.reject_already_booted = true;
                    SimLeaseGuard::acquire_with_options(
                        target_opt.as_deref(),
                        &opts,
                        &sim_lease_lock_dir(),
                    )
                })
                .await;
                match res {
                    Ok(Ok(guard)) => {
                        let leased_str = guard.udid().to_string();
                        if let Ok(parsed) = SimUdid::parse(&leased_str) {
                            self.evict_udid_caches(&parsed).await;
                            let _ = self.sessions.get_or_connect(parsed.as_str()).await;
                            self.owned_leases.lock().await.insert(parsed, guard);
                        }
                        DaemonResponse::ok_msg(leased_str)
                    }
                    Ok(Err(e)) => DaemonResponse::from_error(&e),
                    Err(e) => DaemonResponse::err(format!("ensure_lease task panicked: {e}")),
                }
            }
            DaemonRequest::ReleaseLease { udid } => {
                let Ok(parsed) = SimUdid::parse(&udid) else {
                    return DaemonResponse::err(format!("invalid simulator UUID '{udid}'"));
                };
                self.sessions.disconnect(parsed.as_str()).await;
                self.evict_udid_caches(&parsed).await;
                let removed = self.owned_leases.lock().await.remove(&parsed);
                if let Some(guard) = removed {
                    let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
                    DaemonResponse::ok_msg(format!("released and shut down leased {parsed}"))
                } else {
                    DaemonResponse::ok_msg(format!(
                        "{parsed} was not leased by this daemon (left untouched)"
                    ))
                }
            }
            DaemonRequest::Act {
                udid,
                action,
                options,
                display,
                include_private_views,
            } => {
                let total_t0 = Instant::now();
                let resolved = match self.resolve_udid_fast(&udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let session = match self.ensure_live_session(&resolved).await {
                    Ok(s) => s,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                let boot_gen = session.boot_generation().map(String::from);
                let op_name = action.op_name().to_string();

                let pre_tree = if options.collect_telemetry {
                    match self.get_fresh_cached_snapshot(&resolved, display).await {
                        Some(s) => Some(s),
                        None => self
                            .capture_unified_snapshot(
                                &resolved,
                                display,
                                include_private_views,
                                options.bundle_id.as_deref(),
                                None,
                                boot_gen.as_deref(),
                            )
                            .await
                            .ok()
                            .map(|r| r.snapshot),
                    }
                } else {
                    None
                };

                let u_pre = resolved.as_str().to_string();
                let act_pre = action.clone();
                let opts_pre = options.clone();
                let pre_state = match tokio::task::spawn_blocking(move || {
                    capture_telemetry_pre_state(&u_pre, &act_pre, &opts_pre)
                })
                .await
                {
                    Ok(st) => st,
                    Err(e) => return DaemonResponse::err(format!("pre-telemetry panicked: {e}")),
                };

                let change_baseline = if options.wait_change_ms.is_some() {
                    let u_cap = resolved.as_str().to_string();
                    let d_cap = display;
                    match tokio::task::spawn_blocking(move || {
                        crate::capture_screenshot_png_bytes_for_display(&u_cap, d_cap)
                    })
                    .await
                    {
                        Ok(Ok(bytes)) => Some(bytes),
                        Ok(Err(e)) => {
                            return DaemonResponse::err(format!(
                                "capturing the screen before the action for --wait-change: {e:#}"
                            ));
                        }
                        Err(e) => {
                            return DaemonResponse::err(format!(
                                "wait-change baseline capture panicked: {e}"
                            ));
                        }
                    }
                } else {
                    None
                };

                let (driver, detail) = match &action {
                    SimActionKind::Tap { target } => {
                        let TargetCoords { x, y, desc, .. } = match self
                            .resolve_target_coords(
                                &TargetQuery {
                                    udid: &resolved,
                                    display,
                                    include_private_views,
                                    inspect_bundle_id: options.bundle_id.as_deref(),
                                    expected_boot_token: boot_gen.as_deref(),
                                    opts: crate::selector::SelectOptions {
                                        first: options.first,
                                    },
                                },
                                target,
                            )
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => return DaemonResponse::from_error(&e),
                        };
                        match session
                            .dispatch_gesture_on_display(
                                SimSessionGesture::Tap { x_pt: x, y_pt: y },
                                display,
                                SettleMode::None,
                            )
                            .await
                        {
                            Ok((receipt, _)) => {
                                (receipt.driver, format!("tapped {desc} on {resolved}"))
                            }
                            Err(e) => return DaemonResponse::from_error(&e),
                        }
                    }
                    SimActionKind::Type { target, text } => {
                        let mut type_target = None;
                        if let Some(sel_target) = target
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && *s != "focused")
                        {
                            let TargetCoords { x, y, node, .. } = match self
                                .resolve_target_coords(
                                    &TargetQuery {
                                        udid: &resolved,
                                        display,
                                        include_private_views,
                                        inspect_bundle_id: options.bundle_id.as_deref(),
                                        expected_boot_token: boot_gen.as_deref(),
                                        opts: crate::selector::SelectOptions {
                                            first: options.first,
                                        },
                                    },
                                    sel_target,
                                )
                                .await
                            {
                                Ok(v) => v,
                                Err(e) => return DaemonResponse::from_error(&e),
                            };
                            type_target = Some(crate::type_verify::TypeTarget::from_tapped(
                                sel_target, node,
                            ));
                            if let Err(e) = session
                                .dispatch_gesture_on_display(
                                    SimSessionGesture::Tap { x_pt: x, y_pt: y },
                                    display,
                                    SettleMode::None,
                                )
                                .await
                            {
                                return DaemonResponse::from_error(&e);
                            }
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                        let u_clone = resolved.clone();
                        let native_hid = Arc::clone(&self.native_hid);
                        let txt = text.clone();
                        match tokio::task::spawn_blocking(move || {
                            crate::type_text_verified_with(
                                u_clone.as_str(),
                                display,
                                type_target.as_ref(),
                                &txt,
                                |u, t| match native_hid.type_text(&u_clone, t) {
                                    Ok(d) => {
                                        invalidate_tree_cache(u);
                                        Ok(("simulator_daemon_native_hid".to_string(), d))
                                    }
                                    Err(err) => {
                                        native_hid.invalidate(&u_clone);
                                        Err(err)
                                    }
                                },
                            )
                        })
                        .await
                        {
                            Ok(Ok(pair)) => pair,
                            Ok(Err(e)) => return DaemonResponse::from_error(&e),
                            Err(e) => {
                                return DaemonResponse::err(format!("type task panicked: {e}"))
                            }
                        }
                    }
                    SimActionKind::Swipe {
                        direction,
                        distance,
                    } => {
                        let info = match session.booted_info().await {
                            Ok(i) => i,
                            Err(e) => return DaemonResponse::from_error(&e),
                        };
                        let live = live_transform_async(&resolved, display).await;
                        let (vw, vh) = viewport_for_display(&info, display, live.as_ref());
                        let (sx, sy, ex, ey) =
                            match compute_directional_swipe(direction, *distance, vw, vh) {
                                Ok(pts) => pts,
                                Err(e) => return DaemonResponse::from_error(&e),
                            };
                        match session
                            .dispatch_gesture_on_display(
                                SimSessionGesture::Swipe {
                                    start_x_pt: sx,
                                    start_y_pt: sy,
                                    end_x_pt: ex,
                                    end_y_pt: ey,
                                    duration_ms: 450,
                                },
                                display,
                                SettleMode::None,
                            )
                            .await
                        {
                            Ok((receipt, _)) => (
                                receipt.driver,
                                format!(
                                    "swiped {direction} ({sx:.0},{sy:.0} -> {ex:.0},{ey:.0}) on {resolved}"
                                ),
                            ),
                            Err(e) => return DaemonResponse::from_error(&e),
                        }
                    }
                    SimActionKind::PressButton { button } => {
                        let is_menu = button.trim().eq_ignore_ascii_case("menu");
                        let norm = if is_menu {
                            None
                        } else {
                            match normalize_sim_button(button) {
                                Ok(n) => Some(n),
                                Err(e) => return DaemonResponse::from_error(&e),
                            }
                        };
                        let native_hid = Arc::clone(&self.native_hid);
                        let u_clone = resolved.clone();
                        match tokio::task::spawn_blocking(move || -> Result<(String, String)> {
                            if is_menu {
                                let kc = resolve_hid_keycode("menu")?;
                                let d = native_hid.press_key(&u_clone, kc)?;
                                invalidate_tree_cache(u_clone.as_str());
                                Ok(("simulator_daemon_native_hid".to_string(), d))
                            } else {
                                let n = norm.expect("validated button");
                                let d = native_hid.press_button(&u_clone, n)?;
                                invalidate_tree_cache(u_clone.as_str());
                                Ok(("simulator_daemon_native_hid".to_string(), d))
                            }
                        })
                        .await
                        {
                            Ok(Ok(pair)) => pair,
                            Ok(Err(e)) => return DaemonResponse::from_error(&e),
                            Err(e) => {
                                return DaemonResponse::err(format!("button task panicked: {e}"))
                            }
                        }
                    }
                    SimActionKind::PressKey { key } => {
                        let keycode = match resolve_hid_keycode(key) {
                            Ok(k) => k,
                            Err(e) => return DaemonResponse::from_error(&e),
                        };
                        let native_hid = Arc::clone(&self.native_hid);
                        let u_clone = resolved.clone();
                        match tokio::task::spawn_blocking(move || -> Result<(String, String)> {
                            let d = native_hid.press_key(&u_clone, keycode)?;
                            invalidate_tree_cache(u_clone.as_str());
                            Ok(("simulator_daemon_native_hid".to_string(), d))
                        })
                        .await
                        {
                            Ok(Ok(pair)) => pair,
                            Ok(Err(e)) => return DaemonResponse::from_error(&e),
                            Err(e) => {
                                return DaemonResponse::err(format!("key task panicked: {e}"))
                            }
                        }
                    }
                    SimActionKind::OpenUrl { url } => {
                        let u_str = resolved.as_str().to_string();
                        let u_val = url.clone();
                        match tokio::task::spawn_blocking(move || sim_open_url(&u_str, &u_val))
                            .await
                        {
                            Ok(Ok(d)) => ("simulator_daemon".to_string(), d),
                            Ok(Err(e)) => return DaemonResponse::from_error(&e),
                            Err(e) => {
                                return DaemonResponse::err(format!("open_url panicked: {e}"))
                            }
                        }
                    }
                    SimActionKind::Launch { bundle_id, args } => {
                        let u_str = resolved.as_str().to_string();
                        let bid = bundle_id.clone();
                        let la = args.clone();
                        match tokio::task::spawn_blocking(move || {
                            crate::sim_launch_app_no_settle(&u_str, &bid, &la)
                        })
                        .await
                        {
                            Ok(Ok(d)) => ("simulator_daemon".to_string(), d),
                            Ok(Err(e)) => return DaemonResponse::from_error(&e),
                            Err(e) => return DaemonResponse::err(format!("launch panicked: {e}")),
                        }
                    }
                };
                self.invalidate_udid_snapshots(&resolved).await;

                let screen_changed_ms = match (change_baseline, options.wait_change_ms) {
                    (Some(before), Some(window_ms)) => {
                        let u_wait = resolved.as_str().to_string();
                        let d_wait = display;
                        match tokio::task::spawn_blocking(move || {
                            crate::wait_for_screen_change(&u_wait, d_wait, &before, window_ms)
                        })
                        .await
                        {
                            Ok(Ok(Some(ms))) => Some(ms),
                            Ok(Ok(None)) => {
                                return DaemonResponse::err(format!(
                                    "{op_name} on {resolved} produced no visible change within {window_ms} ms ({detail})"
                                ));
                            }
                            Ok(Err(e)) => return DaemonResponse::from_error(&e),
                            Err(e) => {
                                return DaemonResponse::err(format!("wait-change panicked: {e}"));
                            }
                        }
                    }
                    _ => None,
                };

                let is_swipe = matches!(action, SimActionKind::Swipe { .. });
                let u_settle = resolved.as_str().to_string();
                let settle_budget = options.settle_timeout_ms;
                let settle_res = if settle_budget == 0 {
                    Err(anyhow::anyhow!(
                        "screen settle disabled (settle_timeout_ms=0)"
                    ))
                } else {
                    match tokio::task::spawn_blocking(move || {
                        crate::settle_after_action(&u_settle, display, is_swipe, settle_budget)
                            .map(|s| u128::from(s.waited_ms))
                    })
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => Err(anyhow::anyhow!("settle task panicked: {e}")),
                    }
                };

                let post_tree = if options.return_tree || options.collect_telemetry {
                    self.capture_unified_snapshot(
                        &resolved,
                        display,
                        include_private_views,
                        options.bundle_id.as_deref(),
                        None,
                        boot_gen.as_deref(),
                    )
                    .await
                    .ok()
                    .map(|r| r.snapshot)
                } else {
                    None
                };

                let u_fin = resolved.to_string();
                let opts_fin = options.clone();
                let outcome = match tokio::task::spawn_blocking(move || {
                    finalize_action_outcome(
                        u_fin,
                        op_name,
                        Some(driver),
                        detail,
                        total_t0,
                        screen_changed_ms,
                        settle_res,
                        &pre_state,
                        pre_tree,
                        post_tree,
                        &opts_fin,
                    )
                })
                .await
                {
                    Ok(o) => o,
                    Err(e) => {
                        return DaemonResponse::err(format!("telemetry finalize panicked: {e}"))
                    }
                };

                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: None,
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: Some(outcome),
                    screenshot_report: None,
                    message: None,
                }
            }
            DaemonRequest::CaptureScreenshot { req } => {
                let resolved = match self.resolve_udid_fast(&req.udid).await {
                    Ok(u) => u,
                    Err(e) => return DaemonResponse::from_error(&e),
                };
                // A shut-down target fails here at once instead of waiting on its framebuffer.
                let probe_udid = resolved.to_string();
                let device = match tokio::task::spawn_blocking(move || {
                    crate::capture::require_booted_screenshot_target(&probe_udid)
                })
                .await
                {
                    Ok(Ok(d)) => d,
                    Ok(Err(e)) => return DaemonResponse::from_error(&e),
                    Err(e) => return DaemonResponse::err(format!("booted check panicked: {e}")),
                };
                let deadline = crate::capture::screenshot_deadline(&req);
                match tokio::time::timeout(deadline, self.ensure_live_session(&resolved)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return DaemonResponse::from_error(&e),
                    Err(_) => {
                        return DaemonResponse::err(format!(
                            "{}: connecting to simulator {resolved} took longer than {}s",
                            crate::capture::SCREENSHOT_TIMEOUT,
                            deadline.as_secs()
                        ))
                    }
                }
                let invalidates_tree = req.install.is_some() || req.launch.is_some();
                let mut normalized_req = req;
                normalized_req.udid = resolved.to_string();
                let report = match tokio::task::spawn_blocking(move || {
                    crate::capture::capture_sim_screenshot_for_device(device, &normalized_req)
                })
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => return DaemonResponse::from_error(&e),
                    Err(e) => {
                        return DaemonResponse::err(format!("capture_screenshot panicked: {e}"))
                    }
                };
                if invalidates_tree {
                    self.invalidate_udid_snapshots(&resolved).await;
                }
                DaemonResponse {
                    ok: true,
                    error_code: None,
                    error: None,
                    status: None,
                    snapshot: None,
                    action: None,
                    launch: None,
                    screenshot: None,
                    settle: None,
                    outcome: None,
                    screenshot_report: Some(report),
                    message: None,
                }
            }
        }
    }
}
