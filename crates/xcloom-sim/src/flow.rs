//! Declarative multi-step simulator flow execution and step receipts.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use crate::actions::{
    sim_install_app, sim_launch_app, sim_open_url, sim_press_button, sim_press_key, sim_swipe,
    sim_tap, sim_type_text, sim_wait_for_selector,
};
use crate::boot::{boot_simulator, resolve_target_udid, shutdown_simulator};
use crate::png_diff::compare_png_bytes;
use crate::{
    posture, record, wait_until_screen_settles, DaemonRequest, SettleMode, SimDaemonClient,
    SimDisplayTarget,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SimFlowStep {
    Boot {
        #[serde(default = "default_true")]
        slim: bool,
    },
    Install {
        app_path: PathBuf,
    },
    Launch {
        bundle_id: String,
        #[serde(default)]
        args: Vec<String>,
    },
    OpenUrl {
        url: String,
    },
    Tap {
        target: String,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        settle: Option<SettleMode>,
    },
    Type {
        #[serde(default)]
        target: Option<String>,
        text: String,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
    },
    Swipe {
        direction: String,
        #[serde(default = "default_swipe_distance")]
        distance: f64,
        #[serde(default)]
        duration_ms: Option<u64>,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        settle: Option<SettleMode>,
    },
    Drag {
        from: (f64, f64),
        to: (f64, f64),
        #[serde(default)]
        via: Vec<(f64, f64)>,
        #[serde(default = "default_drag_duration_ms")]
        duration_ms: u64,
        #[serde(default)]
        steps: Option<usize>,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        settle: Option<SettleMode>,
    },
    Sleep {
        ms: u64,
    },
    PressButton {
        button: String,
    },
    PressKey {
        key: String,
    },
    Unfold {
        #[serde(default = "default_hinge_settle_ms")]
        settle_ms: u64,
    },
    Fold {
        #[serde(default = "default_hinge_settle_ms")]
        settle_ms: u64,
    },
    Hinge {
        angle: f64,
        #[serde(default = "default_hinge_settle_ms")]
        settle_ms: u64,
    },
    Rotate {
        orientation: String,
    },
    WaitFor {
        target: String,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    Settle {
        #[serde(default = "default_settle_ms")]
        timeout_ms: u64,
    },
    Screenshot {
        path: PathBuf,
    },
    AssertDiff {
        baseline: PathBuf,
        #[serde(default)]
        diff_out: Option<PathBuf>,
        #[serde(default = "default_max_mismatch")]
        max_mismatch_pct: f64,
    },
    Shutdown,
}

fn default_true() -> bool {
    true
}
fn default_swipe_distance() -> f64 {
    280.0
}
fn default_drag_duration_ms() -> u64 {
    400
}
fn default_timeout_ms() -> u64 {
    5000
}
fn default_settle_ms() -> u64 {
    2500
}
fn default_max_mismatch() -> f64 {
    0.25
}
fn default_hinge_settle_ms() -> u64 {
    posture::DEFAULT_HINGE_SETTLE_MS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimStepReceipt {
    pub step_index: usize,
    pub op: String,
    pub ok: bool,
    pub elapsed_ms: u128,
    pub detail: String,
}

/// Options controlling [`run_sim_flow_with_options`].
#[derive(Debug, Clone, Default)]
pub struct SimFlowOptions {
    /// Optional video recording attached to the entire flow. When set, gestures default to
    /// `SettleMode::None` and dispatch via the resident native HID daemon to avoid `simctl io
    /// screenshot` polling starving VideoToolbox H.264 encoding.
    pub record: Option<record::SimVideoRecordOptions>,
    /// Optional default CoreSimulator display (`primary`/`cover` or `primary-1`/`inner`) for steps
    /// that do not specify their own display.
    pub display: Option<SimDisplayTarget>,
    /// Dispatch gestures through the resident `xcloom sim daemon` (auto-enabled when `record` is
    /// set or when a flow contains a `drag` step).
    pub use_daemon: bool,
}

/// Structured output returned by [`run_sim_flow_with_options`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimFlowReport {
    pub ok: bool,
    pub udid: String,
    pub steps: Vec<SimStepReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<record::SimVideoRecordReport>,
}

pub fn run_sim_flow(udid_or_name: &str, steps: &[SimFlowStep]) -> Result<Vec<SimStepReceipt>> {
    let has_drag = steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. }));
    let report = run_sim_flow_with_options(
        udid_or_name,
        steps,
        &SimFlowOptions {
            record: None,
            display: None,
            use_daemon: has_drag,
        },
    )?;
    Ok(report.steps)
}

pub fn run_sim_flow_with_options(
    udid_or_name: &str,
    steps: &[SimFlowStep],
    opts: &SimFlowOptions,
) -> Result<SimFlowReport> {
    let mut active_udid = udid_or_name.to_string();
    let is_recording = opts.record.is_some();
    let use_daemon = opts.use_daemon
        || is_recording
        || steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. }));

    // Resolve and pre-warm the resident HID daemon BEFORE starting `recordVideo` so daemon startup
    // latency never pads the start of the video.
    if use_daemon {
        SimDaemonClient::default().ensure_running()?;
    }

    let recorder = if let Some(ref rec_opts) = opts.record {
        // Resolve the target UDID once so `recordVideo` and all subsequent flow steps target the
        // exact same simulator.
        let resolved = resolve_target_udid(&active_udid, true)?;
        active_udid = resolved.clone();
        Some(record::SimVideoRecorder::start(
            &resolved,
            rec_opts.clone(),
        )?)
    } else {
        None
    };

    let mut receipts = Vec::with_capacity(steps.len());

    for (idx, step) in steps.iter().enumerate() {
        let st = Instant::now();
        let (op_name, detail) = match step {
            SimFlowStep::Boot { slim } => {
                let (u, ms, m) = boot_simulator(&active_udid, *slim, true)?;
                active_udid = u.clone();
                ("boot", format!("booted {u} via {m} ({ms} ms)"))
            }
            SimFlowStep::Install { app_path } => {
                ("install", sim_install_app(&active_udid, app_path)?)
            }
            SimFlowStep::Launch { bundle_id, args } => {
                ("launch", sim_launch_app(&active_udid, bundle_id, args)?)
            }
            SimFlowStep::OpenUrl { url } => ("open_url", sim_open_url(&active_udid, url)?),
            SimFlowStep::Tap {
                target,
                display,
                settle,
            } => {
                let disp = (*display).or(opts.display);
                if use_daemon {
                    let effective_settle = settle.unwrap_or(if is_recording {
                        SettleMode::None
                    } else {
                        SettleMode::Stable {
                            quiet_ms: 250,
                            max_wait_ms: 1500,
                        }
                    });
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Tap {
                        udid: active_udid.clone(),
                        target: target.clone(),
                        settle: effective_settle,
                        after_snapshot: false,
                        display: disp,
                        include_private_views: false,
                        inspect_bundle_id: None,
                        first: false,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon tap failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| format!("{} ({})", a.detail, a.driver))
                        .unwrap_or_else(|| format!("tapped {target}"));
                    ("tap", d)
                } else {
                    let wait_settle = !matches!(settle, Some(SettleMode::None));
                    ("tap", sim_tap(&active_udid, target, wait_settle)?)
                }
            }
            SimFlowStep::Type {
                target,
                text,
                display,
            } => {
                if use_daemon {
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Type {
                        udid: active_udid.clone(),
                        target: target.clone(),
                        text: text.clone(),
                        settle: SettleMode::None,
                        after_snapshot: false,
                        display: (*display).or(opts.display),
                        include_private_views: false,
                        first: false,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon type failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| a.detail)
                        .unwrap_or_else(|| format!("typed {} chars", text.chars().count()));
                    ("type", d)
                } else {
                    (
                        "type",
                        sim_type_text(&active_udid, target.as_deref(), text)?,
                    )
                }
            }
            SimFlowStep::Swipe {
                direction,
                distance,
                duration_ms,
                display,
                settle,
            } => {
                if use_daemon {
                    let effective_settle = settle.unwrap_or(if is_recording {
                        SettleMode::None
                    } else {
                        SettleMode::Stable {
                            quiet_ms: 450,
                            max_wait_ms: 5000,
                        }
                    });
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Swipe {
                        udid: active_udid.clone(),
                        direction: Some(direction.clone()),
                        distance: *distance,
                        start: None,
                        end: None,
                        duration_ms: duration_ms.unwrap_or(350),
                        settle: effective_settle,
                        after_snapshot: false,
                        display: (*display).or(opts.display),
                        include_private_views: false,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon swipe failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| format!("{} ({})", a.detail, a.driver))
                        .unwrap_or_else(|| format!("swiped {direction}"));
                    ("swipe", d)
                } else {
                    ("swipe", sim_swipe(&active_udid, direction, *distance)?)
                }
            }
            SimFlowStep::Drag {
                from,
                to,
                via,
                duration_ms,
                steps: drag_steps,
                display,
                settle,
            } => {
                let mut waypoints = Vec::with_capacity(via.len() + 2);
                waypoints.push(*from);
                waypoints.extend(via.iter().copied());
                waypoints.push(*to);
                let effective_settle = settle.unwrap_or(SettleMode::None);
                let resp = SimDaemonClient::default().call(&DaemonRequest::Drag {
                    udid: active_udid.clone(),
                    waypoints,
                    duration_ms: *duration_ms,
                    steps: *drag_steps,
                    settle: effective_settle,
                    after_snapshot: false,
                    display: (*display).or(opts.display),
                    include_private_views: false,
                })?;
                if !resp.ok {
                    bail!(
                        "{}",
                        resp.error
                            .unwrap_or_else(|| "simulator daemon drag failed".to_string())
                    );
                }
                let d = resp
                    .action
                    .map(|a| format!("{} ({})", a.detail, a.driver))
                    .unwrap_or_else(|| {
                        format!(
                            "dragged ({:.0},{:.0} -> {:.0},{:.0})",
                            from.0, from.1, to.0, to.1
                        )
                    });
                ("drag", d)
            }
            SimFlowStep::Sleep { ms } => {
                let bounded = (*ms).min(60_000);
                thread::sleep(Duration::from_millis(bounded));
                ("sleep", format!("slept {bounded} ms"))
            }
            SimFlowStep::PressButton { button } => {
                if use_daemon {
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Button {
                        udid: active_udid.clone(),
                        button: button.clone(),
                        settle: SettleMode::None,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon button failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| a.detail)
                        .unwrap_or_else(|| format!("pressed {button}"));
                    ("press_button", d)
                } else {
                    ("press_button", sim_press_button(&active_udid, button)?)
                }
            }
            SimFlowStep::PressKey { key } => {
                if use_daemon {
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Key {
                        udid: active_udid.clone(),
                        key: key.clone(),
                        settle: SettleMode::None,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon key failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| a.detail)
                        .unwrap_or_else(|| format!("pressed key {key}"));
                    ("press_key", d)
                } else {
                    ("press_key", sim_press_key(&active_udid, key)?)
                }
            }
            SimFlowStep::WaitFor { target, timeout_ms } => (
                "wait_for",
                sim_wait_for_selector(&active_udid, target, *timeout_ms)?,
            ),
            SimFlowStep::Settle { timeout_ms } => {
                let u = resolve_target_udid(&active_udid, true)?;
                let (_, ms) = wait_until_screen_settles(&u, *timeout_ms)?;
                ("settle", format!("screen settled in {ms} ms"))
            }
            SimFlowStep::Screenshot { path } => {
                let u = resolve_target_udid(&active_udid, true)?;
                let (png, _) = wait_until_screen_settles(&u, 1500)?;
                if let Some(p) = path.parent()
                    && !p.as_os_str().is_empty()
                {
                    fs::create_dir_all(p)?;
                }
                fs::write(path, &png)?;
                (
                    "screenshot",
                    format!("wrote {} ({} KB)", path.display(), png.len() / 1024),
                )
            }
            SimFlowStep::AssertDiff {
                baseline,
                diff_out,
                max_mismatch_pct,
            } => {
                let u = resolve_target_udid(&active_udid, true)?;
                let (cand_png, _) = wait_until_screen_settles(&u, 1500)?;
                let base_png = fs::read(baseline)?;
                let (sum, diff_img) = compare_png_bytes(
                    &base_png,
                    &cand_png,
                    4,
                    *max_mismatch_pct,
                    diff_out.is_some(),
                )?;
                if let (Some(dp), Some(bytes)) = (diff_out, diff_img) {
                    if let Some(p) = dp.parent()
                        && !p.as_os_str().is_empty()
                    {
                        fs::create_dir_all(p)?;
                    }
                    fs::write(dp, bytes)?;
                }
                if !sum.passed {
                    bail!(
                        "visual regression failed: {:.3}% mismatch > {:.3}% threshold (bbox={})",
                        sum.mismatch_pct,
                        max_mismatch_pct,
                        sum.changed_bbox_text()
                    );
                }
                (
                    "assert_diff",
                    format!("passed ({:.4}% mismatch)", sum.mismatch_pct),
                )
            }
            SimFlowStep::Shutdown => {
                let u = shutdown_simulator(&active_udid)?;
                ("shutdown", format!("shut down {u}"))
            }
            SimFlowStep::Unfold { settle_ms } => {
                let rep = posture::sim_unfold(&active_udid, *settle_ms)?;
                (
                    "unfold",
                    format!(
                        "unfolded {} to {:.0} deg ({} ms)",
                        rep.device_name, rep.angle_deg, rep.elapsed_ms
                    ),
                )
            }
            SimFlowStep::Fold { settle_ms } => {
                let rep = posture::sim_fold(&active_udid, *settle_ms)?;
                (
                    "fold",
                    format!(
                        "folded {} to {:.0} deg ({} ms)",
                        rep.device_name, rep.angle_deg, rep.elapsed_ms
                    ),
                )
            }
            SimFlowStep::Hinge { angle, settle_ms } => {
                let rep = posture::sim_set_hinge_angle(&active_udid, *angle, *settle_ms)?;
                (
                    "hinge",
                    format!(
                        "set {} hinge to {:.1} deg ({}, {} ms)",
                        rep.device_name, rep.angle_deg, rep.posture, rep.elapsed_ms
                    ),
                )
            }
            SimFlowStep::Rotate { orientation } => {
                let orient = posture::SimOrientation::parse(orientation)?;
                let rep = posture::sim_rotate_orientation(&active_udid, orient)?;
                (
                    "rotate",
                    match rep.status.as_str() {
                        "ok" => format!(
                            "rotated {} to {} ({} ms)",
                            rep.device_name, rep.orientation, rep.elapsed_ms
                        ),
                        other => format!(
                            "rotate {} to {}: {other}{} ({} ms)",
                            rep.device_name,
                            rep.orientation,
                            rep.reason
                                .as_deref()
                                .map(|r| format!(" ({r})"))
                                .unwrap_or_default(),
                            rep.elapsed_ms
                        ),
                    },
                )
            }
        };

        receipts.push(SimStepReceipt {
            step_index: idx,
            op: op_name.to_string(),
            ok: true,
            elapsed_ms: st.elapsed().as_millis(),
            detail,
        });
    }

    let recording = match recorder {
        Some(rec) => Some(rec.finish()?),
        None => None,
    };

    Ok(SimFlowReport {
        ok: true,
        udid: active_udid,
        steps: receipts,
        recording,
    })
}
