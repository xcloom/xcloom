//! One request and one result for the interactive simulator actions `tap`, `type`, `swipe`, and
//! `drag`, shared by `xcloom sim <verb>` and MCP `xcloom_sim`.
//!
//! The CLI turns its flags into a [`SimActRequest`], MCP deserializes its arguments into the same
//! struct, and both call [`execute`]. Defaults (settle mode, swipe distance, durations) and the
//! choice between the resident daemon's gesture RPCs and the telemetry path live here only.
//!
//! Every result says what was observed after the action ([`Verification`]): a sent touch is not
//! reported as a working one unless the screen, the accessibility tree, or the typed field showed
//! it.

use crate::daemon::{DaemonActionResult, DaemonAfterSnapshot, DaemonRequest, SimDaemonClient};
use crate::display::{SimDisplayTarget, UiOrientation};
use crate::session::SettleMode;
use crate::telemetry::{ActionOutcome, ActionTelemetry, SimActOptions, SimActionKind};
use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Swipe length in points when the caller gives none.
pub const DEFAULT_SWIPE_DISTANCE_PT: f64 = 280.0;
/// Swipe duration when the caller gives none.
pub const DEFAULT_SWIPE_DURATION_MS: u64 = 350;
/// Drag duration when the caller gives none.
pub const DEFAULT_DRAG_DURATION_MS: u64 = 400;
/// Settle budget for the telemetry path.
const TELEMETRY_SETTLE_TIMEOUT_MS: u64 = 1500;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimActVerb {
    #[default]
    Tap,
    Type,
    Swipe,
    Drag,
}

impl SimActVerb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tap => "tap",
            Self::Type => "type",
            Self::Swipe => "swipe",
            Self::Drag => "drag",
        }
    }
}

/// One interactive action. Field names are the MCP argument names.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SimActRequest {
    pub udid: String,
    #[serde(deserialize_with = "crate::display::target::deserialize_opt_display")]
    pub display: Option<SimDisplayTarget>,
    pub action: SimActVerb,
    /// `tap`: selector or `x,y`. `type`: optional field to focus first.
    pub target: Option<String>,
    /// `type`: the text.
    pub text: Option<String>,
    /// `swipe`: `up`, `down`, `left`, `right`.
    pub direction: Option<String>,
    /// `swipe`: length in points (default [`DEFAULT_SWIPE_DISTANCE_PT`]).
    pub distance: Option<f64>,
    /// `swipe` / `drag`: gesture duration.
    pub duration_ms: Option<u64>,
    /// `drag`: `X,Y` points.
    pub from: Option<String>,
    pub to: Option<String>,
    pub via: Vec<String>,
    /// `drag`: interpolation steps (`2..=240`).
    pub steps: Option<usize>,
    /// `none`, `first_change`, or `stable`; the default depends on the verb.
    pub settle: Option<String>,
    pub after_snapshot: bool,
    /// Fail unless the screen visibly changes within this many ms.
    pub wait_change_ms: Option<u64>,
    pub telemetry: bool,
    pub return_tree: bool,
    pub bundle_id: Option<String>,
    #[serde(alias = "dsym_path")]
    pub dsym: Option<PathBuf>,
    pub include_private_views: bool,
    /// `tap` / `type`: take the first usable match when the selector matches several, instead
    /// of failing with `ambiguous_selector`.
    pub first: bool,
}

/// What was observed after the action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Verification {
    /// Something changed because of the action.
    Verified { evidence: String },
    /// Nothing was observed, or nothing changed; the touch was sent but its effect is unknown.
    Unverified { reason: String },
    /// The observation contradicts the request.
    Contradicted { expected: String, observed: String },
}

/// The display mapping the touches were sent with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppliedTransform {
    pub display: String,
    pub orientation: Option<UiOrientation>,
    /// Turn from UI points to the digitizer, in degrees.
    pub rotation_deg: Option<u16>,
    /// `verified`, `identity`, `unverified`, or `failed` (see `xcloom sim calibrate`).
    pub calibration: String,
}

/// Result of [`execute`]: a superset of the earlier daemon and telemetry results, so existing
/// `--json` readers keep their fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimActReport {
    pub udid: String,
    pub action: String,
    pub ok: bool,
    /// The HID or `axe` call that sends the gesture returned success.
    pub delivered: bool,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<AppliedTransform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    pub detail: String,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_waited_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_changed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_snapshot: Option<DaemonAfterSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<ActionTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<UiTreeSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_tree: Option<String>,
}

/// Parse a `--settle` / MCP `settle` value; `None` or empty keeps `default_mode`.
pub fn parse_settle(raw: Option<&str>, default_mode: SettleMode) -> Result<SettleMode> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_mode);
    };
    match s.to_ascii_lowercase().as_str() {
        "none" | "off" => Ok(SettleMode::None),
        "first_change" | "first-change" | "change" => {
            Ok(SettleMode::FirstChange { max_wait_ms: 1500 })
        }
        "stable" | "idle" => Ok(SettleMode::Stable {
            quiet_ms: 350,
            max_wait_ms: 1500,
        }),
        other => bail!("invalid settle value '{other}'; expected none, first_change, or stable"),
    }
}

/// Settle mode for `req` when it names none.
pub fn default_settle(req: &SimActRequest) -> SettleMode {
    match (req.action, req.after_snapshot) {
        (SimActVerb::Swipe, _) => SettleMode::Stable {
            quiet_ms: 450,
            max_wait_ms: 5000,
        },
        (SimActVerb::Type, true) => SettleMode::Stable {
            quiet_ms: 250,
            max_wait_ms: 1500,
        },
        (SimActVerb::Tap | SimActVerb::Drag, true) => SettleMode::Stable {
            quiet_ms: 300,
            max_wait_ms: 1500,
        },
        (_, false) => SettleMode::None,
    }
}

fn required<'a>(v: &'a Option<String>, verb: SimActVerb, field: &str) -> Result<&'a str> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("{} needs `{field}`", verb.as_str()))
}

/// The resident daemon's gesture request for `req`.
pub fn daemon_request(req: &SimActRequest) -> Result<DaemonRequest> {
    let settle = parse_settle(req.settle.as_deref(), default_settle(req))?;
    let udid = req.udid.clone();
    Ok(match req.action {
        SimActVerb::Tap => DaemonRequest::Tap {
            udid,
            target: required(&req.target, req.action, "target")?.to_string(),
            settle,
            after_snapshot: req.after_snapshot,
            display: req.display,
            include_private_views: req.include_private_views,
            inspect_bundle_id: req.bundle_id.clone(),
            first: req.first,
        },
        SimActVerb::Type => DaemonRequest::Type {
            udid,
            target: req.target.clone().filter(|t| !t.trim().is_empty()),
            text: required(&req.text, req.action, "text")?.to_string(),
            settle,
            after_snapshot: req.after_snapshot,
            display: req.display,
            include_private_views: req.include_private_views,
            first: req.first,
        },
        SimActVerb::Swipe => DaemonRequest::Swipe {
            udid,
            direction: Some(required(&req.direction, req.action, "direction")?.to_string()),
            distance: req.distance.unwrap_or(DEFAULT_SWIPE_DISTANCE_PT),
            start: None,
            end: None,
            duration_ms: req.duration_ms.unwrap_or(DEFAULT_SWIPE_DURATION_MS),
            settle,
            after_snapshot: req.after_snapshot,
            display: req.display,
            include_private_views: req.include_private_views,
        },
        SimActVerb::Drag => DaemonRequest::Drag {
            udid,
            waypoints: drag_waypoints(req)?,
            duration_ms: req.duration_ms.unwrap_or(DEFAULT_DRAG_DURATION_MS),
            steps: req.steps,
            settle,
            after_snapshot: req.after_snapshot,
            display: req.display,
            include_private_views: req.include_private_views,
        },
    })
}

fn drag_waypoints(req: &SimActRequest) -> Result<Vec<(f64, f64)>> {
    let from = required(&req.from, req.action, "from")?;
    let to = required(&req.to, req.action, "to")?;
    if let Some(n) = req.steps
        && !(2..=240).contains(&n)
    {
        bail!("invalid steps {n}: expected 2..=240");
    }
    let mut pts = vec![crate::parse_xy_point(from).context("parsing `from`")?];
    for v in &req.via {
        pts.push(crate::parse_xy_point(v).context("parsing `via`")?);
    }
    pts.push(crate::parse_xy_point(to).context("parsing `to`")?);
    Ok(pts)
}

/// `true` when `req` needs the telemetry path (screen-change check, telemetry, or tree return).
pub fn wants_telemetry_path(req: &SimActRequest) -> bool {
    req.telemetry || req.return_tree || req.wait_change_ms.is_some()
}

fn telemetry_action(req: &SimActRequest) -> Result<SimActionKind> {
    Ok(match req.action {
        SimActVerb::Tap => SimActionKind::Tap {
            target: required(&req.target, req.action, "target")?.to_string(),
        },
        SimActVerb::Type => SimActionKind::Type {
            target: req.target.clone().filter(|t| !t.trim().is_empty()),
            text: required(&req.text, req.action, "text")?.to_string(),
        },
        SimActVerb::Swipe => SimActionKind::Swipe {
            direction: required(&req.direction, req.action, "direction")?.to_string(),
            distance: req.distance.unwrap_or(DEFAULT_SWIPE_DISTANCE_PT),
        },
        SimActVerb::Drag => bail!(
            "drag does not support telemetry, return_tree, or wait_change; use after_snapshot to observe it"
        ),
    })
}

/// What a daemon gesture result shows about the action's effect.
pub fn verification_from_daemon(verb: SimActVerb, res: &DaemonActionResult) -> Verification {
    if verb == SimActVerb::Type {
        // `type` fails unless the read-back found the text in a field.
        return Verification::Verified {
            evidence: "a text field holds the typed text".into(),
        };
    }
    match &res.after_snapshot {
        Some(a) if !a.delta.added_elements.is_empty() || !a.delta.removed_elements.is_empty() => {
            Verification::Verified {
                evidence: format!("accessibility tree changed ({})", a.delta.summary),
            }
        }
        Some(a) if a.changed_from_baseline == Some(true) => Verification::Verified {
            evidence: "the screen changed after the action".into(),
        },
        Some(a) if a.changed_from_baseline == Some(false) => Verification::Unverified {
            reason: "neither the screen nor the accessibility tree changed after the action".into(),
        },
        Some(_) => Verification::Unverified {
            reason: "the accessibility tree did not change and no frames were compared (settle none)".into(),
        },
        None => Verification::Unverified {
            reason: "nothing was observed after the action; pass --wait-change or --after-snapshot to check it".into(),
        },
    }
}

/// What a telemetry-path result shows about the action's effect.
pub fn verification_from_outcome(verb: SimActVerb, out: &ActionOutcome) -> Verification {
    if verb == SimActVerb::Type {
        return Verification::Verified {
            evidence: "a text field holds the typed text".into(),
        };
    }
    if let Some(ms) = out.screen_changed_ms {
        return Verification::Verified {
            evidence: format!("the screen changed {ms} ms after the action"),
        };
    }
    match out.telemetry.as_ref().and_then(|t| t.tree_diff.as_ref()) {
        Some(d) if !d.added_elements.is_empty() || !d.removed_elements.is_empty() => {
            Verification::Verified {
                evidence: format!("accessibility tree changed ({})", d.summary),
            }
        }
        Some(_) => Verification::Unverified {
            reason: "the accessibility tree did not change after the action".into(),
        },
        None => Verification::Unverified {
            reason: "nothing was observed after the action; pass --wait-change or --after-snapshot to check it".into(),
        },
    }
}

fn applied_transform(udid: &str, display: Option<SimDisplayTarget>) -> Option<AppliedTransform> {
    let live = crate::display::live_transform(udid, display).ok()?;
    Some(AppliedTransform {
        display: live.device_name.clone(),
        orientation: live.orientation,
        rotation_deg: live.calibration.rotation().map(|r| r.degrees()),
        calibration: live.calibration.as_str().to_string(),
    })
}

/// Report for a daemon gesture result.
pub fn report_from_daemon(req: &SimActRequest, res: DaemonActionResult) -> SimActReport {
    let verification = verification_from_daemon(req.action, &res);
    SimActReport {
        transform: None,
        ok: true,
        delivered: true,
        verification,
        driver: Some(res.driver),
        detail: res.detail,
        elapsed_ms: res.elapsed_ms,
        settled: res.settled,
        settle_waited_ms: res.settle_waited_ms,
        screen_changed_ms: None,
        after_snapshot: res.after_snapshot,
        telemetry: None,
        tree: None,
        compact_tree: None,
        udid: res.udid,
        action: res.action,
    }
}

/// Report for a telemetry-path result.
pub fn report_from_outcome(req: &SimActRequest, out: ActionOutcome) -> SimActReport {
    let verification = verification_from_outcome(req.action, &out);
    SimActReport {
        transform: None,
        ok: out.ok,
        delivered: true,
        verification,
        driver: out.driver,
        detail: out.detail,
        elapsed_ms: u64::try_from(out.elapsed_ms).unwrap_or(u64::MAX),
        settled: out.telemetry.as_ref().map(|t| t.settled_ms.is_some()),
        settle_waited_ms: out
            .telemetry
            .as_ref()
            .and_then(|t| t.settled_ms)
            .map(|ms| u64::try_from(ms).unwrap_or(u64::MAX)),
        screen_changed_ms: out.screen_changed_ms,
        after_snapshot: None,
        telemetry: out.telemetry,
        tree: out.tree,
        compact_tree: out.compact_tree,
        udid: out.udid,
        action: out.action,
    }
}

/// Run one interactive action the same way for the CLI and MCP.
pub fn execute(req: &SimActRequest) -> Result<SimActReport> {
    let mut report = if wants_telemetry_path(req) {
        let out = crate::telemetry::sim_act_with_telemetry_on_display(
            &req.udid,
            telemetry_action(req)?,
            &SimActOptions {
                bundle_id: req.bundle_id.clone(),
                return_tree: req.return_tree,
                collect_telemetry: req.telemetry,
                settle_timeout_ms: TELEMETRY_SETTLE_TIMEOUT_MS,
                dsym_path: req.dsym.clone(),
                wait_change_ms: req.wait_change_ms,
                first: req.first,
            },
            req.display,
        )?;
        report_from_outcome(req, out)
    } else {
        let resp = SimDaemonClient::default().call(&daemon_request(req)?)?;
        if !resp.ok {
            return Err(
                resp.into_error(&format!("simulator daemon {} failed", req.action.as_str()))
            );
        }
        let res = resp.action.with_context(|| {
            format!(
                "simulator daemon {} response missing its action payload",
                req.action.as_str()
            )
        })?;
        report_from_daemon(req, res)
    };
    if req.action != SimActVerb::Type {
        report.transform = applied_transform(&report.udid, req.display);
    }
    Ok(report)
}
