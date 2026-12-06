//! Output of the `preview --live` loop: where the event stream goes ([`LiveOutput`]), and
//! printing each pump's events and device artifacts.

use super::*;
use xcloom_pack::live_preview::{render_event_line, terminal_outcome};

/// Where the live loop writes its events. Every event is also appended to the session's
/// `events.ndjson` by the session itself, whatever this says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveOutput {
    /// Human-readable lines on stdout.
    Text,
    /// One JSON object per line on stdout (`--json`).
    Ndjson,
    /// Nothing on stdout (an MCP session in the background, whose stdout is the protocol
    /// channel; readers use `events.ndjson`).
    Quiet,
}

impl LiveOutput {
    pub(crate) fn for_json(as_json: bool) -> Self {
        if as_json {
            Self::Ndjson
        } else {
            Self::Text
        }
    }

    /// Print `event` the way this output shows events.
    pub(crate) fn emit_event(&self, event: &LiveEvent) -> Result<()> {
        match self {
            Self::Ndjson => crate::emit_json_line(event.to_line()?),
            Self::Text => {
                if let Some(line) = render_event_line(&event.kind) {
                    println!("{line}");
                }
            }
            Self::Quiet => {}
        }
        Ok(())
    }
}

/// Log, print and record device artifacts read during one pump.
pub(super) fn render_artifacts(
    session: &mut LivePreviewSession<PreviewHotTunnelBackend>,
    dispositions: Vec<artifacts::DevicePayloadDisposition>,
    out: &LiveOutput,
    record: &mut LoopRecord,
) -> Result<()> {
    for disp in dispositions {
        let kind = match disp {
            artifacts::DevicePayloadDisposition::IgnoredAck => continue,
            artifacts::DevicePayloadDisposition::Persisted(event) => {
                if *out == LiveOutput::Text {
                    println!("{}", artifacts::render_device_artifact_status_line(&event));
                }
                let saved = serde_json::to_value(&*event)?;
                record.received_artifacts.push(*event);
                LiveEventKind::DeviceArtifact {
                    saved: Some(saved),
                    rejected: None,
                }
            }
            artifacts::DevicePayloadDisposition::Rejected { seq, kind, error } => {
                if *out == LiveOutput::Text {
                    eprintln!("[device] rejected payload seq={seq} kind={kind}: {error}");
                }
                LiveEventKind::DeviceArtifact {
                    saved: None,
                    rejected: Some(serde_json::json!({ "seq": seq, "kind": kind, "error": error })),
                }
            }
        };
        let event = session.record(kind)?;
        if *out == LiveOutput::Ndjson {
            out.emit_event(&event)?;
        }
    }
    Ok(())
}

/// Outcomes, install receipts and artifacts collected for [`LivePreviewLoopSummary`].
#[derive(Default)]
pub(super) struct LoopRecord {
    pub(super) outcomes: Vec<LiveEvent>,
    pub(super) full_ota_upgrades: Vec<upgrade::FullOtaUpgradeReceipt>,
    pub(super) received_artifacts: Vec<artifacts::ReceivedDeviceArtifactEvent>,
}

/// What printing one pump's output asks the loop to do next.
pub(super) struct Rendered {
    /// `--once` got its answer, or the failure limit was reached.
    pub(super) done: bool,
}

/// Print one pump's events and record the ones that settle something. `full_ota` is the receipt
/// of a rebuild published during the pump: its QR code is printed for a person to scan.
pub(super) fn render_events(
    session: &LivePreviewSession<PreviewHotTunnelBackend>,
    events: Vec<LiveEvent>,
    full_ota: Option<upgrade::FullOtaUpgradeReceipt>,
    once: bool,
    output: &LiveOutput,
    record: &mut LoopRecord,
) -> Result<Rendered> {
    let mut answered = false;
    for event in events {
        output.emit_event(&event)?;
        let settles = terminal_outcome(&event.kind).is_some()
            || matches!(event.kind, LiveEventKind::ApplyNoop { .. })
            || matches!(
                event.kind,
                LiveEventKind::NeedsFullOta {
                    generation: None,
                    ..
                }
            );
        // A full rebuild answers once it leaves `building` (published, prompted, installed or
        // failed): `--once` reports where the reinstall stands instead of waiting on the phone.
        let ota_answer = matches!(
            &event.kind,
            LiveEventKind::OtaState(u)
                if u.state != xcloom_pack::live_preview::full_ota::OtaStateName::Building
        );
        answered |= settles || ota_answer;
        if settles || matches!(event.kind, LiveEventKind::OtaState(_)) {
            record.outcomes.push(event);
        }
    }
    if let Some(ota) = full_ota {
        if *output == LiveOutput::Text {
            println!("  Install link   : {}", ota.install_url);
            if let Some(ref png) = ota.qr_png_path {
                println!("  Install QR PNG : {}", png.display());
            }
            if !ota.qr_utf8.is_empty() {
                println!("\n{}", ota.qr_utf8);
            }
        }
        record.full_ota_upgrades.push(ota);
    }
    let mut done = false;
    if session.has_reached_failure_limit() && answered {
        if *output == LiveOutput::Text {
            eprintln!(
                "xcloom preview --live: reached failure limit ({} consecutive failures); stopping the degraded live session",
                session.stats().consecutive_failures
            );
        }
        done = true;
    }
    // `--once` ends at its first answer, unless a full rebuild it announced is still due.
    done |= once && answered && !session.full_rebuild_will_start();
    Ok(Rendered { done })
}
