//! Output of the `preview --live` loop: where status lines and NDJSON receipts go
//! ([`LiveOutput`]), and printing each pump's artifacts, notices and receipts.

use super::*;

/// Where the live loop writes its status lines and NDJSON receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveOutput {
    /// Human-readable lines on stdout.
    Text,
    /// One JSON object per line on stdout (`--json`).
    Ndjson,
    /// One JSON object per line appended to a file, nothing on stdout (an MCP session in the
    /// background, whose stdout is the protocol channel).
    NdjsonFile(PathBuf),
}

impl LiveOutput {
    pub(crate) fn for_json(as_json: bool) -> Self {
        if as_json {
            Self::Ndjson
        } else {
            Self::Text
        }
    }

    pub(crate) fn is_json(&self) -> bool {
        !matches!(self, Self::Text)
    }

    /// Write one NDJSON line where this output sends them.
    pub(crate) fn emit_line(&self, line: &str) {
        self.emit(line);
    }

    fn emit(&self, line: &str) {
        match self {
            Self::NdjsonFile(path) => {
                let appended = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut f| {
                        use std::io::Write;
                        f.write_all(format!("{line}\n").as_bytes())
                    });
                if let Err(err) = appended {
                    eprintln!(
                        "xcloom preview --live: cannot write {}: {err}",
                        path.display()
                    );
                }
            }
            Self::Text | Self::Ndjson => println!("{line}"),
        }
    }
}

pub(super) fn render_artifacts(
    dispositions: Vec<artifacts::DevicePayloadDisposition>,
    out: &LiveOutput,
    received: &mut Vec<artifacts::ReceivedDeviceArtifactEvent>,
) -> Result<()> {
    let as_json = out.is_json();
    for disp in dispositions {
        match disp {
            artifacts::DevicePayloadDisposition::IgnoredAck => {}
            artifacts::DevicePayloadDisposition::Persisted(event) => {
                if as_json {
                    out.emit(&artifacts::render_device_artifact_ndjson(&event)?);
                } else {
                    println!("{}", artifacts::render_device_artifact_status_line(&event));
                }
                received.push(*event);
            }
            artifacts::DevicePayloadDisposition::Rejected { seq, kind, error } => {
                if as_json {
                    out.emit(&serde_json::to_string(&serde_json::json!({
                        "event": "device_artifact_rejected",
                        "seq": seq,
                        "kind": kind,
                        "error": error,
                    }))?);
                } else {
                    eprintln!("[device] rejected payload seq={seq} kind={kind}: {error}");
                }
            }
        }
    }
    Ok(())
}

/// Receipts and telemetry collected for [`LivePreviewLoopSummary`].
#[derive(Default)]
pub(super) struct LoopRecord {
    pub(super) receipts: Vec<LiveReloadReceipt>,
    pub(super) rebind_stats: Vec<Option<LiveRebindStats>>,
    pub(super) full_ota_upgrades: Vec<Option<upgrade::FullOtaUpgradeReceipt>>,
    pub(super) received_artifacts: Vec<artifacts::ReceivedDeviceArtifactEvent>,
}

/// What printing one pump's output asks the loop to do next.
pub(super) struct Rendered {
    /// `--once` got its answer, or the failure limit was reached.
    pub(super) done: bool,
}

/// Print one pump's notices and receipts and record them. `stats` is read after the pump.
pub(super) fn render_pump<B>(
    session: &LivePreviewSession<B>,
    out: LivePump,
    telemetry: Vec<(
        Option<LiveRebindStats>,
        Option<upgrade::FullOtaUpgradeReceipt>,
    )>,
    once: bool,
    output: &LiveOutput,
    record: &mut LoopRecord,
) -> Result<Rendered>
where
    B: LiveReloadBackend,
{
    let as_json = output.is_json();
    let mut done = false;
    for notice in &out.notices {
        if as_json {
            output.emit(&render_live_notice_ndjson(notice)?);
        } else {
            println!("{}", render_live_notice_line(notice));
        }
    }
    let got_receipt = !out.receipts.is_empty();
    for (receipt, (rebind, full_ota)) in out.receipts.into_iter().zip(telemetry) {
        if as_json {
            output.emit(&render_live_receipt_ndjson_with_telemetry(
                &receipt,
                rebind,
                full_ota.as_ref(),
            )?);
        } else {
            println!(
                "{}",
                render_live_status_line_with_telemetry(
                    &receipt,
                    session.stats(),
                    rebind,
                    full_ota.as_ref()
                )
            );
            if let Some(ref ota) = full_ota {
                if let Some(ref png) = ota.qr_png_path {
                    println!("  Install QR PNG : {}", png.display());
                }
                if !ota.qr_utf8.is_empty() {
                    println!("\n{}", ota.qr_utf8);
                }
            }
            if !receipt.ok
                && let Some(hint) = receipt
                    .error
                    .as_ref()
                    .and_then(|e| e.diagnostics_hint.as_deref())
            {
                eprintln!("  hint: {hint}");
            }
        }
        record.receipts.push(receipt);
        record.rebind_stats.push(rebind);
        record.full_ota_upgrades.push(full_ota);
    }
    if session.has_reached_failure_limit() && got_receipt {
        if !as_json {
            eprintln!(
                "xcloom preview --live: reached failure limit ({} consecutive failures); stopping degraded live session",
                session.stats().consecutive_failures
            );
        }
        done = true;
    }
    // `--once` ends at its first answer: a receipt, or a notice that only `xcloom preview` can act
    // on. It waits while a full rebuild it announced is still due to start.
    let answered = got_receipt || !out.notices.is_empty();
    done |= once && answered && !session.full_rebuild_will_start();
    Ok(Rendered { done })
}
