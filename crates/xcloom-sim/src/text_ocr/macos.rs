//! Runs the compiled `xcloom-ocr` tool on a PNG passed through stdin.

use super::{parse_ocr_tool_output, OcrPage, OCR_TOOL_NAME, XCLOOM_OCR_SWIFT};
use anyhow::{Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};

pub(super) fn recognize_png(png: &[u8]) -> Result<OcrPage> {
    let tool = crate::native_bridge::ensure_host_swift_tool(OCR_TOOL_NAME, XCLOOM_OCR_SWIFT)
        .context("building the Vision OCR tool")?;
    let mut child = Command::new(&tool)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", tool.display()))?;
    let written = child.stdin.take().context("OCR tool stdin")?.write_all(png);
    let out = child
        .wait_with_output()
        .with_context(|| format!("waiting for {}", tool.display()))?;
    written.context("sending the screenshot to the OCR tool")?;
    let page = parse_ocr_tool_output(&out.stdout);
    if !out.status.success() && page.is_ok() {
        anyhow::bail!(
            "{OCR_TOOL_NAME} exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    page
}
