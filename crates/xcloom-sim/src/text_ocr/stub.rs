//! Vision OCR exists only on macOS.

use super::OcrPage;
use anyhow::Result;

pub(super) fn recognize_png(_png: &[u8]) -> Result<OcrPage> {
    anyhow::bail!("reading drawn text needs Apple's Vision framework, which only macOS has")
}
