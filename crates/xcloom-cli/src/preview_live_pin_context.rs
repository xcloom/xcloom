//! What a Circle & Pin carries besides its note: the accessibility elements under the circle
//! (`hit_elements`) and marked JPEG screenshots of the page. Both are checked here before
//! anything is written.
//!
//! - `hit_elements` is display data: at most [`MAX_HIT_ELEMENTS`] objects are kept, text is
//!   cleaned and cut, unknown traits and malformed entries are dropped. It never refuses a pin.
//! - Screenshots are files: a JPEG that is not one (no `FF D8 FF`), is over
//!   [`MAX_PIN_SCREENSHOT_BYTES`], or brings a batch over [`MAX_PIN_SCREENSHOTS_BYTES`] refuses
//!   the whole pin or batch. The device keeps under the same limits (`XCLoomDevPinShot`).

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde_json::{json, Map, Value};

/// Most elements kept per pin (`XCLoomPinHitResolver.defaultMaxCount`).
pub(crate) const MAX_HIT_ELEMENTS: usize = 6;
/// Longest label, identifier, value, view type or source tag kept, in characters.
const MAX_HIT_TEXT_CHARS: usize = 240;
/// Trait names kept (`XCLoomPinHitElement.traitNames`).
const HIT_TRAITS: [&str; 10] = [
    "button",
    "header",
    "selected",
    "staticText",
    "link",
    "image",
    "adjustable",
    "searchField",
    "tabBar",
    "notEnabled",
];
/// Largest screenshot, decoded.
pub(crate) const MAX_PIN_SCREENSHOT_BYTES: usize = 512 * 1024;
/// Largest total of one batch's screenshots, decoded.
pub(crate) const MAX_PIN_SCREENSHOTS_BYTES: usize = 2 * 1024 * 1024;
const JPEG_MAGIC: [u8; 3] = [0xFF, 0xD8, 0xFF];

/// A string field without control characters, trimmed and cut to `MAX_HIT_TEXT_CHARS`; `None`
/// when it is not a string or nothing is left.
fn clean_text(v: Option<&Value>) -> Option<String> {
    let clean: String = v?.as_str()?.chars().filter(|c| !c.is_control()).collect();
    let kept: String = clean.trim().chars().take(MAX_HIT_TEXT_CHARS).collect();
    let kept = kept.trim_end().to_string();
    (!kept.is_empty()).then_some(kept)
}

fn clean_frame(v: Option<&Value>) -> Option<Value> {
    let f = v?.as_object()?;
    let mut out = Map::new();
    for key in ["x", "y", "width", "height"] {
        let n = f.get(key)?.as_f64().filter(|n| n.is_finite())?;
        out.insert(key.to_string(), json!(n));
    }
    Some(Value::Object(out))
}

/// `hit_elements` as stored: objects with at least a label, identifier, value or source tag, at
/// most [`MAX_HIT_ELEMENTS`], in the device's order (best first).
pub(crate) fn clean_hit_elements(raw: Option<&Value>) -> Vec<Value> {
    let Some(list) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(Value::as_object)
        .filter_map(|e| {
            let mut out = Map::new();
            for key in ["label", "identifier", "value", "source_tag"] {
                if let Some(text) = clean_text(e.get(key)) {
                    out.insert(key.to_string(), json!(text));
                }
            }
            if out.is_empty() {
                return None;
            }
            if let Some(text) = clean_text(e.get("view_type")) {
                out.insert("view_type".to_string(), json!(text));
            }
            let traits: Vec<&str> = HIT_TRAITS
                .into_iter()
                .filter(|t| {
                    e.get("traits")
                        .and_then(Value::as_array)
                        .is_some_and(|given| given.iter().any(|g| g.as_str() == Some(*t)))
                })
                .collect();
            out.insert("traits".to_string(), json!(traits));
            if let Some(frame) = clean_frame(e.get("frame")) {
                out.insert("frame".to_string(), frame);
            }
            Some(Value::Object(out))
        })
        .take(MAX_HIT_ELEMENTS)
        .collect()
}

/// What the best element says: its label, else its value, else its identifier.
pub(crate) fn best_hit_label(elements: &[Value]) -> Option<String> {
    let best = elements.first()?;
    ["label", "value", "identifier"]
        .into_iter()
        .find_map(|k| best.get(k).and_then(Value::as_str).map(str::to_string))
}

/// One decoded JPEG: strict base64, `FF D8 FF`, at most [`MAX_PIN_SCREENSHOT_BYTES`].
fn decode_jpeg(b64: &Value, what: &str) -> Result<Vec<u8>> {
    let text = b64
        .as_str()
        .ok_or_else(|| anyhow!("{what} is not a base64 string"))?;
    // Base64 of the largest accepted image, plus padding; larger text is refused unread.
    if text.len() > MAX_PIN_SCREENSHOT_BYTES.div_ceil(3) * 4 {
        bail!("{what} exceeds {MAX_PIN_SCREENSHOT_BYTES} bytes");
    }
    let jpeg = BASE64_STD
        .decode(text)
        .map_err(|e| anyhow!("{what} is not valid base64: {e}"))?;
    if jpeg.len() > MAX_PIN_SCREENSHOT_BYTES {
        bail!(
            "{what} ({} bytes) exceeds {MAX_PIN_SCREENSHOT_BYTES} bytes",
            jpeg.len()
        );
    }
    if !jpeg.starts_with(&JPEG_MAGIC) {
        bail!("{what} is not a JPEG (no FF D8 FF)");
    }
    Ok(jpeg)
}

/// A single pin's `screenshot_jpeg_b64`, if it has one.
pub(crate) fn single_screenshot(obj: &Map<String, Value>) -> Result<Option<Vec<u8>>> {
    obj.get("screenshot_jpeg_b64")
        .filter(|v| !v.is_null())
        .map(|v| decode_jpeg(v, "voice_pin screenshot"))
        .transpose()
}

/// One screenshot of a batch: the comments (`indices`, `1..=count`) circled on it. Its `route` on
/// the wire is not kept: each comment carries its own.
#[derive(Debug)]
pub(crate) struct PinScreenshot {
    pub(crate) indices: Vec<usize>,
    pub(crate) jpeg: Vec<u8>,
}

/// A batch's `screenshots`: each a JPEG within the limits, indices in `1..=item_count` and each
/// on one screenshot only, all of them together within [`MAX_PIN_SCREENSHOTS_BYTES`].
pub(crate) fn batch_screenshots(
    obj: &Map<String, Value>,
    item_count: usize,
) -> Result<Vec<PinScreenshot>> {
    let Some(raw) = obj.get("screenshots").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let list = raw
        .as_array()
        .ok_or_else(|| anyhow!("voice_pin_batch `screenshots` is not an array"))?;
    if list.len() > item_count {
        bail!(
            "voice_pin_batch has {} screenshots for {item_count} comments",
            list.len()
        );
    }
    let mut seen = vec![false; item_count + 1];
    let mut total = 0usize;
    let mut out = Vec::with_capacity(list.len());
    for (pos, shot) in list.iter().enumerate() {
        let n = pos + 1;
        let shot = shot
            .as_object()
            .ok_or_else(|| anyhow!("voice_pin_batch screenshot {n} is not an object"))?;
        let indices = shot
            .get("indices")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| anyhow!("voice_pin_batch screenshot {n} has no `indices`"))?
            .iter()
            .map(|i| {
                let i = i.as_u64().unwrap_or(0) as usize;
                if i == 0 || i > item_count || seen[i] {
                    bail!("voice_pin_batch screenshot {n} names comment {i} out of range or twice");
                }
                seen[i] = true;
                Ok(i)
            })
            .collect::<Result<Vec<_>>>()?;
        let jpeg = decode_jpeg(
            shot.get("jpeg_b64").unwrap_or(&Value::Null),
            &format!("voice_pin_batch screenshot {n}"),
        )?;
        total += jpeg.len();
        if total > MAX_PIN_SCREENSHOTS_BYTES {
            bail!(
                "voice_pin_batch screenshots ({total} bytes through {n}) exceed {MAX_PIN_SCREENSHOTS_BYTES} bytes"
            );
        }
        out.push(PinScreenshot { indices, jpeg });
    }
    Ok(out)
}

#[cfg(test)]
#[path = "preview_live_pin_context_tests.rs"]
mod tests;
