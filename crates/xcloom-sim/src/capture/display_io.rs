//! Surface pixel conversion, `simctl` binary resolution, display enumeration, and raw frame I/O.

use super::native_capture;
use super::settle::DecodedFrame;
use crate::display::SimDisplayTarget;
use crate::png_diff::{decode_png_rgba, RgbaImage};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) const FOURCC_BGRA: u32 = u32::from_be_bytes(*b"BGRA");
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) const FOURCC_RGBA: u32 = u32::from_be_bytes(*b"RGBA");
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) const FOURCC_ARGB: u32 = u32::from_be_bytes(*b"ARGB");
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) const FOURCC_ABGR: u32 = u32::from_be_bytes(*b"ABGR");

/// Convert a row-strided 32-bit surface buffer (`IOSurface` / framebuffer backing store) into a
/// tightly packed [`RgbaImage`]. Supports `'BGRA'`, `'RGBA'`, `'ARGB'`, and `'ABGR'` fourccs and
/// fails closed on unsupported pixel formats or truncated/overflowing buffers.
///
/// When `force_opaque_alpha` is `true`, sets alpha to `255` on every output pixel, matching the
/// opaque rectangular framebuffer layout used for unmasked `framebufferSurface` settle polling.
#[allow(clippy::chunks_exact_to_as_chunks)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn convert_surface_buffer_to_rgba(
    raw: &[u8],
    width: u32,
    height: u32,
    bytes_per_row: usize,
    pixel_format: u32,
    force_opaque_alpha: bool,
) -> Result<RgbaImage> {
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        bail!("invalid surface dimensions {width}x{height}");
    }
    let w = width as usize;
    let h = height as usize;
    let dst_stride = w
        .checked_mul(4)
        .ok_or_else(|| anyhow::anyhow!("surface width overflow: {width}"))?;
    if bytes_per_row < dst_stride {
        bail!("surface bytes_per_row {bytes_per_row} smaller than row width {dst_stride}");
    }
    let src_needed = h
        .checked_mul(bytes_per_row)
        .ok_or_else(|| anyhow::anyhow!("surface buffer size overflow"))?;
    if raw.len() < src_needed {
        bail!(
            "surface buffer truncated: need {src_needed} bytes, got {}",
            raw.len()
        );
    }
    if !matches!(
        pixel_format,
        FOURCC_BGRA | FOURCC_RGBA | FOURCC_ARGB | FOURCC_ABGR
    ) {
        let tag = pixel_format.to_be_bytes();
        let printable: String = tag
            .iter()
            .map(|&b| if b.is_ascii_graphic() { b as char } else { '?' })
            .collect();
        bail!("unsupported surface pixel format '{printable}' ({pixel_format:#010x})");
    }

    let total_dst = h
        .checked_mul(dst_stride)
        .ok_or_else(|| anyhow::anyhow!("RGBA output buffer overflow"))?;
    let mut pixels = vec![0u8; total_dst];

    for y in 0..h {
        let src_row = &raw[y * bytes_per_row..y * bytes_per_row + dst_stride];
        let dst_row = &mut pixels[y * dst_stride..(y + 1) * dst_stride];
        match pixel_format {
            FOURCC_BGRA => {
                if force_opaque_alpha {
                    for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                        d[0] = s[2];
                        d[1] = s[1];
                        d[2] = s[0];
                        d[3] = 255;
                    }
                } else {
                    for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                        d[0] = s[2];
                        d[1] = s[1];
                        d[2] = s[0];
                        d[3] = s[3];
                    }
                }
            }
            FOURCC_RGBA => {
                if force_opaque_alpha {
                    for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                        d[0] = s[0];
                        d[1] = s[1];
                        d[2] = s[2];
                        d[3] = 255;
                    }
                } else {
                    dst_row.copy_from_slice(src_row);
                }
            }
            FOURCC_ARGB => {
                for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    d[0] = s[1];
                    d[1] = s[2];
                    d[2] = s[3];
                    d[3] = if force_opaque_alpha { 255 } else { s[0] };
                }
            }
            FOURCC_ABGR => {
                for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    d[0] = s[3];
                    d[1] = s[2];
                    d[2] = s[1];
                    d[3] = if force_opaque_alpha { 255 } else { s[0] };
                }
            }
            _ => unreachable!(),
        }
    }

    Ok(RgbaImage {
        width,
        height,
        pixels,
    })
}

/// Normalize a `DEVELOPER_DIR` string: trims whitespace and expands an Xcode app bundle path
/// (e.g. `/Applications/Xcode.app`) to `<bundle>/Contents/Developer` when that directory exists.
pub(crate) fn normalize_developer_dir(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let candidate = PathBuf::from(trimmed).join("Contents/Developer");
    if candidate.is_dir() {
        return candidate.to_string_lossy().into_owned();
    }
    trimmed.to_string()
}

/// Resolve the active Xcode developer directory without permanently freezing `xcode-select -p`
/// across a long-lived daemon process: checks `DEVELOPER_DIR`, then `/var/db/xcode_select_link`
/// (instant symlink read that reflects `xcode-select -s` immediately), then a short 5s TTL cache
/// over `/usr/bin/xcode-select -p`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn active_developer_dir_for_capture() -> String {
    if let Ok(env_dir) = std::env::var("DEVELOPER_DIR") {
        let norm = normalize_developer_dir(&env_dir);
        if !norm.is_empty() && PathBuf::from(&norm).is_dir() {
            return norm;
        }
    }
    if let Ok(link_target) = fs::read_link("/var/db/xcode_select_link") {
        let norm = normalize_developer_dir(&link_target.to_string_lossy());
        if !norm.is_empty() && PathBuf::from(&norm).is_dir() {
            return norm;
        }
    }
    static XCODE_SELECT_CACHE: OnceLock<Mutex<Option<(String, Instant)>>> = OnceLock::new();
    let cache = XCODE_SELECT_CACHE.get_or_init(|| Mutex::new(None));
    let now = Instant::now();
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref cached, at)) = *guard
            && now.duration_since(at) < Duration::from_secs(5)
            && PathBuf::from(cached).is_dir()
        {
            return cached.clone();
        }
    }
    if let Ok(out) = Command::new("/usr/bin/xcode-select").arg("-p").output()
        && out.status.success()
    {
        let norm = normalize_developer_dir(&String::from_utf8_lossy(&out.stdout));
        if !norm.is_empty() && PathBuf::from(&norm).is_dir() {
            let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some((norm.clone(), Instant::now()));
            return norm;
        }
    }
    "/Applications/Xcode.app/Contents/Developer".to_string()
}

/// Evict any cached native CoreSimulator capture handles, negative-cache entries, and shared
/// native HID handles for `udid`.
pub(crate) fn invalidate_native_capture(udid: &str) {
    native_capture::invalidate_native_capture(udid);
    crate::daemon::invalidate_shared_native_hid(udid);
}

pub(super) fn resolve_simctl_binary_with_cache<F>(
    cache: &Mutex<HashMap<String, PathBuf>>,
    developer_dir: Option<&str>,
    finder: F,
) -> Option<PathBuf>
where
    F: FnOnce(Option<&str>) -> Option<PathBuf>,
{
    let key = developer_dir
        .map(normalize_developer_dir)
        .unwrap_or_default();
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.get(&key)
            && cached.is_file()
        {
            return Some(cached.clone());
        }
    }
    let resolved = finder(if key.is_empty() { None } else { Some(&key) })?;
    if !resolved.is_file() {
        return None;
    }
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(key, resolved.clone());
    Some(resolved)
}

fn discover_simctl_binary_uncached(developer_dir: Option<&str>) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    if let Some(dev_dir) = developer_dir {
        let direct = PathBuf::from(dev_dir).join("usr/bin/simctl");
        if direct.is_file() {
            return Some(direct);
        }
    }
    let mut cmd = xcloom_core::simctl_runner::SimctlCommand::find_simctl();
    if let Some(dev_dir) = developer_dir {
        cmd.env("DEVELOPER_DIR", dev_dir);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    p.is_file().then_some(p)
}

/// Resolve the direct `simctl` binary path, cached per active `DEVELOPER_DIR` (or current
/// `/var/db/xcode_select_link` target) so switching `--xcode` or running `xcode-select -s` never
/// hits a stale tool while eliminating `/usr/bin/xcrun` shim overhead on repeated commands.
pub fn resolve_simctl_binary() -> Option<PathBuf> {
    let dev_dir = active_developer_dir_for_capture();
    static CACHE: OnceLock<Mutex<HashMap<String, PathBuf>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    resolve_simctl_binary_with_cache(cache, Some(&dev_dir), discover_simctl_binary_uncached)
}

/// Build a `Command` targeting `simctl` directly when resolved, or `/usr/bin/xcrun simctl` as
/// fallback, returning `(Command, skip_leading_simctl_arg)`.
fn simctl_command() -> (Command, bool) {
    if let Some(bin) = resolve_simctl_binary() {
        (Command::new(bin), true)
    } else {
        (Command::new("/usr/bin/xcrun"), false)
    }
}

/// Construct deterministic `xcrun simctl io <udid> screenshot` arguments, inserting
/// `--display=<canonical>` (`"primary"` vs `"primary-1"` for `iPhone Duo`) strictly BEFORE `--type=png`
/// when `display` is provided.
pub fn build_simctl_screenshot_args(
    udid: &str,
    display: Option<SimDisplayTarget>,
    out_path: &Path,
) -> Vec<std::ffi::OsString> {
    build_simctl_image_args(udid, display, "png", out_path)
}

fn build_simctl_image_args(
    udid: &str,
    display: Option<SimDisplayTarget>,
    image_type: &str,
    out_path: &Path,
) -> Vec<std::ffi::OsString> {
    use std::ffi::OsString;
    let mut args = xcloom_core::simctl_runner::SimctlCommand::io_screenshot(udid, out_path)
        .argv()
        .to_vec();
    let dest = args.pop();
    if let Some(target) = display {
        args.push(OsString::from(format!("--display={}", target.simctl_arg())));
    }
    args.push(OsString::from(format!("--type={image_type}")));
    if let Some(dest) = dest {
        args.push(dest);
    }
    args
}

/// Directory where `simctl io` writes captures before XCLoom reads or copies them.
///
/// `simctl` has no TCC grant of its own for removable volumes, so writing straight to
/// `/Volumes/*` fails with `NSCocoaErrorDomain 513`. Captures are therefore staged on the boot
/// volume (`$TMPDIR`, or `~/Library/Caches/xcloom/capture-staging` when `$TMPDIR` itself points
/// at `/Volumes`) and XCLoom, which holds the session's access, writes the final file.
pub fn sim_capture_staging_dir() -> Result<PathBuf> {
    let tmp = std::env::temp_dir();
    let dir = if is_removable_volume_path(&tmp) {
        xcloom_core::config::home_dir().join("Library/Caches/xcloom/capture-staging")
    } else {
        tmp.join("xcloom-sim-shots")
    };
    fs::create_dir_all(&dir)
        .with_context(|| format!("creating capture staging dir {}", dir.display()))?;
    Ok(dir)
}

/// True for paths on volumes mounted under `/Volumes` (external and removable disks).
pub fn is_removable_volume_path(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next()),
        (
            Some(std::path::Component::RootDir),
            Some(std::path::Component::Normal(v))
        ) if v == "Volumes"
    )
}

/// Run `simctl io <udid> screenshot` into the staging dir and return the image bytes
/// (`image_type`: `png` or `jpeg`).
pub fn capture_simctl_image_bytes(
    udid: &str,
    display: Option<SimDisplayTarget>,
    image_type: &str,
) -> Result<Vec<u8>> {
    if !cfg!(target_os = "macos") {
        bail!("Simulator framebuffer capture (`xcrun simctl io screenshot`) requires macOS");
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SHOT_SEQ: AtomicU64 = AtomicU64::new(0);

    let ext = match image_type {
        "jpeg" => "jpg",
        "bmp" => "bmp",
        "tiff" => "tiff",
        "gif" => "gif",
        _ => "png",
    };
    let mut last_stderr = String::new();
    for attempt in 0..3 {
        let seq = SHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let staged =
            sim_capture_staging_dir()?.join(format!("shot-{}-{seq}.{ext}", std::process::id()));
        let full_args = build_simctl_image_args(udid, display, image_type, &staged);
        let (mut cmd, direct) = simctl_command();
        let arg_slice = if direct {
            &full_args[1..]
        } else {
            &full_args[..]
        };
        let out = cmd
            .args(arg_slice)
            .output()
            .context("running simctl io screenshot")?;
        let bytes_res = fs::read(&staged);
        let _ = fs::remove_file(&staged);
        if let Ok(b) = bytes_res
            && out.status.success()
            && b.len() >= 64
        {
            return Ok(b);
        }
        last_stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if attempt < 2 && is_transient_screenshot_surface_timeout(&last_stderr) {
            std::thread::sleep(std::time::Duration::from_millis(600));
            continue;
        }
        break;
    }
    bail!("simctl screenshot failed on {udid}: {last_stderr}");
}

/// Returns `true` when `xcrun simctl io screenshot` stderr indicates a transient framebuffer
/// surface-acquisition timeout (`NSPOSIXErrorDomain, code=60` / `Timeout waiting for screen
/// surfaces`), which can occur briefly during foldable display transitions.
pub fn is_transient_screenshot_surface_timeout(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("timeout waiting for screen surfaces")
        || (low.contains("nsposixerrordomain") && low.contains("code=60"))
}

/// Write capture bytes to `dest`, creating parent directories. XCLoom writes the file itself so
/// destinations on `/Volumes/*` work (see [`sim_capture_staging_dir`]).
pub fn write_capture_file(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating capture output dir {}", parent.display()))?;
    }
    fs::write(dest, bytes).with_context(|| format!("writing capture {}", dest.display()))
}

/// Construct deterministic `xcrun simctl io <udid> enumerate` arguments for inspecting simulator displays.
pub fn build_simctl_enumerate_args(udid: &str) -> Vec<std::ffi::OsString> {
    xcloom_core::simctl_runner::SimctlCommand::io_enumerate(udid)
        .argv()
        .to_vec()
}

/// Enumerate active CoreSimulator I/O ports & displays (`xcrun simctl io <udid> enumerate`),
/// reporting Cover (`"primary"`, `466×678pt`) and Inner Unfolded (`"primary-1"`, `951×669pt`) displays on `iPhone Duo`.
pub fn enumerate_sim_displays(udid: &str) -> Result<String> {
    if !cfg!(target_os = "macos") {
        bail!("Simulator display enumeration (`xcrun simctl io enumerate`) requires macOS");
    }
    let full_args = build_simctl_enumerate_args(udid);
    let (mut cmd, direct) = simctl_command();
    let arg_slice = if direct {
        &full_args[1..]
    } else {
        &full_args[..]
    };
    let out = cmd
        .args(arg_slice)
        .output()
        .context("running simctl io enumerate")?;
    if !out.status.success() {
        bail!(
            "simctl io enumerate failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Capture an sRGB RGBA8 framebuffer from a specific CoreSimulator display (`--display=primary` vs
/// `--display=primary-1` on `iPhone Duo`). Uses in-process CoreSimulator `IOSurface` when the
/// display is upright sRGB, falling back cleanly to direct `simctl io screenshot --type=png` for
/// wide-gamut / Display P3, rotated, or unsupported displays.
pub fn capture_screenshot_rgba_for_display(
    udid: &str,
    display: Option<SimDisplayTarget>,
) -> Result<RgbaImage> {
    if let Ok(rgba) = native_capture::capture_native_rgba(udid, display, true) {
        return Ok(rgba);
    }
    let png = capture_simctl_image_bytes(udid, display, "png")?;
    decode_png_rgba(&png)
}

/// Capture an offscreen lossless PNG screenshot from a specific CoreSimulator display
/// (`--display=primary` vs `--display=primary-1` on `iPhone Duo`), touching zero GUI windows!
/// Routes through direct `simctl io screenshot --type=png` (bypassing `/usr/bin/xcrun` via
/// [`resolve_simctl_binary`]) so output preserves Apple's exact Dynamic Island suppression,
/// Display P3 -> sRGB conversion, and foldable inner-display rotation (`0.00%` parity for
/// `diff-ui` and `wait_for_screen_change`).
pub fn capture_screenshot_png_bytes_for_display(
    udid: &str,
    display: Option<SimDisplayTarget>,
) -> Result<Vec<u8>> {
    capture_simctl_image_bytes(udid, display, "png")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CaptureSource {
    /// In-process CoreSimulator `IOSurface` (`framebufferSurface`, ~0.55ms warm, zero subprocess).
    /// Used exclusively for same-source intermediate settle delta polling.
    NativeSurface,
    /// Direct `simctl io screenshot --type=png` (Dynamic Island suppressed, sRGB, exact rotation).
    SimctlPng,
}

/// Capture a settle-polling frame strictly from `source`, guaranteeing a settle loop never mixes
/// native `IOSurface` frames with `simctl` PNG frames inside the same diff comparison.
pub(super) fn capture_settle_frame_from_source(
    udid: &str,
    display: Option<SimDisplayTarget>,
    check_uniform: bool,
    source: CaptureSource,
) -> Result<DecodedFrame> {
    match source {
        CaptureSource::NativeSurface => {
            let rgba = native_capture::capture_native_rgba(udid, display, false)?;
            Ok(DecodedFrame::from_rgba(rgba, check_uniform))
        }
        CaptureSource::SimctlPng => {
            let png = capture_simctl_image_bytes(udid, display, "png")?;
            Ok(DecodedFrame::from_png(png, check_uniform))
        }
    }
}

/// Capture an offscreen lossless PNG screenshot directly from CoreSimulator framebuffer
/// (`xcrun simctl io <udid> screenshot --type=png <tmp.png>`), touching zero GUI windows!
/// (Note: Xcode 27 `simctl io screenshot` treats `-` as a literal filename `./-` rather than stdout,
/// so writing to an ephemeral `.png` path and unlinking immediately works reliably across Xcode 15–27+.)
pub fn capture_screenshot_png_bytes(udid: &str) -> Result<Vec<u8>> {
    capture_screenshot_png_bytes_for_display(udid, None)
}

/// Capture both `iPhone Duo` displays (`(cover_primary_png, inner_primary_1_png)`) offscreen in one call.
pub fn capture_duo_dual_screenshots(udid: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let cover_png =
        capture_screenshot_png_bytes_for_display(udid, Some(SimDisplayTarget::Primary))?;
    let inner_png =
        capture_screenshot_png_bytes_for_display(udid, Some(SimDisplayTarget::Primary1))?;
    Ok((cover_png, inner_png))
}
