//! macOS Simulator session backend: `axe` HID queue + `axe stream-video` watch pump + `ImageIO`
//! 16x16 luminance downsampler + `simctl io` fallback.

use super::luma_hash::LumaHash16x16;
use super::{
    BootedSimInfo, SimGestureReceipt, SimSessionBackend, SimSessionFrame, SimSessionGesture,
};
use crate::boot::resolve_target_device;
use crate::display::SimDisplayTarget;
use crate::png_diff::{encode_png_rgba, RgbaImage};
use crate::tree::{discover_axe_binary, invalidate_tree_cache};
use crate::udid::SimUdid;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::sync::watch;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
    fn CFRelease(cf: *const c_void);
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGImageGetWidth(image: *const c_void) -> usize;
    fn CGImageGetHeight(image: *const c_void) -> usize;
    fn CGColorSpaceCreateDeviceGray() -> *const c_void;
    fn CGColorSpaceCreateDeviceRGB() -> *const c_void;
    fn CGColorSpaceRelease(space: *const c_void);
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits_per_component: usize,
        bytes_per_row: usize,
        space: *const c_void,
        bitmap_info: u32,
    ) -> *mut c_void;
    fn CGContextDrawImage(ctx: *mut c_void, rect: CGRect, image: *const c_void);
    fn CGContextRelease(ctx: *mut c_void);
}

#[link(name = "ImageIO", kind = "framework")]
unsafe extern "C" {
    fn CGImageSourceCreateWithData(data: *const c_void, options: *const c_void) -> *const c_void;
    fn CGImageSourceCreateImageAtIndex(
        isrc: *const c_void,
        index: usize,
        options: *const c_void,
    ) -> *const c_void;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

const K_CG_IMAGE_ALPHA_NONE: u32 = 0;
const K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST: u32 = 1;
const K_CG_BITMAP_BYTE_ORDER_32_BIG: u32 = 4 << 12;

/// Decode any encoded image buffer (JPEG or PNG) directly into a 16x16 grayscale luminance grid
/// `(LumaHash16x16, src_width_px, src_height_px)` via macOS ImageIO + CoreGraphics without
/// allocating a full-resolution RGBA intermediate buffer.
fn decode_image_to_luma_16x16_macos(encoded: &[u8]) -> Result<(LumaHash16x16, u32, u32)> {
    if encoded.is_empty() {
        bail!("cannot decode empty image buffer");
    }
    let len = isize::try_from(encoded.len()).context("image buffer too large")?;
    unsafe {
        let cf_data = CFDataCreate(std::ptr::null(), encoded.as_ptr(), len);
        if cf_data.is_null() {
            bail!("CFDataCreate failed for encoded frame");
        }
        let img_src = CGImageSourceCreateWithData(cf_data, std::ptr::null());
        CFRelease(cf_data);
        if img_src.is_null() {
            bail!("CGImageSourceCreateWithData failed");
        }
        let cg_img = CGImageSourceCreateImageAtIndex(img_src, 0, std::ptr::null());
        CFRelease(img_src);
        if cg_img.is_null() {
            bail!("CGImageSourceCreateImageAtIndex failed");
        }

        let src_w = CGImageGetWidth(cg_img) as u32;
        let src_h = CGImageGetHeight(cg_img) as u32;
        if src_w == 0 || src_h == 0 {
            CFRelease(cg_img);
            bail!("decoded CGImage has zero dimensions");
        }

        let gray_space = CGColorSpaceCreateDeviceGray();
        if gray_space.is_null() {
            CFRelease(cg_img);
            bail!("CGColorSpaceCreateDeviceGray failed");
        }

        let mut samples = [0u8; 256];
        let ctx = CGBitmapContextCreate(
            samples.as_mut_ptr().cast::<c_void>(),
            16,
            16,
            8,
            16,
            gray_space,
            K_CG_IMAGE_ALPHA_NONE,
        );
        CGColorSpaceRelease(gray_space);
        if ctx.is_null() {
            CFRelease(cg_img);
            bail!("CGBitmapContextCreate(16x16) failed");
        }

        CGContextDrawImage(
            ctx,
            CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: 16.0,
                    height: 16.0,
                },
            },
            cg_img,
        );
        CGContextRelease(ctx);
        CFRelease(cg_img);

        Ok((LumaHash16x16::from_luma_grid(samples), src_w, src_h))
    }
}

/// Convert an encoded JPEG frame into lossless RGBA8 PNG bytes via ImageIO + `encode_png_rgba`.
fn transcode_encoded_image_to_png_macos(encoded: &[u8]) -> Result<Vec<u8>> {
    let len = isize::try_from(encoded.len()).context("image buffer too large")?;
    let (width, height, rgba) = unsafe {
        let cf_data = CFDataCreate(std::ptr::null(), encoded.as_ptr(), len);
        if cf_data.is_null() {
            bail!("CFDataCreate failed");
        }
        let img_src = CGImageSourceCreateWithData(cf_data, std::ptr::null());
        CFRelease(cf_data);
        if img_src.is_null() {
            bail!("CGImageSourceCreateWithData failed");
        }
        let cg_img = CGImageSourceCreateImageAtIndex(img_src, 0, std::ptr::null());
        CFRelease(img_src);
        if cg_img.is_null() {
            bail!("CGImageSourceCreateImageAtIndex failed");
        }
        let w = CGImageGetWidth(cg_img);
        let h = CGImageGetHeight(cg_img);
        if w == 0 || h == 0 || w > 16_384 || h > 16_384 {
            CFRelease(cg_img);
            bail!("invalid CGImage dimensions {w}x{h}");
        }
        let mut pixels = vec![0u8; w * h * 4];
        let rgb_space = CGColorSpaceCreateDeviceRGB();
        let ctx = CGBitmapContextCreate(
            pixels.as_mut_ptr().cast::<c_void>(),
            w,
            h,
            8,
            w * 4,
            rgb_space,
            K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST | K_CG_BITMAP_BYTE_ORDER_32_BIG,
        );
        CGColorSpaceRelease(rgb_space);
        if ctx.is_null() {
            CFRelease(cg_img);
            bail!("CGBitmapContextCreate(RGBA) failed");
        }
        CGContextDrawImage(
            ctx,
            CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: w as f64,
                    height: h as f64,
                },
            },
            cg_img,
        );
        CGContextRelease(ctx);
        CFRelease(cg_img);
        (w as u32, h as u32, pixels)
    };
    encode_png_rgba(&RgbaImage {
        width,
        height,
        pixels: rgba,
    })
}

/// Real macOS Simulator session driver backed by `axe` + `simctl`.
#[derive(Default)]
pub struct SystemSimSessionBackend {
    last_touch_pt: Mutex<HashMapTouchState>,
}

type HashMapTouchState = std::collections::HashMap<SimUdid, (f64, f64)>;

fn run_axe_args(axe: &Path, args: &[String]) -> Result<()> {
    let out = Command::new(axe)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("spawning axe {:?}", args))?;
    if !out.status.success() {
        bail!(
            "axe {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

impl SimSessionBackend for SystemSimSessionBackend {
    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
        let dev = resolve_target_device(udid.as_str(), true)?;
        let (vw, vh) = dev.platform_family.default_viewport(&dev.device_type_id);
        let is_duo = dev.is_iphone_duo();
        Ok(BootedSimInfo {
            udid: udid.clone(),
            device_name: dev.name,
            device_type_id: dev.device_type_id,
            viewport_width_pt: vw.round().max(1.0) as u32,
            viewport_height_pt: vh.round().max(1.0) as u32,
            is_iphone_duo: is_duo,
        })
    }

    fn execute_gesture(
        &self,
        udid: &SimUdid,
        gesture: &SimSessionGesture,
    ) -> Result<SimGestureReceipt> {
        let axe = discover_axe_binary().ok_or_else(|| {
            anyhow::anyhow!(
                "`axe` CLI not found; install `brew install cameroncooke/axe/axe` for simulator HID gestures"
            )
        })?;
        let u = udid.as_str();

        let summary = match gesture {
            SimSessionGesture::Tap { x_pt, y_pt } => {
                let sx = format!("{x_pt:.1}");
                let sy = format!("{y_pt:.1}");
                run_axe_args(
                    &axe,
                    &[
                        "tap".into(),
                        "-x".into(),
                        sx.clone(),
                        "-y".into(),
                        sy.clone(),
                        "--udid".into(),
                        u.into(),
                    ],
                )?;
                format!("axe tap -x {sx} -y {sy}")
            }
            SimSessionGesture::LongPress {
                x_pt,
                y_pt,
                duration_ms,
            } => {
                let sx = format!("{x_pt:.1}");
                let sy = format!("{y_pt:.1}");
                let delay = format!("{:.3}", (*duration_ms).clamp(150, 10_000) as f64 / 1000.0);
                run_axe_args(
                    &axe,
                    &[
                        "touch".into(),
                        "-x".into(),
                        sx.clone(),
                        "-y".into(),
                        sy.clone(),
                        "--down".into(),
                        "--up".into(),
                        "--delay".into(),
                        delay.clone(),
                        "--udid".into(),
                        u.into(),
                    ],
                )?;
                format!("axe touch -x {sx} -y {sy} --down --up --delay {delay}")
            }
            SimSessionGesture::Swipe {
                start_x_pt,
                start_y_pt,
                end_x_pt,
                end_y_pt,
                duration_ms,
            } => {
                let sx = format!("{start_x_pt:.1}");
                let sy = format!("{start_y_pt:.1}");
                let ex = format!("{end_x_pt:.1}");
                let ey = format!("{end_y_pt:.1}");
                let dur = format!("{:.3}", (*duration_ms).clamp(20, 10_000) as f64 / 1000.0);
                run_axe_args(
                    &axe,
                    &[
                        "swipe".into(),
                        "--start-x".into(),
                        sx.clone(),
                        "--start-y".into(),
                        sy.clone(),
                        "--end-x".into(),
                        ex.clone(),
                        "--end-y".into(),
                        ey.clone(),
                        "--duration".into(),
                        dur.clone(),
                        "--udid".into(),
                        u.into(),
                    ],
                )?;
                format!("axe swipe ({sx},{sy}) -> ({ex},{ey}) duration={dur}s")
            }
            SimSessionGesture::Drag {
                waypoints_pt,
                duration_ms,
                steps,
            } => {
                if waypoints_pt.len() < 2 {
                    bail!("drag gesture requires at least 2 waypoints");
                }
                let segments = waypoints_pt.len() - 1;
                let seg_dur =
                    ((*duration_ms).clamp(20, 10_000) as f64 / 1000.0) / (segments as f64);
                let steps_per_seg = match steps {
                    Some(req) => ((*req).clamp(2, 240) / segments).clamp(1, 240),
                    None => (48usize / segments).clamp(6, 60),
                };
                if segments == 1 {
                    let (x0, y0) = waypoints_pt[0];
                    let (x1, y1) = waypoints_pt[1];
                    run_axe_args(
                        &axe,
                        &[
                            "drag".into(),
                            "--start-x".into(),
                            format!("{x0:.1}"),
                            "--start-y".into(),
                            format!("{y0:.1}"),
                            "--end-x".into(),
                            format!("{x1:.1}"),
                            "--end-y".into(),
                            format!("{y1:.1}"),
                            "--duration".into(),
                            format!("{seg_dur:.3}"),
                            "--steps".into(),
                            steps_per_seg.to_string(),
                            "--udid".into(),
                            u.into(),
                        ],
                    )?;
                } else {
                    for pair in waypoints_pt.windows(2) {
                        let (x0, y0) = pair[0];
                        let (x1, y1) = pair[1];
                        run_axe_args(
                            &axe,
                            &[
                                "drag".into(),
                                "--start-x".into(),
                                format!("{x0:.1}"),
                                "--start-y".into(),
                                format!("{y0:.1}"),
                                "--end-x".into(),
                                format!("{x1:.1}"),
                                "--end-y".into(),
                                format!("{y1:.1}"),
                                "--duration".into(),
                                format!("{:.3}", seg_dur.max(0.02)),
                                "--steps".into(),
                                steps_per_seg.to_string(),
                                "--udid".into(),
                                u.into(),
                            ],
                        )?;
                    }
                }
                format!(
                    "axe drag ({} waypoints, {duration_ms}ms)",
                    waypoints_pt.len()
                )
            }
            SimSessionGesture::TouchDown { x_pt, y_pt } => {
                self.last_touch_pt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(udid.clone(), (*x_pt, *y_pt));
                run_axe_args(
                    &axe,
                    &[
                        "touch".into(),
                        "-x".into(),
                        format!("{x_pt:.1}"),
                        "-y".into(),
                        format!("{y_pt:.1}"),
                        "--down".into(),
                        "--udid".into(),
                        u.into(),
                    ],
                )?;
                format!("axe touch -x {x_pt:.1} -y {y_pt:.1} --down")
            }
            SimSessionGesture::TouchMove { x_pt, y_pt } => {
                let prev = {
                    let mut st = self.last_touch_pt.lock().unwrap_or_else(|e| e.into_inner());
                    let start = st.get(udid).copied().unwrap_or((*x_pt, *y_pt));
                    st.insert(udid.clone(), (*x_pt, *y_pt));
                    start
                };
                run_axe_args(
                    &axe,
                    &[
                        "drag".into(),
                        "--start-x".into(),
                        format!("{:.1}", prev.0),
                        "--start-y".into(),
                        format!("{:.1}", prev.1),
                        "--end-x".into(),
                        format!("{x_pt:.1}"),
                        "--end-y".into(),
                        format!("{y_pt:.1}"),
                        "--duration".into(),
                        "0.04".into(),
                        "--steps".into(),
                        "6".into(),
                        "--udid".into(),
                        u.into(),
                    ],
                )?;
                format!(
                    "axe touch_move ({:.1},{:.1}) -> ({x_pt:.1},{y_pt:.1})",
                    prev.0, prev.1
                )
            }
            SimSessionGesture::TouchUp { x_pt, y_pt } => {
                self.last_touch_pt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(udid);
                run_axe_args(
                    &axe,
                    &[
                        "touch".into(),
                        "-x".into(),
                        format!("{x_pt:.1}"),
                        "-y".into(),
                        format!("{y_pt:.1}"),
                        "--up".into(),
                        "--udid".into(),
                        u.into(),
                    ],
                )?;
                format!("axe touch -x {x_pt:.1} -y {y_pt:.1} --up")
            }
            SimSessionGesture::Scroll {
                start_x_pt,
                start_y_pt,
                delta_x_pt,
                delta_y_pt,
                duration_ms,
            } => {
                let end_x = (start_x_pt - delta_x_pt).max(0.0);
                let end_y = (start_y_pt - delta_y_pt).max(0.0);
                let dur = format!("{:.3}", (*duration_ms).clamp(20, 10_000) as f64 / 1000.0);
                run_axe_args(
                    &axe,
                    &[
                        "swipe".into(),
                        "--start-x".into(),
                        format!("{start_x_pt:.1}"),
                        "--start-y".into(),
                        format!("{start_y_pt:.1}"),
                        "--end-x".into(),
                        format!("{end_x:.1}"),
                        "--end-y".into(),
                        format!("{end_y:.1}"),
                        "--duration".into(),
                        dur.clone(),
                        "--udid".into(),
                        u.into(),
                    ],
                )?;
                format!("axe scroll ({start_x_pt:.1},{start_y_pt:.1}) -> ({end_x:.1},{end_y:.1})")
            }
            SimSessionGesture::Pinch { arms, duration_ms } => {
                let dur = format!("{:.3}", (*duration_ms).clamp(20, 10_000) as f64 / 1000.0);
                let mut children = Vec::with_capacity(2);
                for (x0, y0, x1, y1) in *arms {
                    let child = Command::new(&axe)
                        .args([
                            "swipe",
                            "--start-x",
                            &format!("{x0:.1}"),
                            "--start-y",
                            &format!("{y0:.1}"),
                            "--end-x",
                            &format!("{x1:.1}"),
                            "--end-y",
                            &format!("{y1:.1}"),
                            "--duration",
                            &dur,
                            "--udid",
                            u,
                        ])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped())
                        .spawn()
                        .context("spawning axe pinch arm")?;
                    children.push(child);
                }
                for child in children {
                    let out = child.wait_with_output()?;
                    if !out.status.success() {
                        bail!(
                            "axe pinch arm failed: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                    }
                }
                "axe pinch dual-arm".to_string()
            }
        };

        invalidate_tree_cache(u);
        Ok(SimGestureReceipt {
            udid: udid.clone(),
            driver: "simulator_session_axe".to_string(),
            command_summary: summary,
        })
    }

    fn capture_png_frame(
        &self,
        udid: &SimUdid,
        seq: u64,
        display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        let png = crate::capture::capture_screenshot_png_bytes_for_display(udid.as_str(), display)?;
        let (luma, width_px, height_px) = LumaHash16x16::from_png_bytes(&png)?;
        Ok(SimSessionFrame {
            seq,
            captured_at: Instant::now(),
            content_type: "image/png",
            bytes: Bytes::from(png),
            width_px,
            height_px,
            luma,
        })
    }

    fn ensure_png_bytes(&self, udid: &SimUdid, frame: &SimSessionFrame) -> Result<Bytes> {
        if frame.content_type == "image/png" {
            return Ok(frame.bytes.clone());
        }
        match transcode_encoded_image_to_png_macos(&frame.bytes) {
            Ok(png) => Ok(Bytes::from(png)),
            Err(_) => Ok(self.capture_png_frame(udid, frame.seq, None)?.bytes),
        }
    }

    fn spawn_frame_pump(
        &self,
        udid: &SimUdid,
        seq_counter: Arc<AtomicU64>,
        tx: watch::Sender<Option<SimSessionFrame>>,
        mut stop_rx: watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let axe = discover_axe_binary()?;
        let mut child = tokio::process::Command::new(&axe)
            .args([
                "stream-video",
                "--udid",
                udid.as_str(),
                "--format",
                "mjpeg",
                "--fps",
                "20",
                "--quality",
                "75",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take()?;

        Some(tokio::spawn(async move {
            let _child = child;
            let mut raw_buf = [0u8; 32 * 1024];
            let mut accum = Vec::with_capacity(128 * 1024);
            let mut pending: VecDeque<Vec<u8>> = VecDeque::new();

            loop {
                if *stop_rx.borrow() || tx.is_closed() {
                    break;
                }
                if let Some(jpeg) = pending.pop_front() {
                    if let Ok((luma, w, h)) = decode_image_to_luma_16x16_macos(&jpeg) {
                        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
                        let _ = tx.send(Some(SimSessionFrame {
                            seq,
                            captured_at: Instant::now(),
                            content_type: "image/jpeg",
                            bytes: Bytes::from(jpeg),
                            width_px: w,
                            height_px: h,
                            luma,
                        }));
                    }
                    continue;
                }
                let read_res = tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    r = stdout.read(&mut raw_buf) => r,
                };
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        accum.extend_from_slice(&raw_buf[..n]);
                        extract_mjpeg_frames(&mut accum, &mut pending);
                    }
                }
            }
        }))
    }
}

fn extract_mjpeg_frames(buf: &mut Vec<u8>, out: &mut VecDeque<Vec<u8>>) {
    const SOI: [u8; 2] = [0xff, 0xd8];
    const EOI: [u8; 2] = [0xff, 0xd9];
    const MAX_STREAM_JPEG_BYTES: usize = 16 * 1024 * 1024;

    loop {
        let Some(soi) = buf.windows(2).position(|w| w == SOI) else {
            if buf.len() > 1 {
                let last = *buf.last().unwrap();
                buf.clear();
                if last == SOI[0] {
                    buf.push(last);
                }
            }
            break;
        };
        if soi > 0 {
            buf.drain(..soi);
        }
        if buf.len() > MAX_STREAM_JPEG_BYTES {
            buf.clear();
            break;
        }
        let Some(rel_eoi) = buf[2..].windows(2).position(|w| w == EOI) else {
            break;
        };
        let end = 2 + rel_eoi + 2;
        out.push_back(buf[..end].to_vec());
        buf.drain(..end);
    }
}
