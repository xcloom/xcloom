use crate::chaos_proxy::{ChaosProxyServer, NetworkProfile};
use crate::virtual_peripherals::{StoreKitSimState, VirtualLocation, VirtualPeripheralController};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Maximum pixel count allowed in a single composite board (`64M` pixels = `256 MiB` RGBA).
pub const MAX_BOARD_PIXELS: u64 = 64_000_000;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// Apple system surfaces stitched into a multi-surface sandbox inspection board.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceKind {
    MainApp,
    DynamicIsland,
    LockScreenLiveActivity,
    HomeWidget,
}

impl SurfaceKind {
    pub const ALL: [Self; 4] = [
        Self::MainApp,
        Self::DynamicIsland,
        Self::LockScreenLiveActivity,
        Self::HomeWidget,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::MainApp => "main_app",
            Self::DynamicIsland => "dynamic_island",
            Self::LockScreenLiveActivity => "lock_screen_live_activity",
            Self::HomeWidget => "home_widget",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::MainApp => "Main App",
            Self::DynamicIsland => "Dynamic Island",
            Self::LockScreenLiveActivity => "Live Activity",
            Self::HomeWidget => "Home Widget",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "main_app" | "main-app" | "app" | "main" => Some(Self::MainApp),
            "dynamic_island" | "dynamic-island" | "island" => Some(Self::DynamicIsland),
            "lock_screen_live_activity"
            | "lock-screen-live-activity"
            | "live_activity"
            | "live-activity"
            | "lock_screen" => Some(Self::LockScreenLiveActivity),
            "home_widget" | "home-widget" | "widget" | "home" => Some(Self::HomeWidget),
            _ => None,
        }
    }
}

/// Persisted metadata for a single captured or unavailable companion surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceCompanionRecord {
    pub surface: SurfaceKind,
    pub label: String,
    pub status: SurfaceSlotStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds_on_board: Option<SurfaceRect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width_px: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height_px: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Structured multi-surface capture manifest shared between `xcloom-sandbox` and `xcloom-canvas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSurfaceManifest {
    pub captured_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator_udid: Option<String>,
    pub captured_count: usize,
    pub board_file_name: Option<String>,
    pub board_width_px: Option<u32>,
    pub board_height_px: Option<u32>,
    pub surfaces: Vec<SurfaceCompanionRecord>,
}

/// Crop an exact rectangular sub-region from a real captured [`RgbaFrame`] without fabricating pixels.
pub fn crop_rgba_region(frame: &RgbaFrame, rect: SurfaceRect) -> Result<RgbaFrame> {
    frame.validate()?;
    if rect.width == 0 || rect.height == 0 {
        bail!(
            "crop rectangle dimensions must be > 0 (got {}x{})",
            rect.width,
            rect.height
        );
    }
    if !rect.fits_within(frame.width, frame.height) {
        bail!(
            "crop rectangle ({}, {}, {}x{}) exceeds frame bounds {}x{}",
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            frame.width,
            frame.height
        );
    }
    let src_stride = (frame.width as usize) * 4;
    let dst_stride = (rect.width as usize) * 4;
    let mut out = Vec::with_capacity(dst_stride * (rect.height as usize));
    for row in 0..(rect.height as usize) {
        let src_y = (rect.y as usize) + row;
        let src_start = src_y * src_stride + (rect.x as usize) * 4;
        out.extend_from_slice(&frame.rgba[src_start..src_start + dst_stride]);
    }
    RgbaFrame::new(rect.width, rect.height, out)
}

/// Validated RGBA8888 pixel buffer for a captured surface or composite board.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbaFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl RgbaFrame {
    /// Construct a validated RGBA8888 frame, rejecting zero dimensions or mismatched byte lengths.
    pub fn new(width: u32, height: u32, rgba: Vec<u8>) -> Result<Self> {
        let frame = Self {
            width,
            height,
            rgba,
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Validate dimensions and exact `width * height * 4 == rgba.len()` invariant.
    pub fn validate(&self) -> Result<()> {
        if self.width == 0 || self.height == 0 {
            bail!(
                "RgbaFrame dimensions must be > 0 (got {}x{})",
                self.width,
                self.height
            );
        }
        let pixels = u64::from(self.width)
            .checked_mul(u64::from(self.height))
            .context("RgbaFrame pixel count overflow")?;
        if pixels > MAX_BOARD_PIXELS {
            bail!("RgbaFrame pixel count {pixels} exceeds limit {MAX_BOARD_PIXELS}");
        }
        let expected_bytes = usize::try_from(
            pixels
                .checked_mul(4)
                .context("RgbaFrame byte count overflow")?,
        )
        .context("RgbaFrame byte count exceeds usize")?;
        if self.rgba.len() != expected_bytes {
            bail!(
                "RgbaFrame byte length mismatch for {}x{}: expected {}, got {}",
                self.width,
                self.height,
                expected_bytes,
                self.rgba.len()
            );
        }
        Ok(())
    }

    /// Lowercase SHA-256 hex digest of the raw RGBA pixel buffer.
    pub fn sha256_hex(&self) -> String {
        let digest = Sha256::digest(&self.rgba);
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// Read the `[R, G, B, A]` pixel at `(x, y)`.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        Some([
            self.rgba[idx],
            self.rgba[idx + 1],
            self.rgba[idx + 2],
            self.rgba[idx + 3],
        ])
    }
}

/// Honest capture outcome for a surface: either real captured RGBA pixels or an explicit
/// unavailability reason. Never fabricates placeholder UI frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SurfaceCapture {
    Captured(RgbaFrame),
    Unavailable { reason: String },
}

impl SurfaceCapture {
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::Unavailable {
            reason: reason.into(),
        }
    }

    pub fn is_captured(&self) -> bool {
        matches!(self, Self::Captured(_))
    }
}

/// Captured or unavailable frames for all four Apple system surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceFrameSet {
    pub main_app: SurfaceCapture,
    pub dynamic_island: SurfaceCapture,
    pub lock_screen_live_activity: SurfaceCapture,
    pub home_widget: SurfaceCapture,
}

impl SurfaceFrameSet {
    /// Initialize all four surfaces as explicitly unavailable with the given reason.
    pub fn all_unavailable(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            main_app: SurfaceCapture::Unavailable {
                reason: reason.clone(),
            },
            dynamic_island: SurfaceCapture::Unavailable {
                reason: reason.clone(),
            },
            lock_screen_live_activity: SurfaceCapture::Unavailable {
                reason: reason.clone(),
            },
            home_widget: SurfaceCapture::Unavailable { reason },
        }
    }

    pub fn with_main_app(mut self, capture: SurfaceCapture) -> Self {
        self.main_app = capture;
        self
    }

    pub fn with_dynamic_island(mut self, capture: SurfaceCapture) -> Self {
        self.dynamic_island = capture;
        self
    }

    pub fn with_lock_screen_live_activity(mut self, capture: SurfaceCapture) -> Self {
        self.lock_screen_live_activity = capture;
        self
    }

    pub fn with_home_widget(mut self, capture: SurfaceCapture) -> Self {
        self.home_widget = capture;
        self
    }

    pub fn get(&self, kind: SurfaceKind) -> &SurfaceCapture {
        match kind {
            SurfaceKind::MainApp => &self.main_app,
            SurfaceKind::DynamicIsland => &self.dynamic_island,
            SurfaceKind::LockScreenLiveActivity => &self.lock_screen_live_activity,
            SurfaceKind::HomeWidget => &self.home_widget,
        }
    }
}

/// Output encoding format for the composite multi-surface inspection board.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoardImageFormat {
    Rgba,
    Bmp,
    Png,
}

/// Layout and encoding options for [`compose_multi_surface_board`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardComposeOptions {
    pub padding: u32,
    pub background_rgba: [u8; 4],
    pub format: BoardImageFormat,
}

impl Default for BoardComposeOptions {
    fn default() -> Self {
        Self {
            padding: 16,
            background_rgba: [0, 0, 0, 0],
            format: BoardImageFormat::Png,
        }
    }
}

/// Exact pixel bounding box of a placed surface on the composite board.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl SurfaceRect {
    /// Returns `true` if two rectangles have a non-empty area intersection.
    pub fn overlaps(&self, other: &Self) -> bool {
        let ax0 = u64::from(self.x);
        let ay0 = u64::from(self.y);
        let ax1 = ax0 + u64::from(self.width);
        let ay1 = ay0 + u64::from(self.height);

        let bx0 = u64::from(other.x);
        let by0 = u64::from(other.y);
        let bx1 = bx0 + u64::from(other.width);
        let by1 = by0 + u64::from(other.height);

        ax0 < bx1 && bx0 < ax1 && ay0 < by1 && by0 < ay1
    }

    /// Returns `true` iff this rectangle fits completely within `0..board_w` x `0..board_h`.
    pub fn fits_within(&self, board_w: u32, board_h: u32) -> bool {
        let x1 = u64::from(self.x) + u64::from(self.width);
        let y1 = u64::from(self.y) + u64::from(self.height);
        x1 <= u64::from(board_w) && y1 <= u64::from(board_h)
    }
}

/// Slot capture outcome recorded inside [`SurfaceSlotLayout`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SurfaceSlotStatus {
    Captured { sha256_hex: String },
    Unavailable { reason: String },
}

/// Exact layout metadata and availability record for one surface in a [`MultiSurfaceBoard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceSlotLayout {
    pub surface: SurfaceKind,
    pub bounds: Option<SurfaceRect>,
    pub status: SurfaceSlotStatus,
}

/// Composite multi-surface inspection board produced by [`compose_multi_surface_board`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSurfaceBoard {
    pub slots: Vec<SurfaceSlotLayout>,
    pub composite: SurfaceCapture,
    pub format: BoardImageFormat,
    pub encoded_bytes: Option<Vec<u8>>,
}

impl MultiSurfaceBoard {
    /// Look up layout and availability metadata for a specific surface.
    pub fn slot(&self, kind: SurfaceKind) -> Option<&SurfaceSlotLayout> {
        self.slots.iter().find(|s| s.surface == kind)
    }

    /// Return all surfaces that were unavailable along with their explicit reasons.
    pub fn unavailable_surfaces(&self) -> Vec<(SurfaceKind, &str)> {
        self.slots
            .iter()
            .filter_map(|s| match &s.status {
                SurfaceSlotStatus::Unavailable { reason } => Some((s.surface, reason.as_str())),
                SurfaceSlotStatus::Captured { .. } => None,
            })
            .collect()
    }

    /// Number of surfaces that were actually captured and blitted onto the board.
    pub fn captured_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.status, SurfaceSlotStatus::Captured { .. }))
            .count()
    }

    /// Verify pairwise non-overlap of every placed surface slot.
    pub fn verify_no_overlaps(&self) -> bool {
        let rects: Vec<SurfaceRect> = self.slots.iter().filter_map(|s| s.bounds).collect();
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                if rects[i].overlaps(&rects[j]) {
                    return false;
                }
            }
        }
        true
    }
}

/// Stitch actually-captured RGBA surface frames into a single composite inspection board
/// with exact non-overlapping [`SurfaceSlotLayout`] bounding boxes.
///
/// Surfaces with [`SurfaceCapture::Unavailable`] are recorded verbatim with `bounds: None`
/// and never receive fabricated placeholder pixels. When zero surfaces are captured,
/// `composite` returns [`SurfaceCapture::Unavailable`] and `encoded_bytes` is `None`.
pub fn compose_multi_surface_board(
    frames: &SurfaceFrameSet,
    options: BoardComposeOptions,
) -> Result<MultiSurfaceBoard> {
    // Validate every captured frame before computing layout.
    for kind in SurfaceKind::ALL {
        if let SurfaceCapture::Captured(frame) = frames.get(kind) {
            frame
                .validate()
                .with_context(|| format!("validating captured surface {kind:?}"))?;
        }
    }

    let pad = options.padding;
    let mut slots: Vec<SurfaceSlotLayout> = Vec::with_capacity(4);
    let mut placements: Vec<(SurfaceKind, SurfaceRect, &RgbaFrame)> = Vec::new();

    // Left column: MainApp (when captured).
    let mut main_right_edge = 0u32;
    let mut max_right = 0u32;
    let mut max_bottom = 0u32;

    match &frames.main_app {
        SurfaceCapture::Captured(frame) => {
            let rect = SurfaceRect {
                x: pad,
                y: pad,
                width: frame.width,
                height: frame.height,
            };
            let right = rect
                .x
                .checked_add(rect.width)
                .context("MainApp x+width overflow")?;
            let bottom = rect
                .y
                .checked_add(rect.height)
                .context("MainApp y+height overflow")?;
            main_right_edge = right;
            max_right = max_right.max(right);
            max_bottom = max_bottom.max(bottom);
            slots.push(SurfaceSlotLayout {
                surface: SurfaceKind::MainApp,
                bounds: Some(rect),
                status: SurfaceSlotStatus::Captured {
                    sha256_hex: frame.sha256_hex(),
                },
            });
            placements.push((SurfaceKind::MainApp, rect, frame));
        }
        SurfaceCapture::Unavailable { reason } => {
            slots.push(SurfaceSlotLayout {
                surface: SurfaceKind::MainApp,
                bounds: None,
                status: SurfaceSlotStatus::Unavailable {
                    reason: reason.clone(),
                },
            });
        }
    }

    // Right column: DynamicIsland, LockScreenLiveActivity, HomeWidget stacked vertically.
    let right_col_x = if frames.main_app.is_captured() {
        main_right_edge
            .checked_add(pad)
            .context("right column x overflow")?
    } else {
        pad
    };
    let mut cursor_y = pad;
    let mut right_col_has_any = false;

    for kind in [
        SurfaceKind::DynamicIsland,
        SurfaceKind::LockScreenLiveActivity,
        SurfaceKind::HomeWidget,
    ] {
        match frames.get(kind) {
            SurfaceCapture::Captured(frame) => {
                if right_col_has_any {
                    cursor_y = cursor_y
                        .checked_add(pad)
                        .context("vertical gutter y overflow")?;
                }
                let rect = SurfaceRect {
                    x: right_col_x,
                    y: cursor_y,
                    width: frame.width,
                    height: frame.height,
                };
                let right = rect
                    .x
                    .checked_add(rect.width)
                    .with_context(|| format!("{kind:?} x+width overflow"))?;
                let bottom = rect
                    .y
                    .checked_add(rect.height)
                    .with_context(|| format!("{kind:?} y+height overflow"))?;
                max_right = max_right.max(right);
                max_bottom = max_bottom.max(bottom);
                cursor_y = bottom;
                right_col_has_any = true;
                slots.push(SurfaceSlotLayout {
                    surface: kind,
                    bounds: Some(rect),
                    status: SurfaceSlotStatus::Captured {
                        sha256_hex: frame.sha256_hex(),
                    },
                });
                placements.push((kind, rect, frame));
            }
            SurfaceCapture::Unavailable { reason } => {
                slots.push(SurfaceSlotLayout {
                    surface: kind,
                    bounds: None,
                    status: SurfaceSlotStatus::Unavailable {
                        reason: reason.clone(),
                    },
                });
            }
        }
    }

    // Honesty invariant: if zero surfaces were captured, return Unavailable and zero fake pixels.
    if placements.is_empty() {
        let reasons: Vec<String> = slots
            .iter()
            .filter_map(|s| match &s.status {
                SurfaceSlotStatus::Unavailable { reason } => {
                    Some(format!("{:?}: {reason}", s.surface))
                }
                SurfaceSlotStatus::Captured { .. } => None,
            })
            .collect();
        return Ok(MultiSurfaceBoard {
            slots,
            composite: SurfaceCapture::Unavailable {
                reason: format!("no surfaces captured ({})", reasons.join("; ")),
            },
            format: options.format,
            encoded_bytes: None,
        });
    }

    let board_w = max_right
        .checked_add(pad)
        .context("composite board width overflow")?;
    let board_h = max_bottom
        .checked_add(pad)
        .context("composite board height overflow")?;

    let total_pixels = u64::from(board_w)
        .checked_mul(u64::from(board_h))
        .context("composite board pixel count overflow")?;
    if total_pixels > MAX_BOARD_PIXELS {
        bail!(
            "composite board {board_w}x{board_h} ({total_pixels} pixels) exceeds max {MAX_BOARD_PIXELS}"
        );
    }
    let total_bytes = usize::try_from(
        total_pixels
            .checked_mul(4)
            .context("composite board byte size overflow")?,
    )
    .context("composite board byte size exceeds usize")?;

    let mut rgba = vec![0u8; total_bytes];
    if options.background_rgba != [0, 0, 0, 0] {
        for px in rgba.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&options.background_rgba);
        }
    }

    // Blit every captured frame verbatim into its assigned slot rectangle.
    let board_stride = (board_w as usize) * 4;
    for (_, rect, frame) in &placements {
        let src_stride = (frame.width as usize) * 4;
        for row in 0..(frame.height as usize) {
            let src_start = row * src_stride;
            let dst_y = (rect.y as usize) + row;
            let dst_start = dst_y * board_stride + (rect.x as usize) * 4;
            rgba[dst_start..dst_start + src_stride]
                .copy_from_slice(&frame.rgba[src_start..src_start + src_stride]);
        }
    }

    let composite_frame = RgbaFrame::new(board_w, board_h, rgba)?;
    let encoded_bytes = match options.format {
        BoardImageFormat::Rgba => composite_frame.rgba.clone(),
        BoardImageFormat::Bmp => encode_rgba_to_bmp(&composite_frame)?,
        BoardImageFormat::Png => encode_rgba_to_png(&composite_frame)?,
    };

    Ok(MultiSurfaceBoard {
        slots,
        composite: SurfaceCapture::Captured(composite_frame),
        format: options.format,
        encoded_bytes: Some(encoded_bytes),
    })
}

/// Encode an [`RgbaFrame`] as a standard 32-bit BGRA uncompressed BMP (`BITMAPINFOHEADER`).
pub fn encode_rgba_to_bmp(frame: &RgbaFrame) -> Result<Vec<u8>> {
    frame.validate()?;
    let pixel_bytes = u32::try_from(frame.rgba.len()).context("BMP pixel payload exceeds u32")?;
    let file_size = 54u32
        .checked_add(pixel_bytes)
        .context("BMP file size overflow")?;
    let width_i32 = i32::try_from(frame.width).context("BMP width exceeds i32")?;
    let height_i32 = i32::try_from(frame.height).context("BMP height exceeds i32")?;

    let mut out = Vec::with_capacity(54 + frame.rgba.len());
    // BITMAPFILEHEADER (14 bytes)
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&width_i32.to_le_bytes());
    out.extend_from_slice(&height_i32.to_le_bytes()); // positive = bottom-up rows
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&pixel_bytes.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes()); // 72 DPI
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let stride = (frame.width as usize) * 4;
    for y in (0..(frame.height as usize)).rev() {
        let row = &frame.rgba[y * stride..(y + 1) * stride];
        for px in row.as_chunks::<4>().0 {
            out.push(px[2]); // B
            out.push(px[1]); // G
            out.push(px[0]); // R
            out.push(px[3]); // A
        }
    }
    Ok(out)
}

/// Decode a 32-bit uncompressed BGRA BMP produced by [`encode_rgba_to_bmp`] back into [`RgbaFrame`].
pub fn decode_bmp_to_rgba(bytes: &[u8]) -> Result<RgbaFrame> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        bail!("invalid BMP header");
    }
    let pixel_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let header_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
    if header_size < 40 {
        bail!("unsupported BMP DIB header size {header_size}");
    }
    let width_i32 = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let height_i32 = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    if width_i32 <= 0 || height_i32 == 0 || bpp != 32 || compression != 0 {
        bail!(
            "unsupported BMP format (w={width_i32}, h={height_i32}, bpp={bpp}, comp={compression})"
        );
    }

    let top_down = height_i32 < 0;
    let width = width_i32 as u32;
    let height = height_i32.unsigned_abs();
    let stride = (width as usize)
        .checked_mul(4)
        .context("BMP stride overflow")?;
    let expected_pixels = stride
        .checked_mul(height as usize)
        .context("BMP pixel length overflow")?;
    let data_end = pixel_offset
        .checked_add(expected_pixels)
        .context("BMP data range overflow")?;
    if data_end > bytes.len() {
        bail!("BMP pixel data truncated");
    }

    let pixel_data = &bytes[pixel_offset..data_end];
    let mut rgba = vec![0u8; expected_pixels];
    for src_row in 0..(height as usize) {
        let dst_row = if top_down {
            src_row
        } else {
            (height as usize) - 1 - src_row
        };
        let src = &pixel_data[src_row * stride..(src_row + 1) * stride];
        let dst = &mut rgba[dst_row * stride..(dst_row + 1) * stride];
        for (sp, dp) in src
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<4>().0.iter_mut())
        {
            dp[0] = sp[2]; // R
            dp[1] = sp[1]; // G
            dp[2] = sp[0]; // B
            dp[3] = sp[3]; // A
        }
    }
    RgbaFrame::new(width, height, rgba)
}

/// Encode an [`RgbaFrame`] into a lossless, zlib-compressed 8-bit RGBA PNG using adaptive
/// scanline filtering (`png::Compression::Balanced` + `png::Filter::Adaptive`).
pub fn encode_rgba_to_png(frame: &RgbaFrame) -> Result<Vec<u8>> {
    frame.validate()?;

    let mut out = Vec::with_capacity((frame.rgba.len() / 8).max(1024));
    {
        let mut encoder = png::Encoder::new(&mut out, frame.width, frame.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Balanced);
        encoder.set_filter(png::Filter::Adaptive);
        let mut writer = encoder
            .write_header()
            .context("writing PNG header for composite board")?;
        writer
            .write_image_data(&frame.rgba)
            .context("encoding compressed PNG image data")?;
    }
    Ok(out)
}

/// Decode an 8-bit RGBA PNG (compressed or uncompressed) into an [`RgbaFrame`], verifying
/// PNG signature, chunk CRC-32 checksums, zlib Adler-32 integrity, bounded pixel dimensions
/// (`<= MAX_BOARD_PIXELS`), and RGBA8 pixel layout.
pub fn decode_png_to_rgba(bytes: &[u8]) -> Result<RgbaFrame> {
    if bytes.len() < 8 || bytes[..8] != PNG_SIGNATURE {
        bail!("invalid PNG signature");
    }
    let max_buf_bytes = usize::try_from(MAX_BOARD_PIXELS.saturating_mul(4))
        .context("MAX_BOARD_PIXELS byte limit overflow")?;
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_limits(png::Limits {
        bytes: max_buf_bytes,
    });
    decoder.ignore_checksums(false);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let header = decoder
        .read_header_info()
        .context("decoding PNG IHDR header")?;
    let width = header.width;
    let height = header.height;
    if width == 0 || height == 0 {
        bail!("PNG dimensions must be non-zero (got {width}x{height})");
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .context("PNG pixel count overflow")?;
    if pixels > MAX_BOARD_PIXELS {
        bail!(
            "PNG dimensions {width}x{height} ({pixels} px) exceed MAX_BOARD_PIXELS ({MAX_BOARD_PIXELS})"
        );
    }
    let mut reader = decoder.read_info().context("decoding PNG header")?;
    let out_buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("PNG output buffer size overflow"))?;
    if out_buf_size > max_buf_bytes {
        bail!("PNG output buffer size {out_buf_size} exceeds limit ({max_buf_bytes} bytes)");
    }
    let mut buf = vec![0u8; out_buf_size];
    let out_info = reader
        .next_frame(&mut buf)
        .context("decoding PNG pixel data")?;
    let raw = &buf[..out_info.buffer_size()];
    let rgba = match out_info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut dst = Vec::with_capacity((width as usize) * (height as usize) * 4);
            for px in raw.as_chunks::<3>().0 {
                dst.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            dst
        }
        png::ColorType::GrayscaleAlpha => {
            let mut dst = Vec::with_capacity((width as usize) * (height as usize) * 4);
            for px in raw.as_chunks::<2>().0 {
                dst.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
            dst
        }
        png::ColorType::Grayscale => {
            let mut dst = Vec::with_capacity((width as usize) * (height as usize) * 4);
            for &g in raw {
                dst.extend_from_slice(&[g, g, g, 255]);
            }
            dst
        }
        other => bail!("unsupported PNG color type {other:?}"),
    };
    RgbaFrame::new(width, height, rgba)
}

/// Whole-system multi-surface scenario step DSL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", content = "payload", rename_all = "snake_case")]
pub enum ScenarioStep {
    ForegroundApp,
    BackgroundApp,
    InjectPush { apns_json: serde_json::Value },
    UpdateLiveActivity { state_json: serde_json::Value },
    SetNetwork(NetworkProfile),
    SetGps(VirtualLocation),
    SetStoreKit(StoreKitSimState),
    OpenDeepLink(String),
}

/// Ordered sequence of whole-system sandbox transitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemScenario {
    pub name: String,
    pub steps: Vec<ScenarioStep>,
}

impl SystemScenario {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            steps: Vec::new(),
        }
    }

    pub fn then(mut self, step: ScenarioStep) -> Self {
        self.steps.push(step);
        self
    }

    /// Validate scenario metadata and every step before execution.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            bail!("SystemScenario name must not be empty");
        }
        for (idx, step) in self.steps.iter().enumerate() {
            match step {
                ScenarioStep::SetGps(loc) => loc
                    .validate()
                    .with_context(|| format!("invalid GPS in step {idx}"))?,
                ScenarioStep::OpenDeepLink(url) => {
                    if !url.contains("://") || url.starts_with("://") {
                        bail!("invalid deep link '{url}' in step {idx}: expected <scheme>://...");
                    }
                }
                ScenarioStep::SetNetwork(NetworkProfile::HttpFault { status_code, .. })
                    if !(100..=599).contains(status_code) =>
                {
                    bail!(
                        "invalid HTTP status_code {status_code} in step {idx} (expected 100..=599)"
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Observed foreground/background lifecycle state in [`ScenarioExecutor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppLifecycleState {
    Foreground,
    Background,
}

/// Deterministic record emitted for each executed [`ScenarioStep`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioStepRecord {
    pub step_index: usize,
    pub action: String,
    pub app_state: AppLifecycleState,
    pub network_profile: NetworkProfile,
}

/// Deterministic snapshot of whole-system state driven by [`ScenarioExecutor`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxLifecycleState {
    pub app_state: AppLifecycleState,
    pub network_profile: NetworkProfile,
    pub location: Option<VirtualLocation>,
    pub storekit_state: Option<StoreKitSimState>,
    pub injected_pushes: Vec<serde_json::Value>,
    pub live_activity_state: Option<serde_json::Value>,
    pub deep_links: Vec<String>,
}

/// Stateful scenario runner applying [`SystemScenario`] steps onto a live
/// [`ChaosProxyServer`] and [`VirtualPeripheralController`].
pub struct ScenarioExecutor<'a> {
    proxy: &'a ChaosProxyServer,
    peripherals: &'a VirtualPeripheralController,
    state: SandboxLifecycleState,
    timeline: Vec<ScenarioStepRecord>,
}

impl<'a> ScenarioExecutor<'a> {
    pub fn new(proxy: &'a ChaosProxyServer, peripherals: &'a VirtualPeripheralController) -> Self {
        Self {
            proxy,
            peripherals,
            state: SandboxLifecycleState {
                app_state: AppLifecycleState::Foreground,
                network_profile: proxy.profile(),
                location: None,
                storekit_state: None,
                injected_pushes: Vec::new(),
                live_activity_state: None,
                deep_links: Vec::new(),
            },
            timeline: Vec::new(),
        }
    }

    pub fn state(&self) -> &SandboxLifecycleState {
        &self.state
    }

    pub fn timeline(&self) -> &[ScenarioStepRecord] {
        &self.timeline
    }

    /// Execute a single [`ScenarioStep`], updating live proxy / virtual peripheral fixtures
    /// and appending a deterministic [`ScenarioStepRecord`].
    pub fn apply_step(&mut self, step: &ScenarioStep) -> Result<ScenarioStepRecord> {
        let action_name = match step {
            ScenarioStep::ForegroundApp => {
                self.state.app_state = AppLifecycleState::Foreground;
                write_text_file(
                    &self.peripherals.dir().join("app_lifecycle.txt"),
                    "foreground\n",
                )?;
                "foreground_app"
            }
            ScenarioStep::BackgroundApp => {
                self.state.app_state = AppLifecycleState::Background;
                write_text_file(
                    &self.peripherals.dir().join("app_lifecycle.txt"),
                    "background\n",
                )?;
                "background_app"
            }
            ScenarioStep::InjectPush { apns_json } => {
                self.state.injected_pushes.push(apns_json.clone());
                append_json_line(&self.peripherals.dir().join("push_queue.jsonl"), apns_json)?;
                "inject_push"
            }
            ScenarioStep::UpdateLiveActivity { state_json } => {
                self.state.live_activity_state = Some(state_json.clone());
                let serialized = serde_json::to_string(state_json)
                    .context("serializing live activity state_json")?;
                write_text_file(
                    &self.peripherals.dir().join("live_activity.json"),
                    &serialized,
                )?;
                "update_live_activity"
            }
            ScenarioStep::SetNetwork(profile) => {
                self.proxy.set_profile(profile.clone());
                self.state.network_profile = profile.clone();
                "set_network"
            }
            ScenarioStep::SetGps(location) => {
                self.peripherals.set_location(location)?;
                self.state.location = Some(location.clone());
                "set_gps"
            }
            ScenarioStep::SetStoreKit(sk_state) => {
                self.peripherals.set_storekit_state(*sk_state)?;
                self.state.storekit_state = Some(*sk_state);
                "set_storekit"
            }
            ScenarioStep::OpenDeepLink(url) => {
                if !url.contains("://") || url.starts_with("://") {
                    bail!("invalid deep link '{url}': expected <scheme>://...");
                }
                self.state.deep_links.push(url.clone());
                append_json_line(
                    &self.peripherals.dir().join("deep_links.jsonl"),
                    &serde_json::json!({ "url": url }),
                )?;
                "open_deep_link"
            }
        };

        let record = ScenarioStepRecord {
            step_index: self.timeline.len(),
            action: action_name.to_string(),
            app_state: self.state.app_state,
            network_profile: self.state.network_profile.clone(),
        };
        self.timeline.push(record.clone());
        Ok(record)
    }

    /// Validate and execute every step of a [`SystemScenario`] in order.
    pub fn run_all(&mut self, scenario: &SystemScenario) -> Result<Vec<ScenarioStepRecord>> {
        scenario.validate()?;
        let mut out = Vec::with_capacity(scenario.steps.len());
        for step in &scenario.steps {
            out.push(self.apply_step(step)?);
        }
        Ok(out)
    }
}

fn write_text_file(path: &Path, content: &str) -> Result<()> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = path
        .parent()
        .context("write_text_file path has no parent directory")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("write_text_file path has non-UTF-8 filename")?;
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, content).with_context(|| format!("writing temp file {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("atomically replacing {}", path.display()));
    }
    Ok(())
}

fn append_json_line(path: &Path, value: &serde_json::Value) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening {} for append", path.display()))?;
    let line = serde_json::to_string(value).context("serializing jsonl entry")?;
    writeln!(file, "{line}").with_context(|| format!("appending to {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tempfile::TempDir;

    fn solid_frame(w: u32, h: u32, tag: u8) -> RgbaFrame {
        let mut rgba = Vec::with_capacity((w as usize) * (h as usize) * 4);
        for y in 0..h {
            for x in 0..w {
                rgba.push(tag);
                rgba.push((x & 0xff) as u8);
                rgba.push((y & 0xff) as u8);
                rgba.push(255);
            }
        }
        RgbaFrame::new(w, h, rgba).unwrap()
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        #[test]
        fn prop_composite_board_non_overlap_pixel_fidelity_and_unavailable_honesty(
            mask in 0u8..16u8,
            padding in 0u32..=20u32,
            w0 in 1u32..=32u32, h0 in 1u32..=32u32,
            w1 in 1u32..=32u32, h1 in 1u32..=16u32,
            w2 in 1u32..=32u32, h2 in 1u32..=16u32,
            w3 in 1u32..=32u32, h3 in 1u32..=24u32,
        ) {
            let make = |bit: u8, w: u32, h: u32, tag: u8, reason: &str| {
                if (mask & (1 << bit)) != 0 {
                    SurfaceCapture::Captured(solid_frame(w, h, tag))
                } else {
                    SurfaceCapture::unavailable(reason)
                }
            };

            let set = SurfaceFrameSet {
                main_app: make(0, w0, h0, 11, "main app frame missing"),
                dynamic_island: make(1, w1, h1, 22, "dynamic island unavailable"),
                lock_screen_live_activity: make(2, w2, h2, 33, "lock screen not captured"),
                home_widget: make(3, w3, h3, 44, "home widget not mounted"),
            };

            let board = compose_multi_surface_board(
                &set,
                BoardComposeOptions {
                    padding,
                    background_rgba: [1, 2, 3, 255],
                    format: BoardImageFormat::Png,
                },
            )
            .unwrap();

            prop_assert_eq!(board.slots.len(), 4);
            prop_assert!(board.verify_no_overlaps());

            if mask == 0 {
                let composite_unavailable =
                    matches!(board.composite, SurfaceCapture::Unavailable { .. });
                prop_assert!(composite_unavailable);
                prop_assert!(board.encoded_bytes.is_none());
                prop_assert_eq!(board.captured_count(), 0);
                for slot in &board.slots {
                    prop_assert!(slot.bounds.is_none());
                    let slot_unavailable =
                        matches!(slot.status, SurfaceSlotStatus::Unavailable { .. });
                    prop_assert!(slot_unavailable);
                }
            } else {
                let SurfaceCapture::Captured(ref comp) = board.composite else {
                    prop_assert!(false, "expected Captured composite when mask != 0");
                    unreachable!();
                };
                let png = board.encoded_bytes.as_ref().unwrap();
                let decoded_png = decode_png_to_rgba(png).unwrap();
                prop_assert_eq!(&decoded_png, comp);

                for kind in SurfaceKind::ALL {
                    let slot = board.slot(kind).unwrap();
                    match set.get(kind) {
                        SurfaceCapture::Captured(src) => {
                            let rect = slot.bounds.expect("captured surface must have bounds");
                            prop_assert!(rect.fits_within(comp.width, comp.height));
                            prop_assert_eq!(rect.width, src.width);
                            prop_assert_eq!(rect.height, src.height);
                            prop_assert_eq!(
                                &slot.status,
                                &SurfaceSlotStatus::Captured {
                                    sha256_hex: src.sha256_hex()
                                }
                            );
                            // Spot-check corners & interior pixels for exact fidelity
                            prop_assert_eq!(comp.pixel(rect.x, rect.y), src.pixel(0, 0));
                            prop_assert_eq!(
                                comp.pixel(rect.x + rect.width - 1, rect.y + rect.height - 1),
                                src.pixel(src.width - 1, src.height - 1)
                            );
                        }
                        SurfaceCapture::Unavailable { reason } => {
                            prop_assert!(slot.bounds.is_none());
                            prop_assert_eq!(
                                &slot.status,
                                &SurfaceSlotStatus::Unavailable {
                                    reason: reason.clone()
                                }
                            );
                        }
                    }
                }
            }
        }

        #[test]
        fn prop_bmp_and_png_round_trip(
            w in 1u32..=48u32,
            h in 1u32..=48u32,
            tag in any::<u8>(),
        ) {
            let frame = solid_frame(w, h, tag);
            let bmp = encode_rgba_to_bmp(&frame).unwrap();
            let from_bmp = decode_bmp_to_rgba(&bmp).unwrap();
            prop_assert_eq!(&from_bmp, &frame);

            let png = encode_rgba_to_png(&frame).unwrap();
            let from_png = decode_png_to_rgba(&png).unwrap();
            prop_assert_eq!(&from_png, &frame);
        }
    }

    #[tokio::test]
    async fn system_scenario_dsl_executes_all_variants_against_live_sandbox() {
        let tmp = TempDir::new().unwrap();
        let vp = VirtualPeripheralController::new(tmp.path()).unwrap();
        let proxy = ChaosProxyServer::start("http://127.0.0.1:9", NetworkProfile::Clean)
            .await
            .unwrap();

        let scenario = SystemScenario::new("commute-tunnel-and-billing-retry")
            .then(ScenarioStep::ForegroundApp)
            .then(ScenarioStep::SetGps(VirtualLocation {
                lat: 37.7749,
                lon: -122.4194,
                accuracy_m: 120.0,
                signal_lost: true,
            }))
            .then(ScenarioStep::SetNetwork(NetworkProfile::BlackholeReset))
            .then(ScenarioStep::BackgroundApp)
            .then(ScenarioStep::InjectPush {
                apns_json: serde_json::json!({
                    "aps": { "alert": "Sync paused in tunnel", "content-available": 1 }
                }),
            })
            .then(ScenarioStep::UpdateLiveActivity {
                state_json: serde_json::json!({ "status": "reconnecting", "progress": 0.42 }),
            })
            .then(ScenarioStep::SetStoreKit(StoreKitSimState::BillingRetry))
            .then(ScenarioStep::SetGps(VirtualLocation {
                lat: 37.7760,
                lon: -122.4170,
                accuracy_m: 3.5,
                signal_lost: false,
            }))
            .then(ScenarioStep::SetNetwork(NetworkProfile::Clean))
            .then(ScenarioStep::OpenDeepLink(
                "xcloomdemo://session/sync-resume".to_string(),
            ))
            .then(ScenarioStep::ForegroundApp);

        // Verify serde JSON round-trip of full scenario DSL
        let json = serde_json::to_string(&scenario).unwrap();
        let decoded: SystemScenario = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, scenario);

        let mut exec = ScenarioExecutor::new(&proxy, &vp);
        let records = exec.run_all(&scenario).unwrap();
        assert_eq!(records.len(), 11);
        assert_eq!(exec.state().app_state, AppLifecycleState::Foreground);
        assert_eq!(exec.state().network_profile, NetworkProfile::Clean);
        assert_eq!(proxy.profile(), NetworkProfile::Clean);
        assert_eq!(
            vp.read_location().unwrap(),
            VirtualLocation {
                lat: 37.7760,
                lon: -122.4170,
                accuracy_m: 3.5,
                signal_lost: false,
            }
        );
        assert_eq!(
            vp.read_storekit_state(None).unwrap(),
            StoreKitSimState::BillingRetry
        );
        assert_eq!(exec.state().injected_pushes.len(), 1);
        assert_eq!(
            exec.state().deep_links,
            vec!["xcloomdemo://session/sync-resume".to_string()]
        );

        proxy.shutdown().await;
    }

    #[test]
    fn unavailable_surface_never_fabricates_pixels() {
        let set = SurfaceFrameSet::all_unavailable("live activity extension not installed")
            .with_main_app(SurfaceCapture::Captured(solid_frame(12, 20, 99)));
        let board = compose_multi_surface_board(
            &set,
            BoardComposeOptions {
                padding: 4,
                background_rgba: [0, 0, 0, 0],
                format: BoardImageFormat::Bmp,
            },
        )
        .unwrap();

        assert_eq!(board.captured_count(), 1);
        assert_eq!(board.unavailable_surfaces().len(), 3);
        let SurfaceCapture::Captured(ref comp) = board.composite else {
            panic!("main_app was captured, composite should exist");
        };
        // Exact dimensions: only MainApp (12x20) + 4px padding on all sides = 20x28 (no fake slots!)
        assert_eq!((comp.width, comp.height), (20, 28));
        assert!(board
            .slot(SurfaceKind::DynamicIsland)
            .unwrap()
            .bounds
            .is_none());
        assert!(board
            .slot(SurfaceKind::LockScreenLiveActivity)
            .unwrap()
            .bounds
            .is_none());
        assert!(board
            .slot(SurfaceKind::HomeWidget)
            .unwrap()
            .bounds
            .is_none());

        let bmp = board.encoded_bytes.as_ref().unwrap();
        assert_eq!(decode_bmp_to_rgba(bmp).unwrap(), *comp);

        // Verify MultiSurfaceBoard JSON round-trip preserves Unavailable status verbatim
        let board_json = serde_json::to_string(&board).unwrap();
        let board_roundtrip: MultiSurfaceBoard = serde_json::from_str(&board_json).unwrap();
        assert_eq!(board_roundtrip, board);
    }

    #[test]
    fn multi_block_png_exceeding_64kib_round_trips_exact_pixels() {
        // 200 x 100 RGBA = 80,100 scanline bytes (> 65,535 single DEFLATE stored block limit)
        let frame = solid_frame(200, 100, 77);
        let png = encode_rgba_to_png(&frame).unwrap();
        let decoded = decode_png_to_rgba(&png).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn compressed_png_board_shrinks_dramatically_and_round_trips_losslessly() {
        // Synthetic 1200 x 1600 board (7.68 MB uncompressed RGBA) with UI-like bands and gradients.
        let (w, h) = (1200u32, 1600u32);
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        for y in 0..h as usize {
            let r = ((y * 255) / (h as usize)) as u8;
            for x in 0..w as usize {
                let g = if x < 600 { 24 } else { 240 };
                let b = ((x / 8) & 0xff) as u8;
                let off = (y * (w as usize) + x) * 4;
                rgba[off] = r;
                rgba[off + 1] = g;
                rgba[off + 2] = b;
                rgba[off + 3] = 255;
            }
        }
        let frame = RgbaFrame::new(w, h, rgba).unwrap();
        let raw_bytes = frame.rgba.len();
        let png = encode_rgba_to_png(&frame).unwrap();
        assert!(
            png.len() < raw_bytes / 20,
            "compressed PNG ({} bytes) must be >20x smaller than raw RGBA ({} bytes)",
            png.len(),
            raw_bytes
        );
        let decoded = decode_png_to_rgba(&png).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn decode_png_rejects_decompression_bomb_dimensions_before_allocating() {
        // Craft a minimal valid-CRC PNG header claiming 50000 x 50000 (2.5B pixels >> MAX_BOARD_PIXELS).
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&50_000u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&50_000u32.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // RGBA
        let mut crc_input = Vec::with_capacity(17);
        crc_input.extend_from_slice(b"IHDR");
        crc_input.extend_from_slice(&ihdr);
        let mut crc = 0xffff_ffffu32;
        for &b in &crc_input {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        crc = !crc;
        bomb.extend_from_slice(&13u32.to_be_bytes());
        bomb.extend_from_slice(&crc_input);
        bomb.extend_from_slice(&crc.to_be_bytes());

        let err = decode_png_to_rgba(&bomb).unwrap_err();
        assert!(
            err.to_string().contains("MAX_BOARD_PIXELS"),
            "expected MAX_BOARD_PIXELS guard error, got: {err:#}"
        );
    }

    #[test]
    fn crop_rgba_region_extracts_exact_subregion_and_rejects_out_of_bounds() {
        let frame = solid_frame(40, 30, 19);
        let crop = crop_rgba_region(
            &frame,
            SurfaceRect {
                x: 10,
                y: 5,
                width: 12,
                height: 8,
            },
        )
        .unwrap();
        assert_eq!((crop.width, crop.height), (12, 8));
        assert_eq!(crop.pixel(0, 0), frame.pixel(10, 5));
        assert_eq!(crop.pixel(11, 7), frame.pixel(21, 12));

        assert!(crop_rgba_region(
            &frame,
            SurfaceRect {
                x: 35,
                y: 0,
                width: 10,
                height: 5,
            }
        )
        .is_err());

        assert_eq!(
            SurfaceKind::from_slug("main_app"),
            Some(SurfaceKind::MainApp)
        );
        assert_eq!(
            SurfaceKind::from_slug("dynamic-island"),
            Some(SurfaceKind::DynamicIsland)
        );
        assert_eq!(
            SurfaceKind::from_slug("live_activity"),
            Some(SurfaceKind::LockScreenLiveActivity)
        );
        assert_eq!(
            SurfaceKind::from_slug("widget"),
            Some(SurfaceKind::HomeWidget)
        );
        assert_eq!(SurfaceKind::from_slug("unknown"), None);
    }
}
