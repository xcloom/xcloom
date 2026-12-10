use super::audit::{map_png_decode_error, precheck_png_ihdr_dimensions};
use super::http::{
    read_confined_repo_file_nofollow, read_file_nofollow_bounded, workspace_roots, EngineError,
};
use super::{
    MAX_BOARD_PADDING, MAX_FEEL_FRAME_DIMENSION, MAX_FEEL_FRAME_FILE_BYTES, MAX_FEEL_FRAME_PIXELS,
    STAGE_NONCE,
};
use crate::dag::validate_node_id;
use crate::server::{ApiResult, CanvasServerState};
use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use xcloom_sandbox::{
    compose_multi_surface_board, BoardComposeOptions, BoardImageFormat,
    RgbaFrame as SandboxRgbaFrame, SurfaceCapture, SurfaceFrameSet, SurfaceKind, SurfaceSlotLayout,
    MAX_BOARD_PIXELS,
};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SandboxBoardRequest {
    #[serde(default)]
    pub main_app_rel: Option<String>,
    #[serde(default)]
    pub main_app_node_id: Option<String>,
    #[serde(default)]
    pub dynamic_island_rel: Option<String>,
    #[serde(default)]
    pub lock_screen_live_activity_rel: Option<String>,
    #[serde(default)]
    pub home_widget_rel: Option<String>,
    #[serde(default)]
    pub padding: Option<u32>,
    #[serde(default)]
    pub background_rgba: Option<[u8; 4]>,
    #[serde(default)]
    pub format: Option<BoardImageFormat>,
    #[serde(default)]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BoardCompositeSummary {
    Captured {
        width: u32,
        height: u32,
        sha256_hex: String,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxBoardResponse {
    pub ok: bool,
    pub captured_count: usize,
    pub format: BoardImageFormat,
    pub no_overlaps: bool,
    pub slots: Vec<SurfaceSlotLayout>,
    pub composite: BoardCompositeSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub png_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_rel_path: Option<String>,
}

/// Validate `output_path` strictly inside `<canvas_dir>/boards/` with a `.png` extension.
/// Does NOT create any directories on disk.
fn resolve_confined_board_output_path(
    canvas_dir: &Path,
    raw: &str,
) -> Result<(PathBuf, String), EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.starts_with('/')
        || trimmed.contains(':')
    {
        return Err(EngineError::BadRequest(format!(
            "unsafe board output_path '{trimmed}'"
        )));
    }

    let had_slash = trimmed.contains('/');
    let stripped = if let Some(rest) = trimmed.strip_prefix(".xcloom/canvas/boards/") {
        rest
    } else if had_slash {
        return Err(EngineError::Forbidden(format!(
            "board output_path '{trimmed}' must be inside '.xcloom/canvas/boards/' (or a bare .png filename)"
        )));
    } else {
        trimmed
    };

    if stripped.is_empty()
        || stripped
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.'))
    {
        return Err(EngineError::BadRequest(format!(
            "unsafe path segment in board output_path '{trimmed}'"
        )));
    }

    let mut clean_parts: Vec<&str> = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    EngineError::BadRequest("non-UTF-8 segment in board output_path".into())
                })?;
                clean_parts.push(s);
            }
            _ => {
                return Err(EngineError::BadRequest(format!(
                    "path traversal rejected in board output_path '{trimmed}'"
                )));
            }
        }
    }
    if clean_parts.is_empty() {
        return Err(EngineError::BadRequest("empty board output_path".into()));
    }

    let filename = *clean_parts.last().unwrap();
    if !filename.to_ascii_lowercase().ends_with(".png") || filename.len() <= 4 {
        return Err(EngineError::BadRequest(format!(
            "board output_path '{trimmed}' must end with '.png'"
        )));
    }

    let boards_root = canvas_dir.join("boards");
    if let Ok(meta) = fs::symlink_metadata(&boards_root)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(EngineError::Forbidden(
            "symlink escape rejected at '.xcloom/canvas/boards'".into(),
        ));
    }

    let mut target = boards_root;
    for (idx, part) in clean_parts.iter().enumerate() {
        target.push(part);
        let is_last = idx + 1 == clean_parts.len();
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(EngineError::Forbidden(format!(
                    "symlink escape rejected in board output_path '{trimmed}'"
                )));
            }
            if !is_last && !meta.is_dir() {
                return Err(EngineError::BadRequest(format!(
                    "non-directory parent component in board output_path '{trimmed}'"
                )));
            }
            if is_last && meta.is_dir() {
                return Err(EngineError::BadRequest(format!(
                    "board output_path '{trimmed}' points to a directory"
                )));
            }
        }
    }

    let rel_display = format!(".xcloom/canvas/boards/{}", clean_parts.join("/"));
    Ok((target, rel_display))
}

fn decode_png_to_sandbox_rgba(bytes: &[u8]) -> Result<SandboxRgbaFrame, EngineError> {
    let max_px = MAX_FEEL_FRAME_PIXELS.min(MAX_BOARD_PIXELS);
    precheck_png_ihdr_dimensions(bytes, max_px)?;

    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: (max_px as usize).saturating_mul(4),
        },
    );
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| map_png_decode_error("invalid PNG header", e))?;

    let info = reader.info();
    let width = info.width;
    let height = info.height;
    if width == 0 || height == 0 {
        return Err(EngineError::BadRequest(format!(
            "invalid zero PNG dimensions ({width}x{height})"
        )));
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or_else(|| EngineError::PayloadTooLarge("PNG pixel count overflow".into()))?;
    if width > MAX_FEEL_FRAME_DIMENSION
        || height > MAX_FEEL_FRAME_DIMENSION
        || pixels > MAX_FEEL_FRAME_PIXELS
        || pixels > MAX_BOARD_PIXELS
    {
        return Err(EngineError::PayloadTooLarge(format!(
            "surface PNG {width}x{height} ({pixels} pixels) exceeds maximum surface limit"
        )));
    }

    let out_size = reader.output_buffer_size().ok_or_else(|| {
        EngineError::PayloadTooLarge("PNG decoded surface buffer size overflow".into())
    })?;
    let mut raw = vec![0u8; out_size];
    let frame_info = reader
        .next_frame(&mut raw)
        .map_err(|e| map_png_decode_error("decoding surface PNG", e))?;
    let data = &raw[..frame_info.buffer_size()];
    let pixel_count = usize::try_from(pixels)
        .map_err(|_| EngineError::PayloadTooLarge("pixel count exceeds usize".into()))?;

    let rgba = match frame_info.color_type {
        png::ColorType::Rgba => data[..pixel_count * 4].to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in data[..pixel_count * 3].as_chunks::<3>().0 {
                out.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in data[..pixel_count * 2].as_chunks::<2>().0 {
                out.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for &v in &data[..pixel_count] {
                out.extend_from_slice(&[v, v, v, 255]);
            }
            out
        }
        other => {
            return Err(EngineError::BadRequest(format!(
                "unsupported surface PNG color type: {other:?}"
            )));
        }
    };

    SandboxRgbaFrame::new(width, height, rgba)
        .map_err(|e| EngineError::BadRequest(format!("invalid decoded surface frame: {e:#}")))
}

fn load_surface_capture(
    repo_root: &Path,
    rel_opt: Option<&str>,
    fallback_path: Option<&Path>,
    surface_name: &str,
) -> Result<SurfaceCapture, EngineError> {
    if let Some(rel) = rel_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = read_confined_repo_file_nofollow(repo_root, rel, MAX_FEEL_FRAME_FILE_BYTES)?;
        let frame = decode_png_to_sandbox_rgba(&bytes)?;
        return Ok(SurfaceCapture::Captured(frame));
    }
    if let Some(path) = fallback_path
        && path.exists()
    {
        let bytes = read_file_nofollow_bounded(path, MAX_FEEL_FRAME_FILE_BYTES)?;
        let frame = decode_png_to_sandbox_rgba(&bytes)?;
        return Ok(SurfaceCapture::Captured(frame));
    }
    Ok(SurfaceCapture::unavailable(format!(
        "no captured PNG frame provided for {surface_name}"
    )))
}

pub(super) async fn handle_sandbox_board(
    State(state): State<CanvasServerState>,
    Json(req): Json<SandboxBoardRequest>,
) -> ApiResult<Json<SandboxBoardResponse>> {
    let (repo_root, canvas_dir) = workspace_roots(&state).await;

    let format = req.format.unwrap_or(BoardImageFormat::Png);
    let padding = req.padding.unwrap_or(16);
    if padding > MAX_BOARD_PADDING {
        return Err(EngineError::BadRequest(format!(
            "board padding {padding} exceeds maximum {MAX_BOARD_PADDING}"
        ))
        .into_api_error());
    }

    // Validate output_path BEFORE doing any work (and WITHOUT creating boards/ directory!).
    let validated_output: Option<(PathBuf, String)> = if let Some(ref raw_out) = req.output_path {
        if format != BoardImageFormat::Png {
            return Err(
                EngineError::BadRequest("board output_path requires format 'png'".into())
                    .into_api_error(),
            );
        }
        Some(
            resolve_confined_board_output_path(&canvas_dir, raw_out)
                .map_err(EngineError::into_api_error)?,
        )
    } else {
        None
    };

    // Optional node captured frame lookup for MainApp.
    let node_frame_path: Option<PathBuf> = if let Some(ref node_id) = req.main_app_node_id {
        validate_node_id(node_id)
            .map_err(|e| EngineError::BadRequest(format!("{e:#}")).into_api_error())?;
        let ws = state.workspace().lock().await;
        let node = ws.get_node(node_id).ok_or_else(|| {
            EngineError::NotFound(format!("node '{node_id}' not found")).into_api_error()
        })?;
        if ws.captured_frame_meta(node_id).is_some() && node.frame_png_path.is_file() {
            Some(node.frame_png_path.clone())
        } else {
            None
        }
    } else {
        None
    };

    let res = tokio::task::spawn_blocking(move || -> Result<SandboxBoardResponse, EngineError> {
        let main_app = load_surface_capture(
            &repo_root,
            req.main_app_rel.as_deref(),
            node_frame_path.as_deref(),
            "main_app",
        )?;
        let dynamic_island = load_surface_capture(
            &repo_root,
            req.dynamic_island_rel.as_deref(),
            None,
            "dynamic_island",
        )?;
        let lock_screen_live_activity = load_surface_capture(
            &repo_root,
            req.lock_screen_live_activity_rel.as_deref(),
            None,
            "lock_screen_live_activity",
        )?;
        let home_widget = load_surface_capture(
            &repo_root,
            req.home_widget_rel.as_deref(),
            None,
            "home_widget",
        )?;

        let frame_set = SurfaceFrameSet::all_unavailable("surface not supplied")
            .with_main_app(main_app)
            .with_dynamic_island(dynamic_island)
            .with_lock_screen_live_activity(lock_screen_live_activity)
            .with_home_widget(home_widget);

        let options = BoardComposeOptions {
            padding,
            background_rgba: req.background_rgba.unwrap_or([0, 0, 0, 0]),
            format,
        };

        let board = compose_multi_surface_board(&frame_set, options)
            .map_err(|e| EngineError::BadRequest(format!("board composition failed: {e:#}")))?;

        let captured_count = board.captured_count();
        let no_overlaps = board.verify_no_overlaps();
        let composite = match &board.composite {
            SurfaceCapture::Captured(frame) => BoardCompositeSummary::Captured {
                width: frame.width,
                height: frame.height,
                sha256_hex: frame.sha256_hex(),
            },
            SurfaceCapture::Unavailable { reason } => BoardCompositeSummary::Unavailable {
                reason: reason.clone(),
            },
        };

        // Only create `.xcloom/canvas/boards/` AFTER composition succeeds with real encoded bytes.
        let mut output_rel_path = None;
        if let (Some((target_path, rel_display)), Some(bytes)) =
            (validated_output, board.encoded_bytes.as_deref())
        {
            let boards_root = canvas_dir.join("boards");
            let parent = target_path
                .parent()
                .ok_or_else(|| EngineError::Internal("board output missing parent".into()))?;
            fs::create_dir_all(parent).map_err(|e| {
                EngineError::Internal(format!(
                    "creating boards directory '{}': {e}",
                    parent.display()
                ))
            })?;
            let canon_boards = fs::canonicalize(&boards_root)
                .map_err(|e| EngineError::Internal(format!("canonicalizing boards dir: {e}")))?;
            let canon_parent = fs::canonicalize(parent)
                .map_err(|e| EngineError::Internal(format!("canonicalizing board parent: {e}")))?;
            if !canon_parent.starts_with(&canon_boards) {
                return Err(EngineError::Forbidden(
                    "board output_path escaped '.xcloom/canvas/boards/' confinement".into(),
                ));
            }
            let tmp_name = format!(
                ".xcloom-board-tmp-{}-{}.png",
                std::process::id(),
                STAGE_NONCE.fetch_add(1, Ordering::Relaxed)
            );
            let tmp_path = canon_parent.join(tmp_name);
            let write_res = (|| -> std::io::Result<()> {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)?;
                f.write_all(bytes)?;
                xcloom_core::fs_safe::sync_to_disk(&f)?;
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(EngineError::Internal(format!("writing board PNG: {e}")));
            }
            if let Err(e) = fs::rename(&tmp_path, &target_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(EngineError::Internal(format!(
                    "committing board PNG '{}': {e}",
                    target_path.display()
                )));
            }
            output_rel_path = Some(rel_display);
        }

        let png_base64 = if format == BoardImageFormat::Png {
            board
                .encoded_bytes
                .as_deref()
                .filter(|b| b.len() <= 8 * 1024 * 1024)
                .map(|b| BASE64_STANDARD.encode(b))
        } else {
            None
        };

        let _ = SurfaceKind::ALL;
        Ok(SandboxBoardResponse {
            ok: true,
            captured_count,
            format: board.format,
            no_overlaps,
            slots: board.slots,
            composite,
            png_base64,
            output_rel_path,
        })
    })
    .await
    .map_err(|e| EngineError::Internal(format!("sandbox board task failed: {e}")).into_api_error())?
    .map_err(EngineError::into_api_error)?;

    Ok(Json(res))
}
