//! Per-node media, motion burst, frame provenance, version checkpoints, and golden seed containers.

use super::git_fs::{
    collect_text_snapshot, ensure_dir_not_symlink, ensure_not_symlink,
    ensure_optional_dir_confined, export_unified_diff, is_regular_file,
    resolve_confined_worktree_path, validate_node_id,
};
use super::{
    BranchAxis, CanvasWorkspace, CapturedFrameMeta, FrameNode, MotionFrameMeta, NodePreviewState,
    NodeVersionEntry, FRAME_META_FILE, MACOS_PREVIEW_HOST_KIND,
};
use crate::motion_video::{
    build_node_motion_video_meta, read_regular_file_nofollow_bounded, remove_regular_file_nofollow,
    validate_mp4_bytes, write_file_atomically_nofollow, NodeMotionVideo, MAX_MOTION_VIDEO_BYTES,
    MOTION_VIDEO_FILENAME,
};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sim::png_diff::decode_png_rgba;

impl CanvasWorkspace {
    /// Return `.xcloom/canvas/nodes/<validated_node_id>/motion.mp4`, refusing any symlink component.
    pub fn node_motion_video_path(&self, node_id: &str) -> Result<PathBuf> {
        let dir = self.node_dir_confined(node_id)?;
        let path = dir.join(MOTION_VIDEO_FILENAME);
        ensure_not_symlink(&path)?;
        Ok(path)
    }

    /// Validate MP4 bytes (`ftyp` + `moov`, `<= 16 MiB`), store atomically at
    /// `.xcloom/canvas/nodes/<id>/motion.mp4`, update `FrameNode::motion_video`, and save the graph.
    pub fn attach_motion_video_bytes(
        &mut self,
        node_id: &str,
        bytes: &[u8],
        source: &str,
    ) -> Result<NodeMotionVideo> {
        validate_node_id(node_id)?;
        let parsed = validate_mp4_bytes(bytes).map_err(anyhow::Error::new)?;
        let node_dir = self.node_dir_confined(node_id)?;
        self.locked(|ws| {
            let _ = ws.require_node(node_id)?;
            write_file_atomically_nofollow(&node_dir, MOTION_VIDEO_FILENAME, bytes)
                .map_err(anyhow::Error::new)?;
            let meta = build_node_motion_video_meta(node_id, bytes.len() as u64, parsed, source);
            if let Some(node) = ws.get_node_mut(node_id) {
                node.motion_video = Some(meta.clone());
            }
            ws.save()?;
            Ok(meta)
        })
    }

    /// Read a regular, non-symlink MP4 file (`O_NOFOLLOW | O_NONBLOCK`, `<= 16 MiB`), validate its
    /// ISO BMFF boxes, and attach it to `node_id`.
    pub fn attach_motion_video_file(
        &mut self,
        node_id: &str,
        video_path: &Path,
    ) -> Result<NodeMotionVideo> {
        let bytes = read_regular_file_nofollow_bounded(video_path, MAX_MOTION_VIDEO_BYTES)
            .map_err(anyhow::Error::new)?;
        self.attach_motion_video_bytes(node_id, &bytes, "attached_file")
    }

    /// Remove `.xcloom/canvas/nodes/<id>/motion.mp4` (refusing symlinks) and clear
    /// `FrameNode::motion_video` in the persisted graph. Returns `true` if a clip was removed.
    pub fn remove_motion_video(&mut self, node_id: &str) -> Result<bool> {
        validate_node_id(node_id)?;
        let path = self.node_motion_video_path(node_id)?;
        self.locked(|ws| {
            let had_meta = ws.require_node(node_id)?.motion_video.is_some();
            let removed_file = remove_regular_file_nofollow(&path).map_err(anyhow::Error::new)?;
            if let Some(node) = ws.get_node_mut(node_id) {
                node.motion_video = None;
            }
            ws.save()?;
            Ok(had_meta || removed_file)
        })
    }

    /// Provenance of the node's stored frame, if a real preview host ever captured one.
    pub fn captured_frame_meta(&self, node_id: &str) -> Option<CapturedFrameMeta> {
        let node = self.get_node(node_id)?;
        let meta_path = self.node_artifact_dir(node_id).ok()?.join(FRAME_META_FILE);
        if !is_regular_file(&meta_path) || !is_regular_file(&node.frame_png_path) {
            return None;
        }
        serde_json::from_slice(&fs::read(meta_path).ok()?).ok()
    }

    /// Store a PNG captured from a real preview host as the node's frame (plus provenance sidecar).
    pub fn store_captured_frame(
        &self,
        node_id: &str,
        png: &[u8],
        source: &str,
        host_kind: &str,
    ) -> Result<CapturedFrameMeta> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?;
        let img = decode_png_rgba(png).context("captured frame is not a valid PNG")?;
        let node_dir = self.node_artifact_dir(node_id)?;
        ensure_dir_not_symlink(&node_dir)?;
        let meta_path = node_dir.join(FRAME_META_FILE);
        ensure_not_symlink(&node.frame_png_path)?;
        ensure_not_symlink(&meta_path)?;
        let meta = CapturedFrameMeta {
            captured_at: Utc::now().to_rfc3339(),
            width_px: img.width,
            height_px: img.height,
            source: source.to_string(),
            host_kind: host_kind.to_string(),
        };
        fs::write(&node.frame_png_path, png)?;
        fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?)?;
        Ok(meta)
    }

    /// Truthful preview state for `node_id` (live host attached? real frame captured?).
    pub fn node_preview_state(&self, node_id: &str) -> Option<NodePreviewState> {
        let node = self.get_node(node_id)?;
        let live = node.control_port.is_some_and(|p| p > 0);
        let frame = self.captured_frame_meta(node_id);
        let note = match (live, &frame) {
            (true, _) => {
                "Live macOS host preview (SwiftUI in NSHostingView) — not an iOS Simulator"
                    .to_string()
            }
            (false, Some(f)) => format!(
                "No live host. Showing the last frame captured at {} from a macOS host preview — not an iOS Simulator",
                f.captured_at
            ),
            (false, None) => {
                "No live preview: boot a macOS host preview to render this node".to_string()
            }
        };
        Some(NodePreviewState {
            live,
            host_kind: live.then(|| MACOS_PREVIEW_HOST_KIND.to_string()),
            frame,
            note,
        })
    }

    /// Preview state of every node keyed by node id.
    pub fn all_preview_states(&self) -> BTreeMap<String, NodePreviewState> {
        self.graph
            .nodes
            .iter()
            .filter_map(|n| self.node_preview_state(&n.id).map(|p| (n.id.clone(), p)))
            .collect()
    }

    /// Snapshot an autosave version checkpoint (`v<patch_gen>`) under `.xcloom/canvas/nodes/<id>/versions/`.
    pub fn save_node_version_checkpoint(
        &self,
        node_id: &str,
        compile_ms: Option<f64>,
    ) -> Result<NodeVersionEntry> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?;
        let ver = node.patch_gen.max(1);
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        ensure_dir_not_symlink(&node_dir)?;
        let versions_dir = node_dir.join("versions");
        ensure_dir_not_symlink(&versions_dir)?;

        let patch_path = versions_dir.join(format!("v{ver}.patch"));
        let frame_png_path = versions_dir.join(format!("frame_v{ver}.png"));
        let snapshot_path = versions_dir.join(format!("v{ver}_files.json"));
        let meta_path = versions_dir.join(format!("v{ver}.json"));
        ensure_not_symlink(&patch_path)?;
        ensure_not_symlink(&frame_png_path)?;
        ensure_not_symlink(&snapshot_path)?;
        ensure_not_symlink(&meta_path)?;

        let diff_txt = export_unified_diff(&self.repo_root, &node.worktree_dir)?;
        fs::write(&patch_path, diff_txt)?;

        // Only frames captured from a real preview host are versioned; otherwise the
        // checkpoint has no frame (never a synthesized placeholder).
        if self.captured_frame_meta(node_id).is_some() {
            clone_or_copy_entry(&node.frame_png_path, &frame_png_path)?;
        } else if frame_png_path.is_file() {
            fs::remove_file(&frame_png_path)?;
        }

        let files_map = collect_text_snapshot(&node.worktree_dir)?;
        fs::write(&snapshot_path, serde_json::to_vec(&files_map)?)?;

        let entry = NodeVersionEntry {
            version: ver,
            label: format!("v{ver} · {}", node.label),
            timestamp: Utc::now().to_rfc3339(),
            compile_ms: compile_ms.or(node.telemetry.last_patch_ms),
            diff_stat: node.diff_stat.clone(),
            patch_path,
            frame_png_path,
        };
        fs::write(&meta_path, serde_json::to_vec_pretty(&entry)?)?;
        Ok(entry)
    }

    /// List all autosaved version checkpoints (`v1`, `v2`, ...) for `node_id` in ascending order.
    pub fn list_node_versions(&self, node_id: &str) -> Result<Vec<NodeVersionEntry>> {
        validate_node_id(node_id)?;
        let _ = self.require_node(node_id)?;
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        ensure_optional_dir_confined(&node_dir, &self.repo_root)?;
        let versions_dir = node_dir.join("versions");
        ensure_optional_dir_confined(&versions_dir, &self.repo_root)?;
        if !versions_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for dir_ent in fs::read_dir(&versions_dir)? {
            let p = dir_ent?.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.starts_with('v')
                && fname.ends_with(".json")
                && !fname.ends_with("_files.json")
                && let Ok(bytes) = fs::read(&p)
                && let Ok(mut ver_entry) = serde_json::from_slice::<NodeVersionEntry>(&bytes)
            {
                let ver = ver_entry.version;
                ver_entry.patch_path = versions_dir.join(format!("v{ver}.patch"));
                ver_entry.frame_png_path = versions_dir.join(format!("frame_v{ver}.png"));
                entries.push(ver_entry);
            }
        }
        entries.sort_by_key(|e| e.version);
        Ok(entries)
    }

    /// Restore `node_id` (or fork a new child when `fork_instead == true`) back to checkpoint `version`
    /// without deleting later checkpoints in `versions/`.
    pub fn restore_node_version(
        &mut self,
        node_id: &str,
        version: u64,
        fork_instead: bool,
    ) -> Result<FrameNode> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let node_dir = ws.confined_child_dir(&ws.nodes_dir, node_id)?;
            ensure_optional_dir_confined(&node_dir, &ws.repo_root)?;
            let versions_dir = node_dir.join("versions");
            ensure_optional_dir_confined(&versions_dir, &ws.repo_root)?;

            let meta_path = versions_dir.join(format!("v{version}.json"));
            let snapshot_path = versions_dir.join(format!("v{version}_files.json"));
            let expected_frame_png = versions_dir.join(format!("frame_v{version}.png"));
            ensure_not_symlink(&meta_path)?;
            ensure_not_symlink(&snapshot_path)?;
            ensure_not_symlink(&expected_frame_png)?;
            if !meta_path.is_file() || !snapshot_path.is_file() {
                bail!("checkpoint v{version} not found for node '{node_id}'");
            }
            let _ver_entry: NodeVersionEntry = serde_json::from_slice(&fs::read(&meta_path)?)?;
            let saved_files: BTreeMap<String, String> =
                serde_json::from_slice(&fs::read(&snapshot_path)?)?;

            let target_id = if fork_instead {
                let forked = ws.fork_node(
                    node_id,
                    Some(&format!("Restored v{version}")),
                    BranchAxis::Variant,
                    None,
                    None,
                )?;
                forked.id
            } else {
                node_id.to_string()
            };

            let target_wt = ws.require_node(&target_id)?.worktree_dir.clone();

            // Remove files added after `version` and restore exact text contents from `saved_files`.
            let current_files = collect_text_snapshot(&target_wt)?;
            for rel in current_files.keys() {
                if !saved_files.contains_key(rel)
                    && let Ok(obsolete) = resolve_confined_worktree_path(&target_wt, rel, false)
                {
                    let _ = fs::remove_file(obsolete);
                }
            }
            for (rel, content) in &saved_files {
                let dst = resolve_confined_worktree_path(&target_wt, rel, true)?;
                fs::write(dst, content)?;
            }

            let _ = ws.refresh_node_diff_stat(&target_id)?;
            if let Some(n_mut) = ws.get_node_mut(&target_id) {
                n_mut.patch_gen = version;
                n_mut.last_diagnostics.clear();
                if n_mut.control_port.is_none() {
                    n_mut.status = "ready".to_string();
                }
            }
            // Checkpoint frames only exist when a real host captured them for that version.
            if expected_frame_png.is_file()
                && let Ok(png) = fs::read(&expected_frame_png)
            {
                let _ = ws.store_captured_frame(
                    &target_id,
                    &png,
                    "version_checkpoint",
                    MACOS_PREVIEW_HOST_KIND,
                );
            }
            ws.save()?;
            ws.get_node(&target_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("node '{target_id}' missing after restore"))
        })
    }

    /// Save `node_id`'s app container as the workspace-wide Golden Seed container
    /// (`.xcloom/canvas/golden_seed/container/`) so future forks inherit logged-in / seeded state.
    pub fn save_seed_container(&self, node_id: &str) -> Result<PathBuf> {
        validate_node_id(node_id)?;
        let _ = self.require_node(node_id)?;
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        ensure_dir_not_symlink(&node_dir)?;
        let src_cont = node_dir.join("container");
        ensure_dir_not_symlink(&src_cont)?;

        let seed_root = self.canvas_dir.join("golden_seed");
        ensure_dir_not_symlink(&seed_root)?;
        let seed_cont = seed_root.join("container");
        ensure_optional_dir_confined(&seed_cont, &self.repo_root)?;
        clone_or_copy_entry(&src_cont, &seed_cont)?;
        let seed_meta = seed_root.join("seed_meta.json");
        ensure_not_symlink(&seed_meta)?;
        fs::write(
            seed_meta,
            serde_json::to_vec_pretty(&serde_json::json!({
                "source_node_id": node_id,
                "saved_at": Utc::now().to_rfc3339(),
            }))?,
        )?;
        Ok(seed_cont)
    }

    /// Apply the workspace Golden Seed container onto `node_id`'s container directory via CoW clone.
    pub fn apply_seed_container(&mut self, node_id: &str) -> Result<PathBuf> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let seed_root = ws.canvas_dir.join("golden_seed");
            ensure_optional_dir_confined(&seed_root, &ws.repo_root)?;
            let seed_cont = seed_root.join("container");
            ensure_optional_dir_confined(&seed_cont, &ws.repo_root)?;
            if !seed_cont.is_dir() {
                bail!("no golden seed container has been saved yet");
            }
            let _ = ws.require_node(node_id)?;
            let node_dir = ws.confined_child_dir(&ws.nodes_dir, node_id)?;
            ensure_dir_not_symlink(&node_dir)?;
            let dst_cont = node_dir.join("container");
            ensure_optional_dir_confined(&dst_cont, &ws.repo_root)?;
            clone_or_copy_entry(&seed_cont, &dst_cont)?;
            if let Some(n_mut) = ws.get_node_mut(node_id) {
                n_mut.container_dir = Some(dst_cont.clone());
            }
            ws.save()?;
            Ok(dst_cont)
        })
    }

    /// Persist a captured burst of `(MotionFrameMeta, png_bytes)` under `nodes/<id>/motion/`.
    pub fn save_node_motion_burst(
        &mut self,
        node_id: &str,
        frames: &[(MotionFrameMeta, Vec<u8>)],
    ) -> Result<Vec<MotionFrameMeta>> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let _ = ws.require_node(node_id)?;
            let node_dir = ws.confined_child_dir(&ws.nodes_dir, node_id)?;
            ensure_dir_not_symlink(&node_dir)?;
            let motion_dir = node_dir.join("motion");
            ensure_dir_not_symlink(&motion_dir)?;

            // Clean stale burst PNGs before writing the new sequence
            if let Ok(entries) = fs::read_dir(&motion_dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if fs::symlink_metadata(&p)
                        .map(|m| !m.file_type().is_symlink() && m.is_file())
                        .unwrap_or(false)
                    {
                        let _ = fs::remove_file(p);
                    }
                }
            }

            let mut metas = Vec::with_capacity(frames.len());
            for (meta, png_bytes) in frames {
                if !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                    bail!(
                        "motion frame {} is not a PNG captured from a preview host",
                        meta.index
                    );
                }
                let png_path = motion_dir.join(format!("frame_{}.png", meta.index));
                ensure_not_symlink(&png_path)?;
                fs::write(&png_path, png_bytes)?;
                metas.push(meta.clone());
            }

            let manifest_path = motion_dir.join("motion.json");
            ensure_not_symlink(&manifest_path)?;
            fs::write(&manifest_path, serde_json::to_vec_pretty(&metas)?)?;
            // Capture intervals measure HTTP polling, not render pacing: they never feed hitch telemetry.
            Ok(metas)
        })
    }

    /// Capture `frame_count` frames (2..=24) by polling `GET /frame` on the node's live preview
    /// host (`port_override` or the node's registered `control_port`). The recorded
    /// `capture_interval_ms` is the wall-clock time between successive HTTP captures — it is a
    /// polling interval, not a render frame interval. Fails when no live host is reachable.
    pub fn capture_motion_burst_from_host(
        &mut self,
        node_id: &str,
        frame_count: usize,
        port_override: Option<u16>,
    ) -> Result<Vec<MotionFrameMeta>> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?.clone();
        let Some(port) = port_override.or(node.control_port).filter(|&p| p > 0) else {
            #[cfg(feature = "studio-ui")]
            let hint = "boot one from Canvas Studio or pass a host control port";
            #[cfg(not(feature = "studio-ui"))]
            let hint = "boot a macOS preview host or pass a host control port";
            bail!("motion capture unavailable: node '{node_id}' has no live preview host ({hint})");
        };
        let n = frame_count.clamp(2, 24);
        let t0 = std::time::Instant::now();
        let mut prev_ms = 0.0f64;
        let mut burst = Vec::with_capacity(n);
        for idx in 0..n {
            let png = crate::host_pool::loopback_http_get(port, "/frame")
                .filter(|b| b.starts_with(b"\x89PNG\r\n\x1a\n"))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "motion capture failed: preview host on 127.0.0.1:{port} returned no PNG for frame {idx}"
                    )
                })?;
            let now_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let interval = if idx == 0 { 0.0 } else { now_ms - prev_ms };
            prev_ms = now_ms;
            burst.push((
                MotionFrameMeta {
                    index: idx,
                    elapsed_ms: (now_ms * 10.0).round() / 10.0,
                    capture_interval_ms: (interval * 10.0).round() / 10.0,
                },
                png,
            ));
        }
        self.save_node_motion_burst(node_id, &burst)
    }

    /// List recorded `MotionFrameMeta` entries under `nodes/<id>/motion/motion.json`.
    pub fn list_node_motion_frames(&self, node_id: &str) -> Result<Vec<MotionFrameMeta>> {
        validate_node_id(node_id)?;
        let _ = self.require_node(node_id)?;
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        ensure_optional_dir_confined(&node_dir, &self.repo_root)?;
        let motion_dir = node_dir.join("motion");
        ensure_optional_dir_confined(&motion_dir, &self.repo_root)?;
        let manifest_path = motion_dir.join("motion.json");
        ensure_not_symlink(&manifest_path)?;
        if !manifest_path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read(&manifest_path)?;
        let frames: Vec<MotionFrameMeta> = serde_json::from_slice(&raw)?;
        Ok(frames)
    }

    /// Read a single recorded burst frame PNG (`nodes/<id>/motion/frame_<idx>.png`).
    pub fn read_node_motion_png(&self, node_id: &str, idx: usize) -> Result<Vec<u8>> {
        validate_node_id(node_id)?;
        let _ = self.require_node(node_id)?;
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        ensure_optional_dir_confined(&node_dir, &self.repo_root)?;
        let motion_dir = node_dir.join("motion");
        ensure_optional_dir_confined(&motion_dir, &self.repo_root)?;
        let png_path = motion_dir.join(format!("frame_{idx}.png"));
        ensure_not_symlink(&png_path)?;
        if !png_path.is_file() {
            bail!("motion frame {idx} not found for node '{node_id}'");
        }
        Ok(fs::read(&png_path)?)
    }
}
