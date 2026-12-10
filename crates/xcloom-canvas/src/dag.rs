mod git_fs;
mod types;

pub use git_fs::{discover_app_screens, resolve_confined_worktree_path, validate_node_id};
pub use types::*;

use crate::direct_bridge::{
    canvas_direct_cas_dir, canvas_node_direct_work_dir, parse_canvas_build_platform,
    CanvasNodeDirectBuildOutcome, CanvasNodeDirectBuildRequest, PreparedDirectNodeBuild,
};
use crate::feel_gate::{format_feel_gate_rejection, NodeFeelEvaluateResponse};
use crate::hot_reload::{
    detect_stored_property_layout_change, HotPatchCompileRequest, HotPatchCompileResult,
};
use crate::layout_audit::{audit_node_layout, LayoutAuditReport};
use crate::modifiers::{
    parse_swiftui_modifiers, rewrite_swiftui_modifier, ModifierRewriteRequest, SwiftUiModifier,
};
use crate::motion_video::{
    build_node_motion_video_meta, read_regular_file_nofollow_bounded, remove_regular_file_nofollow,
    validate_mp4_bytes, write_file_atomically_nofollow, NodeMotionVideo, MAX_MOTION_VIDEO_BYTES,
    MOTION_VIDEO_FILENAME,
};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use git_fs::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sim::png_diff::{compare_png_bytes, decode_png_rgba};

const MAX_EDITABLE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Persistent manager for `<repo_root>/.xcloom/canvas/` (`canvas_graph.json`, `nodes/<id>/`, `worktrees/<id>/`).
///
/// Every mutation runs as a read-modify-write under an exclusive cross-process advisory lock on
/// `canvas_graph.lock`: the on-disk graph is reloaded and three-way merged (last synchronized
/// state vs. this view vs. disk) before writing through a unique temporary file, so concurrent
/// CLI, MCP, and `canvas serve` processes never drop each other's nodes.
#[derive(Debug)]
pub struct CanvasWorkspace {
    repo_root: PathBuf,
    canvas_dir: PathBuf,
    graph_path: PathBuf,
    nodes_dir: PathBuf,
    worktrees_dir: PathBuf,
    lock_path: PathBuf,
    lock_file: Option<xcloom_core::fs_safe::LockedFile>,
    lock_depth: usize,
    /// Graph state last synchronized with disk (the merge base for this view's edits).
    base_graph: CanvasGraph,
    /// `(mtime, len)` of `canvas_graph.json` as of the last read or write by this view.
    disk_stamp: Option<(std::time::SystemTime, u64)>,
    pub graph: CanvasGraph,
}

/// File name of the per-node record describing the state a node's lineage forked from.
const FORK_BASE_FILE: &str = "fork_base.json";
/// File name of the sidecar describing where a node's `frame.png` came from.
const FRAME_META_FILE: &str = "frame.json";

/// Fork point of a node lineage, used to compute the node's real changes when promoting.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ForkBase {
    /// Git repository: detached base commit plus the dirty/untracked files that were overlaid
    /// from the root working tree at fork time (`None` = deleted in the overlay).
    Git {
        commit: String,
        overlay: BTreeMap<String, Option<String>>,
    },
    /// Plain directory: SHA-256 of every file present in the fork at creation time.
    Snapshot { files: BTreeMap<String, String> },
}

/// Provenance of a node's stored `frame.png` (only frames captured from a real preview host).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedFrameMeta {
    pub captured_at: String,
    pub width_px: u32,
    pub height_px: u32,
    /// `"live_host"` (fetched from a running host) or `"host_snapshot"` (saved on host stop).
    pub source: String,
    /// Host that rendered the frame (e.g. `"macos_nshostingview"`).
    pub host_kind: String,
}

/// Truthful preview state of a node: whether a live host is attached and whether a real frame exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePreviewState {
    pub live: bool,
    pub host_kind: Option<String>,
    pub frame: Option<CapturedFrameMeta>,
    pub note: String,
}

/// Host kind reported for preview processes spawned by `POST /nodes/:id/host/boot`.
pub const MACOS_PREVIEW_HOST_KIND: &str = "macos_nshostingview";

/// Lightweight probe describing what kind of project the canvas repository contains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectProbe {
    pub swift_file_count: usize,
    pub has_xcodeproj: bool,
    pub has_package_swift: bool,
    pub has_xcodegen: bool,
    pub is_git_repo: bool,
}

/// Error returned when a layout audit has no real view-tree evidence to inspect.
#[derive(Debug, Clone)]
pub struct NoLayoutEvidence {
    pub node_id: String,
    pub reason: String,
}

impl std::fmt::Display for NoLayoutEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no layout evidence for node '{}': {}",
            self.node_id, self.reason
        )
    }
}

impl std::error::Error for NoLayoutEvidence {}

/// Open `lock_path` and take an exclusive advisory lock (blocking).
fn open_and_lock(lock_path: &Path) -> Result<xcloom_core::fs_safe::LockedFile> {
    ensure_not_symlink(lock_path)?;
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    xcloom_core::fs_safe::LockedFile::lock_exclusive(f)
        .with_context(|| format!("locking {}", lock_path.display()))
}

fn file_stamp(path: &Path) -> Option<(std::time::SystemTime, u64)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn nodes_equal(a: &FrameNode, b: &FrameNode) -> bool {
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}

/// Three-way merge of canvas graphs at node granularity: nodes this view added or modified
/// (relative to `base`) win, nodes deleted on either side stay deleted, everything else
/// follows `theirs` (the current on-disk graph).
fn merge_canvas_graphs(
    base: &CanvasGraph,
    ours: &CanvasGraph,
    theirs: &CanvasGraph,
) -> CanvasGraph {
    let base_by_id: HashMap<&str, &FrameNode> =
        base.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let ours_by_id: HashMap<&str, &FrameNode> =
        ours.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let theirs_ids: BTreeSet<&str> = theirs.nodes.iter().map(|n| n.id.as_str()).collect();

    let mut nodes = Vec::with_capacity(theirs.nodes.len() + ours.nodes.len());
    for t in &theirs.nodes {
        let in_base = base_by_id.get(t.id.as_str());
        match (ours_by_id.get(t.id.as_str()), in_base) {
            (None, Some(_)) => {} // deleted by this view
            (Some(o), Some(b)) if !nodes_equal(o, b) => nodes.push((*o).clone()),
            (Some(o), None) => nodes.push((*o).clone()),
            _ => nodes.push(t.clone()),
        }
    }
    for o in &ours.nodes {
        if !theirs_ids.contains(o.id.as_str()) && !base_by_id.contains_key(o.id.as_str()) {
            nodes.push(o.clone()); // added by this view
        }
    }

    let root_id = theirs.root_node_id.clone();
    let ids: BTreeSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
    for n in &mut nodes {
        if n.id != root_id && n.parent_id.as_ref().is_some_and(|p| !ids.contains(p)) {
            n.parent_id = Some(root_id.clone());
        }
    }
    let selected = if ours.active_selected_id != base.active_selected_id {
        ours.active_selected_id.clone()
    } else {
        theirs.active_selected_id.clone()
    };
    CanvasGraph {
        version: theirs.version,
        repo_root: ours.repo_root.clone(),
        root_node_id: root_id.clone(),
        nodes,
        active_selected_id: selected.filter(|s| ids.contains(s)).or(Some(root_id)),
    }
}

impl CanvasWorkspace {
    pub fn init_or_load(repo_root: impl AsRef<Path>, label: Option<&str>) -> Result<Self> {
        let raw_root = repo_root.as_ref();
        if !raw_root.exists() {
            bail!("repository root does not exist: {}", raw_root.display());
        }
        let canon_root = fs::canonicalize(raw_root)
            .with_context(|| format!("canonicalizing {}", raw_root.display()))?;
        let dot_xcloom = canon_root.join(".xcloom");
        let canvas_dir = dot_xcloom.join("canvas");
        let nodes_dir = canvas_dir.join("nodes");
        let worktrees_dir = canvas_dir.join("worktrees");
        let graph_path = canvas_dir.join("canvas_graph.json");
        let lock_path = canvas_dir.join("canvas_graph.lock");

        ensure_dir_not_symlink(&dot_xcloom)?;
        ensure_dir_not_symlink(&canvas_dir)?;
        ensure_dir_not_symlink(&nodes_dir)?;
        ensure_dir_not_symlink(&worktrees_dir)?;
        ensure_not_symlink(&graph_path)?;

        // Creation and first load happen under the cross-process lock so two processes never
        // both mint a fresh root graph.
        let lock = open_and_lock(&lock_path)?;
        let graph = if graph_path.is_file() {
            read_and_sanitize_graph(&graph_path, &canon_root, &nodes_dir, &worktrees_dir)?
        } else {
            let root_id = "root".to_string();
            let root_node_dir = nodes_dir.join(&root_id);
            let root_container_dir = root_node_dir.join("container");
            fs::create_dir_all(&root_container_dir)?;
            let default_label = label
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| {
                    canon_root
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Main")
                        .to_string()
                });
            let root_node = FrameNode {
                id: root_id.clone(),
                parent_id: None,
                axis: BranchAxis::Root,
                label: default_label,
                env: NodeEnvProfile::default(),
                pos: (80.0, 80.0),
                worktree_dir: canon_root.clone(),
                container_dir: Some(root_container_dir),
                replay_actions: Vec::new(),
                frame_png_path: root_node_dir.join("frame.png"),
                tree_json_path: Some(root_node_dir.join("tree.json")),
                control_port: None,
                pid: None,
                patch_gen: 0,
                // No host has measured anything yet: telemetry stays empty.
                telemetry: NodeTelemetryHud::default(),
                diff_stat: DiffStat::clean(),
                status: "ready".to_string(),
                created_at: Utc::now().to_rfc3339(),
                pin_comments: Vec::new(),
                agent_status: None,
                prompt: None,
                last_diagnostics: Vec::new(),
                motion_video: None,
                simulator_udid: None,
                surfaces: None,
                feel: None,
                last_build: None,
            };
            let graph = CanvasGraph {
                version: 1,
                repo_root: canon_root.clone(),
                root_node_id: root_id.clone(),
                nodes: vec![root_node],
                active_selected_id: Some(root_id),
            };
            write_graph_atomically(&canvas_dir, &graph_path, &graph)?;
            graph
        };
        let disk_stamp = file_stamp(&graph_path);
        drop(lock);

        let mut ws = Self {
            repo_root: canon_root,
            canvas_dir,
            graph_path,
            nodes_dir,
            worktrees_dir,
            lock_path,
            lock_file: None,
            lock_depth: 0,
            base_graph: graph.clone(),
            disk_stamp,
            graph,
        };
        if let Some(new_label) = label.filter(|s| !s.trim().is_empty()) {
            let root_id = ws.graph.root_node_id.clone();
            let trimmed = new_label.trim().to_string();
            if ws.get_node(&root_id).is_some_and(|r| r.label != trimmed) {
                ws.locked(|ws| {
                    if let Some(root_node) = ws.get_node_mut(&root_id) {
                        root_node.label = trimmed;
                    }
                    ws.save()
                })?;
            }
        }
        Ok(ws)
    }

    /// Run `f` while holding the cross-process graph lock (re-entrant within this view).
    /// The first acquisition merges any on-disk changes made by other processes into this view.
    pub fn locked<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.acquire_graph_lock()?;
        let res = f(self);
        self.release_graph_lock();
        res
    }

    fn acquire_graph_lock(&mut self) -> Result<()> {
        if self.lock_depth == 0 {
            ensure_dir_not_symlink(&self.repo_root.join(".xcloom"))?;
            ensure_dir_not_symlink(&self.canvas_dir)?;
            self.lock_file = Some(open_and_lock(&self.lock_path)?);
            self.lock_depth = 1;
            if let Err(e) = self.merge_from_disk_locked() {
                self.release_graph_lock();
                return Err(e);
            }
        } else {
            self.lock_depth += 1;
        }
        Ok(())
    }

    fn release_graph_lock(&mut self) {
        if self.lock_depth == 0 {
            return;
        }
        self.lock_depth -= 1;
        if self.lock_depth == 0 {
            let _ = self.lock_file.take();
        }
    }

    /// Merge the on-disk graph into this view (caller holds the lock). Returns `true` when the
    /// disk held changes this view had not seen.
    fn merge_from_disk_locked(&mut self) -> Result<bool> {
        let stamp = file_stamp(&self.graph_path);
        if stamp.is_some() && stamp == self.disk_stamp {
            return Ok(false);
        }
        if !self.graph_path.is_file() {
            return Ok(false);
        }
        let theirs = read_and_sanitize_graph(
            &self.graph_path,
            &self.repo_root,
            &self.nodes_dir,
            &self.worktrees_dir,
        )?;
        let before = serde_json::to_value(&self.graph).ok();
        let merged = merge_canvas_graphs(&self.base_graph, &self.graph, &theirs);
        let changed = serde_json::to_value(&merged).ok() != before;
        self.graph = merged;
        self.base_graph = theirs;
        self.disk_stamp = stamp;
        Ok(changed)
    }

    /// Pick up graph changes written by other processes (CLI, MCP, another `serve`).
    /// Returns `true` when this view changed as a result.
    pub fn reload_from_disk(&mut self) -> Result<bool> {
        if self.lock_depth > 0 {
            return self.merge_from_disk_locked();
        }
        if file_stamp(&self.graph_path) == self.disk_stamp {
            return Ok(false);
        }
        self.acquire_lock_without_merge()?;
        let res = self.merge_from_disk_locked();
        self.release_graph_lock();
        res
    }

    fn acquire_lock_without_merge(&mut self) -> Result<()> {
        self.lock_file = Some(open_and_lock(&self.lock_path)?);
        self.lock_depth = 1;
        Ok(())
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn canvas_dir(&self) -> &Path {
        &self.canvas_dir
    }

    pub fn graph(&self) -> &CanvasGraph {
        &self.graph
    }

    pub fn graph_mut(&mut self) -> &mut CanvasGraph {
        &mut self.graph
    }

    pub fn get_node(&self, node_id: &str) -> Option<&FrameNode> {
        self.graph.nodes.iter().find(|n| n.id == node_id)
    }

    pub fn get_node_mut(&mut self, node_id: &str) -> Option<&mut FrameNode> {
        self.graph.nodes.iter_mut().find(|n| n.id == node_id)
    }

    /// Persist this view: under the cross-process lock, merge with the on-disk graph and write
    /// the result through a unique temporary file + atomic rename.
    pub fn save(&mut self) -> Result<()> {
        self.acquire_graph_lock()?;
        let res = (|| {
            ensure_not_symlink(&self.graph_path)?;
            write_graph_atomically(&self.canvas_dir, &self.graph_path, &self.graph)?;
            self.base_graph = self.graph.clone();
            self.disk_stamp = file_stamp(&self.graph_path);
            Ok(())
        })();
        self.release_graph_lock();
        res
    }

    /// Lightweight probe of the repository contents (used for empty-state guidance).
    pub fn project_probe(&self) -> ProjectProbe {
        let mut swift = Vec::new();
        let _ = collect_swift_files_confined(&self.repo_root, &self.repo_root, &mut swift);
        let mut probe = ProjectProbe {
            swift_file_count: swift.len(),
            is_git_repo: is_git_repo(&self.repo_root),
            has_package_swift: self.repo_root.join("Package.swift").is_file(),
            has_xcodegen: self.repo_root.join("project.yml").is_file(),
            has_xcodeproj: false,
        };
        if let Ok(entries) = fs::read_dir(&self.repo_root) {
            probe.has_xcodeproj = entries.flatten().any(|e| {
                let name = e.file_name();
                let n = name.to_string_lossy();
                n.ends_with(".xcodeproj") || n.ends_with(".xcworkspace")
            });
        }
        probe
    }

    fn node_artifact_dir(&self, node_id: &str) -> Result<PathBuf> {
        self.confined_child_dir(&self.nodes_dir, node_id)
    }

    /// Return `.xcloom/canvas/nodes/<validated_node_id>`, rejecting symlinks on `nodes/` or `<id>/`.
    pub fn node_dir_confined(&self, node_id: &str) -> Result<PathBuf> {
        ensure_dir_not_symlink(&self.canvas_dir)?;
        ensure_dir_not_symlink(&self.nodes_dir)?;
        let dir = self.node_artifact_dir(node_id)?;
        ensure_not_symlink(&dir)?;
        Ok(dir)
    }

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
        self.acquire_graph_lock()?;
        let res = (|| {
            if self.get_node(node_id).is_none() {
                bail!("node '{node_id}' not found");
            }
            write_file_atomically_nofollow(&node_dir, MOTION_VIDEO_FILENAME, bytes)
                .map_err(anyhow::Error::new)?;
            let meta = build_node_motion_video_meta(node_id, bytes.len() as u64, parsed, source);
            if let Some(node) = self.get_node_mut(node_id) {
                node.motion_video = Some(meta.clone());
            }
            self.save()?;
            Ok(meta)
        })();
        self.release_graph_lock();
        res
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
        self.acquire_graph_lock()?;
        let res = (|| {
            let had_meta = self
                .get_node(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?
                .motion_video
                .is_some();
            let removed_file = remove_regular_file_nofollow(&path).map_err(anyhow::Error::new)?;
            if let Some(node) = self.get_node_mut(node_id) {
                node.motion_video = None;
            }
            self.save()?;
            Ok(had_meta || removed_file)
        })();
        self.release_graph_lock();
        res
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
        let node = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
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
            (true, _) => "Live macOS host preview (SwiftUI in NSHostingView) — not an iOS Simulator".to_string(),
            (false, Some(f)) => format!(
                "No live host. Showing the last frame captured at {} from a macOS host preview — not an iOS Simulator",
                f.captured_at
            ),
            (false, None) => "No live preview: boot a macOS host preview to render this node".to_string(),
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

    fn fork_base_path(&self, node_id: &str) -> Result<PathBuf> {
        Ok(self.node_artifact_dir(node_id)?.join(FORK_BASE_FILE))
    }

    /// Recorded fork point of `node_id`'s lineage (absent for root and legacy nodes).
    pub fn read_fork_base(&self, node_id: &str) -> Result<Option<ForkBase>> {
        let p = self.fork_base_path(node_id)?;
        ensure_not_symlink(&p)?;
        if !p.is_file() {
            return Ok(None);
        }
        Ok(Some(
            serde_json::from_slice(&fs::read(&p)?)
                .with_context(|| format!("parsing {}", p.display()))?,
        ))
    }

    /// Rescan root diff stats and ensure root artifacts exist (used by `POST /api/canvas/init`).
    pub fn rescan_root(&mut self, label: Option<&str>) -> Result<FrameNode> {
        self.locked(|ws| {
            let root_id = ws.graph.root_node_id.clone();
            validate_node_id(&root_id)?;
            if let Some(l) = label.filter(|s| !s.trim().is_empty())
                && let Some(root) = ws.get_node_mut(&root_id)
            {
                root.label = l.trim().to_string();
            }
            let _ = ws.refresh_node_diff_stat(&root_id)?;
            let root = ws
                .get_node(&root_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing root node '{root_id}'"))?;
            ws.save()?;
            Ok(root)
        })
    }

    /// Fork `parent_id` into an isolated worktree + cloned container/replay actions.
    ///
    /// Inside a committed git repository this is `git worktree add --detach` at the parent's
    /// `HEAD` plus an overlay of the parent's uncommitted files; elsewhere it is an APFS
    /// `clonefile(2)` / recursive copy. The whole operation runs under the graph lock so
    /// concurrent forks are serialized and never leave orphan worktrees.
    pub fn fork_node(
        &mut self,
        parent_id: &str,
        label: Option<&str>,
        axis: BranchAxis,
        env_override: Option<NodeEnvProfile>,
        position_override: Option<(f64, f64)>,
    ) -> Result<FrameNode> {
        self.locked(|ws| {
            let new_id = ws.mint_node_id();
            let res = ws.fork_node_locked(
                &new_id,
                parent_id,
                label,
                axis,
                env_override,
                position_override,
            );
            if res.is_err() {
                ws.cleanup_failed_fork(&new_id);
            }
            res
        })
    }

    fn cleanup_failed_fork(&mut self, new_id: &str) {
        self.graph.nodes.retain(|n| n.id != new_id);
        if let Ok(wt) = self.confined_child_dir(&self.worktrees_dir, new_id) {
            remove_worktree_dir(&self.repo_root, &wt);
        }
        if let Ok(nd) = self.confined_child_dir(&self.nodes_dir, new_id) {
            let _ = fs::remove_dir_all(nd);
        }
    }

    fn fork_node_locked(
        &mut self,
        new_id: &str,
        parent_id: &str,
        label: Option<&str>,
        axis: BranchAxis,
        env_override: Option<NodeEnvProfile>,
        position_override: Option<(f64, f64)>,
    ) -> Result<FrameNode> {
        validate_node_id(parent_id)?;
        let parent = self
            .get_node(parent_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("parent node '{parent_id}' not found"))?;

        let new_id = new_id.to_string();
        let node_dir = self.confined_child_dir(&self.nodes_dir, &new_id)?;
        let dst_worktree = self.confined_child_dir(&self.worktrees_dir, &new_id)?;
        fs::create_dir_all(&node_dir)?;

        // 1. Create the isolated worktree and record the lineage fork base used by promote.
        let created =
            create_isolated_cow_worktree(&self.repo_root, &parent.worktree_dir, &dst_worktree)?;
        let fork_base = if parent.id == self.graph.root_node_id {
            Some(created)
        } else {
            self.read_fork_base(&parent.id)?
        };
        if let Some(ref base) = fork_base {
            let p = node_dir.join(FORK_BASE_FILE);
            ensure_not_symlink(&p)?;
            fs::write(p, serde_json::to_vec(base)?)?;
        }

        // 2. Clone parent container directory if non-empty, else inherit Golden Seed container if saved!
        let dst_container = node_dir.join("container");
        let golden_seed_dir = self.canvas_dir.join("golden_seed").join("container");
        let parent_has_entries = parent
            .container_dir
            .as_ref()
            .and_then(|p| fs::read_dir(p).ok())
            .is_some_and(|mut it| it.next().is_some());
        if parent_has_entries {
            if let Some(ref src_cont) = parent.container_dir {
                clone_or_copy_entry(src_cont, &dst_container)?;
            }
        } else if golden_seed_dir.is_dir() {
            clone_or_copy_entry(&golden_seed_dir, &dst_container)?;
        } else if let Some(ref src_cont) = parent.container_dir {
            if src_cont.exists() {
                clone_or_copy_entry(src_cont, &dst_container)?;
            } else {
                fs::create_dir_all(&dst_container)?;
            }
        } else {
            fs::create_dir_all(&dst_container)?;
        }

        let effective_axis = if axis == BranchAxis::Root {
            BranchAxis::Variant
        } else {
            axis
        };
        let sibling_count = self
            .graph
            .nodes
            .iter()
            .filter(|n| n.parent_id.as_deref() == Some(parent_id))
            .count();

        let col_step = if parent.env.width_pt >= 620 {
            840.0
        } else {
            440.0
        };
        let flow_step = if parent.env.width_pt >= 620 {
            820.0
        } else {
            380.0
        };
        let default_pos = match effective_axis {
            BranchAxis::Flow => (
                parent.pos.0 + (sibling_count as f64) * flow_step,
                parent.pos.1 + 560.0,
            ),
            _ => (
                parent.pos.0 + col_step,
                parent.pos.1 + (sibling_count as f64) * 540.0,
            ),
        };
        let pos = position_override.unwrap_or(default_pos);
        let env = env_override.unwrap_or_else(|| parent.env.clone());

        let node_label = label
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| format!("{} #{}", parent.label, sibling_count + 1));

        let frame_png_path = node_dir.join("frame.png");
        let tree_json_path = node_dir.join("tree.json");

        let new_node = FrameNode {
            id: new_id.clone(),
            parent_id: Some(parent.id.clone()),
            axis: effective_axis,
            label: node_label,
            env,
            pos,
            worktree_dir: dst_worktree,
            container_dir: Some(dst_container),
            replay_actions: parent.replay_actions.clone(),
            frame_png_path: frame_png_path.clone(),
            tree_json_path: Some(tree_json_path.clone()),
            control_port: None,
            pid: None,
            patch_gen: parent.patch_gen,
            // A fresh fork has no live host: it inherits no frame, view tree, or telemetry.
            telemetry: NodeTelemetryHud::default(),
            diff_stat: parent.diff_stat.clone(),
            status: "ready".to_string(),
            created_at: Utc::now().to_rfc3339(),
            pin_comments: Vec::new(),
            agent_status: None,
            prompt: None,
            last_diagnostics: Vec::new(),
            motion_video: None,
            simulator_udid: parent.simulator_udid.clone(),
            surfaces: None,
            feel: None,
            last_build: None,
        };

        self.graph.nodes.push(new_node.clone());
        self.graph.active_selected_id = Some(new_id);
        self.save()?;
        Ok(new_node)
    }

    /// Spawn 4 orthogonal `FanOut` child nodes (`Dark Mode`, `Compact 375x667`, `Accessibility 200%`, `RTL ar`).
    pub fn fanout_node(&mut self, parent_id: &str) -> Result<Vec<FrameNode>> {
        self.fanout_node_with_options(parent_id, false, false)
    }

    /// Spawn `FanOut` child nodes (`Dark Mode`, `Compact 375x667`, `Accessibility 200%`, `RTL ar`,
    /// plus optional 5th `"Pseudo 2x Text"` truncation-audit preset when `include_pseudo_2x` is `true`).
    pub fn fanout_node_with_pseudo(
        &mut self,
        parent_id: &str,
        include_pseudo_2x: bool,
    ) -> Result<Vec<FrameNode>> {
        self.fanout_node_with_options(parent_id, include_pseudo_2x, false)
    }

    /// Spawn `FanOut` child nodes (`Dark Mode`, `Compact 375x667`, `Accessibility 200%`, `RTL ar`),
    /// optionally appending `"Pseudo 2x Text"` (`include_pseudo_2x`) and the linked `iPhone Duo`
    /// Cover (`466×678`) + Unfolded (`951×669`) pair (`include_duo`).
    pub fn fanout_node_with_options(
        &mut self,
        parent_id: &str,
        include_pseudo_2x: bool,
        include_duo: bool,
    ) -> Result<Vec<FrameNode>> {
        self.locked(|ws| ws.fanout_node_locked(parent_id, include_pseudo_2x, include_duo))
    }

    fn fanout_node_locked(
        &mut self,
        parent_id: &str,
        include_pseudo_2x: bool,
        include_duo: bool,
    ) -> Result<Vec<FrameNode>> {
        let parent = self
            .get_node(parent_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("parent node '{parent_id}' not found"))?;

        let mut specs: Vec<(&str, NodeEnvProfile)> = vec![
            (
                "Dark Mode",
                NodeEnvProfile {
                    appearance: "dark".to_string(),
                    ..parent.env.clone()
                },
            ),
            (
                "Compact 375x667",
                NodeEnvProfile {
                    width_pt: 375,
                    height_pt: 667,
                    ..parent.env.clone()
                },
            ),
            (
                "Accessibility 200%",
                NodeEnvProfile {
                    dynamic_type: "xxxl".to_string(),
                    ..parent.env.clone()
                },
            ),
            (
                "RTL ar",
                NodeEnvProfile {
                    locale: "ar".to_string(),
                    ..parent.env.clone()
                },
            ),
        ];
        if include_pseudo_2x {
            specs.push(("Pseudo 2x Text", parent.env.pseudo_2x_preset()));
        }
        if include_duo {
            specs.push((
                "iPhone Duo · Cover (466×678)",
                parent.env.iphone_duo_folded_preset(),
            ));
            specs.push((
                "iPhone Duo · Unfolded (951×669)",
                parent.env.iphone_duo_unfolded_preset(),
            ));
        }

        let col_offset = if parent.env.width_pt >= 620 {
            840.0
        } else {
            460.0
        };
        let base_x = parent.pos.0 + col_offset;
        let mut cur_y = (parent.pos.1 - 810.0).max(40.0);
        let mut out = Vec::with_capacity(specs.len());
        for (name, env) in specs {
            let row_advance = if env.width_pt >= 620 { 640.0 } else { 540.0 };
            let pos = (base_x, cur_y);
            let child = self.fork_node(
                parent_id,
                Some(&format!("{} · {name}", parent.label)),
                BranchAxis::FanOut,
                Some(env),
                Some(pos),
            )?;
            out.push(child);
            cur_y += row_advance;
        }
        Ok(out)
    }

    /// Spawn a linked `iPhone Duo` continuity `FanOut` pair under `parent_id`:
    /// 1. `iPhone Duo · Cover (466×678)` (`"primary"`, `"folded"`)
    /// 2. `iPhone Duo · Unfolded (951×669)` (`"primary-1"`, `"unfolded"`, `horizontalSizeClass = .regular`)
    ///
    /// Cleanly spaced so `951pt` unfolded nodes never collide with neighbors.
    pub fn spawn_duo_continuity_pair(&mut self, parent_id: &str) -> Result<Vec<FrameNode>> {
        self.locked(|ws| ws.spawn_duo_continuity_pair_locked(parent_id))
    }

    fn spawn_duo_continuity_pair_locked(&mut self, parent_id: &str) -> Result<Vec<FrameNode>> {
        validate_node_id(parent_id)?;
        let parent = self
            .get_node(parent_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("parent node '{parent_id}' not found"))?;

        let col_offset = if parent.env.width_pt >= 620 {
            1040.0
        } else {
            500.0
        };
        let base_x = parent.pos.0 + col_offset;
        let max_existing_sibling_bottom = self
            .graph
            .nodes
            .iter()
            .filter(|n| n.parent_id.as_deref() == Some(parent_id))
            .map(|n| {
                let r = n.card_rect();
                r.y + r.height + 150.0
            })
            .fold(0.0f64, f64::max);
        let start_y = if max_existing_sibling_bottom > 0.0 {
            max_existing_sibling_bottom
        } else {
            parent.pos.1.max(40.0)
        };

        let prefix = if parent.label.contains("iPhone Duo") {
            String::new()
        } else {
            format!("{} · ", parent.label)
        };
        let cover_label = format!("{prefix}iPhone Duo · Cover (466×678)");
        let unfolded_label = format!("{prefix}iPhone Duo · Unfolded (951×669)");

        let cover = self.fork_node(
            parent_id,
            Some(&cover_label),
            BranchAxis::FanOut,
            Some(parent.env.iphone_duo_folded_preset()),
            Some((base_x, start_y)),
        )?;
        let unfolded = self.fork_node(
            parent_id,
            Some(&unfolded_label),
            BranchAxis::FanOut,
            Some(parent.env.iphone_duo_unfolded_preset()),
            Some((base_x, start_y + 740.0)),
        )?;
        Ok(vec![cover, unfolded])
    }

    /// Live-toggle a node's `iPhone Duo` fold posture (`466×678` Cover <-> `951×669` Unfolded) and persist graph.
    pub fn toggle_node_duo_fold(&mut self, node_id: &str) -> Result<FrameNode> {
        self.locked(|ws| ws.toggle_node_duo_fold_locked(node_id))
    }

    fn toggle_node_duo_fold_locked(&mut self, node_id: &str) -> Result<FrameNode> {
        validate_node_id(node_id)?;
        let node = self
            .get_node_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;

        let next_env = node.env.toggled_duo_posture();
        if next_env.duo_posture.as_deref() == Some("unfolded")
            && node.label.contains("Cover (466×678)")
        {
            node.label = node.label.replace("Cover (466×678)", "Unfolded (951×669)");
        } else if next_env.duo_posture.as_deref() == Some("folded")
            && node.label.contains("Unfolded (951×669)")
        {
            node.label = node.label.replace("Unfolded (951×669)", "Cover (466×678)");
        }
        node.env = next_env;
        let snapshot = node.clone();
        self.save()?;
        Ok(snapshot)
    }

    /// Automatically compute tidy horizontal/vertical DAG coordinates (`Variant`/`FanOut` -> right, `Flow` -> downward),
    /// expanding column and row spacing whenever `width_pt >= 620` (such as `iPhone Duo` `951×669pt` unfolded nodes)
    /// so wide bezels never collide with neighbors.
    pub fn auto_layout_tree(&mut self) -> Result<()> {
        self.locked(|ws| ws.auto_layout_tree_locked())
    }

    fn auto_layout_tree_locked(&mut self) -> Result<()> {
        let root_id = self.graph.root_node_id.clone();
        let mut children_by_parent: HashMap<String, Vec<(String, BranchAxis)>> = HashMap::new();
        let mut dims_by_id: HashMap<String, (u32, u32)> =
            HashMap::with_capacity(self.graph.nodes.len());
        for n in &self.graph.nodes {
            dims_by_id.insert(n.id.clone(), (n.env.width_pt, n.env.height_pt));
            if let Some(ref pid) = n.parent_id {
                children_by_parent
                    .entry(pid.clone())
                    .or_default()
                    .push((n.id.clone(), n.axis));
            }
        }

        let mut positions: HashMap<String, (f64, f64)> = HashMap::new();
        fn layout_subtree(
            node_id: &str,
            x: f64,
            y_cursor: &mut f64,
            children_map: &HashMap<String, Vec<(String, BranchAxis)>>,
            dims_map: &HashMap<String, (u32, u32)>,
            positions: &mut HashMap<String, (f64, f64)>,
        ) {
            let my_y = *y_cursor;
            positions.insert(node_id.to_string(), (x, my_y));
            let (my_w, my_h) = dims_map.get(node_id).copied().unwrap_or((393, 852));

            let Some(kids) = children_map.get(node_id) else {
                return;
            };
            let right_kids: Vec<&str> = kids
                .iter()
                .filter(|(_, ax)| *ax != BranchAxis::Flow)
                .map(|(id, _)| id.as_str())
                .collect();
            let flow_kids: Vec<&str> = kids
                .iter()
                .filter(|(_, ax)| *ax == BranchAxis::Flow)
                .map(|(id, _)| id.as_str())
                .collect();

            let col_step = if my_w >= 620 { 1040.0 } else { 440.0 };
            let mut branch_y = my_y;
            let mut prev_kid_dims = (393u32, 852u32);
            for (i, kid_id) in right_kids.iter().enumerate() {
                let kid_dims = dims_map.get(*kid_id).copied().unwrap_or((393, 852));
                if i > 0 {
                    let row_step = if prev_kid_dims.1 >= 880 && prev_kid_dims.0 >= 600 {
                        840.0
                    } else if prev_kid_dims.0 >= 620 || kid_dims.0 >= 620 {
                        740.0
                    } else {
                        540.0
                    };
                    branch_y += row_step;
                }
                layout_subtree(
                    kid_id,
                    x + col_step,
                    &mut branch_y,
                    children_map,
                    dims_map,
                    positions,
                );
                prev_kid_dims = kid_dims;
            }

            let flow_row_offset = if my_h >= 880 && my_w >= 600 {
                840.0
            } else if my_w >= 620 {
                740.0
            } else {
                560.0
            };
            let mut flow_y = my_y + flow_row_offset;
            let mut flow_x_cursor = x;
            for kid_id in flow_kids.iter() {
                let kid_dims = dims_map.get(*kid_id).copied().unwrap_or((393, 852));
                let mut fy = flow_y;
                layout_subtree(
                    kid_id,
                    flow_x_cursor,
                    &mut fy,
                    children_map,
                    dims_map,
                    positions,
                );
                if fy > flow_y {
                    flow_y = fy;
                }
                flow_x_cursor += if kid_dims.0 >= 620 { 1040.0 } else { 390.0 };
            }

            *y_cursor = branch_y.max(if flow_kids.is_empty() { my_y } else { flow_y });
        }

        let mut cursor_y = 80.0;
        layout_subtree(
            &root_id,
            80.0,
            &mut cursor_y,
            &children_by_parent,
            &dims_by_id,
            &mut positions,
        );

        for node in &mut self.graph.nodes {
            if let Some(&p) = positions.get(&node.id) {
                node.pos = p;
            }
        }
        self.save()
    }

    /// Discover `#Preview`, `PreviewProvider`, `TabView`/`NavigationStack` screens, deep-link URLs,
    /// and `*Screen.swift` / `*View.swift` views across `repo_root`.
    pub fn discover_app_screens(&self) -> Result<Vec<DiscoveredAppScreen>> {
        discover_app_screens(&self.repo_root)
    }

    /// Discovered screens that `populate_screen_gallery` would still create nodes (worktrees) for.
    pub fn screens_pending_population(&self) -> Result<Vec<DiscoveredAppScreen>> {
        let existing_labels: BTreeSet<&str> =
            self.graph.nodes.iter().map(|n| n.label.as_str()).collect();
        Ok(self
            .discover_app_screens()?
            .into_iter()
            .filter(|s| !existing_labels.contains(s.name.as_str()))
            .collect())
    }

    /// Populate an automatic App Screen Overview gallery grid from discovered Swift screens/previews,
    /// creating at most [`POPULATE_SCREEN_LIMIT`] nodes (each node is a full worktree).
    /// Idempotent: skips screens whose label already exists on the canvas graph.
    pub fn populate_screen_gallery(&mut self) -> Result<Vec<FrameNode>> {
        Ok(self
            .populate_screen_gallery_limited(POPULATE_SCREEN_LIMIT)?
            .0)
    }

    /// Like [`Self::populate_screen_gallery`] with an explicit cap (clamped to
    /// `1..=POPULATE_SCREEN_LIMIT`). Returns `(created, skipped_over_limit)`.
    pub fn populate_screen_gallery_limited(
        &mut self,
        limit: usize,
    ) -> Result<(Vec<FrameNode>, usize)> {
        self.locked(|ws| ws.populate_screen_gallery_locked(limit.clamp(1, POPULATE_SCREEN_LIMIT)))
    }

    fn populate_screen_gallery_locked(&mut self, limit: usize) -> Result<(Vec<FrameNode>, usize)> {
        let screens = self.screens_pending_population()?;
        let root_id = self.graph.root_node_id.clone();
        let skipped = screens.len().saturating_sub(limit);

        let mut created = Vec::new();
        for (idx, screen) in screens.into_iter().take(limit).enumerate() {
            let col = idx % 4;
            let row = idx / 4;
            let pos = (80.0 + (col as f64) * 420.0, 680.0 + (row as f64) * 540.0);
            let mut env = self
                .get_node(&root_id)
                .map(|r| r.env.clone())
                .unwrap_or_default();
            if screen.deep_link_url.is_some() {
                env.deep_link_url = screen.deep_link_url.clone();
            }
            let node = self.fork_node(
                &root_id,
                Some(&screen.name),
                BranchAxis::Variant,
                Some(env),
                Some(pos),
            )?;
            created.push(node);
        }
        Ok((created, skipped))
    }

    /// 2a. Attach a normalized `(x_norm, y_norm)` spatial review pin comment onto `node_id`.
    pub fn add_pin_comment(
        &mut self,
        node_id: &str,
        x_norm: f64,
        y_norm: f64,
        element_id: Option<String>,
        author: Option<&str>,
        text: &str,
    ) -> Result<NodePinComment> {
        self.locked(|ws| {
            ws.add_pin_comment_locked(node_id, x_norm, y_norm, element_id, author, text)
        })
    }

    fn add_pin_comment_locked(
        &mut self,
        node_id: &str,
        x_norm: f64,
        y_norm: f64,
        element_id: Option<String>,
        author: Option<&str>,
        text: &str,
    ) -> Result<NodePinComment> {
        validate_node_id(node_id)?;
        let clean_text = text.trim();
        if clean_text.is_empty() {
            bail!("pin comment text must not be empty");
        }
        let node = self
            .get_node_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        let pin = NodePinComment {
            id: format!("pin-{}", node.pin_comments.len() + 1),
            x_norm: x_norm.clamp(0.0, 1.0),
            y_norm: y_norm.clamp(0.0, 1.0),
            element_id: element_id.filter(|s| !s.trim().is_empty()),
            author: author
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Designer")
                .to_string(),
            text: clean_text.to_string(),
            resolved: false,
            created_at: Utc::now().to_rfc3339(),
        };
        node.pin_comments.push(pin.clone());
        self.save()?;
        Ok(pin)
    }

    /// Mark an existing spatial pin comment on `node_id` as resolved or unresolved.
    pub fn set_pin_comment_resolved(
        &mut self,
        node_id: &str,
        comment_id: &str,
        resolved: bool,
    ) -> Result<NodePinComment> {
        self.locked(|ws| ws.set_pin_comment_resolved_locked(node_id, comment_id, resolved))
    }

    fn set_pin_comment_resolved_locked(
        &mut self,
        node_id: &str,
        comment_id: &str,
        resolved: bool,
    ) -> Result<NodePinComment> {
        validate_node_id(node_id)?;
        let node = self
            .get_node_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        let pin = node
            .pin_comments
            .iter_mut()
            .find(|p| p.id == comment_id)
            .ok_or_else(|| anyhow::anyhow!("pin comment '{comment_id}' not found"))?;
        pin.resolved = resolved;
        let out = pin.clone();
        self.save()?;
        Ok(out)
    }

    /// 2b. CoW-fork `1..=count` parallel `Variant` nodes seeded with `prompt` (plus any unresolved
    /// spatial pin comments from `parent_id`), optionally invoking a non-interactive `agent_cmd`
    /// template (`{worktree}`, `{prompt}`, `{node_id}` safely POSIX-quoted + passed via `XCLOOM_*` env vars).
    ///
    /// Agents run in parallel *outside* the graph lock. Without an agent command the variants are
    /// created with `agent_status = "needs_agent"` (prompt saved on the node, nothing executed).
    /// Final statuses: `"edited"` (agent exited 0 and changed files), `"no_changes"` (exited 0,
    /// worktree untouched), or `"failed"` (non-zero exit / spawn error, stderr in `last_diagnostics`).
    pub fn spawn_prompt_variants(
        &mut self,
        parent_id: &str,
        prompt: &str,
        count: usize,
        agent_cmd: Option<&str>,
    ) -> Result<Vec<FrameNode>> {
        let (mut nodes, runs) =
            self.prepare_prompt_variants(parent_id, prompt, count, agent_cmd)?;
        if runs.is_empty() {
            return Ok(nodes);
        }
        for run in &runs {
            self.mark_variant_running(&run.node_id)?;
        }
        let outcomes: Vec<VariantRunOutcome> = std::thread::scope(|scope| {
            let handles: Vec<_> = runs.iter().map(|r| scope.spawn(move || r.run())).collect();
            handles
                .into_iter()
                .zip(&runs)
                .map(|(h, r)| {
                    h.join().unwrap_or_else(|_| VariantRunOutcome {
                        node_id: r.node_id.clone(),
                        exit_ok: false,
                        changed: false,
                        detail: "agent runner thread panicked".to_string(),
                    })
                })
                .collect()
        });
        for outcome in outcomes {
            let updated = self.finish_prompt_variant(&outcome)?;
            if let Some(slot) = nodes.iter_mut().find(|n| n.id == updated.id) {
                *slot = updated;
            }
        }
        Ok(nodes)
    }

    /// Mark a prepared variant as `"running"` (its agent command is executing).
    pub fn mark_variant_running(&mut self, node_id: &str) -> Result<FrameNode> {
        self.locked(|ws| {
            let node = ws
                .get_node_mut(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            node.agent_status = Some("running".to_string());
            let out = node.clone();
            ws.save()?;
            Ok(out)
        })
    }

    /// Record the outcome of a [`PreparedVariantRun::run`] on its node.
    pub fn finish_prompt_variant(&mut self, outcome: &VariantRunOutcome) -> Result<FrameNode> {
        self.locked(|ws| {
            let _ = ws.refresh_node_diff_stat(&outcome.node_id)?;
            let status = if !outcome.exit_ok {
                "failed"
            } else if outcome.changed {
                "edited"
            } else {
                "no_changes"
            };
            let node = ws
                .get_node_mut(&outcome.node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{}' not found", outcome.node_id))?;
            node.agent_status = Some(status.to_string());
            if status == "failed" {
                node.last_diagnostics = vec![CompilerDiagnostic {
                    severity: "error".to_string(),
                    file: None,
                    line: None,
                    column: None,
                    message: format!("variant agent command failed: {}", outcome.detail),
                    snippet: None,
                }];
            }
            if status == "edited" {
                node.patch_gen += 1;
            }
            let out = node.clone();
            ws.save()?;
            if status == "edited" {
                let _ = ws.save_node_version_checkpoint(&outcome.node_id, None);
            }
            Ok(out)
        })
    }

    /// Fork the variant nodes (under the graph lock) and return the agent runs to execute
    /// afterwards *without* holding any lock.
    pub fn prepare_prompt_variants(
        &mut self,
        parent_id: &str,
        prompt: &str,
        count: usize,
        agent_cmd: Option<&str>,
    ) -> Result<(Vec<FrameNode>, Vec<PreparedVariantRun>)> {
        self.locked(|ws| ws.prepare_prompt_variants_locked(parent_id, prompt, count, agent_cmd))
    }

    fn prepare_prompt_variants_locked(
        &mut self,
        parent_id: &str,
        prompt: &str,
        count: usize,
        agent_cmd: Option<&str>,
    ) -> Result<(Vec<FrameNode>, Vec<PreparedVariantRun>)> {
        validate_node_id(parent_id)?;
        let clean_prompt = prompt.trim();
        if clean_prompt.is_empty() {
            bail!("variant prompt must not be empty");
        }
        let n_variants = count.clamp(1, 12);
        let parent = self
            .get_node(parent_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("parent node '{parent_id}' not found"))?;

        let mut pin_context = String::new();
        for p in parent.pin_comments.iter().filter(|p| !p.resolved) {
            let elem = p.element_id.as_deref().unwrap_or("viewport");
            pin_context.push_str(&format!(
                "\n[Pin {} at ({:.2}, {:.2}) {}: {}]",
                p.id, p.x_norm, p.y_norm, elem, p.text
            ));
        }
        let audit_context = self
            .audit_node(parent_id)
            .map(|rep| rep.to_critique_prompt_block())
            .unwrap_or_default();
        let reuse_context =
            format!("\n[Open-Source & Native API Reuse: {OPEN_SOURCE_REUSE_PROMPT_DIRECTIVE}]");
        let effective_prompt = format!("{clean_prompt}{pin_context}{audit_context}{reuse_context}");

        let cmd_tpl = agent_cmd.map(str::trim).filter(|s| !s.is_empty());
        let mut spawned = Vec::with_capacity(n_variants);
        let mut runs = Vec::new();
        for idx in 0..n_variants {
            let lbl = if n_variants == 1 {
                format!("{} · AI Variant", parent.label)
            } else {
                format!("{} · AI Variant {}", parent.label, idx + 1)
            };
            let child = self.fork_node(parent_id, Some(&lbl), BranchAxis::Variant, None, None)?;
            let child_id = child.id.clone();
            let n_mut = self
                .get_node_mut(&child_id)
                .ok_or_else(|| anyhow::anyhow!("node '{child_id}' vanished after fork"))?;
            n_mut.prompt = Some(effective_prompt.clone());
            n_mut.agent_status = Some(
                if cmd_tpl.is_some() {
                    "queued"
                } else {
                    "needs_agent"
                }
                .to_string(),
            );
            let snapshot = n_mut.clone();

            if let Some(tpl) = cmd_tpl {
                let wt_str = child.worktree_dir.to_string_lossy().into_owned();
                let rendered_cmd = tpl
                    .replace("{worktree}", &posix_single_quote(&wt_str))
                    .replace("{prompt}", &posix_single_quote(&effective_prompt))
                    .replace("{node_id}", &posix_single_quote(&child_id));
                runs.push(PreparedVariantRun {
                    node_id: child_id.clone(),
                    worktree_dir: child.worktree_dir.clone(),
                    prompt: effective_prompt.clone(),
                    rendered_cmd,
                    variant_index: idx + 1,
                    before: content_fingerprint(&child.worktree_dir),
                });
            }
            spawned.push(snapshot);
        }
        self.save()?;
        Ok((spawned, runs))
    }

    /// 3a. Compute unified code diff between two nodes' worktrees (`node_a_id` -> `node_b_id`).
    pub fn node_unified_diff(&self, node_a_id: &str, node_b_id: &str) -> Result<String> {
        validate_node_id(node_a_id)?;
        validate_node_id(node_b_id)?;
        let a = self
            .get_node(node_a_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_a_id}' not found"))?;
        let b = self
            .get_node(node_b_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_b_id}' not found"))?;
        export_unified_diff_between_dirs(&a.worktree_dir, &b.worktree_dir)
    }

    /// 3b. Compare any two nodes (`node_a_id` baseline vs `node_b_id` candidate), generating a
    /// magenta changed-pixel overlay PNG (`xcloom_sim::png_diff::compare_png_bytes`) + `changed_ratio`
    /// + bounding box + unified code diff!
    pub fn compare_nodes(&self, node_a_id: &str, node_b_id: &str) -> Result<NodeComparisonReport> {
        validate_node_id(node_a_id)?;
        validate_node_id(node_b_id)?;
        let node_a = self
            .get_node(node_a_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_a_id}' not found"))?;
        let node_b = self
            .get_node(node_b_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_b_id}' not found"))?;

        let unified_diff =
            export_unified_diff_between_dirs(&node_a.worktree_dir, &node_b.worktree_dir)?;
        let diff_stat = compute_tree_diff_stat(&node_a.worktree_dir, &node_b.worktree_dir)?;

        let mut report = NodeComparisonReport {
            node_a_id: node_a_id.to_string(),
            node_b_id: node_b_id.to_string(),
            visual_diff: None,
            changed_ratio: None,
            changed_bbox: None,
            diff_heatmap_png: Vec::new(),
            diff_heatmap_path: None,
            visual_unavailable_reason: None,
            unified_diff,
            diff_stat,
        };

        let missing: Vec<&str> = [node_a_id, node_b_id]
            .into_iter()
            .filter(|id| self.captured_frame_meta(id).is_none())
            .collect();
        if !missing.is_empty() {
            report.visual_unavailable_reason = Some(format!(
                "no frame captured from a live preview host for node(s) {}; visual diff skipped",
                missing.join(", ")
            ));
            return Ok(report);
        }
        let png_a = fs::read(&node_a.frame_png_path)?;
        let png_b = fs::read(&node_b.frame_png_path)?;
        let (img_a, img_b) = (decode_png_rgba(&png_a)?, decode_png_rgba(&png_b)?);
        if (img_a.width, img_a.height) != (img_b.width, img_b.height) {
            report.visual_unavailable_reason = Some(format!(
                "captured frames differ in size ({}x{} px vs {}x{} px); pixel diff would require stretching, skipped",
                img_a.width, img_a.height, img_b.width, img_b.height
            ));
            return Ok(report);
        }

        let (visual_diff, diff_png_opt) = compare_png_bytes(&png_a, &png_b, 2, 0.0, true)?;
        let diff_heatmap_png = diff_png_opt.unwrap_or_default();
        let cmp_dir = self.canvas_dir.join("comparisons");
        fs::create_dir_all(&cmp_dir)?;
        let diff_heatmap_path = cmp_dir.join(format!("diff_{node_a_id}_vs_{node_b_id}.png"));
        fs::write(&diff_heatmap_path, &diff_heatmap_png)?;

        report.changed_ratio = Some((visual_diff.mismatch_pct / 100.0).clamp(0.0, 1.0));
        report.changed_bbox = visual_diff.changed_bbox;
        report.visual_diff = Some(visual_diff);
        report.diff_heatmap_png = diff_heatmap_png;
        report.diff_heatmap_path = Some(diff_heatmap_path);
        Ok(report)
    }

    /// 4a. Snapshot an autosave version checkpoint (`v<patch_gen>`) under `.xcloom/canvas/nodes/<id>/versions/`.
    pub fn save_node_version_checkpoint(
        &self,
        node_id: &str,
        compile_ms: Option<f64>,
    ) -> Result<NodeVersionEntry> {
        validate_node_id(node_id)?;
        let node = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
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

    /// 4b. List all autosaved version checkpoints (`v1`, `v2`, ...) for `node_id` in ascending order.
    pub fn list_node_versions(&self, node_id: &str) -> Result<Vec<NodeVersionEntry>> {
        validate_node_id(node_id)?;
        if self.get_node(node_id).is_none() {
            bail!("node '{node_id}' not found");
        }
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

    /// 4c. Restore `node_id` (or fork a new child when `fork_instead == true`) back to checkpoint `version`
    /// without deleting later checkpoints in `versions/`.
    pub fn restore_node_version(
        &mut self,
        node_id: &str,
        version: u64,
        fork_instead: bool,
    ) -> Result<FrameNode> {
        self.locked(|ws| ws.restore_node_version_locked(node_id, version, fork_instead))
    }

    fn restore_node_version_locked(
        &mut self,
        node_id: &str,
        version: u64,
        fork_instead: bool,
    ) -> Result<FrameNode> {
        validate_node_id(node_id)?;
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        ensure_optional_dir_confined(&node_dir, &self.repo_root)?;
        let versions_dir = node_dir.join("versions");
        ensure_optional_dir_confined(&versions_dir, &self.repo_root)?;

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
            let forked = self.fork_node(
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

        let target_wt = self
            .get_node(&target_id)
            .ok_or_else(|| anyhow::anyhow!("node '{target_id}' not found"))?
            .worktree_dir
            .clone();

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

        let _ = self.refresh_node_diff_stat(&target_id)?;
        if let Some(n_mut) = self.get_node_mut(&target_id) {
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
            let _ = self.store_captured_frame(
                &target_id,
                &png,
                "version_checkpoint",
                MACOS_PREVIEW_HOST_KIND,
            );
        }
        self.save()?;
        self.get_node(&target_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("node '{target_id}' missing after restore"))
    }

    /// 5a. Save `node_id`'s app container as the workspace-wide Golden Seed container
    /// (`.xcloom/canvas/golden_seed/container/`) so future forks inherit logged-in / seeded state.
    pub fn save_seed_container(&self, node_id: &str) -> Result<PathBuf> {
        validate_node_id(node_id)?;
        if self.get_node(node_id).is_none() {
            bail!("node '{node_id}' not found");
        }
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

    /// 5b. Apply the workspace Golden Seed container onto `node_id`'s container directory via CoW clone.
    pub fn apply_seed_container(&mut self, node_id: &str) -> Result<PathBuf> {
        self.locked(|ws| ws.apply_seed_container_locked(node_id))
    }

    fn apply_seed_container_locked(&mut self, node_id: &str) -> Result<PathBuf> {
        validate_node_id(node_id)?;
        let seed_root = self.canvas_dir.join("golden_seed");
        ensure_optional_dir_confined(&seed_root, &self.repo_root)?;
        let seed_cont = seed_root.join("container");
        ensure_optional_dir_confined(&seed_cont, &self.repo_root)?;
        if !seed_cont.is_dir() {
            bail!("no golden seed container has been saved yet");
        }
        if self.get_node(node_id).is_none() {
            bail!("node '{node_id}' not found");
        }
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        ensure_dir_not_symlink(&node_dir)?;
        let dst_cont = node_dir.join("container");
        ensure_optional_dir_confined(&dst_cont, &self.repo_root)?;
        clone_or_copy_entry(&seed_cont, &dst_cont)?;
        if let Some(n_mut) = self.get_node_mut(node_id) {
            n_mut.container_dir = Some(dst_cont.clone());
        }
        self.save()?;
        Ok(dst_cont)
    }

    /// Export a ready-to-paste GitHub Pull Request visual evidence bundle (`PR_EVIDENCE.md` +
    /// `before.png` + `after.png` + `diff_heatmap.png` + `changes.patch` + telemetry table).
    pub fn export_pr_bundle(
        &self,
        node_id: &str,
        out_dir: Option<&Path>,
    ) -> Result<PrEvidenceBundle> {
        validate_node_id(node_id)?;
        let node = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        let baseline_id = node
            .parent_id
            .as_deref()
            .filter(|pid| self.get_node(pid).is_some())
            .unwrap_or(&self.graph.root_node_id)
            .to_string();
        let baseline_node = self
            .get_node(&baseline_id)
            .ok_or_else(|| anyhow::anyhow!("baseline node '{baseline_id}' not found"))?;

        let cmp = self.compare_nodes(&baseline_id, node_id)?;
        let (Some(visual), Some(changed_ratio)) = (cmp.visual_diff.clone(), cmp.changed_ratio)
        else {
            bail!(
                "cannot export PR visual evidence: {}. Boot a preview host for both nodes first, or attach the code diff (`canvas compare`) instead",
                cmp.visual_unavailable_reason
                    .as_deref()
                    .unwrap_or("visual diff unavailable")
            );
        };
        let bundle_dir = match out_dir {
            Some(p) => p.to_path_buf(),
            None => self
                .confined_child_dir(&self.nodes_dir, node_id)?
                .join("pr_bundle"),
        };
        fs::create_dir_all(&bundle_dir)?;

        let before_png_path = bundle_dir.join("before.png");
        let after_png_path = bundle_dir.join("after.png");
        let diff_png_path = bundle_dir.join("diff_heatmap.png");
        let patch_path = bundle_dir.join("changes.patch");
        let markdown_path = bundle_dir.join("PR_EVIDENCE.md");

        fs::write(&before_png_path, fs::read(&baseline_node.frame_png_path)?)?;
        fs::write(&after_png_path, fs::read(&node.frame_png_path)?)?;
        fs::write(&diff_png_path, &cmp.diff_heatmap_png)?;
        fs::write(&patch_path, &cmp.unified_diff)?;

        let fps_str = node
            .telemetry
            .fps
            .map(|f| format!("{f:.1} fps"))
            .unwrap_or_else(|| "not measured".to_string());
        let hitch_str = node
            .telemetry
            .hitch_ms
            .map(|h| format!("{h:.1} ms"))
            .unwrap_or_else(|| "not measured".to_string());
        let patch_ms_str = node
            .telemetry
            .last_patch_ms
            .map(|m| format!("{m:.1} ms"))
            .unwrap_or_else(|| "n/a".to_string());

        let markdown = format!(
            "## XCLoom Canvas Visual Evidence — {}\n\n\
             | Baseline (`{}`) | Candidate (`{}`) | Pixel-Diff Heatmap (`{:.2}%`) |\n\
             | :---: | :---: | :---: |\n\
             | ![Before](before.png) | ![After](after.png) | ![Diff](diff_heatmap.png) |\n\n\
             ### Runtime Telemetry & Code Diff\n\
             - **Diff Summary**: `{}` (`{}` files, `+{}` / `-{}`)\n\
             - **Visual Changed Pixels**: `{}` / `{}` (`{:.2}%`)\n\
             - **Frame Rate & Hitch**: `{}` (max hitch `{}`, health `{}`)\n\
             - **Hot-Patch Latency**: `{}`\n\
             - **Renderer**: frames captured from a macOS `NSHostingView` preview host (not an iOS Simulator)\n",
            node.label,
            baseline_node.label,
            node.label,
            changed_ratio * 100.0,
            cmp.diff_stat.summary,
            cmp.diff_stat.files_changed,
            cmp.diff_stat.insertions,
            cmp.diff_stat.deletions,
            visual.mismatched_pixels,
            visual.total_pixels,
            changed_ratio * 100.0,
            fps_str,
            hitch_str,
            node.telemetry.health,
            patch_ms_str,
        );
        fs::write(&markdown_path, &markdown)?;

        Ok(PrEvidenceBundle {
            node_id: node.id.clone(),
            baseline_node_id: baseline_id,
            out_dir: bundle_dir,
            markdown_path,
            markdown,
            before_png_path,
            after_png_path,
            diff_png_path,
            patch_path,
            changed_ratio,
            diff_stat: cmp.diff_stat,
        })
    }

    /// Stage a hot-patch under a brief lock (writing the confined source file and preserving `prev_png`
    /// without invoking `swiftc`, `git`, or loopback HTTP) so compilation can run in `spawn_blocking`.
    pub fn prepare_hot_patch(
        &mut self,
        node_id: &str,
        rel_path: &str,
        content: &str,
        module_name: Option<&str>,
        extra_swift_flags: Vec<String>,
        fallback_control_port: Option<u16>,
    ) -> Result<PreparedHotPatch> {
        validate_node_id(node_id)?;
        if content.len() as u64 > MAX_EDITABLE_FILE_BYTES {
            bail!("patch content for '{rel_path}' exceeds 16 MiB editor cap");
        }
        let prev_png = self
            .get_node(node_id)
            .and_then(|n| fs::read(&n.frame_png_path).ok());
        let prev_swift = self.read_node_file(node_id, rel_path).ok();
        let layout_check = prev_swift
            .as_deref()
            .map(|old_src| detect_stored_property_layout_change(old_src, content))
            .unwrap_or_default();

        let (swift_file, worktree_dir, next_gen, control_port, has_macos_preview_host, is_root) = {
            let node = self
                .get_node(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            let sf = resolve_confined_worktree_path(&node.worktree_dir, rel_path, true)?;
            fs::write(&sf, content).with_context(|| format!("writing {rel_path}"))?;
            let effective_port = node.control_port.or(fallback_control_port);
            let is_macos_host =
                effective_port.is_some() && node.pid.is_some() && node.simulator_udid.is_none();
            (
                sf,
                node.worktree_dir.clone(),
                node.patch_gen + 1,
                effective_port,
                is_macos_host,
                node.id == self.graph.root_node_id,
            )
        };
        let node_art_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        let patches_dir = node_art_dir.join("patches");
        let node_direct_work_dir = canvas_node_direct_work_dir(&node_art_dir);
        let inferred_mod = module_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("App")
            .to_string();

        let compile_req = HotPatchCompileRequest {
            swift_file,
            module_name: inferred_mod,
            output_dir: patches_dir,
            patch_gen: next_gen,
            sdk_path: None,
            target_triple: None,
            extra_swift_flags,
            control_port,
        };

        Ok(PreparedHotPatch {
            node_id: node_id.to_string(),
            prev_png,
            layout_check,
            compile_req,
            repo_root: self.repo_root.clone(),
            worktree_dir,
            canvas_dir: self.canvas_dir.clone(),
            node_direct_work_dir,
            has_macos_preview_host,
            is_root,
        })
    }

    /// Persist the outcome of a `PreparedHotPatch::compile_and_diff()` run under a brief workspace lock.
    pub fn finish_hot_patch(
        &mut self,
        prepared: PreparedHotPatch,
        res: HotPatchCompileResult,
        diff_stat: DiffStat,
    ) -> Result<HotPatchCompileResult> {
        self.locked(|ws| ws.finish_hot_patch_locked(prepared, res, diff_stat))
    }

    fn finish_hot_patch_locked(
        &mut self,
        prepared: PreparedHotPatch,
        mut res: HotPatchCompileResult,
        diff_stat: DiffStat,
    ) -> Result<HotPatchCompileResult> {
        let node_id = &prepared.node_id;
        let merged_layout =
            merge_hot_patch_layout_check(res.layout_check.take(), &prepared.layout_check);
        let needs_full_rebuild = merged_layout.requires_full_rebuild || res.relaunch_required();
        res.layout_check = Some(merged_layout);
        if res.succeeded {
            if let Some(n_mut) = self.get_node_mut(node_id) {
                n_mut.diff_stat = diff_stat;
                n_mut.patch_gen = n_mut.patch_gen.max(prepared.compile_req.patch_gen);
                n_mut.last_diagnostics = res.diagnostics.clone();
                // A rebuild the host has not loaded yet is not a patch: the node stays marked until
                // it is relaunched (`finish_direct_build`).
                n_mut.status = if needs_full_rebuild {
                    "full_rebuild_required".to_string()
                } else {
                    "patched".to_string()
                };
                n_mut.telemetry.last_patch_ms = Some(res.compile_ms);
                n_mut.telemetry.recompute_health();
                // Code changed on this node: clear any previous feel verdict until re-evaluated.
                n_mut.feel = None;
            }
            let _ = self.save_node_version_checkpoint(node_id, Some(res.compile_ms));
        } else if let Some(n_mut) = self.get_node_mut(node_id) {
            n_mut.diff_stat = diff_stat;
            n_mut.last_diagnostics = res.diagnostics.clone();
            n_mut.status = "compile_error".to_string();
            if let Some(bytes) = prepared.prev_png {
                let _ = fs::write(&n_mut.frame_png_path, bytes);
            }
        }
        self.save()?;
        Ok(res)
    }

    /// Write `rel_path` in `node_id`'s isolated worktree and run non-destructive `.dylib` hot-patch
    /// compilation: on syntax/type error, preserves the last-good `frame.png` untouched and attaches
    /// structured `CompilerDiagnostic` items onto `node.last_diagnostics`; on success, clears
    /// `last_diagnostics`, updates `patch_gen` + `last_patch_ms`, and saves a `NodeVersionEntry` checkpoint!
    pub fn apply_and_compile_hot_patch(
        &mut self,
        node_id: &str,
        rel_path: &str,
        content: &str,
        module_name: Option<&str>,
        extra_swift_flags: Vec<String>,
    ) -> Result<HotPatchCompileResult> {
        let prepared = self.prepare_hot_patch(
            node_id,
            rel_path,
            content,
            module_name,
            extra_swift_flags,
            None,
        )?;
        let (res, diff_stat) = prepared.compile_and_diff()?;
        self.finish_hot_patch(prepared, res, diff_stat)
    }

    /// Update mutable card properties (`pos`, `label`, `env`, `telemetry`) and refresh placeholder PNG if needed.
    pub fn update_node(
        &mut self,
        node_id: &str,
        pos: Option<(f64, f64)>,
        label: Option<String>,
        env: Option<NodeEnvProfile>,
        telemetry: Option<NodeTelemetryHud>,
    ) -> Result<FrameNode> {
        self.locked(|ws| ws.update_node_locked(node_id, pos, label, env, telemetry))
    }

    fn update_node_locked(
        &mut self,
        node_id: &str,
        pos: Option<(f64, f64)>,
        label: Option<String>,
        env: Option<NodeEnvProfile>,
        telemetry: Option<NodeTelemetryHud>,
    ) -> Result<FrameNode> {
        validate_node_id(node_id)?;
        let node = self
            .get_node_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;

        if let Some(p) = pos {
            node.pos = p;
        }
        if let Some(l) = label.filter(|s| !s.trim().is_empty()) {
            node.label = l.trim().to_string();
        }
        if let Some(e) = env {
            node.env = e;
        }
        if let Some(mut t) = telemetry {
            t.recompute_health();
            node.telemetry = t;
        }
        let snapshot = node.clone();
        self.save()?;
        Ok(snapshot)
    }

    /// Record an interaction event on `node_id`, optionally branching a downward `Flow` child node first.
    pub fn record_node_action(
        &mut self,
        node_id: &str,
        action: serde_json::Value,
        branch_flow: bool,
        flow_label: Option<&str>,
    ) -> Result<FrameNode> {
        self.locked(|ws| ws.record_node_action_locked(node_id, action, branch_flow, flow_label))
    }

    fn record_node_action_locked(
        &mut self,
        node_id: &str,
        action: serde_json::Value,
        branch_flow: bool,
        flow_label: Option<&str>,
    ) -> Result<FrameNode> {
        validate_node_id(node_id)?;
        if branch_flow {
            let op_name = action.get("op").and_then(|v| v.as_str()).unwrap_or("act");
            let target_name = action.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let default_lbl = if target_name.is_empty() {
                format!("Flow · {op_name}")
            } else {
                format!("Flow · {op_name} {target_name}")
            };
            let mut child = self.fork_node(
                node_id,
                Some(flow_label.unwrap_or(&default_lbl)),
                BranchAxis::Flow,
                None,
                None,
            )?;
            if let Some(c_mut) = self.get_node_mut(&child.id) {
                c_mut.replay_actions.push(action);
                child = c_mut.clone();
            }
            self.save()?;
            Ok(child)
        } else {
            let node = self
                .get_node_mut(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            node.replay_actions.push(action);
            let out = node.clone();
            self.save()?;
            Ok(out)
        }
    }

    /// Read a text file strictly confined inside `node_id`'s `worktree_dir`.
    pub fn read_node_file(&self, node_id: &str, rel_path: &str) -> Result<String> {
        validate_node_id(node_id)?;
        let node = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        let target = resolve_confined_worktree_path(&node.worktree_dir, rel_path, false)?;
        let meta =
            fs::symlink_metadata(&target).with_context(|| format!("file not found: {rel_path}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!("refusing to read symlink or non-regular file: {rel_path}");
        }
        if meta.len() > MAX_EDITABLE_FILE_BYTES {
            bail!("file '{rel_path}' exceeds 16 MiB editor cap");
        }
        fs::read_to_string(&target).with_context(|| format!("reading {rel_path}"))
    }

    /// Write a text file strictly confined inside `node_id`'s isolated CoW `worktree_dir`
    /// (rejecting `..`, absolute paths, NUL bytes, and any symlink ancestor or target).
    pub fn write_node_file(&mut self, node_id: &str, rel_path: &str, content: &str) -> Result<()> {
        self.locked(|ws| ws.write_node_file_locked(node_id, rel_path, content))
    }

    fn write_node_file_locked(
        &mut self,
        node_id: &str,
        rel_path: &str,
        content: &str,
    ) -> Result<()> {
        validate_node_id(node_id)?;
        if content.len() as u64 > MAX_EDITABLE_FILE_BYTES {
            bail!("patch content for '{rel_path}' exceeds 16 MiB editor cap");
        }
        let worktree_dir = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?
            .worktree_dir
            .clone();

        let target = resolve_confined_worktree_path(&worktree_dir, rel_path, true)?;
        fs::write(&target, content).with_context(|| format!("writing {rel_path}"))?;
        let _ = self.refresh_node_diff_stat(node_id)?;
        Ok(())
    }

    /// List all relative `.swift` source files inside `node_id`'s `worktree_dir`.
    pub fn list_node_swift_files(&self, node_id: &str) -> Result<Vec<String>> {
        validate_node_id(node_id)?;
        let node = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        let mut out = Vec::new();
        collect_swift_files_confined(&node.worktree_dir, &node.worktree_dir, &mut out)?;
        out.sort();
        Ok(out)
    }

    /// Recompute `DiffStat` (`files_changed`, `insertions`, `deletions`) for `node_id`.
    pub fn refresh_node_diff_stat(&mut self, node_id: &str) -> Result<DiffStat> {
        self.locked(|ws| ws.refresh_node_diff_stat_locked(node_id))
    }

    fn refresh_node_diff_stat_locked(&mut self, node_id: &str) -> Result<DiffStat> {
        validate_node_id(node_id)?;
        let (worktree_dir, is_root) = {
            let node = self
                .get_node(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            (
                node.worktree_dir.clone(),
                node.id == self.graph.root_node_id,
            )
        };

        let stat = if is_git_repo(&worktree_dir) && git_has_head_commit(&worktree_dir) {
            compute_git_diff_stat(&worktree_dir)
        } else if is_root {
            DiffStat::clean()
        } else {
            compute_tree_diff_stat(&self.repo_root, &worktree_dir)?
        };

        if let Some(node) = self.get_node_mut(node_id) {
            node.diff_stat = stat.clone();
        }
        self.save()?;
        Ok(stat)
    }

    /// Stage node promotion metadata under a brief workspace lock so `git` and tree sync execute outside the lock.
    pub fn prepare_promote_node(
        &self,
        node_id: &str,
        branch_name: Option<&str>,
        apply_to_root: bool,
    ) -> Result<PreparedNodePromotion> {
        self.prepare_promote_node_with_options(node_id, branch_name, apply_to_root, false)
    }

    /// Stage node promotion metadata with optional `require_feel_pass` gate enforcement.
    pub fn prepare_promote_node_with_options(
        &self,
        node_id: &str,
        branch_name: Option<&str>,
        apply_to_root: bool,
        require_feel_pass: bool,
    ) -> Result<PreparedNodePromotion> {
        validate_node_id(node_id)?;
        let node = self
            .get_node(node_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        if require_feel_pass && !node.feel.as_ref().is_some_and(|f| f.passed) {
            bail!(
                "{}",
                format_feel_gate_rejection(node_id, node.feel.as_ref())
            );
        }
        let node_artifacts = self.confined_child_dir(&self.nodes_dir, &node.id)?;
        let fork_base = self.read_fork_base(&node.id)?;
        Ok(PreparedNodePromotion {
            repo_root: self.repo_root.clone(),
            root_node_id: self.graph.root_node_id.clone(),
            node,
            node_artifacts,
            branch_name: branch_name.map(ToOwned::to_owned),
            apply_to_root,
            fork_base,
        })
    }

    /// Persist the result of a `PreparedNodePromotion::execute()` run under a brief workspace lock.
    pub fn finish_promote_node(&mut self, res: &PromoteResult) -> Result<()> {
        self.locked(|ws| ws.finish_promote_node_locked(res))
    }

    fn finish_promote_node_locked(&mut self, res: &PromoteResult) -> Result<()> {
        if let Some(n_mut) = self.get_node_mut(&res.node_id) {
            n_mut.diff_stat = res.diff_stat.clone();
            n_mut.status = "promoted".to_string();
        }
        self.save()
    }

    /// Promote a winning node: export unified patch, optionally commit to `canvas/<slug>` branch,
    /// and optionally apply modified files cleanly back into `repo_root`.
    pub fn promote_node(
        &mut self,
        node_id: &str,
        branch_name: Option<&str>,
        apply_to_root: bool,
    ) -> Result<PromoteResult> {
        self.promote_node_with_options(node_id, branch_name, apply_to_root, false)
    }

    /// Promote a winning node with optional `xcloom-feel` pass gate (`require_feel_pass`).
    pub fn promote_node_with_options(
        &mut self,
        node_id: &str,
        branch_name: Option<&str>,
        apply_to_root: bool,
        require_feel_pass: bool,
    ) -> Result<PromoteResult> {
        let prepared = self.prepare_promote_node_with_options(
            node_id,
            branch_name,
            apply_to_root,
            require_feel_pass,
        )?;
        let res = prepared.execute()?;
        self.finish_promote_node(&res)?;
        Ok(res)
    }

    /// Stage a direct-engine variant build unit so `build_macos_direct` executes outside the lock,
    /// sharing `<canvas_dir>/direct-cas` across all forked variant worktrees.
    pub fn prepare_direct_build(
        &self,
        node_id: &str,
        req: &CanvasNodeDirectBuildRequest,
    ) -> Result<PreparedDirectNodeBuild> {
        validate_node_id(node_id)?;
        let node = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        let platform = parse_canvas_build_platform(req.platform.as_deref())?;
        let node_art_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        let direct_work_dir = canvas_node_direct_work_dir(&node_art_dir);
        let direct_cas_dir = canvas_direct_cas_dir(&self.canvas_dir);
        let configuration = req
            .configuration
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Debug")
            .to_string();
        Ok(PreparedDirectNodeBuild {
            node_id: node_id.to_string(),
            worktree_dir: node.worktree_dir.clone(),
            direct_work_dir,
            direct_cas_dir,
            scheme: req.scheme.clone(),
            platform,
            configuration,
            developer_dir: req.developer_dir.clone(),
            cloned_source_packages_dirs: req.cloned_source_packages_dirs.clone(),
        })
    }

    /// Persist a completed direct-engine build summary on `node_id`.
    pub fn finish_direct_build(
        &mut self,
        node_id: &str,
        outcome: &CanvasNodeDirectBuildOutcome,
    ) -> Result<FrameNode> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let node = ws
                .get_node_mut(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            node.last_build = Some(outcome.summary.clone());
            node.last_diagnostics.clear();
            if node.status == "compile_error" || node.status == "full_rebuild_required" {
                node.status = "ready".to_string();
            }
            let snap = node.clone();
            ws.save()?;
            Ok(snap)
        })
    }

    /// Build `node_id`'s isolated worktree via `xcloom-linux::direct_macos` and persist its build summary.
    pub fn run_direct_macos_build(
        &mut self,
        node_id: &str,
        req: &CanvasNodeDirectBuildRequest,
    ) -> Result<(FrameNode, CanvasNodeDirectBuildOutcome)> {
        let prepared = self.prepare_direct_build(node_id, req)?;
        let outcome = prepared.execute()?;
        let node = self.finish_direct_build(node_id, &outcome)?;
        Ok((node, outcome))
    }

    /// Confined artifact path for a node's persisted feel evaluation JSON (`nodes/<id>/feel.json`).
    pub fn node_feel_artifact_path(&self, node_id: &str) -> Result<PathBuf> {
        validate_node_id(node_id)?;
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
        Ok(node_dir.join("feel.json"))
    }

    /// Persist an objective `xcloom-feel` evaluation onto `node_id` and `nodes/<id>/feel.json`.
    pub fn record_node_feel(
        &mut self,
        node_id: &str,
        response: &NodeFeelEvaluateResponse,
    ) -> Result<FrameNode> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let node_dir = ws.confined_child_dir(&ws.nodes_dir, node_id)?;
            ensure_dir_not_symlink(&node_dir)?;
            let payload = serde_json::to_vec_pretty(response)?;
            write_file_atomically_nofollow(&node_dir, "feel.json", &payload)?;

            let node = ws
                .get_node_mut(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            node.feel = Some(response.feel.clone());
            if let Some(max_hitch) = response.feel.max_hitch_ms {
                node.telemetry.hitch_ms = Some(max_hitch);
            }
            node.telemetry.recompute_health();
            if !response.feel.passed {
                node.telemetry.health = "hitch".to_string();
            }
            let snap = node.clone();
            ws.save()?;
            Ok(snap)
        })
    }

    /// Read the persisted full `NodeFeelEvaluateResponse` from `nodes/<id>/feel.json` if present.
    pub fn read_node_feel_artifact(
        &self,
        node_id: &str,
    ) -> Result<Option<NodeFeelEvaluateResponse>> {
        let feel_path = self.node_feel_artifact_path(node_id)?;
        if !feel_path.exists() {
            return Ok(None);
        }
        let bytes = read_regular_file_nofollow_bounded(&feel_path, 32 * 1024 * 1024)?;
        let parsed: NodeFeelEvaluateResponse =
            serde_json::from_slice(&bytes).context("parsing persisted node feel.json")?;
        Ok(Some(parsed))
    }

    /// Delete a non-root node (reparenting any direct children to the deleted node's parent)
    /// and clean up its isolated worktree and artifact directories.
    pub fn delete_node(&mut self, node_id: &str) -> Result<()> {
        self.locked(|ws| ws.delete_node_locked(node_id))
    }

    fn delete_node_locked(&mut self, node_id: &str) -> Result<()> {
        validate_node_id(node_id)?;
        if node_id == self.graph.root_node_id {
            bail!("refusing to delete canvas root node '{node_id}'");
        }
        let idx = self
            .graph
            .nodes
            .iter()
            .position(|n| n.id == node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        let removed = self.graph.nodes.remove(idx);

        // Reparent any direct children cleanly so the DAG stays connected.
        for child in &mut self.graph.nodes {
            if child.parent_id.as_deref() == Some(node_id) {
                child.parent_id = removed.parent_id.clone();
            }
        }
        if self.graph.active_selected_id.as_deref() == Some(node_id) {
            self.graph.active_selected_id = removed
                .parent_id
                .clone()
                .or_else(|| Some(self.graph.root_node_id.clone()));
        }

        if removed.worktree_dir != self.repo_root
            && removed.worktree_dir.starts_with(&self.worktrees_dir)
        {
            remove_worktree_dir(&self.repo_root, &removed.worktree_dir);
        }
        if let Ok(art_dir) = self.confined_child_dir(&self.nodes_dir, &removed.id)
            && art_dir.exists()
        {
            let _ = fs::remove_dir_all(&art_dir);
        }
        self.save()
    }

    /// Persist a captured burst of `(MotionFrameMeta, png_bytes)` under `nodes/<id>/motion/`.
    pub fn save_node_motion_burst(
        &mut self,
        node_id: &str,
        frames: &[(MotionFrameMeta, Vec<u8>)],
    ) -> Result<Vec<MotionFrameMeta>> {
        self.locked(|ws| ws.save_node_motion_burst_locked(node_id, frames))
    }

    fn save_node_motion_burst_locked(
        &mut self,
        node_id: &str,
        frames: &[(MotionFrameMeta, Vec<u8>)],
    ) -> Result<Vec<MotionFrameMeta>> {
        validate_node_id(node_id)?;
        if self.get_node(node_id).is_none() {
            bail!("node '{node_id}' not found");
        }
        let node_dir = self.confined_child_dir(&self.nodes_dir, node_id)?;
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
        let node = self
            .get_node(node_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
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
        if self.get_node(node_id).is_none() {
            bail!("node '{node_id}' not found");
        }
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
        if self.get_node(node_id).is_none() {
            bail!("node '{node_id}' not found");
        }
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

    /// Run the Apple HIG & Geometry Auditor against `node_id`'s stored (or sample) `tree.json`.
    pub fn audit_node(&self, node_id: &str) -> Result<LayoutAuditReport> {
        validate_node_id(node_id)?;
        let node = self
            .get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;

        let no_evidence = |reason: &str| -> anyhow::Error {
            NoLayoutEvidence {
                node_id: node_id.to_string(),
                reason: reason.to_string(),
            }
            .into()
        };
        let Some(ref tree_path) = node.tree_json_path else {
            return Err(no_evidence("node has no view-tree path"));
        };
        ensure_not_symlink(tree_path)?;
        if !tree_path.is_file() {
            return Err(no_evidence(
                "no view tree has been captured from a live preview host (boot a host and audit again)",
            ));
        }
        if is_synthetic_sample_tree(tree_path) {
            return Err(no_evidence(
                "the stored tree.json is a legacy synthetic sample, not a captured view tree",
            ));
        }
        let tree_val: serde_json::Value = serde_json::from_slice(&fs::read(tree_path)?)
            .map_err(|e| no_evidence(&format!("stored tree.json is not valid JSON: {e}")))?;
        let mut report = audit_node_layout(node, &tree_val);
        report.evidence = "snapshot".to_string();
        Ok(report)
    }

    /// Like [`Self::audit_node`] but maps "no evidence" to an explicit report with
    /// `evidence == "none"` instead of an error.
    pub fn audit_node_report(&self, node_id: &str) -> Result<LayoutAuditReport> {
        match self.audit_node(node_id) {
            Ok(r) => Ok(r),
            Err(e) => match e.downcast_ref::<NoLayoutEvidence>() {
                Some(ne) => {
                    let node = self
                        .get_node(node_id)
                        .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
                    Ok(LayoutAuditReport::no_evidence(
                        node_id,
                        f64::from(node.env.width_pt),
                        f64::from(node.env.height_pt),
                        &ne.reason,
                    ))
                }
                None => Err(e),
            },
        }
    }

    /// Inspect SwiftUI modifiers (`.padding`, `.cornerRadius`, `.opacity`, `.font`, `.frame`)
    /// inside `rel_path` (or the first `.swift` file with modifiers in `node_id`'s worktree).
    pub fn inspect_node_modifiers(
        &self,
        node_id: &str,
        rel_path: Option<&str>,
    ) -> Result<(String, Vec<SwiftUiModifier>)> {
        validate_node_id(node_id)?;
        if let Some(explicit) = rel_path.map(str::trim).filter(|s| !s.is_empty()) {
            let content = self.read_node_file(node_id, explicit)?;
            return Ok((explicit.to_string(), parse_swiftui_modifiers(&content)));
        }

        let files = self.list_node_swift_files(node_id)?;
        if files.is_empty() {
            return Ok((String::new(), Vec::new()));
        }
        for rel in &files {
            if let Ok(txt) = self.read_node_file(node_id, rel) {
                let mods = parse_swiftui_modifiers(&txt);
                if !mods.is_empty() {
                    return Ok((rel.clone(), mods));
                }
            }
        }
        let first = files[0].clone();
        let txt = self.read_node_file(node_id, &first)?;
        Ok((first, parse_swiftui_modifiers(&txt)))
    }

    /// Rewrite a single SwiftUI modifier at its exact byte span in `rel_path` inside `node_id`'s worktree.
    pub fn apply_node_modifier_rewrite(
        &mut self,
        node_id: &str,
        rel_path: &str,
        req: &ModifierRewriteRequest,
    ) -> Result<(String, SwiftUiModifier, Vec<SwiftUiModifier>)> {
        let current = self.read_node_file(node_id, rel_path)?;
        let (updated_src, changed_mod) = rewrite_swiftui_modifier(&current, req)?;
        self.write_node_file(node_id, rel_path, &updated_src)?;
        let all_mods = parse_swiftui_modifiers(&updated_src);
        Ok((updated_src, changed_mod, all_mods))
    }

    fn mint_node_id(&self) -> String {
        loop {
            let short = &Uuid::new_v4().simple().to_string()[..8];
            let candidate = format!("node-{short}");
            if !self.graph.nodes.iter().any(|n| n.id == candidate) {
                return candidate;
            }
        }
    }

    fn confined_child_dir(&self, parent: &Path, id: &str) -> Result<PathBuf> {
        validate_node_id(id)?;
        Ok(parent.join(id))
    }
}

fn is_synthetic_sample_tree(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains("NavigationStackHeader") && s.contains("HeroSummaryCardView"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests;
