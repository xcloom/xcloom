//! Persistent multi-variant preview DAG workspace and cross-process graph store.
//!
//! Owns `<repo_root>/.xcloom/canvas/` (`canvas_graph.json`, per-node artifacts,
//! isolated worktrees) with advisory file locking and node-level three-way graph
//! merges across concurrent CLI, MCP, and canvas server processes.

mod artifacts;
mod compare;
mod fork_fanout;
mod git_fs;
mod review;
mod types;
mod variants;

pub use git_fs::{discover_app_screens, resolve_confined_worktree_path, validate_node_id};
pub use types::*;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use git_fs::{
    collect_swift_files_confined, ensure_dir_not_symlink, ensure_not_symlink, is_git_repo,
    read_and_sanitize_graph, remove_worktree_dir, write_graph_atomically,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub(super) const MAX_EDITABLE_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// File name of the per-node record describing the state a node's lineage forked from.
pub(super) const FORK_BASE_FILE: &str = "fork_base.json";
/// File name of the sidecar describing where a node's `frame.png` came from.
pub(super) const FRAME_META_FILE: &str = "frame.json";

/// Persistent manager for `<repo_root>/.xcloom/canvas/` (`canvas_graph.json`, `nodes/<id>/`, `worktrees/<id>/`).
///
/// Every mutation runs as a read-modify-write under an exclusive cross-process advisory lock on
/// `canvas_graph.lock`: the on-disk graph is reloaded and three-way merged (last synchronized
/// state vs. this view vs. disk) before writing through a unique temporary file, so concurrent
/// CLI, MCP, and `canvas serve` processes never drop each other's nodes.
#[derive(Debug)]
pub struct CanvasWorkspace {
    pub(super) repo_root: PathBuf,
    pub(super) canvas_dir: PathBuf,
    pub(super) graph_path: PathBuf,
    pub(super) nodes_dir: PathBuf,
    pub(super) worktrees_dir: PathBuf,
    lock_path: PathBuf,
    lock_file: Option<xcloom_core::fs_safe::LockedFile>,
    lock_depth: usize,
    /// Graph state last synchronized with disk (the merge base for this view's edits).
    base_graph: CanvasGraph,
    /// `(mtime, len)` of `canvas_graph.json` as of the last read or write by this view.
    disk_stamp: Option<(std::time::SystemTime, u64)>,
    pub graph: CanvasGraph,
}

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

    pub(super) fn require_node(&self, node_id: &str) -> Result<&FrameNode> {
        self.get_node(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))
    }

    pub(super) fn require_node_mut(&mut self, node_id: &str) -> Result<&mut FrameNode> {
        self.get_node_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))
    }

    /// Persist this view: under the cross-process lock, merge with the on-disk graph and write
    /// the result through a unique temporary file + atomic rename.
    pub fn save(&mut self) -> Result<()> {
        self.locked(|ws| {
            ensure_not_symlink(&ws.graph_path)?;
            write_graph_atomically(&ws.canvas_dir, &ws.graph_path, &ws.graph)?;
            ws.base_graph = ws.graph.clone();
            ws.disk_stamp = file_stamp(&ws.graph_path);
            Ok(())
        })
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

    pub(super) fn node_artifact_dir(&self, node_id: &str) -> Result<PathBuf> {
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

    /// Update mutable card properties (`pos`, `label`, `env`, `telemetry`) and refresh placeholder PNG if needed.
    pub fn update_node(
        &mut self,
        node_id: &str,
        pos: Option<(f64, f64)>,
        label: Option<String>,
        env: Option<NodeEnvProfile>,
        telemetry: Option<NodeTelemetryHud>,
    ) -> Result<FrameNode> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let node = ws.require_node_mut(node_id)?;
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
            ws.save()?;
            Ok(snapshot)
        })
    }

    /// Record an interaction event on `node_id`, optionally branching a downward `Flow` child node first.
    pub fn record_node_action(
        &mut self,
        node_id: &str,
        action: serde_json::Value,
        branch_flow: bool,
        flow_label: Option<&str>,
    ) -> Result<FrameNode> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            if branch_flow {
                let op_name = action.get("op").and_then(|v| v.as_str()).unwrap_or("act");
                let target_name = action.get("target").and_then(|v| v.as_str()).unwrap_or("");
                let default_lbl = if target_name.is_empty() {
                    format!("Flow · {op_name}")
                } else {
                    format!("Flow · {op_name} {target_name}")
                };
                let mut child = ws.fork_node(
                    node_id,
                    Some(flow_label.unwrap_or(&default_lbl)),
                    BranchAxis::Flow,
                    None,
                    None,
                )?;
                if let Some(c_mut) = ws.get_node_mut(&child.id) {
                    c_mut.replay_actions.push(action);
                    child = c_mut.clone();
                }
                ws.save()?;
                Ok(child)
            } else {
                let node = ws.require_node_mut(node_id)?;
                node.replay_actions.push(action);
                let out = node.clone();
                ws.save()?;
                Ok(out)
            }
        })
    }

    /// Delete a non-root node (reparenting any direct children to the deleted node's parent)
    /// and clean up its isolated worktree and artifact directories.
    pub fn delete_node(&mut self, node_id: &str) -> Result<()> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            if node_id == ws.graph.root_node_id {
                bail!("refusing to delete canvas root node '{node_id}'");
            }
            let idx = ws
                .graph
                .nodes
                .iter()
                .position(|n| n.id == node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            let removed = ws.graph.nodes.remove(idx);

            // Reparent any direct children cleanly so the DAG stays connected.
            for child in &mut ws.graph.nodes {
                if child.parent_id.as_deref() == Some(node_id) {
                    child.parent_id = removed.parent_id.clone();
                }
            }
            if ws.graph.active_selected_id.as_deref() == Some(node_id) {
                ws.graph.active_selected_id = removed
                    .parent_id
                    .clone()
                    .or_else(|| Some(ws.graph.root_node_id.clone()));
            }

            if removed.worktree_dir != ws.repo_root
                && removed.worktree_dir.starts_with(&ws.worktrees_dir)
            {
                remove_worktree_dir(&ws.repo_root, &removed.worktree_dir);
            }
            if let Ok(art_dir) = ws.confined_child_dir(&ws.nodes_dir, &removed.id)
                && art_dir.exists()
            {
                let _ = fs::remove_dir_all(&art_dir);
            }
            ws.save()
        })
    }

    pub(super) fn mint_node_id(&self) -> String {
        loop {
            let short = &Uuid::new_v4().simple().to_string()[..8];
            let candidate = format!("node-{short}");
            if !self.graph.nodes.iter().any(|n| n.id == candidate) {
                return candidate;
            }
        }
    }

    pub(super) fn confined_child_dir(&self, parent: &Path, id: &str) -> Result<PathBuf> {
        validate_node_id(id)?;
        Ok(parent.join(id))
    }
}

#[cfg(test)]
mod tests;
