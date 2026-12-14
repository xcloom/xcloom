//! Worktree forking, environment fan-out, iPhone Duo continuity, DAG auto-layout, and screen gallery.

use super::git_fs::{
    create_isolated_cow_worktree, discover_app_screens, ensure_not_symlink, remove_worktree_dir,
    validate_node_id,
};
use super::{
    BranchAxis, CanvasGraph, CanvasWorkspace, DiscoveredAppScreen, FrameNode, NodeEnvProfile,
    NodeTelemetryHud, FORK_BASE_FILE, POPULATE_SCREEN_LIMIT,
};
use anyhow::Result;
use chrono::Utc;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use xcloom_core::fs_clone::clone_or_copy_entry;

impl CanvasWorkspace {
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
        self.locked(|ws| {
            let parent = ws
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
                let child = ws.fork_node(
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
        })
    }

    /// Spawn a linked `iPhone Duo` continuity `FanOut` pair under `parent_id`:
    /// 1. `iPhone Duo · Cover (466×678)` (`"primary"`, `"folded"`)
    /// 2. `iPhone Duo · Unfolded (951×669)` (`"primary-1"`, `"unfolded"`, `horizontalSizeClass = .regular`)
    ///
    /// Cleanly spaced so `951pt` unfolded nodes never collide with neighbors.
    pub fn spawn_duo_continuity_pair(&mut self, parent_id: &str) -> Result<Vec<FrameNode>> {
        self.locked(|ws| {
            validate_node_id(parent_id)?;
            let parent = ws
                .get_node(parent_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("parent node '{parent_id}' not found"))?;

            let col_offset = if parent.env.width_pt >= 620 {
                1040.0
            } else {
                500.0
            };
            let base_x = parent.pos.0 + col_offset;
            let max_existing_sibling_bottom = ws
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

            let cover = ws.fork_node(
                parent_id,
                Some(&cover_label),
                BranchAxis::FanOut,
                Some(parent.env.iphone_duo_folded_preset()),
                Some((base_x, start_y)),
            )?;
            let unfolded = ws.fork_node(
                parent_id,
                Some(&unfolded_label),
                BranchAxis::FanOut,
                Some(parent.env.iphone_duo_unfolded_preset()),
                Some((base_x, start_y + 740.0)),
            )?;
            Ok(vec![cover, unfolded])
        })
    }

    /// Live-toggle a node's `iPhone Duo` fold posture (`466×678` Cover <-> `951×669` Unfolded) and persist graph.
    pub fn toggle_node_duo_fold(&mut self, node_id: &str) -> Result<FrameNode> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let node = ws.require_node_mut(node_id)?;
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
            ws.save()?;
            Ok(snapshot)
        })
    }

    /// Automatically compute tidy horizontal/vertical DAG coordinates (`Variant`/`FanOut` -> right, `Flow` -> downward),
    /// expanding column and row spacing whenever `width_pt >= 620` (such as `iPhone Duo` `951×669pt` unfolded nodes)
    /// so wide bezels never collide with neighbors.
    pub fn auto_layout_tree(&mut self) -> Result<()> {
        self.locked(|ws| {
            let positions = compute_auto_layout_positions(&ws.graph);
            for node in &mut ws.graph.nodes {
                if let Some(&p) = positions.get(&node.id) {
                    node.pos = p;
                }
            }
            ws.save()
        })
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
        let limit = limit.clamp(1, POPULATE_SCREEN_LIMIT);
        self.locked(|ws| {
            let screens = ws.screens_pending_population()?;
            let root_id = ws.graph.root_node_id.clone();
            let skipped = screens.len().saturating_sub(limit);

            let mut created = Vec::new();
            for (idx, screen) in screens.into_iter().take(limit).enumerate() {
                let col = idx % 4;
                let row = idx / 4;
                let pos = (80.0 + (col as f64) * 420.0, 680.0 + (row as f64) * 540.0);
                let mut env = ws
                    .get_node(&root_id)
                    .map(|r| r.env.clone())
                    .unwrap_or_default();
                if screen.deep_link_url.is_some() {
                    env.deep_link_url = screen.deep_link_url.clone();
                }
                let node = ws.fork_node(
                    &root_id,
                    Some(&screen.name),
                    BranchAxis::Variant,
                    Some(env),
                    Some(pos),
                )?;
                created.push(node);
            }
            Ok((created, skipped))
        })
    }
}

/// Pure tree layout computation mapping every reachable node id to `(x, y)` canvas coordinates.
fn compute_auto_layout_positions(graph: &CanvasGraph) -> HashMap<String, (f64, f64)> {
    let mut children_by_parent: HashMap<String, Vec<(String, BranchAxis)>> = HashMap::new();
    let mut dims_by_id: HashMap<String, (u32, u32)> = HashMap::with_capacity(graph.nodes.len());
    for n in &graph.nodes {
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
        &graph.root_node_id,
        80.0,
        &mut cursor_y,
        &children_by_parent,
        &dims_by_id,
        &mut positions,
    );
    positions
}
