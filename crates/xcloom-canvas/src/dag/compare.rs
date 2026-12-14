//! Node worktree diffing, visual pixel comparison, node promotion, and PR evidence export.

use super::git_fs::{compute_tree_diff_stat, export_unified_diff_between_dirs, validate_node_id};
use super::{
    CanvasWorkspace, NodeComparisonReport, PrEvidenceBundle, PreparedNodePromotion, PromoteResult,
};
use crate::feel_gate::format_feel_gate_rejection;
use anyhow::{bail, Result};
use std::fs;
use std::path::Path;
use xcloom_sim::png_diff::{compare_png_bytes, decode_png_rgba};

impl CanvasWorkspace {
    /// Compute unified code diff between two nodes' worktrees (`node_a_id` -> `node_b_id`).
    pub fn node_unified_diff(&self, node_a_id: &str, node_b_id: &str) -> Result<String> {
        validate_node_id(node_a_id)?;
        validate_node_id(node_b_id)?;
        let a = self.require_node(node_a_id)?;
        let b = self.require_node(node_b_id)?;
        export_unified_diff_between_dirs(&a.worktree_dir, &b.worktree_dir)
    }

    /// Compare any two nodes (`node_a_id` baseline vs `node_b_id` candidate), generating a
    /// magenta changed-pixel overlay PNG (`xcloom_sim::png_diff::compare_png_bytes`) + `changed_ratio`
    /// + bounding box + unified code diff.
    pub fn compare_nodes(&self, node_a_id: &str, node_b_id: &str) -> Result<NodeComparisonReport> {
        validate_node_id(node_a_id)?;
        validate_node_id(node_b_id)?;
        let node_a = self.require_node(node_a_id)?;
        let node_b = self.require_node(node_b_id)?;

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

    /// Export a ready-to-paste GitHub Pull Request visual evidence bundle (`PR_EVIDENCE.md` +
    /// `before.png` + `after.png` + `diff_heatmap.png` + `changes.patch` + telemetry table).
    pub fn export_pr_bundle(
        &self,
        node_id: &str,
        out_dir: Option<&Path>,
    ) -> Result<PrEvidenceBundle> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?;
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
        let node = self.require_node(node_id)?.clone();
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
        self.locked(|ws| {
            if let Some(n_mut) = ws.get_node_mut(&res.node_id) {
                n_mut.diff_stat = res.diff_stat.clone();
                n_mut.status = "promoted".to_string();
            }
            ws.save()
        })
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
}
