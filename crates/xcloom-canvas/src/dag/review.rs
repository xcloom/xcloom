//! Spatial pin comments, Apple HIG layout auditing, and runtime feel evaluation persistence.

use super::git_fs::{ensure_dir_not_symlink, ensure_not_symlink, validate_node_id};
use super::{CanvasWorkspace, FrameNode, NoLayoutEvidence, NodePinComment};
use crate::feel_gate::NodeFeelEvaluateResponse;
use crate::layout_audit::{audit_node_layout, LayoutAuditReport};
use crate::motion_video::{read_regular_file_nofollow_bounded, write_file_atomically_nofollow};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};

impl CanvasWorkspace {
    /// Attach a normalized `(x_norm, y_norm)` spatial review pin comment onto `node_id`.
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
            validate_node_id(node_id)?;
            let clean_text = text.trim();
            if clean_text.is_empty() {
                bail!("pin comment text must not be empty");
            }
            let node = ws.require_node_mut(node_id)?;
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
            ws.save()?;
            Ok(pin)
        })
    }

    /// Mark an existing spatial pin comment on `node_id` as resolved or unresolved.
    pub fn set_pin_comment_resolved(
        &mut self,
        node_id: &str,
        comment_id: &str,
        resolved: bool,
    ) -> Result<NodePinComment> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let node = ws.require_node_mut(node_id)?;
            let pin = node
                .pin_comments
                .iter_mut()
                .find(|p| p.id == comment_id)
                .ok_or_else(|| anyhow::anyhow!("pin comment '{comment_id}' not found"))?;
            pin.resolved = resolved;
            let out = pin.clone();
            ws.save()?;
            Ok(out)
        })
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

            let node = ws.require_node_mut(node_id)?;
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

    /// Run the Apple HIG & Geometry Auditor against `node_id`'s stored `tree.json`.
    pub fn audit_node(&self, node_id: &str) -> Result<LayoutAuditReport> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?;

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
                    let node = self.require_node(node_id)?;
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
}

fn is_synthetic_sample_tree(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains("NavigationStackHeader") && s.contains("HeroSummaryCardView"))
        .unwrap_or(false)
}
