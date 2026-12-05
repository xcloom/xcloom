use super::http::{read_file_nofollow_bounded, EngineError};
use super::{MAX_CLASSIFY_DIFFS, MAX_CLASSIFY_TOTAL_BYTES, MAX_SEED_COPY_DEPTH};
use crate::dag::validate_node_id;
use crate::server::{ApiResult, CanvasServerState};
use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use xcloom_branches::{classify_branch_switch_gear, BranchFileDiff, SwitchGear};

#[derive(Debug, Clone, Deserialize)]
pub struct ClassifyBranchRequest {
    #[serde(default)]
    pub diffs: Option<Vec<BranchFileDiff>>,
    #[serde(default)]
    pub node_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassifyBranchResponse {
    pub ok: bool,
    pub switch_gear: SwitchGear,
    pub rationale: String,
    pub diff_count: usize,
}

fn rationale_for_gear(gear: &SwitchGear, diff_count: usize) -> String {
    match gear {
        SwitchGear::InProcessDylib => format!(
            "Classified {diff_count} diff(s) as in_process_dylib: no stored-property layout changes or capability/extension changes detected."
        ),
        SwitchGear::IncrementalOta { reasons, .. } => format!(
            "Classified {diff_count} diff(s) as incremental_ota (rebuild, install and relaunch): {}",
            reasons.join("; ")
        ),
    }
}

fn collect_node_diffs_against_root(
    root_dir: &Path,
    node_dir: &Path,
) -> Result<Vec<BranchFileDiff>, EngineError> {
    fn walk_files(
        base: &Path,
        cur: &Path,
        depth: usize,
        out: &mut BTreeSet<String>,
    ) -> Result<(), EngineError> {
        if depth > MAX_SEED_COPY_DEPTH || out.len() >= MAX_CLASSIFY_DIFFS {
            return Ok(());
        }
        let entries = match fs::read_dir(cur) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };
        for entry in entries {
            let entry = entry.map_err(|e| EngineError::Internal(format!("read_dir: {e}")))?;
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s == ".git" || name_s == ".xcloom" || name_s == ".velox" || name_s == ".build" {
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| EngineError::Internal(format!("stat '{}': {e}", path.display())))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk_files(base, &path, depth + 1, out)?;
            } else if meta.is_file() {
                let lower = name_s.to_ascii_lowercase();
                if (lower.ends_with(".swift")
                    || lower.ends_with(".entitlements")
                    || lower == "info.plist"
                    || lower.ends_with(".plist"))
                    && let Ok(rel) = path.strip_prefix(base)
                {
                    out.insert(rel.to_string_lossy().replace('\\', "/"));
                    if out.len() >= MAX_CLASSIFY_DIFFS {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    let mut rel_paths = BTreeSet::new();
    walk_files(root_dir, root_dir, 0, &mut rel_paths)?;
    walk_files(node_dir, node_dir, 0, &mut rel_paths)?;

    let mut diffs = Vec::new();
    let mut total_bytes = 0usize;
    for rel in rel_paths {
        let base_path = root_dir.join(&rel);
        let branch_path = node_dir.join(&rel);
        let base_bytes = if base_path.exists() {
            match read_file_nofollow_bounded(&base_path, 512 * 1024) {
                Ok(b) => Some(b),
                Err(EngineError::NotFound(_)) => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let branch_bytes = if branch_path.exists() {
            match read_file_nofollow_bounded(&branch_path, 512 * 1024) {
                Ok(b) => Some(b),
                Err(EngineError::NotFound(_)) => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        if base_bytes == branch_bytes {
            continue;
        }
        let base_contents = base_bytes.and_then(|b| String::from_utf8(b).ok());
        let branch_contents = branch_bytes.and_then(|b| String::from_utf8(b).ok());
        total_bytes = total_bytes
            .saturating_add(base_contents.as_ref().map_or(0, String::len))
            .saturating_add(branch_contents.as_ref().map_or(0, String::len));
        if total_bytes > MAX_CLASSIFY_TOTAL_BYTES {
            return Err(EngineError::PayloadTooLarge(format!(
                "collected node diffs exceeded {MAX_CLASSIFY_TOTAL_BYTES} bytes"
            )));
        }
        diffs.push(BranchFileDiff {
            path: rel,
            base_contents,
            branch_contents,
            target_extension: None,
        });
    }
    Ok(diffs)
}

pub(super) async fn handle_branches_classify(
    State(state): State<CanvasServerState>,
    Json(req): Json<ClassifyBranchRequest>,
) -> ApiResult<Json<ClassifyBranchResponse>> {
    let diffs = if let Some(diffs) = req.diffs {
        if diffs.len() > MAX_CLASSIFY_DIFFS {
            return Err(EngineError::PayloadTooLarge(format!(
                "diff count {} exceeds maximum {MAX_CLASSIFY_DIFFS}",
                diffs.len()
            ))
            .into_api_error());
        }
        let total_bytes: usize = diffs
            .iter()
            .map(|d| {
                d.path.len()
                    + d.base_contents.as_ref().map_or(0, String::len)
                    + d.branch_contents.as_ref().map_or(0, String::len)
            })
            .sum();
        if total_bytes > MAX_CLASSIFY_TOTAL_BYTES {
            return Err(EngineError::PayloadTooLarge(format!(
                "total diff payload {total_bytes} bytes exceeds maximum {MAX_CLASSIFY_TOTAL_BYTES}"
            ))
            .into_api_error());
        }
        diffs
    } else if let Some(node_id) = req.node_id {
        validate_node_id(&node_id)
            .map_err(|e| EngineError::BadRequest(format!("{e:#}")).into_api_error())?;
        let (root_dir, node_dir) = {
            let ws = state.workspace().lock().await;
            let root_id = ws.graph().root_node_id.clone();
            let root_node = ws.get_node(&root_id).ok_or_else(|| {
                EngineError::NotFound("root canvas node not found".into()).into_api_error()
            })?;
            let target_node = ws.get_node(&node_id).ok_or_else(|| {
                EngineError::NotFound(format!("node '{node_id}' not found")).into_api_error()
            })?;
            (
                root_node.worktree_dir.clone(),
                target_node.worktree_dir.clone(),
            )
        };
        tokio::task::spawn_blocking(move || collect_node_diffs_against_root(&root_dir, &node_dir))
            .await
            .map_err(|e| {
                EngineError::Internal(format!("classify task failed: {e}")).into_api_error()
            })?
            .map_err(EngineError::into_api_error)?
    } else {
        return Err(EngineError::BadRequest(
            "branches/classify requires either 'diffs' or 'node_id'".into(),
        )
        .into_api_error());
    };

    let diff_count = diffs.len();
    let switch_gear = classify_branch_switch_gear(&diffs);
    let rationale = rationale_for_gear(&switch_gear, diff_count);
    Ok(Json(ClassifyBranchResponse {
        ok: true,
        switch_gear,
        rationale,
        diff_count,
    }))
}
