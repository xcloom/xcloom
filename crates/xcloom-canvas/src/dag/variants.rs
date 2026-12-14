//! Prompt-driven AI variant runs, confined worktree source editing, hot-patch staging,
//! direct-engine variant builds, and SwiftUI modifier inspection/rewriting.

use super::git_fs::{
    collect_swift_files_confined, compute_git_diff_stat, compute_tree_diff_stat,
    git_has_head_commit, is_git_repo, posix_single_quote, resolve_confined_worktree_path,
    validate_node_id,
};
use super::types::{content_fingerprint, merge_hot_patch_layout_check};
use super::{
    BranchAxis, CanvasWorkspace, DiffStat, FrameNode, PreparedHotPatch, PreparedVariantRun,
    VariantRunOutcome, MAX_EDITABLE_FILE_BYTES, OPEN_SOURCE_REUSE_PROMPT_DIRECTIVE,
};
use crate::direct_bridge::{
    canvas_direct_cas_dir, canvas_node_direct_work_dir, parse_canvas_build_platform,
    CanvasNodeDirectBuildOutcome, CanvasNodeDirectBuildRequest, PreparedDirectNodeBuild,
};
use crate::hot_reload::{
    detect_stored_property_layout_change, HotPatchCompileRequest, HotPatchCompileResult,
};
use crate::modifiers::{
    parse_swiftui_modifiers, rewrite_swiftui_modifier, ModifierRewriteRequest, SwiftUiModifier,
};
use anyhow::{bail, Context, Result};
use std::fs;
use xcloom_core::diagnostics::CompilerDiagnostic;

impl CanvasWorkspace {
    /// CoW-fork `1..=count` parallel `Variant` nodes seeded with `prompt` (plus any unresolved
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
            let node = ws.require_node_mut(node_id)?;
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
            let node = ws.require_node_mut(&outcome.node_id)?;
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
        self.locked(|ws| {
            validate_node_id(parent_id)?;
            let clean_prompt = prompt.trim();
            if clean_prompt.is_empty() {
                bail!("variant prompt must not be empty");
            }
            let n_variants = count.clamp(1, 12);
            let parent = ws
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
            let audit_context = ws
                .audit_node(parent_id)
                .map(|rep| rep.to_critique_prompt_block())
                .unwrap_or_default();
            let reuse_context =
                format!("\n[Open-Source & Native API Reuse: {OPEN_SOURCE_REUSE_PROMPT_DIRECTIVE}]");
            let effective_prompt =
                format!("{clean_prompt}{pin_context}{audit_context}{reuse_context}");

            let cmd_tpl = agent_cmd.map(str::trim).filter(|s| !s.is_empty());
            let mut spawned = Vec::with_capacity(n_variants);
            let mut runs = Vec::new();
            for idx in 0..n_variants {
                let lbl = if n_variants == 1 {
                    format!("{} · AI Variant", parent.label)
                } else {
                    format!("{} · AI Variant {}", parent.label, idx + 1)
                };
                let child = ws.fork_node(parent_id, Some(&lbl), BranchAxis::Variant, None, None)?;
                let child_id = child.id.clone();
                let n_mut = ws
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
            ws.save()?;
            Ok((spawned, runs))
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
            let node = self.require_node(node_id)?;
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
        mut res: HotPatchCompileResult,
        diff_stat: DiffStat,
    ) -> Result<HotPatchCompileResult> {
        self.locked(|ws| {
            let node_id = &prepared.node_id;
            let merged_layout =
                merge_hot_patch_layout_check(res.layout_check.take(), &prepared.layout_check);
            let needs_full_rebuild = merged_layout.requires_full_rebuild || res.relaunch_required();
            res.layout_check = Some(merged_layout);
            if res.succeeded {
                if let Some(n_mut) = ws.get_node_mut(node_id) {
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
                let _ = ws.save_node_version_checkpoint(node_id, Some(res.compile_ms));
            } else if let Some(n_mut) = ws.get_node_mut(node_id) {
                n_mut.diff_stat = diff_stat;
                n_mut.last_diagnostics = res.diagnostics.clone();
                n_mut.status = "compile_error".to_string();
                if let Some(bytes) = prepared.prev_png {
                    let _ = fs::write(&n_mut.frame_png_path, bytes);
                }
            }
            ws.save()?;
            Ok(res)
        })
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

    /// Read a text file strictly confined inside `node_id`'s `worktree_dir`.
    pub fn read_node_file(&self, node_id: &str, rel_path: &str) -> Result<String> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?;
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
        self.locked(|ws| {
            validate_node_id(node_id)?;
            if content.len() as u64 > MAX_EDITABLE_FILE_BYTES {
                bail!("patch content for '{rel_path}' exceeds 16 MiB editor cap");
            }
            let worktree_dir = ws.require_node(node_id)?.worktree_dir.clone();
            let target = resolve_confined_worktree_path(&worktree_dir, rel_path, true)?;
            fs::write(&target, content).with_context(|| format!("writing {rel_path}"))?;
            let _ = ws.refresh_node_diff_stat(node_id)?;
            Ok(())
        })
    }

    /// List all relative `.swift` source files inside `node_id`'s `worktree_dir`.
    pub fn list_node_swift_files(&self, node_id: &str) -> Result<Vec<String>> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?;
        let mut out = Vec::new();
        collect_swift_files_confined(&node.worktree_dir, &node.worktree_dir, &mut out)?;
        out.sort();
        Ok(out)
    }

    /// Recompute `DiffStat` (`files_changed`, `insertions`, `deletions`) for `node_id`.
    pub fn refresh_node_diff_stat(&mut self, node_id: &str) -> Result<DiffStat> {
        self.locked(|ws| {
            validate_node_id(node_id)?;
            let (worktree_dir, is_root) = {
                let node = ws.require_node(node_id)?;
                (node.worktree_dir.clone(), node.id == ws.graph.root_node_id)
            };

            let stat = if is_git_repo(&worktree_dir) && git_has_head_commit(&worktree_dir) {
                compute_git_diff_stat(&worktree_dir)
            } else if is_root {
                DiffStat::clean()
            } else {
                compute_tree_diff_stat(&ws.repo_root, &worktree_dir)?
            };

            if let Some(node) = ws.get_node_mut(node_id) {
                node.diff_stat = stat.clone();
            }
            ws.save()?;
            Ok(stat)
        })
    }

    /// Stage a direct-engine variant build unit so `build_macos_direct` executes outside the lock,
    /// sharing `<canvas_dir>/direct-cas` across all forked variant worktrees.
    pub fn prepare_direct_build(
        &self,
        node_id: &str,
        req: &CanvasNodeDirectBuildRequest,
    ) -> Result<PreparedDirectNodeBuild> {
        validate_node_id(node_id)?;
        let node = self.require_node(node_id)?;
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
            let node = ws.require_node_mut(node_id)?;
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
}
