//! C-1 resource hot-routing delivery, `resource_stack_full` cumulative recovery, and `.xcstrings`
//! snapshot tracking for `xcloom preview --live`.

use super::{
    artifacts, compile_resource_failed, hot_index_baseline_uuid, PatchObjectFiles,
    PendingMixedResource, PreviewHotTunnelBackend, ReadyHotPatch,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::process_guard::CancelToken;
use xcloom_direct::{DirectResourceChangeFile, DirectResourceHotOutcome};
use xcloom_pack::live_preview::{DeliveryReport, ErrorPhase, LinkAck, LiveCompileOutcome};
use xcloom_sim::TunnelPayloadKind;

pub(super) fn snapshot_repo_xcstrings(repo_root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![repo_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                let name = ent.file_name();
                if xcloom_core::config::is_ignored_workspace_dir(&name.to_string_lossy()) {
                    continue;
                }
                stack.push(p);
            } else if meta.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("xcstrings"))
                && let Ok(bytes) = xcloom_core::fs_safe::read_bounded_regular_bytes(
                    &p,
                    16 * 1024 * 1024,
                    Some(repo_root),
                )
            {
                out.insert(p, bytes);
            }
        }
    }
    out
}

pub(super) fn refresh_xcstrings_snapshots(
    repo_root: &Path,
    snapshots: &mut BTreeMap<PathBuf, Vec<u8>>,
    touched: &[PathBuf],
) {
    for p in touched {
        if !p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcstrings"))
        {
            continue;
        }
        if let Ok(bytes) =
            xcloom_core::fs_safe::read_bounded_regular_bytes(p, 16 * 1024 * 1024, Some(repo_root))
        {
            snapshots.insert(p.clone(), bytes);
        } else {
            snapshots.remove(p);
        }
    }
}

/// Merge any unapplied pending resource files (non-destructively cloned so non-success compile,
/// cancel, or delivery paths never strand/drop them) into an incoming resource batch, refreshing
/// on-disk existence for older pending paths while letting incoming changes override same paths.
pub(super) fn merge_pending_resource_files(
    unapplied: &BTreeMap<PathBuf, DirectResourceChangeFile>,
    pending: Option<&PendingMixedResource>,
    incoming: Vec<DirectResourceChangeFile>,
) -> Vec<DirectResourceChangeFile> {
    let mut merged: BTreeMap<PathBuf, DirectResourceChangeFile> = BTreeMap::new();
    for ch in unapplied.values() {
        let is_deletion = !ch.path.exists();
        merged.insert(
            ch.path.clone(),
            DirectResourceChangeFile {
                path: ch.path.clone(),
                is_deletion,
                previous_xcstrings_json: ch.previous_xcstrings_json.clone(),
            },
        );
    }
    if let Some(p) = pending {
        for ch in &p.files {
            let is_deletion = !ch.path.exists();
            merged.insert(
                ch.path.clone(),
                DirectResourceChangeFile {
                    path: ch.path.clone(),
                    is_deletion,
                    previous_xcstrings_json: ch.previous_xcstrings_json.clone(),
                },
            );
        }
    }
    for ch in incoming {
        merged.insert(ch.path.clone(), ch);
    }
    merged.into_values().collect()
}

impl PreviewHotTunnelBackend {
    fn expand_with_pending_and_cumulative(
        &self,
        incoming: Vec<DirectResourceChangeFile>,
    ) -> Vec<DirectResourceChangeFile> {
        let merged = merge_pending_resource_files(
            &self.unapplied_resource_files,
            self.pending_mixed_resource.as_ref(),
            incoming,
        );
        if self.needs_cumulative_repush && !self.session_modified_resources.is_empty() {
            crate::hot_resource_reload::cumulative_session_resource_changes(
                &self.session_modified_resources,
                &merged,
            )
        } else {
            merged
        }
    }

    /// Record delivered resource paths on success, removing delivered paths from
    /// `unapplied_resource_files` / `pending_mixed_resource` ONLY after delivery succeeded, and
    /// clearing `needs_cumulative_repush` only when the delivered batch was cumulative or covered
    /// every path in `session_modified_resources`.
    pub(super) fn mark_resource_files_delivered(
        &mut self,
        delivered: &[DirectResourceChangeFile],
        was_cumulative: bool,
    ) {
        for ch in delivered {
            self.session_modified_resources
                .insert(ch.path.clone(), ch.is_deletion);
            self.unapplied_resource_files.remove(&ch.path);
        }
        if was_cumulative
            || self
                .session_modified_resources
                .keys()
                .all(|p| delivered.iter().any(|d| d.path == *p))
        {
            self.needs_cumulative_repush = false;
        }
        if let Some(mut pending) = self.pending_mixed_resource.take() {
            pending
                .files
                .retain(|pf| !delivered.iter().any(|d| d.path == pf.path));
            if !pending.files.is_empty() {
                self.pending_mixed_resource = Some(pending);
            }
        }
    }

    /// Stage the resource portion of a mixed Swift+resource or deleted-Swift+resource batch.
    /// Returns `Some(outcome)` if resource compilation failed or requires a full rebuild.
    pub(super) fn stage_mixed_resource_batch(
        &mut self,
        generation: u64,
        resource_files: Vec<DirectResourceChangeFile>,
        compile_t0: Instant,
    ) -> Option<LiveCompileOutcome<ReadyHotPatch>> {
        if resource_files.is_empty() {
            return None;
        }
        if self.needs_cumulative_repush && self.session_modified_resources.is_empty() {
            return Some(LiveCompileOutcome::NeedsFullRebuild {
                compile_ms: compile_t0.elapsed().as_millis() as u64,
                reason: "previous resource overlay reset requires cumulative repush, but session history is unavailable; full rebuild required".into(),
            });
        }
        let merged_files = self.expand_with_pending_and_cumulative(resource_files);
        let repo = self.repo_real.clone();
        let baseline_uuid = match hot_index_baseline_uuid(&self.work_dir) {
            Ok(u) => u,
            Err(err) => {
                return Some(compile_resource_failed(
                    compile_t0.elapsed().as_millis() as u64,
                    ErrorPhase::Compile,
                    format!("{err:#}"),
                    &repo,
                ));
            }
        };
        match crate::hot_resource_reload::build_direct_resource_patch_from_work_dir(
            &self.work_dir,
            "ios",
            generation,
            baseline_uuid.as_str(),
            &merged_files,
            &self.xcstrings_snapshots,
            None,
        ) {
            Ok(DirectResourceHotOutcome::PatchReady {
                wire_bundle_bytes, ..
            }) => {
                self.pending_mixed_resource = Some(PendingMixedResource {
                    generation,
                    bytes: wire_bundle_bytes,
                    files: merged_files,
                    retries: 0,
                });
                None
            }
            Ok(DirectResourceHotOutcome::RequiresFullRebuild { blocking }) => {
                Some(LiveCompileOutcome::NeedsFullRebuild {
                    compile_ms: compile_t0.elapsed().as_millis() as u64,
                    reason: crate::hot_resource_reload::format_blocking_reasons(&blocking),
                })
            }
            Err(err) => Some(compile_resource_failed(
                compile_t0.elapsed().as_millis() as u64,
                ErrorPhase::Compile,
                format!("{err:#}"),
                &repo,
            )),
        }
    }

    /// Compile a resource-only watch batch into an `XCLRP1` `ReadyHotPatch`.
    pub(super) fn compile_resource_only_batch(
        &mut self,
        generation: u64,
        resource_files: Vec<DirectResourceChangeFile>,
        cancel: &CancelToken,
        compile_t0: Instant,
    ) -> LiveCompileOutcome<ReadyHotPatch> {
        if self.needs_cumulative_repush && self.session_modified_resources.is_empty() {
            return LiveCompileOutcome::NeedsFullRebuild {
                compile_ms: compile_t0.elapsed().as_millis() as u64,
                reason: "previous resource overlay reset requires cumulative repush, but session history is unavailable; full rebuild required".into(),
            };
        }
        let merged_files = self.expand_with_pending_and_cumulative(resource_files);
        let repo = self.repo_real.clone();
        let baseline_uuid = match hot_index_baseline_uuid(&self.work_dir) {
            Ok(u) => u,
            Err(err) => {
                return compile_resource_failed(
                    compile_t0.elapsed().as_millis() as u64,
                    ErrorPhase::Compile,
                    format!("{err:#}"),
                    &repo,
                );
            }
        };
        if cancel.is_canceled() {
            return LiveCompileOutcome::Canceled;
        }
        let touched_xcstrings: Vec<PathBuf> = merged_files.iter().map(|c| c.path.clone()).collect();
        let res = crate::hot_resource_reload::build_direct_resource_patch_from_work_dir(
            &self.work_dir,
            "ios",
            generation,
            baseline_uuid.as_str(),
            &merged_files,
            &self.xcstrings_snapshots,
            None,
        );
        let compile_ms = compile_t0.elapsed().as_millis() as u64;
        if cancel.is_canceled() {
            return LiveCompileOutcome::Canceled;
        }
        match res {
            Ok(DirectResourceHotOutcome::PatchReady {
                wire_bundle_bytes, ..
            }) => {
                self.staged_resource_batch = Some((generation, merged_files));
                LiveCompileOutcome::Ready {
                    compile_ms,
                    patch: ReadyHotPatch {
                        dylib_bytes: wire_bundle_bytes,
                        index_additions: Vec::new(),
                        objects: PatchObjectFiles::new(Vec::new()),
                        is_resource_patch: true,
                        touched_xcstrings,
                    },
                }
            }
            Ok(DirectResourceHotOutcome::RequiresFullRebuild { blocking }) => {
                LiveCompileOutcome::NeedsFullRebuild {
                    compile_ms,
                    reason: crate::hot_resource_reload::format_blocking_reasons(&blocking),
                }
            }
            Err(err) => {
                compile_resource_failed(compile_ms, ErrorPhase::Compile, format!("{err:#}"), &repo)
            }
        }
    }

    /// Deliver one standalone C-1 resource patch (`XCLRP1`) over the E2EE tunnel, recovering from
    /// `resource_stack_full` via the canonical build-first -> verified-reset -> cumulative-push
    /// state machine.
    pub(super) async fn deliver_resource_bundle(
        &mut self,
        generation: u64,
        bytes: &[u8],
        current_changes: &[DirectResourceChangeFile],
    ) -> DeliveryReport {
        let t0 = Instant::now();
        let mut report = self.push_single_resource_bundle(generation, bytes).await;
        if let Some((_, ref err_msg)) = report.resource_failure
            && crate::hot_resource_reload::is_resource_stack_full_error(err_msg)
        {
            struct PreviewTunnelTransport<'a> {
                backend: &'a mut PreviewHotTunnelBackend,
                generation: u64,
            }
            impl crate::hot_resource_reload::ResourceStackRecoveryTransport for PreviewTunnelTransport<'_> {
                type Applied = DeliveryReport;
                async fn reset_resources(&mut self) -> anyhow::Result<()> {
                    let (answer, _) = self
                        .backend
                        .push_tunnel_payload(
                            TunnelPayloadKind::ControlJson,
                            None,
                            br#"{"cmd":"reload_resources","reset":true}"#,
                        )
                        .await?;
                    if !answer.ack.ok || answer.ack.persisted_clear != Some(true) {
                        anyhow::bail!(
                            "device did not confirm persisted resource overlay reset (ok={}, persisted_clear={:?}, error={:?})",
                            answer.ack.ok,
                            answer.ack.persisted_clear,
                            answer.ack.error
                        );
                    }
                    Ok(())
                }
                async fn push_cumulative(
                    &mut self,
                    wire_bundle_bytes: &[u8],
                ) -> anyhow::Result<crate::hot_resource_reload::StackFullPushResult<DeliveryReport>>
                {
                    let cum_rep = self
                        .backend
                        .push_single_resource_bundle(self.generation, wire_bundle_bytes)
                        .await;
                    if let Some((_, ref err_msg)) = cum_rep.resource_failure {
                        if crate::hot_resource_reload::is_resource_stack_full_error(err_msg) {
                            return Ok(crate::hot_resource_reload::StackFullPushResult::StackFull);
                        }
                        anyhow::bail!("{err_msg}");
                    }
                    if let Some((_, ref err_msg)) = cum_rep.failure {
                        anyhow::bail!("{err_msg}");
                    }
                    Ok(crate::hot_resource_reload::StackFullPushResult::Applied(
                        cum_rep,
                    ))
                }
            }
            let work_dir = self.work_dir.clone();
            let xcstrings = self.xcstrings_snapshots.clone();
            let session_modified = self.session_modified_resources.clone();
            let recovery_gen = generation.saturating_add(1);
            let mut transport = PreviewTunnelTransport {
                backend: self,
                generation,
            };
            let recovery = crate::hot_resource_reload::recover_from_resource_stack_full(
                &mut transport,
                true,
                &session_modified,
                current_changes,
                |cumulative| async move {
                    let base_uuid = hot_index_baseline_uuid(&work_dir)?;
                    crate::hot_resource_reload::build_direct_resource_patch_from_work_dir(
                        &work_dir,
                        "ios",
                        recovery_gen,
                        base_uuid.as_str(),
                        &cumulative,
                        &xcstrings,
                        None,
                    )
                },
            )
            .await;
            match recovery {
                crate::hot_resource_reload::StackFullRecoveryOutcome::Recovered {
                    applied, ..
                } => {
                    report = applied;
                }
                crate::hot_resource_reload::StackFullRecoveryOutcome::EscalateFullRebuild {
                    reason,
                    reset_sent,
                    ..
                } => {
                    if reset_sent {
                        self.needs_cumulative_repush = true;
                        for ch in current_changes {
                            self.session_modified_resources
                                .insert(ch.path.clone(), ch.is_deletion);
                        }
                    }
                    report.acks.clear();
                    report.resource_failure = Some((ErrorPhase::Delivery, reason.clone()));
                    report.resource_needs_full_rebuild = Some(reason);
                }
            }
            if report.resource_failure.is_none() && report.failure.is_none() {
                self.mark_resource_files_delivered(current_changes, true);
            } else {
                report.retry_resource_files =
                    self.unapplied_resource_files.keys().cloned().collect();
            }
            report.roundtrip_ms = t0.elapsed().as_millis() as u64;
            return report;
        }
        if report.resource_failure.is_none() && report.failure.is_none() {
            self.mark_resource_files_delivered(current_changes, false);
        } else {
            report.retry_resource_files = self.unapplied_resource_files.keys().cloned().collect();
        }
        report.roundtrip_ms = t0.elapsed().as_millis() as u64;
        report
    }

    async fn push_single_resource_bundle(
        &mut self,
        generation: u64,
        bytes: &[u8],
    ) -> DeliveryReport {
        let mut report = DeliveryReport::default();
        match self
            .push_tunnel_payload(TunnelPayloadKind::ResourcePatch, None, bytes)
            .await
        {
            Err(err) => {
                let msg = format!("{err:#}");
                let err =
                    crate::tunnel_cli::rotation::on_room_gone(&self.device_gate.state_paths, err);
                let phase = if artifacts::is_ack_timeout(&err) {
                    ErrorPhase::Timeout
                } else {
                    ErrorPhase::Delivery
                };
                report.resource_failure = Some((phase, msg));
            }
            Ok((answer, segments)) => {
                report.device = answer.device.clone();
                if !answer.ack.ok {
                    let kind_prefix = answer
                        .ack
                        .error_kind
                        .as_deref()
                        .filter(|k| !k.trim().is_empty())
                        .map(|k| format!("{k}: "))
                        .unwrap_or_default();
                    let detail = answer
                        .ack
                        .error
                        .clone()
                        .filter(|e| !e.trim().is_empty())
                        .unwrap_or_else(|| "the device refused the resource patch".into());
                    let msg = if !kind_prefix.is_empty() && !detail.contains(&kind_prefix) {
                        format!("{kind_prefix}{detail}")
                    } else {
                        detail
                    };
                    report.resource_failure =
                        Some((answer.phase.unwrap_or(ErrorPhase::Dlopen), msg));
                } else if answer.ack.kind != xcloom_sim::tunnel_client::ACK_KIND_RESOURCES_RELOADED
                {
                    report.resource_failure = Some((
                        ErrorPhase::Delivery,
                        format!(
                            "unexpected device receipt kind '{}' for resource patch (expected '{}')",
                            answer.ack.kind,
                            xcloom_sim::tunnel_client::ACK_KIND_RESOURCES_RELOADED
                        ),
                    ));
                } else {
                    report.acks.push(LinkAck {
                        generation,
                        rebound_swift: 0,
                        rebound_objc: 0,
                        segments,
                    });
                }
            }
        }
        report
    }
}
