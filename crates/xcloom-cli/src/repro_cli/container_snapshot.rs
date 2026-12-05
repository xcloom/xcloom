//! Simulator app container snapshot/restore, runtime operations seam, and the rollback guard.

use super::*;
use anyhow::{bail, Context, Result};
#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "macos")]
use std::time::Instant;
use xcloom_repro::clone_or_copy_entry;
#[cfg(target_os = "macos")]
use xcloom_repro::compile_repro_shim_dylib_for_platform;
#[cfg(target_os = "macos")]
use xcloom_sim::runtime_launch::{
    export_all_sim_user_defaults, import_or_delete_sim_user_defaults_domain,
    list_container_user_defaults_domains, resolve_sim_app_data_container,
    sync_all_sim_user_defaults_from_snapshot,
};
#[cfg(target_os = "macos")]
use xcloom_sim::{hydrate_container_dir, HydrationReport};
#[cfg(target_os = "macos")]
use xcloom_sim::{list_sim_devices, MachOBuildPlatform};

/// Simulator metadata attached to `ContainerSnapshotBackup` so failure recovery commands include
/// `simctl terminate`, `rm -rf` of container subdirs, `ditto`, and `cfprefsd` restore across all
/// captured container preference domains.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct RecoverySimContext {
    pub(crate) udid: String,
    pub(crate) bundle_id: String,
    pub(crate) baseline_dir: PathBuf,
    pub(crate) captured_domains: Vec<String>,
}

/// Full pre-hydration snapshot of a simulator app Data container (`Documents/`, `Library/`, `tmp/`)
/// backed by APFS `clonefile(2)` (with copy fallback) so any failure or `--restore` restores the
/// user's original container byte-for-byte.
///
/// Container subdirectories live strictly under `<backup_root>/container-backup/{Documents,Library,tmp}`
/// while any captured `cfprefsd` baseline plist lives in the sibling `<backup_root>/cfprefsd-baseline/`
/// directory so `ditto` NEVER copies baseline metadata into the container root.
///
/// If `restore()` fails at any point, the backup directory is persisted on disk (`.keep()`) and
/// the error includes both the preserved path and a complete, executable manual recovery command.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct ContainerSnapshotBackup {
    container_root: PathBuf,
    backup_dir: Option<tempfile::TempDir>,
    pub(super) persisted_backup_path: Option<PathBuf>,
    captured_subs: Vec<(&'static str, bool)>,
    sim_ctx: Option<RecoverySimContext>,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl ContainerSnapshotBackup {
    pub(crate) fn capture(container_root: &Path) -> Result<Self> {
        let root_meta = fs::symlink_metadata(container_root)
            .with_context(|| format!("stat container root {}", container_root.display()))?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            bail!(
                "container root is not a real non-symlink directory: {}",
                container_root.display()
            );
        }

        let backup_dir = tempfile::tempdir().context("creating container snapshot backup dir")?;
        let container_backup_root = backup_dir.path().join("container-backup");
        fs::create_dir(&container_backup_root).with_context(|| {
            format!(
                "creating container backup subtree {}",
                container_backup_root.display()
            )
        })?;

        let mut captured_subs = Vec::with_capacity(3);
        for sub in ["Documents", "Library", "tmp"] {
            let src = container_root.join(sub);
            match fs::symlink_metadata(&src) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    captured_subs.push((sub, false));
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("stat container subdir {}", src.display()));
                }
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to snapshot symlink container subdirectory '{}'",
                            src.display()
                        );
                    }
                    if !meta.is_dir() {
                        bail!(
                            "expected directory at container subdirectory '{}'",
                            src.display()
                        );
                    }
                    let dst = container_backup_root.join(sub);
                    let _used_clonefile = clone_or_copy_entry(&src, &dst).with_context(|| {
                        format!("snapshotting {} -> {}", src.display(), dst.display())
                    })?;
                    captured_subs.push((sub, true));
                }
            }
        }

        Ok(Self {
            container_root: container_root.to_path_buf(),
            backup_dir: Some(backup_dir),
            persisted_backup_path: None,
            captured_subs,
            sim_ctx: None,
        })
    }

    pub(crate) fn set_recovery_sim_context(&mut self, ctx: RecoverySimContext) {
        self.sim_ctx = Some(ctx);
    }

    pub(super) fn backup_root_path(&self) -> Option<&Path> {
        if let Some(ref td) = self.backup_dir {
            Some(td.path())
        } else {
            self.persisted_backup_path.as_deref()
        }
    }

    fn container_backup_dir(&self) -> Option<PathBuf> {
        self.backup_root_path().map(|p| p.join("container-backup"))
    }

    #[cfg(target_os = "macos")]
    fn cfprefsd_baseline_dir(&self) -> Option<PathBuf> {
        self.backup_root_path().map(|p| p.join("cfprefsd-baseline"))
    }

    /// Persist the backup directory so dropping `ContainerSnapshotBackup` never deletes it.
    pub(crate) fn persist_for_recovery(&mut self) -> Option<PathBuf> {
        if let Some(td) = self.backup_dir.take() {
            let kept = td.keep();
            self.persisted_backup_path = Some(kept.clone());
            return Some(kept);
        }
        self.persisted_backup_path.clone()
    }

    fn build_manual_recovery_command(&self, kept_root: &Path) -> String {
        let mut steps: Vec<String> = Vec::new();
        if let Some(ref ctx) = self.sim_ctx {
            steps.push(format!(
                "(xcrun simctl terminate {} {} >/dev/null 2>&1 || true)",
                shell_single_quote(&ctx.udid),
                shell_single_quote(&ctx.bundle_id)
            ));
        }

        let rm_targets: Vec<String> = ["Documents", "Library", "tmp"]
            .iter()
            .map(|sub| shell_single_quote(&self.container_root.join(sub).display().to_string()))
            .collect();
        steps.push(format!("rm -rf {}", rm_targets.join(" ")));

        let container_backup = kept_root.join("container-backup");
        for &(sub, existed_before) in &self.captured_subs {
            if existed_before {
                let src = container_backup.join(sub);
                let dst = self.container_root.join(sub);
                steps.push(format!(
                    "ditto {} {}",
                    shell_single_quote(&src.display().to_string()),
                    shell_single_quote(&dst.display().to_string())
                ));
            }
        }

        if let Some(ref ctx) = self.sim_ctx {
            let udid_q = shell_single_quote(&ctx.udid);
            let prefs_dir = self.container_root.join("Library").join("Preferences");
            if ctx.captured_domains.is_empty() {
                let domain_q = shell_single_quote(
                    &prefs_dir
                        .join(format!("{}.plist", ctx.bundle_id))
                        .display()
                        .to_string(),
                );
                steps.push(format!(
                    "(xcrun simctl spawn {udid_q} defaults delete {domain_q} >/dev/null 2>&1 || true) && rm -f {domain_q}"
                ));
            } else {
                for domain in &ctx.captured_domains {
                    let domain_q = shell_single_quote(
                        &prefs_dir
                            .join(format!("{domain}.plist"))
                            .display()
                            .to_string(),
                    );
                    let baseline_q = shell_single_quote(
                        &ctx.baseline_dir
                            .join(format!("{domain}.plist"))
                            .display()
                            .to_string(),
                    );
                    steps.push(format!(
                        "xcrun simctl spawn {udid_q} defaults import {domain_q} {baseline_q}"
                    ));
                }
                if !ctx.captured_domains.iter().any(|d| d == &ctx.bundle_id) {
                    let domain_q = shell_single_quote(
                        &prefs_dir
                            .join(format!("{}.plist", ctx.bundle_id))
                            .display()
                            .to_string(),
                    );
                    steps.push(format!(
                        "(xcrun simctl spawn {udid_q} defaults delete {domain_q} >/dev/null 2>&1 || true) && rm -f {domain_q}"
                    ));
                }
            }
        }

        steps.join(" && ")
    }

    fn format_restore_failure(&mut self, cause: anyhow::Error) -> anyhow::Error {
        let kept = self.persist_for_recovery();
        match kept {
            Some(path) => {
                let cmd = self.build_manual_recovery_command(&path);
                anyhow::anyhow!(
                    "{cause:#}; original container backup was PRESERVED at '{}' — recover manually with: {}",
                    path.display(),
                    cmd
                )
            }
            None => anyhow::anyhow!("{cause:#}; container backup directory was already consumed"),
        }
    }

    pub(crate) fn restore(&mut self) -> Result<()> {
        let res = self.restore_inner();
        match res {
            Ok(()) => Ok(()),
            Err(cause) => Err(self.format_restore_failure(cause)),
        }
    }

    fn restore_inner(&self) -> Result<()> {
        let backup_root = self
            .container_backup_dir()
            .ok_or_else(|| anyhow::anyhow!("container backup directory is missing"))?;

        let root_meta = fs::symlink_metadata(&self.container_root)
            .with_context(|| format!("stat container root {}", self.container_root.display()))?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            bail!(
                "refusing to restore into symlink or non-directory container '{}'",
                self.container_root.display()
            );
        }

        for &(sub, existed_before) in &self.captured_subs {
            let dst = self.container_root.join(sub);
            match fs::symlink_metadata(&dst) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("stat container subdir {}", dst.display()));
                }
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to restore through symlink container subdir '{}'",
                            dst.display()
                        );
                    }
                    if meta.is_dir() {
                        fs::remove_dir_all(&dst).with_context(|| {
                            format!("clearing modified container subdir {}", dst.display())
                        })?;
                    } else {
                        fs::remove_file(&dst).with_context(|| {
                            format!("clearing modified container entry {}", dst.display())
                        })?;
                    }
                }
            }
            if existed_before {
                let src = backup_root.join(sub);
                let _used_clonefile = clone_or_copy_entry(&src, &dst).with_context(|| {
                    format!("restoring snapshot {} -> {}", src.display(), dst.display())
                })?;
            }
        }
        Ok(())
    }
}

/// Internal runtime seam so `execute_replay_sim_with_ops` runs the exact production orchestration
/// (shim staging, hydration, rollback guard, loopback HTTP stub lifecycle, wait order, `Drop`
/// panic safety) both on a live iOS Simulator (`LiveReplaySimOps`) and in deterministic T0 tests.
#[cfg(target_os = "macos")]
pub(super) trait ReplaySimRuntimeOps {
    fn verify_user_shim(&self, user_shim: &Path) -> Result<()>;
    fn resolve_booted_container(&self, udid: &str, bundle_id: &str) -> Result<PathBuf>;
    fn terminate_app_best_effort(&self, udid: &str, bundle_id: &str);
    fn prepare_shim_source(&self, user_shim: Option<&Path>, scratch_dir: &Path) -> Result<PathBuf>;
    fn verify_staged_shim(&self, staged_shim: &Path) -> Result<(MachOBuildPlatform, Option<u32>)>;
    fn hydrate_container(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        seed_dir: &Path,
    ) -> Result<HydrationReport>;
    fn capture_cfprefsd_baselines(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        baseline_dir: &Path,
    ) -> Result<Vec<String>>;
    fn sync_cfprefsd_import(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        plist_src: &Path,
    ) -> Result<()>;
    fn sync_cfprefsd_restore(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        baseline_dir: &Path,
        captured_domains: &[String],
    ) -> Result<()>;
    fn launch_app(
        &self,
        udid: &str,
        bundle_id: &str,
        simctl_env: &BTreeMap<String, String>,
        launch_args: &[String],
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<u32>;
    fn replay_breadcrumbs(
        &self,
        udid: &str,
        bundle_id: &str,
        breadcrumbs: &[xcloom_repro::UiBreadcrumb],
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<serde_json::Value>;
    fn wait_for_app_exit(
        &self,
        launched_pid: u32,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<bool>;
}

#[cfg(target_os = "macos")]
pub(super) struct LiveReplaySimOps;

#[cfg(target_os = "macos")]
impl ReplaySimRuntimeOps for LiveReplaySimOps {
    fn verify_user_shim(&self, user_shim: &Path) -> Result<()> {
        let _ver = verify_ios_simulator_shim_dylib(user_shim)?;
        Ok(())
    }

    fn resolve_booted_container(&self, udid: &str, bundle_id: &str) -> Result<PathBuf> {
        let devices = list_sim_devices(false)?;
        let Some(sim_dev) = devices.iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) else {
            bail!("simulator '{udid}' not found among available CoreSimulator devices");
        };
        if !sim_dev.state.eq_ignore_ascii_case("Booted") {
            bail!(
                "simulator '{}' ({udid}) is '{}' (expected Booted); boot it via `xcloom sim boot {udid}` first",
                sim_dev.name,
                sim_dev.state
            );
        }
        resolve_sim_app_data_container(udid, bundle_id).with_context(|| {
            format!("bundle '{bundle_id}' is not installed on booted simulator {udid}")
        })
    }

    fn terminate_app_best_effort(&self, udid: &str, bundle_id: &str) {
        terminate_sim_app_best_effort(udid, bundle_id);
    }

    fn prepare_shim_source(&self, user_shim: Option<&Path>, scratch_dir: &Path) -> Result<PathBuf> {
        if let Some(shim) = user_shim {
            Ok(shim.to_path_buf())
        } else {
            let built_path = scratch_dir.join("libXCLoomReproShim.dylib");
            let built = compile_repro_shim_dylib_for_platform(&built_path, "ios-simulator")?;
            let _ver = verify_ios_simulator_shim_dylib(&built)?;
            Ok(built)
        }
    }

    fn verify_staged_shim(&self, staged_shim: &Path) -> Result<(MachOBuildPlatform, Option<u32>)> {
        let ver = verify_ios_simulator_shim_dylib(staged_shim)?;
        let id = ver.platform.platform_id();
        Ok((ver.platform, id))
    }

    fn hydrate_container(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        seed_dir: &Path,
    ) -> Result<HydrationReport> {
        // Hydrate directly into the single container_path resolved and snapshotted up front
        // (never re-resolving via a second `simctl get_app_container`).
        let counts = hydrate_container_dir(seed_dir, container_path)?;
        Ok(HydrationReport {
            udid: udid.to_string(),
            bundle_id: bundle_id.to_string(),
            container_path: container_path.to_path_buf(),
            hydrated_roots: counts.hydrated_roots,
            files_hydrated: counts.files_hydrated,
            clonefile_count: counts.clonefile_count,
            copy_fallback_count: counts.copy_fallback_count,
        })
    }

    fn capture_cfprefsd_baselines(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        baseline_dir: &Path,
    ) -> Result<Vec<String>> {
        export_all_sim_user_defaults(udid, bundle_id, container_path, baseline_dir, &[])
    }

    fn sync_cfprefsd_import(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        plist_src: &Path,
    ) -> Result<()> {
        import_or_delete_sim_user_defaults_domain(udid, bundle_id, container_path, Some(plist_src))
    }

    fn sync_cfprefsd_restore(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        baseline_dir: &Path,
        captured_domains: &[String],
    ) -> Result<()> {
        let mut existing: Vec<String> =
            list_container_user_defaults_domains(udid, bundle_id, container_path)?;
        for d in captured_domains {
            if !existing.iter().any(|cur| cur == d) {
                existing.push(d.clone());
            }
        }
        let _imported = sync_all_sim_user_defaults_from_snapshot(
            udid,
            bundle_id,
            container_path,
            baseline_dir,
            &existing,
        )?;
        Ok(())
    }

    fn launch_app(
        &self,
        udid: &str,
        bundle_id: &str,
        simctl_env: &BTreeMap<String, String>,
        launch_args: &[String],
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<u32> {
        let (pid, _stdout, _stderr) =
            run_simctl_launch_bounded(udid, bundle_id, simctl_env, launch_args, deadline, cancel)?;
        Ok(pid)
    }

    fn replay_breadcrumbs(
        &self,
        udid: &str,
        bundle_id: &str,
        breadcrumbs: &[xcloom_repro::UiBreadcrumb],
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<serde_json::Value> {
        replay_ui_breadcrumbs_live(udid, bundle_id, breadcrumbs, deadline, cancel)
    }

    fn wait_for_app_exit(
        &self,
        launched_pid: u32,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<bool> {
        wait_for_app_exit_or_window(launched_pid, deadline, cancel)
    }
}

#[cfg(target_os = "macos")]
pub(super) struct ContainerRollbackGuard<'a, O: ReplaySimRuntimeOps + ?Sized> {
    ops: &'a O,
    pub(super) backup: Option<ContainerSnapshotBackup>,
    udid: String,
    bundle_id: String,
    container_path: PathBuf,
    pub(super) baseline_dir: PathBuf,
    captured_domains: Vec<String>,
    cfprefsd_baseline_status: &'static str,
    armed: bool,
}

#[cfg(target_os = "macos")]
impl<'a, O: ReplaySimRuntimeOps + ?Sized> ContainerRollbackGuard<'a, O> {
    pub(super) fn new(
        ops: &'a O,
        mut backup: ContainerSnapshotBackup,
        udid: &str,
        bundle_id: &str,
        container_path: PathBuf,
    ) -> Result<Self> {
        let baseline_dir = backup
            .cfprefsd_baseline_dir()
            .ok_or_else(|| anyhow::anyhow!("container backup directory is missing"))?;
        fs::create_dir_all(&baseline_dir).with_context(|| {
            format!(
                "creating sibling cfprefsd-baseline dir {}",
                baseline_dir.display()
            )
        })?;
        // Fail closed on unexpected cfprefsd baseline capture error (NEVER silently fall back).
        let captured_domains = ops
            .capture_cfprefsd_baselines(udid, bundle_id, &container_path, &baseline_dir)
            .with_context(|| {
                format!("capturing pre-hydration live cfprefsd baseline for {bundle_id} on {udid}")
            })?;
        let cfprefsd_baseline_status = if captured_domains.is_empty() {
            "absent"
        } else {
            "captured_live"
        };
        backup.set_recovery_sim_context(RecoverySimContext {
            udid: udid.to_string(),
            bundle_id: bundle_id.to_string(),
            baseline_dir: baseline_dir.clone(),
            captured_domains: captured_domains.clone(),
        });
        Ok(Self {
            ops,
            backup: Some(backup),
            udid: udid.to_string(),
            bundle_id: bundle_id.to_string(),
            container_path,
            baseline_dir,
            captured_domains,
            cfprefsd_baseline_status,
            armed: true,
        })
    }

    pub(super) fn cfprefsd_baseline_status(&self) -> &'static str {
        self.cfprefsd_baseline_status
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }

    pub(super) fn restore_now(&mut self) -> Result<()> {
        self.armed = false;
        self.ops
            .terminate_app_best_effort(&self.udid, &self.bundle_id);
        if let Some(ref mut backup) = self.backup {
            backup.restore()?;
            if let Err(cf_err) = self.ops.sync_cfprefsd_restore(
                &self.udid,
                &self.bundle_id,
                &self.container_path,
                &self.baseline_dir,
                &self.captured_domains,
            ) {
                let err = backup.format_restore_failure(cf_err);
                return Err(err);
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl<'a, O: ReplaySimRuntimeOps + ?Sized> Drop for ContainerRollbackGuard<'a, O> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        self.ops
            .terminate_app_best_effort(&self.udid, &self.bundle_id);
        if let Some(ref mut backup) = self.backup {
            if let Err(err) = backup.restore() {
                eprintln!("ERROR: xcloom repro replay-sim container rollback failed: {err:#}");
                return;
            }
            if let Err(cf_err) = self.ops.sync_cfprefsd_restore(
                &self.udid,
                &self.bundle_id,
                &self.container_path,
                &self.baseline_dir,
                &self.captured_domains,
            ) {
                let err = backup.format_restore_failure(cf_err);
                eprintln!("ERROR: xcloom repro replay-sim cfprefsd rollback failed: {err:#}");
            }
        }
    }
}
