//! CoreSimulator branch launch interface (`SimSwitchOps`), macOS `simctl launch`
//! process-group cancellation, and live `branch_runtime_init`/`branch_ready` JSONL polling.

#[cfg(target_os = "macos")]
use super::runtime_build::{
    ensure_sim_runtime_dylib, validate_ios_sim_dylib_file, verify_patch_dylib_branch_identity,
};
use super::sim_store::default_branch_sim_lock_dir;
#[cfg(any(target_os = "macos", test))]
use anyhow::bail;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::Result;
use serde_json::Value;
#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(target_os = "macos")]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "macos")]
use std::sync::atomic::Ordering;
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::{Condvar, Mutex};
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;
#[cfg(target_os = "macos")]
use xcloom_core::process_guard::{signal_process_group_and_pid, TerminationSignalGuard};
#[cfg(any(target_os = "macos", test))]
use xcloom_sim::runtime_launch::parse_simctl_launched_pid;
use xcloom_sim::runtime_launch::AppGroupsInspection;
#[cfg(target_os = "macos")]
use xcloom_sim::runtime_launch::{
    export_all_sim_user_defaults, read_sim_app_group_entitlements, resolve_sim_app_data_container,
    sync_all_sim_user_defaults_from_snapshot, sync_all_sim_user_defaults_from_snapshot_lenient,
};
#[cfg(target_os = "macos")]
use xcloom_sim::{build_simctl_launch_env, detect_dyld_load_error, SimInstrumentedLaunchSpec};

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_simctl_launch_pid(stdout: &str, bundle_id: &str) -> Result<u32> {
    if let Some(pid) = parse_simctl_launched_pid(stdout, bundle_id) {
        return Ok(pid);
    }
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some((_, rhs)) = line.rsplit_once(':')
            && let Ok(pid) = rhs.trim().parse::<u32>()
            && pid > 0
        {
            return Ok(pid);
        }
    }
    bail!(
        "failed to parse launched PID from xcrun simctl launch output for '{bundle_id}': {}",
        stdout.trim()
    )
}

pub(super) struct SimLaunchOutcome {
    pub(super) pid: u32,
    pub(super) runtime_evidence: Value,
    pub(super) ready_evidence: Value,
}

pub(super) trait SimSwitchOps {
    fn lock_dir(&self) -> PathBuf {
        default_branch_sim_lock_dir()
    }

    fn validate_input_dylibs(
        &self,
        runtime_dylib: Option<&Path>,
        patch_dylib: Option<&Path>,
        expected_branch: &str,
    ) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<String>)>;

    fn validate_booted_and_container(&self, udid: &str, bundle_id: &str) -> Result<PathBuf>;

    fn read_app_groups(&self, udid: &str, bundle_id: &str) -> AppGroupsInspection;

    fn terminate_app(&self, udid: &str, bundle_id: &str);

    fn export_all_user_defaults(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        extra_domains: &[String],
    ) -> Result<Vec<String>>;

    fn sync_all_user_defaults_from_snapshot(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<Vec<String>>;

    fn sync_all_user_defaults_from_snapshot_lenient(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<(Vec<String>, Vec<String>)>;

    fn ensure_runtime_dylib(
        &self,
        store_root: &Path,
        udid: &str,
        bundle_id: &str,
        explicit: Option<PathBuf>,
    ) -> Result<PathBuf>;

    #[allow(clippy::too_many_arguments)]
    fn launch_and_wait_ready(
        &self,
        udid: &str,
        bundle_id: &str,
        branch: &str,
        _container_path: &Path,
        staged_runtime: &Path,
        staged_patch: Option<&Path>,
        backend_url: Option<&str>,
        api_rewrite_hosts: &[String],
        evidence_log: &Path,
        timeout: Duration,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<SimLaunchOutcome>;
}

#[cfg(target_os = "macos")]
fn is_switch_cancelled(
    sig_guard: Option<&TerminationSignalGuard>,
    cancel: Option<&Arc<AtomicBool>>,
) -> bool {
    sig_guard.is_some_and(|g| g.caught_signal().is_some())
        || cancel.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

#[cfg(target_os = "macos")]
pub(super) fn terminate_sim_app(udid: &str, bundle_id: &str) {
    let _term = xcloom_core::simctl_runner::SimctlCommand::terminate(udid, bundle_id).output();
}

#[cfg(target_os = "macos")]
fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _n = p.read_to_end(&mut buf);
        }
        buf
    })
}

#[cfg(target_os = "macos")]
fn wait_condvar_step(lock: &Mutex<()>, cv: &Condvar, step: Duration, label: &str) -> Result<()> {
    let guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("{label} wait mutex poisoned"))?;
    let (_guard, _) = cv
        .wait_timeout(guard, step)
        .map_err(|_| anyhow::anyhow!("{label} wait condvar poisoned"))?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn run_simctl_launch_cancellable(
    udid: &str,
    bundle_id: &str,
    simctl_env: &BTreeMap<String, String>,
    timeout: Duration,
    sig_guard: Option<&TerminationSignalGuard>,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<std::process::Output> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let mut runner = xcloom_core::simctl_runner::SimctlCommand::launch(udid, bundle_id);
    runner.envs(simctl_env);
    let mut cmd = runner.to_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning xcrun simctl launch {udid} {bundle_id}"))?;
    let child_pid = child.id() as libc::pid_t;
    let stdout_thread = spawn_pipe_reader(child.stdout.take());
    let stderr_thread = spawn_pipe_reader(child.stderr.take());

    let deadline = Instant::now() + timeout;
    let wait_lock = Mutex::new(());
    let wait_cv = Condvar::new();

    let status = loop {
        if let Some(status) = child
            .try_wait()
            .context("polling xcrun simctl launch child")?
        {
            break status;
        }
        if is_switch_cancelled(sig_guard, cancel) {
            terminate_sim_app(udid, bundle_id);
            signal_process_group_and_pid(child_pid, libc::SIGTERM);
            let grace = Instant::now() + Duration::from_secs(2);
            while child.try_wait().ok().flatten().is_none() && Instant::now() < grace {
                wait_condvar_step(&wait_lock, &wait_cv, Duration::from_millis(25), "launch")?;
            }
            if child.try_wait().ok().flatten().is_none() {
                signal_process_group_and_pid(child_pid, libc::SIGKILL);
            }
            let _ = (child.wait(), stdout_thread.join(), stderr_thread.join());
            bail!("xcloom branch switch-sim canceled while launching {bundle_id} on {udid}");
        }
        let now = Instant::now();
        if now >= deadline {
            terminate_sim_app(udid, bundle_id);
            signal_process_group_and_pid(child_pid, libc::SIGKILL);
            let _ = (child.wait(), stdout_thread.join(), stderr_thread.join());
            bail!(
                "timed out after {:.2}s waiting for xcrun simctl launch {udid} {bundle_id}",
                timeout.as_secs_f64()
            );
        }
        let step = Duration::from_millis(15).min(deadline.saturating_duration_since(now));
        wait_condvar_step(&wait_lock, &wait_cv, step, "launch")?;
    };

    Ok(std::process::Output {
        status,
        stdout: stdout_thread.join().unwrap_or_default(),
        stderr: stderr_thread.join().unwrap_or_default(),
    })
}

#[cfg(target_os = "macos")]
struct ReadyWaitBudget<'a> {
    timeout: Duration,
    sig_guard: Option<&'a TerminationSignalGuard>,
    cancel: Option<&'a Arc<AtomicBool>>,
}

#[cfg(target_os = "macos")]
fn wait_for_branch_init_and_ready(
    udid: &str,
    bundle_id: &str,
    log_path: &Path,
    expected_branch: &str,
    expected_pid: u32,
    budget: &ReadyWaitBudget<'_>,
) -> Result<(Value, Value)> {
    let deadline = Instant::now() + budget.timeout;
    let wait_lock = Mutex::new(());
    let wait_cv = Condvar::new();

    loop {
        if let Ok(raw) = fs::read_to_string(log_path) {
            let mut init_ev: Option<Value> = None;
            let mut ready_ev: Option<Value> = None;
            for line in raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(val) = serde_json::from_str::<Value>(line)
                    && val["branch_id"].as_str() == Some(expected_branch)
                    && val["pid"].as_u64() == Some(u64::from(expected_pid))
                {
                    match val["event"].as_str() {
                        Some("branch_runtime_init") => init_ev = Some(val),
                        Some("branch_ready") => ready_ev = Some(val),
                        _ => {}
                    }
                }
            }

            if let Some(ref init) = init_ev {
                let status = init["dlopen_status"].as_str().unwrap_or("");
                if status == "error" || status == "branch_mismatch" {
                    terminate_sim_app(udid, bundle_id);
                    bail!(
                        "branch runtime failed ({status}) inside simulator process pid={expected_pid}: {}",
                        init["dlopen_error"].as_str().unwrap_or("unknown branch runtime error")
                    );
                }
                if let Some(ready) = ready_ev {
                    return Ok((init.clone(), ready));
                }
            }
        }

        if is_switch_cancelled(budget.sig_guard, budget.cancel) {
            terminate_sim_app(udid, bundle_id);
            bail!(
                "xcloom branch switch-sim canceled while awaiting branch_ready (branch='{expected_branch}', pid={expected_pid})"
            );
        }

        let now = Instant::now();
        if now >= deadline {
            terminate_sim_app(udid, bundle_id);
            let tail = fs::read_to_string(log_path).unwrap_or_default();
            bail!(
                "timed out after {:.2}s waiting for live branch_runtime_init + post-main branch_ready JSONL evidence at {} (branch='{}', pid={}); log_contents={:?}",
                budget.timeout.as_secs_f64(),
                log_path.display(),
                expected_branch,
                expected_pid,
                tail.trim()
            );
        }
        let step = Duration::from_millis(15).min(deadline.saturating_duration_since(now));
        wait_condvar_step(&wait_lock, &wait_cv, step, "evidence")?;
    }
}

#[cfg(target_os = "macos")]
pub(super) struct RealSimSwitchOps {
    pub(super) sig_guard: Option<TerminationSignalGuard>,
}

#[cfg(target_os = "macos")]
impl SimSwitchOps for RealSimSwitchOps {
    fn validate_input_dylibs(
        &self,
        runtime_dylib: Option<&Path>,
        patch_dylib: Option<&Path>,
        expected_branch: &str,
    ) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<String>)> {
        let validated_runtime = match runtime_dylib {
            Some(p) => Some(validate_ios_sim_dylib_file("runtime-dylib", p)?.0),
            None => None,
        };
        let (validated_patch, patch_identity_source) = match patch_dylib {
            Some(p) => {
                let (canon, _) = validate_ios_sim_dylib_file("patch-dylib", p)?;
                let id_src = verify_patch_dylib_branch_identity(&canon, expected_branch)?;
                (Some(canon), Some(id_src))
            }
            None => (None, None),
        };
        Ok((validated_runtime, validated_patch, patch_identity_source))
    }

    fn validate_booted_and_container(&self, udid: &str, bundle_id: &str) -> Result<PathBuf> {
        let devices = xcloom_sim::list_sim_devices(false)?;
        let Some(dev) = devices.iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) else {
            bail!("simulator '{udid}' not found among available CoreSimulator devices");
        };
        if !dev.state.eq_ignore_ascii_case("Booted") {
            bail!(
                "simulator '{}' ({}) is '{}' (expected Booted); boot it via xcloom sim boot {} (or xcrun simctl boot {}) first",
                dev.name, dev.udid, dev.state, dev.udid, dev.udid
            );
        }
        resolve_sim_app_data_container(udid, bundle_id).map_err(|err| {
            anyhow::anyhow!(
                "bundle '{bundle_id}' is not installed on booted simulator '{udid}': {err:#}"
            )
        })
    }

    fn read_app_groups(&self, udid: &str, bundle_id: &str) -> AppGroupsInspection {
        read_sim_app_group_entitlements(udid, bundle_id)
    }

    fn terminate_app(&self, udid: &str, bundle_id: &str) {
        terminate_sim_app(udid, bundle_id);
    }

    fn export_all_user_defaults(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        extra_domains: &[String],
    ) -> Result<Vec<String>> {
        export_all_sim_user_defaults(
            udid,
            bundle_id,
            container_path,
            snapshot_prefs_dir,
            extra_domains,
        )
    }

    fn sync_all_user_defaults_from_snapshot(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<Vec<String>> {
        sync_all_sim_user_defaults_from_snapshot(
            udid,
            bundle_id,
            container_path,
            snapshot_prefs_dir,
            existing_domains,
        )
    }

    fn sync_all_user_defaults_from_snapshot_lenient(
        &self,
        udid: &str,
        bundle_id: &str,
        container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<(Vec<String>, Vec<String>)> {
        sync_all_sim_user_defaults_from_snapshot_lenient(
            udid,
            bundle_id,
            container_path,
            snapshot_prefs_dir,
            existing_domains,
        )
    }

    fn ensure_runtime_dylib(
        &self,
        store_root: &Path,
        udid: &str,
        bundle_id: &str,
        explicit: Option<PathBuf>,
    ) -> Result<PathBuf> {
        ensure_sim_runtime_dylib(store_root, udid, bundle_id, explicit)
    }

    fn launch_and_wait_ready(
        &self,
        udid: &str,
        bundle_id: &str,
        branch: &str,
        _container_path: &Path,
        staged_runtime: &Path,
        staged_patch: Option<&Path>,
        backend_url: Option<&str>,
        api_rewrite_hosts: &[String],
        evidence_log: &Path,
        timeout: Duration,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<SimLaunchOutcome> {
        let mut extra_env = BTreeMap::new();
        extra_env.insert("XCLOOM_BRANCH_ID".to_string(), branch.to_string());
        extra_env.insert(
            "XCLOOM_BRANCH_LOG".to_string(),
            evidence_log.to_string_lossy().into_owned(),
        );
        if let Some(patch_path) = staged_patch {
            extra_env.insert(
                "XCLOOM_BRANCH_BUNDLE_DYLIB".to_string(),
                patch_path.to_string_lossy().into_owned(),
            );
        }
        if let Some(url) = backend_url {
            extra_env.insert("XCLOOM_BRANCH_BACKEND_URL".to_string(), url.to_string());
        }
        if !api_rewrite_hosts.is_empty() {
            extra_env.insert(
                "XCLOOM_API_REWRITE_HOSTS".to_string(),
                api_rewrite_hosts.join(","),
            );
        }

        let launch_spec = SimInstrumentedLaunchSpec {
            dylib_paths: vec![staged_runtime.to_path_buf()],
            extra_env,
            ..Default::default()
        };
        let simctl_env = build_simctl_launch_env(&launch_spec)?;

        let launch_out = run_simctl_launch_cancellable(
            udid,
            bundle_id,
            &simctl_env,
            timeout,
            self.sig_guard.as_ref(),
            cancel,
        )?;
        let launch_stdout = String::from_utf8_lossy(&launch_out.stdout);
        let launch_stderr = String::from_utf8_lossy(&launch_out.stderr);
        if !launch_out.status.success() {
            bail!(
                "xcrun simctl launch {udid} {bundle_id} failed ({}): stdout={} stderr={}",
                launch_out.status,
                launch_stdout.trim(),
                launch_stderr.trim()
            );
        }
        if let Some(dyld_err) = detect_dyld_load_error(&launch_stdout, &launch_stderr) {
            bail!("dyld failed loading branch runtime into {bundle_id} on {udid}: {dyld_err}");
        }

        let launched_pid = parse_simctl_launch_pid(&launch_stdout, bundle_id)?;
        let budget = ReadyWaitBudget {
            timeout,
            sig_guard: self.sig_guard.as_ref(),
            cancel,
        };
        let (runtime_evidence, ready_evidence) = wait_for_branch_init_and_ready(
            udid,
            bundle_id,
            evidence_log,
            branch,
            launched_pid,
            &budget,
        )?;
        Ok(SimLaunchOutcome {
            pid: launched_pid,
            runtime_evidence,
            ready_evidence,
        })
    }
}
