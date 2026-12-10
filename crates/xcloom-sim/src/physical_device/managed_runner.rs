//! `xcloom device runner start|stop|status`: one managed XCLoomDeviceRunner per device.
//!
//! `start` builds the exported runner project once (`xcodebuild build-for-testing`), then
//! starts a supervisor process in its own process group. The supervisor forwards
//! `127.0.0.1:<local port>` to the runner's port on the phone through usbmuxd and runs
//! `xcodebuild test-without-building` for the runner test with the token and port in
//! `TEST_RUNNER_XCLOOM_RUNNER_TOKEN` / `TEST_RUNNER_XCLOOM_RUNNER_PORT` (xcodebuild hands
//! `TEST_RUNNER_*` variables to the test process without the prefix).
//!
//! The supervisor PID (also its process group ID), the ports and the token are kept in a state
//! file (mode 0600) under the user's XCLoom state directory. `stop` signals the whole group,
//! waits until no member is left and reaps any member that is our child. `status` reports
//! `unavailable` with the reason whenever the runner is not up and answering.

use super::{
    export_xctest_runner_project, resolve_physical_device_id, DeviceRunnerClient, RunnerStatus,
};
use crate::device_agent_sources::{
    XCLOOM_DEV_OVERLAY_SWIFT, XCLOOM_HOT_KERNEL_SWIFT, XCLOOM_XCTEST_RUNNER_SWIFT,
};
use anyhow::{bail, Context, Result};
use group::{group_alive, kill_group_and_wait, pick_free_loopback_port};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use xcloom_core::process_guard::{exit_label, is_process_alive, output_within, process_start_time};

/// Port the XCTest runner listens on inside the phone when none is given.
pub const DEFAULT_RUNNER_DEVICE_PORT: u16 = 8100;
/// Scheme of the exported runner project.
pub const RUNNER_SCHEME: &str = "XCLoomDeviceRunnerUITests";
const RUNNER_TEST_ID: &str =
    "XCLoomDeviceRunnerUITests/XCLoomDeviceRunnerTests/testRunPersistentServer";
const DEFAULT_BUNDLE_ID_PREFIX: &str = "com.example.xcloomrunner";
const BUILD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(180);
const STATUS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Options for starting (or reusing) the managed runner. The CLI flags and the MCP
/// `xcloom_device` arguments deserialize into the same fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RunnerStartOptions {
    /// Device UDID or name; empty or `auto` picks the connected device.
    pub device: String,
    /// Exported `XCLoomDeviceRunner.xcodeproj` (or the directory holding it). Default: a
    /// project exported into the runner state directory.
    pub project: Option<PathBuf>,
    /// Bundle identifier prefix used when exporting the default project.
    pub bundle_id_prefix: Option<String>,
    /// Apple Team ID used to export and sign the runner.
    pub team_id: Option<String>,
    /// Port the runner listens on inside the phone (default 8100).
    pub device_port: Option<u16>,
    /// Local port forwarded to the runner (default: a free port).
    pub local_port: Option<u16>,
    /// Seconds to wait for the runner to answer `/status` after launch (default 180).
    pub ready_timeout_secs: Option<u64>,
    /// Optional target app bundle identifier to launch/attach on the runner via `POST /wda/apps/launch`.
    pub bundle_id: Option<String>,
}

/// What `start` records about a running runner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedRunnerState {
    pub udid: String,
    /// Supervisor PID; the supervisor leads its own process group, so this is also the PGID.
    pub pid: u32,
    /// Start time of `pid`, to tell it apart from a later process that reused the number.
    pub pid_started: Option<(u64, u64)>,
    pub device_port: u16,
    pub local_port: u16,
    pub token: String,
    pub xctestrun: PathBuf,
    pub log_path: PathBuf,
}

impl ManagedRunnerState {
    /// Whether the recorded supervisor process still runs.
    pub fn is_alive(&self) -> bool {
        if self.pid == 0 || !is_process_alive(self.pid as libc::pid_t) {
            return false;
        }
        match self.pid_started {
            Some(started) => process_start_time(self.pid) == Some(started),
            None => true,
        }
    }

    /// Whether a different process has reused `self.pid` since this runner started.
    pub fn pid_was_reused(&self) -> bool {
        self.pid > 1
            && is_process_alive(self.pid as libc::pid_t)
            && self
                .pid_started
                .is_some_and(|started| process_start_time(self.pid) != Some(started))
    }

    /// Whether the supervisor or any orphaned descendant in its process group still runs.
    /// Guards against PID reuse so an unrelated process group is never signaled.
    pub fn has_live_group(&self) -> bool {
        if self.pid <= 1 {
            return false;
        }
        if self.is_alive() {
            return true;
        }
        if self.pid_was_reused() {
            return false;
        }
        group_alive(self.pid)
    }

    /// Client for the runner through the forwarded local port.
    pub fn client(&self) -> DeviceRunnerClient {
        DeviceRunnerClient::new("127.0.0.1", self.local_port)
            .with_token(&self.token)
            .with_host_header(format!("127.0.0.1:{}", self.device_port))
    }
}

/// Result of `start`, `stop` and `status`. Never contains the token.
#[derive(Debug, Clone, Serialize)]
pub struct RunnerReport {
    /// `running`, `stopped` or `unavailable`.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<RunnerStatus>,
    /// `start` found this runner already up and did not start another.
    pub reused: bool,
}

impl RunnerReport {
    fn unavailable(state: Option<&ManagedRunnerState>, reason: impl Into<String>) -> Self {
        Self::with_state("unavailable", state, Some(reason.into()), None)
    }

    fn with_state(
        label: &'static str,
        state: Option<&ManagedRunnerState>,
        reason: Option<String>,
        runner: Option<RunnerStatus>,
    ) -> Self {
        Self {
            state: label,
            udid: state.map(|s| s.udid.clone()),
            pid: state.map(|s| s.pid),
            local_port: state.map(|s| s.local_port),
            device_port: state.map(|s| s.device_port),
            log_path: state.map(|s| s.log_path.clone()),
            reason,
            runner,
            reused: false,
        }
    }

    pub fn is_running(&self) -> bool {
        self.state == "running"
    }
}

/// Where runner state, logs, the default project and its build products live, and the device
/// kill ledger app launches through the runner are recorded in (none: not recorded).
pub struct RunnerStore {
    dir: PathBuf,
    kill_ledger: Option<PathBuf>,
}

impl RunnerStore {
    /// `<XCLoom state dir>/device-runner`, recording app launches in the default kill ledger.
    pub fn default_location() -> Self {
        let store = Self::at(xcloom_core::cache_root::local_state_dir().join("device-runner"));
        match xcloom_core::device_kill_ledger::default_path_if_enabled() {
            Some(path) => store.with_kill_ledger(path),
            None => store,
        }
    }

    /// A store at `dir` that records no app launches.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            kill_ledger: None,
        }
    }

    pub fn with_kill_ledger(mut self, path: impl Into<PathBuf>) -> Self {
        self.kill_ledger = Some(path.into());
        self
    }

    pub fn kill_ledger(&self) -> Option<&Path> {
        self.kill_ledger.as_deref()
    }

    /// A client for the runner in `st` that records its app launches in this store's ledger.
    fn client_for(&self, st: &ManagedRunnerState) -> DeviceRunnerClient {
        let client = st.client();
        match &self.kill_ledger {
            Some(path) => client.with_kill_ledger(path, &st.udid),
            None => client,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn ensure_dir(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {} to its owner", dir.display()))
    }

    fn file_stem(udid: &str) -> String {
        udid.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    pub fn state_path(&self, udid: &str) -> PathBuf {
        self.dir
            .join("runners")
            .join(format!("{}.json", Self::file_stem(udid)))
    }

    pub fn log_path(&self, udid: &str) -> PathBuf {
        self.dir
            .join("logs")
            .join(format!("{}.log", Self::file_stem(udid)))
    }

    pub fn load(&self, udid: &str) -> Result<Option<ManagedRunnerState>> {
        read_state_file_if_present(&self.state_path(udid))
    }

    /// Writes the state through a new 0600 file renamed into place.
    pub fn save(&self, state: &ManagedRunnerState) -> Result<()> {
        let path = self.state_path(&state.udid);
        let parent = path.parent().expect("state path has a parent");
        self.ensure_dir(&self.dir)?;
        self.ensure_dir(parent)?;
        let tmp = parent.join(format!(
            ".{}.{}.tmp",
            Self::file_stem(&state.udid),
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(&serde_json::to_vec_pretty(state)?)?;
        xcloom_core::fs_safe::sync_to_disk(&f)?;
        drop(f);
        fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))
    }

    pub fn remove(&self, udid: &str) -> Result<()> {
        match fs::remove_file(self.state_path(udid)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).context("removing the runner state file")
            }
            _ => Ok(()),
        }
    }

    /// Every recorded runner, live or not.
    pub fn recorded(&self) -> Result<Vec<ManagedRunnerState>> {
        let dir = self.dir.join("runners");
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
        };
        let mut out = Vec::new();
        for entry in entries {
            let p = entry?.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json")
                && let Some(st) = read_state_file_if_present(&p)?
            {
                out.push(st);
            }
        }
        out.sort_by(|a, b| a.udid.cmp(&b.udid));
        Ok(out)
    }
}

fn read_state_file_if_present(path: &Path) -> Result<Option<ManagedRunnerState>> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .with_context(|| format!("decoding runner state {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Reads the state file a supervisor was started with.
pub fn read_state_file(path: &Path) -> Result<ManagedRunnerState> {
    read_state_file_if_present(path)?
        .ok_or_else(|| anyhow::anyhow!("runner state {} does not exist", path.display()))
}

fn is_auto_selector(device: &str) -> bool {
    let q = device.trim();
    q.is_empty()
        || ["auto", "connected", "first", "any", "default", "physical"]
            .iter()
            .any(|a| q.eq_ignore_ascii_case(a))
}

/// The recorded runner for `device`. With an `auto` selector, dead state files are ignored when
/// a live runner (or surviving runner process group) exists; ambiguity is reported only when two
/// or more live runners exist.
pub fn select_recorded(store: &RunnerStore, device: &str) -> Result<Option<ManagedRunnerState>> {
    let recorded = store.recorded()?;
    if is_auto_selector(device) {
        let live: Vec<ManagedRunnerState> = recorded
            .iter()
            .filter(|s| s.has_live_group())
            .cloned()
            .collect();
        return match live.len() {
            1 => Ok(live.into_iter().next()),
            n if n >= 2 => {
                let ids: Vec<&str> = live.iter().map(|s| s.udid.as_str()).collect();
                bail!(
                    "runners are running for several devices ({}); pass --device",
                    ids.join(", ")
                )
            }
            _ => {
                if recorded.len() == 1 {
                    Ok(recorded.into_iter().next())
                } else {
                    Ok(None)
                }
            }
        };
    }
    if let Some(st) = recorded
        .iter()
        .find(|s| s.udid.eq_ignore_ascii_case(device.trim()))
    {
        return Ok(Some(st.clone()));
    }
    if recorded.is_empty() {
        return Ok(None);
    }
    let udid = resolve_physical_device_id(device)?;
    Ok(recorded
        .into_iter()
        .find(|s| s.udid.eq_ignore_ascii_case(&udid)))
}

fn prune_dead_records(store: &RunnerStore, skip_udid: Option<&str>) -> Result<usize> {
    let mut removed = 0;
    for st in store.recorded()? {
        if skip_udid.is_some_and(|u| st.udid.eq_ignore_ascii_case(u)) {
            continue;
        }
        if !st.has_live_group() {
            store.remove(&st.udid)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Liveness and `/status` of the recorded runner for `device`.
pub fn runner_status(store: &RunnerStore, device: &str) -> Result<RunnerReport> {
    let Some(st) = select_recorded(store, device)? else {
        return Ok(RunnerReport::unavailable(
            None,
            "no managed runner is recorded; start one with `xcloom device runner start`",
        ));
    };
    Ok(probe(&st))
}

fn probe(st: &ManagedRunnerState) -> RunnerReport {
    if !st.is_alive() {
        return RunnerReport::unavailable(
            Some(st),
            format!(
                "the runner process {} has exited; see {}",
                st.pid,
                st.log_path.display()
            ),
        );
    }
    match st.client().with_timeout(STATUS_PROBE_TIMEOUT).status() {
        Ok(s) if s.ready => RunnerReport::with_state("running", Some(st), None, Some(s)),
        Ok(s) => RunnerReport::with_state(
            "unavailable",
            Some(st),
            Some("the runner answered /status but is not ready".to_string()),
            Some(s),
        ),
        Err(e) => RunnerReport::unavailable(
            Some(st),
            format!("the runner process is up but did not answer /status: {e:#}"),
        ),
    }
}

/// Stops the recorded runner for `device`: signals its process group, waits until the group is
/// empty and removes the state file.
pub fn stop_runner(store: &RunnerStore, device: &str) -> Result<RunnerReport> {
    let Some(st) = select_recorded(store, device)? else {
        if is_auto_selector(device) {
            let pruned = prune_dead_records(store, None)?;
            if pruned > 0 {
                return Ok(RunnerReport::unavailable(
                    None,
                    format!(
                        "no live managed runner is running (removed {pruned} stale state file(s))"
                    ),
                ));
            }
        }
        return Ok(RunnerReport::unavailable(
            None,
            "no managed runner is recorded",
        ));
    };
    let reason = if st.is_alive() {
        kill_group_and_wait(st.pid, STOP_GRACE)?;
        None
    } else if st.has_live_group() {
        kill_group_and_wait(st.pid, STOP_GRACE)?;
        Some("the runner supervisor had exited; terminated orphaned process group".to_string())
    } else {
        Some("the runner process had already exited".to_string())
    };
    store.remove(&st.udid)?;
    Ok(RunnerReport::with_state("stopped", Some(&st), reason, None))
}

/// How to start the supervisor: a program and arguments, to which the state file path is
/// appended. The CLI passes its own executable with `device runner serve --state`.
pub struct SupervisorLauncher {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl SupervisorLauncher {
    fn spawn(&self, state_path: &Path, log_path: &Path) -> Result<Child> {
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(log_path)
            .with_context(|| format!("opening runner log {}", log_path.display()))?;
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .arg(state_path)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        cmd.spawn()
            .with_context(|| format!("starting the runner supervisor {}", self.program.display()))
    }
}

/// `xcodebuild build-for-testing` for the runner project on `udid`.
pub fn build_for_testing_command(
    project: &Path,
    udid: &str,
    derived_data: &Path,
    team_id: Option<&str>,
) -> Command {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.arg("xcodebuild")
        .arg("build-for-testing")
        .arg("-project")
        .arg(project)
        .args(["-scheme", RUNNER_SCHEME, "-configuration", "Debug"])
        .arg("-destination")
        .arg(format!("id={udid}"))
        .arg("-derivedDataPath")
        .arg(derived_data)
        .arg("-allowProvisioningUpdates");
    if let Some(team) = team_id.map(str::trim).filter(|t| !t.is_empty()) {
        cmd.arg(format!("DEVELOPMENT_TEAM={team}"));
    }
    cmd
}

/// `xcodebuild test-without-building` running only the runner's server test, with the token
/// and port handed to the test process.
pub fn test_without_building_command(state: &ManagedRunnerState) -> Command {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.arg("xcodebuild")
        .arg("test-without-building")
        .arg("-xctestrun")
        .arg(&state.xctestrun)
        .arg("-destination")
        .arg(format!("id={}", state.udid))
        .arg(format!("-only-testing:{RUNNER_TEST_ID}"))
        .env("TEST_RUNNER_XCLOOM_RUNNER_TOKEN", &state.token)
        .env(
            "TEST_RUNNER_XCLOOM_RUNNER_PORT",
            state.device_port.to_string(),
        );
    cmd
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ExportedProjectStamp {
    team_id: String,
    bundle_id_prefix: String,
    runner_source_sha256: String,
}

#[derive(Debug, Clone)]
struct ResolvedRunnerProject {
    xcodeproj: PathBuf,
    effective_team_id: Option<String>,
    effective_bundle_id_prefix: Option<String>,
}

const EXPORT_STAMP_FILE: &str = ".xcloom-export.json";

fn embedded_runner_source_sha256() -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"xctest-runner-swift\0");
    h.update(XCLOOM_XCTEST_RUNNER_SWIFT.as_bytes());
    h.update(b"\0hot-kernel-swift\0");
    h.update(XCLOOM_HOT_KERNEL_SWIFT.as_bytes());
    h.update(b"\0dev-overlay-swift\0");
    h.update(XCLOOM_DEV_OVERLAY_SWIFT.as_bytes());
    hex::encode(h.finalize())
}

fn infer_stamp_from_pbxproj(pbxproj: &Path) -> Option<ExportedProjectStamp> {
    let text = fs::read_to_string(pbxproj).ok()?;
    let team_id = text
        .lines()
        .find_map(|line| {
            let t = line.trim();
            t.strip_prefix("DEVELOPMENT_TEAM = ")
                .and_then(|rest| rest.strip_suffix(';'))
                .map(|v| v.trim().trim_matches('"').to_string())
        })
        .unwrap_or_default();
    let bundle_id_prefix = text
        .lines()
        .find_map(|line| {
            let t = line.trim();
            t.strip_prefix("PRODUCT_BUNDLE_IDENTIFIER = ")
                .and_then(|rest| rest.strip_suffix(';'))
                .map(|v| v.trim().trim_matches('"'))
                .and_then(|bid| bid.strip_suffix(".XCLoomDeviceRunnerHost"))
                .map(str::to_string)
        })
        .unwrap_or_else(|| DEFAULT_BUNDLE_ID_PREFIX.to_string());
    Some(ExportedProjectStamp {
        team_id,
        bundle_id_prefix,
        runner_source_sha256: String::new(),
    })
}

fn read_export_stamp(dir: &Path, pbxproj: &Path) -> Option<ExportedProjectStamp> {
    if let Ok(raw) = fs::read(dir.join(EXPORT_STAMP_FILE))
        && let Ok(stamp) = serde_json::from_slice::<ExportedProjectStamp>(&raw)
    {
        return Some(stamp);
    }
    if pbxproj.is_file() {
        return infer_stamp_from_pbxproj(pbxproj);
    }
    None
}

fn write_export_stamp(dir: &Path, stamp: &ExportedProjectStamp) -> Result<()> {
    let path = dir.join(EXPORT_STAMP_FILE);
    let tmp = dir.join(format!(".{EXPORT_STAMP_FILE}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    fs::write(&tmp, serde_json::to_vec_pretty(stamp)?)
        .with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, &path).with_context(|| format!("updating {}", path.display()))
}

fn resolve_runner_project(
    store: &RunnerStore,
    opts: &RunnerStartOptions,
) -> Result<ResolvedRunnerProject> {
    let requested_team = opts
        .team_id
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let requested_prefix = opts
        .bundle_id_prefix
        .as_deref()
        .map(|p| p.trim().trim_end_matches('.'))
        .filter(|p| !p.is_empty());

    if let Some(p) = &opts.project {
        let xcodeproj = if p.extension().and_then(|e| e.to_str()) == Some("xcodeproj") {
            p.clone()
        } else {
            let inner = p.join("XCLoomDeviceRunner.xcodeproj");
            if inner.is_dir() {
                inner
            } else {
                bail!(
                    "{} is neither an .xcodeproj nor a directory holding XCLoomDeviceRunner.xcodeproj",
                    p.display()
                );
            }
        };
        return Ok(ResolvedRunnerProject {
            xcodeproj,
            effective_team_id: requested_team.map(str::to_string),
            effective_bundle_id_prefix: requested_prefix.map(str::to_string),
        });
    }

    let dir = store.dir.join("project");
    let proj = dir.join("XCLoomDeviceRunner.xcodeproj");
    let pbxproj = proj.join("project.pbxproj");
    let want_source_sha = embedded_runner_source_sha256();
    let existing = read_export_stamp(&dir, &pbxproj);

    let effective_team = requested_team.map(str::to_string).or_else(|| {
        existing
            .as_ref()
            .map(|s| s.team_id.clone())
            .filter(|t| !t.is_empty())
    });
    let effective_prefix = requested_prefix
        .map(str::to_string)
        .or_else(|| {
            existing
                .as_ref()
                .map(|s| s.bundle_id_prefix.clone())
                .filter(|p| !p.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_BUNDLE_ID_PREFIX.to_string());

    let up_to_date = pbxproj.is_file()
        && existing.as_ref().is_some_and(|s| {
            s.runner_source_sha256 == want_source_sha
                && effective_team.as_deref().unwrap_or("") == s.team_id
                && effective_prefix == s.bundle_id_prefix
        });
    if up_to_date {
        return Ok(ResolvedRunnerProject {
            xcodeproj: proj,
            effective_team_id: effective_team,
            effective_bundle_id_prefix: Some(effective_prefix),
        });
    }

    let team = effective_team.ok_or_else(|| {
        anyhow::anyhow!(
            "the runner project has not been exported yet: pass --team-id (and \
             --bundle-id-prefix) so xcloom can export and sign it, or --project"
        )
    })?;
    export_xctest_runner_project(&dir, &effective_prefix, &team)?;
    write_export_stamp(
        &dir,
        &ExportedProjectStamp {
            team_id: team.clone(),
            bundle_id_prefix: effective_prefix.clone(),
            runner_source_sha256: want_source_sha,
        },
    )?;
    Ok(ResolvedRunnerProject {
        xcodeproj: proj,
        effective_team_id: Some(team),
        effective_bundle_id_prefix: Some(effective_prefix),
    })
}

#[cfg(test)]
fn project_path(store: &RunnerStore, opts: &RunnerStartOptions) -> Result<PathBuf> {
    Ok(resolve_runner_project(store, opts)?.xcodeproj)
}

fn hash_scheme_file_into(
    hasher: &mut sha2::Sha256,
    label: &str,
    path: &Path,
    confine_root: &Path,
) -> Result<()> {
    use sha2::Digest;
    use xcloom_core::fs_safe::{
        read_bounded_regular_bytes, BoundedReadError, MAX_SCHEME_FILE_BYTES,
    };

    let bytes = match read_bounded_regular_bytes(path, MAX_SCHEME_FILE_BYTES, Some(confine_root)) {
        Ok(b) => b,
        Err(BoundedReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(err) => {
            return Err(err.into_anyhow("runner scheme", path, Some(confine_root), None));
        }
    };
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
    hasher.update(b"\0");
    Ok(())
}

fn hash_file_into(hasher: &mut sha2::Sha256, label: &str, path: &Path) -> Result<()> {
    use sha2::Digest;
    if !path.is_file() {
        return Ok(());
    }
    let bytes = fs::read(path).with_context(|| format!("hashing {}", path.display()))?;
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
    hasher.update(b"\0");
    Ok(())
}

fn hash_dir_files_into(hasher: &mut sha2::Sha256, prefix: &str, dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut files = Vec::new();
    collect_regular_files(dir, &mut files)?;
    files.sort();
    for file in files {
        let rel = file
            .strip_prefix(dir)
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        hash_file_into(hasher, &format!("{prefix}/{rel}"), &file)?;
    }
    Ok(())
}

fn collect_regular_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            collect_regular_files(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn xctestrun_cache_key(
    resolved: &ResolvedRunnerProject,
    include_embedded_source: bool,
) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"xcloom-xctestrun-v2\0");
    h.update(resolved.xcodeproj.to_string_lossy().as_bytes());
    h.update(b"\0team=");
    h.update(
        resolved
            .effective_team_id
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    );
    h.update(b"\0prefix=");
    h.update(
        resolved
            .effective_bundle_id_prefix
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    );
    h.update(b"\0");
    if include_embedded_source {
        h.update(b"embedded=");
        h.update(embedded_runner_source_sha256().as_bytes());
        h.update(b"\0");
    }
    hash_file_into(
        &mut h,
        "project.pbxproj",
        &resolved.xcodeproj.join("project.pbxproj"),
    )?;
    hash_scheme_file_into(
        &mut h,
        "scheme",
        &resolved
            .xcodeproj
            .join("xcshareddata")
            .join("xcschemes")
            .join(format!("{RUNNER_SCHEME}.xcscheme")),
        &resolved.xcodeproj,
    )?;
    if let Some(parent) = resolved.xcodeproj.parent() {
        hash_dir_files_into(
            &mut h,
            "XCLoomDeviceRunnerUITests",
            &parent.join("XCLoomDeviceRunnerUITests"),
        )?;
        hash_dir_files_into(
            &mut h,
            "XCLoomDeviceRunnerHost",
            &parent.join("XCLoomDeviceRunnerHost"),
        )?;
    }
    let digest = h.finalize();
    Ok(hex::encode(&digest[..12]))
}

/// The newest `.xctestrun` for the runner scheme under `products`.
pub fn find_xctestrun(products: &Path) -> Option<PathBuf> {
    fs::read_dir(products)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("xctestrun")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(RUNNER_SCHEME))
        })
        .max_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok())
}

fn ensure_xctestrun(store: &RunnerStore, opts: &RunnerStartOptions, udid: &str) -> Result<PathBuf> {
    let resolved = resolve_runner_project(store, opts)?;
    let key = xctestrun_cache_key(&resolved, opts.project.is_none())?;
    let derived = store.dir.join("DerivedData").join(key);
    let products = derived.join("Build").join("Products");
    if let Some(x) = find_xctestrun(&products) {
        return Ok(x);
    }
    let build_team = if opts.project.is_some() {
        opts.team_id.as_deref()
    } else {
        resolved.effective_team_id.as_deref()
    };
    let cmd = build_for_testing_command(&resolved.xcodeproj, udid, &derived, build_team);
    let out = output_within(cmd, BUILD_TIMEOUT, true, "xcodebuild build-for-testing")?;
    if !out.status.success() {
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        bail!(
            "xcodebuild build-for-testing of {} failed ({}):\n{}",
            resolved.xcodeproj.display(),
            exit_label(&out.status),
            tail_lines(&text, 30)
        );
    }
    find_xctestrun(&products).ok_or_else(|| {
        anyhow::anyhow!(
            "xcodebuild build-for-testing succeeded but wrote no {RUNNER_SCHEME} .xctestrun under {}",
            products.display()
        )
    })
}

fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn log_tail(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|t| tail_lines(&t, 20))
        .unwrap_or_default()
}

fn normalize_optional_bundle_id(raw: Option<&str>) -> Result<Option<&str>> {
    match raw {
        None => Ok(None),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                bail!("--bundle-id must not be empty");
            }
            Ok(Some(trimmed))
        }
    }
}

/// The runner for `opts.device` when one is recorded, alive and answering.
fn reusable(
    store: &RunnerStore,
    device: &str,
) -> Result<Option<(ManagedRunnerState, RunnerReport)>> {
    let Some(st) = select_recorded(store, device)? else {
        return Ok(None);
    };
    let report = probe(&st);
    Ok(report.is_running().then_some((st, report)))
}

/// Client for an already-running managed runner on `device`, or `None` if none is currently up.
/// Never builds or starts a runner.
pub fn running_runner_client(
    store: &RunnerStore,
    device: &str,
) -> Result<Option<DeviceRunnerClient>> {
    Ok(reusable(store, device)?.map(|(st, _)| store.client_for(&st)))
}

/// Starts the managed runner for `opts.device`, or reports the one already running.
/// When `opts.bundle_id` is set, attaches the runner to that app via `POST /wda/apps/launch`.
pub fn start_runner(
    store: &RunnerStore,
    opts: &RunnerStartOptions,
    launcher: &SupervisorLauncher,
) -> Result<RunnerReport> {
    let target_bundle = normalize_optional_bundle_id(opts.bundle_id.as_deref())?;
    if let Some((st, mut report)) = reusable(store, &opts.device)? {
        if let Some(bid) = target_bundle {
            let already_active = report
                .runner
                .as_ref()
                .and_then(|r| r.active_bundle_id.as_deref())
                == Some(bid);
            if !already_active {
                store.client_for(&st).launch_app(bid, &[])?;
                if let Some(ref mut r) = report.runner {
                    r.active_bundle_id = Some(bid.to_string());
                }
            }
        }
        report.reused = true;
        return Ok(report);
    }
    let udid = resolve_physical_device_id(if opts.device.trim().is_empty() {
        "auto"
    } else {
        &opts.device
    })?;
    if let Some(stale) = store.load(&udid)? {
        if stale.has_live_group() {
            kill_group_and_wait(stale.pid, STOP_GRACE)?;
        }
        store.remove(&udid)?;
    }
    let _ = prune_dead_records(store, Some(&udid));
    let xctestrun = ensure_xctestrun(store, opts, &udid)?;
    let mut state = ManagedRunnerState {
        udid: udid.clone(),
        pid: 0,
        pid_started: None,
        device_port: opts.device_port.unwrap_or(DEFAULT_RUNNER_DEVICE_PORT),
        local_port: match opts.local_port {
            Some(p) if p > 0 => p,
            _ => pick_free_loopback_port()?,
        },
        token: crate::runtime_launch::generate_runner_token(),
        xctestrun,
        log_path: store.log_path(&udid),
    };
    store.save(&state)?;
    let mut child = launcher.spawn(&store.state_path(&udid), &state.log_path)?;
    state.pid = child.id();
    state.pid_started = process_start_time(state.pid);
    store.save(&state)?;

    let limit = opts
        .ready_timeout_secs
        .map_or(DEFAULT_READY_TIMEOUT, Duration::from_secs);
    match wait_until_ready(&state, &mut child, limit) {
        Ok(mut status) => {
            // Reap the supervisor whenever it exits while this process still runs (an MCP
            // server); a CLI process exits first and the supervisor is reparented.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            if let Some(bid) = target_bundle
                && status.active_bundle_id.as_deref() != Some(bid)
            {
                store.client_for(&state).launch_app(bid, &[])?;
                status.active_bundle_id = Some(bid.to_string());
            }
            Ok(RunnerReport::with_state(
                "running",
                Some(&state),
                None,
                Some(status),
            ))
        }
        Err(e) => {
            let _ = kill_group_and_wait(state.pid, STOP_GRACE);
            let _ = child.try_wait();
            store.remove(&udid)?;
            bail!(
                "{e:#}\nlast lines of {}:\n{}",
                state.log_path.display(),
                log_tail(&state.log_path)
            )
        }
    }
}

fn wait_until_ready(
    state: &ManagedRunnerState,
    child: &mut Child,
    limit: Duration,
) -> Result<RunnerStatus> {
    let deadline = Instant::now() + limit;
    let client = state.client().with_timeout(STATUS_PROBE_TIMEOUT);
    loop {
        if let Some(status) = child.try_wait()? {
            bail!(
                "the runner supervisor exited ({}) before the runner answered",
                exit_label(&status)
            );
        }
        let last = match client.status() {
            Ok(s) if s.ready => return Ok(s),
            Ok(_) => "it answered but is not ready".to_string(),
            Err(e) => format!("{e:#}"),
        };
        if Instant::now() >= deadline {
            bail!(
                "the runner did not answer /status within {}s: {last}",
                limit.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A client for the managed runner of `opts.device`: the running one, or a new one started
/// with `launcher` when none is up. When `opts.bundle_id` is set, attaches the runner to that
/// app via `POST /wda/apps/launch` if not already active.
pub fn ensure_runner_client(
    store: &RunnerStore,
    opts: &RunnerStartOptions,
    launcher: &SupervisorLauncher,
) -> Result<DeviceRunnerClient> {
    let target_bundle = normalize_optional_bundle_id(opts.bundle_id.as_deref())?;
    if let Some((st, report)) = reusable(store, &opts.device)? {
        let client = store.client_for(&st);
        if let Some(bid) = target_bundle {
            let already_active = report
                .runner
                .as_ref()
                .and_then(|r| r.active_bundle_id.as_deref())
                == Some(bid);
            if !already_active {
                client.launch_app(bid, &[])?;
            }
        }
        return Ok(client);
    }
    let report = start_runner(store, opts, launcher)?;
    let udid = report
        .udid
        .ok_or_else(|| anyhow::anyhow!("runner start reported no device"))?;
    let st = store
        .load(&udid)?
        .ok_or_else(|| anyhow::anyhow!("runner state for {udid} vanished after start"))?;
    Ok(store.client_for(&st))
}

/// Body of the supervisor process: forwards the local port to the runner port on the phone and
/// runs `xcodebuild test-without-building` until it exits. Returns xcodebuild's exit code.
pub fn serve_runner(state_path: &Path) -> Result<i32> {
    use super::usbmux::{ForwardSpec, UsbmuxForwarder, USBMUXD_SOCKET};
    let state = read_state_file(state_path)?;
    let forward = UsbmuxForwarder::start(ForwardSpec {
        usbmuxd: PathBuf::from(USBMUXD_SOCKET),
        udid: state.udid.clone(),
        device_port: state.device_port,
        local: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, state.local_port)),
    })?;
    eprintln!(
        "xcloom device runner: forwarding 127.0.0.1:{} to port {} on {}",
        state.local_port, state.device_port, state.udid
    );
    let status = test_without_building_command(&state)
        .stdin(Stdio::null())
        .status()
        .context("running xcodebuild test-without-building")?;
    if let Some(err) = forward.last_error() {
        eprintln!("xcloom device runner: last forwarding error: {err}");
    }
    eprintln!(
        "xcloom device runner: xcodebuild exited ({})",
        exit_label(&status)
    );
    Ok(status.code().unwrap_or(1))
}

mod group;
#[cfg(test)]
mod tests;
