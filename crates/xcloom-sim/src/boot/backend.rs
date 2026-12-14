//! Portable 3-tier simulator boot backend resolution, external boot command templates,
//! cross-process `flock` serialization, and injectable [`CommandRunner`].

use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

pub(crate) const XCRUN: &str = "/usr/bin/xcrun";

pub(crate) fn simctl_args(rest: &[&str]) -> Vec<String> {
    std::iter::once("simctl")
        .chain(rest.iter().copied())
        .map(str::to_string)
        .collect()
}

/// Captured result of one external command run through a [`CommandRunner`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CmdOutput {
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }
}

/// Executes external programs (`xcrun simctl ...`, boot hooks) on behalf of the simulator
/// lifecycle code, so tests can inject a recording fake instead of touching real simulators.
pub trait CommandRunner {
    fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput>;

    /// Wait between readiness polls (the system runner sleeps; test fakes return immediately).
    fn pause(&mut self, d: Duration) {
        thread::sleep(d);
    }

    /// Snapshot live `launchd_sim` instance info for `udid` when already running.
    /// Test fakes return `None` unless configured to simulate a concurrent boot race.
    fn sim_boot_instance_info(&mut self, _udid: &str) -> Option<super::SimBootInstanceInfo> {
        None
    }
}

/// Default upper bound for commands run through [`SystemCommandRunner`] so a wedged
/// CoreSimulator (`simctl`, `bootstatus`, or device-state query) never hangs indefinitely.
pub const DEFAULT_SYSTEM_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

/// [`CommandRunner`] that spawns real processes with a bounded default timeout
/// ([`DEFAULT_SYSTEM_COMMAND_TIMEOUT`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput> {
        BoundedCommandRunner {
            timeout: DEFAULT_SYSTEM_COMMAND_TIMEOUT,
        }
        .run(program, args)
    }

    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<super::SimBootInstanceInfo> {
        super::query_sim_boot_instance_info(udid)
    }
}

/// [`CommandRunner`] that stops each command after `timeout` (see [`output_with_timeout`]), for
/// reads such as `simctl list` that must not hang their caller when CoreSimulator is stuck.
#[derive(Debug, Clone, Copy)]
pub struct BoundedCommandRunner {
    pub timeout: Duration,
}

impl CommandRunner for BoundedCommandRunner {
    fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        let out = output_with_timeout(cmd, self.timeout)?;
        Ok(CmdOutput {
            success: out.status.success(),
            code: out.status.code(),
            stdout: out.stdout,
            stderr: out.stderr,
        })
    }

    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<super::SimBootInstanceInfo> {
        super::query_sim_boot_instance_info(udid)
    }
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Search ONLY the provided `PATH` value for an executable `bin_name` (never hardcoding
/// host-specific user directories such as `~/.local/bin`).
pub(crate) fn find_program_in_path_env(
    bin_name: &str,
    path_var: Option<&OsStr>,
) -> Option<PathBuf> {
    let pv = path_var?;
    for dir in std::env::split_paths(pv) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn env_truthy(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Run `cmd` in its own process group, capturing stdout and stderr, and wait at most `timeout`.
/// On timeout the whole group is killed and the call fails, so a `simctl` stuck in CoreSimulator
/// cannot hang its caller (CoreSimulator's own services are not in the group).
pub(crate) fn output_with_timeout(cmd: Command, timeout: Duration) -> Result<std::process::Output> {
    let label = std::iter::once(cmd.get_program())
        .chain(cmd.get_args())
        .map(|s| s.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    xcloom_core::process_guard::output_within(cmd, timeout, true, &label)
}

/// Environment variable naming an explicit simulator boot executable invoked as `<bin> <udid>`.
/// Fails closed if set to a missing or non-executable path.
pub const SIM_BOOT_BIN_ENV: &str = "XCLOOM_SIM_BOOT_BIN";
/// Environment variable holding an external boot command template (argv, `{udid}` placeholder).
/// When set, every XCLoom path that boots a simulator runs this command instead of `simctl boot`
/// and then waits until CoreSimulator reports the device `Booted`.
pub const SIM_BOOT_CMD_ENV: &str = "XCLOOM_SIM_BOOT_CMD";
/// Set to `1` / `true` to boot stock simulators (no daemon slimming) on every boot path.
pub const SIM_NO_SLIM_ENV: &str = "XCLOOM_SIM_NO_SLIM";
/// Set to `1` / `true` to bypass a host `sim-boot` queue wrapper on `PATH` and run XCLoom's native
/// `flock` + built-in pre-boot `disabled.plist` + `xcrun simctl boot` backend directly.
///
/// Guarantees a single owner of `disabled.plist` per backend: XCLoom never combines `sim-boot`
/// with its own `disabled.plist` mutations.
pub const SIM_PREFER_BUILTIN_SLIM_ENV: &str = "XCLOOM_SIM_PREFER_BUILTIN_SLIM";

/// Resolved 3-tier portable simulator boot backend:
/// 1. `XCLOOM_SIM_BOOT_BIN` / `XCLOOM_SIM_BOOT_CMD` (`"custom_sim_boot"`, fail-closed if invalid)
/// 2. `sim-boot` discovered on `PATH` (`"sim-boot"`, never a hard-coded per-user path)
/// 3. Native `xcrun simctl boot` + `xcrun simctl bootstatus -b` (`"xcrun_simctl_boot"`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootBackend {
    CustomSimBoot(Vec<String>),
    SimBoot(PathBuf),
    XcrunSimctlBoot,
}

impl BootBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CustomSimBoot(_) => "custom_sim_boot",
            Self::SimBoot(_) => "sim-boot",
            Self::XcrunSimctlBoot => "xcrun_simctl_boot",
        }
    }
}

/// Pure, testable 3-tier portable boot resolver.
pub fn resolve_boot_backend_from_inputs(
    boot_bin: Option<&str>,
    boot_cmd: Option<&str>,
    path_var: Option<&OsStr>,
) -> Result<BootBackend> {
    if let Some(raw_bin) = boot_bin.map(str::trim).filter(|s| !s.is_empty()) {
        let bin_path = Path::new(raw_bin);
        if !is_executable_file(bin_path) {
            bail!(
                "{SIM_BOOT_BIN_ENV}='{raw_bin}' does not exist or is not an executable file; refusing to fall back"
            );
        }
        return Ok(BootBackend::CustomSimBoot(vec![
            raw_bin.to_string(),
            "{udid}".to_string(),
        ]));
    }
    if let Some(raw_cmd) = boot_cmd.map(str::trim).filter(|s| !s.is_empty()) {
        let argv = parse_boot_cmd_template(raw_cmd)?;
        let prog = &argv[0];
        let prog_path = Path::new(prog);
        if prog.contains('/') {
            if !is_executable_file(prog_path) {
                bail!(
                    "{SIM_BOOT_CMD_ENV} program '{prog}' does not exist or is not executable; refusing to fall back"
                );
            }
        } else if find_program_in_path_env(prog, path_var).is_none() {
            bail!(
                "{SIM_BOOT_CMD_ENV} program '{prog}' was not found on PATH; refusing to fall back"
            );
        }
        return Ok(BootBackend::CustomSimBoot(argv));
    }
    if let Some(sim_boot) = find_program_in_path_env("sim-boot", path_var) {
        return Ok(BootBackend::SimBoot(sim_boot));
    }
    Ok(BootBackend::XcrunSimctlBoot)
}

/// Resolve the 3-tier portable simulator boot backend from the current process environment.
pub fn resolve_boot_backend() -> Result<BootBackend> {
    let boot_bin = std::env::var(SIM_BOOT_BIN_ENV).ok();
    let boot_cmd = std::env::var(SIM_BOOT_CMD_ENV).ok();
    let path_var = std::env::var_os("PATH");
    resolve_boot_backend_from_inputs(
        boot_bin.as_deref(),
        boot_cmd.as_deref(),
        path_var.as_deref(),
    )
}

/// Parse an external boot command template.
///
/// Accepts either a JSON array of strings (`["/path/to/queue", "--slim", "{udid}"]`) or a
/// whitespace-separated argv (`/path/to/queue --slim {udid}`); no shell is involved.
/// At least one argument must contain the `{udid}` placeholder.
pub fn parse_boot_cmd_template(raw: &str) -> Result<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{SIM_BOOT_CMD_ENV} is empty");
    }
    let argv: Vec<String> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed).with_context(|| {
            format!("{SIM_BOOT_CMD_ENV} looks like JSON but is not an array of strings")
        })?
    } else {
        trimmed.split_whitespace().map(str::to_string).collect()
    };
    if argv.is_empty() || argv[0].trim().is_empty() {
        bail!("{SIM_BOOT_CMD_ENV} has no program");
    }
    if !argv.iter().any(|a| a.contains("{udid}")) {
        bail!(
            "{SIM_BOOT_CMD_ENV} must contain a `{{udid}}` placeholder (got {:?})",
            argv
        );
    }
    Ok(argv)
}

pub fn expand_boot_cmd_template(template: &[String], udid: &str) -> Vec<String> {
    template.iter().map(|a| a.replace("{udid}", udid)).collect()
}

pub(crate) struct BootLock {
    _lock: Option<xcloom_core::fs_safe::LockedFile>,
}

impl BootLock {
    pub(crate) fn acquire(dir: Option<&Path>) -> Result<Self> {
        let Some(dir) = dir else {
            return Ok(Self { _lock: None });
        };
        fs::create_dir_all(dir)?;
        let mut open_opts = OpenOptions::new();
        open_opts.create(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            open_opts.custom_flags(libc::O_CLOEXEC);
        }
        let lock_path = dir.join("sim-boot.lock");
        let f = open_opts
            .open(&lock_path)
            .with_context(|| format!("opening {}", lock_path.display()))?;
        let lock = xcloom_core::fs_safe::LockedFile::lock_exclusive(f)
            .with_context(|| format!("locking {}", lock_path.display()))?;
        Ok(Self { _lock: Some(lock) })
    }
}
