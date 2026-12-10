//! Single timeout-bounded runner for non-lifecycle `xcrun simctl` commands outside `xcloom-sim`.
//!
//! Simulator lifecycle operations (`boot`, `shutdown`, `erase`, `delete`, `create`, `bootstatus`)
//! remain exclusively owned by `xcloom-sim` (which coordinates leases, slim preboot plists, and
//! shared-machine serialization). This module exposes typed constructors only for read-only probes
//! and per-device runtime operations so crates that do not depend on `xcloom-sim` still execute
//! `xcrun simctl` through one monotonic-timeout, pipe-drained process-group runner.

use anyhow::Result;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::{Command, ExitStatus, Output};
use std::time::Duration;

/// Canonical path to Apple's `xcrun` launcher.
pub const XCRUN_BIN: &str = "/usr/bin/xcrun";

/// Minimal deterministic `PATH` preserved by [`SimctlCommand::clean_env`] when the caller's map
/// omits `PATH`.
const MINIMAL_SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Default timeout for read-only inventory probes (`list devices`, `list runtimes`).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for fast per-device control commands (`terminate`, `get_app_container`, `openurl`).
pub const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(15);

/// Default timeout for app launch and screenshot capture (`launch`, `io screenshot`).
pub const DEFAULT_LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for bundle installation and video recording (`install`, `io recordVideo`).
pub const DEFAULT_INSTALL_TIMEOUT: Duration = Duration::from_secs(120);

/// Default timeout for `simctl spawn` invocations (covers full hosted XCTest / Swift Testing runs).
pub const DEFAULT_SPAWN_TIMEOUT: Duration = Duration::from_secs(600);

/// A configured non-lifecycle `xcrun simctl` invocation with an explicit timeout.
#[derive(Debug, Clone)]
pub struct SimctlCommand {
    program: OsString,
    args: Vec<OsString>,
    env_clear: bool,
    envs: Vec<(OsString, OsString)>,
    timeout: Duration,
    op_label: &'static str,
}

impl SimctlCommand {
    fn new(op_label: &'static str, timeout: Duration, initial_args: &[&str]) -> Self {
        let mut args = Vec::with_capacity(initial_args.len() + 1);
        args.push(OsString::from("simctl"));
        for a in initial_args {
            args.push(OsString::from(*a));
        }
        Self {
            program: OsString::from(XCRUN_BIN),
            args,
            env_clear: false,
            envs: Vec::new(),
            timeout,
            op_label,
        }
    }

    #[cfg(test)]
    fn with_program(
        program: impl AsRef<OsStr>,
        op_label: &'static str,
        timeout: Duration,
        args: &[&str],
    ) -> Self {
        Self {
            program: program.as_ref().to_os_string(),
            args: args.iter().map(OsString::from).collect(),
            env_clear: false,
            envs: Vec::new(),
            timeout,
            op_label,
        }
    }

    /// `xcrun simctl list devices -j`
    pub fn list_devices() -> Self {
        Self::new(
            "xcrun simctl list devices -j",
            DEFAULT_PROBE_TIMEOUT,
            &["list", "devices", "-j"],
        )
    }

    /// `xcrun simctl --set <set_name> list devices -j`
    pub fn list_devices_in_set(set_name: impl AsRef<OsStr>) -> Self {
        let mut cmd = Self::new(
            "xcrun simctl --set ... list devices -j",
            DEFAULT_PROBE_TIMEOUT,
            &["--set"],
        );
        cmd.arg(set_name).args(["list", "devices", "-j"]);
        cmd
    }

    /// `xcrun simctl list runtimes -j`
    pub fn list_runtimes() -> Self {
        Self::new(
            "xcrun simctl list runtimes -j",
            DEFAULT_PROBE_TIMEOUT,
            &["list", "runtimes", "-j"],
        )
    }

    /// `xcrun simctl install <udid> <app_path>`
    pub fn install(udid: &str, app_path: &Path) -> Self {
        let mut cmd = Self::new(
            "xcrun simctl install",
            DEFAULT_INSTALL_TIMEOUT,
            &["install", udid],
        );
        cmd.arg(app_path);
        cmd
    }

    /// `xcrun simctl launch <udid> <bundle_id>`
    pub fn launch(udid: &str, bundle_id: &str) -> Self {
        Self::new(
            "xcrun simctl launch",
            DEFAULT_LAUNCH_TIMEOUT,
            &["launch", udid, bundle_id],
        )
    }

    /// `xcrun simctl launch --terminate-running-process <udid> <bundle_id>`
    pub fn launch_terminating(udid: &str, bundle_id: &str) -> Self {
        Self::new(
            "xcrun simctl launch --terminate-running-process",
            DEFAULT_LAUNCH_TIMEOUT,
            &["launch", "--terminate-running-process", udid, bundle_id],
        )
    }

    /// `xcrun simctl launch --console --terminate-running-process <udid> <bundle_id>`
    ///
    /// Runs a hosted app test process under SpringBoard/FrontBoard with stdout/stderr attached to
    /// the command pipes and a test-suite timeout (`DEFAULT_SPAWN_TIMEOUT`). Note that `simctl
    /// launch --console` exits 0 even when the app exits non-zero or crashes; callers MUST read
    /// the structured hosted status file written by the injected test runner to determine pass,
    /// fail, zero-match, or crash.
    pub fn launch_console_terminating(udid: &str, bundle_id: &str) -> Self {
        Self::new(
            "xcrun simctl launch --console --terminate-running-process",
            DEFAULT_SPAWN_TIMEOUT,
            &[
                "launch",
                "--console",
                "--terminate-running-process",
                udid,
                bundle_id,
            ],
        )
    }

    /// `xcrun simctl terminate <udid> <bundle_id>`
    pub fn terminate(udid: &str, bundle_id: &str) -> Self {
        Self::new(
            "xcrun simctl terminate",
            DEFAULT_CONTROL_TIMEOUT,
            &["terminate", udid, bundle_id],
        )
    }

    /// `xcrun simctl get_app_container <udid> <bundle_id> <container>`
    pub fn get_app_container(udid: &str, bundle_id: &str, container: &str) -> Self {
        Self::new(
            "xcrun simctl get_app_container",
            DEFAULT_CONTROL_TIMEOUT,
            &["get_app_container", udid, bundle_id, container],
        )
    }

    /// `xcrun simctl openurl <udid> <url>`
    pub fn openurl(udid: &str, url: &str) -> Self {
        Self::new(
            "xcrun simctl openurl",
            DEFAULT_CONTROL_TIMEOUT,
            &["openurl", udid, url],
        )
    }

    /// `xcrun simctl io <udid> screenshot <output_path>`
    pub fn io_screenshot(udid: &str, output_path: &Path) -> Self {
        let mut cmd = Self::new(
            "xcrun simctl io screenshot",
            DEFAULT_LAUNCH_TIMEOUT,
            &["io", udid, "screenshot"],
        );
        cmd.arg(output_path);
        cmd
    }

    /// `xcrun simctl io <udid> recordVideo --codec=<codec> [--force] <output_path>`
    pub fn io_record_video(udid: &str, codec: &str, force: bool, output_path: &Path) -> Self {
        let mut cmd = Self::new(
            "xcrun simctl io recordVideo",
            DEFAULT_INSTALL_TIMEOUT,
            &["io", udid, "recordVideo"],
        );
        cmd.arg(format!("--codec={codec}"));
        if force {
            cmd.arg("--force");
        }
        cmd.arg(output_path);
        cmd
    }

    /// `xcrun simctl spawn <udid> <program>`
    pub fn spawn(udid: &str, program: impl AsRef<OsStr>) -> Self {
        let mut cmd = Self::new(
            "xcrun simctl spawn",
            DEFAULT_SPAWN_TIMEOUT,
            &["spawn", udid],
        );
        cmd.arg(program);
        cmd
    }

    /// Append a single argument (for example app launch flags or `spawn` arguments).
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Append multiple arguments.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        for a in args {
            self.args.push(a.as_ref().to_os_string());
        }
        self
    }

    /// Set a single environment variable on the child process.
    pub fn env(&mut self, key: impl AsRef<OsStr>, val: impl AsRef<OsStr>) -> &mut Self {
        self.envs
            .push((key.as_ref().to_os_string(), val.as_ref().to_os_string()));
        self
    }

    /// Set multiple environment variables on the child process.
    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        for (k, v) in vars {
            self.envs
                .push((k.as_ref().to_os_string(), v.as_ref().to_os_string()));
        }
        self
    }

    /// Apply a clean untrusted-build environment (equivalent to clearing inherited variables,
    /// retaining minimal system `PATH` when `env_map` omits it, and applying `env_map`).
    pub fn clean_env(&mut self, env_map: &HashMap<String, String>) -> &mut Self {
        self.env_clear = true;
        if !env_map.contains_key("PATH") {
            self.env("PATH", MINIMAL_SYSTEM_PATH);
        }
        self.envs(env_map);
        self
    }

    /// Override the monotonic execution timeout for [`Self::output`] and [`Self::status`].
    pub fn timeout(&mut self, timeout: Duration) -> &mut Self {
        self.timeout = timeout;
        self
    }

    /// Configured timeout duration.
    pub fn configured_timeout(&self) -> Duration {
        self.timeout
    }

    /// Configured argument vector (excluding the executable path).
    pub fn argv(&self) -> &[OsString] {
        &self.args
    }

    /// Materialize a `std::process::Command` for callers managing their own streaming or
    /// signal-cancellable child lifecycle (such as `io recordVideo` or cancellable replay loops).
    pub fn to_command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        if self.env_clear {
            cmd.env_clear();
        }
        for (k, v) in &self.envs {
            cmd.env(k, v);
        }
        cmd
    }

    /// Execute the command with `stdin = null`, concurrently drained stdout/stderr pipes,
    /// an isolated process group, and the configured monotonic timeout.
    pub fn output(&self) -> Result<Output> {
        #[cfg(unix)]
        {
            crate::process_guard::output_within(
                self.to_command(),
                self.timeout,
                true,
                self.op_label,
            )
        }
        #[cfg(not(unix))]
        {
            use anyhow::Context;
            use std::process::Stdio;
            self.to_command()
                .stdin(Stdio::null())
                .output()
                .with_context(|| format!("running {}", self.op_label))
        }
    }

    /// Execute the command under the same timeout and pipe bounds as [`Self::output`] and return
    /// its [`ExitStatus`].
    pub fn status(&self) -> Result<ExitStatus> {
        Ok(self.output()?.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn argv_strs(cmd: &SimctlCommand) -> Vec<String> {
        cmd.argv()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn typed_constructors_build_exact_non_lifecycle_argv_and_timeouts() {
        let list = SimctlCommand::list_devices();
        assert_eq!(argv_strs(&list), ["simctl", "list", "devices", "-j"]);
        assert_eq!(list.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

        let previews = SimctlCommand::list_devices_in_set("previews");
        assert_eq!(
            argv_strs(&previews),
            ["simctl", "--set", "previews", "list", "devices", "-j"]
        );
        assert_eq!(previews.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

        let runtimes = SimctlCommand::list_runtimes();
        assert_eq!(argv_strs(&runtimes), ["simctl", "list", "runtimes", "-j"]);

        let inst = SimctlCommand::install("UDID-1", Path::new("/tmp/Demo.app"));
        assert_eq!(
            argv_strs(&inst),
            ["simctl", "install", "UDID-1", "/tmp/Demo.app"]
        );
        assert_eq!(inst.configured_timeout(), DEFAULT_INSTALL_TIMEOUT);

        let launch = SimctlCommand::launch("UDID-1", "com.example.demo");
        assert_eq!(
            argv_strs(&launch),
            ["simctl", "launch", "UDID-1", "com.example.demo"]
        );
        assert_eq!(launch.configured_timeout(), DEFAULT_LAUNCH_TIMEOUT);

        let relaunch = SimctlCommand::launch_terminating("UDID-1", "com.example.demo");
        assert_eq!(
            argv_strs(&relaunch),
            [
                "simctl",
                "launch",
                "--terminate-running-process",
                "UDID-1",
                "com.example.demo"
            ]
        );

        let console_launch =
            SimctlCommand::launch_console_terminating("UDID-1", "com.example.demo");
        assert_eq!(
            argv_strs(&console_launch),
            [
                "simctl",
                "launch",
                "--console",
                "--terminate-running-process",
                "UDID-1",
                "com.example.demo"
            ]
        );
        assert_eq!(console_launch.configured_timeout(), DEFAULT_SPAWN_TIMEOUT);

        let term = SimctlCommand::terminate("UDID-1", "com.example.demo");
        assert_eq!(
            argv_strs(&term),
            ["simctl", "terminate", "UDID-1", "com.example.demo"]
        );
        assert_eq!(term.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

        let cont = SimctlCommand::get_app_container("UDID-1", "com.example.demo", "app");
        assert_eq!(
            argv_strs(&cont),
            [
                "simctl",
                "get_app_container",
                "UDID-1",
                "com.example.demo",
                "app"
            ]
        );

        let url = SimctlCommand::openurl("UDID-1", "demo://open");
        assert_eq!(
            argv_strs(&url),
            ["simctl", "openurl", "UDID-1", "demo://open"]
        );

        let shot = SimctlCommand::io_screenshot("UDID-1", Path::new("/tmp/frame.png"));
        assert_eq!(
            argv_strs(&shot),
            ["simctl", "io", "UDID-1", "screenshot", "/tmp/frame.png"]
        );

        let rec = SimctlCommand::io_record_video("UDID-1", "h264", true, Path::new("/tmp/a.mp4"));
        assert_eq!(
            argv_strs(&rec),
            [
                "simctl",
                "io",
                "UDID-1",
                "recordVideo",
                "--codec=h264",
                "--force",
                "/tmp/a.mp4"
            ]
        );

        let mut sp = SimctlCommand::spawn("UDID-1", PathBuf::from("launchctl"));
        sp.arg("list");
        assert_eq!(
            argv_strs(&sp),
            ["simctl", "spawn", "UDID-1", "launchctl", "list"]
        );
        assert_eq!(sp.configured_timeout(), DEFAULT_SPAWN_TIMEOUT);
    }

    #[cfg(unix)]
    #[test]
    fn output_enforces_monotonic_timeout_and_kills_hung_child() {
        let mut cmd = SimctlCommand::with_program(
            "/bin/sh",
            "test hung simctl",
            Duration::from_millis(120),
            &["-c", "exec /bin/sleep 30"],
        );
        cmd.timeout(Duration::from_millis(120));
        let err = cmd
            .output()
            .expect_err("hung child must fail with CommandTimedOut");
        assert!(
            crate::process_guard::CommandTimedOut::find(&err).is_some(),
            "expected CommandTimedOut in chain, got: {err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn output_drains_large_stdout_and_stderr_without_pipe_deadlock() {
        // Produce >128 KiB on stdout and >128 KiB on stderr concurrently so a naive wait-before-read
        // implementation would deadlock on the 64 KiB OS pipe buffer.
        let script = concat!(
            "yes 0123456789abcdef | head -n 9000; ",
            "yes fedcba9876543210 | head -n 9000 >&2"
        );
        let cmd = SimctlCommand::with_program(
            "/bin/sh",
            "test large pipes",
            Duration::from_secs(5),
            &["-c", script],
        );
        let out = cmd.output().expect("pipe-drained command must complete");
        assert!(out.status.success());
        assert!(out.stdout.len() > 128 * 1024);
        assert!(out.stderr.len() > 128 * 1024);
    }

    #[cfg(unix)]
    #[test]
    fn clean_env_clears_inherited_vars_and_preserves_minimal_path() {
        let mut env_map = HashMap::new();
        env_map.insert("XCLOOM_TEST_MARK".to_string(), "present".to_string());
        let mut cmd = SimctlCommand::with_program(
            "/bin/sh",
            "test clean_env",
            Duration::from_secs(5),
            &[
                "-c",
                "printf '%s|%s|%s' \"$PATH\" \"$XCLOOM_TEST_MARK\" \"${HOME:-}\"",
            ],
        );
        cmd.clean_env(&env_map);
        let out = cmd.output().expect("clean_env command succeeds");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{MINIMAL_SYSTEM_PATH}|present|")
        );
    }
}
