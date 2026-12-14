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

/// Default timeout for app launch (`launch`, `launch --console`).
pub const DEFAULT_LAUNCH_TIMEOUT: Duration = Duration::from_secs(120);

/// Default timeout for simulator screenshot capture (`io screenshot`).
pub const DEFAULT_SCREENSHOT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for bundle installation and video recording (`install`, `io recordVideo`).
pub const DEFAULT_INSTALL_TIMEOUT: Duration = Duration::from_secs(600);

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

    /// `xcrun simctl list devicetypes -j`
    pub fn list_devicetypes() -> Self {
        Self::new(
            "xcrun simctl list devicetypes -j",
            DEFAULT_PROBE_TIMEOUT,
            &["list", "devicetypes", "-j"],
        )
    }

    /// `xcrun simctl help`
    pub fn help() -> Self {
        Self::new("xcrun simctl help", DEFAULT_PROBE_TIMEOUT, &["help"])
    }

    /// `xcrun --find simctl`
    pub fn find_simctl() -> Self {
        Self {
            program: OsString::from(XCRUN_BIN),
            args: vec![OsString::from("--find"), OsString::from("simctl")],
            env_clear: false,
            envs: Vec::new(),
            timeout: DEFAULT_PROBE_TIMEOUT,
            op_label: "xcrun --find simctl",
        }
    }

    /// `xcrun simctl uninstall <udid> <bundle_id>`
    pub fn uninstall(udid: &str, bundle_id: &str) -> Self {
        Self::new(
            "xcrun simctl uninstall",
            DEFAULT_CONTROL_TIMEOUT,
            &["uninstall", udid, bundle_id],
        )
    }

    /// `xcrun simctl launch --console <udid> <bundle_id>`
    pub fn launch_console(udid: &str, bundle_id: &str) -> Self {
        Self::new(
            "xcrun simctl launch --console",
            DEFAULT_LAUNCH_TIMEOUT,
            &["launch", "--console", udid, bundle_id],
        )
    }

    /// `xcrun simctl io <udid> enumerate`
    pub fn io_enumerate(udid: &str) -> Self {
        Self::new(
            "xcrun simctl io enumerate",
            DEFAULT_PROBE_TIMEOUT,
            &["io", udid, "enumerate"],
        )
    }

    /// `xcrun simctl pbcopy <udid>`
    pub fn pbcopy(udid: &str) -> Self {
        Self::new(
            "xcrun simctl pbcopy",
            DEFAULT_CONTROL_TIMEOUT,
            &["pbcopy", udid],
        )
    }

    /// `xcrun simctl ui <udid> <subargs...>`
    pub fn ui(udid: &str, subargs: &[&str]) -> Self {
        let mut cmd = Self::new("xcrun simctl ui", DEFAULT_CONTROL_TIMEOUT, &["ui", udid]);
        cmd.args(subargs);
        cmd
    }

    /// `xcrun simctl status_bar <udid> list`
    pub fn status_bar_list(udid: &str) -> Self {
        Self::new(
            "xcrun simctl status_bar list",
            DEFAULT_CONTROL_TIMEOUT,
            &["status_bar", udid, "list"],
        )
    }

    /// `xcrun simctl push <udid> <bundle_id> <payload_path>`
    pub fn push(udid: &str, bundle_id: &str, payload_path: &Path) -> Self {
        let mut cmd = Self::new(
            "xcrun simctl push",
            DEFAULT_CONTROL_TIMEOUT,
            &["push", udid, bundle_id],
        );
        cmd.arg(payload_path);
        cmd
    }

    /// `xcrun simctl location <udid> set <coords>`
    pub fn location_set(udid: &str, coords: &str) -> Self {
        Self::new(
            "xcrun simctl location set",
            DEFAULT_CONTROL_TIMEOUT,
            &["location", udid, "set", coords],
        )
    }

    /// `xcrun simctl location <udid> clear`
    pub fn location_clear(udid: &str) -> Self {
        Self::new(
            "xcrun simctl location clear",
            DEFAULT_CONTROL_TIMEOUT,
            &["location", udid, "clear"],
        )
    }

    /// `xcrun simctl privacy <udid> <action> <service>`
    pub fn privacy(udid: &str, action: &str, service: &str) -> Self {
        Self::new(
            "xcrun simctl privacy",
            DEFAULT_CONTROL_TIMEOUT,
            &["privacy", udid, action, service],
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
            DEFAULT_SCREENSHOT_TIMEOUT,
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

    /// Argument vector (excluding the `xcrun` binary path) as owned `String`s, for callers
    /// bridging into an injectable `CommandRunner` or CLI argv builders.
    pub fn argv_strings(&self) -> Vec<String> {
        self.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    /// Full executable argv (`[XCRUN_BIN, "simctl", ...]`) as owned `String`s, for callers
    /// constructing `WatchdogAction::Exec` specifications.
    pub fn exec_argv(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.args.len() + 1);
        out.push(self.program.to_string_lossy().into_owned());
        out.extend(self.args.iter().map(|a| a.to_string_lossy().into_owned()));
        out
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
#[path = "simctl_runner_tests.rs"]
mod tests;
