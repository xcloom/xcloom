//! `xcloom run` for a product that is a bare executable instead of an `.app` bundle (a SwiftPM
//! executable such as the one `swift package init --type executable` creates). It runs in the
//! foreground the way `swift run` runs it: stdin, stdout and stderr are the terminal's, and
//! `xcloom run` exits with the program's exit code.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use xcloom_core::config::ApplePlatform;

/// What a successful build produced for `xcloom run` to launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunProduct {
    /// A directory bundle (`.app`) to install and launch on a simulator, device or this Mac.
    AppBundle,
    /// A single executable file, run in the foreground on this Mac.
    BareExecutable,
}

/// A regular file is a bare executable; anything else (an `.app` directory, or a path that does
/// not exist, which the bundle path then reports) is treated as an app bundle.
pub(crate) fn classify_run_product(path: &Path) -> RunProduct {
    if path.is_file() {
        RunProduct::BareExecutable
    } else {
        RunProduct::AppBundle
    }
}

/// The exit code a shell reports for `status`: the program's own code, or 128 + the signal
/// number when a signal ended it.
pub(crate) fn exit_code_of(status: ExitStatus) -> i32 {
    status
        .code()
        .or_else(|| status.signal().map(|sig| 128 + sig))
        .unwrap_or(1)
}

/// ` --repo <dir>` when the command was not run from the project directory, else empty.
pub(crate) fn repo_flag(repo: &Path) -> String {
    if repo == Path::new(".") {
        String::new()
    } else {
        format!(
            " --repo {}",
            crate::merge_cli::shell_quote_posix_arg(&repo.to_string_lossy())
        )
    }
}

/// A bare executable runs only on this Mac; any other `--device` is a usage error that names the
/// command that works.
pub(crate) fn check_bare_executable_platform(
    platform: ApplePlatform,
    executable: &Path,
    repo_flag: &str,
) -> Result<()> {
    if platform == ApplePlatform::MacOs && std::env::consts::OS == "macos" {
        return Ok(());
    }
    Err(crate::output::CliError::err(
        "usage_error",
        format!(
            "{} is a command-line executable, not an app bundle, so it runs only on this Mac: xcloom run --device macos{repo_flag}",
            executable.display()
        ),
    ))
}

/// The `--json` result of running a bare executable.
pub(crate) fn bare_run_json(
    build_res: &Value,
    executable: &Path,
    exit_code: i32,
    stdout: &[u8],
    stderr: &[u8],
) -> Value {
    json!({
        "ok": exit_code == 0,
        "engine": build_res["engine"],
        "product": "executable",
        "app_path": executable,
        "device": "macos",
        "exit_code": exit_code,
        "stdout": String::from_utf8_lossy(stdout),
        "stderr": String::from_utf8_lossy(stderr),
    })
}

/// Run `executable` in the foreground from the current directory and return when it exits. With
/// `json`, its stdout and stderr are captured into the JSON result; otherwise they are the
/// terminal's. A non-zero exit ends `xcloom` with the same code.
pub(crate) async fn run_bare_executable(
    executable: &Path,
    build_res: &Value,
    json: bool,
) -> Result<()> {
    let mut cmd = Command::new(executable);
    cmd.stdin(Stdio::inherit());
    let code = if json {
        let out = cmd
            .output()
            .with_context(|| format!("running {}", executable.display()))?;
        let code = exit_code_of(out.status);
        let doc = bare_run_json(build_res, executable, code, &out.stdout, &out.stderr);
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
        if code != 0 {
            crate::output::Output::mark_json_emitted();
        }
        code
    } else {
        let status = cmd
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| format!("running {}", executable.display()))?;
        exit_code_of(status)
    };
    if code != 0 {
        crate::telemetry::finish_cli_invocation(code, Some("program_exit_nonzero")).await;
        std::process::exit(code);
    }
    Ok(())
}

#[cfg(test)]
#[path = "run_bin_tests.rs"]
mod tests;
