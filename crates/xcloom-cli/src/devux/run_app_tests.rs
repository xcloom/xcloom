use super::*;
use crate::output::{error_code, error_exit_code, render_cli_error_json};
use clap::Parser;
use std::cell::Cell;

/// What `/usr/bin/open -g AuditMac.app` printed on macOS 26.6.2 for an app whose
/// `LSMinimumSystemVersion` is 27.2 (exit code 1, no process started).
const OPEN_INCOMPATIBLE_STDERR: &str =
    "_LSOpenURLsWithCompletionHandler() failed with error -10825.\n";

fn failed_open(stderr: &str) -> OpenOutcome {
    OpenOutcome {
        success: false,
        code: Some(1),
        stderr: stderr.to_string(),
    }
}

#[test]
fn macos_launch_that_open_refuses_fails_with_launch_failed_and_the_reason() {
    let app = Path::new("/cache/Products/Debug/AuditMac.app");
    let opened = Cell::new(None::<PathBuf>);
    let err = launch_macos_app_with(
        app,
        Some("27.2"),
        || Some("26.6.2".into()),
        |p| {
            opened.set(Some(p.to_path_buf()));
            Ok(failed_open(OPEN_INCOMPATIBLE_STDERR))
        },
    )
    .unwrap_err();
    assert_eq!(opened.take().as_deref(), Some(app));
    assert_eq!(error_code(&err), "launch_failed");
    assert_eq!(error_exit_code(&err), 1);
    let msg = err.to_string();
    assert!(
        msg.starts_with("macOS did not open AuditMac.app: it requires macOS 27.2 or newer and this Mac runs 26.6.2 (LaunchServices error -10825)"),
        "{msg}"
    );
    assert!(msg.contains("MACOSX_DEPLOYMENT_TARGET"), "{msg}");
    assert_eq!(
        render_cli_error_json(&err, 1)["error"]["code"],
        "launch_failed"
    );
}

#[test]
fn macos_launch_that_open_accepts_is_ok_without_probing_the_host() {
    let probed = Cell::new(false);
    launch_macos_app_with(
        Path::new("/x/App.app"),
        Some("14.0"),
        || {
            probed.set(true);
            None
        },
        |_| {
            Ok(OpenOutcome {
                success: true,
                code: Some(0),
                stderr: String::new(),
            })
        },
    )
    .unwrap();
    assert!(!probed.get());
}

#[test]
fn other_open_failures_quote_open_and_a_failed_spawn_is_an_error() {
    let app = Path::new("/x/App.app");
    let msg = macos_launch_failure_message(
        app,
        &failed_open("LSOpenURLsWithRole() failed with error -10810 for the file /x/App.app.\n"),
        Some("14.0"),
        Some("26.6.2"),
    );
    assert_eq!(
        msg,
        "macOS did not open App.app: /usr/bin/open failed (exit 1): LSOpenURLsWithRole() failed with error -10810 for the file /x/App.app."
    );
    let msg = macos_launch_failure_message(app, &failed_open(""), None, None);
    assert_eq!(
        msg,
        "macOS did not open App.app: /usr/bin/open failed (exit 1) without a message"
    );
    // -10825 without the plist key or host version still names the cause.
    let msg = macos_launch_failure_message(app, &failed_open(OPEN_INCOMPATIBLE_STDERR), None, None);
    assert!(
        msg.starts_with(
            "macOS did not open App.app: it requires a newer macOS (LaunchServices error -10825)"
        ),
        "{msg}"
    );

    let err = launch_macos_app_with(
        app,
        None,
        || None,
        |_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("running /usr/bin/open for /x/App.app"),
        "{err:#}"
    );
}

#[test]
fn launch_services_error_number_is_read_from_open_stderr() {
    assert_eq!(
        launch_services_error(OPEN_INCOMPATIBLE_STDERR),
        Some(-10825)
    );
    assert_eq!(
        launch_services_error("LSOpenURLsWithRole() failed with error -10810 for the file /x."),
        Some(-10810)
    );
    assert_eq!(launch_services_error("The file /x does not exist."), None);
    assert_eq!(launch_services_error("failed with error -"), None);
}

#[derive(Parser)]
struct RunCli {
    #[command(flatten)]
    run: RunArgs,
}

fn run_args(argv: &[&str]) -> RunArgs {
    RunCli::try_parse_from(std::iter::once("run").chain(argv.iter().copied()))
        .unwrap()
        .run
}

#[test]
fn rerun_command_repeats_the_run_with_its_flags() {
    assert_eq!(rerun_command(&run_args(&[])), "xcloom run");
    assert_eq!(
        rerun_command(&run_args(&["--device", "macos"])),
        "xcloom run --device macos"
    );
    let cmd = rerun_command(&run_args(&[
        "--repo",
        "My App",
        "--scheme",
        "Hello",
        "--configuration",
        "Release",
        "--device",
        "iPhone 17",
    ]));
    assert_eq!(
        cmd,
        "xcloom run --repo 'My App' --scheme Hello --configuration Release --device 'iPhone 17'"
    );
    crate::Cli::try_parse_from(shlex::split(&cmd).unwrap())
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
}
