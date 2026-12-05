//! T1 oracle test: the SwiftPM executable path a new user follows. `swift package init --type
//! executable` creates the package, `xcloom build` builds it and prints `next  xcloom run --device
//! macos`, and that command runs the program in the foreground like `swift run`: stdout, stdin and
//! the exit code pass through. Runs the real `swift` toolchain and the built `xcloom` binary.
//!
//! Runs with `cargo test -p xcloom-cli --features oracle-tests --test spm_exec_run_oracle`, and in
//! `scripts/test-tier.sh T1 --oracle-only`. Fails when `swift` is missing.

#![cfg(target_os = "macos")]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn require_tool(name: &str) {
    let out = Command::new("which")
        .arg(name)
        .output()
        .unwrap_or_else(|e| panic!("failed probing oracle tool `{name}`: {e}"));
    assert!(
        out.status.success(),
        "required oracle tool `{name}` not found in PATH (oracle-tests fails when oracle is missing)"
    );
}

fn show(out: &Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// `xcloom <args>` in `dir` with a private cache, feeding `stdin` to it.
fn xcloom(dir: &Path, cache: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xcloom"))
        .current_dir(dir)
        .env("DO_NOT_TRACK", "1")
        .env("XCLOOM_CACHE_DIR", cache)
        .env_remove("XCLOOM_TOKEN")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("running xcloom {args:?}: {e}"));
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(stdin)
        .expect("writing stdin");
    child.wait_with_output().expect("waiting for xcloom")
}

#[test]
fn swiftpm_executable_builds_and_runs_on_this_mac() {
    require_tool("swift");
    let td = TempDir::new().unwrap();
    let pkg = td.path().join("Hello");
    let cache = td.path().join("cache");
    std::fs::create_dir_all(&pkg).unwrap();
    let init = Command::new("swift")
        .current_dir(&pkg)
        .args(["package", "init", "--type", "executable", "--name", "Hello"])
        .output()
        .expect("running swift package init");
    assert!(init.status.success(), "swift package init: {}", show(&init));

    let build = xcloom(&pkg, &cache, &["build"], b"");
    let build_text = String::from_utf8_lossy(&build.stdout);
    assert!(build.status.success(), "xcloom build: {}", show(&build));
    assert!(
        build_text.contains("\n  bin   ") && !build_text.contains("\n  app   "),
        "a bare executable is labelled `bin`: {}",
        show(&build)
    );
    assert!(
        build_text.contains("next  xcloom run --device macos"),
        "{}",
        show(&build)
    );

    // The command `build` suggests: before the fix it read `Hello/Contents/Info.plist` and failed
    // with `Not a directory (os error 20)`.
    let run = xcloom(&pkg, &cache, &["run", "--device", "macos"], b"");
    assert_eq!(run.status.code(), Some(0), "xcloom run: {}", show(&run));
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("Hello, world!"),
        "{}",
        show(&run)
    );

    // stdin reaches the program and its exit code comes back.
    std::fs::write(
        pkg.join("Sources/Hello/Hello.swift"),
        r#"import Foundation

@main
struct Hello {
    static func main() {
        print("stdin: \(readLine() ?? "<eof>")")
        exit(3)
    }
}
"#,
    )
    .unwrap();
    let echo = xcloom(&pkg, &cache, &["run", "--device", "macos"], b"ping\n");
    assert_eq!(echo.status.code(), Some(3), "{}", show(&echo));
    assert!(
        String::from_utf8_lossy(&echo.stdout).contains("stdin: ping"),
        "{}",
        show(&echo)
    );
}
