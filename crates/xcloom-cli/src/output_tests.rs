use super::*;

#[test]
fn success_documents_get_ok_true_and_failure_reports_ok_false() {
    let pretty = finish_json_text("{\n  \"status\": \"dry_run\"\n}".into(), None);
    let v: Value = serde_json::from_str(&pretty).unwrap();
    assert_eq!(v, json!({"status": "dry_run", "ok": true}));
    assert!(pretty.contains('\n'));

    let compact = finish_json_text("{\"a\":1}".into(), None);
    assert_eq!(compact, "{\"a\":1,\"ok\":true}");

    // Documents that already report `ok`, arrays and non-JSON text are left alone.
    let failed = "{\"ok\":false,\"error\":{}}".to_string();
    assert_eq!(finish_json_text(failed.clone(), None), failed);
    assert_eq!(finish_json_text("[1,2]".into(), None), "[1,2]");
    assert_eq!(finish_json_text("plain".into(), None), "plain");
}

#[test]
fn status_document_adds_ok_and_the_shared_error_object() {
    let ok = json_status_document(json!({"removed_paths": []}), None);
    assert_eq!(ok["ok"], true);
    assert!(ok.get("error").is_none());

    let failed = json_status_document(
        json!({"checks": []}),
        Some(("sim_assert_failed", "1 of 2 assertion(s) failed")),
    );
    assert_eq!(failed["ok"], false);
    assert_eq!(
        failed["error"],
        json_error_object("sim_assert_failed", "1 of 2 assertion(s) failed", 1)
    );
}

#[test]
fn empty_directory_is_project_not_found_for_build_and_test() {
    let td = tempfile::tempdir().unwrap();
    let err = crate::project_detect::require_local_project(td.path(), None, "build").unwrap_err();
    assert_eq!(error_code(&err), "project_not_found");
    assert_eq!(
        format!("{err:#}"),
        format!(
            "no Xcode project, workspace, Package.swift or project.yml in {}\n  \
             run it from your app folder, or: xcloom build --repo path/to/App",
            td.path().display()
        )
    );
    // `xcloom init` needs a project too, so it is never the advice for a missing one.
    assert!(!format!("{err:#}").contains("init"), "{err:#}");
    // The explain footer would only repeat the message.
    assert_eq!(
        crate::explain_cli::format_cli_error_footer(&format!("{err:#}"), error_code(&err)),
        None
    );

    std::fs::write(
        td.path().join("Package.swift"),
        "// swift-tools-version:5.9\n",
    )
    .unwrap();
    assert!(crate::project_detect::require_local_project(td.path(), None, "x").is_ok());
}

#[test]
fn json_stderr_summary_is_single_line_and_build_summary_includes_top_errors() {
    let line = format_json_stderr_summary("project_not_found", "\n  no project here\nsecond line");
    assert_eq!(line, "xcloom: error [project_not_found]: no project here");
    let coded = format_json_stderr_summary(
        "XCLOOM-CLOUD-LOGIN-REQUIRED",
        "XCLOOM-CLOUD-LOGIN-REQUIRED: not logged in (run `xcloom login`)",
    );
    assert_eq!(
        coded,
        "xcloom: error [XCLOOM-CLOUD-LOGIN-REQUIRED]: not logged in (run `xcloom login`)"
    );

    let build_res = json!({
        "status": "failed",
        "error": {"code": "compile_failed", "message": "swiftc failed\ndetails..."},
        "diagnostics": [
            {"severity": "warning", "file": "A.swift", "line": 1, "message": "unused var"},
            {"severity": "error", "file": "B.swift", "line": 42, "message": "cannot find 'foo' in scope"},
            {"severity": "error", "file": "C.swift", "line": 7, "message": "type mismatch"},
            {"severity": "error", "file": "D.swift", "line": 9, "message": "third error omitted"},
        ]
    });
    let summary = crate::build_flow::format_build_json_stderr_summary(&build_res);
    let lines: Vec<&str> = summary.lines().collect();
    assert_eq!(lines.len(), 3, "{summary}");
    assert_eq!(lines[0], "xcloom: error [compile_failed]: swiftc failed");
    assert_eq!(lines[1], "  B.swift:42: cannot find 'foo' in scope");
    assert_eq!(lines[2], "  C.swift:7: type mismatch");
}

#[test]
fn stdout_closed_handling_is_unwind_safe_and_never_swallows_non_stdout_epipe() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // 1) Dedicated `StdoutClosed` matches `is_stdout_closed_error`; arbitrary socket/subprocess
    //    `io::ErrorKind::BrokenPipe` MUST NOT be mistaken for CLI stdout closure!
    let stdout_err = anyhow::Error::new(StdoutClosed).context("writing report");
    assert!(is_stdout_closed_error(&stdout_err));

    let socket_epipe = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "Broken pipe (os error 32)",
    ))
    .context("writing to remote socket");
    assert!(
        !is_stdout_closed_error(&socket_epipe),
        "non-stdout EPIPE from sockets/subprocesses must remain a real error"
    );

    assert!(is_broken_pipe_panic_message(
        "failed printing to stdout: Broken pipe (os error 32)"
    ));
    assert!(!is_broken_pipe_panic_message(
        "failed to print to socket: Broken pipe (os error 32)"
    ));
    assert!(!is_broken_pipe_panic_message(
        "index out of bounds: the len is 1 but the index is 2"
    ));

    // 2) Unwinding with `StdoutClosed` runs RAII `Drop` guards cleanly (unlike `process::exit(0)`).
    struct DropGuard(Arc<AtomicBool>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let dropped_flag = Arc::clone(&dropped);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _guard = DropGuard(dropped_flag);
        std::panic::panic_any(StdoutClosed);
    }));
    let payload = caught.expect_err("StdoutClosed must unwind");
    assert!(
        dropped.load(Ordering::SeqCst),
        "RAII Drop guard must run during StdoutClosed unwind"
    );
    assert!(is_stdout_closed_panic_payload(payload.as_ref()));

    // 3) `xcloom mcp` stdio mode is excluded from the stdout BrokenPipe panic hook.
    let argv = |s: &[&str]| -> Vec<std::ffi::OsString> { s.iter().map(Into::into).collect() };
    assert!(is_mcp_stdio_invocation(&argv(&["xcloom", "mcp"])));
    assert!(!is_mcp_stdio_invocation(&argv(&[
        "xcloom", "mcp", "--help"
    ])));
    for sub in ["install", "uninstall", "help"] {
        assert!(
            !is_mcp_stdio_invocation(&argv(&["xcloom", "mcp", sub, "--all"])),
            "`xcloom mcp {sub}` is a normal CLI command"
        );
    }
    assert!(!is_mcp_stdio_invocation(&argv(&[
        "xcloom", "xray", "App.app"
    ])));
}
