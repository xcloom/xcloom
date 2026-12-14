use super::*;

#[test]
fn console_capture_waits_for_launch_confirmation_and_drains_on_sigint() {
    // Simulates `devicectl`: prints pre-launch tunnel status, waits briefly, prints launch
    // confirmation, then handles SIGINT by flushing a buffered final log line before exiting.
    #[cfg(target_os = "macos")]
    let sh = "/bin/dash";
    #[cfg(not(target_os = "macos"))]
    let sh = "/bin/sh";
    let mut cmd = Command::new(sh);
    cmd.args([
        "-c",
        "trap 'echo flushed-on-sigint; kill \"$spid\" 2>/dev/null; exit 0' INT TERM; \
         echo 'Acquired tunnel connection to device.'; \
         sleep 0.02; \
         echo 'Launched application com.example.App with pid 4242'; \
         echo 'runtime-line-1'; \
         sleep 10 & spid=$!; wait \"$spid\"",
    ]);
    let mut launches = 0;
    let mut stops = 0;
    let lines = capture_bounded_console_command_with(
        &mut cmd,
        Duration::from_millis(50),
        Duration::from_secs(2),
        Duration::from_millis(600),
        &mut || launches += 1,
        &mut || stops += 1,
    )
    .unwrap();
    assert_eq!(launches, 1, "launch confirmation is reported once");
    assert_eq!(stops, 1, "stopping the console is reported once");
    assert!(
        lines.iter().any(|l| l.contains("runtime-line-1")),
        "expected post-launch line, got: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("flushed-on-sigint")),
        "expected graceful SIGINT/SIGTERM drain before SIGKILL, got: {lines:?}"
    );
}
