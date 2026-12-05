use super::*;
use crate::process_guard::is_process_alive;
use std::io::{BufRead, BufReader};

/// Spawn `sh -c 'sleep 30 & echo $!; wait'` under `limits` and return the child plus the pid of
/// its `sleep` grandchild, read from the first stdout line (no timing guesses).
fn spawn_with_grandchild(limits: &WaitLimits) -> (Child, libc::pid_t) {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "/bin/sleep 30 & echo $!; wait"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    let mut child = spawn_limited(&mut cmd, limits, "sh").expect("spawn sh");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (child, line.trim().parse().expect("grandchild pid"))
}

fn assert_gone_soon(pid: libc::pid_t) {
    // A killed grandchild is reparented and reaped by launchd/init; allow it a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    while is_process_alive(pid) && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(!is_process_alive(pid), "process {pid} survived");
}

#[test]
fn a_child_past_its_limit_is_killed_and_reported() {
    let mut cmd = Command::new("/usr/bin/tail");
    cmd.args(["-f", "/dev/null"]);
    let err = output_within(cmd, Duration::from_millis(50), true, "tail").unwrap_err();
    let t = CommandTimedOut::find(&err).expect("timeout error");
    assert_eq!(t.label, "tail");
    assert!(!is_process_alive(t.pid as libc::pid_t));
}

#[test]
fn a_child_within_its_limit_returns_its_output() {
    let mut cmd = Command::new("/bin/echo");
    cmd.arg("done");
    let out = output_within(cmd, Duration::from_secs(30), false, "echo").unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"done\n");
}

#[test]
fn cancel_kills_the_whole_process_group_and_reaps_the_child() {
    let cancel = CancelToken::new();
    let limits = WaitLimits {
        cancel: Some(cancel.clone()),
        own_process_group: true,
        ..Default::default()
    };
    let (mut child, grandchild) = spawn_with_grandchild(&limits);
    let pid = child.id() as libc::pid_t;
    cancel.cancel();
    let err = wait_limited(&mut child, &limits, "sh").unwrap_err();
    assert_eq!(Canceled::find(&err).unwrap().label, "sh");
    assert!(!is_process_alive(pid), "child must be reaped");
    assert_gone_soon(grandchild);
}

#[test]
fn a_canceled_token_stops_the_spawn_itself() {
    let td = tempfile::tempdir().unwrap();
    let marker = td.path().join("ran");
    let cancel = CancelToken::new();
    cancel.cancel();
    let mut cmd = Command::new("/usr/bin/touch");
    cmd.arg(&marker);
    let limits = WaitLimits {
        cancel: Some(cancel),
        ..Default::default()
    };
    let err = status_within(cmd, &limits, "touch").unwrap_err();
    assert!(Canceled::find(&err).is_some());
    assert!(!marker.exists());
}

#[test]
fn an_uncanceled_wait_returns_the_exit_status_and_applies_nice_relative_to_ours() {
    use std::io::{Read, Write};
    // The child prints its signed nice value (exit codes wrap negative values mod 256)
    // only after spawn_limited has returned and reniced it, then exits with a known code.
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "read go; /bin/ps -o nice= -p $$; exit 42"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let limits = WaitLimits {
        cancel: Some(CancelToken::new()),
        own_process_group: true,
        nice: 7,
        ..Default::default()
    };
    let mut child = spawn_limited(&mut cmd, &limits, "sh").unwrap();
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let status = wait_limited(&mut child, &limits, "sh").unwrap();
    assert_eq!(status.code(), Some(42));
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let child_nice: libc::c_int = out
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("parsing child nice from {out:?}: {e}"));
    // SAFETY: plain getpriority(2) on this process.
    let ours = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    let max_nice = if cfg!(target_os = "macos") { 20 } else { 19 };
    assert_eq!(child_nice, ours.saturating_add(7).min(max_nice));
}

#[test]
fn the_parent_death_guard_arms_and_stands_down_around_a_long_child() {
    let cancel = CancelToken::new();
    let limits = WaitLimits {
        cancel: Some(cancel.clone()),
        own_process_group: true,
        parent_death_guard_after: Some(Duration::ZERO),
        ..Default::default()
    };
    // Exits on its own after the guard is armed.
    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("0.05");
    assert!(status_within(cmd, &limits, "sleep").unwrap().success());

    // Canceled while the guard is armed: the group still dies and the guard is disarmed.
    let (mut child, grandchild) = spawn_with_grandchild(&limits);
    cancel.cancel();
    assert!(wait_limited(&mut child, &limits, "sh").is_err());
    assert_gone_soon(grandchild);
}
