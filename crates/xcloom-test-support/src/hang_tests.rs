use super::hang_guard;
use std::sync::mpsc;
use std::time::Duration;

#[cfg(unix)]
#[test]
fn pid_file_guard_signals_when_always_or_while_the_test_fails() {
    for (always, panicking, want) in [
        (false, false, false),
        (false, true, true),
        (true, false, true),
        (true, true, true),
    ] {
        assert_eq!(
            super::should_kill(always, panicking),
            want,
            "always={always} panicking={panicking}"
        );
    }
}

#[cfg(unix)]
#[test]
fn pid_file_guard_kills_on_failure_or_always_and_spares_a_passing_test() {
    use super::{kill, KillPidFileOnDrop, SIGKILL};
    use std::os::unix::process::ExitStatusExt;
    use std::process::Child;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const SIGTERM: i32 = 15;

    /// Kills one of this test's own `sleep 3600` children if the test fails before reaping
    /// it, so a broken guard fails the test at its hang guard without leaving the sleeper
    /// behind. Once reaped, its pid may belong to another process and is left alone.
    struct Fallback {
        pid: i32,
        reaped: Arc<AtomicBool>,
    }
    impl Drop for Fallback {
        fn drop(&mut self) {
            if std::thread::panicking() && !self.reaped.load(Ordering::SeqCst) {
                kill(self.pid, SIGKILL);
            }
        }
    }

    let dir = std::env::temp_dir().join(format!("xcloom-pid-guard-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let spawn = |name: &str| {
        let child = std::process::Command::new("/bin/sleep")
            .arg("3600")
            .spawn()
            .unwrap();
        let pid_file = dir.join(name);
        std::fs::write(&pid_file, child.id().to_string()).unwrap();
        let fallback = Fallback {
            pid: child.id() as i32,
            reaped: Arc::default(),
        };
        (child, pid_file, fallback)
    };
    // The signal that ended `child`, or a test failure after 30 s if nothing ends it.
    let ended_by = |mut child: Child, fallback: &Fallback, what: &str| {
        let reaped = Arc::clone(&fallback.reaped);
        hang_guard(Duration::from_secs(30), what, move || {
            let status = child.wait().unwrap();
            reaped.store(true, Ordering::SeqCst);
            status.signal()
        })
    };

    // A passing test leaves the process alone: it ends by the SIGTERM sent here, not by a
    // SIGKILL from the guard, which would have been delivered first.
    let (spared, pid_file, spared_fallback) = spawn("spared.pid");
    drop(KillPidFileOnDrop::on_failure(pid_file));
    kill(spared.id() as i32, SIGTERM);
    assert_eq!(
        ended_by(spared, &spared_fallback, "the spared sleeper"),
        Some(SIGTERM)
    );

    // A failing test kills it while unwinding.
    let (failed, pid_file, failed_fallback) = spawn("failed.pid");
    let unwound = std::panic::catch_unwind(move || {
        let _guard = KillPidFileOnDrop::on_failure(pid_file);
        panic!("test failure");
    });
    assert!(unwound.is_err());
    assert_eq!(
        ended_by(failed, &failed_fallback, "the sleeper of a failed test"),
        Some(SIGKILL)
    );

    // `always` kills on a plain drop.
    let (kept, pid_file, kept_fallback) = spawn("kept.pid");
    drop(KillPidFileOnDrop::always(pid_file));
    assert_eq!(
        ended_by(kept, &kept_fallback, "the sleeper of an always guard"),
        Some(SIGKILL)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn returns_the_result_raises_panics_and_fails_a_call_that_never_ends() {
    assert_eq!(hang_guard(Duration::from_secs(60), "add", || 2 + 2), 4);

    let panicked = std::panic::catch_unwind(|| {
        hang_guard(Duration::from_secs(60), "boom", || -> () {
            panic!("inner failure")
        })
    })
    .unwrap_err();
    assert_eq!(panicked.downcast_ref::<&str>(), Some(&"inner failure"));

    // The guarded call waits for a message that is only sent after the guard gave up.
    let (release, blocked) = mpsc::channel::<()>();
    let hung = std::panic::catch_unwind(|| {
        hang_guard(Duration::from_millis(1), "blocked call", move || {
            blocked.recv()
        })
    })
    .unwrap_err();
    assert_eq!(
        hung.downcast_ref::<String>().map(String::as_str),
        Some("blocked call: still running after 1ms")
    );
    release.send(()).unwrap();
}
