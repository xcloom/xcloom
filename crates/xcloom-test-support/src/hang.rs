//! A limit for tests whose failure is a hang, and cleanup for the stand-in children they run.

#[cfg(unix)]
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

#[cfg(unix)]
unsafe extern "C" {
    // POSIX `kill(2)`; `pid_t` is `i32` on macOS and Linux. Sending a signal is memory-safe.
    safe fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(unix)]
const SIGKILL: i32 = 9;

/// Whether a [`KillPidFileOnDrop`] dropped now sends its signal: always for an `always` guard,
/// otherwise only while the test is panicking.
#[cfg(unix)]
fn should_kill(always: bool, panicking: bool) -> bool {
    always || panicking
}

/// Kills, on drop, the process whose pid a test's stand-in child wrote to a file, together with
/// the process group it leads, so a child that never exits on its own cannot outlive the test.
#[cfg(unix)]
pub struct KillPidFileOnDrop {
    path: PathBuf,
    always: bool,
}

#[cfg(unix)]
impl KillPidFileOnDrop {
    /// Kill only when dropped while the test panics, that is when it failed. For a child the code
    /// under test must stop: after a pass that child is gone, and its pid may already belong to
    /// an unrelated process.
    pub fn on_failure(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            always: false,
        }
    }

    /// Kill on every drop. For a child the test expects to still be running when it ends.
    pub fn always(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            always: true,
        }
    }
}

#[cfg(unix)]
impl Drop for KillPidFileOnDrop {
    fn drop(&mut self) {
        if !should_kill(self.always, std::thread::panicking()) {
            return;
        }
        let Some(pid) = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| raw.trim().parse::<i32>().ok())
            .filter(|pid| *pid > 1)
        else {
            return;
        };
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
    }
}

/// Run `f` on its own thread and return its result, or fail the test once `limit` passes.
///
/// For a test whose failure is a hang or runaway work: a timeout that never fires, a wait on a
/// child that never exits, a parse that turned quadratic. Choose `limit` far above what a loaded
/// machine needs for the passing case and below what the failure takes, so it is not a speed
/// requirement (`XCL-REL-038`). A panic in `f` is raised again on the calling thread.
///
/// When `f` returns or panics, its thread is joined before this returns. On timeout the thread
/// is left running until the test binary exits, and so is any process `f` started: nothing here
/// reaps it. A test whose stand-in child never exits on its own should give that child a cleanup
/// guard that kills it on drop (for example by a pid file it writes), so a regression cannot
/// leave it running on the host.
pub fn hang_guard<T: Send + 'static>(
    limit: Duration,
    what: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("hang-guard".into())
        .spawn(move || {
            let _ = tx.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
        })
        .expect("spawn the hang-guard thread");
    match rx.recv_timeout(limit) {
        Ok(result) => {
            // The thread has sent its last message; joining waits only for it to unwind.
            let _ = thread.join();
            match result {
                Ok(value) => value,
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{what}: still running after {limit:?}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = thread.join();
            panic!("{what}: ended without a result")
        }
    }
}

#[cfg(test)]
#[path = "hang_tests.rs"]
mod tests;
