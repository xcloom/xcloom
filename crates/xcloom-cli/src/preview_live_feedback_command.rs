//! `xcloom preview --live --on-feedback <CMD>`: hand each new `events.jsonl` line to a command.
//!
//! Every Circle & Pin or trace the `.dev` app sends is indexed in `<artifacts_dir>/events.jsonl`.
//! For each line written after the session started, `sh -c <CMD>` runs with that line (one JSON
//! object and a newline) on stdin. One worker thread runs the commands in `seq` order, one at a
//! time, each in its own process group and for at most [`COMMAND_TIMEOUT`]; it is the only thread
//! that reaps them ([`xcloom_core::process_guard::wait_limited`]). The live loop only queues lines
//! (at most [`QUEUE_DEPTH`] waiting; more are skipped with a message), so it never waits for a
//! command. When the session stops, the running command's process group is killed and the
//! worker is joined. The command's stdout goes to this process's stderr, so it never mixes with
//! `--json` output or an MCP stdio channel.

use crate::preview_live::artifacts::events::{read_artifact_events, ArtifactEventLine};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use xcloom_core::process_guard::{spawn_limited, wait_limited, CancelToken, WaitLimits};

/// Longest one command may run before its process group is killed.
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// Most lines waiting for the worker; newer ones are skipped while it is full.
pub(crate) const QUEUE_DEPTH: usize = 64;

/// The command's worker and the last `seq` handed to it.
#[derive(Debug)]
pub(crate) struct FeedbackCommand {
    delivered_seq: u64,
    queue: Option<mpsc::SyncSender<String>>,
    cancel: CancelToken,
    worker: Option<std::thread::JoinHandle<()>>,
}

/// The lines after `delivered` in `seq` order, and the new cursor. Pure.
pub(crate) fn lines_after(
    events: Vec<ArtifactEventLine>,
    delivered: u64,
) -> (Vec<ArtifactEventLine>, u64) {
    let mut new: Vec<ArtifactEventLine> =
        events.into_iter().filter(|e| e.seq > delivered).collect();
    new.sort_by_key(|e| e.seq);
    let cursor = new.last().map_or(delivered, |e| e.seq);
    (new, cursor)
}

impl FeedbackCommand {
    /// A bridge for `cmd`, run in `artifacts_dir`, that skips what the directory already holds.
    pub(crate) fn new(cmd: String, artifacts_dir: &Path) -> Self {
        Self::with_timeout(cmd, artifacts_dir, COMMAND_TIMEOUT)
    }

    pub(crate) fn with_timeout(cmd: String, artifacts_dir: &Path, timeout: Duration) -> Self {
        let delivered_seq = read_artifact_events(artifacts_dir)
            .ok()
            .and_then(|evs| evs.iter().map(|e| e.seq).max())
            .unwrap_or(0);
        let cancel = CancelToken::new();
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE_DEPTH);
        let limits = WaitLimits {
            timeout: Some(timeout),
            cancel: Some(cancel.clone()),
            own_process_group: true,
            ..WaitLimits::default()
        };
        let cwd = artifacts_dir.to_path_buf();
        let worker = std::thread::Builder::new()
            .name("xcloom-on-feedback".into())
            .spawn(move || {
                for line in rx {
                    if limits.cancel.as_ref().is_some_and(CancelToken::is_canceled) {
                        break;
                    }
                    if let Err(err) = run_one(&cmd, &cwd, &line, &limits) {
                        eprintln!("xcloom preview --live: --on-feedback: {err:#}");
                    }
                }
            });
        let (queue, worker) = match worker {
            Ok(handle) => (Some(tx), Some(handle)),
            Err(err) => {
                eprintln!(
                    "xcloom preview --live: --on-feedback is off: could not start its worker: {err}"
                );
                (None, None)
            }
        };
        Self {
            delivered_seq,
            queue,
            cancel,
            worker,
        }
    }

    /// Queue the command once per new line in `artifacts_dir`. Returns how many were queued.
    pub(crate) fn deliver_new(&mut self, artifacts_dir: &Path) -> usize {
        let Ok(events) = read_artifact_events(artifacts_dir) else {
            return 0;
        };
        let (new, cursor) = lines_after(events, self.delivered_seq);
        self.delivered_seq = cursor;
        let Some(queue) = &self.queue else {
            return 0;
        };
        let mut queued = 0;
        for line in new {
            let Ok(mut json) = serde_json::to_string(&line) else {
                continue;
            };
            json.push('\n');
            match queue.try_send(json) {
                Ok(()) => queued += 1,
                Err(mpsc::TrySendError::Full(_)) => eprintln!(
                    "xcloom preview --live: --on-feedback skipped event {}: {QUEUE_DEPTH} are already waiting",
                    line.seq
                ),
                Err(mpsc::TrySendError::Disconnected(_)) => eprintln!(
                    "xcloom preview --live: --on-feedback skipped event {}: its worker stopped",
                    line.seq
                ),
            }
        }
        queued
    }

    /// Run what is queued to the end, then stop the worker.
    #[cfg(test)]
    pub(crate) fn finish(mut self) {
        self.queue.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for FeedbackCommand {
    /// Stop: drop what is queued, kill the running command's process group, join the worker.
    fn drop(&mut self) {
        self.queue.take();
        self.cancel.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// `sh -c cmd` in `cwd` with `line` on stdin, its stdout sent to our stderr, waited for under
/// `limits` on this thread (the only place it is reaped). A short-lived thread writes stdin, so a
/// command that never reads it cannot hold the worker past the timeout.
fn run_one(cmd: &str, cwd: &Path, line: &str, limits: &WaitLimits) -> anyhow::Result<()> {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(cmd)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(stderr_stdio())
        .stderr(Stdio::inherit());
    let mut child = spawn_limited(&mut command, limits, "--on-feedback command")?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = line.to_owned();
        // A command that exits without reading its input is not an error here; when the writer
        // cannot start, the command gets an empty stdin.
        let _ = std::thread::Builder::new()
            .name("xcloom-on-feedback-stdin".into())
            .spawn(move || {
                let _ = stdin.write_all(line.as_bytes());
            });
    }
    wait_limited(&mut child, limits, "--on-feedback command").map(|_| ())
}

fn stderr_stdio() -> Stdio {
    use std::os::fd::AsFd;
    std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map_or_else(|_| Stdio::null(), Stdio::from)
}

#[cfg(test)]
#[path = "preview_live_feedback_command_tests.rs"]
mod tests;
