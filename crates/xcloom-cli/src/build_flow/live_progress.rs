//! What a local build shows on stderr while it runs.
//!
//! On a terminal, one status line redrawn in place:
//!
//! ```text
//!   Building BenchShowcase  4/6 targets  compiling ShowcaseShaders  6.2s
//! ```
//!
//! Elsewhere (a pipe, a CI log, `TERM=dumb`), one line per finished target, plus the status line
//! when nothing was printed for [`QUIET_LINE_AFTER`], so a long compile never leaves the log
//! silent:
//!
//! ```text
//!   [1/2] ShowcaseShaders  done at 2.7s
//!   [2/2] BenchShowcase  done at 5.4s
//! ```
//!
//! The Direct Engine reports targets into [`DirectProgressCounters`]; the `xcodebuild` engine
//! reports finished compile and link tasks into the same counters. A background thread reads them
//! every 100 ms and erases the live line when the build ends, before the summary is printed.

use crate::term_style::{
    live_line_frame, live_status_allowed, paint, stderr_columns, TermEnv, LIVE_LINE_CLEAR,
};
use std::io::Write;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use xcloom_direct::DirectProgressCounters;
use xcloom_worker::LocalBuildEngine;

const REFRESH: Duration = Duration::from_millis(100);
/// No line for builds that finish sooner (a no-change rebuild takes tens of milliseconds), so
/// they do not flash a frame.
const FIRST_FRAME_AFTER: Duration = Duration::from_millis(200);
/// In line mode, nothing is printed for builds that finish sooner: a fully cached rebuild would
/// otherwise list every target.
const LINES_AFTER: Duration = Duration::from_secs(1);
/// In line mode, the longest stretch without output while the build runs.
const QUIET_LINE_AFTER: Duration = Duration::from_secs(10);
const DEFAULT_COLUMNS: usize = 80;

/// How a local build shows progress on stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgressMode {
    /// One status line redrawn in place (a terminal).
    Live,
    /// Appended lines (pipes, CI logs, `TERM=dumb`).
    Lines,
}

/// `None` with `--json` (stdout carries the result; stderr stays quiet) and for a non-terminal
/// `--engine xcodebuild` build, which prints its own step lines when no counters are attached.
pub(crate) fn progress_mode(
    stderr: TermEnv,
    json: bool,
    engine: LocalBuildEngine,
) -> Option<ProgressMode> {
    if json {
        None
    } else if live_status_allowed(stderr, json) {
        Some(ProgressMode::Live)
    } else if engine == LocalBuildEngine::Xcodebuild {
        None
    } else {
        Some(ProgressMode::Lines)
    }
}

/// What one frame shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BuildProgressView {
    pub(crate) targets_done: u32,
    pub(crate) targets_total: u32,
    pub(crate) tasks_done: u32,
    pub(crate) active_target: Option<String>,
}

impl BuildProgressView {
    fn read(counters: &DirectProgressCounters) -> Self {
        let snap = counters.snapshot();
        Self {
            targets_done: snap.targets_done,
            targets_total: snap.targets_total,
            tasks_done: counters.tasks_done(),
            active_target: snap.active_target,
        }
    }
}

/// `  Building <name>  4/6 targets  compiling <active>  6.2s`. Targets when the Direct Engine
/// has planned them, else the `xcodebuild` task count, else only the elapsed time. The active
/// target is shown also when it is the app target itself (usually named like the scheme), and
/// not after all planned targets are done.
pub(crate) fn format_build_progress(
    name: &str,
    view: &BuildProgressView,
    elapsed: Duration,
) -> String {
    let mut parts = vec![format!("  Building {name}")];
    if view.targets_total > 0 {
        parts.push(format!(
            "{}/{} targets",
            view.targets_done, view.targets_total
        ));
    } else if view.tasks_done > 0 {
        let unit = if view.tasks_done == 1 {
            "task"
        } else {
            "tasks"
        };
        parts.push(format!("{} {unit}", view.tasks_done));
    }
    // Once every planned target is done, what remains (linking the app, signing) is not one
    // target's compile.
    let all_done = view.targets_total > 0 && view.targets_done >= view.targets_total;
    if let Some(active) = view
        .active_target
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty() && !all_done)
    {
        parts.push(format!("compiling {active}"));
    }
    parts.push(format!("{:.1}s", elapsed.as_secs_f64()));
    parts.join("  ")
}

/// `  [2/6] ShowcaseShaders  done at 2.4s`: target `index` of `total` finished `at` after the
/// build started.
pub(crate) fn format_target_done_line(
    index: usize,
    total: u32,
    target: Option<&str>,
    at: Duration,
) -> String {
    let total = usize::try_from(total).unwrap_or(usize::MAX).max(index);
    let target = target
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("target");
    format!(
        "  [{index}/{total}] {target}  done at {:.1}s",
        at.as_secs_f64()
    )
}

/// The appended lines of [`ProgressMode::Lines`]: what has been printed so far, and what to print
/// next. Pure, so the rules are tested without a build.
#[derive(Debug, Default)]
pub(crate) struct LineLog {
    /// Finished targets already printed.
    printed: usize,
    /// Build time of the last line printed.
    last_line_at: Option<Duration>,
}

impl LineLog {
    /// Lines to print at `elapsed`. `finished` lists the targets that finished after the
    /// `self.printed()` already printed, with the build time each finished. `last` is the final
    /// call after the build ended: it prints the targets left, never the status line.
    pub(crate) fn next_lines(
        &mut self,
        name: &str,
        view: &BuildProgressView,
        finished: &[(Option<String>, Duration)],
        elapsed: Duration,
        last: bool,
    ) -> Vec<String> {
        if elapsed < LINES_AFTER {
            return Vec::new();
        }
        let mut lines = Vec::with_capacity(finished.len());
        for (target, at) in finished {
            self.printed += 1;
            lines.push(format_target_done_line(
                self.printed,
                view.targets_total,
                target.as_deref(),
                *at,
            ));
        }
        let quiet_since = elapsed.saturating_sub(self.last_line_at.unwrap_or_default());
        if lines.is_empty() && !last && quiet_since >= QUIET_LINE_AFTER {
            lines.push(format_build_progress(name, view, elapsed));
        }
        if !lines.is_empty() {
            self.last_line_at = Some(elapsed);
        }
        lines
    }

    pub(crate) fn printed(&self) -> usize {
        self.printed
    }
}

/// `frame` with its leading `Building` verb in bold cyan when `color` is on. Painted after
/// [`live_line_frame`] cut the plain text to the terminal width, so escape bytes never count
/// toward the width.
pub(crate) fn paint_progress_frame(frame: &str, color: bool) -> String {
    if color {
        frame.replacen("Building", &paint("Building", "1;36", true), 1)
    } else {
        frame.to_string()
    }
}

/// The running progress thread. [`Self::finish`] (or drop) stops it and erases the live line.
pub(crate) struct LiveBuildProgress {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LiveBuildProgress {
    /// Start writing progress to stderr in `mode` (see [`progress_mode`]).
    pub(crate) fn start(
        name: String,
        counters: Arc<DirectProgressCounters>,
        t0: Instant,
        mode: ProgressMode,
    ) -> Self {
        let (stop, stop_rx) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("xcloom-build-progress".into())
            .spawn(move || match mode {
                ProgressMode::Live => draw_live_line(&name, &counters, t0, &stop_rx),
                ProgressMode::Lines => append_lines(&name, &counters, t0, &stop_rx),
            })
            .ok();
        Self {
            stop: Some(stop),
            thread,
        }
    }

    /// Stop and erase the live line (or print the targets left); returns once that is done.
    pub(crate) fn finish(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for LiveBuildProgress {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn draw_live_line(
    name: &str,
    counters: &DirectProgressCounters,
    t0: Instant,
    stop_rx: &mpsc::Receiver<()>,
) {
    let color = TermEnv::stderr().color();
    let mut drawn = false;
    // A stop message or a dropped sender ends the loop; a timeout draws a frame.
    while let Err(RecvTimeoutError::Timeout) = stop_rx.recv_timeout(REFRESH) {
        let elapsed = t0.elapsed();
        if elapsed < FIRST_FRAME_AFTER {
            continue;
        }
        let text = format_build_progress(name, &BuildProgressView::read(counters), elapsed);
        let columns = stderr_columns().unwrap_or(DEFAULT_COLUMNS);
        let mut err = std::io::stderr().lock();
        let frame = paint_progress_frame(&live_line_frame(&text, columns), color);
        let _ = err.write_all(frame.as_bytes());
        let _ = err.flush();
        drawn = true;
    }
    if drawn {
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(LIVE_LINE_CLEAR.as_bytes());
        let _ = err.flush();
    }
}

fn append_lines(
    name: &str,
    counters: &DirectProgressCounters,
    t0: Instant,
    stop_rx: &mpsc::Receiver<()>,
) {
    let mut log = LineLog::default();
    let emit = |log: &mut LineLog, last: bool| {
        let elapsed = t0.elapsed();
        let finished: Vec<(Option<String>, Duration)> = counters
            .finished_targets_since(log.printed())
            .into_iter()
            .map(|(target, at)| (target, at.saturating_duration_since(t0)))
            .collect();
        let view = BuildProgressView::read(counters);
        let lines = log.next_lines(name, &view, &finished, elapsed, last);
        if !lines.is_empty() {
            let mut err = std::io::stderr().lock();
            for line in lines {
                let _ = writeln!(err, "{line}");
            }
            let _ = err.flush();
        }
    };
    while let Err(RecvTimeoutError::Timeout) = stop_rx.recv_timeout(REFRESH) {
        emit(&mut log, false);
    }
    emit(&mut log, true);
}

#[cfg(test)]
#[path = "live_progress_tests.rs"]
mod tests;
