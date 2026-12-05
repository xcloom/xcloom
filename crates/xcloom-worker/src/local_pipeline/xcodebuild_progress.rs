//! Parsing of `xcodebuild` task lines for build progress.
//!
//! Xcode prints one unindented header line per build task, for example (Xcode 27.2):
//!
//! ```text
//! SwiftCompile normal arm64 Compiling\ App.swift /src/App.swift (in target 'App' from project 'App')
//! SwiftCompile normal arm64 /src/App.swift (in target 'App' from project 'App')
//! SwiftCompile normal arm64 (in target 'App' from project 'App')
//! Ld /dd/Products/Debug-iphonesimulator/App.app/App normal (in target 'App' from project 'App')
//! SwiftDriver App normal arm64 com.apple.xcode.tools.swift.compiler (in target 'App' ...)
//! ```
//!
//! Arguments are separated by spaces, with spaces inside one argument escaped as `\ `, and the
//! owning target is in the trailing `(in target '...' from project '...')`. The field positions
//! differ per task kind and per Xcode version, so the parser reads the target from the suffix and
//! the file from the first argument that is a path, never from a fixed position.
//! `tests/fixtures/xcodebuild-27.2-bench-showcase.log` is a recorded run used by the tests.

use std::path::Path;
use std::sync::Arc;

/// What a task does, as far as progress output cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XcodeTaskKind {
    /// One source file compiled (`SwiftCompile`/`CompileSwift`/`CompileC` naming a source).
    Compile,
    /// A compile line that is not its own unit of work: the `Compiling\ X.swift` description
    /// line Xcode prints next to the per-file line, or a batch line with no file.
    CompileNote,
    /// A link step (`Ld`).
    Link,
    /// Any other task (copy, plist, asset catalog, module emission, ...).
    Other,
}

/// One parsed `xcodebuild` task header line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XcodeTaskLine {
    /// Task name as Xcode prints it, unescaped (`SwiftCompile`, `Ld`, `SwiftDriver Compilation
    /// Requirements`).
    pub(crate) name: String,
    pub(crate) kind: XcodeTaskKind,
    /// The file the task works on, as a short display name (`App.swift`, `App.app/App`).
    pub(crate) subject: Option<String>,
    /// The target from `(in target '...' ...)`.
    pub(crate) target: Option<String>,
}

impl XcodeTaskLine {
    /// True for tasks counted as build steps in progress output.
    pub(crate) fn is_step(&self) -> bool {
        matches!(self.kind, XcodeTaskKind::Compile | XcodeTaskKind::Link)
    }

    /// One-line human rendering: `Compiling App.swift (App)`, `Linking App`, ...
    pub(crate) fn render(&self) -> String {
        let verb = match self.kind {
            XcodeTaskKind::Compile | XcodeTaskKind::CompileNote => "Compiling",
            XcodeTaskKind::Link => "Linking",
            XcodeTaskKind::Other => self.name.as_str(),
        };
        let mut out = verb.to_string();
        // A link output already names what it links (`App.app/App`); the target adds nothing.
        let target = match self.kind {
            XcodeTaskKind::Link if self.subject.is_some() => &None,
            _ => &self.target,
        };
        match (&self.subject, target) {
            (Some(subject), Some(target)) => {
                out.push(' ');
                out.push_str(subject);
                if subject != target {
                    out.push_str(&format!(" ({target})"));
                }
            }
            (Some(subject), None) => {
                out.push(' ');
                out.push_str(subject);
            }
            (None, Some(target)) => {
                out.push(' ');
                out.push_str(target);
            }
            (None, None) => {}
        }
        out
    }
}

const TARGET_SUFFIX: &str = " (in target '";

/// Split off `(in target 'X' from project 'Y')`, returning the rest of the line and `X`.
fn split_target_suffix(line: &str) -> (&str, Option<String>) {
    let Some(idx) = line.rfind(TARGET_SUFFIX) else {
        return (line, None);
    };
    let after = &line[idx + TARGET_SUFFIX.len()..];
    let name_end = after
        .find("' from project '")
        .or_else(|| after.rfind("')"))
        .unwrap_or(after.len());
    let target = after[..name_end].trim();
    (
        line[..idx].trim_end(),
        (!target.is_empty()).then(|| target.to_string()),
    )
}

/// Split on spaces that are not escaped with a backslash, unescaping `\ ` and `\\`.
fn split_escaped_args(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => cur.push(next),
                None => cur.push('\\'),
            },
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

/// A task name is one or more capitalized words (`Ld`, `SwiftCompile`, `SwiftDriver Compilation
/// Requirements` after unescaping).
fn is_task_name(name: &str) -> bool {
    name.split(' ').all(|w| {
        let mut cs = w.chars();
        cs.next().is_some_and(|c| c.is_ascii_uppercase()) && cs.all(|c| c.is_ascii_alphanumeric())
    })
}

/// Display name of a path: the file name, kept with its bundle directory when it lives directly
/// inside an `.app`/`.appex`/`.framework` (`App.app/App`).
fn short_path(raw: &str) -> String {
    let p = Path::new(raw);
    let file = p.file_name().and_then(|s| s.to_str()).unwrap_or(raw);
    match p
        .parent()
        .and_then(|d| d.file_name())
        .and_then(|s| s.to_str())
    {
        Some(dir)
            if dir.ends_with(".app") || dir.ends_with(".appex") || dir.ends_with(".framework") =>
        {
            format!("{dir}/{file}")
        }
        _ => file.to_string(),
    }
}

fn is_path(arg: &str) -> bool {
    arg.starts_with('/')
}

/// Parse one trimmed `xcodebuild` output line; `None` when it is not a task header (headers such
/// as `Command line invocation:`, notes, warnings, `** BUILD SUCCEEDED **`, command lines).
pub(crate) fn parse_xcodebuild_task_line(line: &str) -> Option<XcodeTaskLine> {
    let line = line.trim();
    let (body, target) = split_target_suffix(line);
    let args = split_escaped_args(body);
    let name = args.first()?.clone();
    if !is_task_name(&name) || name.ends_with(':') {
        return None;
    }
    // A header with a colon anywhere in its first argument is prose, not a task
    // (`Build description signature: ...`, `Resolved source packages:`).
    if line
        .split_whitespace()
        .next()
        .is_some_and(|w| w.ends_with(':'))
        || body.contains(": ")
        || body.ends_with(':')
    {
        return None;
    }
    let rest = &args[1..];
    // Real tasks either name their target or start with a path argument; plain words that
    // happen to be capitalized (`Prepare packages`) are phase headers.
    if target.is_none() && !rest.first().is_some_and(|a| is_path(a)) {
        return None;
    }
    let first_path = rest.iter().find(|a| is_path(a));
    let (kind, subject) = match name.as_str() {
        "SwiftCompile" | "CompileSwift" => {
            // `normal arm64 [Compiling\ A.swift] [/path/A.swift ...]`
            let description = rest.iter().find(|a| a.starts_with("Compiling "));
            match (description, first_path) {
                (None, Some(path)) => (XcodeTaskKind::Compile, Some(short_path(path))),
                (Some(desc), _) => (
                    XcodeTaskKind::CompileNote,
                    Some(desc["Compiling ".len()..].to_string()),
                ),
                (None, None) => (XcodeTaskKind::CompileNote, None),
            }
        }
        // `CompileC <out.o> <source> normal arm64 c com.apple.compilers...`
        "CompileC" => match rest.iter().filter(|a| is_path(a)).nth(1) {
            Some(src) => (XcodeTaskKind::Compile, Some(short_path(src))),
            None => (
                XcodeTaskKind::CompileNote,
                first_path.map(|p| short_path(p)),
            ),
        },
        // `Ld <output> normal [arm64]`
        "Ld" => (XcodeTaskKind::Link, first_path.map(|p| short_path(p))),
        _ => (XcodeTaskKind::Other, first_path.map(|p| short_path(p))),
    };
    Some(XcodeTaskLine {
        name,
        kind,
        subject,
        target,
    })
}

/// Human progress text for one `xcodebuild` line: the rendered task for task headers, the
/// trimmed line otherwise.
#[cfg(test)]
pub(crate) fn format_xcodebuild_progress_line(line: &str) -> String {
    match parse_xcodebuild_task_line(line) {
        Some(task) => task.render(),
        None => line.trim().to_string(),
    }
}

/// Progress of one `xcodebuild` run, fed line by line.
///
/// With a progress sink attached (the CLI draws a live status line from it), task counts and the
/// active target go to the sink and nothing is printed. Without one, every tenth build step, the
/// first one, every link, and package fetches come back as log lines (`  [12] Compiling A.swift
/// (App)`), which suits pipes and CI logs.
pub(crate) struct XcodebuildProgress {
    sink: Option<Arc<xcloom_direct::DirectProgressCounters>>,
    steps: usize,
}

impl XcodebuildProgress {
    pub(crate) fn new(sink: Option<Arc<xcloom_direct::DirectProgressCounters>>) -> Self {
        Self { sink, steps: 0 }
    }

    /// Record `line`; returns the log line to print, if any.
    pub(crate) fn observe(&mut self, line: &str) -> Option<String> {
        let line = line.trim();
        let task = parse_xcodebuild_task_line(line);
        if let Some(sink) = &self.sink {
            if let Some(task) = task {
                if task.is_step() {
                    sink.record_task(task.target.as_deref());
                } else if task.target.is_some() {
                    sink.set_active_target(task.target.as_deref());
                }
            }
            return None;
        }
        match task {
            Some(task) if task.is_step() => {
                self.steps += 1;
                let show = self.steps == 1
                    || self.steps.is_multiple_of(10)
                    || task.kind == XcodeTaskKind::Link;
                show.then(|| format!("  [{}] {}", self.steps, task.render()))
            }
            Some(_) => None,
            None if line.starts_with("Fetching ") || line.starts_with("Cloning ") => {
                Some(format!("  {line}"))
            }
            None => None,
        }
    }
}

#[cfg(test)]
#[path = "xcodebuild_progress_tests.rs"]
mod tests;
