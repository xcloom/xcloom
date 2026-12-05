//! Swift Testing's JSON Lines event stream, ABI version 0 (`--event-stream-output-path <file>
//! --event-stream-version 0`, or `__CommandLineArguments_v0.eventStreamOutputPath`).
//!
//! Each line is `{"version": 0, "kind": "test" | "event", "payload": {...}}`. `test` records
//! describe every test the run plans (after `--filter`/`--skip`) before it starts; `event`
//! records report `testStarted`, `testSkipped`, `issueRecorded`, `testEnded`, and `runEnded`.
//! `testEnded` carries no verdict: a test failed when an issue that is not a known issue was
//! recorded against it.

use super::{CaseFailure, CaseResult, Outcome, ResultSource, RunResults, TestFramework, TestId};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One Swift Testing event stream file.
pub struct SwiftTestingEventStream<'a> {
    pub jsonl: &'a Path,
}

impl SwiftTestingEventStream<'_> {
    /// Read the stream. `target` replaces the Swift module name in test ids
    /// (`MyAppTests.LoginSuite/rejectsEmpty()` becomes `<target>/LoginSuite/rejectsEmpty()`).
    pub fn load(&self, target: Option<&str>) -> Result<DecodedStream> {
        let text = std::fs::read_to_string(self.jsonl).with_context(|| {
            format!(
                "reading Swift Testing event stream {}",
                self.jsonl.display()
            )
        })?;
        decode(&text, target)
    }
}

/// A decoded stream: results of the tests that ran and every test the run planned.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedStream {
    pub results: RunResults,
    pub planned: Vec<TestId>,
}

#[derive(Deserialize)]
struct Record {
    version: serde_json::Value,
    kind: String,
    payload: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestRecord {
    id: String,
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventRecord {
    kind: String,
    #[serde(default, rename = "testID")]
    test_id: Option<String>,
    #[serde(default)]
    instant: Option<Instant>,
    #[serde(default)]
    issue: Option<Issue>,
    #[serde(default)]
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct Instant {
    absolute: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Issue {
    #[serde(default)]
    is_known: bool,
    /// Newer streams state whether the issue fails its test (warnings do not).
    #[serde(default)]
    is_failure: Option<bool>,
    #[serde(default)]
    source_location: Option<SourceLocation>,
}

#[derive(Deserialize)]
struct SourceLocation {
    #[serde(default, rename = "_filePath")]
    file_path: Option<String>,
    #[serde(default, rename = "fileID")]
    file_id: Option<String>,
    #[serde(default)]
    line: Option<u32>,
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    symbol: String,
    #[serde(default)]
    text: String,
}

#[derive(Default)]
struct TestState {
    started_at: Option<f64>,
    ended_at: Option<f64>,
    skipped: bool,
    failures: Vec<CaseFailure>,
    known_issues: usize,
}

/// Canonical id of a Swift Testing test id: the source location suffix is dropped and the
/// module name (up to the first `.`) is replaced with `target` when given.
pub fn canonical_id(raw: &str, target: Option<&str>) -> String {
    let mut segs: Vec<&str> = raw.split('/').collect();
    if segs.len() > 1 && is_source_location(segs[segs.len() - 1]) {
        segs.pop();
    }
    let first = segs.first().copied().unwrap_or_default();
    let (module, top) = match first.split_once('.') {
        Some((m, rest)) => (m, Some(rest)),
        None => (first, None),
    };
    let mut out = vec![target.unwrap_or(module)];
    out.extend(top);
    out.extend(segs.iter().skip(1));
    out.join("/")
}

/// `File.swift:12:4`.
fn is_source_location(seg: &str) -> bool {
    let mut parts = seg.rsplitn(3, ':');
    let col = parts.next().unwrap_or_default();
    let line = parts.next().unwrap_or_default();
    parts.next().is_some()
        && !col.is_empty()
        && col.bytes().all(|b| b.is_ascii_digit())
        && !line.is_empty()
        && line.bytes().all(|b| b.is_ascii_digit())
}

/// Decode a whole stream.
pub fn decode(text: &str, target: Option<&str>) -> Result<DecodedStream> {
    let mut functions: BTreeMap<String, TestRecord> = BTreeMap::new();
    let mut suites: BTreeSet<String> = BTreeSet::new();
    let mut states: BTreeMap<String, TestState> = BTreeMap::new();
    let mut results = RunResults::empty(ResultSource::SwiftTestingEventStream);
    let mut run_ended = false;
    // A process killed while writing leaves its last line without the newline.
    let cut_off_line = (!text.ends_with('\n'))
        .then(|| text.lines().enumerate().last().map(|(i, _)| i))
        .flatten();

    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: Record = match serde_json::from_str(line) {
            Ok(record) => record,
            Err(_) if Some(idx) == cut_off_line => {
                results.inconsistencies.push(format!(
                    "event stream line {} is cut off: the test process stopped while writing it",
                    idx + 1
                ));
                break;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("decoding Swift Testing event stream line {}", idx + 1)
                })
            }
        };
        if record.version != serde_json::json!(0) {
            bail!(
                "Swift Testing event stream line {} has version {}; xcloom reads version 0",
                idx + 1,
                record.version
            );
        }
        match record.kind.as_str() {
            "test" => {
                let t: TestRecord = serde_json::from_value(record.payload)
                    .with_context(|| format!("decoding test record on line {}", idx + 1))?;
                if t.kind == "suite" {
                    suites.insert(t.id);
                } else {
                    functions.insert(t.id.clone(), t);
                }
            }
            "event" => {
                let ev: EventRecord = serde_json::from_value(record.payload)
                    .with_context(|| format!("decoding event record on line {}", idx + 1))?;
                let at = ev.instant.as_ref().map(|i| i.absolute);
                match ev.kind.as_str() {
                    "runEnded" => run_ended = true,
                    "testStarted" | "testEnded" | "testSkipped" | "issueRecorded" => {
                        apply_event(&ev, at, &suites, &mut states, &mut results)
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // A skipped suite reports each of its tests skipped too; cover streams that do not.
    let skipped_suites: Vec<String> = suites
        .iter()
        .filter(|s| states.get(*s).is_some_and(|st| st.skipped))
        .cloned()
        .collect();
    for id in functions.keys() {
        if skipped_suites
            .iter()
            .any(|s| id.starts_with(&format!("{s}/")) || id.starts_with(&format!("{s}.")))
        {
            states.entry(id.clone()).or_default().skipped = true;
        }
    }

    let mut planned = Vec::with_capacity(functions.len());
    for (raw_id, rec) in &functions {
        let id = TestId::new(canonical_id(raw_id, target));
        planned.push(id.clone());
        let Some(state) = states.get(raw_id) else {
            continue;
        };
        let outcome = if state.skipped {
            Outcome::Skipped
        } else if state.ended_at.is_none() {
            continue;
        } else if !state.failures.is_empty() {
            Outcome::Failed
        } else if state.known_issues > 0 {
            Outcome::ExpectedFailure
        } else {
            Outcome::Passed
        };
        let duration_ms = match (state.started_at, state.ended_at) {
            (Some(a), Some(b)) if b >= a => Some((b - a) * 1000.0),
            _ => None,
        };
        results.push(CaseResult {
            id,
            display_name: rec.display_name.clone().filter(|d| d != &rec.name),
            outcome,
            framework: TestFramework::SwiftTesting,
            duration_ms,
            failures: state.failures.clone(),
        });
    }
    for raw_id in states.keys() {
        if !functions.contains_key(raw_id) && !suites.contains(raw_id) {
            results.inconsistencies.push(format!(
                "event stream reports test `{raw_id}` that it never described"
            ));
        }
    }
    if !run_ended {
        results
            .inconsistencies
            .push("event stream ends before `runEnded`: the test process stopped early".into());
    }
    Ok(DecodedStream { results, planned })
}

fn apply_event(
    ev: &EventRecord,
    at: Option<f64>,
    suites: &BTreeSet<String>,
    states: &mut BTreeMap<String, TestState>,
    results: &mut RunResults,
) {
    let issue_failure = || -> Option<CaseFailure> {
        let issue = ev.issue.as_ref()?;
        if issue.is_known || issue.is_failure == Some(false) {
            return None;
        }
        let mut message = ev
            .messages
            .iter()
            .find(|m| m.symbol != "details")
            .map(|m| m.text.clone())
            .unwrap_or_else(|| "issue recorded".to_string());
        for d in ev.messages.iter().filter(|m| m.symbol == "details") {
            message.push_str(&format!(" ({})", d.text));
        }
        let loc = issue.source_location.as_ref();
        Some(CaseFailure {
            message,
            file: loc.and_then(|l| l.file_path.clone().or_else(|| l.file_id.clone())),
            line: loc.and_then(|l| l.line),
        })
    };
    let Some(test_id) = ev.test_id.as_deref() else {
        if ev.kind == "issueRecorded" {
            results.run_failures.extend(issue_failure());
        }
        return;
    };
    let state = states.entry(test_id.to_string()).or_default();
    match ev.kind.as_str() {
        "testStarted" => state.started_at = at.or(Some(0.0)),
        "testEnded" => state.ended_at = at.or(Some(0.0)),
        "testSkipped" => state.skipped = true,
        "issueRecorded" => {
            let known = ev.issue.as_ref().is_some_and(|i| i.is_known);
            match issue_failure() {
                Some(f) if suites.contains(test_id) => results.run_failures.push(CaseFailure {
                    message: format!("suite {test_id}: {}", f.message),
                    ..f
                }),
                Some(f) => state.failures.push(f),
                None if known => state.known_issues += 1,
                None => {}
            }
        }
        _ => {}
    }
}
