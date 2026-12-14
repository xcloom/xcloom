//! XCTest and Swift Testing runner-log context tracking and per-test pass parsing.

use std::collections::{BTreeMap, BTreeSet};
use xcloom_core::test_results::console::{self, ConsoleLine};
use xcloom_core::test_results::Outcome;
use xcloom_direct::normalize_test_identifier_with_target;
use xcloom_worker::test_flakes::TestPassResult;

/// Qualify a Swift Testing `@Test` name with the enclosing `.xctest` target and `@Suite` stack
/// when available, preserving `<Target>/<Suite>/<test>` structure without duplicating prefixes.
/// Printed names are kept as they are, with `/` written as `%2F` so a display name never
/// splits into extra id segments.
pub(crate) fn qualify_swift_testing_id(
    raw_name: &str,
    current_target: Option<&str>,
    suite_stack: &[String],
) -> String {
    let name = raw_name.trim();
    if name.is_empty() {
        return String::new();
    }
    let target = current_target.map(str::trim).filter(|s| !s.is_empty());
    let mut parts: Vec<String> = target.map(str::to_string).into_iter().collect();
    for suite in suite_stack {
        let s = suite.trim();
        if s.is_empty() {
            continue;
        }
        if !s.contains(' ') && s.contains('.') && !s.contains('/') {
            for seg in s.split('.').map(str::trim).filter(|x| !x.is_empty()) {
                if parts.len() == 1 && parts[0] == seg {
                    continue;
                }
                parts.push(seg.to_string());
            }
        } else {
            let seg = escape_id_segment(s);
            if parts.last() != Some(&seg) {
                parts.push(seg);
            }
        }
    }
    parts.push(escape_id_segment(name));
    parts.join("/")
}

/// A printed Swift Testing name as one test id segment.
fn escape_id_segment(name: &str) -> String {
    name.replace('/', "%2F")
}

/// Test target and Swift Testing suite context of a test-runner log, followed line by line.
pub(crate) struct RunnerLogContext<'a> {
    /// Target of the `Test Suite '<Target>.xctest'` block the log is inside.
    bundle: Option<String>,
    /// Most recent target block, kept after it ends: xcodebuild prints a bundle's Swift Testing
    /// results after that bundle's XCTest block closes.
    last_bundle: Option<String>,
    /// Swift Testing suites open at this point of the log. Suites run in parallel, so this
    /// is a set of open suites, not the nesting of the test on the next line.
    suites: Vec<String>,
    /// Id each Swift Testing name got when the log first mentioned it, per bundle: the issue
    /// and result lines of one test print while other suites open and close, and must name
    /// the same test.
    bound: BTreeMap<(Option<String>, String), String>,
    index: Option<&'a crate::swift_testing_index::SwiftTestingIndex>,
}

impl<'a> RunnerLogContext<'a> {
    pub(crate) fn new(index: Option<&'a crate::swift_testing_index::SwiftTestingIndex>) -> Self {
        Self {
            bundle: None,
            last_bundle: None,
            suites: Vec::new(),
            bound: BTreeMap::new(),
            index,
        }
    }

    /// Follow a classified log line. Returns `true` for lines that only carry context (case
    /// lines of parameterized tests, bundle and suite start/end, Swift Testing run banners).
    pub(crate) fn observe(&mut self, line: &ConsoleLine<'_>) -> bool {
        match line {
            ConsoleLine::SwiftArgumentCase
            | ConsoleLine::SwiftRun
            | ConsoleLine::SwiftRunSummary { .. } => true,
            ConsoleLine::XcTestSuite { name, started } => {
                if let Some(target) = name.strip_suffix(".xctest").map(str::trim) {
                    if *started {
                        self.last_bundle = Some(target.to_string());
                        self.bundle = Some(target.to_string());
                    } else {
                        self.bundle = None;
                    }
                }
                true
            }
            ConsoleLine::SwiftSuite { name, started } => {
                if *started {
                    self.suites.push(name.clone());
                } else if let Some(pos) = self.suites.iter().rposition(|s| s == name) {
                    self.suites.remove(pos);
                }
                true
            }
            ConsoleLine::SwiftTestStarted { name } => {
                self.swift_testing_id(name);
                true
            }
            _ => false,
        }
    }

    /// Target for XCTest case ids (`-[Class method]` lines omit the module).
    pub(crate) fn xctest_target(&self) -> Option<&str> {
        self.bundle.as_deref()
    }

    /// Canonical id of the Swift Testing test printed as `raw_name`. xcodebuild and XCTest
    /// print display names; when the index knows the declaration, the id uses its type and
    /// function names (`<Target>/<Suite>/<function>()`), the form `-only-testing:` takes.
    ///
    /// The first resolution of a name in a bundle is reused for its later lines.
    pub(crate) fn swift_testing_id(&mut self, raw_name: &str) -> String {
        let fallback = self.bundle.as_deref().or(self.last_bundle.as_deref());
        let key = (fallback.map(str::to_string), raw_name.trim().to_string());
        if let Some(id) = self.bound.get(&key) {
            return id.clone();
        }
        let id = self
            .index
            .and_then(|ix| ix.symbolic_id(self.bundle.as_deref(), fallback, &self.suites, raw_name))
            .unwrap_or_else(|| qualify_swift_testing_id(raw_name, fallback, &self.suites));
        self.bound.insert(key, id.clone());
        id
    }
}

/// Extract per-test pass/fail/skip identifiers and timings from raw XCTest / Swift Testing logs.
#[cfg(test)]
pub(crate) fn parse_test_pass_result(
    exit_ok: bool,
    raw: &str,
    duration_secs: f64,
) -> TestPassResult {
    parse_test_pass_result_with_meta(exit_ok, raw, duration_secs, None).0
}

/// Extract per-test results together with the exact set of Swift Testing (`@Test`) identifiers seen
/// in the raw runner log so retry passes format per-runner filters cleanly.
pub(crate) fn parse_test_pass_result_with_meta(
    exit_ok: bool,
    raw: &str,
    duration_secs: f64,
    index: Option<&crate::swift_testing_index::SwiftTestingIndex>,
) -> (TestPassResult, BTreeSet<String>) {
    let mut passed_tests = Vec::new();
    let mut failed_tests = Vec::new();
    let mut skipped_tests = Vec::new();
    let mut durations_ms = BTreeMap::new();
    let mut failure_messages = BTreeMap::new();
    let mut swift_testing_ids = BTreeSet::new();
    let mut ctx = RunnerLogContext::new(index);
    // The test whose message came from the last issue line; its `↳` detail lines follow it.
    let mut detail_target: Option<String> = None;
    let push_unique = |list: &mut Vec<String>, id: &str| {
        if !list.iter().any(|x| x == id) {
            list.push(id.to_string());
        }
    };

    for line in console::logical_lines(raw) {
        let parsed = console::classify(&line);
        if ctx.observe(&parsed) {
            continue;
        }
        if let ConsoleLine::Detail(detail) = parsed {
            if let Some(msg) = detail_target
                .as_ref()
                .and_then(|id| failure_messages.get_mut(id))
            {
                append_issue_detail(msg, detail);
            }
            continue;
        }
        detail_target = None;
        match parsed {
            ConsoleLine::XcTestCase {
                raw_id,
                outcome,
                duration_ms,
            } => {
                let id = normalize_test_identifier_with_target(raw_id, ctx.xctest_target());
                if let Some(ms) = duration_ms {
                    durations_ms.insert(id.clone(), ms);
                }
                match outcome {
                    Outcome::Passed | Outcome::ExpectedFailure => {
                        push_unique(&mut passed_tests, &id)
                    }
                    Outcome::Skipped => push_unique(&mut skipped_tests, &id),
                    Outcome::Failed => {
                        push_unique(&mut failed_tests, &id);
                        failure_messages.entry(id).or_insert_with(|| line.clone());
                    }
                }
            }
            ConsoleLine::SwiftTest {
                name,
                outcome,
                duration_ms,
            } => {
                let id = ctx.swift_testing_id(&name);
                swift_testing_ids.insert(id.clone());
                match outcome {
                    Outcome::Passed | Outcome::ExpectedFailure => {
                        if let Some(ms) = duration_ms {
                            durations_ms.insert(id.clone(), ms);
                        }
                        push_unique(&mut passed_tests, &id);
                    }
                    Outcome::Skipped => push_unique(&mut skipped_tests, &id),
                    Outcome::Failed => {
                        push_unique(&mut failed_tests, &id);
                        failure_messages.entry(id).or_insert_with(|| line.clone());
                    }
                }
            }
            ConsoleLine::SwiftIssue(issue) if !issue.known => {
                let id = ctx.swift_testing_id(&issue.raw_name);
                swift_testing_ids.insert(id.clone());
                push_unique(&mut failed_tests, &id);
                failure_messages.insert(id.clone(), line.clone());
                detail_target = Some(id);
            }
            _ => {
                if let Some((id, msg)) = xctest_assertion_message(&line, ctx.xctest_target()) {
                    failure_messages.insert(id, msg);
                }
            }
        }
    }

    (
        TestPassResult {
            ok: exit_ok && failed_tests.is_empty(),
            passed_tests,
            failed_tests,
            skipped_tests,
            durations_ms,
            failure_messages,
            duration_ms: (duration_secs * 1000.0).max(0.0),
        },
        swift_testing_ids,
    )
}

/// `(<test id>, <message>)` of an XCTest assertion line
/// `<file>:<line>: error: -[Mod.Class method] : <message>`.
fn xctest_assertion_message(line: &str, target: Option<&str>) -> Option<(String, String)> {
    if !line.contains(": error: -[") {
        return None;
    }
    let idx = line.find("-[")?;
    let end = line[idx..].find(']')?;
    let id = normalize_test_identifier_with_target(&line[idx..idx + end + 1], target);
    let msg = line[idx + end + 1..].trim_start_matches([' ', ':']).trim();
    (!msg.is_empty()).then(|| (id, msg.to_string()))
}

/// Appends an issue's detail line to its message. A comment follows the issue text after `: `;
/// the expression values Swift Testing prints as `<expression> → <value>` are grouped:
/// `Expectation failed: total == 10: comment (values: total == 10 → false, total → 7)`.
pub(crate) fn append_issue_detail(message: &mut String, detail: &str) {
    if message.contains(detail) {
        return;
    }
    if !detail.contains(" → ") {
        message.push_str(": ");
        message.push_str(detail);
    } else if message.ends_with(')') && message.contains(" (values: ") {
        message.pop();
        message.push_str(&format!(", {detail})"));
    } else {
        message.push_str(&format!(" (values: {detail})"));
    }
}
