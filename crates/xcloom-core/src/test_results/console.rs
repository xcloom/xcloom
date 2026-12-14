//! XCTest and Swift Testing console output, read line by line.
//!
//! The console is shared with everything the test process and the app under test print, so a
//! result line can arrive after an unterminated log line, wrapped in ANSI color codes, or with
//! invisible format characters in front (xcodebuild prints U+200B before some Swift Testing
//! lines). [`logical_lines`] undoes that; [`classify`] names what a line reports; [`scrape`]
//! counts results and reads the totals each framework prints at the end.

use super::{CaseResult, Outcome, ResultSource, RunResults, SummaryCounts};
use super::{TestFramework, TestId};

/// Swift Testing status symbols: started, passed, failed, skipped, passed with known issues.
const SWIFT_TESTING_SYMBOLS: [&str; 5] = ["◇", "✔", "✘", "➜", "━"];

/// Text a runner line starts with. A line that contains one of these after other text is the
/// tail of an unterminated log line followed by a result line.
fn is_marker_at(line: &str, pos: usize) -> bool {
    let rest = &line[pos..];
    if rest.starts_with("Test Case '") || rest.starts_with("Test case '") {
        return true;
    }
    if rest.starts_with("Test Suite '") {
        return true;
    }
    SWIFT_TESTING_SYMBOLS.iter().any(|sym| {
        rest.strip_prefix(sym)
            .and_then(|r| r.strip_prefix(' '))
            .is_some_and(|r| r.starts_with("Test ") || r.starts_with("Suite "))
    })
}

fn starts_with_marker(line: &str) -> bool {
    is_marker_at(line, 0)
}

/// Characters that print as nothing: zero-width spaces and joiners, word joiner, byte-order
/// mark, bidirectional controls, soft hyphen, variation selectors.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// One console line without ANSI escape sequences (CSI, OSC, two-byte escapes), invisible
/// format characters, and surrounding whitespace.
pub fn clean_line(line: &str) -> String {
    strip_escapes(line).trim().to_string()
}

fn strip_escapes(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    out.extend(without_ansi(line).filter(|&c| !is_invisible(c)));
    out
}

/// Decode one physical line. Compiler paths must retain invisible Unicode characters.
pub(crate) fn without_ansi(line: &str) -> impl Iterator<Item = char> + '_ {
    let mut chars = line.chars().peekable();
    std::iter::from_fn(move || loop {
        let c = chars.next()?;
        if c == '\u{1b}' {
            match chars.next() {
                Some('[') => {
                    for n in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    while let Some(n) = chars.next() {
                        if n == '\u{7}' {
                            break;
                        }
                        if n == '\u{1b}' {
                            if chars.peek() == Some(&'\\') {
                                chars.next();
                            }
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        return Some(c);
    })
}

/// `2026-11-28 14:12:40.533263+0700 Scamp[70864:288315500] ...`: the start of an `os_log` or
/// `NSLog` line.
fn is_log_line_start(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |from: usize, to: usize| {
        b.get(from..to)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(digits(0, 4)
        && at(4, b'-')
        && digits(5, 7)
        && at(7, b'-')
        && digits(8, 10)
        && at(10, b' ')
        && digits(11, 13)
        && at(13, b':')
        && digits(14, 16)
        && at(16, b':')
        && digits(17, 19))
    {
        return false;
    }
    let Some((_, after)) = s[19..].split_once(' ') else {
        return false;
    };
    after
        .char_indices()
        .take(80)
        .find(|&(_, c)| c == '[')
        .is_some_and(|(i, _)| after[i + 1..].starts_with(|c: char| c.is_ascii_digit()))
}

/// Where a log line starts inside a result line it interrupted.
fn interrupting_log_line(line: &str) -> Option<usize> {
    line.char_indices()
        .map(|(i, _)| i)
        .find(|&i| i > 0 && is_log_line_start(&line[i..]))
}

/// Console lines as the runner wrote them: split at `\n` and `\r`, cleaned with
/// [`clean_line`], with the two ways app logs cut into result lines undone:
/// - an unterminated log line followed by a result line: the line is split before the result;
/// - a log line written into the middle of a result line (`✔ Test "Disabling d<log line>` then
///   `eletes ..." passed`): the log line is taken out and the result line rejoined with the
///   next line.
///
/// Empty lines are kept.
pub fn logical_lines(raw: &str) -> Vec<String> {
    let raw = raw.replace("\r\n", "\n");
    let physical: Vec<String> = raw.split(['\n', '\r']).map(strip_escapes).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < physical.len() {
        let line = physical[i].trim_start();
        i += 1;
        if starts_with_marker(line) {
            let Some(pos) = interrupting_log_line(line) else {
                out.push(line.trim_end().to_string());
                continue;
            };
            let (head, log) = line.split_at(pos);
            match physical.get(i) {
                Some(next) if !next.trim().is_empty() && !starts_with_marker(next.trim_start()) => {
                    out.push(format!("{head}{}", next.trim_end()));
                    i += 1;
                }
                _ => out.push(head.trim_end().to_string()),
            }
            out.push(log.trim().to_string());
            continue;
        }
        let line = line.trim_end();
        let split_at = line
            .char_indices()
            .map(|(i, _)| i)
            .find(|&i| i > 0 && is_marker_at(line, i));
        match split_at {
            Some(pos) => {
                out.push(line[..pos].trim_end().to_string());
                out.push(line[pos..].to_string());
            }
            None => out.push(line.to_string()),
        }
    }
    out
}

/// A Swift Testing issue line: `✘ Test <name> recorded an issue at <file>:<line>:<col>: <text>`
/// (`━ ... recorded a known issue at ...` for a known issue), or a bare `✘ Test <name> failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftTestingIssue {
    pub raw_name: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// The issue text after `file:line:col:`, or the whole line when it has no location.
    pub message: String,
    pub known: bool,
}

/// What one logical console line reports.
#[derive(Debug, Clone, PartialEq)]
pub enum ConsoleLine<'a> {
    /// `Test Case '-[Mod.Class method]' passed (0.001 seconds).`, the SwiftPM form
    /// `Test Case 'Mod.Class.method' ...`, and the parallel-testing form
    /// `Test case '-[Mod.Class method]' passed on 'Clone 1 of ...' (0.001 seconds)`.
    XcTestCase {
        raw_id: &'a str,
        outcome: Outcome,
        duration_ms: Option<f64>,
    },
    XcTestCaseStarted {
        raw_id: &'a str,
    },
    /// `Test Suite '<name>' started at ...` / `passed at ...` / `failed at ...`.
    XcTestSuite {
        name: &'a str,
        started: bool,
    },
    /// `Executed 3 tests, with 1 test skipped and 0 failures (0 unexpected) in ...`.
    XcTestExecuted {
        tests: usize,
        skipped: usize,
        failures: usize,
    },
    /// The last line of a Swift Testing test: passed, failed, skipped, or passed with known
    /// issues ([`Outcome::ExpectedFailure`]).
    SwiftTest {
        name: String,
        outcome: Outcome,
        duration_ms: Option<f64>,
    },
    SwiftTestStarted {
        name: String,
    },
    SwiftIssue(SwiftTestingIssue),
    /// `◇ Suite "..." started.`, `✔/✘ Suite ... passed/failed`, `➜ Suite ... skipped`.
    SwiftSuite {
        name: String,
        started: bool,
    },
    /// `✔ Test run with 41 tests in 4 suites passed after ...`.
    SwiftRunSummary {
        tests: usize,
    },
    /// `◇ Test run started.` and other lines about the whole run.
    SwiftRun,
    /// `◇ Test case passing 1 argument x → 1 to param(_:) started.`: one argument of a
    /// parameterized test; the test itself is reported once.
    SwiftArgumentCase,
    /// `↳ <comment>` printed under an issue.
    Detail(&'a str),
    Other,
}

/// Name what `line` (one of [`logical_lines`]) reports.
pub fn classify(line: &str) -> ConsoleLine<'_> {
    if let Some(detail) = line.strip_prefix('↳') {
        let detail = detail.trim();
        return if detail.is_empty() {
            ConsoleLine::Other
        } else {
            ConsoleLine::Detail(detail)
        };
    }
    if let Some(parsed) = classify_xctest(line) {
        return parsed;
    }
    for sym in SWIFT_TESTING_SYMBOLS {
        let Some(rest) = line.strip_prefix(sym).and_then(|r| r.strip_prefix(' ')) else {
            continue;
        };
        if let Some(body) = rest.strip_prefix("Test ") {
            return classify_swift_test(line, sym, body);
        }
        if rest.starts_with("Suite ") {
            return match extract_swift_testing_suite_event(line) {
                Some((name, started)) => ConsoleLine::SwiftSuite { name, started },
                None => ConsoleLine::Other,
            };
        }
    }
    ConsoleLine::Other
}

fn classify_xctest(line: &str) -> Option<ConsoleLine<'_>> {
    if let Some(rest) = line.strip_prefix("Executed ") {
        return parse_executed(rest);
    }
    if let Some(rest) = line.strip_prefix("Test Suite '") {
        let (name, tail) = rest.split_once('\'')?;
        let tail = tail.trim_start();
        let started = if tail.starts_with("started") {
            true
        } else if tail.starts_with("passed") || tail.starts_with("failed") {
            false
        } else {
            return Some(ConsoleLine::Other);
        };
        return Some(ConsoleLine::XcTestSuite {
            name: name.trim(),
            started,
        });
    }
    let rest = line
        .strip_prefix("Test Case '")
        .or_else(|| line.strip_prefix("Test case '"))?;
    // The id ends at the last `'` before the outcome word; ids never contain `' `.
    let (raw_id, tail) = rest.split_once("' ")?;
    let raw_id = raw_id.trim();
    let tail = tail.trim_start();
    let outcome = if tail.starts_with("passed") {
        Outcome::Passed
    } else if tail.starts_with("failed") {
        Outcome::Failed
    } else if tail.starts_with("skipped") {
        Outcome::Skipped
    } else if tail.starts_with("started") {
        return Some(ConsoleLine::XcTestCaseStarted { raw_id });
    } else {
        return Some(ConsoleLine::Other);
    };
    Some(ConsoleLine::XcTestCase {
        raw_id,
        outcome,
        duration_ms: parenthesized_seconds_ms(tail),
    })
}

/// `3 tests, with 1 test skipped and 0 failures (0 unexpected) in ...`.
fn parse_executed(rest: &str) -> Option<ConsoleLine<'_>> {
    let words: Vec<&str> = rest
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .collect();
    let number = |i: usize| words.get(i).and_then(|w| w.parse::<usize>().ok());
    let is = |i: usize, options: &[&str]| words.get(i).is_some_and(|w| options.contains(w));
    if !is(1, &["test", "tests"]) {
        return None;
    }
    let tests = number(0)?;
    let (mut skipped, mut failures) = (0, 0);
    for i in 2..words.len() {
        if is(i + 1, &["test", "tests"]) && is(i + 2, &["skipped"]) {
            skipped = number(i).unwrap_or(0);
        } else if is(i + 1, &["failure", "failures"]) {
            failures = number(i).unwrap_or(0);
            break;
        }
    }
    Some(ConsoleLine::XcTestExecuted {
        tests,
        skipped,
        failures,
    })
}

fn classify_swift_test<'a>(line: &'a str, sym: &str, body: &str) -> ConsoleLine<'a> {
    if body.starts_with("run ") || body.starts_with("run.") {
        let tests = body
            .strip_prefix("run with ")
            .and_then(|r| r.split(' ').next())
            .and_then(|n| n.parse().ok());
        return match tests {
            Some(tests) if !body.contains(" started") => ConsoleLine::SwiftRunSummary { tests },
            _ => ConsoleLine::SwiftRun,
        };
    }
    if body.starts_with("case ") {
        return ConsoleLine::SwiftArgumentCase;
    }
    let Some((name, tail)) = split_swift_testing_name(body) else {
        return ConsoleLine::Other;
    };
    let tail = tail.trim_start();
    // `with 3 test cases passed after ...` for parameterized tests.
    let verdict = if tail.starts_with("with ") {
        tail.split_once(" test cases ")
            .or_else(|| tail.split_once(" test case "))
            .map(|(_, v)| v)
            .unwrap_or(tail)
    } else {
        tail
    };
    if verdict.starts_with("started") {
        return ConsoleLine::SwiftTestStarted { name };
    }
    if verdict.starts_with("recorded an issue") || verdict.starts_with("recorded a known issue") {
        return ConsoleLine::SwiftIssue(swift_testing_issue(line, name, verdict));
    }
    let outcome = if verdict.starts_with("passed") {
        if sym == "━" {
            Outcome::ExpectedFailure
        } else {
            Outcome::Passed
        }
    } else if verdict.starts_with("failed") {
        Outcome::Failed
    } else if verdict.starts_with("skipped") {
        Outcome::Skipped
    } else {
        return ConsoleLine::Other;
    };
    ConsoleLine::SwiftTest {
        name,
        outcome,
        duration_ms: seconds_after_ms(verdict),
    }
}

/// Split `"Display name" (aka 'fn()') passed after ...` or `fn() passed after ...` into the
/// test name (the `aka` symbol when printed) and the rest of the line.
fn split_swift_testing_name(body: &str) -> Option<(String, &str)> {
    let body = body.trim_start();
    let (shown, mut tail) = if let Some(quoted) = body.strip_prefix('"') {
        let end = quoted.find("\" ").or_else(|| quoted.rfind('"'))?;
        (&quoted[..end], &quoted[end + 1..])
    } else {
        let end = body.find(' ').unwrap_or(body.len());
        (&body[..end], &body[end..])
    };
    let mut name = shown.trim().to_string();
    if let Some(after) = tail.trim_start().strip_prefix("(aka '")
        && let Some((aka, rest)) = after.split_once("')")
    {
        if !aka.trim().is_empty() {
            name = aka.trim().to_string();
        }
        tail = rest;
    }
    (!name.is_empty()).then_some((name, tail))
}

fn swift_testing_issue(line: &str, raw_name: String, verdict: &str) -> SwiftTestingIssue {
    let known = verdict.starts_with("recorded a known issue");
    let mut issue = SwiftTestingIssue {
        raw_name,
        file: None,
        line: None,
        message: line.to_string(),
        known,
    };
    if let Some((_, rhs)) = verdict.split_once(" at ") {
        let parts: Vec<&str> = rhs.splitn(4, ':').collect();
        if let Some(ln) = parts.get(1).and_then(|p| p.trim().parse::<u32>().ok()) {
            issue.file = Some(parts[0].trim().to_string());
            issue.line = Some(ln);
            if let Some(text) = parts.get(3) {
                issue.message = text.trim().to_string();
            }
        }
    }
    issue
}

/// Extract `(suite_name, started)` from Swift Testing `◇ Suite "..." started.` /
/// `✔/✘/◇/➜ Suite "..." passed/failed/skipped ...` lines. Prefers the symbolic
/// `(aka 'SuiteName')` identifier `--verbose` output prints, so custom `@Suite("Display Name")`
/// suites yield filterable ids.
pub fn extract_swift_testing_suite_event(trimmed: &str) -> Option<(String, bool)> {
    let (sym, rest) = SWIFT_TESTING_SYMBOLS.iter().find_map(|sym| {
        trimmed
            .strip_prefix(sym)
            .and_then(|r| r.strip_prefix(" Suite "))
            .map(|r| (*sym, r))
    })?;
    let started = match sym {
        "◇" if rest.contains(" started") => true,
        "◇" | "➜" if rest.contains(" skipped") => false,
        "◇" | "➜" => return None,
        _ => false,
    };
    let rest_trimmed = rest.trim_start();
    let name = extract_swift_testing_aka(rest_trimmed)
        .or_else(|| {
            rest_trimmed
                .strip_prefix('"')
                .and_then(|q| q.split('"').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            rest_trimmed
                .split_whitespace()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })?;
    Some((name.to_string(), started))
}

/// Extract `(target_name, started)` from `Test Suite '<Target>.xctest' started/passed/failed`.
pub fn extract_xctest_bundle_suite_event(line: &str) -> Option<(String, bool)> {
    match classify_xctest(line)? {
        ConsoleLine::XcTestSuite { name, started } => {
            let stem = name.strip_suffix(".xctest")?.trim();
            (!stem.is_empty()).then(|| (stem.to_string(), started))
        }
        _ => None,
    }
}

pub fn extract_swift_testing_aka(text: &str) -> Option<&str> {
    let (_, rhs) = text.split_once("(aka '")?;
    let (inner, _) = rhs.split_once("')")?;
    let trimmed = inner.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Name a Swift Testing line prints for its test: the `aka` symbol, the quoted display name,
/// or the function name.
pub fn extract_swift_testing_name(line: &str) -> Option<String> {
    if let Some(aka) = extract_swift_testing_aka(line) {
        return Some(aka.to_string());
    }
    let after_test = line
        .split_once("Test ")
        .map(|(_, rhs)| rhs.trim_start())
        .unwrap_or_else(|| line.trim_start());
    split_swift_testing_name(after_test).map(|(name, _)| name)
}

fn parenthesized_seconds_ms(tail: &str) -> Option<f64> {
    let start = tail.rfind('(')?;
    let end = tail[start + 1..].find(" seconds)")?;
    tail[start + 1..start + 1 + end]
        .trim()
        .parse::<f64>()
        .ok()
        .map(|s| s * 1000.0)
}

fn seconds_after_ms(verdict: &str) -> Option<f64> {
    let (_, rhs) = verdict.split_once("after ")?;
    rhs.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .map(|s| s * 1000.0)
}

/// Results a console prints, with the totals the frameworks print at the end of a run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConsoleScrape {
    pub xctest: SummaryCounts,
    pub swift_testing: SummaryCounts,
    /// Sum of `Executed N tests` under each `<Target>.xctest` suite (or under the top-level
    /// `All tests` / `Selected tests` suite when no bundle suite is printed).
    pub xctest_stated: Option<usize>,
    /// Sum of `Test run with N tests` lines.
    pub swift_testing_stated: Option<usize>,
}

impl ConsoleScrape {
    pub fn counts(&self) -> SummaryCounts {
        let mut c = self.xctest;
        c.merge(&self.swift_testing);
        c
    }

    /// Each framework's stated total next to the results counted for it, when they differ.
    pub fn stated_mismatch(&self) -> Option<String> {
        let mut out = Vec::new();
        if let Some(stated) = self.xctest_stated
            && stated != self.xctest.total
        {
            out.push(format!(
                "XCTest printed `Executed {stated} tests` but {} XCTest result lines were read",
                self.xctest.total
            ));
        }
        if let Some(stated) = self.swift_testing_stated
            && stated != self.swift_testing.total
        {
            out.push(format!(
                    "Swift Testing printed `Test run with {stated} tests` but {} Swift Testing result lines were read",
                    self.swift_testing.total
                ));
        }
        (!out.is_empty()).then(|| out.join("; "))
    }
}

/// Count the results and totals in a console log.
pub fn scrape(raw: &str) -> ConsoleScrape {
    let mut out = ConsoleScrape::default();
    let mut last_ended_suite: Option<String> = None;
    let (mut bundle_total, mut top_total) = (None::<usize>, None::<usize>);
    for line in logical_lines(raw) {
        match classify(&line) {
            ConsoleLine::XcTestCase { outcome, .. } => out.xctest.add(outcome),
            ConsoleLine::SwiftTest { outcome, .. } => out.swift_testing.add(outcome),
            ConsoleLine::SwiftRunSummary { tests } => {
                *out.swift_testing_stated.get_or_insert(0) += tests;
            }
            ConsoleLine::XcTestSuite { name, started } => {
                last_ended_suite = (!started).then(|| name.to_string());
            }
            ConsoleLine::XcTestExecuted { tests, .. } => match last_ended_suite.take().as_deref() {
                Some(n) if n.ends_with(".xctest") => {
                    *bundle_total.get_or_insert(0) += tests;
                }
                Some("All tests" | "Selected tests") => {
                    *top_total.get_or_insert(0) += tests;
                }
                _ => {}
            },
            _ => {}
        }
    }
    out.xctest_stated = bundle_total.or(top_total);
    out
}

/// XCTest results of a console log, with ids as [`xctest_console_id`] writes them. The direct
/// engine's XCTest passes have no other record.
pub fn console_results(raw: &str, target: Option<&str>) -> RunResults {
    let scrape = scrape(raw);
    let mut results = RunResults::empty(ResultSource::Console);
    let mut bundle: Option<String> = target.map(str::to_string);
    for line in logical_lines(raw) {
        match classify(&line) {
            ConsoleLine::XcTestSuite { name, started } => {
                if let Some(stem) = name.strip_suffix(".xctest") {
                    bundle = started
                        .then(|| stem.to_string())
                        .or(target.map(str::to_string));
                }
            }
            ConsoleLine::XcTestCase {
                raw_id,
                outcome,
                duration_ms,
            } => {
                results.push(CaseResult {
                    id: TestId::new(xctest_console_id(raw_id, bundle.as_deref())),
                    display_name: None,
                    outcome,
                    framework: TestFramework::XcTest,
                    duration_ms,
                    failures: Vec::new(),
                });
            }
            _ => {}
        }
    }
    results.stated_xctest = scrape.xctest_stated;
    results
}

/// `Mod/Class/method` for `-[Mod.Class method]`, `Mod.Class.method`, and `Class.method()`;
/// `target` supplies the module when the line omits it.
pub fn xctest_console_id(raw: &str, target: Option<&str>) -> String {
    let raw = raw.trim();
    let (class_path, method) =
        if let Some(inner) = raw.strip_prefix("-[").and_then(|r| r.strip_suffix(']')) {
            match inner.split_once(' ') {
                Some((c, m)) => (c.trim(), m.trim()),
                None => return raw.to_string(),
            }
        } else {
            match raw.rsplit_once('.') {
                Some((c, m)) => (c.trim(), m.trim().trim_end_matches("()")),
                None => return raw.to_string(),
            }
        };
    match class_path.split_once('.') {
        Some((module, class)) => format!("{module}/{class}/{method}"),
        None => match target {
            Some(t) => format!("{t}/{class_path}/{method}"),
            None => format!("{class_path}/{method}"),
        },
    }
}
