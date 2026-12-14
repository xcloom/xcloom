//! Test results from an `.xcresult` bundle, through `xcrun xcresulttool get test-results`
//! (Xcode 16 and later), and the expected test list from `xcodebuild -enumerate-tests`.

use super::{CaseFailure, CaseResult, Outcome, ResultSource, RunResults, TestFramework, TestId};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// Limit for one `xcresulttool` read; a hung read fails the load, which marks the report
/// incomplete instead of blocking `xcloom test`.
const XCRESULTTOOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// A result bundle written by `xcodebuild -resultBundlePath`.
pub struct XcresultSource<'a> {
    pub bundle: &'a Path,
}

impl XcresultSource<'_> {
    /// Read the bundle's summary and test tree. Fails when the bundle or `xcresulttool` is
    /// missing or prints something other than the documented JSON.
    pub fn load(&self, developer_dir: Option<&Path>) -> Result<RunResults> {
        if !self.bundle.is_dir() {
            bail!("result bundle {} was not written", self.bundle.display());
        }
        let summary = self.run_tool(&["test-results", "summary"], developer_dir)?;
        let tests = self.run_tool(&["test-results", "tests"], developer_dir)?;
        decode(&summary, &tests)
    }

    /// A failed test action can have a successful build. Only query the build
    /// result for a failure with no test results, where the test summary is ambiguous.
    pub fn confirms_build_failure(&self, developer_dir: Option<&Path>) -> bool {
        self.bundle.is_dir()
            && self
                .run_tool(&["build-results"], developer_dir)
                .is_ok_and(|json| build_failed(&json))
    }

    fn run_tool(&self, what: &[&str], developer_dir: Option<&Path>) -> Result<String> {
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args(["xcresulttool", "get"])
            .args(what)
            .arg("--path")
            .arg(self.bundle);
        let label = format!("`xcrun xcresulttool get {}`", what.join(" "));
        if let Some(dir) = developer_dir {
            cmd.env("DEVELOPER_DIR", dir);
        }
        let out = crate::process_guard::output_within(cmd, XCRESULTTOOL_TIMEOUT, false, &label)?;
        if !out.status.success() {
            bail!(
                "{label} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        String::from_utf8(out.stdout).context("xcresulttool printed non-UTF-8 output")
    }
}

pub(super) fn build_failed(raw: &str) -> bool {
    #[derive(Deserialize)]
    struct Build {
        status: String,
    }
    serde_json::from_str::<Build>(raw).is_ok_and(|b| b.status == "failed")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    total_test_count: usize,
    #[serde(default)]
    passed_tests: usize,
    #[serde(default)]
    failed_tests: usize,
    #[serde(default)]
    skipped_tests: usize,
    #[serde(default)]
    expected_failures: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestsDoc {
    test_nodes: Vec<Node>,
    #[serde(default)]
    test_plan_configurations: Vec<PlanConfiguration>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlanConfiguration {
    #[serde(default)]
    configuration_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    node_type: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    node_identifier: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    duration_in_seconds: Option<f64>,
    #[serde(default)]
    source_location: Option<SourceLocation>,
    #[serde(default)]
    children: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceLocation {
    file_path: Option<String>,
    line_number: Option<u32>,
}

/// Decode `xcresulttool get test-results summary` and `... tests` JSON. The summary's
/// `totalTestCount` is checked against its per-outcome counts and the test tree; a
/// disagreement lands in [`RunResults::inconsistencies`].
pub fn decode(summary_json: &str, tests_json: &str) -> Result<RunResults> {
    let summary: Summary =
        serde_json::from_str(summary_json).context("decoding xcresult test summary JSON")?;
    let tests: TestsDoc =
        serde_json::from_str(tests_json).context("decoding xcresult test tree JSON")?;
    let mut results = RunResults::empty(ResultSource::Xcresult);
    let parts = summary.passed_tests
        + summary.failed_tests
        + summary.skipped_tests
        + summary.expected_failures;
    if parts != summary.total_test_count {
        results.inconsistencies.push(format!(
            "xcresult summary states {} tests but its passed/failed/skipped/expected-failure counts add up to {parts}",
            summary.total_test_count
        ));
    }
    if let [only] = tests.test_plan_configurations.as_slice() {
        results.single_configuration = Some(only.configuration_name.clone());
    } else {
        for config in tests.test_plan_configurations {
            let name = config.configuration_name;
            if name.is_empty() || results.configuration_results.contains_key(&name) {
                results
                    .inconsistencies
                    .push(format!("ambiguous xcresult configuration {name:?}"));
            }
            results.configuration_results.entry(name).or_default();
        }
    }
    let mut leaves = 0usize;
    for node in &tests.test_nodes {
        walk(node, None, &mut Vec::new(), &mut results, &mut leaves);
    }
    // Count Test Case nodes. Xcode 27.2 groups plan configurations under
    // a single case, even when multiple configurations failed.
    if leaves != summary.total_test_count {
        results.inconsistencies.push(format!(
            "xcresult summary states {} tests but its test tree holds {leaves}",
            summary.total_test_count
        ));
    }
    // Only the native summary includes synthetic bundle load failures.
    let methods = if results.run_failures.is_empty() {
        leaves
    } else {
        results.cases.len()
    };
    for (name, counts) in &results.configuration_results {
        if counts.total != methods {
            results.inconsistencies.push(format!(
                "configuration {name:?} has results for {} of {methods} test cases",
                counts.total
            ));
        }
    }
    Ok(results)
}

/// A result tree missing a whole configuration can agree with its own summary.
pub fn check_configurations(run: &mut RunResults, planned: &[String]) {
    if planned.is_empty() || run.cases.is_empty() {
        return;
    }
    // A plan can be narrowed between a failed run and --only-failed. Use
    // the name in this result bundle, never the requested name alone.
    if let ([name], Some(actual)) = (planned, &run.single_configuration) {
        if actual.trim().is_empty() || name != actual {
            run.inconsistencies.push(format!(
                "expected test plan configuration {name:?}, got {actual:?}"
            ));
        } else if run.configuration_results.is_empty() {
            let counts = run.configuration_results.entry(actual.clone()).or_default();
            for case in &run.cases {
                counts.add(case.outcome);
                if case.outcome != Outcome::Passed {
                    run.configuration_exceptions
                        .entry(case.id.match_key().to_owned())
                        .or_default()
                        .insert(actual.clone(), case.outcome);
                }
            }
        }
        return;
    }
    if run.configuration_results.is_empty() {
        run.inconsistencies.push(format!(
            "expected {} test plan configurations but xcresult has no per-configuration results",
            planned.len()
        ));
        return;
    }
    let expected: BTreeSet<_> = planned.iter().collect();
    if expected.len() != planned.len() || planned.iter().any(|n| n.trim().is_empty()) {
        run.inconsistencies
            .push("ambiguous names in the active test plan".into());
    }
    for name in expected {
        if !run.configuration_results.contains_key(name) {
            run.inconsistencies
                .push(format!("missing test plan configuration {name:?}"));
        }
    }
}

fn walk<'a>(
    node: &'a Node,
    target: Option<&'a str>,
    suites: &mut Vec<&'a str>,
    out: &mut RunResults,
    leaves: &mut usize,
) {
    match node.node_type.as_str() {
        "Unit test bundle" | "UI test bundle" => {
            for c in &node.children {
                walk(c, Some(&node.name), &mut Vec::new(), out, leaves);
            }
        }
        "Test Suite" => {
            suites.push(&node.name);
            for c in &node.children {
                walk(c, target, suites, out, leaves);
            }
            suites.pop();
        }
        "Test Case" => {
            *leaves += 1;
            let case = case_from_node(node, target, suites);
            // A bundle load error contributes to the native summary but
            // its process name is not a test identifier that can be retried.
            if suites.as_slice() == ["System Failures"]
                && case.outcome == Outcome::Failed
                && node
                    .node_identifier
                    .as_deref()
                    .is_none_or(|id| !id.contains('/'))
            {
                out.inconsistencies
                    .push(format!("Xcode runner failure: {}", case.id));
                out.run_failures.extend(case.failures);
                return;
            }
            let mut seen = BTreeSet::new();
            for config in node
                .children
                .iter()
                .filter(|c| c.node_type == "Test Plan Configuration")
            {
                if !seen.insert(&config.name) {
                    out.inconsistencies.push(format!(
                        "duplicate configuration {:?} for {}",
                        config.name, case.id
                    ));
                    continue;
                }
                let counts = out
                    .configuration_results
                    .entry(config.name.clone())
                    .or_default();
                let outcome = config.outcome();
                if outcome == Outcome::Failed && case.outcome != Outcome::Failed {
                    out.inconsistencies.push(format!(
                        "configuration {:?} failed for a non-failing test {}",
                        config.name, case.id
                    ));
                }
                counts.add(outcome);
                if outcome != Outcome::Passed {
                    out.configuration_exceptions
                        .entry(case.id.match_key().to_owned())
                        .or_default()
                        .insert(config.name.clone(), outcome);
                }
            }
            out.push(case);
        }
        _ => {
            for c in &node.children {
                walk(c, target, suites, out, leaves);
            }
        }
    }
}

fn collect_failures(nodes: &[Node], context: &str, failures: &mut Vec<CaseFailure>) {
    for node in nodes {
        match node.node_type.as_str() {
            "Test Plan Configuration" | "Arguments" if node.result.as_deref() == Some("Failed") => {
                let label = if node.node_type == "Arguments" {
                    "arguments: "
                } else {
                    ""
                };
                let nested = format!("{context}[{label}{}] ", node.name);
                collect_failures(&node.children, &nested, failures);
            }
            "Failure Message" => failures.push(CaseFailure {
                message: format!("{context}{}", node.name),
                file: node
                    .source_location
                    .as_ref()
                    .and_then(|l| l.file_path.clone()),
                line: node.source_location.as_ref().and_then(|l| l.line_number),
            }),
            _ => {}
        }
    }
}

impl Node {
    fn outcome(&self) -> Outcome {
        match self.result.as_deref() {
            Some("Passed") => Outcome::Passed,
            Some("Skipped") => Outcome::Skipped,
            Some("Expected Failure") => Outcome::ExpectedFailure,
            _ => Outcome::Failed,
        }
    }
}

fn case_from_node(node: &Node, target: Option<&str>, suites: &[&str]) -> CaseResult {
    let tail = node.node_identifier.clone().unwrap_or_else(|| {
        suites
            .iter()
            .copied()
            .chain([node.name.as_str()])
            .collect::<Vec<_>>()
            .join("/")
    });
    let id = match target {
        Some(t) => format!("{t}/{tail}"),
        None => tail,
    };
    let outcome = node.outcome();
    let mut failures = Vec::new();
    collect_failures(&node.children, "", &mut failures);
    if outcome == Outcome::Failed && failures.is_empty() {
        let result = node.result.as_deref().unwrap_or("");
        failures.push(CaseFailure {
            message: if result == "Failed" {
                "failed (xcresult records no failure message)".to_string()
            } else {
                format!("xcresult result `{result}`")
            },
            ..CaseFailure::default()
        });
    }
    let last = node
        .node_identifier
        .as_deref()
        .and_then(|i| i.rsplit('/').next())
        .unwrap_or(&node.name);
    CaseResult {
        display_name: (node.name != last).then(|| node.name.clone()),
        id: TestId::new(id),
        outcome,
        framework: TestFramework::Unknown,
        duration_ms: node.duration_in_seconds.map(|s| s * 1000.0),
        failures,
    }
}

#[derive(Deserialize)]
struct EnumerationDoc {
    #[serde(default)]
    errors: Vec<serde_json::Value>,
    values: Vec<EnumNode>,
}

#[derive(Deserialize)]
struct EnumNode {
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    children: Vec<EnumNode>,
}

/// Decode `xcodebuild -enumerate-tests -test-enumeration-format json` output into test ids
/// (`<Target>/<Class>/<test>()`). xcodebuild ignores `-only-testing` here; callers apply their
/// selection with [`select`].
pub fn decode_enumeration(json: &str) -> Result<Vec<TestId>> {
    let doc: EnumerationDoc =
        serde_json::from_str(json).context("decoding xcodebuild test enumeration JSON")?;
    if !doc.errors.is_empty() {
        bail!(
            "xcodebuild could not enumerate every test: {}",
            serde_json::Value::Array(doc.errors)
        );
    }
    let mut out = Vec::new();
    fn walk(n: &EnumNode, path: &mut Vec<String>, out: &mut Vec<TestId>) {
        if n.kind == "test" {
            path.push(n.name.clone());
            out.push(TestId::new(path.join("/")));
            path.pop();
            return;
        }
        let pushed = n.kind != "plan" && !n.name.is_empty();
        if pushed {
            path.push(n.name.clone());
        }
        for c in &n.children {
            walk(c, path, out);
        }
        if pushed {
            path.pop();
        }
    }
    for v in &doc.values {
        walk(v, &mut Vec::new(), &mut out);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// An identifier selects a test when it equals the test's id or is a whole-segment prefix of it
/// (`AppTests`, `AppTests/LoginTests`); `testLogin` and `testLogin()` are the same test.
fn selects(filter: &str, id: &TestId) -> bool {
    let f = filter.trim().trim_end_matches('/');
    let f = f.strip_suffix("()").unwrap_or(f);
    let key = id.match_key();
    !f.is_empty() && (key == f || key.starts_with(&format!("{f}/")))
}

/// Keep the ids `-only-testing:` selects (all when `only` is empty) and drop those
/// `-skip-testing:` selects.
pub fn select(ids: Vec<TestId>, only: &[String], skip: &[String]) -> Vec<TestId> {
    ids.into_iter()
        .filter(|id| only.is_empty() || only.iter().any(|f| selects(f, id)))
        .filter(|id| !skip.iter().any(|f| selects(f, id)))
        .collect()
}

/// One test target of an `.xctestrun` file and the tests the scheme or test plan selects in
/// it (`SkipTestIdentifiers`, `OnlyTestIdentifiers`, relative to the target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XctestrunTarget {
    pub name: String,
    pub skip: Vec<String>,
    pub only: Vec<String>,
}

/// The test configurations of an `.xctestrun` file (format 1 has one; test plans write
/// format 2 with one per configuration).
pub fn decode_xctestrun(bytes: &[u8]) -> Result<Vec<Vec<XctestrunTarget>>> {
    let root = plist::Value::from_reader(std::io::Cursor::new(bytes))
        .context("decoding .xctestrun property list")?;
    let root = root
        .as_dictionary()
        .context(".xctestrun root is not a dictionary")?;
    let target = |key: &str, v: &plist::Value| -> Option<XctestrunTarget> {
        let d = v.as_dictionary()?;
        let strings = |k: &str| -> Vec<String> {
            d.get(k)
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_string().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let name = d
            .get("BlueprintName")
            .and_then(|n| n.as_string())
            .unwrap_or(key)
            .to_string();
        d.contains_key("BlueprintName").then(|| XctestrunTarget {
            name,
            skip: strings("SkipTestIdentifiers"),
            only: strings("OnlyTestIdentifiers"),
        })
    };
    if let Some(configs) = root.get("TestConfigurations").and_then(|c| c.as_array()) {
        return Ok(configs
            .iter()
            .filter_map(|c| c.as_dictionary()?.get("TestTargets")?.as_array().cloned())
            .map(|targets| targets.iter().filter_map(|t| target("", t)).collect())
            .collect());
    }
    Ok(vec![root
        .iter()
        .filter(|(k, _)| !k.starts_with("__"))
        .filter_map(|(k, v)| target(k, v))
        .collect()])
}

/// Keep the ids some configuration of an `.xctestrun` file runs: the test's target is listed,
/// and the target's `OnlyTestIdentifiers` (when present) select it and its
/// `SkipTestIdentifiers` do not. xcodebuild ignores both while enumerating tests.
pub fn apply_xctestrun(ids: Vec<TestId>, configs: &[Vec<XctestrunTarget>]) -> Vec<TestId> {
    let runs = |id: &TestId, t: &XctestrunTarget| {
        let Some(rest) = id.as_str().strip_prefix(&format!("{}/", t.name)) else {
            return false;
        };
        let rel = TestId::new(rest);
        (t.only.is_empty() || t.only.iter().any(|f| selects(f, &rel)))
            && !t.skip.iter().any(|f| selects(f, &rel))
    };
    ids.into_iter()
        .filter(|id| configs.iter().any(|c| c.iter().any(|t| runs(id, t))))
        .collect()
}

/// Apply the current scheme or test plan to the sorted output of `decode_enumeration`
/// before applying command-line filters.
pub fn scheme_tests(tests: Vec<TestId>, configs: &[Vec<XctestrunTarget>]) -> Result<Vec<TestId>> {
    // Xcode 27.2 can mark a method disabled but still run it when the scheme
    // omits its parentheses. CLI -only-testing accepts either spelling.
    for target in configs.iter().flatten() {
        for id in target
            .skip
            .iter()
            .chain(&target.only)
            .filter(|s| !s.ends_with(')'))
        {
            let method = TestId::new(format!("{}/{id}()", target.name));
            if tests.binary_search(&method).is_ok() {
                bail!("ambiguous test selection for {method}: the scheme or plan omits ()");
            }
        }
    }
    Ok(apply_xctestrun(tests, configs))
}

/// On a zero-result run, suggest only a unique ID from the active plan that differs
/// from the requested ID solely by the backticks Xcode preserved. Never run the suggestion.
pub fn suggested_escaped_id(available: &[TestId], only: &[String]) -> Option<TestId> {
    let [requested] = only else { return None };
    let mut matches = available.iter().filter(|id| {
        id.as_str()
            .bytes()
            .filter(|b| *b != b'`')
            .eq(requested.bytes())
    });
    let id = matches.next()?;
    (id.as_str() != requested && matches.next().is_none()).then(|| id.clone())
}

/// The `.xctestrun` file xcodebuild wrote last for `scheme` under `<derived data>/Build/Products`.
pub fn newest_xctestrun(products_dir: &Path, scheme: &str) -> Option<std::path::PathBuf> {
    let prefix = format!("{scheme}_");
    std::fs::read_dir(products_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(&prefix) && name.ends_with(".xctestrun")
        })
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .max()
        .map(|(_, p)| p)
}
