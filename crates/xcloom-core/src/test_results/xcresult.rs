//! Test results from an `.xcresult` bundle, through `xcrun xcresulttool get test-results`
//! (Xcode 16 and later), and the expected test list from `xcodebuild -enumerate-tests`.

use super::{CaseFailure, CaseResult, Outcome, ResultSource, RunResults, TestFramework, TestId};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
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
        let summary = self.run_tool("summary", developer_dir)?;
        let tests = self.run_tool("tests", developer_dir)?;
        decode(&summary, &tests)
    }

    fn run_tool(&self, what: &str, developer_dir: Option<&Path>) -> Result<String> {
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args(["xcresulttool", "get", "test-results", what, "--path"])
            .arg(self.bundle);
        if let Some(dir) = developer_dir {
            cmd.env("DEVELOPER_DIR", dir);
        }
        let out = crate::process_guard::output_within(
            cmd,
            XCRESULTTOOL_TIMEOUT,
            false,
            &format!("`xcrun xcresulttool get test-results {what}`"),
        )?;
        if !out.status.success() {
            bail!(
                "`xcrun xcresulttool get test-results {what}` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        String::from_utf8(out.stdout).context("xcresulttool printed non-UTF-8 output")
    }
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
    let mut leaves = 0usize;
    for node in &tests.test_nodes {
        walk(node, None, &mut Vec::new(), &mut results, &mut leaves);
    }
    // The summary counts one result per test and test plan configuration, as the tree has
    // one leaf for each; `cases` holds each test once.
    if leaves != summary.total_test_count {
        results.inconsistencies.push(format!(
            "xcresult summary states {} tests but its test tree holds {leaves}",
            summary.total_test_count
        ));
    }
    Ok(results)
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
            out.push(case_from_node(node, target, suites));
        }
        _ => {
            for c in &node.children {
                walk(c, target, suites, out, leaves);
            }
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
    let result = node.result.as_deref().unwrap_or("");
    let outcome = match result {
        "Passed" => Outcome::Passed,
        "Skipped" => Outcome::Skipped,
        "Expected Failure" => Outcome::ExpectedFailure,
        _ => Outcome::Failed,
    };
    let mut failures: Vec<CaseFailure> = node
        .children
        .iter()
        .filter(|c| c.node_type == "Failure Message")
        .map(|c| CaseFailure {
            message: c.name.clone(),
            file: c.source_location.as_ref().and_then(|l| l.file_path.clone()),
            line: c.source_location.as_ref().and_then(|l| l.line_number),
        })
        .collect();
    if outcome == Outcome::Failed && failures.is_empty() {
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
