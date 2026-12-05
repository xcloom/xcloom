//! Fit an `--affected` selection to the run that executes it.
//!
//! The affected-tests graph spans every target the project reaches, including the test targets
//! of local SwiftPM packages. `xcodebuild test -scheme S -only-testing:T` fails when `T` is not a
//! testable of `S`, and the Direct engine runs only the scheme's testables, so this module keeps
//! the selection to the scheme's testables and lists the others with a command that runs them.
//! It also leaves out changed files of a different app of the same monorepo: its project
//! definitions and the files inside its project directory, when this app does not reference it.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_direct::AffectedTestsReport;

/// `--affected` report plus what this run leaves out of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AffectedSelection {
    #[serde(flatten)]
    pub report: AffectedTestsReport,
    /// Scheme whose `.xcscheme` testables bound the selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Affected test targets the scheme does not run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_in_scheme: Vec<NotInSchemeTarget>,
    /// Changed files left out of the analysis because they define another project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_changed_files: Vec<IgnoredChange>,
}

/// An affected test target outside the run's scheme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NotInSchemeTarget {
    pub target: String,
    /// Directory of the local SwiftPM package that declares the target, when found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_dir: Option<String>,
    /// Command that runs the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_with: Option<String>,
}

/// A changed file the analysis did not use, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IgnoredChange {
    pub path: String,
    pub reason: String,
}

impl AffectedSelection {
    pub(crate) fn unscoped(report: AffectedTestsReport) -> Self {
        Self {
            report,
            scheme: None,
            not_in_scheme: Vec::new(),
            ignored_changed_files: Vec::new(),
        }
    }

    /// Warnings for the run report: affected targets this run does not execute.
    pub(crate) fn warnings(&self) -> Vec<String> {
        if self.not_in_scheme.is_empty() {
            return Vec::new();
        }
        let names: Vec<&str> = self
            .not_in_scheme
            .iter()
            .map(|t| t.target.as_str())
            .collect();
        let scheme = self.scheme.as_deref().unwrap_or("?");
        let mut msg = format!(
            "affected test target(s) not in scheme '{scheme}' were not run: {}",
            names.join(", ")
        );
        for t in &self.not_in_scheme {
            if let Some(cmd) = &t.run_with {
                msg.push_str(&format!("; run {} with `{cmd}`", t.target));
            }
        }
        vec![msg]
    }

    /// Text lines printed after the affected-tests summary.
    pub(crate) fn render_human(&self) -> String {
        let mut out = String::new();
        if !self.not_in_scheme.is_empty() {
            let scheme = self.scheme.as_deref().unwrap_or("?");
            out.push_str(&format!(
                "warning: {} affected test target(s) are not in scheme '{scheme}' and do not run here:\n",
                self.not_in_scheme.len()
            ));
            for t in &self.not_in_scheme {
                match &t.run_with {
                    Some(cmd) => out.push_str(&format!("  {}: run with `{cmd}`\n", t.target)),
                    None => out.push_str(&format!(
                        "  {}: no local package declares it; run it from a scheme that lists it\n",
                        t.target
                    )),
                }
            }
        }
        if !self.ignored_changed_files.is_empty() {
            out.push_str("ignored changes to other projects:\n");
            for c in &self.ignored_changed_files {
                out.push_str(&format!("  {}: {}\n", c.path, c.reason));
            }
        }
        out
    }

    /// True when the graph found affected tests but none of them is in the scheme.
    pub(crate) fn nothing_runnable(&self) -> bool {
        self.report.affected_targets.is_empty() && !self.not_in_scheme.is_empty()
    }
}

/// Keep `report` to the scheme's `testables`; return the affected targets it drops (including any
/// non-scheme affected targets that `compute_affected_test_targets` already excluded when invoked
/// with an explicit `req.scheme`).
///
/// An empty `testables` (no shared `.xcscheme`) or a graph that shares no test target with the
/// scheme leaves `report.affected_targets` as it is: then the graph and the scheme disagree about
/// the project and dropping targets could hide tests.
pub(crate) fn restrict_to_scheme(
    report: &mut AffectedTestsReport,
    testables: &[String],
) -> Vec<String> {
    let mut dropped: Vec<String> = Vec::new();
    for t in std::mem::take(&mut report.excluded_affected_targets) {
        if !testables.contains(&t) && !dropped.contains(&t) {
            dropped.push(t);
        }
    }
    if testables.is_empty()
        || !report
            .all_test_targets
            .iter()
            .any(|t| testables.contains(t))
    {
        dropped.sort();
        return dropped;
    }
    let in_scheme = |t: &String| testables.contains(t);
    for t in report.affected_targets.iter().filter(|t| !in_scheme(t)) {
        if !dropped.contains(t) {
            dropped.push(t.clone());
        }
    }
    dropped.sort();
    report.affected_targets.retain(in_scheme);
    report.skipped_targets.retain(in_scheme);
    report.all_test_targets.retain(in_scheme);
    report.reasons.retain(|t, _| in_scheme(t));
    dropped
}

/// Describe each dropped target, naming the local SwiftPM package under `root` that declares it.
pub(crate) fn describe_not_in_scheme(root: &Path, dropped: &[String]) -> Vec<NotInSchemeTarget> {
    if dropped.is_empty() {
        return Vec::new();
    }
    let packages = local_package_test_targets(root);
    dropped
        .iter()
        .map(|target| {
            let pkg = packages
                .iter()
                .find(|(_, tests)| tests.contains(target))
                .map(|(dir, _)| dir.display().to_string());
            NotInSchemeTarget {
                target: target.clone(),
                run_with: pkg.as_ref().map(|dir| {
                    format!(
                        "swift test --package-path {} --filter {}",
                        shell_word(dir),
                        shell_word(target)
                    )
                }),
                package_dir: pkg,
            }
        })
        .collect()
}

/// Directories skipped while looking for `Package.swift`.
const SKIP_DIRS: &[&str] = &["node_modules", "build", "DerivedData", "Pods", "Carthage"];
const MAX_PACKAGE_DEPTH: usize = 5;

/// `(package dir, test target names)` for every parseable `Package.swift` under `root`.
fn local_package_test_targets(root: &Path) -> Vec<(PathBuf, Vec<String>)> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let manifest = dir.join("Package.swift");
        if let Ok(raw) = fs::read_to_string(&manifest)
            && let Some(dump) =
                xcloom_direct::spm_graph::try_parse_declarative_package_swift(&raw, &dir)
        {
            let tests: Vec<String> = dump
                .get("targets")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .filter(|t| t.get("type").and_then(|v| v.as_str()) == Some("test"))
                .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(String::from))
                .collect();
            if !tests.is_empty() {
                out.push((dir.clone(), tests));
            }
        }
        if depth >= MAX_PACKAGE_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if !ft.is_dir()
                || name.starts_with('.')
                || SKIP_DIRS.contains(&name.as_str())
                || name.ends_with(".xcodeproj")
                || name.ends_with(".xcworkspace")
            {
                continue;
            }
            stack.push((e.path(), depth + 1));
        }
    }
    out.sort();
    out
}

fn shell_word(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Split `changed` (paths relative to `root`) into the files the analysis keeps and the files of
/// other apps it ignores.
///
/// A changed `project.yml`, `.xcloom.json`, or file inside a `.xcodeproj` / `.xcworkspace` is
/// ignored only when the project it defines lives outside `app_dir` (and is not one of its
/// parent directories) and none of the app's own project files mention that project's
/// directory. Any other file is ignored on the same terms when the nearest directory above it
/// that defines a project is such an app project. Files of local SwiftPM packages (the nearest
/// project above them is a `Package.swift`), of this app, or of no project stay, so a change the
/// graph cannot map still runs every test.
pub(crate) fn split_other_project_changes(
    root: &Path,
    app_dir: &Path,
    changed: Vec<String>,
) -> (Vec<String>, Vec<IgnoredChange>) {
    let mut app_specs: Option<String> = None;
    let mut kept = Vec::new();
    let mut ignored = Vec::new();
    for rel in changed {
        let (project_dir, defines) = match project_definition_dir(&rel) {
            Some(dir) => (dir, true),
            None => match owning_project_dir(root, &rel) {
                Some(OwningProject::App(dir)) => (dir, false),
                Some(OwningProject::Package) | None => {
                    kept.push(rel);
                    continue;
                }
            },
        };
        let abs = root.join(&project_dir);
        if app_dir.starts_with(&abs) || abs.starts_with(app_dir) {
            kept.push(rel);
            continue;
        }
        let specs = app_specs.get_or_insert_with(|| read_app_project_specs(app_dir));
        let rel_from_app = relative_path(app_dir, &abs);
        let referenced = specs.contains(&rel_from_app)
            || rel
                .split('/')
                .find(|c| c.ends_with(".xcodeproj") || c.ends_with(".xcworkspace"))
                .is_some_and(|bundle| specs.contains(bundle));
        if referenced {
            kept.push(rel);
            continue;
        }
        let shown = if project_dir.is_empty() {
            "."
        } else {
            &project_dir
        };
        ignored.push(IgnoredChange {
            reason: if defines {
                format!(
                    "defines the project in {shown}, which this app's project files do not reference"
                )
            } else {
                format!(
                    "belongs to the app project in {shown}, which this app's project files do not reference"
                )
            },
            path: rel,
        });
    }
    (kept, ignored)
}

/// The nearest project above a changed file.
enum OwningProject {
    /// An app project directory (relative to the root): it holds a `.xcodeproj`, a
    /// `.xcworkspace`, a `project.yml`, or a `.xcloom.json`.
    App(String),
    /// A local SwiftPM package (`Package.swift`); its files are left to the package graph.
    Package,
}

/// Walk up from `rel`'s directory to `root` and return the first directory that defines a
/// project, or `None` when none does.
fn owning_project_dir(root: &Path, rel: &str) -> Option<OwningProject> {
    let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    for end in (0..comps.len()).rev() {
        let dir_rel = comps[..end].join("/");
        let dir = root.join(&dir_rel);
        if dir.join("Package.swift").is_file() {
            return Some(OwningProject::Package);
        }
        let defines_app = ["project.yml", "project.yaml", ".xcloom.json"]
            .iter()
            .any(|f| dir.join(f).is_file())
            || fs::read_dir(&dir).is_ok_and(|entries| {
                entries.flatten().any(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace")
                })
            });
        if defines_app {
            return Some(OwningProject::App(dir_rel));
        }
    }
    None
}

/// Directory (relative to the same root as `rel`) of the project a changed file defines.
fn project_definition_dir(rel: &str) -> Option<String> {
    let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    if let Some(i) = comps
        .iter()
        .position(|c| c.ends_with(".xcodeproj") || c.ends_with(".xcworkspace"))
    {
        return Some(comps[..i].join("/"));
    }
    let name = comps.last()?.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "project.yml" | "project.yaml" | ".xcloom.json"
    ) {
        return Some(comps[..comps.len() - 1].join("/"));
    }
    None
}

/// Text of the app's project definitions: XcodeGen specs, `project.pbxproj`, and workspace data
/// in `app_dir` and its `ios/` folder.
fn read_app_project_specs(app_dir: &Path) -> String {
    let mut text = String::new();
    for dir in [app_dir.to_path_buf(), app_dir.join("ios")] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let files = if name.ends_with(".xcodeproj") {
                vec![p.join("project.pbxproj")]
            } else if name.ends_with(".xcworkspace") {
                vec![p.join("contents.xcworkspacedata")]
            } else if name.ends_with(".yml") || name.ends_with(".yaml") {
                vec![p]
            } else {
                Vec::new()
            };
            for f in files {
                if let Ok(s) = fs::read_to_string(f) {
                    text.push_str(&s);
                    text.push('\n');
                }
            }
        }
    }
    text
}

/// `to` relative to `from`, both absolute: `../../other/ios`.
fn relative_path(from: &Path, to: &Path) -> String {
    let f: Vec<Component> = from.components().collect();
    let t: Vec<Component> = to.components().collect();
    let common = f.iter().zip(&t).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<String> = vec!["..".to_string(); f.len() - common];
    parts.extend(
        t[common..]
            .iter()
            .map(|c| c.as_os_str().to_string_lossy().into_owned()),
    );
    parts.join("/")
}

#[cfg(test)]
#[path = "affected_scope_tests.rs"]
mod tests;
