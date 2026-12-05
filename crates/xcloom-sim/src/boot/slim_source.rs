//! The one place a command's simulator slim plan comes from.
//!
//! [`slim_plan_source`] picks the source with a fixed precedence (pure, table-tested):
//! explicit flags (`--stock`, `--for`, `--profile`, category or daemon flags) > the built
//! `.app` / `.xctest` bundles the command already has > the `.app` in
//! `.xcloom/hot-session.json` > the iOS project in the working directory > the boot backend's
//! default profile. Callers gather the inputs (the thin I/O shell); [`resolve_slim_plan`] runs
//! the analyzer for the chosen source and returns the plan with its source, which commands
//! report as `slim_source`. A plan found from bundles, a hot session or a project is derived,
//! not requested ([`AppSlimPlan::requested`] stays `false`), so a host boot queue keeps its turn.

use super::app_analyzer::analyze_app_slim_requirements_for_paths;
use super::slim_profiles::{AppSlimPlan, SlimPolicy};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Where a command's slim plan came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SlimPlanSource {
    /// `--stock`, `--for`, `--profile`, or a category or daemon flag decided it.
    Flags,
    /// The built `.app` / `.xctest` bundles of this command.
    AppBundle { paths: Vec<PathBuf> },
    /// The `.app` an earlier `xcloom run` recorded in `.xcloom/hot-session.json`.
    HotSessionApp { app: PathBuf },
    /// The iOS project in the working directory (project files and sources).
    ProjectDir { dir: PathBuf },
    /// Nothing to read: the boot backend's default profile.
    Default,
}

impl SlimPlanSource {
    /// One line for terminal output.
    pub fn describe(&self) -> String {
        match self {
            Self::Flags => "command-line flags (--stock, --for, --profile, category flags)".into(),
            Self::AppBundle { paths } => format!(
                "built bundle(s) {}",
                paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::HotSessionApp { app } => format!("hot-session app {}", app.display()),
            Self::ProjectDir { dir } => format!("project directory {}", dir.display()),
            Self::Default => "default profile (no app or iOS project to read)".into(),
        }
    }
}

/// What a command offers for its slim plan, gathered by the caller.
#[derive(Debug, Clone, Default)]
pub struct SlimPlanInputs<'a> {
    /// `Some(plan)` when `--stock` or a slim flag decided the plan (`None` inside for `--stock`).
    pub explicit: Option<Option<AppSlimPlan>>,
    /// Built `.app` / `.xctest` bundles that exist (a built app, a test host and its tests).
    pub app_bundles: Vec<&'a Path>,
    /// The `app_path` recorded in `.xcloom/hot-session.json`, if any.
    pub hot_session_app: Option<&'a Path>,
    /// Whether that recorded app still exists as a directory.
    pub hot_session_app_exists: bool,
    /// The working directory, when it holds an iOS project.
    pub project_dir: Option<&'a Path>,
}

impl<'a> SlimPlanInputs<'a> {
    /// Inputs of a command that has one built (or given) `.app` and a `--stock` flag.
    pub fn for_app(app: &'a Path, stock: bool) -> Self {
        Self {
            explicit: stock.then_some(None),
            app_bundles: vec![app],
            ..Self::default()
        }
    }
}

/// Where the plan comes from (see the module docs for the precedence).
pub fn slim_plan_source(inputs: &SlimPlanInputs<'_>) -> SlimPlanSource {
    if inputs.explicit.is_some() {
        return SlimPlanSource::Flags;
    }
    if !inputs.app_bundles.is_empty() {
        return SlimPlanSource::AppBundle {
            paths: inputs.app_bundles.iter().map(|p| p.to_path_buf()).collect(),
        };
    }
    if let Some(app) = inputs
        .hot_session_app
        .filter(|_| inputs.hot_session_app_exists)
    {
        return SlimPlanSource::HotSessionApp {
            app: app.to_path_buf(),
        };
    }
    if let Some(dir) = inputs.project_dir {
        return SlimPlanSource::ProjectDir {
            dir: dir.to_path_buf(),
        };
    }
    SlimPlanSource::Default
}

/// A command's slim plan and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSlimPlan {
    pub source: SlimPlanSource,
    /// `None` for `--stock`, the default profile, or an analysis that failed (see `warnings`).
    pub plan: Option<AppSlimPlan>,
    /// Why an analysis could not run; the default profile applies then.
    pub warnings: Vec<String>,
}

/// Pick the source of `inputs` and analyze it.
pub fn resolve_slim_plan(inputs: SlimPlanInputs<'_>) -> ResolvedSlimPlan {
    let source = slim_plan_source(&inputs);
    let mut warnings = Vec::new();
    let targets: Vec<&Path> = match &source {
        SlimPlanSource::Flags => {
            let plan = inputs.explicit.flatten();
            return ResolvedSlimPlan {
                source,
                plan,
                warnings,
            };
        }
        SlimPlanSource::Default => Vec::new(),
        SlimPlanSource::AppBundle { paths } => paths.iter().map(PathBuf::as_path).collect(),
        SlimPlanSource::HotSessionApp { app } => vec![app.as_path()],
        SlimPlanSource::ProjectDir { dir } => vec![dir.as_path()],
    };
    if targets.is_empty() {
        return ResolvedSlimPlan {
            source,
            plan: None,
            warnings,
        };
    }
    match analyze_app_slim_requirements_for_paths(&targets, &SlimPolicy::default()) {
        Ok(plan) => ResolvedSlimPlan {
            source,
            plan: Some(plan),
            warnings,
        },
        // The default profile is what applies, so that is the source reported.
        Err(err) => {
            warnings.push(format!(
                "could not read which simulator capabilities {} needs, so the default slim profile applies: {err:#}",
                source.describe()
            ));
            ResolvedSlimPlan {
                source: SlimPlanSource::Default,
                plan: None,
                warnings,
            }
        }
    }
}

#[cfg(test)]
#[path = "slim_source_tests.rs"]
mod tests;
