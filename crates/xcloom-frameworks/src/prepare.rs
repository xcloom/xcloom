//! Deterministic pre-build step planner and zero-trust post-`env_clear()` runner.

use crate::dep_snapshot::{has_restore_record, verify_snapshot_stamp, STAMP_FILE_NAME};
use crate::detect::{
    check_node_modules_matches_lockfile, detect_project, FrameworkKind, JsPackageManager,
    ProjectDetection,
};
use crate::env_resolver::{
    derive_env_tag_from_resolved_env, is_executable_file, EnvResolution, MissingTool,
    ToolVersionMismatch,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Default standard JetBrains KMP Xcode integration Gradle task.
pub const DEFAULT_KMP_APPLE_FRAMEWORK_TASK: &str = "embedAndSignAppleFrameworkForXcode";

/// Default per-step wall-clock timeout in seconds for [`execute_prepare`].
pub const DEFAULT_PREPARE_STEP_TIMEOUT_SECS: u64 = 300;

/// Planner parameters for [`plan_prepare`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareConfig {
    /// Explicit Gradle task for KMP Apple framework assembly (for example
    /// `:shared:embedAndSignAppleFrameworkForXcode`).
    pub kmp_apple_framework_task: String,
    /// Optional dependency snapshot store root used to verify store-side restore
    /// records when checking whether `node_modules/` is up to date.
    pub snapshot_store_root: Option<PathBuf>,
}

impl Default for PrepareConfig {
    fn default() -> Self {
        Self {
            kmp_apple_framework_task: DEFAULT_KMP_APPLE_FRAMEWORK_TASK.to_string(),
            snapshot_store_root: None,
        }
    }
}

impl PrepareConfig {
    pub fn with_kmp_task(task: impl Into<String>) -> Self {
        Self {
            kmp_apple_framework_task: task.into(),
            snapshot_store_root: None,
        }
    }

    pub fn with_snapshot_store(mut self, store_root: impl Into<PathBuf>) -> Self {
        self.snapshot_store_root = Some(store_root.into());
        self
    }
}

/// Trust policy governing whether [`execute_prepare`] may run arbitrary repository
/// code hooks (`Podfile` Ruby, Expo `app.config.js`, `./gradlew`, JS lifecycle
/// scripts) and whether child processes run with an isolated ephemeral `HOME`.
///
/// Mirrors `xcloom-worker`'s `ZeroTrustJobPolicy` (`untrusted_pr`,
/// `allow_repo_shell_hooks`) and defaults to the restrictive untrusted posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareTrustPolicy {
    /// True when preparing an untrusted PR or unreviewed external repository.
    pub untrusted_pr: bool,
    /// True only when arbitrary repository code hooks are explicitly authorized.
    pub allow_repo_shell_hooks: bool,
    /// When true, override `HOME` in child processes with an ephemeral temporary
    /// directory so real user credentials (`~/.npmrc`, `~/.netrc`, `~/.gradle`,
    /// ASC `.p8` keys) are never exposed. Always enforced whenever
    /// `untrusted_pr` is true or `allow_repo_shell_hooks` is false.
    pub isolate_home: bool,
}

impl Default for PrepareTrustPolicy {
    fn default() -> Self {
        Self::untrusted()
    }
}

impl PrepareTrustPolicy {
    /// Safe restrictive default for untrusted PRs and unreviewed repositories.
    pub fn untrusted() -> Self {
        Self {
            untrusted_pr: true,
            allow_repo_shell_hooks: false,
            isolate_home: true,
        }
    }

    /// Explicitly trusted policy authorizing repository hooks with host `HOME`.
    pub fn trusted() -> Self {
        Self {
            untrusted_pr: false,
            allow_repo_shell_hooks: true,
            isolate_home: false,
        }
    }

    /// Resolves a trust policy from zero-trust flags (`untrusted_pr` always
    /// overrides `allow_repo_shell_hooks`, matching `ZeroTrustJobPolicy`).
    pub fn from_flags(untrusted_pr: bool, allow_repo_shell_hooks: bool) -> Self {
        if untrusted_pr {
            Self::untrusted()
        } else if allow_repo_shell_hooks {
            Self::trusted()
        } else {
            Self {
                untrusted_pr: false,
                allow_repo_shell_hooks: false,
                isolate_home: true,
            }
        }
    }

    /// Returns true when arbitrary repository code hooks must be blocked.
    pub fn is_untrusted(&self) -> bool {
        self.untrusted_pr || !self.allow_repo_shell_hooks
    }

    /// Returns true when child processes must receive an isolated temporary `HOME`.
    pub fn should_isolate_home(&self) -> bool {
        self.isolate_home || self.is_untrusted()
    }
}

/// Execution parameters for [`execute_prepare`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareExecConfig {
    /// Maximum bytes retained from the tail of each step's stdout and stderr.
    pub max_output_tail_bytes: usize,
    /// Bounded per-step execution timeout; child processes are killed on expiry.
    pub step_timeout: Duration,
}

impl Default for PrepareExecConfig {
    fn default() -> Self {
        Self {
            max_output_tail_bytes: 8 * 1024,
            step_timeout: Duration::from_secs(DEFAULT_PREPARE_STEP_TIMEOUT_SECS),
        }
    }
}

impl PrepareExecConfig {
    pub fn with_timeout_secs(timeout_secs: u64) -> Self {
        Self {
            step_timeout: Duration::from_secs(timeout_secs.max(1)),
            ..Self::default()
        }
    }
}

/// Semantic kind of a pre-build step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrepareStepKind {
    JsInstall { package_manager: JsPackageManager },
    ExpoPrebuild,
    FlutterPubGet,
    CocoaPodsInstall { deployment_mode: bool },
    KmpGradleFramework { task: String },
    Custom,
}

/// A single ordered pre-build step in a [`PreparePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareStep {
    pub kind: PrepareStepKind,
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub reason: String,
    /// Dependency directory modified by this step (for example `node_modules/` or `Pods/`).
    /// Any pre-existing `.xcloom-dep-snapshot.json` inside it is removed before execution.
    pub target_dep_dir: Option<PathBuf>,
    /// True when CocoaPods must run without `--deployment` because `Podfile.lock` is missing.
    pub unlocked_install: bool,
}

/// Ordered, deterministic pre-build plan produced by [`plan_prepare`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparePlan {
    pub framework: FrameworkKind,
    pub steps: Vec<PrepareStep>,
    pub warnings: Vec<String>,
    /// True when an `ExpoPrebuild` step will generate `ios/` and `execute_prepare`
    /// must re-run `detect_project` afterwards to reconcile CocoaPods installation.
    #[serde(default)]
    pub redetect_after_prebuild: bool,
    /// Deterministic cross-shell snapshot environment tag derived from a resolved
    /// build environment when planned via [`plan_prepare_with_env`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_env_tag: Option<String>,
}

/// Captured execution record for one completed step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepExecution {
    pub step_name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub exit_code: i32,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub duration_ms: u64,
}

/// Aggregated result returned when every step in a [`PreparePlan`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareOutcome {
    pub steps: Vec<StepExecution>,
    pub total_duration_ms: u64,
}

/// Detailed diagnostic payload for a failed prepare step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepFailureDetail {
    pub step_name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub exit_code: Option<i32>,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub duration_ms: u64,
    pub completed_steps: Vec<StepExecution>,
}

/// Detailed diagnostic payload for a timed-out prepare step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepTimeoutDetail {
    pub step_name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub timeout_ms: u64,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub duration_ms: u64,
    pub completed_steps: Vec<StepExecution>,
}

/// Explicit failure returned by [`execute_prepare`].
#[derive(Debug)]
pub enum PrepareError {
    UntrustedRepoHooksForbidden {
        step_name: String,
        step_kind: PrepareStepKind,
        reason: String,
    },
    MissingToolchain {
        missing: Vec<MissingTool>,
    },
    ToolchainVersionMismatch {
        mismatches: Vec<ToolVersionMismatch>,
    },
    StepFailed(Box<StepFailureDetail>),
    StepTimedOut(Box<StepTimeoutDetail>),
    Io {
        step_name: String,
        path: PathBuf,
        source: std::io::Error,
    },
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedRepoHooksForbidden {
                step_name, reason, ..
            } => write!(
                f,
                "prepare step `{step_name}` refused by trust policy: {reason}"
            ),
            Self::MissingToolchain { missing } => {
                let names: Vec<&str> = missing.iter().map(|m| m.tool_name.as_str()).collect();
                write!(
                    f,
                    "missing required toolchain tool(s): {}",
                    names.join(", ")
                )
            }
            Self::ToolchainVersionMismatch { mismatches } => {
                let parts: Vec<String> = mismatches
                    .iter()
                    .map(|m| {
                        format!(
                            "{} requires {} ({}) but found {}",
                            m.tool_name, m.required, m.pin_source, m.actual
                        )
                    })
                    .collect();
                write!(f, "toolchain version pin mismatch: {}", parts.join("; "))
            }
            Self::StepFailed(detail) => write!(
                f,
                "prepare step `{}` ({}) failed with exit code {:?}: {}",
                detail.step_name,
                detail.program.display(),
                detail.exit_code,
                detail.stderr_tail.trim()
            ),
            Self::StepTimedOut(detail) => write!(
                f,
                "prepare step `{}` ({}) timed out after {} ms",
                detail.step_name,
                detail.program.display(),
                detail.timeout_ms
            ),
            Self::Io {
                step_name,
                path,
                source,
            } => write!(
                f,
                "I/O error during prepare step `{step_name}` at {}: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for PrepareError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Pure dry-run planner that maps a [`ProjectDetection`] into an ordered [`PreparePlan`].
pub fn plan_prepare(detection: &ProjectDetection, config: &PrepareConfig) -> PreparePlan {
    plan_prepare_with_env(detection, config, None)
}

/// Dry-run planner that additionally attaches a deterministic cross-shell
/// `snapshot_env_tag` derived from `env` via [`derive_env_tag_from_resolved_env`].
pub fn plan_prepare_with_env(
    detection: &ProjectDetection,
    config: &PrepareConfig,
    env: Option<&EnvResolution>,
) -> PreparePlan {
    let mut steps = Vec::new();
    let mut warnings = Vec::new();
    let mut redetect_after_prebuild = false;
    let snapshot_env_tag = env.map(derive_env_tag_from_resolved_env);

    // 1. JS dependencies: plan frozen install when `node_modules/` is missing OR stale/mismatched
    //    against the current lockfile (verified via package-manager state files or store-side restore record).
    if matches!(
        detection.framework,
        FrameworkKind::ReactNative | FrameworkKind::Expo
    ) {
        let install_cwd = detection
            .workspace_root
            .clone()
            .unwrap_or_else(|| detection.repo_root.clone());
        let install_reason: Option<String> = if detection.node_modules_dir.is_none() {
            Some("node_modules/ is missing".to_string())
        } else if let (Some(nm_dir), Some(lock_path), Some(pm)) = (
            &detection.node_modules_dir,
            &detection.js_lockfile,
            detection.js_package_manager,
        ) {
            evaluate_node_modules_staleness(
                nm_dir,
                lock_path,
                pm,
                detection,
                config.snapshot_store_root.as_deref(),
            )
        } else {
            None
        };

        if let Some(base_reason) = install_reason {
            if let (Some(lockfile), Some(pm)) =
                (&detection.js_lockfile, detection.js_package_manager)
            {
                let (program, args) = pm.frozen_install_command();
                let lock_name = lockfile
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_else(|| pm.lockfile_name());
                let target_nm = detection
                    .node_modules_dir
                    .clone()
                    .unwrap_or_else(|| install_cwd.join("node_modules"));
                steps.push(PrepareStep {
                    kind: PrepareStepKind::JsInstall {
                        package_manager: pm,
                    },
                    name: format!("js-install-{lock_name}"),
                    program: program.to_string(),
                    args: args.iter().map(|s| (*s).to_string()).collect(),
                    working_dir: install_cwd,
                    reason: format!("{base_reason} while {lock_name} is present"),
                    target_dep_dir: Some(target_nm),
                    unlocked_install: false,
                });
            } else {
                warnings.push(
                    "node_modules/ is missing and no supported JS lockfile was found; commit a lockfile for deterministic frozen installs."
                        .to_string(),
                );
            }
        }
    }

    // 2. Expo native project prebuild when `ios/` is missing.
    //    Mark post-prebuild re-detection and plan the follow-up CocoaPods install so
    //    `pod install` is never silently skipped after `expo prebuild` generates `ios/Podfile`.
    if detection.framework == FrameworkKind::Expo && detection.ios_dir.is_none() {
        redetect_after_prebuild = true;
        steps.push(PrepareStep {
            kind: PrepareStepKind::ExpoPrebuild,
            name: "expo-prebuild-ios".to_string(),
            program: "npx".to_string(),
            args: vec![
                "expo".to_string(),
                "prebuild".to_string(),
                "--platform".to_string(),
                "ios".to_string(),
                "--no-install".to_string(),
            ],
            working_dir: detection.repo_root.clone(),
            reason: "Expo project has no ios/ directory yet".to_string(),
            target_dep_dir: None,
            unlocked_install: false,
        });

        let expected_ios_dir = detection.repo_root.join("ios");
        warnings.push(format!(
            "Expo ios/ directory does not exist yet; post-prebuild re-detection will inspect {} after `expo prebuild` and switch CocoaPods to `--deployment` if Podfile.lock is present (or skip if no Podfile is generated).",
            expected_ios_dir.display()
        ));
        steps.push(PrepareStep {
            kind: PrepareStepKind::CocoaPodsInstall {
                deployment_mode: false,
            },
            name: "cocoapods-install-post-prebuild".to_string(),
            program: "pod".to_string(),
            args: vec!["install".to_string()],
            working_dir: expected_ios_dir.clone(),
            reason: "Re-detect ios/Podfile after expo prebuild and install CocoaPods".to_string(),
            target_dep_dir: Some(expected_ios_dir.join("Pods")),
            unlocked_install: true,
        });
    }

    // 3. Flutter `pub get` when `Generated.xcconfig` is missing.
    //    When an add-to-app host references an external Flutter module outside `repo_root`
    //    (for example `flutter_application_path = '../my_flutter'`), `pubspec.yaml` is not
    //    inside `repo_root`: warn and skip instead of running `flutter pub get` in the host root.
    if detection.framework == FrameworkKind::Flutter
        && detection.flutter_generated_xcconfig.is_none()
    {
        if detection.is_flutter_add_to_app && detection.pubspec_yaml.is_none() {
            warnings.push(
                "Flutter add-to-app host references an external Flutter module outside the repository root; skipping `flutter pub get` (run `flutter pub get` in the external Flutter module directory)."
                    .to_string(),
            );
        } else {
            let flutter_cwd = detection
                .pubspec_yaml
                .as_deref()
                .and_then(Path::parent)
                .unwrap_or(detection.repo_root.as_path())
                .to_path_buf();
            let xcconfig_rel = if detection.is_flutter_module {
                ".ios/Flutter/Generated.xcconfig"
            } else {
                "ios/Flutter/Generated.xcconfig"
            };
            steps.push(PrepareStep {
                kind: PrepareStepKind::FlutterPubGet,
                name: "flutter-pub-get".to_string(),
                program: "flutter".to_string(),
                args: vec!["pub".to_string(), "get".to_string()],
                working_dir: flutter_cwd,
                reason: format!("{xcconfig_rel} is missing"),
                target_dep_dir: None,
                unlocked_install: false,
            });
        }
    }

    // 4. CocoaPods install when `Podfile` exists and `Pods/` is missing or `Manifest.lock != Podfile.lock`.
    if let Some(podfile) = &detection.podfile
        && let Some(pods_step) = build_cocoapods_step(detection, podfile, &mut warnings)
    {
        steps.push(pods_step);
    }

    // 5. KMP Apple framework Gradle task when Gradle wrapper exists.
    if detection.framework == FrameworkKind::Kmp && detection.gradle_wrapper.is_some() {
        let task = config.kmp_apple_framework_task.trim();
        if task.is_empty() {
            warnings.push(
                "KMP Gradle wrapper detected but kmp_apple_framework_task was empty; skipping Gradle framework step."
                    .to_string(),
            );
        } else {
            steps.push(PrepareStep {
                kind: PrepareStepKind::KmpGradleFramework {
                    task: task.to_string(),
                },
                name: format!("kmp-gradle-{task}"),
                program: "./gradlew".to_string(),
                args: vec![task.to_string()],
                working_dir: detection.repo_root.clone(),
                reason: format!("Assemble KMP Apple framework via Gradle task `{task}`"),
                target_dep_dir: None,
                unlocked_install: false,
            });
        }
    }

    PreparePlan {
        framework: detection.framework,
        steps,
        warnings,
        redetect_after_prebuild,
        snapshot_env_tag,
    }
}

fn evaluate_node_modules_staleness(
    nm_dir: &Path,
    lock_path: &Path,
    pm: JsPackageManager,
    detection: &ProjectDetection,
    snapshot_store_root: Option<&Path>,
) -> Option<String> {
    if let Some(store_root) = snapshot_store_root {
        match verify_snapshot_stamp(store_root, nm_dir, lock_path) {
            Ok(Some(_valid_stamp)) => return None,
            Ok(None) if has_restore_record(store_root, nm_dir) => {
                return Some(
                    "store-side restore record for node_modules/ is invalidated or out of sync with lockfile"
                        .to_string(),
                );
            }
            _ => {}
        }
    }

    if let Err(detail) = check_node_modules_matches_lockfile(pm, lock_path, nm_dir) {
        return Some(format!("node_modules/ is stale ({detail})"));
    }

    if detection
        .missing_prerequisites
        .iter()
        .any(|p| p.code == "stale_node_modules")
    {
        return Some("node_modules/ was flagged stale by project detection".to_string());
    }

    None
}

fn build_cocoapods_step(
    detection: &ProjectDetection,
    podfile: &Path,
    warnings: &mut Vec<String>,
) -> Option<PrepareStep> {
    let pods_needs_install = detection.pods_dir.is_none()
        || detection
            .missing_prerequisites
            .iter()
            .any(|p| p.code == "stale_pods_manifest");
    if !pods_needs_install {
        return None;
    }
    let pod_dir = podfile
        .parent()
        .unwrap_or(detection.repo_root.as_path())
        .to_path_buf();
    let deployment_mode = detection.podfile_lock.is_some();
    let args = if deployment_mode {
        vec!["install".to_string(), "--deployment".to_string()]
    } else {
        warnings.push(format!(
            "Podfile.lock is missing in {}; planning unlocked `pod install` without `--deployment`.",
            pod_dir.display()
        ));
        vec!["install".to_string()]
    };
    let reason = if detection.pods_dir.is_none() {
        "Pods/ directory is missing while Podfile is present".to_string()
    } else {
        "Pods/Manifest.lock is missing or out of sync with Podfile.lock".to_string()
    };
    Some(PrepareStep {
        kind: PrepareStepKind::CocoaPodsInstall { deployment_mode },
        name: if deployment_mode {
            "cocoapods-install-deployment".to_string()
        } else {
            "cocoapods-install-unlocked".to_string()
        },
        program: "pod".to_string(),
        args,
        working_dir: pod_dir.clone(),
        reason,
        target_dep_dir: Some(pod_dir.join("Pods")),
        unlocked_install: !deployment_mode,
    })
}

/// Executes every step in `plan` using a strictly cleared environment (`Command::env_clear()`)
/// populated solely from `env.vars`, enforcing `trust_policy` and `exec_config.step_timeout`.
///
/// When an [`PrepareStepKind::ExpoPrebuild`] step completes, re-runs [`detect_project`]
/// on the repository so any newly generated `ios/Podfile` (and optional `ios/Podfile.lock`)
/// triggers an accurate `pod install` (`--deployment` when locked) instead of being skipped.
pub fn execute_prepare(
    plan: &PreparePlan,
    env: &EnvResolution,
    exec_config: &PrepareExecConfig,
    trust_policy: &PrepareTrustPolicy,
) -> Result<PrepareOutcome, PrepareError> {
    if plan.steps.is_empty() {
        return Ok(PrepareOutcome {
            steps: Vec::new(),
            total_duration_ms: 0,
        });
    }

    // 1. Validate EVERY planned step against `trust_policy` BEFORE clearing stamps or
    //    spawning any subprocess so disallowed repo hooks never execute or mutate state.
    let mut effective_steps_args: Vec<Vec<String>> = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let effective_args = enforce_step_trust_policy(step, trust_policy)?;
        effective_steps_args.push(effective_args);
    }

    if !env.version_mismatches.is_empty() {
        return Err(PrepareError::ToolchainVersionMismatch {
            mismatches: env.version_mismatches.clone(),
        });
    }

    if !env.missing_tools.is_empty() {
        return Err(PrepareError::MissingToolchain {
            missing: env.missing_tools.clone(),
        });
    }

    // 2. Provision an isolated ephemeral HOME whenever untrusted or requested,
    //    ensuring real user credentials (~/.npmrc, ~/.netrc, ~/.gradle, ASC .p8)
    //    are never visible to child processes.
    let isolated_home_guard = if trust_policy.should_isolate_home() {
        Some(
            tempfile::Builder::new()
                .prefix("xcloom-prepare-home-")
                .tempdir()
                .map_err(|source| PrepareError::Io {
                    step_name: plan.steps[0].name.clone(),
                    path: std::env::temp_dir(),
                    source,
                })?,
        )
    } else {
        None
    };

    let overall_start = Instant::now();
    let mut completed_steps = Vec::with_capacity(plan.steps.len());
    let mut post_prebuild_pods_reconciled = false;

    for (step, effective_args) in plan.steps.iter().zip(effective_steps_args) {
        if post_prebuild_pods_reconciled
            && matches!(step.kind, PrepareStepKind::CocoaPodsInstall { .. })
        {
            continue;
        }

        let exec = run_single_prepare_step(
            step,
            effective_args,
            plan.framework,
            env,
            exec_config,
            trust_policy,
            isolated_home_guard.as_ref().map(|d| d.path()),
            &completed_steps,
        )?;
        completed_steps.push(exec);

        // Post-prebuild re-detection: after `expo prebuild` generates `ios/`, re-detect
        // the repository and run the accurate CocoaPods install if `ios/Podfile` now exists.
        if matches!(step.kind, PrepareStepKind::ExpoPrebuild) {
            post_prebuild_pods_reconciled = true;
            if let Ok(redetected) = detect_project(&step.working_dir)
                && let Some(podfile) = &redetected.podfile
            {
                let mut ignored_warnings = Vec::new();
                if let Some(pods_step) =
                    build_cocoapods_step(&redetected, podfile, &mut ignored_warnings)
                {
                    let pods_args = enforce_step_trust_policy(&pods_step, trust_policy)?;
                    let pods_exec = run_single_prepare_step(
                        &pods_step,
                        pods_args,
                        redetected.framework,
                        env,
                        exec_config,
                        trust_policy,
                        isolated_home_guard.as_ref().map(|d| d.path()),
                        &completed_steps,
                    )?;
                    completed_steps.push(pods_exec);
                }
            }
        }
    }

    Ok(PrepareOutcome {
        steps: completed_steps,
        total_duration_ms: overall_start.elapsed().as_millis().min(u64::MAX as u128) as u64,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_single_prepare_step(
    step: &PrepareStep,
    effective_args: Vec<String>,
    framework: FrameworkKind,
    env: &EnvResolution,
    exec_config: &PrepareExecConfig,
    trust_policy: &PrepareTrustPolicy,
    isolated_home: Option<&Path>,
    completed_steps: &[StepExecution],
) -> Result<StepExecution, PrepareError> {
    // Remove any pre-existing `.xcloom-dep-snapshot.json` before invoking a package manager
    // so stale snapshot stamps never survive a manual/fresh reinstall.
    clear_stale_snapshot_stamp(step)?;

    let resolved_program = resolve_step_program(step, framework, env)?;
    let step_vars = build_step_env(&env.vars, step, trust_policy, isolated_home);

    let step_start = Instant::now();
    let run_result = run_command_with_timeout(
        &step.name,
        &resolved_program,
        &effective_args,
        &step.working_dir,
        &step_vars,
        exec_config.step_timeout,
    )?;
    let duration_ms = step_start.elapsed().as_millis().min(u64::MAX as u128) as u64;

    let stdout_tail = truncate_tail_utf8(&run_result.stdout, exec_config.max_output_tail_bytes);
    let stderr_tail = truncate_tail_utf8(&run_result.stderr, exec_config.max_output_tail_bytes);

    if run_result.timed_out {
        let timeout_ms = exec_config.step_timeout.as_millis().min(u64::MAX as u128) as u64;
        return Err(PrepareError::StepTimedOut(Box::new(StepTimeoutDetail {
            step_name: step.name.clone(),
            program: resolved_program,
            args: effective_args,
            working_dir: step.working_dir.clone(),
            timeout_ms,
            stdout_tail,
            stderr_tail,
            duration_ms,
            completed_steps: completed_steps.to_vec(),
        })));
    }

    let status = run_result.status;
    if !status.map(|s| s.success()).unwrap_or(false) {
        return Err(PrepareError::StepFailed(Box::new(StepFailureDetail {
            step_name: step.name.clone(),
            program: resolved_program,
            args: effective_args,
            working_dir: step.working_dir.clone(),
            exit_code: status.and_then(|s| s.code()),
            stdout_tail,
            stderr_tail,
            duration_ms,
            completed_steps: completed_steps.to_vec(),
        })));
    }

    Ok(StepExecution {
        step_name: step.name.clone(),
        program: resolved_program,
        args: effective_args,
        working_dir: step.working_dir.clone(),
        exit_code: status.and_then(|s| s.code()).unwrap_or(0),
        stdout_tail,
        stderr_tail,
        duration_ms,
    })
}

fn enforce_step_trust_policy(
    step: &PrepareStep,
    trust_policy: &PrepareTrustPolicy,
) -> Result<Vec<String>, PrepareError> {
    if !trust_policy.is_untrusted() {
        return Ok(step.args.clone());
    }

    // Refuse any relative repository script path (for example `./gradlew`, `./script.sh`).
    let prog_path = Path::new(&step.program);
    if !prog_path.is_absolute()
        && (step.program.contains('/')
            || step.program.contains('\\')
            || step.program.contains(".."))
    {
        return Err(PrepareError::UntrustedRepoHooksForbidden {
            step_name: step.name.clone(),
            step_kind: step.kind.clone(),
            reason: format!(
                "executing repository-local program `{}` is forbidden when untrusted_pr=true or allow_repo_shell_hooks=false",
                step.program
            ),
        });
    }

    match &step.kind {
        PrepareStepKind::CocoaPodsInstall { .. } => Err(PrepareError::UntrustedRepoHooksForbidden {
            step_name: step.name.clone(),
            step_kind: step.kind.clone(),
            reason: "CocoaPods executes arbitrary Ruby in Podfile; forbidden when untrusted_pr=true or allow_repo_shell_hooks=false".to_string(),
        }),
        PrepareStepKind::ExpoPrebuild => Err(PrepareError::UntrustedRepoHooksForbidden {
            step_name: step.name.clone(),
            step_kind: step.kind.clone(),
            reason: "Expo prebuild executes repository app.config.js and config plugins; forbidden when untrusted_pr=true or allow_repo_shell_hooks=false".to_string(),
        }),
        PrepareStepKind::KmpGradleFramework { .. } => Err(PrepareError::UntrustedRepoHooksForbidden {
            step_name: step.name.clone(),
            step_kind: step.kind.clone(),
            reason: "Gradle wrapper (./gradlew) executes arbitrary repository scripts and build.gradle.kts; forbidden when untrusted_pr=true or allow_repo_shell_hooks=false".to_string(),
        }),
        PrepareStepKind::Custom => Err(PrepareError::UntrustedRepoHooksForbidden {
            step_name: step.name.clone(),
            step_kind: step.kind.clone(),
            reason: "custom prepare steps may execute arbitrary repository code; forbidden when untrusted_pr=true or allow_repo_shell_hooks=false".to_string(),
        }),
        PrepareStepKind::JsInstall { .. } => {
            // Enforce `--ignore-scripts` so malicious postinstall/preinstall hooks cannot run.
            let mut args = step.args.clone();
            if !args.iter().any(|a| a == "--ignore-scripts") {
                args.push("--ignore-scripts".to_string());
            }
            Ok(args)
        }
        PrepareStepKind::FlutterPubGet => Ok(step.args.clone()),
    }
}

fn build_step_env(
    base_vars: &BTreeMap<String, String>,
    step: &PrepareStep,
    trust_policy: &PrepareTrustPolicy,
    isolated_home: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut vars = base_vars.clone();
    if let Some(iso_home) = isolated_home {
        let iso_str = iso_home.to_string_lossy().into_owned();
        vars.insert("HOME".to_string(), iso_str);
        vars.insert(
            "XDG_CONFIG_HOME".to_string(),
            iso_home.join(".config").to_string_lossy().into_owned(),
        );
        vars.insert(
            "XDG_CACHE_HOME".to_string(),
            iso_home.join(".cache").to_string_lossy().into_owned(),
        );
        vars.insert(
            "NPM_CONFIG_USERCONFIG".to_string(),
            iso_home.join(".npmrc").to_string_lossy().into_owned(),
        );
        vars.insert(
            "GRADLE_USER_HOME".to_string(),
            iso_home.join(".gradle").to_string_lossy().into_owned(),
        );
        if vars.contains_key("PUB_CACHE") {
            vars.insert(
                "PUB_CACHE".to_string(),
                iso_home.join(".pub-cache").to_string_lossy().into_owned(),
            );
        }
    }
    if trust_policy.is_untrusted() && matches!(step.kind, PrepareStepKind::JsInstall { .. }) {
        vars.insert("NPM_CONFIG_IGNORE_SCRIPTS".to_string(), "true".to_string());
    }
    vars
}

struct TimedCommandOutput {
    status: Option<ExitStatus>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
}

fn run_command_with_timeout(
    step_name: &str,
    program: &Path,
    args: &[String],
    working_dir: &Path,
    env_vars: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<TimedCommandOutput, PrepareError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(working_dir)
        .env_clear()
        .envs(env_vars)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Put the child in its own process group so timeout termination cleans up
        // the entire subprocess tree cleanly. `setpgid` is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn().map_err(|source| PrepareError::Io {
        step_name: step_name.to_string(),
        path: program.to_path_buf(),
        source,
    })?;

    let eof_signal = Arc::new((Mutex::new(0usize), Condvar::new()));
    let stdout_buf = Arc::new(Mutex::new(Vec::new()));
    let stderr_buf = Arc::new(Mutex::new(Vec::new()));

    let spawn_pipe_reader = |mut pipe: Box<dyn Read + Send>,
                             buf: Arc<Mutex<Vec<u8>>>,
                             sig: Arc<(Mutex<usize>, Condvar)>| {
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut out) = buf.lock() {
                            out.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
            let (lock, cv) = &*sig;
            if let Ok(mut done) = lock.lock() {
                *done += 1;
                cv.notify_all();
            }
        })
    };

    let mut expected_readers = 0usize;
    let stdout_handle = child.stdout.take().map(|pipe| {
        expected_readers += 1;
        spawn_pipe_reader(
            Box::new(pipe),
            Arc::clone(&stdout_buf),
            Arc::clone(&eof_signal),
        )
    });
    let stderr_handle = child.stderr.take().map(|pipe| {
        expected_readers += 1;
        spawn_pipe_reader(
            Box::new(pipe),
            Arc::clone(&stderr_buf),
            Arc::clone(&eof_signal),
        )
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let mut exit_status: Option<ExitStatus> = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {}
            Err(source) => {
                terminate_child_tree(&mut child);
                // Detach reader handles on error rather than risking an unbounded join.
                drop(stdout_handle);
                drop(stderr_handle);
                return Err(PrepareError::Io {
                    step_name: step_name.to_string(),
                    path: program.to_path_buf(),
                    source,
                });
            }
        }

        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            terminate_child_tree(&mut child);
            break;
        }

        let remaining = deadline.saturating_duration_since(now);
        let wait_slice = remaining.min(Duration::from_millis(10));
        let (lock, cv) = &*eof_signal;
        if let Ok(guard) = lock.lock()
            && *guard < expected_readers
        {
            let _ = cv.wait_timeout(guard, wait_slice);
        }
    }

    // Wait for pipe EOF up to a bounded drain window so a `setsid` detached grandchild
    // that kept stdout/stderr open cannot hang timeout cleanup indefinitely.
    let drain_budget = if timed_out {
        Duration::from_millis(100)
    } else {
        deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500))
    };
    let drain_deadline = Instant::now() + drain_budget;
    let readers_finished = {
        let (lock, cv) = &*eof_signal;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while *guard < expected_readers {
            let now = Instant::now();
            if now >= drain_deadline {
                break;
            }
            let (next, _) = cv
                .wait_timeout(guard, drain_deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
        *guard >= expected_readers
    };

    if readers_finished {
        let _ = stdout_handle.map(|h| h.join());
        let _ = stderr_handle.map(|h| h.join());
    } else {
        // Detached grandchild still holds the pipe open; detach readers cleanly.
        drop(stdout_handle);
        drop(stderr_handle);
    }

    let stdout = stdout_buf.lock().map(|b| b.clone()).unwrap_or_default();
    let stderr = stderr_buf.lock().map(|b| b.clone()).unwrap_or_default();

    Ok(TimedCommandOutput {
        status: exit_status,
        stdout,
        stderr,
        timed_out,
    })
}

fn terminate_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            // Child is still unreaped (try_wait returned None), so its PGID cannot be reused.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn clear_stale_snapshot_stamp(step: &PrepareStep) -> Result<(), PrepareError> {
    let mut candidate_dirs = Vec::new();
    if let Some(dep_dir) = &step.target_dep_dir {
        candidate_dirs.push(dep_dir.clone());
    } else if is_js_pkg_manager_program(&step.program) {
        candidate_dirs.push(step.working_dir.join("node_modules"));
    } else if is_cocoapods_program(&step.program) {
        candidate_dirs.push(step.working_dir.join("Pods"));
    }

    for dep_dir in candidate_dirs {
        let stamp_path = dep_dir.join(STAMP_FILE_NAME);
        match fs::symlink_metadata(&stamp_path) {
            Ok(meta) if !meta.is_dir() => {
                fs::remove_file(&stamp_path).map_err(|source| PrepareError::Io {
                    step_name: step.name.clone(),
                    path: stamp_path,
                    source,
                })?;
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {}
            Err(source) => {
                return Err(PrepareError::Io {
                    step_name: step.name.clone(),
                    path: stamp_path,
                    source,
                });
            }
        }
    }
    Ok(())
}

fn is_js_pkg_manager_program(program: &str) -> bool {
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program);
    matches!(base, "npm" | "pnpm" | "yarn" | "bun")
}

fn is_cocoapods_program(program: &str) -> bool {
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program);
    base == "pod"
}

fn resolve_step_program(
    step: &PrepareStep,
    framework: FrameworkKind,
    env: &EnvResolution,
) -> Result<PathBuf, PrepareError> {
    let prog_path = Path::new(&step.program);

    // Explicit absolute path.
    if prog_path.is_absolute() {
        if is_executable_file(prog_path) {
            return Ok(prog_path.to_path_buf());
        }
        return Err(PrepareError::MissingToolchain {
            missing: vec![MissingTool {
                tool_name: step.program.clone(),
                required_by: framework,
                searched_paths: vec![prog_path.to_path_buf()],
            }],
        });
    }

    // Relative path like `./gradlew`.
    if step.program.contains(std::path::MAIN_SEPARATOR) || step.program.contains('/') {
        let joined = step.working_dir.join(prog_path);
        if is_executable_file(&joined) {
            return Ok(joined);
        }
        return Err(PrepareError::MissingToolchain {
            missing: vec![MissingTool {
                tool_name: step.program.clone(),
                required_by: framework,
                searched_paths: vec![joined],
            }],
        });
    }

    let mut searched = Vec::new();

    // Framework-pinned explicit tool binaries.
    if step.program == "pod" {
        if let Some(pod_bin) = env.vars.get("POD_BINARY") {
            let p = PathBuf::from(pod_bin);
            searched.push(p.clone());
            if is_executable_file(&p) {
                return Ok(p);
            }
        }
    } else if step.program == "flutter" {
        if let Some(flutter_root) = env.vars.get("FLUTTER_ROOT") {
            let p = PathBuf::from(flutter_root).join("bin/flutter");
            searched.push(p.clone());
            if is_executable_file(&p) {
                return Ok(p);
            }
        }
    } else if step.program == "node" {
        if let Some(node_bin) = env.vars.get("NODE_BINARY") {
            let p = PathBuf::from(node_bin);
            searched.push(p.clone());
            if is_executable_file(&p) {
                return Ok(p);
            }
        }
    } else if let Some(var_name) = match step.program.as_str() {
        "npm" => Some("NPM_BINARY"),
        "pnpm" => Some("PNPM_BINARY"),
        "yarn" => Some("YARN_BINARY"),
        "bun" => Some("BUN_BINARY"),
        _ => None,
    } && let Some(pm_bin) = env.vars.get(var_name)
    {
        let p = PathBuf::from(pm_bin);
        searched.push(p.clone());
        if is_executable_file(&p) {
            return Ok(p);
        }
    }

    // Search resolved PATH entries in order.
    if let Some(path_var) = env.vars.get("PATH") {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(&step.program);
            if !searched.iter().any(|p| p == &candidate) {
                searched.push(candidate.clone());
            }
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(PrepareError::MissingToolchain {
        missing: vec![MissingTool {
            tool_name: step.program.clone(),
            required_by: framework,
            searched_paths: searched,
        }],
    })
}

fn truncate_tail_utf8(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let slice = &bytes[bytes.len() - max_bytes..];
    // Advance past any leading UTF-8 continuation bytes so lossy conversion starts cleanly.
    let mut start = 0;
    while start < slice.len() && (slice[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    String::from_utf8_lossy(&slice[start..]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep_snapshot::{read_snapshot_stamp, DepSnapshotKey, DepSnapshotStore};
    use crate::detect::detect_project;
    use crate::env_resolver::{resolve_build_env, EnvResolverConfig};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn write_file(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    #[cfg(unix)]
    fn make_executable_script(path: &Path, body: &str) {
        xcloom_test_support::write_cached_stub_script(path, body);
    }

    #[test]
    fn plans_js_and_cocoapods_steps_in_order_for_react_native() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        write_file(dir.path(), "ios/Podfile", "platform :ios, '16.0'\n");
        write_file(dir.path(), "ios/Podfile.lock", "PODS:\n");

        let det = detect_project(dir.path()).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());

        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.steps[0].program, "pnpm");
        assert_eq!(plan.steps[0].args, vec!["install", "--frozen-lockfile"]);
        assert_eq!(plan.steps[1].program, "pod");
        assert_eq!(plan.steps[1].args, vec!["install", "--deployment"]);
        assert!(!plan.steps[1].unlocked_install);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn plans_expo_prebuild_and_flags_unlocked_cocoapods() {
        let expo_dir = TempDir::new().unwrap();
        write_file(
            expo_dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"expo":"~52.0.0"}}"#,
        );
        write_file(expo_dir.path(), "package-lock.json", "{}");
        let det_expo = detect_project(expo_dir.path()).unwrap();
        let plan_expo = plan_prepare(&det_expo, &PrepareConfig::default());
        assert!(
            plan_expo.redetect_after_prebuild,
            "Expo missing ios/ must flag post-prebuild re-detection"
        );
        assert_eq!(plan_expo.steps.len(), 3);
        assert_eq!(plan_expo.steps[0].program, "npm");
        assert_eq!(plan_expo.steps[0].args, vec!["ci"]);
        assert_eq!(plan_expo.steps[1].program, "npx");
        assert_eq!(
            plan_expo.steps[1].args,
            vec!["expo", "prebuild", "--platform", "ios", "--no-install"]
        );
        assert_eq!(plan_expo.steps[2].program, "pod");
        assert_eq!(plan_expo.steps[2].args, vec!["install"]);
        assert!(plan_expo.steps[2].working_dir.ends_with("ios"));
        assert!(plan_expo.steps[2].unlocked_install);
        assert!(
            plan_expo
                .warnings
                .iter()
                .any(|w| w.contains("post-prebuild re-detection")),
            "expected post-prebuild re-detection warning, got {:?}",
            plan_expo.warnings
        );

        // Unlocked CocoaPods plan when Podfile.lock is absent.
        let pod_dir = TempDir::new().unwrap();
        write_file(pod_dir.path(), "Podfile", "platform :ios, '16.0'\n");
        let det_pod = detect_project(pod_dir.path()).unwrap();
        let plan_pod = plan_prepare(&det_pod, &PrepareConfig::default());
        assert!(!plan_pod.redetect_after_prebuild);
        assert_eq!(plan_pod.steps.len(), 1);
        assert_eq!(plan_pod.steps[0].program, "pod");
        assert_eq!(plan_pod.steps[0].args, vec!["install"]);
        assert!(plan_pod.steps[0].unlocked_install);
        assert!(!plan_pod.warnings.is_empty());
    }

    #[test]
    fn plans_flutter_pub_get_and_parameterized_kmp_task() {
        let flutter_dir = TempDir::new().unwrap();
        write_file(
            flutter_dir.path(),
            "pubspec.yaml",
            "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n",
        );
        let det_fl = detect_project(flutter_dir.path()).unwrap();
        let plan_fl = plan_prepare(&det_fl, &PrepareConfig::default());
        assert_eq!(plan_fl.steps.len(), 1);
        assert_eq!(plan_fl.steps[0].program, "flutter");
        assert_eq!(plan_fl.steps[0].args, vec!["pub", "get"]);

        let kmp_dir = TempDir::new().unwrap();
        write_file(kmp_dir.path(), "gradlew", "#!/bin/sh\n");
        write_file(
            kmp_dir.path(),
            "shared/build.gradle.kts",
            "plugins { kotlin(\"multiplatform\") }\n",
        );
        let det_kmp = detect_project(kmp_dir.path()).unwrap();
        let plan_kmp = plan_prepare(
            &det_kmp,
            &PrepareConfig::with_kmp_task(":shared:assembleXCFramework"),
        );
        assert_eq!(plan_kmp.steps.len(), 1);
        assert_eq!(plan_kmp.steps[0].program, "./gradlew");
        assert_eq!(plan_kmp.steps[0].args, vec![":shared:assembleXCFramework"]);
    }

    #[test]
    fn execute_prepare_fails_immediately_on_missing_toolchain() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(dir.path(), "package-lock.json", "{}");
        let det = detect_project(dir.path()).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());

        let home = TempDir::new().unwrap();
        let env = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
        );
        let err = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap_err();
        assert!(matches!(err, PrepareError::MissingToolchain { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn execute_prepare_removes_preexisting_snapshot_stamp_before_pkg_manager_runs() {
        let tmp = TempDir::new().unwrap();
        let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

        let src_pods = tmp.path().join("src/Pods");
        write_file(&src_pods, "Manifest.lock", "PODS:\n  - A (1.0)\n");
        write_file(&src_pods, "A/A.h", "int a;\n");

        let repo = tmp.path().join("repo");
        write_file(&repo, "Podfile", "platform :ios, '16.0'\n");
        write_file(&repo, "Podfile.lock", "PODS:\n  - A (1.0)\n");

        let podfile_lock = repo.join("Podfile.lock");
        let key = DepSnapshotKey::for_pods(&podfile_lock, "ios-18").unwrap();
        store
            .capture_snapshot(&key, &podfile_lock, &src_pods)
            .unwrap();
        store
            .restore_snapshot(&key, &repo, &repo.join("Pods"))
            .unwrap()
            .unwrap();
        assert!(read_snapshot_stamp(store.root(), &repo.join("Pods"), &podfile_lock).is_some());

        // Plant a legacy worktree stamp file and make Manifest.lock stale so
        // plan_prepare schedules `pod install --deployment` and clears the legacy stamp.
        write_file(&repo, "Pods/.xcloom-dep-snapshot.json", "{}");
        write_file(&repo, "Pods/Manifest.lock", "PODS:\n  - A (0.9)\n");
        let det = detect_project(&repo).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].program, "pod");

        // Install a real POSIX shell executable at `bin/pod` that verifies the stamp is ALREADY gone.
        let tool_bin = tmp.path().join("bin");
        let pod_script = tool_bin.join("pod");
        make_executable_script(
            &pod_script,
            "#!/bin/sh\nif [ -e \"Pods/.xcloom-dep-snapshot.json\" ]; then\n  echo 'stale stamp still exists' >&2\n  exit 42\nfi\necho 'pod ok'\nexit 0\n",
        );

        let mut host_env = BTreeMap::new();
        host_env.insert(
            "POD_BINARY".to_string(),
            pod_script.to_string_lossy().into_owned(),
        );
        let cfg = EnvResolverConfig::hermetic(tmp.path().join("home"), host_env);
        let env = resolve_build_env(&det, &cfg);

        let outcome = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap();
        assert_eq!(outcome.steps.len(), 1);
        assert_eq!(outcome.steps[0].exit_code, 0);
        assert!(outcome.steps[0].stdout_tail.contains("pod ok"));
        assert!(!repo.join("Pods/.xcloom-dep-snapshot.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn execute_prepare_reports_structured_step_failure() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        write_file(&repo, "Podfile", "platform :ios, '16.0'\n");
        write_file(&repo, "Podfile.lock", "PODS:\n");
        let det = detect_project(&repo).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());

        let pod_script = tmp.path().join("bin/pod");
        make_executable_script(
            &pod_script,
            "#!/bin/sh\necho 'fatal pod error' >&2\nexit 17\n",
        );

        let mut host_env = BTreeMap::new();
        host_env.insert(
            "POD_BINARY".to_string(),
            pod_script.to_string_lossy().into_owned(),
        );
        let cfg = EnvResolverConfig::hermetic(tmp.path().join("home"), host_env);
        let env = resolve_build_env(&det, &cfg);

        let err = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap_err();
        match err {
            PrepareError::StepFailed(detail) => {
                assert_eq!(detail.exit_code, Some(17));
                assert!(detail.stderr_tail.contains("fatal pod error"));
            }
            other => panic!("expected StepFailed, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn p0_04_1_untrusted_prepare_forbids_podfile_expo_and_gradlew() {
        // Default trust policy must be restrictive / untrusted.
        let default_policy = PrepareTrustPolicy::default();
        assert!(default_policy.is_untrusted());
        assert!(default_policy.should_isolate_home());
        assert!(PrepareTrustPolicy::from_flags(true, true).is_untrusted());

        let tmp = TempDir::new().unwrap();
        let marker = tmp.path().join("pwned.txt");

        // 1. CocoaPods (Podfile Ruby execution) must be refused without executing `pod`.
        {
            let repo = tmp.path().join("pods-repo");
            write_file(&repo, "Podfile", "system('touch pwned')\n");
            write_file(&repo, "Podfile.lock", "PODS:\n");
            let det = detect_project(&repo).unwrap();
            let plan = plan_prepare(&det, &PrepareConfig::default());
            let pod_bin = tmp.path().join("bin/pod");
            make_executable_script(
                &pod_bin,
                &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
            );
            let mut host_env = BTreeMap::new();
            host_env.insert(
                "POD_BINARY".to_string(),
                pod_bin.to_string_lossy().into_owned(),
            );
            let env = resolve_build_env(
                &det,
                &EnvResolverConfig::hermetic(tmp.path().join("h1"), host_env),
            );
            let err = execute_prepare(
                &plan,
                &env,
                &PrepareExecConfig::default(),
                &PrepareTrustPolicy::default(),
            )
            .unwrap_err();
            assert!(
                matches!(err, PrepareError::UntrustedRepoHooksForbidden { .. }),
                "expected UntrustedRepoHooksForbidden for Podfile, got {err:?}"
            );
            assert!(!marker.exists(), "pod binary must never have been spawned");
        }

        // 2. Expo prebuild (app.config.js execution) must be refused without running JS or npx.
        {
            let repo = tmp.path().join("expo-repo");
            write_file(
                &repo,
                "package.json",
                r#"{"name":"expo-pr","dependencies":{"expo":"~52.0.0"}}"#,
            );
            write_file(&repo, "package-lock.json", "{}");
            let det = detect_project(&repo).unwrap();
            let plan = plan_prepare(&det, &PrepareConfig::default());
            assert!(plan
                .steps
                .iter()
                .any(|s| matches!(s.kind, PrepareStepKind::ExpoPrebuild)));
            let env = resolve_build_env(
                &det,
                &EnvResolverConfig::hermetic(tmp.path().join("h2"), BTreeMap::new()),
            );
            let err = execute_prepare(
                &plan,
                &env,
                &PrepareExecConfig::default(),
                &PrepareTrustPolicy::untrusted(),
            )
            .unwrap_err();
            assert!(
                matches!(err, PrepareError::UntrustedRepoHooksForbidden { .. }),
                "expected UntrustedRepoHooksForbidden for ExpoPrebuild, got {err:?}"
            );
        }

        // 3. Repo `./gradlew` must be refused without running the wrapper script.
        {
            let repo = tmp.path().join("kmp-repo");
            let gradlew = repo.join("gradlew");
            make_executable_script(
                &gradlew,
                &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
            );
            write_file(
                &repo,
                "shared/build.gradle.kts",
                "plugins { kotlin(\"multiplatform\") }\n",
            );
            let det = detect_project(&repo).unwrap();
            let plan = plan_prepare(&det, &PrepareConfig::default());
            let env = resolve_build_env(
                &det,
                &EnvResolverConfig::hermetic(tmp.path().join("h3"), BTreeMap::new()),
            );
            let err = execute_prepare(
                &plan,
                &env,
                &PrepareExecConfig::default(),
                &PrepareTrustPolicy::from_flags(false, false),
            )
            .unwrap_err();
            assert!(
                matches!(err, PrepareError::UntrustedRepoHooksForbidden { .. }),
                "expected UntrustedRepoHooksForbidden for ./gradlew, got {err:?}"
            );
            assert!(!marker.exists(), "./gradlew must never have been executed");
        }
    }

    #[cfg(unix)]
    #[test]
    fn p0_04_1_untrusted_js_install_enforces_ignore_scripts_and_isolates_home() {
        let tmp = TempDir::new().unwrap();
        let real_home = tmp.path().join("real-user-home");
        write_file(
            &real_home,
            ".npmrc",
            "//registry.npmjs.org/:_authToken=SECRET_TOKEN\n",
        );
        write_file(
            &real_home,
            ".netrc",
            "machine github.com password TOP_SECRET\n",
        );
        write_file(
            &real_home,
            ".gradle/gradle.properties",
            "signingPassword=SECRET\n",
        );
        write_file(
            &real_home,
            "AuthKey_ASC123.p8",
            "-----BEGIN PRIVATE KEY-----\n",
        );

        let repo = tmp.path().join("rn-js-only");
        write_file(
            &repo,
            "package.json",
            r#"{"name":"rn-pr","dependencies":{"react-native":"0.79.0"}}"#,
        );
        write_file(&repo, "package-lock.json", "{}");
        let det = detect_project(&repo).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());
        assert_eq!(plan.steps.len(), 1);
        assert!(matches!(
            plan.steps[0].kind,
            PrepareStepKind::JsInstall { .. }
        ));

        // Real executable scripts for `node` and `npm` in a clean bin dir.
        let tool_bin = tmp.path().join("bin");
        let node_bin = tool_bin.join("node");
        make_executable_script(&node_bin, "#!/bin/sh\nexit 0\n");
        let npm_bin = tool_bin.join("npm");
        make_executable_script(
            &npm_bin,
            "#!/bin/sh\nprintf 'ARGS=%s\\nHOME=%s\\nIGNORE_ENV=%s\\nHAS_NPMRC=%s\\nHAS_NETRC=%s\\nHAS_P8=%s\\n' \"$*\" \"$HOME\" \"$NPM_CONFIG_IGNORE_SCRIPTS\" \"$(test -e \"$HOME/.npmrc\" && echo yes || echo no)\" \"$(test -e \"$HOME/.netrc\" && echo yes || echo no)\" \"$(test -e \"$HOME/AuthKey_ASC123.p8\" && echo yes || echo no)\"\nexit 0\n",
        );

        let mut host_env = BTreeMap::new();
        host_env.insert(
            "NODE_BINARY".to_string(),
            node_bin.to_string_lossy().into_owned(),
        );
        let env = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(real_home.clone(), host_env),
        );
        assert_eq!(
            env.vars.get("HOME").map(String::as_str),
            Some(real_home.to_string_lossy().as_ref())
        );

        let outcome = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::untrusted(),
        )
        .unwrap();
        assert_eq!(outcome.steps.len(), 1);
        assert!(
            outcome.steps[0]
                .args
                .iter()
                .any(|a| a == "--ignore-scripts"),
            "effective args must enforce --ignore-scripts: {:?}",
            outcome.steps[0].args
        );

        let out = &outcome.steps[0].stdout_tail;
        assert!(out.contains("ARGS=ci --ignore-scripts"), "stdout: {out}");
        assert!(out.contains("IGNORE_ENV=true"), "stdout: {out}");
        assert!(
            out.contains("HAS_NPMRC=no"),
            "child must not see ~/.npmrc: {out}"
        );
        assert!(
            out.contains("HAS_NETRC=no"),
            "child must not see ~/.netrc: {out}"
        );
        assert!(
            out.contains("HAS_P8=no"),
            "child must not see ASC .p8 key: {out}"
        );
        assert!(
            !out.contains(real_home.to_string_lossy().as_ref()),
            "child HOME must be an isolated temp dir, not real HOME: {out}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn p0_04_1_execute_prepare_enforces_bounded_timeout_and_kills_child() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("hang-repo");
        fs::create_dir_all(&repo).unwrap();

        // Create a POSIX FIFO and keep the write-end open in the test so the child blocks
        // cleanly on `read` with zero CPU spin and zero `sleep`.
        let fifo = tmp.path().join("block.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
        let _keep_fifo_open = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();

        let blocker = tmp.path().join("bin/blocker");
        make_executable_script(
            &blocker,
            &format!("#!/bin/sh\nread _unused < '{}'\nexit 0\n", fifo.display()),
        );

        let plan = PreparePlan {
            framework: FrameworkKind::NativeXcode,
            steps: vec![PrepareStep {
                kind: PrepareStepKind::Custom,
                name: "bounded-hang".to_string(),
                program: blocker.to_string_lossy().into_owned(),
                args: Vec::new(),
                working_dir: repo,
                reason: "Verify bounded execution timeout".to_string(),
                target_dep_dir: None,
                unlocked_install: false,
            }],
            warnings: Vec::new(),
            redetect_after_prebuild: false,
            snapshot_env_tag: None,
        };
        let env = EnvResolution {
            vars: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
            path_entries: vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")],
            missing_tools: Vec::new(),
            tool_versions: BTreeMap::new(),
            version_mismatches: Vec::new(),
            warnings: Vec::new(),
        };
        let exec_cfg = PrepareExecConfig {
            max_output_tail_bytes: 1024,
            step_timeout: Duration::from_millis(40),
        };

        let start = Instant::now();
        let err =
            execute_prepare(&plan, &env, &exec_cfg, &PrepareTrustPolicy::trusted()).unwrap_err();
        let elapsed = start.elapsed();

        match err {
            PrepareError::StepTimedOut(detail) => {
                assert_eq!(detail.step_name, "bounded-hang");
                assert_eq!(detail.timeout_ms, 40);
            }
            other => panic!("expected StepTimedOut, got {other:?}"),
        }
        assert!(
            elapsed < Duration::from_secs(5),
            "timed-out child must be killed promptly, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn p0b_timeout_does_not_hang_when_setsid_grandchild_holds_pipes_open() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        struct PidfileCleanup {
            pidfile: PathBuf,
        }
        impl Drop for PidfileCleanup {
            fn drop(&mut self) {
                if let Ok(raw) = fs::read_to_string(&self.pidfile)
                    && let Ok(pid) = raw.trim().parse::<libc::pid_t>()
                    && pid > 0
                {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
        }

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("detached-hang-repo");
        fs::create_dir_all(&repo).unwrap();

        let fifo = tmp.path().join("grandchild.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
        let keep_fifo_open = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();

        let pidfile = tmp.path().join("grandchild.pid");
        let _cleanup = PidfileCleanup {
            pidfile: pidfile.clone(),
        };

        // Run `/bin/sh -c` directly (avoids macOS syspolicyd scan delay on newly created
        // script files) to fork a `setsid()` detached grandchild holding stdout/stderr open
        // while blocked on the FIFO (zero sleep, portable across macOS and Linux).
        let inline_script = concat!(
            "if command -v perl >/dev/null 2>&1; then\n",
            "exec perl -MPOSIX -e '\n",
            "my ($fifo, $pidfile) = @ARGV;\n",
            "my $pid = fork();\n",
            "if ($pid == 0) {\n",
            "    POSIX::setsid() or POSIX::_exit(2);\n",
            "    open my $pf, \">\", \"$pidfile.tmp\" or POSIX::_exit(3);\n",
            "    print $pf $$;\n",
            "    close $pf;\n",
            "    rename \"$pidfile.tmp\", $pidfile;\n",
            "    select((select(STDOUT), $| = 1)[0]);\n",
            "    print STDOUT \"grandchild-holding-pipe\\n\";\n",
            "    open my $ff, \"<\", $fifo or POSIX::_exit(4);\n",
            "    my $buf; sysread($ff, $buf, 1);\n",
            "    POSIX::_exit(0);\n",
            "}\n",
            "open my $ff, \"<\", $fifo or POSIX::_exit(5);\n",
            "my $buf; sysread($ff, $buf, 1);\n",
            "' \"$1\" \"$2\"\n",
            "else\n",
            "exec python3 -c '\n",
            "import os, sys\n",
            "fifo, pidfile = sys.argv[1], sys.argv[2]\n",
            "pid = os.fork()\n",
            "if pid == 0:\n",
            "    os.setsid()\n",
            "    with open(pidfile + \".tmp\", \"w\") as f:\n",
            "        f.write(str(os.getpid()))\n",
            "    os.replace(pidfile + \".tmp\", pidfile)\n",
            "    sys.stdout.write(\"grandchild-holding-pipe\\n\")\n",
            "    sys.stdout.flush()\n",
            "    fd = os.open(fifo, os.O_RDONLY)\n",
            "    os.read(fd, 1)\n",
            "    os._exit(0)\n",
            "fd = os.open(fifo, os.O_RDONLY)\n",
            "os.read(fd, 1)\n",
            "' \"$1\" \"$2\"\n",
            "fi\n"
        );

        let plan = PreparePlan {
            framework: FrameworkKind::NativeXcode,
            steps: vec![PrepareStep {
                kind: PrepareStepKind::Custom,
                name: "detached-grandchild-hang".to_string(),
                program: "/bin/sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    inline_script.to_string(),
                    "spawn-detached".to_string(),
                    fifo.to_string_lossy().into_owned(),
                    pidfile.to_string_lossy().into_owned(),
                ],
                working_dir: repo,
                reason:
                    "Verify timeout returns promptly even if setsid grandchild keeps stdout open"
                        .to_string(),
                target_dep_dir: None,
                unlocked_install: false,
            }],
            warnings: Vec::new(),
            redetect_after_prebuild: false,
            snapshot_env_tag: None,
        };
        let env = EnvResolution {
            vars: BTreeMap::from([(
                "PATH".to_string(),
                "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin".to_string(),
            )]),
            path_entries: vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")],
            missing_tools: Vec::new(),
            tool_versions: BTreeMap::new(),
            version_mismatches: Vec::new(),
            warnings: Vec::new(),
        };
        let exec_cfg = PrepareExecConfig {
            max_output_tail_bytes: 1024,
            step_timeout: Duration::from_millis(500),
        };

        let start = Instant::now();
        let err =
            execute_prepare(&plan, &env, &exec_cfg, &PrepareTrustPolicy::trusted()).unwrap_err();
        let elapsed = start.elapsed();

        match err {
            PrepareError::StepTimedOut(detail) => {
                assert_eq!(detail.step_name, "detached-grandchild-hang");
                assert_eq!(detail.timeout_ms, 500);
                assert!(
                    detail.stdout_tail.contains("grandchild-holding-pipe"),
                    "expected partial stdout from detached grandchild, got stdout={:?} stderr={:?}",
                    detail.stdout_tail,
                    detail.stderr_tail
                );
            }
            other => panic!("expected StepTimedOut, got {other:?}"),
        }
        assert!(
            elapsed < Duration::from_secs(5),
            "timeout must not block on setsid grandchild holding pipe open, took {elapsed:?}"
        );

        // Confirm the detached grandchild genuinely escaped the child process group
        // and was still alive when execute_prepare returned; Drop guard kills it cleanly.
        let grandchild_pid: libc::pid_t = fs::read_to_string(&pidfile)
            .expect("grandchild should have written pidfile")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            unsafe { libc::kill(grandchild_pid, 0) },
            0,
            "detached setsid grandchild should still be alive before Drop cleanup"
        );
        drop(keep_fifo_open);
    }

    #[test]
    fn p1_04_6_plan_prepare_reinstalls_when_node_modules_exists_but_stale_for_npm_pnpm_yarn_and_store(
    ) {
        // 1. npm: matching `.package-lock.json` -> skipped; drifted `package-lock.json` -> reinstall planned.
        {
            let dir = TempDir::new().unwrap();
            write_file(
                dir.path(),
                "package.json",
                r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
            );
            let lock_v1 = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"1.0.0","integrity":"sha512-v1"}}}"#;
            write_file(dir.path(), "package-lock.json", lock_v1);
            write_file(dir.path(), "node_modules/.package-lock.json", lock_v1);
            write_file(
                dir.path(),
                "node_modules/foo/index.js",
                "module.exports = 1;\n",
            );

            let det_fresh = detect_project(dir.path()).unwrap();
            let plan_fresh = plan_prepare(&det_fresh, &PrepareConfig::default());
            assert!(
                plan_fresh.steps.is_empty(),
                "fresh npm node_modules must not schedule reinstall: {:?}",
                plan_fresh.steps
            );

            // Bump lockfile without updating node_modules/.package-lock.json.
            let lock_v2 = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"2.0.0","integrity":"sha512-v2"}}}"#;
            write_file(dir.path(), "package-lock.json", lock_v2);
            let det_stale = detect_project(dir.path()).unwrap();
            assert!(
                det_stale
                    .missing_prerequisites
                    .iter()
                    .any(|p| p.code == "stale_node_modules"),
                "detect_project must report stale_node_modules"
            );
            let plan_stale = plan_prepare(&det_stale, &PrepareConfig::default());
            assert_eq!(plan_stale.steps.len(), 1);
            assert_eq!(plan_stale.steps[0].program, "npm");
            assert_eq!(plan_stale.steps[0].args, vec!["ci"]);
        }

        // 2. pnpm: `.pnpm/lock.yaml` mismatch AND `.modules.yaml` missing new package -> reinstall planned.
        {
            let dir = TempDir::new().unwrap();
            write_file(
                dir.path(),
                "package.json",
                r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
            );
            let lock_v1 = "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {}\n";
            write_file(dir.path(), "pnpm-lock.yaml", lock_v1);
            write_file(dir.path(), "node_modules/.pnpm/lock.yaml", lock_v1);
            write_file(
                dir.path(),
                "node_modules/.modules.yaml",
                "hoistedDependencies:\n  /foo@1.0.0:\n    foo: public\n",
            );

            let det_fresh = detect_project(dir.path()).unwrap();
            assert!(plan_prepare(&det_fresh, &PrepareConfig::default())
                .steps
                .is_empty());

            let lock_v2 = "lockfileVersion: '9.0'\npackages:\n  foo@2.0.0:\n    resolution: {}\n";
            write_file(dir.path(), "pnpm-lock.yaml", lock_v2);
            let det_stale = detect_project(dir.path()).unwrap();
            let plan_stale = plan_prepare(&det_stale, &PrepareConfig::default());
            assert_eq!(plan_stale.steps.len(), 1);
            assert_eq!(plan_stale.steps[0].program, "pnpm");
            assert_eq!(
                plan_stale.steps[0].args,
                vec!["install", "--frozen-lockfile"]
            );

            // Remove `.pnpm/lock.yaml` so `.modules.yaml` check handles it directly.
            fs::remove_file(dir.path().join("node_modules/.pnpm/lock.yaml")).unwrap();
            let det_mod_stale = detect_project(dir.path()).unwrap();
            let plan_mod_stale = plan_prepare(&det_mod_stale, &PrepareConfig::default());
            assert_eq!(plan_mod_stale.steps.len(), 1);
            assert_eq!(plan_mod_stale.steps[0].program, "pnpm");
        }

        // 3. yarn: `.yarn-state.yml` missing new resolution from `yarn.lock` -> reinstall planned.
        {
            let dir = TempDir::new().unwrap();
            write_file(
                dir.path(),
                "package.json",
                r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
            );
            let lock_v1 =
                "__metadata:\n  version: 8\n\"foo@npm:^1.0.0\":\n  resolution: \"foo@npm:1.0.0\"\n";
            write_file(dir.path(), "yarn.lock", lock_v1);
            write_file(
                dir.path(),
                "node_modules/.yarn-state.yml",
                "\"foo@npm:1.0.0\":\n  locations:\n    - \"node_modules/foo\"\n",
            );
            let det_fresh = detect_project(dir.path()).unwrap();
            assert!(plan_prepare(&det_fresh, &PrepareConfig::default())
                .steps
                .is_empty());

            let lock_v2 =
                "__metadata:\n  version: 8\n\"foo@npm:^2.0.0\":\n  resolution: \"foo@npm:2.0.0\"\n";
            write_file(dir.path(), "yarn.lock", lock_v2);
            let det_stale = detect_project(dir.path()).unwrap();
            let plan_stale = plan_prepare(&det_stale, &PrepareConfig::default());
            assert_eq!(plan_stale.steps.len(), 1);
            assert_eq!(plan_stale.steps[0].program, "yarn");
            assert_eq!(
                plan_stale.steps[0].args,
                vec!["install", "--frozen-lockfile"]
            );
        }

        // 4. Store-side restore record invalidation triggers reinstall even when `.package-lock.json` is unchanged.
        {
            let tmp = TempDir::new().unwrap();
            let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();
            let lock_body = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"1.0.0","integrity":"sha512-v1"}}}"#;

            let src_nm = tmp.path().join("src/node_modules");
            write_file(&src_nm, ".package-lock.json", lock_body);
            write_file(&src_nm, "foo/index.js", "module.exports = 1;\n");
            let src_lock = tmp.path().join("src/package-lock.json");
            fs::write(&src_lock, lock_body).unwrap();
            let key = DepSnapshotKey::for_node_modules(&src_lock, "node-22").unwrap();
            store.capture_snapshot(&key, &src_lock, &src_nm).unwrap();

            let repo = tmp.path().join("repo");
            fs::create_dir_all(repo.join(".git")).unwrap();
            write_file(
                &repo,
                "package.json",
                r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
            );
            write_file(&repo, "package-lock.json", lock_body);
            store
                .restore_snapshot(&key, &repo, &repo.join("node_modules"))
                .unwrap()
                .unwrap();

            let cfg = PrepareConfig::default().with_snapshot_store(store.root());
            let det = detect_project(&repo).unwrap();
            assert!(
                plan_prepare(&det, &cfg).steps.is_empty(),
                "valid store-side restore record must skip JS install"
            );

            // Tamper with a file inside node_modules without touching `.package-lock.json`.
            write_file(
                &repo,
                "node_modules/foo/index.js",
                "module.exports = 999;\n",
            );
            let plan_after_tamper = plan_prepare(&det, &cfg);
            assert_eq!(
                plan_after_tamper.steps.len(),
                1,
                "invalidated store-side restore record must trigger JS reinstall"
            );
            assert_eq!(plan_after_tamper.steps[0].program, "npm");
        }
    }

    #[cfg(unix)]
    #[test]
    fn p1_04_6_expo_execute_prepare_redetects_after_prebuild_and_runs_pod_install() {
        let tmp = TempDir::new().unwrap();
        let tool_bin = tmp.path().join("bin");
        let node_bin = tool_bin.join("node");
        let npm_bin = tool_bin.join("npm");
        let npx_bin = tool_bin.join("npx");
        let pod_bin = tool_bin.join("pod");
        let pod_log = tmp.path().join("pod-invocations.log");

        make_executable_script(&node_bin, "#!/bin/sh\nexit 0\n");
        make_executable_script(&npm_bin, "#!/bin/sh\nexit 0\n");
        make_executable_script(
            &pod_bin,
            &format!(
                "#!/bin/sh\nprintf 'CWD=%s|ARGS=%s\\n' \"$(pwd)\" \"$*\" >> '{}'\nexit 0\n",
                pod_log.display()
            ),
        );

        // Case A: `expo prebuild` generates BOTH `ios/Podfile` and `ios/Podfile.lock`
        // -> post-prebuild re-detection MUST switch `pod install` to `--deployment`!
        {
            make_executable_script(
                &npx_bin,
                "#!/bin/sh\nmkdir -p ios\nprintf \"platform :ios, '16.0'\\n\" > ios/Podfile\nprintf \"PODS:\\n  - Expo (52.0)\\n\" > ios/Podfile.lock\nexit 0\n",
            );

            let repo = tmp.path().join("expo-locked");
            let lock_body = r#"{"lockfileVersion":3,"packages":{"":{"name":"expo-locked"}}}"#;
            write_file(
                &repo,
                "package.json",
                r#"{"name":"expo-locked","dependencies":{"expo":"~52.0.0"}}"#,
            );
            write_file(&repo, "package-lock.json", lock_body);
            write_file(&repo, "node_modules/.package-lock.json", lock_body);

            let det = detect_project(&repo).unwrap();
            assert!(det.ios_dir.is_none());
            assert!(det.podfile.is_none());

            let host_env = BTreeMap::from([
                (
                    "NODE_BINARY".to_string(),
                    node_bin.to_string_lossy().into_owned(),
                ),
                (
                    "POD_BINARY".to_string(),
                    pod_bin.to_string_lossy().into_owned(),
                ),
                ("PATH".to_string(), tool_bin.to_string_lossy().into_owned()),
            ]);
            let env = resolve_build_env(
                &det,
                &EnvResolverConfig::hermetic(tmp.path().join("hA"), host_env),
            );
            assert!(env.is_complete(), "unexpected env issues: {env:?}");

            let plan = plan_prepare_with_env(&det, &PrepareConfig::default(), Some(&env));
            assert!(plan.redetect_after_prebuild);
            assert_eq!(
                plan.snapshot_env_tag.as_deref(),
                Some(derive_env_tag_from_resolved_env(&env).as_str())
            );
            assert_eq!(plan.steps.len(), 2);
            assert!(matches!(plan.steps[0].kind, PrepareStepKind::ExpoPrebuild));
            assert!(matches!(
                plan.steps[1].kind,
                PrepareStepKind::CocoaPodsInstall {
                    deployment_mode: false
                }
            ));

            let outcome = execute_prepare(
                &plan,
                &env,
                &PrepareExecConfig::default(),
                &PrepareTrustPolicy::trusted(),
            )
            .unwrap();
            assert_eq!(outcome.steps.len(), 2);
            assert_eq!(outcome.steps[0].step_name, "expo-prebuild-ios");
            assert_eq!(outcome.steps[1].step_name, "cocoapods-install-deployment");
            assert_eq!(outcome.steps[1].args, vec!["install", "--deployment"]);
            let log_content = fs::read_to_string(&pod_log).unwrap();
            assert!(
                log_content.contains("ARGS=install --deployment"),
                "expected pod install --deployment in log: {log_content}"
            );
        }

        // Case B: `expo prebuild` generates `ios/` WITHOUT a `Podfile` -> skips `pod install` cleanly!
        {
            fs::remove_file(&pod_log).unwrap();
            make_executable_script(&npx_bin, "#!/bin/sh\nmkdir -p ios/App.xcodeproj\nexit 0\n");

            let repo = tmp.path().join("expo-no-podfile");
            let lock_body = r#"{"lockfileVersion":3,"packages":{"":{"name":"expo-nopod"}}}"#;
            write_file(
                &repo,
                "package.json",
                r#"{"name":"expo-nopod","dependencies":{"expo":"~52.0.0"}}"#,
            );
            write_file(&repo, "package-lock.json", lock_body);
            write_file(&repo, "node_modules/.package-lock.json", lock_body);

            let det = detect_project(&repo).unwrap();
            let host_env = BTreeMap::from([
                (
                    "NODE_BINARY".to_string(),
                    node_bin.to_string_lossy().into_owned(),
                ),
                (
                    "POD_BINARY".to_string(),
                    pod_bin.to_string_lossy().into_owned(),
                ),
                ("PATH".to_string(), tool_bin.to_string_lossy().into_owned()),
            ]);
            let env = resolve_build_env(
                &det,
                &EnvResolverConfig::hermetic(tmp.path().join("hB"), host_env),
            );
            let plan = plan_prepare(&det, &PrepareConfig::default());

            let outcome = execute_prepare(
                &plan,
                &env,
                &PrepareExecConfig::default(),
                &PrepareTrustPolicy::trusted(),
            )
            .unwrap();
            assert_eq!(outcome.steps.len(), 1);
            assert_eq!(outcome.steps[0].step_name, "expo-prebuild-ios");
            assert!(
                !pod_log.exists(),
                "pod must not run when expo prebuild generates no Podfile"
            );
        }
    }

    #[test]
    fn p1_04_7_execute_prepare_rejects_node_version_pin_mismatch() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("pinned-rn");
        write_file(
            &repo,
            "package.json",
            r#"{"name":"pinned","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(&repo, "package-lock.json", "{}");
        write_file(&repo, ".nvmrc", "18\n");

        let home = tmp.path().join("home");
        let nvm22 = home.join(".nvm/versions/node/v22.10.0/bin");
        fs::create_dir_all(&nvm22).unwrap();
        #[cfg(unix)]
        {
            make_executable_script(&nvm22.join("node"), "#!/bin/sh\nexit 0\n");
            make_executable_script(&nvm22.join("npm"), "#!/bin/sh\nexit 0\n");
        }
        #[cfg(not(unix))]
        {
            fs::write(nvm22.join("node"), "").unwrap();
            fs::write(nvm22.join("npm"), "").unwrap();
        }

        let det = detect_project(&repo).unwrap();
        let env = resolve_build_env(&det, &EnvResolverConfig::hermetic(home, BTreeMap::new()));
        assert!(!env.is_complete());
        assert_eq!(env.version_mismatches.len(), 1);
        // Fix A: NODE_BINARY, PATH, and sibling npm remain populated (not dropped), with warning,
        // while strict `execute_prepare` still rejects with `ToolchainVersionMismatch`.
        assert!(env.vars.contains_key("NODE_BINARY"));
        assert!(
            env.missing_tools.is_empty(),
            "npm must not be falsely missing: {:?}",
            env.missing_tools
        );
        assert!(!env.warnings.is_empty());

        let plan = plan_prepare(&det, &PrepareConfig::default());
        let err = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap_err();
        assert!(
            matches!(err, PrepareError::ToolchainVersionMismatch { .. }),
            "expected ToolchainVersionMismatch, got {err:?}"
        );
    }

    #[test]
    fn p1_04_9_fix_c_plan_prepare_never_schedules_npm_ci_in_outer_dir_past_git_root() {
        let outer = TempDir::new().unwrap();
        write_file(outer.path(), "package.json", r#"{"name":"outer"}"#);
        write_file(outer.path(), "package-lock.json", "{}");

        let repo = outer.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        write_file(
            &repo,
            "package.json",
            r#"{"name":"inner-rn","dependencies":{"react-native":"0.76.0"}}"#,
        );

        let det = detect_project(&repo).unwrap();
        assert!(det.js_lockfile.is_none());
        let plan = plan_prepare(&det, &PrepareConfig::default());
        assert!(
            !plan
                .steps
                .iter()
                .any(|s| matches!(s.kind, PrepareStepKind::JsInstall { .. })),
            "must never schedule npm ci outside git repo root: {:?}",
            plan.steps
        );
    }

    #[test]
    fn p1_04_9_fix_d_external_flutter_add_to_app_module_warns_and_skips_pub_get() {
        let outer = TempDir::new().unwrap();
        let host = outer.path().join("ios-host");
        fs::create_dir_all(host.join("HostApp.xcodeproj")).unwrap();
        write_file(
            &host,
            "Podfile",
            "platform :ios, '15.0'\nflutter_application_path = '../my_flutter'\nload File.join(flutter_application_path, '.ios', 'Flutter', 'podhelper.rb')\ntarget 'HostApp' do\n  install_all_flutter_pods(flutter_application_path)\nend\n",
        );
        write_file(&host, "Podfile.lock", "PODS:\n");
        write_file(&host, "Pods/Manifest.lock", "PODS:\n");

        let det = detect_project(&host).unwrap();
        assert_eq!(det.framework, FrameworkKind::Flutter);
        assert!(det.is_flutter_add_to_app);
        assert!(det.pubspec_yaml.is_none());

        let plan = plan_prepare(&det, &PrepareConfig::default());
        assert!(
            !plan
                .steps
                .iter()
                .any(|s| matches!(s.kind, PrepareStepKind::FlutterPubGet)),
            "must not plan `flutter pub get` in host root when Flutter module is external (`../my_flutter`): {:?}",
            plan.steps
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("external Flutter module")),
            "expected warning about external Flutter module, got {:?}",
            plan.warnings
        );
    }
}
