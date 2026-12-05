use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use xcloom_frameworks::{
    derive_env_tag_from_resolved_env, detect_project, execute_prepare, plan_prepare_with_env,
    resolve_build_env, verify_snapshot_stamp, DepKind, DepSnapshotKey, DepSnapshotStore,
    EnvResolverConfig, PrepareConfig, PrepareError, PrepareExecConfig, PrepareTrustPolicy,
    SnapshotKeyInputs, DEFAULT_PREPARE_STEP_TIMEOUT_SECS,
};

const DEFAULT_SNAPSHOT_GC_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Subcommand, Debug, Clone)]
pub enum FrameworksSub {
    /// Detect cross-platform or native Apple framework layout, lockfiles, and missing prerequisites
    Detect {
        /// Repository root directory to inspect
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Resolve the minimal post-env_clear() framework build environment and report missing tools
    Env {
        /// Repository root directory to inspect
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Explicit Node.js binary override
        #[arg(long)]
        node: Option<PathBuf>,
        /// Explicit Flutter SDK root override
        #[arg(long = "flutter-root")]
        flutter_root: Option<PathBuf>,
        /// Explicit JAVA_HOME directory override
        #[arg(long = "java-home")]
        java_home: Option<PathBuf>,
        /// Explicit CocoaPods binary override
        #[arg(long)]
        pod: Option<PathBuf>,
    },
    /// Plan or execute deterministic pre-build steps (JS install, Expo prebuild, Flutter pub get, CocoaPods, KMP Gradle)
    Prepare {
        /// Repository root directory to prepare
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Print the deterministic preparation plan without executing any subprocess
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Optional KMP Apple framework Gradle task name override
        #[arg(long = "kmp-task")]
        kmp_task: Option<String>,
        /// Explicit Node.js binary override
        #[arg(long)]
        node: Option<PathBuf>,
        /// Explicit Flutter SDK root override
        #[arg(long = "flutter-root")]
        flutter_root: Option<PathBuf>,
        /// Explicit JAVA_HOME directory override
        #[arg(long = "java-home")]
        java_home: Option<PathBuf>,
        /// Explicit CocoaPods binary override
        #[arg(long)]
        pod: Option<PathBuf>,
        /// Experimental best-effort posture (not a security boundary; do not run untrusted code without OS/VM isolation): forbids repo hooks, enforces --ignore-scripts, isolates HOME
        #[arg(long = "untrusted-pr")]
        untrusted_pr: bool,
        /// Explicitly authorize repository shell hooks (Podfile Ruby, Expo prebuild, Gradle wrapper, JS scripts)
        #[arg(long = "allow-repo-shell-hooks")]
        allow_repo_shell_hooks: bool,
        /// Per-step subprocess execution timeout in seconds
        #[arg(long = "timeout-secs", default_value_t = DEFAULT_PREPARE_STEP_TIMEOUT_SECS)]
        timeout_secs: u64,
    },
    /// Manage content-addressed APFS clonefile(2) snapshots for Pods/ and node_modules/
    Snapshot {
        /// Dependency snapshot operation to run
        #[command(subcommand)]
        sub: FrameworkSnapshotSub,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum FrameworkSnapshotSub {
    /// Capture a Pods/ or node_modules/ directory atomically into the snapshot store
    Capture {
        /// Dependency kind: pods or node_modules
        #[arg(long)]
        kind: String,
        /// Path to the lockfile (Podfile.lock or JS lockfile) used for content-addressed keying
        #[arg(long)]
        lockfile: PathBuf,
        /// Source dependency directory (Pods/ or node_modules/) to capture
        #[arg(long)]
        source: PathBuf,
        /// Optional repository root used to resolve auto env-tag, patches/, package.json scripts, and RN Pods node_modules key chaining (inferred from --lockfile when omitted)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Optional explicit environment tag override; omit or pass `auto` to derive deterministically from resolved toolchains and versions
        #[arg(long = "env-tag")]
        env_tag: Option<String>,
        /// Optional snapshot store root directory (default: ~/.cache/xcloom/dep-snapshots)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Optional clean relative lockfile path recorded in the snapshot manifest
        #[arg(long = "display-path")]
        display_path: Option<String>,
        /// Optional explicit node_modules snapshot key chained into React Native / Expo Pods keys (auto-derived from repo JS lockfile when omitted)
        #[arg(long = "node-modules-key")]
        node_modules_key: Option<String>,
        /// Explicit Node.js binary override used when deriving auto env-tag
        #[arg(long)]
        node: Option<PathBuf>,
        /// Explicit Flutter SDK root override used when deriving auto env-tag
        #[arg(long = "flutter-root")]
        flutter_root: Option<PathBuf>,
        /// Explicit JAVA_HOME directory override used when deriving auto env-tag
        #[arg(long = "java-home")]
        java_home: Option<PathBuf>,
        /// Explicit CocoaPods binary override used when deriving auto env-tag
        #[arg(long)]
        pod: Option<PathBuf>,
    },
    /// Restore a Pods/ or node_modules/ snapshot into a repo-confined target directory and persist a store-side restore record
    Restore {
        /// Dependency kind: pods or node_modules
        #[arg(long)]
        kind: String,
        /// Repository root directory that must strictly contain --target
        #[arg(long)]
        repo: PathBuf,
        /// Path to the lockfile (Podfile.lock or JS lockfile) used for content-addressed keying
        #[arg(long)]
        lockfile: PathBuf,
        /// Target dependency directory path (must be named Pods or node_modules inside --repo)
        #[arg(long)]
        target: PathBuf,
        /// Optional explicit environment tag override; omit or pass `auto` to derive deterministically from resolved toolchains and versions
        #[arg(long = "env-tag")]
        env_tag: Option<String>,
        /// Optional snapshot store root directory (default: ~/.cache/xcloom/dep-snapshots)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Optional clean relative lockfile path recorded in the store-side restore record
        #[arg(long = "display-path")]
        display_path: Option<String>,
        /// Optional explicit node_modules snapshot key chained into React Native / Expo Pods keys (auto-derived from repo JS lockfile when omitted)
        #[arg(long = "node-modules-key")]
        node_modules_key: Option<String>,
        /// Explicit Node.js binary override used when deriving auto env-tag
        #[arg(long)]
        node: Option<PathBuf>,
        /// Explicit Flutter SDK root override used when deriving auto env-tag
        #[arg(long = "flutter-root")]
        flutter_root: Option<PathBuf>,
        /// Explicit JAVA_HOME directory override used when deriving auto env-tag
        #[arg(long = "java-home")]
        java_home: Option<PathBuf>,
        /// Explicit CocoaPods binary override used when deriving auto env-tag
        #[arg(long)]
        pod: Option<PathBuf>,
    },
    /// Verify a restored dependency directory against its store-side restore record, lockfile binding, and stat signature
    Verify {
        /// Restored dependency directory to verify
        #[arg(long)]
        dir: PathBuf,
        /// Current lockfile path whose SHA-256 must match the store-side restore record
        #[arg(long)]
        lockfile: PathBuf,
        /// Optional snapshot store root directory holding store-side restore records (default: ~/.cache/xcloom/dep-snapshots)
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Prune least-recently-used snapshots until stored bytes are within the target budget
    Gc {
        /// Maximum total bytes to retain in the snapshot store
        #[arg(long = "max-bytes", default_value_t = DEFAULT_SNAPSHOT_GC_MAX_BYTES)]
        max_bytes: u64,
        /// Optional snapshot store root directory (default: ~/.cache/xcloom/dep-snapshots)
        #[arg(long)]
        store: Option<PathBuf>,
    },
}

#[derive(Debug, Default, Clone)]
struct ToolOverrides {
    node: Option<PathBuf>,
    flutter_root: Option<PathBuf>,
    java_home: Option<PathBuf>,
    pod: Option<PathBuf>,
}

fn default_snapshot_store_dir() -> PathBuf {
    xcloom_worker::product_reuse::default_dep_snapshot_store_root()
}

fn parse_dep_kind(raw: &str) -> Result<DepKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pods" => Ok(DepKind::Pods),
        "node_modules" | "node-modules" => Ok(DepKind::NodeModules),
        other => bail!("unsupported dependency kind '{other}'; expected `pods` or `node_modules`"),
    }
}

fn build_env_config(overrides: &ToolOverrides) -> EnvResolverConfig {
    let mut cfg = EnvResolverConfig::from_host_env();
    cfg.node_override = overrides.node.clone();
    cfg.flutter_root_override = overrides.flutter_root.clone();
    cfg.java_home_override = overrides.java_home.clone();
    cfg.pod_override = overrides.pod.clone();
    cfg
}

pub fn run_frameworks_sub(sub: FrameworksSub, as_json: bool) -> Result<()> {
    match sub {
        FrameworksSub::Detect { repo } => {
            let report = execute_detect(&repo)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                let missing_count = report["detection"]["missing_prerequisites"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or(0);
                println!(
                    "xcloom frameworks detect: framework={} repo={} missing_prerequisites={}",
                    report["detection"]["framework"]
                        .as_str()
                        .unwrap_or("unknown"),
                    report["detection"]["repo_root"].as_str().unwrap_or(""),
                    missing_count
                );
                if let Some(missing) = report["detection"]["missing_prerequisites"].as_array() {
                    for item in missing {
                        println!(
                            "  missing [{}]: {} (remediation: {})",
                            item["code"].as_str().unwrap_or(""),
                            item["description"].as_str().unwrap_or(""),
                            item["remediation"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            Ok(())
        }
        FrameworksSub::Env {
            repo,
            node,
            flutter_root,
            java_home,
            pod,
        } => {
            let overrides = ToolOverrides {
                node,
                flutter_root,
                java_home,
                pod,
            };
            let report = execute_env(&repo, &overrides)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                let missing_count = report["env"]["missing_tools"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or(0);
                println!(
                    "xcloom frameworks env: framework={} complete={} vars={} path_entries={} missing_tools={}",
                    report["framework"].as_str().unwrap_or("unknown"),
                    report["complete"].as_bool().unwrap_or(false),
                    report["env"]["vars"].as_object().map(|m| m.len()).unwrap_or(0),
                    report["env"]["path_entries"].as_array().map(Vec::len).unwrap_or(0),
                    missing_count
                );
                if let Some(missing) = report["env"]["missing_tools"].as_array() {
                    for tool in missing {
                        println!(
                            "  missing tool `{}` (searched: {})",
                            tool["tool_name"].as_str().unwrap_or(""),
                            tool["searched_paths"]
                                .as_array()
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .unwrap_or_default()
                        );
                    }
                }
            }
            Ok(())
        }
        FrameworksSub::Prepare {
            repo,
            dry_run,
            kmp_task,
            node,
            flutter_root,
            java_home,
            pod,
            untrusted_pr,
            allow_repo_shell_hooks,
            timeout_secs,
        } => {
            let overrides = ToolOverrides {
                node,
                flutter_root,
                java_home,
                pod,
            };
            let trust_policy = PrepareTrustPolicy::from_flags(untrusted_pr, allow_repo_shell_hooks);
            let exec_config = PrepareExecConfig::with_timeout_secs(timeout_secs);
            let report = execute_prepare_report(
                &repo,
                dry_run,
                kmp_task.as_deref(),
                &overrides,
                &exec_config,
                &trust_policy,
            )?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if dry_run {
                let step_count = report["plan"]["steps"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or(0);
                println!(
                    "xcloom frameworks prepare (dry-run): framework={} planned_steps={}",
                    report["framework"].as_str().unwrap_or("unknown"),
                    step_count
                );
                if let Some(steps) = report["plan"]["steps"].as_array() {
                    for step in steps {
                        println!(
                            "  step {}: {} {} (cwd={})",
                            step["name"].as_str().unwrap_or(""),
                            step["program"].as_str().unwrap_or(""),
                            step["args"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join(" ")
                                })
                                .unwrap_or_default(),
                            step["working_dir"].as_str().unwrap_or("")
                        );
                    }
                }
            } else {
                let completed = report["outcome"]["steps"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or(0);
                println!(
                    "xcloom frameworks prepare: framework={} completed_steps={} total_duration_ms={}",
                    report["framework"].as_str().unwrap_or("unknown"),
                    completed,
                    report["outcome"]["total_duration_ms"].as_u64().unwrap_or(0)
                );
            }
            Ok(())
        }
        FrameworksSub::Snapshot { sub } => match sub {
            FrameworkSnapshotSub::Capture {
                kind,
                lockfile,
                source,
                repo,
                env_tag,
                store,
                display_path,
                node_modules_key,
                node,
                flutter_root,
                java_home,
                pod,
            } => {
                let dep_kind = parse_dep_kind(&kind)?;
                let store_root = store.unwrap_or_else(default_snapshot_store_dir);
                let overrides = ToolOverrides {
                    node,
                    flutter_root,
                    java_home,
                    pod,
                };
                let report = execute_snapshot_capture(
                    &store_root,
                    false,
                    dep_kind,
                    repo.as_deref(),
                    &lockfile,
                    display_path.as_deref(),
                    env_tag.as_deref(),
                    node_modules_key.as_deref(),
                    &overrides,
                    &source,
                )?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "xcloom frameworks snapshot capture: key={} files={} bytes={} apfs_clonefile={}",
                        report["outcome"]["key"]["key"].as_str().unwrap_or(""),
                        report["outcome"]["file_count"].as_u64().unwrap_or(0),
                        report["outcome"]["total_bytes"].as_u64().unwrap_or(0),
                        report["outcome"]["used_apfs_clonefile"].as_bool().unwrap_or(false)
                    );
                }
                Ok(())
            }
            FrameworkSnapshotSub::Restore {
                kind,
                repo,
                lockfile,
                target,
                env_tag,
                store,
                display_path,
                node_modules_key,
                node,
                flutter_root,
                java_home,
                pod,
            } => {
                let dep_kind = parse_dep_kind(&kind)?;
                let store_root = store.unwrap_or_else(default_snapshot_store_dir);
                let overrides = ToolOverrides {
                    node,
                    flutter_root,
                    java_home,
                    pod,
                };
                let report = execute_snapshot_restore(
                    &store_root,
                    false,
                    dep_kind,
                    &repo,
                    &lockfile,
                    display_path.as_deref(),
                    env_tag.as_deref(),
                    node_modules_key.as_deref(),
                    &overrides,
                    &target,
                )?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&report)?);
                } else if report["hit"].as_bool().unwrap_or(false) {
                    println!(
                        "xcloom frameworks snapshot restore: HIT key={} target={} files={} apfs_clonefile={}",
                        report["key"]["key"].as_str().unwrap_or(""),
                        target.display(),
                        report["outcome"]["file_count"].as_u64().unwrap_or(0),
                        report["outcome"]["used_apfs_clonefile"].as_bool().unwrap_or(false)
                    );
                } else {
                    println!(
                        "xcloom frameworks snapshot restore: MISS key={} target={}",
                        report["key"]["key"].as_str().unwrap_or(""),
                        target.display()
                    );
                }
                Ok(())
            }
            FrameworkSnapshotSub::Verify {
                dir,
                lockfile,
                store,
            } => {
                let store_root = store.unwrap_or_else(default_snapshot_store_dir);
                let report = execute_snapshot_verify(&store_root, false, &dir, &lockfile)?;
                let valid = report["valid"].as_bool().unwrap_or(false);
                if as_json {
                    let failure = (!valid).then(|| {
                        format!("snapshot stamp verification failed for {}", dir.display())
                    });
                    crate::output::emit_json_report(
                        &report,
                        failure.as_deref().map(|m| ("runtime_error", m)),
                    )?;
                } else if valid {
                    println!(
                        "xcloom frameworks snapshot verify: VALID dir={} key={}",
                        dir.display(),
                        report["stamp"]["snapshot_key"].as_str().unwrap_or("")
                    );
                } else {
                    println!(
                        "xcloom frameworks snapshot verify: INVALID dir={}",
                        dir.display()
                    );
                }
                if !valid {
                    return Err(crate::output::CliError::err(
                        "snapshot_verify_failed",
                        format!("snapshot stamp verification failed for {}", dir.display()),
                    ));
                }
                Ok(())
            }
            FrameworkSnapshotSub::Gc { max_bytes, store } => {
                let store_root = store.unwrap_or_else(default_snapshot_store_dir);
                let report = execute_snapshot_gc(&store_root, false, max_bytes)?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "xcloom frameworks snapshot gc: evicted={} reclaimed_bytes={} remaining_snapshots={} remaining_bytes={}",
                        report["report"]["evicted_keys"]
                            .as_array()
                            .map(Vec::len)
                            .unwrap_or(0),
                        report["report"]["reclaimed_bytes"].as_u64().unwrap_or(0),
                        report["report"]["remaining_snapshots"].as_u64().unwrap_or(0),
                        report["report"]["remaining_bytes"].as_u64().unwrap_or(0)
                    );
                }
                Ok(())
            }
        },
    }
}

fn execute_detect(repo: &Path) -> Result<Value> {
    let detection = detect_project(repo)
        .with_context(|| format!("detecting framework project in {}", repo.display()))?;
    Ok(json!({
        "ok": true,
        "framework": detection.framework,
        "detection": detection,
    }))
}

fn execute_env(repo: &Path, overrides: &ToolOverrides) -> Result<Value> {
    let detection = detect_project(repo)
        .with_context(|| format!("detecting framework project in {}", repo.display()))?;
    let cfg = build_env_config(overrides);
    let resolution = resolve_build_env(&detection, &cfg);
    let env_tag = derive_env_tag_from_resolved_env(&resolution);
    Ok(json!({
        "ok": true,
        "framework": detection.framework,
        "complete": resolution.is_complete(),
        "env_tag": env_tag,
        "env": resolution,
    }))
}

fn execute_prepare_report(
    repo: &Path,
    dry_run: bool,
    kmp_task: Option<&str>,
    overrides: &ToolOverrides,
    exec_config: &PrepareExecConfig,
    trust_policy: &PrepareTrustPolicy,
) -> Result<Value> {
    let detection = detect_project(repo)
        .with_context(|| format!("detecting framework project in {}", repo.display()))?;
    let prepare_cfg = match kmp_task {
        Some(task) => PrepareConfig::with_kmp_task(task),
        None => PrepareConfig::default(),
    };

    let env_cfg = build_env_config(overrides);
    let env = resolve_build_env(&detection, &env_cfg);
    let plan = plan_prepare_with_env(&detection, &prepare_cfg, Some(&env));

    if dry_run {
        return Ok(json!({
            "ok": true,
            "status": "dry_run",
            "dry_run": true,
            "framework": detection.framework,
            "trust_policy": trust_policy,
            "plan": plan,
            "detection": detection,
        }));
    }

    match execute_prepare(&plan, &env, exec_config, trust_policy) {
        Ok(outcome) => Ok(json!({
            "ok": true,
            "status": "completed",
            "dry_run": false,
            "framework": detection.framework,
            "trust_policy": trust_policy,
            "plan": plan,
            "outcome": outcome,
        })),
        Err(PrepareError::UntrustedRepoHooksForbidden {
            step_name, reason, ..
        }) => {
            bail!("prepare step `{step_name}` refused by trust policy: {reason}");
        }
        Err(PrepareError::MissingToolchain { missing }) => {
            let summary =
                serde_json::to_string(&missing).unwrap_or_else(|_| format!("{missing:?}"));
            bail!("missing required framework toolchain(s): {summary}");
        }
        Err(PrepareError::StepTimedOut(detail)) => {
            let summary = serde_json::to_string(&detail).unwrap_or_else(|_| format!("{detail:?}"));
            bail!("prepare step `{}` timed out: {summary}", detail.step_name);
        }
        Err(PrepareError::StepFailed(detail)) => {
            let summary = serde_json::to_string(&detail).unwrap_or_else(|_| format!("{detail:?}"));
            bail!("prepare step `{}` failed: {summary}", detail.step_name);
        }
        Err(err) => Err(anyhow!("{err}")),
    }
}

fn open_snapshot_store(store_root: &Path, untrusted_pr: bool) -> Result<DepSnapshotStore> {
    let policy = if untrusted_pr {
        PrepareTrustPolicy::untrusted()
    } else {
        PrepareTrustPolicy::trusted()
    };
    DepSnapshotStore::open_for_trust_policy(store_root, &policy)
        .with_context(|| format!("opening snapshot store {}", store_root.display()))
}

fn infer_snapshot_repo_root(repo: Option<&Path>, lockfile: &Path) -> PathBuf {
    if let Some(r) = repo {
        return r.to_path_buf();
    }
    if let Some(parent) = lockfile.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut cursor = Some(parent);
        for _ in 0..4 {
            let Some(dir) = cursor else { break };
            if dir.join("package.json").is_file()
                || dir.join("pubspec.yaml").is_file()
                || dir.join(".git").exists()
                || dir.join("settings.gradle").is_file()
                || dir.join("settings.gradle.kts").is_file()
            {
                return dir.to_path_buf();
            }
            cursor = dir.parent();
        }
        return parent.to_path_buf();
    }
    PathBuf::from(".")
}

fn resolve_snapshot_key(
    kind: DepKind,
    repo_root: Option<&Path>,
    lockfile: &Path,
    display_path: Option<&str>,
    env_tag: Option<&str>,
    explicit_node_modules_key: Option<&str>,
    overrides: &ToolOverrides,
) -> Result<(DepSnapshotKey, String)> {
    let effective_repo = infer_snapshot_repo_root(repo_root, lockfile);
    let detection = if effective_repo.is_dir() {
        detect_project(&effective_repo).ok()
    } else {
        None
    };

    let explicit_tag = env_tag
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"));

    let base_env_tag = if let Some(custom) = explicit_tag {
        custom.to_string()
    } else {
        let det = match &detection {
            Some(d) => d.clone(),
            None => detect_project(&effective_repo).with_context(|| {
                format!(
                    "detecting framework project in {} to derive auto env_tag",
                    effective_repo.display()
                )
            })?,
        };
        let env_cfg = build_env_config(overrides);
        let resolved_env = resolve_build_env(&det, &env_cfg);
        derive_env_tag_from_resolved_env(&resolved_env)
    };

    let base_inputs = SnapshotKeyInputs {
        repo_root: effective_repo.is_dir().then(|| effective_repo.clone()),
        patches_dir: None,
        package_json_path: None,
        node_modules_key: None,
    };

    let chained_node_modules_key = if kind == DepKind::Pods {
        if let Some(nm) = explicit_node_modules_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(nm.to_string())
        } else if let Some(det) = &detection {
            if let Some(js_lock) = det.js_lockfile.as_deref().filter(|p| p.is_file()) {
                let js_display = js_lock
                    .strip_prefix(det.workspace_root.as_deref().unwrap_or(&det.repo_root))
                    .ok()
                    .and_then(|p| p.to_str());
                let nm_key = DepSnapshotKey::from_lockfile_v2(
                    DepKind::NodeModules,
                    js_lock,
                    js_display,
                    &base_env_tag,
                    &base_inputs,
                )
                .with_context(|| {
                    format!(
                        "deriving chained node_modules snapshot key from {}",
                        js_lock.display()
                    )
                })?;
                Some(nm_key.key)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut inputs = base_inputs;
    inputs.node_modules_key = chained_node_modules_key;
    let key =
        DepSnapshotKey::from_lockfile_v2(kind, lockfile, display_path, &base_env_tag, &inputs)
            .with_context(|| format!("deriving v2 snapshot key from {}", lockfile.display()))?;
    Ok((key, base_env_tag))
}

#[allow(clippy::too_many_arguments)]
fn execute_snapshot_capture(
    store_root: &Path,
    untrusted_pr: bool,
    kind: DepKind,
    repo_root: Option<&Path>,
    lockfile: &Path,
    display_path: Option<&str>,
    env_tag: Option<&str>,
    node_modules_key: Option<&str>,
    overrides: &ToolOverrides,
    source_dir: &Path,
) -> Result<Value> {
    let store = open_snapshot_store(store_root, untrusted_pr)?;
    let (key, resolved_env_tag) = resolve_snapshot_key(
        kind,
        repo_root,
        lockfile,
        display_path,
        env_tag,
        node_modules_key,
        overrides,
    )?;
    let outcome = store
        .capture_snapshot(&key, lockfile, source_dir)
        .with_context(|| format!("capturing snapshot from {}", source_dir.display()))?;
    Ok(json!({
        "ok": true,
        "store": store.root(),
        "resolved_env_tag": resolved_env_tag,
        "key": key,
        "outcome": outcome,
    }))
}

#[allow(clippy::too_many_arguments)]
fn execute_snapshot_restore(
    store_root: &Path,
    untrusted_pr: bool,
    kind: DepKind,
    repo_root: &Path,
    lockfile: &Path,
    display_path: Option<&str>,
    env_tag: Option<&str>,
    node_modules_key: Option<&str>,
    overrides: &ToolOverrides,
    target_dir: &Path,
) -> Result<Value> {
    let store = open_snapshot_store(store_root, untrusted_pr)?;
    let (key, resolved_env_tag) = resolve_snapshot_key(
        kind,
        Some(repo_root),
        lockfile,
        display_path,
        env_tag,
        node_modules_key,
        overrides,
    )?;
    let outcome = store
        .restore_snapshot(&key, repo_root, target_dir)
        .with_context(|| format!("restoring snapshot into {}", target_dir.display()))?;
    Ok(json!({
        "ok": true,
        "store": store.root(),
        "hit": outcome.is_some(),
        "resolved_env_tag": resolved_env_tag,
        "key": key,
        "outcome": outcome,
    }))
}

fn execute_snapshot_verify(
    store_root: &Path,
    untrusted_pr: bool,
    dep_dir: &Path,
    lockfile: &Path,
) -> Result<Value> {
    if untrusted_pr {
        let _ = open_snapshot_store(store_root, true)?;
    }
    let stamp = verify_snapshot_stamp(store_root, dep_dir, lockfile)
        .with_context(|| format!("verifying snapshot stamp in {}", dep_dir.display()))?;
    let valid = stamp.is_some();
    Ok(json!({
        "ok": valid,
        "dir": dep_dir,
        "lockfile": lockfile,
        "store": store_root,
        "valid": valid,
        "stamp": stamp,
    }))
}

fn execute_snapshot_gc(store_root: &Path, untrusted_pr: bool, max_bytes: u64) -> Result<Value> {
    let store = open_snapshot_store(store_root, untrusted_pr)?;
    let report = store
        .gc_snapshots(max_bytes)
        .with_context(|| format!("running snapshot GC in {}", store_root.display()))?;
    Ok(json!({
        "ok": true,
        "store": store.root(),
        "max_bytes": max_bytes,
        "report": report,
    }))
}

pub async fn run_mcp_frameworks(args: &Value) -> Result<String> {
    let action = args["action"]
        .as_str()
        .ok_or_else(|| anyhow!("xcloom_frameworks requires `action`"))?;
    let overrides = ToolOverrides {
        node: opt_path_arg(args, "node_override"),
        flutter_root: opt_path_arg(args, "flutter_root_override"),
        java_home: opt_path_arg(args, "java_home_override"),
        pod: opt_path_arg(args, "pod_override"),
    };
    let report = match action {
        "detect" => {
            let repo = opt_path_arg(args, "repo_dir").unwrap_or_else(|| PathBuf::from("."));
            execute_detect(&repo)?
        }
        "env" => {
            let repo = opt_path_arg(args, "repo_dir").unwrap_or_else(|| PathBuf::from("."));
            execute_env(&repo, &overrides)?
        }
        "prepare" => {
            let repo = opt_path_arg(args, "repo_dir").unwrap_or_else(|| PathBuf::from("."));
            let dry_run = args["dry_run"].as_bool().unwrap_or(false);
            let kmp_task = args["kmp_task"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let untrusted_pr = args["untrusted_pr"].as_bool().unwrap_or(false);
            let allow_repo_shell_hooks = args["allow_repo_shell_hooks"].as_bool().unwrap_or(false);
            let timeout_secs = args["timeout_secs"]
                .as_u64()
                .unwrap_or(DEFAULT_PREPARE_STEP_TIMEOUT_SECS);
            let trust_policy = PrepareTrustPolicy::from_flags(untrusted_pr, allow_repo_shell_hooks);
            let exec_config = PrepareExecConfig::with_timeout_secs(timeout_secs);
            execute_prepare_report(
                &repo,
                dry_run,
                kmp_task,
                &overrides,
                &exec_config,
                &trust_policy,
            )?
        }
        "snapshot_capture" => {
            let store = opt_path_arg(args, "store").unwrap_or_else(default_snapshot_store_dir);
            let untrusted_pr = args["untrusted_pr"].as_bool().unwrap_or(false);
            let kind = parse_dep_kind(req_str_arg(
                args,
                "kind",
                "xcloom_frameworks(snapshot_capture)",
            )?)?;
            let repo_dir = opt_path_arg(args, "repo_dir");
            let lockfile = req_path_arg(args, "lockfile", "xcloom_frameworks(snapshot_capture)")?;
            let source = req_path_arg(args, "source", "xcloom_frameworks(snapshot_capture)")?;
            let env_tag = opt_str_arg(args, "env_tag");
            let display_path = opt_str_arg(args, "display_path");
            let node_modules_key = opt_str_arg(args, "node_modules_key");
            execute_snapshot_capture(
                &store,
                untrusted_pr,
                kind,
                repo_dir.as_deref(),
                &lockfile,
                display_path,
                env_tag,
                node_modules_key,
                &overrides,
                &source,
            )?
        }
        "snapshot_restore" => {
            let store = opt_path_arg(args, "store").unwrap_or_else(default_snapshot_store_dir);
            let untrusted_pr = args["untrusted_pr"].as_bool().unwrap_or(false);
            let kind = parse_dep_kind(req_str_arg(
                args,
                "kind",
                "xcloom_frameworks(snapshot_restore)",
            )?)?;
            let repo_dir = req_path_arg(args, "repo_dir", "xcloom_frameworks(snapshot_restore)")?;
            let lockfile = req_path_arg(args, "lockfile", "xcloom_frameworks(snapshot_restore)")?;
            let target = req_path_arg(args, "target", "xcloom_frameworks(snapshot_restore)")?;
            let env_tag = opt_str_arg(args, "env_tag");
            let display_path = opt_str_arg(args, "display_path");
            let node_modules_key = opt_str_arg(args, "node_modules_key");
            execute_snapshot_restore(
                &store,
                untrusted_pr,
                kind,
                &repo_dir,
                &lockfile,
                display_path,
                env_tag,
                node_modules_key,
                &overrides,
                &target,
            )?
        }
        "snapshot_verify" => {
            let dir = req_path_arg(args, "dir", "xcloom_frameworks(snapshot_verify)")?;
            let lockfile = req_path_arg(args, "lockfile", "xcloom_frameworks(snapshot_verify)")?;
            let store = opt_path_arg(args, "store").unwrap_or_else(default_snapshot_store_dir);
            let untrusted_pr = args["untrusted_pr"].as_bool().unwrap_or(false);
            execute_snapshot_verify(&store, untrusted_pr, &dir, &lockfile)?
        }
        "snapshot_gc" => {
            let store = opt_path_arg(args, "store").unwrap_or_else(default_snapshot_store_dir);
            let untrusted_pr = args["untrusted_pr"].as_bool().unwrap_or(false);
            let max_bytes = args["max_bytes"]
                .as_u64()
                .unwrap_or(DEFAULT_SNAPSHOT_GC_MAX_BYTES);
            execute_snapshot_gc(&store, untrusted_pr, max_bytes)?
        }
        other => bail!(
            "xcloom_frameworks unknown action '{other}'; expected one of: detect | env | prepare | snapshot_capture | snapshot_restore | snapshot_verify | snapshot_gc"
        ),
    };
    Ok(serde_json::to_string_pretty(&report)?)
}

fn opt_str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args[key].as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn opt_path_arg(args: &Value, key: &str) -> Option<PathBuf> {
    opt_str_arg(args, key).map(PathBuf::from)
}

fn req_str_arg<'a>(args: &'a Value, key: &str, ctx: &str) -> Result<&'a str> {
    args[key]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{ctx} requires `{key}`"))
}

fn req_path_arg(args: &Value, key: &str, ctx: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(req_str_arg(args, key, ctx)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cli;
    use clap::Parser;
    use std::fs;
    use tempfile::TempDir;

    fn make_rn_repo(root: &Path) {
        fs::create_dir_all(root.join("ios")).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"sample-rn","dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
        )
        .unwrap();
        fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        fs::write(root.join("ios/Podfile"), "platform :ios, '18.0'\n").unwrap();
        fs::write(root.join("ios/Podfile.lock"), "PODS:\n  - React (0.79.0)\n").unwrap();
    }

    #[test]
    fn cli_parses_all_frameworks_subcommands() {
        for argv in [
            &[
                "xcloom",
                "frameworks",
                "detect",
                "--repo",
                "/tmp/r",
                "--json",
            ][..],
            &["xcloom", "frameworks", "env", "--repo", "/tmp/r", "--json"][..],
            &[
                "xcloom",
                "frameworks",
                "prepare",
                "--repo",
                "/tmp/r",
                "--dry-run",
                "--untrusted-pr",
                "--timeout-secs",
                "120",
                "--json",
            ][..],
            &[
                "xcloom",
                "frameworks",
                "prepare",
                "--repo",
                "/tmp/r",
                "--allow-repo-shell-hooks",
            ][..],
            &[
                "xcloom",
                "frameworks",
                "snapshot",
                "capture",
                "--kind",
                "pods",
                "--lockfile",
                "/tmp/Podfile.lock",
                "--source",
                "/tmp/Pods",
                "--env-tag",
                "ios-xcode26",
            ][..],
            &[
                "xcloom",
                "frameworks",
                "snapshot",
                "capture",
                "--kind",
                "pods",
                "--repo",
                "/tmp/r",
                "--lockfile",
                "/tmp/r/ios/Podfile.lock",
                "--source",
                "/tmp/r/ios/Pods",
            ][..],
            &[
                "xcloom",
                "frameworks",
                "snapshot",
                "restore",
                "--kind",
                "node_modules",
                "--repo",
                "/tmp",
                "--lockfile",
                "/tmp/pnpm-lock.yaml",
                "--target",
                "/tmp/node_modules",
                "--env-tag",
                "node22",
            ][..],
            &[
                "xcloom",
                "frameworks",
                "snapshot",
                "restore",
                "--kind",
                "node_modules",
                "--repo",
                "/tmp",
                "--lockfile",
                "/tmp/pnpm-lock.yaml",
                "--target",
                "/tmp/node_modules",
            ][..],
            &[
                "xcloom",
                "frameworks",
                "snapshot",
                "verify",
                "--dir",
                "/tmp/Pods",
                "--lockfile",
                "/tmp/Podfile.lock",
                "--store",
                "/tmp/store",
            ][..],
            &[
                "xcloom",
                "frameworks",
                "snapshot",
                "gc",
                "--max-bytes",
                "1024",
            ][..],
        ] {
            Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn mcp_frameworks_detect_env_prepare_dry_run_and_snapshot_lifecycle() {
        let td = TempDir::new().unwrap();
        let repo = td.path().join("rn-app");
        make_rn_repo(&repo);

        // 1. detect
        let detected: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "detect",
                "repo_dir": repo,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(detected["ok"], true);
        assert_eq!(detected["framework"], "react_native");
        assert_eq!(detected["detection"]["js_package_manager"], "pnpm");
        assert!(
            detected["detection"]["missing_prerequisites"]
                .as_array()
                .unwrap()
                .len()
                >= 2
        );

        // 2. env
        let env_rep: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "env",
                "repo_dir": repo,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(env_rep["ok"], true);
        assert_eq!(env_rep["framework"], "react_native");
        assert!(env_rep["env"]["vars"]["PATH"].is_string());
        assert_eq!(env_rep["env"]["vars"]["LANG"], "en_US.UTF-8");

        // 3. prepare --dry-run
        let prep_rep: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "prepare",
                "repo_dir": repo,
                "dry_run": true,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(prep_rep["ok"], true);
        assert_eq!(prep_rep["status"], "dry_run");
        assert_eq!(prep_rep["dry_run"], true);
        let steps = prep_rep["plan"]["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0]["program"], "pnpm");
        assert_eq!(steps[1]["program"], "pod");

        // 4. snapshot capture -> restore -> verify -> tamper -> verify(false) -> gc
        let store_dir = td.path().join("snap-store");
        let src_pods = td.path().join("src-pods");
        fs::create_dir_all(src_pods.join("React")).unwrap();
        fs::write(src_pods.join("React/React.h"), "// react header\n").unwrap();
        fs::write(
            src_pods.join("Manifest.lock"),
            "PODS:\n  - React (0.79.0)\n",
        )
        .unwrap();
        let lockfile = repo.join("ios/Podfile.lock");

        let cap: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_capture",
                "store": store_dir,
                "kind": "pods",
                "lockfile": lockfile,
                "source": src_pods,
                "env_tag": "ios-xcode26.4",
                "display_path": "ios/Podfile.lock",
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cap["ok"], true);
        assert_eq!(cap["outcome"]["file_count"], 2);

        let restored_pods = repo.join("ios/Pods");
        let rest: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_restore",
                "store": store_dir,
                "kind": "pods",
                "repo_dir": repo,
                "lockfile": lockfile,
                "target": restored_pods,
                "env_tag": "ios-xcode26.4",
                "display_path": "ios/Podfile.lock",
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rest["ok"], true);
        assert_eq!(rest["hit"], true);
        assert!(restored_pods.join("React/React.h").is_file());

        let ver_ok: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_verify",
                "dir": restored_pods,
                "lockfile": lockfile,
                "store": store_dir,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ver_ok["ok"], true);
        assert_eq!(ver_ok["valid"], true);
        assert_eq!(ver_ok["stamp"]["lockfile_path"], "ios/Podfile.lock");
        assert!(ver_ok["stamp"]["tree_digest"].is_string());
        assert!(ver_ok["stamp"]["canonical_target_path"].is_string());

        // Tamper with a restored file -> verify must report ok=false and valid=false.
        fs::write(restored_pods.join("React/React.h"), "// modified\n").unwrap();
        let ver_bad: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_verify",
                "dir": restored_pods,
                "lockfile": lockfile,
                "store": store_dir,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ver_bad["ok"], false);
        assert_eq!(ver_bad["valid"], false);
        assert!(ver_bad["stamp"].is_null());

        // GC with max_bytes=0 evicts the stored snapshot.
        let gc: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_gc",
                "store": store_dir,
                "max_bytes": 0,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(gc["ok"], true);
        assert_eq!(gc["report"]["remaining_snapshots"], 0);
        assert_eq!(gc["report"]["evicted_keys"].as_array().unwrap().len(), 1);

        // Unknown action fails cleanly.
        let err = run_mcp_frameworks(&json!({"action": "bogus"}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown action"));
    }

    #[test]
    fn p0_04_1_mcp_frameworks_annotations_are_destructive_and_open_world() {
        let tools = crate::mcp_server::mcp_tools_schema();
        let fw = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "xcloom_frameworks")
            .expect("xcloom_frameworks tool must be registered in MCP schema");
        assert_eq!(fw["annotations"]["destructiveHint"], true);
        assert_eq!(fw["annotations"]["openWorldHint"], true);
        assert_eq!(fw["annotations"]["readOnlyHint"], false);
    }

    #[tokio::test]
    async fn p0_04_1_mcp_prepare_refuses_untrusted_podfile_by_default() {
        let td = TempDir::new().unwrap();
        let repo = td.path().join("rn-app");
        make_rn_repo(&repo);

        // Without allow_repo_shell_hooks=true, MCP prepare MUST refuse Podfile execution.
        let err = run_mcp_frameworks(&json!({
            "action": "prepare",
            "repo_dir": repo,
            "dry_run": false,
        }))
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("refused by trust policy"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn p0_04_2_and_04_3_and_04_4_mcp_and_cli_security_guards() {
        let td = TempDir::new().unwrap();
        let repo = td.path().join("rn-app");
        make_rn_repo(&repo);
        let store_dir = td.path().join("snap-store");
        let lockfile = repo.join("ios/Podfile.lock");

        let src_pods = td.path().join("src-pods");
        fs::create_dir_all(src_pods.join("React")).unwrap();
        fs::write(src_pods.join("React/React.h"), "// react header\n").unwrap();
        fs::write(
            src_pods.join("Manifest.lock"),
            "PODS:\n  - React (0.79.0)\n",
        )
        .unwrap();

        // Untrusted PR builds may neither read nor write the snapshot store via MCP.
        for bad_req in [
            json!({
                "action": "snapshot_capture",
                "store": store_dir,
                "untrusted_pr": true,
                "kind": "pods",
                "lockfile": lockfile,
                "source": src_pods,
                "env_tag": "ios-xcode26.4",
            }),
            json!({
                "action": "snapshot_restore",
                "store": store_dir,
                "untrusted_pr": true,
                "kind": "pods",
                "repo_dir": repo,
                "lockfile": lockfile,
                "target": repo.join("ios/Pods"),
                "env_tag": "ios-xcode26.4",
            }),
            json!({
                "action": "snapshot_verify",
                "store": store_dir,
                "untrusted_pr": true,
                "dir": repo.join("ios/Pods"),
                "lockfile": lockfile,
            }),
            json!({
                "action": "snapshot_gc",
                "store": store_dir,
                "untrusted_pr": true,
                "max_bytes": 0,
            }),
        ] {
            let err_untrusted = run_mcp_frameworks(&bad_req).await.unwrap_err();
            assert!(
                format!("{err_untrusted:#}")
                    .contains("untrusted builds may neither read nor write"),
                "unexpected untrusted snapshot error: {err_untrusted:#}"
            );
        }

        // Capture legitimately as trusted.
        run_mcp_frameworks(&json!({
            "action": "snapshot_capture",
            "store": store_dir,
            "kind": "pods",
            "lockfile": lockfile,
            "source": src_pods,
            "env_tag": "ios-xcode26.4",
        }))
        .await
        .unwrap();

        // 04-2: restoring onto simulated ~/Documents outside repo_dir MUST fail without deleting files.
        let docs = td.path().join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("secret.txt"), "keep-me").unwrap();
        let err_docs = run_mcp_frameworks(&json!({
            "action": "snapshot_restore",
            "store": store_dir,
            "kind": "pods",
            "repo_dir": repo,
            "lockfile": lockfile,
            "target": docs,
            "env_tag": "ios-xcode26.4",
        }))
        .await
        .unwrap_err();
        assert!(
            format!("{err_docs:#}").contains("unsafe snapshot restore target"),
            "unexpected restore guard error: {err_docs:#}"
        );
        assert_eq!(
            fs::read_to_string(docs.join("secret.txt")).unwrap(),
            "keep-me"
        );

        // Restore legitimately inside repo, then verify CLI verify exits non-zero on lockfile change (04-4).
        let restored_pods = repo.join("ios/Pods");
        run_mcp_frameworks(&json!({
            "action": "snapshot_restore",
            "store": store_dir,
            "kind": "pods",
            "repo_dir": repo,
            "lockfile": lockfile,
            "target": restored_pods,
            "env_tag": "ios-xcode26.4",
        }))
        .await
        .unwrap();

        // CLI verify succeeds while lockfile matches.
        run_frameworks_sub(
            FrameworksSub::Snapshot {
                sub: FrameworkSnapshotSub::Verify {
                    dir: restored_pods.clone(),
                    lockfile: lockfile.clone(),
                    store: Some(store_dir.clone()),
                },
            },
            false,
        )
        .unwrap();

        // Mutate lockfile without touching Pods/ -> CLI verify MUST return Err (non-zero exit)!
        fs::write(&lockfile, "PODS:\n  - React (0.80.0)\n").unwrap();
        let err_verify = run_frameworks_sub(
            FrameworksSub::Snapshot {
                sub: FrameworkSnapshotSub::Verify {
                    dir: restored_pods,
                    lockfile,
                    store: Some(store_dir),
                },
            },
            false,
        )
        .unwrap_err();
        assert!(
            err_verify
                .to_string()
                .contains("snapshot stamp verification failed"),
            "expected non-zero CLI error on lockfile drift, got {err_verify}"
        );
    }

    fn write_exec_script(path: &Path, body: &str) {
        xcloom_test_support::write_cached_stub_script(path, body);
    }

    #[tokio::test]
    async fn p2_04_5_cli_and_mcp_snapshot_keys_auto_derive_env_tag_and_v2_inputs() {
        let td = TempDir::new().unwrap();
        let repo = td.path().join("rn-v2-app");
        make_rn_repo(&repo);
        fs::write(
            repo.join("package.json"),
            r#"{"name":"sample-rn","scripts":{"postinstall":"patch-package"},"dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
        )
        .unwrap();
        fs::create_dir_all(repo.join("patches")).unwrap();
        fs::write(
            repo.join("patches/react-native+0.79.0.patch"),
            "diff --git a/a b/a\n+v1\n",
        )
        .unwrap();

        let store_dir = td.path().join("snap-store");
        let src_nm = td.path().join("src-nm");
        fs::create_dir_all(src_nm.join("react")).unwrap();
        fs::create_dir_all(src_nm.join(".pnpm")).unwrap();
        fs::write(src_nm.join("react/index.js"), "module.exports = 1;\n").unwrap();
        fs::write(src_nm.join(".pnpm/lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

        let src_pods = td.path().join("src-pods");
        fs::create_dir_all(src_pods.join("React")).unwrap();
        fs::write(src_pods.join("React/React.h"), "// react\n").unwrap();
        fs::write(
            src_pods.join("Manifest.lock"),
            "PODS:\n  - React (0.79.0)\n",
        )
        .unwrap();

        // Fixed tool path whose reported version changes from v22.3.0 to v22.11.0.
        let fake_node = td.path().join("tools/bin/node");
        let fake_pod = td.path().join("tools/bin/pod");
        write_exec_script(&fake_node, "#!/bin/sh\necho v22.3.0\n");
        write_exec_script(&fake_pod, "#!/bin/sh\necho 1.16.2\n");

        let js_lock = repo.join("pnpm-lock.yaml");
        let pod_lock = repo.join("ios/Podfile.lock");

        // 1. Auto env_tag via MCP (env_tag omitted): captures node_modules under Node v22.3.0.
        let cap_nm_v22_3: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_capture",
                "store": store_dir,
                "repo_dir": repo,
                "kind": "node_modules",
                "lockfile": js_lock,
                "source": src_nm,
                "node_override": fake_node,
                "pod_override": fake_pod,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        let nm_key_v22_3 = cap_nm_v22_3["key"]["key"].as_str().unwrap().to_string();
        let resolved_tag_v22_3 = cap_nm_v22_3["resolved_env_tag"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(resolved_tag_v22_3.starts_with("env-"));

        // Explicit `env_tag: "auto"` produces the exact same key and hits on restore.
        let rest_nm_auto: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_restore",
                "store": store_dir,
                "repo_dir": repo,
                "kind": "node_modules",
                "lockfile": js_lock,
                "target": repo.join("node_modules"),
                "env_tag": "auto",
                "node_override": fake_node,
                "pod_override": fake_pod,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rest_nm_auto["hit"], true);
        assert_eq!(
            rest_nm_auto["key"]["key"].as_str(),
            Some(nm_key_v22_3.as_str())
        );

        // Same tool path reporting v22.11.0 MUST produce a DIFFERENT snapshot key and miss v22.3.0!
        write_exec_script(&fake_node, "#!/bin/sh\necho v22.11.0\n");
        let rest_nm_v22_11: Value = serde_json::from_str(
            &run_mcp_frameworks(&json!({
                "action": "snapshot_restore",
                "store": store_dir,
                "repo_dir": repo,
                "kind": "node_modules",
                "lockfile": js_lock,
                "target": repo.join("node_modules"),
                "node_override": fake_node,
                "pod_override": fake_pod,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        let nm_key_v22_11 = rest_nm_v22_11["key"]["key"].as_str().unwrap().to_string();
        assert_eq!(rest_nm_v22_11["hit"], false);
        assert_ne!(
            nm_key_v22_3, nm_key_v22_11,
            "same tool path reporting v22.3.0 vs v22.11.0 must produce distinct snapshot keys"
        );
        assert_ne!(
            resolved_tag_v22_3,
            rest_nm_v22_11["resolved_env_tag"].as_str().unwrap()
        );

        // Restore v22.3.0 for remaining delta checks via CLI helper (`execute_snapshot_capture`).
        write_exec_script(&fake_node, "#!/bin/sh\necho v22.3.0\n");
        let overrides = ToolOverrides {
            node: Some(fake_node.clone()),
            pod: Some(fake_pod.clone()),
            ..ToolOverrides::default()
        };

        // 2. Changing a file under `patches/` MUST produce a DIFFERENT snapshot key.
        fs::write(
            repo.join("patches/react-native+0.79.0.patch"),
            "diff --git a/a b/a\n+v2\n",
        )
        .unwrap();
        let cap_nm_patch = execute_snapshot_capture(
            &store_dir,
            false,
            DepKind::NodeModules,
            Some(&repo),
            &js_lock,
            None,
            None,
            None,
            &overrides,
            &src_nm,
        )
        .unwrap();
        let nm_key_patch = cap_nm_patch["key"]["key"].as_str().unwrap().to_string();
        assert_ne!(
            nm_key_v22_3, nm_key_patch,
            "modifying patches/ must produce a distinct snapshot key"
        );

        // 3. Changing `package.json` `scripts` MUST produce a DIFFERENT snapshot key.
        fs::write(
            repo.join("package.json"),
            r#"{"name":"sample-rn","scripts":{"postinstall":"patch-package && node fix.js"},"dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
        )
        .unwrap();
        let cap_nm_scripts = execute_snapshot_capture(
            &store_dir,
            false,
            DepKind::NodeModules,
            Some(&repo),
            &js_lock,
            None,
            None,
            None,
            &overrides,
            &src_nm,
        )
        .unwrap();
        let nm_key_scripts = cap_nm_scripts["key"]["key"].as_str().unwrap().to_string();
        assert_ne!(
            nm_key_patch, nm_key_scripts,
            "modifying package.json scripts must produce a distinct snapshot key"
        );

        // 4. Changing `node_modules` lockfile (`pnpm-lock.yaml`) MUST produce a DIFFERENT RN `Pods`
        // snapshot key even when `ios/Podfile.lock` is untouched!
        let cap_pods_a = execute_snapshot_capture(
            &store_dir,
            false,
            DepKind::Pods,
            Some(&repo),
            &pod_lock,
            Some("ios/Podfile.lock"),
            None,
            None,
            &overrides,
            &src_pods,
        )
        .unwrap();
        let pods_key_a = cap_pods_a["key"]["key"].as_str().unwrap().to_string();

        fs::write(
            &js_lock,
            "lockfileVersion: '9.0'\n# updated react-native-reanimated\n",
        )
        .unwrap();
        let cap_pods_b = execute_snapshot_capture(
            &store_dir,
            false,
            DepKind::Pods,
            Some(&repo),
            &pod_lock,
            Some("ios/Podfile.lock"),
            None,
            None,
            &overrides,
            &src_pods,
        )
        .unwrap();
        let pods_key_b = cap_pods_b["key"]["key"].as_str().unwrap().to_string();
        assert_ne!(
            pods_key_a, pods_key_b,
            "changing JS lockfile must change RN Pods snapshot key via chained node_modules_key"
        );

        // 5. Explicit `--env-tag <custom>` continues to work cleanly for capture and restore.
        let cap_custom = execute_snapshot_capture(
            &store_dir,
            false,
            DepKind::Pods,
            Some(&repo),
            &pod_lock,
            Some("ios/Podfile.lock"),
            Some("custom-ios-tag"),
            None,
            &overrides,
            &src_pods,
        )
        .unwrap();
        assert_eq!(cap_custom["resolved_env_tag"], "custom-ios-tag");
        let rest_custom = execute_snapshot_restore(
            &store_dir,
            false,
            DepKind::Pods,
            &repo,
            &pod_lock,
            Some("ios/Podfile.lock"),
            Some("custom-ios-tag"),
            None,
            &overrides,
            &repo.join("ios/Pods"),
        )
        .unwrap();
        assert_eq!(rest_custom["hit"], true);
        assert_eq!(rest_custom["key"]["key"], cap_custom["key"]["key"]);
    }

    #[test]
    fn snapshot_verify_invalid_reports_ok_false_and_valid_false_with_cli_error() {
        let td = TempDir::new().unwrap();
        let store_dir = td.path().join("snap-store");
        let dep_dir = td.path().join("Pods");
        fs::create_dir_all(&dep_dir).unwrap();
        let lockfile = td.path().join("Podfile.lock");
        fs::write(&lockfile, "PODS:\n  - React (0.79.0)\n").unwrap();

        let report = execute_snapshot_verify(&store_dir, false, &dep_dir, &lockfile).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(report["valid"], false);
        assert!(report["stamp"].is_null());

        let err = run_frameworks_sub(
            FrameworksSub::Snapshot {
                sub: FrameworkSnapshotSub::Verify {
                    dir: dep_dir,
                    lockfile,
                    store: Some(store_dir),
                },
            },
            true,
        )
        .unwrap_err();
        assert_eq!(crate::output::error_code(&err), "snapshot_verify_failed");
        assert!(crate::output::Output::was_json_emitted());
    }

    #[test]
    fn prepare_dry_run_honors_cli_tool_overrides() {
        let td = TempDir::new().unwrap();
        let repo = td.path().join("rn-repo");
        fs::create_dir_all(repo.join("ios")).unwrap();
        fs::write(
            repo.join("package.json"),
            r#"{"name":"rn-repo","dependencies":{"react-native":"0.79.0"}}"#,
        )
        .unwrap();
        fs::write(repo.join("package-lock.json"), "{}\n").unwrap();
        fs::write(repo.join("ios/Podfile"), "platform :ios, '17.0'\n").unwrap();

        let custom_bin_dir = td.path().join("custom-tools");
        fs::create_dir_all(&custom_bin_dir).unwrap();
        let fake_node_22 = custom_bin_dir.join("node-22");
        let fake_node_20 = custom_bin_dir.join("node-20");
        let fake_pod = custom_bin_dir.join("pod");
        xcloom_test_support::write_cached_stub_script(&fake_node_22, "#!/bin/sh\necho v22.0.0\n");
        xcloom_test_support::write_cached_stub_script(&fake_node_20, "#!/bin/sh\necho v20.0.0\n");
        xcloom_test_support::write_cached_stub_script(&fake_pod, "#!/bin/sh\necho 1.16.2\n");

        let overrides_22 = ToolOverrides {
            node: Some(fake_node_22),
            pod: Some(fake_pod.clone()),
            ..Default::default()
        };
        let overrides_20 = ToolOverrides {
            node: Some(fake_node_20),
            pod: Some(fake_pod),
            ..Default::default()
        };
        let report_22 = execute_prepare_report(
            &repo,
            true,
            None,
            &overrides_22,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap();
        let report_20 = execute_prepare_report(
            &repo,
            true,
            None,
            &overrides_20,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap();
        assert_eq!(report_22["dry_run"], json!(true));
        let tag_22 = report_22["plan"]["snapshot_env_tag"]
            .as_str()
            .expect("prepare --dry-run must populate snapshot_env_tag via plan_prepare_with_env");
        let tag_20 = report_20["plan"]["snapshot_env_tag"]
            .as_str()
            .expect("prepare --dry-run must populate snapshot_env_tag via plan_prepare_with_env");
        assert_ne!(
            tag_22, tag_20,
            "changing CLI --node tool override must change prepare --dry-run snapshot_env_tag"
        );
    }
}
