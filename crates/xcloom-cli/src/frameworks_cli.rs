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

    // Snapshot directories whose generator stamp was already current before `prepare` ran.
    let fresh_gen_dirs = if trust_policy.untrusted_pr {
        Vec::new()
    } else {
        xcloom_worker::local_pipeline::snapshot_fresh_local_generator_dirs(
            repo,
            plan.steps
                .iter()
                .filter(|s| s.name.starts_with("cocoapods-install-"))
                .flat_map(|s| [s.working_dir.clone(), repo.to_path_buf()]),
        )
    };

    match execute_prepare(&plan, &env, exec_config, trust_policy) {
        Ok(outcome) => {
            if outcome
                .steps
                .iter()
                .any(|s| s.step_name.starts_with("cocoapods-install-"))
            {
                for (dir, cfg) in &fresh_gen_dirs {
                    let _ = xcloom_worker::local_pipeline::refresh_local_project_generator_stamp_if_present(dir, cfg);
                }
            }
            Ok(json!({
                "ok": true,
                "status": "completed",
                "dry_run": false,
                "framework": detection.framework,
                "trust_policy": trust_policy,
                "plan": plan,
                "outcome": outcome,
            }))
        }
        Err(PrepareError::UntrustedRepoHooksForbidden {
            step_name, reason, ..
        }) => {
            bail!("prepare step `{step_name}` refused by trust policy: {reason}");
        }
        Err(PrepareError::MissingToolchain { missing }) => {
            bail!(
                "missing required framework toolchain(s): {}",
                serde_json::to_string(&missing).unwrap_or_else(|_| format!("{missing:?}"))
            );
        }
        Err(PrepareError::StepTimedOut(detail)) => {
            bail!(
                "prepare step `{}` timed out: {}",
                detail.step_name,
                serde_json::to_string(&detail).unwrap_or_else(|_| format!("{detail:?}"))
            );
        }
        Err(PrepareError::StepFailed(detail)) => {
            bail!(
                "prepare step `{}` failed: {}",
                detail.step_name,
                serde_json::to_string(&detail).unwrap_or_else(|_| format!("{detail:?}"))
            );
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
#[path = "frameworks_cli_tests.rs"]
mod tests;
