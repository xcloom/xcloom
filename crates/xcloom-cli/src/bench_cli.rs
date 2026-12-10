//! Built-in self-benchmark (`xcloom bench`) comparing native `xcodebuild` against
//! `xcloom build --local --engine auto` (plus `xcloom hot` when the Direct Engine runs) inside
//! isolated temporary worktrees without mutating the user's repository or Xcode DerivedData.

use crate::output::{CliError, Output};
use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_direct::{
    parse_xcworkspace_project_for_platform, xcscheme::resolve_scheme_blueprint_name, PbxProject,
    SourceLanguage,
};
use xcloom_worker::discover_xcode_target;

/// CLI arguments for `xcloom bench`.
#[derive(Args, Debug, Clone)]
pub struct BenchArgs {
    /// Repository directory to benchmark (never mutated)
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Xcode scheme to benchmark (auto-detected when omitted)
    #[arg(long)]
    pub scheme: Option<String>,
    /// Relative path to a `.swift` file inside the project for 1-line edit & hot-patch rounds (auto-selected when omitted)
    #[arg(long = "edit-file")]
    pub edit_file: Option<PathBuf>,
    /// Number of cold-started rounds to run (clamped to 1..=5)
    #[arg(long, default_value_t = 2)]
    pub rounds: usize,
    /// Target platform to benchmark (`ios-simulator` or `macos`)
    #[arg(long, default_value = "ios-simulator", value_parser = crate::args::PlatformValueParser)]
    pub platform: String,
    /// Print a shareable Markdown report with host metadata and comparison table
    #[arg(long)]
    pub markdown: bool,
    /// Print the benchmark report as JSON
    #[arg(long)]
    pub json: bool,
}

/// Real host and repository metadata captured for transparent benchmark reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchHostMetadata {
    pub model: String,
    pub chip: String,
    pub ram_gb: u64,
    pub macos_version: String,
    pub xcode_version: String,
    pub repo_commit: String,
    pub xcloom_version: String,
}

/// Resolved project container and scheme inside the isolated benchmark worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchProjectTarget {
    pub container_args: Vec<String>,
    pub scheme: String,
}

/// Summary statistics over one or more wall-clock round timings (in seconds).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimingStats {
    pub median_secs: f64,
    pub min_secs: f64,
    pub max_secs: f64,
    pub samples_secs: Vec<f64>,
}

/// One row of the native `xcodebuild` vs `xcloom` benchmark table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchScenarioSummary {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<TimingStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xcloom: Option<TimingStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speedup: Option<f64>,
}

/// Complete structured report produced by `xcloom bench`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchReport {
    pub ok: bool,
    pub repo_name: String,
    pub scheme: String,
    pub platform: String,
    pub edit_file: PathBuf,
    pub rounds: usize,
    pub xcloom_engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_fallback_reason: Option<String>,
    pub hot_benchmarked: bool,
    pub host: BenchHostMetadata,
    pub scenarios: Vec<BenchScenarioSummary>,
}

/// Inputs for a single native `xcodebuild` invocation inside the isolated benchmark sandbox.
///
/// The timed step includes generating the project (`project_generator`, skipped when its stamp
/// shows the project is current), as the `xcloom build` it is compared with generates it too.
#[derive(Debug, Clone)]
pub struct NativeBuildInvocation {
    pub worktree: PathBuf,
    pub state_dir: PathBuf,
    pub container_args: Vec<String>,
    pub scheme: String,
    pub platform: String,
    pub scenario_id: String,
}

/// Inputs for a single `xcloom build --local --engine auto` invocation.
#[derive(Debug, Clone)]
pub struct XcloomBuildInvocation {
    pub worktree: PathBuf,
    pub state_dir: PathBuf,
    pub scheme: String,
    pub platform: String,
    pub scenario_id: String,
}

/// Inputs for a single `xcloom hot --local` invocation.
#[derive(Debug, Clone)]
pub struct XcloomHotInvocation {
    pub worktree: PathBuf,
    pub state_dir: PathBuf,
    pub scheme: String,
    pub platform: String,
    pub edit_file: PathBuf,
}

/// Measured wall-clock duration for a single benchmark step.
#[derive(Debug, Clone, PartialEq)]
pub struct StepTiming {
    pub wall_secs: f64,
}

/// Measured wall-clock duration plus honest engine selection metadata for an `xcloom build` step.
#[derive(Debug, Clone, PartialEq)]
pub struct XcloomBuildTiming {
    pub wall_secs: f64,
    pub engine: String,
    pub engine_fallback_reason: Option<String>,
}

/// Which build a benchmark step timed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchSide {
    Native,
    Xcloom,
}

/// Progress of a running benchmark, reported as it happens so a run of half a minute or more is
/// never silent.
#[derive(Debug, Clone, PartialEq)]
pub enum BenchEvent {
    /// The project and edit file are known; the timed builds start.
    Started {
        scheme: String,
        platform: String,
        rounds: usize,
    },
    /// One timed build finished.
    StepDone {
        round: usize,
        rounds: usize,
        side: BenchSide,
        label: String,
        secs: f64,
    },
}

/// Injectable execution trait so T0 unit tests verify isolation, aggregation, fallback reporting,
/// and Markdown/JSON rendering with zero real `xcodebuild` calls.
pub trait BenchRunner {
    fn preflight_repo(&self, _repo: &Path, _requested_scheme: Option<&str>) -> Result<()> {
        Ok(())
    }
    /// Generate the Xcode project in a fresh worktree the way `xcloom build` does before it
    /// builds (see [`prepare_bench_worktree`]).
    fn prepare_project(&self, _worktree: &Path) -> Result<()> {
        Ok(())
    }
    fn collect_host_metadata(&self, repo: &Path) -> BenchHostMetadata;
    fn detect_project_and_scheme(
        &self,
        worktree: &Path,
        requested_scheme: Option<&str>,
    ) -> Result<BenchProjectTarget>;
    fn run_native_xcodebuild(&self, req: &NativeBuildInvocation) -> Result<StepTiming>;
    fn run_xcloom_build(&self, req: &XcloomBuildInvocation) -> Result<XcloomBuildTiming>;
    fn run_xcloom_hot(&self, req: &XcloomHotInvocation) -> Result<StepTiming>;
}

/// Production [`BenchRunner`] invoking scrubbed `env -i` `/usr/bin/xcodebuild` and the current
/// `xcloom` executable with `XCLOOM_NO_GLOBAL_CAS=1`.
pub struct SystemBenchRunner {
    xcloom_bin: PathBuf,
}

impl SystemBenchRunner {
    pub fn current_exe() -> Result<Self> {
        let exe = std::env::current_exe().context("resolving current xcloom executable path")?;
        Ok(Self { xcloom_bin: exe })
    }
}

fn cmd_stdout_trimmed(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn resolve_git_bin() -> &'static str {
    if Path::new("/usr/bin/git").is_file() {
        "/usr/bin/git"
    } else {
        "git"
    }
}

fn query_host_metadata_macos(repo: &Path) -> BenchHostMetadata {
    let model = cmd_stdout_trimmed("/usr/sbin/sysctl", &["-n", "hw.model"])
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    let chip = cmd_stdout_trimmed("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"])
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let ram_bytes = cmd_stdout_trimmed("/usr/sbin/sysctl", &["-n", "hw.memsize"])
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let ram_gb = (ram_bytes as f64 / (1024.0 * 1024.0 * 1024.0)).round() as u64;
    let macos_version = cmd_stdout_trimmed("/usr/bin/sw_vers", &["-productVersion"])
        .unwrap_or_else(|| "unknown".to_string());
    let xcode_version = cmd_stdout_trimmed("/usr/bin/xcodebuild", &["-version"])
        .map(|raw| raw.lines().collect::<Vec<_>>().join(" / "))
        .unwrap_or_else(|| "unknown".to_string());
    let repo_commit = Command::new(resolve_git_bin())
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "non-git".to_string());

    BenchHostMetadata {
        model,
        chip,
        ram_gb,
        macos_version,
        xcode_version,
        repo_commit,
        xcloom_version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

fn host_arch_str() -> &'static str {
    if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "x86_64"
    }
}

/// The whole environment of every `xcodebuild` and `xcloom` process the benchmark starts. Nothing
/// is inherited from the caller except `DEVELOPER_DIR`, so tokens and credentials in the caller's
/// environment never reach the project's build scripts, and both sides start from the same state.
///
/// - `PATH`: system directories only.
/// - `HOME`, `TMPDIR`: empty per-run directories, so no user cache or preference is reused.
/// - `LANG=C`: tool output in one locale.
/// - `USER`, `LOGNAME`: the login name from the passwd database (never the caller's variables).
///   XcodeGen exits with "Couldn't find current username" without `USER`.
/// - `DEVELOPER_DIR`: the caller's Xcode selection, when set.
/// - `XCLOOM_NO_GLOBAL_CAS`, `XCLOOM_LOCAL_CACHE_DIR`: XCLoom starts with an empty, private cache.
fn bench_child_env(
    state_dir: &Path,
    user: Option<&str>,
    developer_dir: Option<&str>,
) -> Vec<(&'static str, std::ffi::OsString)> {
    let mut env: Vec<(&'static str, std::ffi::OsString)> = vec![
        ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin".into()),
        ("HOME", state_dir.join("home").into()),
        ("TMPDIR", state_dir.join("tmp").into()),
        ("LANG", "C".into()),
        ("XCLOOM_NO_GLOBAL_CAS", "1".into()),
        (
            "XCLOOM_LOCAL_CACHE_DIR",
            state_dir.join("xcloom-cache").into(),
        ),
    ];
    if let Some(user) = user.map(str::trim).filter(|u| !u.is_empty()) {
        env.push(("USER", user.into()));
        env.push(("LOGNAME", user.into()));
    }
    if let Some(dev_dir) = developer_dir.map(str::trim).filter(|d| !d.is_empty()) {
        env.push(("DEVELOPER_DIR", dev_dir.into()));
    }
    env
}

fn scrub_command_env(cmd: &mut Command, state_dir: &Path) -> Result<()> {
    fs::create_dir_all(state_dir.join("home"))?;
    fs::create_dir_all(state_dir.join("tmp"))?;
    let user = xcloom_core::config::real_os_user_name();
    let developer_dir = std::env::var("DEVELOPER_DIR").ok();
    cmd.env_clear().envs(bench_child_env(
        state_dir,
        user.as_deref(),
        developer_dir.as_deref(),
    ));
    Ok(())
}

/// Generate the Xcode project in a benchmark worktree with the mechanism `xcloom build` uses:
/// `.xcloom.json`'s `project_generator` (XcodeGen, Tuist, ...), skipped when its stamp shows the
/// generated project is current. Worktrees are clean checkouts of `HEAD`, where a generated
/// `.xcodeproj` is usually absent because it is in `.gitignore`.
fn prepare_bench_worktree(worktree: &Path, developer_dir: Option<&Path>) -> Result<()> {
    let vcfg = crate::build_flow::load_repo_config_with_fallback(worktree, None, false)?;
    xcloom_worker::prepare_local_project_generator(
        worktree,
        vcfg.as_ref(),
        "build",
        developer_dir,
        false,
        false,
        true,
    )?;
    Ok(())
}

fn caller_developer_dir() -> Option<PathBuf> {
    std::env::var_os("DEVELOPER_DIR")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

fn format_json_cli_failure(out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !stderr.is_empty() {
        return stderr;
    }
    if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
        && let Some(msg) = v["error"]["message"].as_str()
    {
        return msg.to_string();
    }
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

impl BenchRunner for SystemBenchRunner {
    fn preflight_repo(&self, repo: &Path, _requested_scheme: Option<&str>) -> Result<()> {
        if !Path::new("/usr/bin/xcodebuild").is_file() {
            return Err(CliError::err(
                "xcodebuild_not_found",
                "/usr/bin/xcodebuild not found; install Xcode and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer` before running `xcloom bench`",
            ));
        }
        // The same check `xcloom build` makes: a container, a SwiftPM or generator manifest, or a
        // `.xcloom.json` project. The scheme is resolved later in the benchmark's own checkout,
        // after the project has been generated there.
        let vcfg = crate::build_flow::load_repo_config_with_fallback(repo, None, false)?;
        crate::project_detect::require_local_project(repo, vcfg.as_ref(), "bench")?;
        Ok(())
    }

    fn prepare_project(&self, worktree: &Path) -> Result<()> {
        prepare_bench_worktree(worktree, caller_developer_dir().as_deref())
    }

    fn collect_host_metadata(&self, repo: &Path) -> BenchHostMetadata {
        query_host_metadata_macos(repo)
    }

    fn detect_project_and_scheme(
        &self,
        worktree: &Path,
        requested_scheme: Option<&str>,
    ) -> Result<BenchProjectTarget> {
        let (container_args, scheme) =
            discover_xcode_target(worktree, requested_scheme.unwrap_or(""))?;
        Ok(BenchProjectTarget {
            container_args,
            scheme,
        })
    }

    fn run_native_xcodebuild(&self, req: &NativeBuildInvocation) -> Result<StepTiming> {
        let destination = if req.platform.eq_ignore_ascii_case("macos") {
            "platform=macOS"
        } else {
            "generic/platform=iOS Simulator"
        };
        let derived = req.state_dir.join("DerivedData");
        let spm_cache = req.state_dir.join("spm-cache");
        let arch_setting = format!("ARCHS={}", host_arch_str());

        let mut cmd = Command::new("/usr/bin/xcodebuild");
        cmd.current_dir(&req.worktree)
            .arg("build")
            .args(&req.container_args)
            .args([
                "-scheme",
                &req.scheme,
                "-configuration",
                "Debug",
                "-destination",
                destination,
                &format!("-IDECustomDerivedDataLocation={}", derived.display()),
                "-packageCachePath",
                &spm_cache.to_string_lossy(),
                "-skipMacroValidation",
                "-skipPackagePluginValidation",
                "CODE_SIGNING_ALLOWED=NO",
                &arch_setting,
                "ONLY_ACTIVE_ARCH=YES",
            ]);
        scrub_command_env(&mut cmd, &req.state_dir)?;

        let t0 = Instant::now();
        prepare_bench_worktree(&req.worktree, caller_developer_dir().as_deref())?;
        let out = cmd
            .output()
            .with_context(|| format!("running native xcodebuild ({})", req.scenario_id))?;
        let wall_secs = t0.elapsed().as_secs_f64();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let tail: String = stderr
                .lines()
                .chain(stdout.lines())
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "native xcodebuild failed in scenario '{}' ({}):\n{tail}",
                req.scenario_id,
                xcloom_core::process_guard::exit_label(&out.status)
            );
        }
        Ok(StepTiming { wall_secs })
    }

    fn run_xcloom_build(&self, req: &XcloomBuildInvocation) -> Result<XcloomBuildTiming> {
        let mut cmd = Command::new(&self.xcloom_bin);
        cmd.args([
            "build",
            "--local",
            "--engine",
            "auto",
            "--repo",
            &req.worktree.to_string_lossy(),
            "--scheme",
            &req.scheme,
            "--platform",
            &req.platform,
            "--json",
        ]);
        scrub_command_env(&mut cmd, &req.state_dir)?;

        let t0 = Instant::now();
        let out = cmd
            .output()
            .with_context(|| format!("running xcloom build ({})", req.scenario_id))?;
        let wall_secs = t0.elapsed().as_secs_f64();
        if !out.status.success() {
            bail!(
                "xcloom build failed in scenario '{}' ({}): {}",
                req.scenario_id,
                xcloom_core::process_guard::exit_label(&out.status),
                format_json_cli_failure(&out)
            );
        }
        let parsed: Value = serde_json::from_slice(&out.stdout).with_context(|| {
            format!(
                "parsing JSON output from xcloom build ({})",
                req.scenario_id
            )
        })?;
        let engine = parsed["engine"].as_str().unwrap_or("unknown").to_string();
        let fallback = parsed["engine_fallback_reason"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(XcloomBuildTiming {
            wall_secs,
            engine,
            engine_fallback_reason: fallback,
        })
    }

    fn run_xcloom_hot(&self, req: &XcloomHotInvocation) -> Result<StepTiming> {
        let mut cmd = Command::new(&self.xcloom_bin);
        cmd.args([
            "hot",
            "--local",
            "--repo",
            &req.worktree.to_string_lossy(),
            "--scheme",
            &req.scheme,
            "--platform",
            &req.platform,
            "--file",
            &req.edit_file.to_string_lossy(),
            "--json",
        ]);
        scrub_command_env(&mut cmd, &req.state_dir)?;

        let t0 = Instant::now();
        let out = cmd.output().context("running xcloom hot --local")?;
        let wall_secs = t0.elapsed().as_secs_f64();
        if !out.status.success() {
            bail!(
                "xcloom hot failed ({}): {}",
                xcloom_core::process_guard::exit_label(&out.status),
                format_json_cli_failure(&out)
            );
        }
        Ok(StepTiming { wall_secs })
    }
}

/// Clamp `--rounds` cleanly into `1..=5`.
pub fn clamp_bench_rounds(rounds: usize) -> usize {
    rounds.clamp(1, 5)
}

/// Compute median, min, and max for a non-empty timing sample slice.
pub fn summarize_timings(samples: &[f64]) -> Option<TimingStats> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let median_secs = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    };
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    Some(TimingStats {
        median_secs: round2(median_secs),
        min_secs: round2(sorted[0]),
        max_secs: round2(sorted[n - 1]),
        samples_secs: samples.iter().map(|&v| round2(v)).collect(),
    })
}

fn is_bench_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | ".build"
            | "build"
            | "DerivedData"
            | "Pods"
            | "Carthage"
            | ".xcloom"
            | "node_modules"
            | "target"
            | ".swiftpm"
    )
}

fn collect_swift_files_rec(root: &Path, cur: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if is_bench_skipped_dir(name) {
                continue;
            }
            collect_swift_files_rec(root, &p, out);
        } else if meta.is_file()
            && p.extension().and_then(|s| s.to_str()) == Some("swift")
            && let Ok(rel) = p.strip_prefix(root)
        {
            out.push(rel.to_path_buf());
        }
    }
}

fn rank_and_pick_swift_file(worktree: &Path, mut candidates: Vec<PathBuf>) -> Option<PathBuf> {
    if candidates.is_empty() {
        return None;
    }
    let score = |rel: &Path| -> (u8, String) {
        let s = rel.to_string_lossy().to_string();
        let fname = rel
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let is_pkg_manifest = fname == "Package.swift";
        let is_test = s.contains("Tests/")
            || s.contains("UITests/")
            || fname.ends_with("Tests.swift")
            || fname.ends_with("Test.swift");
        let body = fs::read_to_string(worktree.join(rel)).unwrap_or_default();
        let has_main = body.contains("@main") || body.contains("@UIApplicationMain");
        let tier = if is_pkg_manifest {
            4
        } else if is_test {
            3
        } else if has_main {
            2
        } else {
            0
        };
        (tier, s)
    };
    candidates.sort_by_key(|p| score(p));
    candidates.dedup();
    Some(candidates.remove(0))
}

fn collect_compiled_target_swift_files(
    worktree: &Path,
    container_args: &[String],
    scheme: &str,
    platform: &str,
) -> Vec<PathBuf> {
    let apple_plat = if platform.eq_ignore_ascii_case("macos") {
        ApplePlatform::MacOs
    } else {
        ApplePlatform::IosSimulator
    };
    let (kind, rel_container) = match (container_args.first(), container_args.get(1)) {
        (Some(flag), Some(path)) => (flag.as_str(), PathBuf::from(path)),
        _ => return Vec::new(),
    };
    let container_abs = if rel_container.is_absolute() {
        rel_container
    } else {
        worktree.join(&rel_container)
    };
    let (proj, ws_target_hint) = if kind == "-workspace" {
        match parse_xcworkspace_project_for_platform(
            &container_abs,
            Some(worktree),
            Some(scheme),
            "Debug",
            apple_plat,
            None,
        ) {
            Ok(g) => (g.merged_project, g.effective_target_hint),
            Err(_) => return Vec::new(),
        }
    } else if kind == "-project" {
        match PbxProject::parse_xcodeproj_for_platform(&container_abs, "Debug", apple_plat, None) {
            Ok(p) => (p, None),
            Err(_) => return Vec::new(),
        }
    } else {
        return Vec::new();
    };
    let blueprint_hint = ws_target_hint.or_else(|| {
        if kind == "-project" {
            resolve_scheme_blueprint_name(&container_abs, scheme, Some(worktree))
        } else {
            None
        }
    });
    let target = proj
        .targets
        .iter()
        .find(|t| blueprint_hint.as_deref() == Some(t.name.as_str()))
        .or_else(|| {
            proj.targets.iter().find(|t| {
                t.name.eq_ignore_ascii_case(scheme) || t.product_name.eq_ignore_ascii_case(scheme)
            })
        })
        .or_else(|| {
            proj.targets
                .iter()
                .find(|t| t.product_type == "com.apple.product-type.application")
        });
    let Some(target) = target else {
        return Vec::new();
    };
    let canon_wt = fs::canonicalize(worktree).unwrap_or_else(|_| worktree.to_path_buf());
    let mut out = Vec::new();
    for src in &target.sources {
        if src.language != SourceLanguage::Swift || !src.path.is_file() {
            continue;
        }
        if let Ok(rel) = src.path.strip_prefix(worktree) {
            out.push(rel.to_path_buf());
        } else if let Ok(canon_src) = fs::canonicalize(&src.path)
            && let Ok(rel) = canon_src.strip_prefix(&canon_wt)
        {
            out.push(rel.to_path_buf());
        }
    }
    out
}

/// Auto-select a deterministic editable `.swift` source file inside `worktree`, preferring files
/// actually compiled by the resolved Xcode target (so macOS-only or unused `.swift` files are
/// never chosen), and falling back to a repo scan for non-Xcode fixtures.
pub fn auto_select_editable_swift_file_for_target(
    worktree: &Path,
    container_args: &[String],
    scheme: &str,
    platform: &str,
) -> Result<PathBuf> {
    let target_files =
        collect_compiled_target_swift_files(worktree, container_args, scheme, platform);
    if let Some(best) = rank_and_pick_swift_file(worktree, target_files) {
        return Ok(best);
    }
    auto_select_editable_swift_file(worktree)
}

/// Auto-select a deterministic editable `.swift` source file inside `worktree`, skipping tests
/// and `Package.swift` when app source files exist.
pub fn auto_select_editable_swift_file(worktree: &Path) -> Result<PathBuf> {
    let mut all = Vec::new();
    collect_swift_files_rec(worktree, worktree, &mut all);
    rank_and_pick_swift_file(worktree, all).ok_or_else(|| {
        anyhow::anyhow!(
            "no editable `.swift` file found under {} (pass --edit-file <REL_PATH>)",
            worktree.display()
        )
    })
}

const BENCH_TAG_START: &str = "// XCLOOM_BENCH_BODY_BEGIN";
const BENCH_TAG_END: &str = "// XCLOOM_BENCH_BODY_END";

/// Apply a harmless, body-only Swift edit inside the isolated benchmark worktree (never adds
/// stored properties or mutates the user's original repo). Repeated calls update ONLY the body
/// return literal of the private helper function.
pub fn apply_harmless_swift_edit(
    worktree: &Path,
    rel_edit_file: &Path,
    marker: &str,
) -> Result<()> {
    if rel_edit_file.is_absolute()
        || rel_edit_file
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!(
            "--edit-file must be a clean relative path inside the repository (got {})",
            rel_edit_file.display()
        );
    }
    let target = worktree.join(rel_edit_file);
    if !target.is_file() {
        bail!("edit target file does not exist: {}", target.display());
    }
    let existing = fs::read_to_string(&target)
        .with_context(|| format!("reading Swift edit target {}", target.display()))?;
    let snippet = format!(
        "{BENCH_TAG_START}\nprivate func __xcloomBenchMarker() -> String {{ \"{marker}\" }}\n{BENCH_TAG_END}\n"
    );
    let updated = if let (Some(s_idx), Some(e_idx)) =
        (existing.find(BENCH_TAG_START), existing.find(BENCH_TAG_END))
    {
        let after_end = e_idx + BENCH_TAG_END.len();
        let tail = existing[after_end..].trim_start_matches('\n');
        format!("{}{snippet}{tail}", &existing[..s_idx])
    } else if existing.ends_with('\n') {
        format!("{existing}\n{snippet}")
    } else {
        format!("{existing}\n\n{snippet}")
    };
    fs::write(&target, updated)
        .with_context(|| format!("writing Swift edit target {}", target.display()))?;
    Ok(())
}

/// Isolated workspace factory that clones the user's repo once into a temporary directory and
/// spawns detached git worktrees (or APFS `clonefile(2)` copies for non-git repos), guaranteeing
/// zero mutations to the user's repo or `.git/worktrees`.
struct IsolatedBenchSource {
    fixture_dir: PathBuf,
    is_git_clone: bool,
    git_home: PathBuf,
}

impl IsolatedBenchSource {
    fn prepare(user_repo: &Path, temp_root: &Path) -> Result<Self> {
        let fixture_dir = temp_root.join("fixture");
        let git_home = temp_root.join("git-home");
        fs::create_dir_all(&git_home)?;

        let has_git_head = user_repo.join(".git").exists()
            && Command::new(resolve_git_bin())
                .arg("-C")
                .arg(user_repo)
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .is_ok_and(|o| o.status.success());

        if has_git_head {
            let clone_out = Command::new(resolve_git_bin())
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("HOME", &git_home)
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.sshCommand=false",
                    "clone",
                    "--quiet",
                    "--no-hardlinks",
                ])
                .arg(user_repo)
                .arg(&fixture_dir)
                .output();
            if clone_out.is_ok_and(|o| o.status.success()) {
                return Ok(Self {
                    fixture_dir,
                    is_git_clone: true,
                    git_home,
                });
            }
        }

        // Fallback for non-git repos or repos without commits: APFS clonefile(2) / recursive copy.
        clone_or_copy_entry(user_repo, &fixture_dir).with_context(|| {
            format!(
                "cloning {} into isolated benchmark fixture {}",
                user_repo.display(),
                fixture_dir.display()
            )
        })?;
        Ok(Self {
            fixture_dir,
            is_git_clone: false,
            git_home,
        })
    }

    fn materialize_worktree(&self, dst: &Path) -> Result<()> {
        if dst.exists() {
            fs::remove_dir_all(dst)?;
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if self.is_git_clone {
            let _ = Command::new(resolve_git_bin())
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("HOME", &self.git_home)
                .args([
                    "-C",
                    &self.fixture_dir.to_string_lossy(),
                    "worktree",
                    "prune",
                ])
                .output();
            let out = Command::new(resolve_git_bin())
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("HOME", &self.git_home)
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-C",
                    &self.fixture_dir.to_string_lossy(),
                    "worktree",
                    "add",
                    "--quiet",
                    "--detach",
                ])
                .arg(dst)
                .arg("HEAD")
                .output()
                .context("spawning git worktree add --detach inside bench fixture")?;
            if out.status.success() {
                return Ok(());
            }
        }
        clone_or_copy_entry(&self.fixture_dir, dst).with_context(|| {
            format!(
                "cloning isolated bench worktree {} -> {}",
                self.fixture_dir.display(),
                dst.display()
            )
        })
    }
}

/// Execute the full self-benchmark against `runner` inside a temporary isolated directory.
#[cfg(test)]
pub fn run_bench_with_runner(args: &BenchArgs, runner: &dyn BenchRunner) -> Result<BenchReport> {
    run_bench_with_progress(args, runner, &|_| {})
}

/// [`run_bench_with_runner`], reporting each finished step to `on_event` as it happens.
pub fn run_bench_with_progress(
    args: &BenchArgs,
    runner: &dyn BenchRunner,
    on_event: &dyn Fn(BenchEvent),
) -> Result<BenchReport> {
    let repo_real = crate::project_detect::resolve_repo_dir(&args.repo)?;
    let rounds = clamp_bench_rounds(args.rounds);
    let platform = args.platform.trim().to_ascii_lowercase();
    if platform != "ios-simulator" && platform != "macos" {
        return Err(CliError::err(
            "invalid_platform",
            format!(
                "unsupported --platform '{}' for `xcloom bench` (expected `ios-simulator` or `macos`)",
                args.platform
            ),
        ));
    }
    runner.preflight_repo(&repo_real, args.scheme.as_deref())?;

    let host = runner.collect_host_metadata(&repo_real);
    let temp_root = tempfile::Builder::new()
        .prefix("xcloom-bench-")
        .tempdir()
        .context("creating isolated temporary benchmark root")?;
    let run = || -> Result<BenchReport> {
        let source = IsolatedBenchSource::prepare(&repo_real, temp_root.path())?;
        run_bench_rounds(
            args,
            runner,
            &repo_real,
            &source,
            temp_root.path(),
            host,
            rounds,
            platform,
            on_event,
        )
    };
    run().map_err(|err| relabel_bench_error(err, temp_root.path(), &repo_real))
}

/// The benchmark proper, in the isolated `temp_root` (see [`run_bench_with_runner`]).
#[allow(clippy::too_many_arguments)]
fn run_bench_rounds(
    args: &BenchArgs,
    runner: &dyn BenchRunner,
    repo_real: &Path,
    source: &IsolatedBenchSource,
    temp_root: &Path,
    host: BenchHostMetadata,
    rounds: usize,
    platform: String,
    on_event: &dyn Fn(BenchEvent),
) -> Result<BenchReport> {
    // Probe project/scheme and select edit file on an isolated probe copy.
    let probe_wt = temp_root.join("probe-wt");
    source.materialize_worktree(&probe_wt)?;
    runner.prepare_project(&probe_wt).map_err(|err| {
        CliError::err(
            "build_failed",
            format!(
                "could not generate the Xcode project for '{}': {err:#}; run `xcloom build --local --repo {}` to see the generator's output",
                repo_real.display(),
                crate::merge_cli::shell_quote_posix_arg(&repo_real.to_string_lossy()),
            ),
        )
    })?;
    let target = runner
        .detect_project_and_scheme(&probe_wt, args.scheme.as_deref())
        .map_err(|err| probe_detection_error(err, &probe_wt, repo_real, source.is_git_clone))?;
    let edit_file = match args.edit_file {
        Some(ref rel) => {
            if !probe_wt.join(rel).is_file() {
                bail!(
                    "--edit-file '{}' does not exist inside {}",
                    rel.display(),
                    repo_real.display()
                );
            }
            rel.clone()
        }
        None => auto_select_editable_swift_file_for_target(
            &probe_wt,
            &target.container_args,
            &target.scheme,
            &platform,
        )?,
    };

    let scenario_defs = [
        ("cold_wt1", "Cold, empty cache (wt1)"),
        ("no_change_wt1", "No-change rebuild (wt1)"),
        ("new_worktree_wt2", "First build, new worktree (wt2)"),
        ("one_line_edit_wt2", "1-line Swift edit (wt2)"),
        ("hot_patch_wt2", "1-line edit live patch (xcloom hot)"),
    ];
    on_event(BenchEvent::Started {
        scheme: target.scheme.clone(),
        platform: platform.clone(),
        rounds,
    });
    let step_done = |round: usize, side: BenchSide, id: &str, secs: f64| {
        let label = scenario_defs
            .iter()
            .find(|(sid, _)| *sid == id)
            .map_or(id, |(_, label)| *label);
        on_event(BenchEvent::StepDone {
            round,
            rounds,
            side,
            label: label.to_string(),
            secs,
        });
    };
    let mut native_samples: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    let mut xcloom_samples: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    let mut observed_engine = String::new();
    let mut observed_fallback: Option<String> = None;
    let mut hot_benchmarked = false;
    let mut record_engine = |engine: &str, fallback: Option<String>| {
        if observed_engine.is_empty() || !engine.eq_ignore_ascii_case("direct") {
            observed_engine = engine.to_string();
        }
        if let Some(reason) = fallback {
            observed_fallback = Some(reason);
        }
    };

    for round in 1..=rounds {
        let round_dir = temp_root.join(format!("round-{round}"));
        let run_xcloom_first = round % 2 == 0;

        let mut run_native = || -> Result<()> {
            // Native xcodebuild (fresh empty DerivedData + SPM cache per round).
            let native_state = round_dir.join("state-native");
            let native_wt1 = round_dir.join("native-wt1");
            let native_wt2 = round_dir.join("native-wt2");
            source.materialize_worktree(&native_wt1)?;
            for (sid, wt) in [("cold_wt1", &native_wt1), ("no_change_wt1", &native_wt1)] {
                let t = runner.run_native_xcodebuild(&NativeBuildInvocation {
                    worktree: wt.clone(),
                    state_dir: native_state.clone(),
                    container_args: target.container_args.clone(),
                    scheme: target.scheme.clone(),
                    platform: platform.clone(),
                    scenario_id: sid.to_string(),
                })?;
                native_samples.entry(sid).or_default().push(t.wall_secs);
                step_done(round, BenchSide::Native, sid, t.wall_secs);
            }
            source.materialize_worktree(&native_wt2)?;
            let t_c = runner.run_native_xcodebuild(&NativeBuildInvocation {
                worktree: native_wt2.clone(),
                state_dir: native_state.clone(),
                container_args: target.container_args.clone(),
                scheme: target.scheme.clone(),
                platform: platform.clone(),
                scenario_id: "new_worktree_wt2".to_string(),
            })?;
            native_samples
                .entry("new_worktree_wt2")
                .or_default()
                .push(t_c.wall_secs);
            step_done(round, BenchSide::Native, "new_worktree_wt2", t_c.wall_secs);
            apply_harmless_swift_edit(
                &native_wt2,
                &edit_file,
                &format!("bench-r{round}-native-d"),
            )?;
            let t_d = runner.run_native_xcodebuild(&NativeBuildInvocation {
                worktree: native_wt2.clone(),
                state_dir: native_state,
                container_args: target.container_args.clone(),
                scheme: target.scheme.clone(),
                platform: platform.clone(),
                scenario_id: "one_line_edit_wt2".to_string(),
            })?;
            native_samples
                .entry("one_line_edit_wt2")
                .or_default()
                .push(t_d.wall_secs);
            step_done(round, BenchSide::Native, "one_line_edit_wt2", t_d.wall_secs);
            Ok(())
        };

        let mut run_xcloom = || -> Result<()> {
            // XCLoom (`--engine auto`, fresh empty local CAS per round, XCLOOM_NO_GLOBAL_CAS=1).
            let xcloom_state = round_dir.join("state-xcloom");
            let xcloom_wt1 = round_dir.join("xcloom-wt1");
            let xcloom_wt2 = round_dir.join("xcloom-wt2");
            source.materialize_worktree(&xcloom_wt1)?;
            for (sid, wt) in [("cold_wt1", &xcloom_wt1), ("no_change_wt1", &xcloom_wt1)] {
                let t = runner.run_xcloom_build(&XcloomBuildInvocation {
                    worktree: wt.clone(),
                    state_dir: xcloom_state.clone(),
                    scheme: target.scheme.clone(),
                    platform: platform.clone(),
                    scenario_id: sid.to_string(),
                })?;
                record_engine(&t.engine, t.engine_fallback_reason);
                xcloom_samples.entry(sid).or_default().push(t.wall_secs);
                step_done(round, BenchSide::Xcloom, sid, t.wall_secs);
            }
            source.materialize_worktree(&xcloom_wt2)?;
            let tx_c = runner.run_xcloom_build(&XcloomBuildInvocation {
                worktree: xcloom_wt2.clone(),
                state_dir: xcloom_state.clone(),
                scheme: target.scheme.clone(),
                platform: platform.clone(),
                scenario_id: "new_worktree_wt2".to_string(),
            })?;
            record_engine(&tx_c.engine, tx_c.engine_fallback_reason);
            xcloom_samples
                .entry("new_worktree_wt2")
                .or_default()
                .push(tx_c.wall_secs);
            step_done(round, BenchSide::Xcloom, "new_worktree_wt2", tx_c.wall_secs);

            apply_harmless_swift_edit(
                &xcloom_wt2,
                &edit_file,
                &format!("bench-r{round}-xcloom-d"),
            )?;
            let tx_d = runner.run_xcloom_build(&XcloomBuildInvocation {
                worktree: xcloom_wt2.clone(),
                state_dir: xcloom_state.clone(),
                scheme: target.scheme.clone(),
                platform: platform.clone(),
                scenario_id: "one_line_edit_wt2".to_string(),
            })?;
            let direct_ran = tx_d.engine.eq_ignore_ascii_case("direct");
            record_engine(&tx_d.engine, tx_d.engine_fallback_reason);
            xcloom_samples
                .entry("one_line_edit_wt2")
                .or_default()
                .push(tx_d.wall_secs);
            step_done(
                round,
                BenchSide::Xcloom,
                "one_line_edit_wt2",
                tx_d.wall_secs,
            );

            if direct_ran {
                apply_harmless_swift_edit(
                    &xcloom_wt2,
                    &edit_file,
                    &format!("bench-r{round}-xcloom-hot"),
                )?;
                let tx_hot = runner.run_xcloom_hot(&XcloomHotInvocation {
                    worktree: xcloom_wt2,
                    state_dir: xcloom_state,
                    scheme: target.scheme.clone(),
                    platform: platform.clone(),
                    edit_file: edit_file.clone(),
                })?;
                xcloom_samples
                    .entry("hot_patch_wt2")
                    .or_default()
                    .push(tx_hot.wall_secs);
                step_done(round, BenchSide::Xcloom, "hot_patch_wt2", tx_hot.wall_secs);
                hot_benchmarked = true;
            }
            Ok(())
        };

        // Alternate native vs xcloom execution order on even rounds to cancel page-cache/thermal bias.
        let quoted_repo = crate::merge_cli::shell_quote_posix_arg(&repo_real.to_string_lossy());
        let native_failed = |err: anyhow::Error| {
            bench_step_error(
                err,
                &format!(
                    "build '{}' with Xcode or `xcodebuild` to see the full log",
                    repo_real.display()
                ),
            )
        };
        let xcloom_failed = |err: anyhow::Error| {
            bench_step_error(
                err,
                &format!("run `xcloom build --local --repo {quoted_repo}` to see the full output"),
            )
        };
        if run_xcloom_first {
            run_xcloom().map_err(xcloom_failed)?;
            run_native().map_err(native_failed)?;
        } else {
            run_native().map_err(native_failed)?;
            run_xcloom().map_err(xcloom_failed)?;
        }
    }

    let mut scenarios = Vec::new();
    for (id, label) in scenario_defs {
        let nat = native_samples.get(id).and_then(|s| summarize_timings(s));
        let xcl = xcloom_samples.get(id).and_then(|s| summarize_timings(s));
        if nat.is_none() && xcl.is_none() {
            continue;
        }
        let speedup = match (&nat, &xcl) {
            (Some(n), Some(x)) if x.median_secs > 0.0 => {
                Some(((n.median_secs / x.median_secs) * 100.0).round() / 100.0)
            }
            _ => None,
        };
        scenarios.push(BenchScenarioSummary {
            id: id.to_string(),
            label: label.to_string(),
            native: nat,
            xcloom: xcl,
            speedup,
        });
    }

    let repo_name = repo_real
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project")
        .to_string();

    Ok(BenchReport {
        ok: true,
        repo_name,
        scheme: target.scheme,
        platform,
        edit_file,
        rounds,
        xcloom_engine: if observed_engine.is_empty() {
            "unknown".to_string()
        } else {
            observed_engine
        },
        engine_fallback_reason: observed_fallback,
        hot_benchmarked,
        host,
        scenarios,
    })
}

/// The error for a checkout of the user's repository in which no project or scheme was found.
/// It names the user's repository, never the benchmark's temporary checkout, and gives one next
/// step. A project that exists in the repository but not in a clean checkout of `HEAD` is the
/// usual XcodeGen/Tuist case: the generated `.xcodeproj` is ignored by git.
fn probe_detection_error(
    err: anyhow::Error,
    probe_wt: &Path,
    repo: &Path,
    is_git_clone: bool,
) -> anyhow::Error {
    let repo_shown = repo.display();
    let checkout_has_project = crate::project_detect::find_container(probe_wt).is_some();
    if checkout_has_project {
        return CliError::err(
            "bench_project_detection_failed",
            format!(
                "could not resolve the Xcode scheme in '{repo_shown}': {}; pass `--scheme <name>`",
                relabel_path_text(&format!("{err:#}"), probe_wt, repo),
            ),
        );
    }
    if is_git_clone {
        let next = if repo.join("Project.swift").is_file() {
            r#"add "project_generator": "tuist generate" to .xcloom.json and commit it"#
        } else if repo.join("project.yml").is_file() || repo.join("project.yaml").is_file() {
            r#"add "project_generator": "xcodegen generate" to .xcloom.json and commit it"#
        } else {
            "commit the Xcode project or Package.swift"
        };
        let uncommitted = crate::project_detect::find_container(repo)
            .and_then(|c| c.path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .map(|name| format!(" ({name} is not committed)"))
            .unwrap_or_default();
        return CliError::err(
            "project_not_found",
            format!(
                "`xcloom bench` builds a clean checkout of HEAD, and HEAD of '{repo_shown}' has no Xcode project{uncommitted}; {next}"
            ),
        );
    }
    CliError::err(
        "project_not_found",
        format!(
            "no Xcode project, workspace or Package.swift found in '{repo_shown}'; run `xcloom bench` inside your app's directory or pass `--repo <dir>`"
        ),
    )
}

/// A failed benchmark build: the tool's message with `next` as the step to take.
fn bench_step_error(err: anyhow::Error, next: &str) -> anyhow::Error {
    CliError::err("build_failed", format!("{err:#}\nnext: {next}"))
}

/// `err` with every path inside the benchmark's temporary checkouts shown as the matching path
/// in the user's repository. The error code is kept.
fn relabel_bench_error(err: anyhow::Error, temp_root: &Path, repo: &Path) -> anyhow::Error {
    let code = err
        .chain()
        .find_map(|e| e.downcast_ref::<CliError>())
        .map(|c| c.code);
    let mut msg = format!("{err:#}");
    for root in bench_checkout_dirs(temp_root) {
        msg = relabel_path_text(&msg, &root, repo);
    }
    match code {
        Some(code) => CliError::err(code, msg),
        None => anyhow::anyhow!(msg),
    }
}

/// The checkouts `run_bench_rounds` creates under `temp_root`, as written and as canonicalized
/// (`/var/...` and `/private/var/...` on macOS).
fn bench_checkout_dirs(temp_root: &Path) -> Vec<PathBuf> {
    let mut roots = vec![temp_root.to_path_buf()];
    if let Ok(canon) = fs::canonicalize(temp_root)
        && canon != temp_root
    {
        roots.push(canon);
    }
    let mut dirs = Vec::new();
    for root in roots {
        dirs.push(root.join("probe-wt"));
        if let Ok(entries) = fs::read_dir(&root) {
            for round in entries.flatten().map(|e| e.path()) {
                if !round
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("round-"))
                {
                    continue;
                }
                for wt in ["native-wt1", "native-wt2", "xcloom-wt1", "xcloom-wt2"] {
                    dirs.push(round.join(wt));
                }
            }
        }
    }
    dirs
}

/// `text` with the directory `from` (as a path prefix) replaced by `to`.
fn relabel_path_text(text: &str, from: &Path, to: &Path) -> String {
    let from = from.to_string_lossy();
    if from.is_empty() {
        return text.to_string();
    }
    text.replace(from.as_ref(), &to.to_string_lossy())
}

fn format_timing_cell(stats: Option<&TimingStats>) -> String {
    match stats {
        Some(s) if s.samples_secs.len() > 1 => {
            format!(
                "`{:.2} s` (`{:.2}-{:.2} s`)",
                s.median_secs, s.min_secs, s.max_secs
            )
        }
        Some(s) => format!("`{:.2} s`", s.median_secs),
        None => "—".to_string(),
    }
}

/// Render a shareable, honest Markdown benchmark report including host metadata, min–max ranges,
/// and exact engine / fallback reason.
pub fn render_bench_markdown(rep: &BenchReport) -> String {
    let mut out = Vec::new();
    out.push(format!(
        "## XCLoom Benchmark: `{}` (scheme `{}`, `{}`)",
        rep.repo_name, rep.scheme, rep.platform
    ));
    out.push(String::new());
    out.push(format!(
        "- **Host:** {} ({}, {} GB RAM) | macOS {} | {} | xcloom `v{}`",
        rep.host.model,
        rep.host.chip,
        rep.host.ram_gb,
        rep.host.macos_version,
        rep.host.xcode_version,
        rep.host.xcloom_version,
    ));
    out.push(format!(
        "- **Setup:** commit `{}` | edit file `{}` | `{}` cold-started round(s) | `XCLOOM_NO_GLOBAL_CAS=1`, scrubbed `env -i`",
        rep.host.repo_commit,
        rep.edit_file.display(),
        rep.rounds,
    ));
    match &rep.engine_fallback_reason {
        Some(reason) => out.push(format!(
            "- **Engine:** `{}` (fallback from `direct`: `{reason}`; `xcloom hot` skipped)",
            rep.xcloom_engine
        )),
        None => out.push(format!(
            "- **Engine:** `{}` (auto-selected)",
            rep.xcloom_engine
        )),
    }
    out.push(String::new());
    out.push(format!(
        "| Scenario | Native `xcodebuild` | `xcloom` (`{}`) | Speedup |",
        rep.xcloom_engine
    ));
    out.push("| --- | ---: | ---: | ---: |".to_string());
    for sc in &rep.scenarios {
        let speedup_s = sc
            .speedup
            .map(|v| format!("`{v:.2}x`"))
            .unwrap_or_else(|| "—".to_string());
        out.push(format!(
            "| {} | {} | {} | {} |",
            sc.label,
            format_timing_cell(sc.native.as_ref()),
            format_timing_cell(sc.xcloom.as_ref()),
            speedup_s,
        ));
    }
    out.join("\n")
}

/// The line printed when the timed builds start.
pub fn render_bench_started(scheme: &str, platform: &str, rounds: usize) -> String {
    let rounds_s = if rounds == 1 {
        "1 round".to_string()
    } else {
        format!("{rounds} rounds")
    };
    format!(
        "xcloom bench: timing {scheme} ({platform}, {rounds_s}) with xcodebuild and xcloom in temporary copies of the repository"
    )
}

/// One line per finished timed build: `  xcodebuild  Cold, empty cache (wt1)   7.79s`, with the
/// round in front when there is more than one.
pub fn render_bench_step(
    round: usize,
    rounds: usize,
    side: BenchSide,
    label: &str,
    secs: f64,
) -> String {
    let side = match side {
        BenchSide::Native => "xcodebuild",
        BenchSide::Xcloom => "xcloom",
    };
    let round_s = if rounds > 1 {
        format!("round {round}/{rounds}  ")
    } else {
        String::new()
    };
    format!("  {round_s}{side:<10}  {label:<36}  {secs:>6.2}s")
}

/// The progress line for `event`.
pub fn render_bench_event(event: &BenchEvent) -> String {
    match event {
        BenchEvent::Started {
            scheme,
            platform,
            rounds,
        } => render_bench_started(scheme, platform, *rounds),
        BenchEvent::StepDone {
            round,
            rounds,
            side,
            label,
            secs,
        } => render_bench_step(*round, *rounds, *side, label, *secs),
    }
}

/// `7.79s`, or `7.79s (7.50-8.10s)` when there is more than one sample.
fn format_terminal_timing(stats: Option<&TimingStats>) -> String {
    match stats {
        Some(s) if s.samples_secs.len() > 1 => format!(
            "{:.2}s ({:.2}-{:.2}s)",
            s.median_secs, s.min_secs, s.max_secs
        ),
        Some(s) => format!("{:.2}s", s.median_secs),
        None => "-".to_string(),
    }
}

/// One line with the measured results that matter most: cold build and 1-line edit as
/// `xcodebuild -> xcloom` medians, and the `xcloom hot` patch time. `None` when none was measured.
pub fn bench_summary_line(rep: &BenchReport) -> Option<String> {
    let find = |id: &str| rep.scenarios.iter().find(|s| s.id == id);
    let mut parts = Vec::new();
    for (id, what) in [
        ("cold_wt1", "cold build"),
        ("one_line_edit_wt2", "1-line edit"),
    ] {
        let Some(sc) = find(id) else { continue };
        if let (Some(n), Some(x), Some(sp)) = (&sc.native, &sc.xcloom, sc.speedup) {
            parts.push(format!(
                "{what} {:.2}s -> {:.2}s ({sp:.2}x)",
                n.median_secs, x.median_secs
            ));
        }
    }
    if let Some(hot) = find("hot_patch_wt2").and_then(|s| s.xcloom.as_ref()) {
        parts.push(format!("xcloom hot patch {:.2}s", hot.median_secs));
    }
    (!parts.is_empty()).then(|| format!("summary (xcodebuild -> xcloom): {}", parts.join(", ")))
}

/// The command that prints the same benchmark as a shareable Markdown table.
pub fn bench_markdown_command(args: &BenchArgs) -> String {
    let mut cmd = String::from("xcloom bench --markdown");
    if args.repo != Path::new(".") {
        cmd.push_str(&format!(
            " --repo {}",
            crate::merge_cli::shell_quote_posix_arg(&args.repo.to_string_lossy())
        ));
    }
    if let Some(scheme) = args.scheme.as_deref().filter(|s| !s.trim().is_empty()) {
        cmd.push_str(&format!(
            " --scheme {}",
            crate::merge_cli::shell_quote_posix_arg(scheme)
        ));
    }
    if let Some(file) = &args.edit_file {
        cmd.push_str(&format!(
            " --edit-file {}",
            crate::merge_cli::shell_quote_posix_arg(&file.to_string_lossy())
        ));
    }
    if args.rounds != 2 {
        cmd.push_str(&format!(" --rounds {}", clamp_bench_rounds(args.rounds)));
    }
    if args.platform != "ios-simulator" {
        cmd.push_str(&format!(" --platform {}", args.platform));
    }
    cmd
}

/// Render a plain terminal summary for `xcloom bench` (without `--markdown` or `--json`).
pub fn render_bench_terminal(rep: &BenchReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "xcloom bench: {} (scheme {}, {}, {} round(s), engine={})",
        rep.repo_name, rep.scheme, rep.platform, rep.rounds, rep.xcloom_engine
    ));
    lines.push(format!(
        "  host: {} ({}, {} GB RAM) | macOS {} | {} | commit {}",
        rep.host.model,
        rep.host.chip,
        rep.host.ram_gb,
        rep.host.macos_version,
        rep.host.xcode_version,
        rep.host.repo_commit,
    ));
    if let Some(ref reason) = rep.engine_fallback_reason {
        lines.push(format!("  engine fallback: {reason} (xcloom hot skipped)"));
    }
    for sc in &rep.scenarios {
        let nat = format_terminal_timing(sc.native.as_ref());
        let xcl = format_terminal_timing(sc.xcloom.as_ref());
        let sp = sc
            .speedup
            .map(|v| format!("{v:.2}x"))
            .unwrap_or_else(|| "-".to_string());
        lines.push(format!(
            "  {:<36} native={:<20} xcloom={:<20} speedup={sp}",
            sc.label, nat, xcl
        ));
    }
    if let Some(summary) = bench_summary_line(rep) {
        lines.push(summary);
    }
    lines.join("\n")
}

/// CLI entrypoint for `xcloom bench`.
pub fn run_bench_cmd(args: BenchArgs, out: Output) -> Result<()> {
    if !cfg!(target_os = "macos") {
        #[cfg(feature = "linux-cross")]
        const UNSUPPORTED_MSG: &str = "xcloom bench requires macOS with Xcode installed (use `xcloom linux-build` for Linux cross-builds)";
        #[cfg(not(feature = "linux-cross"))]
        const UNSUPPORTED_MSG: &str = "xcloom bench requires macOS with Xcode installed";
        return Err(CliError::err("unsupported_platform", UNSUPPORTED_MSG));
    }
    let runner = SystemBenchRunner::current_exe()?;
    let json = out.json_with(args.json);
    // Progress goes to stderr as each build finishes, also in a pipe; `--json` stays quiet.
    let on_event = |event: BenchEvent| {
        if !json {
            eprintln!("{}", render_bench_event(&event));
        }
    };
    let report = run_bench_with_progress(&args, &runner, &on_event)?;
    if json {
        out.emit_json(&report)?;
    } else if args.markdown {
        println!("{}", render_bench_markdown(&report));
    } else {
        println!("{}", render_bench_terminal(&report));
        println!("shareable table: {}", bench_markdown_command(&args));
    }
    Ok(())
}

#[cfg(test)]
#[path = "bench_cli_tests.rs"]
mod tests;
