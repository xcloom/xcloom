//! Host environment diagnostics (`xcloom doctor`) and signature chain summaries.

use crate::doctor_render::{render_doctor_human, root_causes, NextStep, RenderOptions};
use crate::output::CliError;
use crate::toolchain_cli;
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_asc::{default_provisioning_cache_dir, AscCredentials};
use xcloom_core::config::{home_dir, ClientConfig};
use xcloom_core::toolchain::{
    developer_dir_from_env, XcodeInstall, COMMAND_LINE_TOOLS_DIR, METAL_TOOLCHAIN_INSTALL_HINT,
};
use xcloom_pack::{has_local_codesign_identity, resolve_local_codesign_identity};
use xcloom_sim::probe_bridge_doctor;
use xcloom_worker::select_developer_dir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DoctorFinding {
    pub(crate) check: String,
    pub(crate) severity: &'static str,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) remediation: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct DoctorHealthSummary {
    pub(crate) ok: bool,
    pub(crate) status: &'static str,
    pub(crate) strict: bool,
    pub(crate) failures: Vec<DoctorFinding>,
    pub(crate) warnings: Vec<DoctorFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct HostToolStatus {
    pub(crate) name: String,
    pub(crate) available: bool,
    pub(crate) path: Option<String>,
    pub(crate) required_for: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) remediation: Option<String>,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_tool_in_path_str(tool: &str, path_env: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(tool);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub(crate) fn probe_host_tools_in(os: &str, path_env: &str) -> Vec<HostToolStatus> {
    let specs: Vec<(&str, &str, &str)> = if os == "macos" {
        vec![
            (
                "git",
                "worktrees, merge drivers, bisect, and affected tests",
                "install Xcode Command Line Tools (`xcode-select --install`) and ensure `/usr/bin` is on PATH",
            ),
            (
                "xcrun",
                "Xcode toolchain, SDK, and Simulator discovery",
                "install Xcode from the App Store and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`, or set `DEVELOPER_DIR`",
            ),
            (
                "xcodebuild",
                "fallback Xcode builds, xcarchive export, and self-benchmarks",
                "install full Xcode (not only CommandLineTools) and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`",
            ),
            (
                "codesign",
                "Apple system signature verification and macOS Keychain signing",
                "install Xcode Command Line Tools (`xcode-select --install`) and ensure `/usr/bin` is on PATH",
            ),
        ]
    } else {
        vec![(
            "git",
            "worktrees, merge drivers, bisect, and affected tests",
            "install git (`apt-get install -y git` or your distro package manager) and ensure it is on PATH",
        )]
    };

    specs
        .into_iter()
        .map(|(name, required_for, remediation)| {
            let found = find_tool_in_path_str(name, path_env);
            let available = found.is_some();
            HostToolStatus {
                name: name.to_string(),
                available,
                path: found.map(|p| p.display().to_string()),
                required_for: required_for.to_string(),
                remediation: (!available).then(|| remediation.to_string()),
            }
        })
        .collect()
}

fn probe_host_tools(os: &str) -> Vec<HostToolStatus> {
    let path_env = std::env::var("PATH").unwrap_or_default();
    probe_host_tools_in(os, &path_env)
}

/// Resolve an Apple developer tool via `/usr/bin/xcrun --find <tool>` (honoring `DEVELOPER_DIR`
/// when provided) so macOS `/usr/bin/*` stubs on CLT-only hosts are not mistakenly treated as
/// working Xcode tools.
fn xcrun_find_tool(tool: &str, dev_dir: &str) -> Option<PathBuf> {
    if !Path::new("/usr/bin/xcrun").is_file() {
        return None;
    }
    let mut cmd = Command::new("/usr/bin/xcrun");
    if !dev_dir.trim().is_empty() {
        cmd.env("DEVELOPER_DIR", dev_dir.trim());
    }
    let out = cmd.args(["--find", tool]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    is_executable_file(&p).then_some(p)
}

/// Read the active developer directory from `/usr/bin/xcode-select -p` (when `DEVELOPER_DIR` is
/// unset or empty). Cached briefly per process to avoid redundant subprocess forks during
/// consecutive doctor/init calls.
fn xcode_select_developer_dir() -> Option<String> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    type CachedDir = (Instant, Option<String>);
    const CACHE_TTL: Duration = Duration::from_secs(10);
    static CACHE: OnceLock<Mutex<Option<CachedDir>>> = OnceLock::new();
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cell.lock()
        && let Some((at, val)) = guard.as_ref()
        && at.elapsed() < CACHE_TTL
    {
        return val.clone();
    }
    let val = Command::new("/usr/bin/xcode-select")
        .arg("-p")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && Path::new(s).is_dir());
    if let Ok(mut guard) = cell.lock() {
        *guard = Some((Instant::now(), val.clone()));
    }
    val
}

/// Verify macOS Xcode-dependent tools (`xcodebuild`, `swiftc`, `clang`, `actool`, `simctl`) using
/// an `xcrun --find`-style resolver so `/usr/bin/*` shims on CLT-only Macs fail honestly.
pub(crate) fn verify_macos_tools_with_xcrun_using<F>(
    host_tools: &mut [HostToolStatus],
    toolchain_compilers: &mut Vec<HostToolStatus>,
    mut find_tool: F,
) where
    F: FnMut(&str) -> Option<PathBuf>,
{
    for tool in host_tools.iter_mut() {
        if tool.name == "xcodebuild" {
            match find_tool("xcodebuild") {
                Some(real_path) => {
                    tool.available = true;
                    tool.path = Some(real_path.display().to_string());
                    tool.remediation = None;
                }
                None => {
                    tool.available = false;
                    tool.path = None;
                    tool.remediation = Some(
                        "install full Xcode (not only CommandLineTools) and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`"
                            .to_string(),
                    );
                }
            }
        }
    }

    for comp in toolchain_compilers.iter_mut() {
        if matches!(comp.name.as_str(), "swiftc" | "clang") {
            match find_tool(&comp.name) {
                Some(real_path) => {
                    comp.available = true;
                    comp.path = Some(real_path.display().to_string());
                    comp.remediation = None;
                }
                None => {
                    comp.available = false;
                    comp.path = None;
                    if comp.remediation.is_none() {
                        comp.remediation = Some(format!(
                            "install Xcode or Xcode Command Line Tools (`xcode-select --install`) and verify `xcrun --find {}` succeeds",
                            comp.name
                        ));
                    }
                }
            }
        }
    }

    for (name, required_for, remediation) in [
        (
            "actool",
            "asset catalog compilation fallback",
            "install full Xcode and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer` so `xcrun --find actool` succeeds",
        ),
        (
            "simctl",
            "iOS Simulator lifecycle, installs, screenshots, and tests",
            "install full Xcode and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer` so `xcrun --find simctl` succeeds",
        ),
    ] {
        if toolchain_compilers.iter().any(|c| c.name == name) {
            continue;
        }
        let found = find_tool(name);
        let available = found.is_some();
        toolchain_compilers.push(HostToolStatus {
            name: name.to_string(),
            available,
            path: found.map(|p| p.display().to_string()),
            required_for: required_for.to_string(),
            remediation: (!available).then(|| remediation.to_string()),
        });
    }
}

/// Count available iOS Simulator runtimes from `xcrun simctl list runtimes -j` JSON output.
pub(crate) fn count_available_ios_simulator_runtimes_json(raw_json: &str) -> Option<usize> {
    let parsed: Value = serde_json::from_str(raw_json).ok()?;
    let runtimes = parsed.get("runtimes")?.as_array()?;
    let count = runtimes
        .iter()
        .filter(|rt| {
            let available = rt
                .get("isAvailable")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !available {
                return false;
            }
            let ident = rt.get("identifier").and_then(Value::as_str).unwrap_or("");
            let platform = rt.get("platform").and_then(Value::as_str).unwrap_or("");
            let name = rt.get("name").and_then(Value::as_str).unwrap_or("");
            platform.eq_ignore_ascii_case("iOS")
                || ident.contains(".iOS-")
                || ident.ends_with(".iOS")
                || name.starts_with("iOS ")
                || name == "iOS"
        })
        .count();
    Some(count)
}

fn probe_ios_simulator_runtimes_count(dev_dir: &str) -> Option<usize> {
    if !Path::new(xcloom_core::simctl_runner::XCRUN_BIN).is_file() {
        return None;
    }
    let mut cmd = xcloom_core::simctl_runner::SimctlCommand::list_runtimes();
    if !dev_dir.trim().is_empty() {
        cmd.env("DEVELOPER_DIR", dev_dir.trim());
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    count_available_ios_simulator_runtimes_json(&String::from_utf8_lossy(&out.stdout))
}

pub(crate) fn probe_macos_compilers_in(path_env: &str, dev_dir: &str) -> Vec<HostToolStatus> {
    let specs = [
        (
            "swiftc",
            "Swift compilation and Direct Engine builds",
            "install Xcode or Xcode Command Line Tools (`xcode-select --install`) and ensure `swiftc` is on PATH or under DEVELOPER_DIR",
        ),
        (
            "clang",
            "C/Objective-C compilation and runtime linking",
            "install Xcode or Xcode Command Line Tools (`xcode-select --install`) and ensure `clang` is on PATH or under DEVELOPER_DIR",
        ),
    ];
    let dev_path = (!dev_dir.trim().is_empty()).then(|| Path::new(dev_dir.trim()));
    specs
        .into_iter()
        .map(|(name, required_for, remediation)| {
            let found = find_tool_in_path_str(name, path_env).or_else(|| {
                let d = dev_path?;
                for rel in [
                    format!("Toolchains/XcodeDefault.xctoolchain/usr/bin/{name}"),
                    format!("usr/bin/{name}"),
                ] {
                    let cand = d.join(rel);
                    if is_executable_file(&cand) {
                        return Some(cand);
                    }
                }
                None
            });
            let available = found.is_some();
            HostToolStatus {
                name: name.to_string(),
                available,
                path: found.map(|p| p.display().to_string()),
                required_for: required_for.to_string(),
                remediation: (!available).then(|| remediation.to_string()),
            }
        })
        .collect()
}

/// What `doctor` found about the repository's `.xcloom.json`.
#[derive(Debug, Default)]
pub(crate) struct RepoConfigHealth {
    /// `None` when there is no config file.
    pub(crate) valid: Option<bool>,
    pub(crate) error: Option<String>,
    /// The edit that fixes the file: the field and its valid values, or the JSON position.
    pub(crate) fix: Option<String>,
    pub(crate) path: Option<PathBuf>,
}

pub(crate) fn inspect_repo_config_health(repo: &Path) -> RepoConfigHealth {
    let mut candidates = Vec::new();
    if let Some(ios_sub) = crate::project_detect::native_ios_subdir(repo) {
        let sub_cfg = ios_sub.join(".xcloom.json");
        if sub_cfg.exists() {
            candidates.push(sub_cfg);
        }
    }
    let root_cfg = repo.join(".xcloom.json");
    if root_cfg.exists() && !candidates.contains(&root_cfg) {
        candidates.push(root_cfg);
    }
    let Some(cfg_path) = candidates.into_iter().next() else {
        return RepoConfigHealth::default();
    };
    let cfg_dir = cfg_path.parent().unwrap_or(repo);
    let (error, fix) = match xcloom_core::config::XCLoomRepoConfig::load_optional(cfg_dir) {
        Ok(_) => (None, None),
        Err(e) => match xcloom_core::config::InvalidRepoConfig::find(&e) {
            Some(invalid) => (Some(invalid.to_string()), Some(invalid.fix())),
            None => (
                Some(format!("cannot read {}: {e:#}", cfg_path.display())),
                None,
            ),
        },
    };
    RepoConfigHealth {
        valid: Some(error.is_none()),
        error,
        fix,
        path: Some(cfg_path),
    }
}

pub(crate) const XCODE_SELECT_FULL_XCODE: &str =
    "sudo xcode-select -s /Applications/Xcode.app/Contents/Developer";

fn command_line_tools_only_message(source: &str, dir: &Path, fix: &str) -> String {
    format!(
        "{source} '{}' selects only the Command Line Tools; xcodebuild, simctl, and the iOS SDKs need a full Xcode (fix: {fix})",
        dir.display()
    )
}

/// Warn when `xcode-select -p` (used by `xcrun` when `DEVELOPER_DIR` is unset) points at the
/// Command Line Tools: `xcrun simctl` and other Xcode-only tools then fail even with Xcode installed.
fn xcode_select_clt_warning(selected: &Path) -> Option<String> {
    let canon = fs::canonicalize(selected).unwrap_or_else(|_| selected.to_path_buf());
    (canon == Path::new(COMMAND_LINE_TOOLS_DIR)).then(|| {
        command_line_tools_only_message(
            "xcode-select",
            selected,
            &format!("`{XCODE_SELECT_FULL_XCODE}`"),
        )
    })
}

fn validate_explicit_developer_dir(explicit: Option<&Path>) -> Option<String> {
    let from_env;
    let target: &Path = match explicit {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => {
            from_env = developer_dir_from_env()?;
            &from_env
        }
    };
    if !target.is_dir() {
        return Some(format!(
            "DEVELOPER_DIR '{}' does not exist or is not a directory",
            target.display()
        ));
    }
    let install = XcodeInstall::from_developer_dir(target);
    if install.as_ref().is_ok_and(|x| x.is_clt_only) {
        return Some(command_line_tools_only_message(
            "DEVELOPER_DIR",
            target,
            &format!("run `unset DEVELOPER_DIR` or `{XCODE_SELECT_FULL_XCODE}`"),
        ));
    }
    let has_xcode_install = install.is_ok();
    let has_clt_tools = target.join("usr/bin/swiftc").is_file()
        || target
            .join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc")
            .is_file();
    if !has_xcode_install && !has_clt_tools {
        return Some(format!(
            "DEVELOPER_DIR '{}' does not point to a valid Xcode or Command Line Tools installation",
            target.display()
        ));
    }
    None
}

pub(crate) fn collect_doctor_report(
    repo_dir: Option<&Path>,
    apps_dir_override: Option<&Path>,
    developer_dir_override: Option<&Path>,
    sdk_override: Option<&Path>,
    host_swift_override: Option<&str>,
) -> Value {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

    let effective_repo = repo_dir.map(Path::to_path_buf).or_else(|| {
        let cwd = std::env::current_dir().ok()?;
        if cwd.join(".xcode-version").is_file() || cwd.join(".xcloom.json").is_file() {
            Some(cwd)
        } else {
            None
        }
    });

    let developer_dir_error = if os == "macos" && apps_dir_override.is_none() {
        validate_explicit_developer_dir(developer_dir_override)
    } else {
        None
    };
    let xcode_select_warning = if os == "macos"
        && apps_dir_override.is_none()
        && developer_dir_override.is_none()
        && developer_dir_from_env().is_none()
    {
        xcode_select_developer_dir().and_then(|d| xcode_select_clt_warning(Path::new(&d)))
    } else {
        None
    };

    let config = effective_repo
        .as_deref()
        .map(inspect_repo_config_health)
        .unwrap_or_default();

    let test_isolated_apps_dir = if apps_dir_override.is_none()
        && developer_dir_override.is_none()
        && xcloom_core::config::is_cargo_test_process()
    {
        Some(std::env::temp_dir().join("xcloom-test-apps-isolated"))
    } else {
        None
    };
    let effective_apps_dir = apps_dir_override.or(test_isolated_apps_dir.as_deref());
    let effective_host_swift =
        host_swift_override.or(test_isolated_apps_dir.as_ref().map(|_| "6.0"));

    let gov = toolchain_cli::collect_version_governance(
        effective_repo.as_deref(),
        effective_apps_dir,
        developer_dir_override,
        sdk_override,
        effective_host_swift,
    );

    let gov_dev_dir = gov["resolved_development_xcode"]["developer_dir"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let dev_dir = if developer_dir_error.is_some() {
        developer_dir_override
            .map(|p| p.display().to_string())
            .or_else(|| developer_dir_from_env().map(|p| p.display().to_string()))
            .unwrap_or_default()
    } else if !gov_dev_dir.is_empty() {
        gov_dev_dir
    } else if os == "macos" && effective_apps_dir.is_none() && developer_dir_override.is_none() {
        select_developer_dir()
    } else {
        String::new()
    };

    // Version, build and major all come from the selected Xcode's `version.plist` (the file
    // `xcodebuild -version` prints from), read once through the toolchain governance report.
    let dev_xc = &gov["resolved_development_xcode"];
    let fallback_install = if developer_dir_error.is_some()
        || dev_xc.is_object()
        || dev_dir.is_empty()
        || apps_dir_override.is_some()
    {
        None
    } else {
        XcodeInstall::from_developer_dir(Path::new(&dev_dir)).ok()
    };
    let dev_xc_str = |key: &str| {
        if developer_dir_error.is_some() {
            return None;
        }
        dev_xc[key]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    let xc_build = dev_xc_str("build_version")
        .or_else(|| {
            fallback_install
                .as_ref()
                .map(|i| i.product_build_version.clone())
        })
        .unwrap_or_default();
    let xc_version = dev_xc_str("version")
        .or_else(|| fallback_install.as_ref().map(|i| i.short_version.clone()))
        .unwrap_or_default();
    let xc_major = xcloom_core::toolchain::SemanticVersion::parse(&xc_version)
        .map(|v| v.major)
        .unwrap_or(0);

    let cas_plugin_supported = (os == "macos" || apps_dir_override.is_some()) && xc_major >= 26;

    let can_probe_host_signing =
        apps_dir_override.is_none() && !xcloom_core::config::is_cargo_test_process();

    let dist_identity = if os == "macos" && can_probe_host_signing {
        resolve_local_codesign_identity("Apple Distribution")
    } else {
        None
    };
    let dev_identity = if os == "macos" && can_probe_host_signing {
        resolve_local_codesign_identity("Apple Development")
    } else {
        None
    };
    let has_dist_cert = dist_identity.is_some()
        || (os == "macos"
            && can_probe_host_signing
            && has_local_codesign_identity("Apple Distribution"));
    let has_dev_cert = dev_identity.is_some()
        || (os == "macos"
            && can_probe_host_signing
            && has_local_codesign_identity("Apple Development"));

    let prov_cache = match apps_dir_override {
        Some(dir) => dir.join("provisioning"),
        None if xcloom_core::config::is_cargo_test_process() => {
            std::env::temp_dir().join("xcloom-test-provisioning-isolated")
        }
        None => default_provisioning_cache_dir(),
    };
    let mut profile_dirs = vec![prov_cache.clone()];
    if os == "macos" && can_probe_host_signing {
        profile_dirs
            .push(home_dir().join("Library/Developer/Xcode/UserData/Provisioning Profiles"));
        profile_dirs.push(home_dir().join("Library/MobileDevice/Provisioning Profiles"));
    }
    let profile_count = profile_dirs
        .iter()
        .filter_map(|d| fs::read_dir(d).ok())
        .flatten()
        .flatten()
        .filter(|e| {
            matches!(
                e.path().extension().and_then(|s| s.to_str()),
                Some("mobileprovision" | "provisionprofile")
            )
        })
        .count();

    let mut xcloom_cached_teams: Vec<String> = Vec::new();
    let mut xcloom_cached_certs = 0usize;
    let mut xcloom_cached_profiles = 0usize;
    // Read-only: a legacy flat store or a corrupt team manifest is reported, not repaired.
    let mut legacy_store_migration_needed = false;
    let mut corrupt_team_manifests: Vec<String> = Vec::new();
    if can_probe_host_signing && prov_cache.is_dir() {
        legacy_store_migration_needed = xcloom_asc::legacy_flat_store_pending(&prov_cache);
        if let Ok(teams) = xcloom_asc::scan_cached_team_ids(&prov_cache) {
            for tid in teams {
                match xcloom_asc::read_team_manifest(&prov_cache, &tid) {
                    Ok(xcloom_asc::TeamManifestRead::Loaded(m)) => {
                        xcloom_cached_certs += m.certs.len();
                        xcloom_cached_profiles += m.profiles.len();
                    }
                    Ok(xcloom_asc::TeamManifestRead::Corrupt(path, _)) => {
                        corrupt_team_manifests.push(path.display().to_string());
                    }
                    _ => {}
                }
                xcloom_cached_teams.push(tid);
            }
        }
    }
    let (kc_valid_identities, kc_unimported_teams) = if os == "macos" && can_probe_host_signing {
        match xcloom_asc::list_keychain_signing_identities(
            &xcloom_asc::KeychainDiscoveryOptions::default(),
        ) {
            Ok(rep) => {
                let valid = rep
                    .identities_by_team
                    .values()
                    .flat_map(|v| v.iter())
                    .filter(|id| !id.expired && id.has_private_key)
                    .count();
                let mut unimported: Vec<String> = rep
                    .identities_by_team
                    .iter()
                    .filter(|(_, v)| {
                        v.iter()
                            .any(|id| !id.expired && id.has_private_key && !id.imported_in_xcloom)
                    })
                    .map(|(tid, _)| tid.clone())
                    .collect();
                unimported.sort();
                (valid, unimported)
            }
            Err(_) => (0, Vec::new()),
        }
    } else {
        (0, Vec::new())
    };
    let signing_store_summary = json!({
        "xcloom_cached_teams": xcloom_cached_teams,
        "xcloom_cached_certs": xcloom_cached_certs,
        "xcloom_cached_profiles": xcloom_cached_profiles,
        "keychain_valid_identities": kc_valid_identities,
        "keychain_unimported_teams": kc_unimported_teams,
        "legacy_store_migration_needed": legacy_store_migration_needed,
        "corrupt_team_manifests": corrupt_team_manifests,
    });

    let bridge_doc = if !can_probe_host_signing {
        xcloom_sim::BridgeDoctorStatus::default()
    } else {
        probe_bridge_doctor()
    };
    let embedded_cas = if !can_probe_host_signing {
        embedded_cas_status(&std::env::temp_dir().join("xcloom-test-cas-l1"))
    } else {
        embedded_cas_status(&crate::resolve_cas_gc_l1_root(""))
    };
    let linux_probe = gov["linux_toolchain"].clone();
    let linux_ready = linux_probe["ready"].as_bool().unwrap_or(false);
    let mut host_tools = probe_host_tools(os);
    let mut toolchain_compilers = if os == "macos" && apps_dir_override.is_none() {
        let path_env = std::env::var("PATH").unwrap_or_default();
        let search_dev_dir = if developer_dir_error.is_some() {
            ""
        } else {
            dev_dir.as_str()
        };
        probe_macos_compilers_in(&path_env, search_dev_dir)
    } else {
        Vec::new()
    };
    if os == "macos" && can_probe_host_signing && apps_dir_override.is_none() {
        let xcrun_dev_dir = if developer_dir_error.is_none() && !dev_dir.trim().is_empty() {
            dev_dir.clone()
        } else {
            xcode_select_developer_dir().unwrap_or_default()
        };
        verify_macos_tools_with_xcrun_using(&mut host_tools, &mut toolchain_compilers, |tool| {
            xcrun_find_tool(tool, &xcrun_dev_dir)
        });
    }
    let host_tools_ready = host_tools.iter().all(|t| t.available);
    let toolchain_compilers_ready = toolchain_compilers.iter().all(|t| t.available);
    let (asc_ready, remote_configured, remote_source) = if !can_probe_host_signing {
        (false, false, None)
    } else {
        let asc = AscCredentials::discover_local();
        let ccfg = ClientConfig::load();
        let cloud_creds = xcloom_core::config::CloudCredentials::load();
        let src = detect_remote_cluster_source(&ccfg, &cloud_creds);
        (asc.is_some(), src.is_some(), src)
    };

    let ios_simulator_runtimes_count = if os == "macos"
        && can_probe_host_signing
        && developer_dir_error.is_none()
        && !xc_build.is_empty()
    {
        probe_ios_simulator_runtimes_count(&dev_dir)
    } else {
        None
    };

    let sim_fleet_summary = if os == "macos" && can_probe_host_signing {
        crate::sim_status_cli::collect_sim_status_report()
            .ok()
            .map(|r| {
                let line = crate::sim_status_cli::format_doctor_one_line_summary(&r);
                json!({
                    "summary": line,
                    "booted_count": r.booted_count,
                    "available_pool_count": r.available_pool_count,
                    "max_concurrent_sims": r.max_concurrent_sims,
                    "max_concurrent_boots": r.max_concurrent_boots,
                    "host_ram_gb": r.host_ram_gb,
                    "budget_source": r.budget_source,
                    "weighted_slots_used_thirds": r.weighted_slots_used_thirds,
                    "active_leases_count": r.active_leases_count,
                    "orphan_xcloom_count": r.orphan_xcloom_count,
                    "foreign_count": r.foreign_count,
                    "total_rss_bytes": r.total_rss_bytes,
                    "builtin_slim_ready": r.builtin_slim_ready,
                    "boot_queue_backend": r.boot_queue_backend,
                })
            })
    } else {
        None
    };

    json!({
        "xcloom_version": env!("CARGO_PKG_VERSION"),
        "os": os,
        "arch": arch,
        "host_tools_ready": host_tools_ready,
        "host_tools": host_tools,
        "toolchain_compilers_ready": toolchain_compilers_ready,
        "toolchain_compilers": toolchain_compilers,
        "config_valid": config.valid,
        "config_error": config.error,
        "config_fix": config.fix,
        "config_path": config.path,
        "developer_dir": dev_dir,
        "developer_dir_error": developer_dir_error,
        "xcode_select_warning": xcode_select_warning,
        "xcode_version": xc_version,
        "xcode_build": xc_build,
        "xcode_major": xc_major,
        "installed_xcodes": gov["installed_xcodes"],
        "xcode_version_lock": gov["xcode_version_lock"],
        "resolved_development_xcode": gov["resolved_development_xcode"],
        "resolved_release_xcode": gov["resolved_release_xcode"],
        "host_swift_version": gov["host_swift_version"],
        "sdk_manifest": gov["sdk_manifest"],
        "swift_sdk_compatibility": gov["swift_sdk_compatibility"],
        "metal_toolchain_installed": gov["metal_toolchain_installed"],
        "metal_toolchain_path": gov["metal_toolchain_path"],
        "metal_toolchain_remediation": gov["metal_toolchain_remediation"],
        "embedded_cas_ready": embedded_cas["ready"],
        "embedded_cas_l1_dir": embedded_cas["l1_dir"],
        "embedded_cas_detail": embedded_cas["detail"],
        "cas_plugin_supported": cas_plugin_supported,
        "local_apple_distribution_key": has_dist_cert,
        "local_apple_distribution_identity": dist_identity,
        "local_apple_development_key": has_dev_cert,
        "local_apple_development_identity": dev_identity,
        "cached_provisioning_profiles": profile_count,
        "provisioning_cache_dir": prov_cache,
        "signing_store_summary": signing_store_summary,
        "asc_api_key_ready": asc_ready,
        "sim_bridge_ready": bridge_doc.sim_bridge_ready,
        "sim_axe_installed": bridge_doc.axe_installed,
        "sim_axe_path": bridge_doc.axe_path,
        "sim_axe_install_hint": bridge_doc.axe_install_hint,
        "macos_ax_trusted": bridge_doc.macos_ax_trusted,
        "macos_ax_hint": bridge_doc.macos_ax_hint,
        "bridge_notes": bridge_doc.notes,
        "ios_simulator_runtimes_count": ios_simulator_runtimes_count,
        "simulator_fleet": sim_fleet_summary,
        "native_macos_bridge_ready": bridge_doc.native_macos_bridge_ready,
        "native_bridge_rebuild_needed": bridge_doc.native_bridge_rebuild_needed,
        "devicectl_ready": bridge_doc.devicectl_ready,
        "linux_cross_ready": linux_ready,
        "linux_toolchain": linux_probe,
        "remote_cluster_configured": remote_configured,
        "remote_cluster_source": remote_source,
    })
}

/// Determine which credential or environment source configures remote/cloud builds.
pub(crate) fn detect_remote_cluster_source(
    ccfg: &ClientConfig,
    cloud_creds: &xcloom_core::config::CloudCredentials,
) -> Option<&'static str> {
    use xcloom_core::config::env_var_compat;
    let set = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let cloud_url = set(env_var_compat("XCLOOM_CLOUD_URL", "VELOX_CLOUD_URL"));
    let legacy_url = set(env_var_compat("XCLOOM_URL", "VELOX_URL"));
    let ssh_host = set(env_var_compat("XCLOOM_SSH_HOST", "VELOX_SSH_HOST"));
    let context = set(std::env::var("XCLOOM_CONTEXT").ok());
    detect_remote_cluster_source_with_env(
        ccfg,
        cloud_creds,
        &RemoteEnv {
            cloud_url: cloud_url.as_deref(),
            legacy_url: legacy_url.as_deref(),
            ssh_host: ssh_host.as_deref(),
            context: context.as_deref().map(str::trim),
        },
    )
}

/// The environment variables that point builds at a remote, read once by
/// [`detect_remote_cluster_source`]; each is `None` when unset or blank.
#[derive(Default)]
pub(crate) struct RemoteEnv<'a> {
    pub(crate) cloud_url: Option<&'a str>,
    pub(crate) legacy_url: Option<&'a str>,
    pub(crate) ssh_host: Option<&'a str>,
    pub(crate) context: Option<&'a str>,
}

/// Pure: reads only its arguments, never `~/.xcloom/cloud.json` or the process environment.
pub(crate) fn detect_remote_cluster_source_with_env(
    ccfg: &ClientConfig,
    cloud_creds: &xcloom_core::config::CloudCredentials,
    env: &RemoteEnv<'_>,
) -> Option<&'static str> {
    if env.cloud_url.is_some() {
        return Some("XCLOOM_CLOUD_URL");
    }
    if !cloud_creds.url.trim().is_empty() && !cloud_creds.token.trim().is_empty() {
        return Some("~/.xcloom/cloud.json");
    }
    if env.legacy_url.is_some() {
        return Some("XCLOOM_URL");
    }
    if env.ssh_host.is_some() {
        return Some("XCLOOM_SSH_HOST");
    }
    if ccfg.names_remote(env.context) {
        return Some("~/.config/xcloom/config.json");
    }
    None
}

/// Whether a build can start the embedded CAS on `l1_dir`: the directory, or the nearest existing
/// parent a build would create it under, is a directory this user can write. Reads only.
pub(crate) fn embedded_cas_status(l1_dir: &Path) -> Value {
    let existing = l1_dir.ancestors().find(|p| p.exists());
    let detail = match existing {
        None => Some(format!("no existing parent of {}", l1_dir.display())),
        Some(p) if !p.is_dir() => Some(format!("{} is not a directory", p.display())),
        Some(p) if !is_writable_dir(p) => Some(format!("{} is not writable", p.display())),
        Some(_) => None,
    };
    json!({
        "ready": detail.is_none(),
        "l1_dir": l1_dir,
        "detail": detail,
    })
}

fn is_writable_dir(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// `.xcloom.json` keys that change what `build`, `test` and `run` do.
const BEHAVIOUR_CONFIG_KEYS: &[&str] = &[
    "slot",
    "project_generator",
    "workspace_root",
    "workspace",
    "project",
    "scheme",
    "platform",
    "team_id",
    "xcode",
    "configuration",
];

/// The `project` section of `doctor --repo`: the project `build` and `test` find there, the
/// scheme they pick without `--scheme`, and the `.xcloom.json` keys that change their behaviour.
/// Fails with the `project_not_found` error `build` and `test` give.
pub(crate) fn collect_doctor_project(repo: &Path) -> Result<Value> {
    use crate::project_detect as pd;
    let config = inspect_repo_config_health(repo);
    if config.valid == Some(false) {
        let root = pd::native_ios_subdir(repo).unwrap_or_else(|| repo.to_path_buf());
        let root = fs::canonicalize(&root).unwrap_or(root);
        let container = pd::find_container_detailed(&root).container;
        return Ok(json!({
            "root": root,
            "container": container.as_ref().map(|c| c.rel.clone()),
            "container_kind": container.as_ref().map(|c| match c.kind {
                pd::ContainerKind::Workspace => "workspace",
                pd::ContainerKind::Project => "project",
            }),
            "swift_package": root.join("Package.swift").is_file(),
            "scheme": Value::Null,
            "scheme_source": Value::Null,
            "scheme_note": Value::Null,
            "config_path": config.path,
            "config_valid": false,
            "config_error": config.error,
            "config_fix": config.fix,
            "config": {},
        }));
    }
    let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional(repo)
        .ok()
        .flatten();
    pd::require_local_project(repo, vcfg.as_ref(), "doctor")?;
    let root = pd::native_ios_subdir(repo).unwrap_or_else(|| repo.to_path_buf());
    let root = fs::canonicalize(&root).unwrap_or(root);
    let container = pd::find_container_detailed(&root).container;
    let configured_scheme = vcfg.as_ref().map(|c| c.scheme.trim()).unwrap_or("");
    let (scheme, scheme_source, scheme_note) = if !configured_scheme.is_empty() {
        (
            Some(configured_scheme.to_string()),
            Some(".xcloom.json"),
            None,
        )
    } else if let Some(c) = &container {
        let mut candidates = pd::discover_shared_scheme_candidates(c);
        let mut source = "shared_scheme_file";
        if candidates.is_empty() {
            candidates = pd::pbxproj_app_target_names(c)
                .into_iter()
                .map(pd::SchemeCandidate::from_pbxproj_app_target)
                .collect();
            source = "pbxproj_app_target";
        }
        let repo_name = root.file_name().and_then(|s| s.to_str()).unwrap_or("");
        match pd::choose_scheme_for_context(
            &candidates,
            c.stem(),
            &[repo_name],
            pd::TargetPlatform::Ios,
        ) {
            Ok(choice) => (
                Some(choice.scheme),
                Some(source),
                choice.warnings.first().cloned(),
            ),
            Err(e) => (None, None, Some(format!("{e}; pass --scheme <name>"))),
        }
    } else if root.join("Package.swift").is_file() {
        // The product `build` picks for a SwiftPM package (`scheme_discovery`, `init`).
        match xcloom_direct::discover_spm_executable_product(&root, None) {
            Ok(product) => (Some(product), Some("swiftpm_executable_product"), None),
            Err(_) => (
                None,
                None,
                Some("Package.swift declares no executable product to build".into()),
            ),
        }
    } else {
        (
            None,
            None,
            Some("no Xcode container; a project generator is used".into()),
        )
    };
    let config_path = root.join(".xcloom.json");
    let config_path = if config_path.is_file() {
        config_path
    } else {
        repo.join(".xcloom.json")
    };
    let config: serde_json::Map<String, Value> = fs::read_to_string(&config_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter(|(k, v)| {
            BEHAVIOUR_CONFIG_KEYS.contains(&k.as_str())
                && !(v.is_null() || v.as_str().is_some_and(str::is_empty))
        })
        .collect();
    Ok(json!({
        "root": root,
        "container": container.as_ref().map(|c| c.rel.clone()),
        "container_kind": container.as_ref().map(|c| match c.kind {
            pd::ContainerKind::Workspace => "workspace",
            pd::ContainerKind::Project => "project",
        }),
        "swift_package": root.join("Package.swift").is_file(),
        "scheme": scheme,
        "scheme_source": scheme_source,
        "scheme_note": scheme_note,
        "config_path": config_path.is_file().then(|| config_path.clone()),
        "config": config,
    }))
}

/// Classify a collected doctor report into critical failures (`FAIL`) vs non-fatal warnings (`WARN`).
///
/// Default `xcloom doctor` exits non-zero only on critical `failures`. Passing `--strict` also
/// fails when any `warnings` are present.
pub(crate) fn evaluate_doctor_health(report: &Value, strict: bool) -> DoctorHealthSummary {
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let os = report["os"].as_str().unwrap_or("");

    if let Some(tools) = report["host_tools"].as_array() {
        for t in tools {
            if t["available"].as_bool() == Some(false) {
                let name = t["name"].as_str().unwrap_or("tool");
                let req = t["required_for"].as_str().unwrap_or("required host tool");
                failures.push(DoctorFinding {
                    check: format!("host_tool:{name}"),
                    severity: "fail",
                    message: format!("required host tool `{name}` not found on PATH ({req})"),
                    remediation: t["remediation"].as_str().map(String::from),
                });
            }
        }
    }

    if let Some(dev_err) = report["developer_dir_error"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        failures.push(DoctorFinding {
            check: "developer_dir".to_string(),
            severity: "fail",
            message: dev_err.to_string(),
            remediation: Some(
                "unset DEVELOPER_DIR or point it to a valid Xcode.app/Contents/Developer directory"
                    .to_string(),
            ),
        });
    } else if os == "macos" && report["xcode_build"].as_str().unwrap_or("").is_empty() {
        failures.push(DoctorFinding {
            check: "xcode".to_string(),
            severity: "fail",
            message: "no usable Xcode installation found".to_string(),
            remediation: Some(
                "install Xcode from the App Store and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`, or set `DEVELOPER_DIR`".to_string(),
            ),
        });
    }

    if os == "macos" {
        if let Some(compilers) = report["toolchain_compilers"].as_array() {
            for c in compilers {
                if c["available"].as_bool() == Some(false) {
                    let name = c["name"].as_str().unwrap_or("compiler");
                    failures.push(DoctorFinding {
                        check: format!("compiler:{name}"),
                        severity: "fail",
                        message: format!(
                            "required Apple toolchain tool `{name}` could not be resolved via `xcrun --find {name}` or DEVELOPER_DIR"
                        ),
                        remediation: c["remediation"].as_str().map(String::from),
                    });
                }
            }
        }
        if report["developer_dir_error"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && !report["xcode_build"].as_str().unwrap_or("").is_empty()
            && report["ios_simulator_runtimes_count"].as_u64() == Some(0)
        {
            failures.push(DoctorFinding {
                check: "ios_simulator_runtimes".to_string(),
                severity: "fail",
                message: "Xcode is installed, but 0 available iOS Simulator runtimes were found"
                    .to_string(),
                remediation: Some(
                    "download an iOS Simulator runtime with `xcodebuild -downloadPlatform iOS`"
                        .to_string(),
                ),
            });
        }
    }

    let invalid_config = [report, &report["project"]]
        .into_iter()
        .find(|r| r["config_valid"].as_bool() == Some(false));
    if let Some(r) = invalid_config {
        let text = |key: &str| r[key].as_str().map(String::from);
        failures.push(DoctorFinding {
            check: "repo_config".to_string(),
            severity: "fail",
            message: text("config_error").unwrap_or_else(|| ".xcloom.json is invalid".to_string()),
            remediation: Some(
                text("config_fix").unwrap_or_else(|| "fix .xcloom.json as the message says".into()),
            ),
        });
    }

    if let Some(msg) = report["xcode_select_warning"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        warnings.push(DoctorFinding {
            check: "xcode_select".to_string(),
            severity: "warn",
            message: msg.to_string(),
            remediation: Some(XCODE_SELECT_FULL_XCODE.to_string()),
        });
    }

    if os == "macos" && report["metal_toolchain_installed"].as_bool() == Some(false) {
        warnings.push(DoctorFinding {
            check: "metal_toolchain".to_string(),
            severity: "warn",
            message: "Metal Toolchain component is not installed".to_string(),
            remediation: report["metal_toolchain_remediation"]
                .as_str()
                .map(String::from)
                .or_else(|| Some(METAL_TOOLCHAIN_INSTALL_HINT.to_string())),
        });
    }

    if report["embedded_cas_ready"].as_bool() == Some(false) {
        let detail = report["embedded_cas_detail"]
            .as_str()
            .unwrap_or("cache directory is not writable");
        warnings.push(DoctorFinding {
            check: "embedded_cas".to_string(),
            severity: "warn",
            message: format!("embedded LLVM CAS cache is unavailable: {detail}"),
            remediation: Some(
                "set XCLOOM_LOCAL_CAS_DIR to a writable directory or fix cache directory permissions"
                    .to_string(),
            ),
        });
    }

    if report["swift_sdk_compatibility"]["compatible"].as_bool() == Some(false) {
        warnings.push(DoctorFinding {
            check: "swift_sdk_compatibility".to_string(),
            severity: "warn",
            message: report["swift_sdk_compatibility"]["warning"]
                .as_str()
                .unwrap_or("host Swift version does not match the selected SDK")
                .to_string(),
            remediation: None,
        });
    }

    if let Some(ss) = report["signing_store_summary"].as_object() {
        if ss
            .get("legacy_store_migration_needed")
            .and_then(Value::as_bool)
            == Some(true)
        {
            warnings.push(DoctorFinding {
                check: "signing_store_layout".to_string(),
                severity: "warn",
                message: "signing store uses legacy flat layout".to_string(),
                remediation: Some(
                    "run `xcloom provision` or a signing build to migrate it to per-team folders"
                        .to_string(),
                ),
            });
        }
        if let Some(corrupt) = ss.get("corrupt_team_manifests").and_then(Value::as_array) {
            for p in corrupt.iter().filter_map(Value::as_str) {
                warnings.push(DoctorFinding {
                    check: "signing_store_manifest".to_string(),
                    severity: "warn",
                    message: format!("signing manifest {p} is not valid JSON"),
                    remediation: None,
                });
            }
        }
    }

    if let Some(notes) = report["bridge_notes"].as_array() {
        for n in notes.iter().filter_map(Value::as_str) {
            if n.starts_with("invalid simulator boot hook") {
                warnings.push(DoctorFinding {
                    check: "simulator_boot_hook".to_string(),
                    severity: "warn",
                    message: n.to_string(),
                    remediation: None,
                });
            }
        }
    }

    if report["simulator_fleet"]["orphan_xcloom_count"]
        .as_u64()
        .unwrap_or(0)
        > 0
    {
        let count = report["simulator_fleet"]["orphan_xcloom_count"]
            .as_u64()
            .unwrap_or(0);
        warnings.push(DoctorFinding {
            check: "simulator_fleet".to_string(),
            severity: "warn",
            message: format!("{count} orphaned xcloom simulator(s) are still booted"),
            remediation: Some("run `xcloom sim lease --reap-once` to shut them down".to_string()),
        });
    }

    if report["project"].is_object()
        && report["project"]["config_valid"].as_bool() != Some(false)
        && report["project"]["scheme"].is_null()
    {
        warnings.push(DoctorFinding {
            check: "project_scheme".to_string(),
            severity: "warn",
            message: "could not automatically detect a default scheme for the project".to_string(),
            remediation: Some("pass `--scheme <name>` or set `scheme` in .xcloom.json".to_string()),
        });
    }

    let native_sim_bridge_ready = report["sim_bridge_ready"].as_bool() == Some(true);
    if os == "macos"
        && !native_sim_bridge_ready
        && report["sim_axe_installed"].as_bool() == Some(false)
    {
        warnings.push(DoctorFinding {
            check: "sim_axe".to_string(),
            severity: "warn",
            message: "native CoreSimulator bridge is unavailable and optional Simulator UI helper `axe` is not installed".to_string(),
            remediation: report["sim_axe_install_hint"].as_str().map(String::from),
        });
    }

    warnings.extend(crate::doctor_cloud::health_findings(report));

    let ok = failures.is_empty() && (!strict || warnings.is_empty());
    let status = if !failures.is_empty() {
        "fail"
    } else if !warnings.is_empty() {
        "warn"
    } else {
        "ok"
    };
    DoctorHealthSummary {
        ok,
        status,
        strict,
        failures,
        warnings,
    }
}

/// Compact doctor health summary embedded into `xcloom init` output (never fails `init`).
pub(crate) fn collect_doctor_summary_for_init(repo_dir: &Path) -> Value {
    let report = collect_doctor_report(Some(repo_dir), None, None, None, None);
    let health = evaluate_doctor_health(&report, false);
    let summary = if !health.failures.is_empty() {
        format!(
            "{} critical issue(s), {} warning(s)",
            health.failures.len(),
            health.warnings.len()
        )
    } else if !health.warnings.is_empty() {
        format!("ready ({} optional warning(s))", health.warnings.len())
    } else {
        "all required checks passed".to_string()
    };
    json!({
        "ok": health.ok,
        "status": health.status,
        "summary": summary,
        "host_tools_ready": report["host_tools_ready"],
        "xcode_version": report["xcode_version"],
        "xcode_build": report["xcode_build"],
        "failures": health.failures,
        "warnings": health.warnings,
    })
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn run_doctor(repo_dir: Option<&Path>, as_json: bool) -> Result<()> {
    run_doctor_with_options(repo_dir, as_json, false)
}

#[cfg(test)]
pub(crate) fn run_doctor_with_options(
    repo_dir: Option<&Path>,
    as_json: bool,
    strict: bool,
) -> Result<()> {
    run_doctor_with_cloud(
        repo_dir,
        DoctorOutput {
            json: as_json,
            verbose: false,
        },
        strict,
        None,
    )
}

/// How `doctor` prints its report.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DoctorOutput {
    pub(crate) json: bool,
    pub(crate) verbose: bool,
}

/// What to run next from `dir`: `build` once `.xcloom.json` exists, `init` when a project is
/// there, otherwise move to the app's folder first.
fn next_step_for(dir: &Path) -> NextStep {
    let has_config = dir.join(".xcloom.json").is_file()
        || crate::project_detect::native_ios_subdir(dir)
            .is_some_and(|sub| sub.join(".xcloom.json").is_file());
    if has_config {
        NextStep::Build
    } else if crate::project_detect::require_local_project(dir, None, "").is_ok() {
        NextStep::Init
    } else {
        NextStep::FindProject
    }
}

/// `doctor` with the live cloud check result from [`crate::doctor_cloud`] (`None`: not run).
pub(crate) fn run_doctor_with_cloud(
    repo_dir: Option<&Path>,
    output: DoctorOutput,
    strict: bool,
    cloud_probe: Option<Value>,
) -> Result<()> {
    let project = repo_dir.map(collect_doctor_project).transpose()?;
    let mut report = collect_doctor_report(repo_dir, None, None, None, None);
    if let Some(project) = project {
        report["project"] = project;
    }
    if let Some(probe) = cloud_probe {
        report["cloud_probe"] = probe;
    }
    let health = evaluate_doctor_health(&report, strict);
    let causes = root_causes(&health);
    let next_step = match repo_dir {
        Some(dir) => next_step_for(dir),
        None => std::env::current_dir()
            .map(|cwd| next_step_for(&cwd))
            .unwrap_or(NextStep::FindProject),
    };
    report["health_status"] = json!(health.status);
    report["strict"] = json!(strict);
    report["failures"] = serde_json::to_value(&health.failures)?;
    report["warnings"] = serde_json::to_value(&health.warnings)?;
    report["root_causes"] = serde_json::to_value(&causes)?;
    let blocked = !health.failures.is_empty() || (strict && !health.warnings.is_empty());
    report["next_step"] = if blocked {
        Value::Null
    } else {
        json!(next_step.text())
    };

    if output.json {
        let failure_summary = if !health.failures.is_empty() {
            let items: Vec<&str> = health.failures.iter().map(|f| f.message.as_str()).collect();
            Some(format!(
                "xcloom doctor found {} critical issue(s): {}",
                health.failures.len(),
                items.join("; ")
            ))
        } else if strict && !health.warnings.is_empty() {
            let items: Vec<&str> = health.warnings.iter().map(|w| w.message.as_str()).collect();
            Some(format!(
                "xcloom doctor --strict found {} warning(s): {}",
                health.warnings.len(),
                items.join("; ")
            ))
        } else {
            None
        };
        let failure_pair = failure_summary.as_deref().map(|msg| ("doctor_failed", msg));
        crate::output::emit_json_report(&report, failure_pair)?;
        if let Some(msg) = failure_summary {
            return Err(CliError::err("doctor_failed", msg));
        }
        return Ok(());
    }

    print!(
        "{}",
        render_doctor_human(
            &report,
            &health,
            &RenderOptions {
                verbose: output.verbose,
                color: crate::term_style::TermEnv::stdout().color(),
                next_step,
            },
        )
    );
    if blocked {
        // The report above names each problem and its one fix. This message only sets the exit
        // status; it avoids the wording `explain` footers match, so no second fix is printed.
        let problems = causes
            .iter()
            .filter(|c| c.severity == "fail" || strict)
            .count();
        return Err(CliError::err(
            "doctor_failed",
            crate::doctor_render::failure_message(problems),
        ));
    }
    Ok(())
}

/// One-line Apple-chain verdict for `xcloom sign` output: a valid signature structure is not the
/// same as a certificate issued by Apple and currently valid.
pub(crate) fn describe_apple_chain(vr: &xcloom_sign::SignatureVerifyReport) -> String {
    if vr.apple_chain_trusted {
        format!("TRUSTED ({})", vr.apple_chain.join(" <- "))
    } else {
        format!(
            "NOT TRUSTED ({})",
            vr.apple_chain_error.as_deref().unwrap_or("unknown reason")
        )
    }
}

pub(crate) fn describe_timestamp(vr: &xcloom_sign::SignatureVerifyReport) -> Option<String> {
    if !vr.has_timestamp {
        return None;
    }
    let crypto = match vr.timestamp_verified {
        Some(true) => "VERIFIED",
        Some(false) => "INVALID",
        None => "UNVERIFIED",
    };
    let chain = match vr.timestamp_apple_chain_trusted {
        Some(true) => "Apple TSA chain TRUSTED".to_string(),
        Some(false) => format!(
            "TSA chain NOT TRUSTED ({})",
            vr.timestamp_error.as_deref().unwrap_or("unknown reason")
        ),
        None => "TSA chain unchecked".to_string(),
    };
    Some(format!("{crypto} ({chain})"))
}

fn is_valid_apple_team_id(raw: &str) -> bool {
    raw.len() == 10 && raw.chars().all(|c| c.is_ascii_alphanumeric())
}

fn parse_team_id_from_project_yml(pyml: &Path) -> Option<String> {
    let txt = fs::read_to_string(pyml).ok()?;
    for line in txt.lines() {
        if let Some((_, rhs)) = line.trim().split_once("DEVELOPMENT_TEAM:") {
            let v = rhs.trim().trim_matches('"').trim_matches('\'');
            if is_valid_apple_team_id(v) {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn parse_team_id_from_pbxproj(pbx: &Path) -> Option<String> {
    let txt = fs::read_to_string(pbx).ok()?;
    for line in txt.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("DEVELOPMENT_TEAM =") {
            let v = rest
                .trim()
                .trim_end_matches(';')
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if is_valid_apple_team_id(v) {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn detect_team_id_in_dir(dir: &Path) -> Option<String> {
    for spec in ["project.yml", "project.yaml"] {
        if let Some(id) = parse_team_id_from_project_yml(&dir.join(spec)) {
            return Some(id);
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return None;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
            && p.file_stem().and_then(|s| s.to_str()) != Some("Pods")
            && let Some(id) = parse_team_id_from_pbxproj(&p.join("project.pbxproj"))
        {
            return Some(id);
        }
    }
    None
}

fn detect_team_id_in_container(container: &crate::project_detect::Container) -> Option<String> {
    match container.kind {
        crate::project_detect::ContainerKind::Project => {
            if let Some(id) = parse_team_id_from_pbxproj(&container.path.join("project.pbxproj")) {
                return Some(id);
            }
            if let Some(parent) = container.path.parent() {
                return detect_team_id_in_dir(parent);
            }
            None
        }
        crate::project_detect::ContainerKind::Workspace => {
            if let Ok(ws) = xcloom_direct::xcworkspace::parse_xcworkspace(&container.path) {
                for proj in ws.projects {
                    if proj.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
                        && proj.file_stem().and_then(|s| s.to_str()) != Some("Pods")
                        && let Some(id) = parse_team_id_from_pbxproj(&proj.join("project.pbxproj"))
                    {
                        return Some(id);
                    }
                }
            }
            if let Some(parent) = container.path.parent() {
                return detect_team_id_in_dir(parent);
            }
            None
        }
    }
}

pub(crate) fn detect_team_id_for_container(
    repo_dir: &Path,
    container: Option<&crate::project_detect::Container>,
) -> String {
    if let Some(c) = container
        && let Some(id) = detect_team_id_in_container(c)
    {
        return id;
    }
    detect_team_id_in_repo(repo_dir)
}

pub(crate) fn detect_team_id_in_repo(repo_dir: &Path) -> String {
    if let Some(id) = detect_team_id_in_dir(repo_dir) {
        return id;
    }
    let search = crate::project_detect::find_container_detailed(repo_dir);
    if let Some(c) = &search.container
        && let Some(id) = detect_team_id_in_container(c)
    {
        return id;
    }
    for sub in crate::project_detect::PROJECT_SEARCH_SUBDIRS {
        let sub_dir = repo_dir.join(sub);
        if sub_dir.is_dir()
            && let Some(id) = detect_team_id_in_dir(&sub_dir)
        {
            return id;
        }
    }
    if let Ok(entries) = fs::read_dir(repo_dir) {
        let mut subdirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let Ok(meta) = fs::symlink_metadata(p) else {
                    return false;
                };
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return false;
                }
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    return false;
                };
                if name.starts_with('.')
                    || name.ends_with(".xcodeproj")
                    || name.ends_with(".xcworkspace")
                {
                    return false;
                }
                let low = name.to_ascii_lowercase();
                !matches!(
                    low.as_str(),
                    "pods"
                        | "deriveddata"
                        | "thirdparty"
                        | "third_party"
                        | "carthage"
                        | "node_modules"
                        | "build"
                        | "target"
                        | "vendor"
                        | "docs"
                        | "scripts"
                )
            })
            .collect();
        subdirs.sort();
        for sd in subdirs {
            if let Some(id) = detect_team_id_in_dir(&sd) {
                return id;
            }
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcloom_test_support::PlistWriteNoSyncExt;

    #[test]
    fn developer_dir_pointing_at_command_line_tools_is_an_error_with_the_fix() {
        let td = tempfile::tempdir().unwrap();
        let clt = td.path().join("CommandLineTools");
        fs::create_dir_all(clt.join("usr/bin")).unwrap();
        fs::write(clt.join("usr/bin/swiftc"), b"").unwrap();

        let err = validate_explicit_developer_dir(Some(&clt))
            .expect("a CLT-only DEVELOPER_DIR must be reported");
        assert!(err.contains("Command Line Tools"), "{err}");
        assert!(err.contains("unset DEVELOPER_DIR"), "{err}");
        assert!(
            err.contains("sudo xcode-select -s /Applications/Xcode.app/Contents/Developer"),
            "{err}"
        );

        let report = json!({
            "os": "macos",
            "developer_dir_error": err,
            "resolved_release_xcode": {
                "version": "0.0",
                "build_version": "",
                "channel": "Release",
                "is_clt_only": true,
            }
        });
        let health = evaluate_doctor_health(&report, false);
        assert!(health.failures.iter().any(|f| f.check == "developer_dir"));
        let xcode = crate::doctor_render::xcode_check(&report);
        assert_eq!(xcode.mark, crate::doctor_render::Mark::Fail);
        assert!(
            !xcode
                .details
                .iter()
                .any(|d| d.starts_with("release builds")),
            "CLT-only DEVELOPER_DIR must not report a Release Xcode: {xcode:?}"
        );
    }

    #[test]
    fn xcode_select_on_command_line_tools_is_a_warning() {
        let warn = xcode_select_clt_warning(Path::new(COMMAND_LINE_TOOLS_DIR))
            .expect("xcode-select on the CLT must warn");
        assert!(warn.contains("sudo xcode-select -s"), "{warn}");
        assert!(!warn.contains("unset DEVELOPER_DIR"), "{warn}");
        let td = tempfile::tempdir().unwrap();
        assert!(xcode_select_clt_warning(td.path()).is_none());

        let report = json!({ "os": "macos", "xcode_select_warning": warn });
        let health = evaluate_doctor_health(&report, false);
        assert!(health.warnings.iter().any(|f| f.check == "xcode_select"));
    }

    #[test]
    fn host_tool_probe_reports_missing_tools_with_remediation_on_empty_path() {
        let mac_missing = probe_host_tools_in("macos", "");
        let names: Vec<&str> = mac_missing.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["git", "xcrun", "xcodebuild", "codesign"]);
        for t in &mac_missing {
            assert!(
                !t.available,
                "tool {} must be missing on empty PATH",
                t.name
            );
            assert!(t.path.is_none());
            assert!(
                t.remediation
                    .as_deref()
                    .is_some_and(|r| !r.trim().is_empty()),
                "missing tool {} must carry remediation hint",
                t.name
            );
        }

        let linux_missing = probe_host_tools_in("linux", "");
        assert_eq!(linux_missing.len(), 1);
        assert_eq!(linux_missing[0].name, "git");
        assert!(!linux_missing[0].available);
        assert!(linux_missing[0]
            .remediation
            .as_deref()
            .is_some_and(|r| r.contains("git")));
    }

    #[cfg(unix)]
    #[test]
    fn host_tool_probe_finds_executable_tools_and_doctor_json_exposes_host_tools() {
        use std::os::unix::fs::PermissionsExt;

        let td = tempfile::tempdir().unwrap();
        let bin = td.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        for tool in ["git", "xcrun", "xcodebuild", "codesign"] {
            let p = bin.join(tool);
            fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let found = probe_host_tools_in("macos", bin.to_str().unwrap());
        assert!(found.iter().all(|t| t.available && t.remediation.is_none()));
        assert!(found
            .iter()
            .all(|t| t.path.as_deref().is_some_and(|p| p.contains("/bin/"))));

        use crate::doctor_render::{host_tools_check, Mark};
        let ok = host_tools_check(&serde_json::to_value(&found).unwrap(), false).unwrap();
        assert_eq!(ok.mark, Mark::Ok);
        assert_eq!(ok.summary, "git, xcrun, xcodebuild, codesign");

        let missing = probe_host_tools_in("macos", "");
        let miss = host_tools_check(&serde_json::to_value(&missing).unwrap(), false).unwrap();
        assert_eq!(miss.mark, Mark::Fail);
        assert_eq!(miss.summary, "missing git, xcrun, xcodebuild, codesign");
        assert_eq!(miss.details.len(), 4, "one detail per tool: {miss:?}");
        // With Xcode missing, xcodebuild and xcrun are explained by it; git and codesign are not.
        let blocked = host_tools_check(&serde_json::to_value(&missing).unwrap(), true).unwrap();
        assert_eq!(blocked.mark, Mark::Fail);
    }

    #[test]
    fn doctor_report_and_human_output_surface_metal_toolchain_status_and_hint() {
        let td = tempfile::tempdir().unwrap();
        let apps = td.path().join("Applications");
        let app = apps.join("Xcode.app/Contents");
        let dev = app.join("Developer");
        fs::create_dir_all(dev.join("Platforms")).unwrap();
        let mut ver = plist::Dictionary::new();
        ver.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("27.1".into()),
        );
        ver.insert(
            "ProductBuildVersion".into(),
            plist::Value::String("27B100".into()),
        );
        plist::Value::Dictionary(ver)
            .write_xml_nosync(app.join("version.plist"))
            .unwrap();

        let missing_rep = collect_doctor_report(None, Some(&apps), None, None, None);
        assert_eq!(missing_rep["metal_toolchain_installed"], json!(false));
        assert_eq!(
            missing_rep["metal_toolchain_remediation"],
            json!("xcodebuild -downloadComponent MetalToolchain")
        );
        use crate::doctor_render::{metal_check, root_causes, Mark};
        assert_eq!(metal_check(&missing_rep, false).mark, Mark::Warn);
        // The missing Metal toolchain is a root cause on a macOS host only; the report records the
        // host it ran on, so pin it instead of inheriting the test machine's.
        let on_host = |os: &str| {
            let mut rep = missing_rep.clone();
            rep["os"] = json!(os);
            root_causes(&evaluate_doctor_health(&rep, false))
        };
        let causes = on_host("macos");
        assert!(
            causes.iter().any(|c| c.id == "metal_toolchain"
                && c.fix.as_deref() == Some("xcodebuild -downloadComponent MetalToolchain")),
            "{causes:?}"
        );
        let linux = on_host("linux");
        assert!(
            !linux.iter().any(|c| c.id == "metal_toolchain"),
            "{linux:?}"
        );

        let metal_bin = dev.join("Toolchains/Metal.xctoolchain/usr/bin/metal");
        fs::create_dir_all(metal_bin.parent().unwrap()).unwrap();
        fs::write(&metal_bin, b"metal").unwrap();
        let ok_rep = collect_doctor_report(None, Some(&apps), None, None, None);
        assert_eq!(ok_rep["metal_toolchain_installed"], json!(true));
        assert!(ok_rep["metal_toolchain_remediation"].is_null());
        assert_eq!(metal_check(&ok_rep, false).mark, Mark::Ok);
    }

    #[test]
    fn doctor_fails_when_macos_xcode_has_zero_simulator_runtimes_and_verifies_xcrun_tools() {
        // 1. Runtime JSON counter distinguishes available iOS vs unavailable/non-iOS runtimes.
        assert_eq!(
            count_available_ios_simulator_runtimes_json(r#"{"runtimes":[]}"#),
            Some(0)
        );
        assert_eq!(
            count_available_ios_simulator_runtimes_json(
                r#"{"runtimes":[
                    {"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-26-0","platform":"iOS","isAvailable":false},
                    {"identifier":"com.apple.CoreSimulator.SimRuntime.tvOS-26-0","platform":"tvOS","isAvailable":true}
                ]}"#
            ),
            Some(0)
        );
        assert_eq!(
            count_available_ios_simulator_runtimes_json(
                r#"{"runtimes":[
                    {"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-26-0","platform":"iOS","isAvailable":true},
                    {"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-0","platform":"iOS","isAvailable":true}
                ]}"#
            ),
            Some(2)
        );

        // 2. macOS report with Xcode installed + 0 iOS Simulator runtimes fails doctor health.
        let rep = json!({
            "os": "macos",
            "xcode_build": "27B100",
            "ios_simulator_runtimes_count": 0,
            "host_tools": [],
            "toolchain_compilers": [],
        });
        let health = evaluate_doctor_health(&rep, false);
        assert_eq!(health.status, "fail");
        assert!(
            health
                .failures
                .iter()
                .any(|f| f.check == "ios_simulator_runtimes"
                    && f.remediation
                        .as_deref()
                        .is_some_and(|r| r.contains("xcodebuild -downloadPlatform iOS"))),
            "{health:?}"
        );

        // 3. `xcrun --find` verification catches CLT-only `/usr/bin/xcodebuild` shim and missing `actool`/`simctl`.
        let mut host_tools = vec![HostToolStatus {
            name: "xcodebuild".into(),
            available: true,
            path: Some("/usr/bin/xcodebuild".into()),
            required_for: "fallback builds".into(),
            remediation: None,
        }];
        let mut compilers = probe_macos_compilers_in("", "");
        verify_macos_tools_with_xcrun_using(&mut host_tools, &mut compilers, |tool| match tool {
            "swiftc" => Some(PathBuf::from(
                "/Library/Developer/CommandLineTools/usr/bin/swiftc",
            )),
            "clang" => Some(PathBuf::from(
                "/Library/Developer/CommandLineTools/usr/bin/clang",
            )),
            _ => None,
        });
        assert!(
            !host_tools[0].available,
            "CLT shim xcodebuild must fail xcrun verification"
        );
        assert!(compilers.iter().any(|c| c.name == "swiftc" && c.available));
        assert!(compilers.iter().any(|c| c.name == "clang" && c.available));
        assert!(compilers.iter().any(|c| c.name == "actool" && !c.available));
        assert!(compilers.iter().any(|c| c.name == "simctl" && !c.available));

        // 4. Linux remote cluster message never claims local macOS Xcode `--local` builds are ready.
        use crate::doctor_render::remote_builds_check;
        let linux_line = remote_builds_check("linux", false, "", false, false).summary;
        assert!(
            !linux_line.contains("--local") && !linux_line.contains("local builds"),
            "{linux_line}"
        );
        assert!(linux_line.contains("xcloom login"), "{linux_line}");
        #[cfg(not(feature = "linux-cross"))]
        {
            assert!(
                !linux_line.contains("setup-script") && !linux_line.contains("linux-build"),
                "OSS Linux doctor hint must not suggest unavailable cross-build commands: {linux_line}"
            );
            assert!(
                linux_line.contains("car") && linux_line.contains("cache"),
                "OSS Linux doctor hint should name available non-Apple-SDK tools: {linux_line}"
            );
        }
        let linux_cross_line = remote_builds_check("linux", false, "", false, true).summary;
        assert!(
            linux_cross_line.contains("xcloom linux-build"),
            "{linux_cross_line}"
        );
        let mac_line = remote_builds_check("macos", false, "", false, false).summary;
        assert!(mac_line.contains("local builds only"), "{mac_line}");
    }
}

#[cfg(test)]
#[path = "doctor_project_tests.rs"]
mod project_tests;
