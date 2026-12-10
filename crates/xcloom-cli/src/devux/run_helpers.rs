//! Device-target routing, build-configuration resolution, and log/crash capture helpers for
//! `xcloom run`, `xcloom dev`, `xcloom test`, and `xcloom matrix`.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::{ApplePlatform, ConfigurationSpec, XCLoomRepoConfig};
use xcloom_sim::PhysicalDevice;

/// Classified execution target for `xcloom run --device <target>` and `xcloom dev --device <target>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunDeviceTarget {
    MacOs,
    Physical { selector: String },
    Simulator { query: String },
}

impl RunDeviceTarget {
    pub(crate) fn platform(&self) -> ApplePlatform {
        match self {
            Self::MacOs => ApplePlatform::MacOs,
            Self::Physical { .. } => ApplePlatform::Ios,
            Self::Simulator { .. } => ApplePlatform::IosSimulator,
        }
    }
}

/// Return `true` when `raw` matches a physical Apple device UDID format:
/// - Modern Apple Silicon / A12+ iOS UDID: `8 hex - 16 hex` (25 chars, e.g. `00008130-001234567890001E`).
/// - Legacy 40-hex iOS UDID (no hyphens).
///
/// Explicitly does NOT match CoreSimulator RFC 4122 UUIDs (`8-4-4-4-12` = 36 chars).
pub(crate) fn looks_like_physical_apple_udid(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() == 25 {
        let bytes = s.as_bytes();
        return bytes[8] == b'-'
            && bytes[..8].iter().all(|b| b.is_ascii_hexdigit())
            && bytes[9..].iter().all(|b| b.is_ascii_hexdigit());
    }
    if s.len() == 40 {
        return s.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Pure, testable device-target classifier for `xcloom run --device` and `xcloom dev --device`.
pub(crate) fn classify_run_device_target(
    raw_device: &str,
    physical_devices: Option<&[PhysicalDevice]>,
) -> RunDeviceTarget {
    let trimmed = raw_device.trim();
    let low = trimmed.to_ascii_lowercase();
    if low == "macos" || low == "mac" {
        return RunDeviceTarget::MacOs;
    }
    if matches!(low.as_str(), "physical" | "iphone" | "device" | "ios") {
        return RunDeviceTarget::Physical {
            selector: "auto".to_string(),
        };
    }
    if low.is_empty() || low == "sim" || low == "simulator" {
        return RunDeviceTarget::Simulator {
            query: trimmed.to_string(),
        };
    }
    if looks_like_physical_apple_udid(trimmed) {
        return RunDeviceTarget::Physical {
            selector: trimmed.to_string(),
        };
    }
    if let Some(devs) = physical_devices
        && let Some(matched) = devs.iter().find(|d| {
            d.udid.eq_ignore_ascii_case(trimmed)
                || d.coredevice_id.eq_ignore_ascii_case(trimmed)
                || d.name.eq_ignore_ascii_case(trimmed)
        })
    {
        return RunDeviceTarget::Physical {
            selector: matched.udid.clone(),
        };
    }
    RunDeviceTarget::Simulator {
        query: trimmed.to_string(),
    }
}

/// Resolve `raw_device` into macOS, Physical iOS device, or iOS Simulator. Probes
/// `xcrun devicectl list devices` on macOS only when `raw_device` is an ambiguous identifier
/// (e.g. CoreDevice UUID or physical device name) outside unit tests.
pub(crate) fn resolve_run_device_target(raw_device: &str) -> RunDeviceTarget {
    let trimmed = raw_device.trim();
    let low = trimmed.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "" | "sim" | "simulator" | "macos" | "mac" | "physical" | "iphone" | "device" | "ios"
    ) || looks_like_physical_apple_udid(trimmed)
    {
        return classify_run_device_target(trimmed, None);
    }
    let probed = if cfg!(target_os = "macos") && !xcloom_core::config::is_cargo_test_process() {
        xcloom_sim::list_physical_devices().ok()
    } else {
        None
    };
    classify_run_device_target(trimmed, probed.as_deref())
}

/// Resolved simulator targeting defaults combining explicit CLI/MCP overrides with
/// `.xcloom.json` `"sim"` settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ResolvedSimDefaults {
    pub(crate) device_type: Option<String>,
    pub(crate) runtime: Option<String>,
    pub(crate) min_os: Option<String>,
    pub(crate) stock: bool,
}

/// Merge explicit simulator targeting flags with `.xcloom.json` `"sim"` defaults.
/// Explicit CLI/MCP values always take precedence; `cfg.sim.device_type` applies only when
/// neither an explicit UDID nor an explicit device type was supplied.
pub(crate) fn merge_sim_repo_defaults(
    explicit_udid: Option<&str>,
    explicit_device_type: Option<&str>,
    explicit_runtime: Option<&str>,
    explicit_min_os: Option<&str>,
    explicit_stock: bool,
    vcfg: Option<&XCLoomRepoConfig>,
) -> ResolvedSimDefaults {
    let clean = |v: Option<&str>| -> Option<String> {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let udid_set = clean(explicit_udid).is_some();
    let device_type = clean(explicit_device_type).or_else(|| {
        if udid_set {
            None
        } else {
            clean(vcfg.and_then(|c| c.sim.device_type.as_deref()))
        }
    });
    let runtime =
        clean(explicit_runtime).or_else(|| clean(vcfg.and_then(|c| c.sim.runtime.as_deref())));
    let min_os =
        clean(explicit_min_os).or_else(|| clean(vcfg.and_then(|c| c.sim.min_os.as_deref())));
    let stock = explicit_stock || vcfg.is_some_and(|c| c.sim.stock);
    ResolvedSimDefaults {
        device_type,
        runtime,
        min_os,
        stock,
    }
}

/// Load optional repo config via `XCLoomRepoConfig::load_optional` (honoring linked git worktree
/// fallback and `XCLOOM_UNTRUSTED_PR`) and merge its `"sim"` defaults with explicit overrides.
pub(crate) fn resolve_sim_repo_defaults_for_dir(
    repo_root: &Path,
    explicit_udid: Option<&str>,
    explicit_device_type: Option<&str>,
    explicit_runtime: Option<&str>,
    explicit_min_os: Option<&str>,
    explicit_stock: bool,
) -> ResolvedSimDefaults {
    let vcfg = XCLoomRepoConfig::load_optional(repo_root).ok().flatten();
    merge_sim_repo_defaults(
        explicit_udid,
        explicit_device_type,
        explicit_runtime,
        explicit_min_os,
        explicit_stock,
        vcfg.as_ref(),
    )
}

/// Return an explicitly configured build configuration from `.xcloom.json` for `mode`, returning
/// `None` when `.xcloom.json` leaves `"configuration"` unset (`ConfigurationSpec::Empty`) so
/// `.xcscheme` `<TestAction>` / `<LaunchAction>` custom configurations are not shadowed by `"Debug"`.
pub(crate) fn explicit_repo_configuration_for_mode(
    vcfg: Option<&XCLoomRepoConfig>,
    mode: &str,
) -> Option<String> {
    let cfg = vcfg?;
    match &cfg.configuration {
        ConfigurationSpec::Empty => None,
        ConfigurationSpec::Single(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        ConfigurationSpec::PerMode(map) => {
            let pick = map
                .get(mode)
                .or_else(|| (mode == "test").then(|| map.get("build")).flatten())
                .or_else(|| map.get("default"));
            pick.map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        }
    }
}

/// Resolve the trusted confinement root matching the downstream direct-engine guard for
/// `container_path` (or `repo_real` when no container path was discovered).
pub(crate) fn resolve_cli_confine_root(
    repo_real: &Path,
    container_path: Option<&Path>,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> std::path::PathBuf {
    let project_path = container_path.unwrap_or(repo_real);
    xcloom_direct::resolve_trusted_project_confine_root(repo_real, project_path, vcfg, untrusted_pr)
}

/// Resolve effective build configuration in priority order:
/// 1. Explicit CLI `--configuration`
/// 2. Explicit `.xcloom.json` `configuration` for `mode`
/// 3. `.xcscheme` action `buildConfiguration` (or `.pbxproj` `defaultConfigurationName`)
pub(crate) fn resolve_cli_configuration(
    explicit_cli: &str,
    vcfg: Option<&XCLoomRepoConfig>,
    container_path: Option<&Path>,
    scheme: Option<&str>,
    mode: &str,
    confine_root: Option<&Path>,
) -> Option<String> {
    let cli_trimmed = explicit_cli.trim();
    if !cli_trimmed.is_empty() {
        return Some(cli_trimmed.to_string());
    }
    if let Some(repo_cfg) = explicit_repo_configuration_for_mode(vcfg, mode) {
        return Some(repo_cfg);
    }
    let container = container_path?;
    let for_test = mode == "test";
    let for_archive = mode == "archive" || mode == "testflight";
    xcloom_direct::xcscheme::resolve_scheme_default_configuration(
        container,
        scheme,
        for_test,
        for_archive,
        confine_root,
    )
}

/// Resolve the `.xcodeproj`/`.xcworkspace` path inside `repo_real` (preferring `.xcloom.json`
/// `workspace`/`project`, else `project_detect::find_container_detailed`).
pub(crate) fn discover_repo_container_path(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
) -> Option<std::path::PathBuf> {
    if let Some(cfg) = vcfg {
        if !cfg.workspace.trim().is_empty() {
            let p = repo_real.join(cfg.workspace.trim());
            if p.exists() {
                return Some(p);
            }
        }
        if !cfg.project.trim().is_empty() {
            let p = repo_real.join(cfg.project.trim());
            if p.exists() {
                return Some(p);
            }
        }
    }
    crate::project_detect::find_container_detailed(repo_real)
        .container
        .map(|c| c.path)
}

pub(crate) fn check_run_logs_exit_status(
    bundle_id: &str,
    crash_count: usize,
    crash_query_error: Option<&str>,
) -> Result<()> {
    if let Some(err) = crash_query_error {
        bail!("xcloom run: failed to query recent crash logs for '{bundle_id}': {err}");
    }
    if crash_count > 0 {
        bail!("xcloom run: app '{bundle_id}' crashed ({crash_count} crash report(s) detected)");
    }
    Ok(())
}

pub(crate) struct RunLogCapture<C> {
    pub(crate) logs: Vec<String>,
    pub(crate) oslog_error: Option<String>,
    pub(crate) crashes: Vec<C>,
    pub(crate) crash_query_error: Option<String>,
}

pub(crate) fn collect_run_logs_and_crashes<C, FL, FC>(
    fetch_logs: FL,
    fetch_crashes: FC,
) -> RunLogCapture<C>
where
    FL: FnOnce() -> Result<Vec<String>>,
    FC: FnOnce() -> Result<Vec<C>>,
{
    let (logs, oslog_error) = match fetch_logs() {
        Ok(lines) => (lines, None),
        Err(err) => (Vec::new(), Some(format!("{err:#}"))),
    };
    let (crashes, crash_query_error) = match fetch_crashes() {
        Ok(found) => (found, None),
        Err(err) => (Vec::new(), Some(format!("{err:#}"))),
    };
    RunLogCapture {
        logs,
        oslog_error,
        crashes,
        crash_query_error,
    }
}

pub(crate) fn attach_run_log_capture_errors(
    out: &mut Value,
    oslog_error: Option<&str>,
    crash_query_error: Option<&str>,
) {
    if let Some(err) = oslog_error {
        out["oslog_error"] = Value::String(err.to_string());
    }
    if let Some(err) = crash_query_error {
        out["crash_query_error"] = Value::String(err.to_string());
    }
}

pub(crate) fn collect_macos_recent_logs(process_name: &str, last_secs: u64) -> Result<Vec<String>> {
    let safe_proc: String = process_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '-' | '.'))
        .collect();
    if safe_proc.is_empty() {
        bail!("cannot query macOS OSLog: empty sanitized process name for '{process_name}'");
    }
    if !Path::new("/usr/bin/log").is_file() {
        bail!("cannot query macOS OSLog: /usr/bin/log not found");
    }
    let predicate = format!("process == \"{safe_proc}\"");
    let window = format!("{}s", last_secs.clamp(1, 120));
    let out = Command::new("/usr/bin/log")
        .args([
            "show",
            "--style",
            "compact",
            "--last",
            &window,
            "--predicate",
            &predicate,
        ])
        .output()
        .context("running /usr/bin/log show for recent macOS app logs")?;
    if !out.status.success() {
        bail!(
            "/usr/bin/log show failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(200)
        .map(String::from)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn physical_udid_and_devicectl_routing_distinguish_physical_from_simulator() {
        assert!(looks_like_physical_apple_udid("00008130-001234567890001E"));
        assert!(looks_like_physical_apple_udid(
            "0123456789abcdef0123456789abcdef01234567"
        ));
        assert!(!looks_like_physical_apple_udid(
            "11111111-2222-3333-4444-555555555555"
        ));

        assert_eq!(
            classify_run_device_target("00008130-001234567890001E", None),
            RunDeviceTarget::Physical {
                selector: "00008130-001234567890001E".into()
            }
        );
        assert_eq!(
            classify_run_device_target("11111111-2222-3333-4444-555555555555", None),
            RunDeviceTarget::Simulator {
                query: "11111111-2222-3333-4444-555555555555".into()
            }
        );

        let attached = vec![PhysicalDevice {
            name: "Dev iPhone".into(),
            udid: "00008130-001234567890001E".into(),
            coredevice_id: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into(),
            os_version: "27.1".into(),
            model: "iPhone17,1".into(),
            pairing_state: "paired".into(),
            transport: "wired".into(),
        }];
        assert_eq!(
            classify_run_device_target("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", Some(&attached)),
            RunDeviceTarget::Physical {
                selector: "00008130-001234567890001E".into()
            }
        );
        assert_eq!(
            classify_run_device_target("Dev iPhone", Some(&attached)),
            RunDeviceTarget::Physical {
                selector: "00008130-001234567890001E".into()
            }
        );
        assert_eq!(
            classify_run_device_target("macos", Some(&attached)),
            RunDeviceTarget::MacOs
        );
        assert_eq!(
            classify_run_device_target("physical", Some(&attached)),
            RunDeviceTarget::Physical {
                selector: "auto".into()
            }
        );
    }

    #[test]
    fn cli_configuration_precedence_honors_cli_repo_and_xcscheme() {
        let td = tempfile::tempdir().unwrap();
        let xp = td.path().join("Demo.xcodeproj");
        fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
        fs::write(
            xp.join("xcshareddata/xcschemes/Demo.xcscheme"),
            r#"<Scheme><TestAction buildConfiguration="StagingTest"/><LaunchAction buildConfiguration="StagingRun"/></Scheme>"#,
        )
        .unwrap();

        // 1. Empty `.xcloom.json` configuration falls through to `.xcscheme` (`TestAction` vs `LaunchAction`).
        let empty_cfg = XCLoomRepoConfig::default();
        assert_eq!(
            resolve_cli_configuration("", Some(&empty_cfg), Some(&xp), Some("Demo"), "test", None)
                .as_deref(),
            Some("StagingTest")
        );
        assert_eq!(
            resolve_cli_configuration("", Some(&empty_cfg), Some(&xp), Some("Demo"), "build", None)
                .as_deref(),
            Some("StagingRun")
        );

        // 2. Explicit `.xcloom.json` configuration overrides `.xcscheme`.
        let repo_cfg = XCLoomRepoConfig {
            configuration: ConfigurationSpec::Single("CustomRepo".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_cli_configuration("", Some(&repo_cfg), Some(&xp), Some("Demo"), "test", None)
                .as_deref(),
            Some("CustomRepo")
        );

        // 3. Explicit CLI `--configuration` overrides both `.xcloom.json` and `.xcscheme`.
        assert_eq!(
            resolve_cli_configuration(
                "CliOverride",
                Some(&repo_cfg),
                Some(&xp),
                Some("Demo"),
                "test",
                None
            )
            .as_deref(),
            Some("CliOverride")
        );
    }

    #[cfg(unix)]
    #[test]
    fn cli_configuration_honors_trusted_monorepo_confine_root() {
        use std::os::unix::fs::symlink;

        let td = tempfile::tempdir().unwrap();
        let monorepo = td.path().join("monorepo");
        let outside = td.path().join("outside");
        let repo_real = monorepo.join("apps/ios");
        let proj = repo_real.join("App.xcodeproj");
        let shared = monorepo.join("shared/xcshareddata");
        let out_shared = outside.join("shared/xcshareddata");

        fs::create_dir_all(monorepo.join(".git")).unwrap();
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(shared.join("xcschemes")).unwrap();
        fs::create_dir_all(out_shared.join("xcschemes")).unwrap();
        fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
        let scheme_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <TestAction buildConfiguration = "CustomTest"/>
   <LaunchAction buildConfiguration = "CustomRun"/>
</Scheme>"#;
        fs::write(shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();
        fs::write(out_shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();

        // Symlink points outside `repo_real` (`monorepo/apps/ios`) but inside `monorepo/`.
        symlink("../../../shared/xcshareddata", proj.join("xcshareddata")).unwrap();

        let monorepo_canon = fs::canonicalize(&monorepo).unwrap();
        let repo_canon = fs::canonicalize(&repo_real).unwrap();

        // 1. Enclosing `.git` widens trusted confinement root to `monorepo/`.
        let confine_root = resolve_cli_confine_root(&repo_real, Some(&proj), None, false);
        assert_eq!(confine_root, monorepo_canon);
        assert_eq!(
            resolve_cli_configuration(
                "",
                None,
                Some(&proj),
                Some("App"),
                "test",
                Some(&confine_root)
            )
            .as_deref(),
            Some("CustomTest")
        );
        assert_eq!(
            resolve_cli_configuration(
                "",
                None,
                Some(&proj),
                Some("App"),
                "build",
                Some(&confine_root)
            )
            .as_deref(),
            Some("CustomRun")
        );

        // Narrower `Some(&repo_real)` misses the sibling-dir scheme and falls back to `None`.
        assert_eq!(
            resolve_cli_configuration("", None, Some(&proj), Some("App"), "test", Some(&repo_real)),
            None
        );

        // 2. `untrusted_pr = true` stays pinned to `repo_real` and rejects the ancestor symlink.
        let untrusted_root = resolve_cli_confine_root(&repo_real, Some(&proj), None, true);
        assert_eq!(untrusted_root, repo_canon);
        assert_eq!(
            resolve_cli_configuration(
                "",
                None,
                Some(&proj),
                Some("App"),
                "test",
                Some(&untrusted_root)
            ),
            None
        );

        // 3. Explicit `workspace_root` in `.xcloom.json` works without `.git`.
        fs::remove_dir_all(monorepo.join(".git")).unwrap();
        let ws_cfg = XCLoomRepoConfig {
            workspace_root: "../..".into(),
            ..Default::default()
        };
        let ws_confine = resolve_cli_confine_root(&repo_real, Some(&proj), Some(&ws_cfg), false);
        assert_eq!(ws_confine, monorepo_canon);
        assert_eq!(
            resolve_cli_configuration(
                "",
                Some(&ws_cfg),
                Some(&proj),
                Some("App"),
                "test",
                Some(&ws_confine)
            )
            .as_deref(),
            Some("CustomTest")
        );

        // 4. Out-of-monorepo symlink is still refused even in trusted mode.
        fs::remove_file(proj.join("xcshareddata")).unwrap();
        symlink(&out_shared, proj.join("xcshareddata")).unwrap();
        assert_eq!(
            resolve_cli_configuration(
                "",
                Some(&ws_cfg),
                Some(&proj),
                Some("App"),
                "test",
                Some(&ws_confine)
            ),
            None
        );
    }
}
