//! Domain logic for two-tier Direct Engine parity verification (`xcloom verify parity --fast | --full`),
//! signing alignment, artifact/symbolication evaluation, verdict classification,
//! and deterministic privacy-safe report redaction.

pub mod redact;
pub mod signing;
#[cfg(test)]
mod tests;

#[cfg(target_os = "macos")]
use crate::archive_parity::{compare_post_strip_symbolication, SymbolicationParityOptions};
use crate::archive_parity::{compute_archive_self_diff_baseline, SymbolicationParityReport};
use crate::diff_oracle::{diff_ipas, diff_xcarchives, ArchiveDiffOptions, ArchiveDiffReport};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_core::config::ApplePlatform;
use xcloom_core::parity_types::{
    SettingOwnershipBucket, SettingOwnershipCounts, SettingOwnershipEntry, StructuredFallback,
};
use xcloom_core::process_guard::output_within;
use xcloom_core::trace::{
    extract_xcactivitylog_driver_lines_file, find_latest_xcactivitylog, ActivityLogDriverLine,
};

pub const SIGNING_ALIGNMENT_UNAVAILABLE_CODE: &str = "signing_alignment_unavailable";
pub const PARITY_PREVIEW_FAILED_CODE: &str = "parity_preview_failed";
pub const PARITY_INCOMPLETE_CODE: &str = "parity_incomplete";
pub const NATIVE_BUILD_DEBUG_DYLIB_NORMALIZATION_NOTE: &str = "native xcodebuild reference build normalized with ENABLE_DEBUG_DYLIB=NO to match single-binary Direct Engine layout";

/// Setting value difference between Direct Engine evaluation and `xcodebuild -showBuildSettings -json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSettingDiffEntry {
    pub target: String,
    pub setting: String,
    pub ownership: SettingOwnershipBucket,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xcodebuild_value: Option<String>,
}

/// Opportunistic or run1 `.xcactivitylog` compiler/linker driver-line extraction coverage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLogCoverageReport {
    pub log_found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    pub targets_with_driver_lines: usize,
    pub total_targets: usize,
    pub coverage_summary: String,
    #[serde(default)]
    pub driver_line_counts_by_target: BTreeMap<String, usize>,
    #[serde(default)]
    pub driver_lines: Vec<ActivityLogDriverLine>,
}

/// Dimension 1: compiler/driver/setting ownership & flag parity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompilerSettingsAndPlanDimension {
    pub show_build_settings_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_build_settings_error: Option<String>,
    #[serde(default)]
    pub setting_ownership: Vec<SettingOwnershipEntry>,
    pub ownership_counts: SettingOwnershipCounts,
    #[serde(default)]
    pub setting_diffs: Vec<BuildSettingDiffEntry>,
    pub activity_log_coverage: ActivityLogCoverageReport,
}

/// Dimension 2: artifact parity (file list, permissions, symlinks, Info.plist, entitlements, Assets.car).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactParityDimension {
    pub kind: String,
    pub equivalent: bool,
    #[serde(default)]
    pub self_diff_baseline_paths: Vec<String>,
    #[serde(default)]
    pub self_diff_baseline_plist_keys: Vec<String>,
    pub mismatch_count: usize,
    pub file_list_mismatch_count: usize,
    pub diff_report: ArchiveDiffReport,
}

/// Dimension 3: post-strip symbolication parity (`dwarfdump --uuid`, `atos -i`, `.dSYM` path leaks).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolicationParityDimension {
    pub ok: bool,
    /// `"passed"`, `"failed"`, or `"unavailable"` (when no `.dSYM` bundles exist).
    pub status: String,
    pub checked_binaries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<SymbolicationParityReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

/// Complete report emitted by `xcloom verify parity` (`--fast` or `--full`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyParityReport {
    pub ok: bool,
    pub parity_level: String,
    pub claims_full_equivalence: bool,
    pub repo: String,
    pub scheme: String,
    pub configuration: String,
    pub platform: String,
    pub project_kind: String,
    pub resolved_project_path: String,
    pub direct_eligible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub xcode_spec_status: String,
    #[serde(default)]
    pub build_order_targets: Vec<String>,
    #[serde(default)]
    pub delegated_targets: Vec<String>,
    pub compiler_settings_and_plan: CompilerSettingsAndPlanDimension,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_parity: Option<ArtifactParityDimension>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbolication_parity: Option<SymbolicationParityDimension>,
    #[serde(default)]
    pub fallbacks: Vec<StructuredFallback>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_report_path: Option<String>,
}

/// Parameters describing the Xcode container and target configuration for native `xcodebuild` calls.
#[derive(Debug, Clone, Copy)]
pub struct XcodebuildParityTarget<'a> {
    pub repo_real: &'a Path,
    pub container_flag: Option<(&'static str, &'a Path)>,
    pub scheme: &'a str,
    pub configuration: &'a str,
    pub platform: ApplePlatform,
    pub developer_dir: Option<&'a Path>,
}

fn generic_destination_for_platform(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::MacOs => "platform=macOS",
        other => other.xcode_destination(),
    }
}

/// Build the exact read-only `xcodebuild -showBuildSettings -json` command with isolated
/// `-derivedDataPath` and `-disableAutomaticPackageResolution` (NEVER invoking `-dry-run`).
pub(crate) fn build_show_build_settings_args(
    container_flag: (&str, &Path),
    scheme: &str,
    configuration: &str,
    platform: ApplePlatform,
    isolated_derived_data: &Path,
) -> Vec<String> {
    let mut out = vec![
        "-showBuildSettings".to_string(),
        "-json".to_string(),
        container_flag.0.to_string(),
        container_flag.1.display().to_string(),
    ];
    if !scheme.trim().is_empty() {
        out.push("-scheme".to_string());
        out.push(scheme.trim().to_string());
    }
    out.push("-configuration".to_string());
    out.push(configuration.to_string());
    out.push("-sdk".to_string());
    out.push(platform.sdk_platform_name().to_string());
    out.push("-derivedDataPath".to_string());
    out.push(isolated_derived_data.display().to_string());
    out.push("-disableAutomaticPackageResolution".to_string());
    out
}

/// Parse the JSON array returned by `xcodebuild -showBuildSettings -json`.
pub(crate) fn parse_show_build_settings_json(
    raw: &[u8],
) -> Result<BTreeMap<String, BTreeMap<String, String>>> {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    // Xcode occasionally writes diagnostic lines before `[` on stdout when stderr is merged;
    // slice from the first `[` to the matching final `]`.
    let json_slice = match (trimmed.find('['), trimmed.rfind(']')) {
        (Some(s), Some(e)) if s < e => &trimmed[s..=e],
        _ => bail!("xcodebuild -showBuildSettings -json returned no JSON array"),
    };
    let val: Value = serde_json::from_str(json_slice)
        .context("parsing xcodebuild -showBuildSettings -json output")?;
    let arr = val
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("expected top-level JSON array from -showBuildSettings"))?;
    let mut by_target: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for item in arr {
        let Some(target) = item.get("target").and_then(Value::as_str) else {
            continue;
        };
        let Some(settings_obj) = item.get("buildSettings").and_then(Value::as_object) else {
            continue;
        };
        let map = by_target.entry(target.to_string()).or_default();
        for (k, v) in settings_obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
    }
    Ok(by_target)
}

pub fn run_show_build_settings(
    target: &XcodebuildParityTarget<'_>,
    isolated_dd: &Path,
) -> (
    String,
    Option<String>,
    BTreeMap<String, BTreeMap<String, String>>,
) {
    let Some((flag, container_path)) = target.container_flag else {
        return (
            "skipped_no_xcode_container".to_string(),
            None,
            BTreeMap::new(),
        );
    };
    if !cfg!(target_os = "macos") {
        return (
            "skipped_non_macos".to_string(),
            Some("xcodebuild is only available on macOS".to_string()),
            BTreeMap::new(),
        );
    }
    let cmd_args = build_show_build_settings_args(
        (flag, container_path),
        target.scheme,
        target.configuration,
        target.platform,
        isolated_dd,
    );
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.args(&cmd_args)
        .current_dir(target.repo_real)
        .env("XCLOOM_SIM_BOOT_CMD", "/usr/bin/false");
    if let Some(dd) = target.developer_dir {
        cmd.env("DEVELOPER_DIR", dd);
    }
    match output_within(
        cmd,
        Duration::from_secs(120),
        true,
        "xcodebuild -showBuildSettings -json",
    ) {
        Ok(out) if out.status.success() => match parse_show_build_settings_json(&out.stdout) {
            Ok(parsed) => ("ok".to_string(), None, parsed),
            Err(e) => (
                "failed".to_string(),
                Some(format!("{e:#}")),
                BTreeMap::new(),
            ),
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let msg = stderr
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("xcodebuild -showBuildSettings exited non-zero")
                .trim()
                .to_string();
            ("failed".to_string(), Some(msg), BTreeMap::new())
        }
        Err(e) => (
            "failed".to_string(),
            Some(format!("spawning xcodebuild: {e}")),
            BTreeMap::new(),
        ),
    }
}

fn is_path_or_env_setting_ignored_for_value_diff(name: &str) -> bool {
    matches!(
        name,
        "FRAMEWORK_SEARCH_PATHS"
            | "LIBRARY_SEARCH_PATHS"
            | "HEADER_SEARCH_PATHS"
            | "LD_RUNPATH_SEARCH_PATHS"
            | "MTL_HEADER_SEARCH_PATHS"
            | "SDKROOT"
            | "CURRENT_ARCH"
            | "OTHER_LDFLAGS"
            | "OTHER_SWIFT_FLAGS"
            | "GCC_PREPROCESSOR_DEFINITIONS"
            | "SWIFT_ACTIVE_COMPILATION_CONDITIONS"
            | "EXPORTED_SYMBOLS_FILE"
            | "UNEXPORTED_SYMBOLS_FILE"
            | "INFOPLIST_PREFIX_HEADER"
            | "BUNDLE_LOADER"
    )
}

fn normalize_setting_for_compare(val: &str) -> String {
    val.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Compare explicitly evaluated Direct Engine settings against `xcodebuild -showBuildSettings`.
/// `classify_diffable` returns `Some(bucket)` only for ownership buckets that should be diffed
/// (`Modeled`, `Indirect`, `Guarded`).
pub fn diff_direct_vs_xcodebuild_settings(
    direct_by_target: &BTreeMap<String, BTreeMap<String, String>>,
    xb_by_target: &BTreeMap<String, BTreeMap<String, String>>,
    mut classify_diffable: impl FnMut(&str) -> Option<SettingOwnershipBucket>,
) -> Vec<BuildSettingDiffEntry> {
    let mut diffs = Vec::new();
    for (target, direct_settings) in direct_by_target {
        let Some(xb_settings) = xb_by_target.get(target) else {
            continue;
        };
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for k in direct_settings.keys() {
            keys.insert(k.as_str());
        }
        for k in xb_settings.keys() {
            keys.insert(k.as_str());
        }
        for key in keys {
            if is_path_or_env_setting_ignored_for_value_diff(key) {
                continue;
            }
            let Some(bucket) = classify_diffable(key) else {
                continue;
            };
            let d_val = direct_settings
                .get(key)
                .map(|s| normalize_setting_for_compare(s))
                .filter(|s| !s.is_empty());
            let x_val = xb_settings
                .get(key)
                .map(|s| normalize_setting_for_compare(s))
                .filter(|s| !s.is_empty());
            // Only flag differences when both sides produced an explicit value and they diverge
            // (Xcode injects hundreds of inherited defaults in `-showBuildSettings` that Direct
            // already implements as implicit tool defaults when unset in `.pbxproj`).
            if let (Some(dv), Some(xv)) = (d_val, x_val)
                && !dv.eq_ignore_ascii_case(&xv)
            {
                diffs.push(BuildSettingDiffEntry {
                    target: target.clone(),
                    setting: key.to_string(),
                    ownership: bucket,
                    direct_value: Some(dv),
                    xcodebuild_value: Some(xv),
                });
            }
        }
    }
    diffs
}

pub fn collect_activity_log_coverage(
    search_roots: &[PathBuf],
    workspace_filter: Option<&Path>,
    known_targets: &[String],
) -> ActivityLogCoverageReport {
    let Some(log_path) = find_latest_xcactivitylog(search_roots, workspace_filter) else {
        let total = known_targets.len();
        return ActivityLogCoverageReport {
            log_found: false,
            log_path: None,
            parse_error: None,
            targets_with_driver_lines: 0,
            total_targets: total,
            coverage_summary: format!("0 of {total} targets had driver lines"),
            driver_line_counts_by_target: BTreeMap::new(),
            driver_lines: Vec::new(),
        };
    };

    match extract_xcactivitylog_driver_lines_file(&log_path) {
        Ok(summary) => {
            let known_set: BTreeSet<&str> = known_targets.iter().map(String::as_str).collect();
            let (with_lines, total) = if !known_set.is_empty() {
                let matched = summary
                    .targets_with_driver_lines
                    .iter()
                    .filter(|t| known_set.contains(t.as_str()))
                    .count();
                (matched, known_set.len())
            } else {
                let seen = summary
                    .targets_seen
                    .len()
                    .max(summary.targets_with_driver_lines.len());
                (summary.targets_with_driver_lines.len(), seen)
            };
            ActivityLogCoverageReport {
                log_found: true,
                log_path: Some(log_path.display().to_string()),
                parse_error: None,
                targets_with_driver_lines: with_lines,
                total_targets: total,
                coverage_summary: format!("{with_lines} of {total} targets had driver lines"),
                driver_line_counts_by_target: summary.driver_line_counts_by_target,
                driver_lines: summary.driver_lines,
            }
        }
        Err(e) => {
            let total = known_targets.len();
            ActivityLogCoverageReport {
                log_found: true,
                log_path: Some(log_path.display().to_string()),
                parse_error: Some(format!("{e:#}")),
                targets_with_driver_lines: 0,
                total_targets: total,
                coverage_summary: format!("0 of {total} targets had driver lines (parse error)"),
                driver_line_counts_by_target: BTreeMap::new(),
                driver_lines: Vec::new(),
            }
        }
    }
}

fn find_built_app_in_derived_data(
    derived_data: &Path,
    configuration: &str,
    platform: ApplePlatform,
) -> Result<PathBuf> {
    let products_root = derived_data.join("Build").join("Products");
    let expected_dir = products_root.join(platform.products_dir_name(configuration));
    let search_dir = if expected_dir.is_dir() {
        expected_dir
    } else {
        products_root
    };
    let mut apps: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(&search_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app") {
                apps.push(p);
            }
        }
    }
    apps.sort();
    apps.into_iter().next().ok_or_else(|| {
        anyhow::anyhow!(
            "no .app bundle found under {} after native xcodebuild",
            search_dir.display()
        )
    })
}

pub fn find_archived_app(archive: &Path) -> Result<PathBuf> {
    let apps_dir = archive.join("Products").join("Applications");
    let mut apps = Vec::new();
    if let Ok(rd) = fs::read_dir(&apps_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app") {
                apps.push(p);
            }
        }
    }
    apps.sort();
    apps.into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no .app found in {}", apps_dir.display()))
}

pub(crate) fn native_xcodebuild_build_args(
    target: &XcodebuildParityTarget<'_>,
    derived_data: &Path,
    cloned_sp_dir: Option<&Path>,
    disable_pkg_resolution: bool,
    disable_codesign: bool,
) -> Result<Vec<String>> {
    let Some((flag, container_path)) = target.container_flag else {
        bail!("cannot run native xcodebuild without an .xcodeproj or .xcworkspace");
    };
    let host_arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    let build_arch = match target.platform {
        ApplePlatform::IosSimulator | ApplePlatform::MacOs => host_arch,
        ApplePlatform::Ios
        | ApplePlatform::VisionOs
        | ApplePlatform::TvOs
        | ApplePlatform::WatchOs => "arm64",
    };
    let mut args = vec![
        "build".to_string(),
        flag.to_string(),
        container_path.display().to_string(),
        "-scheme".to_string(),
        target.scheme.to_string(),
        "-configuration".to_string(),
        target.configuration.to_string(),
        "-destination".to_string(),
        generic_destination_for_platform(target.platform).to_string(),
        "-derivedDataPath".to_string(),
        derived_data.display().to_string(),
        "ONLY_ACTIVE_ARCH=YES".to_string(),
        format!("ARCHS={build_arch}"),
        // Xcode 16+ defaults ENABLE_DEBUG_DYLIB=YES for Debug builds, splitting the app into
        // `<Exec>.debug.dylib` + `__preview.dylib` + stub executable. Direct Engine emits a
        // single executable, so normalize the reference build and record it in `notes`.
        "ENABLE_DEBUG_DYLIB=NO".to_string(),
    ];
    if let Some(sp) = cloned_sp_dir {
        args.push("-clonedSourcePackagesDirPath".to_string());
        args.push(sp.display().to_string());
    }
    if disable_pkg_resolution {
        args.push("-disableAutomaticPackageResolution".to_string());
    }
    if disable_codesign {
        // Align signing cleanly with ad-hoc or matched keychainless post-signing instead of Keychain.
        args.extend([
            "CODE_SIGNING_ALLOWED=NO".to_string(),
            "CODE_SIGNING_REQUIRED=NO".to_string(),
            "CODE_SIGN_IDENTITY=".to_string(),
        ]);
    }
    Ok(args)
}

pub fn run_native_xcodebuild_build(
    target: &XcodebuildParityTarget<'_>,
    derived_data: &Path,
    cloned_sp_dir: Option<&Path>,
    disable_pkg_resolution: bool,
    disable_codesign: bool,
) -> Result<PathBuf> {
    let args = native_xcodebuild_build_args(
        target,
        derived_data,
        cloned_sp_dir,
        disable_pkg_resolution,
        disable_codesign,
    )?;
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.args(&args)
        .current_dir(target.repo_real)
        .env("XCLOOM_SIM_BOOT_CMD", "/usr/bin/false");
    if let Some(dd) = target.developer_dir {
        cmd.env("DEVELOPER_DIR", dd);
    }
    let out = output_within(
        cmd,
        Duration::from_secs(600),
        true,
        "native xcodebuild build",
    )
    .context("running native xcodebuild build")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail = stderr
            .lines()
            .chain(stdout.lines())
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        bail!("native xcodebuild build failed ({}):\n{tail}", out.status);
    }
    find_built_app_in_derived_data(derived_data, target.configuration, target.platform)
}

pub fn run_native_xcodebuild_archive(
    target: &XcodebuildParityTarget<'_>,
    derived_data: &Path,
    archive_out: &Path,
    cloned_sp_dir: Option<&Path>,
    disable_pkg_resolution: bool,
    disable_codesign: bool,
) -> Result<PathBuf> {
    let Some((flag, container_path)) = target.container_flag else {
        bail!("cannot run native xcodebuild archive without an .xcodeproj or .xcworkspace");
    };
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.arg("archive")
        .arg(flag)
        .arg(container_path)
        .arg("-scheme")
        .arg(target.scheme)
        .arg("-configuration")
        .arg(target.configuration)
        .arg("-destination")
        .arg(generic_destination_for_platform(target.platform))
        .arg("-archivePath")
        .arg(archive_out)
        .arg("-derivedDataPath")
        .arg(derived_data)
        .arg("ONLY_ACTIVE_ARCH=YES")
        .arg("ARCHS=arm64")
        .current_dir(target.repo_real)
        .env("XCLOOM_SIM_BOOT_CMD", "/usr/bin/false");
    if disable_codesign {
        cmd.args([
            "CODE_SIGNING_ALLOWED=NO",
            "CODE_SIGNING_REQUIRED=NO",
            "CODE_SIGN_IDENTITY=",
        ]);
    }
    if let Some(sp) = cloned_sp_dir {
        cmd.arg("-clonedSourcePackagesDirPath").arg(sp);
    }
    if disable_pkg_resolution {
        cmd.arg("-disableAutomaticPackageResolution");
    }
    if let Some(dd) = target.developer_dir {
        cmd.env("DEVELOPER_DIR", dd);
    }
    let out = output_within(
        cmd,
        Duration::from_secs(600),
        true,
        "native xcodebuild archive",
    )
    .context("running native xcodebuild archive")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail = stderr
            .lines()
            .chain(stdout.lines())
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        bail!("native xcodebuild archive failed ({}):\n{tail}", out.status);
    }
    Ok(archive_out.to_path_buf())
}

/// Evaluate Dimension 2 (artifact parity) against a two-run native `xcodebuild` self-diff baseline.
pub fn evaluate_artifact_parity(
    xb1_artifact: &Path,
    xb2_artifact: &Path,
    direct_artifact: &Path,
    is_xcarchive: bool,
    verify_codesign: bool,
) -> Result<ArtifactParityDimension> {
    let base_opts = ArchiveDiffOptions {
        ignore_plist_keys: Vec::new(),
        verify_codesign,
        self_diff_baseline: None,
    };
    let baseline =
        compute_archive_self_diff_baseline(xb1_artifact, xb2_artifact, is_xcarchive, &base_opts)?;
    let baseline_paths: Vec<String> = baseline
        .nondeterministic_content_paths
        .iter()
        .map(|(p, cat)| format!("{p} ({cat})"))
        .collect();
    let baseline_plist_keys: Vec<String> = baseline
        .nondeterministic_plist_keys
        .iter()
        .map(|(p, cat, k)| format!("{p} ({cat}):{k}"))
        .collect();
    let diff_opts = ArchiveDiffOptions {
        ignore_plist_keys: Vec::new(),
        verify_codesign,
        self_diff_baseline: Some(baseline),
    };
    let diff_rep = if is_xcarchive {
        diff_xcarchives(xb1_artifact, direct_artifact, &diff_opts)?
    } else {
        diff_ipas(xb1_artifact, direct_artifact, &diff_opts)?
    };
    let file_list_mismatch_count = diff_rep
        .mismatches
        .iter()
        .filter(|m| {
            matches!(
                m.category.as_str(),
                "file_tree" | "file_type" | "file_mode" | "symlink_target"
            )
        })
        .count();
    Ok(ArtifactParityDimension {
        kind: if is_xcarchive { "xcarchive" } else { "app" }.to_string(),
        equivalent: diff_rep.equivalent,
        self_diff_baseline_paths: baseline_paths,
        self_diff_baseline_plist_keys: baseline_plist_keys,
        mismatch_count: diff_rep.mismatches.len(),
        file_list_mismatch_count,
        diff_report: diff_rep,
    })
}

#[cfg(target_os = "macos")]
fn dir_has_any_dsym(dir: &Path) -> bool {
    fs::read_dir(dir).ok().is_some_and(|rd| {
        rd.flatten().any(|e| {
            e.path()
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("dsym"))
        })
    })
}

pub fn evaluate_symbolication_parity(
    lhs_artifact: &Path,
    rhs_artifact: &Path,
    is_xcarchive: bool,
    forbidden_rhs_paths: &[String],
) -> SymbolicationParityDimension {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            lhs_artifact,
            rhs_artifact,
            is_xcarchive,
            forbidden_rhs_paths,
        );
        return SymbolicationParityDimension {
            ok: false,
            status: "unavailable".to_string(),
            checked_binaries: 0,
            report: None,
            skipped_reason: Some("post-strip symbolication parity requires macOS".to_string()),
        };
    }

    #[cfg(target_os = "macos")]
    {
        let (lhs_root, rhs_root, has_lhs_dsym, has_rhs_dsym) = if is_xcarchive {
            (
                lhs_artifact,
                rhs_artifact,
                dir_has_any_dsym(&lhs_artifact.join("dSYMs")),
                dir_has_any_dsym(&rhs_artifact.join("dSYMs")),
            )
        } else {
            let lp = lhs_artifact.parent().unwrap_or(lhs_artifact);
            let rp = rhs_artifact.parent().unwrap_or(rhs_artifact);
            (lp, rp, dir_has_any_dsym(lp), dir_has_any_dsym(rp))
        };

        if !has_lhs_dsym && !has_rhs_dsym {
            if is_xcarchive {
                return SymbolicationParityDimension {
                    ok: false,
                    status: "failed".to_string(),
                    checked_binaries: 0,
                    report: None,
                    skipped_reason: Some(
                        "archive produced no .dSYM bundles for post-strip symbolication parity"
                            .to_string(),
                    ),
                };
            }
            return SymbolicationParityDimension {
                ok: false,
                status: "unavailable".to_string(),
                checked_binaries: 0,
                report: None,
                skipped_reason: Some(
                    "no .dSYM bundles emitted for this configuration (e.g. DEBUG_INFORMATION_FORMAT=dwarf); pass --configuration Release or --archive for full 4D symbolication equivalence"
                        .to_string(),
                ),
            };
        }

        let opts = SymbolicationParityOptions {
            probe_symbols: Vec::new(),
            forbidden_dsym_path_substrings: forbidden_rhs_paths.to_vec(),
        };
        match compare_post_strip_symbolication(lhs_root, rhs_root, &opts) {
            Ok(rep) => SymbolicationParityDimension {
                ok: rep.passed,
                status: if rep.passed { "passed" } else { "failed" }.to_string(),
                checked_binaries: rep.binaries_checked.len(),
                report: Some(rep),
                skipped_reason: None,
            },
            Err(e) => SymbolicationParityDimension {
                ok: false,
                status: "failed".to_string(),
                checked_binaries: 0,
                report: None,
                skipped_reason: Some(format!("symbolication comparison failed: {e:#}")),
            },
        }
    }
}

/// Only claim full 4D equivalence when ALL four dimensions executed with non-zero coverage.
pub fn compute_claims_full_equivalence(
    full_mode: bool,
    show_status: &str,
    artifact_parity: Option<&ArtifactParityDimension>,
    symbolication_parity: Option<&SymbolicationParityDimension>,
) -> bool {
    full_mode
        && show_status == "ok"
        && artifact_parity.is_some()
        && symbolication_parity.is_some_and(|s| s.status != "unavailable" && s.checked_binaries > 0)
}

/// Classify the CLI error code and human diagnostic for a parity report.
///
/// `invalid_input` is `Some(optional_reason)` when `--scheme` or `--configuration` was invalid.
pub fn classify_parity_failure(
    full_mode: bool,
    invalid_input: Option<Option<&str>>,
    show_status: &str,
    artifact_parity: Option<&ArtifactParityDimension>,
    symbolication_parity: Option<&SymbolicationParityDimension>,
    claims_full_equivalence: bool,
    ok: bool,
) -> Option<(&'static str, String)> {
    if let Some(reason) = invalid_input {
        return Some((
            "invalid_input",
            reason
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("invalid --scheme or --configuration for this repository")
                .to_string(),
        ));
    }
    if show_status == "failed" {
        return Some((
            PARITY_PREVIEW_FAILED_CODE,
            "xcodebuild -showBuildSettings -json failed during parity verification".to_string(),
        ));
    }
    if !ok {
        if full_mode
            && !claims_full_equivalence
            && artifact_parity.is_some_and(|a| a.equivalent)
            && symbolication_parity.is_some_and(|s| s.status == "unavailable")
        {
            return Some((
                PARITY_INCOMPLETE_CODE,
                "xcloom verify parity --full observed 0 artifact mismatches, but symbolication parity was unavailable (no .dSYM bundles); pass --configuration Release or --archive for full 4D equivalence".to_string(),
            ));
        }
        return Some((
            "not_equivalent",
            "xcloom verify parity --full found one or more parity mismatches".to_string(),
        ));
    }
    None
}
