//! `xcodebuild` command-line assembly, flag coalescing, and build-kind classification.

use crate::local_pipeline::options;
use crate::toolchain_select::deployment_target_xcode_setting_key;
use crate::zero_trust::xcodebuild_plugin_validation_args;
use std::path::Path;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

pub(crate) struct LocalXcodebuildCmdInput<'a> {
    pub(crate) container_args: &'a [String],
    pub(crate) scheme: &'a str,
    pub(crate) cfg_name: &'a str,
    pub(crate) platform: ApplePlatform,
    pub(crate) dd_dir: &'a Path,
    pub(crate) archive_path: Option<&'a Path>,
    pub(crate) mode: &'a str,
    pub(crate) use_xcode_archive: bool,
    pub(crate) export_symbols: bool,
    pub(crate) team_id: &'a str,
    pub(crate) build_num: &'a str,
    pub(crate) vcfg: Option<&'a XCLoomRepoConfig>,
    pub(crate) comp_mode_override: Option<&'a str>,
    pub(crate) local_resolved_min: Option<&'a str>,
    pub(crate) cache_flags: &'a [String],
    pub(crate) extra_xcode_args: &'a [String],
    pub(crate) auth_flags: &'a [String],
    pub(crate) allow_untrusted_plugins: bool,
    pub(crate) locked_packages: bool,
    /// When `true` for local physical `ios` `mode == "build"`, omit `CODE_SIGNING_ALLOWED=NO`
    /// so Xcode signs the `.app` with the developer's macOS Keychain identity (for `devicectl
    /// install` / physical-device fallback). Keep `false` on untrusted PR, ad-hoc inspect, and
    /// remote compile-only CI paths.
    pub(crate) allow_device_keychain_signing: bool,
}

pub(crate) fn build_local_xcodebuild_cmd(inp: &LocalXcodebuildCmdInput<'_>) -> Vec<String> {
    let action = if inp.use_xcode_archive {
        "archive"
    } else {
        "build"
    };
    let mut cmd = vec!["/usr/bin/xcodebuild".to_string(), action.into()];
    cmd.extend(inp.container_args.iter().cloned());
    cmd.extend([
        "-scheme".into(),
        inp.scheme.to_string(),
        "-configuration".into(),
        inp.cfg_name.to_string(),
        "-destination".into(),
        inp.platform.xcode_destination().into(),
    ]);
    if inp.use_xcode_archive
        && let Some(arch) = inp.archive_path
    {
        cmd.extend(["-archivePath".into(), arch.to_string_lossy().into_owned()]);
    }
    cmd.extend([
        "-derivedDataPath".into(),
        inp.dd_dir.to_string_lossy().into_owned(),
    ]);
    if inp.use_xcode_archive || inp.locked_packages {
        cmd.push("-skipPackageUpdates".into());
    }
    if inp.locked_packages {
        cmd.push("-disableAutomaticPackageResolution".into());
        cmd.push("-onlyUsePackageVersionsFromResolvedFile".into());
    }

    if inp.mode == "build" {
        if !(inp.platform == ApplePlatform::Ios && inp.allow_device_keychain_signing) {
            cmd.extend(
                inp.platform
                    .xcodebuild_unsigned_overrides()
                    .iter()
                    .map(|s| s.to_string()),
            );
        } else if !inp.team_id.is_empty() {
            cmd.push(format!("DEVELOPMENT_TEAM={}", inp.team_id));
            cmd.push("CODE_SIGN_STYLE=Automatic".into());
        }
        let has_explicit_archs = inp
            .vcfg
            .map(|c| {
                c.build_settings.contains_key("ARCHS")
                    || c.build_only_settings.contains_key("ARCHS")
            })
            .unwrap_or(false);
        if inp.platform == ApplePlatform::IosSimulator
            && std::env::consts::ARCH == "aarch64"
            && !has_explicit_archs
        {
            cmd.push("ARCHS=arm64".into());
            cmd.push("ONLY_ACTIVE_ARCH=YES".into());
        }
    } else if inp.use_xcode_archive {
        if !inp.team_id.is_empty() {
            cmd.push(format!("DEVELOPMENT_TEAM={}", inp.team_id));
            cmd.push("CODE_SIGN_STYLE=Automatic".into());
        }
    } else {
        let dwarf_fmt = if !inp.export_symbols {
            "DEBUG_INFORMATION_FORMAT=dwarf"
        } else {
            "DEBUG_INFORMATION_FORMAT=dwarf-with-dsym"
        };
        cmd.extend([
            dwarf_fmt.into(),
            "DEPLOYMENT_POSTPROCESSING=NO".into(),
            "STRIP_INSTALLED_PRODUCT=NO".into(),
            "COPY_PHASE_STRIP=NO".into(),
            "ENABLE_DEBUG_DYLIB=NO".into(),
            "CURRENT_PROJECT_VERSION=1".into(),
        ]);
        if !inp.team_id.is_empty() {
            cmd.push(format!("DEVELOPMENT_TEAM={}", inp.team_id));
            cmd.push("CODE_SIGN_STYLE=Automatic".into());
        }
    }

    for (k, v) in options::resolve_repo_swift_compiler_settings(inp.vcfg, inp.comp_mode_override) {
        cmd.push(format!("{k}={v}"));
    }

    if let Some(cfg) = inp.vcfg {
        for (k, v) in &cfg.build_settings {
            cmd.push(format!("{k}={v}"));
        }
        if inp.mode == "build" {
            for (k, v) in &cfg.build_only_settings {
                cmd.push(format!("{k}={v}"));
            }
        } else if !inp.use_xcode_archive {
            for (k, v) in &cfg.version_placeholders {
                cmd.push(format!("{k}={v}"));
            }
        }
    }

    if inp.use_xcode_archive && !inp.build_num.is_empty() {
        cmd.push(format!("CURRENT_PROJECT_VERSION={}", inp.build_num));
    }

    if let Some(dep_v) = inp.local_resolved_min {
        let dep_key = deployment_target_xcode_setting_key(inp.platform);
        let pref = format!("{dep_key}=");
        if !cmd.iter().any(|s| s.starts_with(&pref)) {
            cmd.push(format!("{dep_key}={dep_v}"));
        }
    }
    cmd.extend(inp.cache_flags.iter().cloned());
    cmd.extend(inp.extra_xcode_args.iter().cloned());
    if inp.mode == "archive" || inp.mode == "testflight" {
        cmd.extend(inp.auth_flags.iter().cloned());
    }
    cmd.extend(xcodebuild_plugin_validation_args(
        inp.allow_untrusted_plugins,
    ));
    if !inp.allow_untrusted_plugins && !cmd.iter().any(|s| s.starts_with("ONLY_ACTIVE_ARCH=")) {
        cmd.push("ONLY_ACTIVE_ARCH=YES".into());
    }
    coalesce_xcodebuild_flag_list_setting(&mut cmd, "OTHER_SWIFT_FLAGS");
    cmd
}

/// When a `DevLayout::TwoLayer` build falls back to `xcodebuild`, inject `ENABLE_DEBUG_DYLIB=NO`
/// if neither caller args nor `.xcloom.json` explicitly set it so the fallback produces a clean
/// single executable rather than Xcode's `.debug.dylib` companion.
pub(crate) fn ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
    dev_layout: xcloom_direct::DevLayout,
    vcfg: Option<&XCLoomRepoConfig>,
    extra_xcode_args: &mut Vec<String>,
) {
    if dev_layout != xcloom_direct::DevLayout::TwoLayer {
        return;
    }
    let set_in_args = extra_xcode_args
        .iter()
        .any(|a| a.starts_with("ENABLE_DEBUG_DYLIB="));
    let set_in_vcfg = vcfg.is_some_and(|cfg| {
        cfg.build_settings.contains_key("ENABLE_DEBUG_DYLIB")
            || cfg.build_only_settings.contains_key("ENABLE_DEBUG_DYLIB")
    });
    if !set_in_args && !set_in_vcfg {
        extra_xcode_args.push("ENABLE_DEBUG_DYLIB=NO".to_string());
    }
}

/// Coalesce duplicate `<key>=...` flag-list assignments (such as `OTHER_SWIFT_FLAGS`) in order so
/// later CLI/overlay settings never clobber earlier `.xcloom.json` `build_settings` or
/// `build_only_settings` flags.
fn coalesce_xcodebuild_flag_list_setting(cmd: &mut Vec<String>, key: &str) {
    let prefix = format!("{key}=");
    let indices: Vec<usize> = cmd
        .iter()
        .enumerate()
        .filter_map(|(idx, arg)| arg.starts_with(&prefix).then_some(idx))
        .collect();
    if indices.len() <= 1 {
        return;
    }
    let inherited_var = format!("$({key})");
    let mut keep_inherited = false;
    let mut parts: Vec<String> = Vec::new();
    for &idx in &indices {
        let rhs = cmd[idx][prefix.len()..].trim();
        let mut rest = rhs;
        loop {
            if let Some(after) = rest.strip_prefix("$(inherited)") {
                keep_inherited = true;
                rest = after.trim_start();
            } else if let Some(after) = rest.strip_prefix(&inherited_var) {
                keep_inherited = true;
                rest = after.trim_start();
            } else {
                break;
            }
        }
        if !rest.is_empty() {
            parts.push(rest.to_string());
        }
    }
    let mut merged = String::new();
    if keep_inherited {
        merged.push_str("$(inherited)");
    }
    for part in parts {
        if !merged.is_empty() {
            merged.push(' ');
        }
        merged.push_str(&part);
    }
    let last_idx = *indices.last().unwrap();
    cmd[last_idx] = format!("{prefix}{merged}");
    for &idx in indices[..indices.len() - 1].iter().rev() {
        cmd.remove(idx);
    }
}

/// Classify a real `xcodebuild` run strictly from verifiable build facts:
/// - `was_cold == true` (DerivedData `Build/Intermediates.noindex` absent or empty) -> `"cold"`
/// - otherwise `compiled_steps == 0` (`CompileSwift`/`SwiftCompile`/`CompileC`) -> `"noop"`
/// - otherwise -> `"incremental"`
pub(crate) fn classify_xcodebuild_build_kind(
    was_cold: bool,
    compiled_steps: usize,
) -> &'static str {
    if was_cold {
        "cold"
    } else if compiled_steps == 0 {
        "noop"
    } else {
        "incremental"
    }
}
