use super::swift_settings::{swift_enable_testability, swift_wholemodule_setting};
use crate::pbxproj_build::{
    ensure_path_confined_to_source_root, finish_checked_output, load_or_synthesize_sdk_manifest,
    query_first_line, resolve_effective_ios_deployment_target, split_shell_words,
    substitute_build_variables, unique_cache_tmp_path, PbxProject, ResolvedPbxTarget,
};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use xcloom_core::config::ApplePlatform;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_core::toolchain::SdkManifest;

pub(super) static NEXT_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn wait_pcm_ready(gate: Option<&(Mutex<bool>, Condvar)>) {
    if let Some((lock, cv)) = gate {
        let mut ready = lock.lock().unwrap();
        while !*ready {
            ready = cv.wait(ready).unwrap();
        }
    }
}

/// Canonical driver-emitted `swift-frontend` flags (`-target-sdk-version`, `-target-sdk-name`,
/// `-disable-clang-spi`, `-no-color-diagnostics`, `-debug-info-format=dwarf -dwarf-version=5`)
/// so direct `swift-frontend` invocations reuse Xcode's prebuilt SDK modules and share the EXACT
/// same Clang `.pcm` module-cache bucket as `swiftc` (preventing 35s+ cold `.swiftinterface`
/// rebuilds and multi-bucket SDK duplication).
pub(super) fn frontend_sdk_canon_args(
    platform: ApplePlatform,
    sdk_version: &str,
    is_debug: bool,
    session_file: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "-enable-objc-interop".to_string(),
        "-no-color-diagnostics".to_string(),
        "-Xcc".to_string(),
        "-fno-color-diagnostics".to_string(),
        "-Xcc".to_string(),
        "-fmodules-prune-interval=86400".to_string(),
        "-Xcc".to_string(),
        "-fmodules-prune-after=345600".to_string(),
        "-disable-clang-spi".to_string(),
    ];
    if let Some(sf) = session_file {
        args.push("-validate-clang-modules-once".to_string());
        args.push("-clang-build-session-file".to_string());
        args.push(sf.display().to_string());
    }
    if is_debug {
        args.push("-debug-info-format=dwarf".to_string());
        args.push("-dwarf-version=5".to_string());
    }
    let ver = sdk_version.trim();
    if !ver.is_empty() {
        let sdk_name = format!("{}{}", actool_platform_name(platform), ver);
        args.push("-target-sdk-version".to_string());
        args.push(ver.to_string());
        args.push("-target-sdk-name".to_string());
        args.push(sdk_name);
    }
    args
}

pub(super) fn append_dedup_plugin_args(dst: &mut Vec<String>, extra: &[String]) {
    let mut i = 0usize;
    while i < extra.len() {
        let flag = &extra[i];
        if matches!(
            flag.as_str(),
            "-plugin-path" | "-external-plugin-path" | "-in-process-plugin-server-path"
        ) && let Some(val) = extra.get(i + 1)
        {
            let already = dst.windows(2).any(|w| w[0] == *flag && w[1] == *val);
            if !already {
                dst.push(flag.clone());
                dst.push(val.clone());
            }
            i += 2;
            continue;
        }
        dst.push(flag.clone());
        i += 1;
    }
}

/// Resolved direct macOS Xcode toolchain (no `xcrun` storms).
#[derive(Debug, Clone)]
pub struct MacosDirectToolchain {
    pub developer_dir: PathBuf,
    pub toolchain_usr_dir: PathBuf,
    pub platform: ApplePlatform,
    pub sdk_path: PathBuf,
    pub sdk_version: String,
    pub sdk_build_version: String,
    pub xcode_product_build: String,
    pub host_os_build: String,
    pub sdk_manifest: SdkManifest,
    pub swiftc_bin: PathBuf,
    pub swift_frontend_bin: Option<PathBuf>,
    pub swift_bin: PathBuf,
    pub clang_bin: PathBuf,
    pub ld_bin: PathBuf,
    pub ar_bin: PathBuf,
    pub actool_bin: PathBuf,
    pub ibtool_bin: Option<PathBuf>,
    pub metal_bin: Option<PathBuf>,
    pub metallib_bin: Option<PathBuf>,
    pub xcstringstool_bin: Option<PathBuf>,
    pub momc_bin: Option<PathBuf>,
    pub mapc_bin: Option<PathBuf>,
    pub intentbuilderc_bin: Option<PathBuf>,
    pub coremlc_bin: Option<PathBuf>,
    pub scntool_bin: Option<PathBuf>,
    pub dsymutil_bin: Option<PathBuf>,
    pub lipo_bin: Option<PathBuf>,
    pub strip_bin: Option<PathBuf>,
    pub appintents_processor_bin: Option<PathBuf>,
    pub appintents_nl_processor_bin: Option<PathBuf>,
    /// `<DEVELOPER_DIR>/Platforms/<Platform>.platform/Developer` containing `Library/Frameworks`
    /// (`XCTest.framework`, `Testing.framework`), `usr/lib`, and `Library/Xcode/Agents/xctest`.
    pub platform_dev_dir: PathBuf,
    pub xctest_agent_bin: Option<PathBuf>,
    pub testing_plugin_dir: Option<PathBuf>,
    pub swift_version: String,
    pub clang_version: String,
    /// Platform & toolchain plugin flags (`-external-plugin-path`, `-in-process-plugin-server-path`,
    /// `-plugin-path`) required when invoking `swift-frontend` directly (bypassing `swiftc` driver).
    pub frontend_plugin_args: Vec<String>,
}

/// Discover the exact Xcode platform + toolchain plugin flags that `swiftc` passes to
/// `swift-frontend` (`SwiftUIMacros`, `ObservationMacros`, `libSwiftInProcPluginServer.dylib`)
/// via pure filesystem checks (0 subprocesses).
pub(super) fn discover_macos_direct_frontend_plugin_args(
    developer_dir: &Path,
    toolchain_usr_dir: &Path,
    platform: ApplePlatform,
) -> Vec<String> {
    let mut args = Vec::new();
    let plat_dir_name = match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "iPhoneOS.platform",
        ApplePlatform::MacOs => "MacOSX.platform",
        ApplePlatform::WatchOs => "WatchOS.platform",
        ApplePlatform::TvOs => "AppleTVOS.platform",
        ApplePlatform::VisionOs => "XROS.platform",
    };
    let plat_dev = developer_dir
        .join("Platforms")
        .join(plat_dir_name)
        .join("Developer");
    let server = plat_dev.join("usr/bin/swift-plugin-server");
    if server.is_file() {
        for sub in [
            "usr/lib/swift/host/plugins",
            "usr/local/lib/swift/host/plugins",
        ] {
            let pdir = plat_dev.join(sub);
            if pdir.is_dir() {
                args.push("-external-plugin-path".to_string());
                args.push(format!("{}#{}", pdir.display(), server.display()));
            }
        }
    }
    let in_proc = toolchain_usr_dir.join("lib/swift/host/libSwiftInProcPluginServer.dylib");
    if in_proc.is_file() {
        args.push("-in-process-plugin-server-path".to_string());
        args.push(in_proc.display().to_string());
    }
    for sub in ["lib/swift/host/plugins", "local/lib/swift/host/plugins"] {
        let pdir = toolchain_usr_dir.join(sub);
        if pdir.is_dir() {
            args.push("-plugin-path".to_string());
            args.push(pdir.display().to_string());
        }
    }
    args
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedToolchainVersions {
    pub(super) xcode_product_build: String,
    pub(super) swiftc_mtime_secs: u64,
    pub(super) swiftc_len: u64,
    pub(super) clang_mtime_secs: u64,
    pub(super) clang_len: u64,
    pub(super) swift_version: String,
    pub(super) clang_version: String,
    #[serde(default)]
    pub(super) host_os_build: String,
}

/// Target triple for a given Apple platform, architecture, and minimum deployment target.
pub fn macos_direct_target_triple_for_arch(
    platform: ApplePlatform,
    arch: &str,
    min_os: &str,
) -> String {
    match platform {
        ApplePlatform::IosSimulator => format!("{arch}-apple-ios{min_os}-simulator"),
        ApplePlatform::Ios => format!("{arch}-apple-ios{min_os}"),
        ApplePlatform::MacOs => format!("{arch}-apple-macos{min_os}"),
        ApplePlatform::WatchOs => format!("{arch}-apple-watchos{min_os}"),
        ApplePlatform::TvOs => format!("{arch}-apple-tvos{min_os}"),
        ApplePlatform::VisionOs => format!("{arch}-apple-xros{min_os}"),
    }
}

/// Target triple for a given Apple platform and minimum deployment target on arm64.
pub fn macos_direct_target_triple(platform: ApplePlatform, min_os: &str) -> String {
    macos_direct_target_triple_for_arch(platform, "arm64", min_os)
}

pub(super) fn platform_sdk_relpath(platform: ApplePlatform) -> (&'static str, &'static str) {
    match platform {
        ApplePlatform::IosSimulator => (
            "Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk",
            "iphonesimulator",
        ),
        ApplePlatform::Ios => (
            "Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk",
            "iphoneos",
        ),
        ApplePlatform::MacOs => (
            "Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
            "macosx",
        ),
        ApplePlatform::WatchOs => (
            "Platforms/WatchOS.platform/Developer/SDKs/WatchOS.sdk",
            "watchos",
        ),
        ApplePlatform::TvOs => (
            "Platforms/AppleTVOS.platform/Developer/SDKs/AppleTVOS.sdk",
            "appletvos",
        ),
        ApplePlatform::VisionOs => ("Platforms/XROS.platform/Developer/SDKs/XROS.sdk", "xros"),
    }
}

pub(super) fn file_mtime_and_len(path: &Path) -> (u64, u64) {
    match fs::metadata(path) {
        Ok(m) => {
            let secs = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            (secs, m.len())
        }
        Err(_) => (0, 0),
    }
}

pub(super) fn read_xcode_product_build(developer_dir: &Path) -> String {
    let version_plist = developer_dir
        .parent()
        .map(|c| c.join("version.plist"))
        .unwrap_or_else(|| developer_dir.join("version.plist"));
    if version_plist.is_file()
        && let Ok((dict, _)) = read_plist_preserving_format(&version_plist)
        && let Some(v) = dict.get("ProductBuildVersion").and_then(|v| v.as_string())
    {
        return v.to_string();
    }
    "unknown".to_string()
}

/// Probe Xcode's direct native toolchain directly from `DEVELOPER_DIR` (or `/Applications/Xcode.app/Contents/Developer`).
pub fn probe_macos_direct_toolchain(
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Result<MacosDirectToolchain> {
    probe_macos_direct_toolchain_with_cache(platform, developer_dir, None)
}

/// Resolve the effective Xcode `DEVELOPER_DIR` from an explicit override, else `DEVELOPER_DIR`
/// env var, else `xcode-select -p`, falling back to `/Applications/Xcode.app/Contents/Developer`.
pub(super) fn resolve_effective_developer_dir(developer_dir: Option<&Path>) -> PathBuf {
    if let Some(d) = developer_dir.filter(|p| !p.as_os_str().is_empty()) {
        return d.to_path_buf();
    }
    if let Ok(env_dd) = env::var("DEVELOPER_DIR") {
        let trimmed = env_dd.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/bin/xcode-select").arg("-p").output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                let p = PathBuf::from(s);
                if p.is_dir() {
                    return p;
                }
            }
        }
    }
    PathBuf::from("/Applications/Xcode.app/Contents/Developer")
}

/// Resolve Xcode's `mapc` binary under `dev_dir` (checking `<dev_dir>/usr/bin/mapc`,
/// `<dev_dir>/Toolchains/XcodeDefault.xctoolchain/usr/bin/mapc`, and `xcrun --find mapc` when
/// `allow_xcrun_fallback` is true). Shared by both preflight and `probe_macos_direct_toolchain`.
pub(super) fn resolve_mapc_bin(dev_dir: &Path, allow_xcrun_fallback: bool) -> Option<PathBuf> {
    let dev_bin = dev_dir.join("usr/bin");
    let tc_bin = dev_dir.join("Toolchains/XcodeDefault.xctoolchain/usr/bin");
    dev_bin
        .join("mapc")
        .is_file()
        .then(|| dev_bin.join("mapc"))
        .or_else(|| tc_bin.join("mapc").is_file().then(|| tc_bin.join("mapc")))
        .or_else(|| {
            if !allow_xcrun_fallback {
                return None;
            }
            Command::new("/usr/bin/xcrun")
                .args(["--find", "mapc"])
                .env("DEVELOPER_DIR", dev_dir)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    (!s.is_empty()).then(|| PathBuf::from(s))
                })
                .filter(|p| p.is_file())
        })
}

pub fn probe_macos_direct_toolchain_with_cache(
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Result<MacosDirectToolchain> {
    let dev_dir = resolve_effective_developer_dir(developer_dir);

    if !dev_dir.is_dir() {
        bail!(
            "macOS direct engine requires Xcode DEVELOPER_DIR, not found at {}",
            dev_dir.display()
        );
    }

    let toolchain_usr_dir = dev_dir.join("Toolchains/XcodeDefault.xctoolchain/usr");
    let tc_bin = toolchain_usr_dir.join("bin");
    let dev_bin = dev_dir.join("usr/bin");

    let require_bin = |dir: &Path, name: &str| -> Result<PathBuf> {
        let p = dir.join(name);
        if p.is_file() {
            Ok(p)
        } else {
            bail!(
                "macOS direct engine missing required Xcode tool '{name}' at {}",
                p.display()
            );
        }
    };

    let swiftc_bin = require_bin(&tc_bin, "swiftc")?;
    let swift_frontend_bin = tc_bin
        .join("swift-frontend")
        .is_file()
        .then(|| tc_bin.join("swift-frontend"));
    let swift_bin = require_bin(&tc_bin, "swift")?;
    let clang_bin = require_bin(&tc_bin, "clang")?;
    let ld_bin = require_bin(&tc_bin, "ld")?;
    let ar_bin = require_bin(&tc_bin, "ar")?;
    let actool_bin = require_bin(&dev_bin, "actool")?;
    let ibtool_bin = dev_bin
        .join("ibtool")
        .is_file()
        .then(|| dev_bin.join("ibtool"));
    let metal_bin = tc_bin.join("metal").is_file().then(|| tc_bin.join("metal"));
    let metallib_bin = tc_bin
        .join("metallib")
        .is_file()
        .then(|| tc_bin.join("metallib"))
        .or_else(|| {
            dev_dir
                .join("Toolchains/XcodeDefault.xctoolchain/usr/metal/ios/bin/metallib")
                .is_file()
                .then(|| {
                    dev_dir.join("Toolchains/XcodeDefault.xctoolchain/usr/metal/ios/bin/metallib")
                })
        });
    let xcstringstool_bin = dev_bin
        .join("xcstringstool")
        .is_file()
        .then(|| dev_bin.join("xcstringstool"));
    let momc_bin = resolve_dev_tool_bin(&dev_dir, "momc");
    let mapc_bin = resolve_mapc_bin(&dev_dir, developer_dir.is_none());
    let intentbuilderc_bin = resolve_dev_tool_bin(&dev_dir, "intentbuilderc");
    let coremlc_bin = resolve_dev_tool_bin(&dev_dir, "coremlc");
    let scntool_bin = resolve_dev_tool_bin(&dev_dir, "scntool");
    let dsymutil_bin = tc_bin
        .join("dsymutil")
        .is_file()
        .then(|| tc_bin.join("dsymutil"))
        .or_else(|| {
            Path::new("/usr/bin/dsymutil")
                .is_file()
                .then(|| PathBuf::from("/usr/bin/dsymutil"))
        });
    let lipo_bin = tc_bin
        .join("lipo")
        .is_file()
        .then(|| tc_bin.join("lipo"))
        .or_else(|| {
            Path::new("/usr/bin/lipo")
                .is_file()
                .then(|| PathBuf::from("/usr/bin/lipo"))
        });
    let strip_bin = [
        tc_bin.join("strip"),
        dev_bin.join("strip"),
        PathBuf::from("/usr/bin/strip"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let appintents_processor_bin = [
        tc_bin.join("appintentsmetadataprocessor"),
        dev_bin.join("appintentsmetadataprocessor"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let appintents_nl_processor_bin = [
        tc_bin.join("appintentsnltrainingprocessor"),
        dev_bin.join("appintentsnltrainingprocessor"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let (sdk_rel, _plat_subdir) = platform_sdk_relpath(platform);
    let sdk_path = dev_dir.join(sdk_rel);
    if !sdk_path.is_dir() {
        bail!(
            "macOS direct engine SDK for {} not found at {}",
            platform.as_str(),
            sdk_path.display()
        );
    }
    let platform_dev_dir = sdk_path
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&dev_dir)
        .to_path_buf();
    let xctest_agent_bin = [
        platform_dev_dir.join("Library/Xcode/Agents/xctest"),
        platform_dev_dir.join("usr/bin/xctest"),
        dev_bin.join("xctest"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let testing_plugin_dir = toolchain_usr_dir
        .join("lib/swift/host/plugins/testing")
        .is_dir()
        .then(|| toolchain_usr_dir.join("lib/swift/host/plugins/testing"));

    let sdk_manifest = load_or_synthesize_sdk_manifest(&sdk_path, "18.0")?;
    let sdk_version = sdk_manifest.sdk_version.clone();
    let sdk_build_version = sdk_manifest.sdk_build_version.clone();
    let xcode_product_build = read_xcode_product_build(&dev_dir);

    let (swiftc_mtime_secs, swiftc_len) = file_mtime_and_len(&swiftc_bin);
    let (clang_mtime_secs, clang_len) = file_mtime_and_len(&clang_bin);
    let version_cache_path = cache_dir.map(|cd| {
        let mut h = Sha256::new();
        h.update(b"xcloom-direct-tc-meta-v1\0");
        h.update(dev_dir.display().to_string().as_bytes());
        h.update(xcode_product_build.as_bytes());
        cd.join("toolchain-meta")
            .join(format!("{}.json", hex::encode(&h.finalize()[..12])))
    });

    let swiftc_stamp = ToolBinStamp {
        path: &swiftc_bin,
        mtime_secs: swiftc_mtime_secs,
        len: swiftc_len,
    };
    let clang_stamp = ToolBinStamp {
        path: &clang_bin,
        mtime_secs: clang_mtime_secs,
        len: clang_len,
    };
    let (swift_version, clang_version, host_os_build) = if let Some(ref vpath) = version_cache_path
    {
        if let Ok(raw) = fs::read_to_string(vpath) {
            if let Ok(cached) = serde_json::from_str::<CachedToolchainVersions>(&raw) {
                if cached.xcode_product_build == xcode_product_build
                    && cached.swiftc_mtime_secs == swiftc_mtime_secs
                    && cached.swiftc_len == swiftc_len
                    && cached.clang_mtime_secs == clang_mtime_secs
                    && cached.clang_len == clang_len
                    && !cached.host_os_build.is_empty()
                {
                    (
                        cached.swift_version,
                        cached.clang_version,
                        cached.host_os_build,
                    )
                } else {
                    query_and_cache_versions(
                        swiftc_stamp,
                        clang_stamp,
                        &xcode_product_build,
                        Some(vpath),
                    )
                }
            } else {
                query_and_cache_versions(
                    swiftc_stamp,
                    clang_stamp,
                    &xcode_product_build,
                    Some(vpath),
                )
            }
        } else {
            query_and_cache_versions(swiftc_stamp, clang_stamp, &xcode_product_build, Some(vpath))
        }
    } else {
        query_and_cache_versions(swiftc_stamp, clang_stamp, &xcode_product_build, None)
    };

    let frontend_plugin_args =
        discover_macos_direct_frontend_plugin_args(&dev_dir, &toolchain_usr_dir, platform);
    Ok(MacosDirectToolchain {
        developer_dir: dev_dir,
        toolchain_usr_dir,
        platform,
        sdk_path,
        sdk_version,
        sdk_build_version,
        xcode_product_build,
        host_os_build,
        sdk_manifest,
        swiftc_bin,
        swift_frontend_bin,
        swift_bin,
        clang_bin,
        ld_bin,
        ar_bin,
        actool_bin,
        ibtool_bin,
        metal_bin,
        metallib_bin,
        xcstringstool_bin,
        momc_bin,
        mapc_bin,
        intentbuilderc_bin,
        coremlc_bin,
        scntool_bin,
        dsymutil_bin,
        lipo_bin,
        strip_bin,
        appintents_processor_bin,
        appintents_nl_processor_bin,
        platform_dev_dir,
        xctest_agent_bin,
        testing_plugin_dir,
        swift_version,
        clang_version,
        frontend_plugin_args,
    })
}

#[derive(Clone, Copy)]
pub(super) struct ToolBinStamp<'a> {
    pub(super) path: &'a Path,
    pub(super) mtime_secs: u64,
    pub(super) len: u64,
}

pub(super) fn query_and_cache_versions(
    swiftc: ToolBinStamp<'_>,
    clang: ToolBinStamp<'_>,
    xcode_product_build: &str,
    cache_path: Option<&Path>,
) -> (String, String, String) {
    let swift_version =
        query_first_line(swiftc.path, &["--version"]).unwrap_or_else(|| "swiftc".into());
    let clang_version =
        query_first_line(clang.path, &["--version"]).unwrap_or_else(|| "clang".into());
    let host_os_build =
        query_first_line(Path::new("/usr/bin/sw_vers"), &["-buildVersion"]).unwrap_or_default();
    if let Some(p) = cache_path {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let meta = CachedToolchainVersions {
            xcode_product_build: xcode_product_build.to_string(),
            swiftc_mtime_secs: swiftc.mtime_secs,
            swiftc_len: swiftc.len,
            clang_mtime_secs: clang.mtime_secs,
            clang_len: clang.len,
            swift_version: swift_version.clone(),
            clang_version: clang_version.clone(),
            host_os_build: host_os_build.clone(),
        };
        if let Ok(json) = serde_json::to_string(&meta) {
            let tmp = unique_cache_tmp_path(
                p.parent().unwrap_or_else(|| Path::new(".")),
                "tcmeta",
                "json",
            );
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, p);
            }
        }
    }
    (swift_version, clang_version, host_os_build)
}

/// Resolve Swift optimization flag from `SWIFT_OPTIMIZATION_LEVEL` (defaulting to `-Onone` in
/// Debug and `-O` in Release).
pub(crate) fn resolve_swift_opt_flag(
    build_settings: &BTreeMap<String, String>,
    is_debug: bool,
) -> String {
    if let Some(raw) = build_settings
        .get("SWIFT_OPTIMIZATION_LEVEL")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        match raw {
            "-Onone" | "-O" | "-Osize" | "-Ounchecked" => return raw.to_string(),
            "Onone" | "none" | "0" => return "-Onone".to_string(),
            "O" | "speed" => return "-O".to_string(),
            "Osize" | "size" => return "-Osize".to_string(),
            "Ounchecked" => return "-Ounchecked".to_string(),
            _ => {}
        }
    }
    if is_debug {
        "-Onone".to_string()
    } else {
        "-O".to_string()
    }
}

/// Resolve Clang optimization flag from `GCC_OPTIMIZATION_LEVEL` (`0`, `1`, `2`, `3`, `s`, `z`,
/// `fast`; defaulting to `-O0` in Debug and `-O2` in Release).
pub(crate) fn resolve_clang_opt_flag(
    build_settings: &BTreeMap<String, String>,
    is_debug: bool,
) -> String {
    if let Some(raw) = build_settings
        .get("GCC_OPTIMIZATION_LEVEL")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if raw.starts_with("-O") {
            return raw.to_string();
        }
        match raw {
            "0" => return "-O0".to_string(),
            "1" => return "-O1".to_string(),
            "2" => return "-O2".to_string(),
            "3" => return "-O3".to_string(),
            "s" | "S" => return "-Os".to_string(),
            "z" | "Z" => return "-Oz".to_string(),
            "fast" => return "-Ofast".to_string(),
            _ => {}
        }
    }
    if is_debug {
        "-O0".to_string()
    } else {
        "-O2".to_string()
    }
}

/// Resolve Apple `ld` optimization level (`LD_OPTIMIZATION_LEVEL`, defaulting to
/// `GCC_OPTIMIZATION_LEVEL`, else `-O0` in Debug and `-Os` in Release — matching Xcode's
/// `Ld.xcspec` so Release links run `ld`'s identical code folding / deduplication pass).
pub(crate) fn resolve_linker_opt_flag(
    build_settings: &BTreeMap<String, String>,
    is_debug: bool,
) -> String {
    let raw_opt = build_settings
        .get("LD_OPTIMIZATION_LEVEL")
        .or_else(|| build_settings.get("GCC_OPTIMIZATION_LEVEL"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    if let Some(raw) = raw_opt {
        if raw.starts_with("-O") {
            return raw.to_string();
        }
        match raw {
            "0" => return "-O0".to_string(),
            "1" => return "-O1".to_string(),
            "2" => return "-O2".to_string(),
            "3" => return "-O3".to_string(),
            "s" | "S" => return "-Os".to_string(),
            "z" | "Z" => return "-Oz".to_string(),
            "fast" => return "-Ofast".to_string(),
            _ => {}
        }
    }
    if is_debug {
        "-O0".to_string()
    } else {
        "-Os".to_string()
    }
}

/// LLVM Link-Time Optimization mode resolved from Xcode's `LLVM_LTO` build setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LlvmLtoMode {
    #[default]
    Off,
    Thin,
    Full,
}

impl LlvmLtoMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Thin => "thin",
            Self::Full => "full",
        }
    }

    pub(crate) fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub(crate) fn swift_flag(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::Thin => Some("-lto=llvm-thin"),
            Self::Full => Some("-lto=llvm-full"),
        }
    }

    pub(crate) fn clang_flag(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::Thin => Some("-flto=thin"),
            Self::Full => Some("-flto=full"),
        }
    }
}

fn parse_lto_mode_setting(raw: &str) -> LlvmLtoMode {
    match raw.trim().to_ascii_uppercase().as_str() {
        "YES_THIN" | "THIN" => LlvmLtoMode::Thin,
        "YES" | "FULL" | "1" | "TRUE" => LlvmLtoMode::Full,
        _ => LlvmLtoMode::Off,
    }
}

/// Resolve Clang's `LLVM_LTO` build setting (`YES_THIN` -> ThinLTO, `YES` -> Full LTO, `NO`/empty -> Off).
/// Matches Xcode's `Clang.xcspec`: `LLVM_LTO` applies to Clang (`-flto` / `-flto=thin`), NOT Swift.
pub(crate) fn resolve_llvm_lto_mode(build_settings: &BTreeMap<String, String>) -> LlvmLtoMode {
    build_settings
        .get("LLVM_LTO")
        .map(|s| parse_lto_mode_setting(s))
        .unwrap_or(LlvmLtoMode::Off)
}

/// Resolve Swift's `SWIFT_LTO` build setting (`YES_THIN` -> ThinLTO, `YES` -> Full LTO, `NO`/empty -> Off).
/// Matches Xcode's `Swift.xcspec`: `SWIFT_LTO` controls `-lto=llvm-thin` / `-lto=llvm-full` for `swiftc`
/// and defaults to `NO` even when `LLVM_LTO` is set for Clang.
pub(crate) fn resolve_swift_lto_mode(build_settings: &BTreeMap<String, String>) -> LlvmLtoMode {
    build_settings
        .get("SWIFT_LTO")
        .map(|s| parse_lto_mode_setting(s))
        .unwrap_or(LlvmLtoMode::Off)
}

/// Effective linker LTO mode combining `LLVM_LTO` (Clang) and `SWIFT_LTO` (Swift).
pub(crate) fn resolve_effective_link_lto_mode(
    build_settings: &BTreeMap<String, String>,
) -> LlvmLtoMode {
    match (
        resolve_llvm_lto_mode(build_settings),
        resolve_swift_lto_mode(build_settings),
    ) {
        (LlvmLtoMode::Full, _) | (_, LlvmLtoMode::Full) => LlvmLtoMode::Full,
        (LlvmLtoMode::Thin, _) | (_, LlvmLtoMode::Thin) => LlvmLtoMode::Thin,
        (LlvmLtoMode::Off, LlvmLtoMode::Off) => LlvmLtoMode::Off,
    }
}

#[derive(Debug, Clone)]
pub(super) struct SpmBuildTuning {
    pub(super) arch: String,
    pub(super) swift_opt_flag: String,
    pub(super) clang_opt_flag: String,
    pub(super) enable_testing_local: bool,
    pub(super) use_wholemodule: bool,
    pub(super) llvm_lto: LlvmLtoMode,
    pub(super) swift_lto: LlvmLtoMode,
    pub(super) hot_ready: bool,
}

pub(super) fn extra_settings_enable_hot_ready(extra: &BTreeMap<String, String>) -> bool {
    extra.get("OTHER_SWIFT_FLAGS").is_some_and(|raw| {
        split_shell_words(raw)
            .iter()
            .any(|tok| tok == "-enable-implicit-dynamic")
    })
}

pub(crate) fn target_uses_cxx_interop(settings: &BTreeMap<String, String>) -> bool {
    settings
        .get("SWIFT_OBJC_INTEROP_MODE")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("objcxx"))
}

/// True when a target enables Swift/C++ interoperability via `SWIFT_OBJC_INTEROP_MODE = objcxx`
/// or an explicit `-cxx-interoperability-mode=...` (other than `off`) in `OTHER_SWIFT_FLAGS`.
pub(crate) fn target_enables_swift_cxx_interop(settings: &BTreeMap<String, String>) -> bool {
    if target_uses_cxx_interop(settings) {
        return true;
    }
    settings.get("OTHER_SWIFT_FLAGS").is_some_and(|raw| {
        split_shell_words(raw).iter().any(|tok| {
            tok.starts_with("-cxx-interoperability-mode")
                && !tok.eq_ignore_ascii_case("-cxx-interoperability-mode=off")
        })
    })
}

pub(super) fn resolve_local_index_store_path(
    work_dir: &Path,
    untrusted_pr: bool,
    allow_untrusted_plugins: bool,
) -> Option<PathBuf> {
    if untrusted_pr || !allow_untrusted_plugins {
        None
    } else {
        Some(work_dir.join("Index.noindex").join("DataStore"))
    }
}

/// Expand `$(inherited)` / `${inherited}` in an extra build setting value against the target's
/// existing value (trimmed, or empty if absent) instead of clobbering existing flags.
pub(super) fn merge_extra_build_setting_value(existing: Option<&str>, extra: &str) -> String {
    const MARKERS: [&str; 4] = [
        "$(inherited)",
        "${inherited}",
        "$(INHERITED)",
        "${INHERITED}",
    ];
    if !MARKERS.iter().any(|m| extra.contains(m)) {
        return extra.to_string();
    }
    let base = existing.map(str::trim).unwrap_or("");
    let mut out = String::with_capacity(extra.len() + base.len());
    let mut rest = extra;
    while !rest.is_empty() {
        let next_match = MARKERS
            .iter()
            .filter_map(|m| rest.find(m).map(|idx| (idx, *m)))
            .min_by_key(|(idx, _)| *idx);
        let Some((idx, marker)) = next_match else {
            out.push_str(rest);
            break;
        };
        let before = &rest[..idx];
        let after = &rest[idx + marker.len()..];
        out.push_str(before);
        if base.is_empty() {
            if out.ends_with(char::is_whitespace) && after.starts_with(char::is_whitespace) {
                out.pop();
            }
        } else {
            out.push_str(base);
        }
        rest = after;
    }
    out.trim().to_string()
}

impl SpmBuildTuning {
    pub(super) fn from_build_settings(
        extra_settings: &BTreeMap<String, String>,
        is_debug: bool,
        arch: &str,
    ) -> Self {
        let swift_opt_flag = resolve_swift_opt_flag(extra_settings, is_debug);
        let clang_opt_flag = resolve_clang_opt_flag(extra_settings, is_debug);
        let enable_testing_local = swift_enable_testability(extra_settings, is_debug);
        let use_wholemodule = swift_wholemodule_setting(extra_settings).unwrap_or(!is_debug);
        let llvm_lto = resolve_llvm_lto_mode(extra_settings);
        let swift_lto = resolve_swift_lto_mode(extra_settings);
        let hot_ready = extra_settings_enable_hot_ready(extra_settings);
        Self {
            arch: arch.to_string(),
            swift_opt_flag,
            clang_opt_flag,
            enable_testing_local,
            use_wholemodule,
            llvm_lto,
            swift_lto,
            hot_ready,
        }
    }

    pub(super) fn with_hot_ready(mut self, enabled: bool) -> Self {
        if enabled {
            self.hot_ready = true;
        }
        self
    }
}

pub(crate) fn apply_extra_build_settings_to_targets(
    proj: &mut PbxProject,
    extra: &BTreeMap<String, String>,
) -> Result<()> {
    if extra.is_empty() {
        return Ok(());
    }
    let source_root = proj.source_root.clone();
    for t in &mut proj.targets {
        for (k, v) in extra {
            let merged =
                merge_extra_build_setting_value(t.build_settings.get(k).map(String::as_str), v);
            t.build_settings.insert(k.clone(), merged);
        }
        if let Some(mv) = t
            .build_settings
            .get("MARKETING_VERSION")
            .map(|v| substitute_build_variables(v, &t.build_settings))
            && !mv.trim().is_empty()
        {
            t.marketing_version = mv;
        }
        if let Some(cv) = t
            .build_settings
            .get("CURRENT_PROJECT_VERSION")
            .map(|v| substitute_build_variables(v, &t.build_settings))
            && !cv.trim().is_empty()
        {
            t.current_project_version = cv;
        }
        if let Some(dt) = t
            .build_settings
            .get("IPHONEOS_DEPLOYMENT_TARGET")
            .map(|v| substitute_build_variables(v, &t.build_settings))
            .filter(|s| !s.trim().is_empty())
        {
            t.explicit_deployment_target = Some(dt.clone());
            t.deployment_target = dt;
        }
        if let Some(raw_ent) = t.build_settings.get("CODE_SIGN_ENTITLEMENTS").cloned() {
            let expanded = substitute_build_variables(&raw_ent, &t.build_settings);
            let trimmed = expanded.trim();
            if trimmed.is_empty() {
                t.code_sign_entitlements = None;
            } else {
                let target_src_root = t
                    .build_settings
                    .get("SRCROOT")
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| source_root.clone());
                let p = if Path::new(trimmed).is_absolute() {
                    PathBuf::from(trimmed)
                } else {
                    target_src_root.join(trimmed)
                };
                ensure_path_confined_to_source_root(
                    &p,
                    &source_root,
                    "CODE_SIGN_ENTITLEMENTS override",
                )?;
                t.code_sign_entitlements = Some(p);
            }
        }
    }
    // A command-line EXCLUDED_SOURCE_FILE_NAMES drops files planning already took in, with the
    // unsupported inputs they recorded.
    let mut unsupported = std::mem::take(&mut proj.unsupported_inputs);
    for t in &mut proj.targets {
        t.apply_source_file_name_filters(&mut unsupported);
    }
    proj.unsupported_inputs = unsupported;
    Ok(())
}

pub(super) fn resolve_target_min_os(
    target: &ResolvedPbxTarget,
    tc: &MacosDirectToolchain,
    repo_min_dt: Option<&str>,
) -> Result<String> {
    let is_ios = matches!(
        tc.platform,
        ApplePlatform::Ios | ApplePlatform::IosSimulator
    );
    let explicit_plat = target_platform_deployment_target(target, tc.platform);
    let fallback = if is_ios {
        target.explicit_deployment_target.as_deref()
    } else {
        None
    };
    resolve_effective_ios_deployment_target(
        &tc.sdk_manifest,
        &tc.sdk_path,
        true,
        None,
        if is_ios { repo_min_dt } else { None },
        explicit_plat.as_deref().or(fallback),
    )
}

/// The target's `<PLATFORM>_DEPLOYMENT_TARGET` for `platform`, evaluated; `None` when unset or
/// empty.
fn target_platform_deployment_target(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Option<String> {
    target
        .build_settings
        .get(platform.deployment_target_setting())
        .map(|v| substitute_build_variables(v, &target.build_settings))
        .filter(|s| !s.trim().is_empty())
}

/// Leads the warning [`sdk_default_deployment_target_note`] returns, so the build can print it on
/// stderr (even with `--json`) without printing every other engine warning.
pub const SDK_DEFAULT_DEPLOYMENT_TARGET_WARNING: &str = "XCLOOM-DEPLOYMENT-TARGET-DEFAULT";

/// A note for a target built at the SDK's default deployment target because nothing set one
/// (no `<PLATFORM>_DEPLOYMENT_TARGET`, and for iOS no `.xcloom.json` minimum either). Xcode does
/// the same, but that default is the SDK version, so the app needs the newest OS to launch.
/// `None` when the project chose a deployment target. Pure.
pub(super) fn sdk_default_deployment_target_note(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    repo_min_dt: Option<&str>,
    min_os: &str,
) -> Option<String> {
    let is_ios = matches!(platform, ApplePlatform::Ios | ApplePlatform::IosSimulator);
    let chosen = target_platform_deployment_target(target, platform).is_some()
        || (is_ios
            && (target.explicit_deployment_target.is_some()
                || repo_min_dt.is_some_and(|v| !v.trim().is_empty())));
    if chosen {
        return None;
    }
    let setting = platform.deployment_target_setting();
    Some(format!(
        "{SDK_DEFAULT_DEPLOYMENT_TARGET_WARNING}: target '{}' sets no {setting}, so it was built for {min_os}, the SDK default (as Xcode does) and needs that OS version or newer to launch; set {setting} (XcodeGen: options.deploymentTarget) to support older versions",
        target.name
    ))
}

/// Public framework directories Xcode puts on `TEST_FRAMEWORK_SEARCH_PATHS` for unit-test
/// targets: `$(PLATFORM_DIR)/Developer/Library/Frameworks` (`XCTest`, `Testing`) and
/// `$(SDKROOT)/Developer/Library/Frameworks` (`StoreKitTest`). Only existing directories.
pub(super) fn test_framework_search_dirs(tc: &MacosDirectToolchain) -> Vec<PathBuf> {
    [
        tc.platform_dev_dir.join("Library/Frameworks"),
        tc.sdk_path.join("Developer/Library/Frameworks"),
    ]
    .into_iter()
    .filter(|d| d.is_dir())
    .collect()
}

/// Swift compiler flags enabling `import XCTest` and Swift 6 `import Testing` (`@Test`, `#expect`)
/// for `com.apple.product-type.bundle.unit-test` targets.
pub(super) fn testing_swift_flags(tc: &MacosDirectToolchain) -> Vec<String> {
    let mut flags = Vec::new();
    for fw in test_framework_search_dirs(tc) {
        flags.push("-F".to_string());
        flags.push(fw.display().to_string());
    }
    let plat_pfw = tc.platform_dev_dir.join("Library/PrivateFrameworks");
    if plat_pfw.is_dir() {
        flags.push("-F".to_string());
        flags.push(plat_pfw.display().to_string());
    }
    let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
    if plat_usr_lib.is_dir() {
        flags.push("-I".to_string());
        flags.push(plat_usr_lib.display().to_string());
        flags.push("-L".to_string());
        flags.push(plat_usr_lib.display().to_string());
    }
    if let Some(ref testing_plugins) = tc.testing_plugin_dir {
        let tc_server = tc.toolchain_usr_dir.join("bin/swift-plugin-server");
        if tc_server.is_file() {
            flags.push("-external-plugin-path".to_string());
            flags.push(format!(
                "{}#{}",
                testing_plugins.display(),
                tc_server.display()
            ));
        }
        flags.push("-plugin-path".to_string());
        flags.push(testing_plugins.display().to_string());
    }
    flags
}

/// Return the effective target architecture for macOS direct builds (`ARCHS` override when
/// explicitly set to a supported single arch, otherwise host/default `arm64`).
pub(super) fn macos_direct_target_arch(
    platform: ApplePlatform,
    build_settings: &BTreeMap<String, String>,
) -> String {
    if let Some(raw) = build_settings
        .get("ARCHS")
        .or_else(|| build_settings.get("CURRENT_ARCH"))
    {
        for tok in raw.split_whitespace() {
            let t = tok.trim();
            if matches!(t, "arm64" | "x86_64" | "arm64_32" | "arm64e") {
                return t.to_string();
            }
        }
    }
    if matches!(platform, ApplePlatform::IosSimulator | ApplePlatform::MacOs)
        && std::env::consts::ARCH == "x86_64"
    {
        "x86_64".to_string()
    } else {
        "arm64".to_string()
    }
}

/// Return true when a target must be compiled with `-application-extension` (`swiftc`) and
/// `-fapplication-extension` (`clang`): either because it is an app extension bundle OR because
/// its resolved build settings set `APPLICATION_EXTENSION_API_ONLY = YES` (case-insensitive).
pub(super) fn target_application_extension_api_only(
    target: &ResolvedPbxTarget,
    is_appex: bool,
) -> bool {
    is_appex
        || target
            .build_settings
            .get("APPLICATION_EXTENSION_API_ONLY")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"))
}

/// Resolve the OS execution sandbox (`CommandSandbox`) and compiler/linker flag path policy
/// (`FlagPathPolicy`) for a macOS direct build.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_direct_macos_sandbox_and_policy(
    sandbox_mode: crate::sandbox::SandboxMode,
    trusted: bool,
    source_root: &Path,
    work_dir: &Path,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    shared_module_cache: &Path,
    cloned_source_packages_dirs: &[PathBuf],
    tc: &MacosDirectToolchain,
) -> Result<(
    crate::sandbox::CommandSandbox,
    crate::flag_policy::FlagPathPolicy,
)> {
    let mut read_roots: Vec<PathBuf> = vec![
        source_root.to_path_buf(),
        tc.developer_dir.clone(),
        tc.sdk_path.clone(),
        tc.toolchain_usr_dir.clone(),
        tc.platform_dev_dir.clone(),
    ];
    for bin in [&tc.swiftc_bin, &tc.clang_bin, &tc.actool_bin, &tc.ar_bin] {
        if let Some(root) = crate::sandbox::toolchain_root_for_binary(bin)
            && !read_roots.contains(&root)
        {
            read_roots.push(root);
        }
    }
    for d in cloned_source_packages_dirs {
        if !read_roots.contains(d) {
            read_roots.push(d.clone());
        }
    }
    if let Some(gdir) = global_cache_dir
        && !read_roots.contains(&gdir.to_path_buf())
    {
        read_roots.push(gdir.to_path_buf());
    }
    let mut write_roots: Vec<PathBuf> = vec![
        work_dir.to_path_buf(),
        cache_dir.to_path_buf(),
        shared_module_cache.to_path_buf(),
    ];
    if trusted
        && let Some(gdir) = global_cache_dir
        && !write_roots.contains(&gdir.to_path_buf())
    {
        write_roots.push(gdir.to_path_buf());
    }
    let private_tmp = (!trusted || sandbox_mode == crate::sandbox::SandboxMode::Required)
        .then(|| work_dir.join(".sandbox-tmp"));
    let roots = crate::sandbox::SandboxRoots {
        read: read_roots.clone(),
        write: write_roots.clone(),
        private_tmp,
    };
    let sandbox = crate::sandbox::resolve_command_sandbox(
        sandbox_mode,
        trusted,
        roots,
        crate::sandbox::probe_sandbox_backend(),
    )?;
    let flag_policy = crate::flag_policy::FlagPathPolicy {
        base_dir: source_root.to_path_buf(),
        read_roots,
        write_roots,
        trusted,
    };
    Ok((sandbox, flag_policy))
}

/// Validate compiler/linker flags against an active [`crate::flag_policy::FlagPathPolicy`].
pub(super) fn validate_direct_flags_with_policy(
    flags: &[String],
    dialect: crate::flag_policy::FlagDialect,
    cwd: &Path,
    policy: Option<&crate::flag_policy::FlagPathPolicy>,
    setting_name: &str,
) -> Result<()> {
    crate::pbxproj_build::validate_compiler_flags(flags)?;
    if let Some(pol) = policy {
        let mut scoped = pol.clone();
        scoped.base_dir = cwd.to_path_buf();
        crate::flag_policy::validate_flag_paths(flags, dialect, &scoped, setting_name)?;
    }
    Ok(())
}

pub(super) fn direct_command_with_sandbox(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    tc: &MacosDirectToolchain,
    sandbox: Option<&crate::sandbox::CommandSandbox>,
) -> Command {
    let mut cmd = if let Some(sb) = sandbox {
        if sb.is_active() {
            sb.command(bin, args, cwd)
        } else {
            let mut c = Command::new(bin);
            c.args(args);
            if let Some(d) = cwd {
                c.current_dir(d);
            }
            crate::sandbox::scrub_repo_code_env(&mut c);
            c
        }
    } else {
        let mut c = Command::new(bin);
        c.args(args);
        if let Some(d) = cwd {
            c.current_dir(d);
        }
        c
    };
    cmd.env("DEVELOPER_DIR", &tc.developer_dir);
    cmd
}

#[allow(dead_code)]
pub(super) fn run_direct_tool(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    tc: &MacosDirectToolchain,
    step_label: &str,
) -> Result<()> {
    run_direct_tool_with_sandbox(bin, args, cwd, tc, None, step_label)
}

pub(super) fn run_direct_tool_with_sandbox(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    tc: &MacosDirectToolchain,
    sandbox: Option<&crate::sandbox::CommandSandbox>,
    step_label: &str,
) -> Result<()> {
    trace_tool_command(bin, args, step_label);
    let cmd = direct_command_with_sandbox(bin, args, cwd, tc, sandbox);
    finish_checked_output(cmd, bin, step_label)
}

/// `XCLOOM_DIRECT_TRACE_TOOLS=1` prints every external tool command to stderr, for comparing
/// with an `xcodebuild` log.
fn trace_tool_command(bin: &Path, args: &[String], step_label: &str) {
    if std::env::var_os("XCLOOM_DIRECT_TRACE_TOOLS").is_some() {
        eprintln!(
            "xcloom tool [{step_label}]: {} {}",
            bin.display(),
            args.join(" ")
        );
    }
}

pub(super) fn run_direct_tool_with_sandbox_capture(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    tc: &MacosDirectToolchain,
    sandbox: Option<&crate::sandbox::CommandSandbox>,
    step_label: &str,
) -> Result<String> {
    trace_tool_command(bin, args, step_label);
    let cmd = direct_command_with_sandbox(bin, args, cwd, tc, sandbox);
    crate::pbxproj_build::finish_checked_output_captured(cmd, bin, step_label)
}

pub(super) fn run_direct_tool_ctx(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    ctx: &super::DirectBuildCtx<'_>,
    step_label: &str,
) -> Result<()> {
    run_direct_tool_with_sandbox(bin, args, cwd, ctx.tc, ctx.sandbox, step_label)
}

pub(super) fn run_direct_tool_ctx_capture(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    ctx: &super::DirectBuildCtx<'_>,
    step_label: &str,
) -> Result<String> {
    run_direct_tool_with_sandbox_capture(bin, args, cwd, ctx.tc, ctx.sandbox, step_label)
}

pub(super) fn parse_direct_compiler_warnings(
    raw_output: &str,
    source_root: &Path,
    compile_cwd: Option<&Path>,
) -> Vec<xcloom_core::diagnostics::CompilerDiagnostic> {
    if raw_output.trim().is_empty() || !raw_output.contains("warning:") {
        return Vec::new();
    }
    let cwd_prefix = compile_cwd.map(|p| {
        let mut s = p.to_string_lossy().into_owned();
        if !s.ends_with('/') {
            s.push('/');
        }
        s
    });
    let mut parsed =
        xcloom_core::diagnostics::parse_xcode_diagnostics(raw_output, Some(source_root), 200);
    parsed.retain(|d| d.severity == "warning");
    for d in &mut parsed {
        if let Some(ref mut f) = d.file {
            if let Some(ref cp) = cwd_prefix
                && let Some(rel) = f.strip_prefix(cp.as_str())
            {
                *f = rel.to_string();
            }
            while let Some(rel) = f.strip_prefix("../.wt/") {
                *f = rel.to_string();
            }
            while let Some(rel) = f.strip_prefix("./") {
                *f = rel.to_string();
            }
        }
    }
    dedup_compiler_diagnostics(&mut parsed);
    parsed
}

pub(super) fn dedup_compiler_diagnostics(
    diags: &mut Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
) {
    let mut seen = BTreeSet::new();
    diags.retain(|d| {
        seen.insert((
            d.severity.clone(),
            d.file.clone(),
            d.line,
            d.column,
            d.message.clone(),
        ))
    });
}

pub(super) fn cached_diag_sidecar_path(obj_path: &Path) -> PathBuf {
    let mut os = obj_path.as_os_str().to_os_string();
    os.push(".diag.json");
    PathBuf::from(os)
}

pub(super) fn read_cached_sidecar_diagnostics(
    obj_path: &Path,
) -> Vec<xcloom_core::diagnostics::CompilerDiagnostic> {
    let p = cached_diag_sidecar_path(obj_path);
    if !p.is_file() {
        return Vec::new();
    }
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(super) fn write_cached_sidecar_diagnostics(
    obj_path: &Path,
    diags: &[xcloom_core::diagnostics::CompilerDiagnostic],
) {
    if diags.is_empty() {
        return;
    }
    let p = cached_diag_sidecar_path(obj_path);
    let Ok(bytes) = serde_json::to_vec(diags) else {
        return;
    };
    let seq = NEXT_STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = p.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, &p).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

pub(super) fn diagnostic_matches_source_rel(
    diag: &xcloom_core::diagnostics::CompilerDiagnostic,
    rel_path: &str,
) -> bool {
    let Some(ref f) = diag.file else {
        return false;
    };
    let norm_f = f.trim_start_matches("./");
    let norm_rel = rel_path.trim_start_matches("./");
    norm_f == norm_rel
        || norm_f.ends_with(&format!("/{norm_rel}"))
        || norm_rel.ends_with(&format!("/{norm_f}"))
}

pub(super) fn effective_jobs() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 64))
        .unwrap_or(8)
}

/// Prefer Apple Silicon performance cores (`hw.perflevel0.physicalcpu`, e.g. 24 P-cores on a
/// 24P+8E chip) for heavy `swift-frontend`/`clang` concurrency so critical-path SwiftUI files
/// never spill onto slower efficiency cores or thrash memory bandwidth.
pub(super) fn perf_core_jobs() -> usize {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_char, c_int, c_void};
        unsafe extern "C" {
            fn sysctlbyname(
                name: *const c_char,
                oldp: *mut c_void,
                oldlenp: *mut usize,
                newp: *const c_void,
                newlen: usize,
            ) -> c_int;
        }
        let mut pcores: i32 = 0;
        let mut len = std::mem::size_of::<i32>();
        let rc = unsafe {
            sysctlbyname(
                c"hw.perflevel0.physicalcpu".as_ptr(),
                (&mut pcores as *mut i32).cast::<c_void>(),
                &mut len,
                std::ptr::null(),
                0,
            )
        };
        if rc == 0 && pcores >= 2 {
            return (pcores as usize).clamp(2, 64);
        }
    }
    effective_jobs()
}

/// Set the access and modification time of any path (regular file, directory, or symlink when
/// `follow_symlinks == false`) via POSIX `utimensat(AT_FDCWD, ...)` without external crates.
#[cfg(unix)]
pub(super) fn set_path_mtime(path: &Path, time: SystemTime, follow_symlinks: bool) {
    use std::ffi::{c_char, c_int, c_long, CString};
    use std::os::unix::ffi::OsStrExt;
    #[repr(C)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }
    unsafe extern "C" {
        fn utimensat(
            dirfd: c_int,
            pathname: *const c_char,
            times: *const Timespec,
            flags: c_int,
        ) -> c_int;
    }
    #[cfg(target_os = "macos")]
    const AT_FDCWD: c_int = -2;
    #[cfg(not(target_os = "macos"))]
    const AT_FDCWD: c_int = -100;

    #[cfg(target_os = "macos")]
    const AT_SYMLINK_NOFOLLOW: c_int = 0x0020;
    #[cfg(not(target_os = "macos"))]
    const AT_SYMLINK_NOFOLLOW: c_int = 0x0100;

    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let dur = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let ts = [
        Timespec {
            tv_sec: dur.as_secs() as c_long,
            tv_nsec: dur.subsec_nanos() as c_long,
        },
        Timespec {
            tv_sec: dur.as_secs() as c_long,
            tv_nsec: dur.subsec_nanos() as c_long,
        },
    ];
    let flags = if follow_symlinks {
        0
    } else {
        AT_SYMLINK_NOFOLLOW
    };
    unsafe {
        let _ = utimensat(AT_FDCWD, cpath.as_ptr(), ts.as_ptr(), flags);
    }
}

#[cfg(not(unix))]
pub(super) fn set_path_mtime(path: &Path, time: SystemTime, _follow_symlinks: bool) {
    if let Ok(f) = fs::File::options().write(true).open(path) {
        let _ = f.set_modified(time);
    }
}

/// Convert driver-style `swiftc` flags into direct `swift-frontend` flags by unwrapping
/// `-Xfrontend <arg>` pairs and dropping driver-only options.
pub(super) fn swiftc_args_to_frontend_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-Xfrontend"
            && let Some(next) = args.get(i + 1)
        {
            out.push(next.clone());
            i += 2;
            continue;
        }
        if matches!(
            a,
            "-whole-module-optimization" | "-wmo" | "-incremental" | "-enable-batch-mode"
        ) {
            i += 1;
            continue;
        }
        if a == "-j" || a == "-num-threads" {
            i += 2;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

pub(super) fn actool_platform_name(platform: ApplePlatform) -> &'static str {
    platform.sdk_platform_name()
}

/// Shared unhashed Clang compilation flags (`-fdebug-prefix-map` plus optional generated Swift
/// Objective-C header search directory) used across app, SPM, non-app, and test builds.
pub(super) fn clang_unhashed_debug_prefix_flags(
    source_root: &Path,
    generated_header_dir: Option<&Path>,
) -> Vec<String> {
    let mut unhashed = vec![format!(
        "-fdebug-prefix-map={}=/^src",
        source_root.display()
    )];
    if let Some(gh) = generated_header_dir {
        unhashed.push("-I".into());
        unhashed.push(gh.display().to_string());
    }
    unhashed
}

pub(super) fn resolve_dev_tool_bin(dev_dir: &Path, tool_name: &str) -> Option<PathBuf> {
    let dev_bin = dev_dir.join("usr/bin").join(tool_name);
    if dev_bin.is_file() {
        return Some(dev_bin);
    }
    let tc_bin = dev_dir
        .join("Toolchains/XcodeDefault.xctoolchain/usr/bin")
        .join(tool_name);
    if tc_bin.is_file() {
        return Some(tc_bin);
    }
    None
}

/// Check whether `mapc` (Core Data mapping model compiler) is available under the resolved
/// `DEVELOPER_DIR`, using the exact same lookup as [`probe_macos_direct_toolchain`].
pub fn developer_dir_has_mapc(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    resolve_mapc_bin(&dev_dir, developer_dir.is_none()).is_some()
}

pub(super) fn developer_dir_has_intentbuilderc(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    resolve_dev_tool_bin(&dev_dir, "intentbuilderc").is_some()
}

pub(super) fn developer_dir_has_coremlc(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    resolve_dev_tool_bin(&dev_dir, "coremlc").is_some()
}

pub(super) fn developer_dir_has_scntool(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    resolve_dev_tool_bin(&dev_dir, "scntool").is_some()
}

pub(super) fn developer_dir_has_ibtool(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    resolve_dev_tool_bin(&dev_dir, "ibtool").is_some()
}

/// Whether a working `metal` compiler is reachable: since Xcode 26 it is a separately downloaded
/// component that `xcrun` resolves (from a cryptex mount); without it the toolchain's
/// `usr/bin/metal` is a stub that only prints how to download it.
pub(super) fn developer_dir_has_metal(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    let runs = |cmd: &mut std::process::Command| {
        cmd.env("DEVELOPER_DIR", &dev_dir).output().is_ok_and(|o| {
            o.status.success()
                && !String::from_utf8_lossy(&o.stderr).contains("missing Metal Toolchain")
        })
    };
    runs(std::process::Command::new("/usr/bin/xcrun").args(["metal", "--version"]))
}

pub(super) fn developer_dir_has_momc(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    resolve_dev_tool_bin(&dev_dir, "momc").is_some()
}

pub(super) fn target_supports_platform(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> bool {
    if target.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE
        || target.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY
    {
        return true;
    }
    let want = actool_platform_name(platform);
    if let Some(sp) = target
        .build_settings
        .get("SUPPORTED_PLATFORMS")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return split_shell_words(sp)
            .iter()
            .any(|p| p.eq_ignore_ascii_case(want));
    }
    if let Some(sdk) = target
        .build_settings
        .get("SDKROOT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let s = sdk.to_ascii_lowercase();
        match platform {
            ApplePlatform::Ios | ApplePlatform::IosSimulator => {
                return s.contains("iphone") || s == "auto";
            }
            ApplePlatform::MacOs => return s.contains("macos") || s == "auto",
            ApplePlatform::WatchOs => return s.contains("watch") || s == "auto",
            ApplePlatform::TvOs => return s.contains("appletv") || s == "auto",
            ApplePlatform::VisionOs => {
                return s.contains("xros") || s.contains("vision") || s == "auto"
            }
        }
    }
    true
}

pub(super) fn snake_to_pascal_feature(snake: &str) -> String {
    snake
        .split('_')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let mut chars = seg.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
            }
        })
        .collect()
}

/// Map an Xcode `SWIFT_VERSION` build setting (e.g. `"5.0"`, `"5.10"`, `"6.2"`) to a valid
/// `swiftc -swift-version` language mode (`"4"`, `"4.2"`, `"5"`, `"6"`).
pub(crate) fn normalize_xcode_swift_language_mode(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "6" || trimmed.starts_with("6.") {
        "6".to_string()
    } else if trimmed == "5" || trimmed.starts_with("5.") {
        "5".to_string()
    } else if trimmed == "4.2" || trimmed.starts_with("4.2.") {
        "4.2".to_string()
    } else if trimmed == "4" || trimmed == "4.0" || trimmed.starts_with("4.0.") {
        "4".to_string()
    } else {
        trimmed.strip_suffix(".0").unwrap_or(trimmed).to_string()
    }
}

fn is_xcode_bool_yes(raw: &str) -> bool {
    let t = raw.trim();
    t.eq_ignore_ascii_case("YES") || t == "1" || t.eq_ignore_ascii_case("true")
}

fn is_xcode_bool_no(raw: &str) -> bool {
    let t = raw.trim();
    t.eq_ignore_ascii_case("NO") || t == "0" || t.eq_ignore_ascii_case("false")
}

fn is_swift6_builtin_upcoming_feature(feat: &str) -> bool {
    // Verified empirically against Apple Swift 6 (`swiftc -swift-version 6 -warnings-as-errors`):
    // these 3 approachable-concurrency features are already enabled in Swift 6 language mode and
    // emit a warning/error if re-passed via `-enable-upcoming-feature`, while
    // `InferIsolatedConformances` (SE-0470) and `NonisolatedNonsendingByDefault` (SE-0461) remain
    // upcoming features in Swift 6 mode.
    matches!(
        feat,
        "DisableOutwardActorInference"
            | "GlobalActorIsolatedTypesUsability"
            | "InferSendableFromCaptures"
    )
}

/// Extract the major Swift language version (`4`, `5`, `6`, ...) from `SWIFT_VERSION` or
/// `OTHER_SWIFT_FLAGS` (`-swift-version <v>`), defaulting to `5` when unset (matching `swiftc`).
pub(crate) fn resolve_swift_language_major_version(settings: &BTreeMap<String, String>) -> u32 {
    if let Some(raw) = settings
        .get("SWIFT_VERSION")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let norm = normalize_xcode_swift_language_mode(raw);
        if let Some(maj) = norm.split('.').next().and_then(|s| s.parse::<u32>().ok()) {
            return maj;
        }
    }
    if let Some(raw_flags) = settings.get("OTHER_SWIFT_FLAGS") {
        let toks = split_shell_words(raw_flags);
        let mut i = 0usize;
        while i < toks.len() {
            let val = if toks[i] == "-swift-version" {
                i += 1;
                toks.get(i).map(String::as_str)
            } else {
                toks[i].strip_prefix("-swift-version=")
            };
            if let Some(v) = val {
                let norm = normalize_xcode_swift_language_mode(v);
                if let Some(maj) = norm.split('.').next().and_then(|s| s.parse::<u32>().ok()) {
                    return maj;
                }
            }
            i += 1;
        }
    }
    5
}

/// Append Swift concurrency flags (`-strict-concurrency`, `-enable-upcoming-feature`,
/// `-default-isolation`) for a specific Swift language major version (`swift_major`).
///
/// Omits upcoming features that are already built into Swift 6 language mode when
/// `swift_major >= 6`, and honors explicit `SWIFT_UPCOMING_FEATURE_* = NO/0/false` opt-outs.
pub(crate) fn append_xcode_swift_concurrency_flags_for_major(
    settings: &BTreeMap<String, String>,
    swift_major: u32,
    flags: &mut Vec<String>,
) {
    if let Some(strict) = settings
        .get("SWIFT_STRICT_CONCURRENCY")
        .map(|s| s.trim().to_ascii_lowercase())
        && matches!(strict.as_str(), "minimal" | "targeted" | "complete")
    {
        flags.push(format!("-strict-concurrency={strict}"));
    }
    let mut upcoming: BTreeSet<String> = BTreeSet::new();
    let mut disabled: BTreeSet<String> = BTreeSet::new();
    if settings
        .get("SWIFT_APPROACHABLE_CONCURRENCY")
        .is_some_and(|v| is_xcode_bool_yes(v))
    {
        for feat in [
            "DisableOutwardActorInference",
            "GlobalActorIsolatedTypesUsability",
            "InferIsolatedConformances",
            "InferSendableFromCaptures",
            "NonisolatedNonsendingByDefault",
        ] {
            if swift_major >= 6 && is_swift6_builtin_upcoming_feature(feat) {
                continue;
            }
            upcoming.insert(feat.into());
        }
    }
    for (k, v) in settings {
        if let Some(rest) = k.strip_prefix("SWIFT_UPCOMING_FEATURE_") {
            let feat = snake_to_pascal_feature(rest);
            if feat.is_empty() {
                continue;
            }
            if is_xcode_bool_no(v) {
                disabled.insert(feat);
            } else if is_xcode_bool_yes(v)
                && !(swift_major >= 6 && is_swift6_builtin_upcoming_feature(&feat))
            {
                upcoming.insert(feat);
            }
        }
    }
    for feat in &disabled {
        upcoming.remove(feat);
    }
    for feat in upcoming {
        flags.push("-enable-upcoming-feature".into());
        flags.push(feat);
    }
    if let Some(iso) = settings
        .get("SWIFT_DEFAULT_ACTOR_ISOLATION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("nonisolated"))
    {
        flags.push("-default-isolation".into());
        flags.push(iso.to_string());
    }
}

pub(crate) fn append_xcode_swift_concurrency_flags(
    settings: &BTreeMap<String, String>,
    flags: &mut Vec<String>,
) {
    let swift_major = resolve_swift_language_major_version(settings);
    append_xcode_swift_concurrency_flags_for_major(settings, swift_major, flags);
}

pub(super) fn resolve_target_devices(
    platform: ApplePlatform,
    targeted_device_family: Option<&str>,
) -> Vec<String> {
    match platform {
        ApplePlatform::MacOs => vec!["mac".into()],
        ApplePlatform::WatchOs => vec!["watch".into()],
        ApplePlatform::TvOs => vec!["tv".into()],
        ApplePlatform::VisionOs => vec!["vision".into()],
        ApplePlatform::Ios | ApplePlatform::IosSimulator => {
            let mut out = Vec::new();
            if let Some(raw) = targeted_device_family.filter(|s| !s.trim().is_empty()) {
                for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
                    match tok.trim() {
                        "1" if !out.iter().any(|x| x == "iphone") => out.push("iphone".into()),
                        "2" if !out.iter().any(|x| x == "ipad") => out.push("ipad".into()),
                        "7" if !out.iter().any(|x| x == "vision") => out.push("vision".into()),
                        _ => {}
                    }
                }
            }
            if out.is_empty() {
                out.push("iphone".into());
                out.push("ipad".into());
            }
            out
        }
    }
}

pub(super) fn catalog_contains_named_set(catalogs: &[PathBuf], name: &str, suffix: &str) -> bool {
    let target = format!("{name}.{suffix}");
    let icon_bundle = format!("{name}.icon");
    fn walk(dir: &Path, target: &str) -> bool {
        let Ok(rd) = fs::read_dir(dir) else {
            return false;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if let Some(fname) = p.file_name().and_then(|s| s.to_str())
                && fname == target
            {
                return true;
            }
            if p.is_dir() && walk(&p, target) {
                return true;
            }
        }
        false
    }
    catalogs.iter().any(|c| {
        if suffix == "appiconset"
            && c.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(&icon_bundle))
        {
            return true;
        }
        walk(c, &target)
    })
}

pub(super) type PcmPrewarmGate = Arc<(Mutex<bool>, Condvar)>;

/// Spawn a single cold SDK Clang `.pcm` + Swift `.swiftmodule` pre-warm asynchronously without
/// blocking `plan_ms`, C/C++ targets, `actool`, or BuildToolPlugins; only Swift compilations
/// wait on the returned gate.
pub(super) fn spawn_cold_sdk_pcm_prewarm(
    tc: &MacosDirectToolchain,
    shared_module_cache: &Path,
    session_file: Option<&Path>,
    prewarm_triple: &str,
    is_debug: bool,
    pcm_prewarm_needed: bool,
) -> (PcmPrewarmGate, Option<std::thread::JoinHandle<u64>>) {
    let pcm_gate: Arc<(Mutex<bool>, Condvar)> =
        Arc::new((Mutex::new(!pcm_prewarm_needed), Condvar::new()));
    if !pcm_prewarm_needed {
        return (pcm_gate, None);
    }
    let fe_p = tc
        .swift_frontend_bin
        .clone()
        .unwrap_or_else(|| tc.swiftc_bin.clone());
    let sdk_p = tc.sdk_path.clone();
    let sdk_ver = tc.sdk_version.clone();
    let mc_p = shared_module_cache.to_path_buf();
    let sf_opt = session_file.map(Path::to_path_buf);
    let dev_p = tc.developer_dir.clone();
    let trip = prewarm_triple.to_string();
    let plat = tc.platform;
    let gate = Arc::clone(&pcm_gate);
    let handle = std::thread::spawn(move || {
        let tp = Instant::now();
        // Tier 1 (~0.8s): warm Foundation + Darwin/CoreFoundation PCMs, then unblock root Swift
        // targets immediately (~2s earlier than waiting for UIKit+SwiftUI).
        let _ = super::pcm_seed::run_sdk_pcm_prewarm_invocation(
            &fe_p,
            &sdk_p,
            &sdk_ver,
            &dev_p,
            plat,
            &mc_p,
            sf_opt.as_deref(),
            &trip,
            "6",
            &[],
            is_debug,
            is_debug,
            "import Foundation\n",
            "fnd",
        );
        let ms = tp.elapsed().as_millis() as u64;
        let (lock, cv) = &*gate;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        // Tier 2 (non-blocking background): reuse warm Foundation PCMs to warm UIKit/AppKit +
        // SwiftUI PCMs before downstream UI targets start compiling.
        let _ = super::pcm_seed::run_sdk_pcm_prewarm_invocation(
            &fe_p,
            &sdk_p,
            &sdk_ver,
            &dev_p,
            plat,
            &mc_p,
            sf_opt.as_deref(),
            &trip,
            "6",
            &[],
            is_debug,
            is_debug,
            super::pcm_seed::sdk_pcm_ui_imports(plat),
            "ui",
        );
        ms
    });
    (pcm_gate, Some(handle))
}

#[cfg(test)]
mod concurrency_flag_tests {
    use super::*;

    fn collect_upcoming(flags: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 1 < flags.len() {
            if flags[i] == "-enable-upcoming-feature" {
                out.push(flags[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
        }
        out
    }

    #[test]
    fn approachable_concurrency_swift5_emits_all_five_and_swift6_omits_builtins() {
        let mut s5 = BTreeMap::new();
        s5.insert("SWIFT_VERSION".into(), "5.10".into());
        s5.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
        let mut f5 = Vec::new();
        append_xcode_swift_concurrency_flags(&s5, &mut f5);
        assert_eq!(
            collect_upcoming(&f5),
            vec![
                "DisableOutwardActorInference",
                "GlobalActorIsolatedTypesUsability",
                "InferIsolatedConformances",
                "InferSendableFromCaptures",
                "NonisolatedNonsendingByDefault",
            ]
        );

        for ver in ["6", "6.0", "6.2"] {
            let mut s6 = BTreeMap::new();
            s6.insert("SWIFT_VERSION".into(), ver.into());
            s6.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
            s6.insert(
                "SWIFT_UPCOMING_FEATURE_INTERNAL_IMPORTS_BY_DEFAULT".into(),
                "true".into(),
            );
            let mut f6 = Vec::new();
            append_xcode_swift_concurrency_flags(&s6, &mut f6);
            assert_eq!(
                collect_upcoming(&f6),
                vec![
                    "InferIsolatedConformances",
                    "InternalImportsByDefault",
                    "NonisolatedNonsendingByDefault",
                ],
                "Swift {ver} must omit Swift 6 built-in upcoming features"
            );
        }
    }

    #[test]
    fn approachable_concurrency_respects_explicit_no_zero_false_opt_outs_and_other_swift_flags() {
        let mut settings = BTreeMap::new();
        settings.insert("SWIFT_VERSION".into(), "5.0".into());
        settings.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
        settings.insert(
            "SWIFT_UPCOMING_FEATURE_NONISOLATED_NONSENDING_BY_DEFAULT".into(),
            "NO".into(),
        );
        settings.insert(
            "SWIFT_UPCOMING_FEATURE_INFER_ISOLATED_CONFORMANCES".into(),
            "0".into(),
        );
        settings.insert(
            "SWIFT_UPCOMING_FEATURE_INFER_SENDABLE_FROM_CAPTURES".into(),
            "false".into(),
        );
        let mut flags = Vec::new();
        append_xcode_swift_concurrency_flags(&settings, &mut flags);
        assert_eq!(
            collect_upcoming(&flags),
            vec![
                "DisableOutwardActorInference",
                "GlobalActorIsolatedTypesUsability",
            ]
        );

        let mut via_other = BTreeMap::new();
        via_other.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "1".into());
        via_other.insert("OTHER_SWIFT_FLAGS".into(), "-swift-version 6".into());
        via_other.insert(
            "SWIFT_UPCOMING_FEATURE_NONISOLATED_NONSENDING_BY_DEFAULT".into(),
            "NO".into(),
        );
        let mut flags_other = Vec::new();
        append_xcode_swift_concurrency_flags(&via_other, &mut flags_other);
        assert_eq!(
            collect_upcoming(&flags_other),
            vec!["InferIsolatedConformances"]
        );
    }

    #[test]
    fn target_enables_swift_cxx_interop_detects_build_setting_and_other_swift_flags() {
        let mut s = BTreeMap::new();
        assert!(!target_enables_swift_cxx_interop(&s));
        s.insert("SWIFT_OBJC_INTEROP_MODE".into(), "objcxx".into());
        assert!(target_enables_swift_cxx_interop(&s));

        let mut s2 = BTreeMap::new();
        s2.insert(
            "OTHER_SWIFT_FLAGS".into(),
            "-cxx-interoperability-mode=default".into(),
        );
        assert!(target_enables_swift_cxx_interop(&s2));

        let mut s3 = BTreeMap::new();
        s3.insert(
            "OTHER_SWIFT_FLAGS".into(),
            "-cxx-interoperability-mode=off".into(),
        );
        assert!(!target_enables_swift_cxx_interop(&s3));
    }
}
