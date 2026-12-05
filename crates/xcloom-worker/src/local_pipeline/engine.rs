//! Local build engine selection inputs: engine kinds, engine errors, platform and
//! configuration resolution.

use super::*;
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, UnknownPlatform, XCLoomRepoConfig};

/// Execution engine for local macOS builds (`xcloom build --local --engine <auto|direct|xcodebuild>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocalBuildEngine {
    #[default]
    Auto,
    Xcodebuild,
    Direct,
}

impl LocalBuildEngine {
    /// The names [`Self::parse`] accepts, for `--engine` value lists and errors.
    pub const NAMES: [&'static str; 3] = ["auto", "direct", "xcodebuild"];

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "xcodebuild" => Ok(Self::Xcodebuild),
            "direct" => Ok(Self::Direct),
            other => {
                bail!("unknown build engine '{other}' (expected 'auto', 'direct', or 'xcodebuild')")
            }
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Xcodebuild => "xcodebuild",
            Self::Direct => "direct",
        }
    }
}

/// Typed error wrapper attributing a local pipeline failure to the exact resolved execution
/// engine (`direct` vs `xcodebuild`) and optional fallback reason, replacing brittle message
/// substring heuristics in CLI JSON error envelopes.
#[derive(Debug)]
pub struct LocalPipelineEngineError {
    pub engine: LocalBuildEngine,
    pub fallback_reason: Option<String>,
    source: anyhow::Error,
}

impl LocalPipelineEngineError {
    pub fn new(
        engine: LocalBuildEngine,
        fallback_reason: Option<String>,
        source: anyhow::Error,
    ) -> Self {
        Self {
            engine,
            fallback_reason,
            source,
        }
    }

    pub fn source_error(&self) -> &anyhow::Error {
        &self.source
    }

    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for LocalPipelineEngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl std::error::Error for LocalPipelineEngineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

/// Resolve the local build engine from an explicit CLI override, else `XCLOOM_BUILD_ENGINE`,
/// else `LocalBuildEngine::Auto`.
/// Fast heuristic checking whether a repository's Xcode project/workspace targets macOS only
/// (declares `SDKROOT = macosx` and does not reference `iphoneos` / `iphonesimulator` /
/// `TARGETED_DEVICE_FAMILY`). Used only when no explicit `--platform` or `.xcloom.json`
/// `platform` was provided so macOS-only apps are never routed to `ios-simulator`.
pub(crate) fn is_macos_only_xcode_repo(repo_dir: &Path) -> bool {
    let mut pbx_paths: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(repo_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("xcodeproj") && p.is_dir() {
                let pbx = p.join("project.pbxproj");
                if pbx.is_file() {
                    pbx_paths.push(pbx);
                }
            }
        }
    }
    if pbx_paths.is_empty() {
        return false;
    }
    let mut saw_macos = false;
    for pbx in pbx_paths {
        let Ok(raw) = fs::read_to_string(&pbx) else {
            continue;
        };
        if raw.contains("SDKROOT = iphoneos")
            || raw.contains("SDKROOT = iphonesimulator")
            || raw.contains("TARGETED_DEVICE_FAMILY")
            || raw.contains("IPHONEOS_DEPLOYMENT_TARGET")
        {
            return false;
        }
        if raw.contains("SDKROOT = macosx") || raw.contains("MACOSX_DEPLOYMENT_TARGET") {
            saw_macos = true;
        }
    }
    saw_macos
}

pub(crate) fn is_standalone_spm_repo(repo_dir: &Path) -> bool {
    matches!(
        xcloom_direct::detect_project_kind(repo_dir, xcloom_direct::LinuxProjectKind::Auto),
        Ok((xcloom_direct::LinuxProjectKind::SwiftPackage, _))
    )
}

/// Resolve the effective platform for a local build (`build`, `archive`, or `testflight`).
///
/// Precedence:
/// 1. Explicit `--platform` flag.
/// 2. `.xcloom.json` `platform` field (when non-empty).
/// 3. For macOS-only Xcode repositories or standalone `Package.swift` packages, default to `macos`.
/// 4. For plain local `build` without explicit device signing (`--p12`, `--cert`+`--key`,
///    `--profile`, `--adhoc-inspect`), default to `ios-simulator` so `xcloom build --local`
///    runs zero-config on the Direct Engine without hitting Keychain signing prompts.
/// 5. For `archive`, `testflight`, or explicit device-signing `build`, default to `ios`.
pub fn resolve_local_build_platform(
    explicit_platform: &str,
    cfg_platform: Option<&str>,
    mode: &str,
    has_explicit_device_signing: bool,
    repo_dir: Option<&Path>,
) -> Result<ApplePlatform, UnknownPlatform> {
    if !explicit_platform.trim().is_empty() {
        return explicit_platform.parse();
    }
    if let Some(cp) = cfg_platform.map(str::trim).filter(|s| !s.is_empty()) {
        return cp.parse();
    }
    if repo_dir.is_some_and(|d| is_macos_only_xcode_repo(d) || is_standalone_spm_repo(d)) {
        return Ok(ApplePlatform::MacOs);
    }
    if mode == "build" && !has_explicit_device_signing {
        return Ok(ApplePlatform::IosSimulator);
    }
    Ok(ApplePlatform::Ios)
}

/// Build configuration for a local run: explicit `--configuration`, else `.xcloom.json`
/// `configuration` for the mode, else `Release` for `archive`/`testflight` and `Debug` for `build`.
pub fn resolve_local_configuration_for(
    explicit_configuration: Option<&str>,
    mode: &str,
    vcfg: Option<&XCLoomRepoConfig>,
) -> String {
    if let Some(c) = explicit_configuration
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return c.to_string();
    }
    vcfg.map(|c| c.configuration.resolve(mode))
        .unwrap_or_else(|| xcloom_core::config::ConfigurationSpec::Empty.resolve(mode))
}

/// Build configuration for a local run: `--configuration`, else `.xcloom.json` `configuration`
/// for the mode, else `Release` for `archive`/`testflight` and `Debug` for `build`.
pub fn resolve_local_configuration(
    opts: &LocalBuildOptions,
    vcfg: Option<&XCLoomRepoConfig>,
) -> String {
    resolve_local_configuration_for(opts.configuration.as_deref(), &opts.mode, vcfg)
}

pub fn resolve_local_build_engine(cli_override: Option<&str>) -> Result<LocalBuildEngine> {
    if let Some(raw) = cli_override.map(str::trim).filter(|s| !s.is_empty()) {
        return LocalBuildEngine::parse(raw);
    }
    if let Ok(env_val) = std::env::var("XCLOOM_BUILD_ENGINE") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return LocalBuildEngine::parse(trimmed);
        }
    }
    Ok(LocalBuildEngine::Auto)
}
