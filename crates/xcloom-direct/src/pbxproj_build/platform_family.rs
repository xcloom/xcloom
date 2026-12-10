//! Which Apple platform family a resolved target builds for, read from its build settings.
//!
//! Used to pick between same-named per-platform variants of a dependency (`Core iOS` and
//! `Core macOS`, CocoaPods `Foo-iOS` and `Foo-macOS`).

use super::split_shell_words;
use std::collections::{BTreeMap, BTreeSet};
use xcloom_core::config::ApplePlatform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PlatformFamily {
    Ios,
    MacOs,
    WatchOs,
    TvOs,
    VisionOs,
}

impl PlatformFamily {
    /// Canonical family for an [`ApplePlatform`].
    pub(crate) fn from_apple_platform(platform: ApplePlatform) -> Self {
        match platform {
            ApplePlatform::Ios | ApplePlatform::IosSimulator => Self::Ios,
            ApplePlatform::MacOs => Self::MacOs,
            ApplePlatform::WatchOs => Self::WatchOs,
            ApplePlatform::TvOs => Self::TvOs,
            ApplePlatform::VisionOs => Self::VisionOs,
        }
    }

    /// The family of an SDK or platform name (`iphoneos`, `iphonesimulator`, `macosx`, ...).
    pub(crate) fn from_platform_token(tok: &str) -> Option<Self> {
        let low = tok.trim().to_ascii_lowercase();
        if low.contains("iphone") || low == "ios" {
            Some(Self::Ios)
        } else if low.contains("macos") || low == "osx" {
            Some(Self::MacOs)
        } else if low.contains("watch") {
            Some(Self::WatchOs)
        } else if low.contains("appletv") || low == "tvos" {
            Some(Self::TvOs)
        } else if low.contains("xros") || low.contains("xrsimulator") || low.contains("vision") {
            Some(Self::VisionOs)
        } else {
            None
        }
    }

    /// The family a `-iOS` / `_macOS`-style target name suffix names.
    fn from_target_name_suffix(name: &str) -> Option<Self> {
        let low = name.to_ascii_lowercase();
        if low.ends_with("-ios") || low.ends_with("_ios") {
            Some(Self::Ios)
        } else if low.ends_with("-macos") || low.ends_with("_macos") || low.ends_with("-osx") {
            Some(Self::MacOs)
        } else if low.ends_with("-watchos") || low.ends_with("_watchos") {
            Some(Self::WatchOs)
        } else if low.ends_with("-tvos") || low.ends_with("_tvos") {
            Some(Self::TvOs)
        } else if low.ends_with("-visionos") || low.ends_with("_visionos") || low.ends_with("-xros")
        {
            Some(Self::VisionOs)
        } else {
            None
        }
    }

    /// The CocoaPods per-platform target name suffix (`Foo-iOS`).
    pub(super) fn suffix(self) -> &'static str {
        match self {
            Self::Ios => "iOS",
            Self::MacOs => "macOS",
            Self::WatchOs => "watchOS",
            Self::TvOs => "tvOS",
            Self::VisionOs => "visionOS",
        }
    }
}

fn sdkroot_family(settings: &BTreeMap<String, String>) -> Option<PlatformFamily> {
    settings
        .get("SDKROOT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        .and_then(PlatformFamily::from_platform_token)
}

fn supported_platform_families(settings: &BTreeMap<String, String>) -> Vec<PlatformFamily> {
    let mut fams = Vec::new();
    if let Some(sp) = settings.get("SUPPORTED_PLATFORMS") {
        for tok in split_shell_words(sp) {
            if let Some(fam) = PlatformFamily::from_platform_token(&tok)
                && !fams.contains(&fam)
            {
                fams.push(fam);
            }
        }
    }
    fams
}

/// The family a target (its resolved build settings and name) is built for in this build: its
/// `SDKROOT` (unless `auto`), else `SUPPORTED_PLATFORMS` when that names one family, else the
/// platform of the build itself (the builtin `PLATFORM_NAME` the settings resolver injects), else
/// a `-iOS`-style name suffix.
///
/// Right for the target that is asking for a dependency. For a candidate dependency use
/// [`declared_platform_families`]: the builtin `PLATFORM_NAME` names the build's platform for
/// every target, so it would make every candidate look compatible.
pub(super) fn infer_target_platform_family(
    settings: &BTreeMap<String, String>,
    name: &str,
) -> Option<PlatformFamily> {
    if let Some(fam) = sdkroot_family(settings) {
        return Some(fam);
    }
    if let [fam] = supported_platform_families(settings)[..] {
        return Some(fam);
    }
    if let Some(fam) = settings
        .get("PLATFORM_NAME")
        .and_then(|s| PlatformFamily::from_platform_token(s))
    {
        return Some(fam);
    }
    PlatformFamily::from_target_name_suffix(name)
}

/// The families a target (its resolved build settings and name) declares it supports: its
/// `SDKROOT` (unless `auto`), else every family in `SUPPORTED_PLATFORMS`, else a `-iOS`-style
/// name suffix. Empty when it declares none. Never reads the builtin `PLATFORM_NAME` /
/// `EFFECTIVE_PLATFORM_NAME`, which describe the build rather than the target.
pub(super) fn declared_platform_families(
    settings: &BTreeMap<String, String>,
    name: &str,
) -> Vec<PlatformFamily> {
    if let Some(fam) = sdkroot_family(settings) {
        return vec![fam];
    }
    let supported = supported_platform_families(settings);
    if !supported.is_empty() {
        return supported;
    }
    PlatformFamily::from_target_name_suffix(name)
        .into_iter()
        .collect()
}

/// Platform families declared by a target's `SUPPORTED_PLATFORMS` or `SDKROOT` build settings.
///
/// Returns `None` when neither setting constrains the target (both unset/empty, or `SDKROOT = auto`).
/// When `SUPPORTED_PLATFORMS` or a non-`auto` `SDKROOT` is explicitly set to unknown platform
/// tokens (for example `driverkit`), returns `Some(empty_set)` rather than falling through to
/// unconstrained `None`, matching `target_supports_platform`'s fail-closed token semantics.
pub(crate) fn target_settings_platform_families(
    settings: &BTreeMap<String, String>,
) -> Option<BTreeSet<PlatformFamily>> {
    if let Some(sp) = settings
        .get("SUPPORTED_PLATFORMS")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut fams = BTreeSet::new();
        for tok in split_shell_words(sp) {
            if let Some(fam) = PlatformFamily::from_platform_token(&tok) {
                fams.insert(fam);
            }
        }
        return Some(fams);
    }
    if let Some(sdk) = settings
        .get("SDKROOT")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if sdk.eq_ignore_ascii_case("auto") {
            return None;
        }
        let mut fams = BTreeSet::new();
        if let Some(fam) = PlatformFamily::from_platform_token(sdk) {
            fams.insert(fam);
        }
        return Some(fams);
    }
    None
}

#[cfg(test)]
#[path = "platform_family_tests.rs"]
mod tests;
