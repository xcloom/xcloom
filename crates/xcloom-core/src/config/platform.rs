//! Apple target platforms and the one parser for platform names a user or agent types.
//!
//! Every `--platform` flag, MCP `platform` argument, `.xcloom.json` `platform` field and stored
//! platform string goes through [`ApplePlatform::from_str`]. An unknown name is an error that
//! lists the valid names; there is no fallback platform.

use serde::Deserializer;
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApplePlatform {
    #[default]
    Ios,
    IosSimulator,
    VisionOs,
    TvOs,
    MacOs,
    WatchOs,
}

/// A platform name that is not one of [`ApplePlatform::NAMES`] or their aliases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownPlatform {
    /// What was given, trimmed.
    pub input: String,
    /// Canonical name of the closest platform, when one is close.
    pub suggestion: Option<&'static str>,
}

impl fmt::Display for UnknownPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.input.is_empty() {
            f.write_str("platform is empty")?;
        } else {
            write!(f, "unknown platform '{}'", self.input)?;
        }
        if let Some(s) = self.suggestion {
            write!(f, " (did you mean '{s}'?)")?;
        }
        write!(f, "; valid platforms: {}", ApplePlatform::NAMES.join(", "))
    }
}

impl std::error::Error for UnknownPlatform {}

impl ApplePlatform {
    /// Every platform, in the order help text and errors list them.
    pub const ALL: [Self; 6] = [
        Self::Ios,
        Self::IosSimulator,
        Self::MacOs,
        Self::VisionOs,
        Self::TvOs,
        Self::WatchOs,
    ];

    /// Canonical names of [`Self::ALL`], in the same order (what [`Self::as_str`] returns).
    pub const NAMES: [&'static str; 6] = [
        "ios",
        "ios-simulator",
        "macos",
        "visionos",
        "tvos",
        "watchos",
    ];

    /// Other names accepted for this platform, compared case-insensitively: Apple SDK names
    /// (`iphoneos`, `xros`), the `xcodebuild -sdk` spelling, and short forms.
    pub fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::Ios => &["iphoneos", "ipados", "ios-device"],
            Self::IosSimulator => &[
                "iphonesimulator",
                "ios_simulator",
                "ios-sim",
                "simulator",
                "sim",
            ],
            Self::MacOs => &["macosx", "mac", "mac_os"],
            Self::VisionOs => &["xros", "vision", "vision_os"],
            Self::TvOs => &["appletvos", "tv", "tv_os"],
            Self::WatchOs => &["watch", "watch_os"],
        }
    }

    fn matches_name(self, lower: &str) -> bool {
        self.as_str() == lower || self.aliases().contains(&lower)
    }

    /// The platform of an Apple SDK `DTPlatformName` (`iphoneos`, `xrsimulator`, ...).
    /// Simulator SDKs other than iOS map to their device platform, since XCLoom has no separate
    /// tvOS/watchOS/visionOS simulator platform; `None` for SDKs XCLoom does not build for.
    pub fn from_sdk_platform_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "iphoneos" => Some(Self::Ios),
            "iphonesimulator" => Some(Self::IosSimulator),
            "macosx" => Some(Self::MacOs),
            "xros" | "xrsimulator" => Some(Self::VisionOs),
            "appletvos" | "appletvsimulator" => Some(Self::TvOs),
            "watchos" | "watchsimulator" => Some(Self::WatchOs),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::IosSimulator => "ios-simulator",
            Self::VisionOs => "visionos",
            Self::TvOs => "tvos",
            Self::MacOs => "macos",
            Self::WatchOs => "watchos",
        }
    }

    /// Build settings `xcodebuild build`/`test` get when XCLoom does not sign the product itself.
    /// Simulator builds keep Xcode's ad-hoc signing, which writes the target's entitlements into
    /// the binary; with `CODE_SIGNING_ALLOWED=NO` a simulator app loses them and calls into
    /// CloudKit, App Groups or keychain groups trap. Device and macOS builds stay unsigned so they
    /// need no certificate.
    pub fn xcodebuild_unsigned_overrides(&self) -> &'static [&'static str] {
        match self {
            Self::IosSimulator => &[],
            _ => &["CODE_SIGNING_ALLOWED=NO"],
        }
    }

    pub fn xcode_destination(&self) -> &'static str {
        match self {
            Self::Ios => "generic/platform=iOS",
            Self::IosSimulator => "generic/platform=iOS Simulator",
            Self::VisionOs => "generic/platform=visionOS",
            Self::TvOs => "generic/platform=tvOS",
            Self::MacOs => "generic/platform=macOS",
            Self::WatchOs => "generic/platform=watchOS",
        }
    }

    pub fn products_dir_name(&self, configuration: &str) -> String {
        match self {
            Self::Ios => format!("{configuration}-iphoneos"),
            Self::IosSimulator => format!("{configuration}-iphonesimulator"),
            Self::VisionOs => format!("{configuration}-xros"),
            Self::TvOs => format!("{configuration}-appletvos"),
            Self::MacOs => configuration.to_string(),
            Self::WatchOs => format!("{configuration}-watchos"),
        }
    }

    pub fn asc_platform(&self) -> &'static str {
        match self {
            Self::Ios | Self::IosSimulator | Self::WatchOs => "IOS",
            Self::VisionOs => "VISION_OS",
            Self::TvOs => "TV_OS",
            Self::MacOs => "MAC_OS",
        }
    }

    /// Canonical last-resort minimum deployment OS version when neither explicit user flags,
    /// `.xcloom.json`, project settings, nor `SdkManifest` provide a target.
    pub fn fallback_min_os(&self) -> &'static str {
        match self {
            Self::Ios | Self::IosSimulator | Self::TvOs => "17.0",
            Self::MacOs => "14.0",
            Self::WatchOs => "10.0",
            Self::VisionOs => "1.0",
        }
    }

    /// The build setting that holds this platform's minimum OS version, as Xcode and XcodeGen
    /// name it (`MACOSX_DEPLOYMENT_TARGET` for macOS).
    pub fn deployment_target_setting(&self) -> &'static str {
        match self {
            Self::Ios | Self::IosSimulator => "IPHONEOS_DEPLOYMENT_TARGET",
            Self::MacOs => "MACOSX_DEPLOYMENT_TARGET",
            Self::TvOs => "TVOS_DEPLOYMENT_TARGET",
            Self::WatchOs => "WATCHOS_DEPLOYMENT_TARGET",
            Self::VisionOs => "XROS_DEPLOYMENT_TARGET",
        }
    }

    /// Canonical Apple `DTPlatformName` / SDK platform identifier.
    pub fn sdk_platform_name(&self) -> &'static str {
        match self {
            Self::Ios => "iphoneos",
            Self::IosSimulator => "iphonesimulator",
            Self::VisionOs => "xros",
            Self::TvOs => "appletvos",
            Self::MacOs => "macosx",
            Self::WatchOs => "watchos",
        }
    }

    /// Directory names (`(<Platform>.platform, <SDK>.sdk)`) inside `Contents/Developer/Platforms/`.
    pub fn xcode_platform_and_sdk_names(&self) -> (&'static str, &'static str) {
        match self {
            Self::Ios => ("iPhoneOS.platform", "iPhoneOS.sdk"),
            Self::IosSimulator => ("iPhoneSimulator.platform", "iPhoneSimulator.sdk"),
            Self::VisionOs => ("XROS.platform", "XROS.sdk"),
            Self::TvOs => ("AppleTVOS.platform", "AppleTVOS.sdk"),
            Self::MacOs => ("MacOSX.platform", "MacOSX.sdk"),
            Self::WatchOs => ("WatchOS.platform", "WatchOS.sdk"),
        }
    }

    /// Mach-O `LC_BUILD_VERSION` `PLATFORM_*` identifier.
    pub fn macho_platform_id(&self) -> u32 {
        match self {
            Self::MacOs => 1,
            Self::Ios => 2,
            Self::TvOs => 3,
            Self::WatchOs => 4,
            Self::IosSimulator => 7,
            Self::VisionOs => 11,
        }
    }
}

impl FromStr for ApplePlatform {
    type Err = UnknownPlatform;

    /// Strict, case-insensitive: a canonical name from [`Self::NAMES`] or one of its
    /// [`Self::aliases`]. Anything else, including an empty string, is an error.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let input = s.trim();
        let lower = input.to_ascii_lowercase();
        if let Some(p) = Self::ALL.into_iter().find(|p| p.matches_name(&lower)) {
            return Ok(p);
        }
        let suggestion = (!lower.is_empty())
            .then(|| {
                let names = Self::ALL
                    .into_iter()
                    .flat_map(|p| std::iter::once(p.as_str()).chain(p.aliases().iter().copied()));
                crate::suggest::closest_name(&lower, names)
            })
            .flatten()
            .and_then(|name| Self::ALL.into_iter().find(|p| p.matches_name(name)))
            .map(|p| p.as_str());
        Err(UnknownPlatform {
            input: input.to_string(),
            suggestion,
        })
    }
}

impl fmt::Display for ApplePlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical name for an optional platform field such as `--platform` or `.xcloom.json`
/// `platform`: empty (after trimming) stays empty and means "not set"; any other value must
/// parse with [`ApplePlatform::from_str`].
pub fn canonical_platform_name(s: &str) -> Result<String, UnknownPlatform> {
    if s.trim().is_empty() {
        return Ok(String::new());
    }
    s.parse::<ApplePlatform>().map(|p| p.as_str().to_string())
}

/// Serde `deserialize_with` for optional platform strings (see [`canonical_platform_name`]).
pub fn deserialize_platform_name<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let raw: String = serde::Deserialize::deserialize(d)?;
    canonical_platform_name(&raw).map_err(serde::de::Error::custom)
}

#[cfg(test)]
#[path = "platform_tests.rs"]
mod tests;
