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

/// Execution environment for an Apple SDK (`Device` vs `Simulator`), replacing ad-hoc
/// `is_watch_simulator` / `is_simulator` booleans when compiling nested simulator companions
/// such as `WatchSimulator.sdk` during `ios-simulator` builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SdkEnv {
    #[default]
    Device,
    Simulator,
}

/// Discriminated `(ApplePlatform, SdkEnv)` pair serving as the single source of truth for SDK
/// relative path, `DTPlatformName`, `CFBundleSupportedPlatforms`, compiler triple, Metal min-OS
/// flag, `.xcframework` slice matching, and signing environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdkTarget {
    pub platform: ApplePlatform,
    pub env: SdkEnv,
}

impl SdkTarget {
    pub const fn from_platform(platform: ApplePlatform) -> Self {
        let env = match platform {
            ApplePlatform::IosSimulator => SdkEnv::Simulator,
            _ => SdkEnv::Device,
        };
        Self { platform, env }
    }

    pub const fn watch_simulator() -> Self {
        Self {
            platform: ApplePlatform::WatchOs,
            env: SdkEnv::Simulator,
        }
    }

    pub fn from_platform_and_sdk_name(platform: ApplePlatform, sdk_platform_name: &str) -> Self {
        let lower = sdk_platform_name.trim().to_ascii_lowercase();
        let env = if matches!(platform, ApplePlatform::IosSimulator) || lower.ends_with("simulator")
        {
            SdkEnv::Simulator
        } else {
            SdkEnv::Device
        };
        Self { platform, env }
    }

    pub fn from_platform_and_triple(platform: ApplePlatform, triple: &str) -> Self {
        let env =
            if matches!(platform, ApplePlatform::IosSimulator) || triple.contains("-simulator") {
                SdkEnv::Simulator
            } else {
                SdkEnv::Device
            };
        Self { platform, env }
    }

    pub const fn is_simulator(self) -> bool {
        matches!(self.env, SdkEnv::Simulator)
            || matches!(self.platform, ApplePlatform::IosSimulator)
    }

    pub const fn is_watch_simulator(self) -> bool {
        matches!(self.platform, ApplePlatform::WatchOs) && matches!(self.env, SdkEnv::Simulator)
    }

    /// Canonical Apple `DTPlatformName` / toolchain `lib/swift/<platform>` / `actool --platform`
    /// identifier (e.g. `"watchsimulator"` vs `"watchos"`).
    pub const fn sdk_platform_name(self) -> &'static str {
        match (self.platform, self.env) {
            (ApplePlatform::Ios, SdkEnv::Simulator) | (ApplePlatform::IosSimulator, _) => {
                "iphonesimulator"
            }
            (ApplePlatform::Ios, SdkEnv::Device) => "iphoneos",
            (ApplePlatform::MacOs, _) => "macosx",
            (ApplePlatform::WatchOs, SdkEnv::Simulator) => "watchsimulator",
            (ApplePlatform::WatchOs, SdkEnv::Device) => "watchos",
            (ApplePlatform::TvOs, SdkEnv::Simulator) => "appletvsimulator",
            (ApplePlatform::TvOs, SdkEnv::Device) => "appletvos",
            (ApplePlatform::VisionOs, SdkEnv::Simulator) => "xrsimulator",
            (ApplePlatform::VisionOs, SdkEnv::Device) => "xros",
        }
    }

    /// Relative path under `DEVELOPER_DIR` to the `.sdk` directory.
    pub const fn sdk_relpath(self) -> &'static str {
        match (self.platform, self.env) {
            (ApplePlatform::Ios, SdkEnv::Simulator) | (ApplePlatform::IosSimulator, _) => {
                "Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk"
            }
            (ApplePlatform::Ios, SdkEnv::Device) => {
                "Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"
            }
            (ApplePlatform::MacOs, _) => "Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
            (ApplePlatform::WatchOs, SdkEnv::Simulator) => {
                "Platforms/WatchSimulator.platform/Developer/SDKs/WatchSimulator.sdk"
            }
            (ApplePlatform::WatchOs, SdkEnv::Device) => {
                "Platforms/WatchOS.platform/Developer/SDKs/WatchOS.sdk"
            }
            (ApplePlatform::TvOs, SdkEnv::Simulator) => {
                "Platforms/AppleTVSimulator.platform/Developer/SDKs/AppleTVSimulator.sdk"
            }
            (ApplePlatform::TvOs, SdkEnv::Device) => {
                "Platforms/AppleTVOS.platform/Developer/SDKs/AppleTVOS.sdk"
            }
            (ApplePlatform::VisionOs, SdkEnv::Simulator) => {
                "Platforms/XRSimulator.platform/Developer/SDKs/XRSimulator.sdk"
            }
            (ApplePlatform::VisionOs, SdkEnv::Device) => {
                "Platforms/XROS.platform/Developer/SDKs/XROS.sdk"
            }
        }
    }

    /// `CFBundleSupportedPlatforms` entry written into bundle `Info.plist` files.
    pub const fn cf_bundle_supported_platform(self) -> &'static str {
        match (self.platform, self.env) {
            (ApplePlatform::Ios, SdkEnv::Simulator) | (ApplePlatform::IosSimulator, _) => {
                "iPhoneSimulator"
            }
            (ApplePlatform::Ios, SdkEnv::Device) => "iPhoneOS",
            (ApplePlatform::MacOs, _) => "MacOSX",
            (ApplePlatform::WatchOs, SdkEnv::Simulator) => "WatchSimulator",
            (ApplePlatform::WatchOs, SdkEnv::Device) => "WatchOS",
            (ApplePlatform::TvOs, SdkEnv::Simulator) => "AppleTVSimulator",
            (ApplePlatform::TvOs, SdkEnv::Device) => "AppleTVOS",
            (ApplePlatform::VisionOs, SdkEnv::Simulator) => "XRSimulator",
            (ApplePlatform::VisionOs, SdkEnv::Device) => "XROS",
        }
    }

    /// LLVM/Swift/Clang target triple for `(arch, min_os)`.
    pub fn target_triple(self, arch: &str, min_os: &str) -> String {
        match (self.platform, self.env) {
            (ApplePlatform::Ios, SdkEnv::Simulator) | (ApplePlatform::IosSimulator, _) => {
                format!("{arch}-apple-ios{min_os}-simulator")
            }
            (ApplePlatform::Ios, SdkEnv::Device) => format!("{arch}-apple-ios{min_os}"),
            (ApplePlatform::MacOs, _) => format!("{arch}-apple-macos{min_os}"),
            (ApplePlatform::WatchOs, SdkEnv::Simulator) => {
                format!("{arch}-apple-watchos{min_os}-simulator")
            }
            (ApplePlatform::WatchOs, SdkEnv::Device) => format!("{arch}-apple-watchos{min_os}"),
            (ApplePlatform::TvOs, SdkEnv::Simulator) => {
                format!("{arch}-apple-tvos{min_os}-simulator")
            }
            (ApplePlatform::TvOs, SdkEnv::Device) => format!("{arch}-apple-tvos{min_os}"),
            (ApplePlatform::VisionOs, SdkEnv::Simulator) => {
                format!("{arch}-apple-xros{min_os}-simulator")
            }
            (ApplePlatform::VisionOs, SdkEnv::Device) => format!("{arch}-apple-xros{min_os}"),
        }
    }

    /// Metal compiler deployment-target flag.
    pub fn metal_min_os_flag(self, min_os: &str) -> String {
        match (self.platform, self.env) {
            (ApplePlatform::Ios, SdkEnv::Simulator) | (ApplePlatform::IosSimulator, _) => {
                format!("-mios-simulator-version-min={min_os}")
            }
            (ApplePlatform::Ios, SdkEnv::Device) => format!("-miphoneos-version-min={min_os}"),
            (ApplePlatform::MacOs, _) => format!("-mmacosx-version-min={min_os}"),
            (ApplePlatform::WatchOs, SdkEnv::Simulator) => {
                format!("-mwatchos-simulator-version-min={min_os}")
            }
            (ApplePlatform::WatchOs, SdkEnv::Device) => format!("-mwatchos-version-min={min_os}"),
            (ApplePlatform::TvOs, SdkEnv::Simulator) => {
                format!("-mtvos-simulator-version-min={min_os}")
            }
            (ApplePlatform::TvOs, SdkEnv::Device) => format!("-mtvos-version-min={min_os}"),
            (ApplePlatform::VisionOs, SdkEnv::Simulator) => {
                format!("-mxros-simulator-version-min={min_os}")
            }
            (ApplePlatform::VisionOs, SdkEnv::Device) => format!("-mxros-version-min={min_os}"),
        }
    }

    /// `.xcframework` `Info.plist` `(SupportedPlatform aliases, SupportedPlatformVariant)` matcher.
    pub const fn xcframework_platform_and_variant(
        self,
    ) -> (&'static [&'static str], Option<&'static str>) {
        let variant = if self.is_simulator() {
            Some("simulator")
        } else {
            None
        };
        let plats: &'static [&'static str] = match self.platform {
            ApplePlatform::Ios | ApplePlatform::IosSimulator => &["ios"],
            ApplePlatform::MacOs => &["macos"],
            ApplePlatform::TvOs => &["tvos"],
            ApplePlatform::WatchOs => &["watchos"],
            ApplePlatform::VisionOs => &["xros", "visionos"],
        };
        (plats, variant)
    }

    /// Platform token passed into profile/entitlement staging (`IosSimulator` for simulator SDKs
    /// so no device provisioning profile is required).
    pub const fn signing_platform(self) -> ApplePlatform {
        if self.is_simulator() {
            ApplePlatform::IosSimulator
        } else {
            self.platform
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
