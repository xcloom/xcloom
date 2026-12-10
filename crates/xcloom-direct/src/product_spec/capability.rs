//! Single canonical table of which `(ProductKind, ApplePlatform)` pairs each engine builds itself.

use super::ProductKind;
use xcloom_core::config::ApplePlatform;

const ALL_PLATFORMS: &[ApplePlatform] = &[
    ApplePlatform::IosSimulator,
    ApplePlatform::Ios,
    ApplePlatform::MacOs,
    ApplePlatform::WatchOs,
    ApplePlatform::TvOs,
    ApplePlatform::VisionOs,
];

/// Which builder is asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// The macOS Direct engine.
    Direct,
    /// The Linux cross builder.
    Linux,
}

/// Whether `engine` builds a target of `kind` itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Supported,
    Unsupported,
}

/// Canonical `(ProductKind, ApplePlatform, Engine)` support matrix. Every Direct Engine cell not
/// modeled as supported here returns `Unsupported` so `--engine auto` falls back cleanly.
pub fn capability_for_platform(
    kind: ProductKind,
    platform: ApplePlatform,
    engine: Engine,
) -> Capability {
    use ApplePlatform::*;
    use ProductKind::*;
    let supported = match engine {
        Engine::Linux => matches!(
            kind,
            Application
                | AppExtension
                | StickerPack
                | ExtensionKitExtension
                | Framework
                | StaticLibrary
                | DynamicLibrary
        ),
        Engine::Direct => match kind {
            Application | StaticLibrary | DynamicLibrary | UnitTestBundle => true,
            Tool => platform == MacOs,
            AppExtension | ExtensionKitExtension | Framework | StaticFramework => platform != MacOs,
            Bundle => !matches!(platform, MacOs | WatchOs),
            UiTestBundle => matches!(platform, IosSimulator | Ios | TvOs | VisionOs),
            WatchApp2 => matches!(platform, IosSimulator | Ios | WatchOs),
            AppClip => platform == IosSimulator,
            IntentsServiceExtension | MessagesApp | MessagesExtension | StickerPack => {
                matches!(platform, IosSimulator | Ios)
            }
            WatchApp2Container | WatchKit2Extension | TvAppExtension | TvBroadcastExtension
            | XcodeExtension | XpcService | SystemExtension | DriverExtension => false,
        },
    };
    if supported {
        Capability::Supported
    } else {
        Capability::Unsupported
    }
}

/// Platform-agnostic support derived from [`capability_for_platform`].
pub fn capability(kind: ProductKind, engine: Engine) -> Capability {
    if ALL_PLATFORMS
        .iter()
        .any(|&p| capability_for_platform(kind, p, engine) == Capability::Supported)
    {
        Capability::Supported
    } else {
        Capability::Unsupported
    }
}

/// [`capability`] for a raw `productType` identifier; unknown identifiers are unsupported.
pub fn supports_identifier(product_type: &str, engine: Engine) -> bool {
    ProductKind::from_identifier(product_type)
        .is_some_and(|k| capability(k, engine) == Capability::Supported)
}
