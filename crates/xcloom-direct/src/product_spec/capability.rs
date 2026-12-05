//! One table of which product types each engine builds itself.

use super::ProductKind;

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

/// The engine support table; anything not listed is unsupported (the Direct engine may still
/// delegate it to xcodebuild per target).
pub fn capability(kind: ProductKind, engine: Engine) -> Capability {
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
        Engine::Direct => matches!(
            kind,
            Application
                | AppExtension
                | StickerPack
                | ExtensionKitExtension
                | Framework
                | StaticLibrary
                | DynamicLibrary
                | Bundle
                | WatchApp2
                | WatchKit2Extension
                | AppClip
                | MessagesApp
                | XpcService
                | UiTestBundle
        ),
    };
    if supported {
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
