//! The product types the engines know, as one closed enum. Identifier strings live here.

/// A target's `productType`, closed: an identifier this enum does not list is unknown, and
/// callers must fall back rather than guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProductKind {
    Application,
    AppExtension,
    ExtensionKitExtension,
    IntentsServiceExtension,
    MessagesApp,
    MessagesExtension,
    StickerPack,
    AppClip,
    WatchApp2,
    WatchApp2Container,
    WatchKit2Extension,
    TvAppExtension,
    TvBroadcastExtension,
    XcodeExtension,
    XpcService,
    Framework,
    StaticFramework,
    StaticLibrary,
    DynamicLibrary,
    Bundle,
    UnitTestBundle,
    UiTestBundle,
    Tool,
    SystemExtension,
    DriverExtension,
}

const TABLE: &[(ProductKind, &str)] = &[
    (
        ProductKind::Application,
        "com.apple.product-type.application",
    ),
    (
        ProductKind::AppExtension,
        "com.apple.product-type.app-extension",
    ),
    (
        ProductKind::ExtensionKitExtension,
        "com.apple.product-type.extensionkit-extension",
    ),
    (
        ProductKind::IntentsServiceExtension,
        "com.apple.product-type.app-extension.intents-service",
    ),
    (
        ProductKind::MessagesApp,
        "com.apple.product-type.application.messages",
    ),
    (
        ProductKind::MessagesExtension,
        "com.apple.product-type.app-extension.messages",
    ),
    (
        ProductKind::StickerPack,
        "com.apple.product-type.app-extension.messages-sticker-pack",
    ),
    (
        ProductKind::AppClip,
        "com.apple.product-type.application.on-demand-install-capable",
    ),
    (
        ProductKind::WatchApp2,
        "com.apple.product-type.application.watchapp2",
    ),
    (
        ProductKind::WatchApp2Container,
        "com.apple.product-type.application.watchapp2-container",
    ),
    (
        ProductKind::WatchKit2Extension,
        "com.apple.product-type.watchkit2-extension",
    ),
    (
        ProductKind::TvAppExtension,
        "com.apple.product-type.tv-app-extension",
    ),
    (
        ProductKind::TvBroadcastExtension,
        "com.apple.product-type.tv-broadcast-extension",
    ),
    (
        ProductKind::XcodeExtension,
        "com.apple.product-type.xcode-extension",
    ),
    (
        ProductKind::XpcService,
        "com.apple.product-type.xpc-service",
    ),
    (ProductKind::Framework, "com.apple.product-type.framework"),
    (
        ProductKind::StaticFramework,
        "com.apple.product-type.framework.static",
    ),
    (
        ProductKind::StaticLibrary,
        "com.apple.product-type.library.static",
    ),
    (
        ProductKind::DynamicLibrary,
        "com.apple.product-type.library.dynamic",
    ),
    (ProductKind::Bundle, "com.apple.product-type.bundle"),
    (
        ProductKind::UnitTestBundle,
        "com.apple.product-type.bundle.unit-test",
    ),
    (
        ProductKind::UiTestBundle,
        "com.apple.product-type.bundle.ui-testing",
    ),
    (ProductKind::Tool, "com.apple.product-type.tool"),
    (
        ProductKind::SystemExtension,
        "com.apple.product-type.system-extension",
    ),
    (
        ProductKind::DriverExtension,
        "com.apple.product-type.driver-extension",
    ),
];

impl ProductKind {
    /// The kind for a `productType` identifier; `None` for identifiers the engines do not know.
    pub fn from_identifier(id: &str) -> Option<Self> {
        TABLE.iter().find(|(_, s)| *s == id).map(|(k, _)| *k)
    }

    pub fn identifier(self) -> &'static str {
        TABLE
            .iter()
            .find(|(k, _)| *k == self)
            .map(|(_, s)| *s)
            .expect("every ProductKind has an identifier")
    }

    pub fn all() -> impl Iterator<Item = Self> {
        TABLE.iter().map(|(k, _)| *k)
    }
}
