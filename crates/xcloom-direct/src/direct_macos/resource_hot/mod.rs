//! Host-side C-1 resource hot-routing symbols, `@usableFromInline` Swift routing shim
//! generator, and incremental resource-patch `.car` / `.lproj` builder.
//!
//! Keeps `actool` CAS keys untouched (`resources.rs`), gates routing through
//! [`resource_hot_routing_gate`], avoids per-file VFS source rewriting via one module-level
//! `XCLoomResourceRoutingShim.swift`, and delegates subset compilation through `resources.rs`.

mod plan;

pub use plan::{
    plan_and_build_direct_resource_patch, DirectResourceChangeFile, DirectResourceHotOutcome,
    DirectResourceHotRequest,
};

use super::action_plan::SwiftSourceReader;
use super::keys::CasCounters;
use super::parse_os_version_strict;
use super::resources::{compile_xcassets_actool_cached, compile_xcstrings_cached, ActoolRequest};
use super::source_transform::atomic_write_content_addressed_file;
use super::toolchain::MacosDirectToolchain;
use super::DirectBuildCtx;
use crate::spm_graph::StatHashCache;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use xcloom_core::config::ApplePlatform;
use xcloom_core::swift_syntax::{
    detect_swiftui_resource_init_conflicts, extract_swift_imports, scan_generated_asset_symbols,
    GeneratedAssetSymbolKind, SwiftUiResourceInitConflict,
};
use xcloom_pack::resource_patch::{
    build_resource_patch_dir, validate_source_bundle_id, ResourcePatchBuildOutput,
    ResourcePatchBuildRequest,
};

/// Schema version for content-addressed post-processed `GeneratedAssetSymbols.swift` and
/// module-level `XCLoomResourceRoutingShim.swift` cache keys.
pub const RESOURCE_HOT_ROUTING_SCHEMA_VERSION: u32 = 4;

/// Opt-out environment variable disabling C-1 Swift resource hot-routing shims and
/// `GeneratedAssetSymbols.swift` post-processing without disabling Swift code hot reload.
pub const XCLOOM_NO_RESOURCE_HOT_ENV: &str = "XCLOOM_NO_RESOURCE_HOT";

/// Pure parser for [`XCLOOM_NO_RESOURCE_HOT_ENV`] (`1`/`true`/`yes`/`on`, ASCII case-insensitive).
pub fn resource_hot_disabled_by_env(env_override: Option<&str>) -> bool {
    env_override.map(str::trim).is_some_and(|v| {
        v == "1"
            || v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("yes")
            || v.eq_ignore_ascii_case("on")
    })
}

pub(in crate::direct_macos) fn resource_hot_disabled_from_process_env() -> bool {
    resource_hot_disabled_by_env(std::env::var(XCLOOM_NO_RESOURCE_HOT_ENV).ok().as_deref())
}

/// C-ABI symbol exported by `XCLoomResourceRouter` for asset catalog bundle lookups (`+1` retained).
pub const RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL: &str = "xcloom_resource_router_resolve_bundle";

/// C-ABI symbol exported by `XCLoomResourceRouter` for localized `.lproj` bundle lookups (`+1` retained).
pub const RESOURCE_ROUTER_RESOLVE_LOCALIZED_BUNDLE_SYMBOL: &str =
    "xcloom_resource_router_resolve_localized_bundle";

/// C-ABI `kindTag` values for `.imageset`, `.colorset`, and `.lproj` lookups.
pub const RESOURCE_ROUTER_KIND_IMAGE: i32 = 1;
pub const RESOURCE_ROUTER_KIND_COLOR: i32 = 2;
pub const RESOURCE_ROUTER_KIND_STRINGS: i32 = 3;

const POSTPROCESS_MARKER: &str = "private enum __XCLoomGeneratedAssetRouter";

mod apple_platform_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::str::FromStr;
    use xcloom_core::config::ApplePlatform;

    pub fn serialize<S: Serializer>(platform: &ApplePlatform, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(platform.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ApplePlatform, D::Error> {
        let raw = String::deserialize(d)?;
        ApplePlatform::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

/// Explicit opt-in configuration for C-1 host resource hot-routing module shim generation
/// (default-off).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceHotRoutingConfig {
    /// Default `false`; callers explicitly opt in when building a C-1 resource-hot target.
    pub enabled: bool,
    /// Target Apple platform used for deployment-target / SDK gating.
    #[serde(with = "apple_platform_serde")]
    pub platform: ApplePlatform,
    /// Target minimum deployment OS version (e.g. `"17.0"`, `"14.0"`).
    pub min_os: String,
    /// Emit a Foundation-only `XCLoomResourceRoutingShim.swift` (`String(localized:)`) even when
    /// no scanned source imports `SwiftUI`. Defaults to `false`.
    pub emit_shim_without_swiftui_import: bool,
}

impl Default for ResourceHotRoutingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            platform: ApplePlatform::IosSimulator,
            min_os: "17.0".to_string(),
            emit_shim_without_swiftui_import: false,
        }
    }
}

/// Pure result of rewriting one `actool`-generated `GeneratedAssetSymbols.swift` source string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrittenAssetSymbols {
    pub source: String,
    pub rewritten_bindings: usize,
    pub resource_extension_count: usize,
    pub already_routed: bool,
}

/// Per-file conflicting user `Image`/`Color`/`String(localized:)` initializer details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRedeclarationFileConflict {
    pub path: String,
    pub conflicts: Vec<SwiftUiResourceInitConflict>,
}

/// Typed reason why `XCLoomResourceRoutingShim.swift` was not emitted for a Swift target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ResourceShimSkippedReason {
    /// Resource hot-routing is disabled (`config.enabled == false`).
    Disabled,
    /// Target platform (`watchOS`) or deployment target (`< iOS 17` / `< macOS 14` / `< tvOS 17`)
    /// does not support the required `ImageResource`/`ColorResource`/`String.LocalizationOptions` APIs.
    UnsupportedPlatformOrMinOs {
        #[serde(with = "apple_platform_serde")]
        platform: ApplePlatform,
        min_os: String,
    },
    /// Target has no Swift files importing `SwiftUI` and Foundation-only shim emission is off.
    NoSwiftUiImport,
    /// User code in the same module declares a conflicting `extension Image`, `extension Color`,
    /// or `extension String { init(localized:...) }` initializer.
    UserRedeclarationConflict {
        file_conflicts: Vec<UserRedeclarationFileConflict>,
    },
    /// A Swift source file failed bounded reading or `tree-sitter-swift` CST parsing; failed closed
    /// rather than risking an ambiguous-init compiler error.
    SwiftSourceParseError { path: String, message: String },
}

/// Outcome of [`prepare_module_resource_routing_shim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceShimOutcome {
    Emitted {
        swift_path: PathBuf,
        source: String,
        includes_swiftui_extensions: bool,
    },
    Skipped {
        reason: ResourceShimSkippedReason,
    },
}

/// Parameters for compiling an incremental resource patch through `xcloom-direct`'s canonical
/// `resources.rs` `actool` / `xcloom-car` / `xcstringstool` pipeline.
pub struct DirectIncrementalResourcePatchOptions<'a> {
    pub toolchain: &'a MacosDirectToolchain,
    pub cache_dir: &'a Path,
    pub source_root: &'a Path,
    pub min_os: &'a str,
    pub device_families: &'a [String],
    pub dev_lang: &'a str,
    pub request: &'a ResourcePatchBuildRequest,
    pub out_dir: &'a Path,
}

fn escape_swift_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out
}

/// Pure deployment-target gate for emitting `XCLoomResourceRoutingShim.swift`.
///
/// Requires `iOS >= 17.0`, `macOS >= 14.0`, `tvOS >= 17.0`, or `visionOS >= 1.0`, and explicitly
/// excludes `watchOS`. Unparseable `min_os` strings fail closed (`false`).
pub fn module_resource_shim_supported_for_target(platform: ApplePlatform, min_os: &str) -> bool {
    let Some((major, _, _)) = parse_os_version_strict(min_os) else {
        return false;
    };
    match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator | ApplePlatform::TvOs => major >= 17,
        ApplePlatform::MacOs => major >= 14,
        ApplePlatform::VisionOs => major >= 1,
        ApplePlatform::WatchOs => false,
    }
}

fn render_generated_asset_router_enum(source_bundle_id: &str, is_swift_package: bool) -> String {
    let escaped_bid = escape_swift_string_literal(source_bundle_id);
    // Emit `Bundle.module` ONLY when `is_swift_package == true` (never in non-SPM targets, and
    // never via `#if SWIFT_PACKAGE` in resource-less shims).
    let fallback_block = if is_swift_package {
        "    nonisolated static let fallbackBundle: Foundation.Bundle = Foundation.Bundle.module"
    } else {
        "    private final class BundleToken {}\n\
         \x20   nonisolated static let fallbackBundle: Foundation.Bundle =\n\
         \x20       Foundation.Bundle(identifier: sourceBundleID)\n\
         \x20       ?? (Foundation.Bundle.main.bundleIdentifier == sourceBundleID\n\
         \x20           ? Foundation.Bundle.main\n\
         \x20           : Foundation.Bundle(for: BundleToken.self))"
    };

    format!(
        r#"private enum __XCLoomGeneratedAssetRouter {{
    nonisolated static let sourceBundleID: Swift.String = "{escaped_bid}"
{fallback_block}
    @unsafe private typealias ResolveBundleFn = @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>, Swift.Int32) -> UnsafeMutableRawPointer?
    #if canImport(os)
    @available(iOS 16.0, macOS 13.0, tvOS 16.0, watchOS 9.0, *)
    nonisolated private static let cachedFnBits = os.OSAllocatedUnfairLock<Swift.UInt>(initialState: 0)
    #endif
    @unsafe nonisolated private static func loadResolveFn() -> ResolveBundleFn? {{
        #if canImport(Darwin)
        #if canImport(os)
        if #available(iOS 16.0, macOS 13.0, tvOS 16.0, watchOS 9.0, *) {{
            let bits = cachedFnBits.withLock {{ $0 }}
            if bits != 0, let ptr = unsafe UnsafeMutableRawPointer(bitPattern: bits) {{ return unsafe unsafeBitCast(ptr, to: ResolveBundleFn.self) }}
            guard let sym = unsafe Darwin.dlsym(unsafe UnsafeMutableRawPointer(bitPattern: -2), "{RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL}") else {{ return nil }}
            let resolvedBits = Swift.UInt(bitPattern: sym)
            cachedFnBits.withLock {{ if $0 == 0 {{ $0 = resolvedBits }} }}
            return unsafe unsafeBitCast(sym, to: ResolveBundleFn.self)
        }}
        #endif
        guard let sym = unsafe Darwin.dlsym(unsafe UnsafeMutableRawPointer(bitPattern: -2), "{RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL}") else {{ return nil }}
        return unsafe unsafeBitCast(sym, to: ResolveBundleFn.self)
        #else
        return nil
        #endif
    }}
    nonisolated static func resolveBundle(name: Swift.String, kind: Swift.Int32) -> Foundation.Bundle {{
        if let fn = unsafe loadResolveFn(),
           let rawPtr = sourceBundleID.withCString({{ bPtr in name.withCString {{ nPtr in unsafe fn(bPtr, nPtr, kind) }} }}) {{
            return unsafe Unmanaged<Foundation.Bundle>.fromOpaque(rawPtr).takeRetainedValue()
        }}
        return fallbackBundle
    }}
}}
"#
    )
}

/// Pure zero-I/O post-processor transforming `actool`-generated `GeneratedAssetSymbols.swift`
/// `static let <symbol>` bindings into dynamic `static nonisolated var <symbol>` getters routed
/// through `(source_bundle_id, compiled_name)` via [`RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL`].
///
/// Runs strictly OUTSIDE `actool`'s CAS key so baseline `actool` cache entries remain shared.
/// Preserves exact Swift `callee_type` (`DeveloperToolsSupport.ImageResource` vs back-deploy
/// unqualified `ImageResource`, optional `thinnableName:` variants, nested `enum` namespaces,
/// backtick-escaped keywords, and `EXTENSIONS=YES` blocks) and fails closed if any `extension
/// ...Resource` block contains unrecognized `static` members (`static let`, `static var`,
/// `static func`) or if `extension ...Resource` blocks exist with zero recognized bindings
/// (`XCL-REL-052`).
pub fn postprocess_generated_asset_symbols_source(
    raw_swift: &str,
    source_bundle_id: &str,
    is_swift_package: bool,
) -> Result<RewrittenAssetSymbols> {
    validate_source_bundle_id(source_bundle_id).map_err(|e| {
        anyhow!("invalid source_bundle_id for GeneratedAssetSymbols post-process: {e}")
    })?;

    if raw_swift.contains(POSTPROCESS_MARKER) {
        return Ok(RewrittenAssetSymbols {
            source: raw_swift.to_string(),
            rewritten_bindings: 0,
            resource_extension_count: 0,
            already_routed: true,
        });
    }

    let scan = scan_generated_asset_symbols(raw_swift)
        .context("parsing GeneratedAssetSymbols.swift with tree-sitter-swift CST")?;
    if !scan.unrecognized_static_members.is_empty() {
        bail!(
            "GeneratedAssetSymbols.swift contains {} unrecognized static resource member(s) ({}); \
             refusing partial rewrite (XCL-REL-052)",
            scan.unrecognized_static_members.len(),
            scan.unrecognized_static_members.join(", ")
        );
    }
    if scan.bindings.is_empty() {
        if scan.resource_extension_count > 0 && scan.non_thinnable_extension_members > 0 {
            bail!(
                "GeneratedAssetSymbols.swift contains {} ImageResource/ColorResource extension(s) \
                 with {} non-thinnable member(s) and 0 recognized static let bindings \
                 (unrecognized actool template; XCL-REL-052)",
                scan.resource_extension_count,
                scan.non_thinnable_extension_members
            );
        }
        return Ok(RewrittenAssetSymbols {
            source: raw_swift.to_string(),
            rewritten_bindings: 0,
            resource_extension_count: scan.resource_extension_count,
            already_routed: false,
        });
    }

    // Apply exact CST byte-span edits from back to front so earlier offsets stay valid.
    let mut rewritten = raw_swift.to_string();
    for b in scan.bindings.iter().rev() {
        let kind_tag = match b.kind {
            GeneratedAssetSymbolKind::ImageResource => RESOURCE_ROUTER_KIND_IMAGE,
            GeneratedAssetSymbolKind::ColorResource => RESOURCE_ROUTER_KIND_COLOR,
        };
        let ret_type = if b.is_thinnable {
            format!("{}?", b.callee_type)
        } else {
            b.callee_type.clone()
        };
        let arg_label = if b.is_thinnable {
            "thinnableName"
        } else {
            "name"
        };
        let nonisolated_kw = if b.has_nonisolated_modifier {
            ""
        } else {
            "nonisolated "
        };
        let replacement = format!(
            "{nonisolated_kw}var {}: {ret_type} {{ {}({arg_label}: {}, bundle: __XCLoomGeneratedAssetRouter.resolveBundle(name: {}, kind: {kind_tag})) }}",
            b.swift_identifier, b.callee_type, b.compiled_name_literal, b.compiled_name_literal
        );
        rewritten.replace_range(b.let_keyword_start..b.decl_end, &replacement);
    }

    let prelude = format!(
        "// XCLoom C-1 Resource Hot-Routing Post-Process (schema v{RESOURCE_HOT_ROUTING_SCHEMA_VERSION})\n\
         #if canImport(Darwin)\n\
         import Darwin\n\
         #endif\n\
         #if canImport(os)\n\
         import os\n\
         #endif\n"
    );
    let helper = render_generated_asset_router_enum(source_bundle_id, is_swift_package);

    let final_source = if let Some(pos) = rewritten.find("import Foundation\n") {
        let split_at = pos + "import Foundation\n".len();
        format!(
            "{prelude}{}\n{helper}\n{}",
            &rewritten[..split_at],
            &rewritten[split_at..]
        )
    } else {
        format!("{prelude}import Foundation\n\n{helper}\n{rewritten}")
    };

    Ok(RewrittenAssetSymbols {
        source: final_source,
        rewritten_bindings: scan.bindings.len(),
        resource_extension_count: scan.resource_extension_count,
        already_routed: false,
    })
}

/// Content-addressed post-processing of an `actool`-emitted `GeneratedAssetSymbols.swift` outside
/// the `actool` CAS entry, written atomically under `<cache_dir>/resource-hot-symbols/<sha256>/`.
pub fn materialize_routed_generated_asset_symbols(
    raw_symbols_path: &Path,
    cache_dir: &Path,
    source_bundle_id: &str,
    is_swift_package: bool,
) -> Result<PathBuf> {
    validate_source_bundle_id(source_bundle_id)
        .map_err(|e| anyhow!("invalid source_bundle_id: {e}"))?;
    let raw_str = SwiftSourceReader::read_utf8(raw_symbols_path)
        .with_context(|| format!("reading '{}'", raw_symbols_path.display()))?;

    // Include rendered helper template digest in the cache key so template edits never hit stale files.
    let template_probe = render_generated_asset_router_enum(source_bundle_id, is_swift_package);
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-resource-hot-symbols-v2\0");
    hasher.update(RESOURCE_HOT_ROUTING_SCHEMA_VERSION.to_le_bytes());
    hasher.update(source_bundle_id.as_bytes());
    hasher.update([0u8, u8::from(is_swift_package), 0u8]);
    hasher.update(Sha256::digest(template_probe.as_bytes()));
    hasher.update(raw_str.as_bytes());
    let key = hex::encode(hasher.finalize());

    let out_path = cache_dir
        .join("resource-hot-symbols")
        .join(&key)
        .join("GeneratedAssetSymbols.swift");
    if out_path.is_file() {
        return Ok(out_path);
    }

    let rewritten =
        postprocess_generated_asset_symbols_source(&raw_str, source_bundle_id, is_swift_package)?;
    if rewritten.rewritten_bindings == 0 && !rewritten.already_routed {
        return Ok(raw_symbols_path.to_path_buf());
    }
    atomic_write_content_addressed_file(&out_path, rewritten.source.as_bytes())?;
    Ok(out_path)
}

/// Render the module-level `internal` Swift routing shim (`XCLoomResourceRoutingShim.swift`) for
/// iOS 17+ / macOS 14+ / tvOS 17+ / visionOS 1+ targets without referencing `Bundle.module`.
pub fn render_module_resource_routing_shim(include_swiftui_extensions: bool) -> String {
    let swiftui_imports = if include_swiftui_extensions {
        "import DeveloperToolsSupport\npublic import SwiftUI\n"
    } else {
        ""
    };
    let swiftui_exts = if include_swiftui_extensions {
        format!(
            r#"
extension SwiftUI.Image {{
    @usableFromInline
    nonisolated internal init(_ name: Swift.String, bundle: Foundation.Bundle? = nil) {{
        let resolved = __XCLoomResourceShimContext.resolveOptionalAssetBundle(bundle: bundle, name: name, kind: {RESOURCE_ROUTER_KIND_IMAGE})
        self.init(DeveloperToolsSupport.ImageResource(name: name, bundle: resolved))
    }}
}}

extension SwiftUI.Color {{
    @usableFromInline
    nonisolated internal init(_ name: Swift.String, bundle: Foundation.Bundle? = nil) {{
        let resolved = __XCLoomResourceShimContext.resolveOptionalAssetBundle(bundle: bundle, name: name, kind: {RESOURCE_ROUTER_KIND_COLOR})
        self.init(DeveloperToolsSupport.ColorResource(name: name, bundle: resolved))
    }}
}}
"#
        )
    } else {
        String::new()
    };

    format!(
        r#"// XCLoom C-1 Module-Level Resource Routing Shim (schema v{RESOURCE_HOT_ROUTING_SCHEMA_VERSION})
// Engine-generated internal overloads (zero per-file VFS rewriting; iOS 17+/macOS 14+/tvOS 17+).
public import Foundation
{swiftui_imports}#if canImport(Darwin)
import Darwin
#endif
#if canImport(os)
import os
#endif

private enum __XCLoomResourceShimContext {{
    @unsafe private typealias ResolveAssetFn = @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>, Swift.Int32) -> UnsafeMutableRawPointer?
    @unsafe private typealias ResolveLocalizedFn = @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>) -> UnsafeMutableRawPointer?
    #if canImport(os)
    nonisolated private static let assetFnBits = os.OSAllocatedUnfairLock<Swift.UInt>(initialState: 0)
    nonisolated private static let localizedFnBits = os.OSAllocatedUnfairLock<Swift.UInt>(initialState: 0)
    #endif
    @unsafe nonisolated private static func loadSymbol(_ name: Swift.String, cache: os.OSAllocatedUnfairLock<Swift.UInt>) -> UnsafeMutableRawPointer? {{
        #if canImport(Darwin)
        let cached = cache.withLock {{ $0 }}
        if cached != 0, let ptr = unsafe UnsafeMutableRawPointer(bitPattern: cached) {{ return unsafe ptr }}
        guard let sym = unsafe Darwin.dlsym(unsafe UnsafeMutableRawPointer(bitPattern: -2), name) else {{ return nil }}
        let bits = Swift.UInt(bitPattern: sym)
        cache.withLock {{ slot in if slot == 0 {{ slot = bits }} }}
        return unsafe sym
        #else
        return nil
        #endif
    }}
    nonisolated static func resolveOptionalAssetBundle(bundle: Foundation.Bundle?, name: Swift.String, kind: Swift.Int32) -> Foundation.Bundle {{
        let base = bundle ?? Foundation.Bundle.main
        guard let bid = (bundle == nil ? Foundation.Bundle.main.bundleIdentifier : bundle?.bundleIdentifier) else {{ return base }}
        return resolveAssetBundle(sourceBundleID: bid, name: name, kind: kind, fallback: base)
    }}
    nonisolated static func resolveAssetBundle(sourceBundleID: Swift.String, name: Swift.String, kind: Swift.Int32, fallback: Foundation.Bundle) -> Foundation.Bundle {{
        #if canImport(Darwin) && canImport(os)
        if let sym = unsafe loadSymbol("{RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL}", cache: assetFnBits) {{
            let fn = unsafe unsafeBitCast(sym, to: ResolveAssetFn.self)
            if let rawPtr = sourceBundleID.withCString({{ b in name.withCString {{ unsafe fn(b, $0, kind) }} }}) {{
                return unsafe Unmanaged<Foundation.Bundle>.fromOpaque(rawPtr).takeRetainedValue()
            }}
        }}
        #endif
        return fallback
    }}
    nonisolated static func resolveLocalizedBundle(sourceBundleID: Swift.String, table: Swift.String?, base: Foundation.Bundle, keyAndValue: Swift.String.LocalizationValue) -> Foundation.Bundle? {{
        #if canImport(Darwin) && canImport(os)
        guard let sym = unsafe loadSymbol("{RESOURCE_ROUTER_RESOLVE_LOCALIZED_BUNDLE_SYMBOL}", cache: localizedFnBits),
              let resolvedKey = extractLocalizationKey(keyAndValue)
        else {{ return nil }}
        let effectiveTable: Swift.String = (table?.isEmpty == false ? table! : "Localizable")
        let preferredLocale = base.preferredLocalizations.first ?? Foundation.Locale.preferredLanguages.first ?? "en"
        let fn = unsafe unsafeBitCast(sym, to: ResolveLocalizedFn.self)
        guard let rawPtr = sourceBundleID.withCString({{ b in effectiveTable.withCString {{ t in preferredLocale.withCString {{ l in resolvedKey.withCString {{ unsafe fn(b, t, l, $0) }} }} }} }}) else {{ return nil }}
        let candidate = unsafe Unmanaged<Foundation.Bundle>.fromOpaque(rawPtr).takeRetainedValue()
        return patchBundleHasTranslation(candidate, preferredLocale: preferredLocale, table: table, key: resolvedKey) ? candidate : nil
        #else
        return nil
        #endif
    }}
    nonisolated static func extractLocalizationKey(_ keyAndValue: Swift.String.LocalizationValue) -> Swift.String? {{
        for child in Swift.Mirror(reflecting: keyAndValue).children {{
            if child.label == "key", let k = child.value as? Swift.String {{ return k }}
        }}
        let probe = Foundation.LocalizedStringResource(keyAndValue, table: nil, locale: Foundation.Locale.current, bundle: Foundation.LocalizedStringResource.BundleDescription.main, comment: nil)
        for child in Swift.Mirror(reflecting: probe).children {{
            if child.label == "key", let k = child.value as? Swift.String {{ return k }}
        }}
        return nil
    }}
    nonisolated static func patchBundleHasTranslation(_ patchBundle: Foundation.Bundle, preferredLocale: Swift.String, table: Swift.String?, key: Swift.String) -> Swift.Bool {{
        let matched = Foundation.Bundle.preferredLocalizations(from: patchBundle.localizations, forPreferences: [preferredLocale])
        guard let chosen = matched.first,
              chosen.caseInsensitiveCompare(preferredLocale) == .orderedSame
                || preferredLocale.lowercased().hasPrefix(chosen.lowercased() + "-")
                || chosen.lowercased().hasPrefix(preferredLocale.lowercased() + "-"),
              let lprojPath = patchBundle.path(forResource: chosen, ofType: "lproj"),
              let lprojBundle = Foundation.Bundle(path: lprojPath)
        else {{ return false }}
        let sentinel = "__XCLOOM_MISSING_TRANSLATION_SENTINEL__"
        let lookupTable: Swift.String? = (table?.isEmpty == false ? table : nil)
        return lprojBundle.localizedString(forKey: key, value: sentinel, table: lookupTable) != sentinel
    }}
}}
{swiftui_exts}
extension Swift.String {{
    @usableFromInline
    nonisolated internal init(
        localized keyAndValue: Swift.String.LocalizationValue,
        table: Swift.String? = nil,
        bundle: Foundation.Bundle? = nil,
        locale: Foundation.Locale = .current,
        comment: Swift.StaticString? = nil
    ) {{
        let base = bundle ?? Foundation.Bundle.main
        var resolved = base
        let effectiveBundleID: Swift.String? =
            bundle == nil ? Foundation.Bundle.main.bundleIdentifier : bundle?.bundleIdentifier
        if let bid = effectiveBundleID,
           let candidate = __XCLoomResourceShimContext.resolveLocalizedBundle(sourceBundleID: bid, table: table, base: base, keyAndValue: keyAndValue) {{
            resolved = candidate
        }}
        self.init(localized: keyAndValue, options: Swift.String.LocalizationOptions(), table: table, bundle: resolved, locale: locale, comment: comment)
    }}
}}
"#
    )
}

/// Preflight platform/deployment-target bounds and user Swift sources using `xcloom-core`'s
/// `tree-sitter-swift` CST scanner (`detect_swiftui_resource_init_conflicts`), and when safe
/// materialize ONE content-addressed `@usableFromInline` `XCLoomResourceRoutingShim.swift`
/// under `<cache_dir>/resource-hot-shims/<sha256>/`.
pub fn prepare_module_resource_routing_shim(
    target_swift_files: &[PathBuf],
    cache_dir: &Path,
    config: &ResourceHotRoutingConfig,
) -> Result<ResourceShimOutcome> {
    if !config.enabled {
        return Ok(ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::Disabled,
        });
    }
    if !module_resource_shim_supported_for_target(config.platform, &config.min_os) {
        return Ok(ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::UnsupportedPlatformOrMinOs {
                platform: config.platform,
                min_os: config.min_os.clone(),
            },
        });
    }

    let mut imports_swiftui = false;
    let mut redecl_conflicts = Vec::new();

    for path in target_swift_files {
        let src = match SwiftSourceReader::read_utf8(path) {
            Ok(s) => s,
            Err(err) => {
                return Ok(ResourceShimOutcome::Skipped {
                    reason: ResourceShimSkippedReason::SwiftSourceParseError {
                        path: path.display().to_string(),
                        message: err.to_string(),
                    },
                });
            }
        };
        if !imports_swiftui && extract_swift_imports(&src).iter().any(|m| m == "SwiftUI") {
            imports_swiftui = true;
        }
        match detect_swiftui_resource_init_conflicts(&src) {
            Ok(conflicts) if !conflicts.is_empty() => {
                redecl_conflicts.push(UserRedeclarationFileConflict {
                    path: path.display().to_string(),
                    conflicts,
                });
            }
            Ok(_) => {}
            Err(err) => {
                return Ok(ResourceShimOutcome::Skipped {
                    reason: ResourceShimSkippedReason::SwiftSourceParseError {
                        path: path.display().to_string(),
                        message: err.to_string(),
                    },
                });
            }
        }
    }

    if !redecl_conflicts.is_empty() {
        return Ok(ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::UserRedeclarationConflict {
                file_conflicts: redecl_conflicts,
            },
        });
    }
    if !imports_swiftui && !config.emit_shim_without_swiftui_import {
        return Ok(ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::NoSwiftUiImport,
        });
    }

    let source = render_module_resource_routing_shim(imports_swiftui);
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-resource-hot-shim-v2\0");
    hasher.update(RESOURCE_HOT_ROUTING_SCHEMA_VERSION.to_le_bytes());
    hasher.update([u8::from(imports_swiftui)]);
    hasher.update(source.as_bytes());
    let key = hex::encode(hasher.finalize());
    let swift_path = cache_dir
        .join("resource-hot-shims")
        .join(&key)
        .join("XCLoomResourceRoutingShim.swift");
    atomic_write_content_addressed_file(&swift_path, source.as_bytes())?;

    Ok(ResourceShimOutcome::Emitted {
        swift_path,
        source,
        includes_swiftui_extensions: imports_swiftui,
    })
}

/// Resolve the deterministic `source_root` for a staged subset `.xcassets` catalog slice so
/// `actool` CAS keys hash stable `b0-c0.xcassets/...` relative paths rather than random temp dirs.
pub(crate) fn effective_subset_actool_source_root<'a>(
    subset_catalogs: &'a [PathBuf],
    fallback_source_root: &'a Path,
) -> &'a Path {
    subset_catalogs
        .first()
        .and_then(|p| p.parent())
        .unwrap_or(fallback_source_root)
}

/// Build an incremental C-1 resource patch directory reusing `xcloom-direct`'s canonical
/// `resources.rs` `compile_xcassets_actool_cached` (which shares `xcloom-car` / Apple `actool`
/// selection and CAS) and `compile_xcstrings_cached` (`xcstringstool` / pure-Rust fallback).
pub fn build_incremental_resource_patch_for_direct_target(
    opts: &DirectIncrementalResourcePatchOptions<'_>,
) -> Result<ResourcePatchBuildOutput> {
    let stat_cache = StatHashCache::in_memory();
    let hdr_dir_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let shared_module_cache = opts.cache_dir.join("module-cache");
    let ctx = DirectBuildCtx {
        tc: opts.toolchain,
        tc_domain: None,
        cache_dir: opts.cache_dir,
        global_cache_dir: None,
        shared_module_cache: &shared_module_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    build_resource_patch_dir(
        opts.request,
        opts.out_dir,
        |subset_catalogs, dst_bundle_dir| {
            let subset_root =
                effective_subset_actool_source_root(subset_catalogs, opts.source_root);
            let actool_req = ActoolRequest {
                catalogs: subset_catalogs,
                source_root: subset_root,
                dest_bundle_dir: Some(dst_bundle_dir),
                min_os: opts.min_os,
                app_icon_name: None,
                accent_color_name: None,
                widget_bg_color_name: None,
                device_families: opts.device_families,
                dev_lang: opts.dev_lang,
                generate_swift_asset_symbols: false,
                generate_swift_asset_symbol_extensions: false,
                asset_optimization: None,
            };
            let _res = compile_xcassets_actool_cached(&actool_req, &ctx)?;
            Ok(())
        },
        |xcstrings_path, dst_bundle_dir| {
            let _key =
                compile_xcstrings_cached(xcstrings_path, opts.source_root, dst_bundle_dir, &ctx)?;
            Ok(())
        },
    )
}

/// Return `true` when a `swiftc --version` banner or bare numeric version string reports
/// Swift `>= min_major.min_minor`. Fails closed (`false`) on empty or malformed input.
pub fn swift_version_at_least(raw: &str, min_major: u32, min_minor: u32) -> bool {
    let trimmed = raw.trim();
    let candidate = if let Some(idx) = trimmed.find("Swift version ") {
        trimmed[idx + "Swift version ".len()..].trim_start()
    } else if trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        trimmed
    } else {
        return false;
    };
    let token = candidate
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("");
    let ver_core = token.split(['-', '+']).next().unwrap_or("");
    let segs: Vec<&str> = ver_core.split('.').collect();
    if segs.len() < 2
        || segs
            .iter()
            .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let (Ok(major), Ok(minor)) = (segs[0].parse::<u32>(), segs[1].parse::<u32>()) else {
        return false;
    };
    (major, minor) >= (min_major, min_minor)
}

/// Canonical inputs to [`resource_hot_routing_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceHotGateInputs {
    pub is_debug: bool,
    /// Must come strictly from an explicit hot-ready build option (`opts.hot_ready`), never from
    /// project or `.xcloom.json` `OTHER_SWIFT_FLAGS` containing `-enable-implicit-dynamic`.
    pub explicit_hot_ready: bool,
    pub generate_dsyms: bool,
    pub is_appex: bool,
    pub is_test_bundle: bool,
    pub is_external_pkg: bool,
    /// Opt-out escape hatch resolved from [`XCLOOM_NO_RESOURCE_HOT_ENV`].
    pub disabled_by_env: bool,
    /// Active `swiftc` toolchain reports Swift `>= 6.2` (required for `@unsafe`/`unsafe` syntax).
    pub swift_at_least_6_2: bool,
    pub platform: ApplePlatform,
}

/// Single canonical pure gate governing C-1 host resource hot-routing across all Direct build
/// paths (Xcode application, non-app/framework, overlapped PBX, and local SwiftPM targets).
pub const fn resource_hot_routing_gate(inp: &ResourceHotGateInputs) -> bool {
    inp.is_debug
        && inp.explicit_hot_ready
        && !inp.generate_dsyms
        && !inp.is_appex
        && !inp.is_test_bundle
        && !inp.is_external_pkg
        && !inp.disabled_by_env
        && inp.swift_at_least_6_2
        && matches!(
            inp.platform,
            ApplePlatform::Ios | ApplePlatform::IosSimulator | ApplePlatform::MacOs
        )
}

/// Target inputs for [`apply_target_resource_hot_routing`].
pub struct TargetResourceHotRoutingArgs<'a> {
    pub gate: ResourceHotGateInputs,
    pub min_os: &'a str,
    pub source_bundle_id: &'a str,
    pub is_swift_package: bool,
    pub cache_dir: &'a Path,
    pub target_swift_files: &'a [PathBuf],
}

pub(in crate::direct_macos) fn apply_pbx_resource_hot_routing(
    gate: ResourceHotGateInputs,
    min_os: &str,
    source_bundle_id: &str,
    cache_dir: &Path,
    swift_files: &[&crate::pbxproj_build::PbxSourceFile],
    generated_swift_files: &mut Vec<PathBuf>,
) -> Result<()> {
    if !resource_hot_routing_gate(&gate) {
        return Ok(());
    }
    let paths: Vec<PathBuf> = swift_files.iter().map(|s| s.path.clone()).collect();
    apply_target_resource_hot_routing(
        &TargetResourceHotRoutingArgs {
            gate,
            min_os,
            source_bundle_id,
            is_swift_package: false,
            cache_dir,
            target_swift_files: &paths,
        },
        generated_swift_files,
    )?;
    Ok(())
}

pub(in crate::direct_macos) fn is_pbx_test_product_type(product_type: &str) -> bool {
    matches!(
        product_type,
        "com.apple.product-type.bundle.unit-test" | "com.apple.product-type.bundle.ui-testing"
    )
}

/// Apply C-1 host resource hot-routing to a Direct Engine target's generated Swift list OUTSIDE
/// `actool`'s CAS key:
/// - Evaluates [`resource_hot_routing_gate`] and [`module_resource_shim_supported_for_target`]
///   BEFORE touching `GeneratedAssetSymbols.swift` or emitting any shim (zero Release, Archive,
///   non-hot, parity, watchOS, appex, test-bundle, dSYM, or external-SPM contamination).
/// - When eligible, rewrites any `GeneratedAssetSymbols.swift` entry via
///   [`materialize_routed_generated_asset_symbols`] and appends `XCLoomResourceRoutingShim.swift`
///   when [`prepare_module_resource_routing_shim`] returns `Emitted`.
pub fn apply_target_resource_hot_routing(
    args: &TargetResourceHotRoutingArgs<'_>,
    generated_swift_files: &mut Vec<PathBuf>,
) -> Result<ResourceShimOutcome> {
    if !resource_hot_routing_gate(&args.gate) {
        return Ok(ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::Disabled,
        });
    }
    if !module_resource_shim_supported_for_target(args.gate.platform, args.min_os) {
        return Ok(ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::UnsupportedPlatformOrMinOs {
                platform: args.gate.platform,
                min_os: args.min_os.to_string(),
            },
        });
    }
    if validate_source_bundle_id(args.source_bundle_id).is_ok() {
        for slot in generated_swift_files.iter_mut() {
            if slot
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "GeneratedAssetSymbols.swift")
            {
                *slot = materialize_routed_generated_asset_symbols(
                    slot,
                    args.cache_dir,
                    args.source_bundle_id,
                    args.is_swift_package,
                )?;
            }
        }
    }
    let outcome = prepare_module_resource_routing_shim(
        args.target_swift_files,
        args.cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: args.gate.platform,
            min_os: args.min_os.to_string(),
            emit_shim_without_swiftui_import: false,
        },
    )?;
    if crate::direct_profile_enabled() {
        eprintln!(
            "[direct-profile] resource_hot_shim bundle={} outcome={outcome:?}",
            args.source_bundle_id
        );
    }
    if let ResourceShimOutcome::Emitted { ref swift_path, .. } = outcome
        && !generated_swift_files.contains(swift_path)
    {
        generated_swift_files.push(swift_path.clone());
    }
    Ok(outcome)
}
