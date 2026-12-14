//! Product-type semantics from Xcode's own build specifications.
//!
//! Xcode describes each product type as data in `*.xcspec` files (Apache-2.0, part of the
//! SwiftBuild/XCBuild specifications): `DefaultBuildProperties` such as `LD_ENTRY_POINT`, the stub
//! binary a Messages app or sticker pack ships, `PRODUCT_SPECIFIC_LDFLAGS`, `DefaultEntitlements`,
//! and `BasedOn` inheritance per platform domain. The Direct engine reads that data from a
//! snapshot checked into the repository ([`snapshot`]), generated from an installed Xcode, so Linux
//! builds and machines with another Xcode see the same answers. [`xcspec`] parses the installed
//! specifications; a test regenerates the snapshot from the local Xcode and fails when it drifts.

pub mod capability;
pub mod condition;
mod kind;
pub mod live;
pub mod rule_eval;
#[rustfmt::skip]
pub mod snapshot;
#[rustfmt::skip]
pub mod tool_options;
pub mod xcspec;

pub use kind::ProductKind;

use std::collections::BTreeMap;
use xcloom_core::config::ApplePlatform;

/// Build-property keys the snapshot records. Everything else in `DefaultBuildProperties` is not
/// modeled by the Direct engine.
pub const MODELED_SPEC_KEYS: &[&str] = &[
    "LD_ENTRY_POINT",
    "WRAPPER_EXTENSION",
    "MACH_O_TYPE",
    "PRODUCT_SPECIFIC_LDFLAGS",
    "APPLICATION_EXTENSION_API_ONLY",
    "PRODUCT_TYPE_HAS_STUB_BINARY",
    "PRODUCT_BINARY_SOURCE_PATH",
    "MESSAGES_APPLICATION_PRODUCT_BINARY_SOURCE_PATH",
    "MESSAGES_APPLICATION_EXTENSION_PRODUCT_BINARY_SOURCE_PATH",
    "THIN_PRODUCT_STUB_BINARY",
    "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR",
    "ASSETCATALOG_COMPILER_INCLUDE_STICKER_CONTENT",
    "ASSETCATALOG_COMPILER_TARGET_STICKERS_ICON_ROLE",
    "ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX",
    "ENABLE_ON_DEMAND_RESOURCES",
];

/// One product-type record as written in one specification domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecRecord {
    pub identifier: &'static str,
    pub domain: &'static str,
    pub based_on: Option<&'static str>,
    /// Modeled `DefaultBuildProperties`, in specification order.
    pub props: &'static [(&'static str, &'static str)],
    /// Keys of `DefaultEntitlements` whose value is `YES`.
    pub entitlements: &'static [&'static str],
    /// Scalar `InfoPlistAdditions` (`YES`/`NO` are booleans in the Info.plist).
    pub info_plist_additions: &'static [(&'static str, &'static str)],
}

/// A product type's effective modeled properties for one platform, `BasedOn` chain applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedSpec {
    pub props: BTreeMap<String, String>,
    pub entitlements: Vec<String>,
    pub info_plist_additions: BTreeMap<String, String>,
}

impl ResolvedSpec {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.props
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Effective value of a modeled `DefaultBuildProperties` key on `platform`, resolving Xcode's
    /// platform-conditional `$(__IS_NOT_MACOS)` macro (used by `DarwinProductTypes.xcspec` for
    /// `ENABLE_ON_DEMAND_RESOURCES`).
    pub fn effective_prop(&self, key: &str, platform: ApplePlatform) -> Option<&str> {
        match self.get(key)? {
            "$(__IS_NOT_MACOS)" => Some(if platform == ApplePlatform::MacOs {
                "NO"
            } else {
                "YES"
            }),
            other => Some(other),
        }
    }

    /// `InfoPlistAdditions` as Info.plist values (`YES`/`NO` become booleans).
    pub fn info_plist_additions(&self) -> plist::Dictionary {
        self.info_plist_additions
            .iter()
            .map(|(k, v)| {
                let value = match v.as_str() {
                    "YES" => plist::Value::Boolean(true),
                    "NO" => plist::Value::Boolean(false),
                    other => plist::Value::String(other.to_string()),
                };
                (k.clone(), value)
            })
            .collect()
    }

    /// Linker entry point (`LD_ENTRY_POINT`), when the product type sets one.
    pub fn entry_point(&self) -> Option<&str> {
        self.get("LD_ENTRY_POINT")
    }

    /// Path of the stub binary the product ships instead of compiled code, with
    /// `$(PLATFORM_DIR)` left for the caller to expand.
    pub fn stub_binary_source(&self) -> Option<&str> {
        if self.get("PRODUCT_TYPE_HAS_STUB_BINARY") != Some("YES") {
            return None;
        }
        self.get("MESSAGES_APPLICATION_EXTENSION_PRODUCT_BINARY_SOURCE_PATH")
            .or_else(|| self.get("MESSAGES_APPLICATION_PRODUCT_BINARY_SOURCE_PATH"))
            .or_else(|| self.get("PRODUCT_BINARY_SOURCE_PATH"))
    }

    /// `-framework X` / `-lX` words of `PRODUCT_SPECIFIC_LDFLAGS` with no unresolved `$(...)`.
    pub fn product_ldflags(&self) -> Vec<String> {
        self.get("PRODUCT_SPECIFIC_LDFLAGS")
            .map(|v| {
                v.split_whitespace()
                    .filter(|w| !w.contains("$("))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Specification domains Xcode consults for `platform`, most specific first.
pub fn domain_chain(platform: ApplePlatform) -> &'static [&'static str] {
    match platform {
        ApplePlatform::Ios => &["iphoneos", "embedded", "embedded-shared", "darwin", ""],
        ApplePlatform::IosSimulator => &[
            "iphonesimulator",
            "embedded-simulator",
            "iphoneos",
            "embedded",
            "embedded-shared",
            "darwin",
            "",
        ],
        ApplePlatform::MacOs => &["macosx", "darwin", ""],
        ApplePlatform::WatchOs => &["watchos", "watchos-shared", "embedded-shared", "darwin", ""],
        ApplePlatform::TvOs => &[
            "appletvos",
            "appletvos-shared",
            "embedded-shared",
            "darwin",
            "",
        ],
        ApplePlatform::VisionOs => &["xros", "xros-shared", "embedded-shared", "darwin", ""],
    }
}

/// Resolve `identifier` for `platform` against `records`: the record from the most specific
/// domain that defines it, layered over its `BasedOn` parent (resolved the same way). A child's
/// `$(inherited)` expands to the parent's value.
pub fn resolve_in(
    records: &[SpecRecord],
    identifier: &str,
    platform: ApplePlatform,
) -> Option<ResolvedSpec> {
    resolve_depth(records, identifier, domain_chain(platform), 0)
}

/// [`resolve_in`] over the checked-in snapshot.
pub fn resolve(identifier: &str, platform: ApplePlatform) -> Option<ResolvedSpec> {
    resolve_in(snapshot::RECORDS, identifier, platform)
}

/// The domains Xcode consults from `domain` on (`default` is the unnamed domain): the rest of
/// `current` when it includes `domain`, else the rest of the first platform chain that does.
fn chain_from<'a>(domain: &str, current: &[&'a str]) -> Vec<&'a str> {
    let domain = if domain == "default" { "" } else { domain };
    let tail = |chain: &[&'a str]| {
        chain
            .iter()
            .position(|d| *d == domain)
            .map(|i| chain[i..].to_vec())
    };
    tail(current)
        .or_else(|| {
            [
                ApplePlatform::Ios,
                ApplePlatform::IosSimulator,
                ApplePlatform::MacOs,
                ApplePlatform::WatchOs,
                ApplePlatform::TvOs,
                ApplePlatform::VisionOs,
            ]
            .into_iter()
            .find_map(|p| tail(domain_chain(p)))
        })
        .unwrap_or_else(|| vec![""])
}

fn resolve_depth(
    records: &[SpecRecord],
    identifier: &str,
    chain: &[&str],
    depth: usize,
) -> Option<ResolvedSpec> {
    if depth > 16 {
        return None;
    }
    let rec = chain.iter().find_map(|d| {
        records
            .iter()
            .find(|r| r.identifier == identifier && r.domain == *d)
    })?;
    let mut out = rec
        .based_on
        .and_then(|parent| match parent.split_once(':') {
            // `embedded:com.apple.product-type.application`: the parent as seen from that domain.
            Some((domain, id)) if !domain.contains('.') => {
                resolve_depth(records, id, &chain_from(domain, chain), depth + 1)
            }
            _ => resolve_depth(records, parent, chain, depth + 1),
        })
        .unwrap_or_default();
    for (k, v) in rec.props {
        let value = match out.props.get(*k) {
            Some(parent) => v.replace("$(inherited)", parent),
            None => v.replace("$(inherited)", ""),
        };
        out.props.insert((*k).to_string(), value.trim().to_string());
    }
    for (k, v) in rec.info_plist_additions {
        out.info_plist_additions
            .insert((*k).to_string(), (*v).to_string());
    }
    for e in rec.entitlements {
        if !out.entitlements.iter().any(|x| x == e) {
            out.entitlements.push((*e).to_string());
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
