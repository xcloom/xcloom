//! The entitlements a re-signed bundle carries under `--entitlements auto | verify | rewrite |
//! strip`. [`signed_entitlements_for`] is the one function the pure signer
//! (`xcloom_pack::ota::prepare_side_by_side_app`), the macOS Keychain signer
//! ([`crate::prepare_macos_codesign_bundle_plans`]) and the preview compatibility audit
//! (`xcloom_pack::ota::compat_audit`) call for every bundle, so what the audit predicts is what
//! gets signed and what the device-install check sees.
//!
//! | policy | shared-data entitlements ([`SHARED_DATA_ENTITLEMENT_KEYS`]) | other entitlements |
//! | --- | --- | --- |
//! | `verify` | kept as built | kept as built; one the profile does not grant fails the install check |
//! | `auto` | kept where the profile grants them | kept where the profile grants them |
//! | `rewrite` | identifiers suffixed (`group.x` -> `group.x.dev`), Associated Domains removed, then cut to the profile | cut to the profile |
//! | `strip` | removed | cut to the profile |
//!
//! Under every policy the profile sets the application identifier, the team, `get-task-allow`
//! and (when it has one) `aps-environment`, and `beta-reports-active` is removed when the profile
//! has none. A bundle built without entitlements starts from the concrete values its profile
//! grants (a `TEAM.*` keychain group becomes the bundle's own group; other wildcards are left
//! out). `strip` never signs a shared-data entitlement, not even one the profile adds.

use crate::profile::{
    entitlement_narrowing_notes, expand_entitlements_app_identifier_prefix,
    is_identity_entitlement, is_macos_local_entitlement_key,
    resolve_entitlements_intersected_with_profile, ungranted_entitlements, ProvisioningProfileMeta,
};
use anyhow::{bail, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// What each bundle of an app was built with (the entitlements embedded in its executable's
/// signature; empty for an unsigned build), keyed by its path relative to the app (empty for
/// the app itself). Read before the tree is changed: injecting a runtime dylib drops the main
/// executable's signature and the entitlements in it.
pub type CompiledEntitlements = BTreeMap<PathBuf, Dictionary>;

/// How a re-signed bundle treats the entitlements it was built with (the table in the module
/// documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EntitlementsPolicy {
    /// Keep the values; the device-install check then requires every entitlement to be granted
    /// by the bundle's profile and reports each one that is not.
    #[default]
    Verify,
    /// Append the bundle-id suffix to each shared-data identifier (`group.com.x` ->
    /// `group.com.x.dev`) so the `.dev` build gets its own data, drop Associated Domains (they
    /// cannot be renamed), then keep what the profile grants.
    Rewrite,
    /// Remove the shared-data entitlements, then keep what the profile grants of the rest.
    Strip,
    /// Keep what the bundle's profile grants and drop the rest, reporting each entitlement
    /// removed or narrowed.
    Auto,
}

impl std::str::FromStr for EntitlementsPolicy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "verify" => Ok(Self::Verify),
            "rewrite" | "suffix" => Ok(Self::Rewrite),
            "strip" | "remove" => Ok(Self::Strip),
            "auto" => Ok(Self::Auto),
            other => {
                bail!(
                    "unknown entitlements policy '{other}' (expected auto | verify | rewrite | strip)"
                )
            }
        }
    }
}

impl EntitlementsPolicy {
    /// The `--entitlements` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Rewrite => "rewrite",
            Self::Strip => "strip",
            Self::Auto => "auto",
        }
    }

    /// Whether the signed entitlements are cut down to what the bundle's profile grants.
    pub fn narrows_to_profile(self) -> bool {
        self != Self::Verify
    }
}

/// Entitlements that point at data shared with the production app.
pub const SHARED_DATA_ENTITLEMENT_KEYS: &[&str] = &[
    "keychain-access-groups",
    "com.apple.security.application-groups",
    "com.apple.developer.icloud-container-identifiers",
    "com.apple.developer.ubiquity-container-identifiers",
    "com.apple.developer.icloud-container-development-container-identifiers",
    "com.apple.developer.ubiquity-kvstore-identifier",
    "com.apple.developer.associated-domains",
];

/// Entitlements whose loss breaks shared data, push, sign-in, universal links, health data,
/// payments, Wallet passes or CarPlay without any error at install time: every
/// [`SHARED_DATA_ENTITLEMENT_KEYS`] entry and the keys below, plus the
/// [`HIGH_RISK_ENTITLEMENT_PREFIXES`] families.
pub const HIGH_RISK_ENTITLEMENT_KEYS: &[&str] = &[
    "keychain-access-groups",
    "com.apple.security.application-groups",
    "com.apple.developer.icloud-container-identifiers",
    "com.apple.developer.ubiquity-container-identifiers",
    "com.apple.developer.icloud-container-development-container-identifiers",
    "com.apple.developer.ubiquity-kvstore-identifier",
    "com.apple.developer.associated-domains",
    "aps-environment",
    "com.apple.developer.applesignin",
    "com.apple.developer.healthkit",
    "com.apple.developer.in-app-payments",
    "com.apple.developer.pass-type-identifiers",
];

/// Key families that are high risk as a whole (`com.apple.developer.carplay-audio`,
/// `com.apple.developer.healthkit.access`, ...).
pub const HIGH_RISK_ENTITLEMENT_PREFIXES: &[&str] = &[
    "com.apple.developer.carplay-",
    "com.apple.developer.healthkit.",
];

/// Whether losing `key` is high risk ([`HIGH_RISK_ENTITLEMENT_KEYS`],
/// [`HIGH_RISK_ENTITLEMENT_PREFIXES`]).
pub fn is_high_risk_entitlement_key(key: &str) -> bool {
    HIGH_RISK_ENTITLEMENT_KEYS.contains(&key)
        || HIGH_RISK_ENTITLEMENT_PREFIXES
            .iter()
            .any(|p| key.starts_with(p))
}

const ASSOCIATED_DOMAINS_KEY: &str = "com.apple.developer.associated-domains";

/// Entitlements listing other apps' application identifiers (`<prefix>.<bundle id>`): an App
/// Clip's parent app, and the parent app's App Clip.
const APP_CLIP_ID_LIST_KEYS: &[&str] = &[
    "com.apple.developer.parent-application-identifiers",
    "com.apple.developer.associated-appclip-app-identifiers",
];

fn suffix_identifier(val: &str, suffix: &str) -> String {
    if suffix.is_empty() || val.contains('*') || val.contains("$(") || val.ends_with(suffix) {
        val.to_string()
    } else {
        format!("{val}{suffix}")
    }
}

/// Apply `policy` to the shared-data entitlements in `ent`; returns human-readable change notes.
/// `auto` and `verify` change nothing here.
pub fn apply_shared_data_entitlements_policy(
    ent: &mut Dictionary,
    policy: EntitlementsPolicy,
    bundle_id_suffix: &str,
) -> Vec<String> {
    let mut changes = Vec::new();
    match policy {
        EntitlementsPolicy::Verify | EntitlementsPolicy::Auto => {}
        EntitlementsPolicy::Strip => {
            for key in SHARED_DATA_ENTITLEMENT_KEYS {
                if ent.contains_key(key) {
                    changes.push(format!("removed `{key}`"));
                }
            }
            // `retain` keeps the order of the remaining keys; `remove` would swap them.
            ent.retain(|k, _| !SHARED_DATA_ENTITLEMENT_KEYS.contains(&k.as_str()));
        }
        EntitlementsPolicy::Rewrite => {
            for key in SHARED_DATA_ENTITLEMENT_KEYS {
                if *key == ASSOCIATED_DOMAINS_KEY {
                    if ent.contains_key(key) {
                        changes.push(format!(
                            "removed `{key}` (domains are bound to the production app ID in apple-app-site-association)"
                        ));
                        ent.retain(|k, _| k != ASSOCIATED_DOMAINS_KEY);
                    }
                    continue;
                }
                let Some(cur) = ent.get_mut(key) else {
                    continue;
                };
                let mut rename = |s: &mut String| {
                    let new = suffix_identifier(s, bundle_id_suffix);
                    if new != *s {
                        changes.push(format!("`{key}`: {s} -> {new}"));
                        *s = new;
                    }
                };
                match cur {
                    Value::String(s) => rename(s),
                    Value::Array(items) => {
                        for item in items.iter_mut() {
                            if let Value::String(s) = item {
                                rename(s);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    changes
}

/// Remove macOS App Sandbox and Hardened Runtime entitlements (`com.apple.security.app-sandbox`,
/// `com.apple.security.files.*`, ... per [`is_macos_local_entitlement_key`]) from the
/// entitlements of a bundle that is not a macOS bundle. A multiplatform target shares one
/// entitlements file between its iOS and macOS builds; Xcode leaves these keys out of the iOS
/// build and no iOS profile grants them, so keeping them fails the device-install check. A macOS
/// bundle keeps them. Returns human-readable change notes.
pub fn drop_macos_only_entitlements(ent: &mut Dictionary, is_macos_bundle: bool) -> Vec<String> {
    if is_macos_bundle {
        return Vec::new();
    }
    let changes = ent
        .keys()
        .filter(|k| is_macos_local_entitlement_key(k))
        .map(|k| format!("removed macOS-only `{k}`"))
        .collect();
    // `retain` keeps the order of the remaining keys; `remove` would swap them.
    ent.retain(|k, _| !is_macos_local_entitlement_key(k));
    changes
}

/// `val` with the root bundle ID `base_root_id` (or a dotted child of it) renamed to
/// `new_root_id`; idempotent, and anything else is returned unchanged.
pub fn replace_root_id_prefix(val: &str, base_root_id: &str, new_root_id: &str) -> String {
    if val == new_root_id || val.starts_with(&format!("{new_root_id}.")) {
        return val.to_string();
    }
    if val == base_root_id {
        return new_root_id.to_string();
    }
    if let Some(rest) = val.strip_prefix(&format!("{base_root_id}.")) {
        return format!("{new_root_id}.{rest}");
    }
    val.to_string()
}

/// Point the identity keys of non-empty `ent` at `bundle_id`: the application identifier, the
/// team, and (with `root_rename`) the App Clip parent / child identifiers.
fn rename_identity(
    ent: &mut Dictionary,
    team_id: &str,
    bundle_id: &str,
    root_rename: Option<(&str, &str)>,
) {
    for key in ["application-identifier", "com.apple.application-identifier"] {
        let Some(cur) = ent.get(key).and_then(Value::as_string).map(str::to_string) else {
            continue;
        };
        let prefix = if !team_id.is_empty() {
            team_id
        } else {
            cur.split_once('.').map(|(t, _)| t).unwrap_or("")
        };
        let updated = if !prefix.is_empty() {
            format!("{prefix}.{bundle_id}")
        } else if let Some((base, new)) = root_rename {
            replace_root_id_prefix(&cur, base, new)
        } else {
            cur.clone()
        };
        ent.insert(key.into(), Value::String(updated));
    }
    if !team_id.is_empty() && ent.contains_key("com.apple.developer.team-identifier") {
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(team_id.to_string()),
        );
    }
    let Some((base, new)) = root_rename else {
        return;
    };
    for key in APP_CLIP_ID_LIST_KEYS {
        let Some(Value::Array(items)) = ent.get_mut(key) else {
            continue;
        };
        for item in items.iter_mut() {
            if let Value::String(s) = item
                && !s.contains("$(")
                && let Some((prefix, bid)) = s.split_once('.')
            {
                *s = format!("{prefix}.{}", replace_root_id_prefix(bid, base, new));
            }
        }
    }
}

/// The keys `profile` dictates for non-empty `ent`: application identifier and team,
/// `get-task-allow`, `aps-environment` (when the profile has one; without one it is left for the
/// policy, so `verify` fails closed on it), and no `beta-reports-active` unless granted.
fn set_profile_identity(
    mut ent: Dictionary,
    profile: &ProvisioningProfileMeta,
    team_id: &str,
    bundle_id: &str,
    is_macos: bool,
) -> Dictionary {
    let team = if !team_id.trim().is_empty() {
        team_id.trim()
    } else {
        profile.team_id.trim()
    };
    let bid = bundle_id.trim();
    let prefix = profile.effective_app_id_prefix(team);
    if !prefix.is_empty() && !bid.is_empty() {
        let main_key = if is_macos
            || (profile
                .entitlements
                .contains_key("com.apple.application-identifier")
                && !profile.entitlements.contains_key("application-identifier"))
        {
            "com.apple.application-identifier"
        } else {
            "application-identifier"
        };
        let app_id = Value::String(format!("{prefix}.{bid}"));
        for key in ["application-identifier", "com.apple.application-identifier"] {
            if key == main_key || ent.contains_key(key) {
                ent.insert(key.into(), app_id.clone());
            }
        }
    }
    if !team.is_empty() && !bid.is_empty() {
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(team.to_string()),
        );
    }
    for key in ["get-task-allow", "aps-environment"] {
        if let Some(v) = profile.entitlements.get(key) {
            ent.insert(key.into(), v.clone());
        }
    }
    if !profile.entitlements.contains_key("beta-reports-active") {
        ent.remove("beta-reports-active");
    }
    ent
}

/// Inputs of [`signed_entitlements_for`] for one bundle.
#[derive(Debug, Clone, Copy)]
pub struct BundleEntitlementsInput<'a> {
    /// What the bundle was built with (its embedded entitlements; empty for an unsigned build).
    pub compiled: &'a Dictionary,
    /// The profile the bundle is signed with; `None` when no profile covers it (only the rename
    /// and the policy apply, and nothing can be checked).
    pub profile: Option<&'a ProvisioningProfileMeta>,
    pub policy: EntitlementsPolicy,
    /// Suffix `rewrite` appends (`.dev`); empty in place.
    pub bundle_id_suffix: &'a str,
    pub team_id: &'a str,
    /// Bundle ID the bundle is signed with.
    pub bundle_id: &'a str,
    /// `(production root ID, signed root ID)` when the bundle IDs are renamed: App Clip parent
    /// and child identifiers follow it.
    pub root_rename: Option<(&'a str, &'a str)>,
    /// A macOS bundle keeps its sandbox and Hardened Runtime entitlements.
    pub is_macos: bool,
}

/// What [`signed_entitlements_for`] decided for one bundle.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BundleEntitlements {
    /// What the bundle asks for once renamed and with the policy applied (macOS-only keys
    /// removed); losses are measured from here.
    pub asked: Dictionary,
    /// What the bundle is signed with.
    pub signed: Dictionary,
    /// `removed macOS-only `key`` for each [`drop_macos_only_entitlements`] removal.
    pub macos_only_removed: Vec<String>,
    /// What `rewrite` / `strip` changed in the shared-data entitlements.
    pub policy_changes: Vec<String>,
    /// Shared-data keys `strip` removed from what the bundle asked for.
    pub stripped_shared: Vec<String>,
    /// [`entitlement_narrowing_notes`] from `asked` to `signed` under the profile.
    pub profile_changes: Vec<String>,
    /// `(key, problem)` for each signed entitlement the profile does not grant: the device
    /// refuses the bundle when this is not empty.
    pub ungranted: Vec<(String, String)>,
}

impl BundleEntitlements {
    /// Keys the bundle asked for that it is not signed with.
    pub fn dropped_keys(&self) -> Vec<String> {
        self.asked
            .keys()
            .filter(|k| !is_identity_entitlement(k) && !self.signed.contains_key(k))
            .cloned()
            .collect()
    }

    /// What `strip` takes away: the shared-data keys, then every other key the profile does not
    /// grant.
    pub fn stripped_keys(&self) -> Vec<String> {
        let mut out = self.stripped_shared.clone();
        for k in self.dropped_keys() {
            if !out.contains(&k) {
                out.push(k);
            }
        }
        out
    }

    /// Every change note, in order: macOS-only removals, the policy's changes, the profile's.
    pub fn notes(&self) -> impl Iterator<Item = &String> {
        self.macos_only_removed
            .iter()
            .chain(&self.policy_changes)
            .chain(&self.profile_changes)
    }
}

/// The entitlements one bundle is signed with under `input.policy` (the table in the module
/// documentation), with what changed and what the profile does not grant. Pure.
pub fn signed_entitlements_for(input: &BundleEntitlementsInput<'_>) -> BundleEntitlements {
    let team_id = input.team_id.trim();
    let bundle_id = input.bundle_id.trim();
    let mut ent = match input.profile {
        Some(p) => expand_entitlements_app_identifier_prefix(input.compiled, p),
        None => input.compiled.clone(),
    };
    if !ent.is_empty() {
        rename_identity(&mut ent, team_id, bundle_id, input.root_rename);
    }
    let macos_only_removed = drop_macos_only_entitlements(&mut ent, input.is_macos);
    let stripped_shared = if input.policy == EntitlementsPolicy::Strip {
        SHARED_DATA_ENTITLEMENT_KEYS
            .iter()
            .filter(|k| ent.contains_key(k))
            .map(|k| k.to_string())
            .collect()
    } else {
        Vec::new()
    };
    let mut policy_changes =
        apply_shared_data_entitlements_policy(&mut ent, input.policy, input.bundle_id_suffix);
    let asked = ent.clone();
    let Some(profile) = input.profile else {
        return BundleEntitlements {
            asked,
            signed: ent,
            macos_only_removed,
            policy_changes,
            stripped_shared,
            ..BundleEntitlements::default()
        };
    };
    // Only a bundle built without entitlements starts from its profile; one whose entitlements
    // the policy removed keeps nothing it did not ask for.
    let mut signed = if input.compiled.is_empty() {
        let mut granted = resolve_entitlements_intersected_with_profile(
            &Dictionary::new(),
            profile,
            team_id,
            bundle_id,
            input.is_macos,
        );
        policy_changes.extend(apply_shared_data_entitlements_policy(
            &mut granted,
            input.policy,
            input.bundle_id_suffix,
        ));
        granted
    } else {
        set_profile_identity(ent, profile, team_id, bundle_id, input.is_macos)
    };
    if input.policy.narrows_to_profile() {
        signed = resolve_entitlements_intersected_with_profile(
            &signed,
            profile,
            team_id,
            bundle_id,
            input.is_macos,
        );
    }
    if input.policy == EntitlementsPolicy::Strip {
        // The intersection gives a bundle that lists no keychain group the profile's group.
        signed.retain(|k, _| !SHARED_DATA_ENTITLEMENT_KEYS.contains(&k.as_str()));
    }
    BundleEntitlements {
        profile_changes: entitlement_narrowing_notes(&asked, &signed, &profile.name),
        ungranted: ungranted_entitlements(&signed, &profile.entitlements),
        asked,
        signed,
        macos_only_removed,
        policy_changes,
        stripped_shared,
    }
}

#[cfg(test)]
#[path = "entitlements_policy_tests.rs"]
mod tests;
