use super::keys::{atomic_commit_dir_to_cas, hash_bytes_hex, CasCounters, MacosDirectBuildOptions};
use crate::pbxproj_build::{
    require_target_bundle_id, resolve_target_explicit_entitlements, PbxProject, ResolvedPbxTarget,
};
use anyhow::{bail, Result};
use plist::{Dictionary, Value as PlistValue};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_asc::{
    check_unimported_keychain_identity_error_for, compute_signing_identity_digest,
    match_cached_cert_for_explicit_profile, resolve_local_signing_bundle,
    resolve_provisioning_cache_dir, ExplicitProfileStoreLookup, IdentityChannel,
    KeychainDiscoveryReport, KeychainHintTarget, LocalSigningResolveRequest,
};
#[cfg(target_os = "macos")]
use xcloom_asc::{list_keychain_signing_identities, KeychainDiscoveryOptions};
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::der_cms::encode_entitlements_der;
use xcloom_sign::profile::{
    expand_entitlements_app_identifier_prefix, select_best_profile, validate_entitlements_subset,
    ProfileChannel, ProfileSelectionCriteria,
};
use xcloom_sign::{
    sign_app_tree_with_policy, sign_single_item_reusing_code_resources_pure,
    sign_single_item_with_settings, NestedFrameworkResourceBundlePolicy, ProvisioningProfileMeta,
    SignSettings, SigningMaterial,
};

/// Resolved iOS Simulator entitlements payloads embedded into the Mach-O binary via
/// `ld64 -sectcreate __TEXT __entitlements` (XML plist) and `-sectcreate __TEXT __ents_der` (DER).
///
/// Matches Apple Xcode on Apple Silicon:
/// - Simulator frameworks (`CloudKit`, Keychain, App Groups, `SecTaskCopyValueForEntitlement`)
///   read `__TEXT,__entitlements` and `__TEXT,__ents_der` directly from the Mach-O executable.
/// - Ad-hoc `LC_CODE_SIGNATURE` stays free of device-restricted entitlements (see
///   [`filter_entitlements_for_platform`]) so host macOS `amfid` does not SIGKILL on `execve`.
#[derive(Debug, Clone)]
pub(super) struct SimulatorEmbeddedEntitlements {
    pub(super) xml_bytes: Vec<u8>,
    pub(super) der_bytes: Vec<u8>,
    pub(super) xml_sha256: [u8; 32],
    pub(super) der_sha256: [u8; 32],
}

fn map_plist_strings(val: &PlistValue, f: &impl Fn(&str) -> String) -> PlistValue {
    match val {
        PlistValue::String(s) => PlistValue::String(f(s)),
        PlistValue::Array(items) => {
            PlistValue::Array(items.iter().map(|v| map_plist_strings(v, f)).collect())
        }
        PlistValue::Dictionary(dict) => PlistValue::Dictionary(
            dict.iter()
                .map(|(k, v)| (k.clone(), map_plist_strings(v, f)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Apple Xcode's built-in `XCiPhoneSimulatorCodeSignContext` fallback team prefix when no
/// `DEVELOPMENT_TEAM`, CLI `--team-id`, or single local Development signing identity is available
/// on an iOS Simulator target.
///
/// iOS Simulator `securityd` expects a 10-character `<TEAM>.<bundle_id>` prefix in
/// `application-identifier` and `<TEAM>.` in `$(AppIdentifierPrefix)` for Keychain access groups;
/// bare `<bundle_id>` breaks default access-group resolution. `$(TeamIdentifierPrefix)` follows
/// Xcode's `ProcessProductPackaging` rule and expands to `<DEVELOPMENT_TEAM>.` only when
/// `DEVELOPMENT_TEAM` is explicitly configured (empty otherwise).
pub(super) const SIMULATOR_FALLBACK_TEAM_ID: &str = "FAKETEAMID";

/// Select an unambiguous macOS login Keychain Apple Development team ID (X.509 Subject `OU`)
/// from a read-only [`KeychainDiscoveryReport`], mirroring Xcode's `XCiPhoneSimulatorCodeSignContext`
/// when a project omits `DEVELOPMENT_TEAM`.
///
/// Returns `Some(team_id)` only when valid, unexpired, macOS-trusted `Development` identities with
/// a paired private key resolve to exactly one distinct team ID. When zero or multiple teams exist,
/// returns `None` so callers fall back cleanly to [`SIMULATOR_FALLBACK_TEAM_ID`].
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn select_simulator_keychain_team_from_report(
    report: &KeychainDiscoveryReport,
) -> Option<String> {
    let mut teams = std::collections::BTreeSet::new();
    for identities in report.identities_by_team.values() {
        for id in identities {
            let tid = id.team_id.trim();
            if !tid.is_empty()
                && !id.expired
                && id.has_private_key
                && id.trusted_by_macos
                && id.channel == IdentityChannel::Development
            {
                teams.insert(tid.to_string());
            }
        }
    }
    if teams.len() == 1 {
        teams.into_iter().next()
    } else {
        None
    }
}

/// Process-cached read-only lookup of the local developer's single unambiguous `Apple Development`
/// team ID from the macOS login Keychain (public certificate Subject `OU` only — never accesses
/// private keys and never pops a Keychain dialog).
///
/// Always returns `None` in tests (`cfg!(test)` / `is_cargo_test_process`), on non-macOS hosts, or
/// when `XCLOOM_SIMULATOR_KEYCHAIN_TEAM=0` is set.
#[cfg(target_os = "macos")]
pub(super) fn resolve_host_simulator_keychain_team() -> Option<String> {
    if cfg!(test)
        || xcloom_core::config::is_cargo_test_process()
        || std::env::var("XCLOOM_SIMULATOR_KEYCHAIN_TEAM").as_deref() == Ok("0")
    {
        return None;
    }
    static CACHED_SIM_KEYCHAIN_TEAM: std::sync::OnceLock<Option<String>> =
        std::sync::OnceLock::new();
    CACHED_SIM_KEYCHAIN_TEAM
        .get_or_init(|| {
            let opts = KeychainDiscoveryOptions {
                profile_dirs: Some(Vec::new()),
                ..Default::default()
            };
            list_keychain_signing_identities(&opts)
                .ok()
                .and_then(|report| select_simulator_keychain_team_from_report(&report))
        })
        .clone()
}

#[cfg(not(target_os = "macos"))]
pub(super) fn resolve_host_simulator_keychain_team() -> Option<String> {
    None
}

fn is_macos_only_security_entitlement(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("com.apple.security.") else {
        return false;
    };
    matches!(rest, "app-sandbox" | "print")
        || [
            "assets.",
            "automation.",
            "cs.",
            "device.",
            "files.",
            "network.",
            "personal-information.",
            "temporary-exception.",
        ]
        .iter()
        .any(|p| rest.starts_with(p))
}

// Xcode 27.2 also puts these exact keys in the simulator code signature, even
// when explicitly false. Other hardened-process keys can be section-only.
pub(super) fn simulator_explicit_entitlements(
    target: &ResolvedPbxTarget,
) -> std::result::Result<Dictionary, &'static str> {
    let explicit = resolve_target_explicit_entitlements(target)
        .map_err(|_| "cannot read CODE_SIGN_ENTITLEMENTS")?;
    // XcodeGen can supply a dictionary inline before its file is generated.
    if let Some(path) = &target.code_sign_entitlements
        && explicit.is_none()
    {
        // An unexpanded setting can point to a file Xcode resolves successfully.
        if crate::pbxproj_build::setting_values::has_unresolved(&path.to_string_lossy()) {
            return Err("unresolved build setting in CODE_SIGN_ENTITLEMENTS");
        }
        return Err("missing CODE_SIGN_ENTITLEMENTS file");
    }
    let explicit = explicit.unwrap_or_default();
    if let Some(key) = [
        "com.apple.security.hardened-process",
        "com.apple.security.hardened-process.checked-allocations",
    ]
    .into_iter()
    .find(|key| explicit.contains_key(key))
    {
        return Err(key);
    }
    Ok(explicit)
}

/// Whether the Direct engine embeds `__TEXT,__entitlements` + `__TEXT,__ents_der` when linking
/// `target` in a build targeting `platform`.
///
/// Shared by preflight (`eligibility.rs`) and watch builds (`watch.rs`), matching the simulator
/// entitlement scope across `app_bundle.rs`, `non_app/appex.rs`, and `watch.rs` so any target
/// that would bail in [`resolve_simulator_embedded_entitlements`] falls back in preflight first.
pub(super) fn target_embeds_simulator_entitlements(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> bool {
    use crate::product_spec::ProductKind::{
        self, AppClip, Application, MessagesApp, UiTestBundle, WatchApp2,
    };
    let Some(kind) = ProductKind::from_identifier(&target.product_type) else {
        return false;
    };
    let eff_plat = super::eligibility::effective_target_platform(target, platform);
    let is_appex = crate::pbxproj_build::is_embeddable_appex_product_type(&target.product_type);
    match eff_plat {
        ApplePlatform::IosSimulator => {
            matches!(
                kind,
                Application | AppClip | MessagesApp | UiTestBundle | WatchApp2
            ) || is_appex
        }
        ApplePlatform::WatchOs => {
            platform == ApplePlatform::IosSimulator
                && (matches!(kind, Application | WatchApp2) || is_appex)
        }
        _ => false,
    }
}

/// Resolve expanded XML + DER Mach-O entitlements for an `ApplePlatform::IosSimulator` executable
/// target. Real `xcodebuild` embeds `__TEXT,__entitlements` + `__TEXT,__ents_der` containing at
/// least `application-identifier` on every linked simulator app/watch-app/appex even when
/// `CODE_SIGN_ENTITLEMENTS` is unset, while stripping macOS-only App Sandbox / Hardened Runtime
/// `com.apple.security.*` keys from shared multiplatform `.entitlements` files.
pub(super) fn resolve_simulator_embedded_entitlements(
    target: &ResolvedPbxTarget,
    effective_team: &str,
    bundle_id: &str,
    platform: ApplePlatform,
) -> Result<Option<SimulatorEmbeddedEntitlements>> {
    if platform != ApplePlatform::IosSimulator {
        return Ok(None);
    }
    // A build phase can change the file after eligibility was checked.
    let explicit = simulator_explicit_entitlements(target).map_err(|issue| {
        anyhow::anyhow!(
            "[simulator-signature-entitlement] target '{}': {issue}, use --engine xcodebuild",
            target.name
        )
    })?;
    if explicit.is_empty() && bundle_id.trim().is_empty() {
        return Ok(None);
    }
    let explicit_dev_team = target
        .build_settings
        .get("DEVELOPMENT_TEAM")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let eff_team = if !effective_team.trim().is_empty() {
        effective_team.trim()
    } else {
        explicit_dev_team.unwrap_or(SIMULATOR_FALLBACK_TEAM_ID)
    };
    let mut expanded = expand_explicit_entitlements_dict(&explicit, None, eff_team, bundle_id);
    // Empirical Xcode 27.2 (`XCiPhoneSimulatorCodeSignContext` + `ProcessProductPackaging`):
    // `$(TeamIdentifierPrefix)` expands to `<DEVELOPMENT_TEAM>.` only when `DEVELOPMENT_TEAM` is
    // explicitly configured on the target; when unset (even if `application-identifier` /
    // `$(AppIdentifierPrefix)` fell back to a login Keychain dev team or `FAKETEAMID`), it
    // expands to the empty string.
    let team_prefix = explicit_dev_team
        .map(|t| format!("{t}."))
        .unwrap_or_default();
    let mut with_team = Dictionary::new();
    for (k, v) in &expanded {
        if is_macos_only_security_entitlement(k) {
            continue;
        }
        with_team.insert(
            k.clone(),
            map_plist_strings(v, &|s| {
                s.replace("$(TeamIdentifierPrefix)", &team_prefix)
                    .replace("${TeamIdentifierPrefix}", &team_prefix)
            }),
        );
    }
    expanded = with_team;
    if !bundle_id.is_empty() && !expanded.contains_key("application-identifier") {
        expanded.insert(
            "application-identifier".to_string(),
            PlistValue::String(format!("{eff_team}.{bundle_id}")),
        );
    }
    let mut xml_bytes = Vec::new();
    plist::to_writer_xml(&mut xml_bytes, &PlistValue::Dictionary(expanded.clone()))?;
    let der_bytes = encode_entitlements_der(&expanded);
    let xml_sha256: [u8; 32] = Sha256::digest(&xml_bytes).into();
    let der_sha256: [u8; 32] = Sha256::digest(&der_bytes).into();
    Ok(Some(SimulatorEmbeddedEntitlements {
        xml_bytes,
        der_bytes,
        xml_sha256,
        der_sha256,
    }))
}

pub(super) fn signing_identity_digest(
    material: &SigningMaterial,
    team_id: &str,
    bundle_profile_uuids: &BTreeMap<String, String>,
) -> String {
    match material {
        SigningMaterial::Certificate { certs_der, .. } if !certs_der.is_empty() => {
            let leaf_sha256 = hex::encode(Sha256::digest(&certs_der[0]));
            compute_signing_identity_digest(team_id, &leaf_sha256, bundle_profile_uuids)
        }
        // Salt bumped (`adhoc-not-set-team-sim-der-v5`) after moving nested framework resource
        // bundle signing to explicit `NestedFrameworkResourceBundlePolicy` and aligning promoted
        // internal module resource layout with Xcode 27.2.
        _ => compute_signing_identity_digest(
            team_id,
            "adhoc-not-set-team-sim-der-v5",
            bundle_profile_uuids,
        ),
    }
}

pub(super) fn filter_entitlements_for_platform(
    ent: Option<Dictionary>,
    platform: ApplePlatform,
) -> Option<Dictionary> {
    if platform == ApplePlatform::IosSimulator {
        // On Apple Silicon macOS, iOS Simulator processes run natively under host AMFI.
        // Embedding device-restricted entitlements (`aps-environment`, `com.apple.developer.*`,
        // `com.apple.security.*`) in an ad-hoc `LC_CODE_SIGNATURE` blob causes macOS `amfid` to
        // SIGKILL the process on `execve` without a provisioning profile. Return an explicit empty
        // `<dict/>` so ad-hoc Simulator signing emits both `CSSLOT_ENTITLEMENTS` (`0xfade7171`)
        // and `CSSLOT_DER_ENTITLEMENTS` (`0xfade7172`) with zero restricted keys, matching Apple
        // Xcode's `codesign --entitlements <empty.xcent> --generate-entitlement-der`.
        let _ = ent;
        Some(Dictionary::new())
    } else {
        ent
    }
}

pub(super) fn collect_candidate_profiles(
    explicit_paths: &[PathBuf],
    search_dirs: &[PathBuf],
) -> Result<Vec<ProvisioningProfileMeta>> {
    let mut out = Vec::new();
    for p in explicit_paths {
        out.push(ProvisioningProfileMeta::from_file(p)?);
    }
    for dir in search_dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            let is_prof = path.extension().and_then(|s| s.to_str()).is_some_and(|e| {
                e.eq_ignore_ascii_case("mobileprovision")
                    || e.eq_ignore_ascii_case("provisionprofile")
            });
            if is_prof
                && path.is_file()
                && let Ok(meta) = ProvisioningProfileMeta::from_file(&path)
            {
                out.push(meta);
            }
        }
    }
    Ok(out)
}

fn expand_explicit_entitlements_dict(
    explicit: &Dictionary,
    profile: Option<&ProvisioningProfileMeta>,
    eff_team: &str,
    bundle_id: &str,
) -> Dictionary {
    let prefix = if !eff_team.is_empty() && profile.is_none() {
        Some(format!("{eff_team}."))
    } else {
        None
    };
    let with_bid: Dictionary = explicit
        .iter()
        .map(|(k, v)| {
            let mapped = map_plist_strings(v, &|s| {
                let mut out = s
                    .replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bundle_id)
                    .replace("${PRODUCT_BUNDLE_IDENTIFIER}", bundle_id)
                    .replace("$(CFBundleIdentifier)", bundle_id)
                    .replace("${CFBundleIdentifier}", bundle_id);
                if let Some(ref p) = prefix {
                    out = out
                        .replace("$(AppIdentifierPrefix)", p)
                        .replace("${AppIdentifierPrefix}", p);
                }
                out
            });
            (k.clone(), mapped)
        })
        .collect();
    if let Some(pm) = profile {
        expand_entitlements_app_identifier_prefix(&with_bid, pm)
    } else {
        with_bid
    }
}

pub(super) fn resolve_bundle_entitlements_for_platform(
    explicit: Option<Dictionary>,
    profile: Option<&ProvisioningProfileMeta>,
    team_id: &str,
    bundle_id: &str,
    platform: ApplePlatform,
) -> Option<Dictionary> {
    if platform == ApplePlatform::IosSimulator {
        return filter_entitlements_for_platform(explicit, platform);
    }
    let eff_team = if !team_id.is_empty() {
        team_id
    } else if let Some(pm) = profile {
        pm.team_id.as_str()
    } else {
        ""
    };
    let mut merged: Option<Dictionary> = match (explicit, profile) {
        (Some(exp), Some(pm)) if !exp.is_empty() => {
            let expanded = expand_explicit_entitlements_dict(&exp, Some(pm), eff_team, bundle_id);
            Some(
                xcloom_sign::signed_entitlements_for(&xcloom_sign::BundleEntitlementsInput {
                    compiled: &expanded,
                    profile: Some(pm),
                    policy: xcloom_sign::EntitlementsPolicy::Auto,
                    bundle_id_suffix: "",
                    team_id: eff_team,
                    bundle_id,
                    root_rename: None,
                    is_macos: platform == ApplePlatform::MacOs,
                })
                .signed,
            )
        }
        (Some(exp), None) => Some(expand_explicit_entitlements_dict(
            &exp, None, eff_team, bundle_id,
        )),
        (_, Some(pm)) => Some(
            xcloom_sign::signed_entitlements_for(&xcloom_sign::BundleEntitlementsInput {
                compiled: &Dictionary::new(),
                profile: Some(pm),
                policy: xcloom_sign::EntitlementsPolicy::Auto,
                bundle_id_suffix: "",
                team_id: eff_team,
                bundle_id,
                root_rename: None,
                is_macos: platform == ApplePlatform::MacOs,
            })
            .signed,
        ),
        (None, None) => None,
    };
    if let Some(ref mut d) = merged {
        let app_prefix = profile
            .map(|pm| pm.effective_app_id_prefix(eff_team))
            .unwrap_or_else(|| eff_team.to_string());
        let app_id_key = if platform == ApplePlatform::MacOs
            || profile.is_some_and(|pm| {
                pm.entitlements
                    .contains_key("com.apple.application-identifier")
                    && !pm.entitlements.contains_key("application-identifier")
            }) {
            "com.apple.application-identifier"
        } else {
            "application-identifier"
        };
        if !app_prefix.is_empty()
            && !bundle_id.is_empty()
            && !d.contains_key("application-identifier")
            && !d.contains_key("com.apple.application-identifier")
        {
            d.insert(
                app_id_key.to_string(),
                PlistValue::String(format!("{app_prefix}.{bundle_id}")),
            );
        }
        if !eff_team.is_empty() && !d.contains_key("com.apple.developer.team-identifier") {
            d.insert(
                "com.apple.developer.team-identifier".to_string(),
                PlistValue::String(eff_team.to_string()),
            );
        }
    }
    merged
}

/// Resolve the effective Apple Team ID from explicit CLI/options, signing certificate OU,
/// explicit provisioning profile, or target `DEVELOPMENT_TEAM`.
pub(super) fn resolve_effective_team(
    explicit_team: &str,
    material: &SigningMaterial,
    explicit_profile: Option<&ProvisioningProfileMeta>,
    target_dev_team: Option<&str>,
) -> String {
    let trimmed_exp = explicit_team.trim();
    if !trimmed_exp.is_empty() {
        trimmed_exp.to_string()
    } else if let Some(cert_team) = material.certificate_team_id().filter(|s| !s.is_empty()) {
        cert_team
    } else if let Some(pm) = explicit_profile.filter(|p| !p.team_id.is_empty()) {
        pm.team_id.clone()
    } else {
        target_dev_team
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_default()
            .to_string()
    }
}

/// Enforce `requested_team == cert.team_id == profile.team_id` whenever each component is present.
pub(super) fn verify_signing_team_consistency(
    explicit_team: &str,
    material: &SigningMaterial,
    profile: Option<&ProvisioningProfileMeta>,
    context: &str,
) -> Result<String> {
    let req_t = explicit_team.trim();
    let cert_t = material.certificate_team_id().filter(|s| !s.is_empty());
    let prof_t = profile.map(|p| p.team_id.trim()).filter(|s| !s.is_empty());

    if !req_t.is_empty() {
        if let Some(ref ct) = cert_t
            && ct != req_t
        {
            bail!(
                    "XCLOOM-SIGN-TEAM-MISMATCH: {context}: requested team '{req_t}' mismatches signing certificate OU '{ct}'"
                );
        }
        if let Some(pt) = prof_t
            && pt != req_t
        {
            bail!(
                    "XCLOOM-SIGN-TEAM-MISMATCH: {context}: requested team '{req_t}' mismatches provisioning profile '{}' team '{pt}'",
                    profile.map(|p| p.name.as_str()).unwrap_or("")
                );
        }
    }
    if let (Some(ct), Some(pt)) = (&cert_t, prof_t)
        && ct != pt
    {
        bail!(
                "XCLOOM-SIGN-TEAM-MISMATCH: {context}: signing certificate OU '{ct}' mismatches provisioning profile '{}' team '{pt}'",
                profile.map(|p| p.name.as_str()).unwrap_or("")
            );
    }

    Ok(if !req_t.is_empty() {
        req_t.to_string()
    } else if let Some(ct) = cert_t {
        ct
    } else if let Some(pt) = prof_t {
        pt.to_string()
    } else {
        String::new()
    })
}

pub(super) struct DirectResolvedSigningPlan {
    pub(super) signing_material: SigningMaterial,
    pub(super) effective_team: String,
    pub(super) explicit_main_profile: Option<ProvisioningProfileMeta>,
    pub(super) candidate_profiles: Vec<ProvisioningProfileMeta>,
    pub(super) warnings: Vec<String>,
}

fn effective_provisioning_cache_dir(opts: &MacosDirectBuildOptions) -> Option<PathBuf> {
    resolve_provisioning_cache_dir(opts.provisioning_cache_dir.as_deref())
}

/// Resolve signing material, team ID, and candidate provisioning profiles for `build_macos_direct`,
/// automatically querying `xcloom_asc::provision::resolve_local_signing_bundle` when `--p12`/`--cert`
/// are omitted on physical `ios`/`watchos` builds or archives.
pub(super) fn resolve_direct_signing_plan(
    opts: &MacosDirectBuildOptions,
    app_target: &ResolvedPbxTarget,
    build_order: &[&ResolvedPbxTarget],
    watchos_companion_apps: &[&ResolvedPbxTarget],
    proj: &PbxProject,
) -> Result<DirectResolvedSigningPlan> {
    let explicit_main_profile: Option<ProvisioningProfileMeta> = match &opts.profile_path {
        Some(pp) => Some(ProvisioningProfileMeta::from_file(pp)?),
        None => None,
    };
    let fallback_target_team = app_target
        .build_settings
        .get("DEVELOPMENT_TEAM")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            build_order.iter().find_map(|t| {
                t.build_settings
                    .get("DEVELOPMENT_TEAM")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
        });
    let mut inferred_team = resolve_effective_team(
        &opts.team_id,
        &opts.signing_material,
        explicit_main_profile.as_ref(),
        fallback_target_team,
    );
    if opts.platform == ApplePlatform::IosSimulator
        && inferred_team.is_empty()
        && opts.allow_run_scripts
        && let Some(kc_team) = resolve_host_simulator_keychain_team()
    {
        inferred_team = kc_team;
    }
    let _ = verify_signing_team_consistency(
        &opts.team_id,
        &opts.signing_material,
        explicit_main_profile.as_ref(),
        &format!("target '{}'", app_target.name),
    )?;

    let mut all_profile_paths = opts.extension_profile_paths.clone();
    if let Some(ref pp) = opts.profile_path
        && !all_profile_paths.contains(pp)
    {
        all_profile_paths.push(pp.clone());
    }

    let needs_device_profiles =
        opts.code_sign && matches!(opts.platform, ApplePlatform::Ios | ApplePlatform::WatchOs);
    if opts.adhoc_inspect {
        return Ok(DirectResolvedSigningPlan {
            signing_material: opts.signing_material.clone(),
            effective_team: inferred_team,
            explicit_main_profile: None,
            candidate_profiles: Vec::new(),
            warnings: Vec::new(),
        });
    }
    if !needs_device_profiles {
        let candidate_profiles =
            if matches!(opts.platform, ApplePlatform::Ios | ApplePlatform::WatchOs) {
                collect_candidate_profiles(&all_profile_paths, &opts.profile_search_dirs)?
            } else {
                Vec::new()
            };
        return Ok(DirectResolvedSigningPlan {
            signing_material: opts.signing_material.clone(),
            effective_team: inferred_team,
            explicit_main_profile,
            candidate_profiles,
            warnings: Vec::new(),
        });
    }

    let mut required_bundle_ids = vec![require_target_bundle_id(app_target, None)?];
    for t in build_order {
        if t.id != app_target.id && t.is_app_extension() {
            let bid = require_target_bundle_id(t, None)?;
            if !required_bundle_ids.contains(&bid) {
                required_bundle_ids.push(bid);
            }
        }
    }
    for wapp in watchos_companion_apps {
        let wbid = require_target_bundle_id(wapp, None)?;
        if !required_bundle_ids.contains(&wbid) {
            required_bundle_ids.push(wbid);
        }
        if let Ok(w_order) = proj.topological_build_order(&wapp.id) {
            for wt in w_order {
                if wt.id != wapp.id && wt.is_app_extension() {
                    let ebid = require_target_bundle_id(wt, None)?;
                    if !required_bundle_ids.contains(&ebid) {
                        required_bundle_ids.push(ebid);
                    }
                }
            }
        }
    }

    if !matches!(opts.signing_material, SigningMaterial::AdHoc) {
        let mut search_dirs = opts.profile_search_dirs.clone();
        if let Some(cr) = effective_provisioning_cache_dir(opts)
            && !inferred_team.is_empty()
        {
            let team_sub = cr.join(&inferred_team);
            if team_sub.is_dir() && !search_dirs.contains(&team_sub) {
                search_dirs.push(team_sub);
            }
        }
        let candidate_profiles = collect_candidate_profiles(&all_profile_paths, &search_dirs)?;
        return Ok(DirectResolvedSigningPlan {
            signing_material: opts.signing_material.clone(),
            effective_team: inferred_team,
            explicit_main_profile,
            candidate_profiles,
            warnings: Vec::new(),
        });
    }

    // `--p12` / `--cert` were omitted on a physical `ios`/`watchos` build or archive:
    // resolve credentials + profiles from `<cache_root>/<team_id>/manifest.json`!
    let cache_root = effective_provisioning_cache_dir(opts);
    let channels: &[ProfileChannel] = if opts.generate_dsyms {
        &[
            ProfileChannel::AppStore,
            ProfileChannel::AdHoc,
            ProfileChannel::Development,
        ]
    } else {
        &[ProfileChannel::Development, ProfileChannel::AdHoc]
    };

    let mut explicit_mismatch_err: Option<anyhow::Error> = None;
    let mut store_err: Option<anyhow::Error> = None;
    if let Some(ref cr) = cache_root
        && cr.is_dir()
    {
        if let Some(ref explicit_prof) = explicit_main_profile {
            match match_cached_cert_for_explicit_profile(
                cr,
                (!inferred_team.is_empty()).then_some(inferred_team.as_str()),
                explicit_prof,
            ) {
                Ok(ExplicitProfileStoreLookup::Matched { team_id, material }) => {
                    let verified_team = verify_signing_team_consistency(
                        &inferred_team,
                        &material,
                        Some(explicit_prof),
                        &format!("target '{}'", app_target.name),
                    )?;
                    if !verified_team.is_empty() && verified_team != team_id {
                        bail!(
                            "XCLOOM-SIGN-TEAM-MISMATCH: target '{}' resolved team '{}' mismatches requested team '{}'",
                            app_target.name,
                            team_id,
                            verified_team
                        );
                    }
                    let mut search_dirs = opts.profile_search_dirs.clone();
                    let team_sub = cr.join(&team_id);
                    if team_sub.is_dir() && !search_dirs.contains(&team_sub) {
                        search_dirs.push(team_sub);
                    }
                    let candidate_profiles =
                        collect_candidate_profiles(&all_profile_paths, &search_dirs)?;
                    return Ok(DirectResolvedSigningPlan {
                        signing_material: material,
                        effective_team: team_id,
                        explicit_main_profile,
                        candidate_profiles,
                        warnings: Vec::new(),
                    });
                }
                Ok(ExplicitProfileStoreLookup::Mismatched { detail }) => {
                    explicit_mismatch_err = Some(anyhow::anyhow!(detail));
                }
                Ok(
                    ExplicitProfileStoreLookup::Missing | ExplicitProfileStoreLookup::ReadOnlyDefer,
                ) => {}
                Err(e) => {
                    if e.downcast_ref::<xcloom_asc::AmbiguousTeamError>().is_some()
                        || xcloom_asc::is_signing_manifest_corrupt(&e)
                    {
                        return Err(e);
                    }
                    store_err = Some(e);
                }
            }
        }
        for &ch in channels {
            let req = LocalSigningResolveRequest {
                cache_root: cr.clone(),
                team_id: (!inferred_team.is_empty()).then(|| inferred_team.clone()),
                channel: ch,
                bundle_ids: required_bundle_ids.clone(),
                required_device_udid: None,
                entitlements_by_bundle_id: BTreeMap::new(),
                require_refresh_margin: false,
                certificate_type: None,
                now_unix: None,
            };
            match resolve_local_signing_bundle(&req) {
                Ok(resolved) => {
                    let mat = resolved.load_signing_material(None)?;
                    let verified_team = verify_signing_team_consistency(
                        &inferred_team,
                        &mat,
                        explicit_main_profile.as_ref(),
                        &format!("target '{}'", app_target.name),
                    )?;
                    if !verified_team.is_empty() && verified_team != resolved.team_id {
                        bail!(
                                "XCLOOM-SIGN-TEAM-MISMATCH: target '{}' resolved team '{}' mismatches requested team '{}'",
                                app_target.name,
                                resolved.team_id,
                                verified_team
                            );
                    }
                    let mut cands =
                        collect_candidate_profiles(&all_profile_paths, &opts.profile_search_dirs)?;
                    for m in resolved.profiles_by_bundle_id.values() {
                        let _ = verify_signing_team_consistency(
                            &resolved.team_id,
                            &mat,
                            Some(&m.meta),
                            &format!("bundle '{}'", m.bundle_id),
                        )?;
                        cands.push(m.meta.clone());
                    }
                    return Ok(DirectResolvedSigningPlan {
                        signing_material: mat,
                        effective_team: resolved.team_id,
                        explicit_main_profile,
                        candidate_profiles: cands,
                        warnings: resolved.warnings,
                    });
                }
                Err(e) => {
                    if e.downcast_ref::<xcloom_asc::AmbiguousTeamError>().is_some()
                        || xcloom_asc::is_signing_manifest_corrupt(&e)
                    {
                        return Err(e);
                    }
                    store_err = Some(e);
                }
            }
        }
    }

    let hint_channel = if opts.generate_dsyms {
        Some(IdentityChannel::Distribution)
    } else {
        Some(IdentityChannel::Development)
    };
    let hint_target = direct_keychain_hint_target(opts.platform, opts.generate_dsyms);
    if let Some(kc_err) = check_unimported_keychain_identity_error_for(
        (!inferred_team.is_empty()).then_some(inferred_team.as_str()),
        hint_channel,
        cache_root.as_deref(),
        None,
        &hint_target,
    ) {
        return Err(kc_err.into());
    }

    let detail = explicit_mismatch_err
        .or(store_err)
        .map(|e| format!(" ({e})"))
        .unwrap_or_default();
    let team_hint = if inferred_team.is_empty() {
        "<TEAM_ID>"
    } else {
        inferred_team.as_str()
    };
    bail!(
        "XCLOOM-DIRECT-SIGNING: physical {} build for target '{}' lacks cached signing credentials{}{}; run `xcloom sign import-keychain --team-id {team_hint}`, `xcloom provision`, or pass `--p12 <file>` / `--cert <file> --key <file>` (or `--adhoc-inspect` for inspection only)",
        opts.platform.as_str(),
        app_target.name,
        if inferred_team.is_empty() {
            String::new()
        } else {
            format!(" for team '{inferred_team}'")
        },
        detail
    )
}

/// Deterministic SHA-256 hex digest of an entitlements map (optionally stripping `base_dir` from keys).
pub(super) fn hash_entitlements_map(
    ent_map: &BTreeMap<PathBuf, Dictionary>,
    base_dir: Option<&Path>,
) -> String {
    let mut ent_buf = Vec::new();
    for (ep, ed) in ent_map {
        let rel = base_dir
            .and_then(|b| ep.strip_prefix(b).ok())
            .unwrap_or(ep.as_path());
        ent_buf.extend_from_slice(rel.to_string_lossy().as_bytes());
        ent_buf.push(0);
        let _ = plist::to_writer_xml(&mut ent_buf, &PlistValue::Dictionary(ed.clone()));
    }
    hash_bytes_hex(&ent_buf)
}

/// Deterministic SHA-256 hex digest of a single optional entitlements dictionary.
pub(super) fn hash_optional_entitlements(ent: Option<&Dictionary>) -> String {
    let mut ent_buf = Vec::new();
    if let Some(ed) = ent {
        let _ = plist::to_writer_xml(&mut ent_buf, &PlistValue::Dictionary(ed.clone()));
    }
    hash_bytes_hex(&ent_buf)
}

/// Inputs for staging `embedded.mobileprovision` and resolving platform entitlements for any
/// Apple bundle (`.app`, `.appex`, watchOS companion `.app`, or watchOS extension).
pub(super) struct BundleProfileStageSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) bundle_dir: &'a Path,
    pub(super) bundle_id: &'a str,
    pub(super) platform: ApplePlatform,
    pub(super) signing_material: &'a SigningMaterial,
    pub(super) explicit_profile: Option<&'a ProvisioningProfileMeta>,
    pub(super) candidate_profiles: &'a [ProvisioningProfileMeta],
    pub(super) initial_team_id: &'a str,
    pub(super) prev_embedded_profile_digest: Option<&'a str>,
    pub(super) remove_stale_when_unmatched: bool,
}

/// Result of [`stage_bundle_profile_and_entitlements`].
pub(super) struct StagedBundleSigning {
    pub(super) effective_team: String,
    pub(super) profile_digest: String,
    pub(super) profile_uuid: String,
    pub(super) profile_matched: bool,
    pub(super) profile_changed: bool,
    pub(super) entitlements: Option<Dictionary>,
}

/// Shared profile-selection, `embedded.mobileprovision` staging, and platform-filtered
/// entitlements resolution helper used across app, watch-ext, watch-app, and appex bundles.
pub(super) fn stage_bundle_profile_and_entitlements(
    spec: &BundleProfileStageSpec<'_>,
) -> Result<StagedBundleSigning> {
    let cert_sha256: Option<String> = match spec.signing_material {
        SigningMaterial::Certificate { certs_der, .. } if !certs_der.is_empty() => {
            Some(hex::encode(Sha256::digest(&certs_der[0])))
        }
        _ => None,
    };
    let team_filter =
        (!spec.initial_team_id.trim().is_empty()).then_some(spec.initial_team_id.trim());

    let matched_profile: Option<&ProvisioningProfileMeta> =
        if matches!(spec.platform, ApplePlatform::Ios | ApplePlatform::WatchOs) {
            if let Some(exp) = spec.explicit_profile {
                Some(exp)
            } else {
                select_best_profile(
                    spec.candidate_profiles,
                    &ProfileSelectionCriteria {
                        bundle_id: spec.bundle_id,
                        team_id: team_filter,
                        cert_sha256: cert_sha256.as_deref(),
                        ..Default::default()
                    },
                )
                .or_else(|| {
                    // Explicit `--profile` / `--extension-profile` fixtures without DeveloperCertificates
                    select_best_profile(
                        spec.candidate_profiles,
                        &ProfileSelectionCriteria {
                            bundle_id: spec.bundle_id,
                            team_id: team_filter,
                            ..Default::default()
                        },
                    )
                    .filter(|pm| pm.cert_sha256s.is_empty())
                })
            }
        } else {
            None
        };

    let effective_team = verify_signing_team_consistency(
        spec.initial_team_id,
        spec.signing_material,
        matched_profile,
        &format!("bundle '{}'", spec.bundle_id),
    )?;

    let explicit_ent = resolve_target_explicit_entitlements(spec.target)?;
    if let (Some(pm), Some(exp)) = (matched_profile, &explicit_ent)
        && matches!(spec.platform, ApplePlatform::Ios | ApplePlatform::WatchOs)
    {
        let expanded =
            expand_explicit_entitlements_dict(exp, Some(pm), &effective_team, spec.bundle_id);
        validate_entitlements_subset(
            &expanded,
            pm,
            spec.bundle_id,
            (!effective_team.is_empty()).then_some(effective_team.as_str()),
        )?;
    }

    let profile_dst = spec.bundle_dir.join("embedded.mobileprovision");
    let mut profile_changed = false;
    let (profile_digest, profile_uuid) = if let Some(pm) = matched_profile {
        let dig = hash_bytes_hex(&pm.raw_bytes);
        let uid = if !pm.uuid.is_empty() {
            pm.uuid.clone()
        } else {
            dig.clone()
        };
        let up_to_date =
            spec.prev_embedded_profile_digest == Some(dig.as_str()) && profile_dst.is_file();
        if !up_to_date {
            fs::write(&profile_dst, &pm.raw_bytes)?;
            profile_changed = true;
        }
        (dig, uid)
    } else {
        if spec.remove_stale_when_unmatched && profile_dst.is_file() {
            let _ = fs::remove_file(&profile_dst);
            profile_changed = true;
        }
        (String::new(), String::new())
    };

    let mut entitlements = resolve_bundle_entitlements_for_platform(
        explicit_ent,
        matched_profile,
        &effective_team,
        spec.bundle_id,
        spec.platform,
    );
    if spec.platform == ApplePlatform::MacOs && injects_base_entitlements(spec.target) {
        entitlements.get_or_insert_with(Dictionary::new).insert(
            "com.apple.security.get-task-allow".into(),
            PlistValue::Boolean(true),
        );
    }
    if spec.platform == ApplePlatform::MacOs {
        // App Sandbox, resource access and hardened-runtime exception settings
        // (`entitlement_settings`), as Xcode adds them to the signed entitlements.
        let from_settings =
            super::entitlement_settings::entitlements_from_settings(&spec.target.build_settings)
                .map_err(|(k, v)| anyhow::anyhow!("{k} = {v} is not readonly or readwrite"))?;
        if !from_settings.is_empty() {
            let dst = entitlements.get_or_insert_with(Dictionary::new);
            for (k, v) in from_settings {
                dst.insert(k, v);
            }
        }
    }

    Ok(StagedBundleSigning {
        effective_team,
        profile_digest,
        profile_uuid,
        profile_matched: matched_profile.is_some(),
        profile_changed,
        entitlements,
    })
}

/// Whether Xcode adds its base entitlements (`com.apple.security.get-task-allow` on macOS):
/// `CODE_SIGN_INJECT_BASE_ENTITLEMENTS` (default YES) unless the build is an archive
/// (`DEPLOYMENT_POSTPROCESSING = YES`).
pub(super) fn injects_base_entitlements(target: &ResolvedPbxTarget) -> bool {
    let is = |k: &str, v: &str| {
        target
            .build_settings
            .get(k)
            .is_some_and(|x| x.trim().eq_ignore_ascii_case(v))
    };
    !is("CODE_SIGN_INJECT_BASE_ENTITLEMENTS", "NO") && !is("DEPLOYMENT_POSTPROCESSING", "YES")
}

/// Signing strategy for [`sign_bundle`].
pub(super) enum BundleSignMode<'a> {
    /// Content-addressed tree signing used by `.appex` and watchOS companion `.app` bundles.
    CasTree {
        cas_root: &'a Path,
        cas_subdir: &'a str,
        bundle_digest: &'a str,
        bundle_leaf: &'a str,
        expected_exec_rel: Option<&'a str>,
        prev_signed_digest: Option<&'a str>,
        entitlements_map: &'a BTreeMap<PathBuf, Dictionary>,
        counters: &'a CasCounters,
        force_in_place: bool,
    },
    /// Incremental host `.app` bundle signing (supporting `CodeResources` reuse, single-app
    /// re-sign, parallel nested + pre-signed appex, cross-worktree `signed-app` CAS, and full-tree
    /// fallback).
    HostAppIncremental {
        already_signed: bool,
        nested_changed: bool,
        resources_changed: bool,
        info_changed: bool,
        binary_changed: bool,
        scripts_mutated_non_exec: bool,
        prev_signed_digest: &'a str,
        all_appex_presigned: bool,
        staged_dynamic_xcf: bool,
        presigned_appex_touched: bool,
        unsigned_nested_items: Vec<PathBuf>,
        /// Copy Files items without `CodeSignOnCopy` and where they are in the bundle: a
        /// full-tree signature must leave them as copied, as Xcode does.
        unsigned_copies: Vec<(&'a crate::pbxproj_build::PbxCopyFile, PathBuf)>,
        app_entitlements: Option<Dictionary>,
        entitlements_map: &'a BTreeMap<PathBuf, Dictionary>,
        cas_root: Option<&'a Path>,
        bundle_digest: &'a str,
        bundle_leaf: &'a str,
        counters: Option<&'a CasCounters>,
    },
}

/// Outcome returned by [`sign_bundle`].
pub(super) struct SignBundleOutcome {
    pub(super) signed: bool,
    pub(super) path_label: &'static str,
}

/// Verify that a signed bundle directory (on disk or in `signed-app` / `signed-appex` CAS)
/// contains:
/// 1. a sealed `_CodeSignature/CodeResources` (or `Contents/_CodeSignature/CodeResources`),
/// 2. its own expected executable binary (via `expected_exec_rel` or `Info.plist`
///    `CFBundleExecutable`, failing closed when `Info.plist` or `CFBundleExecutable` is absent),
/// 3. recursively, valid signed artifacts + executables for all embedded bundles under `PlugIns/`,
///    `Extensions/`, `Watch/`, `AppClips/`, `XPCServices/`, `Contents/PlugIns/`,
///    `Contents/Extensions/`, `Contents/XPCServices/`, and Mach-O executables inside embedded
///    `Frameworks/*.framework` / `Contents/Frameworks/*.framework`.
fn bundle_signed_artifacts_present(bundle_dir: &Path, expected_exec_rel: Option<&str>) -> bool {
    bundle_signed_artifacts_present_depth(bundle_dir, expected_exec_rel, 0)
}

fn read_plist_bundle_executable(plist_path: &Path) -> Option<String> {
    let (dict, _) = xcloom_core::plist_ext::read_plist_preserving_format(plist_path).ok()?;
    dict.get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn bundle_framework_exec_present(fw_dir: &Path) -> bool {
    for (plist_rel, exec_prefix) in [
        ("Resources/Info.plist", ""),
        ("Versions/Current/Resources/Info.plist", "Versions/Current"),
        ("Info.plist", ""),
    ] {
        let p = fw_dir.join(plist_rel);
        if p.is_file() {
            let Some(exec_name) = read_plist_bundle_executable(&p) else {
                return false;
            };
            return if exec_prefix.is_empty() {
                fw_dir.join(&exec_name).is_file()
            } else {
                fw_dir.join(exec_prefix).join(&exec_name).is_file()
                    || fw_dir.join(&exec_name).is_file()
            };
        }
    }
    let Some(stem) = fw_dir
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|n| n.strip_suffix(".framework"))
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    fw_dir.join(stem).is_file() || fw_dir.join("Versions/Current").join(stem).is_file()
}

fn bundle_signed_artifacts_present_depth(
    bundle_dir: &Path,
    expected_exec_rel: Option<&str>,
    depth: usize,
) -> bool {
    if depth > 4 || !bundle_dir.is_dir() {
        return false;
    }
    let has_sig = bundle_dir.join("_CodeSignature/CodeResources").is_file()
        || bundle_dir
            .join("Contents/_CodeSignature/CodeResources")
            .is_file();
    if !has_sig {
        return false;
    }
    let own_exec_ok = if let Some(rel) = expected_exec_rel.filter(|r| !r.is_empty()) {
        super::link::linked_output_is_executable(&bundle_dir.join(rel))
    } else {
        let mut found = false;
        for (plist_rel, exec_prefix) in [
            ("Contents/Info.plist", "Contents/MacOS"),
            ("Info.plist", ""),
        ] {
            let p = bundle_dir.join(plist_rel);
            if p.is_file() {
                let Some(exec_name) = read_plist_bundle_executable(&p) else {
                    return false;
                };
                let exec_p = if exec_prefix.is_empty() {
                    bundle_dir.join(exec_name)
                } else {
                    bundle_dir.join(exec_prefix).join(exec_name)
                };
                if !super::link::linked_output_is_executable(&exec_p) {
                    return false;
                }
                found = true;
                break;
            }
        }
        found
    };
    if !own_exec_ok {
        return false;
    }

    for nested_root in [
        "PlugIns",
        "Extensions",
        "Watch",
        "AppClips",
        "XPCServices",
        "Contents/PlugIns",
        "Contents/Extensions",
        "Contents/XPCServices",
    ] {
        let dir = bundle_dir.join(nested_root);
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            return false;
        };
        for ent in rd.flatten() {
            let child = ent.path();
            if !child.is_dir() {
                continue;
            }
            let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if (name.ends_with(".appex")
                || name.ends_with(".app")
                || name.ends_with(".xpc")
                || name.ends_with(".xctest"))
                && !bundle_signed_artifacts_present_depth(&child, None, depth + 1)
            {
                return false;
            }
        }
    }

    for fw_root in ["Frameworks", "Contents/Frameworks"] {
        let dir = bundle_dir.join(fw_root);
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            return false;
        };
        for ent in rd.flatten() {
            let child = ent.path();
            if child.is_dir()
                && child
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".framework"))
                && !bundle_framework_exec_present(&child)
            {
                return false;
            }
        }
    }

    true
}

fn remove_corrupt_cas_bundle_dir(cas_dir: &Path) {
    // Rename aside first: another build may be cloning this entry right now.
    let _ = xcloom_core::cas_entry::quarantine(cas_dir, "signed bundle failed verification");
}

/// Unified pure-Rust bundle signer shared across app, watchOS companion, and appex targets.
/// How a target's code is signed beyond identity and entitlements: the macOS hardened runtime
/// (`ENABLE_HARDENED_RUNTIME = YES`). Xcode adds `-o runtime` only with a real identity; an
/// ad-hoc "Sign to Run Locally" build gets no runtime flag (verified with xcodebuild 27.2).
/// `ENABLE_HARDENED_RUNTIME = YES`.
pub(super) fn hardened_runtime_requested(build_settings: &BTreeMap<String, String>) -> bool {
    crate::pbxproj_build::setting_values::boolean_opt(build_settings, "ENABLE_HARDENED_RUNTIME")
        == Some(true)
}

pub(super) fn target_sign_settings(
    build_settings: &BTreeMap<String, String>,
    platform: ApplePlatform,
    material: &SigningMaterial,
) -> SignSettings {
    SignSettings {
        hardened_runtime: platform == ApplePlatform::MacOs
            && hardened_runtime_requested(build_settings)
            && !material.is_adhoc(),
        runtime_version_packed: None,
    }
}

/// Signing settings the engine cannot reproduce: an `ENABLE_HARDENED_RUNTIME` value that is
/// not a boolean, and, for device builds, `CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO` (device
/// signing takes entitlements from the profile; turning off Xcode's base entitlement injection,
/// get-task-allow and the rest, is not reproduced).
pub(super) fn sign_setting_issues(
    build_settings: &BTreeMap<String, String>,
    platform: ApplePlatform,
) -> Vec<(String, String)> {
    use crate::pbxproj_build::setting_values::boolean;
    let mut out = Vec::new();
    if let Err(v) = boolean(build_settings, "ENABLE_HARDENED_RUNTIME") {
        out.push(("ENABLE_HARDENED_RUNTIME".to_string(), v));
    }
    if platform == ApplePlatform::Ios {
        match boolean(build_settings, "CODE_SIGN_INJECT_BASE_ENTITLEMENTS") {
            Ok(Some(false)) => out.push(("CODE_SIGN_INJECT_BASE_ENTITLEMENTS".into(), "NO".into())),
            Err(v) => out.push(("CODE_SIGN_INJECT_BASE_ENTITLEMENTS".into(), v)),
            Ok(_) => {}
        }
    }
    out
}

pub(super) fn sign_bundle(
    bundle_dir: &Path,
    code_sign: bool,
    effective_team: &str,
    signing_material: &SigningMaterial,
    settings: &SignSettings,
    mode: BundleSignMode<'_>,
) -> Result<SignBundleOutcome> {
    sign_bundle_with_policy(
        bundle_dir,
        code_sign,
        effective_team,
        signing_material,
        settings,
        &NestedFrameworkResourceBundlePolicy::SealInEnclosingFramework,
        mode,
    )
}

pub(super) fn sign_bundle_with_policy(
    bundle_dir: &Path,
    code_sign: bool,
    effective_team: &str,
    signing_material: &SigningMaterial,
    settings: &SignSettings,
    nested_bundle_policy: &NestedFrameworkResourceBundlePolicy,
    mode: BundleSignMode<'_>,
) -> Result<SignBundleOutcome> {
    if !code_sign {
        return Ok(SignBundleOutcome {
            signed: false,
            path_label: "disabled",
        });
    }
    match mode {
        BundleSignMode::CasTree {
            cas_root,
            cas_subdir,
            bundle_digest,
            bundle_leaf,
            expected_exec_rel,
            prev_signed_digest,
            entitlements_map,
            counters,
            force_in_place,
        } => {
            if force_in_place {
                sign_app_tree_with_policy(
                    bundle_dir,
                    effective_team,
                    entitlements_map,
                    signing_material,
                    settings,
                    nested_bundle_policy,
                )?;
                return Ok(SignBundleOutcome {
                    signed: true,
                    path_label: "in-place-scripted",
                });
            }
            let signed_cas_dir = cas_root
                .join(cas_subdir)
                .join(bundle_digest)
                .join(bundle_leaf);
            if prev_signed_digest == Some(bundle_digest)
                && bundle_signed_artifacts_present(bundle_dir, expected_exec_rel)
            {
                counters.hit();
                return Ok(SignBundleOutcome {
                    signed: true,
                    path_label: "incremental-hit",
                });
            }
            if bundle_signed_artifacts_present(&signed_cas_dir, expected_exec_rel) {
                clone_or_copy_entry(&signed_cas_dir, bundle_dir)?;
                counters.hit();
                return Ok(SignBundleOutcome {
                    signed: true,
                    path_label: "cas-hit",
                });
            }
            // Remove any incomplete/corrupt CAS entry so `atomic_commit_dir_to_cas` (which skips
            // when `cas_target.is_dir()`) replaces it with the freshly signed bundle.
            remove_corrupt_cas_bundle_dir(&signed_cas_dir);
            sign_app_tree_with_policy(
                bundle_dir,
                effective_team,
                entitlements_map,
                signing_material,
                settings,
                nested_bundle_policy,
            )?;
            let _ = atomic_commit_dir_to_cas(bundle_dir, &signed_cas_dir, PublishMeta::default());
            counters.miss_sign(format!("sign '{bundle_leaf}'"));
            Ok(SignBundleOutcome {
                signed: true,
                path_label: "cas-miss",
            })
        }
        BundleSignMode::HostAppIncremental {
            already_signed,
            nested_changed,
            resources_changed,
            info_changed,
            binary_changed,
            scripts_mutated_non_exec,
            prev_signed_digest,
            all_appex_presigned,
            staged_dynamic_xcf,
            presigned_appex_touched,
            unsigned_nested_items,
            unsigned_copies,
            app_entitlements,
            entitlements_map,
            cas_root,
            bundle_digest,
            bundle_leaf,
            counters,
        } => {
            let force_full_resign = if already_signed {
                if bundle_signed_artifacts_present(bundle_dir, None) {
                    return Ok(SignBundleOutcome {
                        signed: true,
                        path_label: "skipped",
                    });
                }
                true
            } else {
                false
            };
            let signed_app_cas_dir = cas_root
                .filter(|_| !bundle_digest.is_empty() && !bundle_leaf.is_empty())
                .map(|cr| cr.join("signed-app").join(bundle_digest).join(bundle_leaf));
            // On a fresh worktree / clean DerivedData (`prev_signed_digest.is_empty()`), restore
            // the exact pre-signed host `.app` bundle via APFS `clonefile(2)` when every bundle
            // input (executable, resources, Info.plist, entitlements, profile, nested items, and
            // post-script bundle tree content) matches `bundle_digest`.
            if prev_signed_digest.is_empty()
                && let Some(ref cas_dir) = signed_app_cas_dir
            {
                if bundle_signed_artifacts_present(cas_dir, None) {
                    clone_or_copy_entry(cas_dir, bundle_dir)?;
                    if let Some(c) = counters {
                        c.hit();
                    }
                    return Ok(SignBundleOutcome {
                        signed: true,
                        path_label: "cas-hit",
                    });
                }
                // Purge any incomplete/corrupt cached `signed-app` entry so the freshly signed
                // bundle below is atomically committed in its place.
                remove_corrupt_cas_bundle_dir(cas_dir);
            }
            let nested_already_signed = !force_full_resign
                && !nested_changed
                && !prev_signed_digest.is_empty()
                && bundle_dir.join("_CodeSignature/CodeResources").is_file();
            // The CodeResources-reusing fast path signs without settings; a hardened-runtime
            // build re-signs the app item in full.
            let can_reuse_code_resources = nested_already_signed
                && !settings.hardened_runtime
                && binary_changed
                && !resources_changed
                && !info_changed
                && !scripts_mutated_non_exec;
            let (path_label, should_commit_cas) = if can_reuse_code_resources {
                sign_single_item_reusing_code_resources_pure(
                    bundle_dir,
                    effective_team,
                    app_entitlements,
                    signing_material,
                )?;
                ("single-app-reuse-cr", false)
            } else if nested_already_signed
                && (binary_changed || resources_changed || info_changed || scripts_mutated_non_exec)
            {
                sign_single_item_with_settings(
                    bundle_dir,
                    effective_team,
                    app_entitlements,
                    signing_material,
                    settings,
                )?;
                ("single-app", false)
            } else if !force_full_resign
                && all_appex_presigned
                && !staged_dynamic_xcf
                && !presigned_appex_touched
            {
                let mut uniq_nested = unsigned_nested_items;
                uniq_nested.sort();
                uniq_nested.dedup();
                uniq_nested.par_iter().try_for_each(|item| -> Result<()> {
                    if item.is_dir() {
                        let mut sub_ent = BTreeMap::new();
                        if let Some(e) = entitlements_map.get(item) {
                            sub_ent.insert(item.clone(), e.clone());
                        }
                        let scoped_policy = nested_bundle_policy.scoped_to(item);
                        sign_app_tree_with_policy(
                            item,
                            effective_team,
                            &sub_ent,
                            signing_material,
                            settings,
                            &scoped_policy,
                        )?;
                    } else if item.is_file() {
                        sign_single_item_with_settings(
                            item,
                            effective_team,
                            None,
                            signing_material,
                            settings,
                        )?;
                    }
                    Ok(())
                })?;
                sign_single_item_with_settings(
                    bundle_dir,
                    effective_team,
                    app_entitlements,
                    signing_material,
                    settings,
                )?;
                ("presigned-appex+single-app", true)
            } else {
                sign_app_tree_with_policy(
                    bundle_dir,
                    effective_team,
                    entitlements_map,
                    signing_material,
                    settings,
                    nested_bundle_policy,
                )?;
                if !unsigned_copies.is_empty() {
                    // The tree signer signs every nested code item; put the Copy Files items
                    // without CodeSignOnCopy back as copied and seal the app over them again.
                    for (item, dst) in &unsigned_copies {
                        super::copy_files_embed::recopy(item, dst)?;
                    }
                    sign_single_item_with_settings(
                        bundle_dir,
                        effective_team,
                        app_entitlements,
                        signing_material,
                        settings,
                    )?;
                }
                ("full-tree", true)
            };
            if should_commit_cas && let Some(ref cas_dir) = signed_app_cas_dir {
                if cas_dir.exists() && !bundle_signed_artifacts_present(cas_dir, None) {
                    remove_corrupt_cas_bundle_dir(cas_dir);
                }
                let _ = atomic_commit_dir_to_cas(bundle_dir, cas_dir, PublishMeta::default());
            }
            Ok(SignBundleOutcome {
                signed: true,
                path_label,
            })
        }
    }
}

/// Platform-aware [`KeychainHintTarget`] for Direct Engine signing errors so iOS builds never
/// suggest importing macOS `Developer ID` certificates and archive builds (`generate_dsyms`) do
/// not suggest `--platform ios-simulator`.
pub(super) fn direct_keychain_hint_target(
    platform: ApplePlatform,
    generate_dsyms: bool,
) -> KeychainHintTarget {
    KeychainHintTarget {
        platform: Some(platform),
        simulator_alternative: !generate_dsyms && platform == ApplePlatform::Ios,
    }
}

#[cfg(test)]
#[path = "signing_tests.rs"]
mod tests;
