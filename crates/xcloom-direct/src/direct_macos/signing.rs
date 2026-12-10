use super::*;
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
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::der_cms::encode_entitlements_der;
use xcloom_sign::profile::{
    expand_entitlements_app_identifier_prefix, select_best_profile, validate_entitlements_subset,
    ProfileChannel, ProfileSelectionCriteria,
};
use xcloom_sign::{
    sign_app_tree_with_settings, sign_single_item_reusing_code_resources_pure,
    sign_single_item_with_settings, ProvisioningProfileMeta, SignSettings, SigningMaterial,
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

fn expand_team_identifier_prefix_value(val: &PlistValue, team_prefix: &str) -> PlistValue {
    match val {
        PlistValue::String(s) => PlistValue::String(
            s.replace("$(TeamIdentifierPrefix)", team_prefix)
                .replace("${TeamIdentifierPrefix}", team_prefix),
        ),
        PlistValue::Array(items) => PlistValue::Array(
            items
                .iter()
                .map(|v| expand_team_identifier_prefix_value(v, team_prefix))
                .collect(),
        ),
        PlistValue::Dictionary(dict) => {
            let mut out = Dictionary::new();
            for (k, v) in dict {
                out.insert(
                    k.clone(),
                    expand_team_identifier_prefix_value(v, team_prefix),
                );
            }
            PlistValue::Dictionary(out)
        }
        other => other.clone(),
    }
}

/// Apple Xcode's built-in `XCiPhoneSimulatorCodeSignContext` fallback team prefix when no
/// `DEVELOPMENT_TEAM`, CLI `--team-id`, or single local Development signing identity is available
/// on an iOS Simulator target.
///
/// iOS Simulator `securityd` expects a 10-character `<TEAM>.<bundle_id>` prefix in
/// `application-identifier` and `<TEAM>.` in `$(AppIdentifierPrefix)` / `$(TeamIdentifierPrefix)`
/// for Keychain access groups; bare `<bundle_id>` breaks default access-group resolution.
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

/// Resolve expanded XML + DER Mach-O entitlements for an `ApplePlatform::IosSimulator` executable
/// target whenever `CODE_SIGN_ENTITLEMENTS` (or inline entitlements) are configured.
pub(super) fn resolve_simulator_embedded_entitlements(
    target: &ResolvedPbxTarget,
    effective_team: &str,
    bundle_id: &str,
    platform: ApplePlatform,
) -> Result<Option<SimulatorEmbeddedEntitlements>> {
    if platform != ApplePlatform::IosSimulator {
        return Ok(None);
    }
    let Some(explicit) = resolve_target_explicit_entitlements(target)? else {
        return Ok(None);
    };
    if explicit.is_empty() {
        return Ok(None);
    }
    let eff_team = if !effective_team.trim().is_empty() {
        effective_team.trim()
    } else {
        target
            .build_settings
            .get("DEVELOPMENT_TEAM")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(SIMULATOR_FALLBACK_TEAM_ID)
    };
    let mut expanded = expand_explicit_entitlements_dict(&explicit, None, eff_team, bundle_id);
    let team_prefix = format!("{eff_team}.");
    let mut with_team = Dictionary::new();
    for (k, v) in &expanded {
        with_team.insert(
            k.clone(),
            expand_team_identifier_prefix_value(v, &team_prefix),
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
        // Salt bumped (`adhoc-not-set-team-sim-der-v3`) after emitting empty XML+DER
        // entitlements slots on ad-hoc iOS Simulator bundles (matching `codesign --generate-entitlement-der`).
        _ => compute_signing_identity_digest(
            team_id,
            "adhoc-not-set-team-sim-der-v3",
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

fn expand_product_bundle_id_value(val: &PlistValue, bundle_id: &str) -> PlistValue {
    match val {
        PlistValue::String(s) => PlistValue::String(
            s.replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bundle_id)
                .replace("${PRODUCT_BUNDLE_IDENTIFIER}", bundle_id),
        ),
        PlistValue::Array(items) => PlistValue::Array(
            items
                .iter()
                .map(|v| expand_product_bundle_id_value(v, bundle_id))
                .collect(),
        ),
        PlistValue::Dictionary(dict) => {
            let mut out = Dictionary::new();
            for (k, v) in dict {
                out.insert(k.clone(), expand_product_bundle_id_value(v, bundle_id));
            }
            PlistValue::Dictionary(out)
        }
        other => other.clone(),
    }
}

fn expand_explicit_entitlements_dict(
    explicit: &Dictionary,
    profile: Option<&ProvisioningProfileMeta>,
    eff_team: &str,
    bundle_id: &str,
) -> Dictionary {
    let mut with_bid = Dictionary::new();
    for (k, v) in explicit {
        with_bid.insert(k.clone(), expand_product_bundle_id_value(v, bundle_id));
    }
    if let Some(pm) = profile {
        expand_entitlements_app_identifier_prefix(&with_bid, pm)
    } else if !eff_team.is_empty() {
        let fallback_pm = ProvisioningProfileMeta {
            raw_bytes: Vec::new(),
            uuid: String::new(),
            name: String::new(),
            team_id: eff_team.to_string(),
            app_id_prefix: eff_team.to_string(),
            app_id_pattern: String::new(),
            bundle_id_pattern: String::new(),
            creation_unix: None,
            expiration_unix: 0,
            cert_sha256s: Vec::new(),
            provisioned_udids: Vec::new(),
            provisions_all_devices: false,
            profile_channel: ProfileChannel::Development,
            entitlements: Dictionary::new(),
        };
        expand_entitlements_app_identifier_prefix(&with_bid, &fallback_pm)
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
                        || format!("{e:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT")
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
                        || format!("{e:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT")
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

fn bundle_framework_exec_present(fw_dir: &Path) -> bool {
    for (plist_rel, exec_prefix) in [
        ("Resources/Info.plist", ""),
        ("Versions/Current/Resources/Info.plist", "Versions/Current"),
        ("Info.plist", ""),
    ] {
        let p = fw_dir.join(plist_rel);
        if p.is_file() {
            let Ok((dict, _)) = xcloom_core::plist_ext::read_plist_preserving_format(&p) else {
                return false;
            };
            let Some(exec_name) = dict
                .get("CFBundleExecutable")
                .and_then(|v| v.as_string())
                .filter(|s| !s.is_empty())
            else {
                return false;
            };
            return if exec_prefix.is_empty() {
                fw_dir.join(exec_name).is_file()
            } else {
                fw_dir.join(exec_prefix).join(exec_name).is_file()
                    || fw_dir.join(exec_name).is_file()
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
        bundle_dir.join(rel).is_file()
    } else {
        let mut found = false;
        for (plist_rel, exec_prefix) in [
            ("Contents/Info.plist", "Contents/MacOS"),
            ("Info.plist", ""),
        ] {
            let p = bundle_dir.join(plist_rel);
            if p.is_file() {
                let Ok((dict, _)) = xcloom_core::plist_ext::read_plist_preserving_format(&p) else {
                    return false;
                };
                let Some(exec_name) = dict
                    .get("CFBundleExecutable")
                    .and_then(|v| v.as_string())
                    .filter(|s| !s.is_empty())
                else {
                    return false;
                };
                let exec_p = if exec_prefix.is_empty() {
                    bundle_dir.join(exec_name)
                } else {
                    bundle_dir.join(exec_prefix).join(exec_name)
                };
                if !exec_p.is_file() {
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
                sign_app_tree_with_settings(
                    bundle_dir,
                    effective_team,
                    entitlements_map,
                    signing_material,
                    settings,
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
            sign_app_tree_with_settings(
                bundle_dir,
                effective_team,
                entitlements_map,
                signing_material,
                settings,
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
                        sign_app_tree_with_settings(
                            item,
                            effective_team,
                            &sub_ent,
                            signing_material,
                            settings,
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
                sign_app_tree_with_settings(
                    bundle_dir,
                    effective_team,
                    entitlements_map,
                    signing_material,
                    settings,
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
mod tests {
    use super::direct_keychain_hint_target;
    use xcloom_test_support::PlistWriteNoSyncExt;

    #[test]
    fn hardened_runtime_is_signed_only_on_macos_with_a_real_identity() {
        use super::target_sign_settings;
        use xcloom_sign::SigningMaterial;
        let on: std::collections::BTreeMap<String, String> =
            [("ENABLE_HARDENED_RUNTIME".to_string(), "YES".to_string())].into();
        // Ad-hoc "Sign to Run Locally": xcodebuild 27.2 passes no `-o runtime`.
        assert!(
            !target_sign_settings(&on, ApplePlatform::MacOs, &SigningMaterial::AdHoc)
                .hardened_runtime
        );
        assert!(
            !target_sign_settings(
                &Default::default(),
                ApplePlatform::MacOs,
                &SigningMaterial::AdHoc
            )
            .hardened_runtime
        );
        assert!(
            !target_sign_settings(&on, ApplePlatform::Ios, &SigningMaterial::AdHoc)
                .hardened_runtime
        );
    }
    use xcloom_asc::IdentityScope;
    use xcloom_core::config::ApplePlatform;

    #[test]
    fn direct_keychain_hint_target_scopes_platform_and_simulator_alternative() {
        let ios_dev = direct_keychain_hint_target(ApplePlatform::Ios, false);
        assert_eq!(ios_dev.platform, Some(ApplePlatform::Ios));
        assert!(ios_dev.simulator_alternative);
        assert!(
            !IdentityScope::MacOsDeveloperId.fits(ios_dev.platform),
            "Direct iOS build must never suggest importing a macOS Developer ID cert"
        );
        assert!(IdentityScope::AnyPlatform.fits(ios_dev.platform));

        let ios_archive = direct_keychain_hint_target(ApplePlatform::Ios, true);
        assert_eq!(ios_archive.platform, Some(ApplePlatform::Ios));
        assert!(!ios_archive.simulator_alternative);
        assert!(!IdentityScope::MacOsDeveloperId.fits(ios_archive.platform));

        let mac_build = direct_keychain_hint_target(ApplePlatform::MacOs, false);
        assert_eq!(mac_build.platform, Some(ApplePlatform::MacOs));
        assert!(!mac_build.simulator_alternative);
        assert!(IdentityScope::MacOsDeveloperId.fits(mac_build.platform));
    }

    fn minimal_arm64_macho_exec() -> Vec<u8> {
        let mut macho = vec![0u8; 0x8000];
        macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
        macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        macho[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
        macho[20..24].copy_from_slice(&144u32.to_le_bytes()); // sizeofcmds
        macho[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        // LC_SEGMENT_64 __TEXT
        macho[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        macho[36..40].copy_from_slice(&72u32.to_le_bytes());
        macho[40..46].copy_from_slice(b"__TEXT");
        macho[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        macho[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[80..88].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[88..92].copy_from_slice(&5u32.to_le_bytes());
        macho[92..96].copy_from_slice(&5u32.to_le_bytes());

        // LC_SEGMENT_64 __LINKEDIT
        macho[104..108].copy_from_slice(&0x19u32.to_le_bytes());
        macho[108..112].copy_from_slice(&72u32.to_le_bytes());
        macho[112..122].copy_from_slice(b"__LINKEDIT");
        macho[128..136].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        macho[136..144].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[144..152].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[152..160].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[160..164].copy_from_slice(&1u32.to_le_bytes());
        macho[164..168].copy_from_slice(&1u32.to_le_bytes());
        macho
    }

    fn write_test_plist(path: &std::path::Path, entries: &[(&str, &str)]) {
        let mut dict = plist::Dictionary::new();
        for (k, v) in entries {
            dict.insert((*k).to_string(), plist::Value::String((*v).to_string()));
        }
        plist::Value::Dictionary(dict)
            .write_xml_nosync(path)
            .unwrap();
    }

    #[test]
    fn sign_bundle_discovers_and_signs_extensions_and_plugins_appex_before_host_app() {
        use super::{bundle_signed_artifacts_present, sign_bundle, BundleSignMode};
        use sha2::{Digest, Sha256};
        use std::collections::BTreeMap;
        use std::fs;
        use xcloom_sign::{
            code_items, read_embedded_entitlements, verify_signature_pure, SigningMaterial,
        };

        let td = tempfile::tempdir().unwrap();
        let app_dir = td.path().join("SampleCapture.app");
        let extkit_dir = app_dir.join("Extensions/SampleCaptureExt.appex");
        let plugin_dir = app_dir.join("PlugIns/ClassicWidget.appex");
        fs::create_dir_all(&extkit_dir).unwrap();
        fs::create_dir_all(&plugin_dir).unwrap();

        let unsigned_macho = minimal_arm64_macho_exec();
        let unsigned_hash: [u8; 32] = Sha256::digest(&unsigned_macho).into();

        fs::write(app_dir.join("SampleCapture"), &unsigned_macho).unwrap();
        write_test_plist(
            &app_dir.join("Info.plist"),
            &[
                ("CFBundleIdentifier", "com.example.samplecapture"),
                ("CFBundleExecutable", "SampleCapture"),
                ("CFBundlePackageType", "APPL"),
            ],
        );

        fs::write(extkit_dir.join("SampleCaptureExt"), &unsigned_macho).unwrap();
        write_test_plist(
            &extkit_dir.join("Info.plist"),
            &[
                ("CFBundleIdentifier", "com.example.samplecapture.capture"),
                ("CFBundleExecutable", "SampleCaptureExt"),
                ("CFBundlePackageType", "XPC!"),
            ],
        );

        fs::write(plugin_dir.join("ClassicWidget"), &unsigned_macho).unwrap();
        write_test_plist(
            &plugin_dir.join("Info.plist"),
            &[
                ("CFBundleIdentifier", "com.example.samplecapture.widget"),
                ("CFBundleExecutable", "ClassicWidget"),
                ("CFBundlePackageType", "XPC!"),
            ],
        );

        // Bundle walk must discover BOTH Extensions/*.appex and PlugIns/*.appex alongside host .app.
        let discovered = code_items(&app_dir);
        assert!(
            discovered.contains(&extkit_dir),
            "code_items must discover Extensions/SampleCaptureExt.appex: {discovered:?}"
        );
        assert!(
            discovered.contains(&plugin_dir),
            "code_items must discover PlugIns/ClassicWidget.appex: {discovered:?}"
        );
        assert!(discovered.contains(&app_dir));

        let mk_ent = |group: &str| {
            let mut d = plist::Dictionary::new();
            d.insert(
                "com.apple.security.application-groups".into(),
                plist::Value::Array(vec![plist::Value::String(group.into())]),
            );
            d
        };
        let app_ent = mk_ent("group.com.example.samplecapture.host");
        let extkit_ent = mk_ent("group.com.example.samplecapture.capture");
        let plugin_ent = mk_ent("group.com.example.samplecapture.widget");

        let mut ent_map = BTreeMap::new();
        ent_map.insert(app_dir.clone(), app_ent.clone());
        ent_map.insert(extkit_dir.clone(), extkit_ent.clone());
        ent_map.insert(plugin_dir.clone(), plugin_ent.clone());

        let out = sign_bundle(
            &app_dir,
            true,
            "",
            &SigningMaterial::AdHoc,
            &xcloom_sign::SignSettings::default(),
            BundleSignMode::HostAppIncremental {
                already_signed: false,
                nested_changed: true,
                resources_changed: true,
                info_changed: true,
                binary_changed: true,
                scripts_mutated_non_exec: false,
                prev_signed_digest: "",
                all_appex_presigned: false,
                staged_dynamic_xcf: false,
                presigned_appex_touched: false,
                unsigned_nested_items: vec![extkit_dir.clone(), plugin_dir.clone()],
                unsigned_copies: Vec::new(),
                app_entitlements: Some(app_ent.clone()),
                entitlements_map: &ent_map,
                cas_root: None,
                bundle_digest: "",
                bundle_leaf: "SampleCapture.app",
                counters: None,
            },
        )
        .expect("full-tree signing with Extensions/ and PlugIns/ must succeed");
        assert!(out.signed);
        assert_eq!(out.path_label, "full-tree");

        // Verify nested bundles and host bundle all pass signature verification and preserve entitlements.
        verify_signature_pure(&extkit_dir).expect("Extensions/SampleCaptureExt.appex must verify");
        verify_signature_pure(&plugin_dir).expect("PlugIns/ClassicWidget.appex must verify");
        verify_signature_pure(&app_dir).expect("host SampleCapture.app must verify");
        assert_eq!(read_embedded_entitlements(&extkit_dir), Some(extkit_ent));
        assert_eq!(read_embedded_entitlements(&plugin_dir), Some(plugin_ent));
        assert_eq!(read_embedded_entitlements(&app_dir), Some(app_ent));

        // Prove inner-before-outer signing order: host CodeResources must seal the POST-SIGN
        // executable hash and _CodeSignature/CodeResources hash of BOTH Extensions/ and PlugIns/!
        let outer_cr: plist::Value =
            plist::from_file(app_dir.join("_CodeSignature/CodeResources")).unwrap();
        let files2 = outer_cr
            .as_dictionary()
            .unwrap()
            .get("files2")
            .unwrap()
            .as_dictionary()
            .unwrap();
        for (rel_exec, rel_cr) in [
            (
                "Extensions/SampleCaptureExt.appex/SampleCaptureExt",
                "Extensions/SampleCaptureExt.appex/_CodeSignature/CodeResources",
            ),
            (
                "PlugIns/ClassicWidget.appex/ClassicWidget",
                "PlugIns/ClassicWidget.appex/_CodeSignature/CodeResources",
            ),
        ] {
            let signed_exec_bytes = fs::read(app_dir.join(rel_exec)).unwrap();
            let signed_exec_hash: [u8; 32] = Sha256::digest(&signed_exec_bytes).into();
            assert_ne!(
                signed_exec_hash, unsigned_hash,
                "{rel_exec} must be mutated by embedded LC_CODE_SIGNATURE"
            );
            let sealed_exec_hash = files2
                .get(rel_exec)
                .and_then(|v| v.as_dictionary())
                .and_then(|d| d.get("hash2"))
                .and_then(|v| v.as_data())
                .unwrap_or_else(|| panic!("outer CodeResources must seal {rel_exec}"));
            assert_eq!(
                sealed_exec_hash,
                signed_exec_hash.as_slice(),
                "outer CodeResources must seal POST-SIGN {rel_exec} (inner signed before outer)"
            );

            let inner_cr_bytes = fs::read(app_dir.join(rel_cr)).unwrap();
            let inner_cr_hash: [u8; 32] = Sha256::digest(&inner_cr_bytes).into();
            let sealed_cr_hash = files2
                .get(rel_cr)
                .and_then(|v| v.as_dictionary())
                .and_then(|d| d.get("hash2"))
                .and_then(|v| v.as_data())
                .unwrap_or_else(|| panic!("outer CodeResources must seal {rel_cr}"));
            assert_eq!(
                sealed_cr_hash,
                inner_cr_hash.as_slice(),
                "outer CodeResources must seal inner {rel_cr} (inner signed before outer)"
            );
        }

        // Direct Engine artifact completeness check must verify Extensions/*.appex recursively.
        assert!(bundle_signed_artifacts_present(&app_dir, None));
        fs::remove_file(extkit_dir.join("_CodeSignature/CodeResources")).unwrap();
        assert!(
            !bundle_signed_artifacts_present(&app_dir, None),
            "missing Extensions/*.appex CodeResources must invalidate bundle_signed_artifacts_present"
        );
    }
}
