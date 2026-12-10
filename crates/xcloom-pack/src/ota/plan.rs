//! Stage 2 of the side-by-side OTA packaging pipeline: 100% pure zero-I/O planner.
//!
//! [`plan_side_by_side`] takes an immutable [`BundleSnapshot`] and [`SideBySidePlanInput`] and
//! deterministically computes the complete [`SideBySidePlan`] (rewritten bundle IDs, display name,
//! `Info.plist` mutations, overlay copy and Google URL-scheme sync actions, runtime dylib copy and
//! `LC_LOAD_DYLIB` injection targets, provisioning profile sync/strip actions, icon badge targets,
//! entitlement resolution, and deepest-first signing order) without performing any filesystem I/O
//! or spawning any subprocess.

use super::install_mode;
use super::installability::{
    check_macho_build_versions_for_device, infer_bundle_platform_family, itms_services_url_problem,
    path_to_slash_string, validate_safe_single_component,
};
use super::nested_bundles::{
    dev_root_ids, resolve_nested_bundle_id, rewrite_nested_info_plist_dict, NestedPlistRewrite,
};
use super::overlay_files::{sync_google_url_scheme, OverlayReport, PreparedOverlayEntry};
use super::prebuilt_runtime::{preflight_ios_runtime_min_os_pure, MinOsPreflightInput};
use super::snapshot::{
    BinaryRole, BundleLayoutSnapshot, BundleSnapshot, EmbeddedProfileSnapshot,
    EmbeddedProfileState, MachoBinarySnapshot, SignableItemKind, SignableItemSnapshot,
};
use super::{
    pair_claim_id_problem, registered_url_schemes, select_profile_for_at,
    third_party_url_scheme_owner, validate_non_empty_no_control,
    validate_ota_https_or_loopback_url, SideBySideOptions, PLIST_KEY_PAIR_CLAIM_ID,
    PLIST_KEY_RELAY_URL, XCLOOM_URL_TYPE_NAME,
};
use anyhow::{bail, Result};
use plist::{Dictionary, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use xcloom_core::macho::{parse_macho_build_versions, ObservedAppLayout, PLATFORM_IOS};
use xcloom_core::plist_ext::PlistFormat;
use xcloom_sign::profile::profile_app_id_matches;
use xcloom_sign::{
    signed_entitlements_for, BundleEntitlementsInput, CompiledEntitlements, EntitlementsPolicy,
    ProvisioningProfileMeta, SHARED_DATA_ENTITLEMENT_KEYS,
};

/// Pure value-only subset of [`SideBySideOptions`] consumed by Stage 2 [`plan_side_by_side`].
///
/// Omits I/O source paths and `verified_runtime_dylibs` (which Stage 1 resolves into
/// [`RuntimePayloadInput`] and [`PreparedOverlayEntry`]) so Stage 2 never carries filesystem
/// references or duplicates multi-MiB runtime buffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SideBySidePlanOptions {
    pub bundle_id_suffix: String,
    pub display_suffix: String,
    pub url_scheme_prefix: String,
    pub badge_icons: bool,
    pub badge_label: String,
    pub team_id: String,
    pub entitlements_policy: EntitlementsPolicy,
    pub url_scheme_include: Vec<String>,
    pub url_scheme_exclude: Vec<String>,
    pub tunnel_pairing_plist: BTreeMap<String, String>,
    pub register_url_schemes: Vec<String>,
    pub inject_mic_usage_description: Option<String>,
    pub inject_camera_usage_description: Option<String>,
    pub stripped_entitlements: Vec<String>,
}

impl Default for SideBySidePlanOptions {
    fn default() -> Self {
        Self::from(&SideBySideOptions::default())
    }
}

impl From<&SideBySideOptions> for SideBySidePlanOptions {
    fn from(opts: &SideBySideOptions) -> Self {
        Self {
            bundle_id_suffix: opts.bundle_id_suffix.clone(),
            display_suffix: opts.display_suffix.clone(),
            url_scheme_prefix: opts.url_scheme_prefix.clone(),
            badge_icons: opts.badge_icons,
            badge_label: opts.badge_label.clone(),
            team_id: opts.team_id.clone(),
            entitlements_policy: opts.entitlements_policy,
            url_scheme_include: opts.url_scheme_include.clone(),
            url_scheme_exclude: opts.url_scheme_exclude.clone(),
            tunnel_pairing_plist: opts.tunnel_pairing_plist.clone(),
            register_url_schemes: opts.register_url_schemes.clone(),
            inject_mic_usage_description: opts.inject_mic_usage_description.clone(),
            inject_camera_usage_description: opts.inject_camera_usage_description.clone(),
            stripped_entitlements: opts.stripped_entitlements.clone(),
        }
    }
}

/// One runtime dylib loaded into memory for pure injection planning (shared via `Arc<[u8]>` so
/// planning never clones multi-MiB binary payloads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimePayloadInput {
    pub bundle_filename: String,
    pub bytes: Arc<[u8]>,
}

/// Pure signing metadata supplied to [`plan_side_by_side`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SigningPlanInput {
    pub requested: bool,
    pub is_adhoc: bool,
    pub leaf_cert_der: Option<Vec<u8>>,
}

/// All external inputs required by the pure zero-I/O [`plan_side_by_side`] function.
///
/// Intentionally does not implement [`Default`] so callers must always supply an explicit
/// `now_unix` timestamp instead of accidentally defaulting to `0`.
#[derive(Debug, Clone)]
pub(crate) struct SideBySidePlanInput {
    pub options: SideBySidePlanOptions,
    /// Optional fallback display name (typically `dst_app.file_stem()`) used when `Info.plist`
    /// lacks both `CFBundleDisplayName` and `CFBundleName`.
    pub fallback_display_name: Option<String>,
    /// Loaded and validated main provisioning profile (when `options.profile_path` was set).
    pub main_profile: Option<ProvisioningProfileMeta>,
    /// Loaded and validated extension / nested provisioning profiles.
    pub extra_profiles: Vec<ProvisioningProfileMeta>,
    /// Pre-loaded runtime dylib payloads in injection order.
    pub runtime_payloads: Vec<RuntimePayloadInput>,
    /// Highest `PLATFORM_IOS` minimum OS version required across `runtime_payloads`, if any.
    pub runtime_min_ios: Option<String>,
    /// Pre-validated overlay entries resolved against the staged bundle.
    pub overlays: Vec<PreparedOverlayEntry>,
    /// Signing intent and leaf certificate DER (when signing is requested).
    pub signing: SigningPlanInput,
    /// Explicit Unix timestamp in seconds used for deterministic profile expiry checks and
    /// profile selection (eliminating ambient wall-clock reads inside the pure planner).
    pub now_unix: i64,
}

/// One `Info.plist` write computed by [`plan_side_by_side`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PlannedPlistWrite {
    /// Path relative to the root `.app` (e.g. `Info.plist`, `PlugIns/Widget.appex/Info.plist`).
    pub rel_path: PathBuf,
    pub dict: Dictionary,
    pub format: PlistFormat,
    /// `true` when `dict` differs from the snapshot's original dictionary and must be written.
    pub mutated: bool,
}

/// One overlay file copy operation to apply in staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedOverlayCopy {
    pub source_path: PathBuf,
    pub dest_rel: PathBuf,
    pub dest_label: String,
    /// Pre-read bytes for small `GoogleService-Info.plist` overlays read during Stage 1.
    pub preloaded_bytes: Option<Vec<u8>>,
}

/// One runtime dylib copy + `LC_LOAD_DYLIB` injection operation to apply in staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedRuntimeInjection {
    /// Destination path relative to root `.app` (e.g. `Frameworks/libXCLoomHotKernel.dylib`).
    pub dst_rel: PathBuf,
    pub bundle_filename: String,
    /// Mach-O install name injected via `LC_LOAD_DYLIB` (e.g. `@executable_path/Frameworks/...`).
    pub install_name: String,
    /// Bundle-relative path of the Mach-O binary to receive `LC_LOAD_DYLIB`.
    pub injection_target_rel: PathBuf,
    pub bytes: Arc<[u8]>,
}

/// Planned action for one bundle's embedded provisioning profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProfileAction {
    Keep,
    Write(Vec<u8>),
    Remove,
}

/// Provisioning profile sync/cleanup action for one `.app` / `.appex` bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedProfileAction {
    /// Owning bundle path relative to root `.app` (`""` for the root bundle).
    pub bundle_rel: PathBuf,
    /// Embedded profile path relative to root `.app` (e.g. `embedded.mobileprovision`).
    pub profile_rel: PathBuf,
    pub action: ProfileAction,
}

/// One app-icon PNG badging operation to apply in staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedIconBadge {
    pub rel_path: PathBuf,
    pub label: String,
}

/// One entry in [`PlannedSigning::signing_order`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedSignItem {
    /// Path relative to the root `.app` (`""` for the host app).
    pub rel_path: PathBuf,
    pub kind: SignableItemKind,
    pub bundle_id: String,
    /// Component depth (`0` for the host app; deepest nested items sort first).
    pub depth: usize,
}

/// Complete signing and entitlement plan computed purely by [`plan_side_by_side`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PlannedSigning {
    pub effective_team: String,
    /// `true` when an unchanged ad-hoc bundle with no explicit profiles and Verify/Auto policy
    /// may skip re-signing if every existing signature verifies cleanly.
    pub can_skip_if_unchanged_and_valid: bool,
    /// Deepest-first inventory of signable items (host app last), verified directly on the
    /// unchanged ad-hoc fast path (`sign_app_tree_pure` computes its own depth-sorted signing
    /// tiers on disk when re-signing).
    pub signing_order: Vec<PlannedSignItem>,
    /// Resolved signed entitlements keyed by bundle-relative path (`""` for root `.app`).
    pub entitlements_by_rel: BTreeMap<PathBuf, Dictionary>,
    /// Human-readable entitlement policy edits (`<bundle>: ...`).
    pub entitlement_changes: Vec<String>,
}

/// Complete deterministic mutation and signing plan produced by [`plan_side_by_side`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SideBySidePlan {
    pub original_bundle_id: String,
    pub bundle_id: String,
    pub display_name: String,
    pub effective_team: String,
    pub bundle_id_changed: bool,
    pub url_schemes: Vec<String>,
    pub preserved_url_schemes: Vec<String>,
    pub nested_bundle_ids: BTreeMap<String, String>,
    pub plist_writes: Vec<PlannedPlistWrite>,
    pub overlay_copies: Vec<PlannedOverlayCopy>,
    pub overlay_report: Option<OverlayReport>,
    pub runtime_injections: Vec<PlannedRuntimeInjection>,
    pub profile_actions: Vec<PlannedProfileAction>,
    pub icon_badges: Vec<PlannedIconBadge>,
    pub signing_plan: Option<PlannedSigning>,
    pub compiled_entitlements: CompiledEntitlements,
    pub warnings: Vec<String>,
}

fn scheme_listed(list: &[String], scheme: &str) -> bool {
    list.iter().any(|s| s.trim().eq_ignore_ascii_case(scheme))
}

fn shared_data_entitlement_summary(ent: &Dictionary) -> Vec<String> {
    SHARED_DATA_ENTITLEMENT_KEYS
        .iter()
        .filter_map(|k| {
            let v = ent.get(k)?;
            let vals: Vec<String> = match v {
                Value::String(s) => vec![s.clone()],
                Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_string().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            };
            Some(format!("{k}=[{}]", vals.join(", ")))
        })
        .collect()
}

/// Append one `CFBundleURLTypes` entry listing `schemes` that are not registered yet. Pure.
fn register_url_schemes(root: &mut Dictionary, schemes: &[String]) -> Result<()> {
    let wanted: Vec<String> = schemes
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for s in &wanted {
        let ok = s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if !ok {
            bail!("invalid URL scheme '{s}' to register in CFBundleURLTypes");
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    if !root.contains_key("CFBundleURLTypes") {
        root.insert("CFBundleURLTypes".into(), Value::Array(Vec::new()));
    }
    let Some(Value::Array(types)) = root.get_mut("CFBundleURLTypes") else {
        bail!("Info.plist CFBundleURLTypes is not an array");
    };
    let already: Vec<String> = types
        .iter()
        .filter_map(Value::as_dictionary)
        .filter_map(|d| d.get("CFBundleURLSchemes").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_string)
        .map(str::to_ascii_lowercase)
        .collect();
    let missing: Vec<Value> = wanted
        .into_iter()
        .filter(|s| !already.contains(s))
        .map(Value::String)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut entry = Dictionary::new();
    entry.insert(
        "CFBundleURLName".into(),
        Value::String(XCLOOM_URL_TYPE_NAME.into()),
    );
    entry.insert("CFBundleURLSchemes".into(), Value::Array(missing));
    types.push(Value::Dictionary(entry));
    Ok(())
}

pub(super) fn validate_tunnel_pairing_plist(entries: &BTreeMap<String, String>) -> Result<()> {
    for (raw_key, raw_val) in entries {
        let key = validate_non_empty_no_control(raw_key, "tunnel_pairing_plist key")?;
        let val = validate_non_empty_no_control(raw_val, key)?;
        let is_relay_url = key.eq_ignore_ascii_case(PLIST_KEY_RELAY_URL);
        if key.eq_ignore_ascii_case("XCLoomTunnelUrl") || is_relay_url {
            let _ = validate_ota_https_or_loopback_url(val, key)?;
            if let Some(problem) = itms_services_url_problem(val) {
                bail!(
                    "invalid {key} '{val}': {problem} (physical-device .dev pairing requires a device-reachable https:// tunnel/relay URL, never 127.0.0.1 or localhost)"
                );
            }
            if is_relay_url && val.ends_with('/') {
                bail!("invalid {key} '{val}': the relay base URL must not end with '/'");
            }
        }
        if key.eq_ignore_ascii_case(PLIST_KEY_PAIR_CLAIM_ID)
            && let Some(problem) = pair_claim_id_problem(val)
        {
            bail!("invalid {key} '{val}': {problem}");
        }
    }
    Ok(())
}

fn collect_bundle_platform_problems(
    bundle_rel: &str,
    is_macos_bundle: bool,
    info_dict: Option<&Dictionary>,
    layout: &BundleLayoutSnapshot,
    macho_binaries: &[MachoBinarySnapshot],
    framework_problems: &[String],
) -> Vec<String> {
    let mut problems = Vec::new();
    if let BundleLayoutSnapshot::Invalid { reason } = layout {
        problems.push(reason.clone());
    }

    let primary_bvs = macho_binaries
        .iter()
        .find(|b| b.role == BinaryRole::MainExecutable)
        .and_then(|b| b.build_versions.as_ref().ok())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let bundle_family =
        infer_bundle_platform_family(bundle_rel, is_macos_bundle, info_dict, primary_bvs);

    for bin in macho_binaries {
        let label = path_to_slash_string(&bin.rel_path);
        match &bin.build_versions {
            Ok(bvs) => {
                for msg in check_macho_build_versions_for_device(&label, bvs, bundle_family) {
                    if !problems.contains(&msg) {
                        problems.push(msg);
                    }
                }
            }
            Err(err) => {
                let msg = format!("binary '{label}' could not be parsed as Mach-O ({err})");
                if !problems.contains(&msg) {
                    problems.push(msg);
                }
            }
        }
    }

    for msg in framework_problems {
        if !problems.contains(msg) {
            problems.push(msg.clone());
        }
    }

    problems
}

/// Pure zero-I/O device-platform problems keyed by `/`-separated bundle relative path (`""` for
/// the root app), shared by [`check_snapshot_device_platform`],
/// [`super::check_app_tree_device_platform`], and [`super::check_device_installability`].
pub(crate) fn check_snapshot_device_platform_by_bundle(
    snapshot: &BundleSnapshot,
) -> BTreeMap<String, Vec<String>> {
    let mut by_bundle = BTreeMap::new();
    let root_problems = collect_bundle_platform_problems(
        "",
        snapshot.is_macos_bundle,
        Some(&snapshot.root_info.dict),
        &snapshot.root_layout,
        &snapshot.root_macho_binaries,
        &snapshot.root_framework_problems,
    );
    if !root_problems.is_empty() {
        by_bundle.insert(String::new(), root_problems);
    }
    for nested in &snapshot.nested_bundles {
        let rel = path_to_slash_string(&nested.rel_dir);
        let is_macos = nested
            .info_plist
            .rel_path
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == "Contents");
        let problems = collect_bundle_platform_problems(
            &rel,
            is_macos,
            Some(&nested.info_plist.dict),
            &nested.layout,
            &nested.macho_binaries,
            &nested.framework_problems,
        );
        if !problems.is_empty() {
            by_bundle.insert(rel, problems);
        }
    }
    for other in &snapshot.other_profiled_bundles {
        let rel = path_to_slash_string(&other.rel_dir);
        let is_macos = other
            .info_plist
            .as_ref()
            .and_then(|ip| ip.rel_path.parent())
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == "Contents");
        let problems = collect_bundle_platform_problems(
            &rel,
            is_macos,
            other.info_plist.as_ref().map(|ip| &ip.dict),
            &other.layout,
            &other.macho_binaries,
            &other.framework_problems,
        );
        if !problems.is_empty() {
            by_bundle.insert(rel, problems);
        }
    }
    by_bundle
}

/// Pure zero-I/O equivalent of [`super::check_app_tree_device_platform`] operating strictly on a
/// [`BundleSnapshot`].
pub(crate) fn check_snapshot_device_platform(snapshot: &BundleSnapshot) -> Vec<String> {
    let mut lines = Vec::new();
    for (rel, problems) in check_snapshot_device_platform_by_bundle(snapshot) {
        let label = if rel.is_empty() {
            "main app"
        } else {
            rel.as_str()
        };
        for p in problems {
            lines.push(format!("{label}: {p}"));
        }
    }
    lines
}

fn plan_profile_action(
    bundle_rel: &Path,
    embedded: &EmbeddedProfileSnapshot,
    bundle_id: &str,
    effective_team: &str,
    explicit_profile: Option<&ProvisioningProfileMeta>,
    should_clean_stale: bool,
) -> PlannedProfileAction {
    let action = if let Some(pm) = explicit_profile {
        match &embedded.state {
            EmbeddedProfileState::Present { raw_bytes, .. }
                if raw_bytes.as_slice() == pm.raw_bytes.as_slice() =>
            {
                ProfileAction::Keep
            }
            _ => ProfileAction::Write(pm.raw_bytes.clone()),
        }
    } else if should_clean_stale {
        match &embedded.state {
            EmbeddedProfileState::Absent => ProfileAction::Keep,
            EmbeddedProfileState::Present { parsed, .. } => {
                let stale = match parsed {
                    Ok(existing_pm) => {
                        let check_team = if !effective_team.is_empty() {
                            effective_team
                        } else {
                            existing_pm.team_id.as_str()
                        };
                        !profile_app_id_matches(&existing_pm.app_id_pattern, check_team, bundle_id)
                    }
                    Err(_) => true,
                };
                if stale {
                    ProfileAction::Remove
                } else {
                    ProfileAction::Keep
                }
            }
        }
    } else {
        ProfileAction::Keep
    };

    PlannedProfileAction {
        bundle_rel: bundle_rel.to_path_buf(),
        profile_rel: embedded.rel_path.clone(),
        action,
    }
}

struct BundlePlistWork {
    rel_path: PathBuf,
    format: PlistFormat,
    orig: Dictionary,
    current: Dictionary,
}

/// Pure zero-I/O planner computing the full deterministic [`SideBySidePlan`] from an immutable
/// [`BundleSnapshot`] and [`SideBySidePlanInput`].
pub(crate) fn plan_side_by_side(
    snapshot: &BundleSnapshot,
    input: &SideBySidePlanInput,
) -> Result<SideBySidePlan> {
    let opts = &input.options;

    // 1. Validate pairing plist keys/URLs, badge label, and clock preconditions up front.
    validate_tunnel_pairing_plist(&opts.tunnel_pairing_plist)?;
    let normalized_badge_label = if opts.badge_icons {
        Some(xcloom_car::badge::normalize_badge_label(&opts.badge_label)?)
    } else {
        None
    };

    if (input.main_profile.is_some() || !input.extra_profiles.is_empty()) && input.now_unix <= 0 {
        bail!(
            "refusing non-positive now_unix ({}) when evaluating provisioning profile expiry",
            input.now_unix
        );
    }

    // 2. Validate profiles and compute effective team ID (main profile first, then extras).
    if let Some(ref pm) = input.main_profile {
        if pm.is_expired_at(input.now_unix) {
            bail!("provisioning profile '{}' is expired", pm.name);
        }
        if !opts.team_id.is_empty() && !pm.team_id.is_empty() && opts.team_id != pm.team_id {
            bail!(
                "provisioning profile team '{}' does not match requested team_id '{}'",
                pm.team_id,
                opts.team_id
            );
        }
    }
    let mut effective_team = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else if let Some(ref pm) = input.main_profile {
        pm.team_id.clone()
    } else {
        String::new()
    };

    let mut all_profiles: Vec<ProvisioningProfileMeta> =
        input.main_profile.iter().cloned().collect();
    for pm in &input.extra_profiles {
        if pm.is_expired_at(input.now_unix) {
            bail!("extension provisioning profile '{}' is expired", pm.name);
        }
        if !effective_team.is_empty() && !pm.team_id.is_empty() && pm.team_id != effective_team {
            bail!(
                "extension profile '{}' belongs to team '{}' but the app is signed for team '{}'",
                pm.name,
                pm.team_id,
                effective_team
            );
        }
        all_profiles.push(pm.clone());
    }
    if effective_team.is_empty()
        && let Some(first) = all_profiles.first()
    {
        effective_team = first.team_id.clone();
    }

    // 3. Validate root bundle ID and main profile coverage.
    let raw_root_id = snapshot.root_raw_bundle_id.trim();
    if raw_root_id.is_empty() {
        bail!("root Info.plist missing non-empty CFBundleIdentifier");
    }
    let (base_root_id, new_root_id) = dev_root_ids(raw_root_id, &opts.bundle_id_suffix);
    if let Some(ref pm) = input.main_profile {
        let check_prefix = pm.effective_app_id_prefix(&effective_team);
        if !profile_app_id_matches(&pm.app_id_pattern, &check_prefix, &new_root_id) {
            bail!(
                "provisioning profile app-id '{}' does not match bundle identifier '{}'",
                pm.app_id_pattern,
                if check_prefix.is_empty() {
                    new_root_id.clone()
                } else {
                    format!("{check_prefix}.{new_root_id}")
                }
            );
        }
    }

    let mut warnings = Vec::new();

    // 4. Preflight MinimumOSVersion against the injected runtime's floor (pure).
    let min_os_preflight = match input.runtime_min_ios.as_deref() {
        Some(rt_min) => {
            let main_exe_bin = snapshot
                .root_macho_binaries
                .iter()
                .find(|b| b.role == BinaryRole::MainExecutable);
            let main_exe_label = main_exe_bin
                .map(|b| path_to_slash_string(&b.rel_path))
                .unwrap_or_default();
            let main_exe_bvs = main_exe_bin.and_then(|b| b.build_versions.as_ref().ok());
            preflight_ios_runtime_min_os_pure(&MinOsPreflightInput {
                bundle_label: &snapshot.bundle_stem,
                info_plist_label: &path_to_slash_string(&snapshot.root_info.rel_path),
                is_macos_bundle: snapshot.is_macos_bundle,
                root_info: &snapshot.root_info.dict,
                main_exe_label: &main_exe_label,
                main_exe_build_versions: main_exe_bvs.map(Vec::as_slice),
                runtime_min_ios: rt_min,
                target_device_os: None,
                require_known_min_ios: true,
            })?
        }
        None => super::prebuilt_runtime::IosMinOsPreflight::default(),
    };
    if let Some(ref w) = min_os_preflight.warning {
        warnings.push(w.clone());
    }

    // 5. Plan runtime dylib copy + LC_LOAD_DYLIB injections (pure, including device platform guard).
    let mut runtime_injections = Vec::with_capacity(input.runtime_payloads.len());
    if !input.runtime_payloads.is_empty() {
        let (observed_layout, launch_executable_rel, code_image_rel, injection_target_rel) =
            match &snapshot.root_layout {
                BundleLayoutSnapshot::Observed {
                    layout,
                    launch_executable_rel,
                    code_image_rel,
                    runtime_injection_target_rel,
                } => (
                    layout,
                    launch_executable_rel.clone(),
                    code_image_rel.clone(),
                    runtime_injection_target_rel.clone(),
                ),
                BundleLayoutSnapshot::NotInspected => {
                    bail!("observing app bundle layout failed: bundle layout was not inspected");
                }
                BundleLayoutSnapshot::Missing { reason }
                | BundleLayoutSnapshot::Invalid { reason } => {
                    bail!("observing app bundle layout failed: {reason}");
                }
            };

        if let ObservedAppLayout::XcloomTwoLayer {
            ref code_dylib_rel_path,
        } = *observed_layout
            && (injection_target_rel != launch_executable_rel
                || injection_target_rel == code_image_rel)
        {
            bail!(
                "two-layer .dev bundle must inject runtime dylibs into thin launch stub '{}', never into code dylib '{code_dylib_rel_path}'",
                path_to_slash_string(&launch_executable_rel)
            );
        }

        let injects_ios_device_runtime = input.runtime_payloads.iter().any(|rt| {
            parse_macho_build_versions(&rt.bytes)
                .is_ok_and(|bvs| bvs.iter().any(|bv| bv.platform_id == PLATFORM_IOS))
        });
        if injects_ios_device_runtime {
            let platform_problems = check_snapshot_device_platform(snapshot);
            if !platform_problems.is_empty() {
                bail!(
                    "refusing to inject iOS device runtime dylib into simulator bundle tree: {}",
                    platform_problems.join("; ")
                );
            }
        }

        let (fw_rel_dir, install_prefix) = if snapshot.is_macos_bundle {
            (
                PathBuf::from("Contents/Frameworks"),
                "@executable_path/../Frameworks",
            )
        } else {
            (PathBuf::from("Frameworks"), "@executable_path/Frameworks")
        };

        for rt in &input.runtime_payloads {
            let fname = validate_safe_single_component(
                &rt.bundle_filename,
                "inject_runtime_dylibs bundle_filename",
                None,
            )?;
            let dst_rel = fw_rel_dir.join(&fname);
            let dst_slash = path_to_slash_string(&dst_rel);
            let code_slash = path_to_slash_string(&code_image_rel);
            if matches!(observed_layout, ObservedAppLayout::XcloomTwoLayer { .. })
                && dst_slash.eq_ignore_ascii_case(&code_slash)
            {
                bail!(
                    "runtime dylib destination '{dst_slash}' collides with two-layer Gen-0 code dylib '{code_slash}'"
                );
            }
            runtime_injections.push(PlannedRuntimeInjection {
                dst_rel,
                install_name: format!("{install_prefix}/{fname}"),
                bundle_filename: fname,
                injection_target_rel: injection_target_rel.clone(),
                bytes: Arc::clone(&rt.bytes),
            });
        }

        // Preflight Mach-O headerpad headroom right inside pure Stage 2 so tight targets
        // or non-zero slack bytes fail closed before Stage 3 mutates disk.
        let install_names: Vec<&str> = runtime_injections
            .iter()
            .map(|r| r.install_name.as_str())
            .collect();
        let target_label = path_to_slash_string(&injection_target_rel);
        let headroom = snapshot.injection_target_headerpad.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "runtime injection target '{target_label}' Mach-O headerpad was not inspected; cannot verify LC_LOAD_DYLIB headroom before mutating bundle"
            )
        })?;
        if let ObservedAppLayout::XcloomTwoLayer {
            ref code_dylib_rel_path,
        } = *observed_layout
        {
            let code_basename = code_dylib_rel_path
                .rsplit('/')
                .next()
                .unwrap_or(code_dylib_rel_path.as_str());
            let code_suffix = format!("/{code_basename}");
            for slice in &headroom.slices {
                if let Some(bad_load) = slice.existing_dylib_loads.iter().find(|load| {
                    load.eq_ignore_ascii_case(code_dylib_rel_path.as_str())
                        || load.eq_ignore_ascii_case(code_basename)
                        || (load.len() >= code_suffix.len()
                            && load
                                .get(load.len() - code_suffix.len()..)
                                .is_some_and(|tail| tail.eq_ignore_ascii_case(&code_suffix)))
                }) {
                    bail!(
                        "two-layer .dev thin stub '{target_label}' statically links Gen-0 code dylib '{bad_load}'; thin stub must have zero LC_LOAD_DYLIB to '{code_dylib_rel_path}'"
                    );
                }
            }
        }
        let pad_check = headroom.check_install_names(&install_names)?;
        if !pad_check.fits {
            if let Some(nz_off) = pad_check.nonzero_pad_offset {
                let reserved_end =
                    pad_check.injection_start_offset + pad_check.post_strip_required_bytes;
                bail!(
                    "non-zero bytes found in Mach-O headerpad of '{target_label}' at offset {nz_off:#x} (within required injection region {:#x}..{reserved_end:#x}); refusing to overwrite existing data. Relink with -Wl,-headerpad_max_install_names or pass --no-runtime",
                    pad_check.injection_start_offset,
                );
            }
            let kernel_install_name = runtime_injections
                .iter()
                .find(|r| r.bundle_filename == super::prebuilt_runtime::HOT_KERNEL_DYLIB_NAME)
                .map(|r| r.install_name.as_str());
            let no_overlay_hint = if install_names.len() > 1
                && let Some(kernel_name) = kernel_install_name
                && headroom
                    .check_install_names(&[kernel_name])
                    .is_ok_and(|k| k.fits)
            {
                ", or pass --no-overlay to inject only the kernel dylib"
            } else {
                ""
            };
            let suggested_pad = pad_check
                .post_strip_required_bytes
                .next_power_of_two()
                .max(0x80);
            bail!(
                "insufficient Mach-O header padding in '{target_label}' to inject {} runtime dylib(s) ({}): {} bytes usable ({} bytes post-strip including {}-byte LC_CODE_SIGNATURE reserve), need {} bytes ({} bytes post-strip). Relink with -Wl,-headerpad,{suggested_pad:#x} or -Wl,-headerpad_max_install_names, or pass --no-runtime{no_overlay_hint}",
                install_names.len(),
                install_names.join(", "),
                pad_check.available_bytes,
                pad_check.post_strip_available_bytes,
                pad_check.reserve_bytes,
                pad_check.required_bytes,
                pad_check.post_strip_required_bytes,
            );
        }
    }

    // 6. Initialize working Info.plist map (root + nested + other profiled bundles) and apply
    //    overlay Google Sign-In URL scheme syncs purely before URL scheme prefixing.
    let production_schemes = registered_url_schemes(&snapshot.root_info.dict);
    let mut bundle_plists: BTreeMap<PathBuf, BundlePlistWork> = BTreeMap::new();
    bundle_plists.insert(
        PathBuf::new(),
        BundlePlistWork {
            rel_path: snapshot.root_info.rel_path.clone(),
            format: snapshot.root_info.format,
            orig: snapshot.root_info.dict.clone(),
            current: snapshot.root_info.dict.clone(),
        },
    );
    for nested in &snapshot.nested_bundles {
        bundle_plists.insert(
            nested.rel_dir.clone(),
            BundlePlistWork {
                rel_path: nested.info_plist.rel_path.clone(),
                format: nested.info_plist.format,
                orig: nested.info_plist.dict.clone(),
                current: nested.info_plist.dict.clone(),
            },
        );
    }
    for other in &snapshot.other_profiled_bundles {
        if let Some(ref ip) = other.info_plist {
            bundle_plists.insert(
                other.rel_dir.clone(),
                BundlePlistWork {
                    rel_path: ip.rel_path.clone(),
                    format: ip.format,
                    orig: ip.dict.clone(),
                    current: ip.dict.clone(),
                },
            );
        }
    }

    let mut overlay_copies = Vec::with_capacity(input.overlays.len());
    let overlay_report = if input.overlays.is_empty() {
        None
    } else {
        let mut replaced = Vec::with_capacity(input.overlays.len());
        let mut url_scheme_syncs = Vec::new();
        for entry in &input.overlays {
            if let Some(ref sync) = entry.google_client_id_sync {
                let work = bundle_plists
                    .get_mut(&entry.containing_bundle_rel)
                    .ok_or_else(|| {
                        let label = entry.containing_bundle_rel.join("Info.plist");
                        anyhow::anyhow!(
                            "{} is not a regular file; the Google Sign-In URL scheme cannot be synced",
                            label.display()
                        )
                    })?;
                let changed = sync_google_url_scheme(
                    &mut work.current,
                    sync.old_client_id.as_deref(),
                    &sync.new_client_id,
                );
                let label = entry.containing_bundle_rel.join("Info.plist");
                for old in changed {
                    url_scheme_syncs.push(format!(
                        "{}: {old} -> {}",
                        label.display(),
                        sync.new_client_id
                    ));
                }
            }
            overlay_copies.push(PlannedOverlayCopy {
                source_path: entry.source_path.clone(),
                dest_rel: entry.on_disk_rel.clone(),
                dest_label: entry.dest_label.clone(),
                preloaded_bytes: entry.preloaded_bytes.clone(),
            });
            replaced.push(entry.dest_label.clone());
        }
        Some(OverlayReport {
            replaced,
            url_scheme_syncs,
        })
    };

    // 7. Compute root Info.plist mutations (bundle ID, display name, URL schemes, pairing keys,
    //    register_url_schemes, stripped entitlements, mic/camera usage, MinimumOSVersion bump).
    let fallback_name = input
        .fallback_display_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(snapshot.bundle_stem.as_str());
    let (new_display, collected_schemes, preserved_url_schemes) = {
        let root_work = bundle_plists
            .get_mut(Path::new(""))
            .expect("root Info.plist entry always present");
        let root_dict = &mut root_work.current;

        root_dict.insert(
            "CFBundleIdentifier".into(),
            Value::String(new_root_id.clone()),
        );

        let raw_display = root_dict
            .get("CFBundleDisplayName")
            .and_then(Value::as_string)
            .or_else(|| root_dict.get("CFBundleName").and_then(Value::as_string))
            .unwrap_or(fallback_name)
            .to_string();
        let new_display =
            if !opts.display_suffix.is_empty() && !raw_display.ends_with(&opts.display_suffix) {
                format!("{raw_display}{}", opts.display_suffix)
            } else {
                raw_display
            };
        root_dict.insert(
            "CFBundleDisplayName".into(),
            Value::String(new_display.clone()),
        );

        if let Some(raw_bundle_name) = root_dict
            .get("CFBundleName")
            .and_then(Value::as_string)
            .map(str::to_string)
        {
            let new_bname = if !opts.display_suffix.is_empty()
                && !raw_bundle_name.ends_with(&opts.display_suffix)
            {
                format!("{raw_bundle_name}{}", opts.display_suffix)
            } else {
                raw_bundle_name
            };
            root_dict.insert("CFBundleName".into(), Value::String(new_bname));
        }

        let mut collected_schemes = Vec::new();
        let mut preserved_url_schemes = Vec::new();
        if let Some(Value::Array(url_types)) = root_dict.get_mut("CFBundleURLTypes") {
            for item in url_types.iter_mut() {
                let Some(type_dict) = item.as_dictionary_mut() else {
                    continue;
                };
                let Some(Value::Array(schemes)) = type_dict.get_mut("CFBundleURLSchemes") else {
                    continue;
                };
                for scheme_val in schemes.iter_mut() {
                    if let Value::String(s) = scheme_val {
                        if !opts.url_scheme_prefix.is_empty()
                            && !s.is_empty()
                            && !s.starts_with(&opts.url_scheme_prefix)
                            && !scheme_listed(&opts.register_url_schemes, s)
                        {
                            let owner = third_party_url_scheme_owner(s);
                            if scheme_listed(&opts.url_scheme_exclude, s) {
                                preserved_url_schemes.push(s.clone());
                            } else if owner.is_some() && !scheme_listed(&opts.url_scheme_include, s)
                            {
                                if scheme_listed(&production_schemes, s) {
                                    warnings.push(format!(
                                        "kept third-party callback URL scheme `{s}` ({}) unchanged; the .dev app and the production app both register it, so iOS may hand the login callback to either. Pass `--url-scheme-include {s}` to rename it",
                                        owner.unwrap_or("third-party SDK")
                                    ));
                                }
                                preserved_url_schemes.push(s.clone());
                            } else {
                                *s = format!("{}{}", opts.url_scheme_prefix, s);
                            }
                        }
                        collected_schemes.push(s.clone());
                    }
                }
            }
        }

        for (raw_key, raw_val) in &opts.tunnel_pairing_plist {
            root_dict.insert(
                raw_key.trim().to_string(),
                Value::String(raw_val.trim().to_string()),
            );
        }
        register_url_schemes(root_dict, &opts.register_url_schemes)?;
        if !opts.stripped_entitlements.is_empty() {
            root_dict.insert(
                install_mode::PLIST_KEY_STRIPPED_ENTITLEMENTS.into(),
                Value::Array(
                    opts.stripped_entitlements
                        .iter()
                        .map(|s| Value::String(s.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(ref mic_desc) = opts.inject_mic_usage_description {
            let trimmed = mic_desc.trim();
            if !trimmed.is_empty() {
                root_dict.insert(
                    "NSMicrophoneUsageDescription".into(),
                    Value::String(trimmed.to_string()),
                );
            }
        }
        if let Some(ref camera_desc) = opts.inject_camera_usage_description {
            let trimmed = camera_desc.trim();
            let app_has_one = root_dict
                .get("NSCameraUsageDescription")
                .and_then(Value::as_string)
                .is_some_and(|s| !s.trim().is_empty());
            if !trimmed.is_empty() && !app_has_one {
                root_dict.insert(
                    "NSCameraUsageDescription".into(),
                    Value::String(trimmed.to_string()),
                );
            }
        }
        if let Some(ref bumped_min_os) = min_os_preflight.bumped_dev_min_ios {
            root_dict.insert(
                "MinimumOSVersion".into(),
                Value::String(bumped_min_os.clone()),
            );
        }
        (new_display, collected_schemes, preserved_url_schemes)
    };

    // 8. Compute nested bundle IDs and Info.plist companion rewrites (parents before children).
    let mut new_id_by_rel: BTreeMap<PathBuf, String> = BTreeMap::new();
    new_id_by_rel.insert(PathBuf::new(), new_root_id.clone());
    let mut nested_bundle_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut planned_nested_order: Vec<(PathBuf, String)> =
        Vec::with_capacity(snapshot.nested_bundles.len());

    for nested in &snapshot.nested_bundles {
        let parent_new_id = new_id_by_rel
            .get(&nested.parent_rel_dir)
            .map(String::as_str)
            .unwrap_or(new_root_id.as_str());
        let (required_parent, new_id) = resolve_nested_bundle_id(
            nested.kind,
            &nested.raw_bundle_id,
            &nested.rel_dir,
            parent_new_id,
            &base_root_id,
            &new_root_id,
        );
        if let Some(work) = bundle_plists.get_mut(&nested.rel_dir) {
            work.current = rewrite_nested_info_plist_dict(
                &work.current,
                &NestedPlistRewrite {
                    kind: nested.kind,
                    new_id: &new_id,
                    parent_new_id: &required_parent,
                    in_watch_app: nested.in_watch_app,
                    base_root_id: &base_root_id,
                    new_root_id: &new_root_id,
                },
            );
        }
        nested_bundle_ids.insert(path_to_slash_string(&nested.rel_dir), new_id.clone());
        new_id_by_rel.insert(nested.rel_dir.clone(), new_id.clone());
        planned_nested_order.push((nested.rel_dir.clone(), new_id));
    }

    // Collect all planned plist writes deterministically (root first, then nested sorted).
    let mut plist_writes = Vec::with_capacity(bundle_plists.len());
    for work in bundle_plists.into_values() {
        let mutated = work.current != work.orig;
        plist_writes.push(PlannedPlistWrite {
            rel_path: work.rel_path,
            dict: work.current,
            format: work.format,
            mutated,
        });
    }

    // 9. Plan provisioning profile assignment and stale-profile cleanup (main + every nested).
    let bundle_id_changed = new_root_id != raw_root_id || new_root_id != base_root_id;
    let should_clean_stale = bundle_id_changed || !all_profiles.is_empty();
    let pick_idx = |bid: &str| -> Option<usize> {
        let chosen =
            select_profile_for_at(&all_profiles, &effective_team, bid, Some(input.now_unix))?;
        all_profiles.iter().position(|pm| std::ptr::eq(pm, chosen))
    };

    let mut bundle_profile_idx: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let root_idx = if input.main_profile.is_some() {
        Some(0)
    } else {
        pick_idx(&new_root_id)
    };
    if let Some(i) = root_idx {
        bundle_profile_idx.insert(PathBuf::new(), i);
    }

    let mut profile_actions = Vec::with_capacity(1 + snapshot.nested_bundles.len());
    let root_profile_action = plan_profile_action(
        Path::new(""),
        &snapshot.root_embedded_profile,
        &new_root_id,
        &effective_team,
        root_idx.map(|i| &all_profiles[i]),
        should_clean_stale,
    );
    let root_profile_kept = root_profile_action.action == ProfileAction::Keep;
    profile_actions.push(root_profile_action);

    for (nested, (nested_rel, nested_bid)) in snapshot
        .nested_bundles
        .iter()
        .zip(planned_nested_order.iter())
    {
        let idx = pick_idx(nested_bid);
        if let Some(i) = idx {
            bundle_profile_idx.insert(nested_rel.clone(), i);
        } else if !all_profiles.is_empty() {
            warnings.push(format!(
                "no provisioning profile covers {nested_bid} ({}); devices will refuse to install it until you pass `--extension-profile <profile for {}{nested_bid}>`",
                nested_rel.display(),
                if effective_team.is_empty() {
                    String::new()
                } else {
                    format!("{effective_team}.")
                }
            ));
        }
        profile_actions.push(plan_profile_action(
            nested_rel,
            &nested.embedded_profile,
            nested_bid,
            &effective_team,
            idx.map(|i| &all_profiles[i]),
            should_clean_stale,
        ));
    }

    // 10. Plan icon badging operations.
    let icon_badges = match normalized_badge_label {
        Some(label) => snapshot
            .icon_rel_paths
            .iter()
            .map(|rel_path| PlannedIconBadge {
                rel_path: rel_path.clone(),
                label: label.clone(),
            })
            .collect(),
        None => Vec::new(),
    };

    // 11. Build compiled entitlements map (empty when neither signing nor provisioning).
    let compiled_entitlements: CompiledEntitlements =
        if input.signing.requested || !all_profiles.is_empty() {
            snapshot
                .signable_items
                .iter()
                .filter(|item| item.kind.is_app_or_extension())
                .map(|item| (item.rel_path.clone(), item.compiled_entitlements.clone()))
                .collect()
        } else {
            CompiledEntitlements::new()
        };

    // 12. Plan signing order (deepest nested first, host app last) and entitlement resolution.
    let signing_plan = if input.signing.requested {
        if let Some(ref leaf_der) = input.signing.leaf_cert_der {
            let kept_embedded_prof = if root_profile_kept {
                match &snapshot.root_embedded_profile.state {
                    EmbeddedProfileState::Present { parsed: Ok(pm), .. } => Some(pm.as_ref()),
                    _ => None,
                }
            } else {
                None
            };
            let main_prof = root_idx.map(|i| &all_profiles[i]).or(kept_embedded_prof);
            if let Some(pm) = main_prof
                && !pm.contains_cert_der(leaf_der)
            {
                let leaf_sha256 = hex::encode(Sha256::digest(leaf_der));
                bail!(
                    "signing leaf certificate (sha256={leaf_sha256}) is not listed in main .dev provisioning profile '{}' DeveloperCertificates ({:?}); re-provision or import the matching signing identity before signing",
                    pm.name,
                    pm.cert_sha256s
                );
            }
        }

        let mut all_signables: Vec<SignableItemSnapshot> = snapshot.signable_items.clone();
        let existing_rels: BTreeSet<PathBuf> =
            all_signables.iter().map(|s| s.rel_path.clone()).collect();
        for inj in &runtime_injections {
            if !existing_rels.contains(&inj.dst_rel) {
                all_signables.push(SignableItemSnapshot {
                    rel_path: inj.dst_rel.clone(),
                    kind: SignableItemKind::Dylib,
                    bundle_id: None,
                    compiled_entitlements: Dictionary::new(),
                });
            }
        }

        let root_rename =
            bundle_id_changed.then_some((base_root_id.as_str(), new_root_id.as_str()));
        let shared_data_warning = |rel_label: &str, signed: &Dictionary| -> Option<String> {
            if !matches!(
                opts.entitlements_policy,
                EntitlementsPolicy::Verify | EntitlementsPolicy::Auto
            ) || opts.bundle_id_suffix.is_empty()
            {
                return None;
            }
            let shared = shared_data_entitlement_summary(signed);
            (!shared.is_empty()).then(|| {
                format!(
                    "{rel_label} keeps the production data entitlements {}; if the profile grants them the .dev build shares that Keychain / App Group / iCloud data with the production app (use `--entitlements rewrite` or `--entitlements strip` to separate it)",
                    shared.join(", ")
                )
            })
        };

        let mut entitlements_by_rel = BTreeMap::new();
        let mut entitlement_changes = Vec::new();
        let mut signing_order = Vec::with_capacity(all_signables.len());

        for item in &all_signables {
            let item_bid = new_id_by_rel
                .get(&item.rel_path)
                .map(String::as_str)
                .or(item.bundle_id.as_deref())
                .unwrap_or(new_root_id.as_str())
                .to_string();
            let rel_label = if item.rel_path.as_os_str().is_empty() {
                "main app".to_string()
            } else {
                item.rel_path.display().to_string()
            };
            let profile = bundle_profile_idx
                .get(&item.rel_path)
                .filter(|_| item.kind.is_app_or_extension())
                .map(|&i| &all_profiles[i]);
            let decided = signed_entitlements_for(&BundleEntitlementsInput {
                compiled: &item.compiled_entitlements,
                profile,
                policy: opts.entitlements_policy,
                bundle_id_suffix: &opts.bundle_id_suffix,
                team_id: &effective_team,
                bundle_id: &item_bid,
                root_rename,
                is_macos: snapshot.is_macos_bundle,
            });
            entitlement_changes.extend(decided.notes().map(|c| format!("{rel_label}: {c}")));
            warnings.extend(shared_data_warning(&rel_label, &decided.signed));
            if !decided.signed.is_empty() {
                entitlements_by_rel.insert(item.rel_path.clone(), decided.signed);
            }
            signing_order.push(PlannedSignItem {
                depth: item.rel_path.components().count(),
                rel_path: item.rel_path.clone(),
                kind: item.kind,
                bundle_id: item_bid,
            });
        }

        // Deepest nested binaries/frameworks/extensions first, host app (depth 0, `""`) last.
        signing_order.sort_by(|a, b| {
            b.depth
                .cmp(&a.depth)
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });

        let can_skip_if_unchanged_and_valid = input.signing.is_adhoc
            && all_profiles.is_empty()
            && matches!(
                opts.entitlements_policy,
                EntitlementsPolicy::Verify | EntitlementsPolicy::Auto
            );

        Some(PlannedSigning {
            effective_team: effective_team.clone(),
            can_skip_if_unchanged_and_valid,
            signing_order,
            entitlements_by_rel,
            entitlement_changes,
        })
    } else {
        None
    };

    warnings.sort();
    warnings.dedup();

    Ok(SideBySidePlan {
        original_bundle_id: base_root_id,
        bundle_id: new_root_id,
        display_name: new_display,
        effective_team,
        bundle_id_changed,
        url_schemes: collected_schemes,
        preserved_url_schemes,
        nested_bundle_ids,
        plist_writes,
        overlay_copies,
        overlay_report,
        runtime_injections,
        profile_actions,
        icon_badges,
        signing_plan,
        compiled_entitlements,
        warnings,
    })
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
