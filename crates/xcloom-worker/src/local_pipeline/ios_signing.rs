//! Keychain-less iOS physical-device signing for local `xcodebuild` builds.
//!
//! Single owner for deciding when a local `build --platform ios` run can build unsigned
//! (`CODE_SIGNING_ALLOWED=NO`) and sign the resulting `.app` (plus nested `.appex`/Watch/AppClip
//! bundles) via `xcloom-sign` without touching macOS Keychain.

use super::LocalBuildOptions;
use crate::scheme_discovery::bundle_info_plist_path;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::plist_ext::read_plist_preserving_format;

/// True when a local `xcodebuild` `build --platform ios` run should build unsigned
/// (`CODE_SIGNING_ALLOWED=NO`) and sign the `.app` afterwards without macOS Keychain:
/// 1. Explicit Keychain-less inputs (`--p12`, `--cert`+`--key`, or `--profile`) were provided, OR
/// 2. The canonical provisioning cache covers ALL inferred `target_bundle_ids` for `team_id`
///    (preserving Xcode Keychain signing when the cache only covers unrelated bundle IDs or has
///    ambiguous multi-team entries with no resolved team).
pub(crate) fn should_use_keychainless_ios_build_signing(
    opts: &LocalBuildOptions,
    platform: ApplePlatform,
    team_id: &str,
    target_bundle_ids: &[String],
    prov_cache: Option<&Path>,
) -> bool {
    if opts.mode != "build"
        || platform != ApplePlatform::Ios
        || opts.adhoc_inspect
        || opts.security().untrusted_source()
        || opts.remote_cas_config_override.is_some()
    {
        return false;
    }
    if opts.p12_path.is_some()
        || (opts.cert_path.is_some() && opts.key_path.is_some())
        || opts.explicit_profile.is_some()
    {
        return true;
    }
    if target_bundle_ids.is_empty() {
        return false;
    }
    let Some(cr) = prov_cache.filter(|p| p.is_dir()) else {
        return false;
    };
    let team_opt = (!team_id.trim().is_empty()).then(|| team_id.trim().to_string());
    for ch in [
        xcloom_sign::profile::ProfileChannel::Development,
        xcloom_sign::profile::ProfileChannel::AdHoc,
    ] {
        let req = xcloom_asc::LocalSigningResolveRequest {
            cache_root: cr.to_path_buf(),
            team_id: team_opt.clone(),
            channel: ch,
            bundle_ids: target_bundle_ids.to_vec(),
            required_device_udid: None,
            entitlements_by_bundle_id: BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        };
        if xcloom_asc::resolve_local_signing_bundle_readonly(&req).is_ok() {
            return true;
        }
    }
    false
}

fn read_bundle_identifier(bundle_dir: &Path) -> Result<String> {
    let info_path = bundle_info_plist_path(bundle_dir);
    let (dict, _) = read_plist_preserving_format(&info_path)
        .with_context(|| format!("reading {}", info_path.display()))?;
    let bid = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("missing CFBundleIdentifier in {}", info_path.display()))?;
    Ok(bid.to_string())
}

fn load_compiled_entitlements_for_bundle(
    bundle_path: &Path,
    bundle_id: &str,
    project_entitlements: &BTreeMap<String, plist::Dictionary>,
    derived_data_dir: Option<&Path>,
    configuration: &str,
) -> plist::Dictionary {
    // Prefer authoritative Xcode/project entitlements over the executable's embedded signature
    // blob so re-signing on a `product_reuse` hit with a wider profile does not stay stuck on a
    // previously-narrowed signature.
    let archived_xcent = bundle_path.join("archived-expanded-entitlements.xcent");
    if archived_xcent.is_file()
        && let Ok(dict) = xcloom_sign::load_entitlements_plist_file(&archived_xcent)
        && !dict.is_empty()
    {
        return dict;
    }
    let cfg_trim = configuration.trim();
    if let Some(dd) = derived_data_dir
        && !cfg_trim.is_empty()
        && let Some(bundle_name) = bundle_path.file_name().and_then(|s| s.to_str())
    {
        let expected_cfg_dir = format!("{cfg_trim}-iphoneos");
        let target_xcent = format!("{bundle_name}.xcent");
        let inter_root = dd.join("Build").join("Intermediates.noindex");
        if inter_root.is_dir() {
            let mut stack = vec![(inter_root, 0usize, false)];
            while let Some((dir, depth, in_expected_cfg)) = stack.pop() {
                if depth > 6 {
                    continue;
                }
                if let Ok(rd) = fs::read_dir(&dir) {
                    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                    entries.sort();
                    for p in entries {
                        if p.is_file()
                            && in_expected_cfg
                            && p.file_name().and_then(|s| s.to_str()) == Some(target_xcent.as_str())
                            && let Ok(dict) = xcloom_sign::load_entitlements_plist_file(&p)
                            && !dict.is_empty()
                        {
                            return dict;
                        }
                        if p.is_dir() {
                            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                            let child_in_cfg = in_expected_cfg || name == expected_cfg_dir;
                            // Skip sibling configuration/platform folders (e.g. `Release-iphoneos`,
                            // `Debug-iphonesimulator`) so unrelated `.xcent` files never leak in.
                            if !in_expected_cfg
                                && (name.ends_with("-iphoneos")
                                    || name.ends_with("-iphonesimulator")
                                    || name.ends_with("-maccatalyst"))
                                && name != expected_cfg_dir
                            {
                                continue;
                            }
                            stack.push((p, depth + 1, child_in_cfg));
                        }
                    }
                }
            }
        }
    }
    if let Some(ent) = project_entitlements.get(bundle_id)
        && !ent.is_empty()
    {
        return ent.clone();
    }
    let embedded = xcloom_sign::read_bundle_embedded_entitlements(bundle_path);
    if !embedded.is_empty() {
        return embedded;
    }
    plist::Dictionary::new()
}

fn load_profiles_from_paths_and_dirs(
    explicit_paths: &[PathBuf],
    search_dirs: &[PathBuf],
) -> Result<Vec<xcloom_sign::ProvisioningProfileMeta>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for p in explicit_paths {
        if seen.insert(p.clone()) {
            out.push(xcloom_sign::ProvisioningProfileMeta::from_file(p)?);
        }
    }
    for dir in search_dirs {
        if let Ok(rd) = fs::read_dir(dir) {
            let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(ext, "mobileprovision" | "provisionprofile")
                    && seen.insert(p.clone())
                    && let Ok(pm) = xcloom_sign::ProvisioningProfileMeta::from_file(&p)
                {
                    out.push(pm);
                }
            }
        }
    }
    Ok(out)
}

struct ResolvedIosSigningPlan {
    bundles: Vec<(PathBuf, String)>,
    resolved_team: String,
    material: xcloom_sign::SigningMaterial,
    leaf_cert_sha256: String,
    profiles_by_bundle_id: BTreeMap<String, xcloom_sign::ProvisioningProfileMeta>,
    ent_map: BTreeMap<PathBuf, plist::Dictionary>,
}

fn leaf_cert_sha256_of(material: &xcloom_sign::SigningMaterial) -> Result<String> {
    let cert_der = match material {
        xcloom_sign::SigningMaterial::Certificate { certs_der, .. } => certs_der
            .first()
            .context("signing material contains no leaf certificate")?
            .as_slice(),
        xcloom_sign::SigningMaterial::AdHoc => bail!("expected non-adhoc signing material"),
    };
    Ok(xcloom_core::sha256_hex(cert_der))
}

fn resolve_with_explicit_material(
    mat: xcloom_sign::SigningMaterial,
    bundle_ids: &[String],
    opts: &LocalBuildOptions,
    team_opt: Option<&str>,
    prov_cache: Option<&Path>,
    now_unix: i64,
) -> Result<(
    String,
    xcloom_sign::SigningMaterial,
    BTreeMap<String, xcloom_sign::ProvisioningProfileMeta>,
)> {
    use xcloom_sign::profile::{select_best_profile, ProfileChannel, ProfileSelectionCriteria};
    use xcloom_sign::{ProvisioningProfileMeta, SigningMaterial};

    let cert_der = match &mat {
        SigningMaterial::Certificate { certs_der, .. } => certs_der
            .first()
            .context("signing material contains no leaf certificate")?
            .as_slice(),
        SigningMaterial::AdHoc => bail!("expected non-adhoc signing material"),
    };
    let cert_sha256 = xcloom_core::sha256_hex(cert_der);
    let cert_team = xcloom_sign::der_cms::extract_x509_cert_details(cert_der)
        .ok()
        .and_then(|d| d.team_id);
    let eff_team = team_opt
        .map(str::to_string)
        .or(cert_team)
        .unwrap_or_default();

    let mut matched = BTreeMap::new();
    let mut derived_team = eff_team;
    let mut explicit_paths = opts.extension_profiles.clone();
    let mut explicit_channel: Option<ProfileChannel> = None;

    if let Some(ref ep) = opts.explicit_profile {
        let explicit_pm = ProvisioningProfileMeta::from_file(ep)?;
        if explicit_pm.is_expired_at(now_unix) {
            bail!(
                "explicit provisioning profile '{}' ({}) is expired",
                explicit_pm.name,
                ep.display()
            );
        }
        if !explicit_pm.matches_bundle_id(&bundle_ids[0]) {
            bail!(
                "explicit provisioning profile '{}' (app ID '{}') does not match app bundle ID '{}'",
                explicit_pm.name,
                explicit_pm.app_id_pattern,
                bundle_ids[0]
            );
        }
        if !explicit_pm.contains_cert_sha256(&cert_sha256) {
            bail!(
                "explicit provisioning profile '{}' ({}) does not authorize the provided signing certificate (SHA-256 {})",
                explicit_pm.name,
                ep.display(),
                cert_sha256
            );
        }
        if !derived_team.is_empty()
            && !explicit_pm.team_id.is_empty()
            && explicit_pm.team_id != derived_team
        {
            bail!(
                "explicit provisioning profile '{}' belongs to team '{}', which does not match expected team '{}'",
                explicit_pm.name,
                explicit_pm.team_id,
                derived_team
            );
        }
        if derived_team.is_empty() && !explicit_pm.team_id.is_empty() {
            derived_team = explicit_pm.team_id.clone();
        }
        explicit_channel = Some(explicit_pm.profile_channel);
        matched.insert(bundle_ids[0].clone(), explicit_pm);
        explicit_paths.insert(0, ep.clone());
    }

    let remaining_bids: &[String] = if explicit_channel.is_some() {
        &bundle_ids[1..]
    } else {
        bundle_ids
    };
    if !remaining_bids.is_empty() {
        let mut search_dirs = opts.profile_search_dirs.clone();
        if let Some(cr) = prov_cache
            && !derived_team.is_empty()
        {
            let tdir = cr.join(&derived_team);
            if tdir.is_dir() && !search_dirs.contains(&tdir) {
                search_dirs.push(tdir);
            }
        }
        let candidates = load_profiles_from_paths_and_dirs(&explicit_paths, &search_dirs)?;
        let channels: Vec<ProfileChannel> = match explicit_channel {
            Some(ch) => vec![ch],
            None => vec![ProfileChannel::Development, ProfileChannel::AdHoc],
        };
        for bid in remaining_bids {
            let mut found: Option<ProvisioningProfileMeta> = None;
            for &ch in &channels {
                let criteria = ProfileSelectionCriteria {
                    bundle_id: bid,
                    channel: Some(ch),
                    cert_sha256: Some(cert_sha256.as_str()),
                    team_id: (!derived_team.is_empty()).then_some(derived_team.as_str()),
                    required_udids: &[],
                    now_unix: Some(now_unix),
                    min_remaining_secs: 0,
                };
                if let Some(pm) = select_best_profile(&candidates, &criteria) {
                    if derived_team.is_empty() && !pm.team_id.is_empty() {
                        derived_team = pm.team_id.clone();
                    }
                    found = Some(pm.clone());
                    break;
                }
            }
            let pm = found.with_context(|| {
                format!(
                    "no matching provisioning profile found for bundle '{bid}' (pass `--profile` or run `xcloom provision --bundle-id {bid} --profile-type ios-app-development`)"
                )
            })?;
            matched.insert(bid.clone(), pm);
        }
    }
    Ok((derived_team, mat, matched))
}

fn resolve_with_explicit_profile(
    ep: &Path,
    bundle_ids: &[String],
    opts: &LocalBuildOptions,
    team_opt: Option<&str>,
    prov_cache: Option<&Path>,
    now_unix: i64,
) -> Result<(
    String,
    xcloom_sign::SigningMaterial,
    BTreeMap<String, xcloom_sign::ProvisioningProfileMeta>,
)> {
    use xcloom_sign::profile::{select_best_profile, ProfileSelectionCriteria};
    use xcloom_sign::ProvisioningProfileMeta;

    let cr = prov_cache.context(
        "provisioning cache directory unavailable to match a cached certificate for `--profile`",
    )?;
    let explicit_pm = ProvisioningProfileMeta::from_file(ep)?;
    if explicit_pm.is_expired_at(now_unix) {
        bail!(
            "explicit provisioning profile '{}' ({}) is expired",
            explicit_pm.name,
            ep.display()
        );
    }
    if !explicit_pm.matches_bundle_id(&bundle_ids[0]) {
        bail!(
            "explicit provisioning profile '{}' (app ID '{}') does not match app bundle ID '{}'",
            explicit_pm.name,
            explicit_pm.app_id_pattern,
            bundle_ids[0]
        );
    }
    let (matched_team, mat) =
        match xcloom_asc::match_cached_cert_for_explicit_profile(cr, team_opt, &explicit_pm)? {
            xcloom_asc::ExplicitProfileStoreLookup::Matched { team_id, material } => {
                (team_id, material)
            }
            xcloom_asc::ExplicitProfileStoreLookup::Mismatched { detail } => bail!("{detail}"),
            xcloom_asc::ExplicitProfileStoreLookup::Missing
            | xcloom_asc::ExplicitProfileStoreLookup::ReadOnlyDefer => bail!(
                "no cached signing certificate in {} matches explicit profile '{}'",
                cr.display(),
                explicit_pm.name
            ),
        };
    let cert_sha256 = leaf_cert_sha256_of(&mat)?;
    let mut search_dirs = opts.profile_search_dirs.clone();
    let tdir = cr.join(&matched_team);
    if tdir.is_dir() && !search_dirs.contains(&tdir) {
        search_dirs.push(tdir);
    }
    let mut explicit_paths = opts.extension_profiles.clone();
    explicit_paths.insert(0, ep.to_path_buf());
    let candidates = load_profiles_from_paths_and_dirs(&explicit_paths, &search_dirs)?;
    let mut matched = BTreeMap::new();
    matched.insert(bundle_ids[0].clone(), explicit_pm);
    for bid in bundle_ids.iter().skip(1) {
        let criteria = ProfileSelectionCriteria {
            bundle_id: bid,
            channel: Some(matched[&bundle_ids[0]].profile_channel),
            cert_sha256: Some(cert_sha256.as_str()),
            team_id: Some(matched_team.as_str()),
            required_udids: &[],
            now_unix: Some(now_unix),
            min_remaining_secs: 0,
        };
        let pm = select_best_profile(&candidates, &criteria).with_context(|| {
            format!("no matching provisioning profile found for extension bundle '{bid}'")
        })?;
        matched.insert(bid.clone(), pm.clone());
    }
    Ok((matched_team, mat, matched))
}

fn resolve_from_cached_store(
    bundle_ids: &[String],
    opts: &LocalBuildOptions,
    team_opt: Option<&str>,
    prov_cache: Option<&Path>,
) -> Result<(
    String,
    xcloom_sign::SigningMaterial,
    BTreeMap<String, xcloom_sign::ProvisioningProfileMeta>,
)> {
    use xcloom_sign::profile::ProfileChannel;
    use xcloom_sign::ProvisioningProfileMeta;

    let cr = prov_cache.context(
        "no provisioning cache directory available for Keychain-less iOS device signing",
    )?;
    let mut last_err: Option<anyhow::Error> = None;
    let mut resolved_opt = None;
    for ch in [ProfileChannel::Development, ProfileChannel::AdHoc] {
        let req = xcloom_asc::LocalSigningResolveRequest {
            cache_root: cr.to_path_buf(),
            team_id: team_opt.map(str::to_string),
            channel: ch,
            bundle_ids: bundle_ids.to_vec(),
            required_device_udid: None,
            entitlements_by_bundle_id: BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        };
        match xcloom_asc::resolve_local_signing_bundle(&req) {
            Ok(res) => {
                resolved_opt = Some(res);
                break;
            }
            Err(e) => {
                if e.downcast_ref::<xcloom_asc::AmbiguousTeamError>().is_some()
                    || xcloom_asc::is_signing_manifest_corrupt(&e)
                {
                    return Err(e);
                }
                last_err = Some(e);
            }
        }
    }
    let resolved = resolved_opt.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            anyhow::anyhow!(
                "no cached iOS device signing credentials found in {}",
                cr.display()
            )
        })
    })?;
    let mat = resolved.load_signing_material(opts.cert_chain_path.as_deref())?;
    let matched: BTreeMap<String, ProvisioningProfileMeta> = resolved
        .profiles_by_bundle_id
        .into_iter()
        .map(|(bid, m)| (bid, m.meta))
        .collect();
    Ok((resolved.team_id, mat, matched))
}

fn resolve_ios_signing_plan(
    app_path: &Path,
    opts: &LocalBuildOptions,
    team_hint: &str,
    prov_cache: Option<&Path>,
    project_entitlements: &BTreeMap<String, plist::Dictionary>,
    derived_data_dir: Option<&Path>,
    configuration: &str,
) -> Result<ResolvedIosSigningPlan> {
    use xcloom_sign::{
        signed_entitlements_for, BundleEntitlementsInput, EntitlementsPolicy, SigningMaterial,
    };

    let mut bundles = vec![(app_path.to_path_buf(), read_bundle_identifier(app_path)?)];
    bundles.extend(xcloom_pack::ota::nested_bundles::collect_nested_bundles_strict(app_path)?);
    let bundle_ids: Vec<String> = bundles.iter().map(|(_, bid)| bid.clone()).collect();
    let team_opt = (!team_hint.trim().is_empty()).then_some(team_hint.trim());

    let explicit_material: Option<SigningMaterial> = if let Some(ref p12) = opts.p12_path {
        Some(SigningMaterial::from_p12_file(
            p12,
            &opts.p12_password,
            opts.cert_chain_path.as_deref(),
        )?)
    } else if let (Some(cert), Some(key)) = (&opts.cert_path, &opts.key_path) {
        Some(SigningMaterial::from_files(
            cert,
            key,
            opts.cert_chain_path.as_deref(),
        )?)
    } else {
        None
    };

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let (resolved_team, material, profiles_by_bundle_id) = if let Some(mat) = explicit_material {
        resolve_with_explicit_material(mat, &bundle_ids, opts, team_opt, prov_cache, now_unix)?
    } else if let Some(ref ep) = opts.explicit_profile {
        resolve_with_explicit_profile(ep, &bundle_ids, opts, team_opt, prov_cache, now_unix)?
    } else {
        resolve_from_cached_store(&bundle_ids, opts, team_opt, prov_cache)?
    };

    let leaf_cert_sha256 = leaf_cert_sha256_of(&material)?;
    let mut ent_map = BTreeMap::new();
    for (bundle_path, bid) in &bundles {
        let pm = profiles_by_bundle_id
            .get(bid)
            .with_context(|| format!("missing resolved provisioning profile for bundle '{bid}'"))?;
        let compiled_ent = load_compiled_entitlements_for_bundle(
            bundle_path,
            bid,
            project_entitlements,
            derived_data_dir,
            configuration,
        );
        let decided = signed_entitlements_for(&BundleEntitlementsInput {
            compiled: &compiled_ent,
            profile: Some(pm),
            policy: EntitlementsPolicy::Auto,
            bundle_id_suffix: "",
            team_id: &resolved_team,
            bundle_id: bid,
            root_rename: None,
            is_macos: false,
        });
        ent_map.insert(bundle_path.clone(), decided.signed);
    }

    Ok(ResolvedIosSigningPlan {
        bundles,
        resolved_team,
        material,
        leaf_cert_sha256,
        profiles_by_bundle_id,
        ent_map,
    })
}

fn bundle_tree_already_matches_plan(plan: &ResolvedIosSigningPlan) -> bool {
    for (bundle_path, bid) in &plan.bundles {
        let Some(pm) = plan.profiles_by_bundle_id.get(bid) else {
            return false;
        };
        let Some(expected_ent) = plan.ent_map.get(bundle_path) else {
            return false;
        };
        let Ok(embedded_bytes) = fs::read(bundle_path.join("embedded.mobileprovision")) else {
            return false;
        };
        if embedded_bytes != pm.raw_bytes {
            return false;
        }
        let Ok(vr) = xcloom_sign::verify_signature_pure(bundle_path) else {
            return false;
        };
        if !vr.valid
            || vr.adhoc
            || vr.team_id != plan.resolved_team
            || vr.signer_cert_sha256.as_deref() != Some(plan.leaf_cert_sha256.as_str())
            || (!vr.slice_signer_cert_sha256s.is_empty()
                && vr
                    .slice_signer_cert_sha256s
                    .iter()
                    .any(|s| s != &plan.leaf_cert_sha256))
        {
            return false;
        }
        if xcloom_sign::read_bundle_embedded_entitlements(bundle_path) != *expected_ent {
            return false;
        }
    }
    true
}

fn apply_ios_signing_plan(app_path: &Path, plan: &ResolvedIosSigningPlan) -> Result<()> {
    for (bundle_path, bid) in &plan.bundles {
        let pm = plan
            .profiles_by_bundle_id
            .get(bid)
            .with_context(|| format!("missing resolved provisioning profile for bundle '{bid}'"))?;
        let embedded = bundle_path.join("embedded.mobileprovision");
        fs::write(&embedded, &pm.raw_bytes).with_context(|| {
            format!("embedding provisioning profile into {}", embedded.display())
        })?;
    }
    xcloom_sign::resign_app_tree_pure(
        app_path,
        &plan.resolved_team,
        &plan.ent_map,
        &plan.material,
    )?;
    Ok(())
}

/// Sign a built physical-device iOS `.app` bundle (and any nested `.appex`/Watch/AppClip bundles)
/// completely without macOS Keychain access using explicit `--p12`/`--cert`+`--key` or cached
/// credentials and provisioning profiles from `<prov_cache>/<team>/`.
pub(crate) fn sign_built_ios_app_keychainless(
    app_path: &Path,
    opts: &LocalBuildOptions,
    team_hint: &str,
    prov_cache: Option<&Path>,
    project_entitlements: &BTreeMap<String, plist::Dictionary>,
    derived_data_dir: Option<&Path>,
    configuration: &str,
) -> Result<String> {
    let plan = resolve_ios_signing_plan(
        app_path,
        opts,
        team_hint,
        prov_cache,
        project_entitlements,
        derived_data_dir,
        configuration,
    )?;
    apply_ios_signing_plan(app_path, &plan)?;
    Ok(plan.resolved_team)
}

/// Ensure a reused physical-device iOS `.app` bundle (and every nested bundle) is signed with the
/// currently resolved Keychain-less credentials, skipping in-place rewrites when the bundle tree
/// already matches (preserving `product_reuse` mtimes / `products_signature`).
///
/// Returns `(resolved_team, did_resign)`.
pub(crate) fn ensure_ios_app_signed_keychainless(
    app_path: &Path,
    opts: &LocalBuildOptions,
    team_hint: &str,
    prov_cache: Option<&Path>,
    project_entitlements: &BTreeMap<String, plist::Dictionary>,
    derived_data_dir: Option<&Path>,
    configuration: &str,
) -> Result<(String, bool)> {
    let plan = resolve_ios_signing_plan(
        app_path,
        opts,
        team_hint,
        prov_cache,
        project_entitlements,
        derived_data_dir,
        configuration,
    )?;
    if bundle_tree_already_matches_plan(&plan) {
        return Ok((plan.resolved_team, false));
    }
    apply_ios_signing_plan(app_path, &plan)?;
    Ok((plan.resolved_team, true))
}

#[cfg(test)]
#[path = "ios_signing_tests.rs"]
mod tests;
