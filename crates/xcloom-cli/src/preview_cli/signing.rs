//! Signing for `xcloom preview`: explicit flags, the cached multi-team signing store, or the local
//! Keychain, checked against the target device; then signs the `.dev` app nested-first.

use super::{PreviewOptions, PreviewSigningBackend};

use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_pack::ota::{
    apply_shared_data_entitlements_policy, prepare_side_by_side_app, signing_leaf_certificate,
    SideBySideOptions, SideBySideReport,
};
use xcloom_sign::keychain_local::discover_local_keychain_signing_plan_for_explicit_profile;
use xcloom_sign::{
    default_local_profile_dirs, discover_local_keychain_signing_plan,
    find_base_bundle_profile_fallback_hint, format_dev_suffix_profile_mismatch_error,
    format_keychain_fallback_notice, load_profiles_with_paths, match_local_keychain_signing,
    match_local_keychain_signing_with_channel, sign_app_tree_with_macos_codesign,
    DiscoveredProfile, LocalKeychainIdentity, LocalKeychainMatch, ProvisioningProfileMeta,
    SigningMaterial,
};

pub(super) fn resolve_explicit_signing(opts: &PreviewOptions) -> Result<Option<SigningMaterial>> {
    if let Some(ref p12_path) = opts.p12 {
        let pw = std::env::var(&opts.p12_password_env).unwrap_or_default();
        return Ok(Some(SigningMaterial::from_p12_file(
            p12_path,
            &pw,
            opts.chain.as_deref(),
        )?));
    }
    match (&opts.cert, &opts.key) {
        (Some(c), Some(k)) => Ok(Some(SigningMaterial::from_files(
            c,
            k,
            opts.chain.as_deref(),
        )?)),
        (Some(_), None) | (None, Some(_)) => {
            bail!("pass both `--cert` and `--key` together, or use `--p12 <keystore.p12>`")
        }
        (None, None) => Ok(None),
    }
}

pub(super) fn format_udid_unprovisioned_error(
    udid: &str,
    prof: &ProvisioningProfileMeta,
    dev_bundle_id: &str,
    team_id: &str,
) -> anyhow::Error {
    let team_flag = if team_id.is_empty() {
        String::new()
    } else {
        format!(" --team-id {team_id}")
    };
    anyhow!(
        "XCLOOM-PREVIEW-UDID-UNPROVISIONED: physical device UDID '{udid}' is not registered in provisioning profile '{}' ({} provisioned device(s)).\n\
         To enable physical-device .dev install without hanging on a rejected install:\n\
         1. Register the UDID and regenerate the development profile:\n\
            xcloom provision --bundle-id {dev_bundle_id} --profile-type ios-app-development --device {udid}:iPhone{team_flag}\n\
         2. On the iPhone, open Settings > Privacy & Security > Developer Mode, turn it on, and complete the device reboot before scanning the OTA QR.",
        prof.name,
        prof.provisioned_udids.len()
    )
}

pub(super) enum ExplicitProfileStoreLookup {
    Matched {
        team_id: String,
        material: SigningMaterial,
    },
    Mismatched {
        detail: String,
    },
    /// Read-only probe encountered a pending legacy flat store or corrupt manifest and deferred
    /// without mutating disk so the authoritative signing resolver fails closed.
    ReadOnlyDefer,
    Missing,
}

fn safe_store_rel_path(team_dir: &Path, raw_name: &str) -> Option<PathBuf> {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute()
        || !p
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    Some(team_dir.join(p))
}

fn read_cached_cert_leaf_der(team_dir: &Path, ce: &xcloom_asc::CachedCertEntry) -> Option<Vec<u8>> {
    let cert_path = safe_store_rel_path(team_dir, &ce.cert_file).unwrap_or_default();
    let key_path = safe_store_rel_path(team_dir, &ce.key_file).unwrap_or_default();
    let p12_path = safe_store_rel_path(team_dir, &ce.p12_file).unwrap_or_default();
    let p12_pw_path = ce
        .p12_password_file
        .as_deref()
        .and_then(|f| safe_store_rel_path(team_dir, f));
    if !(key_path.is_file() || p12_path.is_file()) {
        return None;
    }
    if cert_path.is_file() {
        let raw = fs::read(&cert_path).ok()?;
        return xcloom_sign::der_cms::parse_certificates_pem_or_der(&raw)
            .ok()
            .and_then(|certs| certs.into_iter().next());
    }
    xcloom_asc::provision::store::load_signing_material_from_store_paths(
        &cert_path,
        &key_path,
        &p12_path,
        p12_pw_path.as_deref(),
        None,
    )
    .ok()
    .and_then(|mat| signing_leaf_certificate(&mat).map(|d| d.to_vec()))
}

fn match_cached_cert_for_explicit_profile_inner(
    cache_root: &Path,
    team_hint: Option<&str>,
    explicit_profile: &ProvisioningProfileMeta,
    read_only: bool,
) -> Result<ExplicitProfileStoreLookup> {
    if !cache_root.is_dir() {
        return Ok(ExplicitProfileStoreLookup::Missing);
    }
    if read_only {
        if xcloom_asc::legacy_flat_store_pending(cache_root) {
            return Ok(ExplicitProfileStoreLookup::ReadOnlyDefer);
        }
    } else {
        let _ = xcloom_asc::migrate_legacy_flat_store(cache_root)?;
    }

    let team_id = match team_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (!explicit_profile.team_id.trim().is_empty()).then_some(explicit_profile.team_id.trim())
        }) {
        Some(t) => t.to_string(),
        None => {
            let teams = if read_only {
                xcloom_asc::scan_cached_team_ids(cache_root)?
            } else {
                xcloom_asc::list_cached_team_ids(cache_root)?
            };
            match teams.len() {
                0 => return Ok(ExplicitProfileStoreLookup::Missing),
                1 => teams.into_iter().next().unwrap(),
                _ => {
                    return Err(xcloom_asc::AmbiguousTeamError {
                        cached_team_ids: teams,
                    }
                    .into());
                }
            }
        }
    };

    let manifest = if read_only {
        match xcloom_asc::read_team_manifest(cache_root, &team_id)? {
            xcloom_asc::TeamManifestRead::Missing => {
                return Ok(ExplicitProfileStoreLookup::Missing);
            }
            xcloom_asc::TeamManifestRead::Corrupt(_, _) => {
                return Ok(ExplicitProfileStoreLookup::ReadOnlyDefer);
            }
            xcloom_asc::TeamManifestRead::Loaded(m) => *m,
        }
    } else {
        let Some(m) = xcloom_asc::load_team_manifest(cache_root, &team_id)? else {
            return Ok(ExplicitProfileStoreLookup::Missing);
        };
        m
    };
    if !manifest.team_id.is_empty() && manifest.team_id != team_id {
        bail!(
            "manifest team_id '{}' does not match directory team '{team_id}'",
            manifest.team_id
        );
    }

    let tdir = cache_root.join(&team_id);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cert_type =
        xcloom_asc::AscCertificateType::for_profile_channel(explicit_profile.profile_channel);
    let compat_types = cert_type.compatible_type_strings();

    type MatchedCertEntry<'a> = (bool, i64, &'a xcloom_asc::CachedCertEntry);
    let mut matched_entries: Vec<MatchedCertEntry<'_>> = Vec::new();
    let mut mismatched_fps: Vec<String> = Vec::new();

    for ce in &manifest.certs {
        let exact_type = ce.cert_type == cert_type.as_str();
        let compat_type = exact_type || compat_types.contains(&ce.cert_type.as_str());
        if !compat_type {
            continue;
        }
        if !ce.team_id.is_empty() && ce.team_id != team_id {
            continue;
        }
        let Some(c_der) = read_cached_cert_leaf_der(&tdir, ce) else {
            continue;
        };
        let Ok(details) = xcloom_sign::der_cms::extract_x509_cert_details(&c_der) else {
            continue;
        };
        if let Some(ref cert_ou_team) = details.team_id
            && cert_ou_team != &team_id
        {
            continue;
        }
        let effective_not_after = if details.not_after_unix > 0 {
            details.not_after_unix
        } else {
            ce.not_after_unix
        };
        if effective_not_after > 0 && effective_not_after <= now {
            continue;
        }
        if explicit_profile.contains_cert_sha256(&details.sha256_hex) {
            matched_entries.push((exact_type, effective_not_after, ce));
        } else {
            mismatched_fps.push(details.sha256_hex);
        }
    }

    matched_entries.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });

    for (_, _, ce) in matched_entries {
        let cert_path = safe_store_rel_path(&tdir, &ce.cert_file).unwrap_or_default();
        let key_path = safe_store_rel_path(&tdir, &ce.key_file).unwrap_or_default();
        let p12_path = safe_store_rel_path(&tdir, &ce.p12_file).unwrap_or_default();
        let p12_pw_path = ce
            .p12_password_file
            .as_deref()
            .and_then(|f| safe_store_rel_path(&tdir, f));
        if let Ok(mat) = xcloom_asc::provision::store::load_signing_material_from_store_paths(
            &cert_path,
            &key_path,
            &p12_path,
            p12_pw_path.as_deref(),
            None,
        ) && signing_leaf_certificate(&mat)
            .is_some_and(|leaf| explicit_profile.contains_cert_der(leaf))
        {
            return Ok(ExplicitProfileStoreLookup::Matched {
                team_id,
                material: mat,
            });
        }
    }

    if !mismatched_fps.is_empty() {
        return Ok(ExplicitProfileStoreLookup::Mismatched {
            detail: format!(
                "cached signing certificate(s) for team '{team_id}' ({}) are not listed in explicit provisioning profile '{}' DeveloperCertificates",
                mismatched_fps.join(", "),
                explicit_profile.name
            ),
        });
    }
    Ok(ExplicitProfileStoreLookup::Missing)
}

pub(super) fn try_match_cached_cert_for_explicit_profile(
    cache_root: &Path,
    team_hint: Option<&str>,
    explicit_profile: &ProvisioningProfileMeta,
) -> Result<ExplicitProfileStoreLookup> {
    match_cached_cert_for_explicit_profile_inner(cache_root, team_hint, explicit_profile, false)
}

/// Strictly read-only provisioning store probe used before building from `--repo`.
/// Never runs `migrate_legacy_flat_store` or `load_team_manifest`, so a corrupt or pending
/// manifest is never quarantined out from under `resolve_preview_signing_with_overrides`.
pub(crate) fn probe_has_matching_cached_signing_readonly(
    prov_cache: &Path,
    team_hint: Option<&str>,
    explicit_profile_meta: Option<&ProvisioningProfileMeta>,
) -> bool {
    if !prov_cache.is_dir() {
        return false;
    }
    if xcloom_asc::legacy_flat_store_pending(prov_cache) {
        return true;
    }
    if let Some(pm) = explicit_profile_meta {
        return match match_cached_cert_for_explicit_profile_inner(prov_cache, team_hint, pm, true) {
            Ok(
                ExplicitProfileStoreLookup::Matched { .. }
                | ExplicitProfileStoreLookup::ReadOnlyDefer,
            ) => true,
            Err(_) => true,
            Ok(
                ExplicitProfileStoreLookup::Mismatched { .. } | ExplicitProfileStoreLookup::Missing,
            ) => false,
        };
    }

    let team_id = match team_hint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => t.to_string(),
        None => match xcloom_asc::scan_cached_team_ids(prov_cache) {
            Ok(teams) if teams.is_empty() => return false,
            Ok(mut teams) if teams.len() == 1 => teams.remove(0),
            Ok(_) | Err(_) => return true,
        },
    };
    let manifest = match xcloom_asc::read_team_manifest(prov_cache, &team_id) {
        Ok(xcloom_asc::TeamManifestRead::Missing) => return false,
        Ok(xcloom_asc::TeamManifestRead::Corrupt(_, _)) | Err(_) => return true,
        Ok(xcloom_asc::TeamManifestRead::Loaded(m)) => *m,
    };
    let tdir = prov_cache.join(&team_id);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let compat_types = xcloom_asc::AscCertificateType::IosDevelopment.compatible_type_strings();

    let mut usable_cert_fps: Vec<String> = Vec::new();
    for ce in &manifest.certs {
        if !compat_types.contains(&ce.cert_type.as_str()) {
            continue;
        }
        if !ce.team_id.is_empty() && ce.team_id != team_id {
            continue;
        }
        let Some(c_der) = read_cached_cert_leaf_der(&tdir, ce) else {
            continue;
        };
        let Ok(details) = xcloom_sign::der_cms::extract_x509_cert_details(&c_der) else {
            continue;
        };
        if let Some(ref cert_ou_team) = details.team_id
            && cert_ou_team != &team_id
        {
            continue;
        }
        let effective_not_after = if details.not_after_unix > 0 {
            details.not_after_unix
        } else {
            ce.not_after_unix
        };
        if effective_not_after > 0 && effective_not_after <= now {
            continue;
        }
        usable_cert_fps.push(details.sha256_hex);
    }
    if usable_cert_fps.is_empty() {
        return false;
    }

    manifest.profiles.values().any(|pe| {
        if pe.profile_channel != xcloom_sign::ProfileChannel::Development {
            return false;
        }
        if pe.expiration_unix > 0 && pe.expiration_unix <= now {
            return false;
        }
        let Some(pp) = safe_store_rel_path(&tdir, &pe.profile_file) else {
            return false;
        };
        pp.is_file()
            && usable_cert_fps.iter().any(|fp| {
                pe.cert_sha256s
                    .iter()
                    .any(|pfp| pfp.eq_ignore_ascii_case(fp))
            })
    })
}

fn is_store_missing_cert_or_cache_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    msg.contains("provisioning cache directory does not exist")
        || msg.contains("no cached Apple teams found")
        || msg.contains("no provisioning manifest cached")
        || msg.contains("no valid unexpired ")
}

#[cfg(test)]
pub(super) fn resolve_preview_signing_from_store(
    prov_cache: Option<&Path>,
    dev_bid: &str,
    device_udid: Option<&str>,
    effective_team_id: &mut String,
    effective_profile: &mut Option<PathBuf>,
    warnings: &mut Vec<String>,
) -> Result<SigningMaterial> {
    let backend = resolve_preview_signing_with_overrides(
        prov_cache,
        dev_bid,
        dev_bid,
        device_udid,
        effective_team_id,
        effective_profile,
        warnings,
        true,
        None,
        None,
    )?;
    match backend {
        PreviewSigningBackend::Pure(mat) => Ok(mat),
        PreviewSigningBackend::MacOsKeychain(_) => {
            bail!("unexpected keychain fallback in store-only helper")
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_preview_signing_with_overrides(
    prov_cache: Option<&Path>,
    dev_bid: &str,
    base_bid: &str,
    device_udid: Option<&str>,
    effective_team_id: &mut String,
    effective_profile: &mut Option<PathBuf>,
    warnings: &mut Vec<String>,
    quiet_json: bool,
    local_identities_override: Option<&[LocalKeychainIdentity]>,
    local_profile_dirs_override: Option<&[PathBuf]>,
) -> Result<PreviewSigningBackend> {
    let explicit_discovered: Option<DiscoveredProfile> = match effective_profile.as_ref() {
        Some(p) => {
            let meta = ProvisioningProfileMeta::from_file(p)?;
            Some(DiscoveredProfile {
                path: p.clone(),
                meta,
            })
        }
        None => None,
    };

    let base_opt = (!base_bid.trim().is_empty() && base_bid != dev_bid).then_some(base_bid);
    let mut store_errors: Vec<(xcloom_sign::profile::ProfileChannel, anyhow::Error)> = Vec::new();
    let mut store_udid_err: Option<anyhow::Error> = None;

    if let Some(ref explicit_prof) = explicit_discovered {
        if !effective_team_id.trim().is_empty()
            && !explicit_prof.meta.team_id.is_empty()
            && effective_team_id.trim() != explicit_prof.meta.team_id
        {
            bail!(
                "XCLOOM-SIGN-TEAM-MISMATCH: requested team '{}' mismatches explicit provisioning profile '{}' team '{}'",
                effective_team_id.trim(),
                explicit_prof.meta.name,
                explicit_prof.meta.team_id
            );
        }
        if effective_team_id.trim().is_empty() && !explicit_prof.meta.team_id.is_empty() {
            *effective_team_id = explicit_prof.meta.team_id.clone();
        }
        if explicit_prof.meta.is_expired() {
            bail!(
                "XCLOOM-PREVIEW-PROFILE-EXPIRED: provisioning profile '{}' ({}) has expired; regenerate it with `xcloom provision --bundle-id {dev_bid} --profile-type ios-app-development`",
                explicit_prof.meta.name,
                explicit_prof.path.display()
            );
        }
        if !explicit_prof.meta.matches_bundle_id(dev_bid) {
            if let Some(base) = base_opt
                && explicit_prof.meta.matches_bundle_id(base)
            {
                bail!(
                    "{}",
                    format_dev_suffix_profile_mismatch_error(dev_bid, base)
                );
            }
            bail!(
                "XCLOOM-PREVIEW-SIGNING-MISMATCH: explicit provisioning profile '{}' (app-id '{}') does not cover bundle ID '{dev_bid}'",
                explicit_prof.meta.name,
                explicit_prof.meta.app_id_pattern
            );
        }
        if let Some(udid) = device_udid.map(str::trim).filter(|s| !s.is_empty())
            && !explicit_prof.meta.contains_device_udid(udid)
        {
            let team_for_err = if effective_team_id.is_empty() {
                explicit_prof.meta.team_id.as_str()
            } else {
                effective_team_id.as_str()
            };
            return Err(format_udid_unprovisioned_error(
                udid,
                &explicit_prof.meta,
                dev_bid,
                team_for_err,
            ));
        }

        // 1a. Try cached certificates in `prov_cache` strictly against the explicit `--profile`.
        if let Some(cr) = prov_cache {
            let team_hint =
                (!effective_team_id.trim().is_empty()).then_some(effective_team_id.as_str());
            match try_match_cached_cert_for_explicit_profile(cr, team_hint, &explicit_prof.meta) {
                Ok(ExplicitProfileStoreLookup::Matched { team_id, material }) => {
                    if effective_team_id.is_empty() {
                        *effective_team_id = team_id;
                    }
                    return Ok(PreviewSigningBackend::Pure(material));
                }
                Ok(ExplicitProfileStoreLookup::Mismatched { detail }) => {
                    store_errors.push((explicit_prof.meta.profile_channel, anyhow!(detail)));
                }
                Ok(
                    ExplicitProfileStoreLookup::Missing | ExplicitProfileStoreLookup::ReadOnlyDefer,
                ) => {}
                Err(err) => {
                    if err
                        .downcast_ref::<xcloom_asc::AmbiguousTeamError>()
                        .is_some()
                        || format!("{err:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT")
                    {
                        return Err(err);
                    }
                    store_errors.push((explicit_prof.meta.profile_channel, err));
                }
            }
        }
    } else if let Some(cr) = prov_cache
        && cr.is_dir()
    {
        for ch in [
            xcloom_sign::profile::ProfileChannel::Development,
            xcloom_sign::profile::ProfileChannel::AdHoc,
        ] {
            let req = xcloom_asc::LocalSigningResolveRequest {
                cache_root: cr.to_path_buf(),
                team_id: (!effective_team_id.is_empty()).then(|| effective_team_id.clone()),
                channel: ch,
                bundle_ids: vec![dev_bid.to_string()],
                required_device_udid: device_udid.map(str::to_string),
                entitlements_by_bundle_id: BTreeMap::new(),
                require_refresh_margin: false,
                certificate_type: None,
                now_unix: None,
            };
            match xcloom_asc::resolve_local_signing_bundle(&req) {
                Ok(res) => {
                    let mat = res.load_signing_material(None)?;
                    if effective_team_id.is_empty() {
                        *effective_team_id = res.team_id;
                    }
                    if effective_profile.is_none() {
                        *effective_profile = Some(res.primary_profile_path);
                    }
                    warnings.extend(res.warnings);
                    return Ok(PreviewSigningBackend::Pure(mat));
                }
                Err(err) => {
                    // Never swallow multi-team ambiguity or corrupt manifest errors!
                    if err
                        .downcast_ref::<xcloom_asc::AmbiguousTeamError>()
                        .is_some()
                        || format!("{err:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT")
                    {
                        return Err(err);
                    }
                    // If device_udid caused the miss, record the specific UDID guidance but
                    // keep trying remaining channels and local macOS Keychain fallback in case
                    // a fresher local profile already includes this device UDID.
                    if store_udid_err.is_none()
                        && let Some(udid) = device_udid
                    {
                        let req_no_udid = xcloom_asc::LocalSigningResolveRequest {
                            required_device_udid: None,
                            ..req
                        };
                        if let Ok(res_no_udid) =
                            xcloom_asc::resolve_local_signing_bundle(&req_no_udid)
                            && let Ok(pm) = ProvisioningProfileMeta::from_file(
                                &res_no_udid.primary_profile_path,
                            )
                            && !pm.contains_device_udid(udid)
                        {
                            store_udid_err = Some(format_udid_unprovisioned_error(
                                udid,
                                &pm,
                                dev_bid,
                                &res_no_udid.team_id,
                            ));
                        }
                    }
                    store_errors.push((ch, err));
                }
            }
        }
    }

    let team_opt = (!effective_team_id.trim().is_empty()).then_some(effective_team_id.as_str());

    // Local interactive macOS Keychain automatic fallback (never in CI/Linux/untrusted).
    // Always attempt Keychain fallback before failing on a stale cached cert mismatch so a valid
    // live Keychain identity matching `--profile` or local Xcode profiles succeeds cleanly.
    let kc_match = if let Some(ref explicit_prof) = explicit_discovered {
        match local_identities_override {
            Some(ids) => match_local_keychain_signing_with_channel(
                ids,
                std::slice::from_ref(explicit_prof),
                explicit_prof.meta.profile_channel,
                dev_bid,
                base_opt,
                team_opt,
                device_udid,
                None,
            ),
            None => discover_local_keychain_signing_plan_for_explicit_profile(
                explicit_prof,
                dev_bid,
                base_opt,
                team_opt,
                device_udid,
            ),
        }
    } else {
        match (local_identities_override, local_profile_dirs_override) {
            (Some(ids), Some(dirs)) => {
                let profiles = load_profiles_with_paths(dirs);
                match_local_keychain_signing(
                    ids,
                    &profiles,
                    dev_bid,
                    base_opt,
                    team_opt,
                    device_udid,
                    None,
                )
            }
            _ => discover_local_keychain_signing_plan(
                prov_cache,
                dev_bid,
                base_opt,
                team_opt,
                device_udid,
            ),
        }
    };
    match kc_match {
        LocalKeychainMatch::Matched(plan) => {
            if effective_team_id.is_empty() {
                *effective_team_id = plan.team_id.clone();
            }
            if effective_profile.is_none() {
                *effective_profile = Some(plan.profile_path.clone());
            }
            let notice = format_keychain_fallback_notice(&plan.identity, &plan.team_id);
            if !quiet_json {
                eprintln!("xcloom preview: {notice}");
            }
            warnings.push(notice);
            return Ok(PreviewSigningBackend::MacOsKeychain(Box::new(plan)));
        }
        LocalKeychainMatch::UdidNotProvisioned {
            udid,
            profile,
            team_id,
        } => {
            return Err(format_udid_unprovisioned_error(
                &udid, &profile, dev_bid, &team_id,
            ));
        }
        LocalKeychainMatch::BaseBundleIdOnly {
            requested_bundle_id,
            base_bundle_id,
            ..
        } => {
            bail!(
                "{}",
                format_dev_suffix_profile_mismatch_error(&requested_bundle_id, &base_bundle_id)
            );
        }
        LocalKeychainMatch::Unavailable { .. } => {}
    }

    if let Some(udid_err) = store_udid_err {
        return Err(udid_err);
    }

    // Both cached signing and local macOS Keychain fallback failed. If a cached certificate already
    // exists for this team and failed on profile/cert matching, check for a genuine base-only
    // profile hint (never firing on wildcard profiles) and otherwise surface the real mismatch
    // diagnostic instead of telling the user to run `import-keychain` again.
    if let Some((ch, mismatch_err)) = store_errors
        .iter()
        .find(|(_, e)| !is_store_missing_cert_or_cache_error(e))
    {
        if explicit_discovered.is_none()
            && let Some(base) = base_opt
        {
            let search_dirs = local_profile_dirs_override
                .map(|d| d.to_vec())
                .unwrap_or_else(|| {
                    let mut dirs = Vec::new();
                    if let Some(cr) = prov_cache {
                        dirs.push(cr.to_path_buf());
                    }
                    if !xcloom_core::config::is_cargo_test_process() {
                        dirs.extend(default_local_profile_dirs(prov_cache));
                    }
                    dirs
                });
            if let Some(hint) =
                find_base_bundle_profile_fallback_hint(&search_dirs, dev_bid, base, team_opt, None)
            {
                bail!("{hint}");
            }
        }
        bail!(
            "XCLOOM-PREVIEW-SIGNING-MISMATCH: cached signing certificate could not be paired with a {:?} provisioning profile for '{dev_bid}': {mismatch_err:#}",
            ch
        );
    }

    if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
        (!effective_team_id.is_empty()).then_some(effective_team_id.as_str()),
        Some(xcloom_asc::IdentityChannel::Development),
        prov_cache,
        None,
        &xcloom_asc::KeychainHintTarget {
            platform: Some(xcloom_core::config::ApplePlatform::Ios),
            simulator_alternative: false,
        },
    ) {
        return Err(kc_err.into());
    }

    let detail = if store_errors.is_empty() {
        String::new()
    } else {
        format!(" ({:#})", store_errors[0].1)
    };
    bail!(
        "XCLOOM-PREVIEW-SIGNING-REQUIRED: no Development/Ad-Hoc signing identity and provisioning profile found for '{dev_bid}'{detail}; run `xcloom sign import-keychain --team-id <TEAM_ID>` or `xcloom provision --bundle-id {dev_bid} --profile-type ios-app-development`"
    );
}

pub(super) fn prepare_and_sign_preview_app(
    src_app: &Path,
    dst_app: &Path,
    sbs_opts: &SideBySideOptions,
    backend: &PreviewSigningBackend,
    effective_team_id: &str,
) -> Result<SideBySideReport> {
    match backend {
        PreviewSigningBackend::Pure(mat) => {
            prepare_side_by_side_app(src_app, dst_app, sbs_opts, Some(mat))
        }
        PreviewSigningBackend::MacOsKeychain(plan) => {
            let mut rep = prepare_side_by_side_app(src_app, dst_app, sbs_opts, None)?;
            let mut ent = plan
                .profile
                .synthesized_entitlements(effective_team_id, &rep.bundle_id);
            let changes = apply_shared_data_entitlements_policy(
                &mut ent,
                sbs_opts.entitlements_policy,
                &sbs_opts.bundle_id_suffix,
            );
            rep.entitlement_changes.extend(changes);
            rep.signed_items = sign_app_tree_with_macos_codesign(
                dst_app,
                &plan.identity.sha1_hex,
                &plan.profile,
                effective_team_id,
                &rep.bundle_id,
                Some(&ent),
            )?;
            Ok(rep)
        }
    }
}
