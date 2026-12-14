//! Offline local signing bundle resolution and explicit-profile certificate matching over the
//! team-partitioned provisioning store (`<cache_root>/<team_id>/manifest.json`).

use super::store::{
    compute_signing_identity_digest, is_signing_manifest_corrupt, legacy_flat_store_pending,
    list_cached_team_ids, load_cached_cert_key_and_der, load_legacy_flat_store_by_team_readonly,
    load_signing_material_from_store_paths, load_team_manifest, migrate_legacy_flat_store,
    read_team_manifest, safe_store_rel_path, sanitize_team_dir_name, scan_cached_team_ids,
    team_dir_path, unix_now_secs, AmbiguousTeamError, CachedCertEntry, LegacyTeamEntries,
    SigningManifestCorruptError, TeamManifestRead, TeamProvisionManifest,
    EXPIRY_REFRESH_MARGIN_SECS,
};
use super::{
    default_provisioning_cache_dir, profile_satisfies_requested_capabilities,
    resolve_bundle_entitlements, AscCertificateType, ProvisionOptions, ProvisionRequest,
    ProvisionedAssets,
};
use anyhow::{bail, Result};
use p256::elliptic_curve::zeroize::Zeroizing;
use plist::Dictionary;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sign::der_cms::{extract_x509_cert_details, parse_certificates_pem_or_der};
use xcloom_sign::profile::{
    select_best_profile, validate_entitlements_subset, ProfileChannel, ProfileSelectionCriteria,
    ProvisioningProfileMeta,
};
use xcloom_sign::SigningMaterial;

/// Input parameters for [`resolve_local_signing_bundle`].
#[derive(Debug, Clone)]
pub struct LocalSigningResolveRequest {
    pub cache_root: PathBuf,
    pub team_id: Option<String>,
    pub channel: ProfileChannel,
    pub bundle_ids: Vec<String>,
    pub required_device_udid: Option<String>,
    /// Optional explicit entitlements per bundle ID (validated via `validate_entitlements_subset`).
    pub entitlements_by_bundle_id: BTreeMap<String, Dictionary>,
    /// When `true`, reject certificates or profiles with `< 24h` (`EXPIRY_REFRESH_MARGIN_SECS`)
    /// remaining so callers with ASC credentials refresh online. When `false`, allow unexpired
    /// (`> now`) items with `< 24h` remaining and emit structured warnings + `needs_refresh = true`.
    pub require_refresh_margin: bool,
    /// Optional certificate type filter (defaults to channel's standard Development/Distribution set).
    pub certificate_type: Option<AscCertificateType>,
    /// Optional override for current Unix timestamp (for deterministic tests).
    pub now_unix: Option<i64>,
}

impl Default for LocalSigningResolveRequest {
    fn default() -> Self {
        Self {
            cache_root: PathBuf::new(),
            team_id: None,
            channel: ProfileChannel::Development,
            bundle_ids: Vec::new(),
            required_device_udid: None,
            entitlements_by_bundle_id: BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        }
    }
}

/// One resolved profile match for a bundle ID.
#[derive(Debug, Clone)]
pub struct ResolvedProfileMatch {
    pub bundle_id: String,
    pub profile_path: PathBuf,
    pub meta: ProvisioningProfileMeta,
}

/// Complete, team-isolated local signing bundle resolved from `<cache_root>/<team_id>/`.
#[derive(Clone)]
pub struct ResolvedSigningBundle {
    pub team_id: String,
    pub cert_entry: CachedCertEntry,
    pub cert_der: Vec<u8>,
    pub key_pem: Zeroizing<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub p12_path: PathBuf,
    pub p12_password_path: Option<PathBuf>,
    pub profiles_by_bundle_id: BTreeMap<String, ResolvedProfileMatch>,
    pub primary_profile_path: PathBuf,
    /// Deterministic SHA-256 incorporating Team ID + Cert SHA-256 + sorted `(bundle_id, profile_uuid)`.
    pub signing_identity_digest: String,
    /// `true` when cert or any matched profile has `< 24h` remaining lifetime.
    pub needs_refresh: bool,
    /// Structured warnings (e.g. near-expiry `< 24h` offline usage).
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for ResolvedSigningBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSigningBundle")
            .field("team_id", &self.team_id)
            .field("cert_id", &self.cert_entry.id)
            .field("cert_sha256", &self.cert_entry.sha256_fingerprint)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("p12_path", &self.p12_path)
            .field("primary_profile_path", &self.primary_profile_path)
            .field("signing_identity_digest", &self.signing_identity_digest)
            .field("needs_refresh", &self.needs_refresh)
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl ResolvedSigningBundle {
    /// Load pure-Rust [`SigningMaterial`] from this resolved bundle, loading directly from
    /// `.p12` + `.p12.password` when no plaintext `.key.pem` file is stored on disk (and keeping
    /// full backward compatibility when a legacy `key_file` is present).
    pub fn load_signing_material(&self, extra_chain: Option<&Path>) -> Result<SigningMaterial> {
        load_signing_material_from_store_paths(
            &self.cert_path,
            &self.key_path,
            &self.p12_path,
            self.p12_password_path.as_deref(),
            extra_chain,
        )
    }
}

/// Convenience wrapper for [`resolve_local_signing_bundle`] with positional parameters.
pub fn resolve_local_signing_bundle_simple(
    cache_root: &Path,
    team_id: Option<&str>,
    channel: ProfileChannel,
    bundle_ids: &[String],
    required_device_udid: Option<&str>,
) -> Result<ResolvedSigningBundle> {
    resolve_local_signing_bundle(&LocalSigningResolveRequest {
        cache_root: cache_root.to_path_buf(),
        team_id: team_id.map(str::to_string),
        channel,
        bundle_ids: bundle_ids.to_vec(),
        required_device_udid: required_device_udid.map(str::to_string),
        ..Default::default()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveStoreMode {
    /// Authoritative resolution: migrates a pending legacy flat store and quarantines corrupt manifests.
    MigrateAndQuarantine,
    /// Strictly read-only: never creates files/dirs/locks, never migrates, and never quarantines.
    /// Reads pending v1 legacy flat stores in memory with the same attribution and matching rules.
    ReadOnly,
}

struct LoadedTeamStore {
    team_id: String,
    tdir: PathBuf,
    partitioned_manifest: Option<TeamProvisionManifest>,
    legacy_entries: Option<LegacyTeamEntries>,
    legacy_load_err: Option<anyhow::Error>,
}

struct CertCandidate {
    exact_type: bool,
    not_after_unix: i64,
    entry: CachedCertEntry,
    base_dir: PathBuf,
    cert_der: Vec<u8>,
    key_pem: Zeroizing<String>,
}

struct BundleProfileMatchCtx<'a> {
    req: &'a LocalSigningResolveRequest,
    team_id: &'a str,
    now: i64,
    legacy_load_err: Option<&'a anyhow::Error>,
    loaded_profiles: &'a [(PathBuf, ProvisioningProfileMeta)],
    metas: &'a [ProvisioningProfileMeta],
    req_udids: &'a [&'a str],
}

fn load_team_store_for_resolve(
    req: &LocalSigningResolveRequest,
    mode: ResolveStoreMode,
) -> Result<LoadedTeamStore> {
    let mut legacy_load_err: Option<anyhow::Error> = None;
    let mut legacy_by_team: BTreeMap<String, LegacyTeamEntries> = match mode {
        ResolveStoreMode::MigrateAndQuarantine => {
            if let Err(e) = migrate_legacy_flat_store(&req.cache_root) {
                if is_signing_manifest_corrupt(&e) {
                    legacy_load_err = Some(e);
                } else {
                    return Err(e);
                }
            }
            BTreeMap::new()
        }
        ResolveStoreMode::ReadOnly => {
            if legacy_flat_store_pending(&req.cache_root) {
                match load_legacy_flat_store_by_team_readonly(&req.cache_root) {
                    Ok(map) => map,
                    Err(e) => {
                        legacy_load_err = Some(e);
                        BTreeMap::new()
                    }
                }
            } else {
                BTreeMap::new()
            }
        }
    };

    let team_id = match req
        .team_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => sanitize_team_dir_name(explicit)?,
        None => {
            let mut teams = scan_cached_team_ids(&req.cache_root)?;
            for legacy_team in legacy_by_team.keys() {
                if !teams.contains(legacy_team) {
                    teams.push(legacy_team.clone());
                }
            }
            teams.sort();
            match teams.len() {
                0 => {
                    if let Some(err) = legacy_load_err {
                        return Err(err);
                    }
                    bail!(
                        "no cached Apple teams found under {}",
                        req.cache_root.display()
                    )
                }
                1 => teams.into_iter().next().unwrap(),
                _ => {
                    return Err(AmbiguousTeamError {
                        cached_team_ids: teams,
                    }
                    .into());
                }
            }
        }
    };

    let legacy_entries = legacy_by_team.remove(&team_id);
    let partitioned_manifest: Option<TeamProvisionManifest> = match mode {
        ResolveStoreMode::MigrateAndQuarantine => Some(
            load_team_manifest(&req.cache_root, &team_id)?.ok_or_else(|| {
                legacy_load_err.take().unwrap_or_else(|| {
                    anyhow::anyhow!(
                        "no provisioning manifest cached for team '{team_id}' under {}",
                        req.cache_root.display()
                    )
                })
            })?,
        ),
        ResolveStoreMode::ReadOnly => match read_team_manifest(&req.cache_root, &team_id)? {
            TeamManifestRead::Missing => {
                if legacy_entries.is_none() {
                    if let Some(err) = legacy_load_err {
                        return Err(err);
                    }
                    bail!(
                        "no provisioning manifest cached for team '{team_id}' under {}",
                        req.cache_root.display()
                    );
                }
                None
            }
            TeamManifestRead::Corrupt(path, parse_err) => {
                return Err(SigningManifestCorruptError::new(format!(
                    "XCLOOM-SIGN-MANIFEST-CORRUPT: provisioning manifest '{}' is corrupted ({parse_err}); left untouched in read-only mode",
                    path.display()
                ))
                .into());
            }
            TeamManifestRead::Loaded(m) => Some(*m),
        },
    };
    if let Some(ref manifest) = partitioned_manifest
        && !manifest.team_id.is_empty()
        && manifest.team_id != team_id
    {
        bail!(
            "manifest team_id '{}' does not match directory team '{team_id}'",
            manifest.team_id
        );
    }

    let tdir = team_dir_path(&req.cache_root, &team_id)?;
    Ok(LoadedTeamStore {
        team_id,
        tdir,
        partitioned_manifest,
        legacy_entries,
        legacy_load_err,
    })
}

fn collect_cert_candidates(
    store: &LoadedTeamStore,
    cache_root: &Path,
    cert_type: AscCertificateType,
    now: i64,
) -> Vec<CertCandidate> {
    let compat_types = cert_type.compatible_type_strings();

    // Combine partitioned team certs (`base_dir = tdir`) with any in-memory pending legacy certs
    // (`base_dir = cache_root`), mirroring `migrate_legacy_flat_store` deduplication.
    let mut cert_sources: Vec<(PathBuf, CachedCertEntry)> = store
        .partitioned_manifest
        .as_ref()
        .map(|m| {
            m.certs
                .iter()
                .cloned()
                .map(|ce| (store.tdir.clone(), ce))
                .collect()
        })
        .unwrap_or_default();
    if let Some(ref leg) = store.legacy_entries {
        for ce in &leg.certs {
            cert_sources.retain(|(_, existing)| {
                existing.sha256_fingerprint != ce.sha256_fingerprint && existing.id != ce.id
            });
            cert_sources.push((cache_root.to_path_buf(), ce.clone()));
        }
    }

    // Collect all matching, unexpired certificates strictly belonging to `store.team_id` in
    // preference order (exact type match first, then latest `not_after_unix`, deterministic
    // tie-break on id), then select `(cert, profiles)` jointly so a newer cert with no matching
    // profile does not shadow an older cert that already has valid cached profiles.
    let mut cert_candidates: Vec<CertCandidate> = Vec::new();
    for (base_dir, ce) in cert_sources {
        let exact_type = ce.cert_type == cert_type.as_str();
        let compat_type = exact_type || compat_types.contains(&ce.cert_type.as_str());
        if !compat_type {
            continue;
        }
        let Some((c_der, _pk, k_pem)) = load_cached_cert_key_and_der(&base_dir, &ce) else {
            continue;
        };
        let Ok(details) = extract_x509_cert_details(&c_der) else {
            continue;
        };
        // Strict Team ID consistency: if the certificate carries an OU team ID, it MUST match!
        if let Some(ref cert_ou_team) = details.team_id
            && cert_ou_team != &store.team_id
        {
            continue;
        }
        if !ce.team_id.is_empty() && ce.team_id != store.team_id {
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
        cert_candidates.push(CertCandidate {
            exact_type,
            not_after_unix: effective_not_after,
            entry: ce,
            base_dir,
            cert_der: c_der,
            key_pem: k_pem,
        });
    }

    cert_candidates.sort_by(|a, b| {
        b.exact_type
            .cmp(&a.exact_type)
            .then_with(|| b.not_after_unix.cmp(&a.not_after_unix))
            .then_with(|| a.entry.id.cmp(&b.entry.id))
    });
    cert_candidates
}

fn load_team_candidate_profiles(
    store: &mut LoadedTeamStore,
) -> Vec<(PathBuf, ProvisioningProfileMeta)> {
    // Load all candidate profiles belonging strictly to `<cache_root>/<team_id>/` (plus any
    // team-attributed legacy profiles in read-only mode).
    let mut loaded_profiles: Vec<(PathBuf, ProvisioningProfileMeta)> = Vec::new();
    let mut seen_paths = BTreeSet::new();
    if let Some(ref manifest) = store.partitioned_manifest {
        for pe in manifest.profiles.values() {
            let pp = store.tdir.join(&pe.profile_file);
            if pp.is_file()
                && seen_paths.insert(pp.clone())
                && let Ok(pm) = ProvisioningProfileMeta::from_file(&pp)
            {
                loaded_profiles.push((pp, pm));
            }
        }
    }
    if let Some(leg) = store.legacy_entries.take() {
        for (pp, pm) in leg.profiles {
            if seen_paths.insert(pp.clone()) {
                loaded_profiles.push((pp, pm));
            }
        }
    }
    if let Ok(entries) = fs::read_dir(&store.tdir) {
        let mut disk_paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        disk_paths.sort();
        for pp in disk_paths {
            let ext = pp.extension().and_then(|s| s.to_str()).unwrap_or("");
            if (ext == "mobileprovision" || ext == "provisionprofile")
                && seen_paths.insert(pp.clone())
                && let Ok(pm) = ProvisioningProfileMeta::from_file(&pp)
            {
                loaded_profiles.push((pp, pm));
            }
        }
    }
    loaded_profiles
}

fn match_cert_candidate_profiles(
    ctx: &BundleProfileMatchCtx<'_>,
    cand: CertCandidate,
) -> Result<ResolvedSigningBundle> {
    let mut warnings = Vec::new();
    if let Some(err) = ctx.legacy_load_err {
        warnings.push(format!("{err}"));
    }
    let mut needs_refresh = false;

    if cand.not_after_unix > 0
        && cand.not_after_unix < ctx.now.saturating_add(EXPIRY_REFRESH_MARGIN_SECS)
    {
        let rem = cand.not_after_unix - ctx.now;
        if ctx.req.require_refresh_margin {
            bail!(
                "cached certificate '{}' for team '{}' expires in {rem}s (< 24h refresh margin)",
                cand.entry.id,
                ctx.team_id
            );
        }
        needs_refresh = true;
        warnings.push(format!(
            "XCLOOM-SIGN-EXPIRING-SOON: cached certificate '{}' for team '{}' expires in {rem}s (< 24h); refresh online when ASC credentials are available",
            cand.entry.id, ctx.team_id
        ));
    }

    let cert_details = extract_x509_cert_details(&cand.cert_der)?;
    let cert_sha256 = cert_details.sha256_hex;

    let mut profiles_by_bundle_id = BTreeMap::new();
    let mut bundle_profile_uuids = BTreeMap::new();

    for bid in &ctx.req.bundle_ids {
        let criteria = ProfileSelectionCriteria {
            bundle_id: bid,
            team_id: Some(ctx.team_id),
            channel: Some(ctx.req.channel),
            cert_sha256: Some(&cert_sha256),
            required_udids: ctx.req_udids,
            now_unix: Some(ctx.now),
            min_remaining_secs: if ctx.req.require_refresh_margin {
                EXPIRY_REFRESH_MARGIN_SECS
            } else {
                0
            },
        };
        let Some(selected) = select_best_profile(ctx.metas, &criteria) else {
            bail!(
                "no valid {:?} provisioning profile cached for team '{}', bundle '{bid}', cert '{cert_sha256}'{}",
                ctx.req.channel,
                ctx.team_id,
                if ctx.req_udids.is_empty() {
                    String::new()
                } else {
                    format!(", device '{}'", ctx.req_udids.join(","))
                }
            );
        };

        // Strict team invariant double-check.
        if selected.team_id != ctx.team_id {
            bail!(
                "profile '{}' team '{}' mismatches requested team '{}'",
                selected.uuid,
                selected.team_id,
                ctx.team_id
            );
        }

        if selected.expiration_unix > 0
            && selected.expiration_unix < ctx.now.saturating_add(EXPIRY_REFRESH_MARGIN_SECS)
        {
            let rem = selected.expiration_unix - ctx.now;
            needs_refresh = true;
            warnings.push(format!(
                "XCLOOM-SIGN-EXPIRING-SOON: cached profile '{}' ({}) for bundle '{bid}' expires in {rem}s (< 24h); refresh online when ASC credentials are available",
                selected.name, selected.uuid
            ));
        }

        // Validate explicit entitlements subset if caller supplied entitlements for this bundle ID.
        if let Some(ent_dict) = ctx
            .req
            .entitlements_by_bundle_id
            .get(bid)
            .or_else(|| ctx.req.entitlements_by_bundle_id.get("*"))
        {
            validate_entitlements_subset(ent_dict, selected, bid, Some(ctx.team_id))?;
        }

        let matched_path = ctx
            .loaded_profiles
            .iter()
            .find(|(_, m)| m.raw_bytes == selected.raw_bytes)
            .map(|(p, _)| p.clone())
            .expect("selected profile originated from loaded_profiles");

        let profile_id_for_digest = if !selected.uuid.is_empty() {
            selected.uuid.clone()
        } else {
            hex::encode(Sha256::digest(&selected.raw_bytes))
        };
        bundle_profile_uuids.insert(bid.clone(), profile_id_for_digest);
        profiles_by_bundle_id.insert(
            bid.clone(),
            ResolvedProfileMatch {
                bundle_id: bid.clone(),
                profile_path: matched_path,
                meta: selected.clone(),
            },
        );
    }

    let primary_profile_path = profiles_by_bundle_id
        .get(&ctx.req.bundle_ids[0])
        .expect("primary bundle resolved")
        .profile_path
        .clone();
    let signing_identity_digest =
        compute_signing_identity_digest(ctx.team_id, &cert_sha256, &bundle_profile_uuids);

    let mut cert_entry = cand.entry;
    if cert_entry.sha256_fingerprint.is_empty() {
        cert_entry.sha256_fingerprint = cert_sha256;
    }
    if cert_entry.team_id.is_empty() {
        cert_entry.team_id = ctx.team_id.to_string();
    }

    let key_path = if cert_entry.key_file.trim().is_empty() {
        PathBuf::new()
    } else {
        cand.base_dir.join(&cert_entry.key_file)
    };
    let p12_path = if cert_entry.p12_file.trim().is_empty() {
        PathBuf::new()
    } else {
        cand.base_dir.join(&cert_entry.p12_file)
    };
    Ok(ResolvedSigningBundle {
        team_id: ctx.team_id.to_string(),
        cert_path: cand.base_dir.join(&cert_entry.cert_file),
        key_path,
        p12_path,
        p12_password_path: cert_entry
            .p12_password_file
            .as_ref()
            .map(|f| cand.base_dir.join(f)),
        cert_entry,
        cert_der: cand.cert_der,
        key_pem: Zeroizing::new(cand.key_pem.to_string()),
        profiles_by_bundle_id,
        primary_profile_path,
        signing_identity_digest,
        needs_refresh,
        warnings,
    })
}

/// Resolve a complete, team-isolated signing certificate + per-bundle provisioning profiles
/// strictly from `<cache_root>/<team_id>/manifest.json`.
///
/// Guarantees:
/// - Automatic lossless migration if legacy flat `manifest.json` exists
/// - Corrupt manifest quarantine + explicit error (never silent default)
/// - `AmbiguousTeamError` when `team_id` is `None` and multiple teams exist in `cache_root`
/// - Strict invariant `requested_team_id == cert.team_id == profile.team_id`
/// - Exact-over-wildcard selection for main app + every `.appex` / Watch bundle ID
/// - Cert SHA-256 membership, device UDID membership, expiry (+ 24h margin/warning), and optional
///   entitlement subset validation (`validate_entitlements_subset`)
/// - Deterministic `signing_identity_digest` incorporating Team ID + Cert SHA-256 + sorted
///   `(bundle_id, profile_uuid)` pairs
pub fn resolve_local_signing_bundle(
    req: &LocalSigningResolveRequest,
) -> Result<ResolvedSigningBundle> {
    resolve_local_signing_bundle_inner(req, ResolveStoreMode::MigrateAndQuarantine)
}

/// Strictly read-only variant of [`resolve_local_signing_bundle`]: uses the exact same matching
/// and validation rules over `<cache_root>/<team_id>/manifest.json` (and any pending legacy flat
/// `<cache_root>/manifest.json` evaluated strictly in memory), while never creating directories or
/// lock files, never migrating files, and never quarantining corrupt manifests on disk.
pub fn resolve_local_signing_bundle_readonly(
    req: &LocalSigningResolveRequest,
) -> Result<ResolvedSigningBundle> {
    resolve_local_signing_bundle_inner(req, ResolveStoreMode::ReadOnly)
}

fn resolve_local_signing_bundle_inner(
    req: &LocalSigningResolveRequest,
    mode: ResolveStoreMode,
) -> Result<ResolvedSigningBundle> {
    if req.bundle_ids.is_empty() {
        bail!("resolve_local_signing_bundle requires at least one bundle_id");
    }
    if !req.cache_root.is_dir() {
        bail!(
            "provisioning cache directory does not exist: {}",
            req.cache_root.display()
        );
    }

    let mut store = load_team_store_for_resolve(req, mode)?;
    let now = req.now_unix.unwrap_or_else(unix_now_secs);
    let cert_type = req
        .certificate_type
        .unwrap_or_else(|| AscCertificateType::for_profile_channel(req.channel));

    let cert_candidates = collect_cert_candidates(&store, &req.cache_root, cert_type, now);
    if cert_candidates.is_empty() {
        if let Some(err) = store.legacy_load_err {
            return Err(err);
        }
        bail!(
            "no valid unexpired {} certificate cached for team '{}' in {}",
            cert_type.as_str(),
            store.team_id,
            store.tdir.display()
        );
    }

    let loaded_profiles = load_team_candidate_profiles(&mut store);
    let metas: Vec<ProvisioningProfileMeta> =
        loaded_profiles.iter().map(|(_, m)| m.clone()).collect();
    let req_udids: Vec<&str> = req
        .required_device_udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .into_iter()
        .collect();

    let match_ctx = BundleProfileMatchCtx {
        req,
        team_id: &store.team_id,
        now,
        legacy_load_err: store.legacy_load_err.as_ref(),
        loaded_profiles: &loaded_profiles,
        metas: &metas,
        req_udids: &req_udids,
    };

    let total_cert_candidates = cert_candidates.len();
    let mut first_candidate_err: Option<anyhow::Error> = None;

    for cand in cert_candidates {
        match match_cert_candidate_profiles(&match_ctx, cand) {
            Ok(bundle) => return Ok(bundle),
            Err(err) => {
                if first_candidate_err.is_none() {
                    first_candidate_err = Some(err);
                }
            }
        }
    }

    let primary_err = first_candidate_err.unwrap_or_else(|| {
        anyhow::anyhow!(
            "no valid ({:?} cert, profile) pair cached for team '{}'",
            req.channel,
            store.team_id
        )
    });
    if total_cert_candidates > 1 {
        return Err(primary_err.context(format!(
            "none of {total_cert_candidates} cached {} certificate(s) for team '{}' had matching provisioning profiles",
            cert_type.as_str(),
            store.team_id
        )));
    }
    Err(primary_err)
}

/// Pure-local (< 1 ms, 0 network calls) lookup in `~/.cache/xcloom/provisioning/`!
pub fn try_load_cached_signing_assets(req: &ProvisionRequest) -> Option<ProvisionedAssets> {
    try_load_cached_signing_assets_with_options(&ProvisionOptions::from_request(req.clone()))
}

pub fn try_load_cached_signing_assets_with_options(
    opts: &ProvisionOptions,
) -> Option<ProvisionedAssets> {
    try_load_cached_signing_assets_for_team(opts, None)
}

/// Team-scoped pure-local cache lookup requiring >= 24h remaining lifetime on both cert & profile.
pub fn try_load_cached_signing_assets_for_team(
    opts: &ProvisionOptions,
    team_id: Option<&str>,
) -> Option<ProvisionedAssets> {
    try_load_cached_signing_assets_inner(opts, team_id, true)
        .ok()
        .flatten()
        .map(|(assets, _warnings)| assets)
}

pub(crate) fn try_load_cached_signing_assets_inner(
    opts: &ProvisionOptions,
    team_id: Option<&str>,
    require_refresh_margin: bool,
) -> Result<Option<(ProvisionedAssets, Vec<String>)>> {
    let req = &opts.request;
    if req.force_refresh || req.bundle_ids.is_empty() {
        return Ok(None);
    }
    let cache_dir = req
        .cache_dir
        .clone()
        .unwrap_or_else(default_provisioning_cache_dir);
    if !cache_dir.is_dir() {
        return Ok(None);
    }

    // Run automatic migration (propagating corrupt-manifest errors cleanly!).
    let _ = migrate_legacy_flat_store(&cache_dir)?;

    let cert_type = req
        .certificate_type
        .unwrap_or_else(|| req.profile_type.default_certificate_type());

    let effective_team = team_id
        .or(req.team_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let required_device_udid = req.register_devices.first().map(|(u, _)| u.clone());
    let resolve_req = LocalSigningResolveRequest {
        cache_root: cache_dir,
        team_id: effective_team.map(str::to_string),
        channel: req.profile_type.profile_channel(),
        bundle_ids: req.bundle_ids.clone(),
        required_device_udid,
        entitlements_by_bundle_id: BTreeMap::new(),
        require_refresh_margin,
        certificate_type: Some(cert_type),
        now_unix: None,
    };

    let resolved = match resolve_local_signing_bundle(&resolve_req) {
        Ok(r) => r,
        Err(e) => {
            if e.downcast_ref::<AmbiguousTeamError>().is_some() || is_signing_manifest_corrupt(&e) {
                return Err(e);
            }
            return Ok(None);
        }
    };

    // Also verify ALL requested device UDIDs (when > 1) and ASC capability satisfaction.
    let all_udids: Vec<&str> = req
        .register_devices
        .iter()
        .map(|(u, _)| u.as_str())
        .collect();
    for bid in &req.bundle_ids {
        let Some(matched) = resolved.profiles_by_bundle_id.get(bid) else {
            return Ok(None);
        };
        if !all_udids
            .iter()
            .all(|u| matched.meta.contains_device_udid(u))
        {
            return Ok(None);
        }
        if let Ok(Some(ent_dict)) = resolve_bundle_entitlements(opts, bid)
            && !profile_satisfies_requested_capabilities(&matched.meta.raw_bytes, &ent_dict)
        {
            return Ok(None);
        }
    }

    let profiles_by_bundle_id: BTreeMap<String, PathBuf> = resolved
        .profiles_by_bundle_id
        .into_iter()
        .map(|(bid, m)| (bid, m.profile_path))
        .collect();

    Ok(Some((
        ProvisionedAssets {
            certificate_id: resolved.cert_entry.id,
            team_id: resolved.team_id,
            cert_der: resolved.cert_der,
            key_pem: resolved.key_pem,
            cert_path: resolved.cert_path,
            key_path: resolved.key_path,
            p12_path: resolved.p12_path,
            p12_password_path: resolved.p12_password_path,
            profiles_by_bundle_id,
            primary_profile_path: resolved.primary_profile_path,
            cache_hit: true,
            reused_existing_cert: true,
            revoked_certificate_ids: Vec::new(),
            synced_capabilities_by_bundle_id: BTreeMap::new(),
            warnings: Vec::new(),
            manual_checklist: Vec::new(),
            dev_discovery: None,
        },
        resolved.warnings,
    )))
}

/// Outcome of matching a cached signing certificate in `<cache_root>/<team>/` against an explicit
/// `--profile` file without consulting the macOS Keychain.
pub enum ExplicitProfileStoreLookup {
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

fn read_cached_cert_leaf_der(team_dir: &Path, ce: &CachedCertEntry) -> Option<Vec<u8>> {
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
        return parse_certificates_pem_or_der(&raw)
            .ok()
            .and_then(|certs| certs.into_iter().next());
    }
    load_signing_material_from_store_paths(
        &cert_path,
        &key_path,
        &p12_path,
        p12_pw_path.as_deref(),
        None,
    )
    .ok()
    .and_then(|mat| match mat {
        SigningMaterial::Certificate { certs_der, .. } => certs_der.into_iter().next(),
        SigningMaterial::AdHoc => None,
    })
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
        if legacy_flat_store_pending(cache_root) {
            return Ok(ExplicitProfileStoreLookup::ReadOnlyDefer);
        }
    } else {
        let _ = migrate_legacy_flat_store(cache_root)?;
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
                scan_cached_team_ids(cache_root)?
            } else {
                list_cached_team_ids(cache_root)?
            };
            match teams.len() {
                0 => return Ok(ExplicitProfileStoreLookup::Missing),
                1 => teams.into_iter().next().unwrap(),
                _ => {
                    return Err(AmbiguousTeamError {
                        cached_team_ids: teams,
                    }
                    .into());
                }
            }
        }
    };

    let manifest = if read_only {
        match read_team_manifest(cache_root, &team_id)? {
            TeamManifestRead::Missing => return Ok(ExplicitProfileStoreLookup::Missing),
            TeamManifestRead::Corrupt(_, _) => {
                return Ok(ExplicitProfileStoreLookup::ReadOnlyDefer);
            }
            TeamManifestRead::Loaded(m) => *m,
        }
    } else {
        let Some(m) = load_team_manifest(cache_root, &team_id)? else {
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
    let now = unix_now_secs();
    let cert_type = AscCertificateType::for_profile_channel(explicit_profile.profile_channel);
    let compat_types = cert_type.compatible_type_strings();

    type MatchedCertEntry<'a> = (bool, i64, &'a CachedCertEntry);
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
        let Ok(details) = extract_x509_cert_details(&c_der) else {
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
        if let Ok(mat) = load_signing_material_from_store_paths(
            &cert_path,
            &key_path,
            &p12_path,
            p12_pw_path.as_deref(),
            None,
        ) {
            let leaf_ok = match &mat {
                SigningMaterial::Certificate { certs_der, .. } => certs_der
                    .first()
                    .is_some_and(|leaf| explicit_profile.contains_cert_der(leaf)),
                SigningMaterial::AdHoc => false,
            };
            if leaf_ok {
                return Ok(ExplicitProfileStoreLookup::Matched {
                    team_id,
                    material: mat,
                });
            }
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

/// Authoritative lookup of a cached signing certificate in `cache_root` matching `explicit_profile`.
pub fn match_cached_cert_for_explicit_profile(
    cache_root: &Path,
    team_hint: Option<&str>,
    explicit_profile: &ProvisioningProfileMeta,
) -> Result<ExplicitProfileStoreLookup> {
    match_cached_cert_for_explicit_profile_inner(cache_root, team_hint, explicit_profile, false)
}

/// Strictly read-only variant of [`match_cached_cert_for_explicit_profile`] (never migrates or
/// quarantines manifests on disk).
pub fn match_cached_cert_for_explicit_profile_readonly(
    cache_root: &Path,
    team_hint: Option<&str>,
    explicit_profile: &ProvisioningProfileMeta,
) -> Result<ExplicitProfileStoreLookup> {
    match_cached_cert_for_explicit_profile_inner(cache_root, team_hint, explicit_profile, true)
}

/// Strictly read-only check whether `cache_root` contains at least one unexpired signing
/// certificate and matching cached provisioning profile (by cert SHA-256) for `team_hint`
/// across `channels`. Returns `true` without mutating disk when a pending legacy store,
/// ambiguous multi-team cache, or corrupt manifest needs the authoritative resolver to run.
pub fn provisioning_cache_has_usable_cert_readonly(
    cache_root: &Path,
    team_hint: Option<&str>,
    channels: &[ProfileChannel],
) -> bool {
    if !cache_root.is_dir() {
        return false;
    }
    if legacy_flat_store_pending(cache_root) {
        return true;
    }
    let team_id = match team_hint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => t.to_string(),
        None => match scan_cached_team_ids(cache_root) {
            Ok(teams) if teams.is_empty() => return false,
            Ok(mut teams) if teams.len() == 1 => teams.remove(0),
            Ok(_) | Err(_) => return true,
        },
    };
    let manifest = match read_team_manifest(cache_root, &team_id) {
        Ok(TeamManifestRead::Missing) => return false,
        Ok(TeamManifestRead::Corrupt(_, _)) | Err(_) => return true,
        Ok(TeamManifestRead::Loaded(m)) => *m,
    };
    let tdir = cache_root.join(&team_id);
    let now = unix_now_secs();
    for &ch in channels {
        let cert_type = AscCertificateType::for_profile_channel(ch);
        let compat_types = cert_type.compatible_type_strings();
        let mut usable_cert_fps: Vec<String> = Vec::new();
        for ce in &manifest.certs {
            let compat =
                ce.cert_type == cert_type.as_str() || compat_types.contains(&ce.cert_type.as_str());
            if !compat || (!ce.team_id.is_empty() && ce.team_id != team_id) {
                continue;
            }
            let Some(c_der) = read_cached_cert_leaf_der(&tdir, ce) else {
                continue;
            };
            let Ok(details) = extract_x509_cert_details(&c_der) else {
                continue;
            };
            if let Some(ref cert_ou_team) = details.team_id
                && cert_ou_team != &team_id
            {
                continue;
            }
            let not_after = if details.not_after_unix > 0 {
                details.not_after_unix
            } else {
                ce.not_after_unix
            };
            if not_after > 0 && not_after <= now {
                continue;
            }
            usable_cert_fps.push(details.sha256_hex);
        }
        if usable_cert_fps.is_empty() {
            continue;
        }
        let has_matching_profile = manifest.profiles.values().any(|pe| {
            if pe.profile_channel != ch {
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
        });
        if has_matching_profile {
            return true;
        }
    }
    false
}
