//! App Store Connect provisioning adapter and write-log owner for IPA packaging.
//!
//! Bridges offline packaging in `xcloom-pack` (`plan_ipa_signing` -> `finish_ipa_pack`) with
//! cached and live App Store Connect provisioning in `xcloom-asc`, keeping `xcloom-pack` free
//! of any `xcloom-asc` dependency.

use anyhow::Result;
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::{Arc, Mutex};
use xcloom_asc::{
    attach_asc_write_calls, default_provisioning_cache_dir,
    ensure_signing_assets_with_options_and_log_blocking, extract_asc_write_calls,
    resolve_provisioning_cache_dir, try_load_cached_signing_assets_with_options,
    AscCertificateType, AscCredentials, AscProfileType, ProvisionOptions, ProvisionRequest,
};
use xcloom_pack::{
    finish_ipa_pack, plan_ipa_signing, IpaSigningPlan, PackIpaOptions, PackedIpaResult,
};
use xcloom_sign::{ResolvedSigning, SigningNeeds};

/// Canonical policy for whether an App Store / TestFlight export bakes
/// `TFInternalTestingOnly = true` into `Info.plist`.
///
/// External TestFlight beta groups (`!groups.is_empty()`) reject internal-only builds, so
/// specifying any beta distribution group always clears `internal_only` across local Direct,
/// local `xcodebuild`, and remote cluster TestFlight pipelines.
pub fn effective_internal_only(export_internal_only: bool, groups: &[String]) -> bool {
    export_internal_only && groups.is_empty()
}

/// Packaging options combining offline `xcloom-pack` inputs with optional App Store Connect
/// provisioning credentials and write permission.
#[derive(Debug, Clone, Default)]
pub struct AscPackOptions {
    pub pack: PackIpaOptions,
    /// Allow pure-Rust ASC REST API certificate/profile auto-provisioning when local Keychain
    /// signing identity or provisioning profile is absent. Defaults to `false` (read-only).
    pub allow_asc_auto_provision: bool,
    /// Optional explicit App Store Connect credentials override (avoids touching `$HOME/.appstoreconnect`).
    pub asc_creds_override: Option<AscCredentials>,
    /// Optional custom App Store Connect base URL (primarily for mock-ASC tests).
    pub asc_base_url: Option<String>,
}

impl Deref for AscPackOptions {
    type Target = PackIpaOptions;

    fn deref(&self) -> &Self::Target {
        &self.pack
    }
}

impl DerefMut for AscPackOptions {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.pack
    }
}

/// Packaged IPA output paired with every App Store Connect write operation invoked during export.
#[derive(Debug, Clone)]
pub struct AscPackedIpaResult {
    pub packed: PackedIpaResult,
    /// ASC write operations actually invoked during packaging (empty when read-only).
    pub asc_write_calls: Vec<String>,
}

impl Deref for AscPackedIpaResult {
    type Target = PackedIpaResult;

    fn deref(&self) -> &Self::Target {
        &self.packed
    }
}

fn snapshot_writes(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn build_provision_options(pack: &PackIpaOptions, needs: &SigningNeeds) -> ProvisionOptions {
    let asc_profile_type =
        AscProfileType::for_platform_and_method(needs.is_macos_bundle, pack.export_method);
    let asc_cert_type =
        AscCertificateType::for_platform_and_method(needs.is_macos_bundle, pack.export_method);
    let mut candidate_key_paths = Vec::new();
    if let Some(ref kp) = pack.key_path {
        candidate_key_paths.push(kp.clone());
    }
    let mut candidate_p12_paths = Vec::new();
    if let Some(ref p12) = pack.p12_path {
        candidate_p12_paths.push((p12.clone(), pack.p12_password.clone()));
    }
    ProvisionOptions {
        request: ProvisionRequest {
            bundle_ids: needs.target_bundle_ids.clone(),
            profile_type: asc_profile_type,
            certificate_type: Some(asc_cert_type),
            team_id: (!pack.team_id.trim().is_empty()).then(|| pack.team_id.trim().to_string()),
            register_devices: Vec::new(),
            cache_dir: pack.provisioning_cache_dir.clone(),
            // Empty = xcloom-asc generates a random per-file .p12 password (stored 0600).
            p12_password: pack.p12_password.clone(),
            force_refresh: false,
        },
        revoke_expired: false,
        revoke_certificate_ids: Vec::new(),
        candidate_key_paths,
        candidate_p12_paths,
        entitlements_by_bundle_id: needs.archived_entitlements_by_bundle_id.clone(),
        entitlements_paths: BTreeMap::new(),
    }
}

fn resolve_asc_signing_assets(
    opts: &AscPackOptions,
    needs: &SigningNeeds,
    has_explicit_pure_material: bool,
    is_test: bool,
    asc_write_log: &Arc<Mutex<Vec<String>>>,
) -> Result<Option<ResolvedSigning>> {
    if !needs.needs_external_assets() {
        return Ok(None);
    }

    let prov_opts = build_provision_options(&opts.pack, needs);
    let allow_auto_prov = opts.allow_asc_auto_provision && !opts.pack.force_xcodebuild_export;
    let asc_creds_avail = if allow_auto_prov {
        opts.asc_creds_override
            .clone()
            .or_else(|| AscCredentials::from_xcodebuild_flags(&opts.pack.asc_auth_flags))
            .or_else(AscCredentials::discover_local)
    } else {
        opts.asc_creds_override
            .clone()
            .or_else(|| AscCredentials::from_xcodebuild_flags(&opts.pack.asc_auth_flags))
    };

    let allow_local_cache_lookup = !is_test || prov_opts.request.cache_dir.is_some();
    let cached_opt = if allow_local_cache_lookup {
        try_load_cached_signing_assets_with_options(&prov_opts)
    } else {
        None
    };

    let provisioned_opt = if cached_opt.is_some() {
        cached_opt
    } else if allow_auto_prov {
        if let Some(ref creds) = asc_creds_avail {
            match ensure_signing_assets_with_options_and_log_blocking(
                creds.clone(),
                opts.asc_base_url.clone(),
                prov_opts,
                asc_write_log.clone(),
            ) {
                Ok(assets) => Some(assets),
                Err(e)
                    if !needs.use_pure_rust
                        && opts.pack.allow_xcodebuild_fallback
                        && Path::new("/usr/bin/xcodebuild").is_file()
                        && snapshot_writes(asc_write_log).is_empty() =>
                {
                    let _ = e;
                    None
                }
                Err(e) => {
                    return Err(attach_asc_write_calls(e, snapshot_writes(asc_write_log)));
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let Some(prov) = provisioned_opt else {
        return Ok(None);
    };

    let signing_material = if !has_explicit_pure_material {
        Some(
            prov.load_signing_material(opts.pack.cert_chain_path.as_deref())
                .map_err(|e| attach_asc_write_calls(e, snapshot_writes(asc_write_log)))?,
        )
    } else {
        None
    };

    let mut extra_profile_dirs = Vec::new();
    if let Some(parent) = prov.primary_profile_path.parent() {
        extra_profile_dirs.push(parent.to_path_buf());
    }
    for prof_path in prov.profiles_by_bundle_id.values() {
        if let Some(parent) = prof_path.parent() {
            let pb = parent.to_path_buf();
            if !extra_profile_dirs.contains(&pb) {
                extra_profile_dirs.push(pb);
            }
        }
    }

    Ok(Some(ResolvedSigning {
        team_id: (!prov.team_id.is_empty()).then_some(prov.team_id),
        signing_material,
        extra_profile_dirs,
    }))
}

/// Package an `.xcarchive` into an `.ipa` (or macOS `.pkg`/`.zip`) with read-only local
/// provisioning-cache lookup, opt-in App Store Connect certificate/profile auto-provisioning,
/// and complete ASC write-call tracking on both success and failure.
pub fn pack_ipa_with_asc_provisioning(opts: &AscPackOptions) -> Result<AscPackedIpaResult> {
    let is_test = cfg!(test) || xcloom_core::config::is_cargo_test_process();
    let mut extra_default_dirs = Vec::new();
    if !is_test && opts.pack.provisioning_cache_dir.is_none() {
        let cache_prov = xcloom_core::cache_root::cache_root().join("provisioning");
        if let Some(resolved) = resolve_provisioning_cache_dir(Some(&cache_prov)) {
            extra_default_dirs.push(resolved);
        }
        let default_dir = default_provisioning_cache_dir();
        if !extra_default_dirs.contains(&default_dir) {
            extra_default_dirs.push(default_dir);
        }
    }

    let plan = plan_ipa_signing(&opts.pack, &extra_default_dirs)?;
    let asc_write_log = Arc::new(Mutex::new(Vec::<String>::new()));

    let resolved = match &plan {
        IpaSigningPlan::ForceXcodebuildExport { .. } => None,
        IpaSigningPlan::Prepared(prep) => resolve_asc_signing_assets(
            opts,
            prep.needs(),
            prep.has_explicit_pure_material(),
            is_test,
            &asc_write_log,
        )?,
    };

    let record_xc_export_writes = || {
        if opts
            .pack
            .asc_auth_flags
            .iter()
            .any(|f| f == "-allowProvisioningUpdates")
            && let Ok(mut g) = asc_write_log.lock()
        {
            g.push("xcodebuild-export:allowProvisioningUpdates".to_string());
        }
    };

    match finish_ipa_pack(
        &opts.pack,
        plan,
        resolved,
        opts.allow_asc_auto_provision,
        record_xc_export_writes,
    ) {
        Ok(packed) => Ok(AscPackedIpaResult {
            packed,
            asc_write_calls: snapshot_writes(&asc_write_log),
        }),
        Err(e) => Err(attach_asc_write_calls(e, snapshot_writes(&asc_write_log))),
    }
}

/// Absorb any ASC write calls reported by a packaging result (on both success and failure) into
/// `asc_write_log`, attaching the full accumulated write log to any returned error.
pub fn absorb_pack_ipa_result(
    res: Result<AscPackedIpaResult>,
    asc_write_log: &Arc<Mutex<Vec<String>>>,
) -> Result<AscPackedIpaResult> {
    match res {
        Ok(packed) => {
            if !packed.asc_write_calls.is_empty()
                && let Ok(mut g) = asc_write_log.lock()
            {
                g.extend(packed.asc_write_calls.iter().cloned());
            }
            Ok(packed)
        }
        Err(e) => {
            let writes = extract_asc_write_calls(&e);
            if !writes.is_empty()
                && let Ok(mut g) = asc_write_log.lock()
            {
                g.extend(writes);
            }
            Err(attach_asc_write_calls(e, snapshot_writes(asc_write_log)))
        }
    }
}

/// Run [`pack_ipa_with_asc_provisioning`] and record all ASC write calls into `asc_write_log`.
pub fn pack_ipa_and_record_asc_writes(
    opts: &AscPackOptions,
    asc_write_log: &Arc<Mutex<Vec<String>>>,
) -> Result<AscPackedIpaResult> {
    absorb_pack_ipa_result(pack_ipa_with_asc_provisioning(opts), asc_write_log)
}

#[cfg(test)]
#[path = "ipa_export_tests.rs"]
mod tests;
