//! Local macOS Keychain fallback signing for `xcloom run --device physical` and
//! `xcloom dev --device physical`.
//!
//! Priority order when no explicit `--p12` / `--cert`+`--key` is provided:
//! 1. Cached credentials in `~/.cache/xcloom/provisioning` (zero Keychain prompts).
//! 2. On local interactive macOS (never CI/Linux/untrusted): read-only Keychain development
//!    identity + local Xcode provisioning profile discovery, signing via `/usr/bin/codesign`.

use super::{resolve_dev_team_id, DevOptions};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_asc::default_provisioning_cache_dir;
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_sign::{
    classify_codesign_keychain_error, default_local_profile_dirs,
    discover_local_keychain_signing_plan_for_channel, format_keychain_fallback_notice,
    is_keychain_fallback_disabled_by_env, is_macos_default_keychain_locked,
    load_profiles_with_paths, probe_macos_keychain_codesigning_identities,
    probe_macos_keychain_dev_identities, read_bundle_embedded_entitlements, sign_app_tree_pure,
    sign_app_tree_with_macos_codesign_with_extensions, sign_macho_file_with_macos_codesign,
    signed_entitlements_for, verify_signature_pure, BundleEntitlementsInput, EntitlementsPolicy,
    LocalKeychainIdentity, LocalKeychainMatch, ProfileChannel, ProvisioningProfileMeta,
    SigningMaterial,
};

/// Resolved physical-device hot-patch signing backend for `xcloom dev --device physical|tunnel`.
#[derive(Clone)]
pub(crate) enum DevPhysicalSigning {
    /// Cached `.p12`/PEM credentials or explicit `--p12` / `--cert`+`--key` (zero Keychain prompts).
    Pure(String, SigningMaterial),
    /// Local interactive macOS Keychain development identity signed with `/usr/bin/codesign`.
    MacOsKeychain {
        team_id: String,
        identity: LocalKeychainIdentity,
    },
}

impl DevPhysicalSigning {
    pub(crate) fn team_id(&self) -> &str {
        match self {
            Self::Pure(t, _) => t.as_str(),
            Self::MacOsKeychain { team_id, .. } => team_id.as_str(),
        }
    }

    pub(crate) fn compile_signing_material(&self) -> SigningMaterial {
        match self {
            Self::Pure(_, mat) => mat.clone(),
            Self::MacOsKeychain { .. } => SigningMaterial::AdHoc,
        }
    }

    /// Re-sign a compiled hot-patch `.dylib` with macOS `/usr/bin/codesign` when using Keychain
    /// fallback, returning updated bytes and signing latency in milliseconds.
    pub(crate) fn finalize_hot_patch_dylib(
        &self,
        dylib_path: &Path,
        current_bytes: Vec<u8>,
        current_sign_ms: f64,
    ) -> Result<(Vec<u8>, f64)> {
        match self {
            Self::Pure(_, _) => Ok((current_bytes, current_sign_ms)),
            Self::MacOsKeychain { identity, .. } => {
                let t0 = std::time::Instant::now();
                sign_macho_file_with_macos_codesign(dylib_path, &identity.sha1_hex)
                    .map_err(annotate_keychain_codesign_error)?;
                let signed_bytes = fs::read(dylib_path).with_context(|| {
                    format!("reading codesigned hot-patch {}", dylib_path.display())
                })?;
                Ok((signed_bytes, t0.elapsed().as_secs_f64() * 1000.0))
            }
        }
    }
}

pub(crate) fn try_load_partitioned_dev_signing(
    prov_dir: &Path,
    team_hint: Option<&str>,
) -> Option<SigningMaterial> {
    if !prov_dir.is_dir() {
        return None;
    }
    let teams = match team_hint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => vec![t.to_string()],
        None => xcloom_asc::list_cached_team_ids(prov_dir).ok()?,
    };
    if teams.len() != 1 {
        return None;
    }
    let tid = &teams[0];
    let manifest = xcloom_asc::load_team_manifest(prov_dir, tid).ok()??;
    let mut bundle_ids: Vec<String> = manifest
        .profiles
        .values()
        .filter(|p| p.profile_channel == xcloom_sign::ProfileChannel::Development)
        .map(|p| p.bundle_id_pattern.trim().replace('*', "app"))
        .filter(|s| !s.is_empty())
        .collect();
    bundle_ids.sort();
    bundle_ids.dedup();
    for bid in bundle_ids {
        let opts = xcloom_asc::ProvisionOptions::from_request(xcloom_asc::ProvisionRequest {
            bundle_ids: vec![bid],
            profile_type: xcloom_asc::AscProfileType::IosAppDevelopment,
            certificate_type: Some(xcloom_asc::AscCertificateType::IosDevelopment),
            team_id: Some(tid.clone()),
            cache_dir: Some(prov_dir.to_path_buf()),
            ..Default::default()
        });
        if let Some(assets) = xcloom_asc::try_load_cached_signing_assets_with_options(&opts)
            && let Ok(mat) = assets.load_signing_material(None)
        {
            return Some(mat);
        }
    }
    None
}

/// Pure credential resolution for physical-device hot-patch signing (explicit flags + cache).
pub(crate) fn resolve_dev_device_signing_with_prov_dir(
    args: &DevOptions,
    vcfg: &XCLoomRepoConfig,
    prov_dir_override: Option<&Path>,
) -> Result<(String, SigningMaterial)> {
    let with_team = |mat: SigningMaterial| -> Result<(String, SigningMaterial)> {
        let team = resolve_dev_team_id(
            &args.team_id,
            &vcfg.team_id,
            std::env::var("ASC_TEAM_ID").ok(),
            &mat,
        )?;
        Ok((team, mat))
    };

    if let Some(ref p12_p) = args.p12 {
        let pw = std::env::var(&args.p12_password_env).unwrap_or_default();
        return with_team(SigningMaterial::from_p12_file(
            p12_p,
            &pw,
            args.chain.as_deref(),
        )?);
    }
    if let (Some(cert_p), Some(key_p)) = (&args.cert, &args.key) {
        return with_team(SigningMaterial::from_files(
            cert_p,
            key_p,
            args.chain.as_deref(),
        )?);
    }

    let prov_dir = xcloom_asc::resolve_provisioning_cache_dir(prov_dir_override)
        .unwrap_or_else(default_provisioning_cache_dir);
    let team_hint = resolve_team_hint(args, vcfg);
    if let Some(mat) = try_load_partitioned_dev_signing(&prov_dir, team_hint.as_deref()) {
        return with_team(mat);
    }
    if let Ok(entries) = fs::read_dir(&prov_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("p12") {
                let pass_sidecar = PathBuf::from(format!("{}.pass", p.display()));
                let pw = fs::read_to_string(&pass_sidecar)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        std::env::var(&args.p12_password_env)
                            .ok()
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_else(|| "xcloom".to_string());
                if let Ok(mat) = SigningMaterial::from_p12_file(&p, &pw, None) {
                    return with_team(mat);
                }
            }
        }
    }

    bail!(
        "xcloom dev --device physical requires a real Apple Development certificate (iOS AMFI rejects ad-hoc dylibs): pass `--p12 <dev.p12>`, `--cert <cert.pem> --key <key.pem>`, or run `xcloom provision --profile-type ios-app-development --bundle-id <id>`"
    )
}

fn resolve_team_hint(args: &DevOptions, vcfg: &XCLoomRepoConfig) -> Option<String> {
    (!args.team_id.trim().is_empty())
        .then(|| args.team_id.trim().to_string())
        .or_else(|| (!vcfg.team_id.trim().is_empty()).then(|| vcfg.team_id.trim().to_string()))
        .or_else(|| {
            std::env::var("ASC_TEAM_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// Resolve physical-device signing for `xcloom dev`: cached credentials first, then local
/// interactive macOS Keychain development identity fallback.
pub(crate) fn resolve_dev_physical_signing(
    args: &DevOptions,
    vcfg: &XCLoomRepoConfig,
) -> Result<DevPhysicalSigning> {
    let allow_host_probe = cfg!(target_os = "macos")
        && !is_keychain_fallback_disabled_by_env()
        && !xcloom_core::config::is_cargo_test_process();
    let probed = allow_host_probe.then(probe_macos_keychain_dev_identities);
    resolve_dev_physical_signing_with_identities(args, vcfg, None, probed.as_deref())
}

/// Testable entry point for `resolve_dev_physical_signing` with injectable Keychain identities.
pub(crate) fn resolve_dev_physical_signing_with_identities(
    args: &DevOptions,
    vcfg: &XCLoomRepoConfig,
    prov_dir_override: Option<&Path>,
    keychain_identities: Option<&[LocalKeychainIdentity]>,
) -> Result<DevPhysicalSigning> {
    if args.p12.is_some() || (args.cert.is_some() && args.key.is_some()) {
        let (team, mat) = resolve_dev_device_signing_with_prov_dir(args, vcfg, prov_dir_override)?;
        return Ok(DevPhysicalSigning::Pure(team, mat));
    }
    if let Ok((team, mat)) = resolve_dev_device_signing_with_prov_dir(args, vcfg, prov_dir_override)
    {
        return Ok(DevPhysicalSigning::Pure(team, mat));
    }

    let team_hint = resolve_team_hint(args, vcfg);
    if let Some(identities) = keychain_identities
        && let Some(id) = select_dev_keychain_identity(identities, team_hint.as_deref())
    {
        let team_id = id.team_id.clone().or(team_hint).unwrap_or_default();
        if !team_id.is_empty() {
            if !args.json {
                eprintln!("xcloom: {}", format_keychain_fallback_notice(&id, &team_id));
            }
            return Ok(DevPhysicalSigning::MacOsKeychain {
                team_id,
                identity: id,
            });
        }
    }

    resolve_dev_device_signing_with_prov_dir(args, vcfg, prov_dir_override)
        .map(|(team, mat)| DevPhysicalSigning::Pure(team, mat))
}

fn select_dev_keychain_identity(
    identities: &[LocalKeychainIdentity],
    team_hint: Option<&str>,
) -> Option<LocalKeychainIdentity> {
    let wanted = team_hint.map(str::trim).filter(|s| !s.is_empty());
    identities
        .iter()
        .find(|id| match (wanted, id.team_id.as_deref()) {
            (Some(wt), Some(it)) => wt == it,
            (Some(_), None) => false,
            (None, _) => id.team_id.is_some(),
        })
        .cloned()
}

fn identity_matches_optional_team(id: &LocalKeychainIdentity, team_hint: Option<&str>) -> bool {
    match (team_hint, id.team_id.as_deref()) {
        // Only enforce strict team filtering when `team_id` came from X.509 OU (`cert_sha256_hex.is_some()`).
        (Some(wt), Some(it)) if id.cert_sha256_hex.is_some() => wt == it,
        _ => true,
    }
}

/// True when local interactive macOS Keychain has at least one usable Apple Development identity
/// matching `team_hint` (never probes on non-macOS, in CI, untrusted PR mode, locked Keychain, or
/// inside `cargo test`).
pub(crate) fn has_local_keychain_ios_dev_identity(team_hint: &str) -> bool {
    if !cfg!(target_os = "macos")
        || is_keychain_fallback_disabled_by_env()
        || xcloom_core::config::is_untrusted_pr_env()
        || xcloom_core::config::is_cargo_test_process()
        || is_macos_default_keychain_locked()
    {
        return false;
    }
    let team_opt = (!team_hint.trim().is_empty()).then_some(team_hint.trim());
    probe_macos_keychain_dev_identities()
        .iter()
        .any(|id| identity_matches_optional_team(id, team_opt))
}

/// True when the Keychain holds an identity `xcloom preview` can sign a device app with for
/// `team_hint`: Apple Development (Development profiles) or Apple Distribution (Ad Hoc profiles).
/// Same guards as [`has_local_keychain_ios_dev_identity`].
pub(crate) fn has_local_keychain_preview_identity(team_hint: &str) -> bool {
    if !cfg!(target_os = "macos")
        || is_keychain_fallback_disabled_by_env()
        || xcloom_core::config::is_untrusted_pr_env()
        || xcloom_core::config::is_cargo_test_process()
        || is_macos_default_keychain_locked()
    {
        return false;
    }
    let team_opt = (!team_hint.trim().is_empty()).then_some(team_hint.trim());
    probe_macos_keychain_codesigning_identities()
        .iter()
        .any(|id| preview_identity_matches(id, team_opt))
}

/// Whether `id` can sign a preview for `team_hint`. Pure.
pub(crate) fn preview_identity_matches(
    id: &LocalKeychainIdentity,
    team_hint: Option<&str>,
) -> bool {
    xcloom_sign::is_ios_device_identity_common_name(&id.common_name)
        && identity_matches_optional_team(id, team_hint)
}

/// True when local interactive macOS Keychain holds a valid signing identity whose certificate is
/// authorized by `profile` (matching `profile.profile_channel` and `DeveloperCertificates`).
pub(crate) fn has_local_keychain_identity_for_profile(
    profile: &ProvisioningProfileMeta,
    team_hint: &str,
) -> bool {
    if !cfg!(target_os = "macos")
        || is_keychain_fallback_disabled_by_env()
        || xcloom_core::config::is_untrusted_pr_env()
        || xcloom_core::config::is_cargo_test_process()
        || is_macos_default_keychain_locked()
    {
        return false;
    }
    let wanted_team = (!team_hint.trim().is_empty())
        .then_some(team_hint.trim())
        .or_else(|| (!profile.team_id.trim().is_empty()).then_some(profile.team_id.trim()));
    let identities = match profile.profile_channel {
        ProfileChannel::Development => probe_macos_keychain_dev_identities(),
        _ => probe_macos_keychain_codesigning_identities(),
    };
    identities.iter().any(|id| {
        if !identity_matches_optional_team(id, wanted_team) {
            return false;
        }
        match id.cert_sha256_hex.as_deref() {
            Some(fp) => profile.contains_cert_sha256(fp),
            None => true,
        }
    })
}

/// True when local interactive macOS Keychain fallback can build an unsigned/ad-hoc `.app` first
/// and sign it locally with `/usr/bin/codesign` before physical-device install.
pub(crate) fn is_local_keychain_ios_fallback_candidate(team_hint: &str) -> bool {
    if !cfg!(target_os = "macos")
        || is_keychain_fallback_disabled_by_env()
        || xcloom_core::config::is_untrusted_pr_env()
        || xcloom_core::config::is_cargo_test_process()
        || is_macos_default_keychain_locked()
    {
        return false;
    }
    let prov_dir = xcloom_asc::resolve_provisioning_cache_dir(None)
        .unwrap_or_else(default_provisioning_cache_dir);
    let team_opt = (!team_hint.trim().is_empty()).then_some(team_hint.trim());
    if try_load_partitioned_dev_signing(&prov_dir, team_opt).is_some() {
        return false;
    }
    has_local_keychain_ios_dev_identity(team_hint)
}

/// Returns `true` if a failed `run_local_pipeline(..., platform: "ios")` error was caused by
/// unimported Keychain credentials and can be retried with local macOS Keychain fallback.
pub(crate) fn is_keychain_unimported_build_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    msg.contains("XCLOOM-SIGN-KEYCHAIN-UNIMPORTED") || msg.contains("XCLOOM-DIRECT-SIGNING")
}

/// Attach actionable remediation when macOS `/usr/bin/codesign` fails due to a locked or
/// non-interactive login Keychain (`errSecInteractionNotAllowed`).
pub(crate) fn annotate_keychain_codesign_error(err: anyhow::Error) -> anyhow::Error {
    let rendered = format!("{err:#}");
    if let Some(hint) = classify_codesign_keychain_error(&rendered) {
        return err.context(hint);
    }
    err
}

/// Ensure a physical-device `.app` bundle has an embedded provisioning profile and non-adhoc
/// Apple signature before `devicectl` installs it:
/// 1. Already signed non-adhoc + `embedded.mobileprovision` present -> no-op.
/// 2. Cached credentials in `~/.cache/xcloom/provisioning` -> embed + pure signing.
/// 3. Local interactive macOS Keychain identity + Xcode profile -> embed + `/usr/bin/codesign`
///    (including per-`.appex` provisioning profiles and intersected real entitlements).
pub(crate) fn sign_physical_app_if_needed(
    app_path: &Path,
    bundle_id: &str,
    team_hint: &str,
    device_udid: Option<&str>,
    quiet_json: bool,
) -> Result<Option<String>> {
    let embedded = app_path.join("embedded.mobileprovision");
    let already_device_signed = embedded.is_file()
        && verify_signature_pure(app_path)
            .map(|vr| vr.valid && !vr.adhoc)
            .unwrap_or(false);
    if already_device_signed {
        return Ok(None);
    }

    let prov_cache = xcloom_asc::resolve_provisioning_cache_dir(None)
        .unwrap_or_else(default_provisioning_cache_dir);
    let team_opt = (!team_hint.trim().is_empty()).then_some(team_hint.trim());
    let udid_opt = device_udid.map(str::trim).filter(|s| !s.is_empty());
    if prov_cache.is_dir() && !bundle_id.trim().is_empty() {
        let mut bundles = vec![(app_path.to_path_buf(), bundle_id.trim().to_string())];
        bundles.extend(xcloom_pack::ota::nested_bundles::collect_nested_bundles_strict(app_path)?);
        let bundle_ids: Vec<String> = bundles.iter().map(|(_, bid)| bid.clone()).collect();
        let req = xcloom_asc::LocalSigningResolveRequest {
            cache_root: prov_cache.clone(),
            team_id: team_opt.map(String::from),
            channel: ProfileChannel::Development,
            bundle_ids,
            required_device_udid: udid_opt.map(String::from),
            entitlements_by_bundle_id: BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        };
        if let Ok(res) = xcloom_asc::resolve_local_signing_bundle(&req)
            && let Ok(mat) = res.load_signing_material(None)
        {
            let mut ent_map = BTreeMap::new();
            for (bpath, bid) in &bundles {
                let pm = res
                    .profiles_by_bundle_id
                    .get(bid)
                    .map(|m| &m.meta)
                    .with_context(|| format!("missing cached profile for bundle '{bid}'"))?;
                let b_embedded = bpath.join("embedded.mobileprovision");
                fs::write(&b_embedded, &pm.raw_bytes).with_context(|| {
                    format!("embedding cached profile into {}", b_embedded.display())
                })?;
                let compiled = read_bundle_embedded_entitlements(bpath);
                let decided = signed_entitlements_for(&BundleEntitlementsInput {
                    compiled: &compiled,
                    profile: Some(pm),
                    policy: EntitlementsPolicy::Auto,
                    bundle_id_suffix: "",
                    team_id: &res.team_id,
                    bundle_id: bid,
                    root_rename: None,
                    is_macos: false,
                });
                ent_map.insert(bpath.clone(), decided.signed);
            }
            sign_app_tree_pure(app_path, &res.team_id, &ent_map, &mat)?;
            return Ok(None);
        }
    }

    if is_macos_default_keychain_locked() {
        bail!(
            "macOS login Keychain is locked (errSecInteractionNotAllowed); unlock it with `security unlock-keychain ~/Library/Keychains/login.keychain-db` or cache signing credentials with `xcloom sign import-keychain`"
        );
    }

    match discover_local_keychain_signing_plan_for_channel(
        Some(&prov_cache),
        ProfileChannel::Development,
        bundle_id,
        None,
        team_opt,
        udid_opt,
    ) {
        LocalKeychainMatch::Matched(plan) => {
            let profile_dirs = default_local_profile_dirs(Some(&prov_cache));
            let extension_profiles: Vec<ProvisioningProfileMeta> =
                load_profiles_with_paths(&profile_dirs)
                    .into_iter()
                    .map(|p| p.meta)
                    .collect();
            sign_app_tree_with_macos_codesign_with_extensions(
                app_path,
                &plan.identity.sha1_hex,
                &plan.profile,
                &extension_profiles,
                &plan.team_id,
                bundle_id,
                None,
                udid_opt,
                plan.identity.cert_sha256_hex.as_deref(),
            )
            .map_err(annotate_keychain_codesign_error)?;
            let notice = format_keychain_fallback_notice(&plan.identity, &plan.team_id);
            if !quiet_json {
                eprintln!("xcloom: {notice}");
            }
            Ok(Some(notice))
        }
        LocalKeychainMatch::UdidNotProvisioned { udid, profile, .. } => {
            bail!(
                "device UDID '{udid}' is not listed in provisioning profile '{}' for '{bundle_id}'; run `xcloom provision --bundle-id {bundle_id} --profile-type ios-app-development --device {udid}:iPhone`",
                profile.name
            )
        }
        LocalKeychainMatch::BaseBundleIdOnly {
            requested_bundle_id,
            base_bundle_id,
            ..
        } => {
            bail!(
                "{}",
                xcloom_sign::format_dev_suffix_profile_mismatch_error(
                    &requested_bundle_id,
                    &base_bundle_id
                )
            )
        }
        LocalKeychainMatch::Unavailable { reason } => {
            bail!(
                "physical-device install for '{bundle_id}' requires a Development signing identity and provisioning profile ({reason}); run `xcloom sign import-keychain` or `xcloom provision --bundle-id {bundle_id} --profile-type ios-app-development`"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annotate_keychain_codesign_error_surfaces_locked_keychain_remediation() {
        let raw = anyhow::anyhow!(
            "/usr/bin/codesign failed on MyApp.app: errSecInternalComponent / User interaction is not allowed."
        );
        let annotated = annotate_keychain_codesign_error(raw);
        let msg = format!("{annotated:#}");
        assert!(msg.contains("security unlock-keychain"), "{msg}");
        assert!(msg.contains("xcloom sign import-keychain"), "{msg}");

        let unrelated = anyhow::anyhow!("missing bundle executable");
        let unchanged = format!("{:#}", annotate_keychain_codesign_error(unrelated));
        assert_eq!(unchanged, "missing bundle executable");
    }
}
