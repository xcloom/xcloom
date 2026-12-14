use super::store::{
    build_cached_cert_entry, build_cached_profile_entry, load_team_manifest,
    migrate_legacy_flat_store, sanitize_team_dir_name, save_team_manifest_locked,
    set_macos_backup_exclude_xattr, team_dir_path, try_load_cached_signing_assets_inner,
    CertSource, ProvisionLock, TeamProvisionManifest,
};
use super::{
    decode_asc_base64, default_provisioning_cache_dir, generate_rsa2048_csr,
    infer_asc_capabilities_from_entitlements, is_asc_cert_expired, is_asc_cert_reusable,
    p12_password_for_cache, profile_matches_cert_and_bundle,
    profile_satisfies_requested_capabilities, resolve_bundle_entitlements,
    sanitize_asc_bundle_name, spki_sha256_of_cert_der, spki_sha256_of_private_key,
    try_load_cached_signing_assets_with_options, write_secret_file_0600, AscBundleId,
    AscCertificate, AscCertificateType, AscDevice, AscProfile, AscProfileType, PlannedChange,
    ProvisionOptions, ProvisionPlan, ProvisionRequest, ProvisionedAssets,
    LEGACY_CACHE_P12_PASSWORD,
};
use crate::{AscApiError, AscCredentials, AscUploadClient};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use p256::elliptic_curve::zeroize::Zeroizing;
use plist::Dictionary;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sign::der_cms::{
    build_pkcs10_csr_der, export_pkcs12_bundle, extract_x509_cert_details, parse_pkcs12_bundle,
    CodeSignPrivateKey,
};
use xcloom_sign::profile::ProvisioningProfileMeta;

/// Discover candidate local private keys (`.key.pem`, `.der`, `.p12` from `ProvisionOptions`,
/// `XCLOOM_KEY_PATH`, `XCLOOM_P12_PATH`, and the target team partition inside `cache_dir`) paired
/// with their 32-byte SPKI SHA-256 fingerprint.
///
/// Scoped to `team_id`'s partition when specified so keys from unrelated teams are never mixed.
pub(crate) fn collect_candidate_local_keys(
    opts: &ProvisionOptions,
    cache_dir: &Path,
    team_id: Option<&str>,
) -> Vec<(CodeSignPrivateKey, [u8; 32])> {
    let mut out: Vec<(CodeSignPrivateKey, [u8; 32])> = Vec::new();
    let mut seen = BTreeSet::new();

    let mut try_push = |pk: CodeSignPrivateKey| {
        if let Ok(fp) = spki_sha256_of_private_key(&pk)
            && seen.insert(fp)
        {
            out.push((pk, fp));
        }
    };

    for kp in &opts.candidate_key_paths {
        if let Ok(raw) = fs::read(kp)
            && let Ok(pk) = CodeSignPrivateKey::from_pem_or_der(&raw)
        {
            try_push(pk);
        }
    }
    for (p12_p, pw) in &opts.candidate_p12_paths {
        if let Ok(raw) = fs::read(p12_p)
            && let Ok((pk, _)) = parse_pkcs12_bundle(&raw, pw)
        {
            try_push(pk);
        }
    }
    if let Ok(env_kp) = std::env::var("XCLOOM_KEY_PATH") {
        let p = Path::new(env_kp.trim());
        if p.is_file()
            && let Ok(raw) = fs::read(p)
            && let Ok(pk) = CodeSignPrivateKey::from_pem_or_der(&raw)
        {
            try_push(pk);
        }
    }
    if let Ok(env_p12) = std::env::var("XCLOOM_P12_PATH") {
        let p = Path::new(env_p12.trim());
        if p.is_file() {
            let pw = std::env::var("XCLOOM_P12_PASSWORD")
                .ok()
                .unwrap_or_else(|| opts.request.p12_password.clone());
            if let Ok(raw) = fs::read(p)
                && let Ok((pk, _)) = parse_pkcs12_bundle(&raw, &pw)
            {
                try_push(pk);
            }
        }
    }

    let mut scan_dirs = Vec::new();
    if let Some(tid) = team_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(tdir) = team_dir_path(cache_dir, tid)
            && tdir.is_dir()
        {
            scan_dirs.push(tdir);
        }
    } else {
        // Scan cache root for legacy files, and if there is exactly one partitioned team dir,
        // scan that team dir too without bleeding across multiple teams.
        scan_dirs.push(cache_dir.to_path_buf());
        if let Ok(teams) = super::store::list_cached_team_ids(cache_dir)
            && teams.len() == 1
            && let Ok(tdir) = team_dir_path(cache_dir, &teams[0])
        {
            scan_dirs.push(tdir);
        }
    }

    for dir in scan_dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if !p.is_file() {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.starts_with('.') {
                continue;
            }
            if fname.ends_with(".pem") || fname.ends_with(".key") {
                if let Ok(raw) = fs::read(&p)
                    && let Ok(pk) = CodeSignPrivateKey::from_pem_or_der(&raw)
                {
                    try_push(pk);
                }
            } else if (fname.ends_with(".p12") || fname.ends_with(".pfx"))
                && let Ok(raw) = fs::read(&p)
            {
                let sidecar = fs::read_to_string(p.with_file_name(format!("{fname}.password")))
                    .ok()
                    .map(|s| s.trim().to_string());
                let mut cands: Vec<&str> = Vec::new();
                if let Some(ref s) = sidecar {
                    cands.push(s.as_str());
                }
                if !opts.request.p12_password.is_empty() {
                    cands.push(opts.request.p12_password.as_str());
                }
                cands.push(LEGACY_CACHE_P12_PASSWORD);
                cands.push("");
                for cand_pw in cands {
                    if let Ok((pk, _)) = parse_pkcs12_bundle(&raw, cand_pw) {
                        try_push(pk);
                        break;
                    }
                }
            }
        }
    }

    out
}

/// `POST /v1/certificates` was refused because the certificate quota is full (structured check
/// on the JSON:API error `code`/`detail`, see [`AscApiError::is_certificate_quota_conflict`]).
pub(crate) fn is_cert_quota_conflict(err: &anyhow::Error) -> bool {
    AscApiError::find(err)
        .map(|e| e.is_certificate_quota_conflict())
        .unwrap_or(false)
}

fn certificate_quota_full_error(
    cert_type: AscCertificateType,
    api_err: &anyhow::Error,
    compatible: &[AscCertificate],
    revoke_expired_requested: bool,
) -> anyhow::Error {
    let reason = AscApiError::find(api_err)
        .map(|e| format!("{} {}", e.status_line, e.first_code_and_detail()))
        .unwrap_or_else(|| format!("{api_err:#}"));
    let expired_note = if revoke_expired_requested {
        "--revoke-expired found no expired certificate of a compatible type, so nothing was revoked.\n"
    } else {
        "No certificate was revoked.\n"
    };
    anyhow::anyhow!(
        "App Store Connect certificate quota is full for {ct} (HTTP {reason}).\n\
         Certificates of compatible types ({compat}) currently on this account:\n{table}\n\n\
         {expired_note}\
         Options:\n\
         \x20 1) Reuse one of these certificates: pass its private key with --key <file.pem> or --p12 <file.p12>; XCLoom matches it by public key (SPKI SHA-256) and creates no new certificate.\n\
         \x20 2) If a certificate above is marked [EXPIRED], re-run with --revoke-expired (revokes only expired certificates).\n\
         \x20 3) Revoke one specific certificate you no longer use: re-run with --revoke-certificate <ID>. Revoking invalidates every provisioning profile and every machine that signs with that certificate.\n\
         \x20 4) Revoke it yourself in the Apple Developer portal (Certificates, Identifiers & Profiles), then re-run.",
        ct = cert_type.as_str(),
        compat = cert_type.compatible_type_strings().join(", "),
        table = format_active_certificates_table(compatible),
    )
}

pub(crate) fn format_active_certificates_table(certs: &[AscCertificate]) -> String {
    if certs.is_empty() {
        return "  (no certificates returned by GET /v1/certificates)".to_string();
    }
    let mut lines = Vec::with_capacity(certs.len() + 2);
    lines.push(format!(
        "  {:<16} {:<24} {:<18} {:<26} Display Name",
        "ID", "Type", "Serial", "Expires"
    ));
    lines.push(format!(
        "  {:-<16} {:-<24} {:-<18} {:-<26} {:-<28}",
        "", "", "", "", ""
    ));
    for c in certs {
        let exp = c.expiration_date.as_deref().unwrap_or("unknown");
        let exp_tag = if is_asc_cert_expired(Some(exp)) {
            format!("{exp} [EXPIRED]")
        } else {
            exp.to_string()
        };
        lines.push(format!(
            "  {:<16} {:<24} {:<18} {:<26} {}",
            c.id,
            c.certificate_type,
            if c.serial_number.is_empty() {
                "-"
            } else {
                c.serial_number.as_str()
            },
            exp_tag,
            if c.display_name.is_empty() {
                "-"
            } else {
                c.display_name.as_str()
            }
        ));
    }
    lines.join("\n")
}

fn parse_asc_certificate(item: &serde_json::Value) -> Result<AscCertificate> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing certificate id in ASC response"))?
        .to_string();
    let attrs = &item["attributes"];
    let b64 = attrs["certificateContent"].as_str().unwrap_or("");
    let cert_der = if b64.is_empty() {
        Vec::new()
    } else {
        decode_asc_base64(b64)?
    };
    Ok(AscCertificate {
        id,
        certificate_type: attrs["certificateType"].as_str().unwrap_or("").to_string(),
        display_name: attrs["displayName"]
            .as_str()
            .or_else(|| attrs["name"].as_str())
            .unwrap_or("")
            .to_string(),
        serial_number: attrs["serialNumber"].as_str().unwrap_or("").to_string(),
        expiration_date: attrs["expirationDate"].as_str().map(|s| s.to_string()),
        cert_der,
    })
}

fn parse_asc_bundle_id(item: &serde_json::Value) -> Result<AscBundleId> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing bundleId id in ASC response"))?
        .to_string();
    let attrs = &item["attributes"];
    Ok(AscBundleId {
        id,
        identifier: attrs["identifier"].as_str().unwrap_or("").to_string(),
        name: attrs["name"].as_str().unwrap_or("").to_string(),
        platform: attrs["platform"].as_str().unwrap_or("IOS").to_string(),
        seed_id: attrs["seedId"].as_str().unwrap_or("").to_string(),
    })
}

fn parse_asc_device(item: &serde_json::Value) -> Result<AscDevice> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing device id in ASC response"))?
        .to_string();
    let attrs = &item["attributes"];
    Ok(AscDevice {
        id,
        name: attrs["name"].as_str().unwrap_or("").to_string(),
        udid: attrs["udid"].as_str().unwrap_or("").to_string(),
        platform: attrs["platform"].as_str().unwrap_or("IOS").to_string(),
        device_class: attrs["deviceClass"].as_str().unwrap_or("").to_string(),
        status: attrs["status"].as_str().unwrap_or("ENABLED").to_string(),
    })
}

fn parse_asc_profile(item: &serde_json::Value) -> Result<AscProfile> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing profile id in ASC response"))?
        .to_string();
    let attrs = &item["attributes"];
    let b64 = attrs["profileContent"].as_str().unwrap_or("");
    let raw_bytes = if b64.is_empty() {
        Vec::new()
    } else {
        decode_asc_base64(b64)?
    };
    Ok(AscProfile {
        id,
        name: attrs["name"].as_str().unwrap_or("").to_string(),
        uuid: attrs["uuid"].as_str().unwrap_or("").to_string(),
        profile_type: attrs["profileType"].as_str().unwrap_or("").to_string(),
        profile_state: attrs["profileState"].as_str().unwrap_or("").to_string(),
        expiration_date: attrs["expirationDate"].as_str().map(|s| s.to_string()),
        raw_bytes,
    })
}

struct SelectedCertMaterial {
    cert_id: String,
    cert_der: Vec<u8>,
    key: Option<CodeSignPrivateKey>,
    key_pem: Zeroizing<String>,
    existing_paths: Option<(PathBuf, PathBuf, PathBuf, Option<PathBuf>)>,
}

struct ResolvedAscCert {
    mat: SelectedCertMaterial,
    certificate_label: String,
    reused_existing_cert: bool,
    revoked_certificate_ids: Vec<String>,
}

struct CertResolveParams<'a> {
    opts: &'a ProvisionOptions,
    cache_dir: &'a Path,
    requested_team: Option<&'a str>,
    cert_type: AscCertificateType,
    mint_key_override: Option<&'a CodeSignPrivateKey>,
    dry_run: bool,
}

struct ProfileSyncParams<'a> {
    opts: &'a ProvisionOptions,
    requested_team: Option<&'a str>,
    cert_mat: &'a SelectedCertMaterial,
    device_ids: &'a [String],
    dry_run: bool,
}

struct SyncedProfiles {
    collected_profiles: Vec<(String, String, String, Vec<u8>)>,
    synced_capabilities_by_bundle_id: BTreeMap<String, Vec<String>>,
}

struct PersistProvisionedInput<'a> {
    req: &'a ProvisionRequest,
    cert_type: AscCertificateType,
    cache_dir: &'a Path,
    effective_team: String,
    resolved_cert: ResolvedAscCert,
    synced: SyncedProfiles,
    warnings: Vec<String>,
}

enum ProvisionOutcome {
    Assets(Box<ProvisionedAssets>),
    Plan(Box<ProvisionPlan>),
}

fn find_reusable_local_cert(
    params: &CertResolveParams<'_>,
    remote_certs: &[AscCertificate],
    detected_team: &mut String,
) -> Result<Option<SelectedCertMaterial>> {
    let req = &params.opts.request;
    let compat_types = params.cert_type.compatible_type_strings();

    // 1a. Check existing cached cert in the requested team's manifest (or single cached team).
    if !req.force_refresh {
        let candidate_teams: Vec<String> = if let Some(tid) = params.requested_team {
            vec![tid.to_string()]
        } else {
            let teams = super::store::list_cached_team_ids(params.cache_dir).unwrap_or_default();
            if teams.len() == 1 {
                teams
            } else {
                Vec::new()
            }
        };
        for tid in candidate_teams {
            let Some(manifest) = load_team_manifest(params.cache_dir, &tid)? else {
                continue;
            };
            let tdir = team_dir_path(params.cache_dir, &tid)?;
            for entry in manifest
                .certs
                .iter()
                .filter(|c| compat_types.contains(&c.cert_type.as_str()))
            {
                let cp = tdir.join(&entry.cert_file);
                let kp = if entry.key_file.trim().is_empty() {
                    PathBuf::new()
                } else {
                    tdir.join(&entry.key_file)
                };
                let pp = tdir.join(&entry.p12_file);
                let Some((c_der, pk, k_pem)) =
                    super::store::load_cached_cert_key_and_der(&tdir, entry)
                else {
                    continue;
                };
                if remote_certs.iter().any(|rc| {
                    rc.id == entry.id && is_asc_cert_reusable(rc.expiration_date.as_deref())
                }) {
                    let pw_path = entry.p12_password_file.as_ref().map(|f| tdir.join(f));
                    if detected_team.is_empty() {
                        *detected_team = tid;
                    }
                    return Ok(Some(SelectedCertMaterial {
                        cert_id: entry.id.clone(),
                        cert_der: c_der,
                        key: Some(pk),
                        key_pem: k_pem,
                        existing_paths: Some((cp, kp, pp, pw_path)),
                    }));
                }
            }
        }
    }

    // 1b. Cross-machine SPKI SHA-256 public-key reuse scoped to target team.
    let local_keys =
        collect_candidate_local_keys(params.opts, params.cache_dir, params.requested_team);
    for rc in remote_certs {
        if rc.cert_der.is_empty() || !is_asc_cert_reusable(rc.expiration_date.as_deref()) {
            continue;
        }
        if !rc.certificate_type.is_empty() && !compat_types.contains(&rc.certificate_type.as_str())
        {
            continue;
        }
        // If explicit team requested and remote cert carries an OU, verify it matches!
        if let Some(req_t) = params.requested_team
            && let Ok(d) = extract_x509_cert_details(&rc.cert_der)
            && let Some(ref cert_t) = d.team_id
            && cert_t != req_t
        {
            continue;
        }
        let Ok(rc_spki_fp) = spki_sha256_of_cert_der(&rc.cert_der) else {
            continue;
        };
        for (local_pk, local_fp) in &local_keys {
            if &rc_spki_fp != local_fp {
                continue;
            }
            let key_pem = local_pk.to_pkcs8_pem()?;
            if detected_team.is_empty()
                && let Ok(d) = extract_x509_cert_details(&rc.cert_der)
                && let Some(t) = d.team_id
            {
                *detected_team = t;
            }
            return Ok(Some(SelectedCertMaterial {
                cert_id: rc.id.clone(),
                cert_der: rc.cert_der.clone(),
                key: Some(local_pk.clone()),
                key_pem,
                existing_paths: None,
            }));
        }
    }

    Ok(None)
}

fn planned(action: &str, target: impl Into<String>, detail: impl Into<String>) -> PlannedChange {
    PlannedChange {
        action: action.to_string(),
        target: target.into(),
        detail: detail.into(),
        only_if_quota_full: false,
    }
}

impl AscUploadClient {
    pub async fn list_certificates(
        &self,
        cert_type: Option<AscCertificateType>,
    ) -> Result<Vec<AscCertificate>> {
        let mut query = vec![("limit", "200".to_string())];
        if let Some(ct) = cert_type {
            query.push(("filter[certificateType]", ct.as_str().to_string()));
        }
        let items = self.get_all_pages("/v1/certificates", &query).await?;
        items.iter().map(parse_asc_certificate).collect()
    }

    /// Mint & download an X.509 `.cer` signing certificate via `POST /v1/certificates`.
    pub async fn create_certificate(
        &self,
        csr_der: &[u8],
        cert_type: AscCertificateType,
    ) -> Result<AscCertificate> {
        let csr_b64 = B64_STD.encode(csr_der);
        let payload = json!({
            "data": {
                "type": "certificates",
                "attributes": {
                    "csrContent": csr_b64,
                    "certificateType": cert_type.as_str(),
                }
            }
        });
        let body = self.post_json("/v1/certificates", &payload).await?;
        parse_asc_certificate(&body["data"])
    }

    /// Revoke a certificate slot on App Store Connect (`DELETE /v1/certificates/{id}`).
    pub async fn revoke_certificate(&self, certificate_id: &str) -> Result<()> {
        self.delete_req(&format!("/v1/certificates/{certificate_id}"))
            .await
    }

    pub async fn list_bundle_ids(
        &self,
        identifier_filter: Option<&str>,
    ) -> Result<Vec<AscBundleId>> {
        let mut query = vec![("limit", "200".to_string())];
        if let Some(id_f) = identifier_filter.filter(|s| !s.is_empty()) {
            query.push(("filter[identifier]", id_f.to_string()));
        }
        let items = self.get_all_pages("/v1/bundleIds", &query).await?;
        items.iter().map(parse_asc_bundle_id).collect()
    }

    async fn find_bundle_id(&self, identifier: &str) -> Result<Option<AscBundleId>> {
        Ok(self
            .list_bundle_ids(Some(identifier))
            .await?
            .into_iter()
            .find(|b| b.identifier == identifier))
    }

    /// Look up an exact `BundleId` record on App Store Connect, registering it via `POST /v1/bundleIds` if absent.
    pub async fn ensure_bundle_id(
        &self,
        identifier: &str,
        name: Option<&str>,
        platform: &str,
    ) -> Result<AscBundleId> {
        if let Some(found) = self.find_bundle_id(identifier).await? {
            return Ok(found);
        }
        let display_name = name
            .filter(|s| !s.trim().is_empty())
            .map(sanitize_asc_bundle_name)
            .unwrap_or_else(|| sanitize_asc_bundle_name(identifier));
        let eff_platform = if platform.trim().is_empty() {
            "IOS"
        } else {
            platform.trim()
        };
        let payload = json!({
            "data": {
                "type": "bundleIds",
                "attributes": {
                    "identifier": identifier,
                    "name": display_name,
                    "platform": eff_platform,
                }
            }
        });
        let body = self.post_json("/v1/bundleIds", &payload).await?;
        parse_asc_bundle_id(&body["data"])
    }

    /// Query currently enabled `bundleIdCapabilities` (`GET /v1/bundleIds/{id}/bundleIdCapabilities`).
    ///
    /// Apple's live ASC API v1 rejects `limit` on this nested relationship endpoint with HTTP 400
    /// `PARAMETER_ERROR.ILLEGAL: limit`, so no `limit` query parameter is sent.
    pub async fn list_bundle_id_capabilities(
        &self,
        bundle_id_resource_id: &str,
    ) -> Result<Vec<String>> {
        let items = self
            .get_all_pages(
                &format!("/v1/bundleIds/{bundle_id_resource_id}/bundleIdCapabilities"),
                &[],
            )
            .await?;
        Ok(items
            .iter()
            .filter_map(|item| {
                item["attributes"]["capabilityType"]
                    .as_str()
                    .map(|s| s.to_string())
            })
            .collect())
    }

    async fn post_bundle_id_capability(
        &self,
        bundle_id_resource_id: &str,
        capability_type: &str,
        with_icloud_settings: bool,
    ) -> Result<()> {
        let mut attrs = json!({
            "capabilityType": capability_type,
        });
        if with_icloud_settings {
            attrs["settings"] = json!([{
                "key": "ICLOUD_VERSION",
                "options": [{ "key": "XCODE_6", "enabled": true }]
            }]);
        }
        let payload = json!({
            "data": {
                "type": "bundleIdCapabilities",
                "attributes": attrs,
                "relationships": {
                    "bundleId": {
                        "data": {
                            "type": "bundleIds",
                            "id": bundle_id_resource_id,
                        }
                    }
                }
            }
        });
        self.post_json("/v1/bundleIdCapabilities", &payload)
            .await
            .map(|_| ())
    }

    async fn conflict_means_already_enabled(
        &self,
        err: &anyhow::Error,
        bundle_id_resource_id: &str,
        capability_type: &str,
    ) -> Result<bool> {
        if AscApiError::find(err).map(|e| e.status) != Some(409) {
            return Ok(false);
        }
        Ok(self
            .list_bundle_id_capabilities(bundle_id_resource_id)
            .await?
            .iter()
            .any(|c| c == capability_type))
    }

    /// Enable a single `CapabilityType` on a `BundleId` (`POST /v1/bundleIdCapabilities`).
    pub async fn enable_bundle_id_capability(
        &self,
        bundle_id_resource_id: &str,
        capability_type: &str,
    ) -> Result<()> {
        let is_icloud = capability_type == "ICLOUD";
        let first = self
            .post_bundle_id_capability(bundle_id_resource_id, capability_type, is_icloud)
            .await;
        let Err(e) = first else { return Ok(()) };
        if self
            .conflict_means_already_enabled(&e, bundle_id_resource_id, capability_type)
            .await?
        {
            return Ok(());
        }
        if !is_icloud {
            return Err(e);
        }
        match self
            .post_bundle_id_capability(bundle_id_resource_id, capability_type, false)
            .await
        {
            Ok(()) => Ok(()),
            Err(e2)
                if self
                    .conflict_means_already_enabled(&e2, bundle_id_resource_id, capability_type)
                    .await? =>
            {
                Ok(())
            }
            Err(e2) => {
                Err(e2.context(format!("first attempt with ICLOUD_VERSION settings: {e:#}")))
            }
        }
    }

    /// Inspect a parsed `.entitlements` plist and enable any missing capabilities on `bundle_id_resource_id`.
    pub async fn sync_bundle_id_capabilities(
        &self,
        bundle_id_resource_id: &str,
        entitlements: &Dictionary,
    ) -> Result<Vec<String>> {
        let missing = self
            .missing_bundle_id_capabilities(Some(bundle_id_resource_id), entitlements)
            .await?;
        for cap in &missing {
            self.enable_bundle_id_capability(bundle_id_resource_id, cap)
                .await?;
        }
        Ok(missing)
    }

    async fn missing_bundle_id_capabilities(
        &self,
        bundle_id_resource_id: Option<&str>,
        entitlements: &Dictionary,
    ) -> Result<Vec<String>> {
        let required = infer_asc_capabilities_from_entitlements(entitlements);
        if required.is_empty() {
            return Ok(Vec::new());
        }
        let existing: BTreeSet<String> = match bundle_id_resource_id {
            Some(id) => self
                .list_bundle_id_capabilities(id)
                .await?
                .into_iter()
                .collect(),
            None => BTreeSet::new(),
        };
        Ok(required
            .into_iter()
            .filter(|c| !existing.contains(c))
            .collect())
    }

    pub async fn list_devices(&self, platform: Option<&str>) -> Result<Vec<AscDevice>> {
        let mut query = vec![
            ("filter[status]", "ENABLED".to_string()),
            ("limit", "200".to_string()),
        ];
        if let Some(plat) = platform.filter(|s| !s.is_empty()) {
            query.push(("filter[platform]", plat.to_string()));
        }
        let items = self.get_all_pages("/v1/devices", &query).await?;
        items.iter().map(parse_asc_device).collect()
    }

    async fn find_device(&self, udid: &str) -> Result<Option<AscDevice>> {
        let items = self
            .get_all_pages(
                "/v1/devices",
                &[
                    ("filter[udid]", udid.to_string()),
                    ("limit", "200".to_string()),
                ],
            )
            .await?;
        for item in &items {
            let d = parse_asc_device(item)?;
            if d.udid.eq_ignore_ascii_case(udid) {
                return Ok(Some(d));
            }
        }
        Ok(None)
    }

    /// Register a physical device UDID via `POST /v1/devices` (idempotent if already registered).
    pub async fn register_device(
        &self,
        udid: &str,
        name: &str,
        platform: &str,
    ) -> Result<AscDevice> {
        let (dev, _) = self
            .register_device_with_created(udid, name, platform)
            .await?;
        Ok(dev)
    }

    async fn register_device_with_created(
        &self,
        udid: &str,
        name: &str,
        platform: &str,
    ) -> Result<(AscDevice, bool)> {
        if let Some(d) = self.find_device(udid).await? {
            return Ok((d, false));
        }
        let eff_name = if name.trim().is_empty() {
            format!("XCLoom Device {}", &udid[..udid.len().min(8)])
        } else {
            name.trim().to_string()
        };
        let eff_plat = if platform.trim().is_empty() {
            "IOS"
        } else {
            platform.trim()
        };
        let payload = json!({
            "data": {
                "type": "devices",
                "attributes": {
                    "name": eff_name,
                    "udid": udid,
                    "platform": eff_plat,
                }
            }
        });
        let body = self.post_json("/v1/devices", &payload).await?;
        Ok((parse_asc_device(&body["data"])?, true))
    }

    pub async fn list_profiles(
        &self,
        profile_type: Option<AscProfileType>,
        name_filter: Option<&str>,
    ) -> Result<Vec<AscProfile>> {
        let mut query = vec![("limit", "200".to_string())];
        if let Some(pt) = profile_type {
            query.push(("filter[profileType]", pt.as_str().to_string()));
        }
        if let Some(nf) = name_filter.filter(|s| !s.is_empty()) {
            query.push(("filter[name]", nf.to_string()));
        }
        let items = self.get_all_pages("/v1/profiles", &query).await?;
        items.iter().map(parse_asc_profile).collect()
    }

    pub async fn delete_profile(&self, profile_id: &str) -> Result<()> {
        self.delete_req(&format!("/v1/profiles/{profile_id}")).await
    }

    /// Create & download a `.mobileprovision` / `.provisionprofile` via `POST /v1/profiles`.
    pub async fn create_profile(
        &self,
        name: &str,
        profile_type: AscProfileType,
        bundle_id_resource_id: &str,
        cert_ids: &[String],
        device_ids: &[String],
    ) -> Result<AscProfile> {
        if cert_ids.is_empty() {
            bail!("create_profile requires at least one certificate ID");
        }
        let certs_json: Vec<serde_json::Value> = cert_ids
            .iter()
            .map(|id| json!({"type": "certificates", "id": id}))
            .collect();

        let mut relationships = json!({
            "bundleId": {
                "data": {
                    "type": "bundleIds",
                    "id": bundle_id_resource_id,
                }
            },
            "certificates": {
                "data": certs_json,
            }
        });

        if profile_type.requires_devices() {
            if device_ids.is_empty() {
                bail!(
                    "ASC profileType {} requires at least one registered device (pass device UDIDs to register)",
                    profile_type.as_str()
                );
            }
            let devs_json: Vec<serde_json::Value> = device_ids
                .iter()
                .map(|id| json!({"type": "devices", "id": id}))
                .collect();
            relationships["devices"] = json!({ "data": devs_json });
        }

        let payload = json!({
            "data": {
                "type": "profiles",
                "attributes": {
                    "name": name,
                    "profileType": profile_type.as_str(),
                },
                "relationships": relationships,
            }
        });
        let body = self.post_json("/v1/profiles", &payload).await?;
        parse_asc_profile(&body["data"])
    }

    pub(crate) async fn try_create_cert_with_universal_fallback(
        &self,
        csr_der: &[u8],
        cert_type: AscCertificateType,
    ) -> Result<AscCertificate> {
        match self.create_certificate(csr_der, cert_type).await {
            Ok(c) => Ok(c),
            Err(e) if is_cert_quota_conflict(&e) => Err(e),
            Err(e)
                if cert_type == AscCertificateType::IosDistribution
                    || cert_type == AscCertificateType::MacAppDistribution =>
            {
                self.create_certificate(csr_der, AscCertificateType::Distribution)
                    .await
                    .map_err(|e2| {
                        if is_cert_quota_conflict(&e2) {
                            e2
                        } else {
                            e2.context(format!(
                                "{} was rejected ({e:#}); universal DISTRIBUTION fallback also failed",
                                cert_type.as_str()
                            ))
                        }
                    })
            }
            Err(e) if cert_type == AscCertificateType::IosDevelopment => self
                .create_certificate(csr_der, AscCertificateType::Development)
                .await
                .map_err(|e2| {
                    if is_cert_quota_conflict(&e2) {
                        e2
                    } else {
                        e2.context(format!(
                            "IOS_DEVELOPMENT was rejected ({e:#}); universal DEVELOPMENT fallback also failed"
                        ))
                    }
                }),
            Err(e) => Err(e),
        }
    }

    fn certificates_to_revoke(
        opts: &ProvisionOptions,
        cert_type: AscCertificateType,
        current: &[AscCertificate],
    ) -> Result<Vec<AscCertificate>> {
        let compat = cert_type.compatible_type_strings();
        let mut out: Vec<AscCertificate> = Vec::new();
        if opts.revoke_expired {
            out.extend(
                current
                    .iter()
                    .filter(|c| compat.contains(&c.certificate_type.as_str()))
                    .filter(|c| is_asc_cert_expired(c.expiration_date.as_deref()))
                    .cloned(),
            );
        }
        for id in &opts.revoke_certificate_ids {
            let Some(c) = current.iter().find(|c| &c.id == id) else {
                bail!(
                    "--revoke-certificate {id}: no certificate with this id exists on the account"
                );
            };
            if !compat.contains(&c.certificate_type.as_str()) {
                bail!(
                    "--revoke-certificate {id}: certificate type {} does not free a {} slot (compatible: {})",
                    c.certificate_type,
                    cert_type.as_str(),
                    compat.join(", ")
                );
            }
            if !out.iter().any(|o| o.id == c.id) {
                out.push(c.clone());
            }
        }
        Ok(out)
    }

    /// End-to-end pure-Rust App Store Connect auto-provisioning (`cert` + `sigh` + `match` replacement).
    pub async fn ensure_signing_assets(&self, req: &ProvisionRequest) -> Result<ProvisionedAssets> {
        self.ensure_signing_assets_with_options(&ProvisionOptions::from_request(req.clone()))
            .await
    }

    pub async fn ensure_signing_assets_with_options(
        &self,
        opts: &ProvisionOptions,
    ) -> Result<ProvisionedAssets> {
        self.ensure_signing_assets_for_team(opts, None, None).await
    }

    pub async fn ensure_signing_assets_with_mint_key(
        &self,
        opts: &ProvisionOptions,
        mint_key_override: Option<&CodeSignPrivateKey>,
    ) -> Result<ProvisionedAssets> {
        self.ensure_signing_assets_for_team(opts, None, mint_key_override)
            .await
    }

    /// Multi-team aware App Store Connect auto-provisioning writing into partitioned
    /// `<cache_root>/<team_id>/manifest.json` under an exclusive `flock`.
    pub async fn ensure_signing_assets_for_team(
        &self,
        opts: &ProvisionOptions,
        team_id: Option<&str>,
        mint_key_override: Option<&CodeSignPrivateKey>,
    ) -> Result<ProvisionedAssets> {
        match self
            .provision_inner(opts, team_id, mint_key_override, false)
            .await?
        {
            ProvisionOutcome::Assets(a) => Ok(*a),
            ProvisionOutcome::Plan(_) => unreachable!("plan returned outside dry-run"),
        }
    }

    /// Read-only dry run: performs only `GET` requests and local reads, writes nothing.
    pub async fn plan_signing_assets(&self, opts: &ProvisionOptions) -> Result<ProvisionPlan> {
        self.plan_signing_assets_for_team(opts, None).await
    }

    pub async fn plan_signing_assets_for_team(
        &self,
        opts: &ProvisionOptions,
        team_id: Option<&str>,
    ) -> Result<ProvisionPlan> {
        match self.provision_inner(opts, team_id, None, true).await? {
            ProvisionOutcome::Plan(p) => Ok(*p),
            ProvisionOutcome::Assets(_) => unreachable!("assets returned in dry-run"),
        }
    }

    async fn resolve_or_mint_certificate(
        &self,
        params: &CertResolveParams<'_>,
        remote_certs: &[AscCertificate],
        detected_team: &mut String,
        changes: &mut Vec<PlannedChange>,
    ) -> Result<ResolvedAscCert> {
        if let Some(found) = find_reusable_local_cert(params, remote_certs, detected_team)? {
            let certificate_label = format!("reuse:{}", found.cert_id);
            return Ok(ResolvedAscCert {
                mat: found,
                certificate_label,
                reused_existing_cert: true,
                revoked_certificate_ids: Vec::new(),
            });
        }

        let cert_type = params.cert_type;
        let compat_types = cert_type.compatible_type_strings();

        if params.dry_run {
            changes.push(planned(
                "create_certificate",
                cert_type.as_str(),
                "POST /v1/certificates with a new RSA-2048 CSR (no local key matches an active certificate)",
            ));
            for c in Self::certificates_to_revoke(params.opts, cert_type, remote_certs)? {
                changes.push(PlannedChange {
                    only_if_quota_full: true,
                    ..planned(
                        "revoke_certificate",
                        c.id.clone(),
                        format!(
                            "{} {} expires {}",
                            c.certificate_type,
                            c.display_name,
                            c.expiration_date.as_deref().unwrap_or("unknown")
                        ),
                    )
                });
            }
            return Ok(ResolvedAscCert {
                mat: SelectedCertMaterial {
                    cert_id: "<new certificate>".to_string(),
                    cert_der: Vec::new(),
                    key: None,
                    key_pem: Zeroizing::default(),
                    existing_paths: None,
                },
                certificate_label: format!("new:{}", cert_type.as_str()),
                reused_existing_cert: false,
                revoked_certificate_ids: Vec::new(),
            });
        }

        let (priv_key, csr_der) = if let Some(k) = params.mint_key_override {
            let der = build_pkcs10_csr_der(k, "XCLoom Code Signing", "US")?;
            (k.clone(), der)
        } else {
            let (k, der, _) = generate_rsa2048_csr("XCLoom Code Signing")?;
            (k, der)
        };
        let mut revoked_certificate_ids = Vec::new();
        let minted = match self
            .try_create_cert_with_universal_fallback(&csr_der, cert_type)
            .await
        {
            Ok(c) => c,
            Err(e) if is_cert_quota_conflict(&e) => {
                let current = self
                    .list_certificates(None)
                    .await
                    .context("listing certificates after a certificate quota conflict")?;
                let to_revoke = Self::certificates_to_revoke(params.opts, cert_type, &current)?;
                if to_revoke.is_empty() {
                    let compatible: Vec<AscCertificate> = current
                        .iter()
                        .filter(|c| compat_types.contains(&c.certificate_type.as_str()))
                        .cloned()
                        .collect();
                    return Err(certificate_quota_full_error(
                        cert_type,
                        &e,
                        &compatible,
                        params.opts.revoke_expired,
                    ));
                }
                for c in to_revoke {
                    self.revoke_certificate(&c.id)
                        .await
                        .with_context(|| format!("revoking certificate {}", c.id))?;
                    revoked_certificate_ids.push(c.id);
                }
                self.try_create_cert_with_universal_fallback(&csr_der, cert_type)
                    .await
                    .with_context(|| {
                        format!(
                            "retrying POST /v1/certificates after revoking {}",
                            revoked_certificate_ids.join(", ")
                        )
                    })?
            }
            Err(e) => return Err(e),
        };

        if minted.cert_der.is_empty() {
            bail!(
                "ASC POST /v1/certificates returned empty certificateContent for {}",
                minted.id
            );
        }
        let certificate_label = format!("new:{}", minted.id);
        let key_pem = priv_key.to_pkcs8_pem()?;
        if detected_team.is_empty()
            && let Ok(d) = extract_x509_cert_details(&minted.cert_der)
            && let Some(t) = d.team_id
        {
            *detected_team = t;
        }
        Ok(ResolvedAscCert {
            mat: SelectedCertMaterial {
                cert_id: minted.id,
                cert_der: minted.cert_der,
                key: Some(priv_key),
                key_pem,
                existing_paths: None,
            },
            certificate_label,
            reused_existing_cert: false,
            revoked_certificate_ids,
        })
    }

    async fn sync_devices_for_profile(
        &self,
        req: &ProvisionRequest,
        dry_run: bool,
        changes: &mut Vec<PlannedChange>,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<String>> {
        let bundle_plat = req.profile_type.bundle_platform();
        let mut planned_device_ids = Vec::new();
        let mut newly_registered_udids = Vec::new();
        for (udid, dname) in &req.register_devices {
            if dry_run {
                if self.find_device(udid).await?.is_none() {
                    changes.push(planned(
                        "register_device",
                        udid.clone(),
                        format!(
                            "{bundle_plat} \"{dname}\" (consumes 1 irreversible annual Apple device slot)"
                        ),
                    ));
                    planned_device_ids.push(format!("<new device {udid}>"));
                    newly_registered_udids.push(udid.clone());
                }
            } else {
                let (_, created) = self
                    .register_device_with_created(udid, dname, bundle_plat)
                    .await?;
                if created {
                    newly_registered_udids.push(udid.clone());
                }
            }
        }
        if !newly_registered_udids.is_empty() {
            warnings.push(super::format_device_quota_warning(
                &newly_registered_udids,
                dry_run,
            ));
        }
        if req.profile_type.requires_devices() {
            let mut ids: Vec<String> = self
                .list_devices(Some(bundle_plat))
                .await?
                .into_iter()
                .map(|d| d.id)
                .collect();
            ids.extend(planned_device_ids);
            Ok(ids)
        } else {
            Ok(Vec::new())
        }
    }

    async fn sync_bundle_ids_and_profiles(
        &self,
        params: &ProfileSyncParams<'_>,
        detected_team: &mut String,
        changes: &mut Vec<PlannedChange>,
    ) -> Result<SyncedProfiles> {
        let req = &params.opts.request;
        let bundle_plat = req.profile_type.bundle_platform();
        let req_udids: Vec<&str> = req
            .register_devices
            .iter()
            .map(|(u, _)| u.as_str())
            .collect();

        let remote_profiles = self
            .list_profiles(Some(req.profile_type), None)
            .await
            .context("listing provisioning profiles")?;
        let mut synced_capabilities_by_bundle_id = BTreeMap::new();
        let mut collected_profiles: Vec<(String, String, String, Vec<u8>)> = Vec::new();
        let ext = req.profile_type.file_extension();

        for bid in &req.bundle_ids {
            let bid_rec: Option<AscBundleId> = if params.dry_run {
                let found = self.find_bundle_id(bid).await?;
                if found.is_none() {
                    changes.push(planned(
                        "create_bundle_id",
                        bid.clone(),
                        format!(
                            "POST /v1/bundleIds platform {bundle_plat} name \"{}\"",
                            sanitize_asc_bundle_name(bid)
                        ),
                    ));
                }
                found
            } else {
                Some(self.ensure_bundle_id(bid, None, bundle_plat).await?)
            };
            if let Some(ref rec) = bid_rec
                && detected_team.is_empty()
                && !rec.seed_id.is_empty()
            {
                *detected_team = rec.seed_id.clone();
            }

            let bundle_ent_opt = resolve_bundle_entitlements(params.opts, bid)?;
            let mut caps_changed = false;
            if let Some(ref ent_dict) = bundle_ent_opt {
                let newly_enabled = if params.dry_run {
                    let missing = self
                        .missing_bundle_id_capabilities(
                            bid_rec.as_ref().map(|r| r.id.as_str()),
                            ent_dict,
                        )
                        .await?;
                    for cap in &missing {
                        changes.push(planned(
                            "enable_capability",
                            format!("{bid}:{cap}"),
                            "POST /v1/bundleIdCapabilities",
                        ));
                    }
                    missing
                } else {
                    let rec = bid_rec.as_ref().expect("bundle id ensured");
                    self.sync_bundle_id_capabilities(&rec.id, ent_dict).await?
                };
                if !newly_enabled.is_empty() {
                    caps_changed = true;
                    synced_capabilities_by_bundle_id.insert(bid.clone(), newly_enabled);
                }
            }

            let mut chosen_profile: Option<(String, String, Vec<u8>)> = None;
            if !req.force_refresh && !caps_changed && !params.cert_mat.cert_der.is_empty() {
                for rp in &remote_profiles {
                    if rp.profile_state == "ACTIVE" && !rp.raw_bytes.is_empty() {
                        if let Some(ref ent_dict) = bundle_ent_opt
                            && !profile_satisfies_requested_capabilities(&rp.raw_bytes, ent_dict)
                        {
                            continue;
                        }
                        if let Some(team) = profile_matches_cert_and_bundle(
                            &rp.raw_bytes,
                            &params.cert_mat.cert_der,
                            bid,
                            &req_udids,
                        ) {
                            if let Some(req_t) = params.requested_team
                                && !team.is_empty()
                                && team != req_t
                            {
                                continue;
                            }
                            if detected_team.is_empty() && !team.is_empty() {
                                *detected_team = team;
                            }
                            let fname = if rp.uuid.is_empty() {
                                format!("{}.{ext}", rp.id)
                            } else {
                                format!("{}.{ext}", rp.uuid)
                            };
                            chosen_profile = Some((rp.id.clone(), fname, rp.raw_bytes.clone()));
                            break;
                        }
                    }
                }
            }

            let managed_name = format!("XCLoom {} {}", req.profile_type.as_str(), bid);
            if params.dry_run {
                if chosen_profile.is_none() {
                    for rp in remote_profiles.iter().filter(|rp| rp.name == managed_name) {
                        changes.push(planned(
                            "delete_profile",
                            rp.id.clone(),
                            format!("\"{}\" (replaced)", rp.name),
                        ));
                    }
                    changes.push(planned(
                        "create_profile",
                        bid.clone(),
                        format!(
                            "{} \"{managed_name}\" with certificate {}",
                            req.profile_type.as_str(),
                            params.cert_mat.cert_id
                        ),
                    ));
                }
                continue;
            }
            let rec = bid_rec.as_ref().expect("bundle id ensured");

            let (prof_id, prof_filename, prof_bytes) = match chosen_profile {
                Some(ok) => ok,
                None => {
                    for rp in remote_profiles.iter().filter(|rp| rp.name == managed_name) {
                        self.delete_profile(&rp.id).await.with_context(|| {
                            format!("deleting outdated profile {} ({})", rp.id, rp.name)
                        })?;
                    }
                    let created = self
                        .create_profile(
                            &managed_name,
                            req.profile_type,
                            &rec.id,
                            std::slice::from_ref(&params.cert_mat.cert_id),
                            params.device_ids,
                        )
                        .await?;
                    if created.raw_bytes.is_empty() {
                        bail!(
                            "ASC POST /v1/profiles returned empty profileContent for {}",
                            created.id
                        );
                    }
                    if let Ok(pm) = ProvisioningProfileMeta::from_bytes(created.raw_bytes.clone())
                        && detected_team.is_empty()
                        && !pm.team_id.is_empty()
                    {
                        *detected_team = pm.team_id;
                    }
                    let fname = if created.uuid.is_empty() {
                        format!("{}.{ext}", created.id)
                    } else {
                        format!("{}.{ext}", created.uuid)
                    };
                    (created.id, fname, created.raw_bytes)
                }
            };
            collected_profiles.push((bid.clone(), prof_id, prof_filename, prof_bytes));
        }

        Ok(SyncedProfiles {
            collected_profiles,
            synced_capabilities_by_bundle_id,
        })
    }

    fn persist_provisioned_assets(
        &self,
        input: PersistProvisionedInput<'_>,
    ) -> Result<ProvisionedAssets> {
        let PersistProvisionedInput {
            req,
            cert_type,
            cache_dir,
            effective_team,
            resolved_cert,
            synced,
            warnings,
        } = input;
        let cert_mat = resolved_cert.mat;
        let issuer_fp = hex::encode(Sha256::digest(self.creds.issuer_id.as_bytes()));

        // Persist certificate, profiles, and manifest atomically under advisory `flock`.
        let _lock = ProvisionLock::acquire(cache_dir)?;
        let tdir = team_dir_path(cache_dir, &effective_team)?;
        fs::create_dir_all(&tdir)
            .with_context(|| format!("creating team provisioning dir {}", tdir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tdir, fs::Permissions::from_mode(0o700));
        }
        let _ = set_macos_backup_exclude_xattr(&tdir);

        let mut manifest = load_team_manifest(cache_dir, &effective_team)?.unwrap_or_else(|| {
            TeamProvisionManifest::new(&effective_team, Some(issuer_fp.clone()))
        });
        manifest.schema_version = super::store::PROVISION_MANIFEST_SCHEMA_VERSION;
        manifest.team_id = effective_team.clone();
        manifest.asc_issuer_fingerprint = Some(issuer_fp);

        let (cert_path, key_path, p12_path, p12_password_path) =
            if let Some((cp, kp, pp, pwp)) = cert_mat.existing_paths {
                (cp, kp, pp, pwp)
            } else {
                let priv_key = cert_mat
                    .key
                    .as_ref()
                    .context("missing private key for newly selected certificate")?;
                // The private key is stored only inside the password-protected `.p12`; signing
                // loads it from there (`load_signing_material_from_store_paths`).
                let cert_file = format!("{}.cer", cert_mat.cert_id);
                let p12_file = format!("{}.p12", cert_mat.cert_id);
                let (p12_pw, pw_file) = p12_password_for_cache(&tdir, &p12_file)?;
                let p12_bytes = export_pkcs12_bundle(
                    priv_key,
                    std::slice::from_ref(&cert_mat.cert_der),
                    &p12_pw,
                    &cert_mat.cert_id,
                )?;
                let cp = tdir.join(&cert_file);
                let pp = tdir.join(&p12_file);
                write_secret_file_0600(&cp, &cert_mat.cert_der)?;
                write_secret_file_0600(&pp, &p12_bytes)?;
                let _ = set_macos_backup_exclude_xattr(&cp);
                let _ = set_macos_backup_exclude_xattr(&pp);
                // Remove any legacy plaintext `.key.pem` left by an older version for this cert.
                let _ = fs::remove_file(tdir.join(format!("{}.key.pem", cert_mat.cert_id)));
                let pwp = Some(tdir.join(&pw_file));

                let cert_entry = build_cached_cert_entry(
                    cert_mat.cert_id.clone(),
                    &cert_mat.cert_der,
                    cert_type.as_str().to_string(),
                    &effective_team,
                    CertSource::AscIssued,
                    &[],
                    cert_file,
                    String::new(),
                    p12_file,
                    Some(pw_file),
                )?;
                manifest.certs.retain(|c| {
                    c.cert_type != cert_type.as_str()
                        && c.sha256_fingerprint != cert_entry.sha256_fingerprint
                });
                manifest.certs.push(cert_entry);
                (cp, PathBuf::new(), pp, pwp)
            };

        let mut profiles_by_bundle_id = BTreeMap::new();
        for (bid, prof_id, prof_filename, prof_bytes) in synced.collected_profiles {
            let prof_path = tdir.join(&prof_filename);
            write_secret_file_0600(&prof_path, &prof_bytes)?;
            let _ = set_macos_backup_exclude_xattr(&prof_path);
            let meta = ProvisioningProfileMeta::from_bytes(prof_bytes)?;
            let pentry = build_cached_profile_entry(prof_id, &meta, prof_filename);
            manifest
                .profiles
                .insert(format!("{}:{bid}", req.profile_type.as_str()), pentry);
            profiles_by_bundle_id.insert(bid, prof_path);
        }

        save_team_manifest_locked(cache_dir, &manifest)?;
        let primary_profile_path = profiles_by_bundle_id[&req.bundle_ids[0]].clone();

        Ok(ProvisionedAssets {
            certificate_id: cert_mat.cert_id,
            team_id: effective_team,
            cert_der: cert_mat.cert_der,
            key_pem: cert_mat.key_pem,
            cert_path,
            key_path,
            p12_path,
            p12_password_path,
            profiles_by_bundle_id,
            primary_profile_path,
            cache_hit: false,
            reused_existing_cert: resolved_cert.reused_existing_cert,
            revoked_certificate_ids: resolved_cert.revoked_certificate_ids,
            synced_capabilities_by_bundle_id: synced.synced_capabilities_by_bundle_id,
            warnings,
            manual_checklist: Vec::new(),
            dev_discovery: None,
        })
    }

    async fn provision_inner(
        &self,
        opts: &ProvisionOptions,
        explicit_team_id: Option<&str>,
        mint_key_override: Option<&CodeSignPrivateKey>,
        dry_run: bool,
    ) -> Result<ProvisionOutcome> {
        let req = &opts.request;
        if req.bundle_ids.is_empty() {
            bail!("ProvisionRequest.bundle_ids must contain at least one bundle identifier");
        }
        let requested_team = explicit_team_id
            .or(req.team_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sanitize_team_dir_name)
            .transpose()?;

        // 0. Check fresh partitioned cache (>= 24h remaining on both cert and profiles).
        if let Some((hit, _warnings)) =
            try_load_cached_signing_assets_inner(opts, requested_team.as_deref(), true)?
        {
            if dry_run {
                return Ok(ProvisionOutcome::Plan(Box::new(ProvisionPlan {
                    cache_hit: true,
                    certificate: format!("cached:{}", hit.certificate_id),
                    changes: Vec::new(),
                    warnings: Vec::new(),
                    manual_checklist: Vec::new(),
                    dev_discovery: None,
                })));
            }
            return Ok(ProvisionOutcome::Assets(Box::new(hit)));
        }

        let cache_dir = req
            .cache_dir
            .clone()
            .unwrap_or_else(default_provisioning_cache_dir);
        if !dry_run && cache_dir.is_dir() {
            let _ = migrate_legacy_flat_store(&cache_dir)?;
        }
        if !dry_run {
            fs::create_dir_all(&cache_dir)
                .with_context(|| format!("creating {}", cache_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700));
            }
            let _ = set_macos_backup_exclude_xattr(&cache_dir);
        }

        let cert_type = req
            .certificate_type
            .unwrap_or_else(|| req.profile_type.default_certificate_type());

        // Fetch remote certificates from ASC; if offline/unreachable AND we have an unexpired (<24h)
        // local cached bundle, fall back to it with a structured warning instead of hard-failing!
        let remote_certs = match self.list_certificates(None).await {
            Ok(certs) => certs,
            Err(api_err) => {
                if !dry_run
                    && !req.force_refresh
                    && let Ok(Some((fallback_hit, warnings))) =
                        try_load_cached_signing_assets_inner(opts, requested_team.as_deref(), false)
                {
                    for w in warnings {
                        eprintln!("warning: {w} (ASC refresh failed: {api_err:#})");
                    }
                    return Ok(ProvisionOutcome::Assets(Box::new(fallback_hit)));
                }
                return Err(api_err);
            }
        };

        let mut changes: Vec<PlannedChange> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let mut detected_team = requested_team.clone().unwrap_or_default();

        // 1. Reuse a cached/SPKI-matched local certificate or mint a fresh one.
        let resolved_cert = self
            .resolve_or_mint_certificate(
                &CertResolveParams {
                    opts,
                    cache_dir: &cache_dir,
                    requested_team: requested_team.as_deref(),
                    cert_type,
                    mint_key_override,
                    dry_run,
                },
                &remote_certs,
                &mut detected_team,
                &mut changes,
            )
            .await?;

        // 2. Register requested device UDIDs and collect device IDs for AdHoc / Development profiles.
        let device_ids = self
            .sync_devices_for_profile(req, dry_run, &mut changes, &mut warnings)
            .await?;

        // 3. Ensure Bundle IDs, sync capabilities, and ensure Provisioning Profiles.
        let synced = self
            .sync_bundle_ids_and_profiles(
                &ProfileSyncParams {
                    opts,
                    requested_team: requested_team.as_deref(),
                    cert_mat: &resolved_cert.mat,
                    device_ids: &device_ids,
                    dry_run,
                },
                &mut detected_team,
                &mut changes,
            )
            .await?;

        if dry_run {
            return Ok(ProvisionOutcome::Plan(Box::new(ProvisionPlan {
                cache_hit: false,
                certificate: resolved_cert.certificate_label,
                changes,
                warnings,
                manual_checklist: Vec::new(),
                dev_discovery: None,
            })));
        }

        // Strict team check before persisting into `<cache_root>/<team_id>/`.
        let effective_team = if !detected_team.is_empty() {
            sanitize_team_dir_name(&detected_team)?
        } else {
            "DEFAULT_TEAM".to_string()
        };
        if let Some(ref req_t) = requested_team
            && req_t != &effective_team
        {
            bail!(
                "requested team_id '{req_t}' does not match resolved ASC team '{effective_team}'"
            );
        }
        if let Ok(details) = extract_x509_cert_details(&resolved_cert.mat.cert_der)
            && let Some(ref cert_t) = details.team_id
            && cert_t != &effective_team
        {
            bail!(
                "signing certificate OU team '{cert_t}' does not match target team '{effective_team}'"
            );
        }

        // 4. Persist certificate, profiles, and manifest atomically under advisory `flock`.
        let assets = self.persist_provisioned_assets(PersistProvisionedInput {
            req,
            cert_type,
            cache_dir: &cache_dir,
            effective_team,
            resolved_cert,
            synced,
            warnings,
        })?;
        Ok(ProvisionOutcome::Assets(Box::new(assets)))
    }
}

/// Synchronous wrapper around `AscUploadClient::ensure_signing_assets` safe to call from BOTH
/// sync contexts (`xcloom-pack`, CLI) and inside an active Tokio runtime (`xcloom-worker`) without panicking.
pub fn ensure_signing_assets_blocking(
    creds: AscCredentials,
    base_url: Option<String>,
    req: ProvisionRequest,
) -> Result<ProvisionedAssets> {
    ensure_signing_assets_with_options_blocking(
        creds,
        base_url,
        ProvisionOptions::from_request(req),
    )
}

/// Synchronous wrapper around `AscUploadClient::ensure_signing_assets_with_options`.
pub fn ensure_signing_assets_with_options_blocking(
    creds: AscCredentials,
    base_url: Option<String>,
    opts: ProvisionOptions,
) -> Result<ProvisionedAssets> {
    let write_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    ensure_signing_assets_with_options_and_log_blocking(creds, base_url, opts, write_log)
}

/// Same as [`ensure_signing_assets_with_options_blocking`], recording every completed ASC write
/// (`POST` / `PATCH` / `DELETE`) into `write_log` immediately upon completion.
pub fn ensure_signing_assets_with_options_and_log_blocking(
    creds: AscCredentials,
    base_url: Option<String>,
    opts: ProvisionOptions,
    write_log: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) -> Result<ProvisionedAssets> {
    if let Some(hit) = try_load_cached_signing_assets_with_options(&opts) {
        return Ok(hit);
    }
    std::thread::scope(|s| {
        s.spawn(move || -> Result<ProvisionedAssets> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("building Tokio runtime for ASC auto-provisioning")?;
            rt.block_on(async move {
                let client = AscUploadClient::new(creds, base_url, 4)?.with_write_log(write_log);
                client.ensure_signing_assets_with_options(&opts).await
            })
        })
        .join()
        .map_err(|_| anyhow::anyhow!("ASC auto-provisioning thread panicked"))?
    })
}
