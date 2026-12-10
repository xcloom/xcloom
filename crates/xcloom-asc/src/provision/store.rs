use super::{
    default_provisioning_cache_dir, profile_satisfies_requested_capabilities,
    resolve_bundle_entitlements, write_secret_file_0600, AscCertificateType, ProvisionOptions,
    ProvisionRequest, ProvisionedAssets,
};
use anyhow::{bail, Context, Result};
use p256::elliptic_curve::zeroize::Zeroizing;
use plist::Dictionary;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use xcloom_sign::der_cms::{
    complete_and_check_wwdr_chain, extract_x509_cert_details, parse_certificates_pem_or_der,
    parse_pkcs12_bundle, CodeSignPrivateKey,
};
use xcloom_sign::profile::{
    select_best_profile, validate_entitlements_subset, ProfileChannel, ProfileSelectionCriteria,
    ProvisioningProfileMeta,
};
use xcloom_sign::SigningMaterial;

pub const PROVISION_MANIFEST_SCHEMA_VERSION: u32 = 2;
/// Minimum remaining lifetime (24 hours) required on BOTH certificate `notAfter` and profile
/// `ExpirationDate` for a fresh offline cache hit without attempting online ASC refresh.
pub const EXPIRY_REFRESH_MARGIN_SECS: i64 = 86_400;

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Origin of a cached signing certificate in `<cache_root>/<team_id>/manifest.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CertSource {
    #[default]
    AscIssued,
    KeychainImported,
}

/// Rich certificate metadata recorded per Team inside `<cache_root>/<team_id>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CachedCertEntry {
    #[serde(alias = "certificate_id")]
    pub id: String,
    #[serde(default)]
    pub sha256_fingerprint: String,
    #[serde(default)]
    pub sha1_fingerprint: String,
    #[serde(default)]
    pub serial_hex: String,
    #[serde(default)]
    pub common_name: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub not_after_unix: i64,
    #[serde(default)]
    pub spki_sha256: String,
    #[serde(alias = "certificate_type", default)]
    pub cert_type: String,
    #[serde(default)]
    pub source: CertSource,
    #[serde(default)]
    pub has_wwdr_chain: bool,
    pub cert_file: String,
    #[serde(default)]
    pub key_file: String,
    pub p12_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p12_password_file: Option<String>,
}

/// Rich provisioning profile metadata recorded per Team inside `<cache_root>/<team_id>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedProfileEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub app_id_prefix: String,
    #[serde(default)]
    pub bundle_id_pattern: String,
    pub profile_channel: ProfileChannel,
    #[serde(default)]
    pub expiration_unix: i64,
    #[serde(default)]
    pub cert_sha256s: Vec<String>,
    #[serde(default)]
    pub devices_hash: String,
    pub profile_file: String,
}

/// Partitioned per-Team manifest stored at `<cache_root>/<team_id>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamProvisionManifest {
    pub schema_version: u32,
    pub team_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asc_issuer_fingerprint: Option<String>,
    #[serde(default)]
    pub certs: Vec<CachedCertEntry>,
    /// Keyed by `"{profile_type_or_channel}:{bundle_id_or_pattern}"`.
    #[serde(default)]
    pub profiles: BTreeMap<String, CachedProfileEntry>,
}

impl TeamProvisionManifest {
    pub fn new(team_id: impl Into<String>, asc_issuer_fingerprint: Option<String>) -> Self {
        Self {
            schema_version: PROVISION_MANIFEST_SCHEMA_VERSION,
            team_id: team_id.into(),
            asc_issuer_fingerprint,
            certs: Vec::new(),
            profiles: BTreeMap::new(),
        }
    }
}

/// Legacy v1 flat manifest layout (`<cache_root>/manifest.json`) used before Team partitioning.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LegacyFlatCertEntry {
    certificate_id: String,
    certificate_type: String,
    cert_file: String,
    key_file: String,
    p12_file: String,
    #[serde(default)]
    p12_password_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LegacyFlatManifest {
    #[serde(default)]
    certs: Vec<LegacyFlatCertEntry>,
    #[serde(default)]
    profiles: BTreeMap<String, String>,
}

/// Structured error returned when `team_id` is omitted and `<cache_root>` contains multiple teams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbiguousTeamError {
    pub cached_team_ids: Vec<String>,
}

impl std::fmt::Display for AmbiguousTeamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "XCLOOM-SIGN-AMBIGUOUS-TEAM: multiple Apple Team IDs are cached ({}); pass --team-id <TEAM_ID> to select one explicitly",
            self.cached_team_ids.join(", ")
        )
    }
}

impl std::error::Error for AmbiguousTeamError {}

/// Advisory exclusive file lock (`flock`) on `<cache_root>/.provision.lock`.
pub struct ProvisionLock {
    _lock: xcloom_core::fs_safe::LockedFile,
}

impl ProvisionLock {
    pub fn acquire(cache_root: &Path) -> Result<Self> {
        fs::create_dir_all(cache_root).with_context(|| {
            format!("creating provisioning cache root {}", cache_root.display())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(cache_root, fs::Permissions::from_mode(0o700));
        }
        let lock_path = cache_root.join(".provision.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("opening advisory lock {}", lock_path.display()))?;
        let lock = xcloom_core::fs_safe::LockedFile::lock_exclusive(file)
            .with_context(|| format!("acquiring exclusive lock on {}", lock_path.display()))?;
        Ok(Self { _lock: lock })
    }
}

/// On macOS, check `statfs` on `dir` (or its nearest existing ancestor) and refuse if
/// `MNT_IGNORE_OWNERSHIP` is set — because `0600` private keys would be world-readable on an
/// ignore-ownership external volume.
pub fn check_volume_ownership_enforced(dir: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let mut probe = dir.to_path_buf();
        while !probe.exists() {
            if let Some(parent) = probe.parent() {
                if parent.as_os_str().is_empty() || parent == probe {
                    break;
                }
                probe = parent.to_path_buf();
            } else {
                break;
            }
        }
        let c_path = CString::new(probe.as_os_str().as_bytes())
            .with_context(|| format!("invalid NUL in path {}", probe.display()))?;
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            let io_err = std::io::Error::last_os_error();
            bail!("statfs({}) failed: {io_err}", probe.display());
        }
        if (st.f_flags & (libc::MNT_IGNORE_OWNERSHIP as u32)) != 0 {
            bail!(
                "XCLOOM-SIGN-IGNORE-OWNERSHIP-VOLUME: refusing to store private signing keys under '{}' because the mounted volume has MNT_IGNORE_OWNERSHIP enabled (0600 permissions are not enforced). Point XCLOOM_PROVISIONING_CACHE_DIR to an ownership-enforced local APFS volume (e.g. ~/.cache/xcloom/provisioning).",
                dir.display()
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Mark `path` with macOS Time Machine backup exclusion extended attribute
/// (`com.apple.metadata:com_apple_backup_excludeItem` = binary plist `"com.apple.backupd"`).
pub fn set_macos_backup_exclude_xattr(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let mut plist_bytes = Vec::new();
        plist::Value::String("com.apple.backupd".to_string())
            .to_writer_binary(&mut plist_bytes)
            .context("encoding Time Machine excludeItem plist")?;
        let c_path = CString::new(path.as_os_str().as_bytes())
            .with_context(|| format!("invalid NUL in path {}", path.display()))?;
        let c_name = CString::new("com.apple.metadata:com_apple_backup_excludeItem")?;
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                plist_bytes.as_ptr() as *const libc::c_void,
                plist_bytes.len(),
                0,
                0,
            )
        };
        if rc != 0 {
            let io_err = std::io::Error::last_os_error();
            bail!(
                "setting Time Machine backup exclusion xattr on {}: {io_err}",
                path.display()
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
    Ok(())
}

/// Quarantine a corrupt `manifest.json` to `manifest.json.corrupt.<unix_ts>` and return an explicit
/// error — never silently overwrite or return an empty manifest!
fn quarantine_corrupt_manifest(
    manifest_path: &Path,
    parse_err: &serde_json::Error,
) -> anyhow::Error {
    let ts = unix_now_secs();
    let mut quarantine_path = manifest_path.with_file_name(format!("manifest.json.corrupt.{ts}"));
    let mut suffix = 1u32;
    while quarantine_path.exists() {
        quarantine_path =
            manifest_path.with_file_name(format!("manifest.json.corrupt.{ts}.{suffix}"));
        suffix += 1;
    }
    let rename_note = match fs::rename(manifest_path, &quarantine_path) {
        Ok(()) => format!("quarantined to '{}'", quarantine_path.display()),
        Err(e) => format!(
            "failed to quarantine '{}' -> '{}': {e}",
            manifest_path.display(),
            quarantine_path.display()
        ),
    };
    anyhow::anyhow!(
        "XCLOOM-SIGN-MANIFEST-CORRUPT: provisioning manifest '{}' is corrupted ({parse_err}); {rename_note}. Refusing to silently overwrite.",
        manifest_path.display()
    )
}

pub(crate) fn sanitize_team_dir_name(team_id: &str) -> Result<String> {
    let trimmed = team_id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.eq_ignore_ascii_case("legacy")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("invalid Apple Team ID for provisioning store partition: '{team_id}'");
    }
    Ok(trimmed.to_string())
}

pub(crate) fn team_dir_path(cache_root: &Path, team_id: &str) -> Result<PathBuf> {
    let clean = sanitize_team_dir_name(team_id)?;
    Ok(cache_root.join(clean))
}

/// Build a `CachedCertEntry` with full X.509 metadata (`OU`, SHA-256, SHA-1, serial, `notAfter`,
/// SPKI SHA-256, WWDR chain status).
#[allow(clippy::too_many_arguments)]
pub fn build_cached_cert_entry(
    id: String,
    cert_der: &[u8],
    cert_type: String,
    fallback_team_id: &str,
    source: CertSource,
    extra_chain_intermediates: &[Vec<u8>],
    cert_file: String,
    key_file: String,
    p12_file: String,
    p12_password_file: Option<String>,
) -> Result<CachedCertEntry> {
    let details = extract_x509_cert_details(cert_der)?;
    let team_id = details
        .team_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_team_id.trim().to_string());
    let (_, has_wwdr_chain) =
        complete_and_check_wwdr_chain(vec![cert_der.to_vec()], None, extra_chain_intermediates);
    Ok(CachedCertEntry {
        id,
        sha256_fingerprint: details.sha256_hex,
        sha1_fingerprint: details.sha1_hex,
        serial_hex: details.serial_hex,
        common_name: details.common_name,
        team_id,
        not_after_unix: details.not_after_unix,
        spki_sha256: details.spki_sha256_hex,
        cert_type,
        source,
        has_wwdr_chain,
        cert_file,
        key_file,
        p12_file,
        p12_password_file,
    })
}

/// Build a `CachedProfileEntry` from parsed [`ProvisioningProfileMeta`].
pub fn build_cached_profile_entry(
    id: String,
    meta: &ProvisioningProfileMeta,
    profile_file: String,
) -> CachedProfileEntry {
    CachedProfileEntry {
        id,
        uuid: meta.uuid.clone(),
        team_id: meta.team_id.clone(),
        app_id_prefix: meta.app_id_prefix.clone(),
        bundle_id_pattern: meta.bundle_id_pattern.clone(),
        profile_channel: meta.profile_channel,
        expiration_unix: meta.expiration_unix,
        cert_sha256s: meta.cert_sha256s.clone(),
        devices_hash: meta.devices_hash_sha256(),
        profile_file,
    }
}

/// Load `<cache_root>/<team_id>/manifest.json`. Returns `Ok(None)` when absent, `Err` (after
/// quarantining to `manifest.json.corrupt.<ts>`) when the file exists and is malformed JSON.
pub fn load_team_manifest(
    cache_root: &Path,
    team_id: &str,
) -> Result<Option<TeamProvisionManifest>> {
    match read_team_manifest(cache_root, team_id)? {
        TeamManifestRead::Missing => Ok(None),
        TeamManifestRead::Loaded(m) => Ok(Some(*m)),
        TeamManifestRead::Corrupt(path, e) => Err(quarantine_corrupt_manifest(&path, &e)),
    }
}

/// Result of [`read_team_manifest`].
#[derive(Debug)]
pub enum TeamManifestRead {
    Missing,
    Loaded(Box<TeamProvisionManifest>),
    /// The file exists but is not valid JSON; nothing was moved.
    Corrupt(PathBuf, serde_json::Error),
}

/// Read `<cache_root>/<team_id>/manifest.json` without changing anything on disk (no quarantine),
/// for read-only reports such as `xcloom doctor`.
pub fn read_team_manifest(cache_root: &Path, team_id: &str) -> Result<TeamManifestRead> {
    let manifest_path = team_dir_path(cache_root, team_id)?.join("manifest.json");
    if !manifest_path.exists() {
        return Ok(TeamManifestRead::Missing);
    }
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("reading {}", manifest_path.display()))?;
    Ok(match serde_json::from_str::<TeamProvisionManifest>(&raw) {
        Ok(m) => TeamManifestRead::Loaded(Box::new(m)),
        Err(e) => TeamManifestRead::Corrupt(manifest_path, e),
    })
}

/// Save `<cache_root>/<team_id>/manifest.json` atomically (`0700` dir, `0600` file, backup exclude
/// xattr). Callers must hold [`ProvisionLock`] across read-modify-write.
pub fn save_team_manifest_locked(
    cache_root: &Path,
    manifest: &TeamProvisionManifest,
) -> Result<()> {
    let tdir = team_dir_path(cache_root, &manifest.team_id)?;
    fs::create_dir_all(&tdir)
        .with_context(|| format!("creating team provisioning dir {}", tdir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tdir, fs::Permissions::from_mode(0o700));
    }
    let _ = set_macos_backup_exclude_xattr(cache_root);
    let _ = set_macos_backup_exclude_xattr(&tdir);
    let manifest_path = tdir.join("manifest.json");
    let body = serde_json::to_vec_pretty(manifest)?;
    write_secret_file_0600(&manifest_path, &body)?;
    let _ = set_macos_backup_exclude_xattr(&manifest_path);
    Ok(())
}

/// Summary of an automatic legacy flat-store -> per-Team migration.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MigrationReport {
    pub migrated: bool,
    pub migrated_teams: Vec<String>,
    pub unattributable_files: Vec<String>,
}

fn copy_file_0600_non_destructive(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_file() {
        return Ok(());
    }
    let bytes = fs::read(src).with_context(|| format!("reading legacy file {}", src.display()))?;
    write_secret_file_0600(dst, &bytes)?;
    let _ = set_macos_backup_exclude_xattr(dst);
    Ok(())
}

/// Automatically migrate a legacy flat `<cache_root>/manifest.json` into per-Team partitioned
/// `<cache_root>/<team_id>/manifest.json` directories under an exclusive `flock`.
///
/// - Non-destructive: copies files into `<cache_root>/<team_id>/` so running processes using legacy
///   paths are never broken.
/// - Places unattributable entries in `<cache_root>/legacy/`.
/// - If `<cache_root>/manifest.json` is corrupt JSON, quarantines it to
///   `manifest.json.corrupt.<ts>` and returns an explicit error.
pub fn migrate_legacy_flat_store(cache_root: &Path) -> Result<MigrationReport> {
    if !legacy_flat_store_pending(cache_root) {
        return Ok(MigrationReport::default());
    }

    let _lock = ProvisionLock::acquire(cache_root)?;
    // Re-check after acquiring lock in case another process already migrated it.
    if !legacy_flat_store_pending(cache_root) {
        return Ok(MigrationReport::default());
    }
    let legacy_manifest_path = cache_root.join("manifest.json");

    let raw = fs::read_to_string(&legacy_manifest_path)
        .with_context(|| format!("reading legacy manifest {}", legacy_manifest_path.display()))?;
    let legacy: LegacyFlatManifest = match serde_json::from_str(&raw) {
        Ok(m) => m,
        Err(e) => return Err(quarantine_corrupt_manifest(&legacy_manifest_path, &e)),
    };

    let mut report = MigrationReport {
        migrated: true,
        ..Default::default()
    };

    // 1. Parse all profiles first so we can also correlate certs that lack subject OU (e.g. legacy test fixtures).
    let mut parsed_profiles: Vec<(String, String, ProvisioningProfileMeta)> = Vec::new();
    let mut cert_sha256_to_team: BTreeMap<String, String> = BTreeMap::new();
    let mut unattributable: Vec<String> = Vec::new();

    for (mkey, pfile) in &legacy.profiles {
        let src_p = cache_root.join(pfile);
        if !src_p.is_file() {
            unattributable.push(pfile.clone());
            continue;
        }
        match ProvisioningProfileMeta::from_file(&src_p) {
            Ok(pm) if !pm.team_id.is_empty() && sanitize_team_dir_name(&pm.team_id).is_ok() => {
                for fp in &pm.cert_sha256s {
                    cert_sha256_to_team
                        .entry(fp.clone())
                        .or_insert_with(|| pm.team_id.clone());
                }
                parsed_profiles.push((mkey.clone(), pfile.clone(), pm));
            }
            _ => {
                unattributable.push(pfile.clone());
                let legacy_dir = cache_root.join("legacy");
                let _ = copy_file_0600_non_destructive(&src_p, &legacy_dir.join(pfile));
            }
        }
    }

    let mut manifests_by_team: BTreeMap<String, TeamProvisionManifest> = BTreeMap::new();

    // 2. Attribute and migrate certificates.
    for ce in &legacy.certs {
        let src_cer = cache_root.join(&ce.cert_file);
        let src_key = (!ce.key_file.trim().is_empty()).then(|| cache_root.join(&ce.key_file));
        let src_p12 = cache_root.join(&ce.p12_file);
        let cert_der = fs::read(&src_cer)
            .ok()
            .and_then(|raw| parse_certificates_pem_or_der(&raw).ok())
            .and_then(|mut v| {
                if v.is_empty() {
                    None
                } else {
                    Some(v.remove(0))
                }
            });

        let attributed_team = cert_der.as_ref().and_then(|der| {
            let details = extract_x509_cert_details(der).ok()?;
            details
                .team_id
                .filter(|t| sanitize_team_dir_name(t).is_ok())
                .or_else(|| cert_sha256_to_team.get(&details.sha256_hex).cloned())
        });

        let Some(team_id) = attributed_team else {
            unattributable.push(ce.cert_file.clone());
            let legacy_dir = cache_root.join("legacy");
            let _ = copy_file_0600_non_destructive(&src_cer, &legacy_dir.join(&ce.cert_file));
            if let Some(ref sk) = src_key {
                let _ = copy_file_0600_non_destructive(sk, &legacy_dir.join(&ce.key_file));
            }
            let _ = copy_file_0600_non_destructive(&src_p12, &legacy_dir.join(&ce.p12_file));
            if let Some(ref pwf) = ce.p12_password_file {
                let _ =
                    copy_file_0600_non_destructive(&cache_root.join(pwf), &legacy_dir.join(pwf));
            }
            continue;
        };

        let tdir = team_dir_path(cache_root, &team_id)?;
        copy_file_0600_non_destructive(&src_cer, &tdir.join(&ce.cert_file))?;
        if let Some(ref sk) = src_key {
            copy_file_0600_non_destructive(sk, &tdir.join(&ce.key_file))?;
        }
        copy_file_0600_non_destructive(&src_p12, &tdir.join(&ce.p12_file))?;
        if let Some(ref pwf) = ce.p12_password_file {
            copy_file_0600_non_destructive(&cache_root.join(pwf), &tdir.join(pwf))?;
        }

        let entry = build_cached_cert_entry(
            ce.certificate_id.clone(),
            cert_der.as_deref().unwrap_or(&[]),
            ce.certificate_type.clone(),
            &team_id,
            CertSource::AscIssued,
            &[],
            ce.cert_file.clone(),
            ce.key_file.clone(),
            ce.p12_file.clone(),
            ce.p12_password_file.clone(),
        )?;

        let manifest = match manifests_by_team.entry(team_id.clone()) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                let existing = load_team_manifest(cache_root, &team_id)?
                    .unwrap_or_else(|| TeamProvisionManifest::new(&team_id, None));
                v.insert(existing)
            }
        };
        manifest
            .certs
            .retain(|c| c.sha256_fingerprint != entry.sha256_fingerprint && c.id != entry.id);
        manifest.certs.push(entry);
    }

    // 3. Migrate attributed profiles.
    for (mkey, pfile, pm) in parsed_profiles {
        let team_id = pm.team_id.clone();
        let tdir = team_dir_path(cache_root, &team_id)?;
        copy_file_0600_non_destructive(&cache_root.join(&pfile), &tdir.join(&pfile))?;
        let pentry = build_cached_profile_entry(pm.uuid.clone(), &pm, pfile);
        let manifest = match manifests_by_team.entry(team_id.clone()) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                let existing = load_team_manifest(cache_root, &team_id)?
                    .unwrap_or_else(|| TeamProvisionManifest::new(&team_id, None));
                v.insert(existing)
            }
        };
        manifest.profiles.insert(mkey, pentry);
    }

    // 4. Persist migrated team manifests.
    for (team_id, manifest) in manifests_by_team {
        save_team_manifest_locked(cache_root, &manifest)?;
        report.migrated_teams.push(team_id);
    }

    // 5. Archive the legacy flat manifest so migration runs exactly once (leaving legacy flat files
    //    untouched for any running process!).
    let legacy_dir = cache_root.join("legacy");
    fs::create_dir_all(&legacy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o700));
    }
    let archived_manifest = legacy_dir.join("manifest.v1.migrated.json");
    fs::rename(&legacy_manifest_path, &archived_manifest).with_context(|| {
        format!(
            "archiving migrated legacy manifest {} -> {}",
            legacy_manifest_path.display(),
            archived_manifest.display()
        )
    })?;

    report.unattributable_files = unattributable;
    Ok(report)
}

/// `true` when `cache_root` still holds the pre-team flat layout (`<cache_root>/manifest.json`),
/// which [`migrate_legacy_flat_store`] moves into per-team directories.
pub fn legacy_flat_store_pending(cache_root: &Path) -> bool {
    cache_root.join("manifest.json").is_file()
}

/// List all cached Team IDs that have a partitioned `<cache_root>/<team_id>/manifest.json`,
/// migrating a legacy flat store first.
pub fn list_cached_team_ids(cache_root: &Path) -> Result<Vec<String>> {
    if !cache_root.is_dir() {
        return Ok(Vec::new());
    }
    let _ = migrate_legacy_flat_store(cache_root)?;
    scan_cached_team_ids(cache_root)
}

/// Like [`list_cached_team_ids`] without migrating anything (read-only reports).
pub fn scan_cached_team_ids(cache_root: &Path) -> Result<Vec<String>> {
    if !cache_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut teams = Vec::new();
    for entry in fs::read_dir(cache_root)
        .with_context(|| format!("reading cache root {}", cache_root.display()))?
        .flatten()
    {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name.eq_ignore_ascii_case("legacy") {
            continue;
        }
        if p.join("manifest.json").is_file() {
            teams.push(name.to_string());
        }
    }
    teams.sort();
    Ok(teams)
}

/// Compute the canonical signing identity digest incorporating:
/// Team ID + Leaf Certificate SHA-256 + sorted `(bundle_id, profile_uuid)` pairs.
pub fn compute_signing_identity_digest(
    team_id: &str,
    cert_sha256: &str,
    bundle_profile_uuids: &BTreeMap<String, String>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-signing-identity-v2\0");
    h.update(team_id.trim().as_bytes());
    h.update(b"\0");
    h.update(cert_sha256.trim().to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    for (bid, uuid) in bundle_profile_uuids {
        h.update(bid.trim().as_bytes());
        h.update(b"=");
        h.update(uuid.trim().as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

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

fn read_p12_password_zeroizing(pw_path: Option<&Path>) -> Result<Zeroizing<String>> {
    let Some(p) = pw_path else {
        return Ok(Zeroizing::new(String::new()));
    };
    let mut pw = Zeroizing::new(
        fs::read_to_string(p)
            .with_context(|| format!("reading PKCS#12 password file {}", p.display()))?,
    );
    while pw.ends_with('\n') || pw.ends_with('\r') {
        pw.pop();
    }
    Ok(pw)
}

/// Load a cached certificate's DER bytes and private key from either a legacy `key_file`
/// (`.key.pem`) or directly from the encrypted `.p12` + `.p12.password` when `key_file` is empty
/// or absent on disk, zeroizing transient secret buffers on drop.
pub(crate) fn load_cached_cert_key_and_der(
    tdir: &Path,
    ce: &CachedCertEntry,
) -> Option<(Vec<u8>, CodeSignPrivateKey, Zeroizing<String>)> {
    let cp = (!ce.cert_file.trim().is_empty()).then(|| tdir.join(&ce.cert_file));
    let kp = (!ce.key_file.trim().is_empty()).then(|| tdir.join(&ce.key_file));

    if let (Some(cp_ref), Some(kp_ref)) = (&cp, &kp)
        && cp_ref.is_file()
        && kp_ref.is_file()
    {
        let c_raw = fs::read(cp_ref).ok()?;
        let c_der = parse_certificates_pem_or_der(&c_raw)
            .ok()?
            .into_iter()
            .next()?;
        let k_pem = Zeroizing::new(fs::read_to_string(kp_ref).ok()?);
        let pk = CodeSignPrivateKey::from_pem_or_der(k_pem.as_bytes()).ok()?;
        return Some((c_der, pk, k_pem));
    }

    if ce.p12_file.trim().is_empty() {
        return None;
    }
    let pp = tdir.join(&ce.p12_file);
    if !pp.is_file() {
        return None;
    }
    let pw_path = ce.p12_password_file.as_ref().map(|f| tdir.join(f));
    if let Some(ref pwp) = pw_path
        && !pwp.is_file()
    {
        return None;
    }
    let p12_raw = Zeroizing::new(fs::read(&pp).ok()?);
    let pw = read_p12_password_zeroizing(pw_path.as_deref()).ok()?;
    let (pk, mut p12_certs) = parse_pkcs12_bundle(p12_raw.as_slice(), pw.as_str()).ok()?;
    let c_der = if let Some(ref cp_ref) = cp {
        if cp_ref.is_file() {
            let c_raw = fs::read(cp_ref).ok()?;
            parse_certificates_pem_or_der(&c_raw)
                .ok()?
                .into_iter()
                .next()?
        } else if !p12_certs.is_empty() {
            p12_certs.remove(0)
        } else {
            return None;
        }
    } else if !p12_certs.is_empty() {
        p12_certs.remove(0)
    } else {
        return None;
    };
    let k_pem = pk.to_pkcs8_pem().ok()?;
    Some((c_der, pk, k_pem))
}

/// Load [`SigningMaterial`] from a cached provisioning store entry, preferring legacy
/// `cert_path` + `key_path` when a plaintext `.key.pem` file is present and otherwise loading
/// directly from `p12_path` + `p12_password_path` (with `Zeroizing` password handling).
pub fn load_signing_material_from_store_paths(
    cert_path: &Path,
    key_path: &Path,
    p12_path: &Path,
    p12_password_path: Option<&Path>,
    extra_chain: Option<&Path>,
) -> Result<SigningMaterial> {
    if !key_path.as_os_str().is_empty() && key_path.is_file() {
        return SigningMaterial::from_files(cert_path, key_path, extra_chain);
    }
    if !p12_path.as_os_str().is_empty() && p12_path.is_file() {
        let pw = read_p12_password_zeroizing(p12_password_path)?;
        return SigningMaterial::from_p12_file(p12_path, pw.as_str(), extra_chain);
    }
    bail!(
        "no usable signing private key found (key_path='{}', p12_path='{}')",
        key_path.display(),
        p12_path.display()
    )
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

#[derive(Default)]
struct LegacyTeamEntries {
    certs: Vec<CachedCertEntry>,
    profiles: Vec<(PathBuf, ProvisioningProfileMeta)>,
}

const MAX_LEGACY_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LEGACY_CERT_BYTES: u64 = 1024 * 1024;

/// Strictly read-only in-memory attribution of a pending legacy v1 flat store
/// (`<cache_root>/manifest.json`) by Apple Team ID, mirroring [`migrate_legacy_flat_store`]
/// without creating locks, directories, copies, or quarantines on disk.
fn load_legacy_flat_store_by_team_readonly(
    cache_root: &Path,
) -> Result<BTreeMap<String, LegacyTeamEntries>> {
    let legacy_manifest_path = cache_root.join("manifest.json");
    let raw_bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &legacy_manifest_path,
        MAX_LEGACY_MANIFEST_BYTES,
        Some(cache_root),
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "reading legacy manifest {}: {e:?}",
            legacy_manifest_path.display()
        )
    })?;
    let raw = String::from_utf8(raw_bytes).with_context(|| {
        format!(
            "legacy manifest {} is not valid UTF-8",
            legacy_manifest_path.display()
        )
    })?;
    let legacy: LegacyFlatManifest = serde_json::from_str(&raw).map_err(|e| {
        anyhow::anyhow!(
            "XCLOOM-SIGN-MANIFEST-CORRUPT: legacy provisioning manifest '{}' is corrupted ({e}); left untouched in read-only mode",
            legacy_manifest_path.display()
        )
    })?;

    // 1. Parse profiles first so certificates without subject OU correlate via cert SHA-256.
    let mut parsed_profiles: Vec<(PathBuf, ProvisioningProfileMeta)> = Vec::new();
    let mut cert_sha256_to_team: BTreeMap<String, String> = BTreeMap::new();
    for pfile in legacy.profiles.values() {
        let Some(src_p) = safe_store_rel_path(cache_root, pfile) else {
            continue;
        };
        if !src_p.is_file() {
            continue;
        }
        if let Ok(pm) = ProvisioningProfileMeta::from_file(&src_p)
            && !pm.team_id.is_empty()
            && sanitize_team_dir_name(&pm.team_id).is_ok()
        {
            for fp in &pm.cert_sha256s {
                cert_sha256_to_team
                    .entry(fp.clone())
                    .or_insert_with(|| pm.team_id.clone());
            }
            parsed_profiles.push((src_p, pm));
        }
    }

    let mut by_team: BTreeMap<String, LegacyTeamEntries> = BTreeMap::new();

    // 2. Attribute certificates by X.509 OU team ID or correlated profile SHA-256.
    for ce in &legacy.certs {
        let Some(src_cer) = safe_store_rel_path(cache_root, &ce.cert_file) else {
            continue;
        };
        if (!ce.key_file.trim().is_empty()
            && safe_store_rel_path(cache_root, &ce.key_file).is_none())
            || (!ce.p12_file.trim().is_empty()
                && safe_store_rel_path(cache_root, &ce.p12_file).is_none())
            || ce
                .p12_password_file
                .as_deref()
                .map(str::trim)
                .is_some_and(|pw| !pw.is_empty() && safe_store_rel_path(cache_root, pw).is_none())
        {
            continue;
        }
        let cert_der = xcloom_core::fs_safe::read_bounded_regular_bytes(
            &src_cer,
            MAX_LEGACY_CERT_BYTES,
            Some(cache_root),
        )
        .ok()
        .and_then(|raw| parse_certificates_pem_or_der(&raw).ok())
        .and_then(|mut v| (!v.is_empty()).then(|| v.remove(0)));
        let Some(der) = cert_der else {
            continue;
        };
        let attributed_team = extract_x509_cert_details(&der).ok().and_then(|details| {
            details
                .team_id
                .filter(|t| sanitize_team_dir_name(t).is_ok())
                .or_else(|| cert_sha256_to_team.get(&details.sha256_hex).cloned())
        });
        let Some(team_id) = attributed_team else {
            continue;
        };
        if let Ok(entry) = build_cached_cert_entry(
            ce.certificate_id.clone(),
            &der,
            ce.certificate_type.clone(),
            &team_id,
            CertSource::AscIssued,
            &[],
            ce.cert_file.clone(),
            ce.key_file.clone(),
            ce.p12_file.clone(),
            ce.p12_password_file.clone(),
        ) {
            let bucket = by_team.entry(team_id).or_default();
            bucket
                .certs
                .retain(|c| c.sha256_fingerprint != entry.sha256_fingerprint && c.id != entry.id);
            bucket.certs.push(entry);
        }
    }

    // 3. Bucket attributed profiles by team ID.
    for (pp, pm) in parsed_profiles {
        by_team
            .entry(pm.team_id.clone())
            .or_default()
            .profiles
            .push((pp, pm));
    }

    Ok(by_team)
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

    let mut legacy_load_err: Option<anyhow::Error> = None;
    let mut legacy_by_team: BTreeMap<String, LegacyTeamEntries> = match mode {
        ResolveStoreMode::MigrateAndQuarantine => {
            if let Err(e) = migrate_legacy_flat_store(&req.cache_root) {
                if format!("{e:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT") {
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
                    .into())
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
            TeamManifestRead::Corrupt(path, parse_err) => bail!(
                "XCLOOM-SIGN-MANIFEST-CORRUPT: provisioning manifest '{}' is corrupted ({parse_err}); left untouched in read-only mode",
                path.display()
            ),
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
    let now = req.now_unix.unwrap_or_else(unix_now_secs);
    let cert_type = req
        .certificate_type
        .unwrap_or_else(|| AscCertificateType::for_profile_channel(req.channel));
    let compat_types = cert_type.compatible_type_strings();

    // Combine partitioned team certs (`base_dir = tdir`) with any in-memory pending legacy certs
    // (`base_dir = req.cache_root`), mirroring `migrate_legacy_flat_store` deduplication.
    let mut cert_sources: Vec<(PathBuf, CachedCertEntry)> = partitioned_manifest
        .as_ref()
        .map(|m| {
            m.certs
                .iter()
                .cloned()
                .map(|ce| (tdir.clone(), ce))
                .collect()
        })
        .unwrap_or_default();
    if let Some(ref leg) = legacy_entries {
        for ce in &leg.certs {
            cert_sources.retain(|(_, existing)| {
                existing.sha256_fingerprint != ce.sha256_fingerprint && existing.id != ce.id
            });
            cert_sources.push((req.cache_root.clone(), ce.clone()));
        }
    }

    // Collect all matching, unexpired certificates strictly belonging to `team_id` in preference
    // order (exact type match first, then latest `not_after_unix`, deterministic tie-break on id),
    // then select `(cert, profiles)` jointly so a newer cert with no matching profile does not
    // shadow an older cert that already has valid cached profiles.
    type CertCandidate = (
        bool,
        i64,
        CachedCertEntry,
        PathBuf,
        Vec<u8>,
        Zeroizing<String>,
    );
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
            && cert_ou_team != &team_id
        {
            continue;
        }
        if !ce.team_id.is_empty() && ce.team_id != team_id {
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
        cert_candidates.push((exact_type, effective_not_after, ce, base_dir, c_der, k_pem));
    }

    if cert_candidates.is_empty() {
        if let Some(err) = legacy_load_err {
            return Err(err);
        }
        bail!(
            "no valid unexpired {} certificate cached for team '{team_id}' in {}",
            cert_type.as_str(),
            tdir.display()
        );
    }
    cert_candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });

    // Load all candidate profiles belonging strictly to `<cache_root>/<team_id>/` (plus any
    // team-attributed legacy profiles in read-only mode).
    let mut loaded_profiles: Vec<(PathBuf, ProvisioningProfileMeta)> = Vec::new();
    let mut seen_paths = std::collections::BTreeSet::new();
    if let Some(ref manifest) = partitioned_manifest {
        for pe in manifest.profiles.values() {
            let pp = tdir.join(&pe.profile_file);
            if pp.is_file()
                && seen_paths.insert(pp.clone())
                && let Ok(pm) = ProvisioningProfileMeta::from_file(&pp)
            {
                loaded_profiles.push((pp, pm));
            }
        }
    }
    if let Some(leg) = legacy_entries {
        for (pp, pm) in leg.profiles {
            if seen_paths.insert(pp.clone()) {
                loaded_profiles.push((pp, pm));
            }
        }
    }
    if let Ok(entries) = fs::read_dir(&tdir) {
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

    let metas: Vec<ProvisioningProfileMeta> =
        loaded_profiles.iter().map(|(_, m)| m.clone()).collect();
    let req_udids: Vec<&str> = req
        .required_device_udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .into_iter()
        .collect();

    let total_cert_candidates = cert_candidates.len();
    let mut first_candidate_err: Option<anyhow::Error> = None;

    for (_, cert_not_after, cert_entry_ref, base_dir, cert_der, key_pem) in cert_candidates {
        let mut warnings = Vec::new();
        if let Some(ref err) = legacy_load_err {
            warnings.push(format!("{err}"));
        }
        let mut needs_refresh = false;

        if cert_not_after > 0 && cert_not_after < now.saturating_add(EXPIRY_REFRESH_MARGIN_SECS) {
            let rem = cert_not_after - now;
            if req.require_refresh_margin {
                let err = anyhow::anyhow!(
                    "cached certificate '{}' for team '{team_id}' expires in {rem}s (< 24h refresh margin)",
                    cert_entry_ref.id
                );
                if first_candidate_err.is_none() {
                    first_candidate_err = Some(err);
                }
                continue;
            }
            needs_refresh = true;
            warnings.push(format!(
                "XCLOOM-SIGN-EXPIRING-SOON: cached certificate '{}' for team '{team_id}' expires in {rem}s (< 24h); refresh online when ASC credentials are available",
                cert_entry_ref.id
            ));
        }

        let cert_details = match extract_x509_cert_details(&cert_der) {
            Ok(d) => d,
            Err(e) => {
                if first_candidate_err.is_none() {
                    first_candidate_err = Some(e);
                }
                continue;
            }
        };
        let cert_sha256 = cert_details.sha256_hex.clone();

        let mut profiles_by_bundle_id = BTreeMap::new();
        let mut bundle_profile_uuids = BTreeMap::new();
        let mut cand_err: Option<anyhow::Error> = None;

        for bid in &req.bundle_ids {
            let criteria = ProfileSelectionCriteria {
                bundle_id: bid,
                team_id: Some(&team_id),
                channel: Some(req.channel),
                cert_sha256: Some(&cert_sha256),
                required_udids: &req_udids,
                now_unix: Some(now),
                min_remaining_secs: if req.require_refresh_margin {
                    EXPIRY_REFRESH_MARGIN_SECS
                } else {
                    0
                },
            };
            let Some(selected) = select_best_profile(&metas, &criteria) else {
                cand_err = Some(anyhow::anyhow!(
                    "no valid {:?} provisioning profile cached for team '{team_id}', bundle '{bid}', cert '{cert_sha256}'{}",
                    req.channel,
                    if req_udids.is_empty() {
                        String::new()
                    } else {
                        format!(", device '{}'", req_udids.join(","))
                    }
                ));
                break;
            };

            // Strict team invariant double-check.
            if selected.team_id != team_id {
                cand_err = Some(anyhow::anyhow!(
                    "profile '{}' team '{}' mismatches requested team '{team_id}'",
                    selected.uuid,
                    selected.team_id
                ));
                break;
            }

            if selected.expiration_unix > 0
                && selected.expiration_unix < now.saturating_add(EXPIRY_REFRESH_MARGIN_SECS)
            {
                let rem = selected.expiration_unix - now;
                needs_refresh = true;
                warnings.push(format!(
                    "XCLOOM-SIGN-EXPIRING-SOON: cached profile '{}' ({}) for bundle '{bid}' expires in {rem}s (< 24h); refresh online when ASC credentials are available",
                    selected.name, selected.uuid
                ));
            }

            // Validate explicit entitlements subset if caller supplied entitlements for this bundle ID.
            if let Some(ent_dict) = req
                .entitlements_by_bundle_id
                .get(bid)
                .or_else(|| req.entitlements_by_bundle_id.get("*"))
                && let Err(e) =
                    validate_entitlements_subset(ent_dict, selected, bid, Some(&team_id))
            {
                cand_err = Some(e);
                break;
            }

            let matched_path = loaded_profiles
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

        if let Some(err) = cand_err {
            if first_candidate_err.is_none() {
                first_candidate_err = Some(err);
            }
            continue;
        }

        let primary_profile_path = profiles_by_bundle_id
            .get(&req.bundle_ids[0])
            .expect("primary bundle resolved")
            .profile_path
            .clone();
        let signing_identity_digest =
            compute_signing_identity_digest(&team_id, &cert_sha256, &bundle_profile_uuids);

        let mut cert_entry = cert_entry_ref.clone();
        if cert_entry.sha256_fingerprint.is_empty() {
            cert_entry.sha256_fingerprint = cert_sha256;
        }
        if cert_entry.team_id.is_empty() {
            cert_entry.team_id = team_id.clone();
        }

        let key_path = if cert_entry.key_file.trim().is_empty() {
            PathBuf::new()
        } else {
            base_dir.join(&cert_entry.key_file)
        };
        let p12_path = if cert_entry.p12_file.trim().is_empty() {
            PathBuf::new()
        } else {
            base_dir.join(&cert_entry.p12_file)
        };
        return Ok(ResolvedSigningBundle {
            team_id,
            cert_path: base_dir.join(&cert_entry.cert_file),
            key_path,
            p12_path,
            p12_password_path: cert_entry
                .p12_password_file
                .as_ref()
                .map(|f| base_dir.join(f)),
            cert_entry,
            cert_der,
            key_pem: Zeroizing::new(key_pem.to_string()),
            profiles_by_bundle_id,
            primary_profile_path,
            signing_identity_digest,
            needs_refresh,
            warnings,
        });
    }

    let primary_err = first_candidate_err.unwrap_or_else(|| {
        anyhow::anyhow!(
            "no valid ({:?} cert, profile) pair cached for team '{team_id}'",
            req.channel
        )
    });
    if total_cert_candidates > 1 {
        return Err(primary_err.context(format!(
            "none of {total_cert_candidates} cached {} certificate(s) for team '{team_id}' had matching provisioning profiles",
            cert_type.as_str()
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
            if e.downcast_ref::<AmbiguousTeamError>().is_some()
                || format!("{e:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT")
            {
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
                return Ok(ExplicitProfileStoreLookup::ReadOnlyDefer)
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
