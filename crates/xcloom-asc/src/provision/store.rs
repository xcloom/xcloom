pub(crate) use super::resolve::try_load_cached_signing_assets_inner;
pub use super::resolve::{
    match_cached_cert_for_explicit_profile, match_cached_cert_for_explicit_profile_readonly,
    provisioning_cache_has_usable_cert_readonly, resolve_local_signing_bundle,
    resolve_local_signing_bundle_readonly, resolve_local_signing_bundle_simple,
    try_load_cached_signing_assets, try_load_cached_signing_assets_for_team,
    try_load_cached_signing_assets_with_options, ExplicitProfileStoreLookup,
    LocalSigningResolveRequest, ResolvedProfileMatch, ResolvedSigningBundle,
};
use super::write_secret_file_0600;
use anyhow::{bail, Context, Result};
use p256::elliptic_curve::zeroize::Zeroizing;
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
use xcloom_sign::profile::{ProfileChannel, ProvisioningProfileMeta};
use xcloom_sign::SigningMaterial;

pub const PROVISION_MANIFEST_SCHEMA_VERSION: u32 = 2;
/// Minimum remaining lifetime (24 hours) required on BOTH certificate `notAfter` and profile
/// `ExpirationDate` for a fresh offline cache hit without attempting online ASC refresh.
pub const EXPIRY_REFRESH_MARGIN_SECS: i64 = 86_400;

pub(super) fn unix_now_secs() -> i64 {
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

/// Structured error returned when a provisioning `manifest.json` (team-partitioned or legacy flat)
/// fails JSON parsing and must not be silently overwritten or ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningManifestCorruptError {
    pub message: String,
}

impl SigningManifestCorruptError {
    pub(super) fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        debug_assert!(
            message.starts_with("XCLOOM-SIGN-MANIFEST-CORRUPT: "),
            "SigningManifestCorruptError message must start with 'XCLOOM-SIGN-MANIFEST-CORRUPT: '"
        );
        Self { message }
    }
}

impl std::fmt::Display for SigningManifestCorruptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SigningManifestCorruptError {}

/// True when `err` (or any cause in its `anyhow::Error` chain) is a
/// [`SigningManifestCorruptError`].
pub fn is_signing_manifest_corrupt(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<SigningManifestCorruptError>()
            .is_some()
    })
}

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
    SigningManifestCorruptError::new(format!(
        "XCLOOM-SIGN-MANIFEST-CORRUPT: provisioning manifest '{}' is corrupted ({parse_err}); {rename_note}. Refusing to silently overwrite.",
        manifest_path.display()
    ))
    .into()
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

#[derive(Default)]
pub(super) struct LegacyTeamEntries {
    pub(super) certs: Vec<CachedCertEntry>,
    pub(super) profiles: Vec<(PathBuf, ProvisioningProfileMeta)>,
}

const MAX_LEGACY_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LEGACY_CERT_BYTES: u64 = 1024 * 1024;

/// Strictly read-only in-memory attribution of a pending legacy v1 flat store
/// (`<cache_root>/manifest.json`) by Apple Team ID, mirroring [`migrate_legacy_flat_store`]
/// without creating locks, directories, copies, or quarantines on disk.
pub(super) fn load_legacy_flat_store_by_team_readonly(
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
        anyhow::Error::new(SigningManifestCorruptError::new(format!(
            "XCLOOM-SIGN-MANIFEST-CORRUPT: legacy provisioning manifest '{}' is corrupted ({e}); left untouched in read-only mode",
            legacy_manifest_path.display()
        )))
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

pub(super) fn safe_store_rel_path(team_dir: &Path, raw_name: &str) -> Option<PathBuf> {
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
