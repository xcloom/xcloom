pub mod asc_sync;
pub mod dev_for;
mod resolve;
pub mod store;

#[cfg(test)]
mod store_readonly_tests;
#[cfg(test)]
mod tests;

pub use asc_sync::{
    ensure_signing_assets_blocking, ensure_signing_assets_with_options_and_log_blocking,
    ensure_signing_assets_with_options_blocking,
};
pub use dev_for::{
    compute_dev_manual_checklist, format_device_quota_warning, DevProvisionDiscoverySummary,
    DevProvisionTargetSummary, ManualChecklistItem,
};
pub use store::{
    check_volume_ownership_enforced, compute_signing_identity_digest, is_signing_manifest_corrupt,
    legacy_flat_store_pending, list_cached_team_ids, load_team_manifest,
    match_cached_cert_for_explicit_profile, match_cached_cert_for_explicit_profile_readonly,
    migrate_legacy_flat_store, provisioning_cache_has_usable_cert_readonly, read_team_manifest,
    resolve_local_signing_bundle, resolve_local_signing_bundle_readonly,
    resolve_local_signing_bundle_simple, save_team_manifest_locked, scan_cached_team_ids,
    set_macos_backup_exclude_xattr, try_load_cached_signing_assets,
    try_load_cached_signing_assets_for_team, try_load_cached_signing_assets_with_options,
    AmbiguousTeamError, CachedCertEntry, CachedProfileEntry, CertSource,
    ExplicitProfileStoreLookup, LocalSigningResolveRequest, MigrationReport, ProvisionLock,
    ResolvedProfileMatch, ResolvedSigningBundle, SigningManifestCorruptError, TeamManifestRead,
    TeamProvisionManifest, EXPIRY_REFRESH_MARGIN_SECS, PROVISION_MANIFEST_SCHEMA_VERSION,
};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::{DateTime, Utc};
use p256::elliptic_curve::zeroize::Zeroizing;
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use xcloom_core::config::ExportMethod;
use xcloom_core::plist_ext::{extract_cms_plist, read_plist_preserving_format};
use xcloom_sign::der_cms::{build_pkcs10_csr_der, extract_x509_meta, CodeSignPrivateKey};
use xcloom_sign::profile::{profile_matches_cert_and_bundle_checked, ProfileChannel};

pub fn default_provisioning_cache_dir() -> PathBuf {
    let dir = if let Ok(explicit) = std::env::var("XCLOOM_PROVISIONING_CACHE_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else {
            xcloom_core::cache_root::home_state_dir().join("provisioning")
        }
    } else {
        xcloom_core::cache_root::home_state_dir().join("provisioning")
    };
    xcloom_core::config::guard_no_real_host_user_path_in_tests(
        &dir,
        "default_provisioning_cache_dir",
    );
    dir
}

/// True when `dir` already holds cached provisioning entries (team subdirectories, a pending
/// legacy flat store, or loose `.p12`/`.mobileprovision` files).
pub fn provisioning_cache_has_entries(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if legacy_flat_store_pending(dir) {
        return true;
    }
    if scan_cached_team_ids(dir).is_ok_and(|teams| !teams.is_empty()) {
        return true;
    }
    fs::read_dir(dir).ok().is_some_and(|rd| {
        rd.flatten().any(|e| {
            let p = e.path();
            p.is_file()
                && matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("p12" | "mobileprovision" | "provisionprofile")
                )
        })
    })
}

/// Pure core for [`resolve_provisioning_cache_dir`].
pub fn resolve_provisioning_cache_dir_with(
    cache_base_prov_dir: Option<&Path>,
    env_prov_dir: Option<&Path>,
    env_local_cache_dir: Option<&Path>,
    home_default_prov_dir: Option<&Path>,
    is_test_process: bool,
) -> Option<PathBuf> {
    if let Some(p) = env_prov_dir.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p.to_path_buf());
    }
    if let Some(p) = cache_base_prov_dir.filter(|p| !p.as_os_str().is_empty()) {
        if provisioning_cache_has_entries(p) || env_local_cache_dir.is_some() || is_test_process {
            return Some(p.to_path_buf());
        }
        if let Some(home_prov) = home_default_prov_dir.filter(|d| d.is_dir()) {
            return Some(home_prov.to_path_buf());
        }
        return Some(p.to_path_buf());
    }
    if let Some(local_cache) = env_local_cache_dir.filter(|p| !p.as_os_str().is_empty()) {
        return Some(local_cache.join("provisioning"));
    }
    if is_test_process {
        return None;
    }
    home_default_prov_dir.map(Path::to_path_buf)
}

/// Canonical provisioning cache directory resolver shared across `build`, `preview`, `dev`,
/// `direct`, and `xcodebuild` pipelines.
///
/// Priority:
/// 1. Explicit `XCLOOM_PROVISIONING_CACHE_DIR` environment override (always honored).
/// 2. `cache_base_prov_dir` (derived from `cache_base.join("provisioning")`, e.g. under
///    `XCLOOM_CACHE_DIR` or `--cache-dir`) when it already holds cached signing entries or when
///    hermetic `XCLOOM_LOCAL_CACHE_DIR` / test isolation is active.
/// 3. Fallback to [`default_provisioning_cache_dir`] (`~/.cache/xcloom/provisioning`) when
///    `XCLOOM_CACHE_DIR` moved build caches elsewhere while signing credentials stay in home state.
pub fn resolve_provisioning_cache_dir(cache_base_prov_dir: Option<&Path>) -> Option<PathBuf> {
    let env_prov = std::env::var("XCLOOM_PROVISIONING_CACHE_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let env_local = xcloom_core::cache_root::local_cache_override();
    let is_test = cfg!(test) || xcloom_core::config::is_cargo_test_process();
    let home_default = (!is_test).then(default_provisioning_cache_dir);
    resolve_provisioning_cache_dir_with(
        cache_base_prov_dir,
        env_prov.as_deref(),
        env_local.as_deref(),
        home_default.as_deref(),
        is_test,
    )
}

/// Write sensitive signing material (`.key.pem`, `.p12`, `.cer`, `.mobileprovision`) atomically with `0600` permissions.
pub fn write_secret_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating provisioning cache dir {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("secret");
    let tmp_path = path.with_file_name(format!(".{fname}.{}.{seq}.tmp", std::process::id()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("creating secret temp file {}", tmp_path.display()))?;
        f.write_all(bytes)?;
        f.flush()?;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, bytes)?;
    }

    fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()))?;
    Ok(())
}

pub(crate) fn decode_asc_base64(raw_b64: &str) -> Result<Vec<u8>> {
    let cleaned: String = raw_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    B64_STD
        .decode(cleaned)
        .context("decoding base64 payload from App Store Connect")
}

/// Compute the SHA-256 fingerprint over the DER `SubjectPublicKeyInfo` (SPKI) of a local private key.
pub fn spki_sha256_of_private_key(key: &CodeSignPrivateKey) -> Result<[u8; 32]> {
    let spki_der = key.public_key_spki_der()?;
    Ok(Sha256::digest(&spki_der).into())
}

/// Compute the SHA-256 fingerprint over the DER `SubjectPublicKeyInfo` (SPKI) embedded in an X.509 certificate.
pub fn spki_sha256_of_cert_der(cert_der: &[u8]) -> Result<[u8; 32]> {
    let meta = extract_x509_meta(cert_der)?;
    Ok(Sha256::digest(&meta.spki_tlv).into())
}

pub(crate) fn parse_asc_iso8601_utc(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    // Apple ASC sometimes formats timezone offsets without a colon (e.g. `2027-05-01T00:00:00.000+0000`)
    if trimmed.len() >= 5 {
        let (prefix, tz5) = trimmed.split_at(trimmed.len() - 5);
        let tz_bytes = tz5.as_bytes();
        if (tz_bytes[0] == b'+' || tz_bytes[0] == b'-')
            && tz_bytes[1..].iter().all(|b| b.is_ascii_digit())
        {
            let normalized = format!("{prefix}{}:{}{}", &tz5[0..3], &tz5[3..4], &tz5[4..5]);
            if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    None
}

pub fn is_asc_cert_expired(expiration_date: Option<&str>) -> bool {
    expiration_date
        .and_then(parse_asc_iso8601_utc)
        .is_some_and(|exp| exp <= Utc::now())
}

/// Certificates closer than this to their expiry are not reused for a new signing.
pub const ASC_CERT_REUSE_MARGIN_SECS: i64 = 5 * 60;

/// Whether a certificate can be reused for signing: its expiry date is known, parses, and is more
/// than [`ASC_CERT_REUSE_MARGIN_SECS`] away. Unknown or unreadable dates are not reusable.
/// Revocation keeps using [`is_asc_cert_expired`], which only matches certificates known to be
/// expired, so an unreadable date never gets a certificate revoked.
pub fn is_asc_cert_reusable(expiration_date: Option<&str>) -> bool {
    expiration_date
        .and_then(parse_asc_iso8601_utc)
        .is_some_and(|exp| exp > Utc::now() + chrono::Duration::seconds(ASC_CERT_REUSE_MARGIN_SECS))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AscCertificateType {
    IosDistribution,
    IosDevelopment,
    MacAppDistribution,
    Distribution,
    Development,
    DeveloperIdApplication,
}

impl AscCertificateType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IosDistribution => "IOS_DISTRIBUTION",
            Self::IosDevelopment => "IOS_DEVELOPMENT",
            Self::MacAppDistribution => "MAC_APP_DISTRIBUTION",
            Self::Distribution => "DISTRIBUTION",
            Self::Development => "DEVELOPMENT",
            Self::DeveloperIdApplication => "DEVELOPER_ID_APPLICATION",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().replace('-', "_").as_str() {
            "IOS_DISTRIBUTION" => Ok(Self::IosDistribution),
            "IOS_DEVELOPMENT" => Ok(Self::IosDevelopment),
            "MAC_APP_DISTRIBUTION" => Ok(Self::MacAppDistribution),
            "DISTRIBUTION" | "APPLE_DISTRIBUTION" => Ok(Self::Distribution),
            "DEVELOPMENT" | "APPLE_DEVELOPMENT" => Ok(Self::Development),
            "DEVELOPER_ID_APPLICATION" | "DEVELOPER_ID" => Ok(Self::DeveloperIdApplication),
            other => bail!("unsupported ASC certificateType '{other}'"),
        }
    }

    pub fn for_platform_and_method(is_macos: bool, method: ExportMethod) -> Self {
        match (is_macos, method) {
            (false, ExportMethod::Development) => Self::IosDevelopment,
            (false, _) => Self::IosDistribution,
            (true, ExportMethod::Development) => Self::Development,
            (true, ExportMethod::AppStore) => Self::MacAppDistribution,
            (true, _) => Self::DeveloperIdApplication,
        }
    }

    pub fn for_profile_channel(channel: ProfileChannel) -> Self {
        match channel {
            ProfileChannel::Development => Self::IosDevelopment,
            ProfileChannel::AdHoc | ProfileChannel::AppStore | ProfileChannel::Enterprise => {
                Self::IosDistribution
            }
        }
    }

    /// Return ASC `certificateType` strings compatible with this signing slot
    /// (including universal `DISTRIBUTION` / `DEVELOPMENT` certificates).
    pub fn compatible_type_strings(&self) -> &'static [&'static str] {
        match self {
            Self::IosDistribution => &["IOS_DISTRIBUTION", "DISTRIBUTION"],
            Self::MacAppDistribution => &["MAC_APP_DISTRIBUTION", "DISTRIBUTION"],
            Self::Distribution => &["DISTRIBUTION", "IOS_DISTRIBUTION", "MAC_APP_DISTRIBUTION"],
            Self::IosDevelopment => &["IOS_DEVELOPMENT", "DEVELOPMENT"],
            Self::Development => &["DEVELOPMENT", "IOS_DEVELOPMENT"],
            Self::DeveloperIdApplication => &["DEVELOPER_ID_APPLICATION"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AscProfileType {
    IosAppStore,
    IosAppAdHoc,
    IosAppDevelopment,
    MacAppStore,
    MacAppDevelopment,
    MacAppDirect,
    TvOsAppStore,
    TvOsAppAdHoc,
    TvOsAppDevelopment,
}

impl AscProfileType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IosAppStore => "IOS_APP_STORE",
            Self::IosAppAdHoc => "IOS_APP_ADHOC",
            Self::IosAppDevelopment => "IOS_APP_DEVELOPMENT",
            Self::MacAppStore => "MAC_APP_STORE",
            Self::MacAppDevelopment => "MAC_APP_DEVELOPMENT",
            Self::MacAppDirect => "MAC_APP_DIRECT",
            Self::TvOsAppStore => "TVOS_APP_STORE",
            Self::TvOsAppAdHoc => "TVOS_APP_ADHOC",
            Self::TvOsAppDevelopment => "TVOS_APP_DEVELOPMENT",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().replace('-', "_").as_str() {
            "IOS_APP_STORE" | "APP_STORE" => Ok(Self::IosAppStore),
            "IOS_APP_ADHOC" | "AD_HOC" | "ADHOC" => Ok(Self::IosAppAdHoc),
            "IOS_APP_DEVELOPMENT" | "DEVELOPMENT" | "DEV" => Ok(Self::IosAppDevelopment),
            "MAC_APP_STORE" => Ok(Self::MacAppStore),
            "MAC_APP_DEVELOPMENT" => Ok(Self::MacAppDevelopment),
            "MAC_APP_DIRECT" => Ok(Self::MacAppDirect),
            "TVOS_APP_STORE" => Ok(Self::TvOsAppStore),
            "TVOS_APP_ADHOC" => Ok(Self::TvOsAppAdHoc),
            "TVOS_APP_DEVELOPMENT" => Ok(Self::TvOsAppDevelopment),
            other => bail!("unsupported ASC profileType '{other}'"),
        }
    }

    pub fn for_platform_and_method(is_macos: bool, method: ExportMethod) -> Self {
        match (is_macos, method) {
            (false, ExportMethod::AppStore | ExportMethod::Enterprise) => Self::IosAppStore,
            (false, ExportMethod::AdHoc) => Self::IosAppAdHoc,
            (false, ExportMethod::Development) => Self::IosAppDevelopment,
            (true, ExportMethod::AppStore) => Self::MacAppStore,
            (true, ExportMethod::Development) => Self::MacAppDevelopment,
            (true, _) => Self::MacAppDirect,
        }
    }

    pub fn profile_channel(&self) -> ProfileChannel {
        match self {
            Self::IosAppDevelopment | Self::MacAppDevelopment | Self::TvOsAppDevelopment => {
                ProfileChannel::Development
            }
            Self::IosAppAdHoc | Self::TvOsAppAdHoc => ProfileChannel::AdHoc,
            Self::IosAppStore | Self::MacAppStore | Self::TvOsAppStore | Self::MacAppDirect => {
                ProfileChannel::AppStore
            }
        }
    }

    pub fn default_certificate_type(&self) -> AscCertificateType {
        match self {
            Self::IosAppStore | Self::IosAppAdHoc | Self::TvOsAppStore | Self::TvOsAppAdHoc => {
                AscCertificateType::IosDistribution
            }
            Self::IosAppDevelopment | Self::TvOsAppDevelopment => {
                AscCertificateType::IosDevelopment
            }
            Self::MacAppStore => AscCertificateType::MacAppDistribution,
            Self::MacAppDevelopment => AscCertificateType::Development,
            Self::MacAppDirect => AscCertificateType::DeveloperIdApplication,
        }
    }

    pub fn requires_devices(&self) -> bool {
        matches!(
            self,
            Self::IosAppAdHoc
                | Self::IosAppDevelopment
                | Self::MacAppDevelopment
                | Self::TvOsAppAdHoc
                | Self::TvOsAppDevelopment
        )
    }

    pub fn bundle_platform(&self) -> &'static str {
        match self {
            Self::MacAppStore | Self::MacAppDevelopment | Self::MacAppDirect => "MAC_OS",
            _ => "IOS",
        }
    }

    pub fn file_extension(&self) -> &'static str {
        match self {
            Self::MacAppStore | Self::MacAppDevelopment | Self::MacAppDirect => "provisionprofile",
            _ => "mobileprovision",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AscCertificate {
    pub id: String,
    pub certificate_type: String,
    pub display_name: String,
    pub serial_number: String,
    pub expiration_date: Option<String>,
    #[serde(skip)]
    pub cert_der: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AscBundleId {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub platform: String,
    pub seed_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AscDevice {
    pub id: String,
    pub name: String,
    pub udid: String,
    pub platform: String,
    pub device_class: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AscProfile {
    pub id: String,
    pub name: String,
    pub uuid: String,
    pub profile_type: String,
    pub profile_state: String,
    pub expiration_date: Option<String>,
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct ProvisionRequest {
    pub bundle_ids: Vec<String>,
    pub profile_type: AscProfileType,
    pub certificate_type: Option<AscCertificateType>,
    /// Optional Apple Developer Team ID (`OU`) to scope multi-team provisioning & cache lookup.
    pub team_id: Option<String>,
    /// Optional `(udid, friendly_name)` device pairs to register before creating AdHoc/Development profiles.
    pub register_devices: Vec<(String, String)>,
    pub cache_dir: Option<PathBuf>,
    /// Password for `.p12` files written to the cache. Empty means "generate a random password per
    /// file and store it next to the `.p12` in a `0600` `<name>.p12.password` file".
    pub p12_password: String,
    pub force_refresh: bool,
}

impl std::fmt::Debug for ProvisionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionRequest")
            .field("bundle_ids", &self.bundle_ids)
            .field("profile_type", &self.profile_type)
            .field("certificate_type", &self.certificate_type)
            .field("team_id", &self.team_id)
            .field("register_devices", &self.register_devices)
            .field("cache_dir", &self.cache_dir)
            .field("p12_password", &redacted_marker(&self.p12_password))
            .field("force_refresh", &self.force_refresh)
            .finish()
    }
}

pub(crate) fn redacted_marker(secret: &str) -> &'static str {
    if secret.is_empty() {
        "<empty>"
    } else {
        "<redacted>"
    }
}

impl Default for ProvisionRequest {
    fn default() -> Self {
        Self {
            bundle_ids: Vec::new(),
            profile_type: AscProfileType::IosAppStore,
            certificate_type: None,
            team_id: None,
            register_devices: Vec::new(),
            cache_dir: None,
            p12_password: String::new(),
            force_refresh: false,
        }
    }
}

/// Legacy fixed `.p12` password used by caches written before per-file random passwords.
/// Only ever tried when reading old cache files; never used to write.
pub(crate) const LEGACY_CACHE_P12_PASSWORD: &str = "xcloom";

/// Auto-provisioning options: cross-machine SPKI public-key reuse, certificate quota handling,
/// and `.entitlements` -> App Store Connect `bundleIdCapabilities` synchronization.
#[derive(Clone, Default)]
pub struct ProvisionOptions {
    pub request: ProvisionRequest,
    /// When `POST /v1/certificates` is refused because the certificate quota is full, revoke the
    /// certificates of a compatible type that are already expired (`DELETE /v1/certificates/{id}`)
    /// and retry. Never revokes a certificate that has not expired.
    pub revoke_expired: bool,
    /// Certificates (ASC ids) the user explicitly allows to be revoked when the certificate quota is
    /// full. Each must be of a compatible type. Revoking a valid certificate breaks every profile and
    /// machine that uses it, so this is only ever taken from explicit user input.
    pub revoke_certificate_ids: Vec<String>,
    /// Optional local private key files (`.key.pem` / `.der`) whose SPKI SHA-256 will be matched
    /// against active certificates in `GET /v1/certificates` before minting a new CSR.
    pub candidate_key_paths: Vec<PathBuf>,
    /// Optional local `.p12` keystores `(path, password)` whose SPKI SHA-256 will be matched
    /// against active certificates in `GET /v1/certificates` before minting a new CSR.
    pub candidate_p12_paths: Vec<(PathBuf, String)>,
    /// Parsed `.entitlements` dictionaries keyed by bundle ID (or `"*"` fallback) for automatic
    /// `GET /v1/bundleIds/{id}/bundleIdCapabilities` + `POST /v1/bundleIdCapabilities` sync.
    pub entitlements_by_bundle_id: BTreeMap<String, Dictionary>,
    /// Optional `.entitlements` plist file paths keyed by bundle ID (or `"*"` fallback).
    pub entitlements_paths: BTreeMap<String, PathBuf>,
}

impl std::fmt::Debug for ProvisionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionOptions")
            .field("request", &self.request)
            .field("revoke_expired", &self.revoke_expired)
            .field("revoke_certificate_ids", &self.revoke_certificate_ids)
            .field("candidate_key_paths", &self.candidate_key_paths)
            .field(
                "candidate_p12_paths",
                &self
                    .candidate_p12_paths
                    .iter()
                    .map(|(p, pw)| (p, redacted_marker(pw)))
                    .collect::<Vec<_>>(),
            )
            .field(
                "entitlements_by_bundle_id",
                &self.entitlements_by_bundle_id.keys().collect::<Vec<_>>(),
            )
            .field("entitlements_paths", &self.entitlements_paths)
            .finish()
    }
}

impl ProvisionOptions {
    pub fn from_request(request: ProvisionRequest) -> Self {
        Self {
            request,
            ..Default::default()
        }
    }
}

#[derive(Clone, Serialize)]
pub struct ProvisionedAssets {
    pub certificate_id: String,
    pub team_id: String,
    #[serde(skip)]
    pub cert_der: Vec<u8>,
    #[serde(skip)]
    pub key_pem: Zeroizing<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub p12_path: PathBuf,
    /// `0600` file holding the randomly generated `.p12` password (when no password was supplied).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p12_password_path: Option<PathBuf>,
    pub profiles_by_bundle_id: BTreeMap<String, PathBuf>,
    pub primary_profile_path: PathBuf,
    pub cache_hit: bool,
    pub reused_existing_cert: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub revoked_certificate_ids: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub synced_capabilities_by_bundle_id: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manual_checklist: Vec<ManualChecklistItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_discovery: Option<DevProvisionDiscoverySummary>,
}

impl ProvisionedAssets {
    /// Load pure-Rust [`xcloom_sign::SigningMaterial`], supporting both legacy `.key.pem`
    /// entries and `.p12` + `.p12.password`-only entries (zero plaintext key file on disk).
    pub fn load_signing_material(
        &self,
        extra_chain: Option<&Path>,
    ) -> Result<xcloom_sign::SigningMaterial> {
        store::load_signing_material_from_store_paths(
            &self.cert_path,
            &self.key_path,
            &self.p12_path,
            self.p12_password_path.as_deref(),
            extra_chain,
        )
    }
}

/// Never prints the private key.
impl std::fmt::Debug for ProvisionedAssets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionedAssets")
            .field("certificate_id", &self.certificate_id)
            .field("team_id", &self.team_id)
            .field("cert_der_len", &self.cert_der.len())
            .field("key_pem", &redacted_marker(&self.key_pem))
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("p12_path", &self.p12_path)
            .field("p12_password_path", &self.p12_password_path)
            .field("profiles_by_bundle_id", &self.profiles_by_bundle_id)
            .field("primary_profile_path", &self.primary_profile_path)
            .field("cache_hit", &self.cache_hit)
            .field("reused_existing_cert", &self.reused_existing_cert)
            .field("revoked_certificate_ids", &self.revoked_certificate_ids)
            .field(
                "synced_capabilities_by_bundle_id",
                &self.synced_capabilities_by_bundle_id,
            )
            .field("warnings", &self.warnings)
            .field("manual_checklist", &self.manual_checklist)
            .field("dev_discovery", &self.dev_discovery)
            .finish()
    }
}

/// One App Store Connect change that `provision` would make (`--dry-run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedChange {
    /// `create_certificate`, `revoke_certificate`, `register_device`, `create_bundle_id`,
    /// `enable_capability`, `delete_profile`, or `create_profile`.
    pub action: String,
    pub target: String,
    pub detail: String,
    /// Only happens if `POST /v1/certificates` reports that the certificate quota is full.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub only_if_quota_full: bool,
}

/// Result of a read-only provisioning dry run: what would change on App Store Connect.
#[derive(Debug, Clone, Serialize)]
pub struct ProvisionPlan {
    pub cache_hit: bool,
    /// Which certificate would be used (`cached:<id>`, `reuse:<id>`, or `new:<type>`).
    pub certificate: String,
    pub changes: Vec<PlannedChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manual_checklist: Vec<ManualChecklistItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_discovery: Option<DevProvisionDiscoverySummary>,
}

fn non_empty_plist_value(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Boolean(b)) => *b,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::Dictionary(d)) => !d.is_empty(),
        _ => false,
    }
}

/// Inspect a parsed `.entitlements` plist dictionary and map entitlement keys to the exact
/// App Store Connect `CapabilityType` identifiers required on the `BundleId`.
pub fn infer_asc_capabilities_from_entitlements(ent: &Dictionary) -> Vec<String> {
    let mut caps = BTreeSet::new();

    if non_empty_plist_value(
        ent.get("aps-environment")
            .or_else(|| ent.get("com.apple.developer.aps-environment")),
    ) {
        caps.insert("PUSH_NOTIFICATIONS".to_string());
    }
    if non_empty_plist_value(ent.get("com.apple.security.application-groups")) {
        caps.insert("APP_GROUPS".to_string());
    }
    if non_empty_plist_value(ent.get("com.apple.developer.associated-domains")) {
        caps.insert("ASSOCIATED_DOMAINS".to_string());
    }
    if non_empty_plist_value(ent.get("com.apple.developer.applesignin")) {
        caps.insert("APPLE_ID_AUTH".to_string());
    }
    if non_empty_plist_value(ent.get("com.apple.developer.icloud-services"))
        || non_empty_plist_value(ent.get("com.apple.developer.icloud-container-identifiers"))
        || non_empty_plist_value(ent.get("icloud-container-identifiers"))
        || non_empty_plist_value(ent.get("com.apple.developer.ubiquity-kvstore-identifier"))
    {
        caps.insert("ICLOUD".to_string());
    }
    if non_empty_plist_value(ent.get("com.apple.developer.in-app-payments")) {
        caps.insert("APPLE_PAY".to_string());
    }
    if ent
        .get("com.apple.developer.healthkit")
        .and_then(|v| v.as_boolean())
        == Some(true)
    {
        caps.insert("HEALTHKIT".to_string());
    }
    if ent
        .get("com.apple.developer.siri")
        .or_else(|| ent.get("com.apple.developer.SIRI"))
        .and_then(|v| v.as_boolean())
        == Some(true)
    {
        caps.insert("SIRIKIT".to_string());
    }
    if ent
        .get("com.apple.developer.networking.wifi-info")
        .and_then(|v| v.as_boolean())
        == Some(true)
    {
        caps.insert("ACCESS_WIFI_INFORMATION".to_string());
    }
    if ent
        .get("com.apple.developer.autofill-credential-provider")
        .and_then(|v| v.as_boolean())
        == Some(true)
    {
        caps.insert("AUTOFILL_CREDENTIAL_PROVIDER".to_string());
    }
    if non_empty_plist_value(
        ent.get("com.apple.developer.pass-type-identifiers")
            .or_else(|| ent.get("com.apple.developer.PassKit.pass-type-identifiers")),
    ) {
        caps.insert("WALLET".to_string());
    }

    caps.into_iter().collect()
}

pub(crate) fn profile_satisfies_requested_capabilities(
    profile_bytes: &[u8],
    requested_entitlements: &Dictionary,
) -> bool {
    let needed = infer_asc_capabilities_from_entitlements(requested_entitlements);
    if needed.is_empty() {
        return true;
    }
    let Ok(pl) = extract_cms_plist(profile_bytes) else {
        return false;
    };
    let Some(prof_ent) = pl.get("Entitlements").and_then(|v| v.as_dictionary()) else {
        return false;
    };
    let present = infer_asc_capabilities_from_entitlements(prof_ent);
    needed.iter().all(|c| {
        if present.contains(c) {
            return true;
        }
        match c.as_str() {
            "APP_GROUPS" => prof_ent.contains_key("com.apple.security.application-groups"),
            "APPLE_PAY" => prof_ent.contains_key("com.apple.developer.in-app-payments"),
            "ASSOCIATED_DOMAINS" => prof_ent.contains_key("com.apple.developer.associated-domains"),
            "APPLE_ID_AUTH" => prof_ent.contains_key("com.apple.developer.applesignin"),
            "ICLOUD" => {
                prof_ent.contains_key("com.apple.developer.icloud-services")
                    || prof_ent.contains_key("com.apple.developer.icloud-container-identifiers")
                    || prof_ent.contains_key("com.apple.developer.ubiquity-kvstore-identifier")
            }
            _ => false,
        }
    })
}

pub(crate) fn resolve_bundle_entitlements(
    opts: &ProvisionOptions,
    bundle_id: &str,
) -> Result<Option<Dictionary>> {
    if let Some(d) = opts
        .entitlements_by_bundle_id
        .get(bundle_id)
        .or_else(|| opts.entitlements_by_bundle_id.get("*"))
    {
        return Ok(Some(d.clone()));
    }
    if let Some(p) = opts
        .entitlements_paths
        .get(bundle_id)
        .or_else(|| opts.entitlements_paths.get("*"))
        && p.is_file()
    {
        let (d, _) = read_plist_preserving_format(p)
            .with_context(|| format!("reading entitlements plist {}", p.display()))?;
        return Ok(Some(d));
    }
    Ok(None)
}

/// Inspect a raw `.mobileprovision` / `.provisionprofile` CMS buffer in pure Rust using
/// `xcloom_sign::profile`:
/// 1) Not expired (`ExpirationDate > now`)
/// 2) Matches `bundle_id` (`Entitlements.application-identifier` or `com.apple.application-identifier`,
///    honoring `ApplicationIdentifierPrefix`)
/// 3) Embeds `cert_der` inside `DeveloperCertificates`
/// 4) Includes every UDID in `required_udids` inside `ProvisionedDevices` (when non-empty)
///
/// Returns `Some(team_id)` when all checks pass.
pub fn profile_matches_cert_and_bundle(
    profile_bytes: &[u8],
    cert_der: &[u8],
    bundle_id: &str,
    required_udids: &[&str],
) -> Option<String> {
    profile_matches_cert_and_bundle_checked(
        profile_bytes,
        cert_der,
        bundle_id,
        required_udids,
        None,
        None,
        0,
    )
}

/// Generate a fresh RSA-2048 private key + RFC 2986 PKCS#10 DER & Base64 CSR in pure Rust.
pub fn generate_rsa2048_csr(common_name: &str) -> Result<(CodeSignPrivateKey, Vec<u8>, String)> {
    let key = CodeSignPrivateKey::generate_rsa_2048()?;
    let cn = if common_name.trim().is_empty() {
        "XCLoom Code Signing"
    } else {
        common_name.trim()
    };
    let csr_der = build_pkcs10_csr_der(&key, cn, "US")?;
    let csr_b64 = B64_STD.encode(&csr_der);
    Ok((key, csr_der, csr_b64))
}

/// Generate a fresh ECDSA P-256 private key + RFC 2986 PKCS#10 DER & Base64 CSR in pure Rust.
pub fn generate_p256_csr(common_name: &str) -> Result<(CodeSignPrivateKey, Vec<u8>, String)> {
    let key = CodeSignPrivateKey::generate_p256();
    let cn = if common_name.trim().is_empty() {
        "XCLoom Code Signing"
    } else {
        common_name.trim()
    };
    let csr_der = build_pkcs10_csr_der(&key, cn, "US")?;
    let csr_b64 = B64_STD.encode(&csr_der);
    Ok((key, csr_der, csr_b64))
}

/// Random `.p12` password: 32 bytes from the OS CSPRNG, lowercase hex (64 chars).
pub(crate) fn generate_p12_password_hex() -> String {
    use rand::TryRng;
    let mut b = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut b)
        .expect("OS CSPRNG failed");
    hex::encode(b)
}

/// Generate the password for a cache `.p12` named `p12_file`: 32 random CSPRNG bytes as hex,
/// saved `0600` as `<p12_file>.password`. The cache keeps the private key only inside this
/// `.p12`, so every cache entry must be loadable without asking the user for a password.
pub(crate) fn p12_password_for_cache(
    dir: &Path,
    p12_file: &str,
) -> Result<(Zeroizing<String>, String)> {
    let pw = Zeroizing::new(generate_p12_password_hex());
    let pw_file = format!("{p12_file}.password");
    write_secret_file_0600(&dir.join(&pw_file), pw.as_bytes())?;
    let _ = set_macos_backup_exclude_xattr(&dir.join(&pw_file));
    Ok((pw, pw_file))
}

pub(crate) fn sanitize_asc_bundle_name(identifier: &str) -> String {
    let mut out = String::with_capacity(identifier.len());
    for ch in identifier.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push(' ');
        }
    }
    let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "XCLoom App".to_string()
    } else {
        collapsed
    }
}
