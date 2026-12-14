#[cfg(target_os = "macos")]
use crate::provision::store::{
    build_cached_cert_entry, build_cached_profile_entry, check_volume_ownership_enforced,
    load_team_manifest, migrate_legacy_flat_store, sanitize_team_dir_name,
    save_team_manifest_locked, set_macos_backup_exclude_xattr, team_dir_path, CertSource,
    ProvisionLock, TeamProvisionManifest, PROVISION_MANIFEST_SCHEMA_VERSION,
};
use crate::provision::AscCertificateType;
#[cfg(target_os = "macos")]
use crate::provision::{
    default_provisioning_cache_dir, generate_p12_password_hex, write_secret_file_0600,
};
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::Result;
#[cfg(target_os = "macos")]
use p256::elliptic_curve::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(any(target_os = "macos", test))]
use std::collections::BTreeSet;
#[cfg(target_os = "macos")]
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(target_os = "macos")]
use xcloom_core::config::home_dir;
use xcloom_core::config::ApplePlatform;
#[cfg(target_os = "macos")]
use xcloom_sign::der_cms::{
    complete_and_check_wwdr_chain, export_pkcs12_bundle, extract_x509_cert_details,
    is_apple_wwdr_issued, parse_certificates_pem_or_der, parse_pkcs12_bundle,
};
#[cfg(target_os = "macos")]
use xcloom_sign::profile::ProvisioningProfileMeta;

pub const ERR_CODE_TTY_REQUIRED: &str = "XCLOOM-SIGN-TTY-REQUIRED";
pub const ERR_CODE_IGNORE_OWNERSHIP_VOLUME: &str = "XCLOOM-SIGN-IGNORE-OWNERSHIP-VOLUME";
pub const ERR_CODE_DISTRIBUTION_OPT_IN: &str = "XCLOOM-SIGN-DISTRIBUTION-OPT-IN-REQUIRED";
pub const ERR_CODE_KEY_NON_EXTRACTABLE: &str = "XCLOOM-SIGN-KEY-NON-EXTRACTABLE";
pub const ERR_CODE_AUTH_FAILED: &str = "XCLOOM-SIGN-AUTH-FAILED";
pub const ERR_CODE_INTERACTION_NOT_ALLOWED: &str = "XCLOOM-SIGN-INTERACTION-NOT-ALLOWED";
pub const ERR_CODE_WWDR_CHAIN_MISSING: &str = "XCLOOM-SIGN-WWDR-CHAIN-MISSING";
pub const ERR_CODE_IDENTITY_NOT_FOUND: &str = "XCLOOM-SIGN-IDENTITY-NOT-FOUND";
pub const ERR_CODE_AMBIGUOUS_IDENTITY: &str = "XCLOOM-SIGN-AMBIGUOUS-IDENTITY";
pub const ERR_CODE_UNSUPPORTED_PLATFORM: &str = "XCLOOM-SIGN-UNSUPPORTED-PLATFORM";
pub const ERR_CODE_KEYCHAIN_UNIMPORTED: &str = "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED";

/// Structured error returned by Keychain discovery/export with stable machine-readable error codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainExportError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_command: Option<String>,
}

impl KeychainExportError {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        suggested_command: Option<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            suggested_command,
        }
    }

    pub fn tty_required(team_id: Option<&str>) -> Self {
        let tid = team_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("<TEAM_ID>");
        let cmd = format!("xcloom sign import-keychain --team-id {tid}");
        Self::new(
            ERR_CODE_TTY_REQUIRED,
            format!(
                "interactive TTY required to export a private key from macOS Keychain (refusing to trigger a Keychain dialog from a headless/agent session). Run `{cmd}` in an interactive terminal, or provision via App Store Connect API (`xcloom provision`)."
            ),
            Some(cmd),
        )
    }

    pub fn keychain_unimported(
        team_id: &str,
        common_name: &str,
        channel: IdentityChannel,
        target: &KeychainHintTarget,
    ) -> Self {
        let extra_flag = if channel == IdentityChannel::Distribution {
            " --include-distribution"
        } else {
            ""
        };
        let cmd = format!("xcloom sign import-keychain --team-id {team_id}{extra_flag}");
        let simulator = if target.simulator_alternative {
            " A simulator build needs no signing: pass `--platform ios-simulator`."
        } else {
            ""
        };
        Self::new(
            ERR_CODE_KEYCHAIN_UNIMPORTED,
            format!(
                "no signing credentials for team '{team_id}' are in XCLoom's store; the macOS Keychain holds '{common_name}', which XCLoom has not imported. Run `{cmd}` once in an interactive terminal (XCLoom never reads Keychain private keys in a non-interactive run).{simulator}"
            ),
            Some(cmd),
        )
    }

    /// A distribution build found only a development identity for the team in the Keychain.
    fn keychain_lacks_distribution(
        team_id: &str,
        development_name: &str,
        target: &KeychainHintTarget,
    ) -> Self {
        let needed = target.distribution_identity();
        let cmd = format!("xcloom sign import-keychain --team-id {team_id} --include-distribution");
        Self::new(
            ERR_CODE_KEYCHAIN_UNIMPORTED,
            format!(
                "no signing credentials for team '{team_id}' are in XCLoom's store, and the macOS Keychain has no {needed} identity for it ('{development_name}' is a development identity and cannot sign this build). Create the {needed} certificate for the team in Xcode (Settings > Accounts > Manage Certificates), then run `{cmd}` in an interactive terminal."
            ),
            Some(cmd),
        )
    }

    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for KeychainExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for KeychainExportError {}

/// Signing channel of a Keychain identity inferred from its X.509 Common Name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityChannel {
    Development,
    Distribution,
    Unknown,
}

/// Apple custom X.509 certificate-extension OID prefix `1.2.840.113635.100.6.1`.
const APPLE_CERT_EXT_OID_PREFIX: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x01];

/// Inspect X.509 v3 TBSCertificate `[3]` Extensions for Apple's code-signing marker OIDs
/// (`1.2.840.113635.100.6.1.*`). Checks Distribution markers before Development so any
/// distribution-capable certificate never silently slips through as Development.
pub(crate) fn classify_apple_cert_policy_oid(cert_der: &[u8]) -> Option<IdentityChannel> {
    use x509_parser::prelude::{FromDer, X509Certificate};

    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let mut saw_dev = false;
    for ext in cert.extensions() {
        let oid_bytes = ext.oid.as_bytes();
        if oid_bytes.len() == APPLE_CERT_EXT_OID_PREFIX.len() + 1
            && oid_bytes[..APPLE_CERT_EXT_OID_PREFIX.len()] == APPLE_CERT_EXT_OID_PREFIX
        {
            match oid_bytes[APPLE_CERT_EXT_OID_PREFIX.len()] {
                // .1.4 iPhone/Apple Distribution, .1.7 Mac App Store App,
                // .1.8 Mac App Store Installer, .1.13 Developer ID App,
                // .1.14 Developer ID Installer
                4 | 7 | 8 | 13 | 14 => return Some(IdentityChannel::Distribution),
                // .1.2 iPhone/Apple Development, .1.12 Mac Development
                2 | 12 => saw_dev = true,
                _ => {}
            }
        }
    }
    saw_dev.then_some(IdentityChannel::Development)
}

impl IdentityChannel {
    /// Classify on the Apple certificate role prefix before `:` (never matching arbitrary
    /// substrings inside organization names such as `"Acme Development LLC"` or confusing
    /// `"3rd Party Mac Developer Application"` with `"Mac Developer"`).
    pub fn classify_common_name(cn: &str) -> Self {
        let prefix = cn
            .split_once(':')
            .map(|(role, _)| role)
            .unwrap_or(cn)
            .trim()
            .to_ascii_lowercase();
        match prefix.as_str() {
            "apple distribution"
            | "iphone distribution"
            | "ios distribution"
            | "mac distribution"
            | "developer id application"
            | "developer id installer"
            | "3rd party mac developer application"
            | "3rd party mac developer installer" => Self::Distribution,
            _ if prefix.starts_with("developer id ")
                || prefix.starts_with("3rd party mac developer") =>
            {
                Self::Distribution
            }
            "apple development" | "iphone developer" | "mac developer" | "ios development"
            | "mac development" => Self::Development,
            _ => Self::Unknown,
        }
    }

    /// Classify a certificate using Apple's X.509 certificate extension OIDs first, falling back
    /// to strict Common Name role-prefix matching for certificates without Apple marker OIDs.
    pub fn classify_certificate(cert_der: &[u8], cn: &str) -> Self {
        classify_apple_cert_policy_oid(cert_der).unwrap_or_else(|| Self::classify_common_name(cn))
    }

    pub fn to_asc_cert_type(self) -> AscCertificateType {
        match self {
            Self::Development => AscCertificateType::Development,
            Self::Distribution => AscCertificateType::Distribution,
            Self::Unknown => AscCertificateType::Development,
        }
    }
}

/// Platforms a signing certificate can sign for, from the role prefix of its Common Name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityScope {
    /// `Apple Development`, `Apple Distribution`, and the older `iPhone` / `iOS` roles.
    AnyPlatform,
    /// `Mac Development` and the Mac App Store roles (`3rd Party Mac Developer`, `Mac Distribution`).
    #[serde(rename = "macos")]
    MacOs,
    /// `Developer ID Application` / `Installer`: macOS software distributed outside the App Store.
    #[serde(rename = "macos_outside_app_store")]
    MacOsDeveloperId,
    Unknown,
}

impl IdentityScope {
    pub fn of_common_name(cn: &str) -> Self {
        let role = cn
            .split_once(':')
            .map(|(role, _)| role)
            .unwrap_or(cn)
            .trim()
            .to_ascii_lowercase();
        if role.starts_with("developer id ") {
            Self::MacOsDeveloperId
        } else if role.starts_with("3rd party mac developer")
            || matches!(
                role.as_str(),
                "mac distribution" | "mac developer" | "mac development"
            )
        {
            Self::MacOs
        } else if matches!(
            role.as_str(),
            "apple distribution"
                | "apple development"
                | "iphone distribution"
                | "iphone developer"
                | "ios distribution"
                | "ios development"
        ) {
            Self::AnyPlatform
        } else {
            Self::Unknown
        }
    }

    /// Whether the certificate can sign a build for `platform` (`None`: not known, so any can).
    pub fn fits(self, platform: Option<ApplePlatform>) -> bool {
        match platform {
            None | Some(ApplePlatform::MacOs) | Some(ApplePlatform::IosSimulator) => true,
            Some(_) => !matches!(self, Self::MacOs | Self::MacOsDeveloperId),
        }
    }
}

/// The build an `XCLOOM-SIGN-KEYCHAIN-UNIMPORTED` hint is for: it decides which Keychain
/// identities fit and which advice the hint may give.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeychainHintTarget {
    /// Platform the build signs for; `None` when the caller does not know it.
    pub platform: Option<ApplePlatform>,
    /// The command also accepts `--platform ios-simulator`, which needs no signing (a device
    /// `build`; never `archive`).
    pub simulator_alternative: bool,
}

impl KeychainHintTarget {
    /// Name of the identity a distribution build for this platform needs.
    fn distribution_identity(&self) -> &'static str {
        match self.platform {
            Some(ApplePlatform::MacOs) => {
                "Apple Distribution (Mac App Store) or Developer ID Application (outside the App Store)"
            }
            Some(_) => "Apple Distribution",
            None => "distribution",
        }
    }
}

/// Validate a provisioning profile UUID before constructing a destination filename (`^[0-9A-Fa-f-]{36}$`).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn is_valid_profile_uuid(uuid: &str) -> bool {
    uuid.len() == 36
        && !uuid.starts_with('-')
        && !uuid.ends_with('-')
        && uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Construct a safe `<uuid>.<ext>` filename inside a team directory, rejecting path traversal
/// (e.g. `../../../x`) and unexpected extensions.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn validated_profile_dest_filename(uuid: &str, ext: &str) -> Result<String> {
    let trimmed = uuid.trim();
    if !is_valid_profile_uuid(trimmed) {
        anyhow::bail!(
            "invalid provisioning profile UUID '{trimmed}': refusing to use non-UUID filename (expected ^[0-9A-Fa-f-]{{36}}$)"
        );
    }
    let clean_ext = match ext {
        "mobileprovision" | "provisionprofile" => ext,
        other => anyhow::bail!("unsupported provisioning profile extension '{other}'"),
    };
    Ok(format!("{trimmed}.{clean_ext}"))
}

/// Pure selection logic for [`import_keychain_identity`]: enforces private-key presence BEFORE
/// computing `had_distribution_only` and applying the Distribution opt-in guard.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn select_importable_identity<'a>(
    report: &'a KeychainDiscoveryReport,
    requested_team: Option<&str>,
    requested_sha256: Option<&str>,
    requested_sha1: Option<&str>,
    include_distribution: bool,
) -> Result<&'a KeychainIdentitySummary> {
    let matching: Vec<&KeychainIdentitySummary> = report
        .identities_by_team
        .values()
        .flat_map(|v| v.iter())
        .filter(|id| !id.expired)
        .filter(|id| requested_team.is_none_or(|t| id.team_id == t))
        .filter(|id| {
            requested_sha256.is_none_or(|fp| id.sha256_fingerprint.eq_ignore_ascii_case(fp))
        })
        .filter(|id| requested_sha1.is_none_or(|fp| id.sha1_fingerprint.eq_ignore_ascii_case(fp)))
        .collect();

    if matching.is_empty() {
        return Err(KeychainExportError::new(
            ERR_CODE_IDENTITY_NOT_FOUND,
            format!(
                "no unexpired code-signing identity matched in Keychain{}",
                requested_team
                    .map(|t| format!(" for team '{t}'"))
                    .unwrap_or_default()
            ),
            None,
        )
        .into());
    }

    // Require private key presence BEFORE checking Distribution-only status so a keyless
    // Development cert does not mask a Distribution-only identity that has a private key.
    let mut with_key: Vec<&KeychainIdentitySummary> = matching
        .into_iter()
        .filter(|id| id.has_private_key)
        .collect();
    if with_key.is_empty() {
        return Err(KeychainExportError::new(
            ERR_CODE_KEY_NON_EXTRACTABLE,
            "matching certificate(s) found in Keychain have no paired private key on this Mac. Issue a fresh signing certificate via App Store Connect API (`xcloom provision`).",
            Some("xcloom provision".to_string()),
        )
        .into());
    }

    // Distribution Guard: skip Distribution certs unless explicitly opted in.
    let had_distribution_only = with_key
        .iter()
        .all(|id| id.channel == IdentityChannel::Distribution);
    if !include_distribution {
        with_key.retain(|id| id.channel != IdentityChannel::Distribution);
        if with_key.is_empty() && had_distribution_only {
            let team_hint = requested_team.unwrap_or("<TEAM_ID>");
            return Err(KeychainExportError::new(
                ERR_CODE_DISTRIBUTION_OPT_IN,
                "only Distribution signing identities matched; exporting Distribution private keys requires explicit opt-in (`--include-distribution` / `include_distribution: true`) because Distribution keys govern releases for the entire Apple Team",
                Some(format!(
                    "xcloom sign import-keychain --team-id {team_hint} --include-distribution"
                )),
            )
            .into());
        }
    }

    // If no team/fingerprint was narrowed and multiple distinct teams exist, fail closed!
    let distinct_teams: BTreeSet<&str> = with_key.iter().map(|i| i.team_id.as_str()).collect();
    if distinct_teams.len() > 1 {
        let teams_list: Vec<&str> = distinct_teams.into_iter().collect();
        return Err(KeychainExportError::new(
            ERR_CODE_AMBIGUOUS_IDENTITY,
            format!(
                "multiple Apple Teams found in Keychain ({}); specify --team-id <TEAM_ID>",
                teams_list.join(", ")
            ),
            Some(format!(
                "xcloom sign import-keychain --team-id {}",
                teams_list[0]
            )),
        )
        .into());
    }

    // Select the freshest matching identity (prefer Development over Distribution when both
    // are allowed, then latest not_after_unix).
    with_key.sort_by(|a, b| {
        let a_dev = a.channel == IdentityChannel::Development;
        let b_dev = b.channel == IdentityChannel::Development;
        b_dev
            .cmp(&a_dev)
            .then_with(|| b.not_after_unix.cmp(&a.not_after_unix))
            .then_with(|| a.sha256_fingerprint.cmp(&b.sha256_fingerprint))
    });
    Ok(with_key[0])
}

/// Options for read-only Keychain signing identity discovery (ZERO private key access, ZERO popups).
#[derive(Debug, Clone, Default)]
pub struct KeychainDiscoveryOptions {
    /// Optional explicit keychain file path (REQUIRED under `#[cfg(test)]` to prevent touching
    /// the host user's login/System Keychain!).
    pub custom_keychain_path: Option<PathBuf>,
    /// Optional provisioning profile folders to cross-reference (defaults outside tests to
    /// Xcode's UserData & MobileDevice Provisioning Profiles folders).
    pub profile_dirs: Option<Vec<PathBuf>>,
    /// Provisioning cache root to check whether each identity is already imported into XCLoom.
    pub cache_root: Option<PathBuf>,
    /// Include expired certificates in the report (always tagged with `expired: true`).
    pub include_expired: bool,
    /// Optional reference Unix timestamp for deterministic testing.
    pub now_unix: Option<i64>,
}

/// Summary of one code-signing identity discovered read-only from Keychain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeychainIdentitySummary {
    pub team_id: String,
    pub common_name: String,
    pub sha1_fingerprint: String,
    pub sha256_fingerprint: String,
    pub serial_hex: String,
    pub not_after_unix: i64,
    pub expired: bool,
    pub channel: IdentityChannel,
    pub has_private_key: bool,
    pub trusted_by_macos: bool,
    pub matching_local_profile_count: usize,
    pub imported_in_xcloom: bool,
}

/// Grouped read-only Keychain discovery report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeychainDiscoveryReport {
    /// Discovered signing identities grouped by Apple Team ID (`OU`).
    pub identities_by_team: BTreeMap<String, Vec<KeychainIdentitySummary>>,
    pub total_identities: usize,
    pub expired_filtered_count: usize,
}

/// Options for TTY-guarded single-identity Keychain export (`import_keychain_identity`).
#[derive(Clone, Default)]
pub struct KeychainImportOptions {
    /// Target Apple Team ID (`OU`).
    pub team_id: Option<String>,
    /// Optional explicit certificate SHA-256 (or SHA-1) fingerprint to select a specific identity.
    pub cert_sha256: Option<String>,
    /// Optional explicit certificate SHA-1 fingerprint.
    pub cert_sha1: Option<String>,
    /// Destination XCLoom provisioning cache root (`<cache_root>/<team_id>/manifest.json`).
    pub cache_root: Option<PathBuf>,
    /// Must be `true` for interactive runs against the user's login keychain. Headless agent runs
    /// MUST pass `false`, which returns `XCLOOM-SIGN-TTY-REQUIRED` without prompting.
    pub is_interactive_tty: bool,
    /// Default `false`: only `Development` identities are eligible. Exporting `Distribution`
    /// identities requires explicit opt-in (`include_distribution: true`).
    pub include_distribution: bool,
    /// Optional explicit isolated keychain file path (REQUIRED under `#[cfg(test)]`!).
    pub custom_keychain_path: Option<PathBuf>,
    /// Optional password to unlock `custom_keychain_path` (for isolated temporary keychains).
    pub custom_keychain_password: Option<String>,
    /// Optional local provisioning profile directories to import matching profiles from.
    pub profile_dirs: Option<Vec<PathBuf>>,
    /// Optional extra WWDR / intermediate DER certificates (used for chain completion).
    pub extra_wwdr_certs_der: Vec<Vec<u8>>,
    /// When `false` (default in tests when using isolated keychains), skip scanning host
    /// `/Library/Keychains/System.keychain` for public WWDR intermediates unless needed.
    pub scan_system_wwdr: bool,
}

impl std::fmt::Debug for KeychainImportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeychainImportOptions")
            .field("team_id", &self.team_id)
            .field("cert_sha256", &self.cert_sha256)
            .field("cert_sha1", &self.cert_sha1)
            .field("cache_root", &self.cache_root)
            .field("is_interactive_tty", &self.is_interactive_tty)
            .field("include_distribution", &self.include_distribution)
            .field("custom_keychain_path", &self.custom_keychain_path)
            .field(
                "custom_keychain_password",
                &self.custom_keychain_password.as_ref().map(|_| "<redacted>"),
            )
            .field("profile_dirs", &self.profile_dirs)
            .finish()
    }
}

/// Output of [`import_keychain_identity`].
#[derive(Debug, Clone, Serialize)]
pub struct KeychainImportResult {
    pub team_id: String,
    pub common_name: String,
    pub sha256_fingerprint: String,
    pub sha1_fingerprint: String,
    pub channel: IdentityChannel,
    pub has_wwdr_chain: bool,
    pub team_dir: PathBuf,
    pub cert_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_path: Option<PathBuf>,
    pub p12_path: PathBuf,
    pub p12_password_path: PathBuf,
    pub manifest_path: PathBuf,
    pub imported_profiles_count: usize,
    pub imported_profile_paths: Vec<PathBuf>,
}

#[cfg(target_os = "macos")]
fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// NCR005 hard safety guard: under `#[cfg(test)]` (or cargo test processes), strictly refuse ANY
/// Keychain operation targeting the default user Keychain (`None`) or any path inside the real
/// user's `~/Library/Keychains` or `/Library/Keychains`!
fn guard_keychain_path_in_tests(custom_keychain_path: Option<&Path>, context: &str) -> Result<()> {
    let in_test = cfg!(test) || xcloom_core::config::is_cargo_test_process();
    if !in_test {
        return Ok(());
    }
    let Some(kc) = custom_keychain_path else {
        anyhow::bail!(
            "NCR005 TEST ISOLATION VIOLATION ({context}): tests MUST pass an explicit isolated temporary keychain path (`TempDir` + `security create-keychain`), never the default user Keychain!"
        );
    };
    xcloom_core::config::guard_no_real_host_user_path_in_tests(kc, context);
    if kc.starts_with("/Library/Keychains") || kc.starts_with("/System/Library/Keychains") {
        anyhow::bail!(
            "NCR005 TEST ISOLATION VIOLATION ({context}): tests MUST NOT access system keychain '{}'",
            kc.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn default_local_profile_dirs() -> Vec<PathBuf> {
    if cfg!(test) || xcloom_core::config::is_cargo_test_process() {
        return Vec::new();
    }
    let h = home_dir();
    vec![
        h.join("Library")
            .join("Developer")
            .join("Xcode")
            .join("UserData")
            .join("Provisioning Profiles"),
        h.join("Library")
            .join("MobileDevice")
            .join("Provisioning Profiles"),
    ]
}

#[cfg(target_os = "macos")]
fn load_profiles_from_dirs(dirs: &[PathBuf]) -> Vec<(PathBuf, ProvisioningProfileMeta)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if (ext == "mobileprovision" || ext == "provisionprofile")
                && seen.insert(p.clone())
                && let Ok(pm) = ProvisioningProfileMeta::from_file(&p)
            {
                out.push((p, pm));
            }
        }
    }
    out
}

/// Parse SHA-1 hex fingerprints from `/usr/bin/security find-identity [-v] -p codesigning` stdout.
/// Lines look like: `  1) AABBCCDD...40HEX... "Apple Development: ... (TEAMID)"`
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_security_find_identity_sha1s(stdout: &str) -> BTreeSet<String> {
    let mut sha1s = BTreeSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some((_, rest)) = trimmed.split_once(')') else {
            continue;
        };
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        if token.len() == 40 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            sha1s.insert(token.to_ascii_lowercase());
        }
    }
    sha1s
}

#[cfg(target_os = "macos")]
fn run_security_find_identity(
    keychain: Option<&Path>,
    valid_only: bool,
) -> Result<BTreeSet<String>> {
    let mut cmd = std::process::Command::new("/usr/bin/security");
    cmd.arg("find-identity");
    if valid_only {
        cmd.arg("-v");
    }
    cmd.args(["-p", "codesigning"]);
    if let Some(kc) = keychain {
        cmd.arg(kc);
    }
    let out = cmd
        .output()
        .context("invoking /usr/bin/security find-identity")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_security_find_identity_sha1s(&stdout))
}

#[cfg(target_os = "macos")]
fn run_security_find_public_certs(keychain: Option<&Path>) -> Result<Vec<Vec<u8>>> {
    let mut cmd = std::process::Command::new("/usr/bin/security");
    cmd.args(["find-certificate", "-a", "-p"]);
    if let Some(kc) = keychain {
        cmd.arg(kc);
    }
    let out = cmd
        .output()
        .context("invoking /usr/bin/security find-certificate -a -p")?;
    if !out.status.success() && out.stdout.is_empty() {
        return Ok(Vec::new());
    }
    if out.stdout.is_empty() {
        return Ok(Vec::new());
    }
    Ok(parse_certificates_pem_or_der(&out.stdout).unwrap_or_default())
}

#[cfg(target_os = "macos")]
fn read_system_wwdr_public_certs() -> Vec<Vec<u8>> {
    let sys_kc = Path::new("/Library/Keychains/System.keychain");
    if !sys_kc.is_file() {
        return Vec::new();
    }
    let Ok(out) = std::process::Command::new("/usr/bin/security")
        .args([
            "find-certificate",
            "-a",
            "-c",
            "Apple Worldwide Developer Relations",
            "-p",
        ])
        .arg(sys_kc)
        .output()
    else {
        return Vec::new();
    };
    if out.stdout.is_empty() {
        return Vec::new();
    }
    parse_certificates_pem_or_der(&out.stdout).unwrap_or_default()
}

/// Read-only Keychain discovery (ZERO private key access, ZERO macOS popups!).
///
/// Scans `/usr/bin/security find-identity [-v] -p codesigning` + public certificates via
/// `/usr/bin/security find-certificate -a -p`, parses X.509 subjects in pure Rust, groups
/// identities by Apple Team ID (`OU`), cross-references local `.mobileprovision` files and
/// `<cache_root>/<team_id>/manifest.json` import status.
pub fn list_keychain_signing_identities(
    opts: &KeychainDiscoveryOptions,
) -> Result<KeychainDiscoveryReport> {
    guard_keychain_path_in_tests(
        opts.custom_keychain_path.as_deref(),
        "list_keychain_signing_identities",
    )?;

    #[cfg(not(target_os = "macos"))]
    {
        let _ = opts;
        Err(KeychainExportError::new(
            ERR_CODE_UNSUPPORTED_PLATFORM,
            "macOS Keychain discovery is only available on macOS",
            None,
        )
        .into())
    }

    #[cfg(target_os = "macos")]
    {
        let now = opts.now_unix.unwrap_or_else(unix_now_secs);
        let trusted_sha1s = run_security_find_identity(opts.custom_keychain_path.as_deref(), true)?;
        let all_identity_sha1s =
            run_security_find_identity(opts.custom_keychain_path.as_deref(), false)?;
        let cert_ders = run_security_find_public_certs(opts.custom_keychain_path.as_deref())?;

        let pdirs = opts
            .profile_dirs
            .clone()
            .unwrap_or_else(default_local_profile_dirs);
        let local_profiles = load_profiles_from_dirs(&pdirs);

        let cache_root = opts.cache_root.clone().or_else(|| {
            if cfg!(test) || xcloom_core::config::is_cargo_test_process() {
                None
            } else {
                Some(default_provisioning_cache_dir())
            }
        });

        let mut imported_sha256s_by_team: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Some(ref cr) = cache_root {
            // Discovery stays read-only: a legacy flat store is not migrated and a corrupt team
            // manifest is not quarantined here (`xcloom doctor` reports both).
            if cr.is_dir()
                && let Ok(teams) = crate::provision::scan_cached_team_ids(cr)
            {
                for tid in teams {
                    if let Ok(crate::provision::TeamManifestRead::Loaded(m)) =
                        crate::provision::read_team_manifest(cr, &tid)
                    {
                        let set = imported_sha256s_by_team.entry(tid).or_default();
                        for c in m.certs {
                            if !c.sha256_fingerprint.is_empty() {
                                set.insert(c.sha256_fingerprint.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }

        let mut report = KeychainDiscoveryReport::default();
        let mut seen_sha256 = BTreeSet::new();

        for der in cert_ders {
            let Ok(details) = extract_x509_cert_details(&der) else {
                continue;
            };
            if !seen_sha256.insert(details.sha256_hex.clone()) {
                continue;
            }
            let has_private_key = all_identity_sha1s.contains(&details.sha1_hex)
                || trusted_sha1s.contains(&details.sha1_hex);
            let channel = IdentityChannel::classify_certificate(&der, &details.common_name);

            // Include certificates that are either code-signing identities (have private key)
            // OR look like Apple code-signing certificates carrying a Team OU.
            let Some(team_id) = details.team_id.clone() else {
                continue;
            };
            if !has_private_key && channel == IdentityChannel::Unknown {
                continue;
            }

            let expired = details.not_after_unix > 0 && details.not_after_unix <= now;
            if expired && !opts.include_expired {
                report.expired_filtered_count += 1;
                continue;
            }

            let matching_local_profile_count = local_profiles
                .iter()
                .filter(|(_, pm)| {
                    !pm.is_expired_at(now)
                        && pm.team_id == team_id
                        && pm.contains_cert_sha256(&details.sha256_hex)
                })
                .count();

            let imported_in_xcloom = imported_sha256s_by_team
                .get(&team_id)
                .is_some_and(|set| set.contains(&details.sha256_hex));

            let trusted_by_macos = trusted_sha1s.contains(&details.sha1_hex);

            report
                .identities_by_team
                .entry(team_id.clone())
                .or_default()
                .push(KeychainIdentitySummary {
                    team_id,
                    common_name: details.common_name,
                    sha1_fingerprint: details.sha1_hex,
                    sha256_fingerprint: details.sha256_hex,
                    serial_hex: details.serial_hex,
                    not_after_unix: details.not_after_unix,
                    expired,
                    channel,
                    has_private_key,
                    trusted_by_macos,
                    matching_local_profile_count,
                    imported_in_xcloom,
                });
            report.total_identities += 1;
        }

        for list in report.identities_by_team.values_mut() {
            list.sort_by(|a, b| {
                a.expired
                    .cmp(&b.expired)
                    .then_with(|| b.not_after_unix.cmp(&a.not_after_unix))
                    .then_with(|| a.sha256_fingerprint.cmp(&b.sha256_fingerprint))
            });
        }

        Ok(report)
    }
}

#[cfg(test)]
pub(crate) fn select_unimported_keychain_identity_error(
    report: &KeychainDiscoveryReport,
    team_id: Option<&str>,
    channel: Option<IdentityChannel>,
) -> Option<KeychainExportError> {
    select_unimported_keychain_identity_error_for(
        report,
        team_id,
        channel,
        &KeychainHintTarget::default(),
    )
}

/// Hint for an unimported Keychain identity that can sign the build `target` describes.
///
/// Identities whose certificate cannot sign for `target.platform` (Developer ID for iOS) never
/// count. A distribution build that finds only a development identity says so instead of
/// suggesting an import that would not help.
pub fn select_unimported_keychain_identity_error_for(
    report: &KeychainDiscoveryReport,
    team_id: Option<&str>,
    channel: Option<IdentityChannel>,
    target: &KeychainHintTarget,
) -> Option<KeychainExportError> {
    let want_team = team_id.map(str::trim).filter(|s| !s.is_empty());
    let usable: Vec<&KeychainIdentitySummary> = report
        .identities_by_team
        .values()
        .flat_map(|v| v.iter())
        .filter(|id| !id.expired && id.has_private_key && !id.imported_in_xcloom)
        .filter(|id| want_team.is_none_or(|t| id.team_id == t))
        .filter(|id| IdentityScope::of_common_name(&id.common_name).fits(target.platform))
        .collect();
    let newest_of = |want: Option<IdentityChannel>| {
        let mut list: Vec<&KeychainIdentitySummary> = usable
            .iter()
            .copied()
            .filter(|id| match want {
                Some(IdentityChannel::Development) => id.channel == IdentityChannel::Development,
                Some(IdentityChannel::Distribution) => id.channel == IdentityChannel::Distribution,
                Some(IdentityChannel::Unknown) | None => true,
            })
            .collect();
        list.sort_by(|a, b| {
            let a_dev = a.channel == IdentityChannel::Development;
            let b_dev = b.channel == IdentityChannel::Development;
            b_dev
                .cmp(&a_dev)
                .then_with(|| b.not_after_unix.cmp(&a.not_after_unix))
        });
        list.first().copied()
    };

    if let Some(chosen) = newest_of(channel) {
        return Some(KeychainExportError::keychain_unimported(
            &chosen.team_id,
            &chosen.common_name,
            chosen.channel,
            target,
        ));
    }
    if channel == Some(IdentityChannel::Distribution)
        && let Some(dev) = newest_of(Some(IdentityChannel::Development))
    {
        return Some(KeychainExportError::keychain_lacks_distribution(
            &dev.team_id,
            &dev.common_name,
            target,
        ));
    }
    None
}

/// Read-only helper checking whether macOS Keychain holds a valid, unexpired signing identity
/// for `team_id` (and optional `channel`) that has NOT yet been imported into XCLoom's partitioned
/// store (`cache_root`).
///
/// Safety guarantees:
/// - **Zero Keychain popups**: invokes only read-only `list_keychain_signing_identities` (`0` private key touches).
/// - **NCR005 test isolation**: returns `None` immediately inside `cargo test` processes unless an
///   isolated `custom_keychain_path` (or `XCLOOM_KEYCHAIN_PATH`) is explicitly provided.
pub fn check_unimported_keychain_identity_error(
    team_id: Option<&str>,
    channel: Option<IdentityChannel>,
    cache_root: Option<&Path>,
    custom_keychain_override: Option<&Path>,
) -> Option<KeychainExportError> {
    check_unimported_keychain_identity_error_for(
        team_id,
        channel,
        cache_root,
        custom_keychain_override,
        &KeychainHintTarget::default(),
    )
}

/// [`check_unimported_keychain_identity_error`] for the build `target` describes: only
/// identities that can sign for its platform count, and the hint suggests a simulator build only
/// when the command accepts one.
pub fn check_unimported_keychain_identity_error_for(
    team_id: Option<&str>,
    channel: Option<IdentityChannel>,
    cache_root: Option<&Path>,
    custom_keychain_override: Option<&Path>,
    target: &KeychainHintTarget,
) -> Option<KeychainExportError> {
    let env_kc = std::env::var("XCLOOM_KEYCHAIN_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let eff_kc: Option<PathBuf> = custom_keychain_override.map(Path::to_path_buf).or(env_kc);
    if eff_kc.is_none() && (cfg!(test) || xcloom_core::config::is_cargo_test_process()) {
        return None;
    }

    let report = list_keychain_signing_identities(&KeychainDiscoveryOptions {
        custom_keychain_path: eff_kc,
        profile_dirs: if cfg!(test) || xcloom_core::config::is_cargo_test_process() {
            Some(Vec::new())
        } else {
            None
        },
        cache_root: cache_root.map(Path::to_path_buf),
        include_expired: false,
        now_unix: None,
    })
    .ok()?;

    select_unimported_keychain_identity_error_for(&report, team_id, channel, target)
}

#[cfg(target_os = "macos")]
mod macos_sec_ffi {
    use super::{
        KeychainExportError, ERR_CODE_AUTH_FAILED, ERR_CODE_IDENTITY_NOT_FOUND,
        ERR_CODE_INTERACTION_NOT_ALLOWED, ERR_CODE_KEY_NON_EXTRACTABLE,
    };
    use anyhow::Result;
    use sha2::{Digest, Sha256};
    use std::ffi::{c_char, c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub type CFTypeRef = *const c_void;
    pub type OSStatus = i32;

    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_USER_CANCELED: OSStatus = -128;
    const ERR_SEC_AUTH_FAILED: OSStatus = -25293;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: OSStatus = -25308;
    const ERR_SEC_DATA_NOT_AVAILABLE: OSStatus = -25316;
    const K_SEC_FORMAT_PKCS12: u32 = 12;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[repr(C)]
    struct SecItemImportExportKeyParameters {
        version: u32,
        flags: u32,
        passphrase: CFTypeRef,
        alert_title: CFTypeRef,
        alert_prompt: CFTypeRef,
        access_ref: CFTypeRef,
        key_usage: CFTypeRef,
        key_attributes: CFTypeRef,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: CFTypeRef;
        static kCFBooleanFalse: CFTypeRef;
        static kCFTypeArrayCallBacks: c_void;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFArrayGetTypeID() -> usize;
        fn CFArrayCreate(
            allocator: CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            callbacks: *const c_void,
        ) -> CFTypeRef;
        fn CFArrayGetCount(array: CFTypeRef) -> isize;
        fn CFArrayGetValueAtIndex(array: CFTypeRef, idx: isize) -> CFTypeRef;
        fn CFDictionaryCreate(
            allocator: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFTypeRef;
        fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFStringCreateWithBytes(
            allocator: CFTypeRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFTypeRef;
        fn CFDataGetLength(data: CFTypeRef) -> isize;
        fn CFDataGetBytePtr(data: CFTypeRef) -> *const u8;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: CFTypeRef;
        static kSecClassIdentity: CFTypeRef;
        static kSecReturnRef: CFTypeRef;
        static kSecMatchLimit: CFTypeRef;
        static kSecMatchLimitAll: CFTypeRef;
        static kSecMatchSearchList: CFTypeRef;
        static kSecAttrIsExtractable: CFTypeRef;

        fn SecKeychainOpen(path_name: *const c_char, keychain: *mut CFTypeRef) -> OSStatus;
        fn SecKeychainUnlock(
            keychain: CFTypeRef,
            password_length: u32,
            password: *const c_void,
            use_password: u8,
        ) -> OSStatus;
        fn SecKeychainLock(keychain: CFTypeRef) -> OSStatus;
        fn SecItemCopyMatching(query: CFTypeRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecIdentityCopyCertificate(
            identity: CFTypeRef,
            certificate_ref: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecIdentityCopyPrivateKey(
            identity: CFTypeRef,
            private_key_ref: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecCertificateCopyData(certificate: CFTypeRef) -> CFTypeRef;
        fn SecKeyCopyAttributes(key: CFTypeRef) -> CFTypeRef;
        fn SecItemExport(
            sec_item_or_array: CFTypeRef,
            output_format: u32,
            flags: u32,
            key_params: *const SecItemImportExportKeyParameters,
            exported_data: *mut CFTypeRef,
        ) -> OSStatus;
    }

    struct OwnedCf(CFTypeRef);

    impl OwnedCf {
        fn new(ptr: CFTypeRef) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }
        fn as_ptr(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for OwnedCf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    /// RAII guard that re-locks a custom keychain unlocked via `SecKeychainUnlock` on drop
    /// (before `OwnedCf` calls `CFRelease`), so CI/shared keychains never stay unlocked in `securityd`.
    struct UnlockedKeychainGuard {
        kc: OwnedCf,
        unlocked: bool,
    }

    impl UnlockedKeychainGuard {
        fn new(kc: OwnedCf, unlocked: bool) -> Self {
            Self { kc, unlocked }
        }

        fn as_ptr(&self) -> CFTypeRef {
            self.kc.as_ptr()
        }
    }

    impl Drop for UnlockedKeychainGuard {
        fn drop(&mut self) {
            if self.unlocked && !self.kc.as_ptr().is_null() {
                unsafe {
                    let _ = SecKeychainLock(self.kc.as_ptr());
                }
            }
        }
    }

    fn map_export_osstatus(status: OSStatus, context: &str) -> KeychainExportError {
        match status {
            ERR_SEC_AUTH_FAILED | ERR_SEC_USER_CANCELED => KeychainExportError::new(
                ERR_CODE_AUTH_FAILED,
                format!(
                    "{context}: Keychain authorization failed or was canceled (OSStatus {status}). Retry in an interactive terminal or issue a certificate via App Store Connect API (`xcloom provision`)."
                ),
                Some("xcloom provision".to_string()),
            ),
            ERR_SEC_INTERACTION_NOT_ALLOWED => KeychainExportError::new(
                ERR_CODE_INTERACTION_NOT_ALLOWED,
                format!(
                    "{context}: macOS Keychain interaction is not allowed in this session (OSStatus {status}). Unlock your login keychain in an interactive terminal or issue a certificate via App Store Connect API (`xcloom provision`)."
                ),
                Some("xcloom provision".to_string()),
            ),
            ERR_SEC_DATA_NOT_AVAILABLE | ERR_SEC_ITEM_NOT_FOUND => KeychainExportError::new(
                ERR_CODE_KEY_NON_EXTRACTABLE,
                format!(
                    "{context}: private key is missing or marked non-extractable in Keychain (OSStatus {status}). Issue a fresh signing certificate via App Store Connect API (`xcloom provision`)."
                ),
                Some("xcloom provision".to_string()),
            ),
            // CSSMERR_CSP_KEY_BLOB_TYPE_INCORRECT (-2147415734), errSecUnimplemented (-4),
            // or errSecParam (-50) often surface when Security.framework blocks exporting a
            // non-extractable or hardware-backed private key.
            -2147415734 | -2147415772 | -25260 | -25303 => KeychainExportError::new(
                ERR_CODE_KEY_NON_EXTRACTABLE,
                format!(
                    "{context}: private key cannot be exported (non-extractable / hardware-backed, OSStatus {status}). Issue a fresh signing certificate via App Store Connect API (`xcloom provision`)."
                ),
                Some("xcloom provision".to_string()),
            ),
            other => KeychainExportError::new(
                ERR_CODE_KEY_NON_EXTRACTABLE,
                format!(
                    "{context}: Security.framework failed with OSStatus {other}. If the private key is non-extractable, issue a certificate via App Store Connect API (`xcloom provision`)."
                ),
                Some("xcloom provision".to_string()),
            ),
        }
    }

    /// Locate the SINGLE `SecIdentityRef` matching `target_cert_sha256` (strictly scoped to
    /// `custom_keychain` via `kSecMatchSearchList` when provided) and export ONLY that single
    /// identity to an in-memory PKCS#12 buffer encrypted with `passphrase`.
    ///
    /// Guarantees macOS touches at most ONE private key — NEVER calls `security export -t identities`.
    pub fn export_single_identity_pkcs12_in_memory(
        target_cert_sha256: &str,
        passphrase: &str,
        custom_keychain: Option<&Path>,
        custom_keychain_password: Option<&str>,
    ) -> Result<Vec<u8>> {
        let target_fp = target_cert_sha256.trim().to_ascii_lowercase();

        // 1. Open and optionally unlock custom keychain (strictly isolated search list).
        //    `_owned_kc` is declared before `_owned_search_list` so the search-list CFArray is
        //    released first, then `UnlockedKeychainGuard::drop` re-locks and releases the keychain.
        let _owned_kc: Option<UnlockedKeychainGuard>;
        let _owned_search_list: Option<OwnedCf>;
        let mut keys: Vec<CFTypeRef> = Vec::with_capacity(4);
        let mut vals: Vec<CFTypeRef> = Vec::with_capacity(4);

        unsafe {
            keys.push(kSecClass);
            vals.push(kSecClassIdentity);
            keys.push(kSecReturnRef);
            vals.push(kCFBooleanTrue);
            keys.push(kSecMatchLimit);
            vals.push(kSecMatchLimitAll);

            if let Some(kc_path) = custom_keychain {
                let c_path = CString::new(kc_path.as_os_str().as_bytes())?;
                let mut kc_ref: CFTypeRef = std::ptr::null();
                let st = SecKeychainOpen(c_path.as_ptr(), &mut kc_ref);
                if st != ERR_SEC_SUCCESS || kc_ref.is_null() {
                    return Err(map_export_osstatus(st, "SecKeychainOpen").into());
                }
                let kc_raw = OwnedCf(kc_ref);
                let mut did_unlock = false;
                if let Some(pw) = custom_keychain_password {
                    let unlock_st = SecKeychainUnlock(
                        kc_raw.as_ptr(),
                        pw.len() as u32,
                        pw.as_ptr() as *const c_void,
                        1,
                    );
                    if unlock_st != ERR_SEC_SUCCESS {
                        return Err(map_export_osstatus(unlock_st, "SecKeychainUnlock").into());
                    }
                    did_unlock = true;
                }
                let kc = UnlockedKeychainGuard::new(kc_raw, did_unlock);
                let arr_vals = [kc.as_ptr()];
                let sl = OwnedCf::new(CFArrayCreate(
                    std::ptr::null(),
                    arr_vals.as_ptr(),
                    1,
                    &kCFTypeArrayCallBacks,
                ))
                .ok_or_else(|| anyhow::anyhow!("CFArrayCreate failed for search list"))?;
                keys.push(kSecMatchSearchList);
                vals.push(sl.as_ptr());
                _owned_kc = Some(kc);
                _owned_search_list = Some(sl);
            } else {
                _owned_kc = None;
                _owned_search_list = None;
            }

            let query = OwnedCf::new(CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                keys.len() as isize,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            ))
            .ok_or_else(|| anyhow::anyhow!("CFDictionaryCreate failed for SecItemCopyMatching"))?;

            let mut result: CFTypeRef = std::ptr::null();
            let status = SecItemCopyMatching(query.as_ptr(), &mut result);
            if status == ERR_SEC_ITEM_NOT_FOUND || result.is_null() {
                return Err(KeychainExportError::new(
                    ERR_CODE_KEY_NON_EXTRACTABLE,
                    "no matching identity with a paired private key was found in Keychain (certificate may exist without a private key). Issue a new certificate via App Store Connect API (`xcloom provision`).",
                    Some("xcloom provision".to_string()),
                )
                .into());
            }
            if status != ERR_SEC_SUCCESS {
                return Err(map_export_osstatus(status, "SecItemCopyMatching").into());
            }
            let owned_result = OwnedCf(result);

            // 2. Collect candidate SecIdentityRef pointers and match certificate SHA-256 (public data only).
            let mut identities: Vec<CFTypeRef> = Vec::new();
            if CFGetTypeID(owned_result.as_ptr()) == CFArrayGetTypeID() {
                let n = CFArrayGetCount(owned_result.as_ptr());
                for i in 0..n {
                    let elem = CFArrayGetValueAtIndex(owned_result.as_ptr(), i);
                    if !elem.is_null() {
                        identities.push(elem);
                    }
                }
            } else {
                identities.push(owned_result.as_ptr());
            }

            let mut matched_identity: Option<CFTypeRef> = None;
            for ident in identities {
                let mut cert_ref: CFTypeRef = std::ptr::null();
                if SecIdentityCopyCertificate(ident, &mut cert_ref) != ERR_SEC_SUCCESS
                    || cert_ref.is_null()
                {
                    continue;
                }
                let owned_cert = OwnedCf(cert_ref);
                let Some(cf_der) = OwnedCf::new(SecCertificateCopyData(owned_cert.as_ptr())) else {
                    continue;
                };
                let len = CFDataGetLength(cf_der.as_ptr());
                let ptr = CFDataGetBytePtr(cf_der.as_ptr());
                if len <= 0 || ptr.is_null() {
                    continue;
                }
                let der_slice = std::slice::from_raw_parts(ptr, len as usize);
                let fp = hex::encode(Sha256::digest(der_slice));
                if fp == target_fp {
                    matched_identity = Some(ident);
                    break;
                }
            }

            let Some(single_ident) = matched_identity else {
                return Err(KeychainExportError::new(
                    ERR_CODE_IDENTITY_NOT_FOUND,
                    format!(
                        "signing identity with SHA-256 '{target_fp}' was not found as a paired identity (cert + private key) in Keychain"
                    ),
                    None,
                )
                .into());
            };

            // 3. Verify private key exists and is extractable (`kSecAttrIsExtractable != false`).
            let mut key_ref: CFTypeRef = std::ptr::null();
            let key_st = SecIdentityCopyPrivateKey(single_ident, &mut key_ref);
            if key_st != ERR_SEC_SUCCESS || key_ref.is_null() {
                return Err(map_export_osstatus(key_st, "SecIdentityCopyPrivateKey").into());
            }
            let owned_key = OwnedCf(key_ref);
            if let Some(attrs) = OwnedCf::new(SecKeyCopyAttributes(owned_key.as_ptr())) {
                let extractable = CFDictionaryGetValue(attrs.as_ptr(), kSecAttrIsExtractable);
                if !extractable.is_null() && extractable == kCFBooleanFalse {
                    return Err(KeychainExportError::new(
                        ERR_CODE_KEY_NON_EXTRACTABLE,
                        "the selected Keychain private key has kSecAttrIsExtractable = false and cannot be exported. Issue a fresh signing certificate via App Store Connect API (`xcloom provision`).",
                        Some("xcloom provision".to_string()),
                    )
                    .into());
                }
            }

            // 4. Export ONLY this single SecIdentityRef in memory as PKCS#12!
            let cf_pw = OwnedCf::new(CFStringCreateWithBytes(
                std::ptr::null(),
                passphrase.as_ptr(),
                passphrase.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            ))
            .ok_or_else(|| {
                anyhow::anyhow!("CFStringCreateWithBytes failed for export passphrase")
            })?;

            let key_params = SecItemImportExportKeyParameters {
                version: 0,
                flags: 0,
                passphrase: cf_pw.as_ptr(),
                alert_title: std::ptr::null(),
                alert_prompt: std::ptr::null(),
                access_ref: std::ptr::null(),
                key_usage: std::ptr::null(),
                key_attributes: std::ptr::null(),
            };

            let mut exported_cf: CFTypeRef = std::ptr::null();
            let export_st = SecItemExport(
                single_ident,
                K_SEC_FORMAT_PKCS12,
                0,
                &key_params,
                &mut exported_cf,
            );
            if export_st != ERR_SEC_SUCCESS || exported_cf.is_null() {
                return Err(map_export_osstatus(export_st, "SecItemExport(PKCS12)").into());
            }
            let owned_export = OwnedCf(exported_cf);
            let len = CFDataGetLength(owned_export.as_ptr());
            let ptr = CFDataGetBytePtr(owned_export.as_ptr());
            if len <= 0 || ptr.is_null() {
                return Err(KeychainExportError::new(
                    ERR_CODE_KEY_NON_EXTRACTABLE,
                    "SecItemExport returned an empty PKCS#12 buffer",
                    Some("xcloom provision".to_string()),
                )
                .into());
            }
            let bytes = std::slice::from_raw_parts(ptr, len as usize).to_vec();
            Ok(bytes)
        }
    }
}

/// TTY-guarded single-identity export from macOS Keychain into XCLoom's partitioned
/// `<cache_root>/<team_id>/manifest.json` store.
///
/// Safety guarantees:
/// - **Hard TTY Guard**: refuses non-TTY runs with `XCLOOM-SIGN-TTY-REQUIRED` (unless explicit
///   isolated `custom_keychain_path` + `custom_keychain_password` are provided).
/// - **Volume Ownership Guard**: checks `statfs` for `MNT_IGNORE_OWNERSHIP` on macOS before writing
///   any private key material.
/// - **Distribution Guard**: exports `Development` identities only unless `include_distribution == true`.
/// - **Single-Identity Export**: exports ONLY the single selected `SecIdentityRef` via
///   `SecItemExport` in memory (at most ONE Keychain prompt; never calls `security export -t identities`).
/// - **File Hygiene**: `0700` team directory, `0600` key/p12/password/cert files, 32-byte CSPRNG
///   hex `.p12.password`, Time Machine backup exclusion xattr, WWDR chain completion, and atomic
///   manifest update under `flock`.
pub fn import_keychain_identity(opts: &KeychainImportOptions) -> Result<KeychainImportResult> {
    guard_keychain_path_in_tests(
        opts.custom_keychain_path.as_deref(),
        "import_keychain_identity",
    )?;

    #[cfg(not(target_os = "macos"))]
    {
        let _ = opts;
        Err(KeychainExportError::new(
            ERR_CODE_UNSUPPORTED_PLATFORM,
            "macOS Keychain export is only available on macOS",
            None,
        )
        .into())
    }

    #[cfg(target_os = "macos")]
    {
        // 1. Hard TTY Guard: require interactive TTY unless using an explicit isolated keychain + password.
        let has_isolated_keychain_creds =
            opts.custom_keychain_path.is_some() && opts.custom_keychain_password.is_some();
        if !opts.is_interactive_tty && !has_isolated_keychain_creds {
            return Err(KeychainExportError::tty_required(opts.team_id.as_deref()).into());
        }

        let cache_root = opts
            .cache_root
            .clone()
            .unwrap_or_else(default_provisioning_cache_dir);

        // 2. Volume ownership hygiene check (`MNT_IGNORE_OWNERSHIP`).
        check_volume_ownership_enforced(&cache_root)?;

        // 3. Read-only discovery (0 private key access, 0 prompts).
        let report = list_keychain_signing_identities(&KeychainDiscoveryOptions {
            custom_keychain_path: opts.custom_keychain_path.clone(),
            profile_dirs: opts.profile_dirs.clone(),
            cache_root: Some(cache_root.clone()),
            include_expired: false,
            now_unix: None,
        })?;

        let requested_team = opts
            .team_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let requested_sha256 = opts
            .cert_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let requested_sha1 = opts
            .cert_sha1
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let chosen = select_importable_identity(
            &report,
            requested_team,
            requested_sha256,
            requested_sha1,
            opts.include_distribution,
        )?;
        let team_id = sanitize_team_dir_name(&chosen.team_id)?;

        // 5. Export ONLY this SINGLE SecIdentityRef in memory via Security.framework, zeroizing
        //    all transient secret buffers (`ephemeral_pw`, `raw_p12_bytes`, `store_p12_pw`,
        //    `clean_p12_bytes`, `key_pem`) on drop!
        let ephemeral_pw = Zeroizing::new(generate_p12_password_hex());
        let raw_p12_bytes = Zeroizing::new(macos_sec_ffi::export_single_identity_pkcs12_in_memory(
            &chosen.sha256_fingerprint,
            ephemeral_pw.as_str(),
            opts.custom_keychain_path.as_deref(),
            opts.custom_keychain_password.as_deref(),
        )?);

        let (private_key, exported_certs_der) =
            parse_pkcs12_bundle(raw_p12_bytes.as_slice(), ephemeral_pw.as_str())
                .context("parsing in-memory PKCS#12 exported from SecItemExport")?;

        // 6. Complete & verify Apple WWDR intermediate certificate chain (G3/G4/G5/G6).
        let mut extra_wwdrs = opts.extra_wwdr_certs_der.clone();
        if opts.scan_system_wwdr || (!cfg!(test) && !xcloom_core::config::is_cargo_test_process()) {
            extra_wwdrs.extend(read_system_wwdr_public_certs());
        }
        let (ordered_chain, has_wwdr_chain) =
            complete_and_check_wwdr_chain(exported_certs_der, Some(&private_key), &extra_wwdrs);
        let leaf_der = ordered_chain[0].clone();
        if is_apple_wwdr_issued(&leaf_der) && !has_wwdr_chain {
            return Err(KeychainExportError::new(
                ERR_CODE_WWDR_CHAIN_MISSING,
                format!(
                    "leaf certificate '{}' is issued by Apple WWDR, but the matching WWDR intermediate certificate (G3/G4/G5/G6) was not found in the Keychain export, System Keychain, or embedded Apple CAs; refusing to save an incomplete CMS chain",
                    chosen.common_name
                ),
                None,
            )
            .into());
        }

        // 7. Persist the single-identity bundle atomically under `flock` with `0700`/`0600` +
        //    Time Machine exclusion xattr on an ownership-enforced volume (`MNT_IGNORE_OWNERSHIP`
        //    checked above). Store ONLY the encrypted `kc_<fp>.p12` + `0600` `.p12.password` +
        //    `kc_<fp>.cer` (zero plaintext `kc_<fp>.key.pem` on disk); all signing callers load
        //    the key directly from `.p12` + `.p12.password` in memory while zeroizing transient
        //    secret buffers on drop.
        let store_p12_pw = Zeroizing::new(generate_p12_password_hex());
        let clean_p12_bytes = Zeroizing::new(export_pkcs12_bundle(
            &private_key,
            &ordered_chain,
            store_p12_pw.as_str(),
            &chosen.common_name,
        )?);

        let _lock = ProvisionLock::acquire(&cache_root)?;
        let _ = migrate_legacy_flat_store(&cache_root)?;

        let tdir = team_dir_path(&cache_root, &team_id)?;
        fs::create_dir_all(&tdir)
            .with_context(|| format!("creating team provisioning dir {}", tdir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tdir, fs::Permissions::from_mode(0o700));
        }
        let _ = set_macos_backup_exclude_xattr(&cache_root);
        set_macos_backup_exclude_xattr(&tdir)?;

        let short_fp = &chosen.sha256_fingerprint[..chosen.sha256_fingerprint.len().min(16)];
        let cert_id = format!("kc_{short_fp}");
        let cert_file = format!("{cert_id}.cer");
        let p12_file = format!("{cert_id}.p12");
        let p12_pw_file = format!("{p12_file}.password");

        let cert_path = tdir.join(&cert_file);
        let p12_path = tdir.join(&p12_file);
        let p12_password_path = tdir.join(&p12_pw_file);

        // Remove any legacy redundant plaintext `kc_<fp>.key.pem` left by an older import.
        let legacy_key_path = tdir.join(format!("{cert_id}.key.pem"));
        if legacy_key_path.is_file() {
            let _ = fs::remove_file(&legacy_key_path);
        }

        write_secret_file_0600(&cert_path, &leaf_der)?;
        write_secret_file_0600(&p12_path, clean_p12_bytes.as_slice())?;
        write_secret_file_0600(&p12_password_path, store_p12_pw.as_bytes())?;
        set_macos_backup_exclude_xattr(&cert_path)?;
        set_macos_backup_exclude_xattr(&p12_path)?;
        set_macos_backup_exclude_xattr(&p12_password_path)?;

        let mut manifest = load_team_manifest(&cache_root, &team_id)?
            .unwrap_or_else(|| TeamProvisionManifest::new(&team_id, None));
        manifest.schema_version = PROVISION_MANIFEST_SCHEMA_VERSION;
        manifest.team_id = team_id.clone();

        let cert_type_str = chosen.channel.to_asc_cert_type().as_str().to_string();
        let mut cert_entry = build_cached_cert_entry(
            cert_id,
            &leaf_der,
            cert_type_str,
            &team_id,
            CertSource::KeychainImported,
            &ordered_chain[1..],
            cert_file,
            String::new(),
            p12_file,
            Some(p12_pw_file),
        )?;
        cert_entry.has_wwdr_chain = has_wwdr_chain;

        manifest.certs.retain(|c| {
            !c.sha256_fingerprint
                .eq_ignore_ascii_case(&cert_entry.sha256_fingerprint)
                && c.id != cert_entry.id
        });
        manifest.certs.push(cert_entry);

        // 8. Import matching local `.mobileprovision` / `.provisionprofile` files for this team + cert.
        let pdirs = opts
            .profile_dirs
            .clone()
            .unwrap_or_else(default_local_profile_dirs);
        let local_profiles = load_profiles_from_dirs(&pdirs);
        let now = unix_now_secs();
        let mut imported_profile_paths = Vec::new();

        for (src_path, pm) in local_profiles {
            if pm.is_expired_at(now)
                || pm.team_id != team_id
                || !pm.contains_cert_sha256(&chosen.sha256_fingerprint)
            {
                continue;
            }
            let ext = src_path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("mobileprovision");
            let dest_fname = validated_profile_dest_filename(&pm.uuid, ext)?;
            let dest_path = tdir.join(&dest_fname);
            if dest_path.parent() != Some(tdir.as_path()) {
                anyhow::bail!(
                    "refusing provisioning profile destination outside team directory: {}",
                    dest_path.display()
                );
            }
            write_secret_file_0600(&dest_path, &pm.raw_bytes)?;
            let _ = set_macos_backup_exclude_xattr(&dest_path);

            let key = format!("{}:{}", pm.profile_channel.as_str(), pm.bundle_id_pattern);
            let pentry = build_cached_profile_entry(pm.uuid.clone(), &pm, dest_fname);
            manifest.profiles.insert(key, pentry);
            imported_profile_paths.push(dest_path);
        }

        save_team_manifest_locked(&cache_root, &manifest)?;
        let manifest_path = tdir.join("manifest.json");

        Ok(KeychainImportResult {
            team_id,
            common_name: chosen.common_name.clone(),
            sha256_fingerprint: chosen.sha256_fingerprint.clone(),
            sha1_fingerprint: chosen.sha1_fingerprint.clone(),
            channel: chosen.channel,
            has_wwdr_chain,
            team_dir: tdir,
            cert_path,
            key_path: None,
            p12_path,
            p12_password_path,
            manifest_path,
            imported_profiles_count: imported_profile_paths.len(),
            imported_profile_paths,
        })
    }
}

#[cfg(test)]
#[path = "keychain_tests.rs"]
mod tests;
