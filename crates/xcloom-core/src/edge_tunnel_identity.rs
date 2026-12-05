//! Persistent per-host P-256 tunnel identity and trusted paired-device registry.
//!
//! Storing one P-256 identity per Mac (mode `0600`, zeroized on drop) and recording explicitly
//! approved device public keys in `trusted-devices.json` lets daily `xcloom preview --live` and
//! `xcloom tunnel start` sessions recognize the same Mac+iPhone pair without repeating manual
//! fingerprint approval on every restart.

use super::{constant_time_eq_bytes, fingerprints_match, tunnel_key_fingerprint, TunnelKeyPair};
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use p256::elliptic_curve::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const IDENTITY_FILE_VERSION: u32 = 1;
const TRUSTED_DEVICES_FILE_VERSION: u32 = 1;

/// Overwrite every byte in `buf` with zeros via a compiler-barriered wipe.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

/// Overwrite the backing buffer of `s` with zeros and clear it.
pub fn zeroize_string(s: &mut String) {
    s.zeroize();
}

/// Resolve the default host identity file path from explicit environment/base inputs:
/// 1. `$XCLOOM_CONFIG_DIR/host-tunnel-identity.json` when `config_dir` is set and non-empty
/// 2. `$XCLOOM_LOCAL_CACHE_DIR/tunnel-host-identity.json` when `local_cache_dir` is set
/// 3. `<home_state_dir>/tunnel-host-identity.json`
pub fn resolve_default_host_identity_path(
    config_dir: Option<&str>,
    local_cache_dir: Option<&str>,
    home_state_dir: &Path,
) -> PathBuf {
    if let Some(cfg) = config_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(cfg).join("host-tunnel-identity.json");
    }
    if let Some(local) = local_cache_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(local).join("tunnel-host-identity.json");
    }
    home_state_dir.join("tunnel-host-identity.json")
}

/// Resolve the default trusted paired-device registry file path from explicit inputs:
/// 1. `$XCLOOM_CONFIG_DIR/trusted-devices.json` when `config_dir` is set and non-empty
/// 2. `$XCLOOM_LOCAL_CACHE_DIR/trusted-devices.json` when `local_cache_dir` is set
/// 3. `<home_state_dir>/trusted-devices.json`
pub fn resolve_default_trusted_devices_path(
    config_dir: Option<&str>,
    local_cache_dir: Option<&str>,
    home_state_dir: &Path,
) -> PathBuf {
    if let Some(cfg) = config_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(cfg).join("trusted-devices.json");
    }
    if let Some(local) = local_cache_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(local).join("trusted-devices.json");
    }
    home_state_dir.join("trusted-devices.json")
}

struct PrivateFileLock {
    #[cfg(unix)]
    file: fs::File,
}

impl PrivateFileLock {
    fn acquire_for(target_path: &Path) -> Result<Self> {
        let file_name = target_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("tunnel");
        let lock_path = target_path.with_file_name(format!("{file_name}.lock"));
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(sm) = fs::symlink_metadata(&lock_path)
            && sm.file_type().is_symlink()
        {
            bail!("refusing symlinked lockfile '{}'", lock_path.display());
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("opening lockfile '{}'", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("acquiring flock on '{}'", lock_path.display()));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(Self {})
        }
    }
}

impl Drop for PrivateFileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

fn ensure_not_symlink(path: &Path, label: &str) -> Result<()> {
    if let Ok(sm) = fs::symlink_metadata(path)
        && sm.file_type().is_symlink()
    {
        bail!("refusing symlinked {label} '{}'", path.display());
    }
    Ok(())
}

fn write_private_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    ensure_not_symlink(path, "tunnel identity/trust file")?;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tunnel.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("creating temp private file '{}'", tmp.display()))?;
    f.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    crate::fs_safe::sync_to_disk(&f)
        .with_context(|| format!("fsyncing temp private file '{}'", tmp.display()))?;
    drop(f);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming private file to '{}'", path.display()));
    }
    if let Some(parent) = path.parent()
        && let Ok(df) = fs::File::open(parent)
    {
        let _ = crate::fs_safe::sync_to_disk(&df);
    }
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Serialize, Deserialize)]
struct StoredHostIdentity {
    #[serde(default = "default_identity_version")]
    version: u32,
    host_secret_hex: String,
    host_pubkey_x963_b64: String,
    fingerprint: String,
    #[serde(default)]
    created_at_unix: u64,
}

impl Drop for StoredHostIdentity {
    fn drop(&mut self) {
        self.host_secret_hex.zeroize();
    }
}

fn default_identity_version() -> u32 {
    IDENTITY_FILE_VERSION
}

/// Persistent per-host P-256 identity keypair whose private scalar is zeroized on drop.
pub struct HostTunnelIdentity {
    secret_scalar: Zeroizing<[u8; 32]>,
    keypair: TunnelKeyPair,
    pubkey_x963_b64: String,
    fingerprint: String,
    created_at_unix: u64,
}

impl ZeroizeOnDrop for HostTunnelIdentity {}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<HostTunnelIdentity>();
};

impl fmt::Debug for HostTunnelIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostTunnelIdentity")
            .field("pubkey_x963_b64", &self.pubkey_x963_b64)
            .field("fingerprint", &self.fingerprint)
            .field("created_at_unix", &self.created_at_unix)
            .finish_non_exhaustive()
    }
}

impl HostTunnelIdentity {
    /// Generate a fresh P-256 host identity using `OsRng`.
    pub fn generate() -> Self {
        loop {
            let mut raw = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(raw.as_mut());
            if let Ok(identity) = Self::from_scalar_bytes(*raw, now_unix_secs()) {
                return identity;
            }
        }
    }

    /// Construct a host identity from a 32-byte big-endian P-256 secret scalar.
    pub fn from_scalar_bytes(scalar: [u8; 32], created_at_unix: u64) -> Result<Self> {
        let secret_scalar = Zeroizing::new(scalar);
        let keypair = TunnelKeyPair::from_secret_scalar_bytes(&secret_scalar)?;
        let pubkey_x963_b64 = keypair.public_key_x963_b64();
        let fingerprint = tunnel_key_fingerprint(&pubkey_x963_b64)?;
        Ok(Self {
            secret_scalar,
            keypair,
            pubkey_x963_b64,
            fingerprint,
            created_at_unix,
        })
    }

    /// Load an existing host identity from `path`, or generate and atomically persist one (`0600`)
    /// under an advisory file lock so concurrent processes agree on the same host identity.
    pub fn load_or_create_at(path: &Path) -> Result<Self> {
        ensure_not_symlink(path, "host tunnel identity file")?;
        let _lock = PrivateFileLock::acquire_for(path)?;
        ensure_not_symlink(path, "host tunnel identity file")?;
        if path.exists() {
            return Self::load_locked(path);
        }
        let fresh = Self::generate();
        fresh.save_locked(path)?;
        Ok(fresh)
    }

    /// Read an existing host identity from `path` without creating a new one.
    pub fn load_existing_at(path: &Path) -> Result<Option<Self>> {
        ensure_not_symlink(path, "host tunnel identity file")?;
        if !path.exists() {
            return Ok(None);
        }
        let _lock = PrivateFileLock::acquire_for(path)?;
        ensure_not_symlink(path, "host tunnel identity file")?;
        if !path.exists() {
            return Ok(None);
        }
        Self::load_locked(path).map(Some)
    }

    fn load_locked(path: &Path) -> Result<Self> {
        let raw = Zeroizing::new(
            fs::read_to_string(path)
                .with_context(|| format!("reading host tunnel identity '{}'", path.display()))?,
        );
        let stored: StoredHostIdentity = serde_json::from_str(&raw)
            .with_context(|| format!("parsing host tunnel identity '{}'", path.display()))?;
        let decoded = Zeroizing::new(
            hex::decode(stored.host_secret_hex.trim())
                .context("host_secret_hex must be valid hex")?,
        );
        if decoded.len() != 32 {
            bail!(
                "host_secret_hex must decode to 32 bytes, got {}",
                decoded.len()
            );
        }
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar.copy_from_slice(&decoded);
        let identity = Self::from_scalar_bytes(*scalar, stored.created_at_unix)?;
        if !stored.host_pubkey_x963_b64.trim().is_empty()
            && !constant_time_eq_bytes(
                stored.host_pubkey_x963_b64.trim().as_bytes(),
                identity.pubkey_x963_b64.as_bytes(),
            )
        {
            bail!(
                "host tunnel identity '{}' public key does not match secret scalar",
                path.display()
            );
        }
        Ok(identity)
    }

    fn save_locked(&self, path: &Path) -> Result<()> {
        let stored = StoredHostIdentity {
            version: IDENTITY_FILE_VERSION,
            host_secret_hex: hex::encode(self.secret_scalar.as_slice()),
            host_pubkey_x963_b64: self.pubkey_x963_b64.clone(),
            fingerprint: self.fingerprint.clone(),
            created_at_unix: self.created_at_unix,
        };
        let mut body = Zeroizing::new(serde_json::to_vec_pretty(&stored)?);
        body.push(b'\n');
        write_private_bytes_atomic(path, &body)
    }

    pub fn scalar_bytes(&self) -> &[u8; 32] {
        &self.secret_scalar
    }

    pub fn keypair(&self) -> TunnelKeyPair {
        self.keypair.clone()
    }

    pub fn pubkey_x963_b64(&self) -> &str {
        &self.pubkey_x963_b64
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn created_at_unix(&self) -> u64 {
        self.created_at_unix
    }
}

fn default_registry_version() -> u32 {
    TRUSTED_DEVICES_FILE_VERSION
}

/// Normalize a 16-hex-digit device fingerprint into canonical `AB12 CD34 EF56 7890` form.
pub fn normalize_tunnel_fingerprint(raw: &str) -> Result<String> {
    let hex: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 16 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("device fingerprint must be 16 hex digits (for example `AB12 CD34 EF56 7890`), got '{raw}'");
    }
    Ok(hex
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" "))
}

/// One device explicitly approved on this Mac.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedDeviceEntry {
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_pubkey_x963_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_fingerprint: Option<String>,
    pub approved_at: String,
    #[serde(default)]
    pub approved_at_unix: u64,
}

/// Tombstone recording an explicitly revoked device fingerprint so stale room state or
/// in-flight room rotations cannot bypass revocation or re-insert the device into trust.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokedDeviceEntry {
    pub fingerprint: String,
    pub revoked_at: String,
    #[serde(default)]
    pub revoked_at_unix: u64,
}

/// Result of checking a connecting device key against [`TrustedDeviceRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedDeviceLookup {
    NotTrusted,
    Trusted {
        fingerprint: String,
        /// `true` when the entry was pre-approved by fingerprint only (`xcloom tunnel approve`)
        /// and should now pin the observed full 65-byte device public key on disk.
        needs_pubkey_pin: bool,
    },
}

/// Persistent `0600` registry (`trusted-devices.json`) of devices approved by this Mac.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedDeviceRegistry {
    #[serde(default = "default_registry_version")]
    pub version: u32,
    #[serde(default)]
    pub devices: Vec<TrustedDeviceEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_fingerprints: Vec<RevokedDeviceEntry>,
}

impl Default for TrustedDeviceRegistry {
    fn default() -> Self {
        Self {
            version: TRUSTED_DEVICES_FILE_VERSION,
            devices: Vec::new(),
            revoked_fingerprints: Vec::new(),
        }
    }
}

impl TrustedDeviceRegistry {
    /// Load `trusted-devices.json`, returning an empty registry if the file does not exist yet.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        ensure_not_symlink(path, "trusted devices registry")?;
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading trusted devices registry '{}'", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("parsing trusted devices registry '{}'", path.display()))
    }

    /// Persist the registry atomically with mode `0600`.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let mut body = serde_json::to_vec_pretty(self)?;
        body.push(b'\n');
        write_private_bytes_atomic(path, &body)
    }

    /// Return `true` when `fingerprint` has an active revocation tombstone.
    pub fn is_revoked(&self, fingerprint: &str) -> bool {
        self.revoked_fingerprints
            .iter()
            .any(|e| fingerprints_match(&e.fingerprint, fingerprint))
    }

    /// Return `true` when the fingerprint derived from `device_pubkey_x963_b64` is revoked.
    pub fn is_pubkey_revoked(&self, device_pubkey_x963_b64: &str) -> Result<bool> {
        let fp =
            tunnel_key_fingerprint(device_pubkey_x963_b64).context("invalid device public key")?;
        Ok(self.is_revoked(&fp))
    }

    /// Check whether `device_pubkey_x963_b64` is trusted for `host_fingerprint`.
    ///
    /// When a stored entry already pins a 65-byte X9.63 public key, constant-time full public key
    /// equality is required. Entries created by `xcloom tunnel approve --device <FP>` before the
    /// full key was observed match by fingerprint and request key pinning.
    pub fn lookup_device(
        &self,
        device_pubkey_x963_b64: &str,
        host_fingerprint: Option<&str>,
    ) -> Result<TrustedDeviceLookup> {
        let (actual_x963, _) =
            TunnelKeyPair::parse_peer_public_key_x963_b64(device_pubkey_x963_b64)
                .context("invalid device public key")?;
        let actual_fp = tunnel_key_fingerprint(device_pubkey_x963_b64)?;
        if self.is_revoked(&actual_fp) {
            return Ok(TrustedDeviceLookup::NotTrusted);
        }

        for entry in &self.devices {
            if let Some(ref entry_host) = entry.host_fingerprint {
                let Some(cur_host) = host_fingerprint else {
                    continue;
                };
                if !fingerprints_match(entry_host, cur_host) {
                    continue;
                }
            }
            if !fingerprints_match(&entry.fingerprint, &actual_fp) {
                continue;
            }
            match entry
                .device_pubkey_x963_b64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(stored_b64) => {
                    if let Ok((stored_x963, _)) =
                        TunnelKeyPair::parse_peer_public_key_x963_b64(stored_b64)
                        && constant_time_eq_bytes(&stored_x963, &actual_x963)
                    {
                        return Ok(TrustedDeviceLookup::Trusted {
                            fingerprint: actual_fp,
                            needs_pubkey_pin: false,
                        });
                    }
                }
                None => {
                    return Ok(TrustedDeviceLookup::Trusted {
                        fingerprint: actual_fp,
                        needs_pubkey_pin: true,
                    });
                }
            }
        }
        Ok(TrustedDeviceLookup::NotTrusted)
    }

    /// Record or update an explicitly approved device in `path` under an advisory file lock
    /// (`0600`), clearing any prior revocation tombstone for that fingerprint.
    pub fn record_approved_at(
        path: &Path,
        fingerprint: &str,
        device_pubkey_x963_b64: Option<&str>,
        host_fingerprint: Option<&str>,
    ) -> Result<TrustedDeviceEntry> {
        Self::record_approved_inner(
            path,
            fingerprint,
            device_pubkey_x963_b64,
            host_fingerprint,
            true,
        )?
        .ok_or_else(|| anyhow!("failed to record approved device"))
    }

    /// Record an approved device only if it does NOT have an active revocation tombstone.
    /// Used by automated flows such as room rotation so revocation is never silently undone.
    pub fn record_approved_if_not_revoked_at(
        path: &Path,
        fingerprint: &str,
        device_pubkey_x963_b64: Option<&str>,
        host_fingerprint: Option<&str>,
    ) -> Result<Option<TrustedDeviceEntry>> {
        Self::record_approved_inner(
            path,
            fingerprint,
            device_pubkey_x963_b64,
            host_fingerprint,
            false,
        )
    }

    fn record_approved_inner(
        path: &Path,
        fingerprint: &str,
        device_pubkey_x963_b64: Option<&str>,
        host_fingerprint: Option<&str>,
        clear_revocation: bool,
    ) -> Result<Option<TrustedDeviceEntry>> {
        let canonical_fp = normalize_tunnel_fingerprint(fingerprint)?;
        let clean_pub = match device_pubkey_x963_b64
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(pub_b64) => {
                let derived_fp = tunnel_key_fingerprint(pub_b64)
                    .context("invalid device public key for trusted device registry")?;
                if !fingerprints_match(&derived_fp, &canonical_fp) {
                    bail!(
                        "device public key fingerprint {derived_fp} does not match {canonical_fp}"
                    );
                }
                Some(pub_b64.to_string())
            }
            None => None,
        };
        let clean_host_fp = match host_fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hfp) => Some(normalize_tunnel_fingerprint(hfp)?),
            None => None,
        };

        ensure_not_symlink(path, "trusted devices registry")?;
        let _lock = PrivateFileLock::acquire_for(path)?;
        let mut reg = Self::load_or_default(path)?;
        if !clear_revocation && reg.is_revoked(&canonical_fp) {
            return Ok(None);
        }
        reg.revoked_fingerprints
            .retain(|e| !fingerprints_match(&e.fingerprint, &canonical_fp));
        let now_unix = now_unix_secs();
        let approved_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let existing = reg.devices.iter_mut().find(|e| {
            fingerprints_match(&e.fingerprint, &canonical_fp)
                && match (&e.host_fingerprint, &clean_host_fp) {
                    (Some(a), Some(b)) => fingerprints_match(a, b),
                    (None, None) => true,
                    _ => false,
                }
        });

        let saved_entry = if let Some(entry) = existing {
            if let Some(ref pub_b64) = clean_pub {
                entry.device_pubkey_x963_b64 = Some(pub_b64.clone());
            }
            entry.approved_at = approved_at;
            entry.approved_at_unix = now_unix;
            entry.clone()
        } else {
            let entry = TrustedDeviceEntry {
                fingerprint: canonical_fp,
                device_pubkey_x963_b64: clean_pub,
                host_fingerprint: clean_host_fp,
                approved_at,
                approved_at_unix: now_unix,
            };
            reg.devices.push(entry.clone());
            entry
        };

        reg.save_atomic(path)?;
        Ok(Some(saved_entry))
    }

    /// Remove every trusted device matching `fingerprint` from `path` under lock and persist a
    /// revocation tombstone so stale saved rooms or concurrent rotations cannot re-trust it.
    /// Returns the number of trusted entries removed.
    pub fn revoke_at(path: &Path, fingerprint: &str) -> Result<usize> {
        let canonical_fp = normalize_tunnel_fingerprint(fingerprint)?;
        ensure_not_symlink(path, "trusted devices registry")?;
        let _lock = PrivateFileLock::acquire_for(path)?;
        let mut reg = Self::load_or_default(path)?;
        let before = reg.devices.len();
        reg.devices
            .retain(|e| !fingerprints_match(&e.fingerprint, &canonical_fp));
        let removed = before.saturating_sub(reg.devices.len());
        let now_unix = now_unix_secs();
        let revoked_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        reg.revoked_fingerprints
            .retain(|e| !fingerprints_match(&e.fingerprint, &canonical_fp));
        reg.revoked_fingerprints.push(RevokedDeviceEntry {
            fingerprint: canonical_fp,
            revoked_at,
            revoked_at_unix: now_unix,
        });
        reg.save_atomic(path)?;
        Ok(removed)
    }

    /// Validate that a stored entry matches `fingerprint` for `host_fingerprint` when only a
    /// fingerprint is available (e.g., `tunnel status`).
    pub fn contains_fingerprint(&self, fingerprint: &str, host_fingerprint: Option<&str>) -> bool {
        if self.is_revoked(fingerprint) {
            return false;
        }
        self.devices.iter().any(|e| {
            fingerprints_match(&e.fingerprint, fingerprint)
                && match (&e.host_fingerprint, host_fingerprint) {
                    (Some(a), Some(b)) => fingerprints_match(a, b),
                    (Some(_), None) => false,
                    (None, _) => true,
                }
        })
    }
}

/// Helper to convert a 64-hex-char host secret into a zeroized scalar and [`TunnelKeyPair`].
pub fn host_keypair_from_secret_hex(hex_str: &str) -> Result<(Zeroizing<[u8; 32]>, TunnelKeyPair)> {
    let raw = Zeroizing::new(hex::decode(hex_str.trim()).context("host key must be hex")?);
    if raw.len() != 32 {
        return Err(anyhow!("host key must be 32 bytes"));
    }
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&raw);
    let kp = TunnelKeyPair::from_secret_scalar_bytes(&scalar)?;
    Ok((scalar, kp))
}
