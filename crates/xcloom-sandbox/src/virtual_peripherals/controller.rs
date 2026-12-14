//! Atomic fixture controller and declarative configuration for virtual peripherals.

use super::wav::{decode_wav_pcm16, encode_wav_pcm16, WavPcm16};
use super::{
    AUDIO_WAV_FILENAME, CAMERA_MAGIC, CAMERA_RGBA_FILENAME, LOCATION_FILENAME,
    MAX_CAMERA_RGBA_BYTES, STOREKIT_FILENAME, VP_ENV_DIR,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic virtual GPS coordinate state, including tunnel signal loss simulation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VirtualLocation {
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: f64,
    pub signal_lost: bool,
}

impl VirtualLocation {
    /// Validate coordinate bounds and finite floating-point fields.
    pub fn validate(&self) -> Result<()> {
        if !self.lat.is_finite() || !(-90.0..=90.0).contains(&self.lat) {
            bail!("invalid latitude {}", self.lat);
        }
        if !self.lon.is_finite() || !(-180.0..=180.0).contains(&self.lon) {
            bail!("invalid longitude {}", self.lon);
        }
        if !self.accuracy_m.is_finite() || self.accuracy_m < 0.0 {
            bail!("invalid accuracy_m {}", self.accuracy_m);
        }
        Ok(())
    }
}

/// Deterministic StoreKit entitlement state exposed through the virtual peripheral bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKitSimState {
    Active,
    BillingRetry,
    Expired,
    Refunded,
}

impl StoreKitSimState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::BillingRetry => "billing_retry",
            Self::Expired => "expired",
            Self::Refunded => "refunded",
        }
    }

    pub const fn c_code(self) -> i32 {
        match self {
            Self::Active => 1,
            Self::BillingRetry => 2,
            Self::Expired => 3,
            Self::Refunded => 4,
        }
    }
}

impl FromStr for StoreKitSimState {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim() {
            "active" => Ok(Self::Active),
            "billing_retry" => Ok(Self::BillingRetry),
            "expired" => Ok(Self::Expired),
            "refunded" => Ok(Self::Refunded),
            other => bail!("unknown StoreKitSimState '{other}'"),
        }
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("atomic_write target has no parent directory")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("atomic_write target has invalid UTF-8 filename")?;
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp_path, bytes)
        .with_context(|| format!("writing temporary fixture {}", tmp_path.display()))?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("atomically replacing fixture {}", path.display()));
    }
    Ok(())
}

/// Rust controller that writes and reads deterministic fixture files inside an isolated
/// `XCLOOM_VP_DIR` control directory for zero-prompt virtual peripherals.
#[derive(Debug, Clone)]
pub struct VirtualPeripheralController {
    dir: PathBuf,
}

impl VirtualPeripheralController {
    /// Initialize a controller backed by `vp_dir` (creating the directory if missing).
    pub fn new(vp_dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = vp_dir.into();
        fs::create_dir_all(&dir)
            .with_context(|| format!("creating virtual peripheral dir {}", dir.display()))?;
        Ok(Self { dir })
    }

    /// Control directory path corresponding to `XCLOOM_VP_DIR`.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Environment variable key/value pair to pass to child sandbox processes.
    pub fn env_var(&self) -> (&'static str, String) {
        (VP_ENV_DIR, self.dir.to_string_lossy().into_owned())
    }

    /// Atomically write `<vp_dir>/audio.wav` as a valid RIFF/WAVE 16-bit PCM file.
    pub fn write_audio_wav(&self, wav: &WavPcm16) -> Result<PathBuf> {
        let encoded = encode_wav_pcm16(wav)?;
        let path = self.dir.join(AUDIO_WAV_FILENAME);
        atomic_write(&path, &encoded)?;
        Ok(path)
    }

    /// Read and validate `<vp_dir>/audio.wav`.
    pub fn read_audio_wav(&self) -> Result<WavPcm16> {
        let path = self.dir.join(AUDIO_WAV_FILENAME);
        let bytes =
            fs::read(&path).with_context(|| format!("reading audio fixture {}", path.display()))?;
        decode_wav_pcm16(&bytes)
    }

    /// Atomically write `<vp_dir>/camera.rgba` (`XLCM` header + raw RGBA8888 pixels).
    pub fn write_camera_rgba(&self, width: u32, height: u32, rgba: &[u8]) -> Result<PathBuf> {
        if width == 0 || height == 0 {
            bail!("camera dimensions must be > 0 (got {width}x{height})");
        }
        let stride = width.checked_mul(4).context("camera stride overflow")?;
        let expected_len = (stride as usize)
            .checked_mul(height as usize)
            .context("camera frame byte size overflow")?;
        if expected_len > MAX_CAMERA_RGBA_BYTES {
            bail!("camera frame exceeds max size ({expected_len} > {MAX_CAMERA_RGBA_BYTES})");
        }
        if rgba.len() != expected_len {
            bail!(
                "camera RGBA length mismatch: expected {expected_len} bytes for {width}x{height}, got {}",
                rgba.len()
            );
        }

        let mut buf = Vec::with_capacity(16 + expected_len);
        buf.extend_from_slice(&CAMERA_MAGIC);
        buf.extend_from_slice(&width.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&stride.to_le_bytes());
        buf.extend_from_slice(rgba);

        let path = self.dir.join(CAMERA_RGBA_FILENAME);
        atomic_write(&path, &buf)?;
        Ok(path)
    }

    /// Read and validate `<vp_dir>/camera.rgba`.
    pub fn read_camera_rgba(&self) -> Result<(u32, u32, Vec<u8>)> {
        let path = self.dir.join(CAMERA_RGBA_FILENAME);
        let bytes = fs::read(&path)
            .with_context(|| format!("reading camera fixture {}", path.display()))?;
        if bytes.len() < 16 {
            bail!("camera fixture too short ({} bytes)", bytes.len());
        }
        if bytes[0..4] != CAMERA_MAGIC {
            bail!("invalid camera fixture magic");
        }
        let width = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let height = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let stride = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if width == 0 || height == 0 {
            bail!("camera dimensions must be > 0");
        }
        let expected_stride = width.checked_mul(4).context("camera stride overflow")?;
        let expected_len = (expected_stride as usize)
            .checked_mul(height as usize)
            .context("camera byte length overflow")?;
        if stride != expected_stride || bytes.len() != 16 + expected_len {
            bail!("corrupted camera RGBA fixture header/length");
        }
        Ok((width, height, bytes[16..].to_vec()))
    }

    /// Atomically write `<vp_dir>/location.txt`.
    pub fn set_location(&self, location: &VirtualLocation) -> Result<PathBuf> {
        location.validate()?;
        let sig = if location.signal_lost { 1 } else { 0 };
        let body = format!(
            "lat={:.9}\nlon={:.9}\naccuracy_m={:.6}\nsignal_lost={sig}\n",
            location.lat, location.lon, location.accuracy_m
        );
        let path = self.dir.join(LOCATION_FILENAME);
        atomic_write(&path, body.as_bytes())?;
        Ok(path)
    }

    /// Read and parse `<vp_dir>/location.txt`.
    pub fn read_location(&self) -> Result<VirtualLocation> {
        let path = self.dir.join(LOCATION_FILENAME);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading location fixture {}", path.display()))?;
        let mut lat = None;
        let mut lon = None;
        let mut accuracy_m = None;
        let mut signal_lost = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("lat=") {
                lat = Some(v.parse::<f64>().context("parsing lat")?);
            } else if let Some(v) = line.strip_prefix("lon=") {
                lon = Some(v.parse::<f64>().context("parsing lon")?);
            } else if let Some(v) = line.strip_prefix("accuracy_m=") {
                accuracy_m = Some(v.parse::<f64>().context("parsing accuracy_m")?);
            } else if let Some(v) = line.strip_prefix("signal_lost=") {
                signal_lost = Some(match v {
                    "0" => false,
                    "1" => true,
                    other => bail!("invalid signal_lost value '{other}'"),
                });
            }
        }
        let loc = VirtualLocation {
            lat: lat.context("missing lat")?,
            lon: lon.context("missing lon")?,
            accuracy_m: accuracy_m.context("missing accuracy_m")?,
            signal_lost: signal_lost.context("missing signal_lost")?,
        };
        loc.validate()?;
        Ok(loc)
    }

    /// Atomically write `<vp_dir>/storekit.txt` with a single global entitlement state.
    pub fn set_storekit_state(&self, state: StoreKitSimState) -> Result<PathBuf> {
        self.set_storekit_entitlements(state, &BTreeMap::new())
    }

    /// Atomically write `<vp_dir>/storekit.txt` with a default state plus optional per-product overrides.
    pub fn set_storekit_entitlements(
        &self,
        default_state: StoreKitSimState,
        per_product: &BTreeMap<String, StoreKitSimState>,
    ) -> Result<PathBuf> {
        let mut content = format!("state={}\n", default_state.as_str());
        for (product_id, state) in per_product {
            if product_id.is_empty()
                || product_id.contains('=')
                || product_id.contains('\n')
                || product_id.contains('\r')
            {
                bail!("invalid StoreKit product_id '{product_id}'");
            }
            content.push_str(&format!("product:{product_id}={}\n", state.as_str()));
        }
        let path = self.dir.join(STOREKIT_FILENAME);
        atomic_write(&path, content.as_bytes())?;
        Ok(path)
    }

    /// Read `<vp_dir>/storekit.txt` for an optional product identifier.
    pub fn read_storekit_state(&self, product_id: Option<&str>) -> Result<StoreKitSimState> {
        let path = self.dir.join(STOREKIT_FILENAME);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading StoreKit fixture {}", path.display()))?;
        let mut default_state = None;
        let mut matched_state = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("state=") {
                default_state = Some(StoreKitSimState::from_str(v)?);
            } else if let Some(rest) = line.strip_prefix("product:")
                && let Some((pid, val)) = rest.split_once('=')
                && product_id == Some(pid)
            {
                matched_state = Some(StoreKitSimState::from_str(val)?);
            }
        }
        matched_state
            .or(default_state)
            .context("StoreKit fixture contained no matching or default state")
    }
}

/// Declarative StoreKit entitlement override for [`VirtualPeripheralConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualPeripheralStoreKitConfig {
    pub state: StoreKitSimState,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub products: BTreeMap<String, StoreKitSimState>,
}

/// Declarative in-process `NSURLProtocol` network chaos configuration for iOS Simulator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualNetworkChaosConfig {
    pub mode: String,
    #[serde(default)]
    pub match_hosts: Vec<String>,
    #[serde(default)]
    pub path_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_every_nth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

/// Declarative JSON configuration for virtual peripherals (`SIMCTL_CHILD_XCLOOM_VP_CONFIG`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VirtualPeripheralConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_wav_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<VirtualLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storekit: Option<VirtualPeripheralStoreKitConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storekit_state: Option<StoreKitSimState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_chaos: Option<VirtualNetworkChaosConfig>,
}

impl VirtualPeripheralConfig {
    /// Resolve the effective default StoreKit state from either `storekit.state` or `storekit_state`.
    pub fn effective_storekit_state(&self) -> Option<StoreKitSimState> {
        self.storekit
            .as_ref()
            .map(|s| s.state)
            .or(self.storekit_state)
    }

    /// Validate all configured peripheral feeds without touching hardware or following symlinks.
    pub fn validate(&self) -> Result<()> {
        if let Some(ref p) = self.audio_wav_path {
            let raw = p
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("audio_wav_path must be valid UTF-8"))?;
            if raw.trim().is_empty()
                || raw.contains('\n')
                || raw.contains('\r')
                || raw.contains('\0')
            {
                bail!("invalid audio_wav_path '{raw}'");
            }
        }
        if let Some(ref loc) = self.location {
            loc.validate()?;
        }
        if let Some(ref sk) = self.storekit {
            for product_id in sk.products.keys() {
                if product_id.is_empty()
                    || product_id.contains('=')
                    || product_id.contains('\n')
                    || product_id.contains('\r')
                {
                    bail!("invalid StoreKit product_id '{product_id}'");
                }
            }
        }
        if let Some(ref chaos) = self.network_chaos {
            for host in &chaos.match_hosts {
                let h = host.trim();
                if h.is_empty() || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    bail!("invalid network_chaos.match_hosts entry '{host}'");
                }
            }
            if let Some(code) = chaos.status_code
                && !(400..=599).contains(&code)
            {
                bail!("invalid network_chaos.status_code {code}: expected 400..=599");
            }
            if chaos.mode.trim().eq_ignore_ascii_case("blackhole")
                && chaos.latency_ms.is_some_and(|ms| ms > 0)
            {
                bail!(
                    "XCLOOM-SANDBOX-CHAOS-INVALID: blackhole mode does not support non-zero latency_ms"
                );
            }
        }
        Ok(())
    }
}
