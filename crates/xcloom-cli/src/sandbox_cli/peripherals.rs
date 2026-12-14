//! Virtual peripherals dylib compilation (`build-peripherals`) and validated JSON
//! configuration schemas (`SimLocationInput`, `SimVpConfigInput`, `ChaosScenarioConfig`).

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sandbox::{
    assert_zero_tcc_media_symbols, compile_virtual_peripherals_dylib_for_platform,
    inspect_undefined_symbols_nm, validate_virtual_peripherals_platform,
    virtual_peripherals_ios_simulator_objc_source, VirtualNetworkChaosConfig,
};
use xcloom_sim::{compile_ios_simulator_objc_dylib, verify_ios_simulator_dylib_file};

pub(super) fn execute_build_peripherals(out: &Path, platform: &str) -> Result<Value> {
    let target_platform = validate_virtual_peripherals_platform(platform)?;
    if !cfg!(target_os = "macos") {
        bail!("compiling Darwin libXCLoomVirtualPeripherals.dylib requires macOS with clang");
    }
    let scratch =
        tempfile::tempdir().context("creating temporary virtual peripherals build dir")?;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent dir {}", parent.display()))?;
    }

    match target_platform {
        "macos" => {
            let compiled =
                compile_virtual_peripherals_dylib_for_platform(scratch.path(), target_platform)?;
            let undefined_syms = inspect_undefined_symbols_nm(&compiled.dylib_path)?;
            assert_zero_tcc_media_symbols(&undefined_syms)?;

            fs::copy(&compiled.dylib_path, out).with_context(|| {
                format!(
                    "copying {} to {}",
                    compiled.dylib_path.display(),
                    out.display()
                )
            })?;
            let bytes = fs::read(out).with_context(|| format!("reading {}", out.display()))?;
            let digest = hex::encode(Sha256::digest(&bytes));
            Ok(json!({
                "ok": true,
                "platform": target_platform,
                "dylib_path": out,
                "bytes": bytes.len(),
                "sha256": digest,
                "zero_tcc_media_symbols_verified": true,
                "undefined_symbol_count": undefined_syms.len(),
            }))
        }
        "ios-simulator" => {
            let staged = scratch.path().join("libXCLoomVirtualPeripherals.dylib");
            let objc_src = virtual_peripherals_ios_simulator_objc_source();
            let compiled = compile_ios_simulator_objc_dylib(&objc_src, &staged, &["Foundation"])?;

            fs::copy(&compiled.path, out).with_context(|| {
                format!("copying {} to {}", compiled.path.display(), out.display())
            })?;
            let _verified = verify_ios_simulator_dylib_file(out)?;
            let bytes = fs::read(out).with_context(|| format!("reading {}", out.display()))?;
            let digest = hex::encode(Sha256::digest(&bytes));
            Ok(json!({
                "ok": true,
                "platform": target_platform,
                "dylib_path": out,
                "bytes": bytes.len(),
                "sha256": digest,
                "arch": compiled.arch,
                "target_triple": compiled.target_triple,
                "macho_platform": compiled.platform,
                "macho_platform_id": compiled.platform.platform_id(),
                "minos": compiled.minos,
                "sdk_version": compiled.sdk_version,
                "adhoc_signed": compiled.adhoc_signed,
                "linked_frameworks": ["Foundation"],
                "mechanism": "NSURLSession_protocolClasses_swizzle",
                "session_protocol_classes_hook": true,
                "audio_interception": "not_injected",
                "storekit_interception": "not_injected",
            }))
        }
        other => {
            bail!("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'")
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SimLocationInput {
    pub(super) lat: f64,
    pub(super) lon: f64,
    #[serde(default)]
    pub(super) accuracy_m: Option<f64>,
    #[serde(default)]
    pub(super) signal_lost: Option<bool>,
}

impl SimLocationInput {
    pub(super) fn validate(&self) -> Result<()> {
        if !self.lat.is_finite() || !(-90.0..=90.0).contains(&self.lat) {
            bail!(
                "invalid location.lat {} (must be finite in -90..=90)",
                self.lat
            );
        }
        if !self.lon.is_finite() || !(-180.0..=180.0).contains(&self.lon) {
            bail!(
                "invalid location.lon {} (must be finite in -180..=180)",
                self.lon
            );
        }
        if self.signal_lost == Some(true) {
            bail!(
                "XCLOOM-SANDBOX-LOCATION-UNSUPPORTED: location.signal_lost=true is not supported by xcrun simctl location set (which only sets lat,lon coordinates)"
            );
        }
        if self.accuracy_m.is_some() {
            bail!(
                "XCLOOM-SANDBOX-LOCATION-UNSUPPORTED: location.accuracy_m is not supported by xcrun simctl location set (which only accepts lat and lon); omit accuracy_m"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SimVpConfigInput {
    #[serde(default)]
    pub(super) audio_wav_path: Option<PathBuf>,
    #[serde(default)]
    pub(super) location: Option<SimLocationInput>,
    #[serde(default)]
    pub(super) network_chaos: Option<ChaosScenarioConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChaosScenarioConfig {
    /// Explicit hostnames or domain wildcards (`"api.example.com"`, `"*.example.com"`, `"127.0.0.1"`)
    /// matching fault injection rules in `XCLoomChaosURLProtocol`. Empty `match_hosts` and global `"*"`
    /// are rejected to prevent hijacking unrelated app traffic.
    #[serde(default)]
    pub(super) match_hosts: Vec<String>,
    #[serde(default = "default_chaos_mode")]
    pub(super) mode: String,
    #[serde(default = "default_fault_path_prefix")]
    pub(super) path_prefix: String,
    #[serde(default = "default_fault_status")]
    pub(super) status_code: u16,
    #[serde(default)]
    pub(super) body: Option<String>,
    #[serde(default = "default_drop_every_nth")]
    pub(super) drop_every_nth: usize,
    #[serde(default)]
    pub(super) latency_ms: u64,
    /// Minimum number of real fault-matching requests originated by the iOS simulator app that
    /// `XCLoomChaosURLProtocol` must intercept before returning `ok: true` (0 disables the minimum check).
    #[serde(default)]
    pub(super) min_app_requests: u64,
}

fn default_chaos_mode() -> String {
    "http-fault".to_string()
}

fn default_fault_path_prefix() -> String {
    "/api/fault".to_string()
}

fn default_fault_status() -> u16 {
    502
}

fn default_drop_every_nth() -> usize {
    2
}

fn validate_chaos_match_host(raw: &str) -> Result<String> {
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty() {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: match_hosts entries must be non-empty hostnames or '*.domain' wildcards"
        );
    }
    if h == "*" {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: global wildcard '*' in match_hosts is rejected to avoid hijacking unrelated app traffic; specify explicit hostnames (e.g. '127.0.0.1', 'api.example.com') or domain wildcards ('*.example.com')"
        );
    }
    if h.chars().any(|c| c.is_whitespace() || c.is_control()) || h.contains('/') || h.contains(':')
    {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: match_hosts entry '{raw}' must be a bare hostname or '*.domain' wildcard (no scheme/port/path)"
        );
    }
    if let Some(rest) = h.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || rest.starts_with('.') || rest.ends_with('.') {
            bail!("XCLOOM-SANDBOX-CHAOS-INVALID: invalid domain wildcard '{raw}' in match_hosts");
        }
    } else if h.contains('*') {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: wildcard '*' is only supported as a leading '*.domain' prefix, got '{raw}'"
        );
    }
    Ok(h)
}

impl ChaosScenarioConfig {
    pub(super) fn to_virtual_network_chaos_config(
        &self,
    ) -> Result<Option<VirtualNetworkChaosConfig>> {
        let mode = self.mode.trim().to_ascii_lowercase();
        if mode == "clean" {
            if self.min_app_requests > 0 {
                bail!(
                    "XCLOOM-SANDBOX-CHAOS-INVALID: chaos mode 'clean' disables NSURLProtocol interception and cannot enforce min_app_requests={} (> 0)",
                    self.min_app_requests
                );
            }
            return Ok(None);
        }
        if mode == "latency" {
            bail!(
                "XCLOOM-SANDBOX-CHAOS-UNSUPPORTED: latency-only passthrough without a terminal fault is unsupported in NSURLProtocol mode (would bypass native cookies, TLS pinning, URLCache, and WebSockets); combine latency_ms with http-fault, connection-drop, or deterministic-drop"
            );
        }
        if self.latency_ms > 30_000 {
            bail!(
                "chaos scenario latency_ms {} exceeds maximum 30000 ms",
                self.latency_ms
            );
        }

        match mode.as_str() {
            "http-fault" => {
                if !(400..=599).contains(&self.status_code) {
                    bail!(
                        "chaos scenario http-fault status_code must be in 400..=599 (got {})",
                        self.status_code
                    );
                }
            }
            "blackhole" => {
                if self.latency_ms > 0 {
                    bail!(
                        "XCLOOM-SANDBOX-CHAOS-INVALID: blackhole mode holds requests until the app's own timeout or cancellation and does not support non-zero latency_ms (got {}); omit latency_ms or use http-fault, connection-drop, or deterministic-drop",
                        self.latency_ms
                    );
                }
            }
            "connection-drop" => {}
            "deterministic-drop" => {
                if self.drop_every_nth == 0 {
                    bail!("chaos scenario drop_every_nth must be > 0");
                }
            }
            other => bail!(
                "unsupported chaos scenario mode '{other}'; expected one of: clean, http-fault, blackhole, connection-drop, deterministic-drop"
            ),
        }
        if !self.path_prefix.is_empty() && !self.path_prefix.starts_with('/') {
            bail!(
                "chaos scenario path_prefix '{}' must start with '/'",
                self.path_prefix
            );
        }

        if self.match_hosts.is_empty() {
            bail!(
                "XCLOOM-SANDBOX-CHAOS-INVALID: match_hosts is required and must contain at least one explicit hostname or '*.domain' wildcard (never defaults to '*')"
            );
        }
        let mut normalized_hosts = Vec::with_capacity(self.match_hosts.len());
        for raw in &self.match_hosts {
            normalized_hosts.push(validate_chaos_match_host(raw)?);
        }

        let body = if mode == "http-fault" {
            Some(self.body.clone().unwrap_or_else(|| {
                format!("{{\"chaos_fault\":true,\"status\":{}}}", self.status_code)
            }))
        } else {
            None
        };

        Ok(Some(VirtualNetworkChaosConfig {
            mode,
            match_hosts: normalized_hosts,
            path_prefix: self.path_prefix.clone(),
            status_code: (self.mode.eq_ignore_ascii_case("http-fault")).then_some(self.status_code),
            body,
            drop_every_nth: (self.mode.eq_ignore_ascii_case("deterministic-drop"))
                .then_some(self.drop_every_nth),
            latency_ms: (self.latency_ms > 0).then_some(self.latency_ms),
        }))
    }
}
