//! Wire contract for switching a branch on a paired device over the E2EE tunnel.
//!
//! The host seals one JSON [`SwitchBranchCommand`] as a `control_json` tunnel payload. The
//! in-app agent (`hot_agent_core.swift`, `processOutboundTunnelPayload` -> `case "switch_branch"`
//! -> `executeSwitchBranchPayload`) answers with one JSON [`SwitchBranchAck`] whose `ack_seq`
//! equals the tunnel sequence number of the command.
//!
//! Command fields (all snake_case JSON keys):
//!
//! | field | type | meaning |
//! | --- | --- | --- |
//! | `cmd` | string | always `"switch_branch"` |
//! | `branch_id` | string | target branch; `"baseline"` with no dylib returns to the installed binary |
//! | `switch_gear` | object | `{"gear": "in_process_dylib"}` or `{"gear": "incremental_ota", "reasons": [..], "changed_types": [..]}` |
//! | `needs_full_ota` | bool | `true` exactly when the gear is `incremental_ota` |
//! | `ota_reasons` | string[] | the cold gear's reasons (empty for the in-process gear) |
//! | `changed_types` | string[] | the cold gear's changed types (empty for the in-process gear) |
//! | `api_base_url` | string? | https base URL the branch's requests are rewritten onto |
//! | `ota_manifest_url` | string? | https `itms-services` manifest URL for the cold gear |
//! | `agent_session_id` | string? | opaque session id echoed into device state |
//! | `generation` | u64 | per-room monotonic counter; the agent refuses a repeated or older value as `stale_generation` |
//! | `dylib_base64` | string? | standard base64 of the signed branch `.dylib` (in-process gear only) |
//! | `dylib_sha256` | string? | lowercase hex SHA-256 of the decoded dylib bytes |
//! | `target_host_uuid` | string? | `LC_UUID` of the binary the OTA installs (cold gear only); the agent confirms the pending branch only when the relaunched binary has this UUID |
//!
//! Gear semantics: `switch_gear` is always sent. The device loads branch code in process only
//! when `switch_gear.gear` is exactly `in_process_dylib` and `needs_full_ota` is false; a missing
//! or unknown gear is refused (`switch_gear_refused`, status 422), and `incremental_ota` writes
//! a pending branch, opens the OTA manifest and is confirmed by the new binary's `LC_UUID`. The host never sends `sandbox_dir`: an in-process switch shares the app's data
//! container, so the field would only pretend to isolate data.
//!
//! Ack fields: `ok`, `ack_seq`, `kind` (`"branch_switched"`, `"branch_needs_full_ota"` or
//! `"error"`), `branch_id`, `generation`, `loaded_path`, `dlopen_ms`, `rebound_swift`,
//! `rebound_objc`, `needs_full_ota`, `needs_cold_relaunch`, `fallback_reasons`,
//! `itms_triggered`, `itms_url`, `pending_ota_state_path`, `used_branch_runtime`, `error`,
//! `missing_chunk_ids`, and, when the branch runtime applied the dylib, `slot_writes` (Swift
//! slots and Objective-C methods it rewrote) and `patch_slot_writes` (how many of those were
//! `TX` slots inside earlier patch images). A switch succeeded only when `ok` is true, `needs_full_ota` is false and
//! a non-baseline switch rebound at least one symbol; see [`SwitchBranchAck::outcome`].

use crate::bundle_store::sha256_hex;
use crate::opaque_thunk::SwitchGear;
use crate::reversible_runtime::BranchSandboxManager;
use anyhow::{bail, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// `cmd` value of a branch switch command.
pub const SWITCH_BRANCH_CMD: &str = "switch_branch";
/// Ack `kind` for a switch that the agent applied (check `ok` as well).
pub const ACK_KIND_BRANCH_SWITCHED: &str = "branch_switched";
/// Ack `kind` for a switch that needs a rebuilt app (OTA install and relaunch).
pub const ACK_KIND_BRANCH_NEEDS_FULL_OTA: &str = "branch_needs_full_ota";
/// Branch id that returns the app to the code of the installed binary.
pub const BASELINE_BRANCH_ID: &str = "baseline";

/// Host input for one device branch switch, before encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchBranchSpec {
    pub branch_id: String,
    pub gear: SwitchGear,
    /// Signed branch dylib bytes; required for the in-process gear unless `branch_id` is
    /// `baseline`, forbidden for the cold gear.
    pub dylib: Option<Vec<u8>>,
    pub api_base_url: Option<String>,
    /// Allowed origin host patterns (`api.example.com`, `api.example.com:8443`, `*.example.com`)
    /// rewritten onto `api_base_url` via `XCLOOM_API_REWRITE_HOSTS`.
    pub api_rewrite_hosts: Vec<String>,
    pub ota_manifest_url: Option<String>,
    pub agent_session_id: Option<String>,
    pub generation: Option<u64>,
    /// `LC_UUID` of the binary the OTA installs; required for the cold gear.
    pub target_host_uuid: Option<String>,
}

/// JSON command sealed into the tunnel (see the module docs for every field).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchBranchCommand {
    pub cmd: String,
    pub branch_id: String,
    pub switch_gear: SwitchGear,
    pub needs_full_ota: bool,
    #[serde(default)]
    pub ota_reasons: Vec<String>,
    #[serde(default)]
    pub changed_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_rewrite_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ota_manifest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dylib_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dylib_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host_uuid: Option<String>,
}

/// JSON receipt the agent sends back (see the module docs for every field).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SwitchBranchAck {
    pub ok: bool,
    #[serde(default)]
    pub ack_seq: u64,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlopen_ms: Option<f64>,
    #[serde(default)]
    pub rebound_swift: u64,
    #[serde(default)]
    pub rebound_objc: u64,
    #[serde(default)]
    pub needs_full_ota: bool,
    #[serde(default)]
    pub needs_cold_relaunch: bool,
    #[serde(default)]
    pub fallback_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_triggered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_ota_state_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_branch_runtime: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_writes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_slot_writes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub missing_chunk_ids: Vec<String>,
}

/// What a receipt means for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchBranchOutcome {
    /// The branch is live in the running app.
    Switched,
    /// The device needs a rebuilt app; it was asked to open the OTA manifest when one was sent.
    NeedsFullOta,
    /// The switch did not happen; `error` explains why.
    Failed,
}

impl SwitchBranchAck {
    /// Classify the receipt for the command sent with `spec`. A non-baseline in-process switch
    /// that rebound zero symbols is a failure: the branch code is not running.
    pub fn outcome(&self, spec: &SwitchBranchSpec) -> SwitchBranchOutcome {
        if self.needs_full_ota || self.kind == ACK_KIND_BRANCH_NEEDS_FULL_OTA {
            return SwitchBranchOutcome::NeedsFullOta;
        }
        if !self.ok || self.kind != ACK_KIND_BRANCH_SWITCHED {
            return SwitchBranchOutcome::Failed;
        }
        if spec.dylib.is_some() && self.rebound_swift + self.rebound_objc == 0 {
            return SwitchBranchOutcome::Failed;
        }
        SwitchBranchOutcome::Switched
    }

    /// Human-readable failure detail for [`SwitchBranchOutcome::Failed`].
    pub fn failure_detail(&self, spec: &SwitchBranchSpec) -> String {
        if let Some(err) = self.error.as_deref().filter(|e| !e.trim().is_empty()) {
            return err.to_string();
        }
        if self.ok && spec.dylib.is_some() && self.rebound_swift + self.rebound_objc == 0 {
            return "the device loaded the branch dylib but rebound 0 Swift and 0 Objective-C symbols, so no branch code is running".to_string();
        }
        format!("device answered kind '{}' with ok={}", self.kind, self.ok)
    }
}

fn validate_device_https_url(label: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        bail!("{label} must be an https:// URL reachable from the device (got '{trimmed}')");
    };
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    let host_only = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    if host_only.is_empty() {
        bail!("{label} must include a host (got '{trimmed}')");
    }
    if matches!(
        host_only.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "0.0.0.0"
    ) {
        bail!("{label} points at a loopback host, which on the device is the device itself (got '{trimmed}')");
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        bail!("{label} contains whitespace or control characters");
    }
    Ok(trimmed.to_string())
}

/// Normalize an `LC_UUID` to the agent's form (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`, upper case).
pub fn normalize_lc_uuid(raw: &str) -> Result<String> {
    normalize_host_uuid(raw)
}

fn normalize_host_uuid(raw: &str) -> Result<String> {
    let t = raw.trim().to_ascii_uppercase();
    let groups: Vec<&str> = t.split('-').collect();
    let ok = groups.len() == 5
        && groups
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
    if !ok {
        bail!("target_host_uuid must be an LC_UUID like 1A2B3C4D-0000-1111-2222-333344445555 (got '{raw}')");
    }
    Ok(t)
}

/// Normalize and validate `XCLOOM_API_REWRITE_HOSTS` allowlist patterns (`host`, `host:port`,
/// `*.domain.tld`, or `.domain.tld`). Rejects schemes, paths, control characters, whitespace, and
/// overly broad wildcards (`*`, `*.`, `.`) so third-party traffic is never rewritten accidentally.
pub fn normalize_api_rewrite_hosts(raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(',') {
            let entry = part.trim().to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry.contains("://")
                || entry.contains('/')
                || entry.contains('?')
                || entry.contains('#')
                || entry
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                bail!(
                    "invalid --api-rewrite-hosts entry '{entry}': pass host, host:port, or *.domain without scheme or path"
                );
            }
            let host_body = if let Some(rest) = entry.strip_prefix("*.") {
                if rest.is_empty() || rest.contains('*') || rest.starts_with('.') {
                    bail!("invalid wildcard in --api-rewrite-hosts entry '{entry}'");
                }
                rest
            } else if let Some(rest) = entry.strip_prefix('.') {
                if rest.is_empty() || rest.contains('*') || rest.starts_with('.') {
                    bail!("invalid domain suffix in --api-rewrite-hosts entry '{entry}'");
                }
                rest
            } else {
                if entry.contains('*') {
                    bail!(
                        "invalid wildcard in --api-rewrite-hosts entry '{entry}': only leading `*.` is supported"
                    );
                }
                entry.as_str()
            };
            let (host_part, port_part) = match host_body.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (host_body, None),
            };
            if host_part.is_empty()
                || !host_part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                bail!("invalid host characters in --api-rewrite-hosts entry '{entry}'");
            }
            if let Some(p) = port_part
                && p.parse::<u16>().is_err()
            {
                bail!("invalid port in --api-rewrite-hosts entry '{entry}'");
            }
            if !out.iter().any(|existing| existing == &entry) {
                out.push(entry);
            }
        }
    }
    Ok(out)
}

/// Validate `spec` and encode it as the command the agent reads.
pub fn build_switch_branch_command(spec: &SwitchBranchSpec) -> Result<SwitchBranchCommand> {
    BranchSandboxManager::validate_branch_id(&spec.branch_id)?;
    let is_baseline = spec.branch_id == BASELINE_BRANCH_ID;
    let (needs_full_ota, ota_reasons, changed_types) = match &spec.gear {
        SwitchGear::InProcessDylib => {
            match (&spec.dylib, is_baseline) {
                (None, false) => bail!(
                    "the in_process_dylib gear needs a branch dylib for branch '{}'",
                    spec.branch_id
                ),
                (Some(_), true) => {
                    bail!("branch 'baseline' returns to the installed binary and takes no dylib")
                }
                _ => {}
            }
            (false, Vec::new(), Vec::new())
        }
        SwitchGear::IncrementalOta {
            reasons,
            changed_types,
        } => {
            if spec.dylib.is_some() {
                bail!(
                    "the incremental_ota gear rebuilds and reinstalls the app; it takes no dylib"
                );
            }
            if spec.target_host_uuid.is_none() {
                bail!("the incremental_ota gear needs target_host_uuid (the LC_UUID of the binary the OTA installs) so the device can confirm the branch after the install");
            }
            (true, reasons.clone(), changed_types.clone())
        }
    };
    if let Some(bytes) = &spec.dylib
        && bytes.is_empty()
    {
        bail!("branch dylib is empty");
    }
    let api_base_url = spec
        .api_base_url
        .as_deref()
        .map(|u| validate_device_https_url("api_base_url", u))
        .transpose()?;
    let api_rewrite_hosts = normalize_api_rewrite_hosts(&spec.api_rewrite_hosts)?;
    if !api_rewrite_hosts.is_empty() && api_base_url.is_none() {
        bail!("api_rewrite_hosts requires api_base_url");
    }
    let ota_manifest_url = spec
        .ota_manifest_url
        .as_deref()
        .map(|u| validate_device_https_url("ota_manifest_url", u))
        .transpose()?;
    let target_host_uuid = match (&spec.gear, spec.target_host_uuid.as_deref()) {
        (SwitchGear::InProcessDylib, Some(_)) => {
            bail!("target_host_uuid only applies to the incremental_ota gear")
        }
        (_, Some(raw)) => Some(normalize_host_uuid(raw)?),
        (_, None) => None,
    };
    Ok(SwitchBranchCommand {
        cmd: SWITCH_BRANCH_CMD.to_string(),
        branch_id: spec.branch_id.clone(),
        switch_gear: spec.gear.clone(),
        needs_full_ota,
        ota_reasons,
        changed_types,
        api_base_url,
        api_rewrite_hosts,
        ota_manifest_url,
        agent_session_id: spec
            .agent_session_id
            .clone()
            .filter(|s| !s.trim().is_empty()),
        generation: spec.generation,
        dylib_base64: spec.dylib.as_deref().map(|b| BASE64_STD.encode(b)),
        dylib_sha256: spec.dylib.as_deref().map(sha256_hex),
        target_host_uuid,
    })
}

/// Find the receipt for `expected_seq` among raw device payloads. Payloads that are not JSON
/// objects with that `ack_seq` belong to other traffic and are skipped.
pub fn find_switch_branch_ack(payload: &[u8], expected_seq: u64) -> Option<SwitchBranchAck> {
    let ack: SwitchBranchAck = serde_json::from_slice(payload).ok()?;
    (ack.ack_seq == expected_seq).then_some(ack)
}

#[cfg(test)]
#[path = "device_switch/tests.rs"]
mod tests;
