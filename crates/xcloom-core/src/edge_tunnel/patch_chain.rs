//! Wire types for the hot-patch chain between a host and a `.dev` app.
//!
//! A hot patch is linked against the patches before it (new Swift files join the host's hot
//! index once the device loads them, and later patches resolve their symbols through
//! `-undefined dynamic_lookup`). So the patches applied to one installed build form a chain: the
//! host seals each patch's link ([`PatchChainMeta`]) into its envelope, and the device reports
//! where it stands ([`DeviceState`]) in its hello, every acknowledgement, and every heartbeat.
//! The device applies a patch only when the patch was built for its installed executable
//! (`baseline_uuid`) and extends exactly the chain it has (`parent_gen == applied_gen`).
//!
//! Pure types and validation only; no I/O.

use serde::{Deserialize, Serialize};
use std::fmt;

/// The only [`DeviceState::schema_version`] this host understands.
pub const DEVICE_STATE_SCHEMA_VERSION: u32 = 1;

/// Why a chain field was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchChainError(String);

impl fmt::Display for PatchChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PatchChainError {}

fn err(msg: impl Into<String>) -> PatchChainError {
    PatchChainError(msg.into())
}

/// The `LC_UUID` of an app's main executable, in the runtime's form
/// (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`, upper case). It names one installed build: every
/// full rebuild links a new one, and re-signing or injecting load commands keeps it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BaselineUuid(String);

impl BaselineUuid {
    /// Accepts any case and surrounding whitespace; stores upper case.
    pub fn parse(raw: &str) -> Result<Self, PatchChainError> {
        let t = raw.trim().to_ascii_uppercase();
        let groups: Vec<&str> = t.split('-').collect();
        let ok = groups.len() == 5
            && groups
                .iter()
                .zip([8usize, 4, 4, 4, 12])
                .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
        if !ok {
            return Err(err(format!(
                "an LC_UUID looks like 1A2B3C4D-0000-1111-2222-333344445555 (got '{raw}')"
            )));
        }
        Ok(Self(t))
    }

    /// The 16 raw bytes of an `LC_UUID` load command.
    pub fn from_bytes(b: [u8; 16]) -> Self {
        let h: String = b.iter().map(|x| format!("{x:02X}")).collect();
        Self(format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BaselineUuid {
    type Error = PatchChainError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<BaselineUuid> for String {
    fn from(u: BaselineUuid) -> Self {
        u.0
    }
}

impl fmt::Display for BaselineUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One link of the chain, sealed into the authenticated metadata of a hot-patch envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchChainMeta {
    /// The installed build this patch was compiled against.
    pub baseline_uuid: BaselineUuid,
    /// This patch's generation (`>= 1`). Generations only grow, across baselines too; a chain may
    /// skip some (a compile that failed or was superseded used one).
    #[serde(rename = "gen")]
    pub generation: u64,
    /// The generation this patch extends: `0` for the first patch on a baseline.
    pub parent_gen: u64,
    /// SHA-256 of the signed dylib, 64 lower-case hex digits.
    pub patch_sha256: String,
}

impl PatchChainMeta {
    pub fn validate(&self) -> Result<(), PatchChainError> {
        if self.generation == 0 {
            return Err(err("patch generation must be at least 1"));
        }
        if self.parent_gen >= self.generation {
            return Err(err(format!(
                "patch generation {} must be above its parent {}",
                self.generation, self.parent_gen
            )));
        }
        let sha = &self.patch_sha256;
        if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(err(format!(
                "patch_sha256 must be 64 lower-case hex digits (got '{sha}')"
            )));
        }
        Ok(())
    }
}

/// What a `.dev` app reports about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceState {
    pub schema_version: u32,
    /// Random per install; a delete and reinstall gives a new one, an in-place upgrade keeps it.
    pub install_id: String,
    /// Random per process launch.
    pub process_epoch: String,
    /// `LC_UUID` of the running main executable.
    pub baseline_uuid: BaselineUuid,
    /// Generation of the last patch this process has loaded and rebound (`0`: none). It moves
    /// only after `dlopen` and the rebind succeed, never when an envelope is merely received.
    pub applied_gen: u64,
    pub foreground: bool,
    /// The process loaded a patch outside the chain (a plain `xcloom tunnel push-dylib`), so
    /// `applied_gen` no longer describes the code it runs.
    #[serde(default)]
    pub foreign_patches: bool,
    /// Per-repackage build nonce stamped into `.dev` `Info.plist` (`XCLoomBundleBuildId`), so a
    /// resource-only full OTA whose Mach-O `LC_UUID` did not change is still distinguished from
    /// the previously installed bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_build_id: Option<String>,
}

impl DeviceState {
    /// Parse a reported state. Fails closed on any schema version other than
    /// [`DEVICE_STATE_SCHEMA_VERSION`] and on empty identifiers.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, PatchChainError> {
        let state: Self = serde_json::from_value(value.clone())
            .map_err(|e| err(format!("device_state is malformed: {e}")))?;
        state.validate()?;
        Ok(state)
    }

    pub fn validate(&self) -> Result<(), PatchChainError> {
        if self.schema_version != DEVICE_STATE_SCHEMA_VERSION {
            return Err(err(format!(
                "device_state schema_version {} is not supported (this host reads {})",
                self.schema_version, DEVICE_STATE_SCHEMA_VERSION
            )));
        }
        for (name, v) in [
            ("install_id", &self.install_id),
            ("process_epoch", &self.process_epoch),
        ] {
            if v.trim().is_empty() || v.len() > 64 {
                return Err(err(format!(
                    "device_state {name} must be 1 to 64 characters"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "patch_chain_tests.rs"]
mod tests;
