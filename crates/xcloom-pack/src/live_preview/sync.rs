//! Level-triggered hot-patch delivery for `xcloom preview --live`.
//!
//! The host keeps the chain of patches it wants applied to one installed build
//! ([`DesiredChain`]); the device reports the generation it has actually loaded
//! ([`DeviceState::applied_gen`]). [`reconcile`] compares the two each time either changes and
//! says what to send. Nothing is inferred from a relay cursor or from a push having left the
//! host: a patch counts as applied only when the device says so, so a dropped envelope, a
//! failed chunk download, or a process the system killed shows up as a device that is behind,
//! and the missing links are sent again, in order.
//!
//! A patch links against the ones before it (new Swift files join the host's hot index once
//! the device loads them), so a device that is behind gets every link after the one it has,
//! not only the newest. The chain is bounded ([`SyncPolicy::max_chain_len`],
//! [`SyncPolicy::max_chain_bytes`]): no patch is ever unloaded on the device, so past the bound
//! the next change becomes a full `.dev` rebuild, which starts a new, empty chain.
//!
//! Pure: no I/O and no clock; the caller passes `now_ms` from a monotonic clock.

use serde::{Deserialize, Serialize};
use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, DeviceState, PatchChainMeta};

/// Most patches one installed build carries before the next change needs a full rebuild.
pub const DEFAULT_MAX_PATCH_CHAIN_LEN: usize = 30;
/// Most patch bytes one installed build carries (256 MiB).
pub const DEFAULT_MAX_PATCH_CHAIN_BYTES: u64 = 256 * 1024 * 1024;
/// Sends of the same missing links before the session reports a delivery failure.
pub const DEFAULT_MAX_DELIVERY_ATTEMPTS: u32 = 5;
pub const DEFAULT_RETRY_BASE_MS: u64 = 1_000;
pub const DEFAULT_RETRY_MAX_MS: u64 = 15_000;

/// Bounds for [`reconcile`] and [`DesiredChain::plan_append`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPolicy {
    pub max_chain_len: usize,
    pub max_chain_bytes: u64,
    pub max_delivery_attempts: u32,
    pub retry_base_ms: u64,
    pub retry_max_ms: u64,
}

impl Default for SyncPolicy {
    fn default() -> Self {
        Self {
            max_chain_len: DEFAULT_MAX_PATCH_CHAIN_LEN,
            max_chain_bytes: DEFAULT_MAX_PATCH_CHAIN_BYTES,
            max_delivery_attempts: DEFAULT_MAX_DELIVERY_ATTEMPTS,
            retry_base_ms: DEFAULT_RETRY_BASE_MS,
            retry_max_ms: DEFAULT_RETRY_MAX_MS,
        }
    }
}

impl SyncPolicy {
    /// Wait before send number `attempts + 1` of the same links: `base * 2^(attempts-1)`, capped.
    pub fn retry_delay_ms(&self, attempts: u32) -> u64 {
        if attempts == 0 {
            return 0;
        }
        let factor = 1u64
            .checked_shl(attempts.saturating_sub(1).min(63))
            .unwrap_or(u64::MAX);
        self.retry_base_ms
            .saturating_mul(factor)
            .min(self.retry_max_ms)
    }
}

/// One patch in a [`DesiredChain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainLink {
    #[serde(rename = "gen")]
    pub generation: u64,
    pub parent_gen: u64,
    pub patch_sha256: String,
    pub bytes: u64,
}

/// Why a patch cannot join the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainRefusal {
    /// The chain is at its length or byte bound.
    Full { len: usize, bytes: u64 },
    /// The generation does not grow past the chain's last one.
    StaleGeneration { generation: u64, latest: u64 },
}

impl ChainRefusal {
    /// The `needs_full_ota` reason for a refusal.
    pub fn reason(&self) -> String {
        match self {
            Self::Full { len, bytes } => format!(
                "patch_chain_limit: this install already carries {len} hot patches ({bytes} bytes); a full .dev rebuild starts a new chain"
            ),
            Self::StaleGeneration { generation, latest } => format!(
                "patch generation {generation} does not follow the chain's latest {latest}"
            ),
        }
    }
}

/// The patches the host wants applied, in order, to the build named by `baseline_uuid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredChain {
    pub baseline_uuid: BaselineUuid,
    pub links: Vec<ChainLink>,
}

impl DesiredChain {
    pub fn new(baseline_uuid: BaselineUuid) -> Self {
        Self {
            baseline_uuid,
            links: Vec::new(),
        }
    }

    /// Generation of the last link, `0` when empty.
    pub fn latest_gen(&self) -> u64 {
        self.links.last().map_or(0, |l| l.generation)
    }

    pub fn total_bytes(&self) -> u64 {
        self.links.iter().map(|l| l.bytes).sum()
    }

    /// The link a new patch of `bytes` with `generation` would get, or why it cannot join.
    pub fn plan_append(
        &self,
        generation: u64,
        patch_sha256: &str,
        bytes: u64,
        policy: &SyncPolicy,
    ) -> Result<PatchChainMeta, ChainRefusal> {
        let latest = self.latest_gen();
        if generation <= latest {
            return Err(ChainRefusal::StaleGeneration { generation, latest });
        }
        let total = self.total_bytes();
        if self.links.len() >= policy.max_chain_len
            || total.saturating_add(bytes) > policy.max_chain_bytes
        {
            return Err(ChainRefusal::Full {
                len: self.links.len(),
                bytes: total,
            });
        }
        Ok(PatchChainMeta {
            baseline_uuid: self.baseline_uuid.clone(),
            generation,
            parent_gen: latest,
            patch_sha256: patch_sha256.to_string(),
        })
    }

    /// Append a link planned by [`Self::plan_append`] on this same chain.
    pub fn append(&mut self, meta: &PatchChainMeta, bytes: u64) {
        debug_assert_eq!(meta.parent_gen, self.latest_gen());
        debug_assert_eq!(meta.baseline_uuid, self.baseline_uuid);
        self.links.push(ChainLink {
            generation: meta.generation,
            parent_gen: meta.parent_gen,
            patch_sha256: meta.patch_sha256.clone(),
            bytes,
        });
    }

    /// The links after `applied_gen`, or `None` when the chain does not contain it (and it is
    /// not `0`): the device runs patches this host does not know.
    pub fn suffix_after(&self, applied_gen: u64) -> Option<&[ChainLink]> {
        if applied_gen == 0 {
            return Some(&self.links);
        }
        let idx = self
            .links
            .iter()
            .position(|l| l.generation == applied_gen)?;
        Some(&self.links[idx + 1..])
    }

    /// Drop `generation` and every link after it: the device refused to load it, and the links
    /// after it were built on top of it. Their edits are still unapplied in the source tree, so
    /// the next patch compiles them again.
    pub fn drop_from(&mut self, generation: u64) {
        self.links.retain(|l| l.generation < generation);
    }

    /// The envelope metadata for `link`.
    pub fn meta(&self, link: &ChainLink) -> PatchChainMeta {
        PatchChainMeta {
            baseline_uuid: self.baseline_uuid.clone(),
            generation: link.generation,
            parent_gen: link.parent_gen,
            patch_sha256: link.patch_sha256.clone(),
        }
    }
}

/// Sends of one gap (the device at `from_gen`, the chain at `to_gen`, in one process).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAttempts {
    pub from_gen: u64,
    pub to_gen: u64,
    pub process_epoch: String,
    pub attempts: u32,
    pub last_attempt_ms: u64,
}

impl DeliveryAttempts {
    /// Record one more send for the gap `device` and `desired` have now. A different gap (the
    /// device moved, the chain grew, the app restarted) starts counting from one again.
    pub fn record(
        prev: Option<&Self>,
        device: &DeviceState,
        desired: &DesiredChain,
        now_ms: u64,
    ) -> Self {
        let to_gen = desired.latest_gen();
        let attempts = match prev {
            Some(p) if p.is_same_gap(device, to_gen) => p.attempts.saturating_add(1),
            _ => 1,
        };
        Self {
            from_gen: device.applied_gen,
            to_gen,
            process_epoch: device.process_epoch.clone(),
            attempts,
            last_attempt_ms: now_ms,
        }
    }

    fn is_same_gap(&self, device: &DeviceState, to_gen: u64) -> bool {
        self.from_gen == device.applied_gen
            && self.to_gen == to_gen
            && self.process_epoch == device.process_epoch
    }
}

/// Why the device cannot catch up with hot patches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullOtaNeed {
    /// The device runs a different build than the one the chain was compiled against.
    BaselineMismatch {
        device: BaselineUuid,
        desired: BaselineUuid,
    },
    /// The device has loaded a patch this host does not have.
    UnknownAppliedGen { applied_gen: u64, latest_gen: u64 },
    /// The device loaded a patch outside any chain; what it runs is unknown.
    ForeignPatches,
}

impl FullOtaNeed {
    pub fn reason(&self) -> String {
        match self {
            Self::BaselineMismatch { device, desired } => format!(
                "baseline_mismatch: the device runs build {device}, hot patches are built for {desired}"
            ),
            Self::UnknownAppliedGen {
                applied_gen,
                latest_gen,
            } => format!(
                "chain_diverged: the device has patch {applied_gen} loaded, which this host's chain (latest {latest_gen}) does not contain"
            ),
            Self::ForeignPatches => "foreign_patches: the app loaded a patch pushed outside this session (`xcloom tunnel push-dylib`); a reinstall gives a known starting point".to_string(),
        }
    }
}

/// What [`reconcile`] says to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncAction {
    /// The device has every link.
    InSync,
    /// No state reported yet.
    WaitForDevice,
    /// The app is in the background and cannot load patches; wait for it to come back.
    WaitForForeground,
    /// Send these links, in order.
    Send { links: Vec<PatchChainMeta> },
    /// The last send of this gap is recent; reconcile again at `at_ms`.
    RetryAt { at_ms: u64 },
    /// Hot patches cannot bring this device up to date.
    NeedsFullOta(FullOtaNeed),
    /// The gap starting at `generation` was sent `attempts` times without the device loading it.
    DeliveryFailed { generation: u64, attempts: u32 },
}

/// Decide what the device needs, from what the host wants (`desired`), what the device last
/// reported (`reported`), and the sends of the current gap so far (`attempts`).
pub fn reconcile(
    desired: &DesiredChain,
    reported: Option<&DeviceState>,
    attempts: Option<&DeliveryAttempts>,
    policy: &SyncPolicy,
    now_ms: u64,
) -> SyncAction {
    let Some(device) = reported else {
        return SyncAction::WaitForDevice;
    };
    if device.baseline_uuid != desired.baseline_uuid {
        return SyncAction::NeedsFullOta(FullOtaNeed::BaselineMismatch {
            device: device.baseline_uuid.clone(),
            desired: desired.baseline_uuid.clone(),
        });
    }
    if device.foreign_patches {
        return SyncAction::NeedsFullOta(FullOtaNeed::ForeignPatches);
    }
    let Some(missing) = desired.suffix_after(device.applied_gen) else {
        return SyncAction::NeedsFullOta(FullOtaNeed::UnknownAppliedGen {
            applied_gen: device.applied_gen,
            latest_gen: desired.latest_gen(),
        });
    };
    let Some(first) = missing.first() else {
        return SyncAction::InSync;
    };
    if !device.foreground {
        return SyncAction::WaitForForeground;
    }
    if let Some(a) = attempts.filter(|a| a.is_same_gap(device, desired.latest_gen())) {
        if a.attempts >= policy.max_delivery_attempts {
            return SyncAction::DeliveryFailed {
                generation: first.generation,
                attempts: a.attempts,
            };
        }
        let at_ms = a
            .last_attempt_ms
            .saturating_add(policy.retry_delay_ms(a.attempts));
        if now_ms < at_ms {
            return SyncAction::RetryAt { at_ms };
        }
    }
    SyncAction::Send {
        links: missing.iter().map(|l| desired.meta(l)).collect(),
    }
}

#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;
