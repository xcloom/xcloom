//! The full `.dev` reinstall of `xcloom preview --live`, from build to the device running it.
//!
//! A rebuild is done only when the phone runs the new build: the device reconnects and reports
//! the new executable's `LC_UUID` as its baseline. Publishing an OTA link, or the device opening
//! the install prompt, are steps on the way and are reported as such. A device that never
//! installs ends in [`OtaFailPhase::InstallTimeout`], and still moves to `Installed` if it
//! installs later.
//!
//! Which changes a rebuild carries is the scheduler's business (it re-queues them when the build
//! or the publish fails); this machine only tracks the install. Pure: no I/O, no clock.

use serde::{Deserialize, Serialize};
use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, DeviceState};

/// How long a published build may wait for the device to install it before the session says so.
pub const DEFAULT_INSTALL_TIMEOUT_MS: u64 = 15 * 60 * 1_000;

/// Where a full reinstall stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtaFailPhase {
    /// The rebuild failed.
    Build,
    /// The build succeeded but the OTA link could not be published.
    Publish,
    /// The OTA link is live but the device did not take the install prompt.
    Notify,
    /// The device did not install the published build in time.
    InstallTimeout,
}

/// A published build the device has not installed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInstall {
    pub new_baseline_uuid: BaselineUuid,
    pub new_bundle_build_id: Option<String>,
    pub manifest_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FullOtaState {
    #[default]
    Idle,
    Building {
        epoch: u64,
    },
    /// The OTA link is live; the device has not acknowledged the install prompt yet.
    Published {
        epoch: u64,
        pending: PendingInstall,
        since_ms: u64,
    },
    /// The device opened the install prompt.
    Prompted {
        pending: PendingInstall,
        since_ms: u64,
    },
    /// The device reported the new build as its baseline.
    Installed {
        install_id: String,
        baseline_uuid: BaselineUuid,
        bundle_build_id: Option<String>,
    },
    /// `pending` is set when a build is still published and installing it would finish the job.
    Failed {
        phase: OtaFailPhase,
        reason: String,
        pending: Option<PendingInstall>,
    },
}

impl FullOtaState {
    /// The published build waiting to be installed, if any.
    pub fn pending_install(&self) -> Option<&PendingInstall> {
        match self {
            Self::Published { pending, .. } | Self::Prompted { pending, .. } => Some(pending),
            Self::Failed { pending, .. } => pending.as_ref(),
            Self::Idle | Self::Building { .. } | Self::Installed { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullOtaEvent {
    BuildStarted {
        epoch: u64,
    },
    /// The rebuild or the publish of `epoch` failed.
    BuildFailed {
        epoch: u64,
        phase: OtaFailPhase,
        reason: String,
    },
    Published {
        epoch: u64,
        new_baseline_uuid: BaselineUuid,
        new_bundle_build_id: Option<String>,
        manifest_url: String,
    },
    /// Whether the device acknowledged the install prompt.
    PromptResult {
        result: Result<(), String>,
    },
    DeviceReported(DeviceState),
    Tick,
}

/// The `ota_state` names of the `--json` event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtaStateName {
    Building,
    Published,
    Prompted,
    Installed,
    Failed,
}

/// One `ota_state` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaStateUpdate {
    pub state: OtaStateName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_baseline_uuid: Option<BaselineUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_bundle_build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<OtaFailPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl OtaStateUpdate {
    fn of(state: OtaStateName) -> Self {
        Self {
            state,
            new_baseline_uuid: None,
            new_bundle_build_id: None,
            manifest_url: None,
            phase: None,
            reason: None,
        }
    }

    fn with_pending(mut self, p: &PendingInstall) -> Self {
        self.new_baseline_uuid = Some(p.new_baseline_uuid.clone());
        self.new_bundle_build_id = p.new_bundle_build_id.clone();
        self.manifest_url = Some(p.manifest_url.clone());
        self
    }

    fn failed(phase: OtaFailPhase, reason: &str, pending: Option<&PendingInstall>) -> Self {
        let mut u = Self::of(OtaStateName::Failed);
        if let Some(p) = pending {
            u = u.with_pending(p);
        }
        u.phase = Some(phase);
        u.reason = Some(reason.to_string());
        u
    }
}

/// What a transition asks the session to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullOtaEffect {
    Emit(OtaStateUpdate),
    /// The device runs the new build: start a new, empty patch chain for it and count the
    /// reinstall as a success.
    Installed {
        baseline_uuid: BaselineUuid,
        install_id: String,
    },
}

/// Advance the install tracker by one event.
pub fn step(
    state: FullOtaState,
    event: FullOtaEvent,
    install_timeout_ms: u64,
    now_ms: u64,
) -> (FullOtaState, Vec<FullOtaEffect>) {
    use FullOtaEvent as E;
    use FullOtaState as S;
    let mut out = Vec::new();
    let next = match (state, event) {
        // A new rebuild supersedes whatever was published before.
        (_, E::BuildStarted { epoch }) => {
            out.push(FullOtaEffect::Emit(OtaStateUpdate::of(
                OtaStateName::Building,
            )));
            S::Building { epoch }
        }
        (
            S::Building { epoch },
            E::BuildFailed {
                epoch: e,
                phase,
                reason,
            },
        ) if e == epoch => {
            out.push(FullOtaEffect::Emit(OtaStateUpdate::failed(
                phase, &reason, None,
            )));
            S::Failed {
                phase,
                reason,
                pending: None,
            }
        }
        (
            S::Building { epoch },
            E::Published {
                epoch: e,
                new_baseline_uuid,
                new_bundle_build_id,
                manifest_url,
            },
        ) if e == epoch => {
            let pending = PendingInstall {
                new_baseline_uuid,
                new_bundle_build_id,
                manifest_url,
            };
            out.push(FullOtaEffect::Emit(
                OtaStateUpdate::of(OtaStateName::Published).with_pending(&pending),
            ));
            S::Published {
                epoch,
                pending,
                since_ms: now_ms,
            }
        }
        (S::Published { pending, .. }, E::PromptResult { result: Ok(()) }) => {
            out.push(FullOtaEffect::Emit(
                OtaStateUpdate::of(OtaStateName::Prompted).with_pending(&pending),
            ));
            S::Prompted {
                pending,
                since_ms: now_ms,
            }
        }
        (
            S::Published { pending, .. },
            E::PromptResult {
                result: Err(reason),
            },
        ) => {
            out.push(FullOtaEffect::Emit(OtaStateUpdate::failed(
                OtaFailPhase::Notify,
                &reason,
                Some(&pending),
            )));
            S::Failed {
                phase: OtaFailPhase::Notify,
                reason,
                pending: Some(pending),
            }
        }
        (state, E::DeviceReported(device))
            if state.pending_install().is_some_and(|p| {
                p.new_baseline_uuid == device.baseline_uuid
                    && p.new_bundle_build_id
                        .as_deref()
                        .is_none_or(|want| device.bundle_build_id.as_deref() == Some(want))
            }) =>
        {
            let baseline_uuid = device.baseline_uuid;
            let mut u = OtaStateUpdate::of(OtaStateName::Installed);
            u.new_baseline_uuid = Some(baseline_uuid.clone());
            u.new_bundle_build_id = device.bundle_build_id.clone();
            out.push(FullOtaEffect::Emit(u));
            out.push(FullOtaEffect::Installed {
                baseline_uuid: baseline_uuid.clone(),
                install_id: device.install_id.clone(),
            });
            S::Installed {
                install_id: device.install_id,
                baseline_uuid,
                bundle_build_id: device.bundle_build_id,
            }
        }
        (
            S::Published {
                pending, since_ms, ..
            },
            E::Tick,
        )
        | (S::Prompted { pending, since_ms }, E::Tick)
            if now_ms.saturating_sub(since_ms) >= install_timeout_ms =>
        {
            let reason = format!(
                "the device has not installed build {} after {} s; open the install link on the phone",
                pending.new_baseline_uuid,
                install_timeout_ms / 1_000
            );
            out.push(FullOtaEffect::Emit(OtaStateUpdate::failed(
                OtaFailPhase::InstallTimeout,
                &reason,
                Some(&pending),
            )));
            S::Failed {
                phase: OtaFailPhase::InstallTimeout,
                reason,
                pending: Some(pending),
            }
        }
        // Anything else (a late result for a superseded epoch, a report of the old build, a tick
        // inside the window) changes nothing.
        (state, _) => state,
    };
    (next, out)
}

#[cfg(test)]
#[path = "full_ota_tests.rs"]
mod tests;
