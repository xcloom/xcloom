//! Security capabilities of one build, split by concern.
//!
//! `untrusted_pr` used to decide four separate things at once: whether the build may write
//! shared caches, whether repository code (hooks, Run Scripts, SwiftPM plugins and macros) may
//! run, whether hosted-VM policies apply, and whether the VM may be kept for the tenant's next
//! build. A Hosted Beta build of a tenant's own repository needs hooks locked on some workers
//! but must still publish to its SwiftPM and Direct-CAS namespaces, so the four are separate
//! fields here.
//!
//! Local CLI builds derive the capabilities from `--untrusted-pr` (all strict or all open).
//! Remote jobs derive them from the claim payload in the remote runner, the one place that
//! reads the server's trust fields.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct JobSecurityCapabilities {
    /// Never write shared SwiftPM (`checkouts-v1`, worktree snapshots) or Direct-CAS
    /// namespaces; local cache directories move under `untrusted/`.
    pub read_only_cache: bool,
    /// Never run `.xcloom.json` shell hooks, Run Scripts, SwiftPM plugins or macros,
    /// non-allowlisted build flags, or hybrid delegation; repository config and host signing
    /// material are not consulted.
    pub lock_hooks_and_plugins: bool,
    /// Authenticated Hosted Beta own-repo build in a disposable compile-only VM.
    pub hosted_ephemeral_vm: bool,
    /// The job may leave its workspace and DerivedData for the same tenant's next build on
    /// this VM.
    pub reusable_vm: bool,
}

impl JobSecurityCapabilities {
    /// Capabilities of a local CLI build: `--untrusted-pr` makes every cache and repository
    /// input strict, as it always has.
    pub fn from_local_flags(untrusted_pr: bool, hosted_ephemeral_vm: bool) -> Self {
        Self {
            read_only_cache: untrusted_pr,
            lock_hooks_and_plugins: untrusted_pr,
            hosted_ephemeral_vm,
            reusable_vm: false,
        }
    }

    /// Legacy `untrusted_pr` meaning: any input of this build is untrusted. Used for the
    /// decisions that never had a narrower owner (repository config, signing material,
    /// project confinement, trace scoping).
    pub fn untrusted_source(&self) -> bool {
        self.read_only_cache || self.lock_hooks_and_plugins
    }

    /// Repository hooks, Run Scripts, plugins and macros may run.
    pub fn allows_repo_code(&self) -> bool {
        !self.lock_hooks_and_plugins
    }
}

#[cfg(test)]
#[path = "job_capabilities/tests.rs"]
mod tests;
