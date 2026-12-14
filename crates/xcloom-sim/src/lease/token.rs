//! Lease ownership: every lease record carries a random token, and [`may_use`] is the one place
//! that decides whether a caller may use, renew, release, or transfer a lease.
//!
//! Rules:
//! - A caller holding the record's token is its owner.
//! - Without a token, a caller is the owner only when the lease is bound to an owner process
//!   (`owner_pid != 0`) and that process is the caller or one of the caller's ancestors.
//! - A TTL-only lease (`owner_pid == 0`) has no owner process to compare against, so it can only
//!   be used, renewed, or released with its token.
//! - A guard lease (held by a running `matrix`, `diff-ui`, `smoke`, or daemon command) is also
//!   token-only: another call from the same process tree must not take it over.
//! - A record that is missing, expired, or whose owner exited is free.

use super::{generate_lease_id, parent_pid_of, LeaseState, SimLease};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Version of the lease record layout. `0` means the record predates tokens; `3` requires a
/// captured `boot_token` on every committed `booted_by_xcloom` lease (failing closed otherwise).
pub const LEASE_RECORD_SCHEMA: u32 = 3;

/// Environment variable a lease holder can set instead of passing `--lease-token`.
pub const ENV_SIM_LEASE_TOKEN: &str = "XCLOOM_SIM_LEASE_TOKEN";

/// Random 128-bit hex token handed to whoever acquired a lease (`sim lease --json` -> `token`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseToken(String);

impl LeaseToken {
    pub fn generate() -> Self {
        Self(generate_lease_id())
    }

    /// Parse a token passed on the command line, in MCP arguments, or in the environment.
    pub fn parse(raw: &str) -> Result<Self> {
        let t = raw.trim();
        if t.is_empty() {
            bail!("lease token is empty");
        }
        if t.len() > 128 || !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            bail!("lease token '{t}' is malformed (expected the hex `token` printed by `xcloom sim lease --json`)");
        }
        Ok(Self(t.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for LeaseToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who is asking to use a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// The caller presented a lease token.
    Token(LeaseToken),
    /// The caller presented no token; it is identified by its own process id.
    Pid(u32),
}

impl Caller {
    /// `explicit` token (flag or MCP argument), else `XCLOOM_SIM_LEASE_TOKEN`, else the current
    /// process.
    pub fn resolve(explicit: Option<&str>) -> Result<Self> {
        let env = std::env::var(ENV_SIM_LEASE_TOKEN).ok();
        Self::resolve_with(explicit, env.as_deref(), std::process::id())
    }

    pub fn resolve_with(explicit: Option<&str>, env: Option<&str>, pid: u32) -> Result<Self> {
        if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return LeaseToken::parse(raw).map(Self::Token);
        }
        if let Some(raw) = env.map(str::trim).filter(|s| !s.is_empty()) {
            return LeaseToken::parse(raw)
                .map(Self::Token)
                .map_err(|e| anyhow::anyhow!("{ENV_SIM_LEASE_TOKEN}: {e:#}"));
        }
        Ok(Self::Pid(pid))
    }

    /// The caller to remember after `may_use` returned [`Decision::Owner`] for `lease`: the
    /// record's own token when it has one, so later renew/release calls match this exact lease and
    /// never a replacement written by the same owner process.
    pub fn pinned_to(&self, lease: &SimLease) -> Self {
        if lease.token.is_empty() {
            self.clone()
        } else {
            Self::Token(lease.token.clone())
        }
    }

    pub fn token(&self) -> Option<&LeaseToken> {
        match self {
            Self::Token(t) => Some(t),
            Self::Pid(_) => None,
        }
    }
}

/// Outcome of [`may_use`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The caller holds this lease.
    Owner,
    /// Someone else holds an active lease; `owner` describes who, for error messages.
    Foreign { owner: String },
    /// No active lease: missing, expired, or its owner process exited.
    Free,
}

impl Decision {
    pub fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }
}

/// The single ownership check for simulator leases. See the module docs for the rules.
pub fn may_use(lease: Option<&SimLease>, caller: &Caller, now: u64) -> Decision {
    may_use_with(lease, caller, now, is_pid_self_or_ancestor_of)
}

pub(crate) fn may_use_with<F>(
    lease: Option<&SimLease>,
    caller: &Caller,
    now: u64,
    is_self_or_ancestor_of: F,
) -> Decision
where
    F: Fn(u32, u32) -> bool,
{
    let Some(lease) = lease else {
        return Decision::Free;
    };
    if lease.state_at(now) != LeaseState::Active {
        return Decision::Free;
    }
    match caller {
        Caller::Token(t) => {
            if !lease.token.is_empty() && lease.token == *t {
                Decision::Owner
            } else {
                Decision::Foreign {
                    owner: describe_owner(lease),
                }
            }
        }
        Caller::Pid(pid) => {
            if lease.owner_pid != 0
                && lease.guard.is_none()
                && is_self_or_ancestor_of(lease.owner_pid, *pid)
            {
                Decision::Owner
            } else {
                Decision::Foreign {
                    owner: describe_owner(lease),
                }
            }
        }
    }
}

/// Human description of who holds `lease`, used in `Decision::Foreign`.
pub fn describe_owner(lease: &SimLease) -> String {
    if lease.owner_pid == 0 {
        "a TTL-only lease (no owner process; use it with its token via --lease-token or XCLOOM_SIM_LEASE_TOKEN)".to_string()
    } else if lease.guard.is_some() {
        format!(
            "a running XCLoom command (pid {}; matrix, diff-ui, smoke, or the simulator daemon)",
            lease.owner_pid
        )
    } else {
        format!("owner pid {}", lease.owner_pid)
    }
}

/// Error code for a caller refused a lease someone else holds.
pub const SIMULATOR_LEASED: &str = "simulator_leased";

/// A caller was refused a lease someone else holds (code [`SIMULATOR_LEASED`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignLeaseError {
    pub udid: String,
    pub owner: String,
    pub action: String,
}

impl fmt::Display for ForeignLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&foreign_lease_message(
            &self.udid,
            &self.action,
            &self.owner,
        ))
    }
}

impl std::error::Error for ForeignLeaseError {}

/// Error text for a caller that was refused a lease held by `owner`.
pub fn foreign_lease_message(udid: &str, action: &str, owner: &str) -> String {
    format!(
        "simulator {udid} is leased by {owner}; refusing to {action} it. Pass the lease's token with --lease-token <token> (or XCLOOM_SIM_LEASE_TOKEN) if you hold it, or lease a different simulator"
    )
}

/// `true` when `target` is `start` or one of its ancestors within 16 parent hops.
pub fn is_pid_self_or_ancestor_of(target: u32, start: u32) -> bool {
    is_pid_self_or_ancestor_of_with(target, start, parent_pid_of)
}

pub(crate) fn is_pid_self_or_ancestor_of_with<F>(target: u32, start: u32, parent_of: F) -> bool
where
    F: Fn(u32) -> Option<u32>,
{
    // `launchd` (pid 1) is everyone's ancestor; it never owns a lease.
    if target <= 1 || start == 0 {
        return false;
    }
    if target == start {
        return true;
    }
    let mut cur = start;
    for _ in 0..16 {
        if cur <= 1 {
            break;
        }
        let Some(ppid) = parent_of(cur) else {
            break;
        };
        if ppid == target {
            return true;
        }
        if ppid == cur {
            break;
        }
        cur = ppid;
    }
    false
}

#[cfg(test)]
#[path = "token_tests.rs"]
mod tests;
