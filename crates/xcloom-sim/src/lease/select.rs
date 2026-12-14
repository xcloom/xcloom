//! Device query matching, priority tiering, claim classification, and shutdown candidate selection.

use super::reaper::{
    allow_missing_boot_token, decide_boot_token_shutdown, BootTokenShutdownDecision,
};
use super::record::{ActiveBootSlot, GuardedLease, LeaseState, SimLease};
use super::{may_use, Caller, Decision, LeaseToken};
use crate::boot::{
    normalize_simctl_runtime_key, runtime_sort_version, AppSlimPlan, SimulatorDevice,
};
use anyhow::Result;
use std::collections::BTreeMap;

/// What to lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRequest {
    /// `any` / `iphone` / `iphone-pro` / `iphone-duo` / `ipad` / empty, an exact UDID or name,
    /// or a name / device-type / platform substring.
    pub device_query: String,
    /// Optional runtime filter (e.g. `"27.3"`, `"iOS.27.3"`, `"iOS-27-3"`, `"27"`, or `"latest"`).
    pub runtime_filter: Option<String>,
    /// Optional minimum OS version floor (e.g. `"27.0"`, `"27.3"`).
    pub min_os: Option<String>,
    /// Process whose exit ends the lease; `None` = TTL-only lease.
    pub owner_pid: Option<u32>,
    pub ttl_secs: u64,
    /// Allow leasing a device someone else already booted. XCLoom never shuts an adopted device down.
    pub adopt_booted: bool,
    /// Slim background daemons when XCLoom boots the device.
    pub slim: bool,
    /// Optional app-aware / policy-customized slimming plan used when XCLoom boots the device.
    pub slim_plan: Option<AppSlimPlan>,
    /// Seconds to wait with bounded backoff when the pool or cold-boot storm gate is busy
    /// (`0` = fail immediately without waiting).
    pub wait_secs: u64,
    /// Token of a lease the caller already holds (`--lease-token`): an active lease with this
    /// token is renewed in place instead of being treated as busy.
    pub token: Option<LeaseToken>,
}

impl LeaseRequest {
    pub fn new(device_query: &str, owner_pid: Option<u32>, ttl_secs: u64) -> Self {
        Self {
            device_query: device_query.to_string(),
            runtime_filter: None,
            min_os: None,
            owner_pid,
            ttl_secs,
            adopt_booted: false,
            slim: true,
            slim_plan: None,
            wait_secs: 0,
            token: None,
        }
    }

    /// The [`Caller`] that may renew an existing lease through this request: its token, else the
    /// requesting owner process.
    fn caller(&self) -> Option<Caller> {
        match (&self.token, self.owner_pid) {
            (Some(t), _) => Some(Caller::Token(t.clone())),
            (None, Some(pid)) if pid != 0 => Some(Caller::Pid(pid)),
            _ => None,
        }
    }
}

/// How a candidate device can be leased (lower rank = preferred).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// The caller already holds a live lease on it.
    Renew { booted_by_xcloom: bool, slim: bool },
    /// XCLoom booted it for an earlier lease that has since lapsed; still running.
    TakeOverXcloomBooted { slim: bool },
    /// Shut down: XCLoom boots it.
    Boot,
    /// Shut down under someone else's lease that [`lease_outlived_its_simulator`]: XCLoom takes
    /// the lease over and boots it. Ranked after a free device, so a request any of several
    /// devices can serve leaves another project's kept simulator alone.
    BootOverStaleLease,
    /// Booted by someone else; only with `adopt_booted`.
    Adopt,
}

impl Claim {
    fn rank(self) -> u8 {
        match self {
            Claim::Renew { .. } => 0,
            Claim::TakeOverXcloomBooted { .. } => 1,
            Claim::Boot => 2,
            Claim::BootOverStaleLease => 3,
            Claim::Adopt => 4,
        }
    }
}

pub(crate) enum Verdict {
    Ok(Claim),
    Busy,
    Foreign,
    Transitioning,
    /// Booted slim by XCLoom (the caller's own lease or a lapsed one) while the request asks
    /// for `--stock`: a booted device cannot switch to stock, so it waits for a shutdown.
    SlimOnly,
}

/// Whether an active lease someone else holds guards nothing any more, so a new lease may take
/// the device over at once instead of waiting out the TTL: a TTL-only pool lease (no owner
/// process, no guard; what `xcloom run --keep-sim` and `sim lease --ttl-only` leave behind)
/// whose simulator is `Shutdown` in a device inventory taken after the lease was last written
/// (for example shut down with `simctl` or by a reboot). A lease bound to a live process, a guard
/// lease, a device in any other state, and a lease written at or after the inventory (a boot
/// that may have finished since) are never taken.
pub(crate) fn lease_outlived_its_simulator(
    lease: &SimLease,
    device_state: &str,
    inventory_at_secs: u64,
) -> bool {
    lease.guard.is_none()
        && lease.owner_pid == 0
        && device_state.eq_ignore_ascii_case("Shutdown")
        && lease
            .heartbeat_at_epoch_secs
            .max(lease.acquired_at_epoch_secs)
            < inventory_at_secs
}

/// `inventory_at_secs`: when the device list `d` comes from was taken (before `now_secs`).
/// `live_boot_tokens`: uppercase UDID -> live `launchd_sim` boot token for `Booted` devices that
/// have an on-disk `booted_by_xcloom` pool lease with a recorded `boot_token`.
pub(crate) fn classify_device(
    d: &SimulatorDevice,
    leases: &[SimLease],
    active_boot_slots: &[ActiveBootSlot],
    req: &LeaseRequest,
    inventory_at_secs: u64,
    now_secs: u64,
    live_boot_tokens: &BTreeMap<String, String>,
) -> Verdict {
    if active_boot_slots
        .iter()
        .any(|s| s.udid.eq_ignore_ascii_case(&d.udid))
    {
        return Verdict::Transitioning;
    }
    let lease = leases.iter().find(|l| l.udid.eq_ignore_ascii_case(&d.udid));
    if lease.is_some_and(SimLease::shutdown_in_progress) {
        return Verdict::Transitioning;
    }
    if lease.is_some_and(|l| {
        l.state_at(now_secs) != LeaseState::Active
            && l.guard.as_ref().is_some_and(GuardedLease::watchdog_alive)
    }) {
        return Verdict::Transitioning;
    }
    // A stock request is never met by a device that runs slim.
    let slim_mismatch = |l: &SimLease| !req.slim && l.slim;
    if let Some(l) = lease
        && l.state_at(now_secs) == LeaseState::Active
    {
        // A pool request renews only its own lease: by token, or (without a token) when it
        // names the exact owner process of a record that has no token. A record with a
        // token is renewed only with that token: several agents can share one owner process
        // (one `xcloom mcp`, one agent shell), and a second agent must not get the first
        // one's device and token. An ancestor's lease is not renewed here either, because
        // renewing rewrites the owner and the caller would then release it on exit.
        let same_owner = req.caller().is_some_and(|caller| {
            let exact = match &caller {
                Caller::Token(_) => true,
                Caller::Pid(pid) => *pid == l.owner_pid && l.token.is_empty(),
            };
            exact && may_use(Some(l), &caller, now_secs) == Decision::Owner
        });
        return if same_owner && slim_mismatch(l) {
            Verdict::SlimOnly
        } else if same_owner {
            Verdict::Ok(Claim::Renew {
                booted_by_xcloom: l.booted_by_xcloom,
                slim: l.slim,
            })
        } else if lease_outlived_its_simulator(l, &d.state, inventory_at_secs) {
            Verdict::Ok(Claim::BootOverStaleLease)
        } else {
            Verdict::Busy
        };
    }
    if d.state.eq_ignore_ascii_case("Booted") {
        if let Some(l) = lease {
            if l.guard.is_some() {
                // A lapsed guard lease is cleaned up by its watchdog or
                // `reclaim_stale_leases_in_dir`; never take over its booted simulator while
                // cleanup may be running.
                return Verdict::Transitioning;
            }
            if l.booted_by_xcloom {
                let live_tok = live_boot_tokens
                    .get(&d.udid.to_ascii_uppercase())
                    .map(String::as_str);
                if decide_boot_token_shutdown(
                    l.booted_by_xcloom,
                    l.boot_token.as_deref(),
                    live_tok,
                    allow_missing_boot_token(l),
                ) == BootTokenShutdownDecision::Shutdown
                {
                    if slim_mismatch(l) {
                        return Verdict::SlimOnly;
                    }
                    return Verdict::Ok(Claim::TakeOverXcloomBooted { slim: l.slim });
                }
            }
        }
        return if req.adopt_booted {
            Verdict::Ok(Claim::Adopt)
        } else {
            Verdict::Foreign
        };
    }
    if d.state.eq_ignore_ascii_case("Shutdown") {
        return Verdict::Ok(Claim::Boot);
    }
    Verdict::Transitioning
}

/// Returns `true` when `name` matches Apple's standard default simulator naming (`iPhone ...`,
/// `iPad ...`, `Apple Watch ...`, `Apple TV ...`, `Apple Vision ...`) rather than a custom-created
/// or project-specific simulator (e.g. `"Halves Verify 17 Pro"`, `"xcloom-matrix-sim 18 Pro"`).
pub(crate) fn is_standard_apple_sim_name(name: &str) -> bool {
    let t = name.trim();
    t.starts_with("iPhone")
        || t.starts_with("iPad")
        || t.starts_with("Apple Watch")
        || t.starts_with("Apple TV")
        || t.starts_with("Apple Vision")
}

/// Returns a preference score for generic iPhone queries (`"iPhone"`, `"any"`, `"iphone-pro"`)
/// among standard Apple iPhones on the same iOS runtime: newer model generation first, then
/// flagship Pro > Pro Max > standard/Air > `e`/SE/mini.
fn generic_iphone_model_priority(name: &str) -> (u32, u8) {
    let low = name.trim().to_ascii_lowercase();
    let gen_num = low
        .split(|c: char| !c.is_ascii_digit())
        .find_map(|tok| tok.parse::<u32>().ok())
        .unwrap_or(0);
    let tier = if low.contains("pro") && !low.contains("max") {
        4
    } else if low.contains("pro max") {
        3
    } else if low.contains("air") {
        2
    } else if low.contains("se") || low.contains("mini") || low.ends_with('e') {
        0
    } else {
        1
    };
    (gen_num, tier)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GenericFamilyQuery {
    Iphone,
    IphonePro,
    IphoneProMax,
    IphoneAir,
    IphoneSe,
    IphoneDuo,
    Ipad,
    IpadMini,
    IpadPro,
    IpadAir,
}

fn parse_generic_family_query(query: &str) -> Option<GenericFamilyQuery> {
    match query.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "" | "any" | "iphone" => Some(GenericFamilyQuery::Iphone),
        "iphone-pro" | "iphone pro" | "pro" => Some(GenericFamilyQuery::IphonePro),
        "iphone-pro-max" | "iphone pro max" | "pro-max" | "promax" => {
            Some(GenericFamilyQuery::IphoneProMax)
        }
        "iphone-air" | "iphone air" | "air" => Some(GenericFamilyQuery::IphoneAir),
        "iphone-se" | "iphone se" | "se" | "compact" | "compact-se" => {
            Some(GenericFamilyQuery::IphoneSe)
        }
        "iphone-duo" | "iphone duo" | "duo" => Some(GenericFamilyQuery::IphoneDuo),
        "ipad" => Some(GenericFamilyQuery::Ipad),
        "ipad-mini" | "ipad mini" => Some(GenericFamilyQuery::IpadMini),
        "ipad-pro" | "ipad pro" => Some(GenericFamilyQuery::IpadPro),
        "ipad-air" | "ipad air" => Some(GenericFamilyQuery::IpadAir),
        _ => None,
    }
}

pub(super) fn is_generic_family_query(query: &str) -> bool {
    parse_generic_family_query(query).is_some()
}

fn runtime_matches_filter(
    device_runtime: &str,
    filter_raw: &str,
    latest_ver: Option<xcloom_core::toolchain::SemanticVersion>,
) -> bool {
    let trimmed = filter_raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.eq_ignore_ascii_case("latest") {
        return latest_ver.is_none_or(|max_v| runtime_sort_version(device_runtime) == max_v);
    }
    let norm_dev = normalize_simctl_runtime_key(device_runtime).to_ascii_lowercase();
    let norm_flt = normalize_simctl_runtime_key(trimmed).to_ascii_lowercase();
    if norm_dev == norm_flt || norm_dev.starts_with(&format!("{norm_flt}.")) {
        return true;
    }
    // Match version-only filter such as `"27.3"` or `"27"` against `"ios.27.3"` or `"ios.27.2.iphone19.4"`.
    if let Some(idx) = norm_dev.find(|c: char| c.is_ascii_digit()) {
        let ver_tail = &norm_dev[idx..];
        if ver_tail == norm_flt || ver_tail.starts_with(&format!("{norm_flt}.")) {
            return true;
        }
    }
    false
}

fn has_word_boundary_match(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let hay_low = haystack.to_ascii_lowercase();
    let bytes = hay_low.as_bytes();
    let nlen = needle_lower.len();
    let mut start = 0usize;
    while let Some(pos) = hay_low[start..].find(needle_lower) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_idx = abs + nlen;
        let right_ok = right_idx == bytes.len() || !bytes[right_idx].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

pub(crate) fn query_tiers<'a>(
    devs: &'a [SimulatorDevice],
    query: &str,
) -> Vec<Vec<&'a SimulatorDevice>> {
    let q = query.trim();
    let q_low = q.to_ascii_lowercase();
    let generic_family = parse_generic_family_query(q);
    let mut tiers = Vec::new();

    // Always evaluate exact case-insensitive UDID/name matches FIRST (ahead of generic family
    // expansion for `"iPad"` / `"iPhone Duo"` too). For non-generic device queries like
    // `"iPhone 18 Pro"`, if any exact match exists never fall back to longer sibling models.
    let exact: Vec<&SimulatorDevice> = if q.is_empty() {
        Vec::new()
    } else {
        devs.iter()
            .filter(|d| d.udid.eq_ignore_ascii_case(q) || d.name.eq_ignore_ascii_case(q))
            .collect()
    };
    if !exact.is_empty() {
        if generic_family.is_none() {
            return vec![exact];
        }
        tiers.push(exact);
    }

    match generic_family {
        Some(GenericFamilyQuery::Iphone) => {
            // Prefer non-foldable standard iPhones first so generic queries never pick a foldable
            // iPhone Duo unless explicitly asked or no standard iPhone is available.
            tiers.push(
                devs.iter()
                    .filter(|d| d.name.starts_with("iPhone") && !d.is_iphone_duo())
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPhone")
                            || d.device_type_id.to_ascii_lowercase().contains("iphone")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphonePro) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let low = d.name.to_ascii_lowercase();
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && low.contains("pro")
                            && !low.contains("max")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && d.name.to_ascii_lowercase().contains("pro")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("iphone") && dt.contains("pro")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneProMax) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let low = d.name.to_ascii_lowercase();
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && low.contains("pro max")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("iphone") && dt.contains("pro-max")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneAir) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && d.name.to_ascii_lowercase().contains("air")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("iphone") && dt.contains("air")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneSe) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        crate::is_compact_device_type(&d.device_type_id)
                            || d.name.to_ascii_lowercase().contains("iphone se")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneDuo) => {
            tiers.push(devs.iter().filter(|d| d.is_iphone_duo()).collect());
        }
        Some(GenericFamilyQuery::Ipad) => {
            tiers.push(devs.iter().filter(|d| d.name.starts_with("iPad")).collect());
            tiers.push(
                devs.iter()
                    .filter(|d| d.device_type_id.to_ascii_lowercase().contains("ipad"))
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IpadMini) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPad") && d.name.to_ascii_lowercase().contains("mini")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("ipad") && dt.contains("mini")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IpadPro) => {
            tiers.push(
                devs.iter()
                    .filter(|d| d.name.to_ascii_lowercase().starts_with("ipad pro"))
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| d.device_type_id.to_ascii_lowercase().contains("ipad-pro"))
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IpadAir) => {
            tiers.push(
                devs.iter()
                    .filter(|d| d.name.to_ascii_lowercase().starts_with("ipad air"))
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| d.device_type_id.to_ascii_lowercase().contains("ipad-air"))
                    .collect(),
            );
        }
        None => {}
    }

    if !q_low.is_empty() {
        if generic_family.is_none() {
            let boundary: Vec<&SimulatorDevice> = devs
                .iter()
                .filter(|d| {
                    let name_low = d.name.to_ascii_lowercase();
                    name_low.starts_with(&q_low) || has_word_boundary_match(&d.name, &q_low)
                })
                .collect();
            if !boundary.is_empty() {
                tiers.push(boundary);
            }
        }
        tiers.push(
            devs.iter()
                .filter(|d| {
                    d.name.to_ascii_lowercase().contains(&q_low)
                        || d.device_type_id.to_ascii_lowercase().contains(&q_low)
                        || d.platform_family.to_string().to_ascii_lowercase() == q_low
                })
                .collect(),
        );
    }
    tiers
}

/// Rank available `Shutdown` simulators matching `device_query` (family alias such as `iphone-se`,
/// `iphone-pro`, `iphone-duo`, `ipad`, exact name, exact UDID, or substring), filtered by optional
/// `--runtime` and `--min-os` constraints. Reuses the exact same matching & priority rules as
/// `xcloom sim lease`.
pub fn select_shutdown_candidates_for_query(
    devs: &[SimulatorDevice],
    device_query: &str,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
) -> Result<Vec<SimulatorDevice>> {
    let min_os_ver = match min_os.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            xcloom_core::toolchain::SemanticVersion::parse(raw).map_err(|_| {
                anyhow::anyhow!("invalid --min-os version '{raw}' (expected e.g. 27.0 or 27.3)")
            })?,
        ),
        None => None,
    };
    let rt_filter = runtime_filter.map(str::trim).filter(|s| !s.is_empty());
    let query = device_query.trim();
    let generic_query = is_generic_family_query(query);

    let exact_in_all: Vec<SimulatorDevice> = if !generic_query && !query.is_empty() {
        devs.iter()
            .filter(|d| d.udid.eq_ignore_ascii_case(query) || d.name.eq_ignore_ascii_case(query))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let candidate_pool: &[SimulatorDevice] = if !exact_in_all.is_empty() {
        &exact_in_all
    } else {
        devs
    };

    let pre_filtered: Vec<SimulatorDevice> = if rt_filter.is_some() || min_os_ver.is_some() {
        let min_filtered: Vec<&SimulatorDevice> = candidate_pool
            .iter()
            .filter(|d| min_os_ver.is_none_or(|min_v| runtime_sort_version(&d.runtime) >= min_v))
            .collect();
        let latest_ver = rt_filter
            .filter(|f| f.eq_ignore_ascii_case("latest"))
            .and_then(|_| {
                let owned: Vec<SimulatorDevice> = min_filtered.iter().copied().cloned().collect();
                query_tiers(&owned, query)
                    .into_iter()
                    .flatten()
                    .map(|d| runtime_sort_version(&d.runtime))
                    .max()
            });
        min_filtered
            .into_iter()
            .filter(|d| rt_filter.is_none_or(|f| runtime_matches_filter(&d.runtime, f, latest_ver)))
            .cloned()
            .collect()
    } else {
        candidate_pool.to_vec()
    };

    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for tier in query_tiers(&pre_filtered, query) {
        let mut shutdown_tier: Vec<&SimulatorDevice> = tier
            .into_iter()
            .filter(|d| {
                d.state.eq_ignore_ascii_case("Shutdown")
                    && !d.name.to_ascii_lowercase().contains("(temporary)")
                    && (!generic_query || is_standard_apple_sim_name(&d.name))
            })
            .collect();
        shutdown_tier.sort_by_key(|d| {
            (
                !is_standard_apple_sim_name(&d.name),
                std::cmp::Reverse(runtime_sort_version(&d.runtime)),
                if generic_query { 0usize } else { d.name.len() },
                std::cmp::Reverse(if generic_query {
                    generic_iphone_model_priority(&d.name)
                } else {
                    (0, 0)
                }),
                d.name.clone(),
                d.udid.clone(),
            )
        });
        for d in shutdown_tier {
            if seen.insert(d.udid.to_ascii_uppercase()) {
                out.push(d.clone());
            }
        }
    }
    Ok(out)
}

pub(super) enum SelectError {
    AllBusy {
        message: String,
        matching_udids: Vec<String>,
    },
    Fatal(anyhow::Error),
}

pub(super) fn select_device_for_lease_with_slots(
    devs: &[SimulatorDevice],
    leases: &[SimLease],
    active_boot_slots: &[ActiveBootSlot],
    req: &LeaseRequest,
    inventory_at_secs: u64,
    now_secs: u64,
    live_boot_tokens: &BTreeMap<String, String>,
) -> std::result::Result<(SimulatorDevice, Claim), SelectError> {
    let min_os_ver = match req
        .min_os
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match xcloom_core::toolchain::SemanticVersion::parse(raw) {
            Ok(v) => Some(v),
            Err(_) => {
                return Err(SelectError::Fatal(anyhow::anyhow!(
                    "invalid --min-os version '{raw}' (expected e.g. 27.0 or 27.3)"
                )));
            }
        },
        None => None,
    };

    let rt_filter = req
        .runtime_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let generic_query = is_generic_family_query(&req.device_query);
    let q_trimmed = req.device_query.trim();

    // Check exact UDID/name match against the UNFILTERED device list FIRST for specific model
    // queries (e.g. `"iPhone 18 Pro"`): if that exact model exists on iOS 26.2 while the caller
    // asked for `--runtime 27.3`, fail clearly rather than silently leasing `"iPhone 18 Pro Max"`.
    let exact_in_all: Vec<SimulatorDevice> = if !generic_query && !q_trimmed.is_empty() {
        devs.iter()
            .filter(|d| {
                d.udid.eq_ignore_ascii_case(q_trimmed) || d.name.eq_ignore_ascii_case(q_trimmed)
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let candidate_pool: &[SimulatorDevice] = if !exact_in_all.is_empty() {
        &exact_in_all
    } else {
        devs
    };

    // Pre-filter by `--min-os` and `--runtime` when requested.
    let pre_filtered: Vec<SimulatorDevice> = if rt_filter.is_some() || min_os_ver.is_some() {
        let min_filtered: Vec<&SimulatorDevice> = candidate_pool
            .iter()
            .filter(|d| min_os_ver.is_none_or(|min_v| runtime_sort_version(&d.runtime) >= min_v))
            .collect();
        let latest_ver = rt_filter
            .filter(|f| f.eq_ignore_ascii_case("latest"))
            .and_then(|_| {
                let owned: Vec<SimulatorDevice> = min_filtered.iter().copied().cloned().collect();
                query_tiers(&owned, &req.device_query)
                    .into_iter()
                    .flatten()
                    .map(|d| runtime_sort_version(&d.runtime))
                    .max()
            });
        let matched: Vec<SimulatorDevice> = min_filtered
            .into_iter()
            .filter(|d| rt_filter.is_none_or(|f| runtime_matches_filter(&d.runtime, f, latest_ver)))
            .cloned()
            .collect();
        if matched.is_empty() {
            let mut runtimes: Vec<String> =
                candidate_pool.iter().map(|d| d.runtime.clone()).collect();
            runtimes.sort();
            runtimes.dedup();
            let constraint = match (rt_filter, req.min_os.as_deref()) {
                (Some(r), Some(m)) => format!("--runtime {r} and --min-os {m}"),
                (Some(r), None) => format!("--runtime {r}"),
                (None, Some(m)) => format!("--min-os {m}"),
                (None, None) => String::new(),
            };
            if !exact_in_all.is_empty() {
                return Err(SelectError::Fatal(anyhow::anyhow!(
                    "simulator '{}' is not available for {} (installed runtimes for '{}': {})",
                    req.device_query,
                    constraint,
                    req.device_query,
                    runtimes.join(", ")
                )));
            }
            return Err(SelectError::Fatal(anyhow::anyhow!(
                "no simulator matching '{}' satisfies {} (installed runtimes: {})",
                req.device_query,
                constraint,
                if runtimes.is_empty() {
                    "none".to_string()
                } else {
                    runtimes.join(", ")
                }
            )));
        }
        matched
    } else {
        candidate_pool.to_vec()
    };

    let mut foreign = Vec::new();
    let mut busy = 0usize;
    let mut busy_udids: Vec<String> = Vec::new();
    let mut slim_only: Vec<String> = Vec::new();
    for tier in query_tiers(&pre_filtered, &req.device_query) {
        let mut best: Option<(&SimulatorDevice, Claim)> = None;
        for d in tier {
            match classify_device(
                d,
                leases,
                active_boot_slots,
                req,
                inventory_at_secs,
                now_secs,
                live_boot_tokens,
            ) {
                Verdict::Ok(c) => {
                    let cand_key = (
                        c.rank(),
                        !is_standard_apple_sim_name(&d.name),
                        std::cmp::Reverse(runtime_sort_version(&d.runtime)),
                        if generic_query { 0usize } else { d.name.len() },
                        std::cmp::Reverse(if generic_query {
                            generic_iphone_model_priority(&d.name)
                        } else {
                            (0, 0)
                        }),
                    );
                    let replace = match best {
                        None => true,
                        Some((bd, bc)) => {
                            let best_key = (
                                bc.rank(),
                                !is_standard_apple_sim_name(&bd.name),
                                std::cmp::Reverse(runtime_sort_version(&bd.runtime)),
                                if generic_query { 0usize } else { bd.name.len() },
                                std::cmp::Reverse(if generic_query {
                                    generic_iphone_model_priority(&bd.name)
                                } else {
                                    (0, 0)
                                }),
                            );
                            cand_key < best_key
                        }
                    };
                    if replace {
                        best = Some((d, c));
                    }
                }
                Verdict::Foreign => foreign.push(format!("{} ({})", d.name, d.udid)),
                Verdict::SlimOnly => {
                    slim_only.push(d.udid.clone());
                    busy += 1;
                    if !busy_udids.iter().any(|u| u.eq_ignore_ascii_case(&d.udid)) {
                        busy_udids.push(d.udid.clone());
                    }
                }
                Verdict::Busy | Verdict::Transitioning => {
                    busy += 1;
                    if !busy_udids.iter().any(|u| u.eq_ignore_ascii_case(&d.udid)) {
                        busy_udids.push(d.udid.clone());
                    }
                }
            }
        }
        if let Some((d, c)) = best {
            return Ok((d.clone(), c));
        }
    }
    foreign.sort();
    foreign.dedup();
    if !foreign.is_empty() && busy == 0 {
        return Err(SelectError::Fatal(anyhow::anyhow!(
            "no simulator matching '{}' is free: {} already booted outside XCLoom leases (another project may be using it). \
             Pass `--adopt` to share a booted device (XCLoom will never shut an adopted device down), or create/choose a shut-down simulator",
            req.device_query,
            foreign.join(", ")
        )));
    }
    let mut msg = format!(
        "no unleased simulator matching '{}' available ({busy} matching device(s) leased or booting; check `xcloom sim lease --list`)",
        req.device_query
    );
    if !slim_only.is_empty() {
        msg.push_str(&format!(
            "; {} booted slim and cannot serve a --stock lease until shut down (`xcloom sim lease --release <udid>`)",
            slim_only.join(", ")
        ));
    }
    if busy > 0 {
        Err(SelectError::AllBusy {
            message: msg,
            matching_udids: busy_udids,
        })
    } else {
        Err(SelectError::Fatal(anyhow::anyhow!(msg)))
    }
}
