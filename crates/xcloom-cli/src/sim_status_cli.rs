//! Read-only machine-wide Simulator Fleet & Orphan TUI inspector (`xcloom sim status`,
//! MCP `xcloom_sim` `action: "status"`, and `xcloom doctor` summary line).
//!
//! Performs a single-pass read-only inspection (`list_simulators` + `list_lease_views_in_dir` +
//! `ps -axo pid=,ppid=,rss=,command=` + `getloadavg` + boot-queue discovery) with zero
//! simulator boots, zero shutdowns, and zero lease mutations.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::Command;
use xcloom_core::units::format_bytes_binary as format_bytes_human;
use xcloom_sim::boot::{list_simulators, resolve_boot_backend, BootBackend, SimulatorDevice};
use xcloom_sim::lease::{
    lease_dir, list_active_boot_slots_in_dir, list_lease_views_in_dir, now_epoch_secs,
    resolve_sim_pool_budget, sim_slot_weight_thirds,
    weighted_active_xcloom_slots_with_boots_thirds, ActiveBootSlot, LeaseState, SimLease,
    SimLeaseView, SimPoolBudget,
};
use xcloom_sim::SLIM_SIGNAL_DAEMONS;

const SLIM_DAEMON_THRESHOLD: usize = 180;
const FOREIGN_PROTECTION_LABEL: &str = "foreign (do not touch)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsProcessRow {
    pub pid: u32,
    pub ppid: u32,
    pub rss_kib: u64,
    /// True physical memory footprint (`proc_pid_rusage` `ri_phys_footprint` on macOS, excluding
    /// shared `dyld_shared_cache` double-counting). Falls back to `rss_kib * 1024` when unavailable.
    pub phys_footprint_bytes: Option<u64>,
    pub command: String,
}

#[cfg(target_os = "macos")]
fn query_pid_phys_footprint_bytes(pid: u32) -> Option<u64> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V4,
            (&mut info as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
        )
    };
    (rc == 0).then_some(info.ri_phys_footprint)
}

#[cfg(not(target_os = "macos"))]
fn query_pid_phys_footprint_bytes(_pid: u32) -> Option<u64> {
    None
}

fn format_runtime_short(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("com.apple.CoreSimulator.SimRuntime.")
        .unwrap_or(trimmed);
    let mut parts: Vec<&str> = stripped
        .split(['.', '-'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() >= 3 && matches!(parts[0], "iOS" | "tvOS" | "watchOS" | "xrOS" | "visionOS") {
        let os = parts[0];
        let maj = parts[1];
        let min = parts[2];
        let rest = parts.drain(3..).collect::<Vec<_>>().join(" ");
        let lower = rest.to_ascii_lowercase();
        if lower.contains("duo") {
            return format!("{os} {maj}.{min} Duo");
        }
        return format!("{os} {maj}.{min}");
    }
    stripped.replace('.', " ")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BootedSimEntry {
    pub udid: String,
    pub short_udid: String,
    pub name: String,
    pub runtime: String,
    pub mode: String,
    pub daemon_count: usize,
    /// Sum of macOS `proc_pid_rusage` `ri_phys_footprint` bytes across the simulator's
    /// `launchd_sim` process tree (excluding shared `dyld_shared_cache` double-counting),
    /// falling back to `ps` RSS bytes only when `proc_pid_rusage` is unavailable.
    #[serde(default)]
    pub phys_footprint_bytes: u64,
    #[serde(default)]
    pub phys_footprint_human: String,
    /// Number of simulator PIDs measured via macOS `proc_pid_rusage` (`ri_phys_footprint`).
    #[serde(default)]
    pub rusage_pids: usize,
    /// Number of simulator PIDs that fell back to `ps` RSS because `proc_pid_rusage` was unavailable.
    #[serde(default)]
    pub rss_fallback_pids: usize,
    /// Legacy alias of `phys_footprint_bytes` preserved for backward compatibility.
    pub rss_bytes: u64,
    /// Legacy alias of `phys_footprint_human` preserved for backward compatibility.
    pub rss_human: String,
    pub owner_agent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_ttl_secs: Option<u64>,
    pub status: String,
    pub protection: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SimFleetStatusReport {
    pub ok: bool,
    pub booted_count: usize,
    pub available_pool_count: usize,
    pub max_concurrent_sims: usize,
    pub max_concurrent_boots: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_ram_gb: Option<u64>,
    pub budget_source: String,
    pub weighted_slots_used_thirds: usize,
    /// Slot weight of booted simulators XCLoom did not boot. Not part of
    /// `weighted_slots_used_thirds`: lease admission counts only XCLoom-booted simulators.
    #[serde(default)]
    pub foreign_slots_used_thirds: usize,
    pub active_leases_count: usize,
    pub orphan_xcloom_count: usize,
    pub foreign_count: usize,
    /// Memory metric backing `phys_footprint_bytes` / `total_phys_footprint_bytes`:
    /// - `"ri_phys_footprint"`: every sampled simulator PID came from `proc_pid_rusage`
    /// - `"mixed"`: some PIDs came from `proc_pid_rusage` and some fell back to `ps` RSS
    /// - `"rss"`: all sampled PIDs came from `ps` RSS fallback
    /// - `"none"`: zero simulator PIDs were sampled
    #[serde(default)]
    pub memory_metric: String,
    /// Total simulator PIDs measured via macOS `proc_pid_rusage` (`ri_phys_footprint`).
    #[serde(default)]
    pub total_rusage_pids: usize,
    /// Total simulator PIDs measured via `ps` RSS fallback.
    #[serde(default)]
    pub total_rss_fallback_pids: usize,
    #[serde(default)]
    pub total_phys_footprint_bytes: u64,
    #[serde(default)]
    pub total_phys_footprint_human: String,
    /// Legacy alias of `total_phys_footprint_bytes` preserved for backward compatibility.
    pub total_rss_bytes: u64,
    /// Legacy alias of `total_phys_footprint_human` preserved for backward compatibility.
    pub total_rss_human: String,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
    pub builtin_slim_ready: bool,
    pub boot_queue_backend: String,
    pub sim_boot_installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sim_boot_path: Option<PathBuf>,
    pub booted: Vec<BootedSimEntry>,
    pub recommendations: Vec<String>,
}

/// Host snapshot metadata passed to [`build_sim_status_report_from_inputs`].
#[derive(Debug, Clone)]
pub struct SimStatusHostContext {
    pub now_secs: u64,
    pub budget: SimPoolBudget,
    pub loads: (f64, f64, f64),
    pub builtin_slim_ready: bool,
    pub boot_queue_backend: String,
    pub sim_boot_path: Option<PathBuf>,
    pub active_boot_slots: Vec<ActiveBootSlot>,
}

pub fn parse_ps_snapshot(raw: &str) -> Vec<PsProcessRow> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut iter = trimmed.split_whitespace();
        let Some(pid_s) = iter.next() else { continue };
        let Some(ppid_s) = iter.next() else { continue };
        let Some(rss_s) = iter.next() else { continue };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        let Ok(ppid) = ppid_s.parse::<u32>() else {
            continue;
        };
        let Ok(rss_kib) = rss_s.parse::<u64>() else {
            continue;
        };
        let cmd = split_after_three_fields(trimmed);
        rows.push(PsProcessRow {
            pid,
            ppid,
            rss_kib,
            phys_footprint_bytes: None,
            command: cmd.to_string(),
        });
    }
    rows
}

fn split_after_three_fields(s: &str) -> &str {
    let mut idx = 0usize;
    let bytes = s.as_bytes();
    for _ in 0..3 {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
    }
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    &s[idx..]
}

fn format_ttl_short(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn classify_exe_basename(base: &str) -> Option<&'static str> {
    if base == "claude" || base == "claude-code" {
        Some("claude")
    } else if base == "codex" {
        Some("codex")
    } else if base == "antigravity" || base == "agy" || base.starts_with("antigravity-") {
        Some("antigravity")
    } else if base == "cursor" || base.starts_with("cursor-") {
        Some("cursor")
    } else if base == "sim-boot" {
        // A process waiting in the machine's simulator boot queue.
        Some("boot-queue")
    } else if base == "xcodebuild" || base == "xcode" || base == "simulator" {
        Some("xcode")
    } else {
        None
    }
}

fn is_script_interpreter(base: &str) -> bool {
    matches!(
        base,
        "node" | "bun" | "deno" | "env" | "python" | "python3" | "sh" | "bash" | "zsh"
    ) || base.starts_with("python3.")
}

fn classify_agent_token(cmd: &str) -> Option<&'static str> {
    let mut tokens = cmd.split_whitespace();
    let first = tokens.next()?;
    let first_base = first
        .rsplit('/')
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();

    // 1. Match executable basename first so a directory path like `.claude/worktrees`
    //    in an unrelated binary's path or arguments never misclassifies it as `"claude"`.
    if let Some(agent) = classify_exe_basename(&first_base) {
        return Some(agent);
    }

    // 2. Match macOS `.app` bundle executables (which may contain spaces before `.app`).
    let low = cmd.to_ascii_lowercase();
    if low.contains("claude.app/contents/macos/") {
        return Some("claude");
    }
    if low.contains("cursor.app/contents/macos/") {
        return Some("cursor");
    }
    if low.contains("antigravity.app/contents/macos/") {
        return Some("antigravity");
    }
    if low.contains("simulator.app/contents/macos/") || low.contains("xcode.app/contents/") {
        return Some("xcode");
    }

    // 3. For script interpreters / `env`, inspect only the invoked script/program token
    //    (skipping flags and `KEY=VALUE` env assignments).
    if is_script_interpreter(&first_base) {
        for tok in tokens {
            if tok.starts_with('-') {
                continue;
            }
            if first_base == "env" && tok.contains('=') && !tok.contains('/') {
                continue;
            }
            let tok_low = tok.to_ascii_lowercase();
            let tok_base = tok_low.rsplit('/').next().unwrap_or(&tok_low);
            if let Some(agent) = classify_exe_basename(tok_base) {
                return Some(agent);
            }
            if tok_low.contains("/@anthropic-ai/claude-code/") || tok_low.contains("/claude-code/")
            {
                return Some("claude");
            }
            if tok_low.contains("/@openai/codex/") {
                return Some("codex");
            }
            break;
        }
    }

    None
}

struct SimProcessTree {
    sim_pids: BTreeSet<u32>,
    external_caller_pids: Vec<u32>,
}

fn build_children_by_ppid(ps_rows: &[PsProcessRow]) -> HashMap<u32, Vec<u32>> {
    let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
    for row in ps_rows {
        children_by_ppid.entry(row.ppid).or_default().push(row.pid);
    }
    children_by_ppid
}

/// Single shared process-tree walker collecting all simulator daemon PIDs belonging to `udid`
/// (direct CoreSimulator path match + BFS descendants of its `launchd_sim` root) alongside any
/// non-daemon external caller PIDs referencing `udid`.
fn collect_sim_process_tree(
    udid: &str,
    ps_rows: &[PsProcessRow],
    children_by_ppid: &HashMap<u32, Vec<u32>>,
) -> SimProcessTree {
    let udid_lower = udid.to_ascii_lowercase();
    let mut sim_pids = BTreeSet::new();
    let mut queue = Vec::new();
    let mut external_caller_pids = Vec::new();

    for row in ps_rows {
        let cmd_low = row.command.to_ascii_lowercase();
        if cmd_low.contains(&udid_lower) {
            let is_sim_daemon = cmd_low.contains("launchd_sim")
                || cmd_low.contains("/coresimulator/devices/")
                || cmd_low.contains(".simruntime/");
            if is_sim_daemon {
                sim_pids.insert(row.pid);
                if cmd_low.contains("launchd_sim") {
                    queue.push(row.pid);
                }
            } else {
                external_caller_pids.push(row.pid);
            }
        }
    }

    while let Some(parent_pid) = queue.pop() {
        if let Some(kids) = children_by_ppid.get(&parent_pid) {
            for &k in kids {
                if sim_pids.insert(k) {
                    queue.push(k);
                }
            }
        }
    }

    SimProcessTree {
        sim_pids,
        external_caller_pids,
    }
}

fn classify_memory_metric(rusage_pids: usize, rss_fallback_pids: usize) -> &'static str {
    match (rusage_pids, rss_fallback_pids) {
        (0, 0) => "none",
        (_, 0) => "ri_phys_footprint",
        (0, _) => "rss",
        (_, _) => "mixed",
    }
}

fn identify_owner_agent_from_pid(
    start_pid: u32,
    by_pid: &HashMap<u32, &PsProcessRow>,
) -> Option<&'static str> {
    if start_pid == 0 {
        return None;
    }
    let mut cur = start_pid;
    let mut visited = BTreeSet::new();
    let mut saw_live_pid = false;
    for _ in 0..20 {
        if cur <= 1 || !visited.insert(cur) {
            break;
        }
        let Some(row) = by_pid.get(&cur) else {
            break;
        };
        saw_live_pid = true;
        if let Some(agent) = classify_agent_token(&row.command) {
            return Some(agent);
        }
        cur = row.ppid;
    }
    saw_live_pid.then_some("external")
}

fn host_load_averages() -> (f64, f64, f64) {
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    xcloom_core::host_load::load_averages()
        .map(|[a, b, c]| (round2(a), round2(b), round2(c)))
        .unwrap_or((0.0, 0.0, 0.0))
}

pub fn build_sim_status_report_from_inputs(
    devices: &[SimulatorDevice],
    lease_views: &[SimLeaseView],
    ps_rows: &[PsProcessRow],
    ctx: &SimStatusHostContext,
) -> SimFleetStatusReport {
    let now_secs = ctx.now_secs;
    let budget = ctx.budget;
    let loads = ctx.loads;
    let builtin_slim_ready = ctx.builtin_slim_ready;
    let boot_queue_backend = ctx.boot_queue_backend.clone();
    let sim_boot_path = ctx.sim_boot_path.clone();
    let available_pool_count = devices.iter().filter(|d| d.is_available).count();
    let mut booted_devs: Vec<&SimulatorDevice> = devices
        .iter()
        .filter(|d| d.state.eq_ignore_ascii_case("Booted"))
        .collect();
    booted_devs.sort_by(|a, b| a.udid.cmp(&b.udid));

    let mut lease_by_udid: BTreeMap<String, &SimLeaseView> = BTreeMap::new();
    for lv in lease_views {
        lease_by_udid.insert(lv.lease.udid.to_ascii_uppercase(), lv);
    }

    let mut by_pid: HashMap<u32, &PsProcessRow> = HashMap::with_capacity(ps_rows.len());
    for row in ps_rows {
        by_pid.insert(row.pid, row);
    }
    let children_by_ppid = build_children_by_ppid(ps_rows);

    let mut booted_entries = Vec::with_capacity(booted_devs.len());
    let mut total_phys_footprint_bytes = 0u64;
    let mut total_rusage_pids = 0usize;
    let mut total_rss_fallback_pids = 0usize;
    let mut active_leases_count = 0usize;
    let mut orphan_xcloom_count = 0usize;
    let mut foreign_count = 0usize;

    let check_stock_daemon = |cmd: &str| -> bool {
        let exe = cmd.split_whitespace().next().unwrap_or("");
        let base = exe.rsplit('/').next().unwrap_or(exe);
        SLIM_SIGNAL_DAEMONS
            .iter()
            .any(|m| base.eq_ignore_ascii_case(m))
    };

    for dev in booted_devs {
        let udid_upper = dev.udid.to_ascii_uppercase();
        let tree = collect_sim_process_tree(&dev.udid, ps_rows, &children_by_ppid);
        let sim_pids = tree.sim_pids;
        let external_caller_pids = tree.external_caller_pids;

        let daemon_count = sim_pids.len();
        let mut saw_stock_bloat_daemon = false;
        let mut phys_footprint_bytes = 0u64;
        let mut rusage_pids = 0usize;
        let mut rss_fallback_pids = 0usize;
        for p in &sim_pids {
            if let Some(r) = by_pid.get(p) {
                if check_stock_daemon(&r.command) {
                    saw_stock_bloat_daemon = true;
                }
                let bytes = match r.phys_footprint_bytes {
                    Some(fp) => {
                        rusage_pids += 1;
                        fp
                    }
                    None => {
                        rss_fallback_pids += 1;
                        r.rss_kib.saturating_mul(1024)
                    }
                };
                phys_footprint_bytes = phys_footprint_bytes.saturating_add(bytes);
            }
        }
        total_rusage_pids = total_rusage_pids.saturating_add(rusage_pids);
        total_rss_fallback_pids = total_rss_fallback_pids.saturating_add(rss_fallback_pids);
        total_phys_footprint_bytes =
            total_phys_footprint_bytes.saturating_add(phys_footprint_bytes);

        let mode = if !saw_stock_bloat_daemon && daemon_count <= SLIM_DAEMON_THRESHOLD {
            "slim".to_string()
        } else {
            "stock".to_string()
        };

        let lease_opt = lease_by_udid.get(&udid_upper).copied();
        let (status, owner_agent, owner_pid, remaining_ttl_secs, protection, recommended_action) =
            if let Some(lv) = lease_opt {
                if lv.lease.adopted || !lv.lease.booted_by_xcloom {
                    foreign_count += 1;
                    let agent = identify_owner_agent_from_pid(lv.lease.owner_pid, &by_pid)
                        .or_else(|| {
                            external_caller_pids
                                .iter()
                                .find_map(|&p| identify_owner_agent_from_pid(p, &by_pid))
                        })
                        .unwrap_or("external");
                    (
                        "foreign".to_string(),
                        agent.to_string(),
                        (lv.lease.owner_pid > 0).then_some(lv.lease.owner_pid),
                        (lv.state == LeaseState::Active)
                            .then(|| lv.lease.expires_at_epoch_secs.saturating_sub(now_secs)),
                        FOREIGN_PROTECTION_LABEL.to_string(),
                        None,
                    )
                } else {
                    match lv.state {
                        LeaseState::Active => {
                            active_leases_count += 1;
                            let agent = if lv.lease.owner_pid == 0 {
                                "ttl-lease"
                            } else {
                                identify_owner_agent_from_pid(lv.lease.owner_pid, &by_pid)
                                    .unwrap_or("xcloom")
                            };
                            let rem = lv.lease.expires_at_epoch_secs.saturating_sub(now_secs);
                            (
                                "leased".to_string(),
                                agent.to_string(),
                                (lv.lease.owner_pid > 0).then_some(lv.lease.owner_pid),
                                Some(rem),
                                "active xcloom lease".to_string(),
                                None,
                            )
                        }
                        LeaseState::OwnerExited | LeaseState::Expired => {
                            orphan_xcloom_count += 1;
                            (
                                "orphan (xcloom)".to_string(),
                                "exited".to_string(),
                                (lv.lease.owner_pid > 0).then_some(lv.lease.owner_pid),
                                Some(0),
                                "reapable (booted by xcloom)".to_string(),
                                Some("xcloom sim lease --reap-once".to_string()),
                            )
                        }
                    }
                }
            } else {
                foreign_count += 1;
                let detected_caller = external_caller_pids
                    .iter()
                    .find_map(|&p| identify_owner_agent_from_pid(p, &by_pid).map(|a| (p, a)));
                if let Some((cpid, agent)) = detected_caller {
                    (
                        "foreign".to_string(),
                        agent.to_string(),
                        Some(cpid),
                        None,
                        FOREIGN_PROTECTION_LABEL.to_string(),
                        None,
                    )
                } else {
                    // Check if Simulator.app is running globally on the host.
                    let host_gui_owner = ps_rows.iter().find_map(|r| {
                        let low = r.command.to_ascii_lowercase();
                        if low.contains("simulator.app/contents/macos/simulator") {
                            Some((r.pid, "xcode"))
                        } else {
                            None
                        }
                    });
                    if let Some((xpid, agent)) = host_gui_owner {
                        (
                            "foreign".to_string(),
                            agent.to_string(),
                            Some(xpid),
                            None,
                            FOREIGN_PROTECTION_LABEL.to_string(),
                            None,
                        )
                    } else {
                        // Never recommend shutting down a foreign simulator (owned or unowned).
                        (
                            "foreign".to_string(),
                            "external".to_string(),
                            None,
                            None,
                            FOREIGN_PROTECTION_LABEL.to_string(),
                            None,
                        )
                    }
                }
            };

        let short_udid = dev.udid.chars().take(8).collect::<String>();
        let phys_footprint_human = format_bytes_human(phys_footprint_bytes);
        booted_entries.push(BootedSimEntry {
            udid: dev.udid.clone(),
            short_udid,
            name: dev.name.clone(),
            runtime: dev.runtime.clone(),
            mode,
            daemon_count,
            phys_footprint_bytes,
            phys_footprint_human: phys_footprint_human.clone(),
            rusage_pids,
            rss_fallback_pids,
            rss_bytes: phys_footprint_bytes,
            rss_human: phys_footprint_human,
            owner_agent,
            owner_pid,
            remaining_ttl_secs,
            status,
            protection,
            recommended_action,
        });
    }

    let mut recommendations = Vec::new();
    if orphan_xcloom_count > 0 {
        recommendations.push(format!(
            "Reap {orphan_xcloom_count} orphaned XCLoom simulator(s) safely: `xcloom sim lease --reap-once`"
        ));
    }
    for entry in &booted_entries {
        if entry.status == "foreign" {
            recommendations.push(format!(
                "Foreign simulator {} ({}, owner={}) is not managed by XCLoom; do not touch.",
                entry.short_udid, entry.name, entry.owner_agent
            ));
        }
    }

    // Match pool admission accounting exactly: count ONLY XCLoom-booted leases (using recorded
    // `lease.slim`, never daemon-count heuristics) plus live in-flight boot slots. Track foreign /
    // adopted booted devices separately in `foreign_slots_used_thirds` so status never disagrees
    // with `xcloom sim lease` admission.
    let leases_only: Vec<SimLease> = lease_views.iter().map(|lv| lv.lease.clone()).collect();
    let weighted_slots_used_thirds = weighted_active_xcloom_slots_with_boots_thirds(
        &leases_only,
        devices,
        &ctx.active_boot_slots,
        now_secs,
    );
    let foreign_slots_used_thirds: usize = booted_entries
        .iter()
        .filter(|entry| entry.status == "foreign")
        .map(|entry| sim_slot_weight_thirds(entry.mode == "slim"))
        .sum();

    let memory_metric =
        classify_memory_metric(total_rusage_pids, total_rss_fallback_pids).to_string();
    let total_phys_footprint_human = format_bytes_human(total_phys_footprint_bytes);

    SimFleetStatusReport {
        ok: true,
        booted_count: booted_entries.len(),
        available_pool_count,
        max_concurrent_sims: budget.max_slim_slots,
        max_concurrent_boots: budget.max_concurrent_boots,
        host_ram_gb: budget.host_ram_gb,
        budget_source: budget.source.as_str().to_string(),
        weighted_slots_used_thirds,
        foreign_slots_used_thirds,
        active_leases_count,
        orphan_xcloom_count,
        foreign_count,
        memory_metric,
        total_rusage_pids,
        total_rss_fallback_pids,
        total_phys_footprint_bytes,
        total_phys_footprint_human: total_phys_footprint_human.clone(),
        total_rss_bytes: total_phys_footprint_bytes,
        total_rss_human: total_phys_footprint_human,
        load_avg_1m: loads.0,
        load_avg_5m: loads.1,
        load_avg_15m: loads.2,
        builtin_slim_ready,
        boot_queue_backend,
        sim_boot_installed: sim_boot_path.is_some(),
        sim_boot_path,
        booted: booted_entries,
        recommendations,
    }
}

pub fn collect_sim_status_report() -> Result<SimFleetStatusReport> {
    let devices = list_simulators(false).unwrap_or_default();
    let now_secs = now_epoch_secs();
    let lease_views = list_lease_views_in_dir(&lease_dir(), now_secs).unwrap_or_default();
    let budget = resolve_sim_pool_budget();
    let loads = host_load_averages();
    let (boot_queue_backend, sim_boot_path) = match resolve_boot_backend() {
        Ok(BootBackend::CustomSimBoot(_)) => ("custom_sim_boot".to_string(), None),
        Ok(BootBackend::SimBoot(path)) => ("sim-boot".to_string(), Some(path)),
        Ok(BootBackend::XcrunSimctlBoot) => ("builtin".to_string(), None),
        Err(_) => ("custom_sim_boot".to_string(), None),
    };

    let mut ps_rows = if cfg!(target_os = "macos") {
        Command::new("/bin/ps")
            .args(["-axo", "pid=,ppid=,rss=,command="])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_ps_snapshot(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    // Populate exact macOS `ri_phys_footprint` via `proc_pid_rusage` for simulator daemon trees
    // using the exact same `collect_sim_process_tree` walk used by report aggregation.
    if cfg!(target_os = "macos") && !ps_rows.is_empty() {
        let booted_udids: Vec<&str> = devices
            .iter()
            .filter(|d| d.state.eq_ignore_ascii_case("Booted"))
            .map(|d| d.udid.as_str())
            .collect();
        if !booted_udids.is_empty() {
            let children_by_ppid = build_children_by_ppid(&ps_rows);
            let mut target_pids = BTreeSet::new();
            for udid in booted_udids {
                let tree = collect_sim_process_tree(udid, &ps_rows, &children_by_ppid);
                target_pids.extend(tree.sim_pids);
            }
            for r in &mut ps_rows {
                if target_pids.contains(&r.pid) {
                    r.phys_footprint_bytes = query_pid_phys_footprint_bytes(r.pid);
                }
            }
        }
    }

    let active_boot_slots = list_active_boot_slots_in_dir(&lease_dir()).unwrap_or_default();
    let ctx = SimStatusHostContext {
        now_secs,
        budget,
        loads,
        builtin_slim_ready: cfg!(target_os = "macos"),
        boot_queue_backend,
        sim_boot_path,
        active_boot_slots,
    };
    Ok(build_sim_status_report_from_inputs(
        &devices,
        &lease_views,
        &ps_rows,
        &ctx,
    ))
}

pub fn should_use_ansi_color() -> bool {
    crate::term_style::TermEnv::stdout().color()
}

fn paint(text: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn pad_visible(raw_visible: &str, styled: &str, width: usize) -> String {
    let vis_len = raw_visible.chars().count();
    if vis_len >= width {
        styled.to_string()
    } else {
        format!("{styled}{}", " ".repeat(width - vis_len))
    }
}

fn format_budget_source_tag(host_ram_gb: Option<u64>, budget_source: &str) -> String {
    match (budget_source, host_ram_gb) {
        ("env", _) => "env".to_string(),
        // `host_ram_gb` is whole GiB (`bytes_to_ram_gb`), so it is labelled as binary units.
        ("hardware-adaptive", Some(gib)) => {
            xcloom_core::units::format_bytes_binary(gib.saturating_mul(1 << 30))
        }
        _ => budget_source.to_string(),
    }
}

fn render_slot_meter(
    used_thirds: usize,
    max_slots: usize,
    host_ram_gb: Option<u64>,
    budget_source: &str,
) -> String {
    let max_eff = max_slots.max(1);
    let (cells, filled) = if max_eff <= 8 {
        (max_eff, used_thirds.min(max_eff))
    } else {
        let f = if used_thirds == 0 {
            0
        } else {
            (((used_thirds as f64 / max_eff as f64) * 8.0).round() as usize).clamp(1, 8)
        };
        (8, f)
    };
    let mut bar = String::new();
    for i in 0..cells {
        bar.push(if i < filled { '■' } else { '□' });
    }
    let tag = format_budget_source_tag(host_ram_gb, budget_source);
    format!("{bar} {used_thirds}/{max_slots} ({tag})")
}

fn render_rss_bar(rss_bytes: u64) -> String {
    const BUDGET_BYTES: f64 = 8.0 * 1024.0 * 1024.0 * 1024.0; // 8 GiB visual gauge scale
    let ratio = (rss_bytes as f64 / BUDGET_BYTES).clamp(0.0, 1.0);
    let filled = ((ratio * 8.0).round() as usize).min(8);
    let mut bar = String::with_capacity(24);
    for i in 0..8 {
        bar.push(if i < filled { '█' } else { '░' });
    }
    bar
}

/// One header field of the fleet box: its visible text and the same text with ANSI styling.
struct Seg {
    vis: String,
    styled: String,
}

impl Seg {
    fn plain(text: String) -> Self {
        Self {
            styled: text.clone(),
            vis: text,
        }
    }

    fn width(&self) -> usize {
        self.vis.chars().count()
    }
}

const SEG_SEP: &str = "   ";

fn join_segs(segs: &[Seg]) -> Seg {
    Seg {
        vis: segs
            .iter()
            .map(|s| s.vis.as_str())
            .collect::<Vec<_>>()
            .join(SEG_SEP),
        styled: segs
            .iter()
            .map(|s| s.styled.as_str())
            .collect::<Vec<_>>()
            .join(SEG_SEP),
    }
}

/// Packs `segs` into as few rows of at most `inner` visible columns as possible, in order.
fn pack_segs(segs: Vec<Seg>, inner: usize) -> Vec<Seg> {
    let mut rows: Vec<Vec<Seg>> = Vec::new();
    let mut used = 0;
    for seg in segs {
        let seg = if seg.width() > inner {
            Seg::plain(fit(&seg.vis, inner))
        } else {
            seg
        };
        match rows.last_mut() {
            Some(row) if used + SEG_SEP.len() + seg.width() <= inner => {
                used += SEG_SEP.len() + seg.width();
                row.push(seg);
            }
            _ => {
                used = seg.width();
                rows.push(vec![seg]);
            }
        }
    }
    rows.iter().map(|r| join_segs(r)).collect()
}

/// `s` cut to `width` visible characters, ending in `…` when cut.
fn fit(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        return s.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(width - 1).collect();
    out.push('…');
    out
}

/// Greedy word wrap of `text` into lines of at most `width` columns. The first line starts with
/// `first`, later lines with `cont`; a single word longer than a line is cut with [`fit`].
fn wrap_words(first: &str, text: &str, cont: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = first.to_string();
    let mut has_word = false;
    for word in text.split_whitespace() {
        let need = cur.chars().count() + usize::from(has_word) + word.chars().count();
        if has_word && need > width {
            lines.push(std::mem::replace(&mut cur, cont.to_string()));
            has_word = false;
        }
        if has_word {
            cur.push(' ');
        }
        cur.push_str(word);
        has_word = true;
    }
    if has_word {
        lines.push(cur);
    }
    lines.into_iter().map(|l| fit(&l, width)).collect()
}

/// A note line under the table: as one painted line without a width, else word-wrapped.
fn push_note(out: &mut String, text: &str, code: &str, use_color: bool, width: Option<usize>) {
    match width {
        None => out.push_str(&paint(&format!("  {text}\n"), code, use_color)),
        Some(w) => {
            for line in wrap_words("  ", text, "    ", w) {
                out.push_str(&paint(&line, code, use_color));
                out.push('\n');
            }
        }
    }
}

/// Renders `xcloom sim status` for a terminal. `width` is the terminal's column count; `None`
/// (output to a pipe or file) keeps the full fixed layout. With a width, the fleet box wraps its
/// fields and the device table drops low-value columns, then switches to two lines per device,
/// so no line is longer than `width`.
pub fn render_sim_status_tui(
    rep: &SimFleetStatusReport,
    use_color: bool,
    width: Option<usize>,
) -> String {
    let mut out = String::new();
    render_fleet_box(&mut out, rep, use_color, width);

    if rep.booted.is_empty() {
        let metric = if rep.memory_metric.is_empty() {
            "none"
        } else {
            rep.memory_metric.as_str()
        };
        push_note(
            &mut out,
            &format!(
                "No simulators currently booted (0 physical footprint held; metric: {metric})."
            ),
            "2",
            use_color,
            width,
        );
        return out;
    }

    render_booted_table(&mut out, rep, use_color, width);

    let metric_note = match rep.memory_metric.as_str() {
        "ri_phys_footprint" => {
            "Memory: macOS proc_pid_rusage ri_phys_footprint (excludes shared dyld_shared_cache double-counting)."
        }
        "mixed" => {
            "Memory: mixed (macOS proc_pid_rusage ri_phys_footprint + ps RSS fallback for some PIDs)."
        }
        "none" => "Memory: no simulator processes sampled.",
        _ => "Memory: ps RSS fallback (macOS proc_pid_rusage ri_phys_footprint unavailable).",
    };
    push_note(&mut out, metric_note, "2", use_color, width);

    if !rep.recommendations.is_empty() {
        out.push('\n');
        for rec in &rep.recommendations {
            match width {
                None => out.push_str(&format!("  -> {rec}\n")),
                Some(w) => {
                    for line in wrap_words("  -> ", rec, "     ", w) {
                        out.push_str(&line);
                        out.push('\n');
                    }
                }
            }
        }
    }
    out
}

fn render_fleet_box(
    out: &mut String,
    rep: &SimFleetStatusReport,
    use_color: bool,
    width: Option<usize>,
) {
    let title_vis = "XCLoom Simulator Fleet";
    let title_styled = paint(title_vis, "1", use_color);

    let slot_str = render_slot_meter(
        rep.weighted_slots_used_thirds,
        rep.max_concurrent_sims,
        rep.host_ram_gb,
        &rep.budget_source,
    );
    let total_mem_bytes = if rep.total_phys_footprint_bytes > 0 {
        rep.total_phys_footprint_bytes
    } else {
        rep.total_rss_bytes
    };
    let total_mem_human = if !rep.total_phys_footprint_human.is_empty() {
        rep.total_phys_footprint_human.as_str()
    } else {
        rep.total_rss_human.as_str()
    };
    let rss_bar = render_rss_bar(total_mem_bytes);
    let has_boot_queue = rep.boot_queue_backend != "builtin";
    let (slim_vis, slim_code) = match (rep.builtin_slim_ready, has_boot_queue) {
        (true, true) => ("builtin-slim + boot-queue", "32"),
        (true, false) => ("builtin-slim ready", "32"),
        (false, true) => ("boot-queue ready", "32"),
        (false, false) => ("macos required", "33"),
    };
    // Booted simulators XCLoom did not boot. Lease admission (and so the `Slots:` meter) counts
    // only XCLoom-booted simulators, so their weight (a slim simulator 1 slot, a stock one 3) is
    // shown here, outside that count.
    let foreign_label = if rep.foreign_count > 0 {
        let slots = rep.foreign_slots_used_thirds;
        format!(
            "{} not managed by XCLoom, would take {slots} slot{} (not in Slots)",
            rep.foreign_count,
            if slots == 1 { "" } else { "s" }
        )
    } else {
        "0".to_string()
    };
    let line1 = vec![
        Seg::plain(format!("Slots: {slot_str}")),
        Seg::plain(format!("Phys Footprint: {rss_bar} {total_mem_human}")),
        Seg::plain(format!("1m Load: {:.2}", rep.load_avg_1m)),
        Seg {
            vis: slim_vis.to_string(),
            styled: paint(slim_vis, slim_code, use_color),
        },
    ];
    let line2 = vec![
        Seg::plain(format!(
            "Pool: {} booted / {} available",
            rep.booted_count, rep.available_pool_count
        )),
        Seg::plain(format!("Leased: {}", rep.active_leases_count)),
        Seg::plain(format!("Orphan: {}", rep.orphan_xcloom_count)),
        Seg::plain(format!("Foreign: {foreign_label}")),
        Seg::plain(format!("BootGate: {}", rep.max_concurrent_boots)),
    ];

    let title_w = title_vis.chars().count();
    let wide_rows = [join_segs(&line1), join_segs(&line2)];
    let wide_inner = wide_rows
        .iter()
        .map(Seg::width)
        .max()
        .unwrap_or(0)
        .max(title_w + 6)
        .max(78);
    let (inner_w, rows) = match width {
        // The box is its inner width plus `│ ` and ` │`.
        Some(w) if wide_inner + 4 > w => {
            let inner = w.saturating_sub(4).max(title_w + 1);
            let mut rows = pack_segs(line1, inner);
            rows.extend(pack_segs(line2, inner));
            (inner, rows)
        }
        _ => (wide_inner, wide_rows.into()),
    };

    let top_dashes = inner_w.saturating_sub(title_w + 1);
    out.push_str(&format!("╭─ {title_styled} {}╮\n", "─".repeat(top_dashes)));
    for row in &rows {
        out.push_str(&format!(
            "│ {} │\n",
            pad_visible(&row.vis, &row.styled, inner_w)
        ));
    }
    out.push_str(&format!("╰{}╯\n", "─".repeat(inner_w + 2)));
}

/// One booted simulator, as plain cell texts.
struct DeviceCells {
    name: String,
    short_udid: String,
    runtime: String,
    mode: String,
    mode_full: String,
    mem: String,
    owner: String,
    status: String,
    status_code: &'static str,
}

impl DeviceCells {
    fn from_entry(b: &BootedSimEntry) -> Self {
        let owner = match (b.owner_pid, b.remaining_ttl_secs) {
            (Some(pid), Some(ttl)) if ttl > 0 => {
                format!("{}:{pid} ({})", b.owner_agent, format_ttl_short(ttl))
            }
            (Some(pid), _) => format!("{}:{pid}", b.owner_agent),
            (None, Some(ttl)) if ttl > 0 => {
                format!("{} ({})", b.owner_agent, format_ttl_short(ttl))
            }
            _ => b.owner_agent.clone(),
        };
        let status = if b.protection.contains("do not touch") {
            format!("{} [do not touch]", b.status)
        } else {
            b.status.clone()
        };
        let status_code = if b.status == "leased" {
            "32"
        } else if b.status.starts_with("orphan") {
            "31"
        } else {
            "33"
        };
        let mem = if !b.phys_footprint_human.is_empty() {
            b.phys_footprint_human.clone()
        } else {
            b.rss_human.clone()
        };
        Self {
            name: b.name.clone(),
            short_udid: b.short_udid.clone(),
            runtime: format_runtime_short(&b.runtime),
            mode: b.mode.clone(),
            mode_full: format!("{} ({}p)", b.mode, b.daemon_count),
            mem,
            owner,
            status,
            status_code,
        }
    }

    fn mode_code(&self) -> &'static str {
        if self.mode == "slim" {
            "32"
        } else {
            "33"
        }
    }
}

fn max_chars<'a>(items: impl Iterator<Item = &'a str>) -> usize {
    items.map(|s| s.chars().count()).max().unwrap_or(0)
}

fn render_booted_table(
    out: &mut String,
    rep: &SimFleetStatusReport,
    use_color: bool,
    width: Option<usize>,
) {
    let cells: Vec<DeviceCells> = rep.booted.iter().map(DeviceCells::from_entry).collect();
    let status_w = max_chars(cells.iter().map(|c| c.status.as_str())).max("STATUS".len());

    // Full layout: every column at its fixed width.
    let dev_w = max_chars(cells.iter().map(|c| c.name.as_str())).clamp(16, 28);
    let rt_w = max_chars(cells.iter().map(|c| c.runtime.as_str())).clamp(10, 14);
    let wide_w = 2 + dev_w + 2 + 8 + 2 + rt_w + 2 + 13 + 2 + 14 + 2 + 18 + 2 + status_w;
    if width.is_none_or(|w| wide_w <= w) {
        let hdr = format!(
            "  {:<dev_w$}  {:<8}  {:<rt_w$}  {:<13}  {:>14}  {:<18}  {}",
            "DEVICE", "UDID", "RUNTIME", "MODE", "PHYS FOOTPRINT", "OWNER / SESSION", "STATUS"
        );
        push_header(out, &hdr, use_color);
        for c in &cells {
            let dev: String = c.name.chars().take(dev_w).collect();
            let rt: String = c.runtime.chars().take(rt_w).collect();
            let owner: String = c.owner.chars().take(18).collect();
            out.push_str(&format!(
                "  {}  {}  {}  {}  {:>14}  {}  {}\n",
                pad_visible(&dev, &dev, dev_w),
                pad_visible(&c.short_udid, &paint(&c.short_udid, "2", use_color), 8),
                pad_visible(&rt, &rt, rt_w),
                pad_visible(
                    &c.mode_full,
                    &paint(&c.mode_full, c.mode_code(), use_color),
                    13
                ),
                c.mem,
                pad_visible(&owner, &owner, 18),
                paint(&c.status, c.status_code, use_color),
            ));
        }
        return;
    }
    let w = width.unwrap_or(wide_w);

    // Compact layout: no UDID or daemon count, columns as wide as their content, and the device
    // name shortened (down to 12 columns) to make the row fit.
    let rt_w = max_chars(cells.iter().map(|c| c.runtime.as_str())).max("RUNTIME".len());
    let mode_w = max_chars(cells.iter().map(|c| c.mode.as_str())).max("MODE".len());
    let mem_w = max_chars(cells.iter().map(|c| c.mem.as_str())).max("MEMORY".len());
    let owner_w = max_chars(cells.iter().map(|c| c.owner.as_str()))
        .max("OWNER".len())
        .min(18);
    let fixed = 2 + 2 + rt_w + 2 + mode_w + 2 + mem_w + 2 + owner_w + 2 + status_w;
    let name_w = max_chars(cells.iter().map(|c| c.name.as_str())).clamp("DEVICE".len(), 24);
    let dev_w = name_w.min(w.saturating_sub(fixed));
    if dev_w >= 12.min(name_w) && fixed + dev_w <= w {
        let hdr = format!(
            "  {:<dev_w$}  {:<rt_w$}  {:<mode_w$}  {:>mem_w$}  {:<owner_w$}  STATUS",
            "DEVICE", "RUNTIME", "MODE", "MEMORY", "OWNER"
        );
        push_header(out, &hdr, use_color);
        for c in &cells {
            let dev = fit(&c.name, dev_w);
            let owner = fit(&c.owner, owner_w);
            out.push_str(&format!(
                "  {}  {:<rt_w$}  {}  {:>mem_w$}  {}  {}\n",
                pad_visible(&dev, &dev, dev_w),
                c.runtime,
                pad_visible(&c.mode, &paint(&c.mode, c.mode_code(), use_color), mode_w),
                c.mem,
                pad_visible(&owner, &owner, owner_w),
                paint(&c.status, c.status_code, use_color),
            ));
        }
        return;
    }

    // Narrow layout: two lines per device.
    push_header(out, &fit("  DEVICE  RUNTIME  MODE  MEMORY", w), use_color);
    for c in &cells {
        let first = format!("  {}  {}  {}  {}", c.name, c.runtime, c.mode, c.mem);
        out.push_str(&fit(&first, w));
        out.push('\n');
        let second_vis = format!("    {}  {}  {}", c.short_udid, c.owner, c.status);
        if second_vis.chars().count() <= w {
            out.push_str(&format!(
                "    {}  {}  {}\n",
                paint(&c.short_udid, "2", use_color),
                c.owner,
                paint(&c.status, c.status_code, use_color)
            ));
        } else {
            out.push_str(&fit(&second_vis, w));
            out.push('\n');
        }
    }
}

/// The table header in bold and a dim rule as long as the header.
fn push_header(out: &mut String, hdr: &str, use_color: bool) {
    out.push_str(&paint(hdr, "1", use_color));
    out.push('\n');
    let rule = format!("  {}", "─".repeat(hdr.chars().count().saturating_sub(2)));
    out.push_str(&paint(&rule, "2", use_color));
    out.push('\n');
}

pub fn format_doctor_one_line_summary(rep: &SimFleetStatusReport) -> String {
    let tag = format_budget_source_tag(rep.host_ram_gb, &rep.budget_source);
    let mem_human = if !rep.total_phys_footprint_human.is_empty() {
        rep.total_phys_footprint_human.as_str()
    } else {
        rep.total_rss_human.as_str()
    };
    format!(
        "{}/{} slots ({tag}, boot_gate={}, {} booted / {} available, phys_footprint={}, leased={}, orphan={}, foreign={}, 1m_load={:.2})",
        rep.weighted_slots_used_thirds,
        rep.max_concurrent_sims,
        rep.max_concurrent_boots,
        rep.booted_count,
        rep.available_pool_count,
        mem_human,
        rep.active_leases_count,
        rep.orphan_xcloom_count,
        rep.foreign_count,
        rep.load_avg_1m
    )
}

#[cfg(test)]
#[path = "sim_status_cli_tests.rs"]
mod tests;
