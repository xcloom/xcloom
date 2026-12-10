use super::direct::{
    LedgerUnavailable, REASON_ACTION_BREAKDOWNS_TRUNCATED, REASON_ENV_CHANGED,
    REASON_LEDGER_UNAVAILABLE, REASON_NORMALIZED_ARGV_CHANGED, REASON_PCM_HASH_CHANGED,
    REASON_SOURCE_INPUTS_CHANGED, REASON_TOOL_VER_CHANGED, REASON_UPSTREAM_ABI_CHANGED,
};
use super::types::{
    REASON_ABSOLUTE_PATH, REASON_EVICTED, REASON_FIRST_SEEN, REASON_INPUT_CHANGED,
    REASON_SAME_MODULE_CHANGED, REASON_SETTINGS_CHANGED, REASON_UPSTREAM_CHANGED,
};
use serde_json::Value;

pub(super) fn advice_with_ledger_status(
    reason: &str,
    prior_unavailable: Option<&LedgerUnavailable>,
) -> &'static str {
    if reason == REASON_LEDGER_UNAVAILABLE
        && matches!(prior_unavailable, Some(LedgerUnavailable::Isolated))
    {
        return "Isolated or untrusted builds do not read the shared Direct action ledger by design; misses could not be diffed against a prior build.";
    }
    advice(reason)
}

pub(super) fn advice(reason: &str) -> &'static str {
    match reason {
        REASON_FIRST_SEEN => "Expected once per task: the next build in any worktree of this repo can hit.",
        REASON_ABSOLUTE_PATH => "A path outside the prefix-mapped roots reaches the cache key; keep XCLOOM_CACHE_PREFIX_MAP=auto and avoid absolute paths in OTHER_SWIFT_FLAGS / header search paths.",
        REASON_INPUT_CHANGED => "Real change: the source differs from the last build of this task.",
        REASON_SAME_MODULE_CHANGED => "This task's primary source is unchanged, but another file in the same module changed (or swift-driver rescheduled the module after a cache-replayed build; XCLOOM_CACHE_FIX_PRIORS=on avoids whole-module rescheduling).",
        REASON_UPSTREAM_CHANGED => "A dependency's interface changed; narrowing public API changes in low-level modules reduces this.",
        REASON_SETTINGS_CHANGED => "Build settings / flags differ from the last build (configuration, xcconfig, command-line overrides).",
        REASON_EVICTED => "Key unchanged but the result is gone: CAS collection (XCLOOM_CAS_MAX_GB) or an interrupted earlier build.",
        REASON_TOOL_VER_CHANGED => "Toolchain, SDK version, or platform identity changed since the previous build.",
        REASON_NORMALIZED_ARGV_CHANGED => "Compiler or linker flags differ from the previous build (build settings, xcconfig, or flag overrides).",
        REASON_ENV_CHANGED => "Action environment variables differ from the previous build.",
        REASON_SOURCE_INPUTS_CHANGED => "Source file or object input content digest changed since the previous build.",
        REASON_UPSTREAM_ABI_CHANGED => "Upstream dependency interface, modulemap, header directory, XCFramework, or macro digest changed.",
        REASON_PCM_HASH_CHANGED => "Explicit module PCM dependency graph hash changed since the previous build.",
        REASON_ACTION_BREAKDOWNS_TRUNCATED => "Per-action breakdown buffer hit the 2048-action cap; some compile/link misses could not be attributed individually.",
        REASON_LEDGER_UNAVAILABLE => "Prior Direct action ledger was unreadable (oversized, symlink/non-regular, or corrupt JSON); misses could not be diffed against the previous build.",
        "direct_cas_miss" => "Direct CAS actions outside the Swift/Clang/Link ActionPlan missed local cache.",
        "direct_non_compile_miss" => "No Swift/Clang/asset/delegated targets compiled; cache miss came from non-compile actions (such as link, bundle signing, or dSYM generation).",
        _ => "No prior ledger record or undecodable cache key; cause cannot be proven.",
    }
}

/// Extract human-readable skip notices from a `priors_fix` JSON object.
pub fn priors_fix_notices(pf: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = pf.get("notices").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                out.push(s.to_string());
            }
        }
        return out;
    }
    if let Some(arr) = pf.get("skipped").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(reason) = item
                .get("reason")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let notice = if reason.starts_with("priors fix skipped:") {
                    reason.to_string()
                } else {
                    format!("priors fix skipped: {reason}")
                };
                if !out.contains(&notice) {
                    out.push(notice);
                }
            }
        }
    }
    out
}

/// Human-readable rendering of [`explain`]'s output.
pub fn format_human(rep: &Value) -> String {
    let mut s = String::new();
    let hits = rep["hits"].as_u64().unwrap_or(0);
    let misses = rep["misses"].as_u64().unwrap_or(0);
    let cacheable = hits + misses;
    if rep["engine"].as_str() == Some("direct") {
        let total = rep["tasks_total"].as_u64().unwrap_or(cacheable);
        let cached = rep["tasks_cached"].as_u64().unwrap_or(hits);
        let executed = rep["tasks_executed"]
            .as_u64()
            .filter(|_| rep.get("tasks_total").is_some())
            .unwrap_or(misses);
        let compiled_opt = rep
            .get("tasks_compiled")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                let has_compile_counters = rep.get("compiled_swift_targets").is_some()
                    || rep.get("compiled_spm_targets").is_some()
                    || rep.get("compiled_actool_catalogs").is_some()
                    || rep.get("compiled_clang_units").is_some()
                    || rep.get("compiled_resources").is_some()
                    || rep.get("compiled_delegated_targets").is_some();
                has_compile_counters.then(|| {
                    rep["compiled_swift_targets"].as_u64().unwrap_or(0)
                        + rep["compiled_spm_targets"].as_u64().unwrap_or(0)
                        + rep["compiled_actool_catalogs"].as_u64().unwrap_or(0)
                        + rep["compiled_clang_units"].as_u64().unwrap_or(0)
                        + rep["compiled_resources"].as_u64().unwrap_or(0)
                        + rep["compiled_delegated_targets"].as_u64().unwrap_or(0)
                })
            });
        match compiled_opt {
            Some(compiled) if compiled < executed => {
                let non_compile = executed.saturating_sub(compiled);
                s.push_str(&format!(
                    "cache: {hits} hit / {misses} miss of {total} tasks ({compiled} compiled, {non_compile} non-compile executed, {cached} cached)\n"
                ));
            }
            Some(compiled) => {
                s.push_str(&format!(
                    "cache: {hits} hit / {misses} miss of {total} tasks ({compiled} compiled, {cached} cached)\n"
                ));
            }
            None => {
                s.push_str(&format!(
                    "cache: {hits} hit / {misses} miss of {total} tasks ({executed} compiled, {cached} cached)\n"
                ));
            }
        }
    } else {
        let total_tasks = rep["tasks_executed"].as_u64().unwrap_or(0);
        let non_cached = total_tasks.saturating_sub(hits);
        s.push_str(&format!(
            "cache: {hits} hit / {misses} miss of {cacheable} cacheable tasks; {total_tasks} total tasks ({hits} cached, {non_cached} executed)\n"
        ));
    }
    if let Some(rs) = rep["reasons"].as_array() {
        if !rs.is_empty() {
            s.push_str("misses by reason:\n");
        }
        for r in rs {
            let n = r["count"].as_u64().unwrap_or(0);
            let pct = if misses > 0 {
                100.0 * n as f64 / misses as f64
            } else {
                0.0
            };
            s.push_str(&format!(
                "  {:<22} {:>5} ({pct:>4.1}%)  {}\n",
                r["reason"].as_str().unwrap_or(""),
                n,
                r["advice"].as_str().unwrap_or("")
            ));
            for e in r["examples"].as_array().into_iter().flatten().take(3) {
                s.push_str(&format!("      e.g. {}\n", e.as_str().unwrap_or("")));
            }
        }
    }
    if let Some(u) = rep["unknown_share"].as_f64() {
        s.push_str(&format!(
            "unattributed (unknown): {:.1}% of misses\n",
            u * 100.0
        ));
    }
    if let Some(cats) = rep["uncacheable_by_category"].as_object() {
        let mut v: Vec<(&String, &Value)> = cats.iter().collect();
        v.sort_by(|a, b| {
            b.1["seconds"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a.1["seconds"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        if !v.is_empty() {
            s.push_str("not covered by the compilation cache (task-seconds):\n");
        }
        for (k, c) in v {
            let kinds: Vec<&str> = c["kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str())
                .collect();
            s.push_str(&format!(
                "  {:<22} {:>4} tasks {:>8.2}s  {}\n",
                k,
                c["tasks"].as_u64().unwrap_or(0),
                c["seconds"].as_f64().unwrap_or(0.0),
                kinds.join(", ")
            ));
        }
    }
    if let Some(sc) = rep["script_phases_run"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        let names: Vec<&str> = sc.iter().filter_map(|x| x.as_str()).collect();
        s.push_str(&format!("script phases run: {}\n", names.join("; ")));
    }
    let env = &rep["environment"];
    if env["drift"]["changed_since_last_build"].as_bool() == Some(true) {
        s.push_str(&format!(
            "environment changed since the last build of this worktree: +{} -{} ~{}\n",
            env["drift"]["added"], env["drift"]["removed"], env["drift"]["changed"]
        ));
    }
    if let Some(n) = env["dropped_variables"].as_u64().filter(|n| *n > 0) {
        s.push_str(&format!("{n} session-specific environment variable(s) kept out of xcodebuild (XCLOOM_BUILD_ENV=inherit to pass all)\n"));
    }
    if let Some(pf) = rep.get("priors_fix").filter(|v| v.is_object()) {
        for notice in priors_fix_notices(pf) {
            s.push_str(&format!("{notice}\n"));
        }
        if let Some(reason) = pf
            .get("skipped_reason")
            .and_then(|v| v.as_str())
            .filter(|r| !r.is_empty())
        {
            s.push_str(&format!("priors fix skipped: {reason}\n"));
        }
    }
    s
}

/// `--explain-cache`: print the cache setup and the miss attribution of a local build result to
/// stderr (stdout stays machine-readable under `--json`).
pub fn print_explain_report(res: &Value) {
    let mut out = String::from("xcloom cache report\n");
    if let Some(ds) = res["cache_setup"]["decisions"].as_array() {
        for d in ds {
            out.push_str(&format!("  setup: {}\n", d.as_str().unwrap_or("")));
        }
    }
    match res.get("cache_report").filter(|r| r.is_object()) {
        Some(rep) => out.push_str(&format_human(rep)),
        None => out.push_str(
            "no cache report (only successful `build --local` runs on macOS are attributed)\n",
        ),
    }
    if let Some(p) = res["xcodebuild_log"].as_str() {
        out.push_str(&format!("full xcodebuild log: {p}\n"));
    }
    eprint!("{out}");
}
