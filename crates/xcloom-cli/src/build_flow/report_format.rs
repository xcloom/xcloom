//! Terminal rendering of a build: phase labels, live status lines, the phase timing breakdown,
//! and the final summary.

use serde_json::Value;

pub(crate) fn default_phase_label(key: &str) -> String {
    match key.trim().to_ascii_lowercase().as_str() {
        "queue" => "Queue".to_string(),
        "plan" => "Plan build graph".to_string(),
        "source_sync" | "prep" | "fetch_source" | "sync" => "Source sync".to_string(),
        "cas_prefetch" | "cache_prefetch" | "cas_pull" => "Cache prefetch".to_string(),
        "spm" | "spm_resolve" => "Resolve packages".to_string(),
        "scripts" => "Run scripts".to_string(),
        "compile" | "build" | "archive" => "Compile & link".to_string(),
        "assets" | "actool" => "Compile assets".to_string(),
        "link" => "Link".to_string(),
        "bundle_sign" | "codesign" | "sign" => "Sign bundle".to_string(),
        "dsym" => "Generate dSYM".to_string(),
        "finalize" => "Finalize".to_string(),
        "receipt" => "Build receipt".to_string(),
        "pipeline" => "Pipeline overhead".to_string(),
        "cas_push" | "cache_push" => "Cache push".to_string(),
        "export" | "sign_export" => "Sign & export".to_string(),
        "artifact_upload" | "upload" => "Artifact upload".to_string(),
        "testflight" | "distribute" => "Distribute".to_string(),
        other => {
            let words = other.replace(['_', '-'], " ");
            let mut chars = words.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => "Running".to_string(),
            }
        }
    }
}

pub(crate) fn format_stream_status_line(payload: &Value) -> Option<String> {
    match payload["status"].as_str()? {
        "queued" => {
            let qi = payload["queue_info"].as_object()?;
            let pos = qi
                .get("position")
                .and_then(Value::as_u64)
                .filter(|&p| p > 0);
            let total = qi
                .get("total_queued")
                .and_then(Value::as_u64)
                .filter(|&t| t > 0);
            let detail = qi
                .get("reason_detail")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    qi.get("reason")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            let eta = qi
                .get("estimated_wait_seconds")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v > 0.0);

            let mut line = String::from("xcloom: queued");
            match (pos, total) {
                (Some(p), Some(t)) => line.push_str(&format!(" #{p}/{t}")),
                (Some(p), None) => line.push_str(&format!(" #{p}")),
                _ => {}
            }
            if let Some(d) = detail {
                line.push_str(&format!(" - {d}"));
            }
            if let Some(s) = eta {
                let secs = s.round().max(1.0) as u64;
                line.push_str(&format!(" (~{secs}s)"));
            }
            Some(line)
        }
        "running" => {
            let phase_key = payload["current_phase"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let label = payload["phases"]
                .as_array()
                .and_then(|arr| {
                    arr.iter().find_map(|item| {
                        let key = item.get("key")?.as_str()?.trim();
                        if key.eq_ignore_ascii_case(phase_key) {
                            item.get("label")?
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_else(|| default_phase_label(phase_key));
            Some(crate::remote_progress::running_line(
                payload, phase_key, &label,
            ))
        }
        _ => None,
    }
}

pub(crate) fn format_phases_breakdown(build: &Value) -> Option<String> {
    let arr = build["phases"].as_array()?;
    struct PhaseRow {
        key: String,
        label: String,
        seconds: f64,
        metered: bool,
        status: String,
    }
    let mut rows = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(seconds) = obj
            .get("seconds")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
        else {
            continue;
        };
        let key = obj
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        let label = obj
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
            .or_else(|| (!key.is_empty()).then(|| default_phase_label(&key).to_lowercase()));
        let Some(label) = label else {
            continue;
        };
        let metered = obj.get("metered").and_then(Value::as_bool).unwrap_or(false);
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        rows.push(PhaseRow {
            key,
            label,
            seconds,
            metered,
            status,
        });
    }

    let has_other_phases = rows.iter().any(|r| r.key != "queue");
    let mut formatted = Vec::with_capacity(rows.len());
    for row in rows {
        if has_other_phases && row.key == "queue" && row.seconds < 0.05 {
            continue;
        }
        let mut seg = format!("{} {:.2}s", row.label, row.seconds);
        if row.metered {
            seg.push_str(" (metered)");
        }
        match row.status.as_str() {
            "failed" => seg.push_str(" [failed]"),
            "running" => seg.push_str(" [running]"),
            _ => {}
        }
        formatted.push(seg);
    }
    if formatted.is_empty() {
        None
    } else {
        Some(formatted.join(" · "))
    }
}

/// Shortest cache saving worth printing: below this the figure is noise next to the build time.
const SAVED_MIN_MS: u64 = 500;

/// Human summary of a local `xcloom build` (both engines):
///
/// ```text
/// ✓ Built BenchShowcase (Debug) in 1.6s · direct · 2 of 5 compile steps from cache · saved 7.8s
///   app   ~/.cache/xcloom/derived-data/.../BenchShowcase.app
///   next  xcloom run
/// ```
///
/// The cache count is `cache_hits` of `cache_hits + cache_misses` (compile steps for the Direct
/// Engine, build tasks for `xcodebuild`); the progress line counts targets, so the summary names
/// its unit. A product that is not an `.app` bundle is labelled `bin`. The internal build id
/// stays in `--json`. `saved` is `cas_saved_recompute_ms`, the measured
/// compile time of the cache entries this build reused; it is left out below half a second and
/// when the engine did not measure it. It reads `saved ≥7.8s` when some reused entries carry no
/// recorded cost (`cas_hits_with_cost < cas_entries_reused`, or a report without the count), so
/// a partial sum is never shown as the whole saving. `next` is the follow-up command, given by
/// the caller.
pub(crate) fn format_local_build_summary(
    build: &Value,
    env: crate::term_style::TermEnv,
    home: Option<&std::path::Path>,
    next: Option<&str>,
) -> String {
    let status = build["status"].as_str().unwrap_or("failed");
    let ok = status == "succeeded";
    let text = |key: &str| build[key].as_str().map(str::trim).filter(|s| !s.is_empty());
    let mut what = text("scheme").unwrap_or("the app").to_string();
    if let Some(config) = text("configuration") {
        what.push_str(&format!(" ({config})"));
    }
    let secs = build["total_seconds"].as_f64().unwrap_or(0.0);
    let mark = crate::term_style::status_mark(ok, env);
    let mut head = match status {
        "succeeded" => format!("{mark} Built {what} in {secs:.1}s"),
        "canceled" => format!("{mark} Build canceled: {what} after {secs:.1}s"),
        _ => format!("{mark} Build failed: {what} after {secs:.1}s"),
    };
    let mut facts: Vec<String> = Vec::new();
    if let Some(engine) = text("engine") {
        facts.push(engine.to_string());
    }
    let hits = build["cache_hits"].as_u64().unwrap_or(0);
    let misses = build["cache_misses"].as_u64().unwrap_or(0);
    if ok && hits + misses > 0 {
        facts.push(format!(
            "{hits} of {} compile steps from cache",
            hits + misses
        ));
    }
    if let Some(saved_ms) = build["cas_saved_recompute_ms"]
        .as_u64()
        .filter(|&ms| ok && ms >= SAVED_MIN_MS)
    {
        let with_cost = build["cas_hits_with_cost"].as_u64().unwrap_or(0);
        let complete = build["cas_entries_reused"]
            .as_u64()
            .is_some_and(|reused| with_cost >= reused);
        let bound = if complete { "" } else { "≥" };
        facts.push(format!("saved {bound}{:.1}s", saved_ms as f64 / 1000.0));
    }
    let pulled = build["remote_cas_pulled"].as_u64().unwrap_or(0);
    let pushed = build["remote_cas_pushed"].as_u64().unwrap_or(0);
    if pulled > 0 || pushed > 0 {
        facts.push(format!("remote cache {pulled} pulled, {pushed} pushed"));
    }
    for fact in facts {
        head.push_str(" · ");
        head.push_str(&fact);
    }
    let mut lines = vec![head];
    if let Some(reason) = text("engine_fallback_reason") {
        lines.push(format!("  fell back to xcodebuild: {reason}"));
    }
    let fallbacks = fallback_lines(build);
    if !fallbacks.is_empty() {
        lines.extend(fallbacks);
    } else if let Some(names) = build["delegated_targets"].as_array() {
        // Reports without `fallbacks` (remote builds) name the delegated targets only.
        let names: Vec<&str> = names
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .collect();
        if !names.is_empty() {
            lines.push(format!("  built by xcodebuild: {}", names.join(", ")));
        }
    }
    if let Some(line) = always_run_scripts_line(build) {
        lines.push(line);
    }
    if let Some(line) = receipt_line(build) {
        lines.push(line);
    }
    if ok {
        if let Some(app) = text("app_path") {
            lines.push(format!(
                "  {:<5} {}",
                product_label(app),
                crate::term_style::tilde_path(app, home)
            ));
        }
        if let Some(next) = next {
            lines.push(format!("  next  {next}"));
        }
    }
    lines.join("\n")
}

/// Concise summary line for always-run `PBXShellScriptBuildPhase` executions, when present.
fn always_run_scripts_line(build: &Value) -> Option<String> {
    let obj = build.get("always_run_scripts")?.as_object()?;
    let count = obj
        .get("count")
        .and_then(Value::as_u64)
        .filter(|&c| c > 0)?;
    let total_ms = obj.get("total_ms").and_then(Value::as_u64).unwrap_or(0);
    let dur = if total_ms >= 1000 {
        format!("{:.1}s", total_ms as f64 / 1000.0)
    } else {
        format!("{total_ms}ms")
    };
    let names: Vec<&str> = obj
        .get("names")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .collect()
        })
        .unwrap_or_default();
    if names.is_empty() {
        Some(format!("  scripts  {count} always-run ({dur})"))
    } else {
        const MAX_SHOWN: usize = 4;
        let shown = if names.len() > MAX_SHOWN {
            format!(
                "{} (+{} more)",
                names[..MAX_SHOWN].join(", "),
                names.len() - MAX_SHOWN
            )
        } else {
            names.join(", ")
        };
        Some(format!("  scripts  {count} always-run ({dur}): {shown}"))
    }
}

/// Identify whole-product reuse separately from individual cache lookups.
fn receipt_line(build: &Value) -> Option<String> {
    if build["receipt_hit"] == true {
        return Some("  receipt  reused existing product".into());
    }
    let reason = build
        .get("receipt_skip_reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let path = build
        .get("receipt_skip_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match path {
        Some(p) => Some(format!("  receipt  skipped ({reason}: {p})")),
        None => Some(format!("  receipt  skipped ({reason})")),
    }
}

/// One line per entry of the report's `fallbacks` (target, category, the reason's first line).
fn fallback_lines(build: &Value) -> Vec<String> {
    const MAX_REASON: usize = 160;
    let Some(list) = build["fallbacks"].as_array() else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|f| {
            let target = f["target"].as_str()?;
            let category = f["category"].as_str()?.replace('_', " ");
            let reason = f["reason"]
                .as_str()
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("");
            let reason = match reason.char_indices().nth(MAX_REASON) {
                Some((i, _)) => format!("{}…", &reason[..i]),
                None => reason.to_string(),
            };
            Some(format!("  fallback ({category}) {target}: {reason}"))
        })
        .collect()
}

/// Summary label for a build product: `app` for an `.app` bundle, `bin` for anything else (a
/// SwiftPM executable is a bare Mach-O file).
pub(crate) fn product_label(path: &str) -> &'static str {
    let is_bundle = std::path::Path::new(path.trim_end_matches('/'))
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("app"));
    if is_bundle {
        "app"
    } else {
        "bin"
    }
}

/// Follow-up command for a successful local build on `platform`: launch it where it was built
/// for. `repo_flag` is ` --repo <dir>` when the build was not run from the project directory.
pub(crate) fn local_build_next_step(platform: &str, repo_flag: &str) -> Option<String> {
    let device = match platform {
        "ios-simulator" => "",
        "macos" => " --device macos",
        "ios" => " --device physical",
        _ => return None,
    };
    Some(format!("xcloom run{device}{repo_flag}"))
}

pub(crate) fn format_summary(build: &Value) -> String {
    let st = build["status"].as_str().unwrap_or("?");
    if st == "dry_run" {
        return format!(
            "[DRY RUN] xcloom {} plan: {} step(s), {} external change(s); nothing was built, uploaded or changed",
            build["mode"].as_str().unwrap_or("build"),
            build["steps"].as_array().map_or(0, Vec::len),
            build["external_changes"].as_array().map_or(0, Vec::len),
        );
    }
    let tag = match st {
        "succeeded" => "OK",
        "canceled" => "CANCELED",
        "queued" | "running" => "RUNNING",
        _ => "FAIL",
    };
    let tot = build["total_seconds"].as_f64().unwrap_or(0.0);
    let arch = build["archive_seconds"].as_f64().unwrap_or(0.0);
    let exp = build["export_seconds"].as_f64();
    let up = build["upload_seconds"].as_f64();
    let hits = build["cache_hits"].as_i64().unwrap_or(0);
    let misses = build["cache_misses"].as_i64().unwrap_or(0);
    // `archive_seconds` is the packaging step; a plain `build` has none worth showing.
    let mut parts = vec![format!(
        "[{tag}] {} in {tot:.1}s",
        build["build_id"].as_str().unwrap_or("")
    )];
    let show_archive = match build["mode"].as_str() {
        Some("build") => false,
        Some(_) => true,
        None => arch > 0.0,
    };
    let mut steps: Vec<String> = Vec::new();
    if show_archive {
        steps.push(format!("archive {arch:.1}s"));
    }
    if let Some(e) = exp {
        steps.push(format!("export {e:.1}s"));
    }
    if let Some(u) = up {
        steps.push(format!("upload {u:.1}s"));
    }
    if !steps.is_empty() {
        parts.push(format!(" ({})", steps.join(", ")));
    }
    if st == "queued"
        && let Some(qi) = build["queue_info"].as_object()
    {
        let pos = qi
            .get("position")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0);
        let total = qi
            .get("total_queued")
            .and_then(Value::as_u64)
            .filter(|&t| t > 0);
        let reason = qi
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut q = String::from(" | queue");
        let mut has_detail = false;
        match (pos, total) {
            (Some(p), Some(t)) => {
                q.push_str(&format!(" #{p}/{t}"));
                has_detail = true;
            }
            (Some(p), None) => {
                q.push_str(&format!(" #{p}"));
                has_detail = true;
            }
            _ => {}
        }
        if let Some(r) = reason {
            q.push_str(&format!(" ({r})"));
            has_detail = true;
        }
        if let Some(eta) = qi
            .get("estimated_wait_seconds")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
        {
            let secs = eta.round().max(1.0) as u64;
            q.push_str(&format!(" ~{secs}s"));
            has_detail = true;
        }
        if has_detail {
            parts.push(q);
        }
    }
    if let Some(eng) = build["engine"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!(" | engine {eng}"));
    }
    if let Some(badge) = crate::remote_progress::vm_boot_badge(
        build["vm_boot_kind"]
            .as_str()
            .or_else(|| build["extra"]["vm_boot_kind"].as_str()),
    ) {
        parts.push(format!(" | {badge}"));
    }
    if let Some(mac_s) = build["mac_seconds"]
        .as_f64()
        .or_else(|| build["extra"]["mac_seconds"].as_f64())
        .filter(|v| v.is_finite() && *v >= 0.0)
    {
        parts.push(format!(" | mac {mac_s:.2}s"));
    }
    if hits + misses > 0 {
        let pct = (hits as f64 * 100.0) / (hits + misses) as f64;
        parts.push(format!(" | cache {hits}/{} ({pct:.1}%)", hits + misses));
    } else if let Some(rate) = build["cache_hit_rate"].as_f64() {
        parts.push(format!(" | cache {:.0}% incremental", rate * 100.0));
    }
    if let Some(scan_hits) = build["explicit_scan_cache_hits"].as_u64()
        && scan_hits > 0
    {
        parts.push(format!(" | scan-cache {scan_hits}"));
    }
    let remote_pulled = build["remote_cas_pulled"].as_u64().unwrap_or(0);
    let remote_pushed = build["remote_cas_pushed"].as_u64().unwrap_or(0);
    if remote_pulled > 0 || remote_pushed > 0 {
        parts.push(format!(
            " | remote-cas pull={remote_pulled} push={remote_pushed}"
        ));
    }
    if let Some(delegated) = build["delegated_targets"].as_array() {
        let names: Vec<&str> = delegated
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .collect();
        if !names.is_empty() {
            parts.push(format!(" | delegated: {}", names.join(", ")));
        }
    }
    // `build` mode always compiles with CURRENT_PROJECT_VERSION=1, so its build number means
    // nothing; only archives and uploads carry a real one.
    let bn = build["build_number"].as_str().filter(|s| !s.is_empty());
    match (build["mode"].as_str(), bn) {
        (Some("testflight"), Some(bn)) => parts.push(format!(" | TestFlight #{bn}")),
        (Some("archive") | None, Some(bn)) => parts.push(format!(" | build #{bn}")),
        _ => {}
    }
    if let Some(reason) = build["engine_fallback_reason"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("\n  engine fallback: {reason}"));
    }
    if let Some(phases_line) = format_phases_breakdown(build) {
        parts.push(format!("\n  phases: {phases_line}"));
    }
    if let Some(line) = crate::vm_reuse_cli::vm_reuse_line(build) {
        parts.push(format!("\n  {line}"));
    }
    for (key, label) in [
        ("app_path", "app"),
        ("downloaded_app_path", "downloaded app"),
        ("ipa_path", "ipa"),
    ] {
        if let Some(p) = build[key].as_str().filter(|s| !s.is_empty()) {
            parts.push(format!("\n  {label}: {p}"));
        }
    }
    parts.join("")
}

#[cfg(test)]
#[path = "report_format_tests.rs"]
mod tests;
