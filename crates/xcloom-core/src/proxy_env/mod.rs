//! Keep local traffic off HTTP proxies.
//!
//! `reqwest` takes the macOS system proxy (System Settings > Network > Proxies) but not its
//! "Bypass proxy settings" list: the only bypass it honors is `NO_PROXY`. A GUI editor that
//! launches `xcloom mcp` gets no `NO_PROXY` from a shell profile, so requests to the hot reload
//! agent, the local relay or the OTA server on 127.0.0.1 would go to the proxy.
//! [`ensure_local_traffic_bypasses_proxies`] runs once at process start, before any thread or
//! HTTP client exists: with no `NO_PROXY` it takes the system bypass list, and it always adds the
//! loopback names.

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(not(target_os = "macos"))]
#[path = "stub.rs"]
mod platform;

/// Destinations that never go through a proxy.
pub const LOOPBACK_NO_PROXY: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// The `NO_PROXY` value to use: the existing one (or, when there is none, the system bypass
/// list) plus any missing [`LOOPBACK_NO_PROXY`] entry. `None` when nothing needs to change.
pub fn merged_no_proxy(existing: Option<&str>, system_bypass: &[String]) -> Option<String> {
    let existing = existing.map(str::trim).filter(|v| !v.is_empty());
    let mut entries: Vec<String> = match existing {
        Some(v) => v.split(',').map(|e| e.trim().to_string()).collect(),
        None => system_bypass
            .iter()
            .filter_map(|e| bypass_entry_to_no_proxy(e))
            .collect(),
    };
    entries.retain(|e| !e.is_empty());
    let before = entries.len();
    for name in LOOPBACK_NO_PROXY {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(name)) {
            entries.push((*name).to_string());
        }
    }
    (existing.is_none() || entries.len() != before).then(|| entries.join(","))
}

/// One macOS bypass entry in `NO_PROXY` syntax: `*.example.com` becomes `.example.com`;
/// `<local>` (simple host names) has no `NO_PROXY` form and is dropped.
fn bypass_entry_to_no_proxy(entry: &str) -> Option<String> {
    let e = entry.trim();
    if e.is_empty() || e.starts_with('<') {
        return None;
    }
    Some(match e.strip_prefix("*.") {
        Some(rest) => format!(".{rest}"),
        None => e.to_string(),
    })
}

/// Set `NO_PROXY` / `no_proxy` per [`merged_no_proxy`].
///
/// # Safety
///
/// Changes the process environment: call at the start of `main`, while no other thread exists
/// that could read it.
pub unsafe fn ensure_local_traffic_bypasses_proxies() {
    let existing = std::env::var("NO_PROXY")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::env::var("no_proxy").ok());
    let system = if existing.as_deref().is_some_and(|v| !v.trim().is_empty()) {
        Vec::new()
    } else {
        platform::system_proxy_bypass_list()
    };
    if let Some(value) = merged_no_proxy(existing.as_deref(), &system) {
        // SAFETY: the caller guarantees no other thread exists yet.
        unsafe {
            std::env::set_var("NO_PROXY", &value);
            std::env::set_var("no_proxy", &value);
        }
    }
}

#[cfg(test)]
mod tests;
