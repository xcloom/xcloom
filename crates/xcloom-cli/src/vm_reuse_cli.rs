//! Same-tenant VM reuse on the client: `xcloom builds reset-vm` (`POST /v1/account/reset-vm`) and
//! the line a build summary prints when the build ran on a VM that ran earlier builds of the
//! same workspace (`vm_reused` / `vm_reuse_seq` on `GET /v1/builds/:id`).

use crate::cloud_api::CloudApi;
use anyhow::Result;
use serde_json::Value;

/// `POST /v1/account/reset-vm`: the server condemns every VM it kept for this workspace and
/// bumps the workspace's VM generation, so the next build starts on a fresh VM.
pub(crate) async fn reset_vm(api: &CloudApi) -> Result<Value> {
    api.json(reqwest::Method::POST, "/v1/account/reset-vm", None)
        .await
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// One line for `reset-vm`, in the server's own counts.
pub(crate) fn render_reset_vm(doc: &Value) -> String {
    let slot = doc["slot_id"].as_str().unwrap_or("this workspace");
    let generation = doc["vm_generation"].as_i64().unwrap_or(0);
    let done = match doc["condemned_vms"].as_u64().unwrap_or(0) {
        0 => format!("No warm VMs were kept for {slot}"),
        n => format!("Retired {} for {slot}", plural(n, "warm VM", "warm VMs")),
    };
    format!("{done}; the next build starts on a fresh VM (VM generation {generation}).")
}

/// `vm: ...` for a build that ran on a reused VM; `None` for a fresh VM or an older server.
pub(crate) fn vm_reuse_line(build: &Value) -> Option<String> {
    if build["vm_reused"].as_bool() != Some(true) {
        return None;
    }
    let after = match build["vm_reuse_seq"].as_u64().filter(|n| *n > 0) {
        Some(n) => format!("after {}", plural(n, "earlier build", "earlier builds")),
        // An older server, or a count it did not send.
        None => "from an earlier build".to_string(),
    };
    Some(format!(
        "vm: reused {after} of this workspace (--fresh-vm starts on a fresh VM)"
    ))
}
