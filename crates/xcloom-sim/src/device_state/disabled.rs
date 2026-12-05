//! Which Apple daemons a simulator runs without, read from `launchd_sim` and from each
//! `disabled.plist` layer.
//!
//! - `launchd_tmp`: `/private/var/tmp/com.apple.CoreSimulator.SimDevice.<UDID>/disabled.plist`,
//!   which `launchd_sim` reads at boot (XCLoom's slimming and `simslim` write here; it survives
//!   shutdown).
//! - `data_volume`: `<device>/data/var/db/com.apple.xpc.launchd/disabled.plist` on the device's
//!   data volume.
//! - `runtime`: disabled in the running `launchd_sim` (`launchctl print-disabled system`) but in
//!   neither file.

use crate::boot::{simctl_args, CommandRunner, XCRUN};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// `launchctl` domain whose disabled services `launchd_sim` reports for the simulator.
pub const PRINT_DISABLED_DOMAIN: &str = "system";

/// Where a disabled daemon was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisabledLayer {
    LaunchdTmp,
    DataVolume,
    Runtime,
}

impl DisabledLayer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LaunchdTmp => "launchd_tmp",
            Self::DataVolume => "data_volume",
            Self::Runtime => "runtime",
        }
    }
}

/// One disabled daemon and the layer it was found in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DisabledEntry {
    pub label: String,
    pub layer: DisabledLayer,
}

/// Labels marked `disabled` in `launchctl print-disabled` output:
///
/// ```text
/// disabled services = {
///     "com.apple.chronod" => disabled
///     "com.apple.pairedsyncd" => enabled
/// }
/// ```
///
/// Fails on output without the `disabled services = {` block, so an unexpected format is never
/// read as "nothing disabled".
pub fn parse_print_disabled(stdout: &str) -> Result<BTreeSet<String>> {
    let mut in_block = false;
    let mut seen_block = false;
    let mut out = BTreeSet::new();
    for line in stdout.lines().map(str::trim) {
        if line.starts_with("disabled services") && line.ends_with('{') {
            in_block = true;
            seen_block = true;
            continue;
        }
        if !in_block {
            continue;
        }
        if line == "}" {
            in_block = false;
            continue;
        }
        let Some((label, state)) = line.split_once("=>") else {
            continue;
        };
        let label = label.trim().trim_matches('"');
        if matches!(state.trim(), "disabled" | "true") && !label.is_empty() {
            out.insert(label.to_string());
        }
    }
    if !seen_block {
        bail!("`launchctl print-disabled` printed no `disabled services` block: {stdout:?}");
    }
    Ok(out)
}

/// Apple daemons the running `launchd_sim` of `udid` has disabled.
pub fn runtime_disabled_with(
    runner: &mut dyn CommandRunner,
    udid: &str,
) -> Result<BTreeSet<String>> {
    let args = simctl_args(&[
        "spawn",
        udid,
        "launchctl",
        "print-disabled",
        PRINT_DISABLED_DOMAIN,
    ]);
    let out = runner
        .run(XCRUN, &args)
        .with_context(|| format!("running xcrun simctl spawn {udid} launchctl print-disabled"))?;
    if !out.success {
        bail!(
            "`xcrun simctl spawn {udid} launchctl print-disabled {PRINT_DISABLED_DOMAIN}` failed: {}",
            out.stderr_text()
        );
    }
    Ok(parse_print_disabled(&String::from_utf8_lossy(&out.stdout))?
        .into_iter()
        .filter(|l| l.starts_with("com.apple."))
        .collect())
}

/// `com.apple.* => true` keys of one `disabled.plist` (empty when absent or unreadable).
pub(crate) fn plist_disabled_apple_keys(path: &Path) -> BTreeSet<String> {
    let Ok((dict, _)) = xcloom_core::plist_ext::read_plist_preserving_format(path) else {
        return BTreeSet::new();
    };
    dict.iter()
        .filter(|(k, v)| k.starts_with("com.apple.") && v.as_boolean() == Some(true))
        .map(|(k, _)| k.clone())
        .collect()
}

/// Apple daemons disabled in either file layer of `udid`, with their layer.
pub fn plist_disabled_entries(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
) -> Vec<DisabledEntry> {
    let mut out = Vec::new();
    if let Ok(p) = crate::boot::sim_disabled_plist_path(launchd_tmp_root, udid) {
        out.extend(
            plist_disabled_apple_keys(&p)
                .into_iter()
                .map(|label| DisabledEntry {
                    label,
                    layer: DisabledLayer::LaunchdTmp,
                }),
        );
    }
    let data = crate::boot::sim_data_disabled_plist_path(devices_root, udid);
    out.extend(
        plist_disabled_apple_keys(&data)
            .into_iter()
            .map(|label| DisabledEntry {
                label,
                layer: DisabledLayer::DataVolume,
            }),
    );
    out.sort();
    out
}

/// Attribute each runtime-disabled label to the file layer that disables it.
pub(crate) fn attribute_layers(
    runtime: &BTreeSet<String>,
    files: &[DisabledEntry],
) -> Vec<DisabledEntry> {
    let mut out: Vec<DisabledEntry> = runtime
        .iter()
        .map(|label| {
            let layer = files
                .iter()
                .find(|e| &e.label == label)
                .map(|e| e.layer)
                .unwrap_or(DisabledLayer::Runtime);
            DisabledEntry {
                label: label.clone(),
                layer,
            }
        })
        .collect();
    out.sort();
    out
}

/// Result of checking that a booted simulator runs stock.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StockVerification {
    /// Apple daemons `launchd_sim` reports disabled, with the layer that disables each.
    pub disabled: Vec<DisabledEntry>,
}

impl StockVerification {
    pub fn is_stock(&self) -> bool {
        self.disabled.is_empty()
    }

    /// Error text naming every disabled daemon and its layer.
    pub fn failure(&self, udid: &str, already_booted: bool) -> Option<String> {
        if self.is_stock() {
            return None;
        }
        let listing = self
            .disabled
            .iter()
            .map(|e| format!("{} ({})", e.label, e.layer.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let fix = if already_booted {
            "it was booted slim and a running simulator cannot switch to stock: shut it down (`xcrun simctl shutdown <udid>`) and boot it again with --stock"
        } else {
            "a layer outside XCLoom still disables them: re-enable them with the tool that slimmed this simulator (`simslim off <udid>` for simslim)"
        };
        Some(format!(
            "simulator {udid} is not stock: {} Apple daemon(s) disabled: {listing}; {fix}",
            self.disabled.len()
        ))
    }
}

/// Check a booted simulator runs with no Apple daemon disabled. Reading `print-disabled` must
/// succeed: a stock boot that cannot be checked is an error, never a pass.
pub fn verify_stock_with(
    runner: &mut dyn CommandRunner,
    udid: &str,
    roots: Option<(&Path, &Path)>,
) -> Result<StockVerification> {
    let runtime =
        runtime_disabled_with(runner, udid).context("checking that the simulator booted stock")?;
    let files = roots
        .map(|(devices_root, tmp_root)| plist_disabled_entries(devices_root, tmp_root, udid))
        .unwrap_or_default();
    Ok(StockVerification {
        disabled: attribute_layers(&runtime, &files),
    })
}
