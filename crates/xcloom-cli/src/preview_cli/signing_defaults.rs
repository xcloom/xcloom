//! Signing choices `xcloom preview` makes without flags: the provisioning profiles offered to
//! nested `.appex` / Watch bundles when no `--extension-profile` is given, and the connected
//! iPhone a profile is preferred for when no `--device-udid` is given.

use std::path::{Path, PathBuf};
use xcloom_sign::profile::{ProfileChannel, ProvisioningProfileMeta};
use xcloom_sign::DiscoveredProfile;

/// What a nested bundle's profile must share with the main app's.
pub(crate) struct ExtensionPoolCriteria<'a> {
    /// The main app's profile, which is never offered again.
    pub(crate) root_profile: &'a Path,
    pub(crate) team_id: &'a str,
    pub(crate) channel: ProfileChannel,
    /// Lowercase SHA-256 of the signing certificate; `None` when unknown (ad hoc material).
    pub(crate) cert_sha256: Option<&'a str>,
    /// The `.dev` root bundle ID; nested bundles are `<dev_bid>.<rest>`.
    pub(crate) dev_bundle_id: &'a str,
    /// `--device-udid`: a profile must include it.
    pub(crate) required_udid: Option<&'a str>,
    /// Connected iPhones: among profiles with the same App ID, those that include one win.
    pub(crate) preferred_udids: &'a [String],
    pub(crate) now_unix: i64,
}

/// Whether `meta` can provision some bundle nested under `dev_bid`: an App ID under
/// `<dev_bid>.`, or a wildcard that covers one.
fn covers_nested_bundle(meta: &ProvisioningProfileMeta, dev_bid: &str) -> bool {
    meta.bundle_id_pattern.starts_with(&format!("{dev_bid}."))
        || meta.matches_bundle_id(&format!("{dev_bid}.x"))
}

/// Profiles to offer nested bundles, in a stable order. The signer picks one per bundle by App ID
/// (the most specific wins), so this only removes what must never be used: another team or
/// channel, a profile without the signing certificate, an expired one, one that cannot cover any
/// nested bundle, and one missing `--device-udid`.
pub(crate) fn extension_profile_pool(
    profiles: &[DiscoveredProfile],
    c: &ExtensionPoolCriteria<'_>,
) -> Vec<PathBuf> {
    let fits = |p: &&DiscoveredProfile| {
        let m = &p.meta;
        p.path != c.root_profile
            && m.team_id == c.team_id
            && m.profile_channel == c.channel
            && !m.is_expired_at(c.now_unix)
            && c.cert_sha256.is_none_or(|sha| m.contains_cert_sha256(sha))
            && c.required_udid.is_none_or(|u| m.contains_device_udid(u))
            && covers_nested_bundle(m, c.dev_bundle_id)
    };
    let candidates: Vec<&DiscoveredProfile> = profiles.iter().filter(fits).collect();
    let has_preferred =
        |m: &ProvisioningProfileMeta| c.preferred_udids.iter().any(|u| m.contains_device_udid(u));
    let mut out: Vec<PathBuf> = candidates
        .iter()
        .filter(|p| {
            // Among profiles for the same App ID, keep those covering a connected iPhone when
            // one does; otherwise keep them all.
            has_preferred(&p.meta)
                || !candidates.iter().any(|o| {
                    o.meta.app_id_pattern == p.meta.app_id_pattern && has_preferred(&o.meta)
                })
        })
        .map(|p| p.path.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether `app` has nested bundles that need their own profiles.
pub(crate) fn has_nested_bundles(app: &Path) -> bool {
    ["PlugIns", "Extensions", "Watch"]
        .iter()
        .any(|d| app.join(d).is_dir())
}

/// [`extension_profile_pool`] over the local profile folders (XCLoom cache, Xcode, MobileDevice).
/// Inside `cargo test` only `XCLOOM_LOCAL_PROFILE_DIRS` is read, never the developer's own
/// folders.
pub(crate) fn discover_extension_profiles(
    prov_cache: Option<&Path>,
    c: &ExtensionPoolCriteria<'_>,
) -> Vec<PathBuf> {
    if xcloom_core::config::is_cargo_test_process()
        && std::env::var_os("XCLOOM_LOCAL_PROFILE_DIRS").is_none()
    {
        return Vec::new();
    }
    let dirs = xcloom_sign::default_local_profile_dirs(prov_cache);
    extension_profile_pool(&xcloom_sign::load_profiles_with_paths(&dirs), c)
}

/// Longest the connected-device probe may take; past it the preview goes on without the hint.
pub(crate) const CONNECTED_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// Whether anything would use the connected iPhones: the main profile preference (no
/// `--device-udid`, no `--profile`) or the nested bundles' profile pool (no `--device-udid`, no
/// `--extension-profile`, and the app has nested bundles). Pure.
pub(crate) fn should_probe_connected_devices(
    device_udid_given: bool,
    profile_given: bool,
    extension_profiles_given: bool,
    has_nested_bundles: bool,
) -> bool {
    !device_udid_given && (!profile_given || (!extension_profiles_given && has_nested_bundles))
}

/// UDIDs of the iPhones `devicectl` lists with a live connection, to prefer a profile that
/// covers them. Empty off macOS, inside `cargo test`, or when `devicectl` is unavailable or
/// slower than [`CONNECTED_PROBE_TIMEOUT`]: the preference is a hint, so a failure to list
/// devices never stops a preview.
pub(crate) fn connected_device_udids() -> Vec<String> {
    if !cfg!(target_os = "macos") || xcloom_core::config::is_cargo_test_process() {
        return Vec::new();
    }
    xcloom_sim::list_physical_devices_within(CONNECTED_PROBE_TIMEOUT)
        .map(|devs| connected_udids_of(&devs))
        .unwrap_or_default()
}

/// The UDIDs of devices online now (`wired`, `localNetwork`, or a `connected` tunnel) and not
/// reported unpaired, in listing order. Pure.
pub(crate) fn connected_udids_of(devs: &[xcloom_sim::PhysicalDevice]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in devs {
        let online = matches!(d.transport.trim(), "wired" | "localNetwork" | "connected");
        // Older `devicectl` output has no pairing state (`unknown`); only a stated other one
        // rules a device out.
        let paired = matches!(d.pairing_state.trim(), "paired" | "unknown" | "");
        if d.udid.trim().is_empty() || !online || !paired {
            continue;
        }
        if !out.contains(&d.udid) {
            out.push(d.udid.clone());
        }
    }
    out
}

#[cfg(test)]
#[path = "signing_defaults_tests.rs"]
mod tests;
