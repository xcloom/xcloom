//! StoreKit 2 (`SKTestSession` / Octane) simulator pre-staging helpers.
//!
//! When a hosted iOS Simulator test bundle launches its `TEST_HOST` app directly via
//! `simctl spawn` (without `xcodebuild`), the host app may connect to `storekitd` during
//! launch before a test constructs `SKTestSession(contentsOf:)`. If `storekitd`'s Octane
//! persistence directory (`group.com.apple.storekit/Documents/Persistence/Octane/<bundle_id>/Configuration.storekit`)
//! does not exist when the host app opens its first XPC session, `storekitd` caches a
//! `Sandbox` client context and `Product.products(for:)` hits `amp-api.sandbox.apple.com`
//! and returns `[]` even after `SKTestSession` writes `Configuration.storekit`.
//!
//! Pre-staging `Configuration.storekit` into `group.com.apple.storekit` before spawning the
//! host app matches Xcode's scheme-level `<StoreKitConfigurationFileReference>` staging so
//! `storekitd` binds the client to `XcodeTest` from its very first XPC request.

use crate::boot::default_sim_devices_root;
use crate::udid::validate_lease_udid;
use anyhow::{bail, Context, Result};
use plist::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::plist_ext::read_plist_preserving_format;

const STOREKIT_APP_GROUP_ID: &str = "group.com.apple.storekit";
const MCM_METADATA_FILENAME: &str = ".com.apple.mobile_container_manager.metadata.plist";

fn validate_bundle_id_segment(bundle_id: &str) -> Result<&str> {
    let trimmed = bundle_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        bail!("refusing unsafe bundle identifier '{bundle_id}' for StoreKit Octane staging");
    }
    Ok(trimmed)
}

/// Locate the simulator's `group.com.apple.storekit` shared AppGroup container under
/// `<devices_root>/<udid>/data/Containers/Shared/AppGroup/`.
pub fn find_storekit_app_group_dir_in(devices_root: &Path, udid: &str) -> Option<PathBuf> {
    let clean_udid = validate_lease_udid(udid).ok()?;
    let app_groups_dir = devices_root
        .join(&clean_udid)
        .join("data")
        .join("Containers")
        .join("Shared")
        .join("AppGroup");
    let meta = fs::symlink_metadata(&app_groups_dir).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return None;
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(&app_groups_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for dir in entries {
        let Ok(dm) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if dm.file_type().is_symlink() || !dm.file_type().is_dir() {
            continue;
        }
        let plist_path = dir.join(MCM_METADATA_FILENAME);
        let Ok(pm) = fs::symlink_metadata(&plist_path) else {
            continue;
        };
        if pm.file_type().is_symlink() || !pm.file_type().is_file() {
            continue;
        }
        if let Ok((dict, _)) = read_plist_preserving_format(&plist_path)
            && dict
                .get("MCMMetadataIdentifier")
                .and_then(Value::as_string)
                .is_some_and(|id| id == STOREKIT_APP_GROUP_ID)
        {
            return Some(dir);
        }
    }
    None
}

/// Stage `storekit_path` into `<storekit_app_group>/Documents/Persistence/Octane/<bundle_id>/Configuration.storekit`
/// under `devices_root`. Returns `Ok(Some(dest))` when staged, or `Ok(None)` if the simulator
/// does not yet have a `group.com.apple.storekit` AppGroup container on disk.
pub fn stage_storekit_configuration_at(
    devices_root: &Path,
    udid: &str,
    bundle_id: &str,
    storekit_path: &Path,
) -> Result<Option<PathBuf>> {
    let clean_udid = validate_lease_udid(udid)?;
    let clean_bid = validate_bundle_id_segment(bundle_id)?;
    let src_meta = fs::symlink_metadata(storekit_path)
        .with_context(|| format!("stat StoreKit config '{}'", storekit_path.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        bail!(
            "refusing non-regular StoreKit config '{}'",
            storekit_path.display()
        );
    }
    let Some(app_group) = find_storekit_app_group_dir_in(devices_root, &clean_udid) else {
        return Ok(None);
    };
    let octane_dir = app_group
        .join("Documents")
        .join("Persistence")
        .join("Octane")
        .join(clean_bid);
    let assets_dir = octane_dir.join("Assets");
    fs::create_dir_all(&assets_dir).with_context(|| {
        format!(
            "creating StoreKit Octane directory '{}'",
            assets_dir.display()
        )
    })?;
    let dest = octane_dir.join("Configuration.storekit");
    if let Ok(dm) = fs::symlink_metadata(&dest)
        && dm.file_type().is_symlink()
    {
        bail!(
            "refusing symlinked StoreKit Octane destination '{}'",
            dest.display()
        );
    }
    let bytes = fs::read(storekit_path)
        .with_context(|| format!("reading StoreKit config '{}'", storekit_path.display()))?;
    let tmp = octane_dir.join(format!(
        ".Configuration.storekit.tmp.{}",
        std::process::id()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .with_context(|| format!("creating temp StoreKit config '{}'", tmp.display()))?;
    if let Err(err) = f.write_all(&bytes) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("writing StoreKit config '{}'", dest.display()));
    }
    drop(f);
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("renaming StoreKit config '{}'", dest.display()));
    }
    Ok(Some(dest))
}

/// Stage `storekit_path` for `bundle_id` on booted simulator `udid` under CoreSimulator's default
/// `Devices` root. If the simulator's `group.com.apple.storekit` AppGroup container has not yet
/// been initialized (e.g. freshly erased simulator), performs a single best-effort
/// `launchctl kickstart system/com.apple.storekitd` and retries lookup once.
pub fn stage_storekit_configuration_for_simulator(
    udid: &str,
    bundle_id: &str,
    storekit_path: &Path,
) -> Result<Option<PathBuf>> {
    let devices_root = default_sim_devices_root();
    if let Some(staged) =
        stage_storekit_configuration_at(&devices_root, udid, bundle_id, storekit_path)?
    {
        return Ok(Some(staged));
    }
    let clean_udid = validate_lease_udid(udid)?;
    let kickstart = Command::new("/usr/bin/xcrun")
        .args([
            "simctl",
            "spawn",
            &clean_udid,
            "launchctl",
            "kickstart",
            "system/com.apple.storekitd",
        ])
        .output();
    if let Ok(out) = kickstart
        && !out.status.success()
    {
        // Best-effort kickstart; the follow-up container lookup below determines outcome.
    }
    stage_storekit_configuration_at(&devices_root, &clean_udid, bundle_id, storekit_path)
}

/// Stage `storekit_path` for `bundle_id` on booted simulator `udid`, failing closed if staging
/// returns an error or the simulator has no `group.com.apple.storekit` AppGroup container.
pub fn stage_storekit_configuration_required(
    udid: &str,
    bundle_id: &str,
    storekit_path: &Path,
) -> Result<PathBuf> {
    require_staged_storekit_path(
        stage_storekit_configuration_for_simulator(udid, bundle_id, storekit_path),
        udid,
        bundle_id,
        storekit_path,
    )
}

/// Stage `storekit_path` under `devices_root`, failing closed on I/O errors or a missing
/// `group.com.apple.storekit` container.
#[cfg(test)]
fn stage_storekit_configuration_at_required(
    devices_root: &Path,
    udid: &str,
    bundle_id: &str,
    storekit_path: &Path,
) -> Result<PathBuf> {
    require_staged_storekit_path(
        stage_storekit_configuration_at(devices_root, udid, bundle_id, storekit_path),
        udid,
        bundle_id,
        storekit_path,
    )
}

fn require_staged_storekit_path(
    staged: Result<Option<PathBuf>>,
    udid: &str,
    bundle_id: &str,
    storekit_path: &Path,
) -> Result<PathBuf> {
    let dest = staged.with_context(|| {
        format!(
            "staging StoreKit configuration '{}' for simulator {} ({})",
            storekit_path.display(),
            udid,
            bundle_id
        )
    })?;
    let Some(dest) = dest else {
        bail!(
            "StoreKit configuration '{}' could not be staged: simulator {} has no {} container for '{}'",
            storekit_path.display(),
            udid,
            STOREKIT_APP_GROUP_ID,
            bundle_id
        );
    };
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Dictionary;

    fn write_group_metadata(group_dir: &Path, identifier: &str) {
        fs::create_dir_all(group_dir).unwrap();
        let mut dict = Dictionary::new();
        dict.insert(
            "MCMMetadataIdentifier".into(),
            Value::String(identifier.into()),
        );
        Value::Dictionary(dict)
            .to_file_binary(group_dir.join(MCM_METADATA_FILENAME))
            .unwrap();
    }

    #[test]
    fn stages_storekit_configuration_into_group_com_apple_storekit_octane_dir() {
        let td = tempfile::tempdir().unwrap();
        let udid = "00000000-0000-4000-8000-0000000000E5";
        let groups_root = td.path().join(udid).join("data/Containers/Shared/AppGroup");
        write_group_metadata(&groups_root.join("AAAA-OTHER"), "group.com.apple.other");
        let sk_group = groups_root.join("BBBB-STOREKIT");
        write_group_metadata(&sk_group, STOREKIT_APP_GROUP_ID);

        let src = td.path().join("Votive.storekit");
        let payload = br#"{"identifier":"TEST-SK-ID","products":[]}"#;
        fs::write(&src, payload).unwrap();

        let staged = stage_storekit_configuration_at(td.path(), udid, "app.votive.ios", &src)
            .unwrap()
            .expect("expected staged path");
        assert_eq!(
            staged,
            sk_group.join("Documents/Persistence/Octane/app.votive.ios/Configuration.storekit")
        );
        assert_eq!(fs::read(&staged).unwrap(), payload);
        assert!(sk_group
            .join("Documents/Persistence/Octane/app.votive.ios/Assets")
            .is_dir());
    }

    #[test]
    fn returns_none_when_storekit_app_group_is_missing_and_rejects_unsafe_bundle_id() {
        let td = tempfile::tempdir().unwrap();
        let udid = "00000000-0000-4000-8000-0000000000E5";
        let src = td.path().join("App.storekit");
        fs::write(&src, b"{}").unwrap();

        assert_eq!(
            stage_storekit_configuration_at(td.path(), udid, "app.votive.ios", &src).unwrap(),
            None
        );
        assert!(stage_storekit_configuration_at(td.path(), udid, "../escape", &src).is_err());
        assert!(stage_storekit_configuration_at(td.path(), udid, "a/b", &src).is_err());
    }

    #[test]
    fn required_staging_propagates_copy_and_missing_container_errors() {
        let td = tempfile::tempdir().unwrap();
        let udid = "00000000-0000-4000-8000-0000000000E5";
        let src = td.path().join("Demo.storekit");
        fs::write(&src, br#"{"identifier":"OK"}"#).unwrap();

        // Missing `group.com.apple.storekit` container fails closed.
        let missing =
            stage_storekit_configuration_at_required(td.path(), udid, "dev.xcloom.demo", &src)
                .expect_err("missing storekitd container must fail closed");
        assert!(
            format!("{missing:#}").contains("no group.com.apple.storekit container"),
            "{missing:#}"
        );

        // Missing source `.storekit` file propagates underlying error with context.
        let missing_src = td.path().join("Absent.storekit");
        let io_err = stage_storekit_configuration_at_required(
            td.path(),
            udid,
            "dev.xcloom.demo",
            &missing_src,
        )
        .expect_err("unreadable StoreKit source must propagate");
        let io_msg = format!("{io_err:#}");
        assert!(
            io_msg.contains("Absent.storekit") && io_msg.contains("dev.xcloom.demo"),
            "{io_msg}"
        );

        // Once the container exists, required staging returns the written destination path.
        let sk_group = td
            .path()
            .join(udid)
            .join("data/Containers/Shared/AppGroup/BBBB-STOREKIT");
        write_group_metadata(&sk_group, STOREKIT_APP_GROUP_ID);
        let dest =
            stage_storekit_configuration_at_required(td.path(), udid, "dev.xcloom.demo", &src)
                .expect("staging should succeed once StoreKit container exists");
        assert_eq!(
            dest,
            sk_group.join("Documents/Persistence/Octane/dev.xcloom.demo/Configuration.storekit")
        );
    }
}
