//! What a `.xcarchive` assembled from Direct Engine products must hold before it is reported:
//! the parts an xcodebuild archive of the same scheme has and that export, upload and
//! symbolication read. `--engine auto` sends an archive to the Direct Engine only when it can
//! sign it for distribution (see `xcloom_direct` `archive_or_build_mode_reason`); this check makes
//! a missing piece an error instead of an archive that fails later.

use anyhow::{bail, Context, Result};
use std::path::Path;
use xcloom_core::config::ApplePlatform;

/// Check `archive`: an `Info.plist` naming the application under `Products/` (a relative path
/// without `..`), an application whose signature verifies, and, when `require_profile`, an
/// embedded provisioning profile on device platforms other than macOS (an `--adhoc-inspect`
/// archive has none).
pub(crate) fn verify_direct_archive(
    archive: &Path,
    platform: ApplePlatform,
    require_profile: bool,
) -> Result<()> {
    let info_path = archive.join("Info.plist");
    let info = plist::Value::from_file(&info_path)
        .with_context(|| format!("XCLOOM-DIRECT-ARCHIVE: reading {}", info_path.display()))?;
    let Some(app_rel) = info
        .as_dictionary()
        .and_then(|d| d.get("ApplicationProperties"))
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("ApplicationPath"))
        .and_then(|v| v.as_string())
    else {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: {} has no ApplicationProperties.ApplicationPath",
            info_path.display()
        );
    };
    let rel = Path::new(app_rel);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: ApplicationPath '{app_rel}' in {} is not a path inside Products/",
            info_path.display()
        );
    }
    let app = archive.join("Products").join(rel);
    if !app.is_dir() {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: the archive's application {} is missing",
            app.display()
        );
    }
    xcloom_sign::verify_signature_pure(&app).with_context(|| {
        format!(
            "XCLOOM-DIRECT-ARCHIVE: the signature of {} does not verify",
            app.display()
        )
    })?;
    let device = !matches!(platform, ApplePlatform::MacOs | ApplePlatform::IosSimulator);
    if device && require_profile && !app.join("embedded.mobileprovision").is_file() {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: {} has no embedded.mobileprovision",
            app.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_info(archive: &Path, app_path: Option<&str>) {
        let mut props = plist::Dictionary::new();
        if let Some(p) = app_path {
            props.insert("ApplicationPath".into(), plist::Value::String(p.into()));
        }
        let mut d = plist::Dictionary::new();
        d.insert(
            "ApplicationProperties".into(),
            plist::Value::Dictionary(props),
        );
        plist::Value::Dictionary(d)
            .to_file_xml(archive.join("Info.plist"))
            .unwrap();
    }

    #[test]
    fn each_missing_part_is_reported() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("A.xcarchive");
        fs::create_dir_all(a.join("Products/Applications")).unwrap();
        let err = |a: &Path, p| format!("{:#}", verify_direct_archive(a, p, true).unwrap_err());

        assert!(err(&a, ApplePlatform::Ios).contains("Info.plist"));
        write_info(&a, None);
        assert!(err(&a, ApplePlatform::Ios).contains("ApplicationPath"));
        write_info(&a, Some("Applications/App.app"));
        assert!(err(&a, ApplePlatform::Ios).contains("is missing"));
        for bad in [
            "/Applications/App.app",
            "../Outside.app",
            "Applications/../../x.app",
        ] {
            write_info(&a, Some(bad));
            assert!(
                err(&a, ApplePlatform::Ios).contains("not a path inside"),
                "{bad}"
            );
        }
        write_info(&a, Some("Applications/App.app"));
        // An unsigned application does not verify.
        fs::create_dir_all(a.join("Products/Applications/App.app")).unwrap();
        assert!(err(&a, ApplePlatform::Ios).contains("does not verify"));
    }

    /// A system executable, ad-hoc signed as `App.app`.
    #[cfg(target_os = "macos")]
    fn signed_app(app: &Path) {
        let macos = app.join("Contents/MacOS");
        fs::create_dir_all(&macos).unwrap();
        fs::copy("/usr/bin/true", macos.join("App")).unwrap();
        let mut info = plist::Dictionary::new();
        for (k, v) in [
            ("CFBundleIdentifier", "dev.xcloom.fixture.App"),
            ("CFBundleExecutable", "App"),
            ("CFBundlePackageType", "APPL"),
        ] {
            info.insert(k.into(), plist::Value::String(v.into()));
        }
        plist::Value::Dictionary(info)
            .to_file_xml(app.join("Contents/Info.plist"))
            .unwrap();
        xcloom_sign::sign_app_tree_pure(
            app,
            "",
            &std::collections::BTreeMap::new(),
            &xcloom_sign::SigningMaterial::AdHoc,
        )
        .unwrap();
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn the_profile_is_required_only_when_the_archive_is_signed_for_distribution() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("A.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        signed_app(&a.join("Products/Applications/App.app"));
        // Device archive signed for distribution: the profile is required.
        let e = verify_direct_archive(&a, ApplePlatform::Ios, true).unwrap_err();
        assert!(
            format!("{e:#}").contains("embedded.mobileprovision"),
            "{e:#}"
        );
        // --adhoc-inspect: no profile, accepted; macOS never needs one.
        verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap();
        verify_direct_archive(&a, ApplePlatform::MacOs, true).unwrap();
    }
}
