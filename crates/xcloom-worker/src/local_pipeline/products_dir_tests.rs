use super::*;
use std::path::Path;

/// A fake `<name>.app` (with a nested framework symlink) and `<name>.app.dSYM` under `dir`.
fn fake_products(dir: &Path, name: &str, payload: &[u8]) -> (PathBuf, PathBuf) {
    let app = dir.join(format!("{name}.app"));
    fs::create_dir_all(app.join("Frameworks/Lib.framework/Versions/A")).unwrap();
    fs::write(app.join(name), payload).unwrap();
    fs::write(app.join("Info.plist"), b"<plist/>").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("A", app.join("Frameworks/Lib.framework/Versions/Current")).unwrap();
    let dsym = dir.join(format!("{name}.app.dSYM"));
    fs::create_dir_all(dsym.join("Contents/Resources/DWARF")).unwrap();
    fs::write(dsym.join("Contents/Resources/DWARF").join(name), b"dwarf").unwrap();
    (app, dsym)
}

fn report(app: &Path, dsym: &Path, platform: &str, configuration: Option<&str>) -> Value {
    let mut r = json!({
        "status": "succeeded",
        "engine": "direct",
        "platform": platform,
        "app_path": app.to_string_lossy(),
        "dsym_paths": [dsym.to_string_lossy()],
    });
    if let Some(c) = configuration {
        r["configuration"] = json!(c);
    }
    r
}

/// Direct Engine, `xcodebuild`, and product-reuse outputs live in different trees; all three
/// land at the same `<root>/<Config>-<sdk>/App.app`, and the report points there.
#[test]
fn every_engine_layout_lands_at_the_xcodebuild_products_layout() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let layouts = [
        dd.join("direct-build/products/Debug-iphonesimulator"),
        dd.join("Build/Products/Debug-iphonesimulator"),
        dd.join("ReusedProducts/abc123/Debug-iphonesimulator"),
    ];
    let root = prepare_products_root(&td.path().join("out/products"), "build").unwrap();
    for (i, src_dir) in layouts.iter().enumerate() {
        let payload = format!("binary-{i}");
        let (app, dsym) = fake_products(src_dir, "App", payload.as_bytes());
        let mut r = report(&app, &dsym, "ios-simulator", None);
        place_products(&mut r, &root, "Debug").unwrap();

        let dest = root.join("Debug-iphonesimulator");
        assert_eq!(r["products_dir"], json!(dest.to_string_lossy()));
        assert_eq!(r["app_path"], json!(dest.join("App.app").to_string_lossy()));
        assert_eq!(r["source_app_path"], json!(app.to_string_lossy()));
        assert_eq!(
            r["dsym_paths"],
            json!([dest.join("App.app.dSYM").to_string_lossy()])
        );
        assert_eq!(
            fs::read(dest.join("App.app/App")).unwrap(),
            payload.as_bytes()
        );
        assert!(dest.join(PRODUCTS_MARKER).is_file());
        #[cfg(unix)]
        assert!(fs::symlink_metadata(
            dest.join("App.app/Frameworks/Lib.framework/Versions/Current")
        )
        .unwrap()
        .file_type()
        .is_symlink());
        // The engine's own output is untouched.
        assert!(app.join("App").is_file());
    }
}

#[test]
fn destination_name_follows_configuration_and_platform() {
    let td = tempfile::tempdir().unwrap();
    let root = prepare_products_root(td.path(), "build").unwrap();
    for (platform, cfg, want) in [
        ("ios", Some("Release"), "Release-iphoneos"),
        ("macos", Some("Debug"), "Debug"),
        ("visionos", None, "Staging-xros"),
    ] {
        let src = td.path().join(format!("src-{platform}"));
        let (app, dsym) = fake_products(&src, "App", b"x");
        let mut r = report(&app, &dsym, platform, cfg);
        place_products(&mut r, &root, "Staging").unwrap();
        assert_eq!(r["products_dir"], json!(root.join(want).to_string_lossy()));
    }
    assert!(products_subdir_name(ApplePlatform::Ios, "../x").is_err());
    assert!(products_subdir_name(ApplePlatform::Ios, ".hidden").is_err());
}

/// A second build replaces the whole earlier placement: a renamed app does not leave the old
/// bundle behind.
#[test]
fn stale_placement_is_replaced_without_leftovers() {
    let td = tempfile::tempdir().unwrap();
    let root = prepare_products_root(&td.path().join("p"), "build").unwrap();
    let (old_app, old_dsym) = fake_products(&td.path().join("a"), "Old", b"old");
    let mut r = report(&old_app, &old_dsym, "ios-simulator", Some("Debug"));
    place_products(&mut r, &root, "Debug").unwrap();
    let (new_app, new_dsym) = fake_products(&td.path().join("b"), "New", b"new");
    let mut r = report(&new_app, &new_dsym, "ios-simulator", Some("Debug"));
    place_products(&mut r, &root, "Debug").unwrap();

    let dest = root.join("Debug-iphonesimulator");
    assert!(!dest.join("Old.app").exists());
    assert_eq!(fs::read(dest.join("New.app/New")).unwrap(), b"new");
    let leftovers: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(
        leftovers,
        vec![std::ffi::OsString::from("Debug-iphonesimulator")]
    );
}

/// Failures keep the earlier placement intact and leave no staging directory.
#[test]
fn failed_placement_keeps_previous_products_and_refuses_foreign_dirs() {
    let td = tempfile::tempdir().unwrap();
    let root = prepare_products_root(&td.path().join("p"), "build").unwrap();
    let (app, dsym) = fake_products(&td.path().join("a"), "App", b"good");
    let mut r = report(&app, &dsym, "ios-simulator", Some("Debug"));
    place_products(&mut r, &root, "Debug").unwrap();

    // A listed dSYM that is missing fails the placement.
    let (app2, _) = fake_products(&td.path().join("b"), "App", b"newer");
    let mut r = report(
        &app2,
        &td.path().join("missing.dSYM"),
        "ios-simulator",
        Some("Debug"),
    );
    let err = place_products(&mut r, &root, "Debug").unwrap_err();
    assert!(ProductsDirError::find(&err).is_some(), "{err:#}");
    // The error names where the build's own copy is.
    assert!(
        err.to_string()
            .contains(&format!("source_app_path {}", app2.display())),
        "{err:#}"
    );
    let dest = root.join("Debug-iphonesimulator");
    assert_eq!(fs::read(dest.join("App.app/App")).unwrap(), b"good");
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        1,
        "staging left behind"
    );

    // A directory XCLoom did not write is never replaced.
    let foreign = root.join("Release-iphonesimulator");
    fs::create_dir_all(&foreign).unwrap();
    fs::write(foreign.join("keep.txt"), b"mine").unwrap();
    let mut r = report(&app, &dsym, "ios-simulator", Some("Release"));
    let err = place_products(&mut r, &root, "Debug").unwrap_err();
    assert!(err.to_string().contains("did not place"), "{err:#}");
    assert_eq!(fs::read(foreign.join("keep.txt")).unwrap(), b"mine");

    // A succeeded report without an app is an error, not a silent skip.
    let mut r = json!({"status": "succeeded", "platform": "ios-simulator"});
    assert!(place_products(&mut r, &root, "Debug").is_err());
    // Failed builds are left alone.
    let mut r = json!({"status": "failed"});
    place_products(&mut r, &root, "Debug").unwrap();
    assert!(r.get("products_dir").is_none());
}

#[test]
fn unwritable_root_and_wrong_mode_fail_before_the_build() {
    let td = tempfile::tempdir().unwrap();
    let file = td.path().join("not-a-dir");
    fs::write(&file, b"x").unwrap();
    let err = prepare_products_root(&file.join("products"), "build").unwrap_err();
    assert!(ProductsDirError::find(&err).is_some());
    assert!(
        err.to_string().contains("cannot create directory"),
        "{err:#}"
    );
    assert!(prepare_products_root(td.path(), "archive").is_err());
}
