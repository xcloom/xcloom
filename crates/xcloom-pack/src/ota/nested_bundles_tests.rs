use super::collect_nested_bundles_strict;
use plist::{Dictionary, Value};
use std::fs;
use std::path::Path;
use xcloom_test_support::PlistWriteNoSyncExt;

fn write_info_plist(bundle_dir: &Path, bundle_id: &str) {
    fs::create_dir_all(bundle_dir).unwrap();
    let mut d = Dictionary::new();
    d.insert(
        "CFBundleIdentifier".into(),
        Value::String(bundle_id.to_string()),
    );
    Value::Dictionary(d)
        .write_xml_nosync(bundle_dir.join("Info.plist"))
        .unwrap();
}

#[test]
fn collect_nested_bundles_strict_covers_appclips_watch_and_watch_extensions() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Demo.app");
    write_info_plist(&app, "com.example.demo");
    write_info_plist(&app.join("PlugIns/Widget.appex"), "com.example.demo.widget");
    write_info_plist(&app.join("AppClips/DemoClip.app"), "com.example.demo.clip");
    write_info_plist(&app.join("Watch/DemoWatch.app"), "com.example.demo.watch");
    write_info_plist(
        &app.join("Watch/DemoWatch.app/Extensions/WatchWidget.appex"),
        "com.example.demo.watch.widget",
    );
    write_info_plist(
        &app.join("Watch/DemoWatch.app/PlugIns/WatchIntent.appex"),
        "com.example.demo.watch.intent",
    );

    let found = collect_nested_bundles_strict(&app).unwrap();
    let ids: Vec<&str> = found.iter().map(|(_, bid)| bid.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "com.example.demo.widget",
            "com.example.demo.watch",
            "com.example.demo.watch.intent",
            "com.example.demo.watch.widget",
            "com.example.demo.clip",
        ]
    );
}

#[test]
fn collect_nested_bundles_strict_fails_closed_on_missing_corrupt_or_symlinked_bundles() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Broken.app");
    write_info_plist(&app, "com.example.broken");

    // Missing Info.plist in AppClip fails closed.
    let clip = app.join("AppClips/Clip.app");
    fs::create_dir_all(&clip).unwrap();
    let err = collect_nested_bundles_strict(&app).unwrap_err();
    assert!(format!("{err:#}").contains("missing Info.plist"), "{err:#}");

    // Missing CFBundleIdentifier fails closed.
    Value::Dictionary(Dictionary::new())
        .write_xml_nosync(clip.join("Info.plist"))
        .unwrap();
    let err = collect_nested_bundles_strict(&app).unwrap_err();
    assert!(
        format!("{err:#}").contains("missing CFBundleIdentifier"),
        "{err:#}"
    );

    // Corrupt Info.plist fails closed.
    fs::write(clip.join("Info.plist"), b"not valid xml <<<").unwrap();
    assert!(collect_nested_bundles_strict(&app).is_err());

    // Symlinked nested bundle fails closed on Unix.
    #[cfg(unix)]
    {
        fs::remove_dir_all(&clip).unwrap();
        let outside = tmp.path().join("outside.app");
        write_info_plist(&outside, "com.example.outside");
        std::os::unix::fs::symlink(&outside, &clip).unwrap();
        let err = collect_nested_bundles_strict(&app).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
    }
}
