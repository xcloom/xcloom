use super::*;
use copy_files_bundle_dir as dir;

#[test]
fn plain_file_destinations_follow_the_platform_bundle_layout() {
    let ios = ApplePlatform::IosSimulator;
    let mac = ApplePlatform::MacOs;
    for (spec, path, ios_dir, mac_dir) in [
        ("1", "", Some(""), Some("")),
        (
            "1",
            "Library/LoginItems/",
            Some("Library/LoginItems"),
            Some("Library/LoginItems"),
        ),
        ("6", "", Some(""), Some("Contents/MacOS")),
        (
            "7",
            "Fonts",
            Some("Fonts"),
            Some("Contents/Resources/Fonts"),
        ),
        ("10", "", Some("Frameworks"), Some("Contents/Frameworks")),
        (
            "11",
            "",
            Some("SharedFrameworks"),
            Some("Contents/SharedFrameworks"),
        ),
        (
            "12",
            "Tools",
            Some("SharedSupport/Tools"),
            Some("Contents/SharedSupport/Tools"),
        ),
        ("13", "", Some("PlugIns"), Some("Contents/PlugIns")),
        // Unsupported specs and unsafe or unresolved paths fall back.
        ("0", "/tmp", None, None),
        ("16", "$(CONTENTS_FOLDER_PATH)/Helpers", None, None),
        ("15", "", None, None),
        ("7", "../Escape", None, None),
        ("7", "/abs", None, None),
        ("7", "$(FOLDER)", None, None),
        ("7", "./x", None, None),
    ] {
        assert_eq!(
            dir(spec, path, ios).as_deref(),
            ios_dir,
            "{spec} {path} ios"
        );
        assert_eq!(
            dir(spec, path, mac).as_deref(),
            mac_dir,
            "{spec} {path} mac"
        );
    }
}

#[test]
fn xcodegen_destinations_and_attributes() {
    assert_eq!(xcodegen_destination_spec("sharedSupport"), Some("12"));
    assert_eq!(xcodegen_destination_spec("plugins"), Some("13"));
    assert_eq!(xcodegen_destination_spec("Plugins"), None);
    let item = PbxCopyFile::new(
        "/P/libA.dylib".into(),
        "10",
        "",
        ApplePlatform::MacOs,
        &["CodeSignOnCopy"],
    )
    .unwrap();
    assert_eq!(item.bundle_dir, "Contents/Frameworks");
    assert!(item.code_sign_on_copy && !item.remove_headers_on_copy);
    assert!(PbxCopyFile::new("/P/a".into(), "16", "", ApplePlatform::MacOs, &[]).is_none());
}
