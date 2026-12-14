use super::*;

fn s(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn settings_map_to_the_keys_xcodebuild_signs() {
    let mut all: Vec<(&str, &str)> = BOOLEAN_ENTITLEMENT_SETTINGS
        .iter()
        .map(|(k, _)| (*k, "YES"))
        .collect();
    all.extend(
        FOLDER_ENTITLEMENT_SETTINGS
            .iter()
            .map(|(k, _)| (*k, "readwrite")),
    );
    let got = entitlements_from_settings(&s(&all)).unwrap();
    // The keys of the read-write xcodebuild run, without the base get-task-allow.
    let want = [
        "com.apple.security.app-sandbox",
        "com.apple.security.assets.movies.read-write",
        "com.apple.security.assets.music.read-write",
        "com.apple.security.assets.pictures.read-write",
        "com.apple.security.automation.apple-events",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.allow-jit",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.debugger",
        "com.apple.security.cs.disable-executable-page-protection",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.device.audio-input",
        "com.apple.security.device.bluetooth",
        "com.apple.security.device.camera",
        "com.apple.security.device.usb",
        "com.apple.security.files.downloads.read-write",
        "com.apple.security.files.user-selected.read-write",
        "com.apple.security.network.client",
        "com.apple.security.network.server",
        "com.apple.security.personal-information.addressbook",
        "com.apple.security.personal-information.calendars",
        "com.apple.security.personal-information.location",
        "com.apple.security.personal-information.photos-library",
        "com.apple.security.print",
    ];
    let mut keys: Vec<&str> = got.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, want);

    let ro = entitlements_from_settings(&s(&[("ENABLE_FILE_ACCESS_DOWNLOADS_FOLDER", "readonly")]))
        .unwrap();
    assert_eq!(
        ro.keys().collect::<Vec<_>>(),
        ["com.apple.security.files.downloads.read-only"]
    );
    assert!(
        entitlements_from_settings(&s(&[("ENABLE_APP_SANDBOX", "NO")]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        entitlements_from_settings(&s(&[("ENABLE_USER_SELECTED_FILES", "full")])).unwrap_err(),
        ("ENABLE_USER_SELECTED_FILES".to_string(), "full".to_string())
    );
}
