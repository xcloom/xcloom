//! macOS build settings that Xcode turns into entitlements (CoreBuildSystem.xcspec category
//! "App Sandbox & Hardened Runtime").
//!
//! The setting-to-key table is not in the xcspec files; it was recorded from the signed
//! entitlements of apps built by `xcodebuild` (Xcode 27.2, 27B52) with every setting on, with the
//! folder settings at `readonly` and at `readwrite`, and with the sandbox off. Each setting adds
//! its key whether or not `ENABLE_APP_SANDBOX` is set; on iOS none of them adds anything. The
//! oracle `direct_entitlement_settings_oracle` compares the engine against `xcodebuild` again.

use crate::pbxproj_build::setting_values;
use plist::{Dictionary, Value};
use std::collections::BTreeMap;

/// Boolean settings and the entitlement each sets to `true`.
const BOOLEAN_ENTITLEMENT_SETTINGS: &[(&str, &str)] = &[
    ("ENABLE_APP_SANDBOX", "com.apple.security.app-sandbox"),
    (
        "ENABLE_INCOMING_NETWORK_CONNECTIONS",
        "com.apple.security.network.server",
    ),
    (
        "ENABLE_OUTGOING_NETWORK_CONNECTIONS",
        "com.apple.security.network.client",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_CAMERA",
        "com.apple.security.device.camera",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_AUDIO_INPUT",
        "com.apple.security.device.audio-input",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_USB",
        "com.apple.security.device.usb",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_PHOTO_LIBRARY",
        "com.apple.security.personal-information.photos-library",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_PRINTING",
        "com.apple.security.print",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_BLUETOOTH",
        "com.apple.security.device.bluetooth",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_CONTACTS",
        "com.apple.security.personal-information.addressbook",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_LOCATION",
        "com.apple.security.personal-information.location",
    ),
    (
        "ENABLE_RESOURCE_ACCESS_CALENDARS",
        "com.apple.security.personal-information.calendars",
    ),
    (
        "AUTOMATION_APPLE_EVENTS",
        "com.apple.security.automation.apple-events",
    ),
    (
        "RUNTIME_EXCEPTION_ALLOW_DYLD_ENVIRONMENT_VARIABLES",
        "com.apple.security.cs.allow-dyld-environment-variables",
    ),
    (
        "RUNTIME_EXCEPTION_ALLOW_JIT",
        "com.apple.security.cs.allow-jit",
    ),
    (
        "RUNTIME_EXCEPTION_ALLOW_UNSIGNED_EXECUTABLE_MEMORY",
        "com.apple.security.cs.allow-unsigned-executable-memory",
    ),
    (
        "RUNTIME_EXCEPTION_DEBUGGING_TOOL",
        "com.apple.security.cs.debugger",
    ),
    (
        "RUNTIME_EXCEPTION_DISABLE_EXECUTABLE_PAGE_PROTECTION",
        "com.apple.security.cs.disable-executable-page-protection",
    ),
    (
        "RUNTIME_EXCEPTION_DISABLE_LIBRARY_VALIDATION",
        "com.apple.security.cs.disable-library-validation",
    ),
];

/// `readonly` / `readwrite` settings and the key prefix (`<prefix>.read-only` / `.read-write`).
const FOLDER_ENTITLEMENT_SETTINGS: &[(&str, &str)] = &[
    (
        "ENABLE_USER_SELECTED_FILES",
        "com.apple.security.files.user-selected",
    ),
    (
        "ENABLE_FILE_ACCESS_DOWNLOADS_FOLDER",
        "com.apple.security.files.downloads",
    ),
    (
        "ENABLE_FILE_ACCESS_PICTURE_FOLDER",
        "com.apple.security.assets.pictures",
    ),
    (
        "ENABLE_FILE_ACCESS_MUSIC_FOLDER",
        "com.apple.security.assets.music",
    ),
    (
        "ENABLE_FILE_ACCESS_MOVIES_FOLDER",
        "com.apple.security.assets.movies",
    ),
];

/// Entitlements the settings add on macOS. `Err((setting, value))` for a boolean setting that
/// is not `YES`/`NO` and a folder setting whose value is neither `readonly` nor `readwrite`.
pub(crate) fn entitlements_from_settings(
    settings: &BTreeMap<String, String>,
) -> Result<Dictionary, (String, String)> {
    let mut out = Dictionary::new();
    for (setting, key) in BOOLEAN_ENTITLEMENT_SETTINGS {
        match setting_values::boolean(settings, setting) {
            Ok(Some(true)) => {
                out.insert((*key).to_string(), Value::Boolean(true));
            }
            Ok(_) => {}
            Err(v) => return Err(((*setting).to_string(), v)),
        }
    }
    for (setting, prefix) in FOLDER_ENTITLEMENT_SETTINGS {
        match setting_values::scalar(settings, setting).as_deref() {
            None => {}
            Some(v) if v.eq_ignore_ascii_case("readonly") => {
                out.insert(format!("{prefix}.read-only"), Value::Boolean(true));
            }
            Some(v) if v.eq_ignore_ascii_case("readwrite") => {
                out.insert(format!("{prefix}.read-write"), Value::Boolean(true));
            }
            Some(v) => return Err(((*setting).to_string(), v.to_string())),
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "entitlement_settings_tests.rs"]
mod tests;
