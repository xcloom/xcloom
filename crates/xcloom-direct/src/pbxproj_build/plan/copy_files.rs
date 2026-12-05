//! Copy Files phases that copy plain files and folders (not dependency products, which follow
//! their product type's embed rule): where each item lands in the product bundle and how it is
//! copied. Both the `project.pbxproj` planner and the XcodeGen planner build items through
//! [`PbxCopyFile::new`], so the destination table below is the only place that maps a
//! `dstSubfolderSpec` to a bundle folder.

use super::PbxCopyFile;
use std::path::PathBuf;
use xcloom_core::config::ApplePlatform;

/// `dstSubfolderSpec` → (folder in a flat iOS-style bundle, folder in a macOS bundle), as Xcode
/// resolves `$(UNLOCALIZED_RESOURCES_FOLDER_PATH)`, `$(FRAMEWORKS_FOLDER_PATH)` and the other
/// folder settings. A spec missing here (Absolute Path 0, Products Directory 16, Java Resources
/// 15) is not supported for plain files and makes the target fall back.
const COPY_FILES_FOLDERS: &[(&str, &str, &str)] = &[
    ("1", "", ""),
    ("6", "", "Contents/MacOS"),
    ("7", "", "Contents/Resources"),
    ("10", "Frameworks", "Contents/Frameworks"),
    ("11", "SharedFrameworks", "Contents/SharedFrameworks"),
    ("12", "SharedSupport", "Contents/SharedSupport"),
    ("13", "PlugIns", "Contents/PlugIns"),
];

/// Where a Copy Files phase puts a plain file, relative to the product bundle root: the folder of
/// `dstSubfolderSpec` (Wrapper 1, Executables 6, Resources 7, Frameworks 10, Shared Frameworks
/// 11, Shared Support 12, Plug-ins 13) on `platform` (macOS bundles keep them under `Contents/`)
/// plus the relative `dstPath`. `None` for the absolute-path (0) and products-directory (16)
/// specs, an unresolved `$(...)`, a `..` or absolute `dstPath`: the target then falls back.
///
/// `classify_copy_files_destination` (in `build_phases`) answers a different question: which
/// embed rule a dependency product copied by the phase follows.
fn copy_files_bundle_dir(spec: &str, path: &str, platform: ApplePlatform) -> Option<String> {
    let sub = path.trim().trim_matches('/');
    if sub.contains("$(")
        || sub.contains("${")
        || path.trim().starts_with('/')
        || sub.split('/').any(|c| c == ".." || c == ".")
        || sub.contains('\0')
        || sub.contains('\\')
    {
        return None;
    }
    let spec = spec.trim();
    let (_, flat, mac) = COPY_FILES_FOLDERS.iter().find(|(s, _, _)| *s == spec)?;
    let base = if platform == ApplePlatform::MacOs {
        mac
    } else {
        flat
    };
    Some(match (base.is_empty(), sub.is_empty()) {
        (_, true) => base.to_string(),
        (true, false) => sub.to_string(),
        (false, false) => format!("{base}/{sub}"),
    })
}

/// XcodeGen `copyFiles.destination` names and the `dstSubfolderSpec` XcodeGen writes for each
/// (`BuildPhaseSpec.CopyFilesSettings.Destination`).
const XCODEGEN_DESTINATIONS: &[(&str, &str)] = &[
    ("absolutePath", "0"),
    ("productsDirectory", "16"),
    ("wrapper", "1"),
    ("executables", "6"),
    ("resources", "7"),
    ("javaResources", "15"),
    ("frameworks", "10"),
    ("sharedFrameworks", "11"),
    ("sharedSupport", "12"),
    ("plugins", "13"),
];

/// The `dstSubfolderSpec` of an XcodeGen `copyFiles.destination`, `None` for an unknown name.
pub(crate) fn xcodegen_destination_spec(name: &str) -> Option<&'static str> {
    XCODEGEN_DESTINATIONS
        .iter()
        .find(|(n, _)| *n == name.trim())
        .map(|(_, spec)| *spec)
}

impl PbxCopyFile {
    /// The item for `src` copied by a phase with `dstSubfolderSpec = spec` and `dstPath = path`,
    /// built for `platform`, with the build file's `ATTRIBUTES`. `None` when the destination is
    /// not supported (the caller reports `copy-files` and the target falls back).
    pub(crate) fn new(
        src: PathBuf,
        spec: &str,
        path: &str,
        platform: ApplePlatform,
        attributes: &[&str],
    ) -> Option<Self> {
        let has = |n: &str| attributes.iter().any(|a| a.trim() == n);
        Some(Self {
            src,
            bundle_dir: copy_files_bundle_dir(spec, path, platform)?,
            code_sign_on_copy: has("CodeSignOnCopy"),
            remove_headers_on_copy: has("RemoveHeadersOnCopy"),
        })
    }
}

#[cfg(test)]
mod tests {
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
}
