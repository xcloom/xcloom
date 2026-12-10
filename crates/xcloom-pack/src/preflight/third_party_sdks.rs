//! Third-party SDK Privacy Manifest (`ITMS-91061`) and Vendor XCFramework Signature (`ITMS-91065`)
//! Preflight.
//!
//! Checks embedded `.framework` and `.bundle` items inside an app bundle (and nested `.appex` /
//! `Watch/*.app` / `AppClips/*.app` bundles) against Apple's official list of commonly used
//! third-party SDKs for privacy manifests (`ITMS-91061`), and checks vendor XCFramework
//! signatures (`ITMS-91065`) where upstream signature artifacts exist:
//!
//! - `.xcarchive/Signatures/*.signature` binary plist records emitted by Xcode during archive.
//!   Verified against Xcode 27.2 (`27B52`) `xcodebuild archive`:
//!   - Unsigned `.xcframework`: `signed: false`, `isSecureTimestamp: false`, `metadata: {library, platform}`
//!   - Ad-hoc `.xcframework`: `signed: true`, `source: "embedded"`, `cdhashes`, `bundleIndentifier` (no `signatureType`, no `certificates`)
//!   - Self-signed `.xcframework`: `signed: true`, `signatureType: "SelfSigned"`, `signatureIdentifier`, `certificates: [<DER>]`, `source: "embedded"`
//!   - Apple Developer Program `.xcframework`: `signed: true`, `signatureType: "AppleDeveloperProgram"`, `signatureIdentifier`, `certificates: [<DER>]`
//! - Standalone `.xcframework` wrappers verified cryptographically via `xcloom_sign::verify_signature_pure`
//!   (sealing `Info.plist`, `_CodeSignature/CodeResources`, `CodeRequirements`, `CodeDirectory`, and CMS `CodeSignature`).
//!
//! ## `ITMS-91065` Severity Policy
//! Per Apple's WWDC23 ("Verify app dependencies with digital signatures") and third-party SDK
//! requirements, Apple accepts both Apple Developer Program and valid self-signed vendor signatures
//! on `.xcframework` wrappers, and rejects unsigned, ad-hoc, tampered, or invalid signatures:
//! - Unsigned, ad-hoc, missing-certificate, tampered/invalid, or unrecognized `signatureType`:
//!   `"error"` under App Store distribution on iOS/iPadOS/watchOS/tvOS/visionOS (`"warning"` on
//!   macOS or non-App-Store methods).
//! - Cryptographically valid self-signed / non-Apple-chain vendor signature (`signatureType == "SelfSigned"`
//!   or verified CMS with `!apple_chain_trusted`): `"warning"` across both `.xcarchive/Signatures/`
//!   and standalone `.xcframework` targets.
//! - Source URL: <https://developer.apple.com/support/third-party-SDK-requirements/>
//! - Synced date: `2026-12-07` (`86` listed SDKs)
//!
//! ## Coverage Boundaries
//!
//! - **Static linking**: Bundle scanning detects embedded `.framework` and `.bundle` directories.
//!   Statically linked SDKs folded into the main Mach-O executable without an embedded framework
//!   or resource bundle cannot be detected by bundle scanning alone.
//! - **`ITMS-91065` on `.app` / `.ipa`**: App Store Connect validates the SDK vendor's signature
//!   on the upstream `.xcframework` wrapper (the host developer's re-signed copy inside
//!   `Frameworks/<SDK>.framework` is checked separately by `ITMS-90035`). On `.app`/`.ipa` inputs
//!   without archive `Signatures/` metadata, `ITMS-91065` is explicitly reported as unchecked.

use super::privacy_manifest::is_apple_privacy_manifest_location;
use super::{
    push_unique_preflight_issue, PreflightIssue, MAX_252_WALK_DEPTH, MAX_252_WALK_VISITED,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ExportMethod;

/// Official Apple support page listing commonly used third-party SDKs that require a privacy
/// manifest (`ITMS-91061`) and vendor XCFramework signature (`ITMS-91065`).
///
/// [`APPLE_COMMONLY_USED_THIRD_PARTY_SDKS`] was synced directly from this URL on 2026-12-07.
pub const APPLE_THIRD_PARTY_SDK_LIST_URL: &str =
    "https://developer.apple.com/support/third-party-SDK-requirements/";

/// Explicit static-link coverage boundary for `ITMS-91061` offline bundle scanning.
pub const THIRD_PARTY_SDK_STATIC_LINK_BOUNDARY: &str = "Offline bundle scanning detects embedded .framework and .bundle SDKs matching Apple's commonly used third-party SDK list; statically linked SDKs folded into the main executable without an embedded framework or bundle cannot be detected by bundle scanning alone.";

/// Explicit coverage boundary reported when upstream `.xcframework` vendor signatures are absent
/// (`.app` / `.ipa` inputs or `.xcarchive` without a `Signatures/` directory).
pub const ITMS_91065_UNCHECKED_BOUNDARY: &str = "ITMS-91065 vendor .xcframework signatures are unchecked on .app/.ipa inputs without an archive Signatures/ directory (pass an Xcode .xcarchive with Signatures/ or the upstream .xcframework directly to verify ITMS-91065).";

/// One entry from Apple's official commonly used third-party SDK list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedThirdPartySdk {
    /// Canonical SDK name as published on [`APPLE_THIRD_PARTY_SDK_LIST_URL`].
    pub canonical_name: &'static str,
    /// Exact framework/bundle stem names (matched case-insensitively) that identify this SDK.
    pub match_names: &'static [&'static str],
}

/// Complete 86-entry list of commonly used third-party SDKs published at
/// <https://developer.apple.com/support/third-party-SDK-requirements/> (synced `2026-12-07`).
pub const APPLE_COMMONLY_USED_THIRD_PARTY_SDKS: &[ListedThirdPartySdk] = &[
    ListedThirdPartySdk {
        canonical_name: "Abseil",
        match_names: &["Abseil", "absl"],
    },
    ListedThirdPartySdk {
        canonical_name: "AFNetworking",
        match_names: &["AFNetworking"],
    },
    ListedThirdPartySdk {
        canonical_name: "Alamofire",
        match_names: &["Alamofire"],
    },
    ListedThirdPartySdk {
        canonical_name: "AppAuth",
        match_names: &["AppAuth"],
    },
    ListedThirdPartySdk {
        canonical_name: "BoringSSL / openssl_grpc",
        match_names: &[
            "BoringSSL",
            "openssl_grpc",
            "BoringSSL-GRPC",
            "BoringSSL_GRPC",
        ],
    },
    ListedThirdPartySdk {
        canonical_name: "Capacitor",
        match_names: &["Capacitor"],
    },
    ListedThirdPartySdk {
        canonical_name: "Charts",
        match_names: &["Charts"],
    },
    ListedThirdPartySdk {
        canonical_name: "connectivity_plus",
        match_names: &["connectivity_plus"],
    },
    ListedThirdPartySdk {
        canonical_name: "Cordova",
        match_names: &["Cordova"],
    },
    ListedThirdPartySdk {
        canonical_name: "device_info_plus",
        match_names: &["device_info_plus"],
    },
    ListedThirdPartySdk {
        canonical_name: "DKImagePickerController",
        match_names: &["DKImagePickerController"],
    },
    ListedThirdPartySdk {
        canonical_name: "DKPhotoGallery",
        match_names: &["DKPhotoGallery"],
    },
    ListedThirdPartySdk {
        canonical_name: "FBAEMKit",
        match_names: &["FBAEMKit"],
    },
    ListedThirdPartySdk {
        canonical_name: "FBLPromises",
        match_names: &["FBLPromises"],
    },
    ListedThirdPartySdk {
        canonical_name: "FBSDKCoreKit",
        match_names: &["FBSDKCoreKit"],
    },
    ListedThirdPartySdk {
        canonical_name: "FBSDKCoreKit_Basics",
        match_names: &["FBSDKCoreKit_Basics"],
    },
    ListedThirdPartySdk {
        canonical_name: "FBSDKLoginKit",
        match_names: &["FBSDKLoginKit"],
    },
    ListedThirdPartySdk {
        canonical_name: "FBSDKShareKit",
        match_names: &["FBSDKShareKit"],
    },
    ListedThirdPartySdk {
        canonical_name: "file_picker",
        match_names: &["file_picker"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseABTesting",
        match_names: &["FirebaseABTesting"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseAuth",
        match_names: &["FirebaseAuth"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseCore",
        match_names: &["FirebaseCore"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseCoreDiagnostics",
        match_names: &["FirebaseCoreDiagnostics"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseCoreExtension",
        match_names: &["FirebaseCoreExtension"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseCoreInternal",
        match_names: &["FirebaseCoreInternal"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseCrashlytics",
        match_names: &["FirebaseCrashlytics"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseDynamicLinks",
        match_names: &["FirebaseDynamicLinks"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseFirestore",
        match_names: &["FirebaseFirestore"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseInstallations",
        match_names: &["FirebaseInstallations"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseMessaging",
        match_names: &["FirebaseMessaging"],
    },
    ListedThirdPartySdk {
        canonical_name: "FirebaseRemoteConfig",
        match_names: &["FirebaseRemoteConfig"],
    },
    ListedThirdPartySdk {
        canonical_name: "Flutter",
        match_names: &["Flutter"],
    },
    ListedThirdPartySdk {
        canonical_name: "flutter_inappwebview",
        match_names: &["flutter_inappwebview"],
    },
    ListedThirdPartySdk {
        canonical_name: "flutter_local_notifications",
        match_names: &["flutter_local_notifications"],
    },
    ListedThirdPartySdk {
        canonical_name: "fluttertoast",
        match_names: &["fluttertoast"],
    },
    ListedThirdPartySdk {
        canonical_name: "FMDB",
        match_names: &["FMDB"],
    },
    ListedThirdPartySdk {
        canonical_name: "geolocator_apple",
        match_names: &["geolocator_apple"],
    },
    ListedThirdPartySdk {
        canonical_name: "GoogleDataTransport",
        match_names: &["GoogleDataTransport"],
    },
    ListedThirdPartySdk {
        canonical_name: "GoogleSignIn",
        match_names: &["GoogleSignIn"],
    },
    ListedThirdPartySdk {
        canonical_name: "GoogleToolboxForMac",
        match_names: &["GoogleToolboxForMac"],
    },
    ListedThirdPartySdk {
        canonical_name: "GoogleUtilities",
        match_names: &["GoogleUtilities"],
    },
    ListedThirdPartySdk {
        canonical_name: "grpcpp",
        match_names: &["grpcpp"],
    },
    ListedThirdPartySdk {
        canonical_name: "GTMAppAuth",
        match_names: &["GTMAppAuth"],
    },
    ListedThirdPartySdk {
        canonical_name: "GTMSessionFetcher",
        match_names: &["GTMSessionFetcher"],
    },
    ListedThirdPartySdk {
        canonical_name: "hermes",
        match_names: &["hermes"],
    },
    ListedThirdPartySdk {
        canonical_name: "image_picker_ios",
        match_names: &["image_picker_ios"],
    },
    ListedThirdPartySdk {
        canonical_name: "IQKeyboardManager",
        match_names: &["IQKeyboardManager"],
    },
    ListedThirdPartySdk {
        canonical_name: "IQKeyboardManagerSwift",
        match_names: &["IQKeyboardManagerSwift"],
    },
    ListedThirdPartySdk {
        canonical_name: "Kingfisher",
        match_names: &["Kingfisher"],
    },
    ListedThirdPartySdk {
        canonical_name: "leveldb",
        match_names: &["leveldb"],
    },
    ListedThirdPartySdk {
        canonical_name: "Lottie",
        match_names: &["Lottie"],
    },
    ListedThirdPartySdk {
        canonical_name: "MBProgressHUD",
        match_names: &["MBProgressHUD"],
    },
    ListedThirdPartySdk {
        canonical_name: "nanopb",
        match_names: &["nanopb"],
    },
    ListedThirdPartySdk {
        canonical_name: "OneSignal",
        match_names: &["OneSignal"],
    },
    ListedThirdPartySdk {
        canonical_name: "OneSignalCore",
        match_names: &["OneSignalCore"],
    },
    ListedThirdPartySdk {
        canonical_name: "OneSignalExtension",
        match_names: &["OneSignalExtension"],
    },
    ListedThirdPartySdk {
        canonical_name: "OneSignalOutcomes",
        match_names: &["OneSignalOutcomes"],
    },
    ListedThirdPartySdk {
        canonical_name: "OpenSSL",
        match_names: &["OpenSSL"],
    },
    ListedThirdPartySdk {
        canonical_name: "OrderedSet",
        match_names: &["OrderedSet"],
    },
    ListedThirdPartySdk {
        canonical_name: "package_info",
        match_names: &["package_info"],
    },
    ListedThirdPartySdk {
        canonical_name: "package_info_plus",
        match_names: &["package_info_plus"],
    },
    ListedThirdPartySdk {
        canonical_name: "path_provider",
        match_names: &["path_provider"],
    },
    ListedThirdPartySdk {
        canonical_name: "path_provider_ios",
        match_names: &["path_provider_ios"],
    },
    ListedThirdPartySdk {
        canonical_name: "Promises",
        match_names: &["Promises"],
    },
    ListedThirdPartySdk {
        canonical_name: "Protobuf",
        match_names: &["Protobuf"],
    },
    ListedThirdPartySdk {
        canonical_name: "Reachability",
        match_names: &["Reachability"],
    },
    ListedThirdPartySdk {
        canonical_name: "RealmSwift",
        match_names: &["RealmSwift"],
    },
    ListedThirdPartySdk {
        canonical_name: "RxCocoa",
        match_names: &["RxCocoa"],
    },
    ListedThirdPartySdk {
        canonical_name: "RxRelay",
        match_names: &["RxRelay"],
    },
    ListedThirdPartySdk {
        canonical_name: "RxSwift",
        match_names: &["RxSwift"],
    },
    ListedThirdPartySdk {
        canonical_name: "SDWebImage",
        match_names: &["SDWebImage"],
    },
    ListedThirdPartySdk {
        canonical_name: "share_plus",
        match_names: &["share_plus"],
    },
    ListedThirdPartySdk {
        canonical_name: "shared_preferences_ios",
        match_names: &["shared_preferences_ios"],
    },
    ListedThirdPartySdk {
        canonical_name: "SnapKit",
        match_names: &["SnapKit"],
    },
    ListedThirdPartySdk {
        canonical_name: "sqflite",
        match_names: &["sqflite"],
    },
    ListedThirdPartySdk {
        canonical_name: "Starscream",
        match_names: &["Starscream"],
    },
    ListedThirdPartySdk {
        canonical_name: "SVProgressHUD",
        match_names: &["SVProgressHUD"],
    },
    ListedThirdPartySdk {
        canonical_name: "SwiftyGif",
        match_names: &["SwiftyGif"],
    },
    ListedThirdPartySdk {
        canonical_name: "SwiftyJSON",
        match_names: &["SwiftyJSON"],
    },
    ListedThirdPartySdk {
        canonical_name: "Toast",
        match_names: &["Toast"],
    },
    ListedThirdPartySdk {
        canonical_name: "UnityFramework",
        match_names: &["UnityFramework"],
    },
    ListedThirdPartySdk {
        canonical_name: "url_launcher",
        match_names: &["url_launcher"],
    },
    ListedThirdPartySdk {
        canonical_name: "url_launcher_ios",
        match_names: &["url_launcher_ios"],
    },
    ListedThirdPartySdk {
        canonical_name: "video_player_avfoundation",
        match_names: &["video_player_avfoundation"],
    },
    ListedThirdPartySdk {
        canonical_name: "wakelock",
        match_names: &["wakelock"],
    },
    ListedThirdPartySdk {
        canonical_name: "webview_flutter_wkwebview",
        match_names: &["webview_flutter_wkwebview"],
    },
];

/// Match a framework stem, bundle stem, or `Info.plist` name against Apple's official commonly
/// used third-party SDK list.
///
/// Recognizes exact names as well as standard CocoaPods/SwiftPM resource-bundle suffixes:
/// `<SDK>_<SDK>` (SwiftPM, including SDK names that themselves contain underscores),
/// `<SDK>_Privacy`, `<SDK>Privacy`, and `Privacy_<SDK>`.
pub(crate) fn match_listed_third_party_sdk(raw_stem: &str) -> Option<&'static ListedThirdPartySdk> {
    let stem = raw_stem.trim();
    if stem.is_empty() {
        return None;
    }
    if let Some(exact) = match_exact_sdk_name(stem) {
        return Some(exact);
    }
    // SwiftPM resource bundle naming (`<Target>_<Target>.bundle`), checking the exact midpoint so
    // underscore-bearing SDK names (`FBSDKCoreKit_Basics_FBSDKCoreKit_Basics`,
    // `connectivity_plus_connectivity_plus`, etc.) match reliably.
    if stem.len() % 2 == 1 {
        let mid = stem.len() / 2;
        if stem.as_bytes()[mid] == b'_' {
            let lhs = &stem[..mid];
            let rhs = &stem[mid + 1..];
            if lhs.eq_ignore_ascii_case(rhs)
                && let Some(m) = match_exact_sdk_name(lhs)
            {
                return Some(m);
            }
        }
    }
    // CocoaPods / vendor privacy bundle naming (`<SDK>_Privacy`, `<SDK>Privacy`, `Privacy_<SDK>`).
    for suffix in ["_Privacy", "_privacy", "Privacy"] {
        if let Some(base) = stem.strip_suffix(suffix)
            && let Some(m) = match_exact_sdk_name(base)
        {
            return Some(m);
        }
    }
    for prefix in ["Privacy_", "privacy_"] {
        if let Some(base) = stem.strip_prefix(prefix)
            && let Some(m) = match_exact_sdk_name(base)
        {
            return Some(m);
        }
    }
    None
}

fn match_exact_sdk_name(name: &str) -> Option<&'static ListedThirdPartySdk> {
    APPLE_COMMONLY_USED_THIRD_PARTY_SDKS.iter().find(|entry| {
        entry
            .match_names
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(name))
    })
}

/// Maximum plist byte size read when inspecting embedded third-party SDK frameworks,
/// `.xcframework/Info.plist`, or `.xcarchive/Signatures/*.signature` records.
const MAX_SDK_PLIST_BYTES: u64 = 4 * 1024 * 1024;

/// Read and parse a plist dictionary using bounded, non-symlink, non-FIFO regular-file reads
/// confined inside `confine_root`.
fn read_bounded_plist_dict(path: &Path, confine_root: &Path) -> Option<plist::Dictionary> {
    let raw = xcloom_core::fs_safe::read_bounded_regular_bytes(
        path,
        MAX_SDK_PLIST_BYTES,
        Some(confine_root),
    )
    .ok()?;
    match plist::Value::from_reader(std::io::Cursor::new(&raw)).ok()? {
        plist::Value::Dictionary(dict) => Some(dict),
        _ => None,
    }
}

fn match_framework_sdk(fw_dir: &Path) -> Option<&'static ListedThirdPartySdk> {
    if let Some(stem) = fw_dir.file_stem().and_then(|s| s.to_str())
        && let Some(sdk) = match_exact_sdk_name(stem)
    {
        return Some(sdk);
    }
    let Ok(canon_fw) = fs::canonicalize(fw_dir) else {
        return None;
    };
    for plist_rel in [
        Path::new("Info.plist"),
        Path::new("Resources/Info.plist"),
        Path::new("Versions/Current/Resources/Info.plist"),
        Path::new("Versions/A/Resources/Info.plist"),
    ] {
        let p = fw_dir.join(plist_rel);
        let Ok(canon_p) = fs::canonicalize(&p) else {
            continue;
        };
        if let Some(dict) = read_bounded_plist_dict(&canon_p, &canon_fw) {
            for key in ["CFBundleExecutable", "CFBundleName"] {
                if let Some(val) = dict.get(key).and_then(|v| v.as_string())
                    && let Some(sdk) = match_exact_sdk_name(val)
                {
                    return Some(sdk);
                }
            }
        }
    }
    None
}

fn posix_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns `true` when `bundle_root` contains a non-empty `PrivacyInfo.xcprivacy` at any Apple
/// privacy manifest path (or inside a nested resource `.bundle` directly inside `bundle_root`,
/// which CocoaPods/SwiftPM use for dynamic frameworks).
fn bundle_has_privacy_manifest(bundle_root: &Path, allow_nested_resource_bundles: bool) -> bool {
    let Ok(canon_root) = fs::canonicalize(bundle_root) else {
        return false;
    };
    let is_framework = bundle_root
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("framework"));
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    visited_dirs.insert(canon_root.clone());
    let mut stack: Vec<(PathBuf, usize)> = vec![(bundle_root.to_path_buf(), 0)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 || visited > 4096 {
            break;
        }
        visited += 1;
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            visited += 1;
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname == "_CodeSignature" || fname == ".DS_Store" || fname.starts_with("._") {
                continue;
            }
            let Ok(sm) = fs::symlink_metadata(&p) else {
                continue;
            };
            if sm.file_type().is_symlink() {
                let Ok(ct) = fs::canonicalize(&p) else {
                    continue;
                };
                if !ct.starts_with(&canon_root) {
                    continue;
                }
                let Ok(tm) = fs::metadata(&ct) else {
                    continue;
                };
                if tm.is_file() && tm.len() > 0 && fname == "PrivacyInfo.xcprivacy" {
                    let rel = p.strip_prefix(bundle_root).unwrap_or(&p);
                    if is_apple_privacy_manifest_location(rel.parent().unwrap_or(Path::new(""))) {
                        return true;
                    }
                } else if tm.is_dir() && is_framework && visited_dirs.insert(ct) {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            if sm.is_file() {
                if sm.len() > 0 && fname == "PrivacyInfo.xcprivacy" {
                    let rel = p.strip_prefix(bundle_root).unwrap_or(&p);
                    if is_apple_privacy_manifest_location(rel.parent().unwrap_or(Path::new(""))) {
                        return true;
                    }
                }
                continue;
            }
            if !sm.is_dir() {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "bundle" {
                if allow_nested_resource_bundles && bundle_has_privacy_manifest(&p, false) {
                    return true;
                }
                continue;
            }
            if matches!(ext.as_str(), "framework" | "appex" | "app" | "xpc") {
                continue;
            }
            if let Ok(cd) = fs::canonicalize(&p)
                && cd.starts_with(&canon_root)
                && visited_dirs.insert(cd)
            {
                stack.push((p, depth + 1));
            }
        }
    }
    false
}

struct DiscoveredResourceBundle {
    enclosing_root: PathBuf,
    rel_path: String,
    sdk: &'static ListedThirdPartySdk,
    has_manifest: bool,
}

/// Audit embedded `.framework` and `.bundle` third-party SDKs in `app_dir` against Apple's
/// official commonly used third-party SDK list for missing privacy manifests (`ITMS-91061`).
///
/// Vendor XCFramework signatures (`ITMS-91065`) are NOT checked on re-signed embedded frameworks
/// inside `.app`/`.ipa`; see [`audit_xcarchive_sdk_signatures`] and
/// [`audit_xcframework_wrapper`].
///
/// Severity policy matches Apple's App Store enforcement and [`super::audit_app_privacy_manifests`]:
/// - `ExportMethod::AppStore` on iOS/iPadOS/tvOS/visionOS/watchOS (`!is_macos_bundle`): `"error"`.
/// - `ExportMethod::AppStore` on macOS (`Contents/MacOS` layout) or non-App-Store methods:
///   `"warning"`.
pub fn audit_third_party_sdk_requirements(
    app_dir: &Path,
    method: ExportMethod,
    is_macos_bundle: bool,
) -> Vec<PreflightIssue> {
    audit_third_party_sdk_requirements_with_limits(
        app_dir,
        method,
        is_macos_bundle,
        MAX_252_WALK_DEPTH,
        MAX_252_WALK_VISITED,
    )
}

pub(crate) fn audit_third_party_sdk_requirements_with_limits(
    app_dir: &Path,
    method: ExportMethod,
    is_macos_bundle: bool,
    max_depth: usize,
    max_visited: usize,
) -> Vec<PreflightIssue> {
    let mut issues = Vec::new();
    let Ok(app_meta) = fs::symlink_metadata(app_dir) else {
        return issues;
    };
    if app_meta.file_type().is_symlink() || !app_meta.is_dir() {
        return issues;
    }
    let Ok(canon_app_root) = fs::canonicalize(app_dir) else {
        return issues;
    };

    let severity = if method == ExportMethod::AppStore && !is_macos_bundle {
        "error"
    } else {
        "warning"
    };

    // Track `(enclosing_bundle_root, canonical_sdk_name) -> has_manifest` so an SDK that splits
    // assets (`Foo.bundle`) and privacy manifest (`Foo_Privacy.bundle` or `Foo.framework`) inside
    // the same enclosing bundle is not falsely flagged for `ITMS-91061`.
    let mut sdk_manifest_present: BTreeMap<(PathBuf, &'static str), bool> = BTreeMap::new();
    let mut resource_bundles: Vec<DiscoveredResourceBundle> = Vec::new();

    // Stack item: `(dir_to_walk, enclosing_code_bundle_root, depth)`.
    let mut stack: Vec<(PathBuf, PathBuf, usize)> =
        vec![(app_dir.to_path_buf(), app_dir.to_path_buf(), 0)];
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    visited_dirs.insert(canon_app_root.clone());
    let mut visited = 0usize;
    let mut truncated_reason: Option<String> = None;

    'walk: while let Some((dir, enclosing_root, depth)) = stack.pop() {
        if depth > max_depth {
            truncated_reason = Some(format!(
                "third-party SDK scan exceeded maximum directory depth ({max_depth}) at '{}'",
                posix_rel(app_dir, &dir)
            ));
            break;
        }
        if visited >= max_visited {
            truncated_reason = Some(format!(
                "third-party SDK scan exceeded maximum visited entry count ({max_visited})"
            ));
            break;
        }
        visited += 1;
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted.sort();

        for p in sorted {
            if visited >= max_visited {
                truncated_reason = Some(format!(
                    "third-party SDK scan exceeded maximum visited entry count ({max_visited})"
                ));
                break 'walk;
            }
            visited += 1;
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname == "_CodeSignature" || fname == "SC_Info" || fname == ".DS_Store" {
                continue;
            }
            let Ok(sm) = fs::symlink_metadata(&p) else {
                continue;
            };
            if sm.file_type().is_symlink() || !sm.is_dir() {
                continue;
            }
            let Ok(canon_p) = fs::canonicalize(&p) else {
                continue;
            };
            if !canon_p.starts_with(&canon_app_root) {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            match ext.as_str() {
                "framework" => {
                    if let Some(sdk) = match_framework_sdk(&p) {
                        let rel = posix_rel(app_dir, &p);
                        let has_manifest = bundle_has_privacy_manifest(&p, true);
                        let entry = sdk_manifest_present
                            .entry((enclosing_root.clone(), sdk.canonical_name))
                            .or_insert(false);
                        *entry |= has_manifest;
                        if !has_manifest {
                            push_unique_preflight_issue(
                                &mut issues,
                                PreflightIssue {
                                    code: "ITMS-91061".into(),
                                    severity: severity.into(),
                                    message: format!(
                                        "Missing privacy manifest: '{rel}' matches commonly used third-party SDK '{}', which must include a PrivacyInfo.xcprivacy file. Update the SDK to a version with a privacy manifest; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                                        sdk.canonical_name
                                    ),
                                },
                            );
                        }
                    }
                }
                "bundle" => {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                        && let Some(sdk) = match_listed_third_party_sdk(stem)
                    {
                        let rel = posix_rel(app_dir, &p);
                        let has_manifest = bundle_has_privacy_manifest(&p, false);
                        let entry = sdk_manifest_present
                            .entry((enclosing_root.clone(), sdk.canonical_name))
                            .or_insert(false);
                        *entry |= has_manifest;
                        resource_bundles.push(DiscoveredResourceBundle {
                            enclosing_root: enclosing_root.clone(),
                            rel_path: rel,
                            sdk,
                            has_manifest,
                        });
                    }
                }
                "appex" | "app" | "xpc" => {
                    if depth >= max_depth {
                        truncated_reason = Some(format!(
                            "third-party SDK scan exceeded maximum directory depth ({max_depth}) at '{}'",
                            posix_rel(app_dir, &p)
                        ));
                        break 'walk;
                    }
                    if visited_dirs.insert(canon_p) {
                        stack.push((p.clone(), p, depth + 1));
                    }
                }
                _ => {
                    if depth >= max_depth {
                        truncated_reason = Some(format!(
                            "third-party SDK scan exceeded maximum directory depth ({max_depth}) at '{}'",
                            posix_rel(app_dir, &p)
                        ));
                        break 'walk;
                    }
                    if visited_dirs.insert(canon_p) {
                        stack.push((p, enclosing_root.clone(), depth + 1));
                    }
                }
            }
        }
    }

    // Emit ITMS-91061 for SDK bundles only when no sibling bundle or framework for the same SDK
    // in the same enclosing bundle supplied a PrivacyInfo.xcprivacy.
    resource_bundles.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    for rb in resource_bundles {
        let covered = rb.has_manifest
            || sdk_manifest_present
                .get(&(rb.enclosing_root, rb.sdk.canonical_name))
                .copied()
                .unwrap_or(false);
        if !covered {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "ITMS-91061".into(),
                    severity: severity.into(),
                    message: format!(
                        "Missing privacy manifest: '{}' matches commonly used third-party SDK '{}', which must include a PrivacyInfo.xcprivacy file. Update the SDK to a version with a privacy manifest; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                        rb.rel_path, rb.sdk.canonical_name
                    ),
                },
            );
        }
    }

    if let Some(reason) = truncated_reason {
        push_unique_preflight_issue(
            &mut issues,
            PreflightIssue {
                code: "ITMS-91061".into(),
                severity: severity.into(),
                message: format!(
                    "Third-party SDK privacy manifest scan incomplete ({reason}); cannot verify all embedded SDKs"
                ),
            },
        );
    }

    issues
}

fn sdk_stem_from_signature_record(
    dict: &plist::Dictionary,
    fname: &str,
) -> Option<&'static ListedThirdPartySdk> {
    if let Some(lib) = dict
        .get("metadata")
        .and_then(|v| v.as_dictionary())
        .and_then(|m| m.get("library"))
        .and_then(|v| v.as_string())
    {
        let base = Path::new(lib)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(lib);
        let stem = base
            .strip_suffix(".framework")
            .or_else(|| base.strip_suffix(".xcframework"))
            .or_else(|| base.strip_suffix(".bundle"))
            .or_else(|| base.strip_suffix(".dylib"))
            .or_else(|| base.strip_suffix(".a"))
            .unwrap_or(base);
        if let Some(sdk) = match_listed_third_party_sdk(stem) {
            return Some(sdk);
        }
    }
    // Fallback: `<Name>.xcframework-<platform>.signature`
    let before_xcfw = fname
        .split_once(".xcframework")
        .map(|(lhs, _)| lhs)
        .unwrap_or_else(|| fname.strip_suffix(".signature").unwrap_or(fname));
    match_listed_third_party_sdk(before_xcfw)
}

/// Inspect `<archive>/Signatures/*.signature` plist records emitted by Xcode during archive for
/// vendor `.xcframework` signatures (`ITMS-91065`).
///
/// Returns `(issues, checks_passed, signatures_verified)` where `signatures_verified` is `true`
/// only when at least one regular `*.signature` record was actually inspected (so an empty
/// `Signatures/` directory keeps `ITMS_91065_UNCHECKED_BOUNDARY`).
pub(crate) fn audit_xcarchive_sdk_signatures(
    archive_dir: &Path,
    method: ExportMethod,
    is_macos_bundle: bool,
) -> (Vec<PreflightIssue>, usize, bool) {
    let sigs_dir = archive_dir.join("Signatures");
    let Ok(dir_meta) = fs::symlink_metadata(&sigs_dir) else {
        return (Vec::new(), 0, false);
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return (Vec::new(), 0, false);
    }
    let Ok(canon_sigs) = fs::canonicalize(&sigs_dir) else {
        return (Vec::new(), 0, false);
    };
    let Ok(entries) = fs::read_dir(&sigs_dir) else {
        return (Vec::new(), 0, false);
    };

    let err_severity = if method == ExportMethod::AppStore && !is_macos_bundle {
        "error"
    } else {
        "warning"
    };

    let mut sig_files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sig_files.sort();

    let mut issues = Vec::new();
    let mut checks_passed = 0usize;
    let mut sig_files_inspected = 0usize;

    for sig_path in sig_files {
        let Ok(sm) = fs::symlink_metadata(&sig_path) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.is_file() {
            continue;
        }
        let fname = sig_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !fname.ends_with(".signature") {
            continue;
        }
        sig_files_inspected += 1;
        let Some(dict) = read_bounded_plist_dict(&sig_path, &canon_sigs) else {
            issues.push(PreflightIssue {
                code: "ITMS-91065".into(),
                severity: err_severity.into(),
                message: format!(
                    "Missing signature: could not parse archive signature record 'Signatures/{fname}'"
                ),
            });
            continue;
        };
        let Some(sdk) = sdk_stem_from_signature_record(&dict, fname) else {
            continue;
        };

        let signed = dict
            .get("signed")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        let sig_type = dict
            .get("signatureType")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_certs = dict
            .get("certificates")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| !arr.is_empty());

        if !signed {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "ITMS-91065".into(),
                    severity: err_severity.into(),
                    message: format!(
                        "Missing signature: 'Signatures/{fname}' for commonly used third-party SDK '{}' failed vendor signature validation (archive signature record reports signed=false; upstream .xcframework is unsigned). Update the upstream .xcframework to a signed release; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                        sdk.canonical_name
                    ),
                },
            );
            continue;
        }
        if !has_certs {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "ITMS-91065".into(),
                    severity: err_severity.into(),
                    message: format!(
                        "Missing signature: 'Signatures/{fname}' for commonly used third-party SDK '{}' failed vendor signature validation (upstream .xcframework is ad-hoc signed or omits signing certificates). Update the upstream .xcframework to a certificate-signed release; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                        sdk.canonical_name
                    ),
                },
            );
            continue;
        }

        match sig_type {
            Some("AppleDeveloperProgram") => {
                checks_passed += 1;
            }
            Some("SelfSigned") => {
                checks_passed += 1;
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "ITMS-91065".into(),
                        severity: "warning".into(),
                        message: format!(
                            "Self-signed vendor signature: 'Signatures/{fname}' for commonly used third-party SDK '{}' uses signatureType=SelfSigned. Apple accepts valid self-signed vendor signatures on .xcframework wrappers, though an Apple Developer Program certificate provides stronger identity verification; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                            sdk.canonical_name
                        ),
                    },
                );
            }
            None => {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "ITMS-91065".into(),
                        severity: err_severity.into(),
                        message: format!(
                            "Missing signature: 'Signatures/{fname}' for commonly used third-party SDK '{}' failed vendor signature validation (archive signature record omits signatureType). Update the upstream .xcframework to a signed release; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                            sdk.canonical_name
                        ),
                    },
                );
            }
            Some(other) => {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "ITMS-91065".into(),
                        severity: err_severity.into(),
                        message: format!(
                            "Missing signature: 'Signatures/{fname}' for commonly used third-party SDK '{}' failed vendor signature validation (unrecognized signatureType '{other}'; expected AppleDeveloperProgram or SelfSigned). Update the upstream .xcframework to a signed release; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                            sdk.canonical_name
                        ),
                    },
                );
            }
        }
    }

    (issues, checks_passed, sig_files_inspected > 0)
}

/// Inspect a standalone `.xcframework` wrapper cryptographically via
/// [`xcloom_sign::verify_signature_pure`] for vendor code signature (`ITMS-91065`) and privacy
/// manifest presence inside its framework slices (`ITMS-91061`).
pub(crate) fn audit_xcframework_wrapper(
    xcfw_dir: &Path,
    method: ExportMethod,
) -> (Vec<PreflightIssue>, usize) {
    let mut issues = Vec::new();
    let mut checks_passed = 0usize;

    let xcfw_name = xcfw_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("SDK.xcframework");
    let stem = xcfw_dir
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(xcfw_name);
    let mut listed_sdk = match_listed_third_party_sdk(stem);
    let mut is_macos_only = false;

    let info_plist_path = xcfw_dir.join("Info.plist");
    let info_dict = fs::canonicalize(xcfw_dir)
        .ok()
        .and_then(|canon_xcfw| read_bounded_plist_dict(&info_plist_path, &canon_xcfw));
    if let Some(info) = info_dict {
        if let Some(libs) = info.get("AvailableLibraries").and_then(|v| v.as_array()) {
            let platforms: Vec<&str> = libs
                .iter()
                .filter_map(|lib| {
                    lib.as_dictionary()
                        .and_then(|d| d.get("SupportedPlatform"))
                        .and_then(|v| v.as_string())
                })
                .collect();
            if !platforms.is_empty() && platforms.iter().all(|p| p.eq_ignore_ascii_case("macos")) {
                is_macos_only = true;
            }
            if listed_sdk.is_none() {
                for lib in libs {
                    if let Some(lib_path) = lib
                        .as_dictionary()
                        .and_then(|d| d.get("LibraryPath"))
                        .and_then(|v| v.as_string())
                    {
                        let base = Path::new(lib_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(lib_path);
                        let lib_stem = base
                            .strip_suffix(".framework")
                            .or_else(|| base.strip_suffix(".dylib"))
                            .or_else(|| base.strip_suffix(".a"))
                            .unwrap_or(base);
                        if let Some(sdk) = match_listed_third_party_sdk(lib_stem) {
                            listed_sdk = Some(sdk);
                            break;
                        }
                    }
                }
            }
        }
        checks_passed += 1;
    } else {
        issues.push(PreflightIssue {
            code: "ITMS-90056".into(),
            severity: "error".into(),
            message: format!("'{xcfw_name}' has missing or malformed Info.plist"),
        });
    }

    let err_severity = if method == ExportMethod::AppStore && !is_macos_only {
        "error"
    } else {
        "warning"
    };

    // 1. Cryptographically verify the `.xcframework` wrapper via `xcloom_sign::verify_signature_pure`
    //    (verifies Info.plist/CodeResources/CodeRequirements hashes, CodeDirectory, and CMS chain).
    match xcloom_sign::verify_signature_pure(xcfw_dir) {
        Ok(vr) if !vr.valid => {
            if let Some(sdk) = listed_sdk {
                issues.push(PreflightIssue {
                    code: "ITMS-91065".into(),
                    severity: err_severity.into(),
                    message: format!(
                        "Missing signature: '{xcfw_name}' matches commonly used third-party SDK '{}' and its wrapper signature failed cryptographic verification. Verify with `codesign -dv --verbose=4 {xcfw_name}` and update to a signed release; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                        sdk.canonical_name
                    ),
                });
            }
        }
        Ok(vr) if vr.adhoc || !vr.has_cms || vr.cms_certs_verified == 0 => {
            if let Some(sdk) = listed_sdk {
                issues.push(PreflightIssue {
                    code: "ITMS-91065".into(),
                    severity: err_severity.into(),
                    message: format!(
                        "Missing signature: '{xcfw_name}' matches commonly used third-party SDK '{}' and has an ad-hoc signature with no vendor CMS certificate. Verify with `codesign -dv --verbose=4 {xcfw_name}` and update to a certificate-signed release; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                        sdk.canonical_name
                    ),
                });
            }
        }
        Ok(vr) if !vr.apple_chain_trusted => {
            checks_passed += 1;
            if let Some(sdk) = listed_sdk {
                let chain_detail = vr
                    .apple_chain_error
                    .as_deref()
                    .unwrap_or("certificate does not chain to an Apple root CA");
                issues.push(PreflightIssue {
                    code: "ITMS-91065".into(),
                    severity: "warning".into(),
                    message: format!(
                        "Self-signed vendor signature: '{xcfw_name}' matches commonly used third-party SDK '{}' and carries a cryptographically valid non-Apple-chain/self-signed vendor signature ({chain_detail}). Apple accepts valid self-signed vendor signatures on .xcframework wrappers, though an Apple Developer Program certificate provides stronger identity verification; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                        sdk.canonical_name
                    ),
                });
            }
        }
        Ok(_) => {
            checks_passed += 1;
        }
        Err(err) => {
            if let Some(sdk) = listed_sdk {
                issues.push(PreflightIssue {
                    code: "ITMS-91065".into(),
                    severity: err_severity.into(),
                    message: format!(
                        "Missing signature: '{xcfw_name}' matches commonly used third-party SDK '{}' and lacks a valid vendor signature ({err:#}). Verify with `codesign -dv --verbose=4 {xcfw_name}` and update to a signed release; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                        sdk.canonical_name
                    ),
                });
            }
        }
    }

    // 2. If listed, check each framework slice inside the `.xcframework` for `PrivacyInfo.xcprivacy`.
    if let Some(sdk) = listed_sdk
        && let Ok(entries) = fs::read_dir(xcfw_dir)
    {
        let mut slice_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        slice_dirs.sort();
        for slice_dir in slice_dirs {
            let Ok(sm) = fs::symlink_metadata(&slice_dir) else {
                continue;
            };
            if sm.file_type().is_symlink() || !sm.is_dir() {
                continue;
            }
            let sname = slice_dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if sname == "_CodeSignature" {
                continue;
            }
            let Ok(children) = fs::read_dir(&slice_dir) else {
                continue;
            };
            let mut child_paths: Vec<PathBuf> = children.flatten().map(|e| e.path()).collect();
            child_paths.sort();
            for child in child_paths {
                let Ok(cm) = fs::symlink_metadata(&child) else {
                    continue;
                };
                if !cm.file_type().is_symlink()
                    && cm.is_dir()
                    && child
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("framework"))
                {
                    if bundle_has_privacy_manifest(&child, true) {
                        checks_passed += 1;
                    } else {
                        let rel = posix_rel(xcfw_dir, &child);
                        push_unique_preflight_issue(
                            &mut issues,
                            PreflightIssue {
                                code: "ITMS-91061".into(),
                                severity: err_severity.into(),
                                message: format!(
                                    "Missing privacy manifest: '{xcfw_name}/{rel}' matches commonly used third-party SDK '{}', which must include a PrivacyInfo.xcprivacy file; see {APPLE_THIRD_PARTY_SDK_LIST_URL}",
                                    sdk.canonical_name
                                ),
                            },
                        );
                    }
                }
            }
        }
    }

    (issues, checks_passed)
}
