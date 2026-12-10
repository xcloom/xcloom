//! Pure-Rust static App-Aware Simulator capability analyzer (`analyze_app_slim_requirements`).
//!
//! Inspects either a built `.app`/`.xctest` bundle or an iOS project directory (`project.yml`,
//! `.xcodeproj/project.pbxproj`, `*.entitlements`, `Info.plist`, `*.mobileprovision`, embedded
//! `.appex` extensions, and Mach-O `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `CS_SuperBlob` /
//! `__TEXT,__entitlements` headers) without spawning any external process.

use super::slim_profiles::{
    resolve_default_slim_plan, resolve_plan_from_kept_reasons, AppSlimPlan, SlimPolicy,
    BUNDLE_FRAMEWORKS_CAP_REASON, NO_METADATA_KEEP_REASON, PROJECT_DIR_CONSERVATIVE_KEEP_REASON,
    PROJECT_WALK_CAP_REASON, SLIM_CATEGORIES,
};
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::macho::{
    extract_macho_superblob_metadata, is_macho_or_fat_file, parse_macho_dylib_loads,
};
use xcloom_core::plist_ext::{
    extract_cms_plist, parse_plist_dict_bytes, read_plist_preserving_format,
};
use xcloom_core::swift_syntax::{extract_swift_imports, swift_source_contains_identifier};

const MAX_PROJECT_WALK_DEPTH: usize = 5;
const MAX_PROJECT_WALK_ENTRIES: usize = 4096;
pub(crate) const MAX_PROJECT_SOURCE_IMPORTS_FILES: usize = 512;
const MAX_SOURCE_IMPORT_PREFIX_BYTES: usize = 4096;
pub(crate) const MAX_BUNDLE_FRAMEWORKS_SCAN: usize = 64;
const MAX_TEXT_PROJECT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ENTITLEMENTS_SECTION_BYTES: u64 = 1024 * 1024;
const MAX_MACHO_SYMBOL_SCAN_BYTES: u64 = 64 * 1024 * 1024;

const SKIP_PROJECT_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".build",
    ".swiftpm",
    ".xcloom",
    "node_modules",
    "DerivedData",
    "build",
    "target",
    "Pods",
    "Carthage",
    "SourcePackages",
    "vendor",
    "refs",
    "__pycache__",
];

#[derive(Default)]
struct ScanState {
    kept: BTreeMap<&'static str, Vec<String>>,
    inspected_artifacts: usize,
    seen_binaries: BTreeSet<PathBuf>,
    seen_bundles: BTreeSet<PathBuf>,
    saw_project_dir: bool,
    saw_app_bundle: bool,
    bundle_truncated: bool,
    truncated: bool,
    #[cfg(test)]
    max_source_files_override: Option<usize>,
}

impl ScanState {
    fn keep(&mut self, category: &'static str, reason: String) {
        let entry = self.kept.entry(category).or_default();
        if !entry.contains(&reason) {
            entry.push(reason);
        }
    }
}

fn plist_value_is_enabled(val: &Value) -> bool {
    match val {
        Value::Boolean(b) => *b,
        Value::String(s) => {
            let trimmed = s.trim();
            !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("false")
                && !trimmed.eq_ignore_ascii_case("no")
                && trimmed != "0"
        }
        Value::Array(arr) => !arr.is_empty(),
        Value::Dictionary(dict) => !dict.is_empty(),
        Value::Integer(i) => i.as_signed() != Some(0),
        Value::Real(r) => *r != 0.0,
        Value::Data(d) => !d.is_empty(),
        Value::Date(_) | Value::Uid(_) => true,
        _ => true,
    }
}

fn category_for_entitlement_key(key: &str) -> Option<&'static str> {
    let k = key.trim();
    if k == "aps-environment"
        || k == "com.apple.developer.in-app-payments"
        || k.starts_with("com.apple.developer.usernotifications.")
    {
        return Some("store");
    }
    if k == "com.apple.developer.icloud-services"
        || k == "com.apple.developer.icloud-container-identifiers"
        || k == "com.apple.developer.ubiquity-kvstore-identifier"
        || k == "com.apple.developer.ubiquity-container-identifiers"
    {
        return Some("icloud");
    }
    if k == "com.apple.developer.associated-domains" || k == "com.apple.developer.applesignin" {
        return Some("web");
    }
    if k == "com.apple.developer.healthkit" || k.starts_with("com.apple.developer.healthkit.") {
        return Some("health");
    }
    if k == "com.apple.developer.homekit" {
        return Some("home");
    }
    if k == "com.apple.developer.family-controls" {
        return Some("family");
    }
    if k == "com.apple.developer.game-center" || k == "com.apple.developer.weatherkit" {
        return Some("apps");
    }
    if k == "com.apple.developer.siri" {
        return Some("siri");
    }
    None
}

fn category_for_info_plist_key(key: &str) -> Option<&'static str> {
    match key.trim() {
        "NSSupportsLiveActivities" => Some("widgets"),
        "NSContactsUsageDescription"
        | "NSCalendarsUsageDescription"
        | "NSCalendarsFullAccessUsageDescription"
        | "NSCalendarsWriteOnlyAccessUsageDescription"
        | "NSRemindersUsageDescription"
        | "NSRemindersFullAccessUsageDescription" => Some("pim"),
        "NSPhotoLibraryUsageDescription" | "NSPhotoLibraryAddUsageDescription" => Some("photos"),
        "NSHealthShareUsageDescription"
        | "NSHealthUpdateUsageDescription"
        | "NSHealthClinicalHealthRecordsShareUsageDescription" => Some("health"),
        "NSHomeKitUsageDescription" => Some("home"),
        "NSSiriUsageDescription" | "NSSpeechRecognitionUsageDescription" => Some("siri"),
        "NSLocationWhenInUseUsageDescription"
        | "NSLocationAlwaysUsageDescription"
        | "NSLocationAlwaysAndWhenInUseUsageDescription" => Some("maps_bg"),
        _ => None,
    }
}

fn category_for_extension_point(point_id: &str) -> Option<&'static str> {
    let p = point_id.trim();
    if p == "com.apple.widgetkit-extension" || p == "com.apple.posterkit.provider" {
        return Some("widgets");
    }
    if p == "com.apple.intents-service"
        || p == "com.apple.intents-ui-service"
        || p == "com.apple.appintents-extension"
    {
        return Some("siri");
    }
    if p.starts_with("com.apple.usernotifications.") {
        return Some("store");
    }
    if p == "com.apple.photo-editing" || p == "com.apple.photoproject" {
        return Some("photos");
    }
    if p.starts_with("com.apple.spotlight.") {
        return Some("search");
    }
    if p.starts_with("com.apple.callkit.") || p == "com.apple.message-payload-provider" {
        return Some("messaging");
    }
    if p == "com.apple.Safari.web-extension" || p.starts_with("com.apple.authentication-services-")
    {
        return Some("web");
    }
    if p.starts_with("com.apple.deviceactivity.") || p.starts_with("com.apple.managedsettings.") {
        return Some("family");
    }
    if p == "com.apple.watchkit" {
        return Some("connectivity");
    }
    if p == "com.apple.app-clip" {
        return Some("apps");
    }
    None
}

fn category_for_framework_name(name: &str) -> Option<&'static str> {
    match name {
        "WidgetKit" | "ActivityKit" | "PosterKit" => Some("widgets"),
        "StoreKit"
        | "StoreKitTest"
        | "PushKit"
        | "UserNotifications"
        | "UserNotificationsUI"
        | "PassKit" => Some("store"),
        "CloudKit" => Some("icloud"),
        "HealthKit" | "HealthKitUI" => Some("health"),
        "HomeKit" => Some("home"),
        "Contacts" | "ContactsUI" | "EventKit" | "EventKitUI" => Some("pim"),
        "Photos" | "PhotosUI" => Some("photos"),
        "CoreSpotlight" => Some("search"),
        "Intents" | "IntentsUI" | "AppIntents" | "AppIntentsTesting" | "Speech"
        | "FoundationModels" | "ImagePlayground" | "NaturalLanguage" | "Translation" => {
            Some("siri")
        }
        "SafariServices"
        | "AuthenticationServices"
        | "WebKit"
        | "AdServices"
        | "AppTrackingTransparency" => Some("web"),
        "MediaPlayer" | "MusicKit" => Some("media"),
        "MapKit" | "CoreLocation" => Some("maps_bg"),
        "CallKit" | "MessageUI" => Some("messaging"),
        "FamilyControls" | "DeviceActivity" | "ManagedSettings" | "ManagedSettingsUI" => {
            Some("family")
        }
        "WatchConnectivity" | "CarPlay" => Some("connectivity"),
        "GameKit" | "WeatherKit" | "GameController" => Some("apps"),
        _ => None,
    }
}

/// Map a framework or SwiftUI cross-import overlay name (such as `_PhotosUI_SwiftUI`,
/// `_MapKit_SwiftUI`, `_StoreKit_SwiftUI`, `_PassKit_SwiftUI`, `_AuthenticationServices_SwiftUI`)
/// to all matching slimming category IDs.
fn categories_for_framework_token(name: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    let trimmed = name.trim();
    if let Some(cat) = category_for_framework_name(trimmed) {
        out.push(cat);
        return out;
    }
    let stripped = trimmed.trim_start_matches('_');
    if stripped != trimmed || stripped.contains('_') {
        for part in stripped.split('_').filter(|p| !p.is_empty()) {
            if let Some(cat) = category_for_framework_name(part)
                && !out.contains(&cat)
            {
                out.push(cat);
            }
        }
    }
    out
}

const KNOWN_SYSTEM_FRAMEWORKS: &[&str] = &[
    "WidgetKit",
    "ActivityKit",
    "PosterKit",
    "StoreKit",
    "StoreKitTest",
    "PushKit",
    "UserNotifications",
    "UserNotificationsUI",
    "PassKit",
    "CloudKit",
    "HealthKit",
    "HealthKitUI",
    "HomeKit",
    "Contacts",
    "ContactsUI",
    "EventKit",
    "EventKitUI",
    "Photos",
    "PhotosUI",
    "CoreSpotlight",
    "Intents",
    "IntentsUI",
    "AppIntents",
    "AppIntentsTesting",
    "Speech",
    "FoundationModels",
    "ImagePlayground",
    "NaturalLanguage",
    "Translation",
    "SafariServices",
    "AuthenticationServices",
    "WebKit",
    "AdServices",
    "AppTrackingTransparency",
    "MediaPlayer",
    "MusicKit",
    "MapKit",
    "CoreLocation",
    "CallKit",
    "MessageUI",
    "FamilyControls",
    "DeviceActivity",
    "ManagedSettings",
    "ManagedSettingsUI",
    "WatchConnectivity",
    "CarPlay",
    "GameKit",
    "WeatherKit",
    "GameController",
];

fn extract_system_framework_from_dylib_path(dylib_path: &str) -> Option<&str> {
    // Match `/System/Library/Frameworks/<Name>.framework/...` or `<Name>.framework`
    if let Some(fw_idx) = dylib_path.find(".framework") {
        let prefix = &dylib_path[..fw_idx];
        let name = prefix.rsplit('/').next().unwrap_or(prefix).trim();
        if !name.is_empty() {
            return Some(name);
        }
    }
    // Also match Swift overlay dylibs such as `/usr/lib/swift/libswift_PhotosUI_SwiftUI.dylib`
    let leaf = dylib_path.rsplit('/').next().unwrap_or(dylib_path).trim();
    if let Some(rest) = leaf
        .strip_prefix("libswift")
        .and_then(|s| s.strip_suffix(".dylib"))
        && !rest.is_empty()
    {
        return Some(rest);
    }
    None
}

fn inspect_entitlements_dict(dict: &Dictionary, source_label: &str, state: &mut ScanState) {
    for (k, v) in dict {
        if !plist_value_is_enabled(v) {
            continue;
        }
        if let Some(cat) = category_for_entitlement_key(k) {
            state.keep(cat, format!("{source_label}: entitlement {k}"));
        }
    }
}

fn inspect_info_plist_dict(dict: &Dictionary, source_label: &str, state: &mut ScanState) {
    for (k, v) in dict {
        if !plist_value_is_enabled(v) {
            continue;
        }
        if let Some(cat) = category_for_info_plist_key(k) {
            state.keep(cat, format!("{source_label}: {k}"));
        }
    }

    if let Some(modes) = dict.get("UIBackgroundModes").and_then(Value::as_array) {
        for item in modes {
            let Some(mode) = item.as_string().map(str::trim) else {
                continue;
            };
            match mode {
                "remote-notification" | "push-to-talk" => {
                    state.keep(
                        "store",
                        format!("{source_label}: UIBackgroundModes ({mode})"),
                    );
                }
                "location" => {
                    state.keep(
                        "maps_bg",
                        format!("{source_label}: UIBackgroundModes ({mode})"),
                    );
                }
                "voip" => {
                    state.keep(
                        "messaging",
                        format!("{source_label}: UIBackgroundModes ({mode})"),
                    );
                }
                _ => {}
            }
        }
    }

    // Extension point identifiers (NSExtension / EXAppExtensionAttributes / top-level)
    let mut ext_points: Vec<(&str, &str)> = Vec::new();
    if let Some(ns_ext) = dict.get("NSExtension").and_then(Value::as_dictionary)
        && let Some(pid) = ns_ext
            .get("NSExtensionPointIdentifier")
            .and_then(Value::as_string)
    {
        ext_points.push(("NSExtensionPointIdentifier", pid));
    }
    if let Some(ex_ext) = dict
        .get("EXAppExtensionAttributes")
        .and_then(Value::as_dictionary)
        && let Some(pid) = ex_ext
            .get("EXExtensionPointIdentifier")
            .and_then(Value::as_string)
    {
        ext_points.push(("EXExtensionPointIdentifier", pid));
    }
    if let Some(pid) = dict
        .get("NSExtensionPointIdentifier")
        .and_then(Value::as_string)
    {
        ext_points.push(("NSExtensionPointIdentifier", pid));
    }
    if let Some(pid) = dict
        .get("EXExtensionPointIdentifier")
        .and_then(Value::as_string)
    {
        ext_points.push(("EXExtensionPointIdentifier", pid));
    }
    for (_key_name, pid) in ext_points {
        if let Some(cat) = category_for_extension_point(pid) {
            state.keep(cat, format!("{source_label} ({pid})"));
        }
    }
}

fn read_plist_bounded(path: &Path) -> Option<Dictionary> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_TEXT_PROJECT_FILE_BYTES {
        return None;
    }
    read_plist_preserving_format(path)
        .ok()
        .map(|(dict, _)| dict)
}

fn inspect_mobileprovision(path: &Path, source_label: &str, state: &mut ScanState) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_TEXT_PROJECT_FILE_BYTES
    {
        return;
    }
    let Ok(raw) = fs::read(path) else {
        return;
    };
    let Ok(dict) = extract_cms_plist(&raw) else {
        return;
    };
    state.inspected_artifacts += 1;
    if let Some(ent) = dict.get("Entitlements").and_then(Value::as_dictionary) {
        inspect_entitlements_dict(ent, source_label, state);
    }
}

fn binary_contains_ascii_needle(path: &Path, needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let overlap = needle.len().saturating_sub(1);
    const CHUNK: usize = 64 * 1024;
    let mut buf = vec![0u8; overlap + CHUNK];
    let mut carry = 0usize;
    let mut total_read = 0u64;
    while total_read < MAX_MACHO_SYMBOL_SCAN_BYTES {
        let max_to_read = CHUNK.min((MAX_MACHO_SYMBOL_SCAN_BYTES - total_read) as usize);
        let Ok(n) = f.read(&mut buf[carry..carry + max_to_read]) else {
            return false;
        };
        if n == 0 {
            break;
        }
        total_read += n as u64;
        let filled = carry + n;
        if buf[..filled].windows(needle.len()).any(|w| w == needle) {
            return true;
        }
        if overlap > 0 {
            if filled >= overlap {
                buf.copy_within(filled - overlap..filled, 0);
                carry = overlap;
            } else {
                carry = filled;
            }
        }
    }
    false
}

fn read_u32_endian(buf: &[u8], off: usize, big_endian: bool) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

fn read_u64_endian(buf: &[u8], off: usize, big_endian: bool) -> Option<u64> {
    let slice = buf.get(off..off + 8)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(if big_endian {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    })
}

fn fixed_cstr(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

/// Extract embedded `__TEXT,__entitlements` plist section from a Thin or FAT Mach-O binary via
/// bounded `File` + `Seek` (used by iOS Simulator builds linked with `-sectcreate __TEXT
/// __entitlements`).
fn extract_macho_text_entitlements_section(path: &Path) -> Option<Dictionary> {
    const MH_MAGIC: u32 = 0xfeedface;
    const MH_CIGAM: u32 = 0xcefaedfe;
    const MH_MAGIC_64: u32 = 0xfeedfacf;
    const MH_CIGAM_64: u32 = 0xcffaedfe;
    const FAT_MAGIC: u32 = 0xcafebabe;
    const FAT_CIGAM: u32 = 0xbebafeca;
    const FAT_MAGIC_64: u32 = 0xcafebabf;
    const FAT_CIGAM_64: u32 = 0xbfbafeca;
    const LC_SEGMENT: u32 = 0x01;
    const LC_SEGMENT_64: u32 = 0x19;

    let mut f = File::open(path).ok()?;
    let file_len = f.seek(SeekFrom::End(0)).ok()?;
    if file_len < 28 {
        return None;
    }
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut magic_hdr = [0u8; 8];
    f.read_exact(&mut magic_hdr).ok()?;
    let raw_be = u32::from_be_bytes(magic_hdr[0..4].try_into().ok()?);

    let slice_offsets: Vec<u64> = match raw_be {
        FAT_MAGIC | FAT_CIGAM => {
            let be = raw_be == FAT_MAGIC;
            let nfat = read_u32_endian(&magic_hdr, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                return None;
            }
            let mut table = vec![0u8; nfat * 20];
            f.read_exact(&mut table).ok()?;
            (0..nfat)
                .filter_map(|i| read_u32_endian(&table, i * 20 + 8, be).map(u64::from))
                .collect()
        }
        FAT_MAGIC_64 | FAT_CIGAM_64 => {
            let be = raw_be == FAT_MAGIC_64;
            let nfat = read_u32_endian(&magic_hdr, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                return None;
            }
            let mut table = vec![0u8; nfat * 32];
            f.read_exact(&mut table).ok()?;
            (0..nfat)
                .filter_map(|i| read_u64_endian(&table, i * 32 + 8, be))
                .collect()
        }
        MH_MAGIC | MH_CIGAM | MH_MAGIC_64 | MH_CIGAM_64 => vec![0],
        _ => return None,
    };

    for slice_off in slice_offsets {
        f.seek(SeekFrom::Start(slice_off)).ok()?;
        let mut hdr = [0u8; 32];
        f.read_exact(&mut hdr[..28]).ok()?;
        let smagic = u32::from_be_bytes(hdr[0..4].try_into().ok()?);
        let (is_64, be) = match smagic {
            MH_MAGIC_64 => (true, true),
            MH_CIGAM_64 => (true, false),
            MH_MAGIC => (false, true),
            MH_CIGAM => (false, false),
            _ => continue,
        };
        if is_64 {
            f.read_exact(&mut hdr[28..32]).ok()?;
        }
        let ncmds = read_u32_endian(&hdr, 16, be)? as usize;
        let sizeofcmds = read_u32_endian(&hdr, 20, be)? as usize;
        if sizeofcmds > 16 * 1024 * 1024 {
            continue;
        }
        let mut cmds = vec![0u8; sizeofcmds];
        f.read_exact(&mut cmds).ok()?;

        let mut off = 0usize;
        for _ in 0..ncmds {
            if off + 8 > cmds.len() {
                break;
            }
            let cmd = read_u32_endian(&cmds, off, be)?;
            let cmdsize = read_u32_endian(&cmds, off + 4, be)? as usize;
            if cmdsize < 8 || off + cmdsize > cmds.len() {
                break;
            }
            if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
                let segname = fixed_cstr(&cmds[off + 8..off + 24]);
                let nsects = read_u32_endian(&cmds, off + 64, be)? as usize;
                let max_sects = (cmdsize - 72) / 80;
                if segname == "__TEXT" && nsects <= max_sects {
                    for s in 0..nsects {
                        let so = off + 72 + s * 80;
                        let sectname = fixed_cstr(&cmds[so..so + 16]);
                        if sectname == "__entitlements" {
                            let size = read_u64_endian(&cmds, so + 40, be)?;
                            let file_off = read_u32_endian(&cmds, so + 48, be)? as u64;
                            let abs_off = slice_off.checked_add(file_off)?;
                            if size > 0
                                && size <= MAX_ENTITLEMENTS_SECTION_BYTES
                                && abs_off.checked_add(size)? <= file_len
                            {
                                f.seek(SeekFrom::Start(abs_off)).ok()?;
                                let mut raw = vec![0u8; size as usize];
                                f.read_exact(&mut raw).ok()?;
                                let trimmed = if raw.starts_with(b"bplist") {
                                    raw.as_slice()
                                } else {
                                    let end =
                                        raw.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
                                    &raw[..end]
                                };
                                if let Ok(dict) = parse_plist_dict_bytes(trimmed)
                                    && !dict.is_empty()
                                {
                                    return Some(dict);
                                }
                            }
                        }
                    }
                }
            } else if cmd == LC_SEGMENT && cmdsize >= 56 {
                let segname = fixed_cstr(&cmds[off + 8..off + 24]);
                let nsects = read_u32_endian(&cmds, off + 48, be)? as usize;
                let max_sects = (cmdsize - 56) / 68;
                if segname == "__TEXT" && nsects <= max_sects {
                    for s in 0..nsects {
                        let so = off + 56 + s * 68;
                        let sectname = fixed_cstr(&cmds[so..so + 16]);
                        if sectname == "__entitlements" {
                            let size = read_u32_endian(&cmds, so + 36, be)? as u64;
                            let file_off = read_u32_endian(&cmds, so + 40, be)? as u64;
                            let abs_off = slice_off.checked_add(file_off)?;
                            if size > 0
                                && size <= MAX_ENTITLEMENTS_SECTION_BYTES
                                && abs_off.checked_add(size)? <= file_len
                            {
                                f.seek(SeekFrom::Start(abs_off)).ok()?;
                                let mut raw = vec![0u8; size as usize];
                                f.read_exact(&mut raw).ok()?;
                                if let Ok(dict) = parse_plist_dict_bytes(&raw)
                                    && !dict.is_empty()
                                {
                                    return Some(dict);
                                }
                            }
                        }
                    }
                }
            }
            off += cmdsize;
        }
    }
    None
}

fn inspect_macho_binary(path: &Path, label_prefix: Option<&str>, state: &mut ScanState) {
    if !path.is_file() {
        return;
    }
    let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !state.seen_binaries.insert(key) {
        return;
    }
    if !is_macho_or_fat_file(path) {
        return;
    }
    state.inspected_artifacts += 1;

    if let Ok(loads) = parse_macho_dylib_loads(path) {
        for load in loads {
            let Some(fw_name) = extract_system_framework_from_dylib_path(&load.path) else {
                continue;
            };
            let cats = categories_for_framework_token(fw_name);
            if cats.is_empty() {
                continue;
            }
            let cmd = if load.is_weak {
                "LC_LOAD_WEAK_DYLIB"
            } else {
                "LC_LOAD_DYLIB"
            };
            let reason = match label_prefix {
                Some(prefix) => format!("{prefix}: {cmd} {fw_name}.framework"),
                None => format!("{cmd} {fw_name}.framework"),
            };
            for cat in cats {
                state.keep(cat, reason.clone());
            }
        }
    }

    // UIImagePickerController lives in UIKit and requires no Info.plist usage key, yet uses
    // Photos' assetsd in the simulator; preserve `photos` whenever the binary references it.
    if binary_contains_ascii_needle(path, b"UIImagePickerController") {
        let reason = match label_prefix {
            Some(prefix) => format!("{prefix}: references UIImagePickerController"),
            None => "references UIImagePickerController".to_string(),
        };
        state.keep("photos", reason);
    }

    let ent_source = label_prefix
        .map(|p| format!("{p} (Mach-O entitlements)"))
        .unwrap_or_else(|| {
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("binary");
            format!("{fname} (Mach-O entitlements)")
        });

    if let Ok(Some(sig_meta)) = extract_macho_superblob_metadata(path) {
        if let Some(ref ent) = sig_meta.entitlements {
            inspect_entitlements_dict(ent, &ent_source, state);
        }
        for ent in &sig_meta.all_entitlements {
            inspect_entitlements_dict(ent, &ent_source, state);
        }
        for ent in &sig_meta.all_der_entitlements {
            inspect_entitlements_dict(ent, &ent_source, state);
        }
    }

    if let Some(sec_ent) = extract_macho_text_entitlements_section(path) {
        inspect_entitlements_dict(&sec_ent, &ent_source, state);
    }
}

fn bundle_info_plist_path(bundle_dir: &Path) -> Option<PathBuf> {
    let flat = bundle_dir.join("Info.plist");
    if flat.is_file() {
        return Some(flat);
    }
    let nested = bundle_dir.join("Contents").join("Info.plist");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

fn bundle_executable_path(bundle_dir: &Path, info_dict: Option<&Dictionary>) -> Option<PathBuf> {
    let exec_name = info_dict
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            bundle_dir
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string)
        })?;
    [
        bundle_dir.join(&exec_name),
        bundle_dir.join("Contents").join("MacOS").join(&exec_name),
    ]
    .into_iter()
    .find(|cand| cand.is_file())
}

fn is_bundle_dir(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(ext.as_deref(), Some("app" | "xctest" | "appex")) {
        return true;
    }
    if let Some(info_path) = bundle_info_plist_path(path)
        && let Some(dict) = read_plist_bounded(&info_path)
        && bundle_executable_path(path, Some(&dict)).is_some()
    {
        return true;
    }
    false
}

fn inspect_bundle(bundle_dir: &Path, rel_prefix: Option<&str>, state: &mut ScanState) {
    let canon_key = fs::canonicalize(bundle_dir).unwrap_or_else(|_| bundle_dir.to_path_buf());
    if !state.seen_bundles.insert(canon_key) {
        return;
    }

    let info_dict = if let Some(info_path) = bundle_info_plist_path(bundle_dir) {
        if let Some(dict) = read_plist_bounded(&info_path) {
            state.inspected_artifacts += 1;
            let label = match rel_prefix {
                Some(p) => p.to_string(),
                None => "Info.plist".to_string(),
            };
            inspect_info_plist_dict(&dict, &label, state);
            Some(dict)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(exe_path) = bundle_executable_path(bundle_dir, info_dict.as_ref())
        && fs::symlink_metadata(&exe_path)
            .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
    {
        inspect_macho_binary(&exe_path, rel_prefix, state);
    }

    // Xcode 16+/26+ ENABLE_DEBUG_DYLIB puts linked frameworks inside `<Exec>.debug.dylib`.
    for dylib_dir in [
        bundle_dir.to_path_buf(),
        bundle_dir.join("Contents").join("MacOS"),
    ] {
        let Ok(entries) = fs::read_dir(&dylib_dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                if fname.ends_with(".debug.dylib")
                    && fs::symlink_metadata(&p)
                        .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                {
                    let prefix = match rel_prefix {
                        Some(pr) => format!("{pr}/{fname}"),
                        None => fname.to_string(),
                    };
                    inspect_macho_binary(&p, Some(&prefix), state);
                } else if fname.to_ascii_lowercase().ends_with(".storekit")
                    && fs::symlink_metadata(&p)
                        .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                {
                    let label = match rel_prefix {
                        Some(pr) => format!("{pr}/{fname}"),
                        None => fname.to_string(),
                    };
                    state.keep("store", format!("{label}: StoreKit configuration"));
                }
            }
        }
    }

    for prov_rel in [
        "embedded.mobileprovision",
        "Contents/embedded.mobileprovision",
    ] {
        let prov = bundle_dir.join(prov_rel);
        if fs::symlink_metadata(&prov)
            .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
        {
            let label = match rel_prefix {
                Some(p) => format!("{p}/embedded.mobileprovision"),
                None => "embedded.mobileprovision".to_string(),
            };
            inspect_mobileprovision(&prov, &label, state);
        }
    }

    // Embedded extensions: PlugIns/*.appex and Extensions/*.appex (strict lstat; never follow symlinks)
    for ext_parent in [
        "PlugIns",
        "Extensions",
        "Contents/PlugIns",
        "Contents/Extensions",
    ] {
        let dir = bundle_dir.join(ext_parent);
        if !fs::symlink_metadata(&dir)
            .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut child_paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        child_paths.sort();
        for ext_path in child_paths {
            let Ok(ext_meta) = fs::symlink_metadata(&ext_path) else {
                continue;
            };
            if ext_meta.file_type().is_symlink() || !ext_meta.file_type().is_dir() {
                continue;
            }
            let is_appex = ext_path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("appex"));
            if !is_appex {
                continue;
            }
            let ext_name = ext_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Extension.appex");
            let child_rel = match rel_prefix {
                Some(p) => format!("{p}/{ext_parent}/{ext_name}"),
                None => format!("{ext_parent}/{ext_name}"),
            };
            inspect_bundle(&ext_path, Some(&child_rel), state);
        }
    }

    // Embedded dynamic frameworks (bounded) that may link Apple system frameworks on behalf of the app.
    // When more than MAX_BUNDLE_FRAMEWORKS_SCAN embedded framework binaries exist, mark
    // `bundle_truncated` + `truncated` so `keep_defaults_when_unsure` preserves every slim
    // category (effective stock, zero disabled daemons) instead of disabling daemons needed by
    // uninspected framework #65+.
    let mut fw_scanned = 0usize;
    'fw_scan: for fw_parent in ["Frameworks", "Contents/Frameworks"] {
        let fw_dir = bundle_dir.join(fw_parent);
        if !fs::symlink_metadata(&fw_dir)
            .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        {
            continue;
        }
        let Ok(entries) = fs::read_dir(&fw_dir) else {
            continue;
        };
        let mut child_paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        child_paths.sort();
        for item in child_paths {
            let Ok(item_meta) = fs::symlink_metadata(&item) else {
                continue;
            };
            if item_meta.file_type().is_symlink() {
                continue;
            }
            if item_meta.file_type().is_dir()
                && item
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("framework"))
            {
                let stem = item
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if stem.is_empty() {
                    continue;
                }
                let bin = item.join(stem);
                if fs::symlink_metadata(&bin)
                    .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                {
                    if fw_scanned >= MAX_BUNDLE_FRAMEWORKS_SCAN {
                        state.truncated = true;
                        state.bundle_truncated = true;
                        break 'fw_scan;
                    }
                    fw_scanned += 1;
                    let fw_name = item.file_name().and_then(|s| s.to_str()).unwrap_or(stem);
                    let label = match rel_prefix {
                        Some(p) => format!("{p}/{fw_parent}/{fw_name}"),
                        None => format!("{fw_parent}/{fw_name}"),
                    };
                    inspect_macho_binary(&bin, Some(&label), state);
                }
            }
        }
    }
}

fn is_info_plist_filename(name: &str) -> bool {
    name == "Info.plist"
        || name.ends_with("-Info.plist")
        || name.ends_with("_Info.plist")
        || (name.starts_with("Info-") && name.ends_with(".plist"))
        || (name.starts_with("Info_") && name.ends_with(".plist"))
}

fn inspect_pbxproj_text(raw: &str, rel_label: &str, state: &mut ScanState) {
    // 1. Linked system frameworks (`<Framework>.framework`)
    for &fw in KNOWN_SYSTEM_FRAMEWORKS {
        let needle = format!("{fw}.framework");
        if raw.contains(&needle)
            && let Some(cat) = category_for_framework_name(fw)
        {
            state.keep(cat, format!("{rel_label}: links {needle}"));
        }
    }

    // 2. Xcode generated Info.plist keys (`INFOPLIST_KEY_*`) and widget/extension product types
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("INFOPLIST_KEY_") {
            let Some((key_raw, val_raw)) = rest.split_once('=') else {
                continue;
            };
            let key = key_raw.trim().trim_matches('"');
            let val = val_raw
                .trim()
                .trim_end_matches(';')
                .trim()
                .trim_matches('"');
            if val.is_empty()
                || val.eq_ignore_ascii_case("NO")
                || val.eq_ignore_ascii_case("false")
                || val == "0"
            {
                continue;
            }
            if let Some(cat) = category_for_info_plist_key(key) {
                state.keep(cat, format!("{rel_label}: INFOPLIST_KEY_{key}"));
            }
            if key == "UIBackgroundModes" {
                if val.contains("remote-notification") || val.contains("push-to-talk") {
                    state.keep(
                        "store",
                        format!("{rel_label}: INFOPLIST_KEY_UIBackgroundModes"),
                    );
                }
                if val.contains("location") {
                    state.keep(
                        "maps_bg",
                        format!("{rel_label}: INFOPLIST_KEY_UIBackgroundModes"),
                    );
                }
                if val.contains("voip") {
                    state.keep(
                        "messaging",
                        format!("{rel_label}: INFOPLIST_KEY_UIBackgroundModes"),
                    );
                }
            }
        }
        if trimmed.contains("com.apple.widgetkit-extension") {
            state.keep(
                "widgets",
                format!("{rel_label}: com.apple.widgetkit-extension"),
            );
        }
    }
}

fn inspect_project_yml_text(raw: &str, rel_label: &str, state: &mut ScanState) {
    for &fw in KNOWN_SYSTEM_FRAMEWORKS {
        let needle = format!("{fw}.framework");
        if raw.contains(&needle)
            && let Some(cat) = category_for_framework_name(fw)
        {
            state.keep(cat, format!("{rel_label}: sdk {needle}"));
        }
    }

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let key = lhs.trim().trim_matches('"').trim_matches('\'');
            let val = rhs
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            let explicitly_false = val.eq_ignore_ascii_case("false")
                || val.eq_ignore_ascii_case("no")
                || val == "0"
                || val == "[]";
            if !explicitly_false {
                if let Some(cat) = category_for_entitlement_key(key) {
                    state.keep(cat, format!("{rel_label}: entitlement {key}"));
                }
                if let Some(cat) = category_for_info_plist_key(key) {
                    state.keep(cat, format!("{rel_label}: {key}"));
                }
            }
            if (key == "NSExtensionPointIdentifier" || key == "EXExtensionPointIdentifier")
                && !val.is_empty()
                && let Some(cat) = category_for_extension_point(val)
            {
                state.keep(cat, format!("{rel_label} ({val})"));
            }
        }
        let cleaned = trimmed
            .trim_start_matches('-')
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        match cleaned {
            "remote-notification" | "push-to-talk" => {
                state.keep(
                    "store",
                    format!("{rel_label}: UIBackgroundModes ({cleaned})"),
                );
            }
            "location" => {
                state.keep(
                    "maps_bg",
                    format!("{rel_label}: UIBackgroundModes ({cleaned})"),
                );
            }
            "voip" => {
                state.keep(
                    "messaging",
                    format!("{rel_label}: UIBackgroundModes ({cleaned})"),
                );
            }
            _ => {}
        }
    }
}

fn inspect_swift_manifest_text(raw: &str, rel_label: &str, state: &mut ScanState) {
    for &fw in KNOWN_SYSTEM_FRAMEWORKS {
        let linked_pat = format!("\"{fw}\"");
        let fw_pat = format!("{fw}.framework");
        if ((raw.contains("linkedFramework") && raw.contains(&linked_pat)) || raw.contains(&fw_pat))
            && let Some(cat) = category_for_framework_name(fw)
        {
            state.keep(cat, format!("{rel_label}: linkedFramework({fw})"));
        }
    }
}

fn extract_objc_import_framework(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
    {
        return None;
    }

    // Objective-C `#import <Framework/...>` or `@import Framework;`
    if let Some(rest) = trimmed.strip_prefix("#import") {
        let rest = rest.trim_start();
        if let Some(inner) = rest.strip_prefix('<') {
            let fw = inner.split(['/', '>']).next()?.trim();
            if !fw.is_empty() {
                return Some(fw);
            }
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("@import") {
        let fw = rest
            .trim_start()
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()?;
        if !fw.is_empty() {
            return Some(fw);
        }
        return None;
    }
    None
}

fn inspect_source_imports(path: &Path, rel_label: &str, state: &mut ScanState) {
    let Ok(mut f) = File::open(path) else {
        return;
    };
    let mut buf = [0u8; MAX_SOURCE_IMPORT_PREFIX_BYTES];
    let Ok(n) = f.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let is_swift = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"));

    if is_swift {
        for fw in extract_swift_imports(&text) {
            for cat in categories_for_framework_token(&fw) {
                state.keep(cat, format!("{rel_label}: import {fw}"));
            }
        }
        if swift_source_contains_identifier(&text, "UIImagePickerController") {
            state.keep(
                "photos",
                format!("{rel_label}: references UIImagePickerController"),
            );
        }
        return;
    }

    let mut in_block_comment = false;
    for raw_line in text.lines() {
        let mut line = raw_line.trim();
        if in_block_comment {
            if let Some(end) = line.find("*/") {
                in_block_comment = false;
                line = line[end + 2..].trim();
            } else {
                continue;
            }
        }
        if line.starts_with("/*") {
            if let Some(end) = line.find("*/") {
                line = line[end + 2..].trim();
            } else {
                in_block_comment = true;
                continue;
            }
        }
        if let Some(fw) = extract_objc_import_framework(line) {
            for cat in categories_for_framework_token(fw) {
                state.keep(cat, format!("{rel_label}: import {fw}"));
            }
        }
        if line.contains("UIImagePickerController") && !line.starts_with("//") {
            state.keep(
                "photos",
                format!("{rel_label}: references UIImagePickerController"),
            );
        }
    }
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn inspect_project_dir(root: &Path, state: &mut ScanState) {
    state.saw_project_dir = true;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited = 0usize;
    let mut source_files_scanned = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();

        for path in children {
            visited += 1;
            if visited > MAX_PROJECT_WALK_ENTRIES {
                state.truncated = true;
                return;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();

            if meta.is_dir() {
                if SKIP_PROJECT_DIRS.contains(&fname)
                    || fname.ends_with(".xcassets")
                    || fname.ends_with(".lproj")
                    || fname.ends_with(".dSYM")
                    || fname.ends_with(".xcworkspace")
                {
                    continue;
                }
                if fname.ends_with(".xcodeproj") {
                    let pbx = path.join("project.pbxproj");
                    if let Ok(pm) = fs::symlink_metadata(&pbx)
                        && pm.file_type().is_file()
                        && !pm.file_type().is_symlink()
                        && pm.len() <= MAX_TEXT_PROJECT_FILE_BYTES
                        && let Ok(raw) = fs::read_to_string(&pbx)
                    {
                        state.inspected_artifacts += 1;
                        let label = rel_display(root, &pbx);
                        inspect_pbxproj_text(&raw, &label, state);
                    }
                    continue;
                }
                if depth < MAX_PROJECT_WALK_DEPTH {
                    stack.push((path, depth + 1));
                }
                continue;
            }

            if !meta.is_file() {
                continue;
            }

            if fname.ends_with(".entitlements") {
                if let Some(dict) = read_plist_bounded(&path) {
                    state.inspected_artifacts += 1;
                    let label = rel_display(root, &path);
                    inspect_entitlements_dict(&dict, &label, state);
                }
            } else if is_info_plist_filename(fname) {
                if let Some(dict) = read_plist_bounded(&path) {
                    state.inspected_artifacts += 1;
                    let label = rel_display(root, &path);
                    inspect_info_plist_dict(&dict, &label, state);
                }
            } else if fname.ends_with(".mobileprovision") {
                let label = rel_display(root, &path);
                inspect_mobileprovision(&path, &label, state);
            } else if fname == "project.yml" || fname == "project.yaml" {
                if meta.len() <= MAX_TEXT_PROJECT_FILE_BYTES
                    && let Ok(raw) = fs::read_to_string(&path)
                {
                    state.inspected_artifacts += 1;
                    let label = rel_display(root, &path);
                    inspect_project_yml_text(&raw, &label, state);
                }
            } else if fname == "Package.swift" || fname == "Project.swift" {
                if meta.len() <= MAX_TEXT_PROJECT_FILE_BYTES
                    && let Ok(raw) = fs::read_to_string(&path)
                {
                    state.inspected_artifacts += 1;
                    let label = rel_display(root, &path);
                    inspect_swift_manifest_text(&raw, &label, state);
                }
            } else if fname.ends_with(".swift") || fname.ends_with(".m") || fname.ends_with(".mm") {
                #[cfg(test)]
                let source_limit = state
                    .max_source_files_override
                    .unwrap_or(MAX_PROJECT_SOURCE_IMPORTS_FILES);
                #[cfg(not(test))]
                let source_limit = MAX_PROJECT_SOURCE_IMPORTS_FILES;
                if source_files_scanned < source_limit {
                    source_files_scanned += 1;
                    let label = rel_display(root, &path);
                    inspect_source_imports(&path, &label, state);
                } else {
                    state.truncated = true;
                }
            }
        }
    }
}

fn preserve_default_kept_categories(state: &mut ScanState, reason: &str) {
    for cat in SLIM_CATEGORIES {
        if !cat.default_disabled {
            state.keep(cat.id, reason.to_string());
        }
    }
}

fn preserve_all_categories(state: &mut ScanState, reason: &str) {
    for cat in SLIM_CATEGORIES {
        state.keep(cat.id, reason.to_string());
    }
}

/// Keep safe categories when the scan cannot vouch for everything the app links:
/// - If a bundle's embedded framework scan hit the 64-framework cap (`bundle_truncated`), uninspected
///   frameworks could link any Apple system framework (CloudKit, WidgetKit, HealthKit, etc.), so
///   preserve every slim category (0 disabled daemons).
/// - If nothing was recognized or only a project directory was read, keep the default-kept
///   categories (`store`, `photos`). A fully inspected `.app` or `.xctest` lists every framework it
///   links, so once one was read without hitting the bundle cap, a sibling source-tree walk that
///   stopped at its cap does not undo the bundle's evidence.
fn keep_defaults_when_unsure(state: &mut ScanState) {
    if state.bundle_truncated {
        preserve_all_categories(state, BUNDLE_FRAMEWORKS_CAP_REASON);
        return;
    }
    let reason = if state.inspected_artifacts == 0 {
        NO_METADATA_KEEP_REASON
    } else if state.saw_app_bundle {
        return;
    } else if state.truncated {
        PROJECT_WALK_CAP_REASON
    } else if state.saw_project_dir {
        PROJECT_DIR_CONSERVATIVE_KEEP_REASON
    } else {
        return;
    };
    preserve_default_kept_categories(state, reason);
}

fn inspect_single_target(target: &Path, state: &mut ScanState) -> Result<&'static str> {
    if !target.exists() {
        bail!(
            "app or project path for simulator slim analysis does not exist: {}",
            target.display()
        );
    }

    // A bundle counts as app evidence only when something in it was read.
    let read_before = state.inspected_artifacts;
    let mark_if_read = |state: &mut ScanState| {
        if state.inspected_artifacts > read_before {
            state.saw_app_bundle = true;
        }
    };
    if is_bundle_dir(target) {
        inspect_bundle(target, None, state);
        mark_if_read(state);
        return Ok("app_bundle");
    }

    if target.is_dir() {
        inspect_project_dir(target, state);
        return Ok("project_dir");
    }

    // Single file fallback: allow inspecting a Mach-O binary, `.entitlements`, `Info.plist`, or `.mobileprovision`.
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if fname.ends_with(".entitlements") {
        let meta = fs::symlink_metadata(target)
            .with_context(|| format!("stat entitlements plist {}", target.display()))?;
        if meta.len() > MAX_TEXT_PROJECT_FILE_BYTES {
            bail!(
                "entitlements plist {} exceeds {} byte limit",
                target.display(),
                MAX_TEXT_PROJECT_FILE_BYTES
            );
        }
        let (dict, _) = read_plist_preserving_format(target)
            .with_context(|| format!("reading entitlements plist {}", target.display()))?;
        state.saw_app_bundle = true;
        state.inspected_artifacts += 1;
        inspect_entitlements_dict(&dict, fname, state);
        return Ok("app_bundle");
    }
    if fname.ends_with(".plist") {
        let meta = fs::symlink_metadata(target)
            .with_context(|| format!("stat plist {}", target.display()))?;
        if meta.len() > MAX_TEXT_PROJECT_FILE_BYTES {
            bail!(
                "plist {} exceeds {} byte limit",
                target.display(),
                MAX_TEXT_PROJECT_FILE_BYTES
            );
        }
        let (dict, _) = read_plist_preserving_format(target)
            .with_context(|| format!("reading plist {}", target.display()))?;
        state.saw_app_bundle = true;
        state.inspected_artifacts += 1;
        inspect_info_plist_dict(&dict, fname, state);
        return Ok("app_bundle");
    }
    if fname.ends_with(".mobileprovision") {
        inspect_mobileprovision(target, fname, state);
        mark_if_read(state);
        return Ok("app_bundle");
    }
    if is_macho_or_fat_file(target) {
        inspect_macho_binary(target, None, state);
        mark_if_read(state);
        return Ok("app_bundle");
    }

    bail!(
        "unsupported target for simulator slim analysis (expected .app bundle, .xctest bundle, or project directory): {}",
        target.display()
    )
}

/// Resolve the slimming plan a user asked for on `xcloom sim boot` / `lease` (CLI and MCP):
/// app-aware analysis of `for_path` when given, else the default category plan with `policy`
/// overrides, else `None` (no request; the boot backend decides). Returns `None` for stock
/// boots. Returned plans are marked [`AppSlimPlan::requested`].
pub fn resolve_requested_slim_plan(
    policy: &SlimPolicy,
    for_path: Option<&Path>,
    stock: bool,
) -> Result<Option<AppSlimPlan>> {
    let plan = match for_path {
        Some(target) => Some(analyze_app_slim_requirements(target, policy)?),
        None if stock || policy.is_empty() => None,
        None => Some(resolve_default_slim_plan(policy)?),
    };
    Ok(plan.filter(|_| !stock).map(|mut p| {
        p.requested = true;
        p
    }))
}

/// Statically analyze an `.app` bundle or iOS project directory and produce an [`AppSlimPlan`].
///
/// - Fails closed when `target` does not exist.
/// - Runs purely in Rust with zero external tools (`< 10 ms` typical latency).
/// - When the target is a built `.app`/`.xctest` bundle with inspected artifacts, categories
///   without detected evidence (including `store` and `photos`) are safely disabled;
///   detected capabilities are kept with exact evidence strings.
/// - When only a `project_dir` was scanned (including a monorepo walk that reached its
///   entry/source cap), or when zero recognizable artifacts are found, preserves
///   `default_disabled == false` categories (`store`, `photos`) defensively so unlinked
///   SPM/CocoaPods SDKs never lose required daemons (see [`keep_defaults_when_unsure`]).
pub fn analyze_app_slim_requirements(target: &Path, policy: &SlimPolicy) -> Result<AppSlimPlan> {
    analyze_app_slim_requirements_inner(target, policy, ScanState::default())
}

#[cfg(test)]
pub(crate) fn analyze_app_slim_requirements_with_max_source_files(
    target: &Path,
    policy: &SlimPolicy,
    max_source_files: usize,
) -> Result<AppSlimPlan> {
    analyze_app_slim_requirements_inner(
        target,
        policy,
        ScanState {
            max_source_files_override: Some(max_source_files),
            ..ScanState::default()
        },
    )
}

fn analyze_app_slim_requirements_inner(
    target: &Path,
    policy: &SlimPolicy,
    mut state: ScanState,
) -> Result<AppSlimPlan> {
    let t0 = Instant::now();
    let mode = inspect_single_target(target, &mut state)?;
    keep_defaults_when_unsure(&mut state);

    let analysis_ms = t0.elapsed().as_millis() as u64;
    let mut plan = resolve_plan_from_kept_reasons(
        Some(target.to_path_buf()),
        mode,
        state.kept,
        policy,
        state.inspected_artifacts,
        analysis_ms,
    )?;
    plan.truncated = state.bundle_truncated || (!state.saw_app_bundle && state.truncated);
    Ok(plan)
}

/// Analyze and merge simulator slimming requirements across multiple paths (for example, a test
/// host `.app`, `.xctest` bundle(s), and repository root).
pub fn analyze_app_slim_requirements_for_paths(
    targets: &[&Path],
    policy: &SlimPolicy,
) -> Result<AppSlimPlan> {
    if targets.is_empty() {
        bail!("analyze_app_slim_requirements_for_paths requires at least one path");
    }
    if targets.len() == 1 {
        return analyze_app_slim_requirements(targets[0], policy);
    }
    analyze_paths_inner(targets, policy, ScanState::default()).map(|(plan, _)| plan)
}

/// [`analyze_app_slim_requirements_for_paths`] with a small source-file cap; also says whether
/// the walk hit it.
#[cfg(test)]
pub(crate) fn analyze_paths_with_max_source_files(
    targets: &[&Path],
    policy: &SlimPolicy,
    max_source_files: usize,
) -> Result<(AppSlimPlan, bool)> {
    analyze_paths_inner(
        targets,
        policy,
        ScanState {
            max_source_files_override: Some(max_source_files),
            ..ScanState::default()
        },
    )
}

fn analyze_paths_inner(
    targets: &[&Path],
    policy: &SlimPolicy,
    mut state: ScanState,
) -> Result<(AppSlimPlan, bool)> {
    let t0 = Instant::now();
    for &target in targets {
        let _ = inspect_single_target(target, &mut state)?;
    }
    keep_defaults_when_unsure(&mut state);

    let analysis_ms = t0.elapsed().as_millis() as u64;
    let mut plan = resolve_plan_from_kept_reasons(
        Some(targets[0].to_path_buf()),
        "multi_target",
        state.kept,
        policy,
        state.inspected_artifacts,
        analysis_ms,
    )?;
    plan.truncated = state.bundle_truncated || (!state.saw_app_bundle && state.truncated);
    Ok((plan, state.truncated))
}
