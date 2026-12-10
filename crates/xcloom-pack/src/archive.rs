use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use plist::{Date, Dictionary, Value};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::{clone_or_copy_entry, replace_dir_with_staged, sibling_temp_path};
use xcloom_core::macho::{
    extract_macho_superblob_metadata, is_macho_magic, is_macho_or_fat_file, macho_archs,
    parse_macho_dylib_loads, parse_macho_uuids, MachoUuid,
};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};

/// Marker file written at the root of `.xcarchive` bundles produced by XCLoom so `--overwrite`
/// only ever replaces XCLoom-created `.xcarchive` directories and never deletes arbitrary user dirs.
pub const XCLOOM_ARCHIVE_SENTINEL: &str = ".xcloom-archive";

/// Top-level entries permitted in an `.xcarchive` directory eligible for `--overwrite` replacement.
const ALLOWED_ARCHIVE_TOP_LEVEL_ENTRIES: &[&str] = &[
    "Info.plist",
    "Products",
    "dSYMs",
    "BCSymbolMaps",
    "SwiftSupport",
    XCLOOM_ARCHIVE_SENTINEL,
];

/// Structured JSON payload written to [`XCLOOM_ARCHIVE_SENTINEL`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcloomArchiveSentinel {
    pub schema_version: u32,
    pub archive_uuid: String,
    pub created_at: String,
    pub product_name: String,
}

/// The hyphenated 8-4-4-4-12 hex form (any case), which `Uuid::to_string` writes.
fn is_valid_uuid_str(s: &str) -> bool {
    s.len() == 36 && uuid::Uuid::try_parse(s).is_ok()
}

fn detect_archive_product_name(archive_dir: &Path) -> String {
    let apps_dir = archive_dir.join("Products").join("Applications");
    if let Ok(entries) = fs::read_dir(&apps_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir()
                && p.extension().and_then(|s| s.to_str()) == Some("app")
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                && !stem.trim().is_empty()
            {
                return stem.to_string();
            }
        }
    }
    archive_dir
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Archive")
        .to_string()
}

/// Write the structured JSON `.xcloom-archive` sentinel marker inside `archive_dir`.
pub fn write_xcloom_archive_sentinel(archive_dir: &Path) -> Result<()> {
    if archive_dir.is_dir() {
        let sentinel = XcloomArchiveSentinel {
            schema_version: 1,
            archive_uuid: uuid::Uuid::new_v4().to_string(),
            created_at: Utc::now().to_rfc3339(),
            product_name: detect_archive_product_name(archive_dir),
        };
        let mut raw = serde_json::to_string_pretty(&sentinel)?;
        raw.push('\n');
        fs::write(archive_dir.join(XCLOOM_ARCHIVE_SENTINEL), raw.as_bytes()).with_context(
            || {
                format!(
                    "writing {} in {}",
                    XCLOOM_ARCHIVE_SENTINEL,
                    archive_dir.display()
                )
            },
        )?;
    }
    Ok(())
}

/// Strictly validate that an existing non-empty directory is an unmodified XCLoom `.xcarchive`
/// eligible for `--overwrite` replacement:
/// - Contains a regular (non-symlink) `.xcloom-archive` file parsing as a valid v1 JSON sentinel
///   (valid UUID, RFC3339 timestamp, non-empty product_name).
/// - Contains standard `.xcarchive` structure (`Info.plist` file or non-empty `Products/` dir).
/// - Contains ONLY standard `.xcarchive` top-level entries (no unexpected user files or folders).
pub fn validate_xcloom_archive_for_overwrite(archive_out: &Path) -> Result<XcloomArchiveSentinel> {
    let sentinel_path = archive_out.join(XCLOOM_ARCHIVE_SENTINEL);
    let smeta = fs::symlink_metadata(&sentinel_path).with_context(|| {
        format!(
            "refusing to overwrite '{}': directory is not an XCLoom-generated .xcarchive (missing '{}')",
            archive_out.display(),
            XCLOOM_ARCHIVE_SENTINEL
        )
    })?;
    if smeta.file_type().is_symlink() || !smeta.is_file() {
        bail!(
            "refusing to overwrite '{}': '{}' is not a regular file",
            archive_out.display(),
            XCLOOM_ARCHIVE_SENTINEL
        );
    }
    let raw = fs::read_to_string(&sentinel_path).with_context(|| {
        format!(
            "reading '{}' in '{}'",
            XCLOOM_ARCHIVE_SENTINEL,
            archive_out.display()
        )
    })?;
    let sentinel: XcloomArchiveSentinel = serde_json::from_str(&raw).with_context(|| {
        format!(
            "refusing to overwrite '{}': invalid '{}' sentinel JSON",
            archive_out.display(),
            XCLOOM_ARCHIVE_SENTINEL
        )
    })?;
    if sentinel.schema_version != 1
        || !is_valid_uuid_str(&sentinel.archive_uuid)
        || DateTime::parse_from_rfc3339(&sentinel.created_at).is_err()
        || sentinel.product_name.trim().is_empty()
    {
        bail!(
            "refusing to overwrite '{}': '{}' sentinel failed schema validation",
            archive_out.display(),
            XCLOOM_ARCHIVE_SENTINEL
        );
    }

    let mut has_archive_content = false;
    for entry in fs::read_dir(archive_out)
        .with_context(|| format!("reading existing archive path '{}'", archive_out.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_str().unwrap_or("");
        if !ALLOWED_ARCHIVE_TOP_LEVEL_ENTRIES.contains(&name_str) {
            bail!(
                "refusing to overwrite '{}': unexpected non-archive entry '{}' found inside directory",
                archive_out.display(),
                name.to_string_lossy()
            );
        }
        if (name_str == "Info.plist" && entry.path().is_file())
            || (name_str == "Products"
                && entry.path().is_dir()
                && fs::read_dir(entry.path())
                    .ok()
                    .and_then(|mut it| it.next())
                    .is_some())
        {
            has_archive_content = true;
        }
    }
    if !has_archive_content {
        bail!(
            "refusing to overwrite '{}': directory lacks valid .xcarchive content (Info.plist or non-empty Products/)",
            archive_out.display()
        );
    }
    Ok(sentinel)
}

/// Validate an explicit `--archive-out` destination safely BEFORE starting a build.
///
/// This function NEVER deletes an existing archive directory: callers build into a sibling
/// staging directory and call [`commit_staged_archive_to_target`] only after the build succeeds,
/// so a failed build always leaves any previous `--archive-out` untouched.
pub fn prepare_archive_out_dir(archive_out: &Path, overwrite: bool) -> Result<()> {
    validate_assemble_target(archive_out)?;
    if let Ok(meta) = fs::symlink_metadata(archive_out) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "refusing to overwrite non-directory archive path '{}'",
                archive_out.display()
            );
        }
        let is_empty = fs::read_dir(archive_out)
            .with_context(|| format!("reading existing archive path '{}'", archive_out.display()))?
            .next()
            .is_none();
        if !is_empty {
            if !overwrite {
                bail!(
                    "refusing to overwrite existing non-empty archive path '{}' (pass --overwrite to replace an XCLoom-generated .xcarchive)",
                    archive_out.display()
                );
            }
            validate_xcloom_archive_for_overwrite(archive_out)?;
        }
    }
    if let Some(parent) = archive_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating archive parent directory '{}'", parent.display()))?;
    }
    Ok(())
}

/// Atomically publish a freshly built sibling staging `.xcarchive` to `target`.
///
/// If `target` already exists and is non-empty, `overwrite` must be `true` and `target` must
/// pass [`validate_xcloom_archive_for_overwrite`] before atomic swap (`renamex_np(RENAME_SWAP)`
/// on macOS or rename-aside + rollback on other platforms).
pub fn commit_staged_archive_to_target(
    staged: &Path,
    target: &Path,
    overwrite: bool,
) -> Result<()> {
    prepare_archive_out_dir(target, overwrite)?;
    if target.exists() {
        replace_dir_with_staged(staged, target)?;
    } else {
        fs::rename(staged, target).with_context(|| {
            format!(
                "moving staged archive '{}' into '{}'",
                staged.display(),
                target.display()
            )
        })?;
    }
    Ok(())
}

fn collect_bundle_referenced_dylib_names(root: &Path, referenced: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() {
            if name != "_CodeSignature" {
                collect_bundle_referenced_dylib_names(&p, referenced);
            }
            continue;
        }
        if !meta.is_file() || meta.len() < 4 {
            continue;
        }
        let mut magic = [0u8; 4];
        if let Ok(mut f) = fs::File::open(&p) {
            use std::io::Read;
            if f.read_exact(&mut magic).is_ok()
                && is_macho_magic(&magic)
                && let Ok(loads) = parse_macho_dylib_loads(&p)
            {
                for ld in loads {
                    if let Some(fname) = Path::new(&ld.path).file_name().and_then(|s| s.to_str()) {
                        referenced.insert(fname.to_string());
                    }
                }
            }
        }
    }
}

fn collect_bundle_file_names(root: &Path, names: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if name != "_CodeSignature" {
                collect_bundle_file_names(&p, names);
            }
        } else if !name.is_empty() {
            names.insert(name.to_string());
        }
    }
}

fn strip_unreferenced_preview_and_debug_dylibs_rec(
    root: &Path,
    referenced: &BTreeSet<String>,
    preserved: &mut Vec<PathBuf>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_file() {
            if name == "__preview.dylib" || name.ends_with(".debug.dylib") {
                if referenced.contains(name) {
                    preserved.push(p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        } else if meta.is_dir() && name != "_CodeSignature" {
            strip_unreferenced_preview_and_debug_dylibs_rec(&p, referenced, preserved);
        }
    }
}

/// Remove unreferenced Xcode SwiftUI Preview / Debug-Dylib artifacts (`__preview.dylib`,
/// `*.debug.dylib`) that `xcodebuild build` emits in Debug DerivedData.
///
/// Inspects every Mach-O binary in `root` (`LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` /
/// `LC_REEXPORT_DYLIB` / `LC_LAZY_LOAD_DYLIB` / `LC_LOAD_UPWARD_DYLIB`) before deleting
/// anything: any `*.debug.dylib` or `__preview.dylib` actively linked by a Mach-O in the
/// bundle is preserved so the app never launches with a missing dylib.
fn strip_xcode_preview_and_debug_dylibs(root: &Path) -> Vec<PathBuf> {
    let mut referenced = BTreeSet::new();
    collect_bundle_referenced_dylib_names(root, &mut referenced);
    let mut preserved = Vec::new();
    strip_unreferenced_preview_and_debug_dylibs_rec(root, &referenced, &mut preserved);
    preserved
}

fn check_bundle_local_dylib_loads_rec(
    root: &Path,
    present_names: &BTreeSet<String>,
    missing: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() {
            if name != "_CodeSignature" {
                check_bundle_local_dylib_loads_rec(&p, present_names, missing);
            }
            continue;
        }
        if !meta.is_file() || meta.len() < 4 {
            continue;
        }
        let mut magic = [0u8; 4];
        if let Ok(mut f) = fs::File::open(&p) {
            use std::io::Read;
            if f.read_exact(&mut magic).is_ok()
                && is_macho_magic(&magic)
                && let Ok(loads) = parse_macho_dylib_loads(&p)
            {
                for ld in loads {
                    if ld.is_weak {
                        continue;
                    }
                    let is_bundle_rel = ld.path.starts_with("@rpath/")
                        || ld.path.starts_with("@executable_path/")
                        || ld.path.starts_with("@loader_path/");
                    if !is_bundle_rel {
                        continue;
                    }
                    if let Some(fname) = Path::new(&ld.path).file_name().and_then(|s| s.to_str())
                        && (fname == "__preview.dylib" || fname.ends_with(".debug.dylib"))
                        && !present_names.contains(fname)
                    {
                        missing.push(format!("{} -> {}", p.display(), ld.path));
                    }
                }
            }
        }
    }
}

/// Fail closed if any Mach-O inside `app_bundle` has a non-weak bundle-relative load command
/// referencing a missing `*.debug.dylib` or `__preview.dylib`.
pub fn verify_bundle_local_debug_dylib_loads(app_bundle: &Path) -> Result<()> {
    let mut present_names = BTreeSet::new();
    collect_bundle_file_names(app_bundle, &mut present_names);
    let mut missing = Vec::new();
    check_bundle_local_dylib_loads_rec(app_bundle, &present_names, &mut missing);
    if !missing.is_empty() {
        bail!(
            "archived bundle has unresolved debug/preview LC_LOAD_DYLIB dependencies (would crash on launch): {}",
            missing.join("; ")
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct AssembleArchiveOptions {
    pub archive_path: PathBuf,
    pub build_number: String,
    pub commit_sha: String,
    /// Optional custom Info.plist key (from `.xcloom.json` `commit_plist_key`) stamped with
    /// `commit_sha` alongside any existing `*BuildCommit` keys.
    pub commit_plist_key: Option<String>,
    pub resign_identity: String,
    pub assemble_from_derived_data: Option<PathBuf>,
    pub configuration: String,
    pub scheme: String,
    pub platform: ApplePlatform,
    pub allow_async_dsym: bool,
    /// Never re-sign, and never invalidate an existing signature: content sealed by a signature
    /// in the products (a signed bundle and everything inside it) is kept byte for byte, so signed
    /// executables are not stripped, and a version stamp that would change a signed bundle's
    /// Info.plist is refused before anything is written. Unsigned or linker-signed products are
    /// stamped and stripped as usual and stay unsigned.
    pub skip_resign: bool,
    /// Optional fallback `Info.plist` string entries (e.g. `DT*` SDK metadata) filled into the
    /// root `.app`'s `Info.plist` when missing, empty, or containing `$(...)`. Applied strictly
    /// before `codesign` seals the bundle so signing is never invalidated post-hoc.
    pub extra_app_info_plist_defaults: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct AssembleResult {
    pub stamped_bundles: usize,
    pub async_dsym_handle: Option<std::thread::JoinHandle<Result<()>>>,
}

fn find_strip_tool() -> Option<String> {
    if !cfg!(target_os = "macos") {
        // GNU `/usr/bin/strip` on Linux only handles ELF and fails on Mach-O binaries.
        return None;
    }
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const CACHE_TTL: Duration = Duration::from_secs(10);
    const CACHE_MAX_ENTRIES: usize = 64;
    type StripCache = Mutex<HashMap<Option<PathBuf>, (Instant, String)>>;
    static STRIP_CACHE: OnceLock<StripCache> = OnceLock::new();

    let dev_dir = xcloom_core::toolchain::developer_dir_from_env();
    let cache = STRIP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some((at, cached)) = guard.get(&dev_dir)
        && at.elapsed() < CACHE_TTL
        && Path::new(cached).is_file()
    {
        return Some(cached.clone());
    }

    let resolved = (|| {
        if let Some(ref d) = dev_dir {
            let from_dev = d.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/strip");
            if from_dev.is_file() {
                return from_dev.to_string_lossy().into_owned();
            }
        }
        if let Ok(out) = Command::new("/usr/bin/xcrun")
            .args(["--find", "strip"])
            .output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() && Path::new(&s).is_file() {
                return s;
            }
        }
        let default_xcode = Path::new(
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/strip",
        );
        if default_xcode.is_file() {
            return default_xcode.to_string_lossy().into_owned();
        }
        "/usr/bin/strip".to_string()
    })();

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= CACHE_MAX_ENTRIES {
            guard.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if guard.len() >= CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(dev_dir, (Instant::now(), resolved.clone()));
    }
    Some(resolved)
}

pub fn discover_executable_bundles(apps_root: &Path) -> Vec<PathBuf> {
    let mut set = BTreeSet::new();
    let Ok(entries) = fs::read_dir(apps_root) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_symlink()
            && meta.is_dir()
            && p.extension().and_then(|s| s.to_str()) == Some("app")
        {
            set.insert(p.clone());
            walk_nested_exec_bundles(&p, &mut set);
        }
    }
    let mut v: Vec<PathBuf> = set.into_iter().collect();
    v.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    v
}

fn walk_nested_exec_bundles(dir: &Path, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "SC_Info" || name == "_CodeSignature" {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ((ext == "app" || ext == "appex" || ext == "xpc")
            && (p.join("Info.plist").is_file() || p.join("Contents/Info.plist").is_file()))
            || (ext == "framework"
                && dir.file_name().and_then(|s| s.to_str()) == Some("Frameworks"))
        {
            out.insert(p.clone());
        }
        walk_nested_exec_bundles(&p, out);
    }
}

fn collect_standalone_framework_dylibs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    let in_frameworks = dir.file_name().and_then(|s| s.to_str()) == Some("Frameworks");
    for p in paths {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() {
            if name != "SC_Info" && name != "_CodeSignature" {
                collect_standalone_framework_dylibs(&p, out);
            }
            continue;
        }
        if !in_frameworks || !meta.is_file() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".dylib") && !lower.starts_with("libswift") && is_macho_or_fat_file(&p) {
            out.push(p);
        }
    }
}

pub fn bundle_executable(bundle: &Path) -> Option<PathBuf> {
    let plist_candidates = [
        (bundle.join("Info.plist"), bundle.to_path_buf()),
        (
            bundle.join("Contents").join("Info.plist"),
            bundle.join("Contents").join("MacOS"),
        ),
        (
            bundle
                .join("Versions")
                .join("Current")
                .join("Resources")
                .join("Info.plist"),
            bundle.join("Versions").join("Current"),
        ),
    ];
    for (plist_path, exec_dir) in plist_candidates {
        if plist_path.is_file()
            && let Ok((dict, _)) = read_plist_preserving_format(&plist_path)
            && let Some(exec_name) = dict.get("CFBundleExecutable").and_then(|v| v.as_string())
        {
            let cand = exec_dir.join(exec_name);
            if cand.is_file() {
                return Some(cand);
            }
            let alt = bundle.join(exec_name);
            if alt.is_file() {
                return Some(alt);
            }
        }
    }
    if bundle.extension().and_then(|s| s.to_str()) == Some("framework")
        && let Some(stem) = bundle.file_stem().and_then(|s| s.to_str())
    {
        let cand_ver = bundle.join("Versions").join("Current").join(stem);
        if cand_ver.is_file() {
            return Some(cand_ver);
        }
        let cand = bundle.join(stem);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn strip_appintents_ssu_yaml(root_app: &Path) {
    let mut stack = vec![root_app.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if p.file_name().and_then(|s| s.to_str()) == Some("Metadata.appintents") {
                    if let Ok(sub) = fs::read_dir(&p) {
                        for mf in sub.flatten() {
                            let mp = mf.path();
                            if mp
                                .file_name()
                                .and_then(|s| s.to_str())
                                .map(|n| n.ends_with(".ssu.yaml"))
                                .unwrap_or(false)
                            {
                                let _ = fs::remove_file(&mp);
                            }
                        }
                    }
                    let is_empty = fs::read_dir(&p)
                        .map(|mut it| it.next().is_none())
                        .unwrap_or(false);
                    if is_empty {
                        let _ = fs::remove_dir(&p);
                    }
                } else {
                    stack.push(p);
                }
            }
        }
    }
}

/// Extract `(authority, team_id)` directly from a Mach-O `CS_SuperBlob` `CS_CodeDirectory` in pure Rust
/// (works on Linux & macOS without `/usr/bin/codesign`!), falling back to `codesign -dvvv` if needed.
pub fn read_codesign_meta(app_path: &Path) -> (String, String) {
    if let Some(exec_p) = bundle_executable(app_path)
        && let Some((_, team)) = extract_superblob_entitlements_and_team(&exec_p)
        && !team.is_empty()
    {
        return (String::new(), team);
    }
    let Ok(out) = Command::new("/usr/bin/codesign")
        .args(["-dvvv"])
        .arg(app_path)
        .output()
    else {
        return (String::new(), String::new());
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut authority = String::new();
    let mut team = String::new();
    for line in stderr.lines() {
        if let Some(rest) = line.strip_prefix("Authority=") {
            if authority.is_empty() {
                authority = rest.trim().to_string();
            }
        } else if let Some(rest) = line.strip_prefix("TeamIdentifier=") {
            let v = rest.trim();
            if team.is_empty() && !v.is_empty() && v != "not set" {
                team = v.to_string();
            }
        }
    }
    (authority, team)
}

/// Extract embedded XML Entitlements (`0xfade7171` inside `CS_SuperBlob`) in pure Rust so Linux & macOS
/// preserve all Push / App Group / iCloud / Keychain entitlements without `/usr/bin/codesign`!
pub fn read_archived_entitlements(bundle_path: &Path) -> Dictionary {
    let target_bin = if bundle_path.is_file() {
        Some(bundle_path.to_path_buf())
    } else {
        bundle_executable(bundle_path)
    };
    if let Some(bin_p) = target_bin
        && let Some((Some(dict), _)) = extract_superblob_entitlements_and_team(&bin_p)
    {
        return dict;
    }
    let Ok(out) = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", "-", "--xml"])
        .arg(bundle_path)
        .output()
    else {
        return Dictionary::new();
    };
    if !out.status.success() {
        return Dictionary::new();
    }
    let Some(idx) = out.stdout.windows(5).position(|w| w == b"<?xml") else {
        return Dictionary::new();
    };
    match Value::from_reader_xml(std::io::Cursor::new(&out.stdout[idx..])) {
        Ok(Value::Dictionary(d)) => d,
        _ => Dictionary::new(),
    }
}

fn extract_superblob_entitlements_and_team(
    macho_path: &Path,
) -> Option<(Option<Dictionary>, String)> {
    let meta = extract_macho_superblob_metadata(macho_path).ok()??;
    Some((meta.entitlements, meta.team_id))
}

fn has_background_assets_extension(root_app: &Path) -> bool {
    for parent_name in ["Extensions", "PlugIns"] {
        let parent = root_app.join(parent_name);
        let Ok(entries) = fs::read_dir(&parent) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("appex") {
                continue;
            }
            let pl = p.join("Info.plist");
            let Ok((dict, _)) = read_plist_preserving_format(&pl) else {
                continue;
            };
            if dict.get("EXAppExtensionAttributes").is_some()
                && let Some(ex) = dict
                    .get("EXAppExtensionAttributes")
                    .and_then(|v| v.as_dictionary())
                && ex
                    .get("EXExtensionPointIdentifier")
                    .and_then(|v| v.as_string())
                    == Some("com.apple.background-asset-downloader-extension")
            {
                return true;
            }
            if let Some(ns) = dict.get("NSExtension").and_then(|v| v.as_dictionary())
                && ns
                    .get("NSExtensionPointIdentifier")
                    .and_then(|v| v.as_string())
                    == Some("com.apple.background-asset-downloader-extension")
            {
                return true;
            }
        }
    }
    false
}

/// Background `dsymutil` jobs as `(unstripped binary, output .dSYM)` paths relative to the archive.
type DeferredDsymJobs = Vec<(PathBuf, PathBuf)>;

const DSYM_STAGE_DIR: &str = ".unstripped-dsym-stage";

/// `true` when `path` is a directory that an earlier `xcodebuild archive` / `stamp-archive` run
/// produced (or an empty directory): it has `Products/`, `dSYMs/`, or an `Info.plist` carrying
/// `ArchiveVersion` / `ApplicationProperties`.
fn looks_like_xcarchive(path: &Path) -> bool {
    if fs::read_dir(path)
        .map(|mut it| it.next().is_none())
        .unwrap_or(false)
    {
        return true;
    }
    if let Ok((d, _)) = read_plist_preserving_format(&path.join("Info.plist"))
        && (d.contains_key("ArchiveVersion") || d.contains_key("ApplicationProperties"))
    {
        return true;
    }
    path.join("Products").is_dir() || path.join("dSYMs").is_dir()
}

/// Refuse to assemble over anything that is not (or will not become) an `.xcarchive`, so a
/// mistyped `stamp-archive <path> --assemble-from` can never delete a user directory.
pub fn validate_assemble_target(archive_path: &Path) -> Result<()> {
    if archive_path.extension().and_then(|s| s.to_str()) != Some("xcarchive") {
        bail!(
            "refusing to assemble into {}: the target path must end in `.xcarchive`",
            archive_path.display()
        );
    }
    match fs::symlink_metadata(archive_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting {}", archive_path.display())),
        Ok(m) if m.file_type().is_symlink() => bail!(
            "refusing to replace {}: it is a symlink, not an .xcarchive directory",
            archive_path.display()
        ),
        Ok(m) if !m.is_dir() => bail!(
            "refusing to replace {}: it exists and is not a directory",
            archive_path.display()
        ),
        Ok(_) if !looks_like_xcarchive(archive_path) => bail!(
            "refusing to replace {}: it exists but is not an .xcarchive (no Info.plist with \
             ArchiveVersion/ApplicationProperties, no Products/ or dSYMs/)",
            archive_path.display()
        ),
        Ok(_) => Ok(()),
    }
}

fn resolve_dsymutil_bin() -> Option<&'static Path> {
    static DSYMUTIL: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    DSYMUTIL
        .get_or_init(|| {
            let direct = Path::new(
                "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/dsymutil",
            );
            if direct.is_file() {
                return Some(direct.to_path_buf());
            }
            let out = Command::new("/usr/bin/xcrun")
                .args(["--find", "dsymutil"])
                .output()
                .ok()?;
            if out.status.success() {
                let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        })
        .as_deref()
}

fn spawn_async_dsym(
    archive_path: &Path,
    jobs: DeferredDsymJobs,
) -> Option<std::thread::JoinHandle<Result<()>>> {
    if jobs.is_empty() {
        return None;
    }
    let stage_cleanup = archive_path.join(DSYM_STAGE_DIR);
    let jobs: Vec<(PathBuf, PathBuf)> = jobs
        .into_iter()
        .map(|(b, d)| (archive_path.join(b), archive_path.join(d)))
        .collect();
    Some(std::thread::spawn(move || {
        let dsym_bin = resolve_dsymutil_bin();
        let res: Result<Vec<()>> = jobs
            .par_iter()
            .map(|(bin_p, dsym_out)| {
                let status = if let Some(bin) = dsym_bin {
                    Command::new(bin)
                        .arg(bin_p)
                        .arg("-o")
                        .arg(dsym_out)
                        .status()?
                } else {
                    Command::new("/usr/bin/xcrun")
                        .args(["dsymutil"])
                        .arg(bin_p)
                        .arg("-o")
                        .arg(dsym_out)
                        .status()?
                };
                if !status.success() {
                    bail!("background dsymutil failed for {}", bin_p.display());
                }
                Ok(())
            })
            .collect();
        let _ = fs::remove_dir_all(&stage_cleanup);
        res.map(|_| ())
    }))
}

/// Info.plist of a bundle: flat iOS/watchOS/tvOS layout, macOS `Contents/`, or a versioned
/// macOS framework (`Versions/Current/Resources/` or its top-level `Resources` symlink).
pub fn bundle_info_plist(bundle: &Path) -> Option<PathBuf> {
    [
        bundle.join("Info.plist"),
        bundle.join("Contents").join("Info.plist"),
        bundle
            .join("Versions")
            .join("Current")
            .join("Resources")
            .join("Info.plist"),
        bundle.join("Resources").join("Info.plist"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// `true` when `bundle` carries a real code signature that seals its contents: a
/// `_CodeSignature/CodeResources` (flat, macOS `Contents/`, or versioned framework layout) or a
/// non-linker signature on its executable. Changing anything inside it invalidates that signature.
fn bundle_is_sealed(bundle: &Path) -> bool {
    [
        bundle.join("_CodeSignature/CodeResources"),
        bundle.join("Contents/_CodeSignature/CodeResources"),
        bundle.join("Versions/Current/_CodeSignature/CodeResources"),
    ]
    .iter()
    .any(|p| p.is_file())
        || bundle_executable(bundle).is_some_and(|e| xcloom_sign::has_real_code_signature(&e))
}

/// Signed bundles under `apps_root`; a path inside any of them is covered by its seal.
fn sealed_bundles(apps_root: &Path) -> Vec<PathBuf> {
    discover_executable_bundles(apps_root)
        .into_iter()
        .filter(|b| bundle_is_sealed(b))
        .collect()
}

/// The stamped plist when stamping `pl` changes it (`CFBundleVersion`, every `*BuildCommit` key,
/// and optional explicit `commit_plist_key`).
fn plan_version_stamp(
    pl: &Path,
    build_number: &str,
    commit_sha: &str,
    commit_plist_key: Option<&str>,
) -> Result<Option<(Dictionary, PlistFormat)>> {
    let (mut d, fmt) = read_plist_preserving_format(pl)?;
    let mut changed = false;
    if d.get("CFBundleVersion").and_then(|v| v.as_string()) != Some(build_number) {
        d.insert(
            "CFBundleVersion".into(),
            Value::String(build_number.to_string()),
        );
        changed = true;
    }
    let commit_keys: Vec<String> = d
        .keys()
        .filter(|k| k.ends_with("BuildCommit"))
        .cloned()
        .collect();
    for k in commit_keys {
        if d.get(&k).and_then(|v| v.as_string()) != Some(commit_sha) {
            d.insert(k, Value::String(commit_sha.to_string()));
            changed = true;
        }
    }
    if let Some(custom_key) = commit_plist_key.map(str::trim).filter(|k| !k.is_empty())
        && !commit_sha.is_empty()
        && d.get(custom_key).and_then(|v| v.as_string()) != Some(commit_sha)
    {
        d.insert(
            custom_key.to_string(),
            Value::String(commit_sha.to_string()),
        );
        changed = true;
    }
    Ok(changed.then_some((d, fmt)))
}

/// Set `CFBundleVersion`, every `*BuildCommit` key, and optional `commit_plist_key` in one plist;
/// returns whether it changed.
fn stamp_version_plist(
    pl: &Path,
    build_number: &str,
    commit_sha: &str,
    commit_plist_key: Option<&str>,
) -> Result<bool> {
    match plan_version_stamp(pl, build_number, commit_sha, commit_plist_key)? {
        Some((d, fmt)) => {
            write_plist_with_format(pl, &d, fmt)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

pub fn assemble_and_stamp_archive(opts: &AssembleArchiveOptions) -> Result<AssembleResult> {
    assemble_and_stamp_archive_inner(opts, None, None)
}

/// Assemble and stamp an `.xcarchive` directly from an explicit `products_dir` (e.g. produced by
/// `xcloom_linux::build_macos_direct` with `<App>.app` and parallel `*.dSYM` bundles), optionally
/// re-signing with pure-Rust `xcloom-sign` (`SigningMaterial`) instead of `/usr/bin/codesign`.
pub fn assemble_and_stamp_archive_from_products(
    opts: &AssembleArchiveOptions,
    products_dir: &Path,
    pure_rust_signing: Option<(&xcloom_sign::SigningMaterial, &str)>,
) -> Result<AssembleResult> {
    assemble_and_stamp_archive_inner(opts, Some(products_dir), pure_rust_signing)
}

fn assemble_and_stamp_archive_inner(
    opts: &AssembleArchiveOptions,
    products_dir_override: Option<&Path>,
    pure_rust_signing: Option<(&xcloom_sign::SigningMaterial, &str)>,
) -> Result<AssembleResult> {
    if opts.assemble_from_derived_data.is_none() && products_dir_override.is_none() {
        // Stamp-only: edits plists in place and re-signs; never deletes anything.
        let (res, _no_jobs) =
            assemble_and_stamp_at(opts, &opts.archive_path, None, pure_rust_signing)?;
        return Ok(res);
    }
    let target = &opts.archive_path;
    validate_assemble_target(target)?;
    // Assemble, stamp, sign and verify in a sibling staging directory; the user's existing
    // archive is only replaced once everything succeeded.
    let staging = sibling_temp_path(target, "staging")?;
    let assembled = assemble_and_stamp_at(opts, &staging, products_dir_override, pure_rust_signing)
        .and_then(|out| replace_dir_with_staged(&staging, target).map(|_| out));
    match assembled {
        Ok((mut res, jobs)) => {
            res.async_dsym_handle = spawn_async_dsym(target, jobs);
            Ok(res)
        }
        Err(e) => {
            if fs::symlink_metadata(&staging).is_ok() {
                let _ = fs::remove_dir_all(&staging);
            }
            Err(e)
        }
    }
}

fn assemble_and_stamp_at(
    opts: &AssembleArchiveOptions,
    archive_path: &Path,
    products_dir_override: Option<&Path>,
    pure_rust_signing: Option<(&xcloom_sign::SigningMaterial, &str)>,
) -> Result<(AssembleResult, DeferredDsymJobs)> {
    let mut effective_identity = opts.resign_identity.clone();
    let mut deferred_dsym_jobs: DeferredDsymJobs = Vec::new();
    let mut copied_app: Option<PathBuf> = None;

    let assembled_sources: Option<(PathBuf, Option<PathBuf>)> =
        if let Some(pdir) = products_dir_override {
            Some((pdir.to_path_buf(), None))
        } else {
            opts.assemble_from_derived_data.as_ref().map(|dd| {
                let primary_products = dd
                    .join("Build")
                    .join("Products")
                    .join(opts.platform.products_dir_name(&opts.configuration));
                let watch_products = dd
                    .join("Build")
                    .join("Products")
                    .join(format!("{}-watchos", opts.configuration));
                (primary_products, Some(watch_products))
            })
        };

    let mut copied_app_entitlements: BTreeMap<PathBuf, Dictionary> = BTreeMap::new();
    if let Some((primary_products, watch_products_opt)) = assembled_sources {
        let watch_products = watch_products_opt.unwrap_or_else(|| PathBuf::from("/nonexistent"));
        if !primary_products.is_dir() {
            bail!("missing build products dir: {}", primary_products.display());
        }

        let preferred = primary_products.join(format!("{}.app", opts.scheme));
        let src_app = if preferred.is_dir() {
            preferred
        } else {
            let mut apps: Vec<PathBuf> = fs::read_dir(&primary_products)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
                .collect();
            apps.sort();
            apps.into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("no .app found in {}", primary_products.display()))?
        };

        let (authority, team_id) = read_codesign_meta(&src_app);
        if effective_identity == "auto" {
            effective_identity = if authority.is_empty() {
                "Apple Development".to_string()
            } else {
                authority.clone()
            };
        }
        let app_groups: Vec<String> = read_archived_entitlements(&src_app)
            .get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_string().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // `archive_path` is a fresh staging directory here (see `assemble_and_stamp_archive`).
        if fs::symlink_metadata(archive_path).is_ok() {
            bail!("staging path {} already exists", archive_path.display());
        }
        let apps_root = archive_path.join("Products").join("Applications");
        let dsyms_dest = archive_path.join("dSYMs");
        fs::create_dir_all(&apps_root)?;
        fs::create_dir_all(&dsyms_dest)?;

        let dst_app = apps_root.join(src_app.file_name().unwrap());
        clone_or_copy_entry(&src_app, &dst_app)?;

        if watch_products.is_dir() && !dst_app.join("Watch").is_dir() {
            for entry in fs::read_dir(&watch_products)?.flatten() {
                let wp = entry.path();
                if wp.is_dir() && wp.extension().and_then(|s| s.to_str()) == Some("app") {
                    clone_or_copy_entry(&wp, &dst_app.join("Watch").join(wp.file_name().unwrap()))?;
                }
            }
        }

        // With --skip-resign nothing covered by an existing signature may change (see
        // `AssembleArchiveOptions::skip_resign`).
        let sealed = if opts.skip_resign {
            sealed_bundles(&apps_root)
        } else {
            Vec::new()
        };
        let inside_seal = |p: &Path| sealed.iter().any(|s| p.starts_with(s));

        let root_plist_path = dst_app.join("Info.plist");
        let (mut root_plist_data, root_fmt) = if root_plist_path.is_file() {
            read_plist_preserving_format(&root_plist_path)?
        } else {
            (Dictionary::new(), PlistFormat::Xml)
        };

        let has_ba = has_background_assets_extension(&dst_app);
        if has_ba {
            let mut changed = false;
            if root_plist_data.get("BAUsesAppleHosting") != Some(&Value::Boolean(true)) {
                root_plist_data.insert("BAUsesAppleHosting".into(), Value::Boolean(true));
                changed = true;
            }
            if root_plist_data.get("BAHasManagedAssetPacks") != Some(&Value::Boolean(true)) {
                root_plist_data.insert("BAHasManagedAssetPacks".into(), Value::Boolean(true));
                changed = true;
            }
            if let Some(first_group) = app_groups.first()
                && !root_plist_data.contains_key("BAAppGroupID")
            {
                root_plist_data.insert("BAAppGroupID".into(), Value::String(first_group.clone()));
                changed = true;
            }
            if changed {
                if inside_seal(&root_plist_path) {
                    bail!(
                        "--skip-resign: adding the Background Assets keys to the signed {} would invalidate its signature; re-run without --skip-resign so it is re-signed",
                        root_plist_path.display()
                    );
                }
                write_plist_with_format(&root_plist_path, &root_plist_data, root_fmt)?;
            }
        }
        if std::env::var("XCLOOM_PRUNE_BA_MODELS").ok().as_deref() == Some("1") {
            let uses_ba_hosting = root_plist_data
                .get("BAUsesAppleHosting")
                .and_then(|v| v.as_boolean())
                .unwrap_or(false);
            let models = dst_app.join("Models");
            if (has_ba || uses_ba_hosting) && models.exists() {
                if inside_seal(&models) {
                    bail!(
                        "--skip-resign: XCLOOM_PRUNE_BA_MODELS=1 would remove sealed content from the signed {}; re-run without --skip-resign",
                        dst_app.display()
                    );
                }
                let _ = fs::remove_dir_all(models);
            }
        }
        if !inside_seal(&dst_app) {
            strip_appintents_ssu_yaml(&dst_app);
            let preserved = strip_xcode_preview_and_debug_dylibs(&dst_app);
            if !preserved.is_empty() {
                let names: Vec<String> = preserved
                    .iter()
                    .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                    .collect();
                eprintln!(
                    "xcloom: warning: preserved linked debug/preview dylib(s) referenced via LC_LOAD_DYLIB: {}",
                    names.join(", ")
                );
            }
        }
        verify_bundle_local_debug_dylib_loads(&dst_app)?;

        let unique_bundles = discover_executable_bundles(&apps_root);
        let mut candidate_dsyms: Vec<(PathBuf, BTreeSet<MachoUuid>)> = Vec::new();
        for prod_dir in [&primary_products, &watch_products] {
            if prod_dir.is_dir() {
                for entry in fs::read_dir(prod_dir)?.flatten() {
                    let dp = entry.path();
                    if dp.is_dir()
                        && dp.extension().and_then(|s| s.to_str()) == Some("dSYM")
                        && let Ok(uuids) = parse_macho_uuids(&dp)
                    {
                        candidate_dsyms.push((dp, uuids));
                    }
                }
            }
        }

        let mut copied_dsyms = BTreeSet::new();
        let mut bundle_execs: Vec<(PathBuf, PathBuf, BTreeSet<MachoUuid>)> = Vec::new();

        for bundle in &unique_bundles {
            let Some(exec_path) = bundle_executable(bundle) else {
                continue;
            };
            let exec_uuids = parse_macho_uuids(&exec_path)
                .with_context(|| format!("parsing Mach-O UUIDs of {}", exec_path.display()))?;
            if exec_uuids.is_empty() {
                bail!("no Mach-O LC_UUID found in {}", exec_path.display());
            }

            let matched = candidate_dsyms
                .iter()
                .find(|(_, d_uuids)| exec_uuids.is_subset(d_uuids))
                .map(|(p, _)| p.clone());

            if let Some(dsym_dir) = matched {
                if bundle == &dst_app && exec_path.metadata()?.len() > 20 * 1024 * 1024 {
                    let dwarf_dir = dsym_dir.join("Contents").join("Resources").join("DWARF");
                    let mut max_sz = 0u64;
                    if dwarf_dir.is_dir() {
                        for f in fs::read_dir(&dwarf_dir)?.flatten() {
                            if let Ok(m) = f.metadata() {
                                max_sz = max_sz.max(m.len());
                            }
                        }
                    }
                    if max_sz < 10 * 1024 * 1024 {
                        bail!(
                            "DWARF incomplete in {} ({max_sz} bytes < 10 MB)",
                            dsym_dir.display()
                        );
                    }
                }
                let dname = dsym_dir.file_name().unwrap().to_string_lossy().into_owned();
                if copied_dsyms.insert(dname.clone()) {
                    clone_or_copy_entry(&dsym_dir, &dsyms_dest.join(dname))?;
                }
            } else if bundle.extension().and_then(|s| s.to_str()) == Some("framework") {
                // Prebuilt frameworks may not ship dSYMs in DerivedData.
            } else if opts.allow_async_dsym {
                // CoW clone unstripped executable aside for background dsymutil generation;
                // the job runs after the archive reaches its final path (see `spawn_async_dsym`).
                let stage_dir = archive_path.join(DSYM_STAGE_DIR);
                fs::create_dir_all(&stage_dir)?;
                let bname = bundle.file_name().unwrap().to_string_lossy().into_owned();
                let unstripped_rel = Path::new(DSYM_STAGE_DIR).join(format!("{bname}.bin"));
                clone_or_copy_entry(&exec_path, &archive_path.join(&unstripped_rel))?;
                let out_dsym_rel = Path::new("dSYMs").join(format!("{bname}.dSYM"));
                deferred_dsym_jobs.push((unstripped_rel, out_dsym_rel));
            } else {
                let u_list: Vec<String> = exec_uuids.iter().map(|u| u.uuid.clone()).collect();
                bail!(
                    "matching .dSYM missing for {} ({:?})",
                    bundle.display(),
                    u_list
                );
            }
            bundle_execs.push((bundle.clone(), exec_path, exec_uuids));
        }

        // Also copy matching `*.dylib.dSYM` bundles for embedded standalone `Frameworks/*.dylib`
        // libraries (for example `com.apple.product-type.library.dynamic`) when present in
        // DerivedData products. Prebuilt dylibs without a matching dSYM are left optional,
        // matching prebuilt `.framework` handling above.
        let mut standalone_dylibs = Vec::new();
        collect_standalone_framework_dylibs(&dst_app, &mut standalone_dylibs);
        for dylib_path in standalone_dylibs {
            let Ok(dylib_uuids) = parse_macho_uuids(&dylib_path) else {
                continue;
            };
            if dylib_uuids.is_empty() {
                continue;
            }
            let matched_paths: Vec<PathBuf> = if let Some((p, _)) = candidate_dsyms
                .iter()
                .find(|(_, d_uuids)| dylib_uuids.is_subset(d_uuids))
            {
                vec![p.clone()]
            } else {
                let overlapping: Vec<(PathBuf, &BTreeSet<MachoUuid>)> = candidate_dsyms
                    .iter()
                    .filter(|(_, d_uuids)| !dylib_uuids.is_disjoint(d_uuids))
                    .map(|(p, u)| (p.clone(), u))
                    .collect();
                let covered: BTreeSet<MachoUuid> = overlapping
                    .iter()
                    .flat_map(|(_, u)| u.iter().cloned())
                    .collect();
                if dylib_uuids.is_subset(&covered) {
                    overlapping.into_iter().map(|(p, _)| p).collect()
                } else {
                    Vec::new()
                }
            };
            for dsym_dir in matched_paths {
                let dname = dsym_dir.file_name().unwrap().to_string_lossy().into_owned();
                if copied_dsyms.insert(dname.clone()) {
                    clone_or_copy_entry(&dsym_dir, &dsyms_dest.join(dname))?;
                }
            }
        }

        // Snapshot per-bundle embedded entitlements before stripping removes old code signatures,
        // so pure-Rust re-signing preserves exact entitlements on the app and every `.appex`.
        if pure_rust_signing.is_some() {
            for b in &unique_bundles {
                let ent = read_archived_entitlements(b);
                if !ent.is_empty() {
                    copied_app_entitlements.insert(b.clone(), ent);
                }
            }
        }

        // Strip archive copy binaries in parallel while checking post-strip LC_UUID invariance!
        // Signed code is final (Xcode strips before it signs), so with --skip-resign it is kept
        // byte for byte. On non-macOS hosts without Apple Mach-O strip, leave binaries unstripped.
        if let Some(strip_bin) = find_strip_tool() {
            bundle_execs
                .par_iter()
                .filter(|(_, exec_path, _)| !inside_seal(exec_path))
                .try_for_each(|(bundle, exec_path, pre_uuids)| -> Result<()> {
                    let ext = bundle.extension().and_then(|s| s.to_str()).unwrap_or("");
                    let flags: &[&str] = if ext == "app" {
                        &["-D"]
                    } else if ext == "framework" {
                        &["-D", "-x"]
                    } else {
                        &["-D", "-x", "-T"]
                    };
                    let st = Command::new(&strip_bin)
                        .args(flags)
                        .arg(exec_path)
                        .output()?;
                    if !st.status.success() {
                        bail!(
                            "strip failed on {}: {}",
                            exec_path.display(),
                            String::from_utf8_lossy(&st.stderr).trim()
                        );
                    }
                    let post_uuids = parse_macho_uuids(exec_path)?;
                    if &post_uuids != pre_uuids {
                        bail!("strip altered Mach-O LC_UUID on {}", exec_path.display());
                    }
                    Ok(())
                })?;
        }

        let archs = bundle_executable(&dst_app)
            .and_then(|p| macho_archs(&p).ok())
            .unwrap_or_else(|| vec!["arm64".to_string()]);
        let mut app_props = Dictionary::new();
        app_props.insert(
            "ApplicationPath".into(),
            Value::String(format!(
                "Applications/{}",
                dst_app.file_name().unwrap().to_string_lossy()
            )),
        );
        app_props.insert(
            "Architectures".into(),
            Value::Array(archs.into_iter().map(Value::String).collect()),
        );
        app_props.insert(
            "CFBundleIdentifier".into(),
            Value::String(
                root_plist_data
                    .get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        app_props.insert(
            "CFBundleShortVersionString".into(),
            Value::String(
                root_plist_data
                    .get("CFBundleShortVersionString")
                    .and_then(|v| v.as_string())
                    .unwrap_or("0.1")
                    .to_string(),
            ),
        );
        app_props.insert(
            "CFBundleVersion".into(),
            Value::String(opts.build_number.clone()),
        );
        app_props.insert(
            "SigningIdentity".into(),
            Value::String(if authority.is_empty() {
                effective_identity.clone()
            } else {
                authority
            }),
        );
        if !team_id.is_empty() {
            app_props.insert("Team".into(), Value::String(team_id));
        }

        let mut archive_meta = Dictionary::new();
        archive_meta.insert("ApplicationProperties".into(), Value::Dictionary(app_props));
        archive_meta.insert("ArchiveVersion".into(), Value::Integer(2.into()));
        let whole_secs_now = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            );
        archive_meta.insert(
            "CreationDate".into(),
            Value::Date(Date::from(whole_secs_now)),
        );
        archive_meta.insert("Name".into(), Value::String(opts.scheme.clone()));
        archive_meta.insert("SchemeName".into(), Value::String(opts.scheme.clone()));
        write_plist_with_format(
            &archive_path.join("Info.plist"),
            &archive_meta,
            PlistFormat::Xml,
        )?;
        write_xcloom_archive_sentinel(archive_path)?;

        copied_app = Some(dst_app);
    }

    let apps_root = archive_path.join("Products").join("Applications");
    let unique_bundles = discover_executable_bundles(&apps_root);
    let mut dirty = BTreeSet::new();

    // Version stamping and optional root-app `Info.plist` default fills happen strictly before
    // (re-)signing below, so every signature seals the final Info.plist. Covers flat iOS bundles,
    // macOS `Contents/Info.plist`, versioned macOS frameworks, and every nested framework / appex
    // / XPC service / Watch app.
    let root_app_bundle: Option<PathBuf> = copied_app.clone().or_else(|| {
        fs::read_dir(&apps_root).ok().and_then(|it| {
            it.flatten()
                .map(|e| e.path())
                .find(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
        })
    });
    let mut stamps = Vec::new();
    for bundle in &unique_bundles {
        let Some(pl) = bundle_info_plist(bundle) else {
            continue;
        };
        let mut planned = plan_version_stamp(
            &pl,
            &opts.build_number,
            &opts.commit_sha,
            opts.commit_plist_key.as_deref(),
        )?;
        if !opts.extra_app_info_plist_defaults.is_empty()
            && root_app_bundle.as_ref().is_some_and(|root| root == bundle)
        {
            let (mut dict, fmt) = match planned.take() {
                Some(pair) => pair,
                None => read_plist_preserving_format(&pl)?,
            };
            let mut modified = false;
            for (k, v) in &opts.extra_app_info_plist_defaults {
                if v.trim().is_empty() {
                    continue;
                }
                let needs_fill = match dict.get(k).and_then(|pv| pv.as_string()) {
                    None => true,
                    Some(existing) => existing.trim().is_empty() || existing.contains("$("),
                };
                if needs_fill {
                    dict.insert(k.clone(), Value::String(v.clone()));
                    modified = true;
                }
            }
            if modified
                || plan_version_stamp(
                    &pl,
                    &opts.build_number,
                    &opts.commit_sha,
                    opts.commit_plist_key.as_deref(),
                )?
                .is_some()
            {
                planned = Some((dict, fmt));
            }
        }
        if let Some(stamped) = planned {
            stamps.push((bundle.clone(), pl, stamped));
        }
    }
    if opts.skip_resign {
        // Nothing is written yet: refuse before touching the archive.
        let sealed = sealed_bundles(&apps_root);
        let broken: Vec<String> = stamps
            .iter()
            .filter(|(_, pl, _)| sealed.iter().any(|s| pl.starts_with(s)))
            .map(|(b, _, _)| {
                b.strip_prefix(&apps_root)
                    .unwrap_or(b)
                    .display()
                    .to_string()
            })
            .collect();
        if !broken.is_empty() {
            bail!(
                "--skip-resign: stamping build {} / commit {} would change the Info.plist sealed by the existing signature of {} and invalidate it; re-run without --skip-resign so XCLoom re-signs the changed bundles, or stamp the version before signing",
                opts.build_number,
                opts.commit_sha,
                broken.join(", ")
            );
        }
    }

    // Stamp CFBundleVersion + optional *BuildCommit keys across archive Info.plist and all nested bundles.
    let arch_info = archive_path.join("Info.plist");
    if arch_info.is_file() {
        let (mut d, fmt) = read_plist_preserving_format(&arch_info)?;
        if let Some(ap) = d
            .get_mut("ApplicationProperties")
            .and_then(|v| v.as_dictionary_mut())
        {
            ap.insert(
                "CFBundleVersion".into(),
                Value::String(opts.build_number.clone()),
            );
        }
        write_plist_with_format(&arch_info, &d, fmt)?;
    }
    for (bundle, pl, (d, fmt)) in stamps {
        write_plist_with_format(&pl, &d, fmt)?;
        dirty.insert(bundle);
    }

    // dSYM bundles carry their own `Contents/Info.plist` `CFBundleVersion` (not code-signed).
    if let Ok(entries) = fs::read_dir(archive_path.join("dSYMs")) {
        for entry in entries.flatten() {
            let dp = entry.path();
            if dp.extension().and_then(|s| s.to_str()) != Some("dSYM") {
                continue;
            }
            let pl = dp.join("Contents").join("Info.plist");
            if pl.is_file() {
                stamp_version_plist(
                    &pl,
                    &opts.build_number,
                    &opts.commit_sha,
                    opts.commit_plist_key.as_deref(),
                )?;
            }
        }
    }

    let force_resign = opts.assemble_from_derived_data.is_some() || products_dir_override.is_some();
    let resign = !opts.skip_resign
        && (pure_rust_signing.is_some() || !effective_identity.is_empty())
        && (force_resign || !dirty.is_empty());
    let has_apple_codesign = Path::new("/usr/bin/codesign").is_file();
    if resign {
        if let Some((material, team_id)) = pure_rust_signing {
            let root_apps: Vec<PathBuf> = if let Some(ref app) = copied_app {
                vec![app.clone()]
            } else {
                fs::read_dir(&apps_root)
                    .ok()
                    .map(|it| {
                        it.flatten()
                            .map(|e| e.path())
                            .filter(|p| {
                                p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app")
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for app in root_apps {
                xcloom_sign::sign_app_tree_pure(&app, team_id, &copied_app_entitlements, material)?;
            }
        } else if has_apple_codesign {
            // Group bundles by component depth descending so children finish signing before parents,
            // signing independent siblings at the same depth in parallel.
            let mut tiers: BTreeMap<usize, Vec<PathBuf>> = BTreeMap::new();
            for b in &unique_bundles {
                let needs = force_resign || dirty.iter().any(|d| d == b || d.starts_with(b));
                if needs {
                    tiers
                        .entry(b.components().count())
                        .or_default()
                        .push(b.clone());
                }
            }
            for (_depth, tier_bundles) in tiers.into_iter().rev() {
                tier_bundles
                    .par_iter()
                    .try_for_each(|bundle| -> Result<()> {
                        let out = Command::new("/usr/bin/codesign")
                            .args([
                                "--force",
                                "--sign",
                                &effective_identity,
                                "--preserve-metadata=entitlements,requirements,flags",
                                "--timestamp=none",
                            ])
                            .arg(bundle)
                            .output()?;
                        if !out.status.success() {
                            bail!(
                                "codesign failed for {}: {}",
                                bundle.display(),
                                String::from_utf8_lossy(&out.stderr).trim()
                            );
                        }
                        Ok(())
                    })?;
            }
        } else if effective_identity == "-" {
            // Pure-Rust ad-hoc sealing on non-macOS hosts (e.g. Linux cross-build / CI).
            let root_apps: Vec<PathBuf> = if let Some(ref app) = copied_app {
                vec![app.clone()]
            } else {
                fs::read_dir(&apps_root)
                    .ok()
                    .map(|it| {
                        it.flatten()
                            .map(|e| e.path())
                            .filter(|p| {
                                p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app")
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for app in root_apps {
                xcloom_sign::sign_app_tree_pure(
                    &app,
                    "",
                    &BTreeMap::new(),
                    &xcloom_sign::SigningMaterial::AdHoc,
                )?;
            }
        } else {
            bail!(
                "resigning archive with Keychain identity '{}' requires macOS /usr/bin/codesign",
                effective_identity
            );
        }
    }

    if let Some(app) = &copied_app {
        // Verify what XCLoom signed, or (with --skip-resign) that the existing signature survived;
        // an unsigned app stays unsigned and has nothing to verify.
        if resign || (opts.skip_resign && bundle_is_sealed(app)) {
            if pure_rust_signing.is_some() || !has_apple_codesign {
                let rep = xcloom_sign::verify_signature_pure(app)?;
                if !rep.valid {
                    bail!(
                        "pure-Rust signature verification failed on {}: {:?}",
                        app.display(),
                        rep
                    );
                }
            } else {
                let verify = Command::new("/usr/bin/codesign")
                    .args(["--verify", "--deep", "--strict"])
                    .arg(app)
                    .output()?;
                if !verify.status.success() {
                    bail!(
                        "codesign --verify failed on {}: {}",
                        app.display(),
                        String::from_utf8_lossy(&verify.stderr).trim()
                    );
                }
            }
        }
    }

    Ok((
        AssembleResult {
            stamped_bundles: unique_bundles.len(),
            async_dsym_handle: None,
        },
        deferred_dsym_jobs,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcloom_sign::{sign_macho_bytes, sign_single_item_pure, PureSignOptions, SigningMaterial};

    fn synth_arm64_exec() -> Vec<u8> {
        let mut bin = vec![0u8; 0x4000];
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        bin[12..16].copy_from_slice(&2u32.to_le_bytes());
        bin[16..20].copy_from_slice(&2u32.to_le_bytes());
        bin[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x2000u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&0x2000u64.to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_0800u64.to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&0x800u32.to_le_bytes());
        bin[0x800..0x804].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let c1 = 184usize;
        bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_2000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x2000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&0x2000u64.to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());
        bin
    }

    #[test]
    fn discover_executable_bundles_sorts_deepest_nested_bundles_first() {
        let tmp = tempfile::tempdir().unwrap();
        let apps_root = tmp.path().join("Applications");
        let app = apps_root.join("Main.app");
        let appex = app.join("PlugIns/Share.appex");
        let xpc = app.join("XPCServices/Worker.xpc");
        let fw = app.join("Frameworks/CoreKit.framework");
        let watch_app = app.join("Watch/WatchComp.app");
        let watch_ext = watch_app.join("PlugIns/WatchExt.appex");
        let ignored_sc = app.join("SC_Info/Fake.appex");
        for dir in [&app, &appex, &xpc, &fw, &watch_app, &watch_ext, &ignored_sc] {
            fs::create_dir_all(dir).unwrap();
            let mut d = Dictionary::new();
            d.insert(
                "CFBundleIdentifier".into(),
                Value::String("com.test.x".into()),
            );
            write_plist_with_format(&dir.join("Info.plist"), &d, PlistFormat::Xml).unwrap();
        }

        let found = discover_executable_bundles(&apps_root);
        assert_eq!(found.len(), 6);
        // Deepest item (`Watch/WatchComp.app/PlugIns/WatchExt.appex`) MUST appear first, and root `Main.app` MUST appear last!
        assert_eq!(found.first().unwrap(), &watch_ext);
        assert_eq!(found.last().unwrap(), &app);
        assert!(!found.contains(&ignored_sc));
    }

    #[test]
    fn bundle_executable_resolves_flat_ios_macos_contents_and_versioned_framework() {
        let tmp = tempfile::tempdir().unwrap();

        // 1) Flat iOS `.app`
        let ios = tmp.path().join("IosApp.app");
        fs::create_dir_all(&ios).unwrap();
        fs::write(ios.join("IosBin"), b"macho").unwrap();
        let mut d1 = Dictionary::new();
        d1.insert("CFBundleExecutable".into(), Value::String("IosBin".into()));
        write_plist_with_format(&ios.join("Info.plist"), &d1, PlistFormat::Xml).unwrap();
        assert_eq!(bundle_executable(&ios).unwrap(), ios.join("IosBin"));

        // 2) macOS `Contents/MacOS/` `.app`
        let mac = tmp.path().join("MacApp.app");
        fs::create_dir_all(mac.join("Contents/MacOS")).unwrap();
        fs::write(mac.join("Contents/MacOS/MacBin"), b"macho").unwrap();
        let mut d2 = Dictionary::new();
        d2.insert("CFBundleExecutable".into(), Value::String("MacBin".into()));
        write_plist_with_format(&mac.join("Contents/Info.plist"), &d2, PlistFormat::Xml).unwrap();
        assert_eq!(
            bundle_executable(&mac).unwrap(),
            mac.join("Contents/MacOS/MacBin")
        );

        // 3) Versioned `.framework` fallback via stem when `Info.plist` is absent
        let fw = tmp.path().join("Engine.framework");
        fs::create_dir_all(fw.join("Versions/Current")).unwrap();
        fs::write(fw.join("Versions/Current/Engine"), b"macho").unwrap();
        assert_eq!(
            bundle_executable(&fw).unwrap(),
            fw.join("Versions/Current/Engine")
        );

        // 4) Empty directory returns None
        let empty = tmp.path().join("Empty.app");
        fs::create_dir_all(&empty).unwrap();
        assert!(bundle_executable(&empty).is_none());
    }

    #[test]
    fn read_codesign_meta_and_archived_entitlements_extract_from_pure_rust_superblob() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Signed.app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Signed"), synth_arm64_exec()).unwrap();
        let mut info = Dictionary::new();
        info.insert("CFBundleExecutable".into(), Value::String("Signed".into()));
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.signed".into()),
        );
        write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

        let mut ent = Dictionary::new();
        ent.insert(
            "aps-environment".into(),
            Value::String("development".into()),
        );
        ent.insert(
            "com.apple.security.application-groups".into(),
            Value::Array(vec![Value::String("group.com.acme.shared".into())]),
        );
        let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
        let cert =
            xcloom_sign::der_cms::build_self_signed_x509_cert_der(&key, "Archive Test Cert", "US")
                .unwrap();
        let cert_mat = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();

        sign_single_item_pure(&app, "TEAMARCH1", Some(ent), &cert_mat).unwrap();

        let (_, team) = read_codesign_meta(&app);
        assert_eq!(team, "TEAMARCH1");

        let extracted = read_archived_entitlements(&app);
        assert_eq!(
            extracted.get("aps-environment").and_then(|v| v.as_string()),
            Some("development")
        );
        let groups = extracted
            .get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(groups[0].as_string(), Some("group.com.acme.shared"));

        // Also test Universal Fat Mach-O slice extraction in `extract_superblob_entitlements_and_team`
        let mut ent2 = Dictionary::new();
        ent2.insert("get-task-allow".into(), Value::Boolean(true));
        let signed_slice = sign_macho_bytes(
            &synth_arm64_exec(),
            &PureSignOptions {
                identifier: "com.acme.fat".into(),
                team_id: "TEAMFAT2".into(),
                entitlements: Some(ent2),
                info_plist_bytes: None,
                code_resources_bytes: None,
                material: cert_mat,
            },
        )
        .unwrap();
        let off0 = 0x1000usize;
        let mut fat = vec![0u8; off0 + signed_slice.len()];
        fat[0..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
        fat[16..20].copy_from_slice(&(off0 as u32).to_be_bytes());
        fat[20..24].copy_from_slice(&(signed_slice.len() as u32).to_be_bytes());
        fat[off0..].copy_from_slice(&signed_slice);
        let fat_p = tmp.path().join("FatExec");
        fs::write(&fat_p, &fat).unwrap();
        let (fat_ent, fat_team) = extract_superblob_entitlements_and_team(&fat_p).unwrap();
        assert_eq!(fat_team, "TEAMFAT2");
        assert_eq!(
            fat_ent
                .unwrap()
                .get("get-task-allow")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );

        // Multi-slice FAT: slice 0 unsigned x86_64 + slice 1 signed arm64 -> must find arm64 slice 1!
        let mut unsigned_x86 = synth_arm64_exec();
        unsigned_x86[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        let s0_off = 0x1000usize;
        let s1_off = (s0_off + unsigned_x86.len() + 0xfff) & !0xfff;
        let mut fat_multi = vec![0u8; s1_off + signed_slice.len()];
        fat_multi[0..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        fat_multi[4..8].copy_from_slice(&2u32.to_be_bytes());
        fat_multi[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        fat_multi[16..20].copy_from_slice(&(s0_off as u32).to_be_bytes());
        fat_multi[20..24].copy_from_slice(&(unsigned_x86.len() as u32).to_be_bytes());
        fat_multi[28..32].copy_from_slice(&0x0100_000cu32.to_be_bytes());
        fat_multi[36..40].copy_from_slice(&(s1_off as u32).to_be_bytes());
        fat_multi[40..44].copy_from_slice(&(signed_slice.len() as u32).to_be_bytes());
        fat_multi[s0_off..s0_off + unsigned_x86.len()].copy_from_slice(&unsigned_x86);
        fat_multi[s1_off..s1_off + signed_slice.len()].copy_from_slice(&signed_slice);
        let fat_multi_p = tmp.path().join("FatMultiSlice");
        fs::write(&fat_multi_p, &fat_multi).unwrap();
        let (m_ent, m_team) = extract_superblob_entitlements_and_team(&fat_multi_p).unwrap();
        assert_eq!(m_team, "TEAMFAT2");
        assert_eq!(
            m_ent
                .unwrap()
                .get("get-task-allow")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
    }

    #[test]
    fn has_background_assets_extension_detects_ex_and_ns_extension_points() {
        let tmp = tempfile::tempdir().unwrap();
        let app1 = tmp.path().join("Normal.app");
        let wid = app1.join("PlugIns/Widget.appex");
        fs::create_dir_all(&wid).unwrap();
        let mut ns_w = Dictionary::new();
        ns_w.insert(
            "NSExtensionPointIdentifier".into(),
            Value::String("com.apple.widgetkit-extension".into()),
        );
        let mut d_w = Dictionary::new();
        d_w.insert("NSExtension".into(), Value::Dictionary(ns_w));
        write_plist_with_format(&wid.join("Info.plist"), &d_w, PlistFormat::Xml).unwrap();
        assert!(!has_background_assets_extension(&app1));

        let app2 = tmp.path().join("BAApp.app");
        let ba = app2.join("Extensions/Downloader.appex");
        fs::create_dir_all(&ba).unwrap();
        let mut ex = Dictionary::new();
        ex.insert(
            "EXExtensionPointIdentifier".into(),
            Value::String("com.apple.background-asset-downloader-extension".into()),
        );
        let mut d_ba = Dictionary::new();
        d_ba.insert("EXAppExtensionAttributes".into(), Value::Dictionary(ex));
        write_plist_with_format(&ba.join("Info.plist"), &d_ba, PlistFormat::Xml).unwrap();
        assert!(has_background_assets_extension(&app2));
    }

    #[test]
    fn stamp_existing_xcarchive_updates_cfbundleversion_and_build_commit_across_nested_bundles() {
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("Stamp.xcarchive");
        let app = xc.join("Products/Applications/Stamp.app");
        let ext = app.join("PlugIns/Ext.appex");
        fs::create_dir_all(&ext).unwrap();

        let mut app_props = Dictionary::new();
        app_props.insert("CFBundleVersion".into(), Value::String("1".into()));
        let mut arch_pl = Dictionary::new();
        arch_pl.insert("ApplicationProperties".into(), Value::Dictionary(app_props));
        write_plist_with_format(&xc.join("Info.plist"), &arch_pl, PlistFormat::Xml).unwrap();

        let mut app_pl = Dictionary::new();
        app_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.stamp".into()),
        );
        app_pl.insert("CFBundleVersion".into(), Value::String("1".into()));
        app_pl.insert("XCLoomBuildCommit".into(), Value::String("old".into()));
        write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Binary).unwrap();

        let mut ext_pl = Dictionary::new();
        ext_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.stamp.ext".into()),
        );
        ext_pl.insert("CFBundleVersion".into(), Value::String("1".into()));
        ext_pl.insert("WidgetBuildCommit".into(), Value::String("old".into()));
        write_plist_with_format(&ext.join("Info.plist"), &ext_pl, PlistFormat::Xml).unwrap();

        let res = assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: xc.clone(),
            build_number: "777".into(),
            commit_sha: "deadbeef42".into(),
            resign_identity: String::new(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "Stamp".into(),
            platform: ApplePlatform::Ios,
            allow_async_dsym: false,
            skip_resign: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(res.stamped_bundles, 2);

        let (arch_after, _) = read_plist_preserving_format(&xc.join("Info.plist")).unwrap();
        assert_eq!(
            arch_after
                .get("ApplicationProperties")
                .and_then(|v| v.as_dictionary())
                .and_then(|d| d.get("CFBundleVersion"))
                .and_then(|v| v.as_string()),
            Some("777")
        );

        let (app_after, app_fmt) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
        assert_eq!(
            app_fmt,
            PlistFormat::Binary,
            "binary plist format must be preserved"
        );
        assert_eq!(
            app_after.get("CFBundleVersion").and_then(|v| v.as_string()),
            Some("777")
        );
        assert_eq!(
            app_after
                .get("XCLoomBuildCommit")
                .and_then(|v| v.as_string()),
            Some("deadbeef42")
        );

        let (ext_after, _) = read_plist_preserving_format(&ext.join("Info.plist")).unwrap();
        assert_eq!(
            ext_after.get("CFBundleVersion").and_then(|v| v.as_string()),
            Some("777")
        );
        assert_eq!(
            ext_after
                .get("WidgetBuildCommit")
                .and_then(|v| v.as_string()),
            Some("deadbeef42")
        );
    }

    #[test]
    fn extra_app_info_plist_defaults_fills_only_missing_or_placeholder_keys_on_root_app() {
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("Defaults.xcarchive");
        let app = xc.join("Products/Applications/Defaults.app");
        let ext = app.join("PlugIns/Widget.appex");
        fs::create_dir_all(&ext).unwrap();

        let mut app_pl = Dictionary::new();
        app_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.defaults".into()),
        );
        app_pl.insert("CFBundleVersion".into(), Value::String("10".into()));
        app_pl.insert("DTXcodeBuild".into(), Value::String("KEEP_ME".into()));
        app_pl.insert("DTSDKBuild".into(), Value::String("$(SDK_BUILD)".into()));
        write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

        let mut ext_pl = Dictionary::new();
        ext_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.defaults.widget".into()),
        );
        ext_pl.insert("CFBundleVersion".into(), Value::String("10".into()));
        write_plist_with_format(&ext.join("Info.plist"), &ext_pl, PlistFormat::Xml).unwrap();

        let mut defaults = BTreeMap::new();
        defaults.insert("DTPlatformVersion".into(), "27.1".into());
        defaults.insert("DTXcodeBuild".into(), "OVERWRITE_ATTEMPT".into());
        defaults.insert("DTSDKBuild".into(), "24A94232".into());

        assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: xc.clone(),
            build_number: "10".into(),
            commit_sha: String::new(),
            resign_identity: String::new(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "Defaults".into(),
            platform: ApplePlatform::Ios,
            allow_async_dsym: false,
            skip_resign: true,
            extra_app_info_plist_defaults: defaults,
            ..Default::default()
        })
        .unwrap();

        let (app_after, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
        assert_eq!(
            app_after
                .get("DTPlatformVersion")
                .and_then(|v| v.as_string()),
            Some("27.1")
        );
        assert_eq!(
            app_after.get("DTXcodeBuild").and_then(|v| v.as_string()),
            Some("KEEP_ME")
        );
        assert_eq!(
            app_after.get("DTSDKBuild").and_then(|v| v.as_string()),
            Some("24A94232")
        );

        let (ext_after, _) = read_plist_preserving_format(&ext.join("Info.plist")).unwrap();
        assert_eq!(ext_after.get("DTPlatformVersion"), None);
    }

    #[test]
    fn prepare_archive_out_dir_refuses_arbitrary_or_non_xcloom_dirs_and_replaces_sentinel_with_overwrite(
    ) {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Non-.xcarchive directory is refused even with overwrite=true and untouched.
        let victim = tmp.path().join("victim");
        fs::create_dir_all(victim.join("keep")).unwrap();
        fs::write(victim.join("README.txt"), b"important").unwrap();
        fs::write(victim.join("keep/notes.txt"), b"precious").unwrap();
        assert!(prepare_archive_out_dir(&victim, false).is_err());
        assert!(prepare_archive_out_dir(&victim, true).is_err());
        assert_eq!(fs::read(victim.join("README.txt")).unwrap(), b"important");
        assert_eq!(
            fs::read(victim.join("keep/notes.txt")).unwrap(),
            b"precious"
        );

        // 2. Existing non-empty `.xcarchive` without `.xcloom-archive` sentinel is refused
        // both without AND with `--overwrite`, leaving its contents untouched.
        let foreign_arch = tmp.path().join("Foreign.xcarchive");
        fs::create_dir_all(foreign_arch.join("Products")).unwrap();
        fs::write(foreign_arch.join("Info.plist"), b"hand-kept").unwrap();
        assert!(prepare_archive_out_dir(&foreign_arch, false).is_err());
        assert!(prepare_archive_out_dir(&foreign_arch, true).is_err());
        assert_eq!(
            fs::read(foreign_arch.join("Info.plist")).unwrap(),
            b"hand-kept"
        );

        // 3. Forged sentinel ("x") with empty Products/ and user notes is refused even with `--overwrite`.
        let forged_arch = tmp.path().join("Forged.xcarchive");
        fs::create_dir_all(forged_arch.join("Products")).unwrap();
        fs::create_dir_all(forged_arch.join("MyNotes")).unwrap();
        fs::write(forged_arch.join(XCLOOM_ARCHIVE_SENTINEL), b"x").unwrap();
        fs::write(forged_arch.join("MyNotes/thesis.txt"), b"do not delete").unwrap();
        assert!(prepare_archive_out_dir(&forged_arch, true).is_err());
        assert_eq!(
            fs::read(forged_arch.join("MyNotes/thesis.txt")).unwrap(),
            b"do not delete"
        );

        // 4. Valid JSON sentinel + unexpected user file inside `.xcarchive` is STILL refused with `--overwrite`!
        let tainted_arch = tmp.path().join("Tainted.xcarchive");
        fs::create_dir_all(tainted_arch.join("Products/Applications")).unwrap();
        fs::write(tainted_arch.join("Info.plist"), b"old").unwrap();
        write_xcloom_archive_sentinel(&tainted_arch).unwrap();
        fs::write(tainted_arch.join("notes.txt"), b"user-added-note").unwrap();
        assert!(prepare_archive_out_dir(&tainted_arch, true).is_err());
        assert_eq!(
            fs::read(tainted_arch.join("notes.txt")).unwrap(),
            b"user-added-note"
        );

        // 5. Valid XCLoom `.xcarchive` (structured JSON sentinel + standard archive entries):
        // - refused without `--overwrite` (contents untouched)
        // - `prepare_archive_out_dir(&xcloom_arch, true)` succeeds WITHOUT deleting it yet (so a
        //   failed build leaves the previous archive completely intact!)
        // - `commit_staged_archive_to_target` atomically swaps the new staged archive in!
        let xcloom_arch = tmp.path().join("Owned.xcarchive");
        fs::create_dir_all(xcloom_arch.join("Products/Applications/Owned.app")).unwrap();
        fs::write(xcloom_arch.join("Info.plist"), b"old-build").unwrap();
        write_xcloom_archive_sentinel(&xcloom_arch).unwrap();
        assert!(prepare_archive_out_dir(&xcloom_arch, false).is_err());
        assert_eq!(
            fs::read(xcloom_arch.join("Info.plist")).unwrap(),
            b"old-build"
        );

        prepare_archive_out_dir(&xcloom_arch, true).unwrap();
        assert_eq!(
            fs::read(xcloom_arch.join("Info.plist")).unwrap(),
            b"old-build",
            "prepare_archive_out_dir must NOT delete existing archive before build succeeds"
        );

        let staged = tmp.path().join(".xcloom-stage-test.xcarchive");
        fs::create_dir_all(staged.join("Products/Applications/Owned.app")).unwrap();
        fs::write(staged.join("Info.plist"), b"new-build").unwrap();
        write_xcloom_archive_sentinel(&staged).unwrap();
        commit_staged_archive_to_target(&staged, &xcloom_arch, true).unwrap();
        assert!(!staged.exists(), "staged dir must be moved into target");
        assert_eq!(
            fs::read(xcloom_arch.join("Info.plist")).unwrap(),
            b"new-build"
        );
        let parsed = validate_xcloom_archive_for_overwrite(&xcloom_arch).unwrap();
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.product_name, "Owned");
    }

    /// Build a synthetic arm64 Mach-O with LC_UUID and an optional `LC_LOAD_DYLIB` load command.
    fn synth_arm64_exec_with_uuid_and_dylib(dylib_load: Option<&str>) -> Vec<u8> {
        let mut exec = synth_arm64_exec();
        let mut ncmds = 3u32;
        let mut sizeofcmds = 152u32 + 72u32 + 24u32;
        let c2 = 256usize;
        exec[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes()); // LC_UUID
        exec[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
        exec[c2 + 8..c2 + 24].copy_from_slice(&[0x55u8; 16]);
        if let Some(dpath) = dylib_load {
            let mut str_bytes = dpath.as_bytes().to_vec();
            str_bytes.push(0);
            let raw_len = 24usize + str_bytes.len();
            let cmdsize = (raw_len + 7) & !7;
            let c3 = c2 + 24;
            exec[c3..c3 + 4].copy_from_slice(&0x0cu32.to_le_bytes()); // LC_LOAD_DYLIB
            exec[c3 + 4..c3 + 8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
            exec[c3 + 8..c3 + 12].copy_from_slice(&24u32.to_le_bytes()); // name offset
            exec[c3 + 24..c3 + 24 + str_bytes.len()].copy_from_slice(&str_bytes);
            ncmds += 1;
            sizeofcmds += cmdsize as u32;
        }
        exec[16..20].copy_from_slice(&ncmds.to_le_bytes());
        exec[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        exec
    }

    #[test]
    fn assemble_excludes_preview_and_debug_dylibs_from_xcarchive() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().join("dd");
        let app = dd.join("Build/Products/Debug-iphoneos/Demo.app");
        let fw = app.join("Frameworks/Kit.framework");
        fs::create_dir_all(&fw).unwrap();
        let exec = synth_arm64_exec_with_uuid_and_dylib(None);
        fs::write(app.join("Demo"), &exec).unwrap();
        let dsym_dwarf =
            dd.join("Build/Products/Debug-iphoneos/Demo.app.dSYM/Contents/Resources/DWARF");
        fs::create_dir_all(&dsym_dwarf).unwrap();
        fs::write(dsym_dwarf.join("Demo"), &exec).unwrap();
        fs::write(app.join("__preview.dylib"), b"preview-stub").unwrap();
        fs::write(app.join("Demo.debug.dylib"), b"debug-stub").unwrap();
        fs::write(fw.join("Kit"), &exec).unwrap();
        fs::write(fw.join("Kit.debug.dylib"), b"fw-debug-stub").unwrap();
        fs::write(app.join("Frameworks/libreal.dylib"), b"real-dylib").unwrap();

        let mut pl = Dictionary::new();
        pl.insert("CFBundleExecutable".into(), Value::String("Demo".into()));
        pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.demo".into()),
        );
        pl.insert("CFBundleVersion".into(), Value::String("1".into()));
        write_plist_with_format(&app.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

        let mut fpl = Dictionary::new();
        fpl.insert("CFBundleExecutable".into(), Value::String("Kit".into()));
        fpl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.kit".into()),
        );
        write_plist_with_format(&fw.join("Info.plist"), &fpl, PlistFormat::Xml).unwrap();

        let out_arch = tmp.path().join("Demo.xcarchive");
        let res = assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: out_arch.clone(),
            build_number: "99".into(),
            commit_sha: "abc123456".into(),
            resign_identity: String::new(),
            assemble_from_derived_data: Some(dd),
            configuration: "Debug".into(),
            scheme: "Demo".into(),
            platform: ApplePlatform::Ios,
            allow_async_dsym: true,
            skip_resign: true,
            ..Default::default()
        })
        .unwrap();
        if let Some(h) = res.async_dsym_handle {
            let _ = h.join();
        }

        let dst_app = out_arch.join("Products/Applications/Demo.app");
        assert!(
            !dst_app.join("__preview.dylib").exists(),
            "unreferenced __preview.dylib must be stripped"
        );
        assert!(
            !dst_app.join("Demo.debug.dylib").exists(),
            "unreferenced *.debug.dylib must be stripped"
        );
        assert!(
            !dst_app
                .join("Frameworks/Kit.framework/Kit.debug.dylib")
                .exists(),
            "unreferenced nested *.debug.dylib must be stripped"
        );
        assert!(
            dst_app.join("Frameworks/libreal.dylib").is_file(),
            "real dylib must be preserved"
        );
        assert!(
            out_arch.join(XCLOOM_ARCHIVE_SENTINEL).is_file(),
            "sentinel must be written"
        );
        validate_xcloom_archive_for_overwrite(&out_arch).expect("sentinel JSON must be valid");
    }

    #[test]
    fn assemble_preserves_debug_dylib_when_linked_via_lc_load_dylib_and_rejects_broken_links() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().join("dd");
        let app = dd.join("Build/Products/Debug-iphoneos/LinkedDemo.app");
        fs::create_dir_all(&app).unwrap();

        // Main executable links `@rpath/LinkedDemo.debug.dylib` via real Mach-O LC_LOAD_DYLIB!
        let linked_exec =
            synth_arm64_exec_with_uuid_and_dylib(Some("@rpath/LinkedDemo.debug.dylib"));
        let plain_dylib = synth_arm64_exec_with_uuid_and_dylib(None);
        fs::write(app.join("LinkedDemo"), &linked_exec).unwrap();
        let dsym_dwarf =
            dd.join("Build/Products/Debug-iphoneos/LinkedDemo.app.dSYM/Contents/Resources/DWARF");
        fs::create_dir_all(&dsym_dwarf).unwrap();
        fs::write(dsym_dwarf.join("LinkedDemo"), &linked_exec).unwrap();
        fs::write(app.join("LinkedDemo.debug.dylib"), &plain_dylib).unwrap();
        // Unreferenced artifacts must still be removed.
        fs::write(app.join("__preview.dylib"), b"unused-preview").unwrap();
        fs::write(app.join("Unused.debug.dylib"), b"unused-debug").unwrap();

        let mut pl = Dictionary::new();
        pl.insert(
            "CFBundleExecutable".into(),
            Value::String("LinkedDemo".into()),
        );
        pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.linkeddemo".into()),
        );
        pl.insert("CFBundleVersion".into(), Value::String("1".into()));
        write_plist_with_format(&app.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

        let out_arch = tmp.path().join("LinkedDemo.xcarchive");
        let res = assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: out_arch.clone(),
            build_number: "100".into(),
            commit_sha: "abc123456".into(),
            resign_identity: String::new(),
            assemble_from_derived_data: Some(dd),
            configuration: "Debug".into(),
            scheme: "LinkedDemo".into(),
            platform: ApplePlatform::Ios,
            allow_async_dsym: true,
            skip_resign: true,
            ..Default::default()
        })
        .unwrap();
        if let Some(h) = res.async_dsym_handle {
            let _ = h.join();
        }

        let dst_app = out_arch.join("Products/Applications/LinkedDemo.app");
        assert!(
            dst_app.join("LinkedDemo.debug.dylib").is_file(),
            "LC_LOAD_DYLIB-referenced LinkedDemo.debug.dylib MUST be preserved so the app launches"
        );
        assert!(
            !dst_app.join("__preview.dylib").exists(),
            "unreferenced __preview.dylib must be stripped"
        );
        assert!(
            !dst_app.join("Unused.debug.dylib").exists(),
            "unreferenced Unused.debug.dylib must be stripped"
        );
        verify_bundle_local_debug_dylib_loads(&dst_app)
            .expect("all bundle-local LC_LOAD_DYLIBs must resolve");

        // Removing the linked debug dylib must be caught immediately by `verify_bundle_local_debug_dylib_loads`.
        fs::remove_file(dst_app.join("LinkedDemo.debug.dylib")).unwrap();
        let broken = verify_bundle_local_debug_dylib_loads(&dst_app).unwrap_err();
        assert!(
            broken.to_string().contains("LinkedDemo.debug.dylib"),
            "expected unresolved LC_LOAD_DYLIB error, got: {broken}"
        );
    }

    #[test]
    fn extract_superblob_entitlements_handles_corrupt_or_unsigned_macho_without_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let p_short = tmp.path().join("short");
        fs::write(&p_short, b"tiny").unwrap();
        assert!(extract_superblob_entitlements_and_team(&p_short).is_none());

        let p_unsigned = tmp.path().join("unsigned");
        fs::write(&p_unsigned, synth_arm64_exec()).unwrap();
        assert!(extract_superblob_entitlements_and_team(&p_unsigned).is_none());
    }

    #[test]
    fn strip_appintents_ssu_yaml_removes_build_only_yaml_and_empty_metadata_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Demo.app");
        let meta = app.join("Metadata.appintents");
        let nested_meta = app.join("PlugIns/Ext.appex/Metadata.appintents");
        fs::create_dir_all(&meta).unwrap();
        fs::create_dir_all(&nested_meta).unwrap();
        fs::write(meta.join("root.ssu.yaml"), b"ssu: 1\n").unwrap();
        fs::write(meta.join("extract.actionsdata"), b"{}").unwrap();
        fs::write(nested_meta.join("ext.ssu.yaml"), b"ssu: 2\n").unwrap();

        strip_appintents_ssu_yaml(&app);
        assert!(!meta.join("root.ssu.yaml").exists());
        assert!(
            meta.join("extract.actionsdata").exists(),
            "non-yaml appintents metadata preserved"
        );
        assert!(
            !nested_meta.exists(),
            "empty Metadata.appintents directory pruned"
        );
    }

    fn write_info(path: &Path, entries: &[(&str, &str)]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut d = Dictionary::new();
        for (k, v) in entries {
            d.insert((*k).into(), Value::String((*v).into()));
        }
        write_plist_with_format(path, &d, PlistFormat::Xml).unwrap();
    }

    fn plist_string(path: &Path, key: &str) -> Option<String> {
        read_plist_preserving_format(path)
            .ok()
            .and_then(|(d, _)| d.get(key).and_then(|v| v.as_string()).map(str::to_string))
    }

    fn assemble_opts(archive: &Path, dd: &Path) -> AssembleArchiveOptions {
        AssembleArchiveOptions {
            archive_path: archive.to_path_buf(),
            build_number: "42".into(),
            commit_sha: "cafef00d".into(),
            resign_identity: String::new(),
            assemble_from_derived_data: Some(dd.to_path_buf()),
            configuration: "Release".into(),
            scheme: "App".into(),
            platform: ApplePlatform::Ios,
            allow_async_dsym: false,
            skip_resign: true,
            ..Default::default()
        }
    }

    fn staging_leftovers(parent: &Path) -> Vec<String> {
        fs::read_dir(parent)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".xcloom-"))
            .collect()
    }

    #[test]
    fn assemble_from_refuses_non_xcarchive_targets_and_leaves_them_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().join("DD");
        write_info(
            &dd.join("Build/Products/Release-iphoneos/App.app/Info.plist"),
            &[("CFBundleExecutable", "App")],
        );

        // 1) A user directory whose name does not end in `.xcarchive`.
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("precious.txt"), b"keep me").unwrap();
        let err = assemble_and_stamp_archive(&assemble_opts(&docs, &dd))
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains(".xcarchive"), "{err:#}");
        assert_eq!(fs::read(docs.join("precious.txt")).unwrap(), b"keep me");

        // 2) Named `.xcarchive` but holding unrelated user files.
        let fake = tmp.path().join("Notes.xcarchive");
        fs::create_dir_all(&fake).unwrap();
        fs::write(fake.join("precious.txt"), b"keep me too").unwrap();
        let err = assemble_and_stamp_archive(&assemble_opts(&fake, &dd))
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("not an .xcarchive"), "{err:#}");
        assert_eq!(fs::read(fake.join("precious.txt")).unwrap(), b"keep me too");

        // 3) A plain file named `.xcarchive`.
        let file_target = tmp.path().join("File.xcarchive");
        fs::write(&file_target, b"file").unwrap();
        assert!(assemble_and_stamp_archive(&assemble_opts(&file_target, &dd)).is_err());
        assert_eq!(fs::read(&file_target).unwrap(), b"file");

        // 4) A symlink named `.xcarchive` pointing at a user directory.
        #[cfg(unix)]
        {
            let link = tmp.path().join("Link.xcarchive");
            std::os::unix::fs::symlink(&docs, &link).unwrap();
            assert!(assemble_and_stamp_archive(&assemble_opts(&link, &dd)).is_err());
            assert!(docs.join("precious.txt").is_file());
        }
        assert!(staging_leftovers(tmp.path()).is_empty());
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn failed_assembly_keeps_existing_xcarchive_intact_and_cleans_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("App.xcarchive");
        let mut meta = Dictionary::new();
        meta.insert("ArchiveVersion".into(), Value::Integer(2.into()));
        write_plist_with_format(
            &archive.join("Info.plist"),
            &{
                fs::create_dir_all(&archive).unwrap();
                meta
            },
            PlistFormat::Xml,
        )
        .unwrap();
        let old_app_plist = archive.join("Products/Applications/Old.app/Info.plist");
        write_info(&old_app_plist, &[("CFBundleVersion", "7")]);

        // DerivedData app whose executable is not a Mach-O: assembly fails after copying.
        let app = tmp
            .path()
            .join("DD/Build/Products/Release-iphoneos/App.app");
        write_info(&app.join("Info.plist"), &[("CFBundleExecutable", "App")]);
        fs::write(app.join("App"), b"definitely not a mach-o").unwrap();

        let res = assemble_and_stamp_archive(&assemble_opts(&archive, &tmp.path().join("DD")));
        assert!(res.is_err());
        assert_eq!(
            plist_string(&old_app_plist, "CFBundleVersion").as_deref(),
            Some("7")
        );
        assert!(archive.join("Info.plist").is_file());
        assert!(
            staging_leftovers(tmp.path()).is_empty(),
            "staging left behind: {:?}",
            staging_leftovers(tmp.path())
        );
    }

    #[test]
    fn stamp_covers_macos_contents_versioned_frameworks_nested_watch_and_dsym_plists() {
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("Mac.xcarchive");
        let mut app_props = Dictionary::new();
        app_props.insert("CFBundleVersion".into(), Value::String("1".into()));
        let mut arch_pl = Dictionary::new();
        arch_pl.insert("ApplicationProperties".into(), Value::Dictionary(app_props));
        fs::create_dir_all(&xc).unwrap();
        write_plist_with_format(&xc.join("Info.plist"), &arch_pl, PlistFormat::Xml).unwrap();

        let apps = xc.join("Products/Applications");
        let mac = apps.join("Mac.app");
        let mac_pl = mac.join("Contents/Info.plist");
        let appex_pl = mac.join("Contents/PlugIns/Share.appex/Contents/Info.plist");
        let xpc_pl = mac.join("Contents/XPCServices/Helper.xpc/Contents/Info.plist");
        let fw = mac.join("Contents/Frameworks/Kit.framework");
        let fw_pl = fw.join("Versions/A/Resources/Info.plist");
        let ios = apps.join("Phone.app");
        let ios_pl = ios.join("Info.plist");
        let watch_pl = ios.join("Watch/Wrist.app/Info.plist");
        let watch_ext_pl = ios.join("Watch/Wrist.app/PlugIns/WristExt.appex/Info.plist");
        let dsym_pl = xc.join("dSYMs/Mac.app.dSYM/Contents/Info.plist");
        for pl in [
            &mac_pl,
            &appex_pl,
            &xpc_pl,
            &fw_pl,
            &ios_pl,
            &watch_pl,
            &watch_ext_pl,
            &dsym_pl,
        ] {
            write_info(pl, &[("CFBundleVersion", "1"), ("AppBuildCommit", "old")]);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("A", fw.join("Versions/Current")).unwrap();
            std::os::unix::fs::symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
        }

        assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: xc.clone(),
            build_number: "913".into(),
            commit_sha: "abc123".into(),
            resign_identity: String::new(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "Mac".into(),
            platform: ApplePlatform::MacOs,
            allow_async_dsym: false,
            skip_resign: true,
            ..Default::default()
        })
        .unwrap();

        for pl in [
            &mac_pl,
            &appex_pl,
            &xpc_pl,
            &fw_pl,
            &ios_pl,
            &watch_pl,
            &watch_ext_pl,
            &dsym_pl,
        ] {
            assert_eq!(
                plist_string(pl, "CFBundleVersion").as_deref(),
                Some("913"),
                "{} not stamped",
                pl.display()
            );
            assert_eq!(
                plist_string(pl, "AppBuildCommit").as_deref(),
                Some("abc123")
            );
        }
    }

    /// Real toolchain fixtures (macOS): a linked executable plus its `dsymutil` dSYM, built once.
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    mod apple_toolchain {
        use super::*;
        use std::sync::OnceLock;

        pub struct ToolFixture {
            _dir: tempfile::TempDir,
            pub exe: PathBuf,
            pub dsym: PathBuf,
        }

        pub fn fixture() -> &'static ToolFixture {
            static FIX: OnceLock<ToolFixture> = OnceLock::new();
            FIX.get_or_init(|| {
                let dir = tempfile::tempdir().unwrap();
                let src = dir.path().join("main.c");
                fs::write(&src, "int main(void) { return 0; }\n").unwrap();
                let obj = dir.path().join("main.o");
                let exe = dir.path().join("App");
                let dsym = dir.path().join("App.app.dSYM");
                for args in [
                    vec![
                        "clang".into(),
                        "-g".into(),
                        "-c".into(),
                        src.display().to_string(),
                        "-o".into(),
                        obj.display().to_string(),
                    ],
                    vec![
                        "clang".into(),
                        obj.display().to_string(),
                        "-o".into(),
                        exe.display().to_string(),
                    ],
                    vec![
                        "dsymutil".into(),
                        exe.display().to_string(),
                        "-o".into(),
                        dsym.display().to_string(),
                    ],
                ] {
                    let st = Command::new("/usr/bin/xcrun").args(&args).status().unwrap();
                    assert!(st.success(), "xcrun {args:?}");
                }
                ToolFixture {
                    _dir: dir,
                    exe,
                    dsym,
                }
            })
        }

        #[test]
        fn successful_assembly_replaces_existing_xcarchive_and_stamps_dsym() {
            let fix = fixture();
            let tmp = tempfile::tempdir().unwrap();
            let products = tmp.path().join("DD/Build/Products/Release-iphoneos");
            let app = products.join("App.app");
            write_info(
                &app.join("Info.plist"),
                &[
                    ("CFBundleExecutable", "App"),
                    ("CFBundleIdentifier", "com.example.app"),
                    ("CFBundleVersion", "1"),
                ],
            );
            fs::copy(&fix.exe, app.join("App")).unwrap();
            let dsym_dst = products.join("App.app.dSYM");
            let st = Command::new("/bin/cp")
                .arg("-R")
                .arg(&fix.dsym)
                .arg(&dsym_dst)
                .status()
                .unwrap();
            assert!(st.success());

            let archive = tmp.path().join("App.xcarchive");
            let mut meta = Dictionary::new();
            meta.insert("ArchiveVersion".into(), Value::Integer(2.into()));
            fs::create_dir_all(&archive).unwrap();
            write_plist_with_format(&archive.join("Info.plist"), &meta, PlistFormat::Xml).unwrap();
            fs::write(archive.join("stale-marker"), b"old").unwrap();

            let res = assemble_and_stamp_archive(&assemble_opts(&archive, &tmp.path().join("DD")))
                .unwrap();
            assert!(res.async_dsym_handle.is_none());
            assert!(
                !archive.join("stale-marker").exists(),
                "old archive replaced"
            );
            let new_app_pl = archive.join("Products/Applications/App.app/Info.plist");
            assert_eq!(
                plist_string(&new_app_pl, "CFBundleVersion").as_deref(),
                Some("42")
            );
            assert_eq!(
                plist_string(
                    &archive.join("dSYMs/App.app.dSYM/Contents/Info.plist"),
                    "CFBundleVersion"
                )
                .as_deref(),
                Some("42")
            );
            assert!(staging_leftovers(tmp.path()).is_empty());
        }

        fn codesign_ok(args: &[&str], target: &Path) {
            let out = Command::new("/usr/bin/codesign")
                .args(args)
                .arg(target)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "codesign {args:?} {}: {}",
                target.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        /// DerivedData products of a signed iOS-layout app embedding a signed framework whose
        /// binary still has local symbols (what `xcodebuild build` leaves), like the swap stage.
        fn signed_products(dd: &Path) -> PathBuf {
            let fix = fixture();
            let products = dd.join("Build/Products/Release-iphoneos");
            let app = products.join("App.app");
            let fw = app.join("Frameworks/Kit.framework");
            write_info(
                &app.join("Info.plist"),
                &[
                    ("CFBundleExecutable", "App"),
                    ("CFBundleIdentifier", "com.example.app"),
                    ("CFBundleVersion", "5"),
                ],
            );
            write_info(
                &fw.join("Info.plist"),
                &[
                    ("CFBundleExecutable", "Kit"),
                    ("CFBundleIdentifier", "com.example.kit"),
                    ("CFBundleVersion", "5"),
                ],
            );
            fs::copy(&fix.exe, app.join("App")).unwrap();
            fs::copy(&fix.exe, fw.join("Kit")).unwrap();
            let st = Command::new("/bin/cp")
                .arg("-R")
                .arg(&fix.dsym)
                .arg(products.join("App.app.dSYM"))
                .status()
                .unwrap();
            assert!(st.success());
            codesign_ok(&["--force", "--sign", "-", "--timestamp=none"], &fw);
            codesign_ok(&["--force", "--sign", "-", "--timestamp=none"], &app);
            app
        }

        #[test]
        fn skip_resign_assembly_keeps_signed_products_byte_identical_and_valid() {
            let tmp = tempfile::tempdir().unwrap();
            let dd = tmp.path().join("DD");
            let src_app = signed_products(&dd);
            let archive = tmp.path().join("App.xcarchive");
            let mut opts = assemble_opts(&archive, &dd);
            opts.build_number = "5".into();
            opts.resign_identity = "Apple Development".into();
            assemble_and_stamp_archive(&opts).unwrap();
            let app = archive.join("Products/Applications/App.app");
            codesign_ok(&["--verify", "--deep", "--strict"], &app);
            for rel in ["App", "Frameworks/Kit.framework/Kit", "Info.plist"] {
                assert_eq!(
                    fs::read(app.join(rel)).unwrap(),
                    fs::read(src_app.join(rel)).unwrap(),
                    "--skip-resign must not modify sealed {rel}"
                );
            }
            assert_eq!(
                plist_string(&archive.join("Info.plist"), "Name").as_deref(),
                Some("App")
            );
        }

        #[test]
        fn skip_resign_refuses_to_restamp_sealed_bundles_and_changes_nothing() {
            let tmp = tempfile::tempdir().unwrap();
            let dd = tmp.path().join("DD");
            signed_products(&dd);
            let archive = tmp.path().join("App.xcarchive");
            let mut opts = assemble_opts(&archive, &dd);
            opts.build_number = "6".into();
            let err = format!(
                "{:#}",
                assemble_and_stamp_archive(&opts).expect_err("must be refused")
            );
            assert!(
                err.contains("--skip-resign") && err.contains("Kit.framework"),
                "{err}"
            );
            assert!(
                !archive.exists(),
                "a refused assembly must not create the archive"
            );
            assert!(staging_leftovers(tmp.path()).is_empty());

            // Stamp-only mode on an existing archive with signed bundles: refused before any write.
            opts.build_number = "5".into();
            assemble_and_stamp_archive(&opts).unwrap();
            let app = archive.join("Products/Applications/App.app");
            let before_archive_plist = fs::read(archive.join("Info.plist")).unwrap();
            let mut stamp_only = opts.clone();
            stamp_only.assemble_from_derived_data = None;
            stamp_only.build_number = "6".into();
            let err = format!(
                "{:#}",
                assemble_and_stamp_archive(&stamp_only).expect_err("must be refused")
            );
            assert!(err.contains("--skip-resign"), "{err}");
            assert_eq!(
                fs::read(archive.join("Info.plist")).unwrap(),
                before_archive_plist
            );
            assert_eq!(
                plist_string(&app.join("Info.plist"), "CFBundleVersion").as_deref(),
                Some("5")
            );
            codesign_ok(&["--verify", "--deep", "--strict"], &app);
        }

        #[test]
        fn stamp_then_adhoc_resign_keeps_macos_bundle_signature_valid() {
            let fix = fixture();
            let tmp = tempfile::tempdir().unwrap();
            let xc = tmp.path().join("Mac.xcarchive");
            let app = xc.join("Products/Applications/Mac.app");
            let exe_dir = app.join("Contents/MacOS");
            fs::create_dir_all(&exe_dir).unwrap();
            fs::copy(&fix.exe, exe_dir.join("Mac")).unwrap();
            let info = app.join("Contents/Info.plist");
            write_info(
                &info,
                &[
                    ("CFBundleExecutable", "Mac"),
                    ("CFBundleIdentifier", "com.example.mac"),
                    ("CFBundlePackageType", "APPL"),
                    ("CFBundleVersion", "1"),
                ],
            );
            let sign = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&app)
                .output()
                .unwrap();
            assert!(
                sign.status.success(),
                "{}",
                String::from_utf8_lossy(&sign.stderr)
            );

            assemble_and_stamp_archive(&AssembleArchiveOptions {
                archive_path: xc.clone(),
                build_number: "77".into(),
                commit_sha: "abc".into(),
                resign_identity: "-".into(),
                assemble_from_derived_data: None,
                configuration: "Release".into(),
                scheme: "Mac".into(),
                platform: ApplePlatform::MacOs,
                allow_async_dsym: false,
                skip_resign: false,
                ..Default::default()
            })
            .unwrap();

            assert_eq!(
                plist_string(&info, "CFBundleVersion").as_deref(),
                Some("77")
            );
            // The signature must seal the stamped Info.plist (stamp happened before re-sign).
            let verify = Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&app)
                .output()
                .unwrap();
            assert!(
                verify.status.success(),
                "{}",
                String::from_utf8_lossy(&verify.stderr)
            );
        }

        #[test]
        fn extra_app_info_plist_defaults_applied_before_signing_keeps_signature_valid() {
            let fix = fixture();
            let tmp = tempfile::tempdir().unwrap();
            let xc = tmp.path().join("SdkMeta.xcarchive");
            let app = xc.join("Products/Applications/SdkMeta.app");
            let exe_dir = app.join("Contents/MacOS");
            fs::create_dir_all(&exe_dir).unwrap();
            fs::copy(&fix.exe, exe_dir.join("SdkMeta")).unwrap();
            let info = app.join("Contents/Info.plist");
            write_info(
                &info,
                &[
                    ("CFBundleExecutable", "SdkMeta"),
                    ("CFBundleIdentifier", "com.example.sdkmeta"),
                    ("CFBundlePackageType", "APPL"),
                    ("CFBundleVersion", "1"),
                    ("DTXcodeBuild", "EXISTING"),
                ],
            );
            let sign = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&app)
                .output()
                .unwrap();
            assert!(
                sign.status.success(),
                "{}",
                String::from_utf8_lossy(&sign.stderr)
            );

            let mut dt_defaults = BTreeMap::new();
            dt_defaults.insert("DTPlatformVersion".into(), "27.1".into());
            dt_defaults.insert("DTXcodeBuild".into(), "SHOULD_NOT_OVERWRITE".into());

            // With skip_resign=true, filling missing DT keys on a sealed bundle must be refused
            // before writing anything (never silently breaking the signature).
            let err = assemble_and_stamp_archive(&AssembleArchiveOptions {
                archive_path: xc.clone(),
                build_number: "1".into(),
                commit_sha: String::new(),
                resign_identity: "-".into(),
                assemble_from_derived_data: None,
                configuration: "Release".into(),
                scheme: "SdkMeta".into(),
                platform: ApplePlatform::MacOs,
                allow_async_dsym: false,
                skip_resign: true,
                extra_app_info_plist_defaults: dt_defaults.clone(),
                ..Default::default()
            })
            .unwrap_err();
            assert!(err.to_string().contains("--skip-resign"), "got: {err}");
            assert_eq!(plist_string(&info, "DTPlatformVersion"), None);

            // With skip_resign=false, missing DTPlatformVersion is written BEFORE codesign seals
            // the bundle, existing DTXcodeBuild is preserved, and `codesign --verify` passes.
            assemble_and_stamp_archive(&AssembleArchiveOptions {
                archive_path: xc.clone(),
                build_number: "1".into(),
                commit_sha: String::new(),
                resign_identity: "-".into(),
                assemble_from_derived_data: None,
                configuration: "Release".into(),
                scheme: "SdkMeta".into(),
                platform: ApplePlatform::MacOs,
                allow_async_dsym: false,
                skip_resign: false,
                extra_app_info_plist_defaults: dt_defaults,
                ..Default::default()
            })
            .unwrap();

            assert_eq!(
                plist_string(&info, "DTPlatformVersion").as_deref(),
                Some("27.1")
            );
            assert_eq!(
                plist_string(&info, "DTXcodeBuild").as_deref(),
                Some("EXISTING")
            );
            let verify = Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&app)
                .output()
                .unwrap();
            assert!(
                verify.status.success(),
                "codesign --verify must pass after extra_app_info_plist_defaults: {}",
                String::from_utf8_lossy(&verify.stderr)
            );
        }
    }

    #[test]
    fn direct_archive_info_plist_uses_whole_second_rfc3339_date_and_preserves_scheme_name() {
        let tmp = tempfile::tempdir().unwrap();
        let products = tmp.path().join("Products/Release-iphonesimulator");
        let app = products.join("TwoFold.app");
        fs::create_dir_all(&app).unwrap();
        let mut minimal_macho = Vec::with_capacity(56);
        minimal_macho.extend_from_slice(&0xfeed_facf_u32.to_le_bytes()); // MH_MAGIC_64
        minimal_macho.extend_from_slice(&0x0100_000c_u32.to_le_bytes()); // CPU_TYPE_ARM64
        minimal_macho.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
        minimal_macho.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        minimal_macho.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1 (LC_UUID)
        minimal_macho.extend_from_slice(&24u32.to_le_bytes()); // sizeofcmds
        minimal_macho.extend_from_slice(&0u32.to_le_bytes()); // flags
        minimal_macho.extend_from_slice(&0u32.to_le_bytes()); // reserved
        minimal_macho.extend_from_slice(&0x1b_u32.to_le_bytes()); // LC_UUID
        minimal_macho.extend_from_slice(&24u32.to_le_bytes()); // cmdsize
        minimal_macho.extend_from_slice(&[0x11u8; 16]); // uuid
        fs::write(app.join("TwoFold"), &minimal_macho).unwrap();
        let dsym_dwarf = products.join("TwoFold.app.dSYM/Contents/Resources/DWARF");
        fs::create_dir_all(&dsym_dwarf).unwrap();
        fs::write(dsym_dwarf.join("TwoFold"), &minimal_macho).unwrap();
        write_info(
            &products.join("TwoFold.app.dSYM/Contents/Info.plist"),
            &[(
                "CFBundleIdentifier",
                "com.apple.xcode.dsym.io.xcloom.twofold",
            )],
        );

        let mut app_pl = Dictionary::new();
        app_pl.insert("CFBundleExecutable".into(), Value::String("TwoFold".into()));
        app_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("io.xcloom.twofold".into()),
        );
        app_pl.insert(
            "CFBundleShortVersionString".into(),
            Value::String("1.0".into()),
        );
        app_pl.insert("CFBundleVersion".into(), Value::String("42".into()));
        write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

        let archive_path = tmp.path().join("Halves.xcarchive");
        assemble_and_stamp_archive_from_products(
            &AssembleArchiveOptions {
                archive_path: archive_path.clone(),
                build_number: "42".into(),
                commit_sha: "abc123def".into(),
                resign_identity: String::new(),
                assemble_from_derived_data: None,
                configuration: "Release".into(),
                scheme: "Halves".into(),
                platform: ApplePlatform::IosSimulator,
                allow_async_dsym: false,
                skip_resign: true,
                ..Default::default()
            },
            &products,
            None,
        )
        .unwrap();

        let info_plist = archive_path.join("Info.plist");
        let xml = fs::read_to_string(&info_plist).unwrap();
        let date_start = xml
            .find("<date>")
            .expect("Info.plist must contain <date> element")
            + "<date>".len();
        let date_end = date_start
            + xml[date_start..]
                .find("</date>")
                .expect("Info.plist must close </date>");
        let date_str = &xml[date_start..date_end];
        assert!(
            !date_str.contains('.'),
            "Apple XML plist <date> MUST NOT contain fractional seconds: got '{date_str}'"
        );
        assert!(
            date_str.ends_with('Z') && date_str.len() == 20,
            "expected strict RFC3339 whole-second UTC timestamp YYYY-MM-DDTHH:MM:SSZ, got '{date_str}'"
        );

        let parsed = Value::from_file(&info_plist).expect("Info.plist must parse via plist crate");
        let dict = parsed.as_dictionary().expect("root plist dictionary");
        assert_eq!(
            dict.get("SchemeName").and_then(Value::as_string),
            Some("Halves"),
            "SchemeName must record the resolved scheme ('Halves'), not target/product name ('TwoFold')"
        );
        assert_eq!(dict.get("Name").and_then(Value::as_string), Some("Halves"));

        #[cfg(target_os = "macos")]
        {
            let lint = Command::new("/usr/bin/plutil")
                .args(["-lint"])
                .arg(&info_plist)
                .output()
                .expect("running /usr/bin/plutil -lint");
            assert!(
                lint.status.success(),
                "plutil -lint rejected {}: {}\n{}",
                info_plist.display(),
                String::from_utf8_lossy(&lint.stdout),
                String::from_utf8_lossy(&lint.stderr)
            );
        }
    }

    #[test]
    fn assemble_and_stamp_archive_stamps_custom_commit_plist_key() {
        let tmp = tempfile::tempdir().unwrap();
        let products = tmp.path().join("Build/Products/Release-iphoneos");
        let app = products.join("Demo.app");
        fs::create_dir_all(&app).unwrap();
        let mut app_pl = plist::Dictionary::new();
        app_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.demo".into()),
        );
        app_pl.insert("CFBundleExecutable".into(), Value::String("Demo".into()));
        app_pl.insert(
            "CFBundleShortVersionString".into(),
            Value::String("1.0".into()),
        );
        app_pl.insert("CFBundleVersion".into(), Value::String("1".into()));
        write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

        let archive_path = tmp.path().join("Demo.xcarchive");
        assemble_and_stamp_archive_from_products(
            &AssembleArchiveOptions {
                archive_path: archive_path.clone(),
                build_number: "99".into(),
                commit_sha: "deadbeef1234567890".into(),
                configuration: "Release".into(),
                scheme: "Demo".into(),
                platform: ApplePlatform::Ios,
                skip_resign: true,
                commit_plist_key: Some("XCLoomCommitSHA".into()),
                ..Default::default()
            },
            &products,
            None,
        )
        .unwrap();

        let stamped =
            Value::from_file(archive_path.join("Products/Applications/Demo.app/Info.plist"))
                .unwrap();
        let dict = stamped.as_dictionary().unwrap();
        assert_eq!(
            dict.get("CFBundleVersion").and_then(Value::as_string),
            Some("99")
        );
        assert_eq!(
            dict.get("XCLoomCommitSHA").and_then(Value::as_string),
            Some("deadbeef1234567890"),
            "custom commit_plist_key must be stamped with commit SHA"
        );
    }
}
