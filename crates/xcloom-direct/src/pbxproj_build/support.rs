use super::{display_rel, ResolvedPbxTarget};
use crate::sandbox::scrub_repo_code_env;
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use xcloom_core::config::{home_dir, ApplePlatform};
use xcloom_core::process_guard::WaitLimits;
use xcloom_core::toolchain::{
    default_platform_id_for_name, parse_swift_compiler_version, SdkManifest,
};

pub fn env_file(var: &str) -> Option<PathBuf> {
    let val = env::var(var).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

pub fn candidate_toolchain_bin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(path_os) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_os));
    }
    let home = home_dir();
    dirs.push(home.join(".local/share/swiftly/bin"));
    dirs.push(home.join(".swiftly/bin"));
    for fixed in [
        "/opt/llvm/bin",
        "/opt/swift/usr/bin",
        "/usr/share/swift/usr/bin",
        "/usr/local/bin",
        "/usr/bin",
    ] {
        dirs.push(PathBuf::from(fixed));
    }
    dirs
}

pub fn find_executable(names: &[&str], dirs: &[PathBuf]) -> Option<PathBuf> {
    for name in names {
        for dir in dirs {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn query_first_line(bin: &Path, args: &[&str]) -> Option<String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant, SystemTime};

    const CACHE_TTL: Duration = Duration::from_secs(10);
    const CACHE_MAX_ENTRIES: usize = 64;
    type Key = (
        PathBuf,
        Option<SystemTime>,
        u64,
        Vec<String>,
        Option<String>,
    );
    type Val = (Instant, Option<String>);
    static CACHE: OnceLock<Mutex<HashMap<Key, Val>>> = OnceLock::new();

    let meta = fs::metadata(bin).ok();
    let cache_key = meta.map(|m| {
        (
            bin.to_path_buf(),
            m.modified().ok(),
            m.len(),
            args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
            env::var("DEVELOPER_DIR").ok(),
        )
    });
    if let Some(ref key) = cache_key {
        let map = CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((at, cached)) = map.get(key)
            && at.elapsed() < CACHE_TTL
        {
            return cached.clone();
        }
    }

    let out = Command::new(bin).args(args).output().ok()?;
    let text = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let result = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToString::to_string);
    if let Some(key) = cache_key {
        let mut map = CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= CACHE_MAX_ENTRIES {
            map.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if map.len() >= CACHE_MAX_ENTRIES {
                map.clear();
            }
        }
        map.insert(key, (Instant::now(), result.clone()));
    }
    result
}

// --- Pure-Rust `.xcstrings` (Xcode 15+ String Catalog) Compiler ---

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledStringCatalog {
    pub table_name: String,
    pub source_language: String,
    /// Map of `<lang>` -> rendered UTF-8 `.strings` file contents.
    pub strings_by_language: BTreeMap<String, String>,
    /// Map of `<lang>` -> XML `.stringsdict` plist bytes for pluralized strings.
    pub stringsdict_by_language: BTreeMap<String, Vec<u8>>,
}

pub fn compile_xcstrings_json(table_name: &str, raw_json: &str) -> Result<CompiledStringCatalog> {
    let root: serde_json::Value = serde_json::from_str(raw_json)
        .with_context(|| format!("parsing String Catalog JSON for table '{table_name}'"))?;
    let source_language = root
        .get("sourceLanguage")
        .and_then(|v| v.as_str())
        .unwrap_or("en")
        .trim()
        .to_string();

    let mut per_lang_pairs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut per_lang_plurals: BTreeMap<String, Dictionary> = BTreeMap::new();

    if let Some(strings_obj) = root.get("strings").and_then(|v| v.as_object()) {
        // `serde_json::Map` preserves order or BTreeMap; sort keys explicitly for deterministic builds.
        let mut keys: Vec<&String> = strings_obj.keys().collect();
        keys.sort();

        for key in keys {
            let entry = &strings_obj[key];
            let should_translate = entry
                .get("shouldTranslate")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);

            let localizations = entry.get("localizations").and_then(|v| v.as_object());
            let mut source_handled = false;

            if let Some(locs) = localizations {
                let mut langs: Vec<&String> = locs.keys().collect();
                langs.sort();
                for lang in langs {
                    if !should_translate && lang.as_str() != source_language {
                        continue;
                    }
                    let loc_val = &locs[lang];
                    if let Some(val_str) = loc_val
                        .get("stringUnit")
                        .and_then(|u| u.get("value"))
                        .and_then(|v| v.as_str())
                    {
                        per_lang_pairs
                            .entry(lang.clone())
                            .or_default()
                            .push((key.clone(), val_str.to_string()));
                        if lang.as_str() == source_language {
                            source_handled = true;
                        }
                    }

                    if let Some(plural_obj) = loc_val
                        .get("variations")
                        .and_then(|v| v.get("plural"))
                        .and_then(|p| p.as_object())
                    {
                        let mut rule_dict = Dictionary::new();
                        rule_dict.insert(
                            "NSStringFormatSpecTypeKey".into(),
                            PlistValue::String("NSStringPluralRuleType".into()),
                        );
                        rule_dict.insert(
                            "NSStringFormatValueTypeKey".into(),
                            PlistValue::String("lld".into()),
                        );
                        for (plural_cat, cat_node) in plural_obj {
                            if let Some(v) = cat_node
                                .get("stringUnit")
                                .and_then(|u| u.get("value"))
                                .and_then(|v| v.as_str())
                            {
                                rule_dict
                                    .insert(plural_cat.clone(), PlistValue::String(v.to_string()));
                            }
                        }
                        let mut key_dict = Dictionary::new();
                        key_dict.insert(
                            "NSStringLocalizedFormatKey".into(),
                            PlistValue::String("%#@value@".into()),
                        );
                        key_dict.insert("value".into(), PlistValue::Dictionary(rule_dict));
                        per_lang_plurals
                            .entry(lang.clone())
                            .or_default()
                            .insert(key.clone(), PlistValue::Dictionary(key_dict));
                        if lang.as_str() == source_language {
                            source_handled = true;
                        }
                    }
                }
            }

            if !source_handled && !key.is_empty() {
                per_lang_pairs
                    .entry(source_language.clone())
                    .or_default()
                    .push((key.clone(), key.clone()));
            }
        }
    }

    let mut strings_by_language = BTreeMap::new();
    for (lang, pairs) in per_lang_pairs {
        let mut rendered = String::new();
        for (k, v) in pairs {
            rendered.push('"');
            rendered.push_str(&escape_strings_literal(&k));
            rendered.push_str("\" = \"");
            rendered.push_str(&escape_strings_literal(&v));
            rendered.push_str("\";\n");
        }
        strings_by_language.insert(lang, rendered);
    }

    let mut stringsdict_by_language = BTreeMap::new();
    for (lang, dict) in per_lang_plurals {
        let mut xml = Vec::new();
        PlistValue::Dictionary(dict).to_writer_xml(&mut xml)?;
        stringsdict_by_language.insert(lang, xml);
    }

    Ok(CompiledStringCatalog {
        table_name: table_name.to_string(),
        source_language,
        strings_by_language,
        stringsdict_by_language,
    })
}

/// Compile an Xcode `.xcstrings` String Catalog file directly into `<bundle_dir>/<lang>.lproj/<Table>.strings`
/// (and `<Table>.stringsdict` when plural rules exist) in pure Rust.
pub fn compile_xcstrings_to_lproj(
    xcstrings_path: &Path,
    bundle_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let table_name = xcstrings_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Localizable");
    ensure_safe_bundle_leaf_name(table_name, "xcstrings table name")?;
    let raw = fs::read_to_string(xcstrings_path)
        .with_context(|| format!("reading {}", xcstrings_path.display()))?;
    let catalog = compile_xcstrings_json(table_name, &raw)?;

    let mut written = Vec::new();
    for (lang, content) in &catalog.strings_by_language {
        ensure_safe_bundle_leaf_name(lang, "xcstrings language identifier")?;
        let lproj = bundle_dir.join(format!("{lang}.lproj"));
        fs::create_dir_all(&lproj)?;
        let out_file = lproj.join(format!("{}.strings", catalog.table_name));
        fs::write(&out_file, content.as_bytes())
            .with_context(|| format!("writing {}", out_file.display()))?;
        written.push(out_file);
    }
    for (lang, xml_bytes) in &catalog.stringsdict_by_language {
        ensure_safe_bundle_leaf_name(lang, "xcstrings plural language identifier")?;
        let lproj = bundle_dir.join(format!("{lang}.lproj"));
        fs::create_dir_all(&lproj)?;
        let out_file = lproj.join(format!("{}.stringsdict", catalog.table_name));
        fs::write(&out_file, xml_bytes)
            .with_context(|| format!("writing {}", out_file.display()))?;
        written.push(out_file);
    }
    Ok(written)
}

pub fn ensure_safe_bundle_leaf_name(name: &str, label: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        bail!("unsafe {label}: '{name}'");
    }
    Ok(())
}

/// Ensure `path` itself stays strictly inside `source_root` (checking lexical `..` segments and
/// canonicalizing `path` if it exists) WITHOUT walking descendant entries under `path`.
///
/// Used by bounded recursive directory walkers (such as `HEADER_SEARCH_PATHS` `/**`) that handle
/// symlinks and excluded folders (`.git`, `Pods`, `node_modules`, `build`, `DerivedData`) directly
/// in one pass.
pub fn ensure_single_path_confined_to_source_root(
    path: &Path,
    source_root: &Path,
    label: &str,
) -> Result<Option<PathBuf>> {
    let mut lex_root = Vec::new();
    for comp in source_root.components() {
        lex_root.push(comp);
    }
    let mut lex_stack = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if lex_stack.pop().is_none() {
                    bail!("{label} escapes source_root via '..': {}", path.display());
                }
            }
            other => lex_stack.push(other),
        }
    }
    let canon_root = fs::canonicalize(source_root).ok();
    if lex_stack.len() < lex_root.len() || lex_stack[..lex_root.len()] != lex_root[..] {
        if let Some(ref cr) = canon_root {
            if let Ok(canon_target) = fs::canonicalize(path) {
                if !canon_target.starts_with(cr) {
                    bail!(
                        "{label} '{}' resolves outside source_root '{}'",
                        path.display(),
                        cr.display()
                    );
                }
            } else {
                // Handle non-existent (e.g. build-generated) files whose parent traverses a host
                // symlink such as `/var` -> `/private/var` on macOS while `source_root` is already
                // canonicalized: canonicalize the deepest existing ancestor of the lexically
                // normalized path and verify the reconstructed target stays inside `canon_root`.
                let lex_path: PathBuf = lex_stack.iter().collect();
                let mut cur = lex_path.as_path();
                let mut tail_rev: Vec<&std::ffi::OsStr> = Vec::new();
                let mut resolved_nonexistent = None;
                while let Some(parent) = cur.parent() {
                    if let Some(name) = cur.file_name() {
                        tail_rev.push(name);
                    }
                    if let Ok(canon_anc) = fs::canonicalize(parent) {
                        let mut cand = canon_anc;
                        for part in tail_rev.iter().rev() {
                            cand.push(part);
                        }
                        resolved_nonexistent = Some(cand);
                        break;
                    }
                    cur = parent;
                }
                match resolved_nonexistent {
                    Some(cand) if cand.starts_with(cr) => {}
                    _ => bail!(
                        "{label} '{}' escapes source_root '{}'",
                        path.display(),
                        source_root.display()
                    ),
                }
            }
        } else {
            bail!(
                "{label} '{}' escapes source_root '{}'",
                path.display(),
                source_root.display()
            );
        }
    }
    if let Some(ref cr) = canon_root
        && fs::symlink_metadata(path).is_ok()
    {
        let canon = fs::canonicalize(path).with_context(|| {
            format!(
                "resolving {label} path '{}' within source_root",
                path.display()
            )
        })?;
        if !canon.starts_with(cr) {
            bail!(
                "{label} '{}' resolves outside source_root '{}' (resolved: '{}')",
                path.display(),
                cr.display(),
                canon.display()
            );
        }
    }
    Ok(canon_root)
}

/// Ensure a project-referenced path (and any symlink inside it) stays strictly inside `source_root`
/// so untrusted multi-tenant `.xcodeproj` builds can never exfiltrate host secrets into `.ipa` bundles.
pub fn ensure_path_confined_to_source_root(
    path: &Path,
    source_root: &Path,
    label: &str,
) -> Result<()> {
    let canon_root = ensure_single_path_confined_to_source_root(path, source_root, label)?;
    if let Some(cr) = canon_root {
        verify_tree_symlinks_confined_with(path, &cr, label, is_skipped_scratch_or_vcs_dir_name)?;
    }
    Ok(())
}

/// Ensure a bundle resource path copied into `.app` (and any non-VCS symlink inside it) stays
/// strictly inside `source_root`. Only skips [`XCODE_BUILTIN_COPY_EXCLUDES`] so escaping symlinks
/// inside copied directories such as `node_modules`, `.build`, `.swiftpm`, or `DerivedData` fail closed.
pub fn ensure_bundle_resource_confined_to_source_root(
    path: &Path,
    source_root: &Path,
    label: &str,
) -> Result<()> {
    let canon_root = ensure_single_path_confined_to_source_root(path, source_root, label)?;
    if let Some(cr) = canon_root {
        verify_tree_symlinks_confined_with(path, &cr, label, is_xcode_builtin_copy_excluded_name)?;
    }
    Ok(())
}

/// Exact VCS and Finder entries excluded by Xcode `CpResource` (`builtin-copy -exclude ...`).
pub(crate) const XCODE_BUILTIN_COPY_EXCLUDES: &[&str] =
    &[".DS_Store", "CVS", ".svn", ".git", ".hg"];

/// True iff `name` is one of Xcode's 5 `builtin-copy` VCS/Finder exclusions.
pub(crate) fn is_xcode_builtin_copy_excluded_name(name: &str) -> bool {
    XCODE_BUILTIN_COPY_EXCLUDES.contains(&name)
}

/// Scratch, VCS, and package-manager directories that must never be walked as
/// user sources/resources/headers or fail local-package confinement when
/// symlinked to an external build volume (e.g. `Packages/<Pkg>/.build -> /Volumes/...`).
pub(crate) fn is_skipped_scratch_or_vcs_dir_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".build")
        || name.eq_ignore_ascii_case(".swiftpm")
        || name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("DerivedData")
        || name.eq_ignore_ascii_case("node_modules")
}

pub(super) fn verify_tree_symlinks_confined_with(
    path: &Path,
    canon_root: &Path,
    label: &str,
    skip_entry: fn(&str) -> bool,
) -> Result<()> {
    let Ok(smeta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    let canon = fs::canonicalize(path).with_context(|| {
        format!(
            "resolving {label} path '{}' within source_root",
            path.display()
        )
    })?;
    if !canon.starts_with(canon_root) {
        bail!(
            "{label} '{}' resolves outside source_root '{}' (resolved: '{}')",
            path.display(),
            canon_root.display(),
            canon.display()
        );
    }
    if smeta.is_dir() && !smeta.file_type().is_symlink() {
        for entry in fs::read_dir(path)?.flatten() {
            let child = entry.path();
            if child
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(skip_entry)
            {
                continue;
            }
            verify_tree_symlinks_confined_with(&child, canon_root, label, skip_entry)?;
        }
    }
    Ok(())
}

pub(super) fn escape_strings_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

// --- Headless Linux iOS Build Driver (Mode A: SwiftPM + Mode B: `.xcodeproj` + Mode C: `project.yml`) ---

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxProjectKind {
    #[default]
    Auto,
    SwiftPackage,
    XcodeProj,
    XcWorkspace,
    XcodeGen,
}

/// Deterministic SHA-256 toolchain domain digest covering `(swift_version, clang_version,
/// sdk_version, sdk_build_version, triple)` included in every Clang and Swift object cache key.
pub fn compute_object_cache_toolchain_digest(
    swift_version: &str,
    clang_version: &str,
    sdk_version: &str,
    sdk_build_version: &str,
    triple: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-toolchain-domain-v9\0");
    for field in [
        swift_version,
        clang_version,
        sdk_version,
        sdk_build_version,
        triple,
    ] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().into()
}

pub fn load_or_synthesize_sdk_manifest(sdk_path: &Path, fallback_ver: &str) -> Result<SdkManifest> {
    if SdkManifest::manifest_path(sdk_path).is_file()
        || sdk_path.join("SDKSettings.json").is_file()
        || sdk_path.join("SDKSettings.plist").is_file()
    {
        return SdkManifest::load_or_probe(sdk_path);
    }
    Ok(serde_json::from_value(serde_json::json!({
        "platform": "iphoneos",
        "canonical_name": format!("iphoneos{fallback_ver}"),
        "sdk_version": fallback_ver,
        "default_deployment_target": ApplePlatform::Ios.fallback_min_os(),
        "build_version_platform_id": default_platform_id_for_name("iphoneos"),
    }))
    .expect("synthesize fallback SdkManifest"))
}

pub fn verify_host_swift_sdk_compatibility(
    manifest: &SdkManifest,
    swift_version_raw: Option<&str>,
) -> Result<Vec<String>> {
    let Some(raw) = swift_version_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let normalized = if raw.starts_with("Swift ") && !raw.starts_with("Swift version ") {
        format!("Swift version {}", &raw["Swift ".len()..])
    } else {
        raw.to_string()
    };
    if parse_swift_compiler_version(&normalized).is_ok()
        || manifest.swift_interface_compiler_version.is_some()
    {
        manifest.check_host_swift_compatibility(&normalized)
    } else {
        Ok(Vec::new())
    }
}

pub(super) fn sdk_settings_declares_explicit_deployment_target(sdk_path: &Path) -> bool {
    if let Ok(raw) = fs::read_to_string(sdk_path.join("SDKSettings.json"))
        && (raw.contains("DefaultDeploymentTarget")
            || raw.contains("MinimumDeploymentTarget")
            || raw.contains("IPHONEOS_DEPLOYMENT_TARGET"))
    {
        return true;
    }
    sdk_path.join("SDKSettings.plist").is_file()
}

pub fn resolve_effective_ios_deployment_target(
    sdk_manifest: &SdkManifest,
    sdk_path: &Path,
    _had_preexisting_manifest: bool,
    cli_override: Option<&str>,
    repo_min_dt: Option<&str>,
    target_explicit_dt: Option<&str>,
) -> Result<String> {
    for candidate in [cli_override, repo_min_dt, target_explicit_dt]
        .into_iter()
        .flatten()
    {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            return sdk_manifest.resolve_deployment_target(Some(trimmed));
        }
    }
    if sdk_settings_declares_explicit_deployment_target(sdk_path)
        || sdk_manifest.dt_xcode.is_some()
        || !sdk_manifest.sdk_build_version.is_empty()
    {
        sdk_manifest.resolve_deployment_target(None)
    } else {
        let fb = sdk_manifest.apple_platform()?.fallback_min_os();
        sdk_manifest
            .resolve_deployment_target(Some(fb))
            .or_else(|_| sdk_manifest.resolve_deployment_target(None))
    }
}

/// On non-macOS hosts (`Linux`), `swiftc`'s default `-resource-dir` (`<toolchain>/usr/lib/swift`)
/// contains Linux's `os/object.h` (shadowing `<iPhoneOS.sdk>/usr/include/os/object.h`) and lacks
/// Darwin `SwiftShims` (`<iPhoneOS.sdk>/usr/lib/swift/shims`). Stage `<work_root>/darwin-swift-rdir`
/// combining `<sdk>/usr/lib/swift/*` with the host toolchain's Clang builtin resource directory.
pub fn maybe_stage_host_darwin_swift_resource_dir(
    work_root: &Path,
    sdk_path: &Path,
    toolchain_bins: &[Option<&Path>],
) -> Result<Option<PathBuf>> {
    if env::consts::OS == "macos" {
        return Ok(None);
    }
    stage_darwin_swift_resource_dir(work_root, sdk_path, toolchain_bins)
}

pub fn stage_darwin_swift_resource_dir(
    work_root: &Path,
    sdk_path: &Path,
    toolchain_bins: &[Option<&Path>],
) -> Result<Option<PathBuf>> {
    if !sdk_path.join("usr/lib/swift/shims").is_dir() {
        return Ok(None);
    }
    let canon_sdk = fs::canonicalize(sdk_path).unwrap_or_else(|_| sdk_path.to_path_buf());
    let sdk_swift_dir = canon_sdk.join("usr/lib/swift");
    let rdir = work_root.join("darwin-swift-rdir");
    fs::create_dir_all(&rdir).with_context(|| {
        format!(
            "creating staged Darwin Swift resource directory {}",
            rdir.display()
        )
    })?;

    let mut entries: Vec<_> = fs::read_dir(&sdk_swift_dir)
        .with_context(|| format!("reading {}", sdk_swift_dir.display()))?
        .flatten()
        .map(|e| e.file_name())
        .collect();
    entries.sort();

    for entry_name in entries {
        let src = sdk_swift_dir.join(&entry_name);
        let dst = rdir.join(&entry_name);
        remove_existing_entry_or_symlink(&dst)?;
        create_fs_symlink(&src, &dst)?;
    }

    let clang_dst = rdir.join("clang");
    if !clang_dst.is_dir()
        && let Some(clang_res_dir) = find_toolchain_clang_resource_dir(toolchain_bins)
    {
        remove_existing_entry_or_symlink(&clang_dst)?;
        create_fs_symlink(&clang_res_dir, &clang_dst)?;
    }

    Ok(Some(rdir))
}

pub fn find_toolchain_clang_resource_dir(toolchain_bins: &[Option<&Path>]) -> Option<PathBuf> {
    for bin in toolchain_bins.iter().flatten() {
        let mut candidate_bin_dirs = Vec::new();
        if let Some(parent) = bin.parent() {
            candidate_bin_dirs.push(parent.to_path_buf());
        }
        if let Ok(canon_bin) = fs::canonicalize(bin)
            && let Some(canon_parent) = canon_bin.parent()
        {
            let cp = canon_parent.to_path_buf();
            if !candidate_bin_dirs.contains(&cp) {
                candidate_bin_dirs.push(cp);
            }
        }
        for bin_dir in candidate_bin_dirs {
            let Some(usr_dir) = bin_dir.parent() else {
                continue;
            };
            let swift_clang = usr_dir.join("lib/swift/clang");
            if swift_clang.is_dir() {
                return Some(fs::canonicalize(&swift_clang).unwrap_or(swift_clang));
            }
            let lib_clang = usr_dir.join("lib/clang");
            if lib_clang.is_dir()
                && let Ok(rd) = fs::read_dir(&lib_clang)
            {
                let mut vers: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                vers.sort();
                if let Some(first_ver) = vers.into_iter().next() {
                    return Some(fs::canonicalize(&first_ver).unwrap_or(first_ver));
                }
            }
        }
    }
    None
}

pub(super) fn remove_existing_entry_or_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.is_file() {
            fs::remove_file(path)
                .with_context(|| format!("removing existing entry {}", path.display()))?;
        } else if meta.is_dir() {
            fs::remove_dir_all(path)
                .with_context(|| format!("removing existing directory {}", path.display()))?;
        }
    }
    Ok(())
}

pub fn create_fs_symlink(target: &Path, link: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).with_context(|| {
            format!(
                "creating symlink {} -> {}",
                link.display(),
                target.display()
            )
        })
    }
    #[cfg(windows)]
    {
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link).with_context(|| {
                format!(
                    "creating directory symlink {} -> {}",
                    link.display(),
                    target.display()
                )
            })
        } else {
            std::os::windows::fs::symlink_file(target, link).with_context(|| {
                format!(
                    "creating file symlink {} -> {}",
                    link.display(),
                    target.display()
                )
            })
        }
    }
}

// --- Mode B: Direct Native `.xcodeproj` (`project.pbxproj`) Compiler ---

pub(super) static NEXT_CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn unique_cache_tmp_path(cache_dir: &Path, key_hex: &str, suffix: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = NEXT_CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    cache_dir.join(format!(".{key_hex}.{pid}.{seq}.tmp.{suffix}"))
}

pub fn strip_untrusted_compiler_env(cmd: &mut Command) {
    scrub_repo_code_env(cmd);
}

/// Run a repository-influenced command on the host. The environment is always reduced to the
/// allowlist in [`crate::sandbox::is_safe_repo_code_env_key`]: signing passwords
/// (`XCLOOM_P12_PASSWORD`), tokens, and cloud credentials never reach `Package.swift`, macros,
/// or compilers, in trusted and untrusted builds alike.
pub fn run_checked_command_with_trust(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    step_label: &str,
    _allow_untrusted_plugins: bool,
) -> Result<()> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    strip_untrusted_compiler_env(&mut cmd);
    finish_checked_output(cmd, bin, step_label)
}

static ACTIVE_BUILD_CANCEL_STACK: std::sync::Mutex<Vec<xcloom_core::process_guard::CancelToken>> =
    std::sync::Mutex::new(Vec::new());

/// Scoped guard binding an explicit [`CancelToken`] to all `finish_checked_output*` compiler and
/// linker invocations during a single [`crate::build_macos_direct`] call (including Rayon worker
/// threads), without affecting unrelated subprocesses outside the direct build (such as `simctl`
/// cleanup commands).
pub(crate) struct DirectBuildCancelScope {
    active: bool,
}

impl DirectBuildCancelScope {
    pub(crate) fn enter(cancel: Option<xcloom_core::process_guard::CancelToken>) -> Self {
        if let Some(tok) = cancel {
            if let Ok(mut stack) = ACTIVE_BUILD_CANCEL_STACK.lock() {
                stack.push(tok);
            }
            Self { active: true }
        } else {
            Self { active: false }
        }
    }
}

impl Drop for DirectBuildCancelScope {
    fn drop(&mut self) {
        if self.active
            && let Ok(mut stack) = ACTIVE_BUILD_CANCEL_STACK.lock()
        {
            stack.pop();
        }
    }
}

fn active_build_wait_limits() -> WaitLimits {
    if let Ok(stack) = ACTIVE_BUILD_CANCEL_STACK.lock()
        && let Some(cancel) = stack.last().cloned()
    {
        return WaitLimits {
            cancel: Some(cancel),
            own_process_group: true,
            ..Default::default()
        };
    }
    WaitLimits::default()
}

pub fn finish_checked_output(cmd: Command, bin: &Path, step_label: &str) -> Result<()> {
    let limits = active_build_wait_limits();
    finish_checked_output_limited(cmd, bin, step_label, &limits).map(|_| ())
}

pub fn finish_checked_output_captured(
    cmd: Command,
    bin: &Path,
    step_label: &str,
) -> Result<String> {
    let limits = active_build_wait_limits();
    finish_checked_output_limited(cmd, bin, step_label, &limits)
}

/// Run `cmd` under `limits` (cancel token, process group, nice; see
/// [`xcloom_core::process_guard::WaitLimits`]), fail with its captured output when it exits
/// non-zero, and return the output otherwise. A canceled run fails with
/// [`xcloom_core::process_guard::Canceled`] in the error chain.
pub fn finish_checked_output_limited(
    mut cmd: Command,
    bin: &Path,
    step_label: &str,
    limits: &WaitLimits,
) -> Result<String> {
    // Capture stdout/stderr via atomic O_CLOEXEC regular files (never pipes): on macOS `pipe()` +
    // `fcntl(FD_CLOEXEC)` is non-atomic across threads, and Xcode tools like `actool` spawn
    // long-lived background daemons (`ibtoold`) that can inherit pipe write-ends and stall
    // `Command::output()` for 2-3 minutes after the child exits. With regular files, `status()`
    // returns the instant the child exits with zero pipe-EOF hangs.
    static OUT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = OUT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir();
    let out_path = tmp_dir.join(format!("xcloom-cmd-{}-{seq}.out", std::process::id()));
    let err_path = tmp_dir.join(format!("xcloom-cmd-{}-{seq}.err", std::process::id()));
    let out_file = fs::File::create(&out_path)?;
    let err_file = fs::File::create(&err_path)?;

    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(out_file))
        .stderr(std::process::Stdio::from(err_file));
    let status = match xcloom_core::process_guard::status_within(cmd, limits, step_label) {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_file(&out_path);
            let _ = fs::remove_file(&err_path);
            return Err(e).with_context(|| format!("running {step_label} ({})", bin.display()));
        }
    };
    let read_if_nonempty = |p: &Path| -> String {
        if fs::metadata(p).map(|m| m.len()).unwrap_or(0) == 0 {
            return String::new();
        }
        fs::read(p)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    let stderr = read_if_nonempty(&err_path);
    let stdout = read_if_nonempty(&out_path);
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(&err_path);
    if !status.success() {
        bail!(
            "{step_label} failed ({}):\n{}{}",
            xcloom_core::process_guard::exit_label(&status),
            stderr,
            stdout
        );
    }
    if stderr.is_empty() {
        Ok(stdout)
    } else if stdout.is_empty() {
        Ok(stderr)
    } else {
        Ok(format!("{stderr}\n{stdout}"))
    }
}

pub fn detect_sdk_version(sdk_dir: &Path, fallback_dir_name: &str) -> String {
    for settings_name in ["SDKSettings.json", "SDKSettings.plist"] {
        let p = sdk_dir.join(settings_name);
        if p.is_file() {
            if settings_name.ends_with(".json") {
                if let Ok(raw) = fs::read_to_string(&p)
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    && let Some(v) = val.get("Version").and_then(|v| v.as_str())
                    && !v.trim().is_empty()
                {
                    return v.trim().to_string();
                }
            } else if let Ok(val) = plist::Value::from_file(&p)
                && let Some(v) = val
                    .as_dictionary()
                    .and_then(|d| d.get("Version"))
                    .and_then(|v| v.as_string())
                && !v.trim().is_empty()
            {
                return v.trim().to_string();
            }
        }
    }

    let trimmed = fallback_dir_name.trim_end_matches(".sdk");
    let digits: String = trimmed
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        "18.0".to_string()
    } else {
        digits
    }
}

/// Link-time additions a product type requires, from Xcode's product-type specifications
/// ([`crate::product_spec`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProductLinkFlags {
    /// `LD_ENTRY_POINT` (`-e`): `_NSExtensionMain` for app extensions including ExtensionKit,
    /// `_WKExtensionMain`, `_TVExtensionMain`, `_XCExtensionMain`. Xcode applies it whether or
    /// not the sources declare `@main`; a SwiftUI `WidgetBundle` linked with the Swift `_main`
    /// entry crashes at launch in `_EXRunningExtension._shared`.
    pub entry_point: Option<String>,
    /// `PRODUCT_SPECIFIC_LDFLAGS` libraries (`-framework AppClip`, `-framework WatchKit`,
    /// `-lXcodeExtension`, ...) the target does not already link.
    pub libs: Vec<String>,
}

/// [`ProductLinkFlags`] for `target` on `platform`. An `LD_ENTRY_POINT` build setting overrides
/// the product type's default (empty disables it) and an `-e` already in `OTHER_LDFLAGS`
/// suppresses it, as in Xcode.
pub fn product_link_flags(
    target: &ResolvedPbxTarget,
    other_ldflags: &[String],
    platform: xcloom_core::config::ApplePlatform,
) -> ProductLinkFlags {
    let spec = crate::product_spec::resolve(&target.product_type, platform).unwrap_or_default();
    let explicit_e = other_ldflags
        .iter()
        .any(|f| f == "-e" || f.starts_with("-Wl,-e,"));
    let entry_point = if explicit_e {
        None
    } else {
        match target.build_settings.get("LD_ENTRY_POINT") {
            Some(v) => Some(v.trim().to_string()).filter(|v| !v.is_empty()),
            None => spec.entry_point().map(str::to_string),
        }
    };
    let linked = |name: &str| {
        target.system_frameworks.iter().any(|f| f == name)
            || target.weak_system_frameworks.iter().any(|f| f == name)
            || other_ldflags
                .windows(2)
                .any(|w| (w[0] == "-framework" || w[0] == "-weak_framework") && w[1] == name)
    };
    let mut libs: Vec<String> = Vec::new();
    let words = spec.product_ldflags();
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if (w == "-framework" || w == "-weak_framework") && i + 1 < words.len() {
            if !linked(&words[i + 1]) {
                libs.extend([w.clone(), words[i + 1].clone()]);
            }
            i += 2;
            continue;
        }
        if w.starts_with("-l") && w.len() > 2 && !other_ldflags.contains(w) {
            libs.push(w.clone());
        }
        i += 1;
    }
    if entry_point.as_deref() == Some("_NSExtensionMain") && !linked("Foundation") {
        libs.extend(["-framework".to_string(), "Foundation".to_string()]);
    }
    ProductLinkFlags { entry_point, libs }
}

fn split_flag_and_abs_path(arg: &str) -> Option<(&str, &str)> {
    if arg.starts_with('/') {
        return Some(("", arg));
    }
    if let Some(eq) = arg.find("=/") {
        return Some((&arg[..=eq], &arg[eq + 1..]));
    }
    for pfx in [
        "-iframeworkwithsysroot",
        "-iwithprefixbefore",
        "-isystem-after",
        "-iwithsysroot",
        "-iwithprefix",
        "-cxx-isystem",
        "-iframework",
        "-idirafter",
        "-isystem",
        "-iquote",
        "-include",
        "-imacros",
        "-I",
        "-F",
        "-L",
    ] {
        if let Some(rest) = arg.strip_prefix(pfx)
            && rest.starts_with('/')
        {
            return Some((pfx, rest));
        }
    }
    None
}

fn normalize_worktree_external_abs_path(path: &str) -> Option<String> {
    for (marker, repl) in [
        ("/direct-build/", "/^direct-build/"),
        ("/SourcePackages/checkouts/", "/^spm-checkouts/"),
        ("/SourcePackages/artifacts/", "/^spm-artifacts/"),
    ] {
        if let Some(pos) = path.find(marker) {
            return Some(format!("{repl}{}", &path[pos + marker.len()..]));
        }
    }
    None
}

fn is_path_prefix_boundary_before(s: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let before = &s[..start];
    let last = before.as_bytes()[before.len() - 1];
    matches!(
        last,
        b'=' | b':' | b',' | b' ' | b'\t' | b'"' | b'\'' | b'(' | b'@' | b';'
    ) || matches!(
        before,
        "-I" | "-F"
            | "-L"
            | "-B"
            | "-isystem"
            | "-isystem-after"
            | "-cxx-isystem"
            | "-idirafter"
            | "-iwithprefix"
            | "-iwithprefixbefore"
            | "-iwithsysroot"
            | "-iquote"
            | "-iframework"
            | "-iframeworkwithsysroot"
            | "-include"
            | "-imacros"
            | "-o"
    )
}

fn is_path_prefix_boundary_after(s: &str, end: usize) -> bool {
    if end >= s.len() {
        return true;
    }
    matches!(
        s.as_bytes()[end],
        b'/' | b':' | b',' | b'=' | b' ' | b'\t' | b'"' | b'\'' | b')' | b';'
    )
}

/// Strictly lexical, path-boundary-aware prefix replacement. Never calls `fs::canonicalize` and
/// never mangles sibling prefixes such as `/tmp/c` inside `/tmp/cache2/a`.
pub fn replace_path_prefix_lexically(input: &str, prefix: &str, token: &str) -> Option<String> {
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" || !input.contains(trimmed) {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut offset = 0usize;
    let mut matched = false;
    while let Some(rel_idx) = rest.find(trimmed) {
        let abs_start = offset + rel_idx;
        let abs_end = abs_start + trimmed.len();
        if is_path_prefix_boundary_before(input, abs_start)
            && is_path_prefix_boundary_after(input, abs_end)
        {
            out.push_str(&rest[..rel_idx]);
            out.push_str(token);
            rest = &rest[rel_idx + trimmed.len()..];
            offset = abs_end;
            matched = true;
        } else {
            let step = rest[rel_idx..]
                .chars()
                .next()
                .map(|c| rel_idx + c.len_utf8())
                .unwrap_or(rel_idx + 1);
            out.push_str(&rest[..step]);
            rest = &rest[step..];
            offset += step;
        }
    }
    if !matched {
        return None;
    }
    out.push_str(rest);
    Some(out)
}

fn normalize_managed_vfsoverlay_arg(arg: &str) -> Option<String> {
    for (prefix, replacement) in [
        ("-vfsoverlay=", "-vfsoverlay=@vfsoverlay"),
        ("-ivfsoverlay=", "-ivfsoverlay=@vfsoverlay"),
        ("-ivfsoverlay", "-ivfsoverlay@vfsoverlay"),
    ] {
        if let Some(val) = arg.strip_prefix(prefix)
            && !val.is_empty()
            && crate::direct_macos::is_xcloom_managed_vfsoverlay_path(val)
        {
            return Some(replacement.to_string());
        }
    }
    None
}

/// Pure zero-I/O cache-key argument normalizer using precomputed root alias lists (longest-first).
pub fn normalize_cache_key_arg_with_root_aliases(
    arg: &str,
    primary_aliases: &[String],
    secondary_aliases: &[String],
) -> String {
    if let Some(norm) = normalize_managed_vfsoverlay_arg(arg) {
        return norm;
    }
    for alias in primary_aliases {
        if let Some(norm) = replace_path_prefix_lexically(arg, alias, "/^src") {
            return norm;
        }
    }
    for alias in secondary_aliases {
        if let Some(norm) = replace_path_prefix_lexically(arg, alias, "/^repo") {
            return norm;
        }
    }
    if let Some((pfx, abs_path)) = split_flag_and_abs_path(arg)
        && let Some(norm_path) = normalize_worktree_external_abs_path(abs_path)
    {
        return format!("{pfx}{norm_path}");
    }
    arg.to_string()
}

pub fn normalize_cache_key_arg_with_roots(
    arg: &str,
    primary_root: &Path,
    secondary_root: Option<&Path>,
) -> String {
    if let Some(norm) = normalize_managed_vfsoverlay_arg(arg) {
        return norm;
    }
    let try_replace_root = |input: &str, root: &Path, token: &str| -> Option<String> {
        let root_str = root.display().to_string();
        if let Some(norm) = replace_path_prefix_lexically(input, &root_str, token) {
            return Some(norm);
        }
        if let Ok(canon) = fs::canonicalize(root) {
            let canon_str = canon.display().to_string();
            if let Some(norm) = replace_path_prefix_lexically(input, &canon_str, token) {
                return Some(norm);
            }
        }
        None
    };

    if let Some(norm) = try_replace_root(arg, primary_root, "/^src") {
        return norm;
    }
    if let Some(sec) = secondary_root
        && let Some(norm) = try_replace_root(arg, sec, "/^repo")
    {
        return norm;
    }
    if let Some((pfx, abs_path)) = split_flag_and_abs_path(arg)
        && let Some(norm_path) = normalize_worktree_external_abs_path(abs_path)
    {
        return format!("{pfx}{norm_path}");
    }
    arg.to_string()
}

pub fn normalize_worktree_external_arg_lexically(arg: &str) -> String {
    if let Some((pfx, abs_path)) = split_flag_and_abs_path(arg)
        && let Some(norm_path) = normalize_worktree_external_abs_path(abs_path)
    {
        return format!("{pfx}{norm_path}");
    }
    arg.to_string()
}

pub fn normalize_cache_key_arg(arg: &str, source_root: &Path) -> String {
    normalize_cache_key_arg_with_roots(arg, source_root, None)
}

pub fn fingerprint_header_dirs_rel(dirs: &[PathBuf], source_root: &Path) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(ext, "h" | "hpp" | "hxx")
                && let Ok(bytes) = fs::read(&p)
            {
                let rel = display_rel(&p, source_root);
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(&bytes);
            }
        }
    }
    hasher.finalize().into()
}

pub fn fingerprint_header_dirs(dirs: &[PathBuf]) -> [u8; 32] {
    fingerprint_header_dirs_rel(dirs, Path::new("/"))
}
