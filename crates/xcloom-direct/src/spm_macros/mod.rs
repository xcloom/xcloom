//! Cross-platform Dual-Toolchain Swift Macro plugin support (host prebuilt `-plugin-path`
//! discovery + custom `.macro(...)` host compilation & `-load-plugin-executable` wiring with
//! zero-trust `allow_untrusted_plugins` gating), remote SwiftPM `Package.resolved` (v1/v2/v3)
//! checkout resolution, C/ObjC/C++ `module.modulemap` synthesis, and Swift 6 `Sendable`
//! `Bundle.module` accessor generation.

use crate::pbxproj_build::{
    contains_compiler_plugin_or_macro_flag, ensure_path_confined_to_source_root,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Maximum allowed byte size (2 MiB) for any `Package.swift` / `Package@swift-*.swift` manifest
/// inspected under zero-trust security policy (`allow_untrusted_plugins == false`).
pub const MAX_PACKAGE_SWIFT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum directory nesting depth scanned under zero-trust SwiftPM policy; deeper trees fail closed.
pub const MAX_PACKAGE_SCAN_DEPTH: usize = 24;

/// Environment variables that MUST be stripped when compiling SwiftPM `.macro(...)` targets
/// natively for the **host** machine so Darwin/iOS cross-compilation overrides or untrusted
/// compiler driver overrides never poison host plugin builds.
pub const HOST_MACRO_STRIPPED_ENV_VARS: &[&str] = &[
    "SDKROOT",
    "IPHONEOS_DEPLOYMENT_TARGET",
    "MACOSX_DEPLOYMENT_TARGET",
    "TVOS_DEPLOYMENT_TARGET",
    "WATCHOS_DEPLOYMENT_TARGET",
    "XROS_DEPLOYMENT_TARGET",
    "PLATFORM_NAME",
    "EFFECTIVE_PLATFORM_NAME",
    "ARCHS",
    "RC_ARCHS",
    "SDK_NAME",
    "SWIFT_SDK_ID",
    "XCLOOM_IOS_SDK",
    "IPHONEOS_SDK_PATH",
    "CCC_OVERRIDE_OPTIONS",
    "CC",
    "CXX",
    "CPP",
    "LD",
    "AR",
    "RANLIB",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "SWIFTFLAGS",
    "SWIFT_EXEC",
    "SWIFTC",
    "DEVELOPER_DIR",
];

/// Metadata for a SwiftPM `.macro(...)` target (`type == "macro"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpmMacroTargetSpec {
    pub package_name: String,
    pub package_dir: PathBuf,
    pub target_name: String,
    pub module_name: String,
    pub custom_path: Option<String>,
    pub dependencies: Vec<String>,
    /// Identities (lowercase) of the checked-out packages in this macro's transitive dependency
    /// closure, its own package included when it is one; local path packages are left out. The
    /// host-macro cache key hashes only these pins of a `Package.resolved` that pins all of
    /// them; `None` (closure unknown) or a file missing one of them hashes the whole file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_closure: Option<BTreeSet<String>>,
}

/// Host-compiled Swift macro executable (or `.wasm` plugin) ready for downstream Apple targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledHostMacroPlugin {
    pub target_name: String,
    pub module_name: String,
    pub executable_path: PathBuf,
    pub is_wasm: bool,
    pub sha256_hex: String,
}

impl CompiledHostMacroPlugin {
    /// Format `<bin_path>#<MacroModuleName>` argument value for `-load-plugin-executable`.
    pub fn load_plugin_spec(&self) -> String {
        format!("{}#{}", self.executable_path.display(), self.module_name)
    }
}

/// Auto-discover prebuilt host Swift macro plugin directories (`<toolchain>/usr/lib/swift/host/plugins`
/// and optional `<Platform>.platform/Developer/usr/lib/swift/host/plugins`) so official prebuilt
/// host plugins (`libObservationMacros` `@Observable`, `libFoundationMacros` `#Predicate`,
/// `libSwiftMacros`, `libTestingMacros`) expand natively during headless cross-compilation.
pub fn discover_host_swift_plugin_dirs(
    swiftc_bin: Option<&Path>,
    sdk_path: Option<&Path>,
) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut push_unique = |dir: PathBuf| {
        if dir.is_dir() {
            let resolved = fs::canonicalize(&dir).unwrap_or(dir);
            if !found.contains(&resolved) {
                found.push(resolved);
            }
        }
    };

    if let Some(sc) = swiftc_bin {
        let mut bin_candidates = Vec::new();
        if let Some(parent) = sc.parent() {
            bin_candidates.push(parent.to_path_buf());
        }
        if let Ok(canon_sc) = fs::canonicalize(sc)
            && let Some(cparent) = canon_sc.parent()
        {
            let cp = cparent.to_path_buf();
            if !bin_candidates.contains(&cp) {
                bin_candidates.push(cp);
            }
        }
        for bin_dir in bin_candidates {
            if let Some(usr_dir) = bin_dir.parent() {
                push_unique(usr_dir.join("lib/swift/host/plugins"));
                push_unique(usr_dir.join("local/lib/swift/host/plugins"));
            }
        }
    }

    if let Some(sdk) = sdk_path {
        push_unique(sdk.join("usr/lib/swift/host/plugins"));
        if let Ok(canon_sdk) = fs::canonicalize(sdk) {
            push_unique(canon_sdk.join("usr/lib/swift/host/plugins"));
            // `<Platform>.platform/Developer/SDKs/<Name>.sdk` -> `../../usr/lib/swift/host/plugins`
            if let Some(dev_dir) = canon_sdk.parent().and_then(|s| s.parent()) {
                push_unique(dev_dir.join("usr/lib/swift/host/plugins"));
            }
        }
    }

    found
}

#[cfg(any(test, not(target_os = "macos")))]
fn is_macho_or_fat_binary(path: &Path) -> bool {
    use std::io::Read;
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Ok((mut f, _)) = xcloom_core::fs_safe::open_bounded_regular_file(&canon, None, None) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok()
        && matches!(
            u32::from_be_bytes(magic),
            0xfeed_face
                | 0xfeed_facf
                | 0xcefa_edfe
                | 0xcffa_edfe
                | 0xcafe_babe
                | 0xbeba_feca
                | 0xcafe_babf
                | 0xbfba_feca
        )
}

/// Locate the sibling `<Platform>.platform/Developer/usr/bin/swift-plugin-server` binary for an
/// Apple platform host-plugin directory (`<Platform>.platform/Developer/usr/[local/]lib/swift/host/plugins`).
///
/// Apple platform macro plugins such as `libAppIntentsMacros.dylib` link `@rpath/libAppIntentSchemas.dylib`
/// relative to `<Platform>.platform/Developer/usr/bin/swift-plugin-server`
/// (`@executable_path/../lib/swift/host`). Loading them via `-plugin-path` forces in-process
/// `dlopen` inside the toolchain's `libSwiftInProcPluginServer.dylib`, which lacks the platform
/// rpath and fails on `@AppEntity(schema:)` / `@AppEnum(schema:)` / `@AppIntent(schema:)`.
fn platform_plugin_server_for(dir: &Path) -> Option<PathBuf> {
    let plat_dir = dir
        .ancestors()
        .find(|a| a.extension().and_then(|e| e.to_str()) == Some("platform"))?;
    let plat_usr = plat_dir.join("Developer/usr");
    if !dir.starts_with(&plat_usr) {
        return None;
    }
    let server = plat_usr.join("bin/swift-plugin-server");
    if !server.is_file() {
        return None;
    }
    if dir.to_string_lossy().contains('#') || server.to_string_lossy().contains('#') {
        return None;
    }
    #[cfg(not(target_os = "macos"))]
    if is_macho_or_fat_binary(&server) {
        return None;
    }
    Some(server)
}

/// Render `-plugin-path <dir>` (or `-external-plugin-path <dir>#<server>` for Apple platform
/// plugin directories with a sibling `swift-plugin-server`) flags for direct `swiftc` invocations.
pub fn swiftc_host_plugin_args(plugin_dirs: &[PathBuf]) -> Vec<String> {
    let mut args = Vec::with_capacity(plugin_dirs.len() * 2);
    for dir in plugin_dirs {
        if let Some(server) = platform_plugin_server_for(dir) {
            args.push("-external-plugin-path".to_string());
            args.push(format!("{}#{}", dir.display(), server.display()));
        } else {
            args.push("-plugin-path".to_string());
            args.push(dir.display().to_string());
        }
    }
    args
}

/// Render `-Xswiftc` host-plugin flags for `swift build` invocations.
pub fn spm_cli_host_plugin_args(plugin_dirs: &[PathBuf]) -> Vec<String> {
    let raw = swiftc_host_plugin_args(plugin_dirs);
    let mut args = Vec::with_capacity(raw.len() * 2);
    for tok in raw {
        args.push("-Xswiftc".to_string());
        args.push(tok);
    }
    args
}

/// Render `-Xfrontend -load-plugin-executable -Xfrontend <bin_path>#<MacroModuleName>` flags
/// for downstream Apple `swiftc` target compilations.
pub fn swiftc_load_plugin_executable_args(plugins: &[CompiledHostMacroPlugin]) -> Vec<String> {
    let mut args = Vec::with_capacity(plugins.len() * 4);
    for plugin in plugins {
        args.push("-Xfrontend".to_string());
        args.push("-load-plugin-executable".to_string());
        args.push("-Xfrontend".to_string());
        args.push(plugin.load_plugin_spec());
    }
    args
}

/// Render `-Xswiftc -Xfrontend -Xswiftc -load-plugin-executable -Xswiftc -Xfrontend -Xswiftc <bin>#<Mod>`
/// flags for `swift build` Apple cross-compilation.
pub fn spm_cli_load_plugin_executable_args(plugins: &[CompiledHostMacroPlugin]) -> Vec<String> {
    let mut args = Vec::with_capacity(plugins.len() * 8);
    for plugin in plugins {
        for tok in [
            "-Xfrontend",
            "-load-plugin-executable",
            "-Xfrontend",
            &plugin.load_plugin_spec(),
        ] {
            args.push("-Xswiftc".to_string());
            args.push(tok.to_string());
        }
    }
    args
}

/// Enforce the zero-trust macro execution gate (`allow_untrusted_plugins`).
pub fn check_custom_macros_allowed(
    macros: &[SpmMacroTargetSpec],
    allow_untrusted_plugins: bool,
) -> Result<()> {
    if !macros.is_empty() && !allow_untrusted_plugins {
        let names: Vec<&str> = macros.iter().map(|m| m.target_name.as_str()).collect();
        bail!(
            "refusing to compile or execute custom Swift macro plugin target(s) [{}] \
             because allow_untrusted_plugins=false (run compile jobs on a compile-only worker \
             or mark the repository slot as trusted)",
            names.join(", ")
        );
    }
    Ok(())
}

/// Refuse invoking `swift build` / `swift package` on untrusted `Package.swift` manifests
/// (`allow_untrusted_plugins == false`), because SwiftPM compiles and executes Turing-complete
/// Swift manifest code directly on the host.
pub fn ensure_spm_manifest_host_eval_allowed(
    pkg_dir: &Path,
    allow_untrusted_plugins: bool,
) -> Result<()> {
    if !allow_untrusted_plugins {
        bail!(
            "refusing to invoke `swift build` / `swift package` on untrusted SwiftPM manifest in '{}' \
             under `--untrusted-pr` (`allow_untrusted_plugins=false`): SwiftPM compiles and executes \
             Turing-complete `Package.swift` code on the host; provide an `.xcodeproj` or `--fallback-config` \
             static project instead",
            pkg_dir.display()
        );
    }
    Ok(())
}

/// Return `true` if `fname` is a SwiftPM manifest (`Package.swift` or `Package@swift-*.swift`,
/// matched case-insensitively to prevent APFS/HFS+ case-folding bypasses).
pub fn is_spm_manifest_filename(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    lower == "package.swift" || (lower.starts_with("package@swift-") && lower.ends_with(".swift"))
}

/// Return `true` if `dir` contains `Package.swift` or any `Package@swift-*.swift` regular/present file.
pub fn dir_has_any_spm_manifest(dir: &Path) -> bool {
    if dir.join("Package.swift").is_file() {
        return true;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Some(fname) = entry.file_name().to_str()
            && is_spm_manifest_filename(fname)
            && entry.path().is_file()
        {
            return true;
        }
    }
    false
}

/// Read a single SwiftPM manifest file (`Package.swift` or `Package@swift-*.swift`) under strict
/// path, non-symlink, and `MAX_PACKAGE_SWIFT_BYTES` (2 MiB) confinement — failing closed.
pub fn read_confined_manifest_file(manifest_path: &Path, confine_root: &Path) -> Result<String> {
    ensure_path_confined_to_source_root(manifest_path, confine_root, "SwiftPM manifest file")?;
    let smeta = fs::symlink_metadata(manifest_path)
        .with_context(|| format!("stat {}", manifest_path.display()))?;
    if smeta.file_type().is_symlink() {
        bail!(
            "refusing symlinked SwiftPM manifest at {}",
            manifest_path.display()
        );
    }
    if !smeta.is_file() {
        bail!(
            "SwiftPM manifest at {} is not a regular file",
            manifest_path.display()
        );
    }
    if smeta.len() > MAX_PACKAGE_SWIFT_BYTES as u64 {
        bail!(
            "SwiftPM manifest at '{}' is {} bytes, exceeding 2 MiB security limit ({MAX_PACKAGE_SWIFT_BYTES} bytes)",
            manifest_path.display(),
            smeta.len()
        );
    }
    let bytes =
        fs::read(manifest_path).with_context(|| format!("reading {}", manifest_path.display()))?;
    if bytes.len() > MAX_PACKAGE_SWIFT_BYTES {
        bail!(
            "SwiftPM manifest at '{}' ({} bytes) exceeds 2 MiB security limit",
            manifest_path.display(),
            bytes.len()
        );
    }
    String::from_utf8(bytes).with_context(|| {
        format!(
            "SwiftPM manifest at {} is not valid UTF-8",
            manifest_path.display()
        )
    })
}

/// Enumerate and read ALL SwiftPM manifests (`Package.swift` AND every `Package@swift-*.swift`)
/// inside `pkg_dir`, enforcing path/symlink/`2 MiB` confinement on each and failing closed on
/// `read_dir` errors.
pub fn list_confined_spm_manifests_in_dir(
    pkg_dir: &Path,
    confine_root: &Path,
) -> Result<Vec<(PathBuf, String)>> {
    ensure_path_confined_to_source_root(pkg_dir, confine_root, "SwiftPM package directory")?;
    let entries = fs::read_dir(pkg_dir)
        .with_context(|| format!("reading SwiftPM package directory {}", pkg_dir.display()))?;
    let mut manifest_paths: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        let entry = entry_res
            .with_context(|| format!("reading directory entry in {}", pkg_dir.display()))?;
        let p = entry.path();
        if let Some(fname) = p.file_name().and_then(|s| s.to_str())
            && is_spm_manifest_filename(fname)
        {
            manifest_paths.push(p);
        }
    }
    manifest_paths.sort();

    let mut out = Vec::with_capacity(manifest_paths.len());
    for mpath in manifest_paths {
        let content = read_confined_manifest_file(&mpath, confine_root)?;
        out.push((mpath, content));
    }
    Ok(out)
}

/// Read the active SwiftPM manifest selected by
/// [`crate::spm_graph::select_active_package_swift_file_for_version`] while enforcing strict path,
/// non-symlink, and `2 MiB` confinement across ALL manifests in `pkg_dir`.
pub fn read_confined_package_swift(
    pkg_dir: &Path,
    confine_root: &Path,
    swift_version: Option<&str>,
) -> Result<String> {
    let manifests = list_confined_spm_manifests_in_dir(pkg_dir, confine_root)?;
    if manifests.is_empty() {
        bail!("Package.swift not found in {}", pkg_dir.display());
    }
    let selected =
        crate::spm_graph::select_active_package_swift_file_for_version(pkg_dir, swift_version);
    if let Some(sel_name) = selected.file_name().and_then(|s| s.to_str())
        && let Some((_, raw)) = manifests.iter().find(|(p, _)| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(sel_name))
        })
    {
        return Ok(raw.clone());
    }
    bail!(
        "selected SwiftPM manifest '{}' not found in {}",
        selected.display(),
        pkg_dir.display()
    )
}

fn is_safe_macho_rpath_token(tok: &str) -> bool {
    let prefix_ok = tok == "@rpath"
        || tok.starts_with("@rpath/")
        || tok == "@executable_path"
        || tok.starts_with("@executable_path/")
        || tok == "@loader_path"
        || tok.starts_with("@loader_path/");
    if !prefix_ok {
        return false;
    }
    let rel = &tok[1..];
    !rel.contains('\\')
        && !rel.contains('@')
        && !rel
            .split('/')
            .any(|seg| seg.to_ascii_lowercase().ends_with(".rsp"))
}

/// Return `true` if `s` contains any `@<file>` response-file argument (direct `@...` or wrapped
/// in `-Wl,@...` / `-Wa,@...` / `-Wp,@...` or chained `-Xfrontend=` / `-Xcc=` / `-Xclang=` /
/// `-Xswiftc=` / `-Xlinker=` prefixes).
pub fn contains_response_file_arg(s: &str) -> bool {
    let tokens: Vec<&str> = s
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '"' || c == '\''))
        .collect();
    for (idx, raw_tok) in tokens.iter().enumerate() {
        let mut tok = *raw_tok;
        loop {
            let low = tok.to_ascii_lowercase();
            let strip = if low.starts_with("-xfrontend=") {
                Some("-xfrontend=".len())
            } else if low.starts_with("-xcc=") {
                Some("-xcc=".len())
            } else if low.starts_with("-xclang=") {
                Some("-xclang=".len())
            } else if low.starts_with("-xswiftc=") {
                Some("-xswiftc=".len())
            } else if low.starts_with("-xlinker=") {
                Some("-xlinker=".len())
            } else {
                None
            };
            if let Some(n) = strip {
                tok = tok[n..].trim().trim_matches(|c| c == '"' || c == '\'');
            } else {
                break;
            }
        }
        let lower = tok.to_ascii_lowercase();
        let prev_is_rpath = idx > 0 && {
            let mut pl = tokens[idx - 1].to_ascii_lowercase();
            while let Some(r) = pl
                .strip_prefix("-xfrontend=")
                .or_else(|| pl.strip_prefix("-xlinker="))
                .or_else(|| pl.strip_prefix("-xswiftc="))
            {
                pl = r.trim().to_string();
            }
            matches!(
                pl.as_str(),
                "-rpath" | "-install_name" | "-dylib_install_name"
            )
        };
        if tok.starts_with('@') && !(prev_is_rpath && is_safe_macho_rpath_token(tok)) {
            return true;
        }
        let driver_comma = if lower.starts_with("-wl,") {
            Some((true, &tok[4..]))
        } else if lower.starts_with("-wa,") || lower.starts_with("-wp,") {
            Some((false, &tok[4..]))
        } else {
            None
        };
        if let Some((is_wl, rest)) = driver_comma {
            let parts: Vec<&str> = rest.split(',').collect();
            for (p_idx, part) in parts.iter().enumerate() {
                let pt = part.trim().trim_matches(|c| c == '"' || c == '\'');
                if pt.starts_with('@') {
                    let part_after_rpath = is_wl
                        && p_idx > 0
                        && matches!(
                            parts[p_idx - 1].trim(),
                            "-rpath" | "-install_name" | "-dylib_install_name"
                        );
                    if !(part_after_rpath && is_safe_macho_rpath_token(pt)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Pure-Rust lexical scanner that detects `.macro(...)`, `.plugin(...)`, `.unsafeFlags(...)`, or
/// compiler plugin / `@response` flags inside string literals in a `Package.swift` /
/// `Package@swift-*.swift` string, resilient to comments (`//`, nested `/* ... */`), strings
/// (`"..."`, `"""..."""`, `#"..."#`), string interpolations (`"\(...)"`, `#"\#(...)"#`), and
/// arbitrary whitespace/newlines — failing CLOSED on unterminated comments/strings/interpolations.
pub fn scan_manifest_for_untrusted_targets(manifest: &str) -> Option<&'static str> {
    let (tokens, string_literals, unterminated) = lex_swift_manifest_surface_and_strings(manifest);
    if unterminated {
        return Some("unterminated Swift comment, string literal, or interpolation");
    }
    for win in tokens.windows(3) {
        if let [SwiftSurfaceTok::Dot, SwiftSurfaceTok::Ident(id), SwiftSurfaceTok::LParen] = win {
            if *id == "macro" {
                return Some(".macro(...)");
            }
            if *id == "plugin" {
                return Some(".plugin(...)");
            }
            if *id == "unsafeFlags" {
                return Some(".unsafeFlags(...)");
            }
        }
        if let [SwiftSurfaceTok::Ident("Foundation"), SwiftSurfaceTok::Dot, SwiftSurfaceTok::Ident("Process")] =
            win
        {
            return Some("Foundation.Process");
        }
    }
    for win in tokens.windows(2) {
        if let [SwiftSurfaceTok::Ident("Process"), SwiftSurfaceTok::LParen] = win {
            return Some("Process(...)");
        }
    }
    for tok in &tokens {
        if let SwiftSurfaceTok::Ident(id) = tok {
            if *id == "NSTask" {
                return Some("NSTask");
            }
            if *id == "posix_spawn" || *id == "posix_spawnp" {
                return Some("posix_spawn");
            }
        }
    }
    for lit in &string_literals {
        if contains_compiler_plugin_or_macro_flag(lit) || contains_response_file_arg(lit) {
            return Some("compiler plugin or @response flag in string literal");
        }
    }
    None
}

/// Pure-Rust static zero-trust inspector for SwiftPM trees when `allow_untrusted_plugins == false`.
///
/// Runs BEFORE any `swift package dump-package` or `swift build` subprocess can be spawned:
/// - Walks `root_pkg_dir`, all nested subdirectories (`Packages/**/Package*.swift` up to
///   `MAX_PACKAGE_SCAN_DEPTH = 24`, failing CLOSED on deeper trees or `read_dir` errors), all
///   `.package(path: ...)` references, and any pre-fetched remote checkouts (`Package.resolved`).
/// - Inspects BOTH `Package.swift` AND all version-specific `Package@swift-*.swift` manifests.
/// - Fails CLOSED if any manifest is a symlink or exceeds `MAX_PACKAGE_SWIFT_BYTES` (2 MiB).
/// - Fails CLOSED if any manifest declares `.macro(...)`, `.plugin(...)`, `.unsafeFlags(...)`, or
///   contains compiler plugin / `@response` flags in string literals.
/// - Fails CLOSED if any nested `.xcodeproj` or `.xcworkspace` container is present inside the
///   scanned SwiftPM package tree (when `reject_xcode_containers` is true).
pub fn enforce_zero_trust_spm_tree(
    root_pkg_dir: &Path,
    confine_root: &Path,
    work_root: Option<&Path>,
    reject_xcode_containers: bool,
) -> Result<()> {
    ensure_path_confined_to_source_root(root_pkg_dir, confine_root, "SwiftPM root")?;

    let mut visited_pkg_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut visited_scan_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: Vec<(PathBuf, PathBuf)> =
        vec![(root_pkg_dir.to_path_buf(), confine_root.to_path_buf())];

    // Discover all nested `Package.swift` / `Package@swift-*.swift` manifests & reject `.xcodeproj`/`.xcworkspace`
    discover_nested_spm_dirs_and_containers(
        root_pkg_dir,
        confine_root,
        reject_xcode_containers,
        0,
        &mut visited_scan_dirs,
        &mut queue,
    )?;

    if let Some(w) = work_root
        && let Ok(pins) = discover_and_parse_package_resolved(root_pkg_dir, None, Some(w))
    {
        for pin in &pins {
            let key = if !pin.location.is_empty() {
                pin.location.as_str()
            } else {
                pin.identity.as_str()
            };
            if let Some(found) = resolve_remote_spm_checkout_dir(key, root_pkg_dir, w)? {
                queue.push(found);
            }
        }
    }

    let mut head = 0usize;
    while head < queue.len() {
        let (pkg_dir, cur_confine) = queue[head].clone();
        head += 1;
        let canon = fs::canonicalize(&pkg_dir).unwrap_or_else(|_| pkg_dir.clone());
        if !visited_pkg_dirs.insert(canon) {
            continue;
        }

        // Also inspect subdirectories of any newly queued `.package(path: ...)` or checkout dir.
        // The root was already scanned above with the caller's `reject_xcode_containers`
        // (an `.xcodeproj` build legitimately has its project next to the sources).
        let is_root = pkg_dir == root_pkg_dir;
        let mut sub_visited: BTreeSet<PathBuf> = BTreeSet::new();
        discover_nested_spm_dirs_and_containers(
            &pkg_dir,
            &cur_confine,
            if is_root {
                reject_xcode_containers
            } else {
                true
            },
            0,
            &mut sub_visited,
            &mut queue,
        )?;

        let manifests = list_confined_spm_manifests_in_dir(&pkg_dir, &cur_confine)?;
        if manifests.is_empty() {
            continue;
        }

        for (mpath, raw) in &manifests {
            if let Some(forbidden_kind) = scan_manifest_for_untrusted_targets(raw) {
                bail!(
                "refusing SwiftPM manifest '{}': untrusted {} is forbidden when allow_untrusted_plugins=false",
                mpath.display(),
                forbidden_kind
            );
            }

            let (local_deps, remote_urls) = parse_package_swift_dependencies(raw, &pkg_dir);
            for sub_local in local_deps {
                ensure_path_confined_to_source_root(
                    &sub_local,
                    &cur_confine,
                    "SwiftPM .package(path:) dependency",
                )?;
                let sub_manifests = list_confined_spm_manifests_in_dir(&sub_local, &cur_confine)?;
                if sub_manifests.is_empty() {
                    bail!(
                    "SwiftPM .package(path:) dependency '{}' contains no Package.swift or Package@swift-*.swift under allow_untrusted_plugins=false",
                    sub_local.display()
                );
                }
                queue.push((sub_local, cur_confine.clone()));
            }
            if let Some(w) = work_root {
                for url in remote_urls {
                    if let Some(found) = resolve_remote_spm_checkout_dir(&url, root_pkg_dir, w)? {
                        queue.push(found);
                    }
                }
            }
        }
    }

    Ok(())
}

fn discover_nested_spm_dirs_and_containers(
    dir: &Path,
    confine_root: &Path,
    reject_xcode_containers: bool,
    depth: usize,
    visited_scan_dirs: &mut BTreeSet<PathBuf>,
    queue: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    if depth > MAX_PACKAGE_SCAN_DEPTH {
        bail!(
        "SwiftPM directory nesting exceeds MAX_PACKAGE_SCAN_DEPTH ({MAX_PACKAGE_SCAN_DEPTH}) at '{}' under allow_untrusted_plugins=false",
        dir.display()
    );
    }
    let canon_dir = fs::canonicalize(dir).with_context(|| {
        format!(
            "canonicalizing directory '{}' during zero-trust SwiftPM scan",
            dir.display()
        )
    })?;
    if !visited_scan_dirs.insert(canon_dir) {
        return Ok(());
    }
    let entries = fs::read_dir(dir).with_context(|| {
        format!(
            "reading directory '{}' during zero-trust SwiftPM scan",
            dir.display()
        )
    })?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.with_context(|| {
            format!(
                "reading directory entry inside '{}' during zero-trust SwiftPM scan",
                dir.display()
            )
        })?;
        paths.push(entry.path());
    }
    paths.sort();

    for p in paths {
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.eq_ignore_ascii_case(".git") {
            continue;
        }
        let smeta = fs::symlink_metadata(&p)
            .with_context(|| format!("stat '{}' during zero-trust SwiftPM scan", p.display()))?;
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if reject_xcode_containers && (ext == "xcodeproj" || ext == "xcworkspace") {
            bail!(
            "nested Xcode container '{}' is forbidden inside SwiftPM package under allow_untrusted_plugins=false",
            p.display()
        );
        }
        if is_spm_manifest_filename(fname) {
            if smeta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked SwiftPM manifest '{}' under allow_untrusted_plugins=false",
                    p.display()
                );
            }
            ensure_path_confined_to_source_root(&p, confine_root, "nested SwiftPM manifest")?;
            queue.push((dir.to_path_buf(), confine_root.to_path_buf()));
            continue;
        }
        if smeta.file_type().is_symlink() {
            let canon_root = fs::canonicalize(confine_root).with_context(|| {
                format!(
                    "canonicalizing confine_root '{}' during zero-trust SwiftPM scan",
                    confine_root.display()
                )
            })?;
            let canon_target = fs::canonicalize(&p).with_context(|| {
                format!(
                "broken or unresolvable symlink '{}' encountered during zero-trust SwiftPM scan",
                p.display()
            )
            })?;
            if !canon_target.starts_with(&canon_root) {
                bail!(
                "symlink '{}' resolves outside confine_root '{}' ('{}') under allow_untrusted_plugins=false",
                p.display(),
                canon_root.display(),
                canon_target.display()
            );
            }
            if let Ok(rel_in_root) = canon_target.strip_prefix(&canon_root)
                && rel_in_root.components().any(|c| {
                    c.as_os_str()
                        .to_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                })
            {
                bail!(
                    "symlink '{}' resolves inside .git directory under allow_untrusted_plugins=false",
                    p.display()
                );
            }
            if canon_target.is_dir() {
                discover_nested_spm_dirs_and_containers(
                    &canon_target,
                    confine_root,
                    reject_xcode_containers,
                    depth + 1,
                    visited_scan_dirs,
                    queue,
                )?;
            }
            continue;
        }
        if smeta.is_dir() {
            discover_nested_spm_dirs_and_containers(
                &p,
                confine_root,
                reject_xcode_containers,
                depth + 1,
                visited_scan_dirs,
                queue,
            )?;
        }
    }
    Ok(())
}

/// Extract `.macro(...)` (`type == "macro"`) targets from `swift package dump-package` JSON.
pub fn detect_spm_macro_targets_from_dump_json(
    val: &serde_json::Value,
    pkg_dir: &Path,
) -> Vec<SpmMacroTargetSpec> {
    let package_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Package")
        })
        .to_string();

    let mut out = Vec::new();
    let Some(tarr) = val.get("targets").and_then(|v| v.as_array()) else {
        return out;
    };

    for t in tarr {
        if t.get("type").and_then(|v| v.as_str()) != Some("macro") {
            continue;
        }
        let Some(name) = t
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let custom_path = t.get("path").and_then(|v| v.as_str()).map(str::to_string);
        let mut deps = Vec::new();
        if let Some(darr) = t.get("dependencies").and_then(|v| v.as_array()) {
            for d in darr {
                for key in ["byName", "target", "product"] {
                    if let Some(dn) = d
                        .get(key)
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        && !deps.iter().any(|x| x == dn)
                    {
                        deps.push(dn.to_string());
                    }
                }
            }
        }
        out.push(SpmMacroTargetSpec {
            package_name: package_name.clone(),
            package_dir: pkg_dir.to_path_buf(),
            target_name: name.to_string(),
            module_name: c99_identifier(name),
            custom_path,
            dependencies: deps,
            pin_closure: None,
        });
    }
    out
}

/// Pure-Rust offline fallback parser extracting `.macro(...)` targets from `Package.swift`.
pub fn detect_spm_macro_targets_from_manifest_str(
    manifest: &str,
    pkg_dir: &Path,
) -> Vec<SpmMacroTargetSpec> {
    let clean = strip_swift_comments(manifest);
    let package_name = clean
        .find("Package(")
        .and_then(|idx| extract_named_string_arg(&clean[idx + 8..], "name"))
        .unwrap_or_else(|| {
            pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Package")
                .to_string()
        });

    let mut out = Vec::new();
    for call_body in extract_balanced_calls(&clean, ".macro(") {
        let Some(name) = extract_named_string_arg(call_body, "name") else {
            continue;
        };
        let custom_path = extract_named_string_arg(call_body, "path");
        let deps = extract_dep_names_from_call(call_body);
        out.push(SpmMacroTargetSpec {
            package_name: package_name.clone(),
            package_dir: pkg_dir.to_path_buf(),
            target_name: name.clone(),
            module_name: c99_identifier(&name),
            custom_path,
            dependencies: deps,
            pin_closure: None,
        });
    }
    out
}

/// Detect `.macro(...)` targets in `pkg_dir/Package.swift` or `Package@swift-*.swift`
/// (`swift package dump-package` JSON when `swift_bin` succeeds, with pure-Rust offline parser fallback).
pub fn detect_spm_macro_targets(
    pkg_dir: &Path,
    swift_bin: Option<&Path>,
) -> Result<Vec<SpmMacroTargetSpec>> {
    if !dir_has_any_spm_manifest(pkg_dir) {
        return Ok(Vec::new());
    }

    if let Some(sb) = swift_bin {
        let mut cmd = Command::new(sb);
        cmd.args([
            "package",
            "--package-path",
            &pkg_dir.display().to_string(),
            "dump-package",
        ]);
        strip_darwin_cross_env(&mut cmd);
        if let Ok(out) = cmd.output()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        {
            return Ok(detect_spm_macro_targets_from_dump_json(&val, pkg_dir));
        }
    }

    let manifests = list_confined_spm_manifests_in_dir(pkg_dir, pkg_dir)?;
    let mut merged: Vec<SpmMacroTargetSpec> = Vec::new();
    for (_, raw) in &manifests {
        for spec in detect_spm_macro_targets_from_manifest_str(raw, pkg_dir) {
            if !merged.iter().any(|m| m.target_name == spec.target_name) {
                merged.push(spec);
            }
        }
    }
    Ok(merged)
}

/// Strip `SDKROOT` and all Apple/Darwin target environment overrides from `cmd` so `swift`
/// targets the native host OS/CPU.
///
/// Every caller runs repository code (`Package.swift` evaluation, macro builds), so the
/// environment is first reduced to the allowlist in [`crate::sandbox::scrub_repo_code_env`]:
/// signing passwords, tokens, and cloud credentials are never passed, in any trust mode.
pub fn strip_darwin_cross_env(cmd: &mut Command) {
    crate::sandbox::scrub_repo_code_env(cmd);
    for var in HOST_MACRO_STRIPPED_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Build the exact CLI argument list for compiling a host Swift macro target on Swift 6.0–6.4+:
/// `swift build --build-system native --package-path <pkg_dir> --target <MacroTarget> -c debug --scratch-path <scratch_dir>`
/// (or `--product <MacroTarget>` when `use_target_flag` is false).
///
/// Passing `--build-system native` avoids Swift 6.4's `SwiftBuild` backend bug where `.macro(...)`
/// targets fail with `Could not find target named '<Macro>-product'` or `Found multiple targets`.
/// Compiling host macros in `debug` avoids multi-minute `-O` optimization of `swift-syntax`.
pub fn build_host_macro_cli_args(
    pkg_dir: &Path,
    scratch_dir: &Path,
    macro_target: &str,
    use_target_flag: bool,
) -> Vec<String> {
    build_host_macro_cli_args_with_system(pkg_dir, scratch_dir, macro_target, use_target_flag, true)
}

/// Build host macro CLI arguments with optional `--build-system native` flag (disabled on fallback
/// for older pre-6.0 Swift toolchains that do not recognize `--build-system`).
pub fn build_host_macro_cli_args_with_system(
    pkg_dir: &Path,
    scratch_dir: &Path,
    macro_target: &str,
    use_target_flag: bool,
    native_build_system: bool,
) -> Vec<String> {
    build_host_macro_cli_args_with_cache(
        pkg_dir,
        scratch_dir,
        macro_target,
        use_target_flag,
        native_build_system,
        None,
    )
}

/// Build host macro CLI arguments with optional `--build-system native` and shared `--cache-path`.
pub fn build_host_macro_cli_args_with_cache(
    pkg_dir: &Path,
    scratch_dir: &Path,
    macro_target: &str,
    use_target_flag: bool,
    native_build_system: bool,
    cache_path: Option<&Path>,
) -> Vec<String> {
    let mut args = vec!["build".to_string()];
    if native_build_system {
        args.push("--build-system".to_string());
        args.push("native".to_string());
    }
    args.extend([
        "--package-path".to_string(),
        pkg_dir.display().to_string(),
        if use_target_flag {
            "--target".to_string()
        } else {
            "--product".to_string()
        },
        macro_target.to_string(),
        "-c".to_string(),
        "debug".to_string(),
        "--scratch-path".to_string(),
        scratch_dir.display().to_string(),
    ]);
    if let Some(cp) = cache_path {
        args.push("--cache-path".to_string());
        args.push(cp.display().to_string());
    }
    args
}

fn resolve_confined_macro_source_dir(spec: &SpmMacroTargetSpec) -> Result<PathBuf> {
    let src_dir = match &spec.custom_path {
        Some(cp) if !cp.trim().is_empty() => {
            let trimmed = cp.trim();
            if Path::new(trimmed).is_absolute() {
                bail!(
                    "SwiftPM macro target '{}' declares absolute custom path '{}'",
                    spec.target_name,
                    trimmed
                );
            }
            spec.package_dir.join(trimmed)
        }
        _ => spec.package_dir.join("Sources").join(&spec.target_name),
    };
    ensure_path_confined_to_source_root(
        &src_dir,
        &spec.package_dir,
        "SwiftPM macro target custom_path",
    )?;
    Ok(src_dir)
}

fn is_host_macro_source_file(p: &Path) -> bool {
    let ext = p
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "swift"
            | "c"
            | "m"
            | "mm"
            | "cpp"
            | "cc"
            | "cxx"
            | "h"
            | "hpp"
            | "hh"
            | "modulemap"
            | "def"
    )
}

/// Feed a `Package.resolved` file into a host-macro key. With a known `pin_closure` and a file
/// that parses and pins every package of the closure, only those pins are hashed, so bumping an
/// unrelated app dependency keeps the cached plugin. Otherwise the whole file is hashed: a pin
/// the key leaves out could change the macro, and a closure package the file does not pin under
/// that identity means the narrowed key could miss the pin that actually resolves it.
fn hash_package_resolved_for_macro(
    tag: &[u8],
    bytes: &[u8],
    pin_closure: Option<&BTreeSet<String>>,
    hasher: &mut Sha256,
) {
    let narrowed = pin_closure.and_then(|closure| {
        let raw = std::str::from_utf8(bytes).ok()?;
        let mut pins = parse_package_resolved_str(raw).ok()?;
        pins.retain(|p| closure.contains(&p.identity));
        let pinned: BTreeSet<&str> = pins.iter().map(|p| p.identity.as_str()).collect();
        if closure.iter().any(|id| !pinned.contains(id.as_str())) {
            return None;
        }
        pins.sort_by(|a, b| a.identity.cmp(&b.identity));
        Some(pins)
    });
    let Some(pins) = narrowed else {
        hasher.update(tag);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
        return;
    };
    hasher.update(b"RPINS\0");
    hasher.update(tag);
    for p in pins {
        for field in [
            p.identity.as_str(),
            p.location.as_str(),
            p.revision.as_str(),
            p.version.as_deref().unwrap_or(""),
            p.branch.as_deref().unwrap_or(""),
            p.kind.as_str(),
        ] {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
        }
    }
}

fn hash_spm_package_manifests_and_sources(
    pkg_dir: &Path,
    extra_src_dir: Option<&Path>,
    pin_closure: Option<&BTreeSet<String>>,
    hasher: &mut Sha256,
) -> Vec<PathBuf> {
    let mut local_deps = Vec::new();
    if let Ok(manifests) = list_confined_spm_manifests_in_dir(pkg_dir, pkg_dir) {
        for (mpath, content) in manifests {
            if let Some(fname) = mpath.file_name().and_then(|s| s.to_str()) {
                hasher.update(b"M:");
                hasher.update(fname.as_bytes());
                hasher.update(b"\0");
                hasher.update((content.len() as u64).to_le_bytes());
                hasher.update(content.as_bytes());
            }
            let (locals, _) = parse_package_swift_dependencies(&content, pkg_dir);
            for lp in locals {
                if lp.is_dir() && !local_deps.contains(&lp) {
                    local_deps.push(lp);
                }
            }
        }
    }
    if let Ok(bytes) = fs::read(pkg_dir.join("Package.resolved")) {
        hash_package_resolved_for_macro(b"R:Package.resolved\0", &bytes, pin_closure, hasher);
    }
    let sources_root = pkg_dir.join("Sources");
    if sources_root.is_dir() {
        hasher.update(b"S:Sources\0");
        hash_directory_sources(&sources_root, &sources_root, hasher, 0);
    }
    if let Some(extra) = extra_src_dir
        && extra.is_dir()
        && !extra.starts_with(&sources_root)
    {
        hasher.update(b"E:CustomSrc\0");
        hash_directory_sources(extra, extra, hasher, 0);
    }
    local_deps.sort();
    local_deps
}

/// Optional workspace & host SDK inputs folded into the host macro cache hash so updates to
/// root workspace `Package.resolved` pins or the host macOS SDK invalidate cached macro plugins.
#[derive(Debug, Clone, Default)]
pub struct HostMacroHashContext<'a> {
    pub workspace_package_resolved: Option<&'a Path>,
    pub host_macos_sdk_build_version: Option<&'a str>,
}

/// Compute a deterministic full 32-byte (64-hex) content hash for
/// `<cache_dir>/host-macros/<pkg_hash>` covering `Package*.swift`, the `Package.resolved` pins of
/// the macro's dependency closure (`SpmMacroTargetSpec::pin_closure`; the whole file when the
/// closure is unknown or the file does not pin all of it), all helper target Swift/C sources
/// under `Sources/`, transitive local
/// `.package(path: ...)` dependencies, build configuration, host Swift version, the same pins of
/// an optional root workspace `Package.resolved`, and host macOS SDK build version.
pub fn compute_host_macro_pkg_hash_with_context(
    spec: &SpmMacroTargetSpec,
    swift_version: Option<&str>,
    hash_ctx: &HostMacroHashContext<'_>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-host-macro-v4\0debug\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    hasher.update(swift_version.unwrap_or("swift").as_bytes());
    hasher.update(b"\0");
    if let Some(sdk_build) = hash_ctx
        .host_macos_sdk_build_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        hasher.update(b"HSDK\0");
        hasher.update(sdk_build.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(spec.target_name.as_bytes());
    hasher.update(b"\0");

    let custom_src = resolve_confined_macro_source_dir(spec).ok();
    let root_canon =
        fs::canonicalize(&spec.package_dir).unwrap_or_else(|_| spec.package_dir.clone());
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    visited.insert(root_canon.clone());
    let mut queue: Vec<(PathBuf, usize)> = Vec::new();

    let pin_closure = spec.pin_closure.as_ref();
    let initial_locals = hash_spm_package_manifests_and_sources(
        &spec.package_dir,
        custom_src.as_deref(),
        pin_closure,
        &mut hasher,
    );
    if let Some(ws_resolved) = hash_ctx.workspace_package_resolved {
        let local_resolved = spec.package_dir.join("Package.resolved");
        let same_file = fs::canonicalize(ws_resolved)
            .ok()
            .zip(fs::canonicalize(&local_resolved).ok())
            .map(|(a, b)| a == b)
            .unwrap_or_else(|| ws_resolved == local_resolved);
        if !same_file && let Ok(bytes) = fs::read(ws_resolved) {
            hash_package_resolved_for_macro(b"WS_RESOLVED\0", &bytes, pin_closure, &mut hasher);
        }
    }
    for lp in initial_locals {
        let canon = fs::canonicalize(&lp).unwrap_or(lp);
        if visited.insert(canon.clone()) {
            queue.push((canon, 1));
        }
    }

    let mut idx = 0usize;
    while idx < queue.len() {
        let (dep_dir, depth) = queue[idx].clone();
        idx += 1;
        if depth > 16 || !dep_dir.is_dir() {
            continue;
        }
        hasher.update(b"DEP:");
        if let Some(leaf) = dep_dir.file_name().and_then(|s| s.to_str()) {
            hasher.update(leaf.as_bytes());
        }
        hasher.update(b"\0");
        let next_locals =
            hash_spm_package_manifests_and_sources(&dep_dir, None, pin_closure, &mut hasher);
        for lp in next_locals {
            let canon = fs::canonicalize(&lp).unwrap_or(lp);
            if visited.insert(canon.clone()) {
                queue.push((canon, depth + 1));
            }
        }
    }

    hex::encode(hasher.finalize())
}

/// Compute a deterministic full 32-byte (64-hex) content hash for
/// `<cache_dir>/host-macros/<pkg_hash>` without workspace or host SDK context.
pub fn compute_host_macro_pkg_hash(
    spec: &SpmMacroTargetSpec,
    swift_version: Option<&str>,
) -> String {
    compute_host_macro_pkg_hash_with_context(spec, swift_version, &HostMacroHashContext::default())
}

fn hash_directory_sources(root: &Path, dir: &Path, hasher: &mut Sha256, depth: usize) {
    if depth > 10 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(smeta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if smeta.file_type().is_symlink() {
            continue;
        }
        if smeta.is_dir() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str())
                && (name.starts_with('.')
                    || name == "build"
                    || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name))
            {
                continue;
            }
            hash_directory_sources(root, &p, hasher, depth + 1);
        } else if is_host_macro_source_file(&p)
            && let Ok(bytes) = fs::read(&p)
        {
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| {
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                });
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }
}

fn macro_plugin_candidate_names(target_name: &str) -> [String; 4] {
    [
        format!("{target_name}-tool"),
        target_name.to_string(),
        format!("{target_name}.wasm"),
        format!("lib{target_name}.wasm"),
    ]
}

pub(crate) fn locate_staged_macro_plugin(scratch_dir: &Path, target_name: &str) -> Option<PathBuf> {
    let staged_dir = scratch_dir.join("staged");
    for cand_name in &macro_plugin_candidate_names(target_name) {
        let p = staged_dir.join(cand_name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Locate a compiled macro executable (`<Target>-tool`, `<Target>`) or WebAssembly macro plugin
/// (`<Target>.wasm`, `lib<Target>.wasm`) inside a SwiftPM `--scratch-path` (checking atomically
/// staged plugins first, then native `<triple>/debug` / `release` and SwiftBuild
/// `out/Products/Debug` / `Release` layouts).
pub fn locate_compiled_macro_plugin_in_scratch(
    scratch_dir: &Path,
    target_name: &str,
) -> Option<PathBuf> {
    if let Some(staged) = locate_staged_macro_plugin(scratch_dir, target_name) {
        return Some(staged);
    }
    let candidate_names = macro_plugin_candidate_names(target_name);

    let mut candidate_dirs = vec![
        scratch_dir.join("debug"),
        scratch_dir.join("out/Products/Debug"),
        scratch_dir.join("Products/Debug"),
        scratch_dir.join("plugins/tools/debug"),
        scratch_dir.join("release"),
        scratch_dir.join("out/Products/Release"),
        scratch_dir.join("Products/Release"),
        scratch_dir.join("plugins/tools/release"),
    ];
    if let Ok(entries) = fs::read_dir(scratch_dir) {
        let mut subs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        subs.sort();
        for sub in subs {
            if sub.is_dir() && sub.file_name().and_then(|s| s.to_str()) != Some("staged") {
                candidate_dirs.push(sub.join("debug"));
                candidate_dirs.push(sub.join("out/Products/Debug"));
                candidate_dirs.push(sub.join("Products/Debug"));
                candidate_dirs.push(sub.join("release"));
                candidate_dirs.push(sub.join("out/Products/Release"));
                candidate_dirs.push(sub.join("Products/Release"));
            }
        }
    }

    for dir in candidate_dirs {
        for cand_name in &candidate_names {
            let p = dir.join(cand_name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn is_unknown_build_system_option(diag: &str) -> bool {
    let lower = diag.to_ascii_lowercase();
    lower.contains("--build-system")
        && (lower.contains("unknown option")
            || lower.contains("unrecognized option")
            || lower.contains("unexpected argument")
            || lower.contains("unknown argument"))
}

fn is_missing_macro_product_diag(diag: &str) -> bool {
    diag.contains("no product named")
        || diag.contains("Could not find target named")
        || diag.contains("no target named")
}

fn host_macro_timeout() -> std::time::Duration {
    let secs = std::env::var("XCLOOM_HOST_MACRO_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(600);
    std::time::Duration::from_secs(secs)
}

pub(crate) struct HostMacroFlockGuard {
    _lock: xcloom_core::fs_safe::LockedFile,
}

impl HostMacroFlockGuard {
    pub(crate) fn lock(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| format!("opening host macro lock {}", lock_path.display()))?;
        let lock = xcloom_core::fs_safe::LockedFile::lock_exclusive(file)
            .with_context(|| format!("acquiring exclusive lock on {}", lock_path.display()))?;
        Ok(Self { _lock: lock })
    }
}

pub(crate) fn stage_macro_plugin_atomically(
    scratch_dir: &Path,
    built_bin: &Path,
) -> Result<PathBuf> {
    let staged_dir = scratch_dir.join("staged");
    fs::create_dir_all(&staged_dir)?;
    let leaf = built_bin
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid macro binary path {}", built_bin.display()))?;
    let final_path = staged_dir.join(leaf);
    if built_bin == final_path {
        return Ok(final_path);
    }
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = staged_dir.join(format!(
        ".tmp-{}-{}-{}",
        std::process::id(),
        seq,
        leaf.to_string_lossy()
    ));
    fs::copy(built_bin, &tmp_path).with_context(|| {
        format!(
            "staging host macro plugin {} -> {}",
            built_bin.display(),
            tmp_path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(built_bin) {
            let mode = meta.permissions().mode() | 0o755;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
        }
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "publishing staged host macro plugin {}",
                final_path.display()
            )
        });
    }
    Ok(final_path)
}

pub(crate) fn compiled_macro_from_path(
    spec: &SpmMacroTargetSpec,
    bin_path: PathBuf,
) -> Result<CompiledHostMacroPlugin> {
    let bytes = fs::read(&bin_path)?;
    let sha256_hex = hex::encode(Sha256::digest(&bytes));
    let is_wasm = bin_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| e.eq_ignore_ascii_case("wasm"))
        .unwrap_or(false);
    Ok(CompiledHostMacroPlugin {
        target_name: spec.target_name.clone(),
        module_name: spec.module_name.clone(),
        executable_path: bin_path,
        is_wasm,
        sha256_hex,
    })
}

fn run_host_macro_swift_cmd(
    swift_bin: &Path,
    pkg_dir: &Path,
    args: &[String],
) -> Result<std::process::Output> {
    let mut cmd = Command::new(swift_bin);
    cmd.args(args).current_dir(pkg_dir);
    crate::sandbox::scrub_repo_code_env(&mut cmd);
    strip_darwin_cross_env(&mut cmd);
    crate::sandbox::run_command_with_pgroup_timeout(
        cmd,
        host_macro_timeout(),
        &format!("host macro build ({})", swift_bin.display()),
    )
}

/// Build host macro CLI arguments for building the entire package (without `--target` / `--product`),
/// used as a fallback when `swift build --target <MacroTarget>` exits 0 after compiling objects
/// without linking `<MacroTarget>-tool`.
pub fn build_host_macro_package_cli_args(
    pkg_dir: &Path,
    scratch_dir: &Path,
    native_build_system: bool,
    cache_path: Option<&Path>,
) -> Vec<String> {
    let mut args = vec!["build".to_string()];
    if native_build_system {
        args.push("--build-system".to_string());
        args.push("native".to_string());
    }
    args.extend([
        "--package-path".to_string(),
        pkg_dir.display().to_string(),
        "-c".to_string(),
        "debug".to_string(),
        "--scratch-path".to_string(),
        scratch_dir.display().to_string(),
    ]);
    if let Some(cp) = cache_path {
        args.push("--cache-path".to_string());
        args.push(cp.display().to_string());
    }
    args
}

/// Find a library product in `pkg_dir/Package.swift` whose targets depend on `macro_target`,
/// allowing SwiftPM to link `<macro_target>-tool` without building unrelated test/executable targets.
fn find_enclosing_macro_library_product(pkg_dir: &Path, macro_target: &str) -> Option<String> {
    let raw = read_confined_package_swift(pkg_dir, pkg_dir, None).ok()?;
    let clean = strip_swift_comments(&raw);
    let quoted_macro = format!("\"{macro_target}\"");

    let mut consumer_targets: BTreeSet<String> = BTreeSet::new();
    for call_body in extract_balanced_calls(&clean, ".target(") {
        if let Some(tname) = extract_named_string_arg(call_body, "name")
            && call_body.contains(&quoted_macro)
            && tname != macro_target
        {
            consumer_targets.insert(tname);
        }
    }
    if consumer_targets.is_empty() {
        return None;
    }

    for lib_body in extract_balanced_calls(&clean, ".library(") {
        let Some(pname) = extract_named_string_arg(lib_body, "name") else {
            continue;
        };
        if consumer_targets
            .iter()
            .any(|t| lib_body.contains(&format!("\"{t}\"")))
        {
            return Some(pname);
        }
    }
    None
}

fn resolve_built_macro_plugin_path(
    swift_bin: &Path,
    spec: &SpmMacroTargetSpec,
    scratch_dir: &Path,
    effective_args: &[String],
) -> Option<PathBuf> {
    let mut show_args = effective_args.to_vec();
    show_args.push("--show-bin-path".into());
    let from_show_bin = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &show_args)
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let dir = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
            for name in macro_plugin_candidate_names(&spec.target_name) {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        });
    from_show_bin
        .or_else(|| locate_compiled_macro_plugin_in_scratch(scratch_dir, &spec.target_name))
}

/// Compile a custom SwiftPM `.macro(...)` target natively for the **host** machine under
/// `<cache_dir>/host-macros/<pkg_hash>`, gated by `allow_untrusted_plugins`, serialized across
/// concurrent processes with a per-hash `flock`, and staged atomically.
pub fn compile_host_macro_target(
    swift_bin: &Path,
    spec: &SpmMacroTargetSpec,
    cache_dir: &Path,
    swift_version: Option<&str>,
    allow_untrusted_plugins: bool,
) -> Result<CompiledHostMacroPlugin> {
    compile_host_macro_target_with_context(
        swift_bin,
        spec,
        cache_dir,
        swift_version,
        allow_untrusted_plugins,
        &HostMacroHashContext::default(),
    )
}

/// Like [`compile_host_macro_target`], incorporating optional workspace `Package.resolved` and
/// host macOS SDK build version into the `<pkg_hash>` cache directory key.
pub fn compile_host_macro_target_with_context(
    swift_bin: &Path,
    spec: &SpmMacroTargetSpec,
    cache_dir: &Path,
    swift_version: Option<&str>,
    allow_untrusted_plugins: bool,
    hash_ctx: &HostMacroHashContext<'_>,
) -> Result<CompiledHostMacroPlugin> {
    check_custom_macros_allowed(std::slice::from_ref(spec), allow_untrusted_plugins)?;
    let _confined_src = resolve_confined_macro_source_dir(spec)?;

    let pkg_hash = compute_host_macro_pkg_hash_with_context(spec, swift_version, hash_ctx);
    let host_macros_root = cache_dir.join("host-macros");
    let shared_spm_cache = host_macros_root.join("_spm-cache");
    let scratch_dir = host_macros_root.join(&pkg_hash);
    fs::create_dir_all(&scratch_dir)?;

    // Fast path: reuse atomically staged host macro executable without taking the build lock.
    if let Some(existing) = locate_staged_macro_plugin(&scratch_dir, &spec.target_name) {
        return compiled_macro_from_path(spec, existing);
    }

    let _flock_guard =
        HostMacroFlockGuard::lock(&host_macros_root.join(format!(".{pkg_hash}.lock")))?;

    // Re-check cache after acquiring the per-hash lock (another worker may have just finished).
    if let Some(existing) = locate_compiled_macro_plugin_in_scratch(&scratch_dir, &spec.target_name)
    {
        let staged = stage_macro_plugin_atomically(&scratch_dir, &existing)?;
        return compiled_macro_from_path(spec, staged);
    }

    // Try `--target` BEFORE `--product` for `.macro` targets (SwiftPM macro targets rarely expose an
    // identically named product, so trying `--target` first saves an entire failed SwiftPM invocation).
    let mut use_native_build_system = true;
    let mut effective_args = build_host_macro_cli_args_with_cache(
        &spec.package_dir,
        &scratch_dir,
        &spec.target_name,
        true,
        use_native_build_system,
        Some(&shared_spm_cache),
    );
    let mut out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;

    if !out.status.success() {
        let diag = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        if is_unknown_build_system_option(&diag) {
            // Pre-6.0 Swift toolchain fallback without `--build-system native`
            use_native_build_system = false;
            effective_args = build_host_macro_cli_args_with_cache(
                &spec.package_dir,
                &scratch_dir,
                &spec.target_name,
                true,
                false,
                Some(&shared_spm_cache),
            );
            out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;
            if !out.status.success() {
                let diag2 = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stderr),
                    String::from_utf8_lossy(&out.stdout)
                );
                if is_missing_macro_product_diag(&diag2) {
                    effective_args = build_host_macro_cli_args_with_cache(
                        &spec.package_dir,
                        &scratch_dir,
                        &spec.target_name,
                        false,
                        false,
                        Some(&shared_spm_cache),
                    );
                    out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;
                }
            }
        } else if is_missing_macro_product_diag(&diag) {
            effective_args = build_host_macro_cli_args_with_cache(
                &spec.package_dir,
                &scratch_dir,
                &spec.target_name,
                false,
                use_native_build_system,
                Some(&shared_spm_cache),
            );
            out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;
        }

        if !out.status.success() {
            bail!(
                "host Swift macro build failed for '{}' ({}):\n{}{}",
                spec.target_name,
                xcloom_core::process_guard::exit_label(&out.status),
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }

    // Try `--show-bin-path` first, then deterministic scratch scan.
    let mut bin_path =
        resolve_built_macro_plugin_path(swift_bin, spec, &scratch_dir, &effective_args);

    // SwiftPM's `--build-system native --target <MacroTarget>` can exit 0 after compiling `.o`
    // files WITHOUT linking `<MacroTarget>-tool`. Fall back to building the enclosing library
    // product (if any) or the whole package so SwiftPM links `<MacroTarget>-tool`.
    if bin_path.is_none()
        && let Some(enclosing_product) =
            find_enclosing_macro_library_product(&spec.package_dir, &spec.target_name)
    {
        let prod_args = build_host_macro_cli_args_with_cache(
            &spec.package_dir,
            &scratch_dir,
            &enclosing_product,
            false,
            use_native_build_system,
            Some(&shared_spm_cache),
        );
        if let Ok(prod_out) = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &prod_args)
            && prod_out.status.success()
        {
            effective_args = prod_args;
            bin_path =
                resolve_built_macro_plugin_path(swift_bin, spec, &scratch_dir, &effective_args);
        }
    }

    if bin_path.is_none() {
        let pkg_args = build_host_macro_package_cli_args(
            &spec.package_dir,
            &scratch_dir,
            use_native_build_system,
            Some(&shared_spm_cache),
        );
        if let Ok(pkg_out) = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &pkg_args)
            && pkg_out.status.success()
        {
            effective_args = pkg_args;
            bin_path =
                resolve_built_macro_plugin_path(swift_bin, spec, &scratch_dir, &effective_args);
        }
    }

    let bin_path = bin_path.ok_or_else(|| {
        anyhow::anyhow!(
            "host macro build succeeded for '{}', but plugin binary/wasm was not found in {}",
            spec.target_name,
            scratch_dir.display()
        )
    })?;

    let staged_path = stage_macro_plugin_atomically(&scratch_dir, &bin_path)?;
    compiled_macro_from_path(spec, staged_path)
}

// --- Bone 2: Remote SwiftPM (`Package.resolved` v1 / v2 / v3) & Checkout Resolution ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSpmPin {
    pub identity: String,
    pub location: String,
    pub revision: String,
    pub version: Option<String>,
    pub branch: Option<String>,
    pub kind: String,
}

/// Derive SwiftPM's canonical package identity from a repository URL or path
/// (e.g. `"https://github.com/apple/swift-collections.git"` -> `"swift-collections"`).
pub fn spm_package_identity_from_url(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let after_sep = trimmed
        .rsplit_once('/')
        .map(|(_, tail)| tail)
        .or_else(|| trimmed.rsplit_once(':').map(|(_, tail)| tail))
        .unwrap_or(trimmed);
    let stem = after_sep.strip_suffix(".git").unwrap_or(after_sep);
    stem.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect::<String>()
        .trim_matches('.')
        .to_ascii_lowercase()
}

/// Parse SwiftPM `Package.resolved` JSON supporting schema versions `1`, `2`, and `3`.
pub fn parse_package_resolved_str(raw_json: &str) -> Result<Vec<ResolvedSpmPin>> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).context("parsing Package.resolved JSON")?;
    let version = val
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow::anyhow!("Package.resolved missing numeric 'version' field"))?;

    let pins_arr = match version {
        1 => val
            .get("object")
            .and_then(|o| o.get("pins"))
            .and_then(|p| p.as_array())
            .ok_or_else(|| anyhow::anyhow!("Package.resolved v1 missing object.pins array"))?,
        2 | 3 => val
            .get("pins")
            .and_then(|p| p.as_array())
            .ok_or_else(|| anyhow::anyhow!("Package.resolved v{version} missing pins array"))?,
        other => bail!("unsupported Package.resolved schema version {other} (expected 1, 2, or 3)"),
    };

    let mut pins = Vec::with_capacity(pins_arr.len());
    for (idx, pin) in pins_arr.iter().enumerate() {
        let location = pin
            .get("location")
            .or_else(|| pin.get("repositoryURL"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let raw_identity = pin
            .get("identity")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_ascii_lowercase())
            .or_else(|| {
                if !location.is_empty() {
                    Some(spm_package_identity_from_url(&location))
                } else {
                    None
                }
            })
            .or_else(|| {
                pin.get("package")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
            })
            .ok_or_else(|| {
                anyhow::anyhow!("Package.resolved pin #{idx} missing identity/location")
            })?;

        if raw_identity.is_empty()
            || raw_identity.contains('/')
            || raw_identity.contains('\\')
            || raw_identity.contains("..")
        {
            bail!("unsafe package identity '{raw_identity}' in Package.resolved");
        }

        let state = pin.get("state");
        let revision = state
            .and_then(|s| s.get("revision"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let ver = state
            .and_then(|s| s.get("version"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let branch = state
            .and_then(|s| s.get("branch"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let kind = pin
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("remoteSourceControl")
            .to_string();

        pins.push(ResolvedSpmPin {
            identity: raw_identity,
            location,
            revision,
            version: ver,
            branch,
            kind,
        });
    }
    Ok(pins)
}

/// Discover and parse `Package.resolved` from standard `.xcodeproj` / SwiftPM locations.
pub fn discover_and_parse_package_resolved(
    source_root: &Path,
    xcodeproj_path: Option<&Path>,
    work_root: Option<&Path>,
) -> Result<Vec<ResolvedSpmPin>> {
    let mut candidates = Vec::new();
    if let Some(xp) = xcodeproj_path {
        let xp_dir = if xp.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
            xp.parent().unwrap_or(xp)
        } else {
            xp
        };
        candidates.push(
            xp_dir
                .join("project.xcworkspace")
                .join("xcshareddata")
                .join("swiftpm")
                .join("Package.resolved"),
        );
    }
    candidates.push(source_root.join("Package.resolved"));
    if let Some(w) = work_root {
        candidates.push(w.join("SourcePackages").join("Package.resolved"));
    }
    candidates.push(source_root.join(".build").join("Package.resolved"));

    let mut merged: Vec<ResolvedSpmPin> = Vec::new();
    let mut seen_identities: BTreeSet<String> = BTreeSet::new();

    for cand in candidates {
        if let Ok(smeta) = fs::symlink_metadata(&cand) {
            if smeta.file_type().is_symlink() || !smeta.is_file() {
                continue;
            }
            let raw =
                fs::read_to_string(&cand).with_context(|| format!("reading {}", cand.display()))?;
            let pins = parse_package_resolved_str(&raw)
                .with_context(|| format!("in {}", cand.display()))?;
            for pin in pins {
                if seen_identities.insert(pin.identity.clone()) {
                    merged.push(pin);
                }
            }
        }
    }
    Ok(merged)
}

/// Extract remote package URLs and local package paths declared in `Package.swift` `dependencies: [...]`.
pub fn parse_package_swift_dependencies(
    manifest: &str,
    pkg_dir: &Path,
) -> (Vec<PathBuf>, Vec<String>) {
    let clean = strip_swift_comments(manifest);
    let mut local_paths = Vec::new();
    let mut remote_urls = Vec::new();
    for call_body in extract_balanced_calls(&clean, ".package(") {
        if let Some(rel_path) = extract_named_string_arg(call_body, "path") {
            let p = pkg_dir.join(rel_path);
            if !local_paths.contains(&p) {
                local_paths.push(p);
            }
        } else if let Some(url) = extract_named_string_arg(call_body, "url")
            && !remote_urls.contains(&url)
        {
            remote_urls.push(url);
        }
    }
    (local_paths, remote_urls)
}

/// Resolve a remote SwiftPM package checkout directory under:
/// 1. `<work_root>/SourcePackages/checkouts/<identity>`
/// 2. `<source_root>/SourcePackages/checkouts/<identity>`
/// 3. `<source_root>/.build/checkouts/<identity>`
/// 4. `<work_root>/.build/checkouts/<identity>`
///
/// Returns `Ok(Some((checkout_dir, confinement_root)))` when found, verifying strict path &
/// symlink confinement within `confinement_root`.
pub fn resolve_remote_spm_checkout_dir(
    identity_or_url: &str,
    source_root: &Path,
    work_root: &Path,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let identity = spm_package_identity_from_url(identity_or_url);
    if identity.is_empty()
        || identity == "."
        || identity == ".."
        || identity.contains('/')
        || identity.contains('\\')
    {
        bail!("invalid remote SwiftPM package identity derived from '{identity_or_url}'");
    }

    let checkout_roots: [(PathBuf, PathBuf); 4] = [
        (
            work_root.join("SourcePackages").join("checkouts"),
            work_root.join("SourcePackages").join("checkouts"),
        ),
        (
            source_root.join("SourcePackages").join("checkouts"),
            source_root.to_path_buf(),
        ),
        (
            source_root.join(".build").join("checkouts"),
            source_root.to_path_buf(),
        ),
        (
            work_root.join(".build").join("checkouts"),
            work_root.join(".build").join("checkouts"),
        ),
    ];

    for (checkouts_dir, confine_root) in checkout_roots {
        if !checkouts_dir.is_dir() {
            continue;
        }
        let exact = checkouts_dir.join(&identity);
        if dir_has_any_spm_manifest(&exact) {
            ensure_path_confined_to_source_root(&exact, &confine_root, "remote SwiftPM checkout")?;
            return Ok(Some((exact, confine_root)));
        }
        // Case-insensitive and hyphen/underscore-insensitive directory match (e.g. `SwiftCollections` vs `swift-collections`)
        if let Ok(entries) = fs::read_dir(&checkouts_dir) {
            let norm_id: String = identity
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let mut subdirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            subdirs.sort();
            for sub in subdirs {
                let Some(fname) = sub.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let norm_fname: String = fname
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                let matches_id = fname.eq_ignore_ascii_case(&identity)
                    || (!norm_id.is_empty() && norm_fname == norm_id);
                if matches_id && dir_has_any_spm_manifest(&sub) {
                    ensure_path_confined_to_source_root(
                        &sub,
                        &confine_root,
                        "remote SwiftPM checkout",
                    )?;
                    return Ok(Some((sub, confine_root)));
                }
            }
        }
    }

    Ok(None)
}

/// Auto-synthesize a Clang `module.modulemap` (`module <ModuleName> { umbrella "<dir>" export * }`)
/// in `out_dir` if `public_headers_dir/module.modulemap` does not already exist.
pub fn ensure_or_synthesize_c_modulemap(
    module_name: &str,
    public_headers_dir: &Path,
    out_dir: &Path,
) -> Result<PathBuf> {
    let existing = public_headers_dir.join("module.modulemap");
    if existing.is_file() {
        return Ok(existing);
    }
    let abs_hdr =
        fs::canonicalize(public_headers_dir).unwrap_or_else(|_| public_headers_dir.to_path_buf());
    let escaped_dir = abs_hdr
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let body =
        format!("module {module_name} {{\n    umbrella \"{escaped_dir}\"\n    export *\n}}\n");
    fs::create_dir_all(out_dir)?;
    let out_path = out_dir.join("module.modulemap");
    fs::write(&out_path, body.as_bytes())
        .with_context(|| format!("writing synthesized modulemap {}", out_path.display()))?;
    Ok(out_path)
}

static SYNTH_MM_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Return `public_headers_dir/module.modulemap` when present, or atomically materialize a
/// content-addressed synthesized `module.modulemap` under `<cache_dir>/spm-mm/<sha256>/` so
/// every target and worktree referencing the same `umbrella` directory shares the exact same
/// canonical path and inode (preventing Clang duplicate-umbrella errors across cached modules).
pub fn ensure_or_synthesize_c_modulemap_cached(
    module_name: &str,
    public_headers_dir: &Path,
    cache_dir: &Path,
) -> Result<(PathBuf, bool)> {
    let existing = public_headers_dir.join("module.modulemap");
    if existing.is_file() {
        return Ok((existing, false));
    }
    let abs_hdr =
        fs::canonicalize(public_headers_dir).unwrap_or_else(|_| public_headers_dir.to_path_buf());
    let escaped_dir = abs_hdr
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let body =
        format!("module {module_name} {{\n    umbrella \"{escaped_dir}\"\n    export *\n}}\n");
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    let dir = cache_dir.join("spm-mm").join(&digest);
    let out_path = dir.join("module.modulemap");
    if !out_path.is_file() {
        fs::create_dir_all(&dir)?;
        let seq = SYNTH_MM_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".tmp-{}-{seq}.modulemap", std::process::id()));
        fs::write(&tmp, body.as_bytes())
            .with_context(|| format!("writing synthesized modulemap {}", tmp.display()))?;
        if let Err(e) = fs::rename(&tmp, &out_path) {
            let _ = fs::remove_file(&tmp);
            if !out_path.is_file() {
                return Err(e).with_context(|| {
                    format!("committing synthesized modulemap {}", out_path.display())
                });
            }
        }
    }
    Ok((out_path, true))
}

/// Generate a Swift 5 + Swift 6 strict-concurrency (`Sendable`) clean `resource_bundle_accessor.swift`.
/// `Foundation.Bundle` is `Sendable` in Swift 6+, so `nonisolated static let module: Bundle` needs no
/// `nonisolated(unsafe)` (which would emit a warning and fail under `-warnings-as-errors`), while
/// remaining accessible from any actor context when `SWIFT_DEFAULT_ACTOR_ISOLATION = MainActor`.
pub fn render_swift6_sendable_bundle_module_accessor(bundle_name: &str) -> String {
    let escaped = bundle_name.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"import class Foundation.Bundle
import struct Foundation.URL

private class BundleFinder {{}}

extension Foundation.Bundle {{
    #if compiler(>=6.0)
    nonisolated static let module: Bundle = {{
        let bundleName = "{escaped}.bundle"
        let candidates: [URL?] = [
            Bundle.main.resourceURL,
            Bundle(for: BundleFinder.self).resourceURL,
            Bundle.main.bundleURL,
        ]
        for candidate in candidates {{
            if let bundleURL = candidate?.appendingPathComponent(bundleName),
               let bundle = Bundle(url: bundleURL) {{
                return bundle
            }}
        }}
        return Bundle.main
    }}()
    #else
    static let module: Bundle = {{
        let bundleName = "{escaped}.bundle"
        let candidates: [URL?] = [
            Bundle.main.resourceURL,
            Bundle(for: BundleFinder.self).resourceURL,
            Bundle.main.bundleURL,
        ]
        for candidate in candidates {{
            if let bundleURL = candidate?.appendingPathComponent(bundleName),
               let bundle = Bundle(url: bundleURL) {{
                return bundle
            }}
        }}
        return Bundle.main
    }}()
    #endif
}}
"#
    )
}

/// Transitively collect all macro plugin names required by `target_names` across SPM targets.
pub fn collect_transitive_macro_deps<F>(
    seed_targets: &[String],
    known_macro_names: &BTreeSet<String>,
    mut deps_of: F,
) -> Vec<String>
where
    F: FnMut(&str) -> Vec<String>,
{
    let mut visited = BTreeSet::new();
    let mut stack: Vec<String> = seed_targets.to_vec();
    let mut needed_macros = Vec::new();

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        if known_macro_names.contains(&cur) && !needed_macros.contains(&cur) {
            needed_macros.push(cur.clone());
        }
        for dep in deps_of(&cur) {
            if known_macro_names.contains(&dep) && !needed_macros.contains(&dep) {
                needed_macros.push(dep.clone());
            }
            if !visited.contains(&dep) {
                stack.push(dep);
            }
        }
    }
    needed_macros.sort();
    needed_macros
}

fn c99_identifier(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if out.is_empty() {
        "_Macro".to_string()
    } else {
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SwiftSurfaceTok<'a> {
    Dot,
    LParen,
    Ident(&'a str),
    Other,
}

/// Advance past a balanced Swift `\( ... )` / `\#( ... )` string interpolation expression starting
/// at `expr_start` (immediately after the opening `(`), skipping nested `"..."` / `#"..."#` strings
/// as well as `//` line comments and nested `/* ... */` block comments so `)` inside inner quotes
/// or comments can never desynchronize parenthesis depth. Returns `(close_idx, closed_cleanly)`.
fn find_swift_interpolation_close(bytes: &[u8], expr_start: usize) -> (usize, bool) {
    let mut pdepth = 1usize;
    let mut k = expr_start;
    while k < bytes.len() && pdepth > 0 {
        if k + 1 < bytes.len() && bytes[k] == b'/' && bytes[k + 1] == b'/' {
            k += 2;
            while k < bytes.len() && bytes[k] != b'\n' {
                k += 1;
            }
            continue;
        }
        if k + 1 < bytes.len() && bytes[k] == b'/' && bytes[k + 1] == b'*' {
            k += 2;
            let mut cdepth = 1usize;
            while k + 1 < bytes.len() && cdepth > 0 {
                if bytes[k] == b'/' && bytes[k + 1] == b'*' {
                    cdepth += 1;
                    k += 2;
                } else if bytes[k] == b'*' && bytes[k + 1] == b'/' {
                    cdepth -= 1;
                    k += 2;
                } else {
                    k += 1;
                }
            }
            if cdepth > 0 {
                return (bytes.len(), false);
            }
            continue;
        }
        if (bytes[k] == b'"' || bytes[k] == b'#')
            && let Some((after_inner, inner_closed)) = skip_swift_string_at(bytes, k)
        {
            if !inner_closed {
                return (bytes.len(), false);
            }
            k = after_inner;
            continue;
        }
        match bytes[k] {
            b'(' => pdepth += 1,
            b')' => pdepth -= 1,
            _ => {}
        }
        k += 1;
    }
    (k, pdepth == 0)
}

/// Skip a Swift string literal (`"..."`, `"""..."""`, `#"..."#`, `#"""..."""#`) starting at `start`
/// (which points at either `#` before `"` or `"` itself), returning `Some((end_idx, closed_cleanly))`
/// or `None` if `start` does not begin a string literal.
fn skip_swift_string_at(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut hashes = 0usize;
    let mut idx = start;
    while idx < bytes.len() && bytes[idx] == b'#' {
        hashes += 1;
        idx += 1;
    }
    if idx >= bytes.len() || bytes[idx] != b'"' {
        return None;
    }
    let is_multiline = idx + 2 < bytes.len() && bytes[idx + 1] == b'"' && bytes[idx + 2] == b'"';
    idx += if is_multiline { 3 } else { 1 };

    let matches_hashes = |b: &[u8], pos: usize, n: usize| -> bool {
        pos + n <= b.len() && b[pos..pos + n].iter().all(|&c| c == b'#')
    };

    while idx < bytes.len() {
        if bytes[idx] == b'\\' && matches_hashes(bytes, idx + 1, hashes) {
            let esc_pos = idx + 1 + hashes;
            if esc_pos < bytes.len() && bytes[esc_pos] == b'(' {
                let (after_interp, closed) = find_swift_interpolation_close(bytes, esc_pos + 1);
                if !closed {
                    return Some((bytes.len(), false));
                }
                idx = after_interp;
                continue;
            }
            if esc_pos >= bytes.len() {
                return Some((bytes.len(), false));
            }
            // Escaped single character
            idx = (esc_pos + 1).min(bytes.len());
            continue;
        }
        if !is_multiline && (bytes[idx] == b'\n' || bytes[idx] == b'\r') {
            return Some((idx, false));
        }
        if is_multiline {
            if idx + 3 <= bytes.len()
                && bytes[idx] == b'"'
                && bytes[idx + 1] == b'"'
                && bytes[idx + 2] == b'"'
                && matches_hashes(bytes, idx + 3, hashes)
            {
                return Some((idx + 3 + hashes, true));
            }
        } else if bytes[idx] == b'"' && matches_hashes(bytes, idx + 1, hashes) {
            return Some((idx + 1 + hashes, true));
        }
        idx += 1;
    }
    Some((bytes.len(), false))
}

fn unescape_swift_string_segment(seg: &str, hashes: usize) -> String {
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 1 + hashes <= bytes.len()
            && bytes[i + 1..i + 1 + hashes].iter().all(|&c| c == b'#')
        {
            let esc = i + 1 + hashes;
            if esc >= bytes.len() {
                break;
            }
            match bytes[esc] {
                b'n' => {
                    out.push('\n');
                    i = esc + 1;
                }
                b'r' => {
                    out.push('\r');
                    i = esc + 1;
                }
                b't' => {
                    out.push('\t');
                    i = esc + 1;
                }
                b'0' => {
                    out.push('\0');
                    i = esc + 1;
                }
                b'"' => {
                    out.push('"');
                    i = esc + 1;
                }
                b'\'' => {
                    out.push('\'');
                    i = esc + 1;
                }
                b'\\' => {
                    out.push('\\');
                    i = esc + 1;
                }
                b'u' if bytes.get(esc + 1) == Some(&b'{') => {
                    if let Some(rel_close) = seg[esc + 2..].find('}') {
                        let hex_s = &seg[esc + 2..esc + 2 + rel_close];
                        if let Ok(code) = u32::from_str_radix(hex_s, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                        }
                        i = esc + 2 + rel_close + 1;
                    } else {
                        i = esc + 1;
                    }
                }
                other => {
                    out.push(other as char);
                    i = esc + 1;
                }
            }
            continue;
        }
        let ch = seg[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn lex_swift_manifest_surface_and_strings(
    src: &str,
) -> (Vec<SwiftSurfaceTok<'_>>, Vec<String>, bool) {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut string_literals = Vec::new();
    let mut unterminated = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[k_idx(i)] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                unterminated = true;
                break;
            }
            continue;
        }
        if (b == b'"' || b == b'#')
            && let Some((end, closed)) = skip_swift_string_at(bytes, i)
        {
            if !closed {
                unterminated = true;
                break;
            }
            tokens.push(SwiftSurfaceTok::Other);
            if extract_and_lex_swift_string_literal(&src[i..end], &mut tokens, &mut string_literals)
            {
                unterminated = true;
                break;
            }
            i = end;
            continue;
        }
        if b == b'.' {
            tokens.push(SwiftSurfaceTok::Dot);
            i += 1;
            continue;
        }
        if b == b'(' {
            tokens.push(SwiftSurfaceTok::LParen);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(SwiftSurfaceTok::Ident(&src[start..i]));
            continue;
        }
        if b == b'`' && i + 2 < bytes.len() {
            let start = i + 1;
            if let Some(rel_end) = src[start..].find('`') {
                tokens.push(SwiftSurfaceTok::Ident(&src[start..start + rel_end]));
                i = start + rel_end + 1;
                continue;
            }
        }
        tokens.push(SwiftSurfaceTok::Other);
        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    (tokens, string_literals, unterminated)
}

#[inline]
fn k_idx(i: usize) -> usize {
    i
}

fn extract_and_lex_swift_string_literal<'a>(
    lit: &'a str,
    out_tokens: &mut Vec<SwiftSurfaceTok<'a>>,
    out_strings: &mut Vec<String>,
) -> bool {
    let bytes = lit.as_bytes();
    let hashes = bytes.iter().take_while(|&&b| b == b'#').count();
    let is_multiline = bytes.get(hashes..hashes + 3) == Some(b"\"\"\"");
    let open_len = hashes + if is_multiline { 3 } else { 1 };
    let close_len = if is_multiline && lit.len() >= open_len + 3 + hashes {
        3 + hashes
    } else if lit.len() >= open_len + 1 + hashes {
        1 + hashes
    } else {
        return true;
    };
    let content_end = lit.len().saturating_sub(close_len);
    if open_len > content_end {
        return true;
    }

    let matches_hashes = |pos: usize| -> bool {
        pos + hashes <= content_end && bytes[pos..pos + hashes].iter().all(|&c| c == b'#')
    };

    let mut full_decoded = String::new();
    let mut seg_start = open_len;
    let mut idx = open_len;

    while idx < content_end {
        if bytes[idx] == b'\\' && matches_hashes(idx + 1) {
            let esc_pos = idx + 1 + hashes;
            if esc_pos < content_end && bytes[esc_pos] == b'(' {
                let seg = unescape_swift_string_segment(&lit[seg_start..idx], hashes);
                if !seg.is_empty() {
                    full_decoded.push_str(&seg);
                    out_strings.push(seg);
                }
                full_decoded.push(' ');

                let expr_start = esc_pos + 1;
                let (raw_k, closed) = find_swift_interpolation_close(bytes, expr_start);
                if !closed {
                    return true;
                }
                let k = raw_k.min(content_end);
                let expr_end = k.saturating_sub(usize::from(
                    k > expr_start && bytes.get(k - 1) == Some(&b')'),
                ));
                if expr_end > expr_start {
                    let (sub_toks, sub_strs, sub_unterm) =
                        lex_swift_manifest_surface_and_strings(&lit[expr_start..expr_end]);
                    if sub_unterm {
                        return true;
                    }
                    out_tokens.extend(sub_toks);
                    out_strings.extend(sub_strs);
                }
                idx = k;
                seg_start = idx;
                continue;
            }
            idx = (esc_pos + 1).min(content_end);
            continue;
        }
        let ch = lit[idx..content_end].chars().next().unwrap();
        idx += ch.len_utf8();
    }

    if seg_start <= content_end {
        let tail = unescape_swift_string_segment(&lit[seg_start..content_end], hashes);
        if !tail.is_empty() {
            full_decoded.push_str(&tail);
        }
    }
    if !full_decoded.trim().is_empty() {
        out_strings.push(full_decoded);
    }
    false
}

pub fn strip_swift_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'#')
            && let Some((end, _)) = skip_swift_string_at(bytes, i)
        {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            if depth > 0 {
                break;
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Extract balanced `(...)` call bodies for `marker` (e.g. `".macro("`, `".package("`), matching
/// across arbitrary whitespace/newlines between `.`, the member identifier, and `(` while ignoring
/// matches inside Swift string literals.
pub fn extract_balanced_calls<'a>(src: &'a str, marker: &str) -> Vec<&'a str> {
    let dot_member = marker.strip_prefix('.').and_then(|s| s.strip_suffix('('));

    let bytes = src.as_bytes();
    let mut results = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if (bytes[i] == b'"' || bytes[i] == b'#')
            && let Some((end, _)) = skip_swift_string_at(bytes, i)
        {
            i = end;
            continue;
        }

        let matched_open_paren = if let Some(member) = dot_member {
            if bytes[i] == b'.' {
                let mut k = i + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                let (ident_ok, after_ident) = if src[k..].starts_with(member) {
                    let end_id = k + member.len();
                    let boundary_ok = end_id == bytes.len()
                        || (!bytes[end_id].is_ascii_alphanumeric() && bytes[end_id] != b'_');
                    (boundary_ok, end_id)
                } else if bytes.get(k) == Some(&b'`')
                    && src[k + 1..].starts_with(member)
                    && bytes.get(k + 1 + member.len()) == Some(&b'`')
                {
                    (true, k + 2 + member.len())
                } else {
                    (false, k)
                };
                if ident_ok {
                    let mut p = after_ident;
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if bytes.get(p) == Some(&b'(') {
                        Some(p)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else if src[i..].starts_with(marker) && marker.ends_with('(') {
            Some(i + marker.len() - 1)
        } else {
            None
        };

        if let Some(open_paren_idx) = matched_open_paren {
            let body_start = open_paren_idx + 1;
            let mut depth = 1usize;
            let mut j = body_start;
            while j < bytes.len() {
                if (bytes[j] == b'"' || bytes[j] == b'#')
                    && let Some((end, _)) = skip_swift_string_at(bytes, j)
                {
                    j = end;
                    continue;
                }
                match bytes[j] {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            results.push(&src[body_start..j]);
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i = open_paren_idx + 1;
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    results
}

fn extract_named_string_arg(s: &str, arg_name: &str) -> Option<String> {
    let mut rest = s;
    while let Some(pos) = rest.find(arg_name) {
        // Ensure `arg_name` is not a suffix of a longer identifier (e.g. `package` vs `subpackage`)
        let valid_prefix = if pos == 0 {
            true
        } else {
            let prev = rest.as_bytes()[pos - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        let after = rest[pos + arg_name.len()..].trim_start();
        if valid_prefix && let Some(after_colon) = after.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(stripped) = val_part.strip_prefix('"') {
                let end = stripped.find('"')?;
                return Some(stripped[..end].to_string());
            }
        }
        rest = &rest[pos + arg_name.len()..];
    }
    None
}

fn extract_dep_names_from_call(call_body: &str) -> Vec<String> {
    let mut names = Vec::new();
    let Some(pos) = call_body.find("dependencies") else {
        return names;
    };
    let after = call_body[pos + "dependencies".len()..].trim_start();
    let Some(after_colon) = after.strip_prefix(':') else {
        return names;
    };
    let val = after_colon.trim_start();
    if !val.starts_with('[') {
        return names;
    }
    let bytes = &val.as_bytes()[1..];
    let mut depth = 1usize;
    let mut in_str = false;
    let mut end_idx = 0usize;
    while end_idx < bytes.len() {
        let b = bytes[end_idx];
        if in_str {
            if b == b'\\' {
                end_idx += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            end_idx += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        end_idx += 1;
    }
    let bracket_body = &val[1..1 + end_idx.min(val.len().saturating_sub(1))];
    for sub_marker in [".target(", ".byName(", ".product("] {
        for sub in extract_balanced_calls(bracket_body, sub_marker) {
            if let Some(n) = extract_named_string_arg(sub, "name")
                && !names.contains(&n)
            {
                names.push(n);
            }
        }
    }
    // Also top-level quoted literals in `[ "DepA", .product(...) ]`
    let bbytes = bracket_body.as_bytes();
    let mut pdepth = 0usize;
    let mut i = 0usize;
    while i < bbytes.len() {
        match bbytes[i] {
            b'(' => {
                pdepth += 1;
                i += 1;
            }
            b')' => {
                pdepth = pdepth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < bbytes.len() {
                    if bbytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bbytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                if pdepth == 0 && i <= bbytes.len() {
                    let s = bracket_body[start..i].to_string();
                    if !names.contains(&s) {
                        names.push(s);
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    names
}

#[cfg(test)]
mod tests;
