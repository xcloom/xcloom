//! Host Swift macro plugin directory discovery, compiler CLI flag formatting,
//! and untrusted-plugin gating.

use super::{CompiledHostMacroPlugin, SpmMacroTargetSpec};
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};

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
pub(super) fn is_macho_or_fat_binary(path: &Path) -> bool {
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
