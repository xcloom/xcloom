//! Cross-platform Dual-Toolchain Swift Macro plugin support (host prebuilt `-plugin-path`
//! discovery + custom `.macro(...)` host compilation & `-load-plugin-executable` wiring with
//! zero-trust `allow_untrusted_plugins` gating), remote SwiftPM `Package.resolved` (v1/v2/v3)
//! checkout resolution, C/ObjC/C++ `module.modulemap` synthesis, and Swift 6 `Sendable`
//! `Bundle.module` accessor generation.

mod detect;
mod host_build;
mod manifest;
mod plugin_args;
mod resolved;
mod zero_trust;

pub use detect::{
    detect_spm_macro_targets, detect_spm_macro_targets_from_dump_json,
    detect_spm_macro_targets_from_manifest_str,
};
pub use host_build::{
    build_host_macro_cli_args, build_host_macro_cli_args_with_cache,
    build_host_macro_cli_args_with_system, build_host_macro_package_cli_args,
    compile_host_macro_target, compile_host_macro_target_with_context, compute_host_macro_pkg_hash,
    compute_host_macro_pkg_hash_with_context, locate_compiled_macro_plugin_in_scratch,
    strip_darwin_cross_env, HostMacroHashContext,
};
pub(crate) use host_build::{
    compiled_macro_from_path, locate_staged_macro_plugin, stage_macro_plugin_atomically,
    HostMacroFlockGuard,
};
pub use manifest::{
    dir_has_any_spm_manifest, extract_balanced_calls, is_spm_manifest_filename,
    list_confined_spm_manifests_in_dir, read_confined_manifest_file, read_confined_package_swift,
};
pub use plugin_args::{
    check_custom_macros_allowed, discover_host_swift_plugin_dirs,
    ensure_spm_manifest_host_eval_allowed, spm_cli_host_plugin_args,
    spm_cli_load_plugin_executable_args, swiftc_host_plugin_args,
    swiftc_load_plugin_executable_args,
};
pub use resolved::{
    collect_transitive_macro_deps, discover_and_parse_package_resolved,
    ensure_or_synthesize_c_modulemap, ensure_or_synthesize_c_modulemap_cached,
    parse_package_resolved_str, parse_package_swift_dependencies,
    render_swift6_sendable_bundle_module_accessor, resolve_remote_spm_checkout_dir,
    spm_package_identity_from_url, ResolvedSpmPin,
};
pub use xcloom_core::swift_syntax::strip_swift_comments;
pub use zero_trust::{
    contains_response_file_arg, enforce_zero_trust_spm_tree, scan_manifest_for_untrusted_targets,
};

#[cfg(test)]
use plugin_args::is_macho_or_fat_binary;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;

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

#[cfg(test)]
mod tests;
