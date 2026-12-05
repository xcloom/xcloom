//! The one table of build settings the Direct engine handles, and which module owns each.
//!
//! Every setting the engine reads to decide a command line, an output file or a signature is
//! listed in [`SETTINGS`] with its [`Handling`] and its [`Owner`]. Each owner is one module that
//! both produces what the setting changes (arguments, entitlements, files) and reports, through
//! [`Owner::issues`], the values it cannot reproduce. Preflight (`eligibility`) uses only this
//! table and those reports, so what preflight accepts and what the build does come from the same
//! functions. Cache keys hash the arguments each owner produces, so a modeled setting reaches
//! the key through its arguments.
//!
//! The tests hold the table and the owners together: every string literal that names a setting
//! in an owner's module must be registered to that owner; every setting registered as
//! [`Handling::Modeled`] (outside [`Owner::Engine`]) must change what its owner produces for some
//! value; every [`Handling::Guarded`] setting must produce an issue for some value.

use crate::pbxproj_build::ResolvedPbxTarget;
use xcloom_core::config::ApplePlatform;

/// The module that reads a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Owner {
    /// Read by compile, link and planning code written before this table (`objc_fw`,
    /// `swift_compile`, `link`, `toolchain`); no per-value checks.
    Engine,
    /// `clang_settings`.
    Clang,
    /// `swift_settings`.
    Swift,
    /// `link_settings`.
    Link,
    /// `metal_settings`.
    Metal,
    /// `entitlement_settings` (macOS signed entitlements).
    Entitlements,
    /// `signing` (hardened runtime, base entitlement injection).
    Signing,
    /// `infoplist_preprocess`.
    InfoPlist,
    /// `pbxproj_build::SourceFileFilter`.
    SourceFilter,
    /// `extra_compilers::codegen_mode` (Core ML and Intents code generation).
    Codegen,
    /// The one architecture the engine builds (`EXCLUDED_ARCHS`).
    Arch,
}

/// How the engine treats a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handling {
    /// The owner turns the value into arguments, files or entitlements.
    Modeled(Owner),
    /// The setting reaches a tool option only as that option's default (`$(X)`), and the owner
    /// reads it in the option's place.
    Indirect(Owner),
    /// The owner does not reproduce the setting; it reports the values that would change the
    /// product (so the target falls back) and accepts the rest.
    Guarded(Owner),
    /// Changes only diagnostics, indexing or debug-info layout, never the product.
    NoProductEffect,
}

use Handling::{Guarded, Indirect, Modeled, NoProductEffect};
use Owner::*;

/// Every setting the engine reads, once.
pub(crate) const SETTINGS: &[(&str, Handling)] = &[
    // Compile, link and planning code that predates the table.
    ("BUNDLE_LOADER", Modeled(Engine)),
    ("CLANG_CXX_LANGUAGE_STANDARD", Modeled(Engine)),
    ("CLANG_CXX_LIBRARY", Modeled(Engine)),
    ("CLANG_ENABLE_MODULES", Modeled(Engine)),
    ("CLANG_ENABLE_OBJC_ARC", Modeled(Engine)),
    ("CLANG_ENABLE_OBJC_WEAK", Modeled(Engine)),
    ("DEAD_CODE_STRIPPING", Modeled(Engine)),
    ("ENABLE_NS_ASSERTIONS", Modeled(Engine)),
    ("ENABLE_STRICT_OBJC_MSGSEND", Modeled(Engine)),
    ("FRAMEWORK_SEARCH_PATHS", Modeled(Engine)),
    ("GCC_C_LANGUAGE_STANDARD", Modeled(Engine)),
    ("GCC_ENABLE_CPP_EXCEPTIONS", Modeled(Engine)),
    ("GCC_ENABLE_CPP_RTTI", Modeled(Engine)),
    ("GCC_NO_COMMON_BLOCKS", Modeled(Engine)),
    ("GCC_OPTIMIZATION_LEVEL", Modeled(Engine)),
    ("GCC_PREPROCESSOR_DEFINITIONS", Modeled(Engine)),
    ("LD_OPTIMIZATION_LEVEL", Modeled(Engine)),
    ("LD_RUNPATH_SEARCH_PATHS", Modeled(Engine)),
    ("LLVM_LTO", Modeled(Engine)),
    ("OTHER_SWIFT_FLAGS", Modeled(Engine)),
    ("SDKROOT", Modeled(Engine)),
    ("SWIFT_ACTIVE_COMPILATION_CONDITIONS", Modeled(Engine)),
    ("SWIFT_DEFAULT_ACTOR_ISOLATION", Modeled(Engine)),
    ("SWIFT_ENABLE_BARE_SLASH_REGEX", Modeled(Engine)),
    ("SWIFT_LTO", Modeled(Engine)),
    ("SWIFT_OBJC_INTEROP_MODE", Modeled(Engine)),
    ("SWIFT_OPTIMIZATION_LEVEL", Modeled(Engine)),
    ("SWIFT_STRICT_CONCURRENCY", Modeled(Engine)),
    ("APPLICATION_EXTENSION_API_ONLY", Indirect(Engine)),
    ("CURRENT_ARCH", Indirect(Engine)),
    ("DEBUG_INFORMATION_FORMAT", Indirect(Engine)),
    ("LD_ENTRY_POINT", Indirect(Engine)),
    ("MAKE_MERGEABLE", Indirect(Engine)),
    // Also the default of OTHER_LDRFLAGS, which only master-object links read.
    ("OTHER_LDFLAGS", Indirect(Engine)),
    ("PRODUCT_MODULE_NAME", Indirect(Engine)),
    ("SWIFT_APPROACHABLE_CONCURRENCY", Indirect(Engine)),
    // Clang.xcspec code generation.
    ("GCC_ENABLE_OBJC_EXCEPTIONS", Modeled(Clang)),
    ("GCC_FAST_MATH", Modeled(Clang)),
    ("GCC_INLINES_ARE_PRIVATE_EXTERN", Modeled(Clang)),
    ("GCC_SYMBOLS_PRIVATE_EXTERN", Modeled(Clang)),
    // Swift.xcspec code generation.
    ("SWIFT_COMPILATION_MODE", Modeled(Swift)),
    ("SWIFT_EMIT_MODULE_INTERFACE", Modeled(Swift)),
    ("SWIFT_ENABLE_LIBRARY_EVOLUTION", Modeled(Swift)),
    ("SWIFT_ENABLE_TESTABILITY", Modeled(Swift)),
    ("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", Modeled(Swift)),
    ("SWIFT_WHOLE_MODULE_OPTIMIZATION", Modeled(Swift)),
    ("BUILD_LIBRARY_FOR_DISTRIBUTION", Indirect(Swift)),
    ("ENABLE_TESTABILITY", Indirect(Swift)),
    // Ld.xcspec.
    ("DYLIB_INSTALL_NAME_BASE", Modeled(Link)),
    ("EXPORTED_SYMBOLS_FILE", Modeled(Link)),
    ("LIBRARY_SEARCH_PATHS", Modeled(Link)),
    ("REEXPORTED_FRAMEWORK_NAMES", Modeled(Link)),
    ("REEXPORTED_LIBRARY_NAMES", Modeled(Link)),
    ("UNEXPORTED_SYMBOLS_FILE", Modeled(Link)),
    ("LD_DYLIB_INSTALL_NAME", Indirect(Link)),
    ("SEPARATE_SYMBOL_EDIT", Guarded(Link)),
    // MetalCompiler.xcspec.
    ("MTL_COMPILER_FLAGS", Modeled(Metal)),
    ("MTL_ENABLE_DEBUG_INFO", Modeled(Metal)),
    ("MTL_ENABLE_MODULES", Modeled(Metal)),
    ("MTL_FAST_MATH", Modeled(Metal)),
    ("MTL_HEADER_SEARCH_PATHS", Modeled(Metal)),
    ("MTL_LANGUAGE_REVISION", Modeled(Metal)),
    ("MTL_MATH_FP32_FUNCTIONS", Modeled(Metal)),
    ("MTL_MATH_MODE", Modeled(Metal)),
    ("MTL_OPTIMIZATION_LEVEL", Modeled(Metal)),
    ("MTL_PREPROCESSOR_DEFINITIONS", Modeled(Metal)),
    ("MTL_TREAT_WARNINGS_AS_ERRORS", NoProductEffect),
    // CoreBuildSystem.xcspec "App Sandbox & Hardened Runtime" (macOS entitlements).
    ("AUTOMATION_APPLE_EVENTS", Modeled(Entitlements)),
    ("ENABLE_APP_SANDBOX", Modeled(Entitlements)),
    ("ENABLE_FILE_ACCESS_DOWNLOADS_FOLDER", Modeled(Entitlements)),
    ("ENABLE_FILE_ACCESS_MOVIES_FOLDER", Modeled(Entitlements)),
    ("ENABLE_FILE_ACCESS_MUSIC_FOLDER", Modeled(Entitlements)),
    ("ENABLE_FILE_ACCESS_PICTURE_FOLDER", Modeled(Entitlements)),
    ("ENABLE_INCOMING_NETWORK_CONNECTIONS", Modeled(Entitlements)),
    ("ENABLE_OUTGOING_NETWORK_CONNECTIONS", Modeled(Entitlements)),
    ("ENABLE_RESOURCE_ACCESS_AUDIO_INPUT", Modeled(Entitlements)),
    ("ENABLE_RESOURCE_ACCESS_BLUETOOTH", Modeled(Entitlements)),
    ("ENABLE_RESOURCE_ACCESS_CALENDARS", Modeled(Entitlements)),
    ("ENABLE_RESOURCE_ACCESS_CAMERA", Modeled(Entitlements)),
    ("ENABLE_RESOURCE_ACCESS_CONTACTS", Modeled(Entitlements)),
    ("ENABLE_RESOURCE_ACCESS_LOCATION", Modeled(Entitlements)),
    (
        "ENABLE_RESOURCE_ACCESS_PHOTO_LIBRARY",
        Modeled(Entitlements),
    ),
    ("ENABLE_RESOURCE_ACCESS_PRINTING", Modeled(Entitlements)),
    ("ENABLE_RESOURCE_ACCESS_USB", Modeled(Entitlements)),
    ("ENABLE_USER_SELECTED_FILES", Modeled(Entitlements)),
    (
        "RUNTIME_EXCEPTION_ALLOW_DYLD_ENVIRONMENT_VARIABLES",
        Modeled(Entitlements),
    ),
    ("RUNTIME_EXCEPTION_ALLOW_JIT", Modeled(Entitlements)),
    (
        "RUNTIME_EXCEPTION_ALLOW_UNSIGNED_EXECUTABLE_MEMORY",
        Modeled(Entitlements),
    ),
    ("RUNTIME_EXCEPTION_DEBUGGING_TOOL", Modeled(Entitlements)),
    (
        "RUNTIME_EXCEPTION_DISABLE_EXECUTABLE_PAGE_PROTECTION",
        Modeled(Entitlements),
    ),
    (
        "RUNTIME_EXCEPTION_DISABLE_LIBRARY_VALIDATION",
        Modeled(Entitlements),
    ),
    // Code signing.
    ("ENABLE_HARDENED_RUNTIME", Modeled(Signing)),
    ("CODE_SIGN_INJECT_BASE_ENTITLEMENTS", Guarded(Signing)),
    // Info.plist preprocessing (Cpp.xcspec).
    ("INFOPLIST_OTHER_PREPROCESSOR_FLAGS", Modeled(InfoPlist)),
    ("INFOPLIST_PREFIX_HEADER", Modeled(InfoPlist)),
    ("INFOPLIST_PREPROCESS", Modeled(InfoPlist)),
    ("INFOPLIST_PREPROCESSOR_DEFINITIONS", Modeled(InfoPlist)),
    // Build-phase file filters.
    ("EXCLUDED_SOURCE_FILE_NAMES", Modeled(SourceFilter)),
    ("INCLUDED_SOURCE_FILE_NAMES", Modeled(SourceFilter)),
    // Core ML and Intents code generation.
    ("COREML_CODEGEN_LANGUAGE", Modeled(Codegen)),
    ("INTENTS_CODEGEN_LANGUAGE", Modeled(Codegen)),
    // Architectures.
    ("EXCLUDED_ARCHS", Guarded(Arch)),
    // Diagnostics only: the engine does not reproduce Xcode's warning set and does not need to
    // for a correct product.
    ("GCC_TREAT_WARNINGS_AS_ERRORS", NoProductEffect),
    ("SWIFT_TREAT_WARNINGS_AS_ERRORS", NoProductEffect),
    ("SWIFT_SUPPRESS_WARNINGS", NoProductEffect),
    ("SWIFT_WARNINGS_AS_ERRORS_GROUPS", NoProductEffect),
    ("SWIFT_WARNINGS_AS_WARNINGS_GROUPS", NoProductEffect),
    (
        "GCC_TREAT_IMPLICIT_FUNCTION_DECLARATIONS_AS_ERRORS",
        NoProductEffect,
    ),
    (
        "GCC_TREAT_INCOMPATIBLE_POINTER_TYPE_WARNINGS_AS_ERRORS",
        NoProductEffect,
    ),
    ("WARNING_CFLAGS", NoProductEffect),
    ("ENABLE_SECURITY_COMPILER_WARNINGS", NoProductEffect),
    // Clang.xcspec: YES passes nothing, NO (the default) turns the non-modular include warning
    // into an error; either way a build that compiles produces the same objects.
    (
        "CLANG_ALLOW_NON_MODULAR_INCLUDES_IN_FRAMEWORK_MODULES",
        NoProductEffect,
    ),
    ("CLANG_MODULES_DISABLE_PRIVATE_WARNING", NoProductEffect),
    ("CLANG_MACRO_BACKTRACE_LIMIT", NoProductEffect),
    ("CLANG_STATIC_ANALYZER_MODE", NoProductEffect),
    ("CLANG_TIDY_BUGPRONE_ASSERT_SIDE_EFFECT", NoProductEffect),
    ("CLANG_TIDY_BUGPRONE_INFINITE_LOOP", NoProductEffect),
    (
        "CLANG_TIDY_BUGPRONE_MOVE_FORWARDING_REFERENCE",
        NoProductEffect,
    ),
    (
        "CLANG_TIDY_BUGPRONE_REDUNDANT_BRANCH_CONDITION",
        NoProductEffect,
    ),
    ("CLANG_TIDY_MISC_REDUNDANT_EXPRESSION", NoProductEffect),
    ("diagnostic_message_length", NoProductEffect),
    ("print_note_include_stack", NoProductEffect),
    ("LD_WARN_DUPLICATE_LIBRARIES", NoProductEffect),
    ("LD_WARN_UNUSED_DYLIBS", NoProductEffect),
    ("LINKER_DISPLAYS_MANGLED_NAMES", NoProductEffect),
    // Defaults of options that only affect indexing, diagnostics or module debug info.
    ("CLANG_ENABLE_MODULE_DEBUGGING", NoProductEffect),
    ("COLOR_DIAGNOSTICS", NoProductEffect),
    ("INDEX_ENABLE_DATA_STORE", NoProductEffect),
    ("INDEX_STORE_COMPRESS", NoProductEffect),
    ("INDEX_STORE_ONLY_PROJECT_FILES", NoProductEffect),
];

/// Families handled by prefix: `SWIFT_UPCOMING_FEATURE_*` become `-enable-upcoming-feature`
/// flags (the `MIGRATE` mode is reported by `swift_settings::issues`); the rest are warnings.
pub(crate) const PREFIXES: &[(&str, Handling)] = &[
    ("SWIFT_UPCOMING_FEATURE_", Modeled(Swift)),
    ("CLANG_WARN_", NoProductEffect),
    ("GCC_WARN_", NoProductEffect),
    ("CLANG_ANALYZER_", NoProductEffect),
];

/// How the engine handles `name`; `None` when it does not read it.
pub(crate) fn lookup(name: &str) -> Option<Handling> {
    SETTINGS
        .iter()
        .find(|(n, _)| *n == name)
        .or_else(|| PREFIXES.iter().find(|(p, _)| name.starts_with(p)))
        .map(|(_, h)| *h)
}

impl Owner {
    pub(crate) const ALL: &'static [Owner] = &[
        Engine,
        Clang,
        Swift,
        Link,
        Metal,
        Entitlements,
        Signing,
        InfoPlist,
        SourceFilter,
        Codegen,
        Arch,
    ];

    /// `(setting, value)` of each of this owner's settings that `target` sets to a value the
    /// engine cannot reproduce on `platform`.
    pub(crate) fn issues(
        self,
        target: &ResolvedPbxTarget,
        platform: ApplePlatform,
    ) -> Vec<(String, String)> {
        let s = &target.build_settings;
        match self {
            Engine => Vec::new(),
            Clang => super::clang_settings::issues(s),
            Swift => super::swift_settings::issues(s),
            Link => super::link_settings::link_setting_issues(s),
            Metal if target.metal_sources.is_empty() => Vec::new(),
            Metal => {
                let root = s.get("SRCROOT").map_or("/", String::as_str);
                super::metal_settings::setting_args(s, platform, std::path::Path::new(root))
                    .err()
                    .into_iter()
                    .collect()
            }
            Entitlements if platform != ApplePlatform::MacOs => Vec::new(),
            Entitlements => super::entitlement_settings::entitlements_from_settings(s)
                .err()
                .into_iter()
                .collect(),
            Signing => super::signing::sign_setting_issues(s, platform),
            InfoPlist => super::infoplist_preprocess::issues(s),
            SourceFilter => crate::pbxproj_build::SourceFileFilter::from_settings(s)
                .err()
                .map(|pattern| {
                    (
                        "EXCLUDED_SOURCE_FILE_NAMES / INCLUDED_SOURCE_FILE_NAMES".to_string(),
                        pattern,
                    )
                })
                .into_iter()
                .collect(),
            Codegen => [
                (!target.ml_models.is_empty(), "COREML_CODEGEN_LANGUAGE"),
                (
                    !target.intent_definitions.is_empty(),
                    "INTENTS_CODEGEN_LANGUAGE",
                ),
            ]
            .into_iter()
            .filter(|(has_inputs, _)| *has_inputs)
            .filter_map(|(_, k)| {
                super::extra_compilers::codegen_mode(target, k)
                    .err()
                    .map(|v| (k.to_string(), v))
            })
            .collect(),
            Arch => super::eligibility::excluded_arch_issue(
                s,
                &super::toolchain::macos_direct_target_arch(platform, s),
            )
            .into_iter()
            .collect(),
        }
    }
}

#[cfg(test)]
#[path = "setting_registry_tests.rs"]
mod tests;
