//! Pure zero-I/O Link planner (`link.rs`), flag/key-flag assembly, `clang` link argv builder,
//! canonical cache key digest, and unified `ActionKeyBreakdown` producer.

use super::{
    normalize_breakdown_argv, ActionCacheOutcome, ActionKeyBreakdown, ActionKind,
    FileExistenceFact, NormalizationRoots, ToolchainFacts,
};
use crate::direct_macos::cocoapods::{dep_matches_link_name, xcframework_matches_link_name};
use crate::direct_macos::link::{
    drop_rpaths_already_in_base, needs_swift_backdeploy_rpath, push_xcf_flags_dedup,
    target_is_mergeable_library, target_merges_frameworks, target_runpath_search_paths,
};
use crate::direct_macos::toolchain::{
    resolve_linker_opt_flag, target_application_extension_api_only,
    target_enables_swift_cxx_interop, LlvmLtoMode,
};
use crate::pbxproj_build::{split_shell_words, ResolvedPbxTarget, SourceLanguage};
use crate::xcframework::ResolvedXcFrameworkSlice;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Linker-driver flavor for a target built through [`build_link_flags_and_key_flags_pure`].
///
/// Replaces raw target-ID string sniffing (`"SPM_DYN_SWIFT_"` / `"SPM_DYN_CLANG_"`) with an
/// explicit enum:
/// - `Swift` links via `swiftc -emit-library` semantics (`-Xlinker -syslibroot`, unconditional
///   `-rpath /usr/lib/swift`, `-fobjc-link-runtime`),
/// - `ClangOnly` links via `clang -dynamiclib -isysroot` without Swift runtime rpath or
///   `-fobjc-link-runtime`,
/// - `None` is any normal Xcode target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicSpmLinkKind {
    None,
    Swift,
    ClangOnly,
}

impl DynamicSpmLinkKind {
    pub const fn from_has_swift(has_swift: bool) -> Self {
        if has_swift {
            Self::Swift
        } else {
            Self::ClangOnly
        }
    }

    pub fn format_target_id(self, package_identity: &str, framework_name: &str) -> String {
        let prefix = match self {
            Self::Swift => "SPM_DYN_SWIFT_",
            Self::ClangOnly => "SPM_DYN_CLANG_",
            Self::None => "",
        };
        format!("{prefix}{package_identity}_{framework_name}")
    }

    pub fn from_target_id(id: &str) -> Self {
        if id.starts_with("SPM_DYN_CLANG_") {
            Self::ClangOnly
        } else if id.starts_with("SPM_DYN_") {
            Self::Swift
        } else {
            Self::None
        }
    }

    pub const fn is_dynamic_spm(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Pure dependency fact for a built direct target linked into a downstream binary.
#[derive(Debug, Clone)]
pub struct LinkDepFact {
    pub module_name: String,
    pub product_name: String,
    pub product_type: String,
    pub link_path: Option<PathBuf>,
    pub framework_bundle: Option<PathBuf>,
    pub is_mergeable: bool,
    pub has_cxx: bool,
    pub has_swift: bool,
    pub has_spm_deps: bool,
    pub is_appex_or_app: bool,
    pub dynamic_export_digest: Option<[u8; 32]>,
}

/// Pure SwiftPM dependency archive fact for linking.
#[derive(Debug, Clone)]
pub struct SpmLinkFact {
    pub key: String,
    pub archive_path: Option<FileExistenceFact>,
    pub archive_digest: Option<[u8; 32]>,
    pub dynamic_framework_bundle: Option<PathBuf>,
    /// `true` when this dynamic SwiftPM framework must be passed with `-framework <Name>` to the
    /// linker (direct dependency of this target or of a static SwiftPM target reached outside any
    /// dynamic framework). Transitive dynamic frameworks reached only behind another dynamic
    /// framework still contribute `-F <PackageFrameworks>` and are embedded, but are not passed
    /// with `-framework`, matching Xcode 27.2's `Ld` invocation.
    pub link_dynamic_framework: bool,
    pub force_load: bool,
    pub has_cxx: bool,
    pub linker_frameworks: Vec<String>,
    pub linker_libraries: Vec<String>,
}

/// Borrowed zero-clone inputs for building `(link_flags, dep_link_flags, key_flags)` directly
/// in `link.rs::link_target_cached_direct`.
pub struct LinkFlagsSpec<'a> {
    pub target: &'a ResolvedPbxTarget,
    pub is_dylib: bool,
    pub is_appex: bool,
    pub is_unit_test: bool,
    pub export_dynamic: bool,
    pub bundle_loader: Option<&'a Path>,
    pub is_debug: bool,
    pub install_name: Option<&'a str>,
    pub triple: &'a str,
    pub filtered_other_ldflags: &'a [String],
    pub ld_setting_flags: &'a [String],
    pub product_entry_point: Option<&'a str>,
    pub product_libs: &'a [String],
    pub linked_deps: &'a [LinkDepFact],
    pub spm_deps: &'a [SpmLinkFact],
    pub all_linked_xcfs: &'a [&'a ResolvedXcFrameworkSlice],
    pub has_simulator_entitlements: bool,
    pub llvm_lto: LlvmLtoMode,
}

/// Borrowed zero-clone inputs for assembling `clang` linker argv.
pub struct LinkClangArgsSpec<'a> {
    pub target: &'a ResolvedPbxTarget,
    pub is_debug: bool,
    pub object_files: &'a [PathBuf],
    pub spm_deps: &'a [SpmLinkFact],
    pub linked_deps: &'a [LinkDepFact],
    pub link_flags: &'a [String],
    pub dep_link_flags: &'a [String],
    pub output_path: &'a Path,
    pub sim_ent_paths: Option<(&'a Path, &'a Path)>,
    pub llvm_lto: LlvmLtoMode,
    pub lto_obj_path: Option<&'a Path>,
    pub lto_cache_dir: Option<&'a Path>,
}

/// Pure zero-I/O builder for `(link_flags, dep_link_flags, key_flags)` called directly by
/// `link.rs::link_target_cached_direct`.
pub fn build_link_flags_and_key_flags_pure(
    inp: &LinkFlagsSpec<'_>,
    tc: &ToolchainFacts,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let target = inp.target;
    let plat_subdir = tc.sdk_target.sdk_platform_name();
    let dyn_spm_kind = DynamicSpmLinkKind::from_target_id(&target.id);
    let is_dynamic_spm_fw = dyn_spm_kind.is_dynamic_spm();
    let is_dynamic_spm_clang_only = dyn_spm_kind == DynamicSpmLinkKind::ClangOnly;
    let is_dynamic_spm_swift = dyn_spm_kind == DynamicSpmLinkKind::Swift;
    let mut link_flags: Vec<String> = vec!["-target".into(), inp.triple.to_string()];
    // Xcode links Swift dynamic SwiftPM products via `swiftc -emit-library -sdk <sdk>`, which
    // passes `-Xlinker -syslibroot -Xlinker <sdk>` without `-isysroot` so `LC_BUILD_VERSION`
    // records `sdk == minos`, whereas pure C/ObjC dynamic SwiftPM products link via
    // `clang -dynamiclib -isysroot <sdk>` (recording `sdk == SDK version`).
    if is_dynamic_spm_swift {
        link_flags.extend([
            "-Xlinker".into(),
            "-syslibroot".into(),
            "-Xlinker".into(),
            tc.sdk_path.display().to_string(),
        ]);
    } else {
        link_flags.extend(["-isysroot".into(), tc.sdk_path.display().to_string()]);
    }
    link_flags.extend([
        "-L".into(),
        tc.sdk_path.join("usr/lib/swift").display().to_string(),
    ]);
    let push_rpath = |flags: &mut Vec<String>, path: String| {
        flags.extend(["-Xlinker".into(), "-rpath".into(), "-Xlinker".into(), path]);
    };
    let has_linked_spm_deps = inp
        .spm_deps
        .iter()
        .any(|s| s.archive_path.is_some() || s.link_dynamic_framework);
    let target_uses_swift = if is_dynamic_spm_clang_only {
        false
    } else {
        is_dynamic_spm_swift
            || inp.is_unit_test
            || has_linked_spm_deps
            || inp.linked_deps.iter().any(|d| d.has_swift)
            || target
                .sources
                .iter()
                .any(|s| s.language == SourceLanguage::Swift)
            || target
                .build_settings
                .get("SWIFT_VERSION")
                .is_some_and(|v| !v.trim().is_empty())
            || target
                .build_settings
                .get("ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"))
    };
    // Xcode's `swiftc -emit-library` emits `-rpath /usr/lib/swift` unconditionally on Swift
    // dynamic SwiftPM frameworks (including iOS 15+/16+ PackageFrameworks), while pure C/ObjC
    // dynamic SwiftPM frameworks emit no `/usr/lib/swift` rpath.
    if target_uses_swift
        && (is_dynamic_spm_swift
            || needs_swift_backdeploy_rpath(inp.triple, tc.swift_concurrency_min_target.as_deref()))
    {
        push_rpath(&mut link_flags, "/usr/lib/swift".into());
    }
    // Xcode 27.2 adds `-rpath @loader_path` in Debug builds whenever a non-SPM target links
    // SwiftPM packages directly or transitively through a linked framework/library dependency
    // (omitted in Release). Dynamic SwiftPM frameworks express their `@loader_path` rpath via
    // `LD_RUNPATH_SEARCH_PATHS` on `dynamic_spm_link_target` (Debug product frameworks only;
    // omitted for Release builds and leaf promoted internal modules).
    if !is_dynamic_spm_fw
        && inp.is_debug
        && (has_linked_spm_deps
            || inp
                .linked_deps
                .iter()
                .any(|d| !d.is_appex_or_app && d.has_spm_deps))
    {
        push_rpath(&mut link_flags, "@loader_path".into());
    }
    // Match Xcode 27.2 `Ld.xcspec` (`LD_RUNPATH_SEARCH_PATHS` default is empty): do not synthesize
    // `@executable_path/Frameworks` or `@executable_path/../../Frameworks` when the target leaves
    // `LD_RUNPATH_SEARCH_PATHS` unset (e.g. app extensions without embedded frameworks). Only
    // product types that declare a default in Apple's `.xcspec` receive one (`unit-test` below,
    // and macOS `xcode-extension` from `macOSProductTypes.xcspec`).
    let explicit_rpaths = target_runpath_search_paths(target);
    if explicit_rpaths.is_empty()
        && tc.platform == ApplePlatform::MacOs
        && target.product_type == "com.apple.product-type.xcode-extension"
    {
        push_rpath(&mut link_flags, "@loader_path/../Frameworks".into());
    }
    let tc_swift_plat_lib = tc.toolchain_usr_dir.join("lib/swift").join(plat_subdir);
    if tc.has_tc_swift_plat_lib {
        link_flags.extend(["-L".into(), tc_swift_plat_lib.display().to_string()]);
    }
    if inp.is_dylib {
        link_flags.push("-dynamiclib".into());
        if let Some(iname) = inp.install_name {
            link_flags.extend(["-install_name".into(), iname.to_string()]);
        }
        if target_is_mergeable_library(target) {
            link_flags.extend(["-Xlinker".into(), "-make_mergeable".into()]);
        }
    }
    if inp.is_unit_test {
        link_flags.push("-bundle".into());
        for fw in &tc.test_framework_search_dirs {
            let s = fw.display().to_string();
            link_flags.extend(["-F".into(), s.clone()]);
            push_rpath(&mut link_flags, s);
        }
        let plat_pfw = tc.platform_dev_dir.join("Library/PrivateFrameworks");
        if tc.has_plat_private_frameworks {
            let s = plat_pfw.display().to_string();
            link_flags.extend(["-F".into(), s.clone()]);
            push_rpath(&mut link_flags, s);
        }
        let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
        if tc.has_plat_usr_lib {
            let s = plat_usr_lib.display().to_string();
            link_flags.extend(["-L".into(), s.clone()]);
            push_rpath(&mut link_flags, s);
        }
        push_rpath(&mut link_flags, "@loader_path/Frameworks".into());
        link_flags.extend(["-framework".into(), "XCTest".into()]);
        if tc.has_xctest_swift_support {
            link_flags.push("-lXCTestSwiftSupport".into());
        }
        if tc.has_swift_testing_framework {
            link_flags.extend(["-framework".into(), "Testing".into()]);
        }
        if let Some(loader) = inp.bundle_loader {
            link_flags.extend([
                "-Xlinker".into(),
                "-bundle_loader".into(),
                "-Xlinker".into(),
                loader.display().to_string(),
            ]);
        }
    }
    let app_ext_api_only = target_application_extension_api_only(target, inp.is_appex);
    if app_ext_api_only {
        link_flags.push("-fapplication-extension".into());
    }
    for rpath in explicit_rpaths {
        let present = link_flags
            .windows(4)
            .any(|w| w[1] == "-rpath" && w[3] == rpath);
        if !present {
            link_flags.extend(["-Xlinker".into(), "-rpath".into(), "-Xlinker".into(), rpath]);
        }
    }
    let link_opt_flag = resolve_linker_opt_flag(&target.build_settings, inp.is_debug);
    if link_opt_flag == "-O0" {
        link_flags.push("-Xlinker".into());
        link_flags.push("-no_deduplicate".into());
    } else {
        link_flags.push(link_opt_flag);
    }
    link_flags.push("-Xlinker".into());
    link_flags.push("-reproducible".into());
    if target
        .build_settings
        .get("DEAD_CODE_STRIPPING")
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "no" | "0" | "false"))
        .unwrap_or(true)
    {
        link_flags.extend(["-Xlinker".into(), "-dead_strip".into()]);
    }
    if inp.export_dynamic {
        link_flags.extend(["-Xlinker".into(), "-export_dynamic".into()]);
    }
    link_flags.extend(inp.ld_setting_flags.iter().cloned());
    if let Some(entry) = inp.product_entry_point {
        link_flags.extend([
            "-Xlinker".into(),
            "-e".into(),
            "-Xlinker".into(),
            entry.into(),
        ]);
    }
    link_flags.extend(inp.product_libs.iter().cloned());
    link_flags.extend(inp.filtered_other_ldflags.iter().cloned());
    let target_hot_ready = !inp.is_unit_test
        && target
            .build_settings
            .get("OTHER_SWIFT_FLAGS")
            .is_some_and(|raw| {
                split_shell_words(raw)
                    .iter()
                    .any(|t| t == "-enable-implicit-dynamic")
            });
    if target_hot_ready
        && !inp
            .filtered_other_ldflags
            .iter()
            .any(|f| f == "-interposable" || f == "-Wl,-interposable")
    {
        link_flags.extend(["-Xlinker".into(), "-interposable".into()]);
    }

    let mut dep_link_flags: Vec<String> = Vec::new();
    let mut dep_needs_cxx = false;
    for dep in inp.linked_deps {
        if dep.is_appex_or_app {
            continue;
        }
        dep_needs_cxx |= dep.has_cxx;
        let Some(ref dep_link_path) = dep.link_path else {
            continue;
        };
        if let Some(ref fwb) = dep.framework_bundle {
            if let Some(parent) = fwb.parent() {
                dep_link_flags.extend(["-F".into(), parent.display().to_string()]);
            }
            let fw_name = fwb
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Framework");
            if dep.is_mergeable && target_merges_frameworks(target, inp.is_debug) {
                dep_link_flags.extend([
                    "-Xlinker".into(),
                    "-merge_framework".into(),
                    "-Xlinker".into(),
                    fw_name.into(),
                ]);
            } else {
                dep_link_flags.extend(["-framework".into(), fw_name.into()]);
            }
        } else if dep.product_type == "com.apple.product-type.library.dynamic"
            && dep.is_mergeable
            && target_merges_frameworks(target, inp.is_debug)
        {
            dep_link_flags.extend([
                "-Xlinker".into(),
                "-merge_library".into(),
                "-Xlinker".into(),
                dep_link_path.display().to_string(),
            ]);
        }
    }

    for xcf in inp.all_linked_xcfs {
        push_xcf_flags_dedup(xcf, inp.is_appex, &mut dep_link_flags);
    }
    if is_dynamic_spm_fw {
        // Dynamic SwiftPM frameworks (`PackageFrameworks/*.framework`) sit alongside embedded
        // dynamic `.xcframework`s in `Frameworks/` and control their exact rpaths via `link_flags`
        // (`/usr/lib/swift`, `@loader_path`), omitting `@executable_path/Frameworks` (matching Xcode 27.2).
        strip_rpath_flags(&mut dep_link_flags);
    } else {
        drop_rpaths_already_in_base(&link_flags, &mut dep_link_flags);
    }
    let mut all_fws: BTreeSet<String> = target.system_frameworks.iter().cloned().collect();
    let mut all_libs: BTreeSet<String> = target.system_libraries.iter().cloned().collect();
    for spm in inp.spm_deps {
        all_fws.extend(spm.linker_frameworks.iter().cloned());
        all_libs.extend(spm.linker_libraries.iter().cloned());
    }
    let is_local_fw = |fw: &str| {
        inp.linked_deps
            .iter()
            .any(|d| dep_matches_link_name(&d.product_name, &d.module_name, fw))
            || inp
                .all_linked_xcfs
                .iter()
                .any(|x| xcframework_matches_link_name(x, fw))
    };
    for fw in &all_fws {
        if !is_local_fw(fw) {
            dep_link_flags.extend(["-framework".into(), fw.clone()]);
        }
    }
    let weak_fws: BTreeSet<&str> = target
        .weak_system_frameworks
        .iter()
        .map(String::as_str)
        .filter(|fw| !all_fws.contains(*fw))
        .collect();
    for fw in weak_fws {
        if !is_local_fw(fw) {
            dep_link_flags.extend(["-weak_framework".into(), fw.to_string()]);
        }
    }
    for lib in &all_libs {
        if inp
            .linked_deps
            .iter()
            .any(|d| dep_matches_link_name(&d.product_name, &d.module_name, lib))
            || inp
                .all_linked_xcfs
                .iter()
                .any(|x| xcframework_matches_link_name(x, lib))
        {
            continue;
        }
        dep_link_flags.push(format!("-l{lib}"));
    }
    let has_cxx = dep_needs_cxx
        || inp.spm_deps.iter().any(|s| s.has_cxx)
        || target_enables_swift_cxx_interop(&target.build_settings)
        || target
            .sources
            .iter()
            .any(|s| matches!(s.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp));
    if has_cxx && !all_libs.contains("c++") {
        dep_link_flags.push("-lc++".into());
    }
    if !is_dynamic_spm_clang_only
        && (is_dynamic_spm_swift
            || has_linked_spm_deps
            || !inp.all_linked_xcfs.is_empty()
            || target.sources.iter().any(|s| {
                matches!(
                    s.language,
                    SourceLanguage::Swift | SourceLanguage::ObjC | SourceLanguage::ObjCpp
                )
            }))
    {
        dep_link_flags.push("-fobjc-link-runtime".into());
    }

    let mut key_flags = link_flags.clone();
    let mut forced: Vec<&str> = inp
        .spm_deps
        .iter()
        .filter(|s| s.force_load)
        .map(|s| s.key.as_str())
        .collect();
    forced.sort();
    forced.dedup();
    if !forced.is_empty() {
        key_flags.push(format!("--force-load-spm-v2:{}", forced.join(",")));
    }
    let mut dyn_spm_names: Vec<&str> = inp
        .spm_deps
        .iter()
        .filter(|s| s.link_dynamic_framework)
        .filter_map(|s| s.dynamic_framework_bundle.as_deref())
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()))
        .collect();
    dyn_spm_names.sort();
    dyn_spm_names.dedup();
    if !dyn_spm_names.is_empty() {
        key_flags.push(format!("--spm-dyn-fw-v1:{}", dyn_spm_names.join(",")));
    }
    let mut i = 0usize;
    while i < dep_link_flags.len() {
        if (dep_link_flags[i] == "-F" || dep_link_flags[i] == "-L") && i + 1 < dep_link_flags.len()
        {
            i += 2;
            continue;
        }
        if dep_link_flags[i] == "-Xlinker"
            && dep_link_flags.get(i + 1).map(String::as_str) == Some("-merge_library")
            && dep_link_flags.get(i + 2).map(String::as_str) == Some("-Xlinker")
            && i + 3 < dep_link_flags.len()
        {
            let fname = Path::new(&dep_link_flags[i + 3])
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&dep_link_flags[i + 3]);
            key_flags.push(format!("-merge_library:{fname}"));
            i += 4;
            continue;
        }
        key_flags.push(dep_link_flags[i].clone());
        i += 1;
    }
    if inp.llvm_lto.is_enabled() {
        key_flags.push(format!("--llvm-lto={}", inp.llvm_lto.as_str()));
    }
    if inp.has_simulator_entitlements {
        key_flags.push("--sim-entitlements-v1".to_string());
    }

    (link_flags, dep_link_flags, key_flags)
}

/// Pure zero-I/O `clang` linker argv assembly called directly by `link.rs`.
fn strip_rpath_flags(flags: &mut Vec<String>) {
    let mut cleaned = Vec::with_capacity(flags.len());
    let mut i = 0usize;
    while i < flags.len() {
        if flags[i] == "-Xlinker"
            && flags.get(i + 1).map(String::as_str) == Some("-rpath")
            && flags.get(i + 2).map(String::as_str) == Some("-Xlinker")
            && i + 3 < flags.len()
        {
            i += 4;
            continue;
        }
        if flags[i] == "-rpath" && i + 1 < flags.len() {
            i += 2;
            continue;
        }
        cleaned.push(std::mem::take(&mut flags[i]));
        i += 1;
    }
    *flags = cleaned;
}

pub fn build_link_clang_args_pure(inp: &LinkClangArgsSpec<'_>) -> Vec<String> {
    let target = inp.target;
    let mut clang_args = inp.link_flags.to_vec();
    for o in inp.object_files {
        clang_args.push(o.display().to_string());
    }
    let mut seen_dyn_spm_dirs: BTreeSet<&Path> = BTreeSet::new();
    let mut seen_dyn_spm_fws: BTreeSet<String> = BTreeSet::new();
    for spm in inp.spm_deps {
        if let Some(ref fw_dir) = spm.dynamic_framework_bundle {
            if let Some(parent) = fw_dir.parent()
                && seen_dyn_spm_dirs.insert(parent)
            {
                clang_args.push("-F".into());
                clang_args.push(parent.display().to_string());
            }
            if spm.link_dynamic_framework
                && let Some(fw_name) = fw_dir.file_stem().and_then(|s| s.to_str())
                && seen_dyn_spm_fws.insert(fw_name.to_string())
            {
                clang_args.push("-framework".into());
                clang_args.push(fw_name.to_string());
            }
        }
    }
    for spm in inp.spm_deps {
        if spm.dynamic_framework_bundle.is_some() {
            continue;
        }
        if let Some(ref ap) = spm.archive_path
            && ap.exists
        {
            if spm.force_load {
                clang_args.push("-Xlinker".into());
                clang_args.push("-force_load".into());
                clang_args.push("-Xlinker".into());
                clang_args.push(ap.path.display().to_string());
            } else {
                clang_args.push(ap.path.display().to_string());
            }
        }
    }
    for dep in inp.linked_deps {
        if let Some(ref dep_link_path) = dep.link_path {
            let merged_dylib = dep.product_type == "com.apple.product-type.library.dynamic"
                && dep.is_mergeable
                && target_merges_frameworks(target, inp.is_debug);
            if !dep.is_appex_or_app && dep.framework_bundle.is_none() && !merged_dylib {
                clang_args.push(dep_link_path.display().to_string());
            }
        }
    }
    clang_args.extend(inp.dep_link_flags.iter().cloned());
    if let Some((xml_p, der_p)) = inp.sim_ent_paths {
        clang_args.extend([
            "-Xlinker".into(),
            "-sectcreate".into(),
            "-Xlinker".into(),
            "__TEXT".into(),
            "-Xlinker".into(),
            "__entitlements".into(),
            "-Xlinker".into(),
            xml_p.display().to_string(),
            "-Xlinker".into(),
            "-sectcreate".into(),
            "-Xlinker".into(),
            "__TEXT".into(),
            "-Xlinker".into(),
            "__ents_der".into(),
            "-Xlinker".into(),
            der_p.display().to_string(),
        ]);
    }
    if inp.llvm_lto.is_enabled() {
        if let Some(lto_obj) = inp.lto_obj_path {
            clang_args.push("-Xlinker".into());
            clang_args.push("-object_path_lto".into());
            clang_args.push("-Xlinker".into());
            clang_args.push(lto_obj.display().to_string());
        }
        if inp.llvm_lto == LlvmLtoMode::Thin
            && let Some(lto_cache) = inp.lto_cache_dir
        {
            clang_args.push("-Xlinker".into());
            clang_args.push("-cache_path_lto".into());
            clang_args.push("-Xlinker".into());
            clang_args.push(lto_cache.display().to_string());
        }
    }
    clang_args.push("-o".into());
    clang_args.push(inp.output_path.display().to_string());
    clang_args
}

/// Pure zero-I/O inputs for computing a link CAS key digest (`xcloom-direct-link-v4`).
pub struct LinkCacheKeyPureInput<'a> {
    pub tc_domain: &'a [u8; 32],
    pub triple: &'a str,
    pub is_dylib: bool,
    pub is_appex: bool,
    pub is_debug: bool,
    pub install_name: Option<&'a str>,
    pub norm_roots: &'a NormalizationRoots,
    pub key_flags: &'a [String],
    pub ordered_input_digests: &'a [[u8; 32]],
    pub cocoapods_state_digest: Option<[u8; 32]>,
}

/// Canonical pure zero-I/O link CAS key digest called directly by
/// `keys.rs::compute_link_cache_key_with_stat_cache`.
pub fn compute_link_cache_key_pure(inp: &LinkCacheKeyPureInput<'_>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-direct-link-v4\0");
    hasher.update(inp.tc_domain);
    hasher.update(inp.triple.as_bytes());
    hasher.update(b"\0");
    hasher.update([
        u8::from(inp.is_dylib),
        u8::from(inp.is_appex),
        u8::from(inp.is_debug),
    ]);
    hasher.update(inp.install_name.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    for f in inp.key_flags {
        let norm = inp.norm_roots.normalize_cache_key_arg(f);
        hasher.update(norm.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update((inp.ordered_input_digests.len() as u64).to_le_bytes());
    for d in inp.ordered_input_digests {
        hasher.update(d);
    }
    if let Some(cp_digest) = inp.cocoapods_state_digest {
        hasher.update(b"CP\0");
        hasher.update(cp_digest);
    }
    hex::encode(hasher.finalize())
}

/// Unified spec for producing a Link [`ActionKeyBreakdown`] in `link.rs`.
pub struct LinkBreakdownSpec<'a> {
    pub target_name: &'a str,
    pub product_name: &'a str,
    pub key_flags: &'a [String],
    pub roots: &'a NormalizationRoots,
    pub tool_ver: String,
    pub source_inputs: BTreeMap<String, String>,
    pub upstream_abi: BTreeMap<String, String>,
    pub link_key: String,
    pub outcome: ActionCacheOutcome,
}

/// Single canonical producer for Link [`ActionKeyBreakdown`]s.
pub fn build_link_action_breakdown(inp: LinkBreakdownSpec<'_>) -> ActionKeyBreakdown {
    ActionKeyBreakdown {
        action_id: format!("link:{}:{}", inp.target_name, inp.product_name),
        target_name: inp.target_name.to_string(),
        kind: ActionKind::Link,
        tool_ver: inp.tool_ver,
        normalized_argv: normalize_breakdown_argv(inp.key_flags, inp.roots),
        env: BTreeMap::new(),
        source_inputs: inp.source_inputs,
        upstream_abi: inp.upstream_abi,
        pcm_hash: None,
        digest: inp.link_key,
        outcome: inp.outcome,
    }
}
