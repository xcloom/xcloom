//! SwiftPM C/ObjC/C++/Assembly compilation flags and ObjC resource bundle accessor generation.

use super::{
    c99_ext_identifier, clang_unhashed_debug_prefix_flags, compile_c_files_batched_direct,
    fingerprint_xcframework_slice, fs, hash_modulemap_normalized, normalize_c_std,
    spm_objc_arc_disabled, spm_objc_modules_disabled, test_framework_search_dirs, wait_pcm_ready,
    BTreeMap, BTreeSet, BatchedClangSpec, CoreBudget, DirectBuildCtx, LlvmLtoMode, Path, PathBuf,
    PbxSourceFile, ResolvedSpmTarget, ResolvedXcFrameworkSlice, Sha256, SourceLanguage,
    SpmSingleTargetSpec,
};
use anyhow::Result;
use sha2::Digest;

/// Build `(hashed_flags, unhashed_flags)` for a C/ObjC/C++/ObjC++/Assembly file in a SwiftPM
/// target. SwiftPM compiles Objective-C / Objective-C++ files with Clang modules (`-fmodules`,
/// `-fmodules-cache-path=<module_cache>`) and ARC (`-fobjc-arc`, unless `-fno-objc-arc` is set)
/// enabled by default so `@import Foundation;` and SDK module imports work out of the box.
#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn build_spm_c_source_compile_args(
    spec: &ResolvedSpmTarget,
    src: &PbxSourceFile,
    triple: &str,
    sdk_path: &Path,
    clang_opt_flag: &str,
    llvm_lto: LlvmLtoMode,
    hdr_dirs: &[PathBuf],
    dep_modulemaps: &[PathBuf],
    target_xcframeworks: &[ResolvedXcFrameworkSlice],
    shared_module_cache: &Path,
) -> (Vec<String>, Vec<String>) {
    let mut flags = vec![
        "-target".to_string(),
        triple.to_string(),
        "-isysroot".to_string(),
        sdk_path.display().to_string(),
        clang_opt_flag.to_string(),
        "-DSWIFT_PACKAGE=1".to_string(),
    ];
    if src.language != SourceLanguage::Assembly {
        if let Some(lto_flag) = llvm_lto.clang_flag() {
            flags.push(lto_flag.to_string());
        }
        flags.push("-g".into());
        if clang_opt_flag == "-O0" {
            flags.push("-DDEBUG=1".into());
        }
    }
    let is_objc = matches!(src.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp);
    let cxx = matches!(src.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp);
    let extra = if cxx { &spec.cxx_flags[..] } else { &[] };
    let options = spec.c_flags.iter().chain(extra);
    let enable_modules = is_objc && !spm_objc_modules_disabled(spec, src.language.clone());
    if is_objc && !spm_objc_arc_disabled(spec, src.language.clone()) {
        flags.push("-fobjc-arc".into());
    }
    if enable_modules {
        flags.push("-fmodules".into());
        let has_explicit_module_name = options.clone().any(|f| f.starts_with("-fmodule-name="));
        if !has_explicit_module_name && !spec.module_name.is_empty() {
            flags.push(format!("-fmodule-name={}", spec.module_name));
        }
    }
    if cxx {
        let std_cxx = spec
            .cxx_language_standard
            .as_deref()
            .map(normalize_c_std)
            .unwrap_or_else(|| "gnu++17".to_string());
        flags.push(format!("-std={std_cxx}"));
    } else if src.language != SourceLanguage::Assembly
        && let Some(cstd) = &spec.c_language_standard
    {
        flags.push(format!("-std={}", normalize_c_std(cstd)));
    }
    flags.extend(options.cloned());
    for hd in hdr_dirs {
        flags.push("-I".into());
        flags.push(hd.display().to_string());
    }
    for xcf in target_xcframeworks {
        flags.extend(xcf.compiler_flags_clang());
    }

    let mut unhashed = clang_unhashed_debug_prefix_flags(&spec.package_root, None);
    if enable_modules {
        unhashed.push(format!(
            "-fmodules-cache-path={}",
            shared_module_cache.display()
        ));
        let mut seen_mms: BTreeSet<&Path> = BTreeSet::new();
        for mm in dep_modulemaps {
            if mm.is_file() && seen_mms.insert(mm.as_path()) {
                unhashed.push(format!("-fmodule-map-file={}", mm.display()));
                if let Some(parent) = mm.parent() {
                    unhashed.push("-I".into());
                    unhashed.push(parent.display().to_string());
                }
            }
        }
        for xcf in target_xcframeworks {
            if xcf.framework_name.is_none()
                && let Some(ref mm) = xcf.modulemap_path
                && mm.is_file()
                && seen_mms.insert(mm.as_path())
            {
                unhashed.push(format!("-fmodule-map-file={}", mm.display()));
            }
        }
    }
    (flags, unhashed)
}

/// Render SwiftPM's Objective-C `SWIFTPM_MODULE_BUNDLE` header and implementation pair for a
/// C/ObjC SwiftPM target that declares resources (matching SwiftPM's `ClangTargetBuildDescription`).
pub(in crate::direct_macos) fn render_objc_spm_resource_bundle_accessor(
    module_name: &str,
    bundle_name: &str,
) -> (String, String) {
    let c99_mod = c99_ext_identifier(module_name);
    let escaped_bundle = bundle_name.replace('\\', "\\\\").replace('"', "\\\"");
    let hdr = format!(
        "#ifdef __OBJC__\n\
         #import <Foundation/Foundation.h>\n\n\
         #if __cplusplus\n\
         extern \"C\" {{\n\
         #endif\n\n\
         NSBundle* {c99_mod}_SWIFTPM_MODULE_BUNDLE(void);\n\n\
         #define SWIFTPM_MODULE_BUNDLE {c99_mod}_SWIFTPM_MODULE_BUNDLE()\n\n\
         #if __cplusplus\n\
         }}\n\
         #endif\n\
         #endif\n"
    );
    let impl_m = format!(
        "#import <Foundation/Foundation.h>\n\n\
         NSBundle* {c99_mod}_SWIFTPM_MODULE_BUNDLE(void) {{\n\
             NSString *bundleName = @\"{escaped_bundle}\";\n\
             NSArray<NSURL*> *candidates = @[\n\
                 NSBundle.mainBundle.resourceURL,\n\
                 [NSBundle bundleForClass:[NSObject class]].resourceURL,\n\
                 NSBundle.mainBundle.bundleURL,\n\
             ];\n\
             for (NSURL *candidate in candidates) {{\n\
                 NSURL *bundlePath = [candidate URLByAppendingPathComponent:bundleName];\n\
                 NSBundle *bundle = [NSBundle bundleWithURL:bundlePath];\n\
                 if (bundle != nil) {{\n\
                     return bundle;\n\
                 }}\n\
             }}\n\
             @throw [[NSException alloc] initWithName:@\"SwiftPMResourcesAccessor\"\n\
                                               reason:[NSString stringWithFormat:@\"unable to find bundle named %@\", bundleName]\n\
                                             userInfo:nil];\n\
         }}\n"
    );
    (hdr, impl_m)
}

pub(super) struct SpmClangCompileSpec<'a> {
    pub(super) req: &'a SpmSingleTargetSpec<'a>,
    pub(super) c_files: &'a [&'a PbxSourceFile],
    pub(super) out_dir: &'a Path,
    pub(super) expected_resource_bundle_name: &'a Option<String>,
    pub(super) hdr_dirs: &'a [PathBuf],
    pub(super) target_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(super) hdr_fp: [u8; 32],
    pub(super) uses_testing_frameworks: bool,
    pub(super) budget: &'a CoreBudget,
}

pub(super) fn compile_spm_c_objects(
    cspec: &SpmClangCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<PathBuf>> {
    let SpmClangCompileSpec {
        req,
        c_files,
        out_dir,
        expected_resource_bundle_name,
        hdr_dirs,
        target_xcframeworks,
        hdr_fp,
        uses_testing_frameworks,
        budget,
    } = *cspec;
    let SpmSingleTargetSpec {
        spec,
        dep_arts,
        source_root,
        work_root,
        triple,
        tuning,
        ..
    } = *req;
    let tc = ctx.tc;
    let stat_cache = ctx.stat_cache;
    let shared_module_cache = ctx.shared_module_cache;
    let pcm_gate = ctx.pcm_gate;
    if c_files.is_empty() {
        return Ok(Vec::new());
    }
    let dep_modulemaps: Vec<PathBuf> = dep_arts
        .iter()
        .filter_map(|da| da.modulemap_path.clone())
        .collect();
    let c_hdr_fp: [u8; 32] = if dep_modulemaps.is_empty() && target_xcframeworks.is_empty() {
        hdr_fp
    } else {
        let mut ch = Sha256::new();
        ch.update(b"xcloom-spm-c-hdr-v1\0");
        ch.update(hdr_fp);
        for mm in &dep_modulemaps {
            if let Some(d) = hash_modulemap_normalized(mm, stat_cache) {
                ch.update(d);
                if let Some(parent) = mm.parent()
                    && matches!(
                        parent.file_name().and_then(|s| s.to_str()),
                        Some("objc" | "static-mod")
                    )
                {
                    ch.update(stat_cache.hash_dir_headers(parent));
                }
            }
        }
        for xcf in target_xcframeworks {
            ch.update(fingerprint_xcframework_slice(xcf, stat_cache)?);
        }
        ch.finalize().into()
    };
    let mut by_unhashed: BTreeMap<Vec<String>, Vec<(PathBuf, Vec<String>)>> = BTreeMap::new();
    let mut any_objc_modules = false;
    let has_objc_sources = c_files
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp));
    let objc_res_accessor =
        if let (Some(bname), true) = (&expected_resource_bundle_name, has_objc_sources) {
            let (hdr_txt, impl_txt) =
                render_objc_spm_resource_bundle_accessor(&spec.module_name, bname);
            let hdr_p = out_dir.join("resource_bundle_accessor.h");
            let impl_p = out_dir.join("resource_bundle_accessor.m");
            fs::write(&hdr_p, hdr_txt)?;
            fs::write(&impl_p, impl_txt)?;
            Some((
                hdr_p,
                PbxSourceFile {
                    path: impl_p,
                    language: SourceLanguage::ObjC,
                    compiler_flags: Vec::new(),
                },
            ))
        } else {
            None
        };
    for src in c_files {
        let (flags, mut unhashed) = build_spm_c_source_compile_args(
            spec,
            src,
            triple,
            &tc.sdk_path,
            &tuning.clang_opt_flag,
            tuning.llvm_lto,
            hdr_dirs,
            &dep_modulemaps,
            target_xcframeworks,
            shared_module_cache,
        );
        if matches!(src.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp)
            && let Some((ref hdr_p, _)) = objc_res_accessor
        {
            unhashed.push("-include".into());
            unhashed.push(hdr_p.display().to_string());
        }
        if uses_testing_frameworks {
            for fw in test_framework_search_dirs(tc) {
                unhashed.push("-F".into());
                unhashed.push(fw.display().to_string());
            }
            let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
            if plat_usr_lib.is_dir() {
                unhashed.push("-I".into());
                unhashed.push(plat_usr_lib.display().to_string());
            }
        }
        if flags.iter().any(|f| f == "-fmodules") {
            any_objc_modules = true;
        }
        by_unhashed
            .entry(unhashed)
            .or_default()
            .push((src.path.clone(), flags));
    }
    if let Some((_, ref acc_src)) = objc_res_accessor {
        let (flags, unhashed) = build_spm_c_source_compile_args(
            spec,
            acc_src,
            triple,
            &tc.sdk_path,
            &tuning.clang_opt_flag,
            tuning.llvm_lto,
            hdr_dirs,
            &dep_modulemaps,
            target_xcframeworks,
            shared_module_cache,
        );
        if flags.iter().any(|f| f == "-fmodules") {
            any_objc_modules = true;
        }
        by_unhashed
            .entry(unhashed)
            .or_default()
            .push((acc_src.path.clone(), flags));
    }
    if any_objc_modules {
        wait_pcm_ready(pcm_gate);
    }
    let mut objs = Vec::with_capacity(c_files.len());
    for (unhashed, items) in by_unhashed {
        objs.extend(compile_c_files_batched_direct(
            &BatchedClangSpec {
                target_name: &spec.name,
                items: &items,
                source_root: &spec.package_root,
                repo_root: Some(source_root),
                work_root: Some(work_root),
                unhashed_flags: &unhashed,
                hdr_fingerprint: &c_hdr_fp,
                budget,
            },
            ctx,
        )?);
    }
    objs.sort();
    Ok(objs)
}
