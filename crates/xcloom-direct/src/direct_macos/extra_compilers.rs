//! Layer 1 native macOS compilers for `.intentdefinition` (`intentbuilderc`),
//! `.mlmodel`/`.mlpackage` (`coremlc`), `.scnassets` (`scntool`), custom `PBXBuildRule`
//! script phases, and `PBXLegacyTarget` external build-system dependencies.

use super::*;
use crate::pbxproj_build::{
    display_rel, ensure_path_confined_to_source_root, finish_checked_output,
    pbx_build_rule_matches_path, split_shell_words, substitute_build_variables, PbxBuildRule,
    PbxProject, PbxSourceFile, ResolvedPbxTarget, SourceLanguage,
};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;

fn coremlc_platform_name(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "iOS",
        ApplePlatform::MacOs => "macOS",
        ApplePlatform::WatchOs => "watchOS",
        ApplePlatform::TvOs => "tvOS",
        ApplePlatform::VisionOs => "visionOS",
    }
}

fn target_codegen_language(target: &ResolvedPbxTarget) -> &'static str {
    let has_swift = target
        .sources
        .iter()
        .any(|s| s.language == SourceLanguage::Swift);
    let has_objc = target
        .sources
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp));
    if !has_swift && has_objc {
        "Objective-C"
    } else {
        "Swift"
    }
}

/// Language of the sources `coremlc generate` / `intentbuilderc generate` write, from a target's
/// `COREML_CODEGEN_LANGUAGE` / `INTENTS_CODEGEN_LANGUAGE` build setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CodegenMode {
    /// Generate Swift wrapper sources (`--language Swift`).
    Swift,
    /// Generate Objective-C wrapper sources (`--language Objective-C`), compiled with the
    /// target's other Objective-C sources.
    ObjectiveC,
    /// Skip `generate` (`... = None`) while still compiling the models or intent definitions
    /// into bundle resources.
    None,
}

impl CodegenMode {
    /// Stable label hashed into the CAS key and passed to `generate --language`.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Swift => "Swift",
            Self::ObjectiveC => "Objective-C",
            Self::None => "None",
        }
    }
}

/// The codegen language `setting` (`COREML_CODEGEN_LANGUAGE` or `INTENTS_CODEGEN_LANGUAGE`)
/// asks for. `Automatic` or unset follows the target's sources: Objective-C when it has
/// Objective-C and no Swift, else Swift. Any other value is `Err` (preflight falls back).
pub(super) fn codegen_mode(
    target: &ResolvedPbxTarget,
    setting: &str,
) -> Result<CodegenMode, String> {
    match super::eligibility::own_value(target, setting) {
        Some(v) if v.eq_ignore_ascii_case("none") => Ok(CodegenMode::None),
        Some(v) if v.eq_ignore_ascii_case("swift") => Ok(CodegenMode::Swift),
        Some(v) if v.eq_ignore_ascii_case("objective-c") => Ok(CodegenMode::ObjectiveC),
        None => Ok(automatic_codegen_mode(target)),
        Some(v) if v.eq_ignore_ascii_case("automatic") => Ok(automatic_codegen_mode(target)),
        Some(v) => Err(v.to_string()),
    }
}

fn automatic_codegen_mode(target: &ResolvedPbxTarget) -> CodegenMode {
    match target_codegen_language(target) {
        "Objective-C" => CodegenMode::ObjectiveC,
        _ => CodegenMode::Swift,
    }
}

pub(super) fn copy_compiled_outputs_into_bundle(
    compiled_dir: &Path,
    dest_bundle_dir: &Path,
) -> Result<()> {
    if !compiled_dir.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dest_bundle_dir)?;
    let mut entries: Vec<PathBuf> = fs::read_dir(compiled_dir)?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for src in entries {
        let Some(fname) = src.file_name() else {
            continue;
        };
        let dst = dest_bundle_dir.join(fname);
        let is_lproj_dir = src.is_dir()
            && fname
                .to_str()
                .is_some_and(|n| n.ends_with(".lproj") && n.len() > ".lproj".len());
        if is_lproj_dir && dst.is_dir() {
            copy_compiled_outputs_into_bundle(&src, &dst)?;
            continue;
        }
        if dst.exists() {
            if dst.is_dir() {
                let _ = fs::remove_dir_all(&dst);
            } else {
                let _ = fs::remove_file(&dst);
            }
        }
        clone_or_copy_entry(&src, &dst)?;
    }
    Ok(())
}

fn build_intentbuilderc_compile_args(
    def: &Path,
    output_dir: &Path,
    class_prefix: Option<&str>,
) -> Vec<String> {
    let mut comp_args = vec![
        "compile".to_string(),
        "-input".to_string(),
        def.display().to_string(),
        "-output".to_string(),
        output_dir.display().to_string(),
    ];
    if let Some(pfx) = class_prefix {
        comp_args.push("-classPrefix".to_string());
        comp_args.push(pfx.to_string());
    }
    comp_args
}

fn load_generated_sources_dir(dir: &Path) -> Result<GeneratedModelSources> {
    let mut out = GeneratedModelSources::default();
    if dir.is_dir() {
        collect_generated_sources_from_dir(dir, &mut out)?;
    }
    Ok(out)
}

/// Compile and generate sources for SiriKit `.intentdefinition` files via `intentbuilderc`,
/// content-addressed under `<cache_dir>/intentbuilderc/<sha256>/`, returning generated sources
/// plus the compiled CAS directory ready to be materialized into a bundle.
pub(super) fn compile_intentdefinitions_to_cas(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(GeneratedModelSources, Option<PathBuf>)> {
    if target.intent_definitions.is_empty() {
        return Ok((GeneratedModelSources::default(), None));
    }
    let Some(ref bin) = ctx.tc.intentbuilderc_bin else {
        bail!(
            "target '{}' contains .intentdefinition file(s), and 'intentbuilderc' is unavailable in {}",
            target.name,
            ctx.tc.developer_dir.display()
        );
    };

    let mode = codegen_mode(target, "INTENTS_CODEGEN_LANGUAGE").map_err(|v| {
        anyhow::anyhow!("target '{}': INTENTS_CODEGEN_LANGUAGE = {v} is not Swift, Objective-C, None or Automatic", target.name)
    })?;
    let lang = mode.as_str();
    let sw_ver = target_effective_swift_version_for_codegen(target);
    let class_prefix = target
        .build_settings
        .get("INTENTS_CODEGEN_CLASS_PREFIX")
        .or_else(|| target.build_settings.get("PROJECT_CLASS_PREFIX"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let visibility = target
        .build_settings
        .get("INTENTS_CODEGEN_VISIBILITY")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-intentbuilderc-v3\0");
    hasher.update(ctx.tc.xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.tc.platform.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(min_os.as_bytes());
    hasher.update(b"\0");
    hasher.update(target.module_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(lang.as_bytes());
    hasher.update(b"\0");
    hasher.update(sw_ver.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(class_prefix.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(visibility.unwrap_or("").as_bytes());
    hasher.update(b"\0");

    let mut sorted_defs = target.intent_definitions.clone();
    sorted_defs.sort();
    for def in &sorted_defs {
        let rel = display_rel(def, source_root);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let (len, dig) = ctx.stat_cache.hash_file(def)?;
        hasher.update(len.to_le_bytes());
        hasher.update(dig);
    }

    let key = hex::encode(hasher.finalize());
    let cas_entry = ctx.cache_dir.join("intentbuilderc").join(&key);
    let done_marker = cas_entry.join(".done");
    if done_marker.is_file() {
        ctx.counters.hit();
        let generated = load_generated_sources_dir(&cas_entry.join("gen"))?;
        return Ok((generated, Some(cas_entry.join("compiled"))));
    }

    ctx.counters.miss_resource("Siri Intents codegen");
    let stage = tempfile::Builder::new()
        .prefix("xcloom-intents-")
        .tempdir_in(ctx.cache_dir)?;
    let stage_gen = stage.path().join("gen");
    let stage_compiled = stage.path().join("compiled");
    fs::create_dir_all(&stage_gen)?;
    fs::create_dir_all(&stage_compiled)?;

    for def in &sorted_defs {
        let Some(leaf) = def.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let compiled_out_dir = if let Some(lproj) = def
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .filter(|n| n.ends_with(".lproj") && n.len() > ".lproj".len())
        {
            let lproj_dir = stage_compiled.join(lproj);
            fs::create_dir_all(&lproj_dir)?;
            lproj_dir
        } else {
            stage_compiled.clone()
        };
        let compiled_out = compiled_out_dir.join(leaf);
        let comp_args = build_intentbuilderc_compile_args(def, &compiled_out_dir, class_prefix);
        {
            let _permit = ctx.budget.map(|b| b.acquire_c_slot());
            run_direct_tool_ctx(bin, &comp_args, None, ctx, "intentbuilderc compile")?;
        }
        if !compiled_out.is_file() {
            bail!(
                "intentbuilderc compile succeeded for {} but did not produce {}",
                def.display(),
                compiled_out.display()
            );
        }

        if mode == CodegenMode::None {
            continue;
        }
        let mut gen_args = vec![
            "generate".to_string(),
            "-input".to_string(),
            def.display().to_string(),
            "-output".to_string(),
            stage_gen.display().to_string(),
            "-language".to_string(),
            lang.to_string(),
            "-moduleName".to_string(),
            target.module_name.clone(),
        ];
        if lang == "Swift"
            && let Some(ref sv) = sw_ver
        {
            gen_args.push("-swiftVersion".to_string());
            gen_args.push(sv.clone());
        }
        if let Some(pfx) = class_prefix {
            gen_args.push("-classPrefix".to_string());
            gen_args.push(pfx.to_string());
        }
        if let Some(vis) = visibility {
            gen_args.push("-visibility".to_string());
            gen_args.push(vis.to_string());
        }
        {
            let _permit = ctx.budget.map(|b| b.acquire_c_slot());
            run_direct_tool_ctx(bin, &gen_args, None, ctx, "intentbuilderc generate")?;
        }
    }

    fs::write(stage.path().join(".done"), b"ok\n")?;
    atomic_commit_dir_to_cas(stage.path(), &cas_entry, PublishMeta::default())?;
    let generated = load_generated_sources_dir(&cas_entry.join("gen"))?;
    Ok((generated, Some(cas_entry.join("compiled"))))
}

/// Compile and generate sources for SiriKit `.intentdefinition` files via `intentbuilderc`,
/// content-addressed under `<cache_dir>/intentbuilderc/<sha256>/`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_intentdefinitions_cached(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    min_os: &str,
    dest_bundle_dir: Option<&Path>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<GeneratedModelSources> {
    let (generated, compiled_dir) =
        compile_intentdefinitions_to_cas(target, source_root, min_os, ctx)?;
    if let (Some(dst), Some(cdir)) = (dest_bundle_dir, compiled_dir) {
        copy_compiled_outputs_into_bundle(&cdir, dst)?;
    }
    generated.materialized(ctx)
}

/// Compile `.mlmodel` / `.mlpackage` files via `coremlc` and optionally generate Swift/ObjC model
/// wrapper classes (skipped when `COREML_CODEGEN_LANGUAGE = None`), content-addressed under
/// `<cache_dir>/coremlc/<sha256>/`, returning generated sources plus the compiled CAS directory
/// ready to materialize into a bundle.
pub(super) fn compile_coreml_models_to_cas(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(GeneratedModelSources, Option<PathBuf>)> {
    if target.ml_models.is_empty() {
        return Ok((GeneratedModelSources::default(), None));
    }
    let Some(ref bin) = ctx.tc.coremlc_bin else {
        bail!(
            "target '{}' contains Core ML model(s), and 'coremlc' is unavailable in {}",
            target.name,
            ctx.tc.developer_dir.display()
        );
    };

    let codegen_mode = codegen_mode(target, "COREML_CODEGEN_LANGUAGE").map_err(|v| {
        anyhow::anyhow!("target '{}': COREML_CODEGEN_LANGUAGE = {v} is not Swift, Objective-C, None or Automatic", target.name)
    })?;
    let lang = codegen_mode.as_str();
    let sw_ver = (codegen_mode == CodegenMode::Swift)
        .then(|| target_effective_swift_version_for_codegen(target))
        .flatten();
    let plat_str = coremlc_platform_name(ctx.tc.platform);

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-coremlc-v1\0");
    hasher.update(ctx.tc.xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(plat_str.as_bytes());
    hasher.update(b"\0");
    hasher.update(min_os.as_bytes());
    hasher.update(b"\0");
    hasher.update(lang.as_bytes());
    hasher.update(b"\0");
    hasher.update(sw_ver.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");

    let mut sorted_models = target.ml_models.clone();
    sorted_models.sort();
    for m in &sorted_models {
        let rel = display_rel(m, source_root);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        if m.is_dir() {
            let mut entries = Vec::new();
            collect_dir_files_sorted(m, "", &mut entries)?;
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (sub_rel, sub_p) in entries {
                hasher.update(sub_rel.as_bytes());
                hasher.update(b"\0");
                let (len, dig) = ctx.stat_cache.hash_file(&sub_p)?;
                hasher.update(len.to_le_bytes());
                hasher.update(dig);
            }
        } else {
            let (len, dig) = ctx.stat_cache.hash_file(m)?;
            hasher.update(len.to_le_bytes());
            hasher.update(dig);
        }
    }

    let key = hex::encode(hasher.finalize());
    let cas_entry = ctx.cache_dir.join("coremlc").join(&key);
    let done_marker = cas_entry.join(".done");
    if done_marker.is_file() {
        ctx.counters.hit();
        let generated = if codegen_mode == CodegenMode::None {
            GeneratedModelSources::default()
        } else {
            load_generated_sources_dir(&cas_entry.join("gen"))?
        };
        return Ok((generated, Some(cas_entry.join("compiled"))));
    }

    ctx.counters.miss_resource("CoreML model compile");
    let stage = tempfile::Builder::new()
        .prefix("xcloom-coreml-")
        .tempdir_in(ctx.cache_dir)?;
    let stage_gen = stage.path().join("gen");
    let stage_compiled = stage.path().join("compiled");
    fs::create_dir_all(&stage_gen)?;
    fs::create_dir_all(&stage_compiled)?;

    for m in &sorted_models {
        let comp_args = vec![
            "compile".to_string(),
            m.display().to_string(),
            stage_compiled.display().to_string(),
            "--platform".to_string(),
            plat_str.to_string(),
            "--deployment-target".to_string(),
            min_os.to_string(),
        ];
        {
            let _permit = ctx.budget.map(|b| b.acquire_c_slot());
            run_direct_tool_ctx(bin, &comp_args, None, ctx, "coremlc compile")?;
        }

        if codegen_mode != CodegenMode::None {
            let mut gen_args = vec![
                "generate".to_string(),
                m.display().to_string(),
                stage_gen.display().to_string(),
                "--language".to_string(),
                lang.to_string(),
            ];
            if codegen_mode == CodegenMode::Swift
                && let Some(ref sv) = sw_ver
            {
                gen_args.push("--swift-version".to_string());
                gen_args.push(sv.clone());
            }
            {
                let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                run_direct_tool_ctx(bin, &gen_args, None, ctx, "coremlc generate")?;
            }
        }
    }

    fs::write(stage.path().join(".done"), b"ok\n")?;
    atomic_commit_dir_to_cas(stage.path(), &cas_entry, PublishMeta::default())?;
    let generated = if codegen_mode == CodegenMode::None {
        GeneratedModelSources::default()
    } else {
        load_generated_sources_dir(&cas_entry.join("gen"))?
    };
    Ok((generated, Some(cas_entry.join("compiled"))))
}

/// Compile `.mlmodel` / `.mlpackage` files via `coremlc` and optionally generate Swift/ObjC model
/// wrapper classes (skipped when `COREML_CODEGEN_LANGUAGE = None`), content-addressed under
/// `<cache_dir>/coremlc/<sha256>/`.
pub(super) fn compile_coreml_models_cached(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    min_os: &str,
    dest_bundle_dir: Option<&Path>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<GeneratedModelSources> {
    let (generated, compiled_dir) = compile_coreml_models_to_cas(target, source_root, min_os, ctx)?;
    if let (Some(dst), Some(cdir)) = (dest_bundle_dir, compiled_dir) {
        copy_compiled_outputs_into_bundle(&cdir, dst)?;
    }
    generated.materialized(ctx)
}

/// Compile SceneKit `.scnassets` catalogs via `scntool --convert ... --format c3d`, content-addressed
/// under `<cache_dir>/scntool/<sha256>/`, returning the compiled CAS directory ready to materialize.
pub(super) fn compile_scnassets_to_cas(
    scn_assets: &[PathBuf],
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Option<PathBuf>> {
    if scn_assets.is_empty() {
        return Ok(None);
    }
    let Some(ref bin) = ctx.tc.scntool_bin else {
        bail!(
            "target contains .scnassets catalog(s), and 'scntool' is unavailable in {}",
            ctx.tc.developer_dir.display()
        );
    };

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-scntool-v1\0");
    hasher.update(ctx.tc.xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.tc.platform.as_str().as_bytes());
    hasher.update(b"\0");

    let mut sorted = scn_assets.to_vec();
    sorted.sort();
    for dir in &sorted {
        let rel = display_rel(dir, source_root);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let mut entries = Vec::new();
        collect_dir_files_sorted(dir, "", &mut entries)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (sub_rel, sub_p) in entries {
            hasher.update(sub_rel.as_bytes());
            hasher.update(b"\0");
            let (len, dig) = ctx.stat_cache.hash_file(&sub_p)?;
            hasher.update(len.to_le_bytes());
            hasher.update(dig);
        }
    }

    let key = hex::encode(hasher.finalize());
    let cas_entry = ctx.cache_dir.join("scntool").join(&key);
    let done_marker = cas_entry.join(".done");
    if done_marker.is_file() {
        ctx.counters.hit();
        return Ok(Some(cas_entry.join("compiled")));
    }

    ctx.counters.miss_resource("SceneKit asset compile");
    let stage = tempfile::Builder::new()
        .prefix("xcloom-scn-")
        .tempdir_in(ctx.cache_dir)?;
    let stage_compiled = stage.path().join("compiled");
    fs::create_dir_all(&stage_compiled)?;

    for dir in &sorted {
        let Some(leaf) = dir.file_name() else {
            continue;
        };
        let dst_dir = stage_compiled.join(leaf);
        clone_or_copy_entry(dir, &dst_dir)?;
        ensure_tree_owner_writable(&dst_dir);
        let mut files = Vec::new();
        collect_dir_files_sorted(&dst_dir, "", &mut files)?;
        for (_, fpath) in files {
            let ext = fpath
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "dae" | "scn") {
                let tmp_out = unique_scntool_tmp_path(&fpath);
                let args = vec![
                    "--convert".to_string(),
                    fpath.display().to_string(),
                    "--format".to_string(),
                    "c3d".to_string(),
                    "--output".to_string(),
                    tmp_out.display().to_string(),
                ];
                let convert_res = {
                    let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                    run_direct_tool_ctx(bin, &args, None, ctx, "scntool --convert")
                };
                if let Err(err) = convert_res {
                    let _ = fs::remove_file(&tmp_out);
                    return Err(err);
                }
                let final_out = if ext == "dae" {
                    let _ = fs::remove_file(&fpath);
                    fpath.with_extension("scn")
                } else {
                    fpath.clone()
                };
                if let Err(err) = fs::rename(&tmp_out, &final_out) {
                    let _ = fs::remove_file(&tmp_out);
                    return Err(err.into());
                }
            }
        }
    }

    fs::write(stage.path().join(".done"), b"ok\n")?;
    atomic_commit_dir_to_cas(stage.path(), &cas_entry, PublishMeta::default())?;
    Ok(Some(cas_entry.join("compiled")))
}

/// Compile SceneKit `.scnassets` catalogs via `scntool --convert ... --format c3d`, content-addressed
/// under `<cache_dir>/scntool/<sha256>/`.
#[allow(dead_code)]
pub(super) fn compile_scnassets_cached(
    scn_assets: &[PathBuf],
    source_root: &Path,
    dest_bundle_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<()> {
    if let Some(cdir) = compile_scnassets_to_cas(scn_assets, source_root, ctx)? {
        copy_compiled_outputs_into_bundle(&cdir, dest_bundle_dir)?;
    }
    Ok(())
}

#[derive(Debug, Default)]
pub(super) struct CustomBuildRuleOutputs {
    pub(super) swift_files: Vec<PathBuf>,
    pub(super) c_family_sources: Vec<PbxSourceFile>,
    pub(super) header_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRuleStamp {
    signature: String,
    output_digests: BTreeMap<String, String>,
}

fn build_base_rule_vars(env: &ScriptPhaseEnv<'_>) -> BTreeMap<String, String> {
    let mut vars = env.target.build_settings.clone();
    let derived_file_dir = env.target_work_dir.join("derived");
    let target_temp_dir = env.target_work_dir.join("tmp");
    let plat_name = env.tc.sdk_target().sdk_platform_name();
    let effective_plat = if env.tc.platform == ApplePlatform::MacOs {
        String::new()
    } else {
        format!("-{plat_name}")
    };
    vars.insert("SRCROOT".into(), env.source_root.display().to_string());
    vars.insert("PROJECT_DIR".into(), env.source_root.display().to_string());
    vars.insert("SOURCE_ROOT".into(), env.source_root.display().to_string());
    vars.insert("CONFIGURATION".into(), env.configuration.to_string());
    vars.insert(
        "ACTION".into(),
        if env.is_archive { "install" } else { "build" }.into(),
    );
    vars.insert("PLATFORM_NAME".into(), plat_name.to_string());
    vars.insert("EFFECTIVE_PLATFORM_NAME".into(), effective_plat);
    vars.insert("SDKROOT".into(), env.tc.sdk_path.display().to_string());
    vars.insert(
        "DEVELOPER_DIR".into(),
        env.tc.developer_dir.display().to_string(),
    );
    vars.insert(
        "BUILT_PRODUCTS_DIR".into(),
        env.products_dir.display().to_string(),
    );
    vars.insert(
        "TARGET_BUILD_DIR".into(),
        env.products_dir.display().to_string(),
    );
    vars.insert(
        "CONFIGURATION_BUILD_DIR".into(),
        env.products_dir.display().to_string(),
    );
    vars.insert(
        "DERIVED_FILE_DIR".into(),
        derived_file_dir.display().to_string(),
    );
    vars.insert(
        "TARGET_TEMP_DIR".into(),
        target_temp_dir.display().to_string(),
    );
    vars.insert("TARGET_NAME".into(), env.target.name.clone());
    vars.insert("PRODUCT_NAME".into(), env.target.product_name.clone());
    vars.insert("PRODUCT_MODULE_NAME".into(), env.target.module_name.clone());
    vars.insert(
        "PRODUCT_BUNDLE_IDENTIFIER".into(),
        env.bundle_id.to_string(),
    );
    vars.insert(
        "ARCHS".into(),
        macos_direct_target_arch(env.tc.platform, &env.target.build_settings),
    );
    vars.insert(
        "CURRENT_ARCH".into(),
        macos_direct_target_arch(env.tc.platform, &env.target.build_settings),
    );
    for (k, v) in env.script_env {
        vars.insert(k.clone(), v.clone());
    }
    vars
}

fn expand_rule_path(raw: &str, vars: &BTreeMap<String, String>, source_root: &Path) -> PathBuf {
    let expanded = substitute_build_variables(raw, vars);
    let p = Path::new(expanded.trim());
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        source_root.join(p)
    }
}

/// Execute trusted custom `PBXBuildRule` script rules for matched target inputs with input/output
/// SHA-256 stamp caching, returning generated Swift/C/ObjC source files and header search dirs.
pub(super) fn run_custom_pbx_build_rules_cached(
    env: &ScriptPhaseEnv<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<CustomBuildRuleOutputs> {
    let mut out = CustomBuildRuleOutputs::default();
    if env.target.build_rules.is_empty() || env.target.extra_build_rule_inputs.is_empty() {
        return Ok(out);
    }

    let derived_dir = env.target_work_dir.join("derived");
    let tmp_dir = env.target_work_dir.join("tmp");
    let stamp_dir = env.target_work_dir.join("build-rule-stamps");
    fs::create_dir_all(&derived_dir)?;
    fs::create_dir_all(&tmp_dir)?;
    fs::create_dir_all(&stamp_dir)?;

    let base_vars = build_base_rule_vars(env);
    for input_path in &env.target.extra_build_rule_inputs {
        let Some(rule) = env
            .target
            .build_rules
            .iter()
            .find(|r| pbx_build_rule_matches_path(r, input_path))
        else {
            continue;
        };
        if rule.script.trim().is_empty() {
            continue;
        }
        let mut vars = base_vars.clone();
        let input_dir = input_path
            .parent()
            .unwrap_or(env.source_root)
            .display()
            .to_string();
        let input_name = input_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let input_base = input_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let input_suffix = input_path
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        vars.insert("INPUT_FILE_PATH".into(), input_path.display().to_string());
        vars.insert("INPUT_FILE_DIR".into(), input_dir);
        vars.insert("INPUT_FILE_NAME".into(), input_name);
        vars.insert("INPUT_FILE_BASE".into(), input_base);
        vars.insert("INPUT_FILE_SUFFIX".into(), input_suffix);

        let expanded_extra_inputs: Vec<PathBuf> = rule
            .input_files
            .iter()
            .map(|raw| expand_rule_path(raw, &vars, env.source_root))
            .collect();
        let expanded_outputs: Vec<PathBuf> = rule
            .output_files
            .iter()
            .map(|raw| expand_rule_path(raw, &vars, env.source_root))
            .collect();

        vars.insert(
            "SCRIPT_INPUT_FILE_COUNT".into(),
            expanded_extra_inputs.len().to_string(),
        );
        for (idx, p) in expanded_extra_inputs.iter().enumerate() {
            vars.insert(format!("SCRIPT_INPUT_FILE_{idx}"), p.display().to_string());
        }
        vars.insert(
            "SCRIPT_OUTPUT_FILE_COUNT".into(),
            expanded_outputs.len().to_string(),
        );
        for (idx, p) in expanded_outputs.iter().enumerate() {
            vars.insert(format!("SCRIPT_OUTPUT_FILE_{idx}"), p.display().to_string());
        }

        let rule_arch = macos_direct_target_arch(env.tc.platform, &env.target.build_settings);
        let mut sig_h = Sha256::new();
        sig_h.update(b"xcloom-pbx-build-rule-v2\0");
        sig_h.update(env.configuration.as_bytes());
        sig_h.update(b"\0");
        sig_h.update([u8::from(env.is_archive)]);
        sig_h.update(env.tc.platform.as_str().as_bytes());
        sig_h.update(b"\0");
        sig_h.update(rule_arch.as_bytes());
        sig_h.update(b"\0");
        sig_h.update(rule.name.as_bytes());
        sig_h.update(b"\0");
        sig_h.update(rule.script.as_bytes());
        sig_h.update(b"\0");
        sig_h.update(display_rel(input_path, env.source_root).as_bytes());
        sig_h.update(b"\0");
        if input_path.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(input_path)?;
            sig_h.update(len.to_le_bytes());
            sig_h.update(dig);
        }
        for ep in &expanded_extra_inputs {
            sig_h.update(ep.display().to_string().as_bytes());
            sig_h.update(b"\0");
            if ep.is_file() {
                let (len, dig) = ctx.stat_cache.hash_file(ep)?;
                sig_h.update(len.to_le_bytes());
                sig_h.update(dig);
            }
        }
        sig_h.update(b"OUTS\0");
        for op in &expanded_outputs {
            sig_h.update(op.display().to_string().as_bytes());
            sig_h.update(b"\0");
        }
        sig_h.update(b"SETTINGS\0");
        for (k, v) in &env.target.build_settings {
            sig_h.update(k.as_bytes());
            sig_h.update(b"=");
            sig_h.update(v.as_bytes());
            sig_h.update(b"\0");
        }
        sig_h.update(b"SCRIPT_ENV\0");
        for (k, v) in env.script_env {
            sig_h.update(k.as_bytes());
            sig_h.update(b"=");
            sig_h.update(v.as_bytes());
            sig_h.update(b"\0");
        }
        let sig_hex = hex::encode(sig_h.finalize());
        let stamp_path = stamp_dir.join(format!("{sig_hex}.json"));

        let cache_hit = if !expanded_outputs.is_empty() {
            fs::read_to_string(&stamp_path)
                .ok()
                .and_then(|s| serde_json::from_str::<CachedRuleStamp>(&s).ok())
                .is_some_and(|st| {
                    st.signature == sig_hex
                        && expanded_outputs.iter().all(|op| {
                            let k = op.display().to_string();
                            st.output_digests.get(&k).is_some_and(|exp| {
                                op.is_file()
                                    && fs::read(op)
                                        .ok()
                                        .is_some_and(|b| hex::encode(Sha256::digest(&b)) == *exp)
                            })
                        })
                })
        } else {
            false
        };

        if cache_hit {
            ctx.counters.hit();
        } else {
            ctx.counters.miss_resource("custom build rule");
            for op in &expanded_outputs {
                if let Some(parent) = op.parent() {
                    fs::create_dir_all(parent)?;
                }
            }
            let rule_args = vec!["-c".to_string(), rule.script.clone()];
            let mut cmd = super::toolchain::direct_command_with_sandbox(
                Path::new("/bin/sh"),
                &rule_args,
                Some(env.source_root),
                env.tc,
                ctx.sandbox,
            );
            cmd.envs(&vars);
            let timeout_secs = std::env::var("XCLOOM_BUILD_RULE_TIMEOUT_SECS")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(300);
            let step_label = format!(
                "PBXBuildRule '{}' on '{}'",
                rule.name,
                display_rel(input_path, env.source_root)
            );
            let run_out = crate::sandbox::run_command_with_pgroup_timeout(
                cmd,
                std::time::Duration::from_secs(timeout_secs),
                &step_label,
            )?;
            if !run_out.status.success() {
                let stderr = String::from_utf8_lossy(&run_out.stderr);
                let stdout = String::from_utf8_lossy(&run_out.stdout);
                bail!(
                    "{step_label} failed ({}):\n{}\n{}",
                    xcloom_core::process_guard::exit_label(&run_out.status),
                    stderr.trim(),
                    stdout.trim()
                );
            }
            ctx.stat_cache.invalidate_paths(&expanded_outputs);
            ctx.stat_cache.clear_build_memos();
            let mut out_digests = BTreeMap::new();
            for op in &expanded_outputs {
                if op.is_file() {
                    let b = fs::read(op)?;
                    out_digests.insert(op.display().to_string(), hex::encode(Sha256::digest(&b)));
                }
            }
            let stamp = CachedRuleStamp {
                signature: sig_hex,
                output_digests: out_digests,
            };
            let _ = fs::write(&stamp_path, serde_json::to_vec(&stamp)?);
        }

        for (idx, op) in expanded_outputs.iter().enumerate() {
            if !op.is_file() {
                continue;
            }
            let ext = op
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "swift" {
                if !out.swift_files.contains(op) {
                    out.swift_files.push(op.clone());
                }
            } else if matches!(ext.as_str(), "h" | "hh" | "hpp" | "hxx") {
                if let Some(parent) = op.parent() {
                    let pb = parent.to_path_buf();
                    if !out.header_dirs.contains(&pb) {
                        out.header_dirs.push(pb);
                    }
                }
            } else if let Some(lang) = SourceLanguage::from_path_with_assembly(op) {
                let cflags = rule
                    .output_files_compiler_flags
                    .get(idx)
                    .map(|s| split_shell_words(s))
                    .unwrap_or_default();
                out.c_family_sources.push(PbxSourceFile {
                    path: op.clone(),
                    language: lang,
                    compiler_flags: cflags,
                });
            }
        }
    }

    Ok(out)
}

/// True when `rule` is a script-backed `PBXBuildRule` supported by Layer 1 execution.
pub(super) fn is_supported_pbx_build_rule(rule: &PbxBuildRule) -> bool {
    !rule.script.trim().is_empty() || rule.compiler_spec == "com.apple.compilers.proxy.script"
}

/// Execute an external build-system `PBXLegacyTarget` on trusted builds.
pub(super) fn build_legacy_target_direct(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    resolved_project_path: &Path,
    opts: &MacosDirectBuildOptions,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let tc = ctx.tc;
    let mut timings = MacosDirectPhaseTimingsMs::default();
    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let target_work_dir = opts
        .work_dir
        .join("targets")
        .join(&config_scope)
        .join(format!("legacy_{}", target.module_name));
    fs::create_dir_all(&target_work_dir)?;
    let products_dir = opts.work_dir.join("Products").join(&config_scope);
    fs::create_dir_all(&products_dir)?;

    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    if trusted_scripts && let Some(ref spec) = target.legacy_target {
        let t_run = Instant::now();
        let env = ScriptPhaseEnv {
            target,
            source_root: &proj.source_root,
            project_path: Some(resolved_project_path),
            target_work_dir: &target_work_dir,
            products_dir: &products_dir,
            bundle_dir: &target_work_dir,
            bundle_rel_name: "",
            bundle_id: target.bundle_id.trim(),
            configuration: &opts.configuration,
            is_archive: opts.generate_dsyms,
            tc,
            script_env: &opts.script_env,
        };
        let vars = build_base_rule_vars(&env);
        let tool_str = substitute_build_variables(&spec.build_tool_path, &vars);
        let tool_path = PathBuf::from(tool_str.trim());
        let args_str = substitute_build_variables(&spec.build_arguments_string, &vars);
        let args = split_shell_words(&args_str);
        let cwd_raw = substitute_build_variables(&spec.build_working_directory, &vars);
        let cwd = if cwd_raw.trim().is_empty() {
            proj.source_root.clone()
        } else {
            let cand = Path::new(cwd_raw.trim());
            let resolved = if cand.is_absolute() {
                cand.to_path_buf()
            } else {
                proj.source_root.join(cand)
            };
            ensure_path_confined_to_source_root(
                &resolved,
                &proj.source_root,
                "PBXLegacyTarget buildWorkingDirectory",
            )?;
            resolved
        };
        let mut cmd = Command::new(&tool_path);
        cmd.args(&args).current_dir(&cwd);
        if spec.pass_build_settings_in_environment {
            cmd.envs(&vars);
        } else {
            cmd.envs(&opts.script_env);
        }
        finish_checked_output(
            cmd,
            &tool_path,
            &format!(
                "PBXLegacyTarget '{}' ({})",
                target.name,
                tool_path.display()
            ),
        )?;
        ctx.stat_cache.clear_build_memos();
        timings.compile_ms += t_run.elapsed().as_millis() as u64;
    }

    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: target.bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            link_path: None,
            unstripped_macho_path: None,
            swiftmodule_dir: None,
            swiftmodule_abi_digest: None,
            swiftmodule_abi_pruned: false,
            swift_recompiled_this_build: false,
            dynamic_export_digest: None,
            is_mergeable: false,
            public_header_dirs: Vec::new(),
            compile_framework_dir: None,
            modulemap_path: None,
            framework_bundle: None,
            appex_bundle: None,
            resource_bundle: None,
            bundle_digest: String::new(),
            explicit_entitlements: None,
            resolved_xcframeworks: Vec::new(),
            has_cxx: false,
            pre_signed: false,
            embedded_profile_bundle_id: None,
            embedded_dynamic_spm_frameworks: Vec::new(),
            hot_entry: None,
        },
        timings,
    ))
}

fn unique_scntool_tmp_path(fpath: &Path) -> PathBuf {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SCNTOOL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SCNTOOL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = RandomState::new().hash_one((std::process::id(), seq, fpath));
    let stem = fpath
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("scene");
    fpath.with_file_name(format!(
        ".{stem}.{}-{seq}-{nonce:016x}.scn.tmp",
        std::process::id()
    ))
}

#[cfg(test)]
mod extra_compilers_tmp_tests {
    use super::*;
    use crate::spm_graph::StatHashCache;
    use plist::Dictionary;
    use xcloom_core::toolchain::SdkManifest;

    fn stub_coreml_target(
        model_path: PathBuf,
        sources: Vec<PbxSourceFile>,
        codegen_language: Option<&str>,
    ) -> ResolvedPbxTarget {
        let mut build_settings = BTreeMap::new();
        build_settings.insert("SWIFT_VERSION".into(), "5.0".into());
        if let Some(lang) = codegen_language {
            build_settings.insert("COREML_CODEGEN_LANGUAGE".into(), lang.into());
        }
        ResolvedPbxTarget {
            id: "T_COREML".into(),
            name: "Demo".into(),
            product_name: "Demo".into(),
            module_name: "Demo".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.demo".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: Some("17.0".into()),
            infoplist_file: None,
            info_plist_properties: Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources,
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: vec![model_path],
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: Vec::new(),
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings,
            settings_diagnostics: Vec::new(),
        }
    }

    #[test]
    fn scntool_tmp_paths_include_pid_and_unique_nonce() {
        let p = Path::new("/tmp/assets/hero.dae");
        let a = unique_scntool_tmp_path(p);
        let b = unique_scntool_tmp_path(p);
        assert_ne!(a, b);
        assert_eq!(a.parent(), p.parent());
        let name = a.file_name().unwrap().to_string_lossy();
        assert!(name.contains(&std::process::id().to_string()));
        assert!(name.ends_with(".scn.tmp"));
    }

    #[test]
    fn coreml_codegen_mode_resolves_explicit_and_automatic_values() {
        let swift_src = vec![PbxSourceFile {
            path: PathBuf::from("App.swift"),
            language: SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }];
        let objc_src = vec![PbxSourceFile {
            path: PathBuf::from("App.m"),
            language: SourceLanguage::ObjC,
            compiler_flags: Vec::new(),
        }];

        for none_val in ["None", "none", "  NONE  ", "\"None\"", "$(inherited) None"] {
            let t = stub_coreml_target(
                PathBuf::from("Model.mlmodel"),
                swift_src.clone(),
                Some(none_val),
            );
            assert_eq!(
                codegen_mode(&t, "COREML_CODEGEN_LANGUAGE").unwrap(),
                CodegenMode::None,
                "expected None for {none_val:?}"
            );
        }

        let explicit_swift_on_objc = stub_coreml_target(
            PathBuf::from("Model.mlmodel"),
            objc_src.clone(),
            Some("Swift"),
        );
        assert_eq!(
            codegen_mode(&explicit_swift_on_objc, "COREML_CODEGEN_LANGUAGE").unwrap(),
            CodegenMode::Swift
        );

        let auto_swift =
            stub_coreml_target(PathBuf::from("Model.mlmodel"), swift_src, Some("Automatic"));
        assert_eq!(
            codegen_mode(&auto_swift, "COREML_CODEGEN_LANGUAGE").unwrap(),
            CodegenMode::Swift
        );

        let auto_objc = stub_coreml_target(PathBuf::from("Model.mlmodel"), objc_src, None);
        assert_eq!(
            codegen_mode(&auto_objc, "COREML_CODEGEN_LANGUAGE").unwrap(),
            CodegenMode::ObjectiveC
        );
    }

    #[test]
    fn compile_coreml_models_none_skips_generate_and_isolates_cas_from_swift() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let cache = td.path().join("cache");
        let dev = td.path().join("Developer");
        fs::create_dir_all(repo.join("Models")).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let model_path = repo.join("Models/FilmGrain.mlmodel");
        fs::write(&model_path, b"dummy-mlmodel-bytes").unwrap();

        let log_file = td.path().join("coremlc.log");
        let mock_coremlc = dev.join("usr/bin/coremlc");
        let script = format!(
            r#"#!/bin/sh
set -eu
echo "$*" >> "{}"
subcmd="$1"
input="$2"
outdir="$3"
base=$(basename "$input")
stem="${{base%.*}}"
mkdir -p "$outdir"
case "$subcmd" in
  compile)
    mkdir -p "$outdir/${{stem}}.mlmodelc"
    printf 'compiled:%s\n' "$stem" > "$outdir/${{stem}}.mlmodelc/model.mil"
    ;;
  generate)
    cat > "$outdir/${{stem}}.swift" <<SWIFT
import CoreML
public final class ${{stem}} {{}}
SWIFT
    ;;
  *)
    echo "unexpected subcmd: $subcmd" >&2
    exit 1
    ;;
esac
"#,
            log_file.display()
        );
        xcloom_test_support::write_cached_stub_script(&mock_coremlc, &script);

        let tc = MacosDirectToolchain {
            developer_dir: dev.clone(),
            toolchain_usr_dir: dev.join("Toolchains/XcodeDefault.xctoolchain/usr"),
            platform: ApplePlatform::IosSimulator,
            sdk_path: td.path().join("SDK"),
            sdk_version: "18.0".into(),
            sdk_build_version: "22A1".into(),
            xcode_product_build: "17A1".into(),
            host_os_build: "25A1".into(),
            sdk_manifest: SdkManifest {
                platform: "iphonesimulator".into(),
                canonical_name: "iphonesimulator18.0".into(),
                sdk_version: "18.0".into(),
                sdk_build_version: "22A1".into(),
                dt_xcode: None,
                dt_xcode_build: None,
                xcode_is_beta: false,
                default_deployment_target: "18.0".into(),
                min_deployment_target: Some("12.0".into()),
                max_deployment_target: None,
                build_version_platform_id: 7,
                swift_interface_compiler_version: None,
                swift_concurrency_min_target: None,
                swift_os_runtime_min_target: None,
                swift_compat_not_needed_starting_in: BTreeMap::new(),
            },
            swiftc_bin: PathBuf::from("/usr/bin/true"),
            swift_frontend_bin: None,
            swift_bin: PathBuf::from("/usr/bin/true"),
            clang_bin: PathBuf::from("/usr/bin/true"),
            ld_bin: PathBuf::from("/usr/bin/true"),
            ar_bin: PathBuf::from("/usr/bin/true"),
            actool_bin: PathBuf::from("/usr/bin/true"),
            ibtool_bin: None,
            metal_bin: None,
            metallib_bin: None,
            xcstringstool_bin: None,
            momc_bin: None,
            mapc_bin: None,
            intentbuilderc_bin: None,
            coremlc_bin: Some(mock_coremlc),
            scntool_bin: None,
            dsymutil_bin: None,
            lipo_bin: None,
            strip_bin: None,
            appintents_processor_bin: None,
            appintents_nl_processor_bin: None,
            platform_dev_dir: td.path().join("PlatDev"),
            xctest_agent_bin: None,
            testing_plugin_dir: None,
            swift_version: "6.0".into(),
            clang_version: "16.0".into(),
            frontend_plugin_args: Vec::new(),
        };
        let stat_cache = StatHashCache::in_memory();
        let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cache,
            global_cache_dir: None,
            shared_module_cache: td.path(),
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let swift_sources = vec![PbxSourceFile {
            path: repo.join("App.swift"),
            language: SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }];

        // 1. COREML_CODEGEN_LANGUAGE = None -> runs `coremlc compile` ONLY, never `generate`.
        let mut target = stub_coreml_target(model_path, swift_sources, Some("None"));
        let bundle_none = td.path().join("bundle_none");
        let (gen_none, compiled_none) =
            compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
        assert!(
            gen_none.swift_files.is_empty()
                && gen_none.objc_m_files.is_empty()
                && gen_none.objc_header_dirs.is_empty(),
            "COREML_CODEGEN_LANGUAGE=None must produce zero generated sources: {gen_none:?}"
        );
        let compiled_none_dir = compiled_none.expect("compiled CAS dir must be returned");
        assert!(compiled_none_dir
            .join("FilmGrain.mlmodelc/model.mil")
            .is_file());
        let cached_none =
            compile_coreml_models_cached(&target, &repo, "17.0", Some(&bundle_none), &ctx).unwrap();
        assert!(cached_none.swift_files.is_empty());
        assert_eq!(
            fs::read_to_string(bundle_none.join("FilmGrain.mlmodelc/model.mil")).unwrap(),
            "compiled:FilmGrain\n"
        );
        let log_after_none = fs::read_to_string(&log_file).unwrap();
        let lines_after_none: Vec<&str> = log_after_none.lines().collect();
        assert_eq!(
            lines_after_none.len(),
            1,
            "expected exactly 1 coremlc invocation (compile only), got: {lines_after_none:?}"
        );
        assert!(lines_after_none[0].starts_with("compile "));
        assert!(
            !log_after_none.contains("generate "),
            "coremlc generate must NEVER run when COREML_CODEGEN_LANGUAGE=None: {log_after_none}"
        );

        // 2. Lowercase/trimmed `" none "` hits the exact same `None` CAS entry with 0 extra runs.
        target
            .build_settings
            .insert("COREML_CODEGEN_LANGUAGE".into(), " none ".into());
        let bundle_none_hit = td.path().join("bundle_none_hit");
        let cached_none_hit =
            compile_coreml_models_cached(&target, &repo, "17.0", Some(&bundle_none_hit), &ctx)
                .unwrap();
        assert!(cached_none_hit.swift_files.is_empty());
        assert!(bundle_none_hit
            .join("FilmGrain.mlmodelc/model.mil")
            .is_file());
        assert_eq!(fs::read_to_string(&log_file).unwrap().lines().count(), 1);

        // 3. Switching to Swift MUST use a distinct CAS entry and invoke both compile + generate.
        target
            .build_settings
            .insert("COREML_CODEGEN_LANGUAGE".into(), "Swift".into());
        let bundle_swift = td.path().join("bundle_swift");
        let (gen_swift, compiled_swift) =
            compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
        let compiled_swift_dir = compiled_swift.expect("compiled CAS dir for Swift");
        assert_ne!(
            compiled_none_dir, compiled_swift_dir,
            "None and Swift COREML_CODEGEN_LANGUAGE must hash to distinct CAS entries"
        );
        assert_eq!(gen_swift.swift_files.len(), 1);
        assert_eq!(
            gen_swift.swift_files[0]
                .file_name()
                .and_then(|s| s.to_str()),
            Some("FilmGrain.swift")
        );
        let cached_swift =
            compile_coreml_models_cached(&target, &repo, "17.0", Some(&bundle_swift), &ctx)
                .unwrap();
        assert_eq!(cached_swift.swift_files.len(), 1);
        assert!(cached_swift.swift_files[0].is_file());
        assert!(bundle_swift.join("FilmGrain.mlmodelc/model.mil").is_file());
        let log_after_swift = fs::read_to_string(&log_file).unwrap();
        let lines_after_swift: Vec<&str> = log_after_swift.lines().collect();
        assert_eq!(
            lines_after_swift.len(),
            3,
            "Swift miss must invoke compile + generate: {lines_after_swift:?}"
        );
        assert!(lines_after_swift[1].starts_with("compile "));
        assert!(
            lines_after_swift[2].starts_with("generate ")
                && lines_after_swift[2].contains("--language Swift"),
            "expected Swift generate invocation, got: {}",
            lines_after_swift[2]
        );

        // 4. Automatic on the same Swift target shares the Swift CAS entry (0 extra invocations).
        target
            .build_settings
            .insert("COREML_CODEGEN_LANGUAGE".into(), "Automatic".into());
        let (gen_auto, compiled_auto) =
            compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
        assert_eq!(compiled_auto.as_deref(), Some(compiled_swift_dir.as_path()));
        assert_eq!(gen_auto.swift_files.len(), 1);
        assert_eq!(fs::read_to_string(&log_file).unwrap().lines().count(), 3);

        // 5. Switching back to None hits the None CAS entry and never leaks Swift wrappers.
        target
            .build_settings
            .insert("COREML_CODEGEN_LANGUAGE".into(), "None".into());
        let (gen_none_again, compiled_none_again) =
            compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
        assert_eq!(
            compiled_none_again.as_deref(),
            Some(compiled_none_dir.as_path())
        );
        assert!(gen_none_again.swift_files.is_empty());
        assert_eq!(fs::read_to_string(&log_file).unwrap().lines().count(), 3);

        // 6. Exactly 2 committed CAS entries exist under `<cache>/coremlc/`.
        let cas_entries: Vec<PathBuf> = fs::read_dir(cache.join("coremlc"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.join(".done").is_file())
            .collect();
        assert_eq!(
            cas_entries.len(),
            2,
            "expected 2 coremlc CAS entries: {cas_entries:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn intentbuilderc_compile_passes_existing_output_directory_and_materializes_compiled_def() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let cache = td.path().join("cache");
        let bundle = td.path().join("bundle");
        let def_path = repo.join("Intents/Intents.intentdefinition");
        fs::create_dir_all(def_path.parent().unwrap()).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::write(&def_path, b"<plist/>").unwrap();

        let args = build_intentbuilderc_compile_args(&def_path, &cache, Some("AM"));
        assert_eq!(
            args,
            vec![
                "compile",
                "-input",
                &def_path.display().to_string(),
                "-output",
                &cache.display().to_string(),
                "-classPrefix",
                "AM",
            ]
        );

        // Stub mirrors real Xcode 27.2 (27B52) `xcrun intentbuilderc`: `-output` MUST already
        // exist as a directory and `compile` writes `<output>/<basename>.intentdefinition` inside
        // it (failing with `The file “<name>” doesn’t exist.` when given a nonexistent file path).
        let stub = td.path().join("fake-intentbuilderc.sh");
        let log = td.path().join("intentbuilderc.log");
        xcloom_test_support::write_cached_stub_script(
            &stub,
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
cmd="$1"; shift
in_path=""
out_dir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -input) in_path="$2"; shift 2 ;;
    -output) out_dir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ ! -d "$out_dir" ]; then
  printf 'The file \342\200\234%s\342\200\235 doesn\342\200\231t exist.\n' "$(basename "$out_dir")" >&2
  exit 1
fi
if [ "$cmd" = "compile" ]; then
  cp "$in_path" "$out_dir/$(basename "$in_path")"
elif [ "$cmd" = "generate" ]; then
  printf 'import Intents\n' > "$out_dir/PlayIntent.swift"
fi
"#,
                log = log.display()
            ),
        );

        let mut tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
        tc.intentbuilderc_bin = Some(stub);
        let stat_cache = StatHashCache::in_memory();
        let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cache,
            global_cache_dir: None,
            shared_module_cache: td.path(),
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let mut target = stub_coreml_target(PathBuf::new(), Vec::new(), None);
        target.id = "T_INTENTS".into();
        target.name = "Amperfy".into();
        target.product_name = "Amperfy".into();
        target.module_name = "Amperfy".into();
        target.bundle_id = "com.example.amperfy".into();
        target.deployment_target = "16.0".into();
        target.ml_models.clear();
        target.intent_definitions.push(def_path.clone());
        target
            .build_settings
            .insert("INTENTS_CODEGEN_LANGUAGE".into(), "Swift".into());

        let generated =
            compile_intentdefinitions_cached(&target, &repo, "16.0", Some(&bundle), &ctx).unwrap();
        assert_eq!(generated.swift_files.len(), 1);
        assert!(bundle.join("Intents.intentdefinition").is_file());
        let logged = fs::read_to_string(&log).unwrap();
        let first_line = logged.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("compile ") && !first_line.ends_with("Intents.intentdefinition"),
            "compile -output must be the stage directory, not a file path: {first_line}"
        );
    }
}
