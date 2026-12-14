//! Layer 1 native macOS compilers for `.intentdefinition` (`intentbuilderc`),
//! `.mlmodel`/`.mlpackage` (`coremlc`), `.scnassets` (`scntool`), custom `PBXBuildRule`
//! script phases, and `PBXLegacyTarget` external build-system dependencies.

use super::bundle::{ensure_tree_owner_writable, ScriptPhaseEnv};
use super::keys::{collect_dir_files_sorted, MacosDirectBuildOptions, MacosDirectPhaseTimingsMs};
use super::link::BuiltDirectTarget;
use super::resources::{
    collect_generated_sources_from_dir, ensure_cas_dir_entry, hash_nul_parts,
    target_effective_swift_version_for_codegen, GeneratedModelSources,
};
use super::toolchain::{macos_direct_target_arch, run_direct_tool_ctx};
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    display_rel, ensure_path_confined_to_source_root, finish_checked_output,
    pbx_build_rule_matches_path, split_shell_words, substitute_build_variables, PbxBuildRule,
    PbxProject, PbxSourceFile, ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::StatHashCache;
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

fn automatic_codegen_mode(target: &ResolvedPbxTarget) -> CodegenMode {
    let mut mode = CodegenMode::Swift;
    for src in &target.sources {
        match src.language {
            SourceLanguage::Swift => return CodegenMode::Swift,
            SourceLanguage::ObjC | SourceLanguage::ObjCpp => mode = CodegenMode::ObjectiveC,
            _ => {}
        }
    }
    mode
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
            ensure_tree_owner_writable(&dst);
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

fn hash_cas_inputs(
    parts: &[&str],
    inputs: &[PathBuf],
    source_root: &Path,
    stat_cache: &StatHashCache,
) -> Result<(String, Vec<PathBuf>)> {
    let mut hasher = Sha256::new();
    hash_nul_parts(&mut hasher, parts);
    let mut sorted = inputs.to_vec();
    sorted.sort();
    for p in &sorted {
        hash_nul_parts(&mut hasher, &[&display_rel(p, source_root)]);
        if p.is_dir() {
            let mut entries = Vec::new();
            collect_dir_files_sorted(p, "", &mut entries)?;
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (sub_rel, sub_p) in entries {
                hash_nul_parts(&mut hasher, &[&sub_rel]);
                let (len, dig) = stat_cache.hash_file(&sub_p)?;
                hasher.update(len.to_le_bytes());
                hasher.update(dig);
            }
        } else {
            let (len, dig) = stat_cache.hash_file(p)?;
            hasher.update(len.to_le_bytes());
            hasher.update(dig);
        }
    }
    Ok((hex::encode(hasher.finalize()), sorted))
}

fn run_done_cas_dir(
    ctx: &DirectBuildCtx<'_>,
    bucket: &str,
    key: &str,
    miss_label: &str,
    create_gen: bool,
    build: impl FnOnce(&Path, &Path) -> Result<()>,
) -> Result<PathBuf> {
    ensure_cas_dir_entry(
        ctx,
        bucket,
        key,
        miss_label,
        |d| d.join(".done").is_file(),
        |stage| {
            let stage_gen = stage.join("gen");
            let stage_compiled = stage.join("compiled");
            if create_gen {
                fs::create_dir_all(&stage_gen)?;
            }
            fs::create_dir_all(&stage_compiled)?;
            build(&stage_compiled, &stage_gen)?;
            fs::write(stage.join(".done"), b"ok\n")?;
            Ok(())
        },
    )
}

fn run_c_slot_tool(
    bin: &Path,
    args: &[String],
    ctx: &DirectBuildCtx<'_>,
    label: &str,
) -> Result<()> {
    let _permit = ctx.budget.map(|b| b.acquire_c_slot());
    run_direct_tool_ctx(bin, args, None, ctx, label)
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

    let (key, sorted_defs) = hash_cas_inputs(
        &[
            "xcloom-intentbuilderc-v3",
            &ctx.tc.xcode_product_build,
            ctx.tc.platform.as_str(),
            min_os,
            &target.module_name,
            lang,
            sw_ver.as_deref().unwrap_or(""),
            class_prefix.unwrap_or(""),
            visibility.unwrap_or(""),
        ],
        &target.intent_definitions,
        source_root,
        ctx.stat_cache,
    )?;
    let cas_entry = run_done_cas_dir(
        ctx,
        "intentbuilderc",
        &key,
        "Siri Intents codegen",
        true,
        |stage_compiled, stage_gen| {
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
                    stage_compiled.to_path_buf()
                };
                let compiled_out = compiled_out_dir.join(leaf);
                let comp_args =
                    build_intentbuilderc_compile_args(def, &compiled_out_dir, class_prefix);
                run_c_slot_tool(bin, &comp_args, ctx, "intentbuilderc compile")?;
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
                    gen_args.extend(["-swiftVersion".into(), sv.clone()]);
                }
                if let Some(pfx) = class_prefix {
                    gen_args.extend(["-classPrefix".into(), pfx.to_string()]);
                }
                if let Some(vis) = visibility {
                    gen_args.extend(["-visibility".into(), vis.to_string()]);
                }
                run_c_slot_tool(bin, &gen_args, ctx, "intentbuilderc generate")?;
            }
            Ok(())
        },
    )?;
    Ok((
        load_generated_sources_dir(&cas_entry.join("gen"))?,
        Some(cas_entry.join("compiled")),
    ))
}

/// Compile and generate sources for SiriKit `.intentdefinition` files via `intentbuilderc`,
/// content-addressed under `<cache_dir>/intentbuilderc/<sha256>/`.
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

    let (key, sorted_models) = hash_cas_inputs(
        &[
            "xcloom-coremlc-v1",
            &ctx.tc.xcode_product_build,
            plat_str,
            min_os,
            lang,
            sw_ver.as_deref().unwrap_or(""),
        ],
        &target.ml_models,
        source_root,
        ctx.stat_cache,
    )?;
    let cas_entry = run_done_cas_dir(
        ctx,
        "coremlc",
        &key,
        "CoreML model compile",
        true,
        |stage_compiled, stage_gen| {
            for m in &sorted_models {
                let comp_args = vec![
                    "compile".into(),
                    m.display().to_string(),
                    stage_compiled.display().to_string(),
                    "--platform".into(),
                    plat_str.into(),
                    "--deployment-target".into(),
                    min_os.into(),
                ];
                run_c_slot_tool(bin, &comp_args, ctx, "coremlc compile")?;
                if codegen_mode != CodegenMode::None {
                    let mut gen_args = vec![
                        "generate".into(),
                        m.display().to_string(),
                        stage_gen.display().to_string(),
                        "--language".into(),
                        lang.into(),
                    ];
                    if codegen_mode == CodegenMode::Swift
                        && let Some(ref sv) = sw_ver
                    {
                        gen_args.extend(["--swift-version".into(), sv.clone()]);
                    }
                    run_c_slot_tool(bin, &gen_args, ctx, "coremlc generate")?;
                }
            }
            Ok(())
        },
    )?;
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
    let (key, sorted) = hash_cas_inputs(
        &[
            "xcloom-scntool-v1",
            &ctx.tc.xcode_product_build,
            ctx.tc.platform.as_str(),
        ],
        scn_assets,
        source_root,
        ctx.stat_cache,
    )?;
    let cas_entry = run_done_cas_dir(
        ctx,
        "scntool",
        &key,
        "SceneKit asset compile",
        false,
        |stage_compiled, _| {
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
                            "--convert".into(),
                            fpath.display().to_string(),
                            "--format".into(),
                            "c3d".into(),
                            "--output".into(),
                            tmp_out.display().to_string(),
                        ];
                        if let Err(err) = run_c_slot_tool(bin, &args, ctx, "scntool --convert") {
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
            Ok(())
        },
    )?;
    Ok(Some(cas_entry.join("compiled")))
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
    let plat_name = env.tc.sdk_target().sdk_platform_name();
    let effective_plat = if env.tc.platform == ApplePlatform::MacOs {
        String::new()
    } else {
        format!("-{plat_name}")
    };
    let src_s = env.source_root.display().to_string();
    let prod_s = env.products_dir.display().to_string();
    let arch = macos_direct_target_arch(env.tc.platform, &env.target.build_settings);
    vars.extend([
        ("SRCROOT".into(), src_s.clone()),
        ("PROJECT_DIR".into(), src_s.clone()),
        ("SOURCE_ROOT".into(), src_s),
        ("CONFIGURATION".into(), env.configuration.to_string()),
        (
            "ACTION".into(),
            if env.is_archive { "install" } else { "build" }.into(),
        ),
        ("PLATFORM_NAME".into(), plat_name.to_string()),
        ("EFFECTIVE_PLATFORM_NAME".into(), effective_plat),
        ("SDKROOT".into(), env.tc.sdk_path.display().to_string()),
        (
            "DEVELOPER_DIR".into(),
            env.tc.developer_dir.display().to_string(),
        ),
        ("BUILT_PRODUCTS_DIR".into(), prod_s.clone()),
        ("TARGET_BUILD_DIR".into(), prod_s.clone()),
        ("CONFIGURATION_BUILD_DIR".into(), prod_s),
        (
            "DERIVED_FILE_DIR".into(),
            env.target_work_dir.join("derived").display().to_string(),
        ),
        (
            "TARGET_TEMP_DIR".into(),
            env.target_work_dir.join("tmp").display().to_string(),
        ),
        ("TARGET_NAME".into(), env.target.name.clone()),
        ("PRODUCT_NAME".into(), env.target.product_name.clone()),
        ("PRODUCT_MODULE_NAME".into(), env.target.module_name.clone()),
        (
            "PRODUCT_BUNDLE_IDENTIFIER".into(),
            env.bundle_id.to_string(),
        ),
        ("ARCHS".into(), arch.clone()),
        ("CURRENT_ARCH".into(), arch),
    ]);
    vars.extend(env.script_env.iter().map(|(k, v)| (k.clone(), v.clone())));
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
        vars.extend([
            ("INPUT_FILE_PATH".into(), input_path.display().to_string()),
            (
                "INPUT_FILE_DIR".into(),
                input_path
                    .parent()
                    .unwrap_or(env.source_root)
                    .display()
                    .to_string(),
            ),
            (
                "INPUT_FILE_NAME".into(),
                input_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .into(),
            ),
            (
                "INPUT_FILE_BASE".into(),
                input_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .into(),
            ),
            (
                "INPUT_FILE_SUFFIX".into(),
                input_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| format!(".{e}"))
                    .unwrap_or_default(),
            ),
        ]);
        let expanded_extra_inputs: Vec<PathBuf> = rule
            .input_files
            .iter()
            .map(|r| expand_rule_path(r, &vars, env.source_root))
            .collect();
        let expanded_outputs: Vec<PathBuf> = rule
            .output_files
            .iter()
            .map(|r| expand_rule_path(r, &vars, env.source_root))
            .collect();
        for (prefix, list) in [
            ("SCRIPT_INPUT_FILE", &expanded_extra_inputs),
            ("SCRIPT_OUTPUT_FILE", &expanded_outputs),
        ] {
            vars.insert(format!("{prefix}_COUNT"), list.len().to_string());
            vars.extend(
                list.iter()
                    .enumerate()
                    .map(|(i, p)| (format!("{prefix}_{i}"), p.display().to_string())),
            );
        }

        let rule_arch = macos_direct_target_arch(env.tc.platform, &env.target.build_settings);
        let mut sig_h = Sha256::new();
        hash_nul_parts(&mut sig_h, &["xcloom-pbx-build-rule-v2", env.configuration]);
        sig_h.update([u8::from(env.is_archive)]);
        hash_nul_parts(
            &mut sig_h,
            &[
                env.tc.platform.as_str(),
                &rule_arch,
                &rule.name,
                &rule.script,
                &display_rel(input_path, env.source_root),
            ],
        );
        if input_path.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(input_path)?;
            sig_h.update(len.to_le_bytes());
            sig_h.update(dig);
        }
        for ep in &expanded_extra_inputs {
            hash_nul_parts(&mut sig_h, &[&ep.display().to_string()]);
            if ep.is_file() {
                let (len, dig) = ctx.stat_cache.hash_file(ep)?;
                sig_h.update(len.to_le_bytes());
                sig_h.update(dig);
            }
        }
        sig_h.update(b"OUTS\0");
        for op in &expanded_outputs {
            hash_nul_parts(&mut sig_h, &[&op.display().to_string()]);
        }
        for (tag, map) in [
            ("SETTINGS", &env.target.build_settings),
            ("SCRIPT_ENV", env.script_env),
        ] {
            hash_nul_parts(&mut sig_h, &[tag]);
            for (k, v) in map {
                sig_h.update(k.as_bytes());
                sig_h.update(b"=");
                sig_h.update(v.as_bytes());
                sig_h.update(b"\0");
            }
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
            let resolved = expand_rule_path(&cwd_raw, &vars, &proj.source_root);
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
            ..Default::default()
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
#[path = "extra_compilers_tests.rs"]
mod extra_compilers_tmp_tests;
