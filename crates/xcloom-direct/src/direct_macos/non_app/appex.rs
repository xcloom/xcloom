//! App extension (`.appex`) linking, bundle resource staging, Info.plist/entitlements
//! synthesis, dSYM generation, and code signing.

use super::super::appintents::{
    collect_static_appintents_metadata_files, extract_appintents_metadata_cached,
    AppIntentsExtractSpec,
};
use super::super::bundle::{
    bundle_resource_outputs_present, compute_bundle_resources_digest_with_stat_cache,
    dir_tree_content_digest_excluding, populate_direct_bundle_resources, save_bundle_state,
    stage_spm_resource_bundles_into_dir, target_asset_catalogs, BundleIncrementalState,
};
use super::super::hot::HotTargetKind;
use super::super::keys::{hash_bytes_hex, MacosDirectPhaseTimingsMs};
use super::super::link::{
    link_target_cached_direct, linked_output_is_executable, set_exec_permissions,
    BuiltDirectTarget, LinkTargetSpec,
};
use super::super::resources::sync_bundle_info_plist_if_changed;
use super::super::signing::{
    hash_optional_entitlements, resolve_effective_team, resolve_simulator_embedded_entitlements,
    sign_bundle, signing_identity_digest, stage_bundle_profile_and_entitlements,
    target_sign_settings, BundleProfileStageSpec, BundleSignMode,
};
use super::super::spm_build::BuiltDirectSpmTarget;
use super::super::toolchain::run_direct_tool_ctx;
use super::{
    make_non_app_hot_entry, product_ships_stub_binary, resolve_product_stub_binary,
    CompiledNonAppObjects, NonAppPhaseEnv, NonAppScriptRun,
};
use crate::pbxproj_build::{
    build_resolved_appex_info_plist_with_manifest, require_target_bundle_id, PbxScriptStage,
    ResolvedPbxTarget,
};
use anyhow::{bail, Result};
use plist::Dictionary;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_car::merge_partial_info_plist;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::write_entitlements_plist_file;

struct AppexBundleLayout {
    is_ui_test: bool,
    is_embedded_app: bool,
    is_macos_contents_bundle: bool,
    leaf: String,
    dir: PathBuf,
    exec_path: PathBuf,
    res_dir: PathBuf,
    info_plist_path: PathBuf,
}

impl AppexBundleLayout {
    fn create(env: &NonAppPhaseEnv<'_>) -> Result<Self> {
        let target = env.spec.target;
        let is_ui_test = target.is_ui_test();
        let is_embedded_app = target.is_app_clip() || target.is_messages_app();
        let bundle_ext = if target.is_xpc_service() {
            "xpc"
        } else if is_embedded_app {
            "app"
        } else if is_ui_test {
            "xctest"
        } else {
            "appex"
        };
        let leaf = format!("{}.{bundle_ext}", target.product_name);
        let dir = env.target_work_dir.join(&leaf);
        let is_macos_contents_bundle = env.target_ctx.tc.platform == ApplePlatform::MacOs
            && (target.is_xpc_service() || is_ui_test);
        let (exec_path, res_dir, info_plist_path) = if is_macos_contents_bundle {
            let mac_dir = dir.join("Contents/MacOS");
            let res_dir = dir.join("Contents/Resources");
            fs::create_dir_all(&mac_dir)?;
            fs::create_dir_all(&res_dir)?;
            (
                mac_dir.join(&target.product_name),
                res_dir,
                dir.join("Contents/Info.plist"),
            )
        } else {
            fs::create_dir_all(&dir)?;
            (
                dir.join(&target.product_name),
                dir.clone(),
                dir.join("Info.plist"),
            )
        };
        Ok(Self {
            is_ui_test,
            is_embedded_app,
            is_macos_contents_bundle,
            leaf,
            dir,
            exec_path,
            res_dir,
            info_plist_path,
        })
    }
}

struct AppexStagedContent {
    link_key: String,
    strip_tag: String,
    unstripped_macho: PathBuf,
    res_key: String,
    copied_app_resources: BTreeSet<PathBuf>,
    partial_assets_info: Dictionary,
    has_assets_car: bool,
    embedded_digests: BTreeMap<String, String>,
    mutated: bool,
    pre_res_ran: bool,
}

fn is_fat_macho(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok()
        && matches!(
            u32::from_be_bytes(magic),
            0xCAFE_BABE | 0xBEBA_FECA | 0xCAFE_BABF | 0xBFBA_FECA
        )
}

fn should_thin_product_stub_binary(target: &ResolvedPbxTarget, platform: ApplePlatform) -> bool {
    if let Some(raw) = target
        .build_settings
        .get("THIN_PRODUCT_STUB_BINARY")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return raw.eq_ignore_ascii_case("YES") || raw == "1" || raw.eq_ignore_ascii_case("true");
    }
    crate::product_spec::resolve(&target.product_type, platform).is_some_and(|s| {
        s.effective_prop("THIN_PRODUCT_STUB_BINARY", platform)
            .is_some_and(|v| v.eq_ignore_ascii_case("YES"))
    })
}

fn resolve_stub_thin_lipo<'a>(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    stub_cand: &Path,
    target_arch: &str,
    lipo_bin: Option<&'a Path>,
) -> Result<Option<&'a Path>> {
    if should_thin_product_stub_binary(target, platform) && is_fat_macho(stub_cand) {
        let Some(lipo) = lipo_bin else {
            bail!(
                "target '{}' requires thinning fat stub binary {} for {}, but `lipo` was not found in the active toolchain",
                target.name,
                stub_cand.display(),
                target_arch
            );
        };
        Ok(Some(lipo))
    } else {
        Ok(None)
    }
}

fn link_and_stage_appex_content(
    env: &NonAppPhaseEnv<'_>,
    layout: &AppexBundleLayout,
    compiled: &CompiledNonAppObjects,
    initial_team: &str,
    ext_bundle_id: &str,
    appex_cas_ctx: &super::super::DirectBuildCtx<'_>,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<AppexStagedContent> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;
    // Retire old copied resources before linking, scripts, or embeds can reuse their names.
    let copied_app_resources =
        env.prev_bstate
            .reconcile_app_resources(&layout.dir, &layout.res_dir, target)?;
    let stale_resources_removed = env
        .prev_bstate
        .copied_app_resources
        .difference(&copied_app_resources)
        .next()
        .is_some();
    let sim_embedded_ent =
        resolve_simulator_embedded_entitlements(target, initial_team, ext_bundle_id, tc.platform)?;

    let t_link = Instant::now();
    let is_empty_sticker_pack = product_ships_stub_binary(target, tc.platform);
    let (link_key, appex_bin_changed, unstripped_macho) = if is_empty_sticker_pack {
        let stub_cand = resolve_product_stub_binary(target, tc)?;
        if !stub_cand.is_file() {
            bail!(
                "target '{}' has zero source files and its Xcode stub executable was not found at {}",
                target.name,
                stub_cand.display()
            );
        }
        let (_, stub_dig) = env.target_ctx.stat_cache.hash_file(&stub_cand)?;
        let target_arch = env.triple.split('-').next().unwrap_or("arm64");
        let lipo_for_thin = resolve_stub_thin_lipo(
            target,
            tc.platform,
            &stub_cand,
            target_arch,
            tc.lipo_bin.as_deref(),
        )?;
        let lk = if lipo_for_thin.is_some() {
            format!("sticker-stub-{target_arch}-{}", hex::encode(stub_dig))
        } else {
            format!("sticker-stub-{}", hex::encode(stub_dig))
        };
        let changed =
            env.prev_bstate.link_key != lk || !linked_output_is_executable(&layout.exec_path);
        if changed {
            if let Some(lipo_bin) = lipo_for_thin {
                if let Some(parent) = layout.exec_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let args = vec![
                    "-extract".to_string(),
                    target_arch.to_string(),
                    stub_cand.display().to_string(),
                    "-output".to_string(),
                    layout.exec_path.display().to_string(),
                ];
                run_direct_tool_ctx(lipo_bin, &args, None, appex_cas_ctx, "lipo -extract stub")?;
            } else {
                clone_or_copy_entry(&stub_cand, &layout.exec_path)?;
            }
            set_exec_permissions(&layout.exec_path)?;
        }
        let unstripped = if lipo_for_thin.is_some() {
            layout.exec_path.clone()
        } else {
            stub_cand
        };
        (lk, changed, unstripped)
    } else {
        let link_spm_deps = super::effective_link_spm_deps(
            &env.inputs.target_spm_deps,
            &env.inputs.transitive_dep_spm_deps,
        );
        link_target_cached_direct(
            &LinkTargetSpec {
                target,
                is_dylib: false,
                is_appex: target.is_app_extension(),
                is_unit_test: layout.is_ui_test,
                export_dynamic: false,
                bundle_loader: None,
                is_debug: spec.is_debug,
                install_name: None,
                triple: env.triple,
                source_root: &proj.source_root,
                object_files: &compiled.object_files,
                built_deps: spec.built_deps,
                dep_graph: Some(proj),
                spm_deps: &link_spm_deps,
                force_load_spm_keys: None,
                xcframeworks: &env.inputs.resolved_xcframeworks,
                out_path: &layout.exec_path,
                prev_link_key: Some(&env.prev_bstate.link_key),
                simulator_entitlements: sim_embedded_ent.as_ref(),
            },
            appex_cas_ctx,
        )?
    };
    timings.link_ms += t_link.elapsed().as_millis() as u64;

    let (strip_tag, mut mutated) = super::super::pbx_compile::sync_and_strip_installed_macho(
        &super::super::pbx_compile::MachoStripSyncSpec {
            target,
            binary_path: &layout.exec_path,
            unstripped_macho: &unstripped_macho,
            binary_changed: appex_bin_changed,
            prev_strip_tag: &env.prev_bstate.strip_tag,
            prev_signed_digest_empty: env.prev_bstate.signed_bundle_digest.is_empty(),
            is_debug: spec.is_debug,
            generate_dsyms: spec.opts.generate_dsyms,
            is_dylib_or_bundle: layout.is_ui_test,
        },
        env.target_ctx,
    )?;
    mutated |= stale_resources_removed;

    let (appex_pre_res_ran, _) = env.run_script_stage_if_present(
        &NonAppScriptRun {
            stage: PbxScriptStage::PreResources,
            bundle_dir: &layout.dir,
            bundle_rel_name: &layout.leaf,
            bundle_id: env.script_bundle_id,
            ensure_writable: true,
        },
        appex_cas_ctx,
        timings,
    )?;
    mutated |= appex_pre_res_ran;

    let t_assets = Instant::now();
    let res_key = compute_bundle_resources_digest_with_stat_cache(
        target,
        &proj.source_root,
        env.min_os,
        tc,
        &env.inputs.device_families,
        &env.inputs.dev_lang,
        Some(env.target_ctx.stat_cache),
    )?;
    let mut partial_assets_info = Dictionary::new();
    let partial_cache_file = spec
        .state_root
        .join(format!("{}.partial.plist", target.module_name));
    let appex_expect_assets_car =
        !target_asset_catalogs(target).is_empty() && env.prev_bstate.has_assets_car;
    if env.prev_bstate.resources_key != res_key
        || !partial_cache_file.is_file()
        || !bundle_resource_outputs_present(target, &layout.res_dir, appex_expect_assets_car)
    {
        let (p, _) = populate_direct_bundle_resources(
            target,
            &proj.source_root,
            &layout.res_dir,
            env.min_os,
            &env.inputs.device_families,
            &env.inputs.dev_lang,
            appex_cas_ctx,
        )?;
        partial_assets_info = p;
        write_entitlements_plist_file(&partial_cache_file, &partial_assets_info)?;
        mutated = true;
    } else if let Ok((d, _)) = read_plist_preserving_format(&partial_cache_file) {
        partial_assets_info = d;
    }
    let has_assets_car = layout.res_dir.join("Assets.car").is_file();
    timings.assets_ms += t_assets.elapsed().as_millis() as u64;

    let mut embedded_digests = BTreeMap::new();
    let (appex_fw_dir, appex_fw_prefix) = if layout.is_macos_contents_bundle {
        (
            layout.dir.join("Contents/Frameworks"),
            "Contents/Frameworks",
        )
    } else {
        (layout.dir.join("Frameworks"), "Frameworks")
    };
    // Copy both direct SwiftPM resource bundles and transitive SwiftPM resource bundles
    // propagated through native framework/library dependencies (matching Xcode 27.2
    // `CopySwiftPackageResourcesTaskProducer`, which skips frameworks and copies into `.appex`).
    if stage_spm_resource_bundles_into_dir(
        &env.inputs.target_spm_deps,
        None,
        &layout.res_dir,
        &env.prev_bstate.embedded_digests,
        &mut embedded_digests,
        true,
        false,
    )? {
        mutated = true;
    }
    if stage_spm_resource_bundles_into_dir(
        &env.inputs.transitive_dep_spm_deps,
        None,
        &layout.res_dir,
        &env.prev_bstate.embedded_digests,
        &mut embedded_digests,
        true,
        false,
    )? {
        mutated = true;
    }
    let appex_spm_refs: Vec<&BuiltDirectSpmTarget> = env.inputs.target_spm_deps.iter().collect();
    if super::super::app_bundle::embed_spm_dynamic_frameworks(
        &super::super::app_bundle::SpmDynFwEmbedSpec {
            frameworks_dir: &appex_fw_dir,
            frameworks_key_prefix: appex_fw_prefix,
            spm_deps: &appex_spm_refs,
            policy: super::super::app_bundle::SpmDynFwEmbedPolicy::Listed(
                &target.embedded_spm_products,
            ),
            code_sign: spec.opts.code_sign,
            prev_digests: &env.prev_bstate.embedded_digests,
        },
        &mut embedded_digests,
        None,
    )? {
        mutated = true;
    }

    Ok(AppexStagedContent {
        link_key,
        strip_tag,
        unstripped_macho,
        res_key,
        copied_app_resources,
        partial_assets_info,
        has_assets_car,
        embedded_digests,
        mutated,
        pre_res_ran: appex_pre_res_ran,
    })
}

fn sync_appex_info_plist_and_pkginfo(
    env: &NonAppPhaseEnv<'_>,
    layout: &AppexBundleLayout,
    ext_bundle_id: &str,
    partial_assets_info: &Dictionary,
) -> Result<(String, bool)> {
    let target = env.spec.target;
    let tc = env.target_ctx.tc;
    let build_plist = if layout.is_embedded_app {
        crate::pbxproj_build::build_resolved_app_info_plist_with_manifest
    } else if layout.is_ui_test {
        crate::pbxproj_build::build_resolved_xctest_info_plist_with_manifest
    } else {
        build_resolved_appex_info_plist_with_manifest
    };
    let mut ext_info = build_plist(
        target,
        ext_bundle_id,
        &target.marketing_version,
        &target.current_project_version,
        env.min_os,
        &tc.sdk_version,
        Some(&tc.sdk_manifest),
    )?;
    merge_partial_info_plist(&mut ext_info, partial_assets_info);
    let (info_hash, mut mutated) = sync_bundle_info_plist_if_changed(
        &layout.info_plist_path,
        &ext_info,
        tc.platform,
        &target.build_settings,
        &env.prev_bstate.info_plist_hash,
    )?;
    // Embedded applications (App Clips) carry `PkgInfo` like any application bundle.
    if layout.is_embedded_app {
        let pkg_info = layout.dir.join("PkgInfo");
        if fs::read(&pkg_info).ok().as_deref() != Some(b"APPL????".as_slice()) {
            fs::write(&pkg_info, b"APPL????")?;
            mutated = true;
        }
    }
    Ok((info_hash, mutated))
}

pub(super) fn build_appex_product(
    env: &NonAppPhaseEnv<'_>,
    compiled: CompiledNonAppObjects,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;

    let layout = AppexBundleLayout::create(env)?;
    let ext_bundle_id = require_target_bundle_id(target, None)?;
    let target_dev_team = target
        .build_settings
        .get("DEVELOPMENT_TEAM")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let initial_team = resolve_effective_team(
        if !spec.opts.team_id.is_empty() {
            &spec.opts.team_id
        } else if let Some(tdt) = target_dev_team {
            tdt
        } else {
            spec.effective_team_hint
        },
        spec.signing_material,
        None,
        target_dev_team,
    );
    let appex_cas_root = env.target_ctx.effective_signed_cas_root();
    let appex_cas_ctx = env.target_ctx.with_cache_dir(appex_cas_root);
    let AppexStagedContent {
        link_key,
        strip_tag,
        unstripped_macho: appex_unstripped_macho,
        res_key,
        copied_app_resources,
        partial_assets_info,
        has_assets_car: appex_has_assets_car,
        mut embedded_digests,
        mutated: mut appex_mutated,
        pre_res_ran: appex_pre_res_ran,
    } = link_and_stage_appex_content(
        env,
        &layout,
        &compiled,
        &initial_team,
        &ext_bundle_id,
        &appex_cas_ctx,
        &mut timings,
    )?;
    let t_bundle = Instant::now();
    let (info_hash, wrote_info) =
        sync_appex_info_plist_and_pkginfo(env, &layout, &ext_bundle_id, &partial_assets_info)?;
    appex_mutated |= wrote_info;
    let is_ui_test = layout.is_ui_test;
    let is_macos_contents_bundle = layout.is_macos_contents_bundle;
    let appex_leaf = layout.leaf;
    let appex_dir = layout.dir;
    let appex_exec_path = layout.exec_path;
    let appex_res_dir = layout.res_dir;
    let appex_info_plist_path = layout.info_plist_path;

    let ext_staged = stage_bundle_profile_and_entitlements(&BundleProfileStageSpec {
        target,
        bundle_dir: &appex_dir,
        bundle_id: &ext_bundle_id,
        platform: tc.platform,
        signing_material: spec.signing_material,
        explicit_profile: None,
        candidate_profiles: spec.candidate_profiles,
        initial_team_id: &initial_team,
        prev_embedded_profile_digest: env
            .prev_bstate
            .embedded_digests
            .get("embedded.mobileprovision")
            .map(String::as_str),
        remove_stale_when_unmatched: true,
    })?;
    appex_mutated |= ext_staged.profile_changed;
    let mut ext_profile_uuids = BTreeMap::new();
    if ext_staged.profile_matched {
        embedded_digests.insert(
            "embedded.mobileprovision".to_string(),
            ext_staged.profile_digest.clone(),
        );
        ext_profile_uuids.insert(ext_bundle_id.clone(), ext_staged.profile_uuid.clone());
    }
    if super::super::app_bundle::prune_stale_embedded_bundles(
        &appex_dir,
        &appex_res_dir,
        &env.prev_bstate.embedded_digests,
        &embedded_digests,
    ) {
        appex_mutated = true;
    }
    let appex_static_intents_meta = collect_static_appintents_metadata_files(
        &env.inputs.target_spm_deps,
        Some((target, spec.built_deps)),
    );
    let appex_intents_key = extract_appintents_metadata_cached(
        &AppIntentsExtractSpec {
            target_name: &target.name,
            module_name: &target.module_name,
            bundle_id: Some(&ext_bundle_id),
            info_plist_path: Some(&appex_info_plist_path),
            is_debug: spec.is_debug,
            min_os: env.min_os,
            triple: env.triple,
            source_root: &proj.source_root,
            compile_cwd: compiled
                .swift_compile_cwd
                .as_deref()
                .unwrap_or(&proj.source_root),
            swift_sources: &compiled.compiled_swift_sources,
            const_values_files: &compiled.const_values_files,
            static_metadata_files: &appex_static_intents_meta,
            binary_file: &appex_unstripped_macho,
            dest_resources_dir: &appex_res_dir,
        },
        &appex_cas_ctx,
    )?
    .unwrap_or_default();

    let has_appex_bundle_scripts = env.trusted_scripts
        && target.shell_script_phases.iter().any(|p| {
            matches!(
                p.stage,
                PbxScriptStage::PreResources | PbxScriptStage::PostLink
            )
        });
    let (post_link_exec, appex_post_link_scripts_ms) = env.run_script_stage_if_present(
        &NonAppScriptRun {
            stage: PbxScriptStage::PostLink,
            bundle_dir: &appex_dir,
            bundle_rel_name: &appex_leaf,
            bundle_id: &ext_bundle_id,
            ensure_writable: true,
        },
        &appex_cas_ctx,
        &mut timings,
    )?;
    let appex_post_link_ran = appex_pre_res_ran || post_link_exec;
    appex_mutated |= appex_post_link_ran;

    let effective_team = ext_staged.effective_team;
    let ext_ent = ext_staged.entitlements;
    let ent_hash = hash_optional_entitlements(ext_ent.as_ref());
    // ENABLE_HARDENED_RUNTIME applies to extensions and XPC services as to the app.
    let appex_sign_settings =
        target_sign_settings(&target.build_settings, tc.platform, spec.signing_material);
    let sign_id_dig = format!(
        "{}{}",
        signing_identity_digest(spec.signing_material, &effective_team, &ext_profile_uuids),
        if appex_sign_settings.hardened_runtime {
            ":hardened-runtime"
        } else {
            ""
        }
    );
    let post_link_tag = if has_appex_bundle_scripts {
        format!(
            "script-tree:{}",
            dir_tree_content_digest_excluding(
                &appex_dir,
                &["_CodeSignature"],
                env.target_ctx.stat_cache
            )
        )
    } else {
        String::new()
    };
    let bundle_digest = hash_bytes_hex(
        format!(
            "signed-appex-v3:{link_key}:{res_key}:{info_hash}:{ent_hash}:{}:{embedded_digests:?}:{sign_id_dig}:{appex_intents_key}:{strip_tag}:{post_link_tag}",
            ext_staged.profile_digest
        )
        .as_bytes(),
    );

    let mut ext_emap = BTreeMap::new();
    if let Some(ref e) = ext_ent {
        ext_emap.insert(appex_dir.clone(), e.clone());
    }
    let appex_exec_rel = if is_macos_contents_bundle {
        format!("Contents/MacOS/{}", target.product_name)
    } else {
        target.product_name.clone()
    };
    let sign_out = sign_bundle(
        &appex_dir,
        spec.opts.code_sign,
        &effective_team,
        spec.signing_material,
        &appex_sign_settings,
        BundleSignMode::CasTree {
            cas_root: appex_cas_root,
            cas_subdir: "signed-appex",
            bundle_digest: &bundle_digest,
            bundle_leaf: &appex_leaf,
            expected_exec_rel: Some(&appex_exec_rel),
            prev_signed_digest: (!appex_mutated)
                .then_some(env.prev_bstate.signed_bundle_digest.as_str()),
            entitlements_map: &ext_emap,
            counters: env.target_ctx.counters,
            force_in_place: appex_post_link_ran && !has_appex_bundle_scripts,
        },
    )?;
    if !linked_output_is_executable(&appex_exec_path) {
        bail!(
            "app extension target '{}' finished signing without expected executable at {}",
            target.name,
            appex_exec_path.display()
        );
    }
    let pre_signed = sign_out.signed;

    save_bundle_state(
        env.bundle_state_path,
        &BundleIncrementalState {
            link_key,
            resources_key: res_key,
            copied_app_resources,
            info_plist_hash: info_hash,
            embedded_digests,
            signed_bundle_digest: if pre_signed {
                bundle_digest.clone()
            } else {
                String::new()
            },
            strip_tag,
            has_assets_car: appex_has_assets_car,
            ..Default::default()
        },
    )?;
    timings.bundle_sign_ms +=
        (t_bundle.elapsed().as_millis() as u64).saturating_sub(appex_post_link_scripts_ms);

    let embedded_dynamic_spm_frameworks: Vec<(String, PathBuf)> = if is_ui_test {
        Vec::new()
    } else {
        env.inputs
            .target_spm_deps
            .iter()
            .filter_map(|spm_art| {
                if spm_art.dynamic_framework_is_promoted {
                    return None;
                }
                let fw_dir = spm_art.dynamic_framework_bundle.as_ref()?;
                let prod_name = spm_art.dynamic_framework_product_name.as_deref()?;
                let exec_name = fw_dir.file_stem().and_then(|s| s.to_str())?;
                target
                    .embedded_spm_products
                    .iter()
                    .any(|p| p == prod_name)
                    .then(|| (exec_name.to_string(), fw_dir.clone()))
            })
            .collect()
    };
    let hot_entry = make_non_app_hot_entry(
        env,
        &compiled,
        HotTargetKind::AppExtension,
        appex_dir.clone(),
        appex_exec_path.clone(),
    );
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: ext_bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            link_path: Some(appex_exec_path),
            unstripped_macho_path: Some(appex_unstripped_macho),
            swiftmodule_dir: compiled.swiftmodule_dir,
            swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
            swift_recompiled_this_build: compiled.swift_recompiled_this_build,
            // Never embed UI test bundles (`bundle.ui-testing`) inside the host application.
            appex_bundle: (!is_ui_test).then_some(appex_dir),
            bundle_digest,
            explicit_entitlements: ext_ent,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            has_cxx: env.target_has_cxx,
            pre_signed,
            embedded_profile_bundle_id: ext_staged.profile_matched.then_some(ext_bundle_id),
            embedded_dynamic_spm_frameworks,
            hot_entry,
            ..Default::default()
        },
        timings,
    ))
}

#[cfg(test)]
#[path = "appex_tests.rs"]
mod tests;
