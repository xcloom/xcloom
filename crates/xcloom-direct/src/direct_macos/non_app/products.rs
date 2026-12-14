//! Product builders for static libraries, resource bundles, frameworks/dylibs,
//! framework `Info.plist` generation, and Swift module-interface staging.

use super::super::appintents::{
    collect_static_appintents_metadata_files, extract_appintents_metadata_cached,
    extract_static_library_appintents_metadata, AppIntentsExtractSpec, StaticLibraryAppIntentsSpec,
};
use super::super::bundle::{
    bundle_resource_outputs_present, compute_bundle_resources_digest_with_stat_cache,
    dir_tree_content_digest_excluding, populate_direct_bundle_resources, save_bundle_state,
    target_asset_catalogs, BundleIncrementalState,
};
use super::super::hot::HotTargetKind;
use super::super::keys::{
    atomic_commit_file_to_cas, cas_hit_file, hash_bytes_hex, MacosDirectPhaseTimingsMs,
};
use super::super::link::{
    collect_dylib_force_load_spm_keys, compute_macho_dynamic_export_digest,
    link_target_cached_direct, target_is_mergeable_library, BuiltDirectTarget, LinkTargetSpec,
};
use super::super::resources::write_bundle_info_plist_file;
use super::super::toolchain::run_direct_tool_ctx;
use super::{make_non_app_hot_entry, CompiledNonAppObjects, NonAppPhaseEnv, NonAppScriptRun};
use crate::pbxproj_build::{
    c99_ext_identifier, require_target_bundle_id, substitute_build_variables, PbxScriptStage,
    ResolvedPbxTarget,
};
use anyhow::{Context, Result};
use plist::{Dictionary, Value as PlistValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_car::merge_partial_info_plist;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;

pub(super) fn build_static_library_product(
    env: &NonAppPhaseEnv<'_>,
    compiled: CompiledNonAppObjects,
    exported_header_dirs: Vec<PathBuf>,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let tc = env.target_ctx.tc;

    let t_link = Instant::now();
    let archive_path = env
        .target_work_dir
        .join(format!("lib{}.a", target.product_name));
    let mut ar_hasher = sha2::Sha256::new();
    ar_hasher.update(b"xcloom-static-ar-v1\0");
    for o in &compiled.object_files {
        let (len, d) = env.target_ctx.stat_cache.hash_file(o)?;
        ar_hasher.update(len.to_le_bytes());
        ar_hasher.update(d);
    }
    let archive_key = hex::encode(ar_hasher.finalize());
    if env.prev_bstate.link_key != archive_key || !archive_path.is_file() {
        let cas_archive = env
            .target_ctx
            .cache_dir
            .join("ar")
            .join(format!("{archive_key}.a"));
        if cas_hit_file(&cas_archive) {
            env.target_ctx.counters.hit();
            clone_or_copy_entry(&cas_archive, &archive_path)?;
        } else {
            env.target_ctx
                .counters
                .miss_link(format!("archive 'lib{}.a'", target.product_name));
            if archive_path.exists() {
                fs::remove_file(&archive_path)?;
            }
            let mut ar_args = vec!["rcs".to_string(), archive_path.display().to_string()];
            for o in &compiled.object_files {
                ar_args.push(o.display().to_string());
            }
            run_direct_tool_ctx(&tc.ar_bin, &ar_args, None, env.target_ctx, "ar rcs")?;
            let _ = atomic_commit_file_to_cas(&archive_path, &cas_archive, PublishMeta::default());
        }
        save_bundle_state(
            env.bundle_state_path,
            &BundleIncrementalState {
                link_key: archive_key,
                ..Default::default()
            },
        )?;
    } else {
        env.target_ctx.counters.hit();
    }
    timings.link_ms += t_link.elapsed().as_millis() as u64;
    if !compiled.const_values_files.is_empty() {
        extract_static_library_appintents_metadata(
            &StaticLibraryAppIntentsSpec {
                module_name: &target.module_name,
                min_os: env.min_os,
                triple: env.triple,
                source_root: Some(&spec.proj.source_root),
                compile_cwd: compiled
                    .swift_compile_cwd
                    .as_deref()
                    .unwrap_or(&spec.proj.source_root),
                swift_sources: &compiled.compiled_swift_sources,
                const_values_files: &compiled.const_values_files,
                archive_file: &archive_path,
                out_dir: env.target_work_dir,
            },
            env.target_ctx,
        )?;
    } else {
        let stale_meta = env.target_work_dir.join("Metadata.appintents");
        if stale_meta.exists() {
            let _ = fs::remove_dir_all(&stale_meta);
        }
    }

    env.run_script_stage_if_present(
        &NonAppScriptRun {
            stage: PbxScriptStage::PostLink,
            bundle_dir: env.target_work_dir,
            bundle_rel_name: "",
            bundle_id: env.script_bundle_id,
            ensure_writable: false,
        },
        env.target_ctx,
        &mut timings,
    )?;

    let hot_entry = make_non_app_hot_entry(
        env,
        &compiled,
        HotTargetKind::StaticLibrary,
        PathBuf::new(),
        archive_path.clone(),
    );
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: target.bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            link_path: Some(archive_path),
            swiftmodule_dir: compiled.swiftmodule_dir,
            swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
            swift_recompiled_this_build: compiled.swift_recompiled_this_build,
            public_header_dirs: exported_header_dirs,
            compile_framework_dir: compiled.compile_framework_dir,
            modulemap_path: compiled.modulemap_path,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            has_cxx: env.target_has_cxx,
            hot_entry,
            ..Default::default()
        },
        timings,
    ))
}

pub(in crate::direct_macos) fn resolve_target_plist_bundle_id(
    target: &ResolvedPbxTarget,
) -> Option<String> {
    let trimmed = target.bundle_id.trim();
    if !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    let plist_path = target.infoplist_file.as_deref()?;
    let (dict, _) = read_plist_preserving_format(plist_path).ok()?;
    let raw = dict.get("CFBundleIdentifier")?.as_string()?;
    let expanded = substitute_build_variables(raw, &target.build_settings);
    let cleaned = expanded.trim();
    if !cleaned.is_empty() && !cleaned.contains("$(") && !cleaned.contains("${") {
        Some(cleaned.to_string())
    } else {
        None
    }
}

pub(super) fn build_resource_bundle_product(
    env: &NonAppPhaseEnv<'_>,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;

    let bundle_leaf = format!("{}.bundle", target.product_name);
    let bundle_dir = env.target_work_dir.join(&bundle_leaf);
    let is_macos = tc.platform == xcloom_core::config::ApplePlatform::MacOs;
    let res_root = if is_macos {
        let r = bundle_dir.join("Contents/Resources");
        fs::create_dir_all(&r)?;
        r
    } else {
        fs::create_dir_all(&bundle_dir)?;
        bundle_dir.clone()
    };
    let info_plist_path = if is_macos {
        bundle_dir.join("Contents/Info.plist")
    } else {
        bundle_dir.join("Info.plist")
    };
    let copied_app_resources =
        env.prev_bstate
            .reconcile_app_resources(&bundle_dir, &res_root, target)?;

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
    let mut bundle_info = target
        .infoplist_file
        .as_deref()
        .and_then(|p| read_plist_preserving_format(p).ok().map(|(d, _)| d))
        .unwrap_or_default();
    let resolved_bid = resolve_target_plist_bundle_id(target)
        .unwrap_or_else(|| format!("org.cocoapods.{}", c99_ext_identifier(&target.product_name)));
    bundle_info.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String(resolved_bid.clone()),
    );
    if !bundle_info.contains_key("CFBundleName") {
        bundle_info.insert(
            "CFBundleName".into(),
            PlistValue::String(target.product_name.clone()),
        );
    }
    bundle_info.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("BNDL".into()),
    );
    if !bundle_info.contains_key("CFBundleInfoDictionaryVersion") {
        bundle_info.insert(
            "CFBundleInfoDictionaryVersion".into(),
            PlistValue::String("6.0".into()),
        );
    }
    let short_ver = if target.marketing_version.is_empty() {
        "1.0".to_string()
    } else {
        target.marketing_version.clone()
    };
    if !bundle_info.contains_key("CFBundleShortVersionString") {
        bundle_info.insert(
            "CFBundleShortVersionString".into(),
            PlistValue::String(short_ver.clone()),
        );
    }
    let build_ver = if target.current_project_version.is_empty() {
        "1".to_string()
    } else {
        target.current_project_version.clone()
    };
    if !bundle_info.contains_key("CFBundleVersion") {
        bundle_info.insert("CFBundleVersion".into(), PlistValue::String(build_ver));
    }
    // Resource bundles carry no executable binary; strip stale CFBundleExecutable if a template had one.
    bundle_info.remove("CFBundleExecutable");

    let mut plist_buf = Vec::new();
    plist::to_writer_xml(&mut plist_buf, &PlistValue::Dictionary(bundle_info.clone()))?;
    let base_info_hash = hash_bytes_hex(&plist_buf);

    let expect_assets_car =
        !target_asset_catalogs(target).is_empty() && env.prev_bstate.has_assets_car;
    if env.prev_bstate.resources_key != res_key
        || env.prev_bstate.info_plist_hash != base_info_hash
        || !info_plist_path.is_file()
        || !bundle_resource_outputs_present(target, &res_root, expect_assets_car)
    {
        let (partial, _) = populate_direct_bundle_resources(
            target,
            &proj.source_root,
            &res_root,
            env.min_os,
            &env.inputs.device_families,
            &env.inputs.dev_lang,
            env.target_ctx,
        )?;
        merge_partial_info_plist(&mut bundle_info, &partial);
        write_target_info_plist(&info_plist_path, &bundle_info, target, tc.platform)?;
    }
    let has_assets_car = res_root.join("Assets.car").is_file();
    timings.assets_ms += t_assets.elapsed().as_millis() as u64;

    let bundle_digest = hash_bytes_hex(format!("res-bundle:{res_key}:{base_info_hash}").as_bytes());
    save_bundle_state(
        env.bundle_state_path,
        &BundleIncrementalState {
            resources_key: res_key,
            copied_app_resources,
            info_plist_hash: base_info_hash,
            signed_bundle_digest: bundle_digest.clone(),
            has_assets_car,
            ..Default::default()
        },
    )?;

    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: resolved_bid,
            short_version: short_ver,
            product_type: target.product_type.clone(),
            resource_bundle: Some(bundle_dir),
            bundle_digest,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            ..Default::default()
        },
        timings,
    ))
}

fn write_target_info_plist(
    path: &Path,
    info: &Dictionary,
    target: &ResolvedPbxTarget,
    platform: xcloom_core::config::ApplePlatform,
) -> Result<()> {
    let fmt = target
        .build_settings
        .get("INFOPLIST_OUTPUT_FORMAT")
        .map(String::as_str);
    write_bundle_info_plist_file(path, info, platform, fmt)
}

struct StagedFrameworkBundle {
    bundle_dir: PathBuf,
    resources_key: String,
    copied_resources: BTreeSet<PathBuf>,
    has_assets_car: bool,
}

fn prepare_framework_bundle_staging(
    env: &NonAppPhaseEnv<'_>,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<StagedFrameworkBundle> {
    let target = env.spec.target;
    let proj = env.spec.proj;
    let tc = env.target_ctx.tc;
    let fwb = env
        .target_work_dir
        .join(format!("{}.framework", target.product_name));
    fs::create_dir_all(&fwb)?;
    let copied_resources = env
        .prev_bstate
        .reconcile_app_resources(&fwb, &fwb, target)?;
    env.run_script_stage_if_present(
        &NonAppScriptRun {
            stage: PbxScriptStage::PreResources,
            bundle_dir: &fwb,
            bundle_rel_name: env.script_bundle_rel,
            bundle_id: env.script_bundle_id,
            ensure_writable: true,
        },
        env.target_ctx,
        timings,
    )?;
    let t_assets = Instant::now();
    let resources_key = compute_bundle_resources_digest_with_stat_cache(
        target,
        &proj.source_root,
        env.min_os,
        tc,
        &env.inputs.device_families,
        &env.inputs.dev_lang,
        Some(env.target_ctx.stat_cache),
    )?;
    let fw_expect_assets_car =
        !target_asset_catalogs(target).is_empty() && env.prev_bstate.has_assets_car;
    if env.prev_bstate.resources_key != resources_key
        || !fwb.join("Info.plist").is_file()
        || !bundle_resource_outputs_present(target, &fwb, fw_expect_assets_car)
    {
        let (partial, _) = populate_direct_bundle_resources(
            target,
            &proj.source_root,
            &fwb,
            env.min_os,
            &env.inputs.device_families,
            &env.inputs.dev_lang,
            env.target_ctx,
        )?;
        let fw_bundle_id = match resolve_target_plist_bundle_id(target) {
            Some(bid) => bid,
            None => require_target_bundle_id(target, None)?,
        };
        let mut fw_info = build_framework_info_plist(
            target,
            &fw_bundle_id,
            env.min_os,
            &tc.sdk_version,
            Some(&tc.sdk_manifest),
        )?;
        merge_partial_info_plist(&mut fw_info, &partial);
        write_target_info_plist(&fwb.join("Info.plist"), &fw_info, target, tc.platform)?;
    }
    // Xcode 27.2 (`SWBTaskConstruction.CopySwiftPackageResourcesTaskProducer`) never copies
    // SwiftPM resource bundles into `com.apple.product-type.framework` targets; instead
    // those bundles propagate to every embedding `.app` / `.appex` bundle.
    prune_stale_framework_spm_bundles(&fwb, &env.prev_bstate.embedded_digests);
    let has_assets_car = fwb.join("Assets.car").is_file();
    timings.assets_ms += t_assets.elapsed().as_millis() as u64;
    Ok(StagedFrameworkBundle {
        bundle_dir: fwb,
        resources_key,
        copied_resources,
        has_assets_car,
    })
}

pub(super) fn build_framework_or_dylib_product(
    env: &NonAppPhaseEnv<'_>,
    compiled: CompiledNonAppObjects,
    exported_header_dirs: Vec<PathBuf>,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let is_fw = target.product_type == "com.apple.product-type.framework";

    let (out_bin, install_name_rel, fw_bundle, res_key, fw_copied_resources, fw_has_assets_car) =
        if is_fw {
            let staged = prepare_framework_bundle_staging(env, &mut timings)?;
            (
                staged.bundle_dir.join(&target.product_name),
                format!("{0}.framework/{0}", target.product_name),
                Some(staged.bundle_dir),
                staged.resources_key,
                staged.copied_resources,
                staged.has_assets_car,
            )
        } else {
            let dylib_name = format!("lib{}.dylib", target.product_name);
            (
                env.target_work_dir.join(&dylib_name),
                dylib_name,
                None,
                String::new(),
                BTreeSet::new(),
                false,
            )
        };
    let install_name =
        super::super::link_settings::dylib_install_name(&target.build_settings, &install_name_rel)
            .map_err(|(k, v)| {
                anyhow::anyhow!("{k} = {v} names a build setting the engine does not know")
            })?;
    let fw_embedded_digests: BTreeMap<String, String> = BTreeMap::new();

    let force_load_spm_keys = collect_dylib_force_load_spm_keys(
        target,
        proj,
        &env.inputs.target_spm_deps,
        spec.spm_compiled,
    );
    let link_spm_deps = super::effective_link_spm_deps(
        &env.inputs.target_spm_deps,
        &env.inputs.transitive_dep_spm_deps,
    );
    let t_link = Instant::now();
    let (link_key, link_changed, fw_unstripped_macho) = link_target_cached_direct(
        &LinkTargetSpec {
            target,
            is_dylib: true,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: spec.is_debug,
            install_name: Some(&install_name),
            triple: env.triple,
            source_root: &proj.source_root,
            object_files: &compiled.object_files,
            built_deps: spec.built_deps,
            dep_graph: Some(proj),
            spm_deps: &link_spm_deps,
            force_load_spm_keys: Some(&force_load_spm_keys),
            xcframeworks: &env.inputs.resolved_xcframeworks,
            out_path: &out_bin,
            prev_link_key: Some(&env.prev_bstate.link_key),
            simulator_entitlements: None,
        },
        env.target_ctx,
    )?;
    timings.link_ms += t_link.elapsed().as_millis() as u64;

    let (strip_tag, _) = super::super::pbx_compile::sync_and_strip_installed_macho(
        &super::super::pbx_compile::MachoStripSyncSpec {
            target,
            binary_path: &out_bin,
            unstripped_macho: &fw_unstripped_macho,
            binary_changed: link_changed,
            prev_strip_tag: &env.prev_bstate.strip_tag,
            prev_signed_digest_empty: env.prev_bstate.signed_bundle_digest.is_empty(),
            is_debug: spec.is_debug,
            generate_dsyms: spec.opts.generate_dsyms,
            is_dylib_or_bundle: true,
        },
        env.target_ctx,
    )?;

    let mut intents_key = String::new();
    if let Some(ref fwb_dir) = fw_bundle {
        let fw_bid = resolve_target_plist_bundle_id(target);
        let fw_static_intents_meta = collect_static_appintents_metadata_files(
            &env.inputs.target_spm_deps,
            Some((target, spec.built_deps)),
        );
        if let Some(ik) = extract_appintents_metadata_cached(
            &AppIntentsExtractSpec {
                target_name: &target.name,
                module_name: &target.module_name,
                bundle_id: fw_bid.as_deref(),
                info_plist_path: None,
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
                static_metadata_files: &fw_static_intents_meta,
                binary_file: &fw_unstripped_macho,
                dest_resources_dir: fwb_dir,
            },
            env.target_ctx,
        )? {
            intents_key = ik;
        }
    }

    let mut post_link_nonce = String::new();
    let bdir = fw_bundle.as_deref().unwrap_or(env.target_work_dir);
    let brel = if fw_bundle.is_some() {
        env.script_bundle_rel
    } else {
        ""
    };
    if env.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PostLink)
    {
        env.run_script_stage_if_present(
            &NonAppScriptRun {
                stage: PbxScriptStage::PostLink,
                bundle_dir: bdir,
                bundle_rel_name: brel,
                bundle_id: env.script_bundle_id,
                ensure_writable: false,
            },
            env.target_ctx,
            &mut timings,
        )?;
        // Hash the deterministic post-script bundle tree content instead of a monotonic sequence
        // counter so unchanged framework outputs preserve `bundle_digest` across builds & worktrees.
        post_link_nonce =
            dir_tree_content_digest_excluding(bdir, &["_CodeSignature"], env.target_ctx.stat_cache);
    }

    // SWIFT_EMIT_MODULE_INTERFACE (BUILD_LIBRARY_FOR_DISTRIBUTION): the framework carries the
    // module's interfaces in Modules/<Module>.swiftmodule/, as Xcode lays them out.
    let iface_key = match (&fw_bundle, &compiled.swiftmodule_dir) {
        (Some(fwb), Some(smd))
            if super::super::swift_settings::swift_emit_module_interface(
                &target.build_settings,
            ) =>
        {
            stage_module_interfaces(fwb, smd, &target.module_name, env.triple)?
        }
        _ => String::new(),
    };
    let bundle_digest = hash_bytes_hex(
        format!(
            "{link_key}:{res_key}:{fw_embedded_digests:?}:{intents_key}:{strip_tag}:{post_link_nonce}:{iface_key}"
        )
        .as_bytes(),
    );
    save_bundle_state(
        env.bundle_state_path,
        &BundleIncrementalState {
            link_key,
            resources_key: res_key,
            copied_app_resources: fw_copied_resources,
            embedded_digests: fw_embedded_digests,
            signed_bundle_digest: bundle_digest.clone(),
            strip_tag,
            has_assets_car: fw_has_assets_car,
            ..Default::default()
        },
    )?;

    let dynamic_export_digest = compute_macho_dynamic_export_digest(&fw_unstripped_macho);
    let is_mergeable = target_is_mergeable_library(target);
    let hot_entry = make_non_app_hot_entry(
        env,
        &compiled,
        HotTargetKind::DynamicFramework,
        fw_bundle.clone().unwrap_or_default(),
        out_bin.clone(),
    );
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: target.bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            link_path: Some(out_bin),
            unstripped_macho_path: Some(fw_unstripped_macho),
            swiftmodule_dir: compiled.swiftmodule_dir,
            swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
            swift_recompiled_this_build: compiled.swift_recompiled_this_build,
            dynamic_export_digest,
            is_mergeable,
            public_header_dirs: exported_header_dirs,
            compile_framework_dir: compiled.compile_framework_dir,
            modulemap_path: compiled.modulemap_path,
            framework_bundle: fw_bundle,
            bundle_digest,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            has_cxx: env.target_has_cxx,
            hot_entry,
            ..Default::default()
        },
        timings,
    ))
}

fn prune_stale_framework_spm_bundles(fwb: &Path, prev_digests: &BTreeMap<String, String>) {
    for stale_name in prev_digests.keys() {
        if stale_name.ends_with(".bundle")
            && !stale_name.contains('/')
            && !stale_name.contains('\\')
            && stale_name != "."
            && stale_name != ".."
        {
            let stale_path = fwb.join(stale_name);
            if stale_path.exists() {
                let _ = fs::remove_dir_all(&stale_path);
            }
        }
    }
}

/// Xcode's name for a module's per-platform files: the target triple without the OS version
/// (`arm64-apple-ios17.0-simulator` -> `arm64-apple-ios-simulator`).
pub(in crate::direct_macos) fn module_triple_name(triple: &str) -> String {
    triple
        .split('-')
        .enumerate()
        .map(|(i, part)| {
            if i == 2 {
                part.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// Synthesize a framework's `Info.plist` dictionary (matching app synthesis plus
/// `CFBundlePackageType = FMWK` and stripping app-only `LSRequiresIPhoneOS` unless set via
/// `INFOPLIST_KEY_LSRequiresIPhoneOS`). Shared by `non_app.rs` and `watch.rs`.
pub(in crate::direct_macos) fn build_framework_info_plist(
    target: &ResolvedPbxTarget,
    bundle_id: &str,
    min_os: &str,
    sdk_version: &str,
    sdk_manifest: Option<&xcloom_core::toolchain::SdkManifest>,
) -> Result<Dictionary> {
    let mut info = crate::pbxproj_build::build_resolved_app_info_plist_with_manifest(
        target,
        bundle_id,
        &target.marketing_version,
        &target.current_project_version,
        min_os,
        sdk_version,
        sdk_manifest,
    )?;
    info.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("FMWK".into()),
    );
    if !target
        .build_settings
        .contains_key("INFOPLIST_KEY_LSRequiresIPhoneOS")
    {
        info.remove("LSRequiresIPhoneOS");
    }
    Ok(info)
}

/// Copy `<Module>.swiftinterface` and `<Module>.private.swiftinterface` from the compile's
/// module directory into `Modules/<Module>.swiftmodule/<triple>.(private.)swiftinterface` of the
/// framework. Returns a digest of what was staged; fails when the compile wrote no interface.
pub(in crate::direct_macos) fn stage_module_interfaces(
    fw_bundle: &Path,
    swiftmodule_dir: &Path,
    module_name: &str,
    triple: &str,
) -> Result<String> {
    let dest = fw_bundle
        .join("Modules")
        .join(format!("{module_name}.swiftmodule"));
    fs::create_dir_all(&dest)?;
    let triple_name = module_triple_name(triple);
    let mut h = Sha256::new();
    for suffix in ["swiftinterface", "private.swiftinterface"] {
        let src = swiftmodule_dir.join(format!("{module_name}.{suffix}"));
        let bytes = fs::read(&src).with_context(|| {
            format!(
                "SWIFT_EMIT_MODULE_INTERFACE is on but {} was not written",
                src.display()
            )
        })?;
        let dst = dest.join(format!("{triple_name}.{suffix}"));
        if fs::read(&dst).ok().as_deref() != Some(bytes.as_slice()) {
            fs::write(&dst, &bytes)?;
        }
        h.update(suffix.as_bytes());
        h.update(Sha256::digest(&bytes));
    }
    Ok(hex::encode(h.finalize()))
}
