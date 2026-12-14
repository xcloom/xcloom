//! Deterministic unit tests for Direct Engine sub-2.5s hot-path upgrades:
//! 1. Pre-baked Apple SDK `.pcm` module cache baker, APFS `clonefile(2)` seeding, and strict
//!    fail-closed manifest/security validation.
//! 2. Overlapped `dsymutil` end-to-end `assemble_and_sign_app_bundle` parity and clean error
//!    propagation.
//! 3. `StatHashCache` zero-re-read hashing in `resources.rs` (`xcstrings-symbols`, `dsymutil`,
//!    `lipo`) and Rayon-parallel `spm_target.rs` hashing + sharded `file_imports_testing`.

use super::app_build::is_module_cache_cold;
use super::app_bundle::{
    assemble_and_sign_app_bundle, AppBundleAssembleSpec, CompiledMainAppObjects,
};
use super::bundle::BundleIncrementalState;
use super::link::BuiltDirectTarget;
use super::non_app::TargetCompileInputs;
use super::pcm_seed::{
    bake_prebaked_sdk_pcm_cache, canonicalize_module_cache_path, golden_bake_app_imports,
    resolve_build_module_cache_dir, resolve_shared_module_cache_dir,
    resolve_shared_module_cache_dir_with_override, try_seed_prebaked_sdk_pcm_cache_from_root,
    PrebakedPcmManifest, PrebakedPcmSeedOutcome, PrebakedPcmSpec,
    PREBAKED_PCM_MANIFEST_SCHEMA_VERSION,
};
use super::perfile_cas::DepPathNormalizer;
use super::resources::{
    compute_xcstrings_symbols_cache_key, compute_xcstrings_symbols_cache_key_with_stat_cache,
    generate_dsym_cached, lipo_universal_cached, DsymJob,
};
use super::spm_target::{
    compute_spm_perfile_target_env_key, compute_spm_target_cache_key,
    spm_target_uses_testing_frameworks, SpmPerFileEnvKeyInputs, SpmTargetKeyInputs,
};
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use super::toolchain::frontend_sdk_canon_args;
use super::toolchain::SpmBuildTuning;
use super::*;
use crate::pbxproj_build::{
    display_rel, PbxProject, PbxResourceItem, PbxSourceFile, ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType, StatHashCache};
use plist::Dictionary;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use xcloom_core::config::ApplePlatform;
use xcloom_core::toolchain::SdkManifest;
use xcloom_sign::SigningMaterial;

fn hotpath_test_tc(root: &Path) -> MacosDirectToolchain {
    MacosDirectToolchain {
        developer_dir: root.join("Dev"),
        toolchain_usr_dir: root.join("Dev/usr"),
        platform: ApplePlatform::IosSimulator,
        sdk_path: root.join("SDK"),
        sdk_version: "18.2".into(),
        sdk_build_version: "22C146".into(),
        xcode_product_build: "16C5032a".into(),
        host_os_build: "24C101".into(),
        sdk_manifest: SdkManifest {
            platform: "iphonesimulator".into(),
            canonical_name: "iphonesimulator18.2".into(),
            sdk_version: "18.2".into(),
            sdk_build_version: "22C146".into(),
            dt_xcode: None,
            dt_xcode_build: None,
            xcode_is_beta: false,
            default_deployment_target: "18.2".into(),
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
        coremlc_bin: None,
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: root.join("PlatDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.0.3".into(),
        clang_version: "16.0.0".into(),
        frontend_plugin_args: Vec::new(),
    }
}

fn hotpath_empty_target(id: &str, name: &str, ptype: &str) -> ResolvedPbxTarget {
    ResolvedPbxTarget {
        id: id.into(),
        name: name.into(),
        product_name: name.into(),
        module_name: name.into(),
        product_type: ptype.into(),
        bundle_id: format!("com.test.{}", name.to_ascii_lowercase()),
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
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    }
}

#[test]
fn prebaked_pcm_bake_and_seed_roundtrip_and_strict_manifest_validation() {
    let td = tempfile::tempdir().unwrap();
    let mock_fe = td.path().join("mock-swift-frontend.sh");
    let log_path = td.path().join("fe-invocations.log");
    xcloom_test_support::write_cached_stub_script(
        &mock_fe,
        &format!(
            r#"#!/bin/sh
set -eu
echo "$*" >> "{log}"
mc=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-module-cache-path" ]; then
    mc="$2"
    shift 2
  else
    shift
  fi
done
[ -n "$mc" ] || exit 2
mkdir -p "$mc/BUCKET1A" "$mc/BUCKET2B"
printf 'pcm-fnd' > "$mc/BUCKET1A/Foundation-1111.pcm"
printf 'pcm-ui' > "$mc/BUCKET2B/UIKit-2222.pcm"
printf 'swiftmod-fnd' > "$mc/Foundation-ABCD.swiftmodule"
printf 'ts' > "$mc/modules.timestamp"
exit 0
"#,
            log = log_path.display()
        ),
    );

    let mut tc = hotpath_test_tc(td.path());
    tc.swift_frontend_bin = Some(mock_fe);

    let prebaked_root = td.path().join("prebaked-sdk-pcm");
    let target_mc = td.path().join("work/module-cache");
    let target_mc_canon = canonicalize_module_cache_path(&target_mc).unwrap();
    let spec = PrebakedPcmSpec::from_toolchain(
        &tc,
        "arm64",
        "17.0",
        "6",
        true,
        true,
        &["-DFOO=1".into(), "BAR".into()],
        &target_mc,
    );
    assert_eq!(
        spec.baked_module_cache_path,
        target_mc_canon.to_str().unwrap()
    );

    // Baking into a non-empty target directory must fail closed.
    fs::create_dir_all(&target_mc).unwrap();
    fs::write(target_mc.join("stale.txt"), b"x").unwrap();
    assert!(
        bake_prebaked_sdk_pcm_cache(&tc, &prebaked_root, &spec).is_err(),
        "bake must refuse non-empty target_module_cache_path"
    );
    fs::remove_dir_all(&target_mc).unwrap();

    let slot_dir = bake_prebaked_sdk_pcm_cache(&tc, &prebaked_root, &spec).unwrap();
    assert!(slot_dir.join("manifest.json").is_file());
    assert!(
        !target_mc.exists(),
        "bake must clean up temporary target_module_cache_path when created by bake"
    );
    assert!(
        !slot_dir.join("modules.timestamp").exists(),
        "bake must strip modules.timestamp so cloned PCMs still validate once per build session"
    );
    assert!(
        slot_dir.join("Foundation-ABCD.swiftmodule").is_file(),
        "bake must preserve top-level *.swiftmodule files alongside .pcm buckets"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(golden_bake_app_imports(ApplePlatform::IosSimulator).is_some());
    assert_eq!(
        logged.lines().count(),
        3,
        "an iOS bake runs Tier-1 (Foundation), Tier-2 (UI), and one app-framework probe"
    );
    assert!(
        logged.contains("prewarm-") && logged.matches("-typecheck").count() == 3,
        "each probe is a separate -typecheck invocation: {logged}"
    );
    for suffix in ["-fnd.swift", "-ui.swift", "-apps.swift"] {
        assert!(logged.contains(suffix), "missing {suffix} probe: {logged}");
    }
    assert!(
        logged.contains(&format!("-module-cache-path {}", target_mc_canon.display())),
        "bake must invoke swift-frontend directly against canonical target_mc, got: {logged}"
    );
    assert!(logged.contains("-target arm64-apple-ios17.0-simulator"));
    assert!(logged.contains("-swift-version 6"));
    assert!(logged.contains("-Xcc -DBAR"));
    assert!(logged.contains("-Xcc -DFOO=1"));
    assert!(logged.contains("-validate-clang-modules-once"));

    // Seeding into a DIFFERENT module-cache path MUST fail closed with `module_cache_path_mismatch`!
    let other_mc = td.path().join("other-work/module-cache");
    fs::create_dir_all(&other_mc).unwrap();
    assert_eq!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&prebaked_root, &other_mc, &spec),
        PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_path_mismatch".into()
        }
    );
    let other_spec = PrebakedPcmSpec::from_toolchain(
        &tc,
        "arm64",
        "17.0",
        "6",
        true,
        true,
        &["-DFOO=1".into(), "BAR".into()],
        &other_mc,
    );
    assert_eq!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&slot_dir, &other_mc, &other_spec),
        PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_path_mismatch".into()
        }
    );
    assert!(
        is_module_cache_cold(&other_mc),
        "mismatched path must leave other_mc cold"
    );

    // Seed the matching cold target_mc via APFS clonefile(2) / fallback.
    fs::create_dir_all(&target_mc).unwrap();
    assert!(is_module_cache_cold(&target_mc));

    let seeded = try_seed_prebaked_sdk_pcm_cache_from_root(&prebaked_root, &target_mc, &spec);
    assert_eq!(
        seeded,
        PrebakedPcmSeedOutcome::Seeded {
            source_slot_dir: slot_dir.clone(),
            cloned_buckets: 2,
            cloned_swiftmodules: 1,
        }
    );
    assert!(!is_module_cache_cold(&target_mc));
    assert_eq!(
        fs::read(target_mc.join("BUCKET1A/Foundation-1111.pcm")).unwrap(),
        b"pcm-fnd"
    );
    assert_eq!(
        fs::read(target_mc.join("BUCKET2B/UIKit-2222.pcm")).unwrap(),
        b"pcm-ui"
    );
    assert_eq!(
        fs::read(target_mc.join("Foundation-ABCD.swiftmodule")).unwrap(),
        b"swiftmod-fnd"
    );

    // Repeat call on already-warm cache returns AlreadyWarm.
    assert_eq!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&prebaked_root, &target_mc, &spec),
        PrebakedPcmSeedOutcome::AlreadyWarm
    );

    // Strict fail-closed validation: any single field mismatch must miss & leave target cache cold.
    let mut mismatch_specs = vec![
        ("xcode", {
            let mut s = spec.clone();
            s.xcode_product_build = "16D999".into();
            s
        }),
        ("sdk_ver", {
            let mut s = spec.clone();
            s.sdk_version = "18.3".into();
            s
        }),
        ("sdk_build", {
            let mut s = spec.clone();
            s.sdk_build_version = "22D1".into();
            s
        }),
        ("swift_ver", {
            let mut s = spec.clone();
            s.swift_version = "6.1.0".into();
            s
        }),
        ("platform", {
            let mut s = spec.clone();
            s.platform = ApplePlatform::Ios;
            s
        }),
        ("arch", {
            let mut s = spec.clone();
            s.arch = "x86_64".into();
            s
        }),
        ("deployment_target", {
            let mut s = spec.clone();
            s.deployment_target = "18.0".into();
            s
        }),
        ("swift_mode", {
            let mut s = spec.clone();
            s.swift_language_mode = "5".into();
            s
        }),
        ("is_debug", {
            let mut s = spec.clone();
            s.is_debug = false;
            s
        }),
        ("emit_debug_info", {
            let mut s = spec.clone();
            s.emit_debug_info = false;
            s
        }),
        ("extra_c_defs", {
            let mut s = spec.clone();
            s.extra_c_defs = Vec::new();
            s
        }),
    ];
    for (label, mut bad_spec) in mismatch_specs.drain(..) {
        let cold = td.path().join(format!("cold-{label}"));
        fs::create_dir_all(&cold).unwrap();
        bad_spec.baked_module_cache_path = canonicalize_module_cache_path(&cold)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let res = try_seed_prebaked_sdk_pcm_cache_from_root(&slot_dir, &cold, &bad_spec);
        assert!(
            matches!(res, PrebakedPcmSeedOutcome::Missed { .. }),
            "mismatch '{label}' must fail closed, got {res:?}"
        );
        assert!(
            is_module_cache_cold(&cold),
            "failed seed '{label}' must leave module cache cold"
        );
    }

    // Corrupt manifest JSON and wrong schema version both fail closed.
    let corrupt_json_root = td.path().join("corrupt-json");
    fs::create_dir_all(&corrupt_json_root).unwrap();
    fs::write(corrupt_json_root.join("manifest.json"), b"{not valid json").unwrap();
    let cold_c = td.path().join("cold-corrupt");
    fs::create_dir_all(&cold_c).unwrap();
    let mut spec_c = spec.clone();
    spec_c.baked_module_cache_path = canonicalize_module_cache_path(&cold_c)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(matches!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&corrupt_json_root, &cold_c, &spec_c),
        PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "manifest_corrupt_json"
    ));

    let bad_schema_root = td.path().join("bad-schema");
    fs::create_dir_all(bad_schema_root.join("B1")).unwrap();
    fs::write(bad_schema_root.join("B1/F.pcm"), b"x").unwrap();
    let cold_s = td.path().join("cold-schema");
    fs::create_dir_all(&cold_s).unwrap();
    let mut spec_s = spec.clone();
    spec_s.baked_module_cache_path = canonicalize_module_cache_path(&cold_s)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let mut bad_manifest: PrebakedPcmManifest =
        serde_json::from_slice(&fs::read(slot_dir.join("manifest.json")).unwrap()).unwrap();
    bad_manifest.schema_version = PREBAKED_PCM_MANIFEST_SCHEMA_VERSION + 1;
    bad_manifest.baked_module_cache_path = spec_s.baked_module_cache_path.clone();
    bad_manifest.buckets = vec!["B1".into()];
    bad_manifest.swiftmodule_files.clear();
    fs::write(
        bad_schema_root.join("manifest.json"),
        serde_json::to_vec(&bad_manifest).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&bad_schema_root, &cold_s, &spec_s),
        PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "schema_version_mismatch"
    ));
}

#[test]
fn prebaked_pcm_bake_fails_closed_when_one_concurrent_probe_fails() {
    let td = tempfile::tempdir().unwrap();
    // Succeeds for the Foundation and UI probes but fails every app-framework probe, which runs
    // concurrently with the UI probe.
    let mock_fe = td.path().join("mock-swift-frontend.sh");
    xcloom_test_support::write_cached_stub_script(
        &mock_fe,
        r#"#!/bin/sh
mc=""
src=""
while [ $# -gt 0 ]; do
  case "$1" in
    -module-cache-path) mc="$2"; shift 2 ;;
    -primary-file) src="$2"; shift 2 ;;
    *) shift ;;
  esac
done
case "$src" in
  *-apps.swift) echo "simulated app probe failure" >&2; exit 9 ;;
esac
mkdir -p "$mc/BUCKET1A"
printf 'pcm' > "$mc/BUCKET1A/Foundation-1111.pcm"
exit 0
"#,
    );
    let mut tc = hotpath_test_tc(td.path());
    tc.swift_frontend_bin = Some(mock_fe);

    let prebaked_root = td.path().join("prebaked-sdk-pcm");
    let target_mc = td.path().join("work/module-cache");
    let spec =
        PrebakedPcmSpec::from_toolchain(&tc, "arm64", "17.0", "6", true, true, &[], &target_mc);
    let err = bake_prebaked_sdk_pcm_cache(&tc, &prebaked_root, &spec)
        .expect_err("a failed app-framework probe must fail the whole bake");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("(apps) failed") && msg.contains("simulated app probe failure"),
        "expected the failing probe's stderr, got: {msg}"
    );
    assert!(
        !target_mc.exists(),
        "a failed bake must remove the module cache it created"
    );
    let leftovers: Vec<_> = fs::read_dir(&prebaked_root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "a failed bake must commit no slot and leave no stage or session dirs: {leftovers:?}"
    );
}

#[test]
fn prebaked_pcm_rejects_symlinks_traversal_and_empty_buckets_fail_closed() {
    let td = tempfile::tempdir().unwrap();
    let tc = hotpath_test_tc(td.path());

    let make_spec_and_manifest = |mc: &Path,
                                  buckets: Vec<&str>,
                                  swiftmodules: Vec<&str>|
     -> (PrebakedPcmSpec, PrebakedPcmManifest) {
        let spec = PrebakedPcmSpec::from_toolchain(&tc, "arm64", "17.0", "6", true, true, &[], mc);
        let manifest = PrebakedPcmManifest {
            schema_version: PREBAKED_PCM_MANIFEST_SCHEMA_VERSION,
            xcode_product_build: spec.xcode_product_build.clone(),
            sdk_version: spec.sdk_version.clone(),
            sdk_build_version: spec.sdk_build_version.clone(),
            swift_version: spec.swift_version.clone(),
            platform: spec.platform.as_str().to_string(),
            arch: spec.arch.clone(),
            deployment_target: spec.deployment_target.clone(),
            swift_language_mode: spec.swift_language_mode.clone(),
            is_debug: spec.is_debug,
            emit_debug_info: spec.emit_debug_info,
            extra_c_defs: Vec::new(),
            baked_module_cache_path: spec.baked_module_cache_path.clone(),
            buckets: buckets.into_iter().map(str::to_string).collect(),
            swiftmodule_files: swiftmodules.into_iter().map(str::to_string).collect(),
        };
        (spec, manifest)
    };

    // 1. Path traversal in bucket name and unsafe swiftmodule filename must be rejected.
    let mc1 = td.path().join("mc1");
    fs::create_dir_all(&mc1).unwrap();
    let (spec1, m1) = make_spec_and_manifest(&mc1, vec!["../escape"], vec![]);
    let root_trav = td.path().join("trav");
    fs::create_dir_all(&root_trav).unwrap();
    fs::write(
        root_trav.join("manifest.json"),
        serde_json::to_vec(&m1).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&root_trav, &mc1, &spec1),
        PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "unsafe_bucket_name"
    ));

    let mc1b = td.path().join("mc1b");
    fs::create_dir_all(&mc1b).unwrap();
    let (spec1b, m1b) = make_spec_and_manifest(&mc1b, vec!["B1"], vec!["../evil.swiftmodule"]);
    let root_trav_sm = td.path().join("trav-sm");
    fs::create_dir_all(root_trav_sm.join("B1")).unwrap();
    fs::write(root_trav_sm.join("B1/Core.pcm"), b"pcm").unwrap();
    fs::write(
        root_trav_sm.join("manifest.json"),
        serde_json::to_vec(&m1b).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&root_trav_sm, &mc1b, &spec1b),
        PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "unsafe_swiftmodule_name"
    ));

    // 2. Bucket without any `.pcm` file must be rejected.
    let mc2 = td.path().join("mc2");
    fs::create_dir_all(&mc2).unwrap();
    let (spec2, m2) = make_spec_and_manifest(&mc2, vec!["EMPTYB"], vec![]);
    let root_nopcm = td.path().join("nopcm");
    fs::create_dir_all(root_nopcm.join("EMPTYB")).unwrap();
    fs::write(root_nopcm.join("EMPTYB/readme.txt"), b"not a pcm").unwrap();
    fs::write(
        root_nopcm.join("manifest.json"),
        serde_json::to_vec(&m2).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&root_nopcm, &mc2, &spec2),
        PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "bucket_has_no_pcm_files"
    ));

    // 3. Symlinks (interior bucket file, manifest, swiftmodule, and slot_dir itself) must fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = td.path().join("outside.pcm");
        fs::write(&outside, b"secret").unwrap();

        let mc3 = td.path().join("mc3");
        fs::create_dir_all(&mc3).unwrap();
        let (spec3, m3) = make_spec_and_manifest(&mc3, vec!["B1"], vec![]);
        let root_sym_inside = td.path().join("sym-inside");
        fs::create_dir_all(root_sym_inside.join("B1")).unwrap();
        symlink(&outside, root_sym_inside.join("B1/link.pcm")).unwrap();
        fs::write(
            root_sym_inside.join("manifest.json"),
            serde_json::to_vec(&m3).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            try_seed_prebaked_sdk_pcm_cache_from_root(&root_sym_inside, &mc3, &spec3),
            PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "bucket_contains_symlink"
        ));

        let mc4 = td.path().join("mc4");
        fs::create_dir_all(&mc4).unwrap();
        let (spec4, m4) = make_spec_and_manifest(&mc4, vec!["B1"], vec![]);
        let root_sym_manifest = td.path().join("sym-manifest");
        fs::create_dir_all(root_sym_manifest.join("B1")).unwrap();
        fs::write(root_sym_manifest.join("B1/ok.pcm"), b"pcm").unwrap();
        let real_manifest = td.path().join("real-manifest.json");
        fs::write(&real_manifest, serde_json::to_vec(&m4).unwrap()).unwrap();
        symlink(&real_manifest, root_sym_manifest.join("manifest.json")).unwrap();
        assert!(matches!(
            try_seed_prebaked_sdk_pcm_cache_from_root(&root_sym_manifest, &mc4, &spec4),
            PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "manifest_not_regular_file"
        ));

        let mc4b = td.path().join("mc4b");
        fs::create_dir_all(&mc4b).unwrap();
        let (spec4b, m4b) = make_spec_and_manifest(&mc4b, vec!["B1"], vec![]);
        let real_slot = td.path().join("real-slot-target");
        fs::create_dir_all(real_slot.join("B1")).unwrap();
        fs::write(real_slot.join("B1/ok.pcm"), b"pcm").unwrap();
        fs::write(
            real_slot.join("manifest.json"),
            serde_json::to_vec(&m4b).unwrap(),
        )
        .unwrap();
        let root_sym_slot = td.path().join("sym-slot-root");
        fs::create_dir_all(&root_sym_slot).unwrap();
        symlink(&real_slot, root_sym_slot.join(spec4b.slot_dir_name())).unwrap();
        assert!(matches!(
            try_seed_prebaked_sdk_pcm_cache_from_root(&root_sym_slot, &mc4b, &spec4b),
            PrebakedPcmSeedOutcome::Missed { ref reason } if reason == "slot_dir_not_real_dir"
        ));
    }

    // 4. Flat root layout with valid manifest + real `.pcm` bucket + `.swiftmodule` succeeds.
    let mc5 = td.path().join("mc5");
    fs::create_dir_all(&mc5).unwrap();
    let (spec5, m5) = make_spec_and_manifest(&mc5, vec!["FLATB"], vec!["Core.swiftmodule"]);
    let root_flat = td.path().join("flat-valid");
    fs::create_dir_all(root_flat.join("FLATB")).unwrap();
    fs::write(root_flat.join("FLATB/Core.pcm"), b"pcm-bytes").unwrap();
    fs::write(root_flat.join("Core.swiftmodule"), b"sm-bytes").unwrap();
    fs::write(
        root_flat.join("manifest.json"),
        serde_json::to_vec(&m5).unwrap(),
    )
    .unwrap();
    assert_eq!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&root_flat, &mc5, &spec5),
        PrebakedPcmSeedOutcome::Seeded {
            source_slot_dir: root_flat,
            cloned_buckets: 1,
            cloned_swiftmodules: 1,
        }
    );
    assert!(mc5.join("FLATB/Core.pcm").is_file());
    assert!(mc5.join("Core.swiftmodule").is_file());
}

#[test]
fn resolve_shared_module_cache_dir_supports_canonical_env_override_and_preserves_isolation() {
    let td = tempfile::tempdir().unwrap();
    let wt_a = td.path().join("wt-a");
    let wt_b = td.path().join("wt-b");
    fs::create_dir_all(&wt_a).unwrap();
    fs::create_dir_all(&wt_b).unwrap();

    // Unset env keeps the caller's base dir while canonicalizing `/var` -> `/private/var`.
    let mc_a = resolve_shared_module_cache_dir_with_override(&wt_a, "module-cache", None);
    let mc_b = resolve_shared_module_cache_dir_with_override(&wt_b, "module-cache", None);
    assert_eq!(
        mc_a,
        canonicalize_module_cache_path(&wt_a.join("module-cache")).unwrap()
    );
    assert_ne!(mc_a, mc_b);

    // Valid absolute override maps both UUID work dirs to the same canonical shared path.
    let shared_override = td.path().join("ephemeral-sdk-mc");
    let shared_str = shared_override.to_str().unwrap();
    let expected_canon = canonicalize_module_cache_path(&shared_override).unwrap();
    assert_eq!(
        resolve_shared_module_cache_dir_with_override(&wt_a, "module-cache", Some(shared_str)),
        expected_canon
    );
    assert_eq!(
        resolve_shared_module_cache_dir_with_override(&wt_b, "module-cache", Some(shared_str)),
        expected_canon
    );

    // Non-`module-cache` subdirs (e.g. `watchos-module-cache`) ignore the override.
    assert_eq!(
        resolve_shared_module_cache_dir_with_override(
            &wt_a,
            "watchos-module-cache",
            Some(shared_str)
        ),
        canonicalize_module_cache_path(&wt_a.join("watchos-module-cache")).unwrap()
    );

    // Relative, empty, root, or parent-traversal overrides fall back safely to isolated work_dir.
    for bad in ["", "   ", "relative/mc", "/", "/tmp", "/tmp/../etc/mc"] {
        assert_eq!(
            resolve_shared_module_cache_dir_with_override(&wt_a, "module-cache", Some(bad)),
            mc_a,
            "unsafe override '{bad}' must fall back to isolated work_dir"
        );
    }
}

/// A build's implicit module caches live under a cache root, never under its work dir, so every
/// worktree on that root shares the SDK `.pcm` files (a per-worktree cache made the first edit in
/// a new worktree rebuild them all). The global root is used only by trusted builds, the same
/// rule as the sandbox's write roots, so an untrusted build never writes modules into the cache
/// trusted builds load. Expectations go through `resolve_shared_module_cache_dir`, so the test
/// holds whether or not `XCLOOM_SHARED_MODULE_CACHE_PATH` is set.
#[test]
fn build_module_caches_are_shared_per_cache_root_and_follow_build_trust() {
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("direct-cas");
    let untrusted_cas = td.path().join("untrusted/direct-cas");
    let global = td.path().join("global-direct-cas");
    for subdir in ["module-cache", "watchos-module-cache"] {
        let on = |root: &Path| resolve_shared_module_cache_dir(root, subdir);
        assert_eq!(
            resolve_build_module_cache_dir(&cas, None, true, subdir),
            on(&cas)
        );
        assert_eq!(
            resolve_build_module_cache_dir(&cas, Some(&global), true, subdir),
            on(&global)
        );
        assert_eq!(
            resolve_build_module_cache_dir(&untrusted_cas, Some(&global), false, subdir),
            on(&untrusted_cas),
            "an untrusted build must not use the global root for {subdir}"
        );
    }
    let watch = resolve_build_module_cache_dir(&untrusted_cas, None, false, "watchos-module-cache");
    assert!(watch.starts_with(canonicalize_module_cache_path(&untrusted_cas).unwrap()));
}

/// T1 oracle: drives the host Xcode `swift-frontend` end to end to bake, mismatch, and compile
/// against a prebaked SDK PCM slot. Covered by `t1-macos-oracles` (`--features oracle-tests`).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn prebaked_pcm_real_swift_frontend_end_to_end_bake_mismatch_and_compile() {
    use std::process::Command;

    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("real macOS Xcode iOS Simulator toolchain must be available");
    let fe_bin = tc
        .swift_frontend_bin
        .as_deref()
        .expect("Xcode toolchain must provide swift-frontend");

    let td = tempfile::tempdir().unwrap();
    let prebaked_root = td.path().join("prebaked-sdk-pcm");
    let work_dir = td.path().join("work");
    let other_work_dir = td.path().join("other-work");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&other_work_dir).unwrap();
    let target_mc = resolve_shared_module_cache_dir_with_override(&work_dir, "module-cache", None);
    let other_mc =
        resolve_shared_module_cache_dir_with_override(&other_work_dir, "module-cache", None);
    let deployment_target = if tc.sdk_manifest.default_deployment_target.trim().is_empty() {
        "17.0"
    } else {
        tc.sdk_manifest.default_deployment_target.as_str()
    };

    let spec = PrebakedPcmSpec::from_toolchain(
        &tc,
        "arm64",
        deployment_target,
        "6",
        true,
        true,
        &[],
        &target_mc,
    );

    // 1. Bake real Apple SDK `.pcm` buckets + `.swiftmodule`s directly at canonical `target_mc`.
    let slot_dir = bake_prebaked_sdk_pcm_cache(&tc, &prebaked_root, &spec)
        .expect("real swift-frontend bake must succeed");
    assert!(slot_dir.join("manifest.json").is_file());
    assert!(!slot_dir.join("modules.timestamp").exists());
    assert!(
        !target_mc.exists(),
        "bake must clean up temporary target_mc after staging slot"
    );
    let manifest: PrebakedPcmManifest =
        serde_json::from_slice(&fs::read(slot_dir.join("manifest.json")).unwrap()).unwrap();
    assert!(!manifest.buckets.is_empty());
    assert_eq!(
        manifest.baked_module_cache_path,
        spec.baked_module_cache_path
    );

    // 2. Seeding into a DIFFERENT `other_mc` path MUST fail closed with `module_cache_path_mismatch`
    //    and leave `other_mc` cold so builds never crash Clang's MODULE_CACHE_PATH check.
    fs::create_dir_all(&other_mc).unwrap();
    assert_eq!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&prebaked_root, &other_mc, &spec),
        PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_path_mismatch".into()
        }
    );
    let other_spec = PrebakedPcmSpec::from_toolchain(
        &tc,
        "arm64",
        deployment_target,
        "6",
        true,
        true,
        &[],
        &other_mc,
    );
    assert_eq!(
        try_seed_prebaked_sdk_pcm_cache_from_root(&slot_dir, &other_mc, &other_spec),
        PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_path_mismatch".into()
        }
    );
    assert!(is_module_cache_cold(&other_mc));

    // 3. Seed back into canonical `target_mc` via APFS `clonefile(2)`.
    fs::create_dir_all(&target_mc).unwrap();
    assert!(is_module_cache_cold(&target_mc));
    let seed_out = try_seed_prebaked_sdk_pcm_cache_from_root(&prebaked_root, &target_mc, &spec);
    match seed_out {
        PrebakedPcmSeedOutcome::Seeded { cloned_buckets, .. } => {
            assert!(cloned_buckets > 0);
        }
        other => panic!("expected Seeded for matching canonical target_mc, got {other:?}"),
    }
    assert!(!is_module_cache_cold(&target_mc));

    // 4. Compile a real SwiftUI `View` into a real `.o` with real Apple `swift-frontend -c`
    //    against the seeded `target_mc`!
    let src_swift = td.path().join("SeededView.swift");
    let out_obj = td.path().join("SeededView.o");
    let session_file = td.path().join("Session.modulevalidation");
    fs::write(
        &src_swift,
        "import Foundation\nimport UIKit\nimport SwiftUI\n\npublic struct SeededView: View {\n    public init() {}\n    public var body: some View {\n        Text(\"Hello Seeded\")\n    }\n}\n",
    )
    .unwrap();
    fs::write(&session_file, b"").unwrap();

    let triple = macos_direct_target_triple_for_arch(
        ApplePlatform::IosSimulator,
        "arm64",
        deployment_target,
    );
    let mut cmd = Command::new(fe_bin);
    cmd.args(["-frontend", "-c", "-primary-file"])
        .arg(&src_swift)
        .args([
            "-target",
            &triple,
            "-sdk",
            &tc.sdk_path.display().to_string(),
            "-module-name",
            "SeededApp",
            "-swift-version",
            "6",
            "-Onone",
            "-g",
            "-module-cache-path",
            &target_mc.display().to_string(),
            "-o",
        ])
        .arg(&out_obj)
        .args(frontend_sdk_canon_args(
            xcloom_core::config::SdkTarget::from_platform(ApplePlatform::IosSimulator),
            &tc.sdk_version,
            true,
            Some(&session_file),
        ))
        .env("DEVELOPER_DIR", &tc.developer_dir);
    let output = cmd.output().expect("running real swift-frontend -c");
    assert!(
        output.status.success(),
        "real swift-frontend -c against seeded PCM cache failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let obj_meta = fs::metadata(&out_obj).expect("compiled .o file must exist");
    assert!(
        obj_meta.len() > 1024,
        "compiled .o file must be non-empty real Mach-O object, got {} bytes",
        obj_meta.len()
    );
}

#[test]
fn assemble_and_sign_app_bundle_overlapped_dsymutil_parity_and_error_propagation() {
    let td = tempfile::tempdir().unwrap();
    let source_root = td.path().join("src");
    let work_dir = td.path().join("work");
    let cas_dir = td.path().join("cas");
    let products_dir = td.path().join("Products/Debug-iphonesimulator");
    let state_root = td.path().join("state");
    fs::create_dir_all(&source_root).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&cas_dir).unwrap();
    fs::create_dir_all(&products_dir).unwrap();
    fs::create_dir_all(&state_root).unwrap();

    // Fake object file + resource file + embedded framework.
    let obj_path = td.path().join("main.o");
    fs::write(&obj_path, b"OBJ_V1").unwrap();
    let res_file = source_root.join("Greeting.txt");
    fs::write(&res_file, b"hello overlapped phase5").unwrap();

    let fw_src = td.path().join("built/CoreKit.framework");
    fs::create_dir_all(&fw_src).unwrap();
    fs::write(fw_src.join("CoreKit"), b"FW_MACHO").unwrap();

    // Mock linker that writes a deterministic dummy Mach-O to `-o <path>`.
    let mock_ld = td.path().join("mock-ld.sh");
    xcloom_test_support::write_cached_stub_script(
        &mock_ld,
        r#"#!/bin/sh
set -eu
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
  else
    shift
  fi
done
[ -n "$out" ] || exit 2
printf 'MOCK_MACHO_PAYLOAD_V1' > "$out"
chmod +x "$out"
exit 0
"#,
    );

    // Mock dsymutil that creates the standard `.dSYM/Contents/Resources/DWARF/<exec>` layout.
    let dsym_log = td.path().join("dsymutil.log");
    let mock_dsym_ok = td.path().join("mock-dsymutil-ok.sh");
    xcloom_test_support::write_cached_stub_script(
        &mock_dsym_ok,
        &format!(
            r#"#!/bin/sh
set -eu
out=""
input=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) input="$1"; shift ;;
  esac
done
echo "INPUT=$input OUT=$out" >> "{log}"
mkdir -p "$out/Contents/Resources/DWARF"
printf 'DWARF_BYTES' > "$out/Contents/Resources/DWARF/Demo"
printf '<plist/>' > "$out/Contents/Info.plist"
exit 0
"#,
            log = dsym_log.display()
        ),
    );

    let mut target = hotpath_empty_target("APP1", "Demo", "com.apple.product-type.application");
    target.resources.push(PbxResourceItem::BundleFile(res_file));
    target.dependency_target_ids.push("FW1".into());
    let proj = PbxProject {
        pbxproj_path: source_root.join("Demo.xcodeproj/project.pbxproj"),
        source_root: source_root.clone(),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![target.clone()],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    };
    let mut built_deps = BTreeMap::new();
    built_deps.insert(
        "FW1".to_string(),
        BuiltDirectTarget {
            module_name: "CoreKit".into(),
            product_name: "CoreKit".into(),
            bundle_id: "com.test.corekit".into(),
            short_version: "1.0".into(),
            product_type: "com.apple.product-type.framework".into(),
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
            framework_bundle: Some(fw_src.clone()),
            appex_bundle: None,
            resource_bundle: None,
            bundle_digest: "fw1-dig".into(),
            explicit_entitlements: None,
            resolved_xcframeworks: Vec::new(),
            has_cxx: false,
            pre_signed: false,
            embedded_profile_bundle_id: None,
            embedded_dynamic_spm_frameworks: Vec::new(),
            hot_entry: None,
        },
    );

    let inputs = TargetCompileInputs {
        device_families: vec!["iphone".into()],
        dev_lang: "en".into(),
        effective_header_dirs: Vec::new(),
        dep_swiftmodules: Vec::new(),
        dep_modulemaps: Vec::new(),
        dep_framework_dirs: Vec::new(),
        has_recompiled_abi_pruned_dep: false,
        target_spm_deps: Vec::new(),
        transitive_dep_spm_deps: Vec::new(),
        appex_promoted_spm_deps: Vec::new(),
        resolved_xcframeworks: Vec::new(),
        target_macro_plugins: Vec::new(),
        extra_c_defs: Vec::new(),
        extra_cflags: Vec::new(),
        extra_cxxflags: Vec::new(),
    };
    let compiled = CompiledMainAppObjects {
        extra_generated_swift: Vec::new(),
        object_files: vec![obj_path.clone()],
        const_values_files: Vec::new(),
        compiled_swift_sources: Vec::new(),
        swiftmodule_dir: None,
        swift_compile_cwd: None,
        swift_base_flags: None,
        swift_inc_dir: None,
        swift_dep_search_args: Vec::new(),
        swift_header_and_bridge_args: Vec::new(),
    };
    let mut opts =
        MacosDirectBuildOptions::new(source_root.clone(), work_dir.clone(), cas_dir.clone());
    opts.code_sign = false;
    opts.generate_dsyms = true;

    let mut tc = hotpath_test_tc(td.path());
    tc.clang_bin = mock_ld.clone();
    tc.ld_bin = mock_ld;
    tc.dsymutil_bin = Some(mock_dsym_ok);

    let tc_domain = [0x42u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let app_cas_ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cas_dir,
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

    let app_dir = products_dir.join("Demo.app");
    let bundle_state_path = state_root.join("Demo.bundle-state.json");
    let prev_bstate = BundleIncrementalState::default();
    let mut timings = MacosDirectPhaseTimingsMs::default();
    let spec = AppBundleAssembleSpec {
        opts: &opts,
        resolved_project_path: &opts.project_path,
        proj: &proj,
        target: &target,
        is_debug: true,
        trusted_scripts: false,
        min_os: "17.0",
        triple: "arm64-apple-ios17.0-simulator",
        final_bundle_id: "com.test.demo",
        app_bundle_name: "Demo.app",
        app_dir: &app_dir,
        products_dir: &products_dir,
        state_root: &state_root,
        target_work_dir: &work_dir,
        bundle_state_path: &bundle_state_path,
        prev_bstate: &prev_bstate,
        inputs: &inputs,
        compiled: &compiled,
        built_deps: &built_deps,
        built_watch_companions: &[],
        signing_material: &SigningMaterial::AdHoc,
        explicit_main_profile: None,
        candidate_profiles: &[],
        effective_team: "",
        app_cas_ctx: &app_cas_ctx,
    };

    let assembled = assemble_and_sign_app_bundle(&spec, &mut timings).unwrap();
    assert!(assembled.code_image_path.is_file());
    assert!(app_dir.join("Greeting.txt").is_file());
    assert!(app_dir
        .join("Frameworks/CoreKit.framework/CoreKit")
        .is_file());
    assert!(app_dir.join("Info.plist").is_file());
    assert_eq!(assembled.dsym_paths.len(), 1);
    assert!(
        assembled.dsym_paths[0]
            .join("Contents/Resources/DWARF/Demo")
            .is_file(),
        "overlapped dsymutil must materialize .dSYM in products_dir"
    );
    let logged_dsym = fs::read_to_string(&dsym_log).unwrap();
    assert!(
        !logged_dsym.contains(&app_dir.display().to_string())
            && logged_dsym.contains(&cas_dir.join("dsym").display().to_string()),
        "overlapped dsymutil must run against staged CAS Mach-O (never mutable .app exec), got: {logged_dsym}"
    );
    assert!(
        stat_cache
            .snapshot_touched_paths()
            .iter()
            .any(|p| p.starts_with(cas_dir.join("link"))),
        "overlapped dsymutil must hash the immutable CAS Mach-O via StatHashCache"
    );

    // Error propagation: failing overlapped dsymutil must return Err cleanly (never swallow/deadlock).
    let mock_ld_v2 = td.path().join("mock-ld-v2.sh");
    xcloom_test_support::write_cached_stub_script(
        &mock_ld_v2,
        r#"#!/bin/sh
set -eu
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi
done
[ -n "$out" ] || exit 2
printf 'MOCK_MACHO_PAYLOAD_V2_DISTINCT' > "$out"
chmod +x "$out"
exit 0
"#,
    );
    let mock_dsym_fail = td.path().join("mock-dsymutil-fail.sh");
    xcloom_test_support::write_cached_stub_script(
        &mock_dsym_fail,
        "#!/bin/sh\necho 'simulated dsymutil error' >&2\nexit 17\n",
    );
    // Change object input + Mach-O output so link CAS and dSYM CAS both miss, forcing overlapped
    // dsymutil to execute and fail.
    fs::write(&obj_path, b"OBJ_V2_TRIGGER_FAIL").unwrap();
    let mut tc_fail = tc.clone();
    tc_fail.clang_bin = mock_ld_v2.clone();
    tc_fail.ld_bin = mock_ld_v2;
    tc_fail.dsymutil_bin = Some(mock_dsym_fail);
    let stat_cache_fail = StatHashCache::in_memory();
    let counters_fail = CasCounters::default();
    let fail_ctx = DirectBuildCtx {
        tc: &tc_fail,
        stat_cache: &stat_cache_fail,
        counters: &counters_fail,
        ..app_cas_ctx
    };
    let spec_fail = AppBundleAssembleSpec {
        app_cas_ctx: &fail_ctx,
        ..spec
    };
    let mut timings_fail = MacosDirectPhaseTimingsMs::default();
    let err = match assemble_and_sign_app_bundle(&spec_fail, &mut timings_fail) {
        Ok(_) => {
            panic!("overlapped dsymutil failure must propagate out of assemble_and_sign_app_bundle")
        }
        Err(e) => e,
    };
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("dsymutil") || err_msg.contains("simulated dsymutil error"),
        "expected dsymutil failure error context, got: {err_msg}"
    );
}

#[test]
fn resources_and_spm_target_hotpaths_reuse_stat_cache_without_rereads() {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("pkg");
    let cas_dir = td.path().join("cas");
    fs::create_dir_all(src_root.join("Sources/BigMod")).unwrap();
    fs::create_dir_all(src_root.join("Resources")).unwrap();
    fs::create_dir_all(&cas_dir).unwrap();

    // 1. `compute_xcstrings_symbols_cache_key_with_stat_cache` matches uncached key and hits in-session.
    let xcstrings = src_root.join("Localizable.xcstrings");
    fs::write(
        &xcstrings,
        r#"{"sourceLanguage":"en","strings":{},"version":"1.0"}"#,
    )
    .unwrap();
    let sc = StatHashCache::in_memory();
    let k_uncached =
        compute_xcstrings_symbols_cache_key(&xcstrings, &src_root, "16C5032a", true).unwrap();
    let k_cached1 = compute_xcstrings_symbols_cache_key_with_stat_cache(
        &xcstrings,
        &src_root,
        "16C5032a",
        true,
        Some(&sc),
    )
    .unwrap();
    assert_eq!(k_uncached, k_cached1);
    // Permission changes invalidate a local stamp. Count reads without mutating the input.
    assert_eq!(sc.read_count(&xcstrings), 1);
    let k_cached2 = compute_xcstrings_symbols_cache_key_with_stat_cache(
        &xcstrings,
        &src_root,
        "16C5032a",
        true,
        Some(&sc),
    )
    .unwrap();
    assert_eq!(k_cached2, k_cached1);
    assert_eq!(sc.read_count(&xcstrings), 1);

    // 2. `generate_dsym_cached` + `lipo_universal_cached` hash Mach-O inputs via StatHashCache.
    let macho = td.path().join("AppBin");
    fs::write(&macho, b"MACHO_FOR_DSYM_AND_LIPO").unwrap();
    let mock_dsym = td.path().join("dsym.sh");
    xcloom_test_support::write_cached_stub_script(
        &mock_dsym,
        r#"#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi
done
mkdir -p "$out/Contents/Resources/DWARF"
printf 'ok' > "$out/Contents/Resources/DWARF/AppBin"
exit 0
"#,
    );
    let mut tc = hotpath_test_tc(td.path());
    tc.dsymutil_bin = Some(mock_dsym);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cas_dir,
        global_cache_dir: None,
        shared_module_cache: td.path(),
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &sc,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let prod_dir = td.path().join("Products");
    let job = DsymJob {
        bundle_name: "AppBin.app".into(),
        exec_name: "AppBin".into(),
        bundle_id: "com.test.appbin".into(),
        short_version: "1.0".into(),
        macho_path: macho.clone(),
    };
    generate_dsym_cached(&job, &prod_dir, &ctx).unwrap();
    let lipo_out = td.path().join("lipo_out");
    let (lipo_k1, _) = lipo_universal_cached(&[("arm64", &macho)], &lipo_out, &ctx).unwrap();
    assert_eq!(sc.read_count(&macho), 1);
    generate_dsym_cached(&job, &prod_dir, &ctx).unwrap();
    assert_eq!(sc.read_count(&macho), 1);

    assert!(!lipo_k1.is_empty());

    // 3. `spm_target_uses_testing_frameworks` populates StatHashCache in-session AND
    //    `compute_spm_target_cache_key` hashes 64 sources + 16 resources deterministically in
    //    parallel via Rayon with zero redundant disk reads.
    let mut sources = Vec::new();
    let mut resources = Vec::new();
    for i in 0..64usize {
        let sp = src_root.join(format!("Sources/BigMod/F{i:02}.swift"));
        fs::write(&sp, format!("public let x{i} = {i}\n")).unwrap();
        sources.push(PbxSourceFile {
            path: sp,
            language: SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        });
    }
    for i in 0..16usize {
        let rp = src_root.join(format!("Resources/data{i:02}.json"));
        fs::write(&rp, format!("{{\"i\":{i}}}\n")).unwrap();
        resources.push(PbxResourceItem::BundleFile(rp));
    }
    let spm_spec = ResolvedSpmTarget {
        key: "pkg::BigMod".into(),
        package_identity: "pkg".into(),
        package_name: "Pkg".into(),
        package_root: src_root.clone(),
        name: "BigMod".into(),
        module_name: "BigMod".into(),
        target_type: SpmTargetType::Regular,
        target_dir: src_root.join("Sources/BigMod"),
        public_headers_dir: None,
        sources: sources.clone(),
        resources,
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "6".into(),
        deployment_target: Some("17.0".into()),
        package_access: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        c_language_standard: None,
        cxx_language_standard: None,
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        binary_xcframework_path: None,
        system_modulemap_path: None,
        header_search_dirs: Vec::new(),
    };
    let graph = FullSpmGraph::default();
    let spm_sc = StatHashCache::in_memory();
    assert!(!spm_target_uses_testing_frameworks(
        &spm_spec,
        &graph,
        &[],
        &spm_sc
    ));

    let mut sorted_sources: Vec<(String, &PbxSourceFile)> = spm_spec
        .sources
        .iter()
        .map(|sf| (display_rel(&sf.path, &src_root), sf))
        .collect();
    sorted_sources.sort_by(|a, b| a.0.cmp(&b.0));

    let tc_domain = [0x11u8; 32];
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let key_inputs = SpmTargetKeyInputs {
        tc_domain: &tc_domain,
        xcode_product_build: &tc.xcode_product_build,
        spec: &spm_spec,
        repo_root: Some(&src_root),
        package_c99: "Pkg",
        is_debug: true,
        enable_spm_testing: false,
        enable_spm_hot_ready: false,
        uses_testing_frameworks: false,
        use_single_fe_wmo: false,
        tuning: &tuning,
        swift_xcc_flags: &[],
        target_macros: &[],
        target_xcframeworks: &[],
        dep_arts: &[],
        hdr_dirs: &[],
        sorted_sources: &sorted_sources,
        plugin_generated_swift: &[],
        has_declared_resources: false,
    };
    for sf in &spm_spec.sources {
        assert_eq!(spm_sc.read_count(&sf.path), 1);
    }
    let (k1, _) = compute_spm_target_cache_key(&key_inputs, None, &spm_sc, &hdr_cache).unwrap();
    let fresh_sc = StatHashCache::in_memory();
    let (k2, _) = compute_spm_target_cache_key(&key_inputs, None, &fresh_sc, &hdr_cache).unwrap();
    assert_eq!(k1, k2, "parallel Rayon SPM key must be deterministic");
    let test_tuning = tuning.clone().for_test_dependencies();
    let test_inputs = SpmTargetKeyInputs {
        enable_spm_testing: test_tuning.testability.enabled(true),
        tuning: &test_tuning,
        ..key_inputs
    };
    let (k_test, _) =
        compute_spm_target_cache_key(&test_inputs, None, &spm_sc, &hdr_cache).unwrap();
    assert_ne!(
        k1, k_test,
        "testable checkout must not reuse an ordinary module"
    );
    for sf in &spm_spec.sources {
        assert_eq!(spm_sc.read_count(&sf.path), 1);
        assert_eq!(fresh_sc.read_count(&sf.path), 1);
    }
    // A testing scan of changed Swift must also record a positive AppIntents result.
    let changed = &spm_spec.sources[0].path;
    fs::write(changed, b"import AppIntents\nimport XCTest\n").unwrap();
    assert!(spm_target_uses_testing_frameworks(
        &spm_spec,
        &graph,
        &[],
        &spm_sc
    ));
    assert!(
        spm_sc.file_uses_appintents(changed, |_| panic!("Swift scan should populate AppIntents"))
    );
    assert_eq!(spm_sc.read_count(changed), 2);
}

#[test]
fn test_dependencies_respect_effective_testability_in_both_package_locations() {
    for (debug, settings, enabled) in [
        (true, vec![], true),
        (false, vec![], false),
        (true, vec![("ENABLE_TESTABILITY", "NO")], false),
        (false, vec![("ENABLE_TESTABILITY", "YES")], true),
        (
            true,
            vec![
                ("ENABLE_TESTABILITY", "YES"),
                ("SWIFT_ENABLE_TESTABILITY", "NO"),
            ],
            false,
        ),
    ] {
        let settings = settings
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        let mut opts = MacosDirectBuildOptions::new("app", "work", "cache");
        opts.extra_build_settings = settings;
        let app = opts.spm_tuning(debug, "arm64");
        assert_eq!(app.testability.enabled(false), enabled);
        assert!(!app.testability.enabled(true));
        let tests = app.for_test_dependencies();
        assert_eq!(tests.testability.enabled(false), enabled);
        assert_eq!(tests.testability.enabled(true), enabled);
        opts.emit_app_swiftmodule = true;
        let host = opts.spm_tuning(debug, "arm64");
        for external in [true, false] {
            assert_eq!(
                host.testability.enabled(external),
                tests.testability.enabled(external)
            );
        }
    }
}

#[test]
fn spm_perfile_target_env_key_isolates_hot_ready_and_testing_frameworks() {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("pkg");
    let work_root = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let shared_mc = td.path().join("mc");
    for d in [&src_root, &work_root, &cache_dir, &shared_mc] {
        fs::create_dir_all(d).unwrap();
    }
    let tc = hotpath_test_tc(td.path());
    let normalizer = DepPathNormalizer::new(
        &src_root,
        Some(&src_root),
        Some(&work_root),
        &cache_dir,
        &tc,
        &shared_mc,
    );
    let stat_cache = StatHashCache::in_memory();
    let spec = ResolvedSpmTarget {
        key: "local-pkg::FeatureKit".into(),
        package_identity: "local-pkg".into(),
        package_name: "LocalPkg".into(),
        package_root: src_root.clone(),
        name: "FeatureKit".into(),
        module_name: "FeatureKit".into(),
        target_type: SpmTargetType::Regular,
        target_dir: src_root.join("Sources/FeatureKit"),
        public_headers_dir: None,
        sources: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "6".into(),
        deployment_target: Some("17.0".into()),
        package_access: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        c_language_standard: None,
        cxx_language_standard: None,
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        binary_xcframework_path: None,
        system_modulemap_path: None,
        header_search_dirs: Vec::new(),
    };
    let tc_domain = [0x33u8; 32];
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let compute = |spec_ref: &ResolvedSpmTarget,
                   enable_spm_hot_ready: bool,
                   uses_testing_frameworks: bool,
                   is_executable_with_main_swift: bool,
                   hdr_dirs: &[PathBuf],
                   swift_xcc_flags: &[String]| {
        compute_spm_perfile_target_env_key(&SpmPerFileEnvKeyInputs {
            tc_domain: &tc_domain,
            spec: spec_ref,
            package_c99: "local_pkg",
            is_debug: true,
            enable_spm_testing: true,
            enable_spm_hot_ready,
            uses_testing_frameworks,
            is_executable_with_main_swift,
            has_resource_bundle: false,
            tuning: &tuning,
            hdr_dirs,
            swift_xcc_flags,
            target_macros: &[],
            target_xcframeworks: &[],
            dep_arts: &[],
            cocoapods_state_digest: None,
            normalizer: &normalizer,
            stat_cache: &stat_cache,
        })
        .unwrap()
    };

    let k_plain = compute(&spec, false, false, false, &[], &[]);
    let k_hot = compute(&spec, true, false, false, &[], &[]);
    let k_test = compute(&spec, false, true, false, &[], &[]);
    let k_both = compute(&spec, true, true, false, &[], &[]);
    assert_eq!(
        k_plain,
        compute(&spec, false, false, false, &[], &[]),
        "env key must be deterministic"
    );
    let unique: std::collections::BTreeSet<[u8; 32]> =
        [k_plain, k_hot, k_test, k_both].into_iter().collect();
    assert_eq!(
        unique.len(),
        4,
        "hot_ready and uses_testing_frameworks must each produce distinct per-file .o CAS target_env_key digests"
    );

    // `is_executable_with_main_swift`, `hdr_dirs`, and the `swift_flags`/`swift_xcc_flags`
    // domain separator must also isolate env keys.
    let k_exec_main = compute(&spec, false, false, true, &[], &[]);
    assert_ne!(k_exec_main, k_plain);
    let hdr_a = src_root.join("include");
    fs::create_dir_all(&hdr_a).unwrap();
    let k_hdr = compute(&spec, false, false, false, &[hdr_a], &[]);
    assert_ne!(k_hdr, k_plain);

    let mut spec_sf = spec.clone();
    spec_sf.swift_flags = vec!["-DFOO=1".into()];
    let k_in_swift_flags = compute(&spec_sf, false, false, false, &[], &[]);
    let k_in_xcc_flags = compute(&spec, false, false, false, &[], &["-DFOO=1".into()]);
    assert_ne!(
        k_in_swift_flags, k_in_xcc_flags,
        "moving a flag between swift_flags and swift_xcc_flags must produce distinct env keys"
    );
}

/// T1 oracle: a real iOS Simulator golden bake stages the SwiftUI cross-import overlays. Swift
/// builds `_MapKit_SwiftUI` and `_StoreKit_SwiftUI` only when one probe file imports both
/// modules; a bake that splits or trims the app-framework probe drops them without any error,
/// and the first SwiftUI + MapKit edit on a cold VM then rebuilds them from `.swiftinterface`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn golden_bake_real_ios_simulator_stages_swiftui_cross_import_overlays() {
    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("oracle run needs a real Xcode iOS Simulator toolchain");
    let td = tempfile::tempdir().unwrap();
    let work_dir = td.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let target_mc = resolve_shared_module_cache_dir_with_override(&work_dir, "module-cache", None);
    let deployment_target = if tc.sdk_manifest.default_deployment_target.trim().is_empty() {
        "17.0"
    } else {
        tc.sdk_manifest.default_deployment_target.as_str()
    };
    let spec = PrebakedPcmSpec::from_toolchain(
        &tc,
        "arm64",
        deployment_target,
        "6",
        true,
        true,
        &[],
        &target_mc,
    );
    let slot_dir = bake_prebaked_sdk_pcm_cache(&tc, &td.path().join("prebaked"), &spec)
        .expect("real golden bake must succeed");

    let staged: Vec<String> = fs::read_dir(&slot_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    for module in [
        "SwiftUI",
        "MapKit",
        "StoreKit",
        "_MapKit_SwiftUI",
        "_StoreKit_SwiftUI",
    ] {
        let prefix = format!("{module}-");
        assert!(
            staged
                .iter()
                .any(|n| n.starts_with(&prefix) && n.ends_with(".swiftmodule")),
            "real bake must stage {module}-<hash>.swiftmodule; staged: {staged:?}"
        );
    }
}
