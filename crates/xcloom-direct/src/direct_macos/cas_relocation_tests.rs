//! Cross-machine relocation of whole-target Swift CAS entries: keys must not depend on the
//! checkout or work-dir path, and entries pulled from `--remote-cas` must stay usable.

use super::action_plan::{
    build_clang_action_breakdown, build_clang_flags_pure, build_clang_single_file_argv_pure,
    build_hot_frontend_common_args_pure, build_link_action_breakdown, build_link_clang_args_pure,
    build_link_flags_and_key_flags_pure, build_spm_swift_common_args_pure,
    build_swift_action_breakdown, build_swift_frontend_emit_module_args_pure,
    build_xcode_swift_base_flags_pure, compute_clang_cache_key_pure,
    compute_explicit_args_pcm_hash, compute_link_cache_key_pure, lower_swiftc_to_frontend_common,
    normalize_breakdown_argv, plan_dynamic_swift_argv_for_prepared, ClangBreakdownSpec,
    ClangCacheKeyInput, ClangFlagsSpec, HotFrontendCommonArgsSpec, LinkBreakdownSpec,
    LinkCacheKeyPureInput, LinkClangArgsSpec, LinkFlagsSpec, NormalizationRootPaths,
    NormalizationRoots, SpmSwiftCommonFlagsSpec, SwiftBreakdownSpec, SwiftEmitModuleArgSpec,
    XcodeSwiftBaseFlagsSpec,
};
use super::keys::{
    atomic_commit_dir_to_cas_excluding, compute_swift_target_cache_key_fast,
    drop_stale_search_args, SwiftKeyInputs, SWIFT_2PASS_BUCKET, SWIFT_2PASS_COMMIT_EXCLUDES,
};
use super::pcm_seed::{golden_bake_app_imports, module_cache_bucket_names};
use super::perfile_cas::{
    load_swift_target_snapshot, remove_swift_target_snapshot, restore_swift_objc_header_cas,
    save_swift_target_snapshot, SwiftTargetSnapshot,
};
use super::swift_compile::{outputs_from_swift_state, CompiledSwiftTargetOut, SwiftIncState};
use super::toolchain::LlvmLtoMode;
use super::*;
use crate::spm_graph::StatHashCache;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use xcloom_core::cas_entry::PublishMeta;

fn write(p: &Path, body: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

/// Whole-target key for a target with one checkout source and one generated source that
/// `actool` materialized from CAS into `<work>/cas-mat/`.
fn key_for_checkout(root: &Path, map_mat_dir: bool, generated_body: &str) -> String {
    let src_root = root.join("vx_build/src");
    let work = root.join("vx_build/work");
    let cache_dir = root.join(format!("cache-{}", generated_body.len()));
    let app = src_root.join("App/App.swift");
    let generated = work.join("cas-mat/actool/k1/GeneratedAssetSymbols.swift");
    write(&app, "struct App {}\n");
    write(&generated, generated_body);
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let tc_domain = [0x44u8; 32];
    let tc = super::tests::synthetic_test_toolchain(root, None);
    let mat_dir = work.join("cas-mat");
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: root,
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
        mat_dir: map_mat_dir.then_some(mat_dir.as_path()),
    };
    compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"reloc-test\0",
            source_root: &src_root,
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: &[app, generated],
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap()
    .0
}

#[test]
fn whole_target_key_ignores_checkout_path_of_cas_materialized_generated_sources() {
    let vm_a = tempfile::tempdir().unwrap();
    let vm_b = tempfile::tempdir().unwrap();
    let body = "enum Assets {}\n";
    assert_eq!(
        key_for_checkout(vm_a.path(), true, body),
        key_for_checkout(vm_b.path(), true, body),
        "same sources at two checkout paths must share one whole-target key"
    );
    // Without the `cas-mat` mapping the absolute generated path leaks into the key, which is
    // the cross-VM miss this guards against.
    assert_ne!(
        key_for_checkout(vm_a.path(), false, body),
        key_for_checkout(vm_b.path(), false, body)
    );
    // The generated file's content still keys the entry.
    assert_ne!(
        key_for_checkout(vm_a.path(), true, body),
        key_for_checkout(vm_b.path(), true, "enum Assets { case logo }\n")
    );
}

#[test]
fn restored_search_args_are_checked_only_for_missing_absolute_paths() {
    let td = tempfile::tempdir().unwrap();
    let present = td.path().join("inc-deps/abc");
    fs::create_dir_all(&present).unwrap();
    let p = present.display().to_string();
    let ok = vec![
        "-I".to_string(),
        p.clone(),
        "-Xcc".to_string(),
        format!("-I{p}"),
        format!("-fmodule-map-file={p}"),
        "-I".to_string(),
        "../.wt/Sources".to_string(),
    ];
    assert!(!super::keys::search_args_reference_missing_paths(&ok));
    let gone = td.path().join("other-vm/cache/inc-mm/def");
    for stale in [
        vec!["-I".to_string(), gone.display().to_string()],
        vec![format!("-F{}", gone.display())],
        vec![format!(
            "-fmodule-map-file={}/module.modulemap",
            gone.display()
        )],
    ] {
        assert!(
            super::keys::search_args_reference_missing_paths(&stale),
            "{stale:?}"
        );
    }
}

#[test]
fn swift_2pass_entries_never_carry_swiftc_incremental_driver_state() {
    let td = tempfile::tempdir().unwrap();
    let inc_dir = td.path().join("swift-inc");
    for f in [
        "state.json",
        "objs/a_App.o",
        "master.priors",
        "master.swiftdeps",
        "ofm.json",
        "deps/a_App.d",
        "deps/a_App.swiftdeps",
    ] {
        write(&inc_dir.join(f), f);
    }
    std::os::unix::fs::symlink(td.path(), inc_dir.join(".wt")).unwrap();
    let entry = td.path().join("cas").join(SWIFT_2PASS_BUCKET).join("k");
    atomic_commit_dir_to_cas_excluding(
        &inc_dir,
        &entry,
        SWIFT_2PASS_COMMIT_EXCLUDES,
        PublishMeta::default(),
    )
    .unwrap();
    assert!(entry.join("state.json").is_file());
    assert!(entry.join("objs/a_App.o").is_file());
    for gone in [
        "master.priors",
        "master.swiftdeps",
        "ofm.json",
        ".wt",
        "deps",
    ] {
        assert!(
            fs::symlink_metadata(entry.join(gone)).is_err(),
            "{gone} must not be published into a syncable swift-2pass entry"
        );
    }
    // `xcloom-cas` lists the same wire name in `SYNCABLE_DIRECT_CAS_BUCKETS` (and never
    // `swift-inc-local`); its `direct_remote` tests assert that side.
    assert_eq!(SWIFT_2PASS_BUCKET, "swift-2pass");
}

#[test]
fn snapshot_rewrite_drops_seal_from_pulled_version() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("direct-cas");
    let env_key = [7u8; 32];
    let mut snap = SwiftTargetSnapshot {
        version: 3,
        target_env_key_hex: hex::encode(env_key),
        uses_appintents: false,
        objc_header_rel: None,
        objc_header_cas_key: None,
        intra_module_iface_digest_hex: "00".repeat(32),
        swiftdeps_complete: true,
        all_referenced_names: BTreeSet::new(),
        files: BTreeMap::new(),
    };
    save_swift_target_snapshot(&cache_dir, None, &env_key, &snap);
    let path = cache_dir
        .join("perfile-swift/snapshots")
        .join(format!("{}.json", hex::encode(&env_key[..16])));
    assert!(path.is_file());
    // A `--remote-cas` pull seals the file it wrote.
    let seal = xcloom_core::cas_entry::seal_path(&path);
    fs::write(&seal, b"{\"format\":1}").unwrap();
    snap.swiftdeps_complete = false;
    save_swift_target_snapshot(&cache_dir, None, &env_key, &snap);
    assert!(
        !seal.exists(),
        "a rewritten snapshot must not keep the old seal"
    );
    let loaded = load_swift_target_snapshot(&cache_dir, None, &env_key).unwrap();
    assert!(!loaded.swiftdeps_complete);
}

#[test]
fn counters_report_local_only_targets_in_perf_audit() {
    let counters = CasCounters::default();
    counters.record_local_only_swift_target("Widgets");
    counters.record_local_only_swift_target("App");
    counters.record_local_only_swift_target("Widgets");
    counters
        .perfile_o_hits
        .fetch_add(27, std::sync::atomic::Ordering::Relaxed);
    let audit = counters.perf_audit();
    let swift = audit.swift.as_ref().unwrap();
    assert_eq!(swift.perfile_o_hits, 27);
    assert_eq!(swift.skipped_local_only_targets, vec!["App", "Widgets"]);
    assert_eq!(
        audit.fallbacks,
        vec![
            "local_only_unpushed_target:App",
            "local_only_unpushed_target:Widgets"
        ]
    );
}

#[test]
fn module_cache_bucket_names_lists_only_context_hash_dirs() {
    let td = tempfile::tempdir().unwrap();
    let mc = td.path();
    fs::create_dir_all(mc.join("KPLC7IEMSD2D")).unwrap();
    fs::create_dir_all(mc.join("2XUO5W6SEZKPR")).unwrap();
    fs::create_dir_all(mc.join("SwiftUI-X0W7G8O16QHP.swiftmodule")).unwrap();
    fs::create_dir_all(mc.join(".tmp-stage")).unwrap();
    fs::write(mc.join("modules.timestamp"), b"").unwrap();
    let names: Vec<String> = module_cache_bucket_names(mc).into_iter().collect();
    assert_eq!(names, vec!["2XUO5W6SEZKPR", "KPLC7IEMSD2D"]);
    assert!(module_cache_bucket_names(&mc.join("missing")).is_empty());
}

#[test]
fn golden_bake_warms_common_ios_app_frameworks_behind_can_import() {
    let src = golden_bake_app_imports(xcloom_core::config::ApplePlatform::IosSimulator).unwrap();
    for f in [
        "CloudKit",
        "WidgetKit",
        "AppIntents",
        "StoreKit",
        "MapKit",
        "PhotosUI",
    ] {
        assert_eq!(
            src.matches(&format!("#if canImport({f})\nimport {f}\n#endif\n"))
                .count(),
            1,
            "{f} must be imported once, in the one app-framework probe:\n{src}"
        );
    }
    // SwiftUI is imported by the probe itself, once, so the `_<Framework>_SwiftUI` cross-import
    // overlays do not hinge on another framework re-exporting it.
    assert!(src.starts_with("import SwiftUI\n"), "{src}");
    assert_eq!(src.matches("import SwiftUI\n").count(), 1, "{src}");
    // The device SDK (`--platform ios`, the remote default) gets the same app-framework pass.
    assert_eq!(
        golden_bake_app_imports(xcloom_core::config::ApplePlatform::Ios).as_deref(),
        Some(src.as_str())
    );
    assert!(golden_bake_app_imports(xcloom_core::config::ApplePlatform::MacOs).is_none());
}

/// Local inputs on "machine B" plus a state recorded on "machine A" (whose roots do not exist).
struct RestoreFixture {
    _td: tempfile::TempDir,
    a_root: std::path::PathBuf,
    inc_dir: std::path::PathBuf,
    fw: std::path::PathBuf,
    ufw: std::path::PathBuf,
    hdr: std::path::PathBuf,
    modulemap: std::path::PathBuf,
    bridge: std::path::PathBuf,
    smod: std::path::PathBuf,
}

fn restore_fixture() -> RestoreFixture {
    let td = tempfile::tempdir().unwrap();
    let b = td.path().join("machine-b");
    let fx = RestoreFixture {
        a_root: td.path().join("machine-a"),
        inc_dir: b.join("work/targets/App/swift-inc"),
        fw: b.join("work/Products/fw"),
        ufw: b.join("work/targets/App/underlying"),
        hdr: b.join("src/Include"),
        modulemap: b.join("cache/spm-mm/k/module.modulemap"),
        bridge: b.join("src/App-Bridging-Header.h"),
        smod: b.join("work/targets/Dep/swiftmod"),
        _td: td,
    };
    for d in [&fx.inc_dir, &fx.fw, &fx.ufw, &fx.hdr, &fx.smod] {
        fs::create_dir_all(d).unwrap();
    }
    write(&fx.modulemap, "module Dep {}\n");
    write(&fx.bridge, "#import <Foundation/Foundation.h>\n");
    fx
}

fn a_path(fx: &RestoreFixture, rel: &str) -> String {
    fx.a_root.join(rel).display().to_string()
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn restored_out(fx: &RestoreFixture, st: &SwiftIncState) -> CompiledSwiftTargetOut {
    let mut out = outputs_from_swift_state(
        &fx.inc_dir,
        st,
        "App",
        strs(&["-module-name", "App", "-Onone"]),
        Vec::new(),
        Some(&fx.ufw),
        std::slice::from_ref(&fx.fw),
        false,
    );
    drop_stale_search_args(
        &mut out.base_flags,
        &mut out.dep_search_args,
        &mut out.header_and_bridge_args,
    );
    out
}

#[test]
fn cross_machine_restore_gives_hot_reload_complete_local_args() {
    let fx = restore_fixture();
    let st = SwiftIncState {
        dep_search_args: vec![
            "-I".into(),
            a_path(&fx, "cache/inc-deps/k"),
            "-Xcc".into(),
            format!(
                "-fmodule-map-file={}",
                a_path(&fx, "cache/inc-mm/k/000/module.modulemap")
            ),
            "-F".into(),
            a_path(&fx, "work/Products/fw"),
            "-Xcc".into(),
            format!("-F{}", a_path(&fx, "work/Products/fw")),
        ],
        header_and_bridge_args: vec![
            "-import-underlying-module".into(),
            "-F".into(),
            a_path(&fx, "work/targets/App/underlying"),
            "-I".into(),
            "../.wt/Include".into(),
        ],
        ..Default::default()
    };
    let out = restored_out(&fx, &st);
    assert!(out.dep_search_args.is_empty() && out.header_and_bridge_args.is_empty());
    let fw = fx.fw.display().to_string();
    let ufw = fx.ufw.display().to_string();
    for (flag, val) in [
        ("-F", fw.as_str()),
        ("-F", ufw.as_str()),
        ("-Xcc", &format!("-F{fw}")),
    ] {
        assert!(
            out.base_flags
                .windows(2)
                .any(|w| w[0] == flag && w[1] == val),
            "local {flag} {val} must survive in base_flags: {:?}",
            out.base_flags
        );
    }
    assert!(out
        .base_flags
        .contains(&"-import-underlying-module".to_string()));

    // Hot reload now takes the fallback branch and builds every search path from local inputs.
    let idx = DirectHotIndex {
        version: 2,
        source_root: fx.hdr.parent().unwrap().to_path_buf(),
        developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
        sdk_path: PathBuf::from("/sdk/iPhoneSimulator.sdk"),
        sdk_version: "27.1".into(),
        default_platform: "ios-simulator".into(),
        shared_module_cache: fx.inc_dir.join("mc"),
        targets: Vec::new(),
        ..DirectHotIndex::default()
    };
    let entry = DirectHotTargetEntry {
        base_flags: out.base_flags.clone(),
        inc_dir: Some(fx.inc_dir.clone()),
        dep_search_args: out.dep_search_args.clone(),
        header_and_bridge_args: out.header_and_bridge_args.clone(),
        header_dirs: vec![fx.hdr.clone()],
        bridging_header: Some(fx.bridge.clone()),
        dep_swiftmodule_dirs: vec![fx.smod.clone()],
        dep_modulemaps: vec![fx.modulemap.clone()],
        ..DirectHotTargetEntry::default()
    };
    let (fe, _) = super::hot::build_hot_frontend_common_args(
        &entry,
        &idx,
        &idx.developer_dir,
        xcloom_core::config::ApplePlatform::IosSimulator,
        "27.1",
        None,
    )
    .unwrap();
    let pair = |a: &str, b: &str| fe.windows(2).any(|w| w[0] == a && w[1] == b);
    assert!(
        pair("-import-objc-header", &fx.bridge.display().to_string()),
        "{fe:?}"
    );
    assert!(pair("-I", &fx.hdr.display().to_string()), "{fe:?}");
    assert!(pair("-I", &fx.smod.display().to_string()), "{fe:?}");
    assert!(
        pair(
            "-Xcc",
            &format!("-fmodule-map-file={}", fx.modulemap.display())
        ),
        "{fe:?}"
    );
    assert!(pair("-F", &fw) && pair("-F", &ufw), "{fe:?}");
    assert!(
        fe.contains(&"-import-underlying-module".to_string()),
        "{fe:?}"
    );
    let a = fx.a_root.display().to_string();
    assert!(
        !fe.iter().any(|x| x.contains(&a)),
        "machine A path leaked: {fe:?}"
    );
}

#[test]
fn stale_framework_dir_alone_is_not_a_false_positive() {
    // Machine A's `-F` is replaced by the local framework dirs before the check, so a state
    // whose only foreign paths are framework dirs keeps its (valid) stored search args.
    let fx = restore_fixture();
    let local_inc = fx.inc_dir.join("../inc-deps");
    fs::create_dir_all(&local_inc).unwrap();
    let st = SwiftIncState {
        dep_search_args: vec![
            "-I".into(),
            local_inc.display().to_string(),
            "-F".into(),
            a_path(&fx, "work/Products/fw"),
        ],
        header_and_bridge_args: strs(&["-I", "../.wt/Include"]),
        ..Default::default()
    };
    let out = restored_out(&fx, &st);
    assert!(out
        .dep_search_args
        .windows(2)
        .any(|w| w[0] == "-I" && w[1] == local_inc.display().to_string()));
    assert!(out.dep_search_args.contains(&fx.fw.display().to_string()));
    assert_eq!(
        out.header_and_bridge_args.last().map(String::as_str),
        Some("../.wt/Include")
    );
    let a = fx.a_root.display().to_string();
    assert!(!out.dep_search_args.iter().any(|x| x.contains(&a)));
}

#[test]
fn stale_bridging_header_args_are_dropped_on_first_and_later_hits() {
    let fx = restore_fixture();
    let st = SwiftIncState {
        dep_search_args: Vec::new(),
        header_and_bridge_args: vec![
            "-import-objc-header".into(),
            a_path(&fx, "src/App-Bridging-Header.h"),
        ],
        ..Default::default()
    };
    // Build 1 restores the entry into inc_dir; build 2 re-reads that same state.json.
    fs::write(
        fx.inc_dir.join("state.json"),
        serde_json::to_string(&st).unwrap(),
    )
    .unwrap();
    for build in 1..=2 {
        let on_disk: SwiftIncState =
            serde_json::from_str(&fs::read_to_string(fx.inc_dir.join("state.json")).unwrap())
                .unwrap();
        let out = restored_out(&fx, &on_disk);
        assert!(
            out.header_and_bridge_args.is_empty() && out.dep_search_args.is_empty(),
            "build {build}: {:?}",
            out.header_and_bridge_args
        );
    }
}

fn sealed_file(dir: &Path, name: &str, body: &[u8]) -> std::path::PathBuf {
    let stage = dir.join(format!(".stage-{name}"));
    fs::create_dir_all(dir).unwrap();
    fs::write(&stage, body).unwrap();
    let target = dir.join(name);
    xcloom_core::cas_entry::publish_file(
        &stage,
        &target,
        xcloom_core::cas_entry::PublishMeta::default(),
    )
    .unwrap();
    assert_eq!(
        xcloom_core::cas_entry::check(&target),
        xcloom_core::cas_entry::EntryState::Valid
    );
    target
}

#[test]
fn sealed_snapshot_overwrite_and_invalidation_never_leave_an_invalid_entry() {
    use xcloom_core::cas_entry::{check, seal_path, EntryState};
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("direct-cas");
    let env_key = [9u8; 32];
    let fname = format!("{}.json", hex::encode(&env_key[..16]));
    let snap_dir = cache_dir.join("perfile-swift/snapshots");
    // A `--remote-cas` pull leaves a sealed snapshot behind.
    let path = sealed_file(&snap_dir, &fname, b"{\"pulled\":true}");
    let snap = SwiftTargetSnapshot {
        version: 3,
        target_env_key_hex: hex::encode(env_key),
        uses_appintents: false,
        objc_header_rel: None,
        objc_header_cas_key: None,
        intra_module_iface_digest_hex: "11".repeat(32),
        swiftdeps_complete: true,
        all_referenced_names: BTreeSet::new(),
        files: BTreeMap::new(),
    };
    save_swift_target_snapshot(&cache_dir, None, &env_key, &snap);
    assert!(
        !matches!(check(&path), EntryState::Invalid(_)),
        "{:?}",
        check(&path)
    );
    assert!(load_swift_target_snapshot(&cache_dir, None, &env_key).is_some());

    // Invalidation removes the snapshot together with any seal.
    let resealed = sealed_file(&snap_dir, &fname, b"{\"pulled\":2}");
    assert_eq!(resealed, path);
    remove_swift_target_snapshot(&cache_dir, None, &env_key);
    assert!(!path.exists());
    assert!(
        !seal_path(&path).exists(),
        "a stale seal must not outlive its snapshot"
    );
}

#[test]
fn objc_header_restore_rejects_non_digest_keys_and_damaged_entries() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("direct-cas");
    let headers = cache_dir.join("perfile-swift/headers");
    let body = b"// App-Swift.h\n";
    let key = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body));
    let dst = td.path().join("work/gen/App-Swift.h");

    // Files a crafted key would reach without validation: `../../secret` resolves to
    // `<cache>/secret.h`, and the non-digest names below exist inside `headers/`.
    write(&cache_dir.join("secret.h"), "secret\n");
    for planted in [
        key.to_uppercase(),
        format!("{}g", &key[..63]),
        key[..63].to_string(),
    ] {
        write(&headers.join(format!("{planted}.h")), "planted\n");
    }
    for bad in [
        "../../secret".to_string(),
        "../headers/x".to_string(),
        key.to_uppercase(),
        format!("{}g", &key[..63]),
        key[..63].to_string(),
        String::new(),
    ] {
        assert!(
            !restore_swift_objc_header_cas(&cache_dir, None, &bad, &dst),
            "key {bad:?} must be rejected"
        );
        assert!(!dst.exists());
    }

    // A sealed header whose bytes no longer match its seal is not restored.
    let src = sealed_file(&headers, &format!("{key}.h"), body);
    fs::write(&src, b"tampered, longer than the sealed header\n").unwrap();
    assert!(!restore_swift_objc_header_cas(&cache_dir, None, &key, &dst));
    assert!(!dst.exists());

    // A good entry restores.
    let src = sealed_file(&headers, &format!("{key}.h"), body);
    assert!(src.is_file());
    assert!(restore_swift_objc_header_cas(&cache_dir, None, &key, &dst));
    assert_eq!(fs::read(&dst).unwrap(), body);
}

struct RelocatedActionSample {
    argv: Vec<String>,
    breakdown: ActionKeyBreakdown,
    roots: NormalizationRoots,
}

/// Build the 5 Layer-A-touched actions directly through the live production pure builders
/// (`build_clang_flags_pure`, `compute_clang_cache_key_pure`, `build_xcode_swift_base_flags_pure`,
/// `lower_swiftc_to_frontend_common`, `build_swift_frontend_emit_module_args_pure`,
/// `build_spm_swift_common_args_pure`, `build_hot_frontend_common_args_pure`,
/// `build_link_flags_and_key_flags_pure`, and `compute_link_cache_key_pure`) anchored at `wt_root`
/// with zero filesystem I/O.
fn build_production_actions_at(wt_root: &Path) -> Vec<RelocatedActionSample> {
    let source_root = wt_root.join("repo");
    let work_root = wt_root.join("work/direct-build");
    let cache_dir = wt_root.join("cache");
    let shared_mc = wt_root.join("modcache");
    let tc = ToolchainFacts {
        platform: xcloom_core::config::ApplePlatform::IosSimulator,
        sdk_target: xcloom_core::config::SdkTarget::from_platform(
            xcloom_core::config::ApplePlatform::IosSimulator,
        ),
        developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
        sdk_path: PathBuf::from(
            "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator18.2.sdk",
        ),
        sdk_version: "18.2".to_string(),
        toolchain_usr_dir: PathBuf::from(
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr",
        ),
        platform_dev_dir: PathBuf::from(
            "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer",
        ),
        swift_version: "Apple Swift version 6.2".to_string(),
        clang_version: "Apple clang version 17.0.0".to_string(),
        tc_domain: [0x5Au8; 32],
        swift_concurrency_min_target: Some("15.0.0".to_string()),
        frontend_plugin_args: vec![
            "-plugin-path".to_string(),
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins".to_string(),
        ],
        session_file: None,
        has_swift_frontend: true,
        has_tc_swift_plat_lib: true,
        has_plat_private_frameworks: false,
        has_plat_usr_lib: false,
        has_xctest_swift_support: false,
        has_swift_testing_framework: false,
        testing_swift_flags: Vec::new(),
        test_framework_search_dirs: Vec::new(),
    };
    let tool_ver = tc.tool_version_string();
    let norm_roots = NormalizationRoots::from_lexical_roots(NormalizationRootPaths {
        source_root: Some(&source_root),
        work_root: Some(&work_root),
        cache_dir: Some(&cache_dir),
        shared_module_cache: Some(&shared_mc),
        ..Default::default()
    });

    // 1. Live production Clang compile builder + key + breakdown.
    let mut clang_settings = BTreeMap::new();
    clang_settings.insert("CLANG_ENABLE_MODULES".to_string(), "YES".to_string());
    clang_settings.insert("CLANG_MODULES_AUTOLINK".to_string(), "NO".to_string());
    let eff_hdrs = vec![source_root.join("Sources/Include")];
    let fw_dirs = vec![work_root.join("Products/fw")];
    let mm_facts = vec![FileExistenceFact::new(
        work_root.join("deps/module.modulemap"),
        true,
    )];
    let extra_c_defs = vec!["-DREL_TEST=1".to_string()];
    let extra_cflags = vec![format!("-I{}", source_root.join("Vendor").display())];
    let layer_a_flags = vec!["-fno-autolink".to_string()];
    let (clang_hashed, clang_unhashed, clang_hdr_fp) = build_clang_flags_pure(
        &ClangFlagsSpec {
            build_settings: &clang_settings,
            language: &crate::pbxproj_build::SourceLanguage::ObjC,
            per_file_flags: &[],
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            source_root: &source_root,
            shared_module_cache: &shared_mc,
            generated_hdr_dir: None,
            effective_header_dirs: &eff_hdrs,
            framework_dirs: &fw_dirs,
            dep_modulemaps: &mm_facts,
            own_framework_module_name: None,
            extra_c_defs: &extra_c_defs,
            extra_cflags: &extra_cflags,
            extra_cxxflags: &[],
            xcf_clang_flags: &[],
            extra_pre_flags: &[],
            layer_a_flags: &layer_a_flags,
            prefix_header: None,
            hdr_fp_with_pch: [0x22u8; 32],
            hdr_fp_without_pch: [0x33u8; 32],
        },
        &tc.sdk_path,
    );
    let clang_key = compute_clang_cache_key_pure(&ClangCacheKeyInput {
        rel: "Sources/Bridge.m",
        norm_roots: &norm_roots,
        flags: &clang_hashed,
        tc_domain: &tc.tc_domain,
        hdr_fingerprint: &clang_hdr_fp,
        source_len: 128,
        source_digest: &[0x11u8; 32],
        cocoapods_state_digest: None,
    });
    let clang_bd = build_clang_action_breakdown(ClangBreakdownSpec {
        target_name: "DemoApp",
        rel: "Sources/Bridge.m",
        source_digest: [0x11u8; 32],
        hdr_fingerprint: clang_hdr_fp,
        flags: &clang_hashed,
        roots: &norm_roots,
        tool_ver: tool_ver.clone(),
        cocoapods_state_digest: None,
        key: clang_key,
        outcome: ActionCacheOutcome::Planned,
    });
    let clang_action = RelocatedActionSample {
        argv: build_clang_single_file_argv_pure(
            &source_root.join("Sources/Bridge.m"),
            &cache_dir.join("clang/unit.o"),
            Some(&cache_dir.join("clang/unit.d")),
            &clang_hashed,
            &clang_unhashed,
            None,
            true,
        ),
        breakdown: clang_bd,
        roots: norm_roots.clone(),
    };

    // 2. Live production Xcode Swift builder + lowering + emit-module + breakdown.
    let mut swift_settings = BTreeMap::new();
    swift_settings.insert("SWIFT_VERSION".to_string(), "5.0".to_string());
    swift_settings.insert(
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS".to_string(),
        "DEBUG".to_string(),
    );
    let app_swift_src = SwiftSourceInput::from_virtual(
        source_root.join("Sources/App.swift"),
        "Sources/App.swift".to_string(),
        "base",
        b"import Foundation\npublic struct App {}\n".to_vec(),
    );
    let filtered_other_sf = vec![
        "-I".to_string(),
        source_root
            .join("Vendor/SwiftIncludes")
            .display()
            .to_string(),
    ];
    let swift_base = build_xcode_swift_base_flags_pure(&XcodeSwiftBaseFlagsSpec {
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: &tc.sdk_path,
        developer_dir: None,
        module_name: "DemoApp",
        build_settings: &swift_settings,
        opt_flag: "-Onone",
        llvm_lto: LlvmLtoMode::Off,
        emit_debug_info: true,
        enable_testing: true,
        app_ext_api_only: false,
        is_unit_test: false,
        is_lib: false,
        has_main_swift: false,
        testing_swift_flags: &[],
        filtered_other_swift_flags: &filtered_other_sf,
        extra_c_defs: &extra_c_defs,
        xcf_swiftc_flags: &[],
        host_plugin_flags: &[],
        macro_plugin_flags: &[],
    });
    let mut driver_common = swift_base.clone();
    driver_common.extend([
        "-file-compilation-dir".to_string(),
        source_root.display().to_string(),
        "-module-cache-path".to_string(),
        shared_mc.display().to_string(),
        "-I".to_string(),
        "../.wt/Sources/Include".to_string(),
        "-I".to_string(),
        cache_dir.join("inc-deps/k1").display().to_string(),
    ]);
    let fe_common = lower_swiftc_to_frontend_common(
        &driver_common,
        tc.sdk_target,
        &tc.sdk_version,
        true,
        tc.session_file.as_deref(),
        &tc.frontend_plugin_args,
    );
    let sw_inputs = vec![app_swift_src.rel_path.clone()];
    let sw_argv = build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
        mod_dst: &work_root.join("targets/DemoApp/swiftmod/DemoApp.swiftmodule"),
        abi_dst: Some(&work_root.join("targets/DemoApp/swiftmod/DemoApp.abi.json")),
        objc_header_arg: None,
        force_enable_testing: false,
        objc_header_before_skip_bodies: false,
        fe_common: &fe_common,
        input_args: &sw_inputs,
    });
    let sw_bd = build_swift_action_breakdown(SwiftBreakdownSpec {
        action_id: "swift:DemoApp:DemoApp".to_string(),
        target_name: "DemoApp",
        kind: ActionKind::SwiftFrontendEmitModule,
        tool_ver: tool_ver.clone(),
        argv_for_key: &swift_base,
        roots: &norm_roots,
        source_inputs: BTreeMap::from([(
            app_swift_src.rel_path.clone(),
            app_swift_src.digest_hex(),
        )]),
        upstream_abi: BTreeMap::from([(
            "dep_swiftmodule:CoreKit".to_string(),
            "aabbcc".to_string(),
        )]),
        pcm_hash: None,
        precomputed_digest: None,
        outcome: ActionCacheOutcome::Planned,
    });
    let swift_action = RelocatedActionSample {
        argv: sw_argv,
        breakdown: sw_bd,
        roots: norm_roots.clone(),
    };

    // 3. Live production SwiftPM Swift builder + lowering + breakdown.
    let spm_pkg_root = source_root.join("Packages/CoreKit");
    let spm_hdrs = vec![spm_pkg_root.join("Sources/CHelper/include")];
    let spm_common = build_spm_swift_common_args_pure(&SpmSwiftCommonFlagsSpec {
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: &tc.sdk_path,
        module_name: "CoreKit",
        swift_language_mode: "5",
        is_executable_with_main_swift: false,
        swift_opt_flag: "-Onone",
        shared_module_cache: &shared_mc,
        swift_lto: LlvmLtoMode::Off,
        package_access: false,
        package_c99: "corekit",
        is_debug: true,
        enable_spm_testing: true,
        enable_spm_hot_ready: false,
        has_resource_bundle: false,
        swift_flags: &[],
        hdr_dirs: &spm_hdrs,
        swift_xcc_flags: &[],
        xcf_swiftc_flags: &[],
        host_plugin_flags: &[],
        macro_plugin_flags: &[],
        uses_testing_frameworks: false,
        testing_swift_flags: &[],
        dep_search_entries: &[],
    });
    let spm_roots = NormalizationRoots::from_lexical_roots(NormalizationRootPaths {
        source_root: Some(&spm_pkg_root),
        repo_root: Some(&source_root),
        work_root: Some(&work_root),
        shared_module_cache: Some(&shared_mc),
        ..Default::default()
    });
    let spm_src = SwiftSourceInput::from_virtual(
        spm_pkg_root.join("Sources/CoreKit/Core.swift"),
        "Sources/CoreKit/Core.swift".to_string(),
        "base",
        b"public let coreVersion = 1\n".to_vec(),
    );
    let spm_bd = build_swift_action_breakdown(SwiftBreakdownSpec {
        action_id: "swift_spm:CoreKit:CoreKit".to_string(),
        target_name: "CoreKit",
        kind: ActionKind::SwiftFrontendEmitModule,
        tool_ver: tool_ver.clone(),
        argv_for_key: &spm_common,
        roots: &spm_roots,
        source_inputs: BTreeMap::from([(spm_src.rel_path.clone(), spm_src.digest_hex())]),
        upstream_abi: BTreeMap::new(),
        pcm_hash: None,
        precomputed_digest: None,
        outcome: ActionCacheOutcome::Planned,
    });
    let spm_fe = lower_swiftc_to_frontend_common(
        &spm_common,
        tc.sdk_target,
        &tc.sdk_version,
        true,
        tc.session_file.as_deref(),
        &tc.frontend_plugin_args,
    );
    let spm_action = RelocatedActionSample {
        argv: build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
            mod_dst: &work_root.join("spm/CoreKit/swiftmod/CoreKit.swiftmodule"),
            abi_dst: Some(&work_root.join("spm/CoreKit/swiftmod/CoreKit.abi.json")),
            objc_header_arg: Some(
                &work_root
                    .join("spm/CoreKit/objc/CoreKit-Swift.h")
                    .display()
                    .to_string(),
            ),
            force_enable_testing: false,
            objc_header_before_skip_bodies: true,
            fe_common: &spm_fe,
            input_args: &[spm_src.real_path.display().to_string()],
        }),
        breakdown: spm_bd,
        roots: spm_roots,
    };

    // 4. Live production hot-patch frontend common builder + breakdown.
    let hot_base = vec![
        "-target".to_string(),
        "arm64-apple-ios17.0-simulator".to_string(),
        "-module-name".to_string(),
        "DemoApp".to_string(),
        "-I".to_string(),
        source_root
            .join("Vendor/SwiftIncludes")
            .display()
            .to_string(),
    ];
    let hot_fe = build_hot_frontend_common_args_pure(&HotFrontendCommonArgsSpec {
        base_flags: &hot_base,
        platform: tc.platform,
        sdk_version: &tc.sdk_version,
        session_file: None,
        frontend_plugin_args: &[],
        shared_module_cache: &shared_mc,
        refreshed_smod_dir: None,
        reuse_inc_args: false,
        header_and_bridge_args: &[],
        dep_search_args: &[],
        bridging_header: None,
        header_dirs: &eff_hdrs,
        dep_swiftmodule_dirs: &[],
        dep_modulemaps: &[],
    });
    let hot_bd = build_swift_action_breakdown(SwiftBreakdownSpec {
        action_id: "swift_hot:DemoApp:DemoApp".to_string(),
        target_name: "DemoApp",
        kind: ActionKind::SwiftHotPatch,
        tool_ver: tool_ver.clone(),
        argv_for_key: &hot_fe,
        roots: &norm_roots,
        source_inputs: BTreeMap::from([(
            app_swift_src.rel_path.clone(),
            app_swift_src.digest_hex(),
        )]),
        upstream_abi: BTreeMap::new(),
        pcm_hash: None,
        precomputed_digest: None,
        outcome: ActionCacheOutcome::Planned,
    });
    let hot_action = RelocatedActionSample {
        argv: hot_fe,
        breakdown: hot_bd,
        roots: norm_roots.clone(),
    };

    // 5. Live production Link flag/argv/key/breakdown builders.
    let mut link_target = crate::pbxproj_build::ResolvedPbxTarget {
        id: "T_APP".to_string(),
        name: "DemoApp".to_string(),
        product_name: "DemoApp".to_string(),
        module_name: "DemoApp".to_string(),
        bundle_id: "com.example.DemoApp".to_string(),
        product_type: "com.apple.product-type.application".to_string(),
        deployment_target: "17.0".to_string(),
        explicit_deployment_target: None,
        marketing_version: "1.0".to_string(),
        current_project_version: "1".to_string(),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        build_settings: BTreeMap::new(),
        sources: vec![crate::pbxproj_build::PbxSourceFile {
            path: source_root.join("Sources/App.swift"),
            language: crate::pbxproj_build::SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }],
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
        header_search_dirs: Vec::new(),
        system_frameworks: vec!["Foundation".to_string()],
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        xcframeworks: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: BTreeMap::new(),
        dep_keep_headers: Vec::new(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    };
    let ld_flag = format!("-L{}", source_root.join("Libs").display());
    link_target
        .build_settings
        .insert("OTHER_LDFLAGS".to_string(), ld_flag.clone());
    let filtered_other_ldflags = vec![ld_flag];
    let (link_flags, dep_link_flags, key_flags) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &link_target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios17.0-simulator",
            filtered_other_ldflags: &filtered_other_ldflags,
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    let link_objs = vec![work_root.join("objs/App.o"), cache_dir.join("clang/unit.o")];
    let link_clang_args = build_link_clang_args_pure(&LinkClangArgsSpec {
        target: &link_target,
        is_debug: true,
        object_files: &link_objs,
        spm_deps: &[],
        linked_deps: &[],
        link_flags: &link_flags,
        dep_link_flags: &dep_link_flags,
        output_path: &work_root.join("Products/DemoApp.app/DemoApp"),
        sim_ent_paths: None,
        llvm_lto: LlvmLtoMode::Off,
        lto_obj_path: None,
        lto_cache_dir: None,
    });
    let link_key = compute_link_cache_key_pure(&LinkCacheKeyPureInput {
        tc_domain: &tc.tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        norm_roots: &norm_roots,
        key_flags: &key_flags,
        ordered_input_digests: &[[0x71u8; 32], [0x72u8; 32]],
        cocoapods_state_digest: None,
    });
    let link_bd = build_link_action_breakdown(LinkBreakdownSpec {
        target_name: "DemoApp",
        product_name: "DemoApp",
        key_flags: &key_flags,
        roots: &norm_roots,
        tool_ver,
        source_inputs: BTreeMap::from([
            (
                norm_roots.normalize_breakdown_arg(&link_objs[0].display().to_string()),
                hex::encode([0x71u8; 32]),
            ),
            (
                norm_roots.normalize_breakdown_arg(&link_objs[1].display().to_string()),
                hex::encode([0x72u8; 32]),
            ),
        ]),
        upstream_abi: BTreeMap::new(),
        link_key,
        outcome: ActionCacheOutcome::Planned,
    });
    let link_action = RelocatedActionSample {
        argv: link_clang_args,
        breakdown: link_bd,
        roots: norm_roots,
    };

    vec![
        clang_action,
        swift_action,
        spm_action,
        hot_action,
        link_action,
    ]
}

#[test]
fn t0_live_pure_builders_and_plan_dynamic_are_byte_identical_across_worktree_relocations() {
    let wt_a = Path::new("/tmp/wt-a");
    let wt_b = Path::new("/tmp/wt-b");

    let actions_a = build_production_actions_at(wt_a);
    let actions_b = build_production_actions_at(wt_b);
    assert_eq!(actions_a.len(), 5);
    assert_eq!(actions_a.len(), actions_b.len());

    for (a, b) in actions_a.iter().zip(&actions_b) {
        assert!(
            !a.breakdown.normalized_argv.is_empty(),
            "normalized_argv must be non-empty for {}",
            a.breakdown.action_id
        );
        assert_eq!(
            a.breakdown.normalized_argv, b.breakdown.normalized_argv,
            "normalized_argv diverged across /tmp/wt-a vs /tmp/wt-b for {}",
            a.breakdown.action_id
        );
        assert_eq!(
            a.breakdown.digest, b.breakdown.digest,
            "digest diverged across /tmp/wt-a vs /tmp/wt-b for {}",
            a.breakdown.action_id
        );
        assert_eq!(
            a.breakdown, b.breakdown,
            "ActionKeyBreakdown diverged across /tmp/wt-a vs /tmp/wt-b for {}",
            a.breakdown.action_id
        );
        let serialized = serde_json::to_string(&a.breakdown).unwrap();
        assert!(
            !serialized.contains("/tmp/wt-a") && !serialized.contains("/tmp/wt-b"),
            "worktree path leaked into breakdown for {}: {serialized}",
            a.breakdown.action_id
        );
    }

    // Verify real production `plan_dynamic_swift_argv_for_prepared` produces byte-identical
    // normalized explicit-module argv across /tmp/wt-a vs /tmp/wt-b.
    let make_prep = |wt: &Path| super::explicit_modules::PreparedExplicitModules {
        frontend_args: vec![
            "-disable-implicit-swift-modules".to_string(),
            "-explicit-swift-module-map-file".to_string(),
            wt.join("work/direct-build/explicit/map.json")
                .display()
                .to_string(),
            "-Xcc".to_string(),
            "-fno-implicit-modules".to_string(),
            "-Xcc".to_string(),
            format!(
                "-fmodule-file=Foundation={}",
                wt.join("cache/explicit-modules/deadbeef.pcm").display()
            ),
        ],
        bridging_pch_path: None,
    };

    let sw_a = &actions_a[1];
    let sw_b = &actions_b[1];
    assert_eq!(sw_a.breakdown.kind, ActionKind::SwiftFrontendEmitModule);
    let prep_a = make_prep(wt_a);
    let prep_b = make_prep(wt_b);
    let dyn_argv_a =
        plan_dynamic_swift_argv_for_prepared(ToolKind::SwiftFrontend, sw_a.argv.clone(), &prep_a);
    let dyn_argv_b =
        plan_dynamic_swift_argv_for_prepared(ToolKind::SwiftFrontend, sw_b.argv.clone(), &prep_b);
    assert!(
        dyn_argv_a
            .iter()
            .any(|arg| arg == "-disable-implicit-swift-modules"),
        "plan_dynamic_swift_argv_for_prepared must rewrite Swift argv: {dyn_argv_a:?}"
    );
    let norm_dyn_a = normalize_breakdown_argv(&dyn_argv_a, &sw_a.roots);
    let norm_dyn_b = normalize_breakdown_argv(&dyn_argv_b, &sw_b.roots);
    assert_eq!(
        norm_dyn_a, norm_dyn_b,
        "normalized explicit-module argv diverged across /tmp/wt-a vs /tmp/wt-b"
    );
    for tok in &norm_dyn_a {
        assert!(
            !tok.contains("/tmp/wt-a") && !tok.contains("/tmp/wt-b"),
            "worktree path leaked into normalized explicit-module argv token: {tok}"
        );
    }

    // Verify live `compute_explicit_args_pcm_hash` produces identical hashes across worktrees
    // both with and without a content-addressed bridging PCH path, and distinguishes PCH changes.
    let pch_a = wt_a.join("cache/explicit-modules/bridging-c0ffee42.pch");
    let pch_b = wt_b.join("cache/explicit-modules/bridging-c0ffee42.pch");
    let pch_other = wt_b.join("cache/explicit-modules/bridging-99999999.pch");
    let pcm_hash_a = compute_explicit_args_pcm_hash(&prep_a.frontend_args, Some(&pch_a));
    let pcm_hash_b = compute_explicit_args_pcm_hash(&prep_b.frontend_args, Some(&pch_b));
    assert_eq!(
        pcm_hash_a, pcm_hash_b,
        "compute_explicit_args_pcm_hash diverged across /tmp/wt-a vs /tmp/wt-b"
    );
    assert_ne!(
        pcm_hash_a,
        compute_explicit_args_pcm_hash(&prep_a.frontend_args, None),
        "compute_explicit_args_pcm_hash must include bridging_pch_path when present"
    );
    assert_ne!(
        pcm_hash_a,
        compute_explicit_args_pcm_hash(&prep_b.frontend_args, Some(&pch_other)),
        "compute_explicit_args_pcm_hash must change when bridging PCH digest changes"
    );
}
