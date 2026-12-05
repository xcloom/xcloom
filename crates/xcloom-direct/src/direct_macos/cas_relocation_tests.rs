//! Cross-machine relocation of whole-target Swift CAS entries: keys must not depend on the
//! checkout or work-dir path, and entries pulled from `--remote-cas` must stay usable.

use super::*;
use crate::spm_graph::StatHashCache;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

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
