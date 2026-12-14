use super::*;
use crate::direct_macos::keys::{atomic_commit_file_to_cas, CasCounters};
use crate::direct_macos::objc_fw::compute_c_target_hdr_fingerprints;
use crate::direct_macos::swift_abi::{parse_swift_abi_descriptor_str, ParsedSwiftAbiDescriptor};
use crate::direct_macos::toolchain::{cached_diag_sidecar_path, write_cached_sidecar_diagnostics};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};
use xcloom_core::cas_entry::PublishMeta;

#[test]
fn parse_swiftdeps_bitcode_rejects_invalid_and_empty_inputs() {
    assert!(parse_swiftdeps_bitcode(b"").is_none());
    assert!(parse_swiftdeps_bitcode(b"NOPE12345678").is_none());
    assert!(parse_swiftdeps_bitcode(b"DEPS\x00\x00\x00\x00").is_none());
}

#[test]
fn truncated_sealed_perfile_object_is_a_miss_and_is_moved_aside() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("perfile-swift");
    let src = td.path().join("built.o");
    fs::write(&src, b"real object bytes").unwrap();
    let cas_obj = root.join("objs").join("t1-k.o");
    atomic_commit_file_to_cas(&src, &cas_obj, PublishMeta::default()).unwrap();
    let dst = td.path().join("work/a.o");
    assert!(restore_swift_perfile_artifacts(&root, "t1-k", false, &dst, None).unwrap());
    assert_eq!(fs::read(&dst).unwrap(), b"real object bytes");

    // A crash left the object empty: never hand a zero-byte object to the linker.
    fs::write(&cas_obj, b"").unwrap();
    let dst2 = td.path().join("work/b.o");
    assert!(!restore_swift_perfile_artifacts(&root, "t1-k", false, &dst2, None).unwrap());
    assert!(!cas_obj.exists(), "damaged entry must be moved aside");
    assert!(!dst2.exists());
    // The next commit publishes a clean replacement.
    atomic_commit_file_to_cas(&src, &cas_obj, PublishMeta::default()).unwrap();
    assert!(restore_swift_perfile_artifacts(&root, "t1-k", false, &dst2, None).unwrap());
}

#[test]
fn tier2_swift_perfile_cas_hit_restores_sidecar_diagnostics() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cas");
    let src_dir = td.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let f_a = src_dir.join("A.swift");
    fs::write(&f_a, "func a() {}\n").unwrap();
    let dep_hdr = src_dir.join("Dep.h");
    fs::write(&dep_hdr, "// hdr\n").unwrap();

    let tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    let stat_cache = StatHashCache::load(td.path());
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&mod_cache).unwrap();
    let norm = DepPathNormalizer::new(&src_dir, None, None, &cache, &tc, &mod_cache);
    let parsed_abi = ParsedSwiftAbiDescriptor {
        module_name: "Demo".to_string(),
        canonical_abi_root_digest: [0x10u8; 32],
        top_level_fps: BTreeMap::from([("SomeDep".to_string(), [0x11u8; 32])]),
        nominal_fps: BTreeMap::new(),
        dynamic_member_fps: BTreeMap::new(),
    };
    let env = SwiftPerFileEnv {
        target_env_key: [0x22u8; 32],
        intra_module_iface_digest: [0x99u8; 32],
        parsed_abi: Some(&parsed_abi),
        supplement_digest: Some([0x44u8; 32]),
        enable_testing: true,
        uses_appintents: false,
        normalizer: &norm,
        own_swift_files: BTreeSet::from([f_a]),
        tracked_swiftmodule_dirs: BTreeSet::new(),
        cache_dir: &cache,
        global_cache_dir: None,
        stat_cache: &stat_cache,
        memo: SwiftPerFileMemo::default(),
    };
    env.ensure_storage_dirs();

    let mut sdeps = SwiftFileDeps::default();
    sdeps.depends_top_level.insert("SomeDep".into());
    let ext_tok = norm.normalize(&dep_hdr, None).expect("normalize header");
    let ext_deps = vec![ext_tok];
    let ext_dig = env
        .hash_ext_deps_cached(None, &ext_deps)
        .expect("hash ext deps");
    let sym_dig = compute_swift_dep_symbols_digest(&sdeps, &parsed_abi);
    let t2_base = env.tier2_base_key("A.swift", "deadbeef").expect("t2 base");
    let full_key = format!(
        "t2-{t2_base}-{}-{}",
        hex::encode(&ext_dig[..12]),
        hex::encode(&sym_dig[..12])
    );

    let local_root = cache.join("perfile-swift");
    let manifest_bytes = serde_json::to_vec(&SwiftTier2Manifest {
        version: 1,
        ext_deps,
        ext_deps_ref: None,
        swift_deps: sdeps,
    })
    .unwrap();
    write_json_atomic(
        &local_root.join("manifests").join(format!("{t2_base}.json")),
        &manifest_bytes,
    )
    .unwrap();

    let cas_obj = local_root.join("objs").join(format!("{full_key}.o"));
    let expected_warn = vec![xcloom_core::diagnostics::CompilerDiagnostic {
        severity: "warning".into(),
        file: Some("A.swift".into()),
        line: Some(1),
        column: Some(1),
        message: "tier2-sidecar-warning".into(),
        snippet: None,
    }];
    write_cached_sidecar_diagnostics(&cas_obj, &expected_warn);
    fs::write(&cas_obj, b"t2-obj-bytes").unwrap();

    let obj_restored = td.path().join("work/A.o");
    fs::create_dir_all(obj_restored.parent().unwrap()).unwrap();
    let counters = CasCounters::default();
    let hit = lookup_swift_perfile_cas(&env, "A.swift", "deadbeef", &obj_restored, None, &counters)
        .unwrap();
    assert!(hit, "Tier-2 per-file CAS must hit when SomeDep ABI matches");
    assert!(cached_diag_sidecar_path(&obj_restored).is_file());
    let diags = counters.take_diagnostics();
    assert_eq!(diags.len(), 1, "Tier-2 hit must record sidecar warning");
    assert_eq!(diags[0].message, "tier2-sidecar-warning");
}

#[test]
fn dep_symbols_digest_is_stable_for_unrelated_decl_and_changes_on_referenced_or_shadowed() {
    let abi_base = parse_swift_abi_descriptor_str(
        r#"{
          "ABIRoot": {
            "kind": "Root",
            "name": "Demo",
            "children": [
              {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
              {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
               "children": [{"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0}]}
            ]
          }
        }"#,
        "Demo",
    )
    .unwrap();

    let abi_unrelated_added = parse_swift_abi_descriptor_str(
        r#"{
          "ABIRoot": {
            "kind": "Root",
            "name": "Demo",
            "children": [
              {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
              {"kind": "Var", "name": "brandNewMarker", "usr": "s:4Demo14brandNewMarkerSSvp"},
              {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
               "children": [{"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0}]}
            ]
          }
        }"#,
        "Demo",
    )
    .unwrap();

    let abi_shadowed_plus = parse_swift_abi_descriptor_str(
        r#"{
          "ABIRoot": {
            "kind": "Root",
            "name": "Demo",
            "children": [
              {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
              {"kind": "Function", "name": "+", "usr": "s:4Demo1poiyS2i_SitF"},
              {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
               "children": [{"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0}]}
            ]
          }
        }"#,
        "Demo",
    )
    .unwrap();

    let abi_prop_added = parse_swift_abi_descriptor_str(
        r#"{
          "ABIRoot": {
            "kind": "Root",
            "name": "Demo",
            "children": [
              {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
              {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
               "children": [
                 {"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0},
                 {"kind": "Var", "name": "y", "hasStorage": true, "fixedbinaryorder": 1}
               ]}
            ]
          }
        }"#,
        "Demo",
    )
    .unwrap();

    let mut deps = SwiftFileDeps::default();
    deps.depends_top_level.insert("usedFn".into());
    deps.depends_top_level.insert("+".into());
    deps.depends_nominal.insert("4Demo6SharedV".into());

    let d0 = compute_swift_dep_symbols_digest(&deps, &abi_base);
    let d_unrel = compute_swift_dep_symbols_digest(&deps, &abi_unrelated_added);
    let d_shadow = compute_swift_dep_symbols_digest(&deps, &abi_shadowed_plus);
    let d_prop = compute_swift_dep_symbols_digest(&deps, &abi_prop_added);

    assert_eq!(
        d0, d_unrel,
        "unreferenced top-level addition must keep digest identical"
    );
    assert_ne!(
        d0, d_shadow,
        "shadowing depended-upon operator `+` MUST change digest"
    );
    assert_ne!(
        d0, d_prop,
        "adding stored property to depended-upon struct MUST change digest"
    );
}

#[test]
fn objc_modulemap_hdr_fingerprint_and_c_perfile_search_dir_order_invalidate_cleanly() {
    let td = tempfile::tempdir().unwrap();
    let sc = StatHashCache::load(&td.path().join("stat1"));
    let hdr_cache = Mutex::new(BTreeMap::new());

    // 1. P0 #3: `objc/module.modulemap` + `<Module>-Swift.h` MUST be hashed into C target hdr_fp!
    let objc_dir = td.path().join("spm-direct/SwiftPkg/objc");
    fs::create_dir_all(&objc_dir).unwrap();
    let mm = objc_dir.join("module.modulemap");
    let swift_h = objc_dir.join("SwiftPkg-Swift.h");
    fs::write(
        &mm,
        "module SwiftPkg {\n    header \"SwiftPkg-Swift.h\"\n    requires objc\n}\n",
    )
    .unwrap();
    fs::write(&swift_h, "enum SwiftCode { SwiftCodeVal = 10 };\n").unwrap();
    let fp1 = compute_c_target_hdr_fingerprints(
        &[],
        None,
        &[],
        std::slice::from_ref(&mm),
        &[],
        None,
        td.path(),
        &hdr_cache,
        &sc,
    )
    .unwrap();

    fs::write(&swift_h, "enum SwiftCode { SwiftCodeVal = 42 };\n").unwrap();
    let sc2 = StatHashCache::load(&td.path().join("stat2"));
    let fp2 = compute_c_target_hdr_fingerprints(
        &[],
        None,
        &[],
        std::slice::from_ref(&mm),
        &[],
        None,
        td.path(),
        &hdr_cache,
        &sc2,
    )
    .unwrap();
    assert_ne!(
        fp1.without_pch, fp2.without_pch,
        "editing <Module>-Swift.h under objc/ MUST invalidate C/ObjC hdr_fingerprint"
    );

    // 2. P2 #2 + P0 #3 work_root: `compute_c_perfile_base_key` folds normalized `-I`/`-F`
    //    search-dir order cross-worktree and invalidates when order swaps!
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    let work1 = td.path().join("work1");
    let work2 = td.path().join("work2");
    let cas = td.path().join("cas");
    for (w, wr) in [(&wt1, &work1), (&wt2, &work2)] {
        fs::create_dir_all(w.join("incA")).unwrap();
        fs::create_dir_all(w.join("incB")).unwrap();
        fs::create_dir_all(wr.join("spm-direct/SwiftPkg/objc")).unwrap();
        fs::write(
            w.join("m.m"),
            "#include <stdio.h>\nint f(void) { return 1; }\n",
        )
        .unwrap();
        fs::write(
            wr.join("spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h"),
            "enum E { E1 = 1 };\n",
        )
        .unwrap();
    }
    let mk_norm = |src_r: &Path, work_r: &Path| DepPathNormalizer {
        source_root: src_r.to_path_buf(),
        canon_source_root: fs::canonicalize(src_r).ok(),
        repo_root: None,
        canon_repo_root: None,
        work_root: Some(work_r.to_path_buf()),
        canon_work_root: fs::canonicalize(work_r).ok(),
        cache_dir: cas.clone(),
        canon_cache_dir: fs::canonicalize(&cas).ok(),
        global_cache_dir: None,
        canon_global_cache_dir: None,
        source_packages_dirs: Vec::new(),
        stable_roots: vec![PathBuf::from("/Xcode/MacOSX.sdk")],
        normalize_cache: RwLock::new(HashMap::new()),
        search_dir_cache: RwLock::new(HashMap::new()),
    };
    let n1 = mk_norm(&wt1, &work1);
    let n2 = mk_norm(&wt2, &work2);

    // `@direct-build/...` round-trips cleanly with work_root wired!
    let dep_h1 = work1.join("spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h");
    let tok = n1.normalize(&dep_h1, None).expect("must normalize");
    assert_eq!(
        tok,
        "@direct-build/spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h"
    );
    assert_eq!(
        n2.denormalize(&tok),
        Some(work2.join("spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h"))
    );

    let tc_dom = [7u8; 32];
    let flags = vec!["-O0".to_string()];
    let uh1 = vec![
        "-I".into(),
        wt1.join("incA").display().to_string(),
        "-I".into(),
        wt1.join("incB").display().to_string(),
        format!("-F{}", work1.join("spm-direct/SwiftPkg/objc").display()),
    ];
    let uh2_same = vec![
        "-I".into(),
        wt2.join("incA").display().to_string(),
        "-I".into(),
        wt2.join("incB").display().to_string(),
        format!("-F{}", work2.join("spm-direct/SwiftPkg/objc").display()),
    ];
    let uh2_swapped = vec![
        "-I".into(),
        wt2.join("incB").display().to_string(),
        "-I".into(),
        wt2.join("incA").display().to_string(),
        format!("-F{}", work2.join("spm-direct/SwiftPkg/objc").display()),
    ];

    let k1 = compute_c_perfile_base_key(
        &wt1.join("m.m"),
        &wt1,
        None,
        Some(&n1),
        &flags,
        &uh1,
        &tc_dom,
        &sc,
        None,
    )
    .unwrap();
    let k2_same = compute_c_perfile_base_key(
        &wt2.join("m.m"),
        &wt2,
        None,
        Some(&n2),
        &flags,
        &uh2_same,
        &tc_dom,
        &sc,
        None,
    )
    .unwrap();
    let k2_swapped = compute_c_perfile_base_key(
        &wt2.join("m.m"),
        &wt2,
        None,
        Some(&n2),
        &flags,
        &uh2_swapped,
        &tc_dom,
        &sc,
        None,
    )
    .unwrap();
    assert_eq!(
        k1, k2_same,
        "normalized -I/-F search dirs must stay identical across worktrees"
    );
    assert_ne!(
        k1, k2_swapped,
        "reordering -I search dirs MUST invalidate compute_c_perfile_base_key"
    );
}

#[test]
fn normalize_flag_arg_stabilizes_worktree_and_cache_paths_for_swift_env_keys() {
    let td = tempfile::tempdir().unwrap();
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    let work1 = td.path().join("work1/direct-build");
    let work2 = td.path().join("work2/direct-build");
    let cas = td.path().join("cas");
    let sp1 = td.path().join("dd1/SourcePackages");
    let sp2 = td.path().join("dd2/SourcePackages");
    for d in [
        wt1.join("App"),
        wt2.join("App"),
        work1.join("target-core/gen"),
        work2.join("target-core/gen"),
        cas.join("host-macros/abc"),
        sp1.join("checkouts/PkgA/include"),
        sp2.join("checkouts/PkgA/include"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    let mk_norm = |src_r: &Path, work_r: &Path, sp: &Path| DepPathNormalizer {
        source_root: src_r.to_path_buf(),
        canon_source_root: fs::canonicalize(src_r).ok(),
        repo_root: Some(src_r.to_path_buf()),
        canon_repo_root: fs::canonicalize(src_r).ok(),
        work_root: Some(work_r.to_path_buf()),
        canon_work_root: fs::canonicalize(work_r).ok(),
        cache_dir: cas.clone(),
        canon_cache_dir: fs::canonicalize(&cas).ok(),
        global_cache_dir: None,
        canon_global_cache_dir: None,
        source_packages_dirs: vec![(sp.to_path_buf(), fs::canonicalize(sp).ok())],
        stable_roots: vec![PathBuf::from("/Xcode/iPhoneSimulator.sdk")],
        normalize_cache: RwLock::new(HashMap::new()),
        search_dir_cache: RwLock::new(HashMap::new()),
    };
    let n1 = mk_norm(&wt1, &work1, &sp1);
    let n2 = mk_norm(&wt2, &work2, &sp2);

    let pairs = [
        (
            format!("-I{}", work1.join("target-core/gen").display()),
            format!("-I{}", work2.join("target-core/gen").display()),
        ),
        (
            format!("-F{}", work1.join("target-core/gen").display()),
            format!("-F{}", work2.join("target-core/gen").display()),
        ),
        (
            format!(
                "-fmodule-map-file={}",
                sp1.join("checkouts/PkgA/include/module.modulemap")
                    .display()
            ),
            format!(
                "-fmodule-map-file={}",
                sp2.join("checkouts/PkgA/include/module.modulemap")
                    .display()
            ),
        ),
        (
            format!("{}#MyMacro", cas.join("host-macros/abc/MyMacro").display()),
            format!("{}#MyMacro", cas.join("host-macros/abc/MyMacro").display()),
        ),
        (
            wt1.join("App/Bridge.h").display().to_string(),
            wt2.join("App/Bridge.h").display().to_string(),
        ),
    ];
    for (a1, a2) in pairs {
        assert_eq!(
            n1.normalize_flag_arg(&a1),
            n2.normalize_flag_arg(&a2),
            "flag normalization must match across worktrees for {a1} vs {a2}"
        );
    }
}

#[test]
fn swift_perfile_cas_deduplicates_ext_deps_blobs_and_restores_across_fresh_memo() {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("wt1");
    let cas_dir = td.path().join("cas");
    fs::create_dir_all(src_root.join("Sources")).unwrap();
    let hdr = src_root.join("Sources/Bridge.h");
    fs::write(&hdr, "#define VERSION 1\n").unwrap();
    let swift_src = src_root.join("Sources/Foo.swift");
    fs::write(&swift_src, "public let x = 1\n").unwrap();
    let obj = td.path().join("Foo.o");
    fs::write(&obj, b"FAKE-OBJ-BYTES").unwrap();
    let dep_d = td.path().join("Foo.d");
    fs::write(
        &dep_d,
        format!(
            "Foo.o : {} {} /Xcode/iPhoneSimulator.sdk/usr/include/stdio.h\n",
            swift_src.display(),
            hdr.display()
        ),
    )
    .unwrap();

    let norm = DepPathNormalizer {
        source_root: src_root.clone(),
        canon_source_root: fs::canonicalize(&src_root).ok(),
        repo_root: None,
        canon_repo_root: None,
        work_root: None,
        canon_work_root: None,
        cache_dir: cas_dir.clone(),
        canon_cache_dir: fs::canonicalize(&cas_dir).ok(),
        global_cache_dir: None,
        canon_global_cache_dir: None,
        source_packages_dirs: Vec::new(),
        stable_roots: vec![PathBuf::from("/Xcode/iPhoneSimulator.sdk")],
        normalize_cache: RwLock::new(HashMap::new()),
        search_dir_cache: RwLock::new(HashMap::new()),
    };
    let stat_cache = StatHashCache::load(&cas_dir);
    let own = collect_own_swift_path_set(std::slice::from_ref(&swift_src));
    let env1 = SwiftPerFileEnv {
        target_env_key: [7u8; 32],
        intra_module_iface_digest: [9u8; 32],
        parsed_abi: None,
        supplement_digest: None,
        enable_testing: true,
        uses_appintents: false,
        normalizer: &norm,
        own_swift_files: own.clone(),
        tracked_swiftmodule_dirs: BTreeSet::new(),
        cache_dir: &cas_dir,
        global_cache_dir: None,
        stat_cache: &stat_cache,
        memo: SwiftPerFileMemo::default(),
    };
    env1.ensure_storage_dirs();
    record_swift_perfile_cas(
        &env1,
        "Sources/Foo.swift",
        "deadbeef",
        &obj,
        None,
        &dep_d,
        None,
        Some(&src_root),
        PublishMeta::default(),
    )
    .unwrap();

    // Confirm `iface/*.json` stores compact `ext_deps_ref` instead of inlining `ext_deps`.
    let iface_files: Vec<PathBuf> = fs::read_dir(cas_dir.join("perfile-swift/iface"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(iface_files.len(), 1);
    let iface_raw = fs::read_to_string(&iface_files[0]).unwrap();
    assert!(
        iface_raw.contains("ext_deps_ref") && !iface_raw.contains("Bridge.h"),
        "Tier-1 manifest should reference deduplicated ext-deps blob: {iface_raw}"
    );

    // Lookup with a brand-new `SwiftPerFileMemo` must hit and restore `.o`.
    let env2 = SwiftPerFileEnv {
        target_env_key: [7u8; 32],
        intra_module_iface_digest: [9u8; 32],
        parsed_abi: None,
        supplement_digest: None,
        enable_testing: true,
        uses_appintents: false,
        normalizer: &norm,
        own_swift_files: own,
        tracked_swiftmodule_dirs: BTreeSet::new(),
        cache_dir: &cas_dir,
        global_cache_dir: None,
        stat_cache: &stat_cache,
        memo: SwiftPerFileMemo::default(),
    };
    let restored = td.path().join("restored/Foo.o");
    let counters = CasCounters::default();
    let hit = lookup_swift_perfile_cas(
        &env2,
        "Sources/Foo.swift",
        "deadbeef",
        &restored,
        None,
        &counters,
    )
    .unwrap();
    assert!(hit, "fresh-memo lookup must restore .o via ext_deps_ref");
    assert_eq!(fs::read(&restored).unwrap(), b"FAKE-OBJ-BYTES");
}
