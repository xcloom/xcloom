//! Staged dependency directories under `inc-mm/` and `inc-deps/` are reused only while they are
//! still complete: `.ready` alone is not trusted.
//!
//! The first two tests replay a reused macOS build VM where every build after
//! the first failed with `module map file '<target>/inc-mm/<key>/000/module.modulemap' not
//! found`: build N staged slot `000` as a symlink to
//! `dd/SourcePackages/checkouts/GRDB.swift/...`; before build N+1 the worker purged
//! `dd/SourcePackages` and restored the checkouts at `dd/SourcePackages.xcloom-checkouts`.
//! Both roots normalize to the same `@spm-checkouts/...` key, so build N+1 found the same
//! directory with `.ready` and a dangling `000`.

use super::*;
use crate::direct_macos::action_plan::lower_swiftc_args_to_frontend_args;
use crate::direct_macos::keys::CasCounters;
use crate::direct_macos::swift_compile::cache_state::compute_target_env_key;
use crate::direct_macos::tests::synthetic_test_toolchain;
use crate::direct_macos::toolchain::LlvmLtoMode;
use crate::direct_macos::variant::{contains_vfsoverlay_arg, BuildVariant, DevLayout};
use crate::pbxproj_build::PbxSourceFile;

const MODULEMAP: &str =
    "module GRDBSQLite [system] {\n  header \"shim.h\"\n  link \"sqlite3\"\n  export *\n}\n";
const SQLITE_PKG: &str = "checkouts/GRDB.swift/Sources/GRDBSQLite";

/// A SwiftPM checkout root holding GRDB's system-library modulemap and its header; returns the
/// modulemap path.
fn checkout(sp_root: &Path) -> PathBuf {
    let dir = sp_root.join(SQLITE_PKG);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("shim.h"), "#include <sqlite3.h>\n").unwrap();
    let mm = dir.join("module.modulemap");
    fs::write(&mm, MODULEMAP).unwrap();
    mm
}

fn slot_links_to(slot_dir: &Path, want: &Path) {
    let slot = slot_dir.join("000");
    assert_eq!(fs::read_link(&slot).unwrap(), want, "000 points elsewhere");
    let text = fs::read_to_string(slot.join("module.modulemap"))
        .expect("module.modulemap must resolve through 000");
    assert_eq!(text, MODULEMAP);
    assert!(
        slot.join("shim.h").is_file(),
        "headers next to it resolve too"
    );
}

/// Why the staged directory is reused at all: the two checkout roots a reused VM switches
/// between normalize to the same key component.
#[test]
fn both_checkout_roots_normalize_to_one_inc_mm_key() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let work_root = dd.join("direct-build");
    let cache = td.path().join("cache");
    let src = td.path().join("src");
    for d in [&work_root, &cache, &src] {
        fs::create_dir_all(d).unwrap();
    }
    let tc = synthetic_test_toolchain(td.path(), None);
    let mc = td.path().join("ModuleCache");
    let resolved = checkout(&dd.join("SourcePackages"));
    let restored = checkout(&dd.join("SourcePackages.xcloom-checkouts"));
    let build_n = DepPathNormalizer::new(&src, None, Some(&work_root), &cache, &tc, &mc);
    let build_n1 = DepPathNormalizer::new(&src, None, Some(&work_root), &cache, &tc, &mc)
        .with_source_packages_dirs(&[dd.join("SourcePackages.xcloom-checkouts")]);
    let a = build_n.normalize_search_dir(resolved.parent().unwrap());
    let b = build_n1.normalize_search_dir(restored.parent().unwrap());
    assert_eq!(a, "@spm-checkouts/GRDB.swift/Sources/GRDBSQLite");
    assert_eq!(a, b);
}

#[test]
fn a_reused_vm_build_repoints_slots_at_the_restored_checkouts() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let slot_dir = dd.join("direct-build/targets/Debug-iphonesimulator/Ebba/inc-mm/735826b1");

    // Build N: checkouts resolved into `dd/SourcePackages`.
    let resolved = checkout(&dd.join("SourcePackages"));
    let specs = [(0usize, "module.modulemap".to_string(), &resolved, false)];
    stage_mm_slots(&slot_dir, &specs).unwrap();
    slot_links_to(&slot_dir, resolved.parent().unwrap());

    // Reused VM: the purge removes `dd/SourcePackages`; the checkouts snapshot is restored at
    // `dd/SourcePackages.xcloom-checkouts`. `dd/` with `inc-mm/<key>/.ready` is kept.
    fs::remove_dir_all(dd.join("SourcePackages")).unwrap();
    assert!(slot_dir.join(".ready").is_file());
    assert!(
        !slot_dir.join("000/module.modulemap").exists(),
        "000 dangles now"
    );
    let restored = checkout(&dd.join("SourcePackages.xcloom-checkouts"));

    // Build N+1: same key, so the same directory. It must be repointed.
    let specs = [(0usize, "module.modulemap".to_string(), &restored, false)];
    stage_mm_slots(&slot_dir, &specs).unwrap();
    slot_links_to(&slot_dir, restored.parent().unwrap());

    // Build N+2 with nothing changed keeps the directory as it is.
    let before = fs::symlink_metadata(slot_dir.join("000"))
        .unwrap()
        .modified()
        .unwrap();
    stage_mm_slots(&slot_dir, &specs).unwrap();
    let after = fs::symlink_metadata(slot_dir.join("000"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(before, after, "a current directory is not rebuilt");
    let leftovers: Vec<_> = fs::read_dir(slot_dir.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.starts_with(".stage-") || n.starts_with(".stale-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// A slot whose old target still exists is worse than a dangling one: the compiler would read
/// another worktree's (or an older checkout's) modulemap and headers without an error.
#[test]
fn a_slot_naming_an_older_checkout_that_still_exists_is_repointed() {
    let td = tempfile::tempdir().unwrap();
    let slot_dir = td.path().join("target/inc-mm/k");
    let old = checkout(&td.path().join("worktree-a/SourcePackages"));
    let new = checkout(&td.path().join("worktree-b/SourcePackages"));
    stage_mm_slots(&slot_dir, &[(0, "module.modulemap".into(), &old, false)]).unwrap();
    stage_mm_slots(&slot_dir, &[(0, "module.modulemap".into(), &new, false)]).unwrap();
    slot_links_to(&slot_dir, new.parent().unwrap());
}

/// Copied slots, `static-*` modulemap copies and `inc-deps` bundles are rebuilt when a file in
/// them is gone, and a slot that should be a copy but is a link (or the reverse) is replaced.
#[test]
fn incomplete_copies_are_rebuilt_whatever_ready_says() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let synth = checkout(&td.path().join("direct-build/gen"));

    let slot_dir = cache.join("inc-mm/copied");
    let copied = [(0usize, "module.modulemap".to_string(), &synth, true)];
    stage_mm_slots(&slot_dir, &copied).unwrap();
    fs::remove_file(slot_dir.join("000/module.modulemap")).unwrap();
    stage_mm_slots(&slot_dir, &copied).unwrap();
    assert_eq!(
        fs::read_to_string(slot_dir.join("000/module.modulemap")).unwrap(),
        MODULEMAP
    );
    // The same modulemap now staged as a link: the copied directory is replaced by a link.
    stage_mm_slots(&slot_dir, &[(0, "module.modulemap".into(), &synth, false)]).unwrap();
    slot_links_to(&slot_dir, synth.parent().unwrap());

    let static_dir = stage_static_mm_dir(&cache, "abc", "module.modulemap", &synth).unwrap();
    assert_eq!(static_dir, cache.join("inc-mm/static-abc"));
    fs::remove_file(static_dir.join("module.modulemap")).unwrap();
    assert!(static_dir.join(".ready").is_file());
    stage_static_mm_dir(&cache, "abc", "module.modulemap", &synth).unwrap();
    assert!(static_dir.join("module.modulemap").is_file());
    assert!(static_dir.join("shim.h").is_file());

    let smod = td.path().join("Products/Dep.swiftmodule");
    fs::create_dir_all(&smod).unwrap();
    fs::write(smod.join("Dep.swiftmodule"), b"module").unwrap();
    let stat = StatHashCache::load(&cache);
    let deps = [("Dep".to_string(), smod.clone(), None)];
    let staged = stage_dep_swiftmodules(&deps, &[], &cache, &stat).unwrap();
    let bundle = staged.staged_inc_deps_dir.unwrap();
    fs::remove_file(bundle.join("Dep.swiftmodule")).unwrap();
    let again = stage_dep_swiftmodules(&deps, &[], &cache, &stat).unwrap();
    assert_eq!(again.staged_inc_deps_dir.as_deref(), Some(bundle.as_path()));
    assert_eq!(fs::read(bundle.join("Dep.swiftmodule")).unwrap(), b"module");

    // When a promoted module framework exists in `dep_framework_dirs`, `stage_dep_swiftmodules`
    // must keep hashing `<Mod>.swiftmodule` in `new_dep_hashes` while omitting it from `-I` so
    // `swiftc` imports it as a framework module via `-F` and emits `LC_LINKER_OPTION`.
    let fw_parent = td.path().join("PromotedModuleFrameworks/Dep");
    fs::create_dir_all(fw_parent.join("Dep.framework/Modules/Dep.swiftmodule")).unwrap();
    let fw_staged =
        stage_dep_swiftmodules(&deps, std::slice::from_ref(&fw_parent), &cache, &stat).unwrap();
    assert!(fw_staged.new_dep_hashes.contains_key("Dep.swiftmodule"));
    assert!(
        fw_staged.staged_inc_deps_dir.is_none() && fw_staged.dep_search_args.is_empty(),
        "framework-provided swiftmodule must not be shadowed via -I: {:?}",
        fw_staged.dep_search_args
    );
}

/// A failed fill leaves the existing directory and no stage behind.
#[test]
fn a_failed_fill_changes_nothing() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("inc-mm/k");
    ensure_staged_dir(
        &dir,
        |_| true,
        |stage| Ok(fs::write(stage.join("a"), b"1")?),
    )
    .unwrap();
    let err = ensure_staged_dir(&dir, |_| false, |_| Err(anyhow::anyhow!("source vanished")))
        .unwrap_err();
    assert!(err.to_string().contains("source vanished"));
    assert_eq!(fs::read(dir.join("a")).unwrap(), b"1");
    let leftovers: Vec<_> = fs::read_dir(td.path().join("inc-mm"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".stage-") || n.starts_with(".stale-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn assemble_base_flags_emits_swift_cxx_hardening_and_isolates_swift_cas_keys() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    let mc = td.path().join("mc");
    for d in [&src, &work, &cache, &mc] {
        fs::create_dir_all(d).unwrap();
    }
    let swift_file = src.join("App.swift");
    fs::write(&swift_file, "public func f() -> Int { 1 }\n").unwrap();
    let pbx_src = PbxSourceFile {
        path: swift_file.clone(),
        language: crate::pbxproj_build::SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    };
    let tc = synthetic_test_toolchain(td.path(), None);
    let tc_domain = [0x42u8; 32];
    let stat_cache = StatHashCache::load(&cache);
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache,
        global_cache_dir: None,
        shared_module_cache: &mc,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let build_flags_and_key = |pairs: &[(&str, &str)]| -> (Vec<String>, String) {
        let tgt = crate::direct_macos::eligibility::tests::target(pairs);
        let swift_files = [&pbx_src];
        let spec = SwiftTargetCompileSpec {
            target: &tgt,
            swift_files: &swift_files,
            extra_generated_swift: &[],
            source_root: &src,
            target_work_dir: &work,
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            emit_module: false,
            objc_header_name: None,
            effective_header_dirs: &[],
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            dep_framework_dirs: &[],
            underlying_framework_dir: None,
            resolved_xcframeworks: &[],
            host_plugin_flags: &[],
            target_macro_plugins: &[],
            extra_c_defs: &[],
            jobs_override: None,
            budget_tier: 1,
            has_recompiled_abi_pruned_dep: false,
        };
        let cctx = SwiftCompileContext {
            spec: &spec,
            ctx: &ctx,
            is_unit_test: false,
            is_debug_onone: true,
            llvm_lto: LlvmLtoMode::Off,
            enable_testing: true,
            app_ext_api_only: false,
            effective_bridging_header: None,
        };
        let flags = assemble_base_flags(&cctx, "-Onone".into(), false, false).unwrap();
        let (key, _) = compute_swift_target_cache_key_fast(
            &SwiftKeyInputs {
                tag: b"test-swift-hardening\0",
                source_root: &src,
                flags: &flags,
                application_extension_api_only: false,
                llvm_lto: LlvmLtoMode::Off,
                objc_header_name: None,
                macro_digests: &[],
                bridging_header: None,
                dep_swiftmodules: &[],
                dep_modulemaps: &[],
                header_dirs: &[],
                swift_files: std::slice::from_ref(&swift_file),
                underlying_module_digest: None,
                dep_frameworks_digest: None,
                xcframework_digests: &[],
            },
            None,
            &ctx,
        )
        .unwrap();
        (flags, key)
    };

    let (base_flags, base_key) = build_flags_and_key(&[]);
    assert!(
        !base_flags
            .iter()
            .any(|f| f.contains("_LIBCPP_HARDENING_MODE")),
        "unset opt + ES=NO must omit hardening flag: {base_flags:?}"
    );

    let (es_flags, es_key) = build_flags_and_key(&[
        ("ENABLE_ENHANCED_SECURITY", "YES"),
        ("OTHER_SWIFT_FLAGS", "-DUSER_AFTER_HARDENING"),
    ]);
    let xcc_pos = es_flags
        .windows(2)
        .position(|w| {
            w[0] == "-Xcc" && w[1] == "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST"
        })
        .unwrap_or_else(|| panic!("pure Swift ES=YES missing -Xcc fast hardening: {es_flags:?}"));
    let other_pos = es_flags
        .iter()
        .position(|f| f == "-DUSER_AFTER_HARDENING")
        .unwrap();
    assert!(
        xcc_pos < other_pos,
        "Swift hardening flags must precede OTHER_SWIFT_FLAGS: {es_flags:?}"
    );
    assert_ne!(
        es_key, base_key,
        "Swift hardening must isolate Swift CAS key"
    );
    // `lower_swiftc_args_to_frontend_args` must keep `-Xcc -D_LIBCPP_HARDENING_MODE=...` intact for two-pass frontend.
    let fe_args = lower_swiftc_args_to_frontend_args(&es_flags);
    assert!(
        fe_args.windows(2).any(|w| {
            w[0] == "-Xcc" && w[1] == "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST"
        }),
        "swift-frontend args must preserve -Xcc hardening pair: {fe_args:?}"
    );

    // Pure Swift Debug `-O0` emits `_DEBUG`; explicit `SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING=none`
    // overrides `CLANG_CXX_STANDARD_LIBRARY_HARDENING=fast`; `objcxx` interop also receives it.
    let (opt0_flags, opt0_key) = build_flags_and_key(&[("GCC_OPTIMIZATION_LEVEL", "0")]);
    assert!(opt0_flags.windows(2).any(|w| {
        w[0] == "-Xcc" && w[1] == "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG"
    }));
    assert_ne!(opt0_key, es_key);

    let (override_flags, _) = build_flags_and_key(&[
        ("SWIFT_OBJC_INTEROP_MODE", "objcxx"),
        ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast"),
        ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "none"),
    ]);
    assert!(override_flags
        .iter()
        .any(|f| f == "-cxx-interoperability-mode=default"));
    assert!(override_flags.windows(2).any(|w| {
        w[0] == "-Xcc" && w[1] == "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE"
    }));
}

#[test]
fn source_tags_vfs_overlay_stays_out_of_base_flags_and_keys_virtual_shadow_first() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    let work_plain = td.path().join("work-plain");
    let work_tagged = td.path().join("work-tagged");
    let cache = td.path().join("cache");
    let mc = td.path().join("mc");
    for d in [&src, &work_plain, &work_tagged, &cache, &mc] {
        fs::create_dir_all(d).unwrap();
    }
    let card_swift = src.join("Card.swift");
    let model_swift = src.join("Model.swift");
    fs::write(
        &card_swift,
        "import SwiftUI\nstruct Card: View {\n    var body: some View {\n        Text(\"hi\")\n    }\n}\n",
    )
    .unwrap();
    fs::write(&model_swift, "struct Model { let value = 42 }\n").unwrap();

    let pbx_card = PbxSourceFile {
        path: card_swift.clone(),
        language: crate::pbxproj_build::SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    };
    let pbx_model = PbxSourceFile {
        path: model_swift.clone(),
        language: crate::pbxproj_build::SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    };
    let swift_files = [&pbx_card, &pbx_model];
    let tc = synthetic_test_toolchain(td.path(), None);
    let tc_domain = [0x55u8; 32];
    let stat_cache = StatHashCache::load(&cache);
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let tgt = crate::direct_macos::eligibility::tests::target(&[]);

    let run_prepare = |variant: BuildVariant, target_work_dir: &Path| {
        let mut counters = CasCounters::default();
        counters.variant = variant;
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: Some(&tc_domain),
            cache_dir: &cache,
            global_cache_dir: None,
            shared_module_cache: &mc,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_dir_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let spec = SwiftTargetCompileSpec {
            target: &tgt,
            swift_files: &swift_files,
            extra_generated_swift: &[],
            source_root: &src,
            target_work_dir,
            triple: "arm64-apple-ios18.0-simulator",
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            emit_module: false,
            objc_header_name: None,
            effective_header_dirs: &[],
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            dep_framework_dirs: &[],
            underlying_framework_dir: None,
            resolved_xcframeworks: &[],
            host_plugin_flags: &[],
            target_macro_plugins: &[],
            extra_c_defs: &[],
            jobs_override: None,
            budget_tier: 1,
            has_recompiled_abi_pruned_dep: false,
        };
        let (cctx, inputs) = prepare_swift_inputs(&spec, &ctx).unwrap();
        let workdir = prepare_swift_workdir(&cctx, &inputs).unwrap();
        let norm = workdir.normalizer.as_ref().unwrap();
        let env_key = compute_target_env_key(&cctx, &inputs, norm).unwrap();
        (inputs, workdir, env_key)
    };

    let (plain_in, plain_wd, plain_env) = run_prepare(BuildVariant::plain(), &work_plain);
    let (tagged_in, tagged_wd, tagged_env) = run_prepare(
        BuildVariant {
            source_tags: true,
            hot_ready: false,
            dev_layout: DevLayout::SingleBinary,
        },
        &work_tagged,
    );

    // Rule 3 (BSP isolation): base_flags MUST NEVER contain -vfsoverlay even when active.
    assert!(!contains_vfsoverlay_arg(&plain_in.base_flags));
    assert!(!contains_vfsoverlay_arg(&tagged_in.base_flags));
    assert_eq!(plain_in.base_flags, tagged_in.base_flags);
    assert!(plain_wd.vfs_overlay_path.is_none());
    let overlay_path = tagged_wd
        .vfs_overlay_path
        .as_ref()
        .expect("source_tags target must emit a content-addressed VFS overlay");
    assert!(overlay_path.is_file());

    // Rule 2: whole-target key and Card.swift digest reflect transformed bytes, while unmodified
    // sibling Model.swift keeps identical content digest and identical target_env_key for shared
    // per-file `.o` CAS across variants.
    assert_ne!(plain_in.whole_key, tagged_in.whole_key);
    assert_eq!(plain_env, tagged_env);
    let card_idx = plain_in
        .swift_paths_sorted
        .iter()
        .position(|(r, _)| r == "Card.swift")
        .unwrap();
    let model_idx = plain_in
        .swift_paths_sorted
        .iter()
        .position(|(r, _)| r == "Model.swift")
        .unwrap();
    assert_ne!(
        plain_in.swift_file_digests[card_idx],
        tagged_in.swift_file_digests[card_idx]
    );
    assert_eq!(
        plain_in.swift_file_digests[model_idx],
        tagged_in.swift_file_digests[model_idx]
    );
}

#[test]
fn swift_cache_key_and_action_key_breakdown_track_every_shared_input_in_lockstep() {
    struct MutationCase<'a> {
        swift_src: &'a str,
        other_swift_flags: &'a str,
        swift_compilation_mode: &'a str,
        app_ext_api_only: &'a str,
        swift_lto: &'a str,
        build_for_distribution: &'a str,
        emit_module: bool,
        objc_header_name: Option<&'a str>,
        extra_c_def: &'a str,
        bridging_hdr: &'a str,
        header_contents: &'a str,
        dep_modulemap: &'a str,
        dep_swiftmodule_abi: [u8; 32],
        tc_domain: [u8; 32],
        cocoapods_digest: [u8; 32],
    }

    let base = MutationCase {
        swift_src: "public func answer() -> Int { 1 }\n",
        other_swift_flags: "-DFEATURE_BASE",
        swift_compilation_mode: "singlefile",
        app_ext_api_only: "NO",
        swift_lto: "",
        build_for_distribution: "NO",
        emit_module: false,
        objc_header_name: None,
        extra_c_def: "-DEXTRA_C=1",
        bridging_hdr: "#define BRIDGE_VER 1\n",
        header_contents: "#define HDR_VER 1\n",
        dep_modulemap: "module DepC {\n  header \"dep.h\"\n  export *\n}\n",
        dep_swiftmodule_abi: [0x11u8; 32],
        tc_domain: [0x42u8; 32],
        cocoapods_digest: [0x77u8; 32],
    };

    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    let hdr_dir = src.join("include");
    let dep_smod_dir = td.path().join("deps/CoreKit.swiftmodule");
    let dep_mm_dir = td.path().join("deps/DepC");
    let work = td.path().join("work/targets/Debug-iphonesimulator/App");
    let cache = td.path().join("cache");
    let mc = td.path().join("mc");
    for d in [
        &src,
        &hdr_dir,
        &dep_smod_dir,
        &dep_mm_dir,
        &work,
        &cache,
        &mc,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    let swift_file = src.join("App.swift");
    let swift_file_2 = src.join("Model.swift");
    fs::write(&swift_file_2, "public struct Model { public init() {} }\n").unwrap();
    let bridging_path = src.join("App-Bridging-Header.h");
    let header_path = hdr_dir.join("Helper.h");
    let dep_mm_path = dep_mm_dir.join("module.modulemap");
    fs::write(dep_mm_dir.join("dep.h"), "int dep_fn(void);\n").unwrap();
    let tc = synthetic_test_toolchain(td.path(), None);

    let eval = |case: &MutationCase<'_>| -> (String, ActionKeyBreakdown) {
        fs::write(&swift_file, case.swift_src).unwrap();
        fs::write(&bridging_path, case.bridging_hdr).unwrap();
        fs::write(&header_path, case.header_contents).unwrap();
        fs::write(&dep_mm_path, case.dep_modulemap).unwrap();

        let pbx_src = PbxSourceFile {
            path: swift_file.clone(),
            language: crate::pbxproj_build::SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        };
        let pbx_src_2 = PbxSourceFile {
            path: swift_file_2.clone(),
            language: crate::pbxproj_build::SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        };
        let mut settings = vec![
            ("OTHER_SWIFT_FLAGS", case.other_swift_flags),
            ("SWIFT_COMPILATION_MODE", case.swift_compilation_mode),
            ("APPLICATION_EXTENSION_API_ONLY", case.app_ext_api_only),
            (
                "BUILD_LIBRARY_FOR_DISTRIBUTION",
                case.build_for_distribution,
            ),
        ];
        if !case.swift_lto.is_empty() {
            settings.push(("SWIFT_LTO", case.swift_lto));
        }
        let mut tgt = crate::direct_macos::eligibility::tests::target(&settings);
        tgt.bridging_header = Some(bridging_path.clone());

        let stat_cache = StatHashCache::in_memory();
        let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: Some(&case.tc_domain),
            cache_dir: &cache,
            global_cache_dir: None,
            shared_module_cache: &mc,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_dir_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: Some(case.cocoapods_digest),
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let swift_files = [&pbx_src, &pbx_src_2];
        let hdr_dirs = [hdr_dir.clone()];
        let dep_smods = [(
            "CoreKit".to_string(),
            dep_smod_dir.clone(),
            Some(case.dep_swiftmodule_abi),
        )];
        let dep_mms = [dep_mm_path.clone()];
        let extra_c_defs = [case.extra_c_def.to_string()];
        let spec = SwiftTargetCompileSpec {
            target: &tgt,
            swift_files: &swift_files,
            extra_generated_swift: &[],
            source_root: &src,
            target_work_dir: &work,
            triple: "arm64-apple-ios18.0-simulator",
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            emit_module: case.emit_module,
            objc_header_name: case.objc_header_name,
            effective_header_dirs: &hdr_dirs,
            dep_swiftmodules: &dep_smods,
            dep_modulemaps: &dep_mms,
            dep_framework_dirs: &[],
            underlying_framework_dir: None,
            resolved_xcframeworks: &[],
            host_plugin_flags: &[],
            target_macro_plugins: &[],
            extra_c_defs: &extra_c_defs,
            jobs_override: None,
            budget_tier: 1,
            has_recompiled_abi_pruned_dep: false,
        };
        let (cctx, inputs) = prepare_swift_inputs(&spec, &ctx).unwrap();
        let bd = build_swift_target_action_breakdown(
            &cctx,
            &inputs,
            ActionKind::SwiftFrontendEmitModule,
            None,
            ActionCacheOutcome::Miss,
        );
        assert_eq!(bd.digest, inputs.whole_key);
        (inputs.whole_key, bd)
    };

    let (base_key, base_bd) = eval(&base);
    let (repeat_key, repeat_bd) = eval(&base);
    assert_eq!(base_key, repeat_key);
    assert_eq!(base_bd, repeat_bd);

    // 1. Source content mutation -> whole_key + source_inputs["App.swift"] change in lockstep.
    let (k_src, bd_src) = eval(&MutationCase {
        swift_src: "public func answer() -> Int { 2 }\n",
        ..base
    });
    assert_ne!(k_src, base_key);
    assert_ne!(
        bd_src.source_inputs.get("App.swift"),
        base_bd.source_inputs.get("App.swift")
    );
    assert_eq!(bd_src.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_src.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_src.upstream_abi, base_bd.upstream_abi);

    // 2. Base Swift flag mutation -> whole_key + normalized_argv change in lockstep.
    let (k_flags, bd_flags) = eval(&MutationCase {
        other_swift_flags: "-DFEATURE_ALT",
        ..base
    });
    assert_ne!(k_flags, base_key);
    assert_ne!(bd_flags.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_flags.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_flags.source_inputs, base_bd.source_inputs);
    assert_eq!(bd_flags.upstream_abi, base_bd.upstream_abi);

    // 3. Extra C define flag mutation -> whole_key + normalized_argv change in lockstep.
    let (k_cdef, bd_cdef) = eval(&MutationCase {
        extra_c_def: "-DEXTRA_C=2",
        ..base
    });
    assert_ne!(k_cdef, base_key);
    assert_ne!(bd_cdef.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_cdef.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_cdef.source_inputs, base_bd.source_inputs);
    assert_eq!(bd_cdef.upstream_abi, base_bd.upstream_abi);

    // 4. Dependency swiftmodule ABI digest mutation -> whole_key + upstream_abi["dep_swiftmodule:CoreKit"].
    let (k_dep, bd_dep) = eval(&MutationCase {
        dep_swiftmodule_abi: [0x22u8; 32],
        ..base
    });
    assert_ne!(k_dep, base_key);
    assert_ne!(
        bd_dep.upstream_abi.get("dep_swiftmodule:CoreKit"),
        base_bd.upstream_abi.get("dep_swiftmodule:CoreKit")
    );
    assert_eq!(bd_dep.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_dep.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_dep.source_inputs, base_bd.source_inputs);

    // 5. Toolchain domain mutation -> whole_key + tool_ver change in lockstep.
    let (k_tc, bd_tc) = eval(&MutationCase {
        tc_domain: [0x43u8; 32],
        ..base
    });
    assert_ne!(k_tc, base_key);
    assert_ne!(bd_tc.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_tc.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_tc.source_inputs, base_bd.source_inputs);
    assert_eq!(bd_tc.upstream_abi, base_bd.upstream_abi);

    // 6. Bridging header mutation -> whole_key + upstream_abi["bridging_header"].
    let (k_bh, bd_bh) = eval(&MutationCase {
        bridging_hdr: "#define BRIDGE_VER 2\n",
        ..base
    });
    assert_ne!(k_bh, base_key);
    assert_ne!(
        bd_bh.upstream_abi.get("bridging_header"),
        base_bd.upstream_abi.get("bridging_header")
    );
    assert_eq!(bd_bh.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_bh.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_bh.source_inputs, base_bd.source_inputs);

    // 7. Header search dir mutation -> whole_key + upstream_abi["headers"] only.
    let (k_hdr, bd_hdr) = eval(&MutationCase {
        header_contents: "#define HDR_VER 2\n",
        ..base
    });
    assert_ne!(k_hdr, base_key);
    assert_ne!(
        bd_hdr.upstream_abi.get("headers"),
        base_bd.upstream_abi.get("headers")
    );
    assert_eq!(bd_hdr.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_hdr.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_hdr.source_inputs, base_bd.source_inputs);

    // 8. Dependency modulemap mutation -> whole_key + specific `dep_modulemap:*` entry only.
    let mm_key = base_bd
        .upstream_abi
        .keys()
        .find(|k| k.starts_with("dep_modulemap:"))
        .expect("base breakdown must record dep_modulemap:* entry")
        .clone();
    let (k_mm, bd_mm) = eval(&MutationCase {
        dep_modulemap: "module DepC {\n  header \"dep.h\"\n  link \"z\"\n  export *\n}\n",
        ..base
    });
    assert_ne!(k_mm, base_key);
    assert_ne!(
        bd_mm.upstream_abi.get(&mm_key),
        base_bd.upstream_abi.get(&mm_key)
    );
    assert_eq!(bd_mm.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_mm.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_mm.source_inputs, base_bd.source_inputs);

    // 9. CocoaPods state mutation -> whole_key + upstream_abi["cocoapods_state"] only.
    let (k_cp, bd_cp) = eval(&MutationCase {
        cocoapods_digest: [0x88u8; 32],
        ..base
    });
    assert_ne!(k_cp, base_key);
    assert_ne!(
        bd_cp.upstream_abi.get("cocoapods_state"),
        base_bd.upstream_abi.get("cocoapods_state")
    );
    assert_eq!(bd_cp.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_cp.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_cp.source_inputs, base_bd.source_inputs);

    // 10. SWIFT_COMPILATION_MODE mutation -> whole_key + normalized_argv change in lockstep.
    let (k_mode, bd_mode) = eval(&MutationCase {
        swift_compilation_mode: "wholemodule",
        ..base
    });
    assert_ne!(k_mode, base_key);
    assert_ne!(bd_mode.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_mode.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_mode.source_inputs, base_bd.source_inputs);
    assert_eq!(bd_mode.upstream_abi, base_bd.upstream_abi);

    // 11. APPLICATION_EXTENSION_API_ONLY mutation -> whole_key + normalized_argv change in lockstep.
    let (k_appex, bd_appex) = eval(&MutationCase {
        app_ext_api_only: "YES",
        ..base
    });
    assert_ne!(k_appex, base_key);
    assert_ne!(bd_appex.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_appex.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_appex.source_inputs, base_bd.source_inputs);
    assert_eq!(bd_appex.upstream_abi, base_bd.upstream_abi);

    // 12. SWIFT_LTO mutation -> whole_key + normalized_argv change in lockstep.
    let (k_lto, bd_lto) = eval(&MutationCase {
        swift_lto: "YES_THIN",
        ..base
    });
    assert_ne!(k_lto, base_key);
    assert_ne!(bd_lto.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_lto.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_lto.source_inputs, base_bd.source_inputs);
    assert_eq!(bd_lto.upstream_abi, base_bd.upstream_abi);

    // 13. objc_header_name mutation -> whole_key + normalized_argv change in lockstep.
    let (k_objc, bd_objc) = eval(&MutationCase {
        objc_header_name: Some("App-Swift.h"),
        ..base
    });
    assert_ne!(k_objc, base_key);
    assert_ne!(bd_objc.normalized_argv, base_bd.normalized_argv);
    assert_eq!(bd_objc.tool_ver, base_bd.tool_ver);
    assert_eq!(bd_objc.source_inputs, base_bd.source_inputs);
    assert_eq!(bd_objc.upstream_abi, base_bd.upstream_abi);

    // 14. BUILD_LIBRARY_FOR_DISTRIBUTION on an emitting framework target -> whole_key +
    // normalized_argv (`-emit-module-interface`) change in lockstep while unrelated fields stay fixed.
    let fw_base = MutationCase {
        emit_module: true,
        ..base
    };
    let (k_fw_base, bd_fw_base) = eval(&fw_base);
    let (k_fw_dist, bd_fw_dist) = eval(&MutationCase {
        build_for_distribution: "YES",
        ..fw_base
    });
    assert_ne!(k_fw_dist, k_fw_base);
    assert_ne!(bd_fw_dist.normalized_argv, bd_fw_base.normalized_argv);
    assert!(
        bd_fw_dist
            .normalized_argv
            .iter()
            .any(|a| a == "-emit-module-interface"),
        "expected -emit-module-interface in breakdown argv: {:?}",
        bd_fw_dist.normalized_argv
    );
    assert_eq!(bd_fw_dist.tool_ver, bd_fw_base.tool_ver);
    assert_eq!(bd_fw_dist.source_inputs, bd_fw_base.source_inputs);
    assert_eq!(bd_fw_dist.upstream_abi, bd_fw_base.upstream_abi);
}

/// Regression: when a build has both a local `direct-cas` and a shared `global-direct-cas`,
/// overlapped PBX targets (`pbx_overlap.rs`, where `cache_dir = global_cas`) and the main app
/// target (`app_build`, where `cache_dir = local_cas, global_cache_dir = Some(global_cas)`) MUST
/// stage synthesized `static-mod` modulemaps under the exact same canonical `global_cas/inc-mm/`
/// path so Clang never sees two distinct modulemap paths defining the same SwiftPM module.
#[test]
fn stage_dep_modulemaps_uses_canonical_global_cas_root_across_overlap_and_app_targets() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    let work = td.path().join("work");
    let target_work = work.join("targets/App");
    let local_cas = td.path().join("direct-cas");
    let global_cas = td.path().join("global-direct-cas");
    let mc = td.path().join("mc");
    let synth_dir = work.join("spm/Kingfisher/static-mod");
    for d in [&src, &target_work, &local_cas, &global_cas, &mc, &synth_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let synth_mm = synth_dir.join("module.modulemap");
    fs::write(
        &synth_mm,
        "module Kingfisher {\n  header \"Kingfisher-Swift.h\"\n  export *\n}\n",
    )
    .unwrap();
    fs::write(synth_dir.join("Kingfisher-Swift.h"), "// generated\n").unwrap();

    let tc = synthetic_test_toolchain(td.path(), None);
    let tc_domain = [0x11u8; 32];
    let stat_cache = StatHashCache::load(&local_cas);
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let target = crate::direct_macos::eligibility::tests::target(&[]);
    let dep_mms = vec![synth_mm];

    let run_stage = |cache_dir: &Path, global_cache_dir: Option<&Path>| -> Vec<String> {
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: Some(&tc_domain),
            cache_dir,
            global_cache_dir,
            shared_module_cache: &mc,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_dir_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let spec = SwiftTargetCompileSpec {
            target: &target,
            swift_files: &[],
            extra_generated_swift: &[],
            source_root: &src,
            target_work_dir: &target_work,
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: false,
            is_appex: false,
            emit_debug_info: false,
            emit_module: false,
            objc_header_name: None,
            effective_header_dirs: &[],
            dep_swiftmodules: &[],
            dep_modulemaps: &dep_mms,
            dep_framework_dirs: &[],
            underlying_framework_dir: None,
            resolved_xcframeworks: &[],
            host_plugin_flags: &[],
            target_macro_plugins: &[],
            extra_c_defs: &[],
            jobs_override: None,
            budget_tier: 1,
            has_recompiled_abi_pruned_dep: false,
        };
        let cctx = SwiftCompileContext {
            spec: &spec,
            ctx: &ctx,
            is_unit_test: false,
            is_debug_onone: false,
            llvm_lto: LlvmLtoMode::Off,
            enable_testing: false,
            app_ext_api_only: false,
            effective_bridging_header: None,
        };
        let norm = DepPathNormalizer::new(&src, Some(&src), Some(&work), cache_dir, &tc, &mc)
            .with_global_cache_dir(global_cache_dir);
        let mut hashes = BTreeMap::new();
        let mut args = Vec::new();
        stage_dep_modulemaps(
            &cctx,
            &SwiftIncState::default(),
            &work,
            &norm,
            &mut hashes,
            &mut args,
        )
        .unwrap();
        args
    };

    // Overlapped dependency (`BookPlayerKit`) vs main app (`BookPlayer`) with global CAS active:
    let overlap_args = run_stage(&global_cas, Some(&global_cas));
    let app_args = run_stage(&local_cas, Some(&global_cas));
    assert_eq!(
        app_args, overlap_args,
        "app and overlapped dependency must emit the exact same canonical global-direct-cas/inc-mm path"
    );
    assert!(
        app_args.iter().any(|a| a.starts_with(&format!(
            "-fmodule-map-file={}/inc-mm/static-",
            global_cas.display()
        ))),
        "expected global_cas/inc-mm/static- path, got: {app_args:?}"
    );

    // Untrusted PR mode (`global_cache_dir = None`): stays strictly isolated in `local_cas`.
    let untrusted_args = run_stage(&local_cas, None);
    assert!(
        untrusted_args.iter().any(|a| a.starts_with(&format!(
            "-fmodule-map-file={}/inc-mm/static-",
            local_cas.display()
        ))),
        "untrusted mode must keep inc-mm isolated inside local_cas: {untrusted_args:?}"
    );
}
