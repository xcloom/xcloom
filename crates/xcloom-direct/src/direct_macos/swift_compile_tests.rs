//! Characterization tests pinning `swift_compile` invariants across all exit paths:
//! - `on_stage1` fires at most once (and always on success) across whole-target CAS hit,
//!   CST incremental fast-path, two-pass Stage-1, and fallback `swiftc -c` finalize.
//! - `deferred_bg_cas` joins background leaf Stage-1 and commits `state.json` updates before
//!   archiving the whole-target `swift-2pass` CAS entry.
//! - Bridging PCH precompilation/reuse, `.wt` symlink stripping in CAS + re-attach in worktree.
//! - AppIntents `.swiftconstvalues` in two-pass and WMO fallback, plus missing-processor bail.
//! - Unit-test `unit_test_key_tag` checkout scoping and strict absence of `-file-prefix-map` /
//!   `-debug-prefix-map`.

use super::keys::SWIFT_2PASS_BUCKET;
use super::spm_build::{SpmInterfaceInfo, SpmTargetProfile};
use super::spm_target::{compile_single_spm_target_pipelined, SpmSingleTargetSpec};
use super::swift_compile::{
    compile_swift_target_direct, compile_swift_target_direct_with_callback, CompiledSwiftTargetOut,
    SwiftIncState, SwiftStage1Interface, SwiftTargetCompileSpec,
};
use super::toolchain::SpmBuildTuning;
use super::*;
use crate::pbxproj_build::{PbxSourceFile, ResolvedPbxTarget, SourceLanguage};
use plist::Dictionary;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(unix)]
const MOCK_SWIFT_FRONTEND_BODY: &str = r#"#!/bin/sh
set -eu
. "${0%.xcloom_body}.cfg"
printf '%s\n' "$*" >> "$LOG"

# Like a real compiler, fail on any Swift input (resolved from the compile cwd) that contains
# the marker in `$CTRL/reject_marker`.
if [ -f "$CTRL/reject_marker" ]; then
  marker=$(cat "$CTRL/reject_marker")
  for a in "$@"; do
    case "$a" in
      *.swift)
        if [ -f "$a" ] && grep -q "$marker" "$a"; then
          echo "$a:1:1: error: mock compiler rejects '$marker'" >&2
          exit 1
        fi
        ;;
    esac
  done
fi

mode=""
mod_name="MockMod"
out_single=""
abi_out=""
hdr_out=""
primaries=""
objs=""
deps=""
sdeps=""
consts=""

while [ $# -gt 0 ]; do
  case "$1" in
    -emit-pch) mode="pch"; shift ;;
    -emit-module) mode="s1"; shift ;;
    -c|-emit-bc) mode="c"; shift ;;
    -module-name) mod_name="$2"; shift 2 ;;
    -o)
      if [ -z "$out_single" ]; then out_single="$2"; fi
      objs="$objs|$2"
      shift 2
      ;;
    -emit-abi-descriptor-path) abi_out="$2"; shift 2 ;;
    -emit-objc-header-path) hdr_out="$2"; shift 2 ;;
    -primary-file) primaries="$primaries|$2"; shift 2 ;;
    -emit-dependencies-path) deps="$deps|$2"; shift 2 ;;
    -emit-reference-dependencies-path) sdeps="$sdeps|$2"; shift 2 ;;
    -emit-const-values-path) consts="$consts|$2"; shift 2 ;;
    *) shift ;;
  esac
done

mkfile() {
  p="$1"
  body="$2"
  d="${p%/*}"
  [ -d "$d" ] || mkdir -p "$d"
  printf '%s' "$body" > "$p"
}

case "$mode" in
  pch)
    mkfile "$out_single" "MOCK-PCH"
    ;;
  s1)
    if [ -f "$CTRL/fail_s1" ]; then
      echo "mock stage1 failure" >&2
      exit 1
    fi
    if [ -f "$CTRL/s1_warn" ]; then
      cat "$CTRL/s1_warn" >&2
    fi
    mkfile "$out_single" "MOCK-SWIFTMODULE-$mod_name"
    if [ -n "$abi_out" ]; then
      mkfile "$abi_out" "{\"ABIRoot\":{\"kind\":\"Root\",\"name\":\"$mod_name\",\"children\":[{\"kind\":\"Function\",\"name\":\"ping\",\"usr\":\"s:4Mock4pingSiyF\"}]},\"ConstValues\":[]}"
    fi
    if [ -n "$hdr_out" ]; then
      mkfile "$hdr_out" "// generated Swift header for $mod_name
"
    fi
    ;;
  c)
    OLDIFS="$IFS"
    IFS='|'
    if [ -n "$objs" ]; then
      set -- $objs
      shift
      i=1
      for o in "$@"; do
        mkfile "$o" "MOCK-OBJ-$i"
        i=$((i + 1))
      done
    fi
    # Pair each .d file with the matching primary file path so perfile CAS records real dep paths.
    if [ -n "$deps" ]; then
      p_rest="${primaries#|}"
      o_rest="${objs#|}"
      set -- $deps
      shift
      for d in "$@"; do
        p_cur="${p_rest%%|*}"
        p_rest="${p_rest#*|}"
        o_cur="${o_rest%%|*}"
        o_rest="${o_rest#*|}"
        mkfile "$d" "$o_cur : $p_cur
"
      done
    fi
    if [ -n "$sdeps" ]; then
      set -- $sdeps
      shift
      for sd in "$@"; do
        mkfile "$sd" "MOCK-SWIFTDEPS"
      done
    fi
    if [ -n "$consts" ]; then
      set -- $consts
      shift
      for cv in "$@"; do
        mkfile "$cv" "[]"
      done
    fi
    IFS="$OLDIFS"
    ;;
  *)
    echo "unexpected mock swift-frontend mode: $*" >&2
    exit 1
    ;;
esac
"#;

#[cfg(unix)]
const MOCK_SWIFTC_BODY: &str = r#"#!/bin/sh
set -eu
. "${0%.xcloom_body}.cfg"
printf '%s\n' "$*" >> "$LOG"

# Like a real compiler, fail on any Swift input (resolved from the compile cwd) that contains
# the marker in `$CTRL/reject_marker`.
if [ -f "$CTRL/reject_marker" ]; then
  marker=$(cat "$CTRL/reject_marker")
  for a in "$@"; do
    case "$a" in
      *.swift)
        if [ -f "$a" ] && grep -q "$marker" "$a"; then
          echo "$a:1:1: error: mock compiler rejects '$marker'" >&2
          exit 1
        fi
        ;;
    esac
  done
fi

out_obj=""
ofm=""
sm_out=""
hdr_out=""

while [ $# -gt 0 ]; do
  case "$1" in
    -o) out_obj="$2"; shift 2 ;;
    -output-file-map) ofm="$2"; shift 2 ;;
    -emit-module-path) sm_out="$2"; shift 2 ;;
    -emit-objc-header-path) hdr_out="$2"; shift 2 ;;
    *) shift ;;
  esac
done

mkfile() {
  p="$1"
  body="$2"
  d="${p%/*}"
  [ -d "$d" ] || mkdir -p "$d"
  printf '%s' "$body" > "$p"
}

if [ -n "$out_obj" ]; then
  mkfile "$out_obj" "MOCK-SWIFTC-OBJ"
fi
if [ -n "$ofm" ] && [ -f "$ofm" ]; then
  for p in $(tr '{},' '\n' < "$ofm" | sed -n 's/.*"object"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'); do
    mkfile "$p" "MOCK-SWIFTC-OFM-OBJ"
  done
  if [ ! -f "$CTRL/skip_consts" ]; then
    for p in $(tr '{},' '\n' < "$ofm" | sed -n 's/.*"const-values"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'); do
      mkfile "$p" "[]"
    done
  fi
fi
if [ -n "$sm_out" ]; then
  mkfile "$sm_out" "MOCK-SWIFTC-SWIFTMODULE"
fi
if [ -n "$hdr_out" ]; then
  mkfile "$hdr_out" "// mock swiftc header
"
fi
"#;

#[cfg(unix)]
fn install_mock_tool(
    body: &str,
    bin_path: &Path,
    log_path: Option<&Path>,
    ctrl_dir: Option<&Path>,
) {
    if let Some(parent) = bin_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    if let (Some(log), Some(ctrl)) = (log_path, ctrl_dir) {
        let mut cfg_path = bin_path.as_os_str().to_os_string();
        cfg_path.push(".cfg");
        let cfg = format!(
            "LOG={}\nCTRL={}\n",
            shell_quote(&log.to_string_lossy()),
            shell_quote(&ctrl.to_string_lossy()),
        );
        fs::write(PathBuf::from(cfg_path), cfg).unwrap();
    }
    xcloom_test_support::write_cached_stub_script(bin_path, body);
}

/// Fast POSIX-shell mock `swift-frontend` supporting `-emit-pch`, `-emit-module`, and `-c`.
/// Controlled via optional sentinel files in `ctrl_dir` (no sleeps, deterministic).
#[cfg(unix)]
fn install_mock_swift_frontend(bin_path: &Path, log_path: &Path, ctrl_dir: &Path) {
    install_mock_tool(
        MOCK_SWIFT_FRONTEND_BODY,
        bin_path,
        Some(log_path),
        Some(ctrl_dir),
    );
}

/// Fast POSIX-shell mock `swiftc` supporting `-o`, `-output-file-map`, `-emit-module-path`, and
/// `-emit-objc-header-path`.
#[cfg(unix)]
fn install_mock_swiftc(bin_path: &Path, log_path: &Path, ctrl_dir: &Path) {
    install_mock_tool(MOCK_SWIFTC_BODY, bin_path, Some(log_path), Some(ctrl_dir));
}

fn make_pbx_target(
    name: &str,
    product_type: &str,
    sources: Vec<PbxSourceFile>,
    bridging_header: Option<PathBuf>,
    build_settings: BTreeMap<String, String>,
) -> ResolvedPbxTarget {
    ResolvedPbxTarget {
        id: format!("T_{name}"),
        name: name.to_string(),
        product_name: name.to_string(),
        module_name: name.to_string(),
        product_type: product_type.to_string(),
        bundle_id: format!("com.example.{name}"),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: Some("17.0".into()),
        infoplist_file: None,
        info_plist_properties: Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header,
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
        build_settings,
        settings_diagnostics: Vec::new(),
    }
}

fn pbx_swift_file(path: PathBuf) -> PbxSourceFile {
    PbxSourceFile {
        path,
        language: SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    }
}

#[cfg(unix)]
fn build_mock_toolchain(
    root: &Path,
    with_frontend: bool,
    with_appintents: bool,
) -> (MacosDirectToolchain, PathBuf, PathBuf, PathBuf) {
    let bin_dir = root.join("mock-bin");
    let ctrl_dir = root.join("mock-ctrl");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&ctrl_dir).unwrap();

    let sf_log = root.join("sf.log");
    let sc_log = root.join("sc.log");
    fs::write(&sf_log, "").unwrap();
    fs::write(&sc_log, "").unwrap();

    let sf_bin = bin_dir.join("swift-frontend");
    let sc_bin = bin_dir.join("swiftc");
    install_mock_swift_frontend(&sf_bin, &sf_log, &ctrl_dir);
    install_mock_swiftc(&sc_bin, &sc_log, &ctrl_dir);

    let mut tc = super::tests::synthetic_test_toolchain(root, None);
    tc.swiftc_bin = sc_bin;
    tc.swift_frontend_bin = with_frontend.then_some(sf_bin);
    if with_appintents {
        let proc_bin = bin_dir.join("appintentsmetadataprocessor");
        install_mock_tool("#!/bin/sh\nexit 0\n", &proc_bin, None, None);
        tc.appintents_processor_bin = Some(proc_bin);
    }
    (tc, sf_log, sc_log, ctrl_dir)
}

#[cfg(unix)]
fn default_spec<'a>(
    target: &'a ResolvedPbxTarget,
    swift_files: &'a [&'a PbxSourceFile],
    source_root: &'a Path,
    target_work_dir: &'a Path,
) -> SwiftTargetCompileSpec<'a> {
    SwiftTargetCompileSpec {
        target,
        swift_files,
        extra_generated_swift: &[],
        source_root,
        target_work_dir,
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
        jobs_override: Some(2),
        budget_tier: 0,
        has_recompiled_abi_pruned_dep: false,
    }
}

#[cfg(unix)]
#[test]
fn on_stage1_fires_once_across_two_pass_cas_hit_cst_fast_path_and_swiftc_fallback() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    let work_dir = td.path().join("work/direct-build/DemoApp");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    let a_path = repo.join("A.swift");
    let b_path = repo.join("B.swift");
    fs::write(&a_path, "func alpha() -> Int { return 1 }\n").unwrap();
    fs::write(&b_path, "func beta() -> Int { return 10 }\n").unwrap();

    let srcs = vec![pbx_swift_file(a_path.clone()), pbx_swift_file(b_path)];
    let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
    let target = make_pbx_target(
        "DemoApp",
        "com.apple.product-type.application",
        srcs.clone(),
        None,
        BTreeMap::new(),
    );

    let (tc, sf_log, sc_log, ctrl_dir) = build_mock_toolchain(td.path(), true, false);
    let tc_domain = [0x11u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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

    // 1. Two-pass Stage-1 exit path (cold 2-file leaf target).
    let fires = Arc::new(AtomicUsize::new(0));
    let seen_recompiled = Arc::new(Mutex::new(Vec::new()));
    let f1 = Arc::clone(&fires);
    let r1 = Arc::clone(&seen_recompiled);
    let spec = default_spec(&target, &src_refs, &repo, &work_dir);
    let out1 = compile_swift_target_direct_with_callback(
        &spec,
        &ctx,
        Some(move |iface: SwiftStage1Interface| {
            f1.fetch_add(1, Ordering::SeqCst);
            r1.lock().unwrap().push(iface.recompiled_this_build);
        }),
    )
    .unwrap();
    counters.join_bg_cas();
    assert_eq!(out1.object_files.len(), 2);
    assert!(out1.recompiled_this_build);
    assert_eq!(
        fires.load(Ordering::SeqCst),
        1,
        "two-pass Stage-1 fires once"
    );
    assert_eq!(*seen_recompiled.lock().unwrap(), vec![true]);
    let sf1 = fs::read_to_string(&sf_log).unwrap();
    assert_eq!(sf1.matches("-emit-module").count(), 1, "{sf1}");
    assert!(fs::read_to_string(&sc_log).unwrap().is_empty());

    // 2. Whole-target CAS hit exit path (same inputs, clean work dir).
    fs::write(&sf_log, "").unwrap();
    let work_hit = td.path().join("work/direct-build/DemoApp-hit");
    let spec_hit = default_spec(&target, &src_refs, &repo, &work_hit);
    let fires_hit = Arc::new(AtomicUsize::new(0));
    let seen_hit = Arc::new(Mutex::new(Vec::new()));
    let f2 = Arc::clone(&fires_hit);
    let r2 = Arc::clone(&seen_hit);
    let out2 = compile_swift_target_direct_with_callback(
        &spec_hit,
        &ctx,
        Some(move |iface: SwiftStage1Interface| {
            f2.fetch_add(1, Ordering::SeqCst);
            r2.lock().unwrap().push(iface.recompiled_this_build);
        }),
    )
    .unwrap();
    assert!(!out2.recompiled_this_build);
    assert_eq!(
        fires_hit.load(Ordering::SeqCst),
        1,
        "whole-target CAS hit fires once"
    );
    assert_eq!(*seen_hit.lock().unwrap(), vec![false]);
    assert!(fs::read_to_string(&sf_log).unwrap().is_empty());

    // 3. CST incremental fast-path exit path (body-only edit to A.swift).
    fs::write(&a_path, "func alpha() -> Int { return 2 }\n").unwrap();
    let stat_cache_cst = StatHashCache::in_memory();
    let ctx_cst = DirectBuildCtx {
        stat_cache: &stat_cache_cst,
        ..ctx
    };
    let fires_cst = Arc::new(AtomicUsize::new(0));
    let seen_cst = Arc::new(Mutex::new(Vec::new()));
    let f3 = Arc::clone(&fires_cst);
    let r3 = Arc::clone(&seen_cst);
    let out3 = compile_swift_target_direct_with_callback(
        &spec,
        &ctx_cst,
        Some(move |iface: SwiftStage1Interface| {
            f3.fetch_add(1, Ordering::SeqCst);
            r3.lock().unwrap().push(iface.recompiled_this_build);
        }),
    )
    .unwrap();
    assert!(out3.recompiled_this_build);
    assert_eq!(
        fires_cst.load(Ordering::SeqCst),
        1,
        "CST incremental fast-path fires once"
    );
    assert_eq!(*seen_cst.lock().unwrap(), vec![false]);
    let sf_cst = fs::read_to_string(&sf_log).unwrap();
    assert_eq!(
        sf_cst.matches("-emit-module").count(),
        0,
        "CST fast-path must skip Stage-1 -emit-module: {sf_cst}"
    );
    assert_eq!(
        sf_cst.lines().count(),
        1,
        "CST fast-path must compile only the edited file: {sf_cst}"
    );
    assert!(sf_cst.contains("-primary-file A.swift"), "{sf_cst}");

    // 4. Fallback `swiftc -c` finalize exit path (Stage-1 fails -> falls back to `swiftc`).
    fs::write(&a_path, "func alpha() -> Int { return 3 }\n").unwrap();
    fs::write(ctrl_dir.join("fail_s1"), b"1").unwrap();
    let stat_cache_fb = StatHashCache::in_memory();
    let cache_fb = td.path().join("cache-fb");
    fs::create_dir_all(&cache_fb).unwrap();
    let ctx_fb = DirectBuildCtx {
        cache_dir: &cache_fb,
        stat_cache: &stat_cache_fb,
        ..ctx
    };
    let work_fb = td.path().join("work/direct-build/DemoApp-fb");
    let spec_fb = default_spec(&target, &src_refs, &repo, &work_fb);
    let fires_fb = Arc::new(AtomicUsize::new(0));
    let seen_fb = Arc::new(Mutex::new(Vec::new()));
    let f4 = Arc::clone(&fires_fb);
    let r4 = Arc::clone(&seen_fb);
    let out4 = compile_swift_target_direct_with_callback(
        &spec_fb,
        &ctx_fb,
        Some(move |iface: SwiftStage1Interface| {
            f4.fetch_add(1, Ordering::SeqCst);
            r4.lock().unwrap().push(iface.recompiled_this_build);
        }),
    )
    .unwrap();
    assert!(out4.recompiled_this_build);
    assert_eq!(
        fires_fb.load(Ordering::SeqCst),
        1,
        "swiftc fallback finalize fires once"
    );
    assert_eq!(*seen_fb.lock().unwrap(), vec![true]);
    assert!(
        !fs::read_to_string(&sc_log).unwrap().is_empty(),
        "fallback path must invoke swiftc"
    );
}

#[cfg(unix)]
#[test]
fn bg_leaf_deferred_cas_joins_stage1_before_archiving_cas_entry() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    let work_dir = td.path().join("work/direct-build/Leaf8");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    // 8 Swift files triggers `bg_leaf_ovl` (`cold_env && !emit_module && objc_header.is_none() && n >= 8`).
    let mut srcs = Vec::new();
    for i in 0..8 {
        let p = repo.join(format!("F{i}.swift"));
        fs::write(&p, format!("func fn{i}() -> Int {{ return {i} }}\n")).unwrap();
        srcs.push(pbx_swift_file(p));
    }
    let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
    let target = make_pbx_target(
        "Leaf8",
        "com.apple.product-type.application",
        srcs.clone(),
        None,
        BTreeMap::new(),
    );

    let (tc, _sf_log, sc_log, ctrl_dir) = build_mock_toolchain(td.path(), true, false);
    fs::write(
        ctrl_dir.join("s1_warn"),
        "F0.swift:1:1: warning: bg stage1 ordering marker\n",
    )
    .unwrap();

    let tc_domain = [0x22u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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

    let fires = Arc::new(AtomicUsize::new(0));
    let f = Arc::clone(&fires);
    let spec = default_spec(&target, &src_refs, &repo, &work_dir);
    let out = compile_swift_target_direct_with_callback(
        &spec,
        &ctx,
        Some(move |_: SwiftStage1Interface| {
            f.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .unwrap();
    assert_eq!(fires.load(Ordering::SeqCst), 1);
    assert_eq!(out.object_files.len(), 8);
    assert!(fs::read_to_string(&sc_log).unwrap().is_empty());

    // Deterministic join of `deferred_bg_cas`: bg Stage-1 join + state.json update MUST finish
    // before `atomic_commit_dir_to_cas_excluding` publishes `swift-2pass/<last_key>`.
    counters.join_bg_cas();

    let inc_dir = work_dir.join("swift-inc");
    assert!(
        !inc_dir.join("abi-stage").exists(),
        "abi-stage must be cleaned up by bg_job before CAS archival"
    );
    let inc_state: SwiftIncState =
        serde_json::from_str(&fs::read_to_string(inc_dir.join("state.json")).unwrap()).unwrap();
    assert!(inc_state.frontend_2pass_env_hex.is_some());
    assert_eq!(inc_state.obj_stamps.len(), 8);
    assert!(
        inc_state
            .diagnostics
            .iter()
            .any(|d| d.message.contains("bg stage1 ordering marker")),
        "inc state.json must include Stage-1 warning: {:?}",
        inc_state.diagnostics
    );

    let cas_entry = cache_dir.join(SWIFT_2PASS_BUCKET).join(&inc_state.last_key);
    assert!(
        cas_entry.join("state.json").is_file(),
        "swift-2pass CAS entry must be committed"
    );
    assert!(
        !cas_entry.join("abi-stage").exists(),
        "archived CAS entry must not contain transient abi-stage"
    );
    assert!(
        fs::symlink_metadata(cas_entry.join(".wt")).is_err(),
        "archived CAS entry must not contain .wt symlink"
    );
    let cas_state: SwiftIncState =
        serde_json::from_str(&fs::read_to_string(cas_entry.join("state.json")).unwrap()).unwrap();
    assert!(
        cas_state
            .diagnostics
            .iter()
            .any(|d| d.message.contains("bg stage1 ordering marker")),
        "CAS archival must happen AFTER bg Stage-1 joins and updates state.json: {:?}",
        cas_state.diagnostics
    );
    assert_eq!(
        cas_state.obj_stamps.len(),
        8,
        "CAS state.json must include obj_stamps recorded by bg_job"
    );
    assert!(
        cache_dir.join("perfile-swift/snapshots").is_dir(),
        "bg_job must save SwiftTargetSnapshot"
    );
}

#[cfg(unix)]
#[test]
fn bridging_pch_reused_across_stage1_and_stage2_while_preserving_raw_header_and_wt_symlink() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    let work_dir = td.path().join("work/direct-build/PchApp");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    let bh_path = repo.join("Bridge.h");
    fs::write(&bh_path, "#pragma once\nint bridge_val(void);\n").unwrap();

    // n >= 4 triggers upfront `-emit-pch` bridging header precompilation.
    let mut srcs = Vec::new();
    for i in 0..4 {
        let p = repo.join(format!("P{i}.swift"));
        fs::write(&p, format!("func p{i}() -> Int {{ return {i} }}\n")).unwrap();
        srcs.push(pbx_swift_file(p));
    }
    let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
    let target = make_pbx_target(
        "PchApp",
        "com.apple.product-type.application",
        srcs.clone(),
        Some(bh_path),
        BTreeMap::new(),
    );

    let (tc, sf_log, sc_log, _ctrl_dir) = build_mock_toolchain(td.path(), true, false);
    let tc_domain = [0x33u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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

    let mut spec = default_spec(&target, &src_refs, &repo, &work_dir);
    spec.objc_header_name = Some("PchApp-Swift.h");
    let out = compile_swift_target_direct(&spec, &ctx).unwrap();
    counters.join_bg_cas();

    let pch_path = work_dir.join("bridging.pch");
    assert!(
        pch_path.is_file(),
        "bridging.pch must be emitted outside inc_dir"
    );
    let sf = fs::read_to_string(&sf_log).unwrap();
    let pch_lines: Vec<&str> = sf.lines().filter(|l| l.contains("-emit-pch")).collect();
    assert_eq!(
        pch_lines.len(),
        1,
        "expected exactly 1 -emit-pch call: {sf}"
    );
    let s1_lines: Vec<&str> = sf.lines().filter(|l| l.contains("-emit-module")).collect();
    assert_eq!(s1_lines.len(), 1);
    let pch_flag = format!("-import-objc-header {}", pch_path.display());
    assert!(
        s1_lines[0].contains(&pch_flag),
        "Stage-1 must reuse precompiled bridging.pch: {}",
        s1_lines[0]
    );
    let c_lines: Vec<&str> = sf.lines().filter(|l| l.contains(" -c ")).collect();
    assert!(!c_lines.is_empty());
    assert!(
        c_lines.iter().all(|l| l.contains(&pch_flag)),
        "Stage-2 workers must reuse precompiled bridging.pch: {c_lines:?}"
    );
    assert!(
        fs::read_to_string(&sc_log).unwrap().is_empty(),
        "two-pass bridging PCH build must not fall back to swiftc"
    );

    // `state.json` keeps raw `../.wt/Bridge.h` (not the transient `.pch`), active `inc_dir/.wt`
    // is re-attached, and CAS entry stays symlink-free.
    let inc_state: SwiftIncState =
        serde_json::from_str(&fs::read_to_string(out.inc_dir.join("state.json")).unwrap()).unwrap();
    assert!(
        inc_state
            .header_and_bridge_args
            .contains(&"../.wt/Bridge.h".to_string()),
        "{:?}",
        inc_state.header_and_bridge_args
    );
    assert_eq!(fs::read_link(out.inc_dir.join(".wt")).unwrap(), repo);
    let cas_entry = cache_dir.join(SWIFT_2PASS_BUCKET).join(&inc_state.last_key);
    assert!(fs::symlink_metadata(cas_entry.join(".wt")).is_err());

    // Whole-target CAS hit into a brand-new work dir re-attaches `.wt -> repo`.
    let work_hit = td.path().join("work/direct-build/PchApp-hit");
    let mut spec_hit = default_spec(&target, &src_refs, &repo, &work_hit);
    spec_hit.objc_header_name = Some("PchApp-Swift.h");
    let out_hit = compile_swift_target_direct(&spec_hit, &ctx).unwrap();
    assert!(!out_hit.recompiled_this_build);
    assert_eq!(fs::read_link(out_hit.inc_dir.join(".wt")).unwrap(), repo);
}

#[cfg(unix)]
#[test]
fn appintents_const_values_two_pass_and_wmo_fallback_and_missing_processor_error() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    let s1 = repo.join("IntentA.swift");
    let s2 = repo.join("IntentB.swift");
    fs::write(&s1, "import AppIntents\nstruct IntentA {}\n").unwrap();
    fs::write(&s2, "struct IntentB {}\n").unwrap();
    let srcs = vec![pbx_swift_file(s1), pbx_swift_file(s2)];
    let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
    let target = make_pbx_target(
        "IntentApp",
        "com.apple.product-type.application",
        srcs.clone(),
        None,
        BTreeMap::new(),
    );

    let tc_domain = [0x44u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();

    // A. Missing appintentsmetadataprocessor must fail closed with XCLOOM-DIRECT-UNSUPPORTED.
    let (tc_no_ai, _, _, _) = build_mock_toolchain(td.path(), true, false);
    let ctx_no_ai = DirectBuildCtx {
        tc: &tc_no_ai,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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
    let work_err = td.path().join("work/direct-build/IntentErr");
    let spec_err = default_spec(&target, &src_refs, &repo, &work_err);
    let err = compile_swift_target_direct(&spec_err, &ctx_no_ai)
        .err()
        .expect("missing appintentsmetadataprocessor must error");
    assert!(
        err.to_string().contains("XCLOOM-DIRECT-UNSUPPORTED"),
        "{err:#}"
    );

    // B. Two-pass with AppIntents emits per-file `.swiftconstvalues` and restores them on CAS hit.
    let (tc_ai, sf_log, _, _) = build_mock_toolchain(td.path(), true, true);
    let ctx_ai = DirectBuildCtx {
        tc: &tc_ai,
        ..ctx_no_ai
    };
    let work_tp = td.path().join("work/direct-build/IntentTwoPass");
    let spec_tp = default_spec(&target, &src_refs, &repo, &work_tp);
    let out_tp = compile_swift_target_direct(&spec_tp, &ctx_ai).unwrap();
    counters.join_bg_cas();
    assert_eq!(out_tp.const_values_files.len(), 2);
    assert!(out_tp.const_values_files.iter().all(|p| p.is_file()));
    let sf = fs::read_to_string(&sf_log).unwrap();
    assert!(
        sf.contains("-const-gather-protocols-file ../appintents-protocols.json"),
        "{sf}"
    );
    assert!(sf.contains("-emit-const-values-path"), "{sf}");

    let work_tp_hit = td.path().join("work/direct-build/IntentTwoPassHit");
    let spec_tp_hit = default_spec(&target, &src_refs, &repo, &work_tp_hit);
    let out_tp_hit = compile_swift_target_direct(&spec_tp_hit, &ctx_ai).unwrap();
    assert!(!out_tp_hit.recompiled_this_build);
    assert_eq!(out_tp_hit.const_values_files.len(), 2);
    assert!(out_tp_hit.const_values_files.iter().all(|p| p.is_file()));

    // C. WMO fallback (`swift_frontend_bin = None`, `SWIFT_COMPILATION_MODE=wholemodule`) emits
    // module-level `<Module>-primary.swiftconstvalues`, and fails if swiftc omits it.
    let mut wmo_settings = BTreeMap::new();
    wmo_settings.insert("SWIFT_COMPILATION_MODE".into(), "wholemodule".into());
    let wmo_target = make_pbx_target(
        "IntentApp",
        "com.apple.product-type.application",
        srcs.clone(),
        None,
        wmo_settings,
    );
    let (tc_wmo, _, sc_log, ctrl_wmo) = build_mock_toolchain(td.path(), false, true);
    let ctx_wmo = DirectBuildCtx {
        tc: &tc_wmo,
        ..ctx_no_ai
    };
    let work_wmo = td.path().join("work/direct-build/IntentWmo");
    let spec_wmo = default_spec(&wmo_target, &src_refs, &repo, &work_wmo);
    let out_wmo = compile_swift_target_direct(&spec_wmo, &ctx_wmo).unwrap();
    assert_eq!(out_wmo.const_values_files.len(), 1);
    assert!(out_wmo.const_values_files[0].ends_with("consts/IntentApp-primary.swiftconstvalues"));
    assert!(out_wmo.const_values_files[0].is_file());
    let sc = fs::read_to_string(&sc_log).unwrap();
    assert!(sc.contains("-emit-const-values"), "{sc}");
    assert!(
        sc.contains("-const-gather-protocols-file -Xfrontend ../appintents-protocols.json"),
        "{sc}"
    );

    fs::write(ctrl_wmo.join("skip_consts"), b"1").unwrap();
    let cache_wmo_fail = td.path().join("cache-wmo-fail");
    fs::create_dir_all(&cache_wmo_fail).unwrap();
    let ctx_wmo_fail = DirectBuildCtx {
        cache_dir: &cache_wmo_fail,
        ..ctx_wmo
    };
    let work_wmo_fail = td.path().join("work/direct-build/IntentWmoFail");
    let spec_wmo_fail = default_spec(&wmo_target, &src_refs, &repo, &work_wmo_fail);
    let miss_err = compile_swift_target_direct(&spec_wmo_fail, &ctx_wmo_fail)
        .err()
        .expect("missing swiftconstvalues in swiftc fallback must error");
    assert!(
        miss_err.to_string().contains(".swiftconstvalues"),
        "{miss_err:#}"
    );
}

#[cfg(unix)]
#[test]
fn unit_test_key_tag_scopes_checkout_and_forbids_prefix_map_flags() {
    let td = tempfile::tempdir().unwrap();
    let wt_a = td.path().join("wt_a");
    let wt_b = td.path().join("wt_b");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    for d in [&wt_a, &wt_b, &cache_dir, &mod_cache] {
        fs::create_dir_all(d).unwrap();
    }

    let body = "func testExample() {}\n";
    let a1 = wt_a.join("T1.swift");
    let a2 = wt_a.join("T2.swift");
    let b1 = wt_b.join("T1.swift");
    let b2 = wt_b.join("T2.swift");
    for p in [&a1, &a2, &b1, &b2] {
        fs::write(p, body).unwrap();
    }

    let (tc_tp, sf_log, sc_log, _) = build_mock_toolchain(td.path(), true, false);
    let tc_domain = [0x55u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx_tp = DirectBuildCtx {
        tc: &tc_tp,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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

    let srcs_a = vec![pbx_swift_file(a1.clone()), pbx_swift_file(a2)];
    let refs_a: Vec<&PbxSourceFile> = srcs_a.iter().collect();
    let target_a = make_pbx_target(
        "MyTests",
        "com.apple.product-type.bundle.unit-test",
        srcs_a.clone(),
        None,
        BTreeMap::new(),
    );
    let work_a = td.path().join("work/direct-build/TestsA");
    let spec_a = default_spec(&target_a, &refs_a, &wt_a, &work_a);
    let out_a = compile_swift_target_direct(&spec_a, &ctx_tp).unwrap();

    let srcs_b = vec![pbx_swift_file(b1.clone()), pbx_swift_file(b2)];
    let refs_b: Vec<&PbxSourceFile> = srcs_b.iter().collect();
    let target_b = make_pbx_target(
        "MyTests",
        "com.apple.product-type.bundle.unit-test",
        srcs_b.clone(),
        None,
        BTreeMap::new(),
    );
    let work_b = td.path().join("work/direct-build/TestsB");
    let spec_b = default_spec(&target_b, &refs_b, &wt_b, &work_b);
    let out_b = compile_swift_target_direct(&spec_b, &ctx_tp).unwrap();
    counters.join_bg_cas();

    let st_a: SwiftIncState =
        serde_json::from_str(&fs::read_to_string(out_a.inc_dir.join("state.json")).unwrap())
            .unwrap();
    let st_b: SwiftIncState =
        serde_json::from_str(&fs::read_to_string(out_b.inc_dir.join("state.json")).unwrap())
            .unwrap();
    assert_ne!(
        st_a.last_key, st_b.last_key,
        "unit-test whole-target key must be scoped to source_root via unit_test_key_tag"
    );

    let sf = fs::read_to_string(&sf_log).unwrap();
    assert!(
        sf.contains(&a1.display().to_string()),
        "unit-test sources must pass absolute source path for #filePath: {sf}"
    );
    assert!(
        sf.contains(&format!("-file-compilation-dir {}", wt_a.display())),
        "{sf}"
    );
    assert!(
        !sf.contains("-file-prefix-map") && !sf.contains("-debug-prefix-map"),
        "swift-frontend must never pass -file-prefix-map/-debug-prefix-map: {sf}"
    );

    // Also verify fallback `swiftc` omits prefix-map flags and passes -file-compilation-dir.
    let (tc_fb, _, sc_log_fb, _) = build_mock_toolchain(&td.path().join("tc-fb"), false, false);
    let cache_fb = td.path().join("cache-fb-ut");
    fs::create_dir_all(&cache_fb).unwrap();
    let ctx_fb = DirectBuildCtx {
        tc: &tc_fb,
        cache_dir: &cache_fb,
        ..ctx_tp
    };
    let work_fb = td.path().join("work/direct-build/TestsFb");
    let spec_fb = default_spec(&target_a, &refs_a, &wt_a, &work_fb);
    compile_swift_target_direct(&spec_fb, &ctx_fb).unwrap();
    let sc = fs::read_to_string(&sc_log_fb).unwrap();
    assert!(
        sc.contains(&format!("-file-compilation-dir {}", wt_a.display())),
        "{sc}"
    );
    assert!(
        !sc.contains("-file-prefix-map") && !sc.contains("-debug-prefix-map"),
        "swiftc fallback must never pass -file-prefix-map/-debug-prefix-map: {sc}"
    );
    assert!(fs::read_to_string(&sc_log).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn stage1_signal_still_fires_once_when_overlap_cold_stage1_falls_back_to_swiftc() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    let work_dir = td.path().join("work/direct-build/OvlLib8");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    // n >= 8 + emit_module = true + cold cache exercises `overlap_cold`.
    let mut srcs = Vec::new();
    for i in 0..8 {
        let p = repo.join(format!("L{i}.swift"));
        fs::write(
            &p,
            format!("public func libFn{i}() -> Int {{ return {i} }}\n"),
        )
        .unwrap();
        srcs.push(pbx_swift_file(p));
    }
    let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
    let target = make_pbx_target(
        "OvlLib8",
        "com.apple.product-type.library.static",
        srcs.clone(),
        None,
        BTreeMap::new(),
    );

    let (tc, sf_log, sc_log, ctrl_dir) = build_mock_toolchain(td.path(), true, false);
    fs::write(ctrl_dir.join("fail_s1"), b"1").unwrap();

    let tc_domain = [0x66u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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

    let fires = Arc::new(AtomicUsize::new(0));
    let seen_mod = Arc::new(Mutex::new(Vec::new()));
    let f = Arc::clone(&fires);
    let sm = Arc::clone(&seen_mod);
    let mut spec = default_spec(&target, &src_refs, &repo, &work_dir);
    spec.emit_module = true;
    let out = compile_swift_target_direct_with_callback(
        &spec,
        &ctx,
        Some(move |iface: SwiftStage1Interface| {
            f.fetch_add(1, Ordering::SeqCst);
            sm.lock()
                .unwrap()
                .push((iface.swiftmodule_dir.is_some(), iface.recompiled_this_build));
        }),
    )
    .unwrap();
    counters.join_bg_cas();

    assert!(out.swiftmodule_dir.is_some());
    assert_eq!(
        fires.load(Ordering::SeqCst),
        1,
        "Stage1Signal must remain armed on overlap_cold Stage-1 failure and fire once on swiftc fallback success"
    );
    assert_eq!(*seen_mod.lock().unwrap(), vec![(true, true)]);
    assert!(
        fs::read_to_string(&sf_log)
            .unwrap()
            .contains("-emit-module"),
        "overlap_cold must have attempted Stage-1 first"
    );
    assert!(
        !fs::read_to_string(&sc_log).unwrap().is_empty(),
        "Stage-1 failure must fall back to swiftc"
    );
}

#[cfg(unix)]
#[test]
fn release_wmo_multi_file_app_target_uses_ofm_and_num_threads_with_index_store() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    let idx_dir = td.path().join("work/Index.noindex/DataStore");
    for d in [&repo, &cache_dir, &mod_cache, &idx_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let f1 = repo.join("AppMain.swift");
    let f2 = repo.join("Helper.swift");
    let f3 = repo.join("Extra.swift");
    fs::write(&f1, "@main struct AppMain { static func main() {} }\n").unwrap();
    fs::write(&f2, "func helper() -> Int { 1 }\n").unwrap();
    fs::write(&f3, "func extra() -> Int { 2 }\n").unwrap();

    let (tc, _, sc_log, _) = build_mock_toolchain(td.path(), false, false);
    let tc_domain = [0x71u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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
        index_store_path: Some(&idx_dir),
        mat_dir: None,
    };

    // A. 2-file Release WMO app target with `-j 1` and `index_store_path: Some(...)` must emit
    // `-whole-module-optimization -num-threads 1 -output-file-map ../ofm.json` (never single `-o`).
    let srcs2 = vec![pbx_swift_file(f1.clone()), pbx_swift_file(f2.clone())];
    let src2_refs: Vec<&PbxSourceFile> = srcs2.iter().collect();
    let app2 = make_pbx_target(
        "TwoFileApp",
        "com.apple.product-type.application",
        srcs2.clone(),
        None,
        BTreeMap::new(),
    );
    let work2 = td.path().join("work/direct-build/TwoFileApp");
    let mut spec2 = default_spec(&app2, &src2_refs, &repo, &work2);
    spec2.is_debug = false;
    spec2.jobs_override = Some(1);
    let out2 = compile_swift_target_direct(&spec2, &ctx).unwrap();
    assert_eq!(out2.object_files.len(), 2);
    assert!(out2.object_files.iter().all(|p| p.is_file()));
    let sc2 = fs::read_to_string(&sc_log).unwrap();
    assert!(sc2.contains("-whole-module-optimization"), "{sc2}");
    assert!(sc2.contains("-num-threads 1"), "{sc2}");
    assert!(sc2.contains("-output-file-map ../ofm.json"), "{sc2}");
    assert!(
        sc2.contains(&format!("-index-store-path {}", idx_dir.display())),
        "{sc2}"
    );
    assert!(
        !sc2.contains(" -o "),
        "multi-file WMO must not emit single -o with -index-store-path: {sc2}"
    );
    let ofm2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(work2.join("swift-wmo/ofm.json")).unwrap())
            .unwrap();
    assert!(ofm2["AppMain.swift"]["object"].is_string(), "{ofm2}");
    assert!(ofm2["Helper.swift"]["object"].is_string(), "{ofm2}");

    // B. 3-file Release WMO app target with `-j 4` clamps `-num-threads` to 3.
    fs::write(&sc_log, "").unwrap();
    let srcs3 = vec![
        pbx_swift_file(f1.clone()),
        pbx_swift_file(f2.clone()),
        pbx_swift_file(f3),
    ];
    let src3_refs: Vec<&PbxSourceFile> = srcs3.iter().collect();
    let app3 = make_pbx_target(
        "ThreeFileApp",
        "com.apple.product-type.application",
        srcs3.clone(),
        None,
        BTreeMap::new(),
    );
    let work3 = td.path().join("work/direct-build/ThreeFileApp");
    let mut spec3 = default_spec(&app3, &src3_refs, &repo, &work3);
    spec3.is_debug = false;
    spec3.jobs_override = Some(4);
    let out3 = compile_swift_target_direct(&spec3, &ctx).unwrap();
    assert_eq!(out3.object_files.len(), 3);
    let sc3 = fs::read_to_string(&sc_log).unwrap();
    assert!(sc3.contains("-whole-module-optimization"), "{sc3}");
    assert!(sc3.contains("-num-threads 3"), "{sc3}");
    assert!(sc3.contains("-output-file-map ../ofm.json"), "{sc3}");
    assert!(
        sc3.contains(&format!("-index-store-path {}", idx_dir.display())),
        "{sc3}"
    );
    assert!(!sc3.contains(" -o "), "{sc3}");

    // C. 1-file Release WMO app target keeps fast single `-o` and still passes `-index-store-path`.
    fs::write(&sc_log, "").unwrap();
    let srcs1 = vec![pbx_swift_file(f1)];
    let src1_refs: Vec<&PbxSourceFile> = srcs1.iter().collect();
    let app1 = make_pbx_target(
        "SoloApp",
        "com.apple.product-type.application",
        srcs1.clone(),
        None,
        BTreeMap::new(),
    );
    let work1 = td.path().join("work/direct-build/SoloApp");
    let mut spec1 = default_spec(&app1, &src1_refs, &repo, &work1);
    spec1.is_debug = false;
    spec1.jobs_override = Some(1);
    let out1 = compile_swift_target_direct(&spec1, &ctx).unwrap();
    assert_eq!(out1.object_files.len(), 1);
    let sc1 = fs::read_to_string(&sc_log).unwrap();
    assert!(sc1.contains("-whole-module-optimization"), "{sc1}");
    assert!(sc1.contains("-o ../objs/SoloApp.o"), "{sc1}");
    assert!(!sc1.contains("-output-file-map"), "{sc1}");
    assert!(
        sc1.contains(&format!("-index-store-path {}", idx_dir.display())),
        "{sc1}"
    );
}

#[cfg(unix)]
#[test]
fn release_wmo_spm_target_with_resources_uses_ofm_and_num_threads_with_index_store() {
    use crate::pbxproj_build::PbxResourceItem;
    use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType};

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_root = repo.join("Packages/MonoCoreNightTables");
    let target_dir = pkg_root.join("Sources/MonoCoreNightTables");
    let res_dir = target_dir.join("Resources");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    let work_root = td.path().join("work");
    let idx_dir = work_root.join("Index.noindex/DataStore");
    for d in [&res_dir, &cache_dir, &mod_cache, &idx_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let night_swift = target_dir.join("NightTable.swift");
    let night_json = res_dir.join("night.json");
    fs::write(
        &night_swift,
        "import Foundation\npublic func nightURL() -> URL? { Bundle.module.url(forResource: \"night\", withExtension: \"json\") }\n",
    )
    .unwrap();
    fs::write(&night_json, r#"{"mode":"night"}"#).unwrap();

    let (mut tc, _, sc_log, _) = build_mock_toolchain(td.path(), false, false);
    let ar_log = td.path().join("ar.log");
    fs::write(&ar_log, "").unwrap();
    let mock_ar = td.path().join("mock-bin/ar");
    xcloom_test_support::write_cached_stub_script(
        &mock_ar,
        &format!(
            "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> {}\narchive=\"$2\"\nmkdir -p \"$(dirname \"$archive\")\"\nprintf '!<arch>\\n' > \"$archive\"\n",
            shell_quote(&ar_log.to_string_lossy())
        ),
    );
    tc.ar_bin = mock_ar;

    let tc_domain = [0x72u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let budget = CoreBudget::new(4);
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: Some(&budget),
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: Some(&idx_dir),
        mat_dir: None,
    };

    let empty_graph = FullSpmGraph::default();
    let release_tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), false, "arm64");
    assert!(release_tuning.use_wholemodule);

    let blank_prof = |name: &str| SpmTargetProfile {
        name: name.into(),
        start_ms: 0,
        wait_iface_ms: 0,
        plugin_ms: 0,
        res_ms: 0,
        c_ms: 0,
        emit_wait_ms: 0,
        emit_ms: 0,
        codegen_wait_ms: 0,
        codegen_ms: 0,
        ar_ms: 0,
        cas_ms: 0,
        end_ms: 0,
        swift_files: 0,
        c_files: 0,
        is_leaf: true,
        mode: "",
        slots: 0,
    };

    // A. 1 Swift file + Resources/ synthesizes `resource_bundle_accessor.swift` (2 Swift inputs)
    // in Release WMO with `index_store_path: Some(...)`: must use `mt-wmo` (`-num-threads` +
    // `-output-file-map`), never single `-o`.
    let res_target = ResolvedSpmTarget {
        key: "monocore::MonoCoreNightTables".into(),
        package_identity: "monocore".into(),
        package_name: "MonoCore".into(),
        package_root: pkg_root.clone(),
        name: "MonoCoreNightTables".into(),
        module_name: "MonoCoreNightTables".into(),
        target_type: SpmTargetType::Regular,
        target_dir: target_dir.clone(),
        public_headers_dir: None,
        sources: vec![pbx_swift_file(night_swift.clone())],
        resources: vec![PbxResourceItem::BundleFile(night_json)],
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "5".into(),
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
    let mut prof_res = blank_prof("MonoCoreNightTables");
    let art_res = compile_single_spm_target_pipelined(
        &SpmSingleTargetSpec {
            spec: &res_target,
            graph: &empty_graph,
            dep_arts: &[],
            declared_dep_arts: &[],
            source_root: &repo,
            work_root: &work_root,
            min_os: "17.0",
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: false,
            tuning: &release_tuning,
            is_spm_leaf: true,
            is_external_pkg: false,
            allow_untrusted_plugins: true,
            host_plugin_flags: &[],
            priority_boost: false,
            emit_module_doc_and_source_info: false,
        },
        &ctx,
        &mut prof_res,
        |_| {},
    )
    .unwrap();
    assert_eq!(prof_res.mode, "mt-wmo");
    assert_eq!(prof_res.swift_files, 2);
    assert!(art_res.archive_path.as_ref().is_some_and(|p| p.is_file()));
    assert!(art_res.resource_bundle.is_some());

    let sc_res = fs::read_to_string(&sc_log).unwrap();
    assert!(sc_res.contains("-whole-module-optimization"), "{sc_res}");
    assert!(sc_res.contains("-num-threads "), "{sc_res}");
    assert!(sc_res.contains("-output-file-map "), "{sc_res}");
    assert!(
        sc_res.contains(&format!("-index-store-path {}", idx_dir.display())),
        "{sc_res}"
    );
    assert!(sc_res.contains("NightTable.swift"), "{sc_res}");
    assert!(
        sc_res.contains("resource_bundle_accessor.swift"),
        "{sc_res}"
    );
    assert!(
        !sc_res.contains(" -o "),
        "multi-file SPM Release WMO must not pass single -o: {sc_res}"
    );
    let ar_res = fs::read_to_string(&ar_log).unwrap();
    assert!(ar_res.contains("0000_NightTable.o"), "{ar_res}");
    assert!(
        ar_res.contains("0001_resource_bundle_accessor.o"),
        "{ar_res}"
    );

    // B. 1 Swift file without Resources/ keeps single-shot `small-wmo` (`-o` + `-index-store-path`).
    fs::write(&sc_log, "").unwrap();
    let solo_target = ResolvedSpmTarget {
        key: "monocore::SoloLib".into(),
        name: "SoloLib".into(),
        module_name: "SoloLib".into(),
        resources: Vec::new(),
        ..res_target.clone()
    };
    let mut prof_solo = blank_prof("SoloLib");
    compile_single_spm_target_pipelined(
        &SpmSingleTargetSpec {
            spec: &solo_target,
            graph: &empty_graph,
            dep_arts: &[],
            declared_dep_arts: &[],
            source_root: &repo,
            work_root: &work_root,
            min_os: "17.0",
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: false,
            tuning: &release_tuning,
            is_spm_leaf: true,
            is_external_pkg: false,
            allow_untrusted_plugins: true,
            host_plugin_flags: &[],
            priority_boost: false,
            emit_module_doc_and_source_info: false,
        },
        &ctx,
        &mut prof_solo,
        |_| {},
    )
    .unwrap();
    assert_eq!(prof_solo.mode, "small-wmo");
    assert_eq!(prof_solo.swift_files, 1);
    let sc_solo = fs::read_to_string(&sc_log).unwrap();
    assert!(sc_solo.contains("-whole-module-optimization"), "{sc_solo}");
    assert!(sc_solo.contains(" -o "), "{sc_solo}");
    assert!(!sc_solo.contains("-output-file-map"), "{sc_solo}");
    assert!(
        sc_solo.contains(&format!("-index-store-path {}", idx_dir.display())),
        "{sc_solo}"
    );

    // C. Debug executable target with `main.swift` + helper bypasses `use_frontend_2pass` and must
    // also route through `mt-wmo` (`-num-threads` + `-output-file-map`) rather than single `-o`.
    fs::write(&sc_log, "").unwrap();
    let main_swift = target_dir.join("main.swift");
    fs::write(&main_swift, "print(\"hi\")\n").unwrap();
    let debug_tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    assert!(!debug_tuning.use_wholemodule);
    let exec_target = ResolvedSpmTarget {
        key: "monocore::NightCLI".into(),
        name: "NightCLI".into(),
        module_name: "NightCLI".into(),
        target_type: SpmTargetType::Executable,
        sources: vec![pbx_swift_file(night_swift), pbx_swift_file(main_swift)],
        resources: Vec::new(),
        ..res_target
    };
    let mut prof_exec = blank_prof("NightCLI");
    compile_single_spm_target_pipelined(
        &SpmSingleTargetSpec {
            spec: &exec_target,
            graph: &empty_graph,
            dep_arts: &[],
            declared_dep_arts: &[],
            source_root: &repo,
            work_root: &work_root,
            min_os: "17.0",
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: true,
            tuning: &debug_tuning,
            is_spm_leaf: true,
            is_external_pkg: false,
            allow_untrusted_plugins: true,
            host_plugin_flags: &[],
            priority_boost: false,
            emit_module_doc_and_source_info: false,
        },
        &ctx,
        &mut prof_exec,
        |_| {},
    )
    .unwrap();
    assert_eq!(prof_exec.mode, "mt-wmo");
    assert_eq!(prof_exec.swift_files, 2);
    let sc_exec = fs::read_to_string(&sc_log).unwrap();
    assert!(sc_exec.contains("-whole-module-optimization"), "{sc_exec}");
    assert!(sc_exec.contains("-num-threads "), "{sc_exec}");
    assert!(sc_exec.contains("-output-file-map "), "{sc_exec}");
    assert!(
        sc_exec.contains(&format!("-index-store-path {}", idx_dir.display())),
        "{sc_exec}"
    );
    assert!(!sc_exec.contains(" -o "), "{sc_exec}");
}

/// A whole-target hit served from the shared `swift-wmo` CAS entry (a second worktree building
/// the same target) counts the producer's recorded compile time, so `cas_saved_recompute_ms` is
/// not reported as zero for the most common hit path.
#[cfg(unix)]
#[test]
fn shared_whole_target_hit_counts_the_producer_compile_time() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    for d in [&repo, &cache_dir, &mod_cache] {
        fs::create_dir_all(d).unwrap();
    }
    let f1 = repo.join("AppMain.swift");
    fs::write(&f1, "@main struct AppMain { static func main() {} }\n").unwrap();

    let (tc, _, sc_log, _) = build_mock_toolchain(td.path(), false, false);
    let tc_domain = [0x72u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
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
    let srcs = vec![pbx_swift_file(f1)];
    let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
    let app = make_pbx_target(
        "OneFileApp",
        "com.apple.product-type.application",
        srcs.clone(),
        None,
        BTreeMap::new(),
    );

    let work_a = td.path().join("wt-a/direct-build/OneFileApp");
    let mut spec_a = default_spec(&app, &src_refs, &repo, &work_a);
    spec_a.is_debug = false;
    compile_swift_target_direct(&spec_a, &ctx).unwrap();
    let compiles_after_a = fs::read_to_string(&sc_log).unwrap().lines().count();
    assert!(compiles_after_a > 0, "first worktree must compile");

    let before = xcloom_core::cas_entry::recompute_totals();
    let work_b = td.path().join("wt-b/direct-build/OneFileApp");
    let mut spec_b = default_spec(&app, &src_refs, &repo, &work_b);
    spec_b.is_debug = false;
    let out_b = compile_swift_target_direct(&spec_b, &ctx).unwrap();
    let delta = xcloom_core::cas_entry::recompute_totals().since(before);

    assert!(out_b.object_files.iter().all(|p| p.is_file()));
    assert_eq!(
        fs::read_to_string(&sc_log).unwrap().lines().count(),
        compiles_after_a,
        "second worktree must be served from the shared whole-target entry"
    );
    assert!(
        delta.hits_with_cost >= 1,
        "shared whole-target hit must count its producer cost: {delta:?}"
    );
}

/// A failed compile must not leave `inc_dir` state that a later build trusts. Both sequences
/// break every source, fail, restore the sources, and build again; the compiler must then read
/// the restored contents, not the broken shadow copies the failed compile left under `.src`.
/// - `revert-then-edit`: the restored build is a whole-target hit on the pre-failure key, and a
///   one-line edit afterwards recompiles the target.
/// - `revert-and-edit`: the restored sources carry an edit, so the next build is a miss.
#[cfg(unix)]
#[test]
fn failed_compile_leaves_no_state_that_serves_stale_shadow_sources() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let mod_cache = td.path().join("mc");
    for d in [&repo, &mod_cache] {
        fs::create_dir_all(d).unwrap();
    }
    let a_path = repo.join("A.swift");
    let b_path = repo.join("B.swift");
    let good_a = "func alpha() -> Int { return 1 }\n";
    let good_b = "func beta() -> Int { return alpha() }\n";
    let marker = "BROKEN_MARKER";

    let (tc, _, _, ctrl_dir) = build_mock_toolchain(td.path(), true, false);
    fs::write(ctrl_dir.join("reject_marker"), marker).unwrap();
    let tc_domain = [0x5au8; 32];
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let srcs = vec![
        pbx_swift_file(a_path.clone()),
        pbx_swift_file(b_path.clone()),
    ];
    let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
    let target = make_pbx_target(
        "StaleApp",
        "com.apple.product-type.application",
        srcs.clone(),
        None,
        BTreeMap::new(),
    );
    let compile = |cache_dir: &Path, work_dir: &Path| {
        let stat_cache = StatHashCache::in_memory();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: Some(&tc_domain),
            cache_dir,
            global_cache_dir: None,
            shared_module_cache: &mod_cache,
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
        let spec = default_spec(&target, &src_refs, &repo, work_dir);
        let res = compile_swift_target_direct(&spec, &ctx);
        counters.join_bg_cas();
        res
    };
    let assert_shadows_match_sources = |out: &CompiledSwiftTargetOut, step: &str| {
        assert_eq!(out.swift_source_files.len(), 2, "{step}");
        for shadow in &out.swift_source_files {
            let src = repo.join(shadow.file_name().unwrap());
            assert_eq!(
                fs::read_to_string(shadow).unwrap(),
                fs::read_to_string(&src).unwrap(),
                "{step}: compiler input {} differs from {}",
                shadow.display(),
                src.display()
            );
        }
    };
    let write_sources = |a: &str, b: &str| {
        fs::write(&a_path, a).unwrap();
        fs::write(&b_path, b).unwrap();
    };
    let broken = |s: &str| format!("{marker}\n{s}");

    for (name, edit_with_restore) in [("revert-then-edit", false), ("revert-and-edit", true)] {
        let cache_dir = td.path().join(format!("cache-{name}"));
        let work_dir = td.path().join(format!("work-{name}/direct-build/StaleApp"));
        fs::create_dir_all(&cache_dir).unwrap();

        write_sources(good_a, good_b);
        compile(&cache_dir, &work_dir).unwrap();

        write_sources(&broken(good_a), &broken(good_b));
        let err = compile(&cache_dir, &work_dir)
            .err()
            .unwrap_or_else(|| panic!("{name}: broken sources must fail"));
        assert!(format!("{err:#}").contains("swiftc"), "{name}: {err:#}");

        let edited_b = format!("{good_b}// edit\n");
        if edit_with_restore {
            write_sources(good_a, &edited_b);
        } else {
            write_sources(good_a, good_b);
            let restored = compile(&cache_dir, &work_dir)
                .unwrap_or_else(|e| panic!("{name}: restored sources: {e:#}"));
            assert!(
                !restored.recompiled_this_build,
                "{name}: restored build hits"
            );
            assert_shadows_match_sources(&restored, &format!("{name} restored"));
            fs::write(&b_path, &edited_b).unwrap();
        }
        let out = compile(&cache_dir, &work_dir)
            .unwrap_or_else(|e| panic!("{name}: edit after restore: {e:#}"));
        assert!(out.recompiled_this_build, "{name}");
        assert_shadows_match_sources(&out, &format!("{name} edited"));
    }
}

/// Fixture for the restore-then-edit tests: a three-file leaf app compiled from any checkout
/// against one shared cache, the way a new worktree builds against the cache its first worktree
/// filled.
#[cfg(unix)]
struct RestoreFixture {
    _td: tempfile::TempDir,
    root: PathBuf,
    cache_dir: PathBuf,
    mod_cache: PathBuf,
    tc: MacosDirectToolchain,
    sf_log: PathBuf,
    ctrl_dir: PathBuf,
    counters: CasCounters,
}

#[cfg(unix)]
impl RestoreFixture {
    const FILES: [(&'static str, &'static str); 3] = [
        ("A.swift", "func alpha() -> Int { return 1 }\n"),
        ("B.swift", "func beta() -> Int { return alpha() }\n"),
        ("C.swift", "func gamma() -> Int { return beta() }\n"),
    ];

    fn new() -> Self {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        let cache_dir = root.join("cache");
        let mod_cache = root.join("mc");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&mod_cache).unwrap();
        let (tc, sf_log, _, ctrl_dir) = build_mock_toolchain(&root, true, false);
        Self {
            _td: td,
            root,
            cache_dir,
            mod_cache,
            tc,
            sf_log,
            ctrl_dir,
            counters: CasCounters::default(),
        }
    }

    /// A checkout `name` holding the fixture sources.
    fn checkout(&self, name: &str) -> PathBuf {
        let repo = self.root.join(name);
        fs::create_dir_all(&repo).unwrap();
        for (file, body) in Self::FILES {
            fs::write(repo.join(file), body).unwrap();
        }
        repo
    }

    fn compile(&self, repo: &Path, worktree: &str) -> anyhow::Result<CompiledSwiftTargetOut> {
        let srcs: Vec<PbxSourceFile> = Self::FILES
            .iter()
            .map(|(file, _)| pbx_swift_file(repo.join(file)))
            .collect();
        let src_refs: Vec<&PbxSourceFile> = srcs.iter().collect();
        let target = make_pbx_target(
            "RestoreApp",
            "com.apple.product-type.application",
            srcs.clone(),
            None,
            BTreeMap::new(),
        );
        let tc_domain = [0x3cu8; 32];
        let stat_cache = StatHashCache::in_memory();
        let hdr_cache = Mutex::new(BTreeMap::new());
        let ctx = DirectBuildCtx {
            tc: &self.tc,
            tc_domain: Some(&tc_domain),
            cache_dir: &self.cache_dir,
            global_cache_dir: None,
            shared_module_cache: &self.mod_cache,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &self.counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let work_dir = self
            .root
            .join(format!("{worktree}/direct-build/RestoreApp"));
        let spec = default_spec(&target, &src_refs, repo, &work_dir);
        let res = compile_swift_target_direct(&spec, &ctx);
        self.counters.join_bg_cas();
        res
    }

    /// `swift-frontend` invocations since the last call.
    fn take_frontend_log(&self) -> String {
        let log = fs::read_to_string(&self.sf_log).unwrap();
        fs::write(&self.sf_log, "").unwrap();
        log
    }
}

/// Every Swift input the compiler read for `out` matches the checkout's current source.
#[cfg(unix)]
fn assert_compiler_read_sources(out: &CompiledSwiftTargetOut, repo: &Path, step: &str) {
    assert_eq!(out.swift_source_files.len(), 3, "{step}");
    for shadow in &out.swift_source_files {
        let src = repo.join(shadow.file_name().unwrap());
        assert_eq!(
            fs::read_to_string(shadow).unwrap(),
            fs::read_to_string(&src).unwrap(),
            "{step}: compiler input {} differs from {}",
            shadow.display(),
            src.display()
        );
    }
    assert!(out.object_files.iter().all(|o| o.is_file()), "{step}");
}

/// A new worktree restored whole from the shared cache keeps working incrementally: its first
/// one-line edit compiles only the edited file (no Stage-1, no other file), from the edited
/// source, and every object the cache now holds carries the compile time that produced it, so a
/// later reuse reports a complete `saved`.
#[cfg(unix)]
#[test]
fn first_edit_after_a_shared_restore_compiles_only_the_edited_file() {
    let fx = RestoreFixture::new();
    let wt1 = fx.checkout("wt1");
    fx.compile(&wt1, "wt1").unwrap();
    assert!(!fx.take_frontend_log().is_empty(), "wt1 compiles cold");

    let wt2 = fx.checkout("wt2");
    let restored = fx.compile(&wt2, "wt2").unwrap();
    assert!(
        !restored.recompiled_this_build,
        "wt2 restores from the cache"
    );
    assert_eq!(fx.take_frontend_log(), "", "a restore runs no compiler");
    assert_compiler_read_sources(&restored, &wt2, "restore");

    fs::write(wt2.join("A.swift"), "func alpha() -> Int { return 2 }\n").unwrap();
    let before = xcloom_core::cas_entry::recompute_totals();
    let edited = fx.compile(&wt2, "wt2").unwrap();
    let delta = xcloom_core::cas_entry::recompute_totals().since(before);
    let log = fx.take_frontend_log();
    assert!(edited.recompiled_this_build);
    assert_eq!(log.matches("-emit-module").count(), 0, "no Stage-1: {log}");
    assert_eq!(log.lines().count(), 1, "one compile: {log}");
    assert!(log.contains("-primary-file A.swift"), "{log}");
    assert_compiler_read_sources(&edited, &wt2, "first edit");
    assert!(
        delta.hits_with_cost >= 2,
        "B and C come from the cache with their cost: {delta:?}"
    );

    let objs = fx.cache_dir.join("perfile-swift/objs");
    let mut sealed = 0;
    for ent in fs::read_dir(&objs).unwrap().flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".o") {
            continue;
        }
        let seal: serde_json::Value = serde_json::from_slice(
            &fs::read(xcloom_core::cas_entry::seal_path(&ent.path())).unwrap(),
        )
        .unwrap();
        assert!(
            seal["producer_wall_ms"].is_u64(),
            "{name} has no producer cost: {seal}"
        );
        sealed += 1;
    }
    assert_eq!(sealed, 4, "three cold objects and the edited one");
}

/// A restored worktree whose sources then differ from the restored entry never reuses that
/// entry's objects: after a failed compile and a different valid edit, the edited file is
/// compiled from its new contents; going back to the restored contents may reuse the entry, and
/// the compiler inputs then match those contents again.
#[cfg(unix)]
#[test]
fn restore_with_mismatched_sources_does_not_reuse_stale_objects() {
    let fx = RestoreFixture::new();
    let marker = "BROKEN_MARKER";
    fs::write(fx.ctrl_dir.join("reject_marker"), marker).unwrap();
    let wt1 = fx.checkout("wt1");
    fx.compile(&wt1, "wt1").unwrap();
    let wt2 = fx.checkout("wt2");
    let restored = fx.compile(&wt2, "wt2").unwrap();
    assert!(!restored.recompiled_this_build);
    fx.take_frontend_log();

    let a = wt2.join("A.swift");
    let original_a = fs::read_to_string(&a).unwrap();
    fs::write(&a, format!("{marker}\n{original_a}")).unwrap();
    assert!(fx.compile(&wt2, "wt2").is_err(), "broken source fails");

    fs::write(&a, "func alpha() -> Int { return 3 }\n").unwrap();
    fx.take_frontend_log();
    let edited = fx.compile(&wt2, "wt2").unwrap();
    let log = fx.take_frontend_log();
    assert!(edited.recompiled_this_build, "the restored entry is stale");
    assert!(log.contains("-primary-file A.swift"), "{log}");
    assert_compiler_read_sources(&edited, &wt2, "edit after failure");

    fs::write(&a, &original_a).unwrap();
    let back = fx.compile(&wt2, "wt2").unwrap();
    assert_compiler_read_sources(&back, &wt2, "back to the restored sources");
}

/// Cold-build Swift and pure-C SwiftPM targets must use compile-only implicit sibling edges
/// (`dep_arts`) for compiler flags while publishing ONLY declared dependency metadata
/// (`declared_dep_arts`) onto both `SpmInterfaceInfo` (including pure-C early publish) and
/// `BuiltDirectSpmTarget`.
#[cfg(unix)]
#[test]
fn cold_spm_swift_and_pure_c_targets_do_not_publish_implicit_macros_or_xcframeworks() {
    use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType};
    use crate::spm_macros::CompiledHostMacroPlugin;
    use crate::xcframework::{ResolvedXcFrameworkSlice, XcFrameworkLinkage, XcFrameworkSliceInfo};

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_root = repo.join("Packages/DemoPkg");
    let swift_dir = pkg_root.join("Sources/SwiftClient");
    let c_dir = pkg_root.join("Sources/CClient");
    let c_inc = c_dir.join("include");
    let work_root = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mc");
    let slice_dir = td.path().join("Fake.xcframework/ios-arm64-simulator");
    let fw_dir = slice_dir.join("Fake.framework");
    let macro_bin = td.path().join("bin/FakeMacroPlugin");
    for d in [
        &swift_dir,
        &c_inc,
        &work_root,
        &cache_dir,
        &mod_cache,
        &fw_dir,
        macro_bin.parent().unwrap(),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    let swift_src = swift_dir.join("Client.swift");
    fs::write(&swift_src, "public struct Client {}\n").unwrap();
    let c_hdr = c_inc.join("CClient.h");
    fs::write(&c_hdr, "int c_client_val(void);\n").unwrap();
    let c_src = c_dir.join("CClient.c");
    fs::write(
        &c_src,
        "#include \"CClient.h\"\nint c_client_val(void) { return 1; }\n",
    )
    .unwrap();
    fs::write(&macro_bin, "#!/bin/sh\n").unwrap();
    let fw_bin = fw_dir.join("Fake");
    fs::write(&fw_bin, "MOCK-DYLIB").unwrap();

    let (mut tc, _, sc_log, _) = build_mock_toolchain(td.path(), false, false);
    let mock_ar = td.path().join("mock-bin/ar");
    xcloom_test_support::write_cached_stub_script(
        &mock_ar,
        "#!/bin/sh\nset -eu\narchive=\"$2\"\nmkdir -p \"$(dirname \"$archive\")\"\nprintf '!<arch>\\n' > \"$archive\"\n",
    );
    tc.ar_bin = mock_ar;
    let mock_clang = td.path().join("mock-bin/clang");
    xcloom_test_support::write_cached_stub_script(
        &mock_clang,
        "#!/bin/sh\nset -eu\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -o) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n[ -n \"$out\" ] && mkdir -p \"$(dirname \"$out\")\" && printf 'MOCK-C-OBJ' > \"$out\"\n",
    );
    tc.clang_bin = mock_clang;

    let tc_domain = [0x88u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let budget = CoreBudget::new(2);
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: Some(&budget),
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let implicit_dep = SpmInterfaceInfo {
        module_name: "ImplicitSibling".into(),
        swiftmodule_dir: Some(td.path().join("implicit-smod")),
        swiftmodule_digest: Some([0x33u8; 32]),
        abi_pruned: false,
        recompiled_this_build: false,
        public_headers_dir: None,
        modulemap_path: None,
        macro_plugins: vec![CompiledHostMacroPlugin {
            target_name: "FakeMacro".into(),
            module_name: "FakeMacro".into(),
            executable_path: macro_bin.clone(),
            is_wasm: false,
            sha256_hex: "deadbeef".into(),
        }],
        xcframeworks: vec![ResolvedXcFrameworkSlice {
            xcframework_dir: td.path().join("Fake.xcframework"),
            xcframework_name: "Fake".into(),
            info: XcFrameworkSliceInfo {
                library_identifier: "ios-arm64-simulator".into(),
                library_path: "Fake.framework".into(),
                binary_path: None,
                headers_path: None,
                bitcode_symbol_maps_path: None,
                debug_symbols_path: None,
                supported_platform: "ios".into(),
                supported_platform_variant: Some("simulator".into()),
                supported_architectures: vec!["arm64".into()],
            },
            slice_dir: slice_dir.clone(),
            library_path: fw_dir.clone(),
            binary_path: fw_bin,
            binary_rel_in_framework: Some(PathBuf::from("Fake")),
            framework_name: Some("Fake".into()),
            headers_dir: None,
            modulemap_path: None,
            swiftmodule_search_dir: None,
            companion_bundles: Vec::new(),
            linkage: XcFrameworkLinkage::DynamicFramework,
        }],
        linker_frameworks: vec!["ImplicitSystemKit".into()],
        linker_libraries: vec!["z".into()],
        has_cxx: true,
        compile_framework_dir: None,
    };

    let empty_graph = FullSpmGraph::default();
    let release_tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), false, "arm64");
    let blank_prof = |name: &str| SpmTargetProfile {
        name: name.into(),
        start_ms: 0,
        wait_iface_ms: 0,
        plugin_ms: 0,
        res_ms: 0,
        c_ms: 0,
        emit_wait_ms: 0,
        emit_ms: 0,
        codegen_wait_ms: 0,
        codegen_ms: 0,
        ar_ms: 0,
        cas_ms: 0,
        end_ms: 0,
        swift_files: 0,
        c_files: 0,
        is_leaf: true,
        mode: "",
        slots: 0,
    };

    // 1. Cold Swift SPM target: sees implicit sibling flags at compile time, but publishes ZERO
    //    implicit macros / xcframeworks / linker flags / has_cxx on either SpmInterfaceInfo or
    //    BuiltDirectSpmTarget.
    let swift_target = ResolvedSpmTarget {
        key: "demopkg::SwiftClient".into(),
        package_identity: "demopkg".into(),
        package_name: "DemoPkg".into(),
        package_root: pkg_root.clone(),
        name: "SwiftClient".into(),
        module_name: "SwiftClient".into(),
        target_type: SpmTargetType::Regular,
        target_dir: swift_dir,
        public_headers_dir: None,
        sources: vec![pbx_swift_file(swift_src)],
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "5".into(),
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
    let mut swift_published: Option<SpmInterfaceInfo> = None;
    let mut prof_swift = blank_prof("SwiftClient");
    let built_swift = compile_single_spm_target_pipelined(
        &SpmSingleTargetSpec {
            spec: &swift_target,
            graph: &empty_graph,
            dep_arts: std::slice::from_ref(&implicit_dep),
            declared_dep_arts: &[],
            source_root: &repo,
            work_root: &work_root,
            min_os: "17.0",
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: false,
            tuning: &release_tuning,
            is_spm_leaf: true,
            is_external_pkg: false,
            allow_untrusted_plugins: true,
            host_plugin_flags: &[],
            priority_boost: false,
            emit_module_doc_and_source_info: false,
        },
        &ctx,
        &mut prof_swift,
        |iface| {
            swift_published = Some(iface);
        },
    )
    .unwrap();
    let sc_args = fs::read_to_string(&sc_log).unwrap();
    assert!(
        sc_args.contains(&format!("-F {}", slice_dir.display())),
        "compile-time invocation must receive implicit sibling framework search path: {sc_args}"
    );
    assert!(
        sc_args.contains(&format!(
            "-Xfrontend -load-plugin-executable -Xfrontend {}#FakeMacro",
            macro_bin.display()
        )),
        "compile-time invocation must receive implicit sibling macro plugin: {sc_args}"
    );
    let swift_iface = swift_published.expect("Swift target must publish interface");
    assert!(swift_iface.macro_plugins.is_empty());
    assert!(swift_iface.xcframeworks.is_empty());
    assert!(swift_iface.linker_frameworks.is_empty());
    assert!(swift_iface.linker_libraries.is_empty());
    assert!(!swift_iface.has_cxx);
    assert!(built_swift.macro_plugins.is_empty());
    assert!(built_swift.xcframeworks.is_empty());
    assert!(built_swift.linker_frameworks.is_empty());
    assert!(built_swift.linker_libraries.is_empty());
    assert!(!built_swift.has_cxx);

    // 2. Cold pure-C SPM target: early publish_iface and returned BuiltDirectSpmTarget must both
    //    strip implicit-only macros / xcframeworks / linker flags / has_cxx.
    let c_target = ResolvedSpmTarget {
        key: "demopkg::CClient".into(),
        name: "CClient".into(),
        module_name: "CClient".into(),
        target_dir: c_dir,
        public_headers_dir: Some(c_inc),
        sources: vec![PbxSourceFile {
            path: c_src,
            language: SourceLanguage::C,
            compiler_flags: Vec::new(),
        }],
        ..swift_target
    };
    let mut c_published: Option<SpmInterfaceInfo> = None;
    let mut prof_c = blank_prof("CClient");
    let built_c = compile_single_spm_target_pipelined(
        &SpmSingleTargetSpec {
            spec: &c_target,
            graph: &empty_graph,
            dep_arts: std::slice::from_ref(&implicit_dep),
            declared_dep_arts: &[],
            source_root: &repo,
            work_root: &work_root,
            min_os: "17.0",
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: false,
            tuning: &release_tuning,
            is_spm_leaf: true,
            is_external_pkg: false,
            allow_untrusted_plugins: true,
            host_plugin_flags: &[],
            priority_boost: false,
            emit_module_doc_and_source_info: false,
        },
        &ctx,
        &mut prof_c,
        |iface| {
            c_published = Some(iface);
        },
    )
    .unwrap();
    let c_iface = c_published.expect("pure-C target must publish interface");
    assert!(c_iface.macro_plugins.is_empty());
    assert!(c_iface.xcframeworks.is_empty());
    assert!(c_iface.linker_frameworks.is_empty());
    assert!(c_iface.linker_libraries.is_empty());
    assert!(!c_iface.has_cxx);
    assert!(built_c.macro_plugins.is_empty());
    assert!(built_c.xcframeworks.is_empty());
    assert!(built_c.linker_frameworks.is_empty());
    assert!(built_c.linker_libraries.is_empty());
    assert!(!built_c.has_cxx);
}
