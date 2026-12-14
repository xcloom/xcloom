use super::*;
use crate::direct_macos::keys::CasCounters;
use crate::pbxproj_build::PbxResourceItem;
use crate::spm_graph::StatHashCache;
use std::sync::Mutex;

fn fake_spm_target(key: &str, dt: Option<&str>, deps: &[&str]) -> ResolvedSpmTarget {
    ResolvedSpmTarget {
        key: key.into(),
        package_identity: "pkg".into(),
        package_name: "Pkg".into(),
        package_root: PathBuf::from("/tmp/pkg"),
        name: key.into(),
        module_name: key.into(),
        target_type: SpmTargetType::Test,
        target_dir: PathBuf::from("/tmp/pkg/Tests"),
        public_headers_dir: None,
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: deps.iter().map(|s| (*s).to_string()).collect(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: dt.map(str::to_string),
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
    }
}

#[test]
fn standalone_spm_test_min_os_honors_platforms_transitive_max_and_overrides() {
    let mut graph = FullSpmGraph::default();
    let dep = fake_spm_target("pkg::Lib", Some("13.0"), &[]);
    let tt = fake_spm_target("pkg::LibTests", Some("11.0"), &["pkg::Lib"]);
    graph.targets.insert(dep.key.clone(), dep);
    graph.targets.insert(tt.key.clone(), tt.clone());

    assert_eq!(
        resolve_standalone_spm_test_min_os(
            std::slice::from_ref(&tt),
            &graph,
            ApplePlatform::MacOs,
            &BTreeMap::new(),
        ),
        "13.0"
    );

    // Package declaring `.macOS(.v11)` (like AudioKit) stays at 11.0, never jumping to SDK 27.2.
    let ak = fake_spm_target("ak::AudioKitTests", Some("11.0"), &[]);
    let mut ak_graph = FullSpmGraph::default();
    ak_graph.targets.insert(ak.key.clone(), ak.clone());
    assert_eq!(
        resolve_standalone_spm_test_min_os(
            &[ak],
            &ak_graph,
            ApplePlatform::MacOs,
            &BTreeMap::new(),
        ),
        "11.0"
    );

    // Package omitting `platforms:` gets a host-safe default floor (`14.0` macOS / `17.0` iOS).
    let bare = fake_spm_target("bare::Tests", None, &[]);
    let bare_graph = FullSpmGraph::default();
    assert_eq!(
        resolve_standalone_spm_test_min_os(
            std::slice::from_ref(&bare),
            &bare_graph,
            ApplePlatform::MacOs,
            &BTreeMap::new(),
        ),
        "14.0"
    );
    assert_eq!(
        resolve_standalone_spm_test_min_os(
            &[bare],
            &bare_graph,
            ApplePlatform::IosSimulator,
            &BTreeMap::new(),
        ),
        "17.0"
    );

    // Explicit MACOSX_DEPLOYMENT_TARGET override wins.
    let mut overrides = BTreeMap::new();
    overrides.insert("MACOSX_DEPLOYMENT_TARGET".into(), "15.2".into());
    assert_eq!(
        resolve_standalone_spm_test_min_os(&[tt], &graph, ApplePlatform::MacOs, &overrides),
        "15.2"
    );

    // macOS test targets clamp to min(host_macos, sdk_version) so Xcode 27.2 SDK on macOS 26.6
    // compiles tests for 26.6 (supporting host APIs like Task.sleep without dyld 27.2 crashes).
    assert_eq!(
        resolve_standalone_spm_test_target_min_os(
            "11.0",
            ApplePlatform::MacOs,
            "27.2",
            Some("26.6.2"),
            &BTreeMap::new(),
        ),
        "26.6"
    );
    assert_eq!(
        resolve_standalone_spm_test_target_min_os(
            "11.0",
            ApplePlatform::MacOs,
            "15.4",
            Some("26.6.2"),
            &BTreeMap::new(),
        ),
        "15.4"
    );
    assert_eq!(
        resolve_standalone_spm_test_target_min_os(
            "15.2",
            ApplePlatform::MacOs,
            "27.2",
            Some("26.6.2"),
            &overrides,
        ),
        "15.2"
    );
}

#[test]
fn stage_spm_test_resource_bundle_compiles_ib_keeps_copy_verbatim_and_fails_without_ibtool() {
    let td = tempfile::tempdir().unwrap();
    let pkg_root = td.path().join("SoloTestPkg");
    let test_dir = pkg_root.join("Tests/SoloLibTests");
    fs::create_dir_all(test_dir.join("en.lproj")).unwrap();
    let xib = test_dir.join("Fixture.xib");
    let sb = test_dir.join("en.lproj/Flow.storyboard");
    let copied = test_dir.join("Raw.xib");
    fs::write(&xib, "<document type='xib'/>").unwrap();
    fs::write(&sb, "<document type='storyboard'/>").unwrap();
    fs::write(&copied, "<document raw='1'/>").unwrap();

    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let families = vec!["iphone".to_string(), "ipad".to_string()];

    let mut spec = fake_spm_target("solo-test-pkg::Solo-LibTests", Some("17.0"), &[]);
    spec.package_name = "solo-test-pkg".into();
    spec.name = "Solo-LibTests".into();
    spec.module_name = "Solo_LibTests".into();
    spec.package_root = pkg_root.clone();
    spec.target_dir = test_dir.clone();
    spec.target_type = SpmTargetType::Test;
    spec.resources = vec![
        PbxResourceItem::BundleFile(xib.clone()),
        PbxResourceItem::LocalizedFile {
            lang: "en".into(),
            path: sb.clone(),
        },
    ];
    spec.copy_resources = vec![copied.clone()];

    // 1. Missing `ibtool_bin` fails closed with `DirectUnsupportedError`.
    let tc_no_ib = super::super::tests::synthetic_test_toolchain(td.path(), None);
    let ctx_no_ib = DirectBuildCtx {
        tc: &tc_no_ib,
        tc_domain: None,
        cache_dir: &cache_dir,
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
    let err = stage_spm_test_resource_bundle(
        &spec, &pkg_root, &work_dir, "17.0", &families, &cache_dir, &ctx_no_ib,
    )
    .unwrap_err();
    assert!(
        crate::unsupported::DirectUnsupportedError::find(&err).is_some()
            && format!("{err:#}").contains("[interface-builder]"),
        "missing ibtool in standalone test resource staging must fail closed, got: {err:#}"
    );

    // 2. Stub `ibtool` compiles `.xib` -> `.nib`, localized `.storyboard` ->
    //    `en.lproj/*.storyboardc`, and keeps `.copy(...)` verbatim.
    let fake_ibtool = td.path().join("fake-test-ibtool.sh");
    xcloom_test_support::write_cached_stub_script(
        &fake_ibtool,
        r#"#!/bin/sh
set -eu
mode=""
out_dir=""
module=""
inp=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --compilation-directory) mode="compile"; out_dir="$2"; shift 2 ;;
    --link) mode="link"; out_dir="$2"; shift 2 ;;
    --module) module="$2"; shift 2 ;;
    --minimum-deployment-target|--target-device) shift 2 ;;
    --errors|--warnings|--notices|--auto-activate-custom-fonts) shift ;;
    *) inp="$1"; shift ;;
  esac
done
if [ "$mode" = "compile" ]; then
  case "$inp" in
    *.xib)
      base=$(basename "$inp" .xib)
      printf 'test-nib:%s' "$module" > "$out_dir/$base.nib"
      ;;
    *.storyboard)
      base=$(basename "$inp" .storyboard)
      mkdir -p "$out_dir/$base.storyboardc"
      printf 'test-sbc:%s' "$module" > "$out_dir/$base.storyboardc/Info.plist"
      ;;
  esac
elif [ "$mode" = "link" ]; then
  base=$(basename "$inp")
  cp -R "$inp" "$out_dir/$base"
fi
"#,
    );
    let mut tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    tc.ibtool_bin = Some(fake_ibtool);
    let ctx = DirectBuildCtx {
        tc: &tc,
        ..ctx_no_ib
    };
    let staged = stage_spm_test_resource_bundle(
        &spec, &pkg_root, &work_dir, "17.0", &families, &cache_dir, &ctx,
    )
    .expect("standalone test resource bundle staging with ibtool must succeed")
    .own_bundle
    .expect("expected bundle output");
    let bdir = staged.1;
    assert_eq!(
        fs::read_to_string(bdir.join("Fixture.nib")).unwrap(),
        "test-nib:solo-test-pkg_Solo-LibTests"
    );
    assert!(!bdir.join("Fixture.xib").exists());
    assert_eq!(
        fs::read_to_string(bdir.join("en.lproj/Flow.storyboardc/Info.plist")).unwrap(),
        "test-sbc:solo-test-pkg_Solo-LibTests"
    );
    assert!(!bdir.join("en.lproj/Flow.storyboard").exists());
    assert_eq!(
        fs::read_to_string(bdir.join("Raw.xib")).unwrap(),
        "<document raw='1'/>"
    );
    assert!(!bdir.join("Raw.nib").exists());

    // 3. Duplicate flattened `.xib` in standalone testTarget fails closed.
    fs::create_dir_all(test_dir.join("Sub")).unwrap();
    let dup_xib = test_dir.join("Sub/Fixture.xib");
    fs::write(&dup_xib, "<document dup='1'/>").unwrap();
    let mut dup_spec = spec.clone();
    dup_spec
        .resources
        .push(PbxResourceItem::BundleFile(dup_xib));
    let err_dup = stage_spm_test_resource_bundle(
        &dup_spec, &pkg_root, &work_dir, "17.0", &families, &cache_dir, &ctx,
    )
    .unwrap_err();
    let msg_dup = format!("{err_dup:#}");
    assert!(
        msg_dup.contains("multiple resources named 'Fixture.xib' in target 'Solo-LibTests'"),
        "duplicate .xib in standalone test target must fail closed, got: {msg_dup}"
    );
}

#[test]
fn spm_test_pbx_target_preserves_c_flags_defines_alongside_cxx_flags_for_cpp_compilation() {
    use crate::direct_macos::action_plan::{build_clang_flags_pure, ClangFlagsSpec};
    use crate::direct_macos::pbx_compile::extract_validated_c_flags;

    let td = tempfile::tempdir().unwrap();
    let mut spec = fake_spm_target("pkg::CppTests", Some("17.0"), &[]);
    spec.c_flags = vec!["-DFOO=1".into(), "-DGREETING=hello world".into()];
    spec.cxx_flags = vec!["-std=c++20".into()];

    let opts = MacosDirectTestBuildOptions::new(
        td.path().join("Package.swift"),
        td.path().join("work"),
        td.path().join("cache"),
    );
    let target = build_spm_test_pbx_target(&spec, &opts, "17.0", true, false);
    let validated = extract_validated_c_flags(&target, td.path(), None, false).unwrap();

    let flags_for = |lang: SourceLanguage| {
        let (hashed, _, _) = build_clang_flags_pure(
            &ClangFlagsSpec {
                build_settings: &target.build_settings,
                language: &lang,
                per_file_flags: &[],
                triple: "arm64-apple-ios17.0-simulator",
                is_debug: true,
                is_appex: false,
                emit_debug_info: true,
                source_root: td.path(),
                shared_module_cache: td.path(),
                generated_hdr_dir: None,
                effective_header_dirs: &[],
                framework_dirs: &[],
                dep_modulemaps: &[],
                own_framework_module_name: None,
                extra_c_defs: &validated.extra_c_defs,
                extra_cflags: &validated.extra_cflags,
                extra_cxxflags: &validated.extra_cxxflags,
                xcf_clang_flags: &[],
                extra_pre_flags: &[],
                layer_a_flags: &[],
                prefix_header: None,
                hdr_fp_with_pch: [0u8; 32],
                hdr_fp_without_pch: [0u8; 32],
            },
            Path::new("/SDK"),
        );
        hashed
    };

    let cpp_flags = flags_for(SourceLanguage::Cpp);
    assert!(
        cpp_flags.contains(&"-DFOO=1".to_string()),
        "C++ compile flags must preserve c_flags define -DFOO=1: {cpp_flags:?}"
    );
    assert!(
        cpp_flags.contains(&"-DGREETING=hello world".to_string()),
        "C++ compile flags must preserve space-containing c_flags define: {cpp_flags:?}"
    );
    assert!(
        cpp_flags.contains(&"-std=c++20".to_string()),
        "C++ compile flags must preserve cxx_flags -std=c++20: {cpp_flags:?}"
    );
    let foo_pos = cpp_flags.iter().position(|f| f == "-DFOO=1").unwrap();
    let std_pos = cpp_flags.iter().position(|f| f == "-std=c++20").unwrap();
    assert!(
        foo_pos < std_pos,
        "c_flags must precede cxx_flags: {cpp_flags:?}"
    );

    let c_flags = flags_for(SourceLanguage::C);
    assert!(c_flags.contains(&"-DFOO=1".to_string()));
    assert!(c_flags.contains(&"-DGREETING=hello world".to_string()));
    assert!(
        !c_flags.contains(&"-std=c++20".to_string()),
        "C compile flags must not receive cxx_flags: {c_flags:?}"
    );
}
